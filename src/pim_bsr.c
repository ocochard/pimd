/*
 * Copyright (c) 1998-2001
 * University of Southern California/Information Sciences Institute.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/*
 * PIM Bootstrap and Candidate-RP-Advertisement, RFC 5059: the messages
 * received and sent.  The RP set they feed is kept in src/rp.c.
 */

#include <arpa/inet.h>
#include "defs.h"

static int encoded_addr_ok         (uint8_t family, uint8_t etype);
static int group_range_ok          (const pim_encod_grp_addr_t *grp);

/************************************************************************
 *                        PIM_BOOTSTRAP
 ************************************************************************/
/*
 * Is this an encoded address a PIM-SM router for IPv4 can read?
 *
 * RFC 7761 sec. 4.9.1 opens every encoded address with an address family
 * and an encoding type, and pimd read both into a struct that nothing ever
 * looked at.  The cost is not the address, which is garbage either way, but
 * the length: an Encoded-Unicast is 6 bytes for IPv4 and 18 for IPv6, and
 * every walk over these messages is written around the IPv4 strides, so a
 * record that declares another family is read at offsets that have nothing
 * to do with where its fields are -- source counts and flags taken out of
 * the middle of addresses.  Sec. 4.9.5 asks for the addresses of the
 * upstream neighbor's family to be processed and the rest ignored, and that
 * cannot be done without reading the field that says which family it is.
 */
static int encoded_addr_ok(uint8_t family, uint8_t etype)
{
    return family == ADDRF_IPv4 && etype == ADDRT_IPv4;
}

/*
 * And is this Encoded-Group a range this router may install?
 *
 * The B bit says the range is Bidirectional-PIM's, which pimd does not
 * implement; RFC 5059 sec. 3.6 says in so many words that an implementation
 * of one protocol must not treat the other's ranges as its own, and
 * installing a Bidir range as an ordinary PIM-SM one is exactly that -- an
 * RP is picked for it, Joins are sent toward that RP and traffic is
 * register-encapsulated to it, none of which a Bidir range means.  The Z
 * bit says the range belongs to an administrative scope zone, and pimd has
 * no scope zones, so the honest answer to one is the same: refuse it rather
 * than treat it as global.
 */
static int group_range_ok(const pim_encod_grp_addr_t *grp)
{
    if (!encoded_addr_ok(grp->addr_family, grp->encod_type))
	return FALSE;

    return !(grp->reserved & (EGADDR_B_BIT | EGADDR_Z_BIT));
}

int receive_pim_bootstrap(uint32_t src, uint32_t dst, char *msg, size_t len)
{
    pim_bsr_t             bsr;
    pim_bsr_grp_t         gset;
    pim_bsr_rp_t          rprec;
    const uint8_t        *set;
    unsigned              nset;
    int                   rc;
    int                   no_forward;
    uint16_t              new_bsr_fragment_tag;
    uint8_t               new_bsr_hash_masklen;
    uint8_t               new_bsr_priority;
    uint32_t              new_bsr_address;
    struct rpfctl        rpfc;
    pim_nbr_entry_t      *n, *rpf_neighbor __attribute__((unused));
    uint32_t              neighbor_addr;
    vifi_t               vifi, incoming = NO_VIF;
    pim_encod_grp_addr_t curr_group_addr;
    uint8_t               curr_rp_count;
    uint8_t               curr_frag_rp_count;
    uint8_t               i;
    uint32_t              curr_group_mask;
    uint32_t              prefix_h;
    grp_mask_t           *grp_mask;
    grp_mask_t           *grp_mask_next;
    rp_grp_entry_t       *grp_rp;
    rp_grp_entry_t       *grp_rp_next;

    /* Checksum */
    if (inet_cksum((uint16_t *)msg, len))
	return FALSE;

    if (find_vif_direct(src) == NO_VIF) {
	/* Either a local vif or somehow received PIM_BOOTSTRAP from
	 * non-directly connected router. Ignore it.
	 */
	if (local_address(src) == NO_VIF) {
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_INFO, 0, "Ignoring PIM_BOOTSTRAP from non-neighbor router %s",
		      INET_FMT(src));
	}

	return FALSE;
    }

    /* Every bounds check of the message is pim_parse_bsr()'s, in
     * src/pim_parse.c, and nothing below reads its bytes but through
     * pim_bsr_group() and pim_bsr_rp().  A header it refused is answered
     * here; a group set it refused is answered further down, once the
     * message is known to be one this router would otherwise act on. */
    rc = pim_parse_bsr(msg, len, &bsr);
    switch (rc) {
	case PIM_BSR_SHORT:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Bootstrap message size(%zu) is too short from %s",
		      len, INET_FMT(src));
	    return FALSE;

	case PIM_BSR_FAMILY:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring Bootstrap from %s, BSR address family %u type %u is not IPv4",
		      INET_FMT(src), bsr.bad_family, bsr.bad_etype);
	    return FALSE;

	case PIM_BSR_HASH_MASKLEN:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring Bootstrap from %s, hash mask length %u is wider than an address",
		      INET_FMT(src), bsr.hash_masklen);
	    return FALSE;

	default:
	    break;
    }

    no_forward           = bsr.no_forward;
    new_bsr_fragment_tag = bsr.frag_tag;
    new_bsr_hash_masklen = bsr.hash_masklen;
    new_bsr_priority     = bsr.priority;
    new_bsr_address      = bsr.bsr;

    if (local_address(new_bsr_address) != NO_VIF)
	return FALSE; /* The new BSR is one of my local addresses */

    /*
     * Compare the current BSR priority with the priority of the BSR
     * included in the message.
     */
    /* TODO: if I am just starting and will become the BSR,
     * I should accept the message coming from the current BSR and get the
     * current Cand-RP-Set.
     */
    if ((curr_bsr_priority > new_bsr_priority) ||
	((curr_bsr_priority == new_bsr_priority)
	 && (ntohl(curr_bsr_address) > ntohl(new_bsr_address)))) {
	/* The message's BSR is less preferred than the current BSR */
	return FALSE;  /* Ignore the received BSR message */
    }

    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
	logit(LOG_INFO, 0, "Received PIM Bootstrap candidate %s, priority %d",
	      INET_FMT(new_bsr_address), new_bsr_priority);

    /* Check the iif, if this was PIM-ROUTERS multicast */
    if (dst == allpimrouters_group) {
	if (no_forward) {
	    /* RFC 5059 sec. 3.5.1: the No-Forward bit is what waives the
	     * RPF check, this being the refresh a DR hands a router that
	     * has just come up rather than a message travelling the tree.
	     * Put through the check anyway, it was dropped unless the
	     * sender happened to be the RPF neighbour toward the BSR --
	     * which the router that sends it has no reason to be.
	     *
	     * What does not go with the RPF check is sec. 6.2's rule: this
	     * is still a protocol message, and still only acceptable from a
	     * router we have had a Hello from.
	     */
	    incoming = find_vif_direct(src);
	    if (incoming == NO_VIF || !find_pim_nbr_on_vif(incoming, src)) {
		IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		    logit(LOG_NOTICE, 0, "Ignoring No-Forward Bootstrap from %s, no PIM Hello seen from it",
			  INET_FMT(src));

		return FALSE;
	    }

	    goto sender_ok;
	}

	k_req_incoming(new_bsr_address, &rpfc);
	if (rpfc.iif == NO_VIF || rpfc.rpfneighbor.s_addr == INADDR_ANY_N) {
	    /* coudn't find a route to the BSR */
	    return FALSE;
	}

	neighbor_addr = rpfc.rpfneighbor.s_addr;
	incoming = rpfc.iif;
	if (uvifs[incoming].uv_flags & (VIFF_DISABLED | VIFF_DOWN | VIFF_REGISTER))
	    return FALSE;	/* Shoudn't arrive on that interface */

	/* Find the upstream router */
	n = find_pim_nbr_nexthop(incoming, neighbor_addr);
	rpf_neighbor = n;
	if (!n || n->address != src)
	    return FALSE;	/* Sender of this message is not the RPF neighbor */

    } else {
	if (local_address(dst) == NO_VIF) {
	    /* TODO: XXX: this situation should be handled earlier:
	     * The destination is neither ALL_PIM_ROUTERS neither me
	     */
	    return FALSE;
	}

	/* Probably unicasted from the current DR */
	if (cand_rp_list) {
	    struct cand_rp *rp;

	    /* We have a Cand-RP-list already, check for static ones ... */
	    for (rp = cand_rp_list; rp; rp = rp->next) {
		rpentry_t *entry = rp->rpentry;

		/* Skip static/configured ones */
		if (entry->adv_holdtime == PIM_HELLO_HOLDTIME_FOREVER)
		    continue;

		/* Ignore this guy. */
		return FALSE;
	    }
	}

	for (vifi = 0; vifi < numvifs; vifi++) {
	    if (uvifs[vifi].uv_flags & (VIFF_DISABLED | VIFF_DOWN | VIFF_REGISTER))
		continue;

	    if (uvifs[vifi].uv_lcl_addr == dst) {
		incoming = vifi;
		break;
	    }
	}

	if (incoming == NO_VIF) {
	    /* Cannot find the receiving iif toward that DR */
	    IF_DEBUG(DEBUG_RPF | DEBUG_PIM_BOOTSTRAP)
		logit(LOG_INFO, 0, "Unicast boostrap message from %s to %s ignored: cannot find iif",
		      INET_FMT(src), INET_FMT(dst));

	    return FALSE;
	}

	/* RFC 7761 sec. 6.2: "a PIM router SHOULD NOT accept protocol
	 * messages from a router from which it has not yet received a valid
	 * Hello message".  The multicast branch above gets that for free,
	 * having to match the sender against the RPF neighbor toward the
	 * BSR, and Join/Prune and Assert ask for it directly; this branch
	 * asked only that the sender be on a subnet we have a vif on, which
	 * every host on that subnet is: any of them could hand a booting
	 * router the RP set for the whole domain, and nothing in such a
	 * message is RPF checked before we flood it onward.
	 *
	 * This does not close the window RFC 5059 sec. 3.5.2 opens it for.
	 * The sender of a unicast Bootstrap is a DR answering a Hello it
	 * has just had from us, and receive_pim_hello() above sends its own
	 * Hello on the same path immediately before the Bootstrap, so the
	 * Hello that makes it a neighbor is already on the wire ahead of
	 * it.  Should that Hello be lost, what is lost with it is one
	 * unicast delivery of the RP set and not the RP set: the BSR floods
	 * the same message to ALL-PIM-ROUTERS every my_bsr_adv_period, and
	 * the multicast branch above accepts it.
	 */
	if (!find_pim_nbr_on_vif(incoming, src)) {
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring unicast Bootstrap from %s on %s, no PIM Hello seen from it",
		      INET_FMT(src), uvifs[incoming].uv_name);

	    return FALSE;
	}
	/* TODO: check I am really the DR */
    }

  sender_ok:
    /* The group sets were all walked by pim_parse_bsr() before acting on
     * any of them, since everything past this point changes state the rest
     * of the domain can see and forwards the message onward.  What it
     * refused is answered here, where refusing is still free. */
    switch (rc) {
	case PIM_BSR_GRP_MASKLEN:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring Bootstrap from %s, group mask length %u is wider than an address",
		      INET_FMT(src), bsr.bad_masklen);
	    return FALSE;

	case PIM_BSR_GRP_FAMILY:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring Bootstrap from %s, group address family %u type %u is not IPv4",
		      INET_FMT(src), bsr.bad_family, bsr.bad_etype);
	    return FALSE;

	case PIM_BSR_TRUNCATED:
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Ignoring Bootstrap from %s, %u RP record(s) run past the end",
		      INET_FMT(src), bsr.bad_count);
	    return FALSE;

	default:
	    break;
    }

    if (cand_rp_flag == TRUE) {
	/* If change in the BSR address, schedule immediate Cand-RP-Adv */
	/* TODO: use some random delay? */
	if (new_bsr_address != curr_bsr_address)
	    SET_TIMER(pim_cand_rp_adv_timer, 0);
    }

    /* Forward the BSR Message first and then update the RP-set list.
     *
     * RFC 5059 sec. 3.4 names the two that are not forwarded: one whose
     * No-Forward bit is set, and one that was unicast to us.  pimd passed
     * both on -- the first with the bit still set, which told every router
     * downstream to accept it without an RPF check of its own, and the
     * second in the teeth of a section that says it is not forwarded.
     */
    if (!no_forward && dst == allpimrouters_group) {
	for (vifi = 0; vifi < numvifs; vifi++) {
	    if (vifi == incoming)
		continue;

	    if (uvifs[vifi].uv_flags & (VIFF_DISABLED | VIFF_DOWN | VIFF_REGISTER | VIFF_NONBRS))
		continue;

	    /* The message as it arrived, its PIM header included, which
	     * send_pim() writes over: through a writer that starts where
	     * that header goes (src/pim_encode.c) */
	    struct pim_writer w;

	    pim_writer_init(&w, (uint8_t *)pim_send_buf + sizeof(struct ip),
			    SEND_BUF_SIZE - sizeof(struct ip));
	    if (!pim_put_bytes(&w, msg, len)) {
		pim_body_overrun("Bootstrap");
		break;
	    }
	    send_pim(pim_send_buf, uvifs[vifi].uv_lcl_addr, allpimrouters_group,
		     PIM_BOOTSTRAP, len - sizeof(pim_header_t));
	}
    }

    if (new_bsr_fragment_tag != curr_bsr_fragment_tag || new_bsr_address != curr_bsr_address) {
	/* Throw away the old segment */
	delete_rp_list(&segmented_cand_rp_list, &segmented_grp_mask_list);
    }

    curr_bsr_address      = new_bsr_address;
    curr_bsr_priority     = new_bsr_priority;
    curr_bsr_fragment_tag = new_bsr_fragment_tag;
    MASKLEN_TO_MASK(new_bsr_hash_masklen, curr_bsr_hash_mask);
    SET_TIMER(pim_bootstrap_timer, my_bsr_timeout);

    /*
     * One set at a time, and the next one always where the fragment's RP
     * records end, which pim_bsr_group() says.  The walk this replaced
     * stepped over the RP records of a set only where it installed them,
     * so a set with an RP count of zero and RP records behind it -- a
     * fragment count the RP count contradicts -- had its records read as
     * the next set: a range and an RP the BSR never sent, installed from
     * the bytes of an RP address and its holdtime.
     */
    set = bsr.sets;
    for (nset = 0; nset < bsr.num_sets; nset++) {
	set = pim_bsr_group(set, &gset);
	curr_group_addr    = gset.grp;
	curr_rp_count      = gset.rp_count;
	curr_frag_rp_count = gset.frag_rp_count;

	/* The mask length, family and encoding type are pim_parse_bsr()'s,
	 * checked before any of this was committed.  What is left to do
	 * here is the B and Z bits, which cost this range and not the
	 * message.
	 */
	if (!group_range_ok(&curr_group_addr)) {
	    IF_DEBUG(DEBUG_PIM_BOOTSTRAP)
		logit(LOG_NOTICE, 0, "Skipping %s from %s, a range this router does not implement",
		      INET_FMT(curr_group_addr.mcast_addr),
		      INET_FMT(src));
	    continue;
	}

	MASKLEN_TO_MASK(curr_group_addr.masklen, curr_group_mask);
	if (curr_rp_count == 0) {
	    delete_grp_mask(&cand_rp_list, &grp_mask_list,
			    curr_group_addr.mcast_addr, curr_group_mask);
	    continue;
	}

	if (curr_rp_count == curr_frag_rp_count) {
	    /* Add all RPs */
	    for (i = 0; i < curr_frag_rp_count; i++) {
		pim_bsr_rp(&gset, i, &rprec);
		add_rp_grp_entry(&cand_rp_list, &grp_mask_list,
				 rprec.addr, rprec.priority,
				 rprec.holdtime, curr_group_addr.mcast_addr,
				 curr_group_mask,
				 curr_bsr_hash_mask,
				 curr_bsr_fragment_tag);
	    }
	    continue;
	}

	/*
	 * This is a partial list of the RPs for this group prefix.
	 * Save until all segments arrive.
	 */
	prefix_h = ntohl(curr_group_addr.mcast_addr & curr_group_mask);
	for (grp_mask = segmented_grp_mask_list; grp_mask; grp_mask = grp_mask->next) {
	    if (ntohl(grp_mask->group_addr & grp_mask->group_mask) > prefix_h)
		continue;

	    break;
	}

	if (grp_mask
	    && (grp_mask->group_addr == curr_group_addr.mcast_addr)
	    && (grp_mask->group_mask == curr_group_mask)
	    && (grp_mask->group_rp_number + curr_frag_rp_count == curr_rp_count)) {
	    /* All missing PRs have arrived. Add all RP entries */
	    for (i = 0; i < curr_frag_rp_count; i++) {
		pim_bsr_rp(&gset, i, &rprec);
		add_rp_grp_entry(&cand_rp_list,
				 &grp_mask_list,
				 rprec.addr,
				 rprec.priority,
				 rprec.holdtime,
				 curr_group_addr.mcast_addr,
				 curr_group_mask,
				 curr_bsr_hash_mask,
				 curr_bsr_fragment_tag);
	    }

	    /* Add the rest from the previously saved segments */
	    for (grp_rp = grp_mask->grp_rp_next; grp_rp; grp_rp = grp_rp->grp_rp_next) {
		add_rp_grp_entry(&cand_rp_list,
				 &grp_mask_list,
				 grp_rp->rp->rpentry->address,
				 grp_rp->priority,
				 grp_rp->holdtime,
				 curr_group_addr.mcast_addr,
				 curr_group_mask,
				 curr_bsr_hash_mask,
				 curr_bsr_fragment_tag);
	    }
	    delete_grp_mask(&segmented_cand_rp_list,
			    &segmented_grp_mask_list,
			    curr_group_addr.mcast_addr,
			    curr_group_mask);
	} else {
	    /* Add the partially received RP-list to the group of pending RPs*/
	    for (i = 0; i < curr_frag_rp_count; i++) {
		pim_bsr_rp(&gset, i, &rprec);
		add_rp_grp_entry(&segmented_cand_rp_list,
				 &segmented_grp_mask_list,
				 rprec.addr,
				 rprec.priority,
				 rprec.holdtime,
				 curr_group_addr.mcast_addr,
				 curr_group_mask,
				 curr_bsr_hash_mask,
				 curr_bsr_fragment_tag);
	    }
	}
    }

    /* Garbage collection. Check all group prefixes and if the
     * fragment_tag for a group-prefix is the same as curr_bsr_fragment_tag,
     * then remove all RPs for this group-prefix which have different
     * fragment tag.
     *
     * Except a statically configured one, which never carried this BSR's
     * tag and was never this BSR's to collect.  An "rp-address" with no
     * group covers 224.0.0.0/4, the same prefix a Candidate-RP advertised
     * under "group-prefix 224.0.0.0 masklen 4" lands on, so the two share
     * one grp_mask_t and the first Bootstrap for it used to delete
     * pimd.conf's RP outright -- leaving a router whose BSR later died
     * with no RP at all until it was sent a SIGHUP.  RFC 7761 sec. 4.7
     * requires both sources to be supported; it gives no precedence rule,
     * and this is not one: the learned RPs are kept beside the static
     * entry and rp_match() picks between them as it always did.
     */
    for (grp_mask = grp_mask_list; grp_mask; grp_mask = grp_mask_next) {
	grp_mask_next = grp_mask->next;

	if (grp_mask->fragment_tag == curr_bsr_fragment_tag) {
	    for (grp_rp = grp_mask->grp_rp_next; grp_rp; grp_rp = grp_rp_next) {
		grp_rp_next = grp_rp->grp_rp_next;

		if (!(grp_rp->origin & RP_ORIGIN_BSR))
		    continue;
		if (grp_rp->fragment_tag == curr_bsr_fragment_tag)
		    continue;

		/* The BSR's mapping goes; another source's of the same
		 * RP for the same range keeps the entry */
		grp_rp->origin &= ~RP_ORIGIN_BSR;
		if (!grp_rp->origin)
		    delete_rp_grp_entry(&cand_rp_list, &grp_mask_list, grp_rp);
	    }
	}
    }

    /* Cleanup also the list used by incompleted segments */
    for (grp_mask = segmented_grp_mask_list; grp_mask; grp_mask = grp_mask_next) {
	grp_mask_next = grp_mask->next;

	if (grp_mask->fragment_tag == curr_bsr_fragment_tag) {
	    for (grp_rp = grp_mask->grp_rp_next; grp_rp; grp_rp = grp_rp_next) {
		grp_rp_next = grp_rp->grp_rp_next;

		if (grp_rp->fragment_tag != curr_bsr_fragment_tag)
		    delete_rp_grp_entry(&segmented_cand_rp_list, &segmented_grp_mask_list, grp_rp);
	    }
	}
    }

    return TRUE;
}


void send_pim_bootstrap(void)
{
    size_t len;
    vifi_t vifi;

    if ((len = create_pim_bootstrap_message(pim_send_buf, SEND_BUF_SIZE))) {
	for (vifi = 0; vifi < numvifs; vifi++) {
	    if (uvifs[vifi].uv_flags & (VIFF_DISABLED | VIFF_DOWN | VIFF_REGISTER))
		continue;

	    send_pim(pim_send_buf, uvifs[vifi].uv_lcl_addr,
		     allpimrouters_group, PIM_BOOTSTRAP, len);
	}
    }
}


/************************************************************************
 *                        PIM_CAND_RP_ADV
 ************************************************************************/
/*
 * If I am the Bootstrap router, process the advertisement, otherwise
 * ignore it.
 */
int receive_pim_cand_rp_adv(uint32_t src, uint32_t dst __attribute__((unused)), char *msg, size_t len)
{
    pim_crp_t crp;
    uint8_t priority;
    uint16_t holdtime;
    uint32_t rp_addr;
    pim_encod_grp_addr_t egaddr;
    uint8_t i;
    uint32_t grp_mask;
    int rc;

    /* Checksum */
    if (inet_cksum((uint16_t *)msg, len))
	return FALSE;

    /* if I am not the bootstrap RP, then do not accept the message */
    if (cand_bsr_flag == FALSE || curr_bsr_address != my_bsr_address)
	return FALSE;

    /* Every bounds check of the message is pim_parse_crp()'s, in
     * src/pim_parse.c, and the prefixes are read through pim_crp_prefix().
     * The length is answered before the accept list, as it always was. */
    rc = pim_parse_crp(msg, len, &crp);
    if (rc == PIM_CRP_SHORT) {
	IF_DEBUG(DEBUG_PIM_CAND_RP)
	    logit(LOG_NOTICE, 0, "cand_RP message size(%zu) is too short from %s",
		  len, INET_FMT(src));

	return FALSE;
    }

    /* Who may fill this router's RP set at all, RFC 5059 sec. 4.1.  The
     * message is unicast and needs neither a neighbour relationship nor a
     * place on one of this router's links, so without a list here the
     * sender is anybody who can reach the BSR.  The refusal is logged
     * where the list lives, once per configuration. */
    if (!cand_rp_accepted_from(src))
	return FALSE;

    if (rc == PIM_CRP_FAMILY) {
	IF_DEBUG(DEBUG_PIM_CAND_RP)
	    logit(LOG_NOTICE, 0, "Ignoring cand-RP from %s, RP address family %u type %u is not IPv4",
		  INET_FMT(src), crp.bad_family, crp.bad_etype);

	return FALSE;
    }

    priority = crp.priority;
    holdtime = crp.holdtime;
    rp_addr  = crp.rp;

    /* Is holdtime in MUST BE interval? (RFC5059 section 3.3) */
    if (holdtime != 0 && holdtime <= my_bsr_adv_period)
	holdtime = recommended_rp_holdtime;
    if (crp.prefix_cnt == 0) {
	/* The default 224.0.0.0 and masklen of 4.  RFC 5059 sec. 4.2 has a
	 * C-RP MUST NOT send this, and pimd no longer does -- a candidacy
	 * with no group-prefix line has the default range on its list and
	 * names it -- but an older pimd on the other end still will, and
	 * meant the same thing by it.  It is a range like any other to
	 * crp-accept-group, or a count of zero would be the way around it. */
	if (!cand_rp_group_accepted(src, htonl(ALL_MCAST_GROUPS_ADDR), ALL_MCAST_GROUPS_LEN))
	    return FALSE;

	MASKLEN_TO_MASK(ALL_MCAST_GROUPS_LEN, grp_mask);
	add_rp_grp_entry(&cand_rp_list, &grp_mask_list,
			 rp_addr, priority, holdtime,
			 htonl(ALL_MCAST_GROUPS_ADDR), grp_mask,
			 my_bsr_hash_mask,
			 curr_bsr_fragment_tag);

	return TRUE;
    }

    for (i = 0; i < crp.num_prefixes; i++) {
	pim_crp_prefix(&crp, i, &egaddr);

	/* Same byte, same shift, and here one bad prefix need not cost the
	 * rest: every prefix is one Encoded-Group, so skipping one leaves the
	 * next where it was.  sec. 4.9.1 and RFC 5059 sec. 3.3 both have the advertised
	 * group prefixes carry a real mask length, so a wider one is the
	 * sender's error and not a range to install.
	 */
	if (egaddr.masklen > PIM_MAX_MSKLEN) {
	    IF_DEBUG(DEBUG_PIM_CAND_RP)
		logit(LOG_NOTICE, 0, "Skipping group prefix from %s, mask length %u is wider than an address",
		      INET_FMT(src), egaddr.masklen);
	    continue;
	}

	/* And a family we cannot read, or a range we do not implement */
	if (!group_range_ok(&egaddr)) {
	    IF_DEBUG(DEBUG_PIM_CAND_RP)
		logit(LOG_NOTICE, 0, "Skipping %s from %s, a range this router does not implement",
		      INET_FMT(egaddr.mcast_addr),
		      INET_FMT(src));
	    continue;
	}

	/* And which ranges this router will carry for somebody else, the
	 * other half of sec. 4.1: a candidacy for everything is one line
	 * in a stranger's configuration file. */
	if (!cand_rp_group_accepted(src, egaddr.mcast_addr, egaddr.masklen))
	    continue;

	MASKLEN_TO_MASK(egaddr.masklen, grp_mask);
	/* No RP for an SSM range, RFC 7761 sec. 4.8 */
	if (!IN_PIM_SSM_RANGE(egaddr.mcast_addr)) {
	    add_rp_grp_entry(&cand_rp_list, &grp_mask_list,
			     rp_addr, priority, holdtime,
			     egaddr.mcast_addr, grp_mask,
			     my_bsr_hash_mask,
			     curr_bsr_fragment_tag);
	}
    }


    /* The prefixes before the end of the message are installed, and a
     * count that claims more than the message holds is refused after them,
     * as it always was. */
    if (crp.num_prefixes < crp.prefix_cnt) {
	IF_DEBUG(DEBUG_PIM_CAND_RP)
	    logit(LOG_NOTICE, 0, "Truncated cand_RP message from %s,"
		  " prefix count runs past the end", INET_FMT(src));

	return FALSE;
    }
    return TRUE;
}


/*
 * One Candidate-RP-Advertisement, carrying every group prefix this
 * router advertises at the given priority.  RFC 5059 sec. 4.2 gives the
 * message one Priority field for all the ranges in it, so a router with
 * two priorities sends two messages; what the BSR keeps out of them is a
 * priority per RP per range (sec. 4.1), which is what makes a router the
 * preferred RP for one range and the last resort for another.
 */
static int send_cand_rp_adv(uint8_t priority, size_t count)
{
    struct pim_writer w;
    uint8_t *start, *cnt;
    size_t need, i, num = 0;

    /* Header, RP address, and one encoded group address per range */
    need = 4 + sizeof(pim_encod_uni_addr_t) + count * sizeof(pim_encod_grp_addr_t);
    if (count > 255 || need > SEND_BUF_SIZE - sizeof(struct ip) - sizeof(pim_header_t)) {
	logit(LOG_WARNING, 0, "Too many Cand-RP group prefixes at priority %u, not advertising them",
	      priority);
	return FALSE;
    }

    start = pim_body_writer(&w);
    /* The Prefix Count is filled in below, from what was written */
    pim_encode_crp_hdr(&w, priority, my_cand_rp_holdtime, my_cand_rp_address, &cnt);

    for (i = 0; i < count; i++) {
	uint32_t group, masklen;

	if (!cand_rp_prefix_at(priority, i, &group, &masklen))
	    break;

	if (!pim_encode_crp_prefix(&w, group, (uint8_t)masklen))
	    break;
	num++;
    }

    /* The Prefix Count is what went into the message rather than what was
     * meant to: a header that says more than the body carries is the bug
     * this file has had before, and it is one line to make impossible. */
    if (w.full)
	return pim_body_overrun("Candidate-RP-Advertisement");
    *cnt = (uint8_t)num;

    send_pim_unicast(pim_send_buf, 0, MAXTTL, 0, my_cand_rp_address, curr_bsr_address,
		     PIM_CAND_RP_ADV, pim_writer_used(&w, start));

    return TRUE;
}

/*
 * The same candidacy put straight into the RP set, for when this router
 * is the BSR itself and there is no message to send it in.
 */
static void add_my_cand_rp(uint8_t priority, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
	uint32_t group, masklen, mask;

	if (!cand_rp_prefix_at(priority, i, &group, &masklen))
	    break;

	MASKLEN_TO_MASK(masklen, mask);
	add_rp_grp_entry(&cand_rp_list, &grp_mask_list,
			 my_cand_rp_address, priority,
			 my_cand_rp_holdtime,
			 group, mask,
			 my_bsr_hash_mask,
			 curr_bsr_fragment_tag);
    }
}

int send_pim_cand_rp_adv(void)
{
    int mine = (curr_bsr_address == my_bsr_address);
    int priority;

    if (!inet_valid_host(curr_bsr_address))
	return FALSE;  /* No BSR yet */

    /* One message per priority somebody wrote, in priority order, which
     * is at most 256 walks of a list of at most 255 once an interval.
     * A candidacy with no group-prefix line of its own has the default
     * range on that list by now (src/config.c), so there is no message
     * without a range in it -- sec. 4.2 forbids a Prefix Count of 0. */
    for (priority = 0; priority <= PIM_MAX_CAND_RP_PRIORITY; priority++) {
	size_t count = cand_rp_prefix_count((uint8_t)priority);

	if (!count)
	    continue;

	if (mine)
	    add_my_cand_rp((uint8_t)priority, count);
	else
	    send_cand_rp_adv((uint8_t)priority, count);
    }

    return TRUE;
}


/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
