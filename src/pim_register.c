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
 * PIM Register and Register-Stop, RFC 7761 sec. 4.4, and the Anycast-RP
 * copies of RFC 4610: the DR encapsulating, the RP decapsulating and
 * answering, and the copies between the members of an Anycast-RP set.
 */

#include <arpa/inet.h>
#include "defs.h"

static int send_pim_register_stop  (pim_addr_t reg_src, pim_addr_t reg_dst, pim_addr_t inner_grp, pim_addr_t inner_source);
static int build_null_register     (pim_addr_t source, pim_addr_t group);

/************************************************************************
 *                        PIM_REGISTER
 ************************************************************************/
/*
 * The RP address a Register sent to @reg_dst stands for.  That is @reg_dst
 * itself, except for a copy from another member of an Anycast-RP set: RFC
 * 4610 sec. 3 has the member that took a Register from a DR send a copy to
 * each other member's unique address, where it stands for the anycast
 * address of the set.  @copy says which it was.  Whether this router is the
 * RP for the address returned is still the caller's to check, the same way
 * it was before there were copies.
 */
static pim_addr_t register_rp_address(pim_addr_t reg_src, pim_addr_t reg_dst, pim_addr_t group, int *copy)
{
    static time_t last_misaddressed;
    pim_addr_t rp;
    time_t now;

    *copy = FALSE;

    if (!rp_match(group, &rp) || addr_eq(rp, reg_dst) || !anycast_rp_configured(rp))
	return reg_dst;

    if (anycast_rp_member(rp, reg_src) && anycast_rp_member(rp, reg_dst) && i_am_rp(rp)) {
	*copy = TRUE;
	return rp;
    }

    /* RFC 4610 sec. 3: "If the Register is not addressed to the Anycast-RP
     * address, an error has occurred and it should be rate-limited logged."
     * It is answered below as any Register for somebody else's group is. */
    now = time(NULL);
    if (now - last_misaddressed >= PIM_REGISTER_SUPPRESSION_TIMEOUT) {
	last_misaddressed = now;
	logit(LOG_NOTICE, 0, "PIM Register from %s for group %s sent to %s, not to Anycast-RP %s",
	      INET_FMT(reg_src), INET_FMT(group),
	      INET_FMT(reg_dst), INET_FMT(rp));
    }

    return reg_dst;
}

/*
 * The (S,G) entries made for the sources PIM Registers name, which
 * register-sg-limit caps.  FREE_MRTENTRY() (src/mrt.h) gives one back
 * whichever path frees the entry.
 */
uint32_t register_sg_entries = 0;

/*
 * The (S,G) entry for (@source,@group) as named in a Register this router
 * is the RP for, or NULL where there is none to be had.
 *
 * The source and the group are the sender's to choose, the sender need not
 * be a neighbor, and, being unicast, a Register can claim any source
 * address: that of a DR, or of another member of an Anycast-RP set, whose
 * copies make state and joins as well.  Unbounded, whoever can reach an RP
 * decides how much it holds.  So the entries are counted, and past
 * register_sg_limit no new one is made; an entry that already exists, for
 * whatever reason it was made, is always returned.  A refused source loses
 * the state, and so the Keepalive Timer and the join a copy would have made;
 * the Register-Stop it is owed is still sent.
 */
static mrtentry_t *register_sg_entry(pim_addr_t source, pim_addr_t group)
{
    static int warned = FALSE;
    mrtentry_t *mrt;

    mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
    if (mrt)
	return mrt;

    if (register_sg_entries >= register_sg_limit) {
	if (!warned) {
	    logit(LOG_WARNING, 0, "register-sg-limit %u reached, no more (S,G) state for Registers",
		  register_sg_limit);
	    warned = TRUE;
	}
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_NOTICE, 0, "Not holding (%s,%s) for a Register, register-sg-limit %u reached",
		  INET_FMT(source), INET_FMT(group), register_sg_limit);
	return NULL;
    }
    warned = FALSE;

    mrt = find_route(source, group, MRTF_SG, CREATE);
    if (!mrt)
	return NULL;

    if (mrt->flags & MRTF_NEW) {
	mrt->flags &= ~MRTF_NEW;
	mrt->limit_count = &register_sg_entries;
	register_sg_entries++;
	change_interfaces(mrt,
			  mrt->incoming,
			  mrt->joined_oifs,
			  mrt->pruned_oifs,
			  mrt->leaves,
			  mrt->asserted_oifs, 0);
    }

    return mrt;
}

/*
 * The (S,G) an RP holds for a source it has been sent a Register for, with
 * its Keepalive Timer started when the switch policy would switch, as RFC
 * 7761 sec. 4.4.2 has it.  The caller sends the Register-Stop, if any.
 */
static mrtentry_t *register_sg_state(pim_addr_t inner_src, pim_addr_t inner_grp)
{
    mrtentry_t *mrtentry;

    mrtentry = register_sg_entry(inner_src, inner_grp);
    if (!mrtentry)
	return NULL;

    SET_TIMER(mrtentry->entry_timer, PIM_DATA_TIMEOUT);

    if (spt_switch_on_first_packet())
	mrtentry->flags |= MRTF_KAT;

    return mrtentry;
}

/* The checksum of a Null-Register's dummy header, @len bytes of the IP header
 * at @hdr or, in IPv6, of the PIM header behind it: 0 of one that is right */
static uint16_t null_register_cksum(const uint8_t *hdr, size_t len, pim_addr_t source, pim_addr_t group)
{
#if PIM_IPV == 4
    (void)source;
    (void)group;

    return (uint16_t)inet_cksum((uint16_t *)(uintptr_t)hdr, len);
#else
    return pim_cksum(source, group, hdr + IP_HDR_MINLEN, len);
#endif
}

/* The address a source on @vifi is registered from, which the RP has to be
 * able to answer: ADDR_ANY where this router has none that is routed */
static pim_addr_t register_source(vifi_t vifi)
{
    pim_addr_t addr = vif_global_addr(&uvifs[vifi]);

    return addr_is_any(addr) ? max_local_address() : addr;
}

/*
 * RFC 4610 sec. 3: a Register an Anycast-RP member takes from outside its
 * set is copied to every other member, from this router's own unique
 * address, so that each of them learns the source.  The caller has checked
 * that @anycast is the RP address the Register was sent to, that this
 * router is that RP, and that the sender is not a member.
 *
 * What is copied is what arrived.  A data Register is sent on whole when
 * the whole inner packet is in @msg, which on Linux it is.  On FreeBSD it
 * never is: pim_input() (sys/netinet/ip_mroute.c) passes the daemon only
 * the headers, up to the inner IP header, and the copy is then a
 * Null-Register for the same (S,G) -- the state without the data.  A
 * Null-Register is copied as one, which sec. 4 requires, so that the source
 * stays active on every member for as long as the DR probes for it.
 *
 * Sec. 4 has the copy carry the TTL of the Register, against members that
 * disagree about who is in the set.  Copied unchanged the TTL is never
 * decremented between two such members on one link, where nobody routes,
 * so the copy takes one less, and none is sent once it would reach zero.
 *
 * pim_send_buf is rebuilt for every member rather than filled once:
 * send_frame() (src/pim.c) rewrites the IP header in it when it fragments.
 */
static void copy_register_to_set(pim_addr_t anycast, pim_addr_t reg_src, uint8_t ttl, const pim_reg_t *reg)
{
    static time_t window, last_warned;
    static size_t sent, sent_data;
    pim_addr_t local, member;
    pim_addr_t inner_src = reg->inner_src, inner_grp = reg->inner_grp;
    size_t iplen = 0, i, others = 0;
    int pktlen, whole;
    uint8_t tos = 0;
    time_t now;

    local = anycast_rp_local(anycast);
    if (addr_is_any(local))
	return;

    if (ttl <= 1) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "Not copying PIM Register from %s to Anycast-RP %s set, TTL %u",
		  INET_FMT(reg_src), INET_FMT(anycast), ttl);
	return;
    }

    /* The inner length is the sender's, so it is held to what is in the
     * buffer, which pim_parse_register() says as `whole', and to what the
     * send buffer has room for. */
    if (!reg->is_null)
	iplen = reg->inner_len;
    whole = reg->whole &&
	iplen <= SEND_BUF_SIZE - PIM_IP_HDRLEN - sizeof(pim_header_t) - sizeof(pim_register_t);

    /* Every Register accepted here goes out once per other member, and the
     * sender need not be a DR that Register-Stops and rate-limits itself:
     * RFC 4610 sec. 4 leaves the rate to the DR.  So the copies are budgeted
     * per second over every set, and the budget is spent per Register, so
     * that the members of a set all get a copy or none do.  Past the data
     * budget the copy is a Null-Register, which carries the state that the
     * members need and not the bytes; past the whole budget there is none. */
    for (i = 0; !addr_is_any(member = anycast_rp_member_at(anycast, i)); i++) {
	if (!addr_eq(member, local))
	    others++;
    }
    if (!others)
	return;

    now = time(NULL);
    if (now != window) {
	window = now;
	sent = sent_data = 0;
    }
    if (sent + others > ANYCAST_RP_COPY_RATE) {
	if (now - last_warned >= PIM_REGISTER_SUPPRESSION_TIMEOUT) {
	    last_warned = now;
	    logit(LOG_WARNING, 0, "Anycast-RP copies over %d per second, not copying PIM Register from %s",
		  ANYCAST_RP_COPY_RATE, INET_FMT(reg_src));
	}
	return;
    }
    sent += others;
    if (whole) {
	if (sent_data + others > ANYCAST_RP_DATA_COPY_RATE)
	    whole = FALSE;
	else
	    sent_data += others;
    }
    if (whole)
	tos = reg->inner_tos;

    for (i = 0; !addr_is_any(member = anycast_rp_member_at(anycast, i)); i++) {
	if (addr_eq(member, local))
	    continue;

	if (whole) {
	    struct pim_writer w;
	    uint8_t *start = pim_body_writer(&w);

	    pim_put_bytes(&w, reg->body, sizeof(pim_register_t) + iplen);
	    pktlen = w.full ? 0 : (int)pim_writer_used(&w, start);
	} else {
	    pktlen = build_null_register(inner_src, inner_grp);
	}
	if (!pktlen)
	    return;

	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "Copy PIM Register from %s for (%s, %s) to Anycast-RP member %s, "
		  "TTL %u, %s", INET_FMT(reg_src), INET_FMT(inner_src),
		  INET_FMT(inner_grp), INET_FMT(member), ttl - 1,
		  whole ? "data" : "null");

	send_pim_unicast(pim_send_buf, tos, ttl - 1, NULL, local, member, PIM_REGISTER, pktlen);
	anycast_rp_copied(anycast, member);
    }
}

int receive_pim_register(pim_addr_t reg_src, pim_addr_t reg_dst, uint8_t ttl, char *msg, size_t len)
{
    pim_addr_t inner_src, inner_grp, rpaddr;
    pim_reg_t reg;
    int is_null;
    int is_copy;
    int rc;
    mrtentry_t *mrtentry;
    pim_addr_t rp;
    int has_rp;
    uint8_t oifs[MAXVIFS];

    /*
     * If instance specific multicast routing table is in use, check
     * that we are the target of the register packet. Otherwise we
     * might end up responding to register packet belonging to another
     * pimd instance.
     *
     * This is RFC 7761 sec. 4.4.2's "if (outer.dst is not one of my
     * addresses) drop the packet silently".  It used to be gated on
     * cand_rp_flag as well, which dropped every Register on a pimd
     * whose RP came from a static rp-address rather than an election.
     */
    if (mrt_table_id != 0) {
        if (!i_am_rp(reg_dst)) {
            IF_DEBUG(DEBUG_PIM_REGISTER)
                logit(LOG_DEBUG, 0, "PIM register: packet from %s to %s is not destined for us",
		      INET_FMT(reg_src), INET_FMT(reg_dst));

            return FALSE;
        }
    }

    /* RFC 7761 sec. 6.2: the range of senders an RP accepts
     * Register-encapsulated packets from is configurable, and accepts
     * everything until it is configured.  Nothing is sent back to a sender
     * outside it: a Register-Stop would tell a forger it found the RP, and
     * sec. 6.1.2's attacker is anywhere in the network rather than on a
     * link we can see.
     *
     * This is the control plane only, and cannot be otherwise.  The kernel
     * decapsulates a Register and loops the inner packet back on the
     * register vif before the daemon is given its copy of the header --
     * FreeBSD's pim_input() does it in ip_mroute.c and Linux's ipmr is
     * built the same way -- so what this refuses is the state, the
     * Keepalive Timer refresh and the Register-Stop, not the bytes.  An RP
     * that has to keep forged traffic off the shared tree needs a packet
     * filter on IP protocol 103 as well; pimd.conf.5 says so.
     */
    if (!register_accepted_from(reg_src)) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "PIM register from %s: sender not in the register-accept-from list",
		  INET_FMT(reg_src));

	return FALSE;
    }

    IF_DEBUG(DEBUG_PIM_REGISTER)
        logit(LOG_DEBUG, 0, "Received PIM register: len = %zu ttl = %u from %s",
              len, ttl, INET_FMT(reg_src));

    /*
     * Message length validation.
     * This is suppose to be done in the kernel, but some older kernel
     * versions do not pefrorm the check for the NULL register messages.
     * Every bound of the message is pim_parse_register()'s, in
     * src/pim_parse.c; the two checksums are answered here, each where it
     * always was.
     */
    rc = pim_parse_register(msg, len, &reg);
    if (rc == PIM_REG_SHORT) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "PIM register: short packet (len = %zu) from %s",
		  len, INET_FMT(reg_src));

	return FALSE;
    }

    /*
     * XXX: For PIM_REGISTER the checksum does not include
     * the inner IP packet. However, some older routers might
     * create the checksum over the whole packet. Hence,
     * verify the checksum over the first 8 bytes, and if fails,
     * then over the whole Register
     */
    if (pim_cksum(reg_src, reg_dst, msg, sizeof(pim_header_t) + sizeof(pim_register_t))
	&& pim_cksum(reg_src, reg_dst, msg, len)) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "PIM REGISTER from DR %s: invalid PIM header checksum",
		  INET_FMT(reg_src));

	return FALSE;
    }

    /* check the IP version (especially for the NULL register...see above) */
    if (rc == PIM_REG_VERSION) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "PIM register: incorrect IP version (%d) of the inner packet from %s",
		  reg.inner_version, INET_FMT(reg_src));

	return FALSE;
    }

    /* RFC 7761 sec. 4.9.3, the one rule the receiver of a Null-Register is
     * given: "if the Header Checksum field is non-zero, the recipient
     * SHOULD check the checksum and discard Null-Registers that have a bad
     * checksum ... If the Header Checksum field is zero, the recipient MUST
     * NOT check the checksum."  pimd already follows the surprising half of
     * the same paragraph -- the individual fields are not inspected, and
     * the IP version test above is waived for a Null-Register -- but read
     * neither checksum, so the source and group taken out of that header,
     * and the Register-Stop and Keepalive Timer refresh they drive, rested
     * on nothing at all.  ip_hl says how much to checksum and is the
     * sender's, so pim_parse_register() has held it to what arrived.
     */
    if (rc == PIM_REG_NULL_HLEN) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "PIM Null-Register from %s: dummy header claims %zu bytes, %zu arrived",
		  INET_FMT(reg_src), reg.bad_hlen, reg.avail);

	return FALSE;
    }

    if (reg.null_hlen && null_register_cksum(reg.inner, reg.null_hlen, reg.inner_src, reg.inner_grp)) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "PIM Null-Register from %s: bad checksum in the dummy IP header",
		  INET_FMT(reg_src));

	return FALSE;
    }

    is_null   = reg.is_null;
    inner_src = reg.inner_src;
    inner_grp = reg.inner_grp;

    /*
     * inner_src and inner_grp must be valid IP unicast and multicast address
     * respectively. XXX: not in the spec.
     * PIM-SSM support: inner_grp must not be in PIM-SSM range
     */
    if ((!inet_valid_host(inner_src)) || (!addr_is_mcast(inner_grp)) || IN_PIM_SSM_RANGE(inner_grp)) {
	if (!inet_valid_host(inner_src))
	    logit(LOG_WARNING, 0, "Inner source address of register message by %s is invalid: %s",
		  INET_FMT(reg_src), INET_FMT(inner_src));

	if (!addr_is_mcast(inner_grp))
	    logit(LOG_WARNING, 0, "Inner group address of register message by %s is invalid: %s",
		  INET_FMT(reg_src), INET_FMT(inner_grp));

	send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	return FALSE;
    }

    rpaddr = register_rp_address(reg_src, reg_dst, inner_grp, &is_copy);

    /* Before anything below can return: the other members of an
     * Anycast-RP set are owed a copy however this router answers. */
    has_rp = rp_match(inner_grp, &rp);
    if (!is_copy && has_rp && addr_eq(rp, reg_dst) && i_am_rp(reg_dst) &&
	anycast_rp_configured(reg_dst) && !anycast_rp_member(reg_dst, reg_src))
	copy_register_to_set(reg_dst, reg_src, ttl, &reg);

    mrtentry = find_route(inner_src, inner_grp, MRTF_WC, DONT_CREATE);
    if (!mrtentry) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "Not interested in group %s yet", INET_FMT(inner_grp));

	/*
	 * Creating the (S,G) here, ahead of the next Register, is what
	 * saves the DR a retry.  RFC 7761 sec. 4.4.2 allows it only where
	 * "I_am_RP(G) AND outer.dst == RP(G)" holds though: everywhere else
	 * a Register is answered with a Register-Stop and nothing more.
	 * Without the test any host able to unicast to us makes us hold an
	 * entry, and its source and group entries, for every (S,G) it cares
	 * to name, each for PIM_DATA_TIMEOUT seconds.
	 */
	if (!i_am_rp(reg_dst) || !has_rp || !addr_eq(rp, rpaddr)) {
	    IF_DEBUG(DEBUG_PIM_REGISTER)
		logit(LOG_DEBUG, 0, "Not RP in address %s, no state for group %s source %s",
		      INET_FMT(reg_dst), INET_FMT(inner_grp),
		      INET_FMT(inner_src));

	    /* TODO: XXX: shouldn't it be inner_src=INADDR_ANY? Not in the spec. */
	    send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	    return TRUE;
	}

	/*
	 * The RP, with nobody downstream yet.  Sec. 4.4.2 sends the
	 * Register-Stop for an empty inherited_olist(S,G) only where
	 * SwitchToSptDesired(S,G) holds, and starts KeepaliveTimer(S,G)
	 * with it, so that JoinDesired(S,G) becomes true the moment a
	 * receiver joins and the RP pulls the source down the shortest path
	 * tree itself.  pimd sent the Register-Stop whatever the policy and
	 * kept no Keepalive Timer, so a receiver that joined a second after
	 * the source's first packet got nothing until the DR's
	 * Register_Suppression_Time, a random 30 to 90 seconds, ran out and
	 * it registered again.  Where the policy would not switch, there is no
	 * Register-Stop, and the next Register is decapsulated to whoever has
	 * joined by then.
	 */
	/* Refused by register-sg-limit or not, the sender is answered: a
	 * Register-Stop is what quiets it. */
	register_sg_state(inner_src, inner_grp);

	if (spt_switch_on_first_packet())
	    send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	return TRUE;
    }

    mrtentry = find_route(inner_src, inner_grp, MRTF_SG | MRTF_WC, DONT_CREATE);

    /* Check if I am the RP for that group */
    if ((local_address(reg_dst) == NO_VIF) || !check_mrtentry_rp(mrtentry, rpaddr)) {
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "Not RP in address %s", INET_FMT(reg_dst));

	send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	return TRUE;
    }

    /* I am the RP */

    if (mrtentry->flags & MRTF_SG) {
	/* (S,G) found */
	/* TODO: check the timer again */
	SET_TIMER(mrtentry->entry_timer, PIM_DATA_TIMEOUT); /* restart timer */
	if (!(mrtentry->flags & MRTF_SPT)) { /* The SPT bit is not set */
	    /* A copy from another Anycast-RP member is no data path to wait
	     * on, whatever it carries.  The member that copied it answers the
	     * DR by its own state, and with nobody joined there it sends the
	     * Register-Stop as it sends the copy -- RFC 4610 sec. 4 names the
	     * loss that follows -- after which nothing more arrives here but
	     * the DR's probes.  A Null-Register copy never carries data in the
	     * first place, and on FreeBSD every copy is one, the kernel handing
	     * the copying member only the headers.  With receivers here, the
	     * source tree is the only way the data will keep arriving,
	     * whatever the switch policy says.
	     */
	    if (is_copy) {
		calc_oifs(mrtentry, oifs);
		if (!PIMD_VIFM_ISEMPTY(oifs))
		    switch_shortest_path(inner_src, inner_grp);
	    }

	    if (!is_null) {
		calc_oifs(mrtentry, oifs);
		/* RFC 7761 sec. 4.4.2 asks for an empty inherited_olist(S,G)
		 * and nothing else.  Requiring the entry's incoming interface
		 * to be the register vif as well, i.e. that it sits on the
		 * shared tree, left an (S,G) whose iif points at the source
		 * matching neither this arm nor the SPT one below: the RP
		 * then neither forwarded nor suppressed, and the DR went on
		 * encapsulating the whole stream into a router dropping it.
		 */
		if (PIMD_VIFM_ISEMPTY(oifs)) {
		    IF_DEBUG(DEBUG_PIM_REGISTER)
			logit(LOG_DEBUG, 0, "No output intefaces found for group %s source %s",
			      INET_FMT(inner_grp), INET_FMT(inner_src));

		    /* Sec. 4.4.2 starts KeepaliveTimer(S,G) with this
		     * Register-Stop, where SwitchToSptDesired(S,G) holds, so
		     * that a receiver who turns up later makes
		     * JoinDesired(S,G) true and this router joins toward the
		     * source, rather than the receiver waiting out the DR's
		     * Register_Suppression_Time.  An entry a Prune(S,G,rpt)
		     * made is on the shared tree, with no upstream toward the
		     * source to join, so the timer alone did nothing there:
		     * switch_shortest_path() is CheckSwitchToSpt(S,G), which
		     * moves it onto the source tree and starts the timer, the
		     * Join waiting on JoinDesired(S,G).  See the no-(*,G)
		     * case above for the entry that does not exist yet.
		     */
		    if (spt_switch_on_first_packet())
			switch_shortest_path(inner_src, inner_grp);
		    send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

		    return TRUE;
		}

		return TRUE;
	    }

	    /* TODO: XXX: if NULL_REGISTER and has (S,G) with SPT=0, then..?*/
	    return TRUE;
	}
	else {
	    /* The SPT bit is set */
	    IF_DEBUG(DEBUG_PIM_REGISTER)
		logit(LOG_DEBUG, 0, "SPT bit is set for group %s source %s",
		      INET_FMT(inner_grp), INET_FMT(inner_src));

	    send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	    return TRUE;
	}
    }
    if (mrtentry->flags & MRTF_WC) {
	/* First PIM Register for this routing entry, log it */
	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "Received PIM REGISTER: src %s, group %s",
		  INET_FMT(reg_src), INET_FMT(inner_grp));

	/* (*,G) entry */
	calc_oifs(mrtentry, oifs);
	if (PIMD_VIFM_ISEMPTY(oifs)) {
	    IF_DEBUG(DEBUG_PIM_REGISTER)
		logit(LOG_DEBUG, 0, "No output intefaces found for group %s source %s (*,G)",
		      INET_FMT(inner_grp), INET_FMT(inner_src));

	    /* An empty inherited_olist(S,G), as in the no-(*,G) case above
	     * and for the same reason: sec. 4.4.2 sends the Register-Stop
	     * where SwitchToSptDesired(S,G) holds and starts
	     * KeepaliveTimer(S,G) with it, so that a receiver joining later
	     * makes JoinDesired(S,G) true and the RP joins toward the source
	     * itself.  This branch sent the Register-Stop alone, and that
	     * receiver waited out the DR's Register_Suppression_Time.  It is
	     * also RFC 4610 sec. 3's rule, every member of an Anycast-RP set
	     * creating (S,G) state for a Register, which was all this branch
	     * kept state for before.  Refused by register-sg-limit or not, the
	     * sender is answered.
	     */
	    register_sg_state(inner_src, inner_grp);

	    /* Name the source rather than sending the RFC 2362 "stop
	     * encapsulating every source of this group": RFC 7761 sec. 4.4.1
	     * says an RP should not send a Register-Stop(*,G), and sec. 4.4.2
	     * has only Register-Stop(S,G) to send here.
	     */
	    if (spt_switch_on_first_packet())
		send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

	    return FALSE;
	} else { /* XXX: TODO: check with the spec again */
	    if (!is_null) {
		pim_addr_t mfc_source = inner_src;

		/* Install cache entry in the kernel */
		/* TODO: XXX: probably redundant here, because the
		 * decapsulated mcast packet in the kernel will
		 * result in CACHE_MISS
		 */
		add_kernel_cache(mrtentry, mfc_source, inner_grp, 0);
		k_chg_mfc(igmp_socket, mfc_source, inner_grp,
			  mrtentry->incoming, mrtentry->oifs,
			  mrtentry->group->rpaddr);
	    }

	    /* Receivers here: where the switch policy switches on the first
	     * packet, sec. 4.4.2 starts KeepaliveTimer(S,G) with the Register
	     * itself, so JoinDesired(S,G) is true and this router joins toward
	     * the source.  It is not left to check_spt_threshold(), which needs
	     * the packets of the register vif to be counted by the kernel: a
	     * firewall that has no record of that interface drops every one of
	     * them, as pf does on FreeBSD, where the interface is never
	     * attached, and the receivers of a source whose Registers come here
	     * then get nothing for as long as it sends.
	     *
	     * A copy from another member joins whatever the policy: see the
	     * (S,G) case above for why, data or not.
	     *
	     * The kernel entry above still forwards the packet this Register
	     * carried, and any that follow before the Join takes effect. */
	    if ((is_copy || spt_switch_on_first_packet()) &&
		register_sg_entry(inner_src, inner_grp))
		switch_shortest_path(inner_src, inner_grp);

	    return TRUE;
	}

	return TRUE;
    }

    /* Shoudn't happen: invalid routing entry? */
    /* XXX: TODO: shoudn't be inner_src=INADDR_ANY? Not in the spec. */
    IF_DEBUG(DEBUG_PIM_REGISTER)
	logit(LOG_DEBUG, 0, "Shoudn't happen: invalid routing entry? (%s, %s, %s, %s)",
	      INET_FMT(reg_dst), INET_FMT(reg_src),
	      INET_FMT(inner_grp), INET_FMT(inner_src));

    send_pim_register_stop(reg_dst, reg_src, inner_grp, inner_src);

    return TRUE;
}


/*
 * Register (@source,@group) to every other member of the Anycast-RP set for
 * @anycast, this router being the RP of the group and the DR of the source:
 * RFC 4610 sec. 5.1's "the router itself".  The Registers go from this
 * router's own member address, which is what tells the members receiving
 * them that they came from inside the set, so that they neither copy them
 * on nor refuse them for being sent to their unique address.  @packet is what
 * to encapsulate, @pktlen long and of type of service @tos, or NULL for a
 * Null-Register.
 *
 * One Register-Suppression timer covers the whole set, the caller's: the
 * first member to send a Register-Stop suppresses the Registers to all of
 * them, and the probes that follow go to all of them.
 */
static void register_to_set(pim_addr_t anycast, pim_addr_t source, pim_addr_t group,
			    const uint8_t *packet, uint8_t tos, int pktlen)
{
    pim_addr_t local, member;
    size_t i;
    int len;

    local = anycast_rp_local(anycast);
    if (addr_is_any(local))
	return;

    for (i = 0; !addr_is_any(member = anycast_rp_member_at(anycast, i)); i++) {
	if (addr_eq(member, local))
	    continue;

	/* Rebuilt per member, send_frame() rewrites the buffer when it
	 * fragments, see copy_register_to_set() */
	if (packet) {
	    struct pim_writer w;
	    uint8_t *start = pim_body_writer(&w);

	    pim_put_u32(&w, 0);		/* No flags set */
	    pim_put_bytes(&w, packet, (size_t)pktlen);
	    if (w.full) {
		pim_body_overrun("Register");
		return;
	    }
	    len = (int)pim_writer_used(&w, start);
	} else {
	    len = build_null_register(source, group);
	    if (!len)
		return;
	}

	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_DEBUG, 0, "Send PIM Register for (%s, %s) to Anycast-RP member %s, %s",
		  INET_FMT(source), INET_FMT(group),
		  INET_FMT(member), packet ? "data" : "null");

	send_pim_unicast(pim_send_buf, tos, MAXTTL, NULL, local, member,
			 PIM_REGISTER, len);
    }
}

#if PIM_IPV == 6
/* The MTU of the path a Register for a group of @rp takes, of the narrowest of
 * them where it goes to each member of an Anycast-RP set, or 0: not known */
static size_t register_path_mtu(pim_addr_t rp, int anycast)
{
    pim_addr_t local, member;
    size_t mtu, min = 0;

    if (!anycast)
	return path_mtu(rp);

    local = anycast_rp_local(rp);
    for (size_t i = 0; !addr_is_any(member = anycast_rp_member_at(rp, i)); i++) {
	if (addr_eq(member, local))
	    continue;

	mtu = path_mtu(member);
	if (mtu && (!min || mtu < min))
	    min = mtu;
    }

    return min;
}

/*
 * RFC 7761 sec. 4.4.1: a packet that does not fit in the Register Tunnel is
 * not registered, and its source, on the link of @v, is told what does.  The
 * tunnel is taken to be as wide as the smallest IPv6 link even where it is
 * not, no source having to send less: the kernel fragments those Registers.
 */
static int register_too_big(const struct uvif *v, pim_addr_t rp, int anycast,
			    pim_addr_t source, const uint8_t *packet, size_t len)
{
    const size_t overhead = IP_HDR_MINLEN + sizeof(pim_header_t) + sizeof(pim_register_t);
    size_t mtu;

    if (len <= IPV6_LINK_MTU_MIN)
	return FALSE;

    mtu = register_path_mtu(rp, anycast);
    if (!mtu)
	return FALSE;

    mtu = mtu > IPV6_LINK_MTU_MIN + overhead ? mtu - overhead : IPV6_LINK_MTU_MIN;
    if (len <= mtu)
	return FALSE;

    send_packet_too_big(v, source, packet, len, mtu);

    return TRUE;
}
#endif /* PIM_IPV */


int send_pim_register(char *packet, size_t len)
{
    const uint8_t *ip = (const uint8_t *)packet;
    pim_reg_t   inner;
    pim_addr_t     source, group;
    vifi_t	vifi;
    mrtentry_t *mrtentry;
    mrtentry_t *mrtentry2;
    pim_addr_t     rp;
    pim_addr_t     reg_src, reg_dst;
    int		pktlen;
    struct pim_writer w;
    uint8_t    *start;
    int		anycast = FALSE;

    /* `len` is what the kernel actually handed up behind its own header.
     * Both the addresses read here and the copy further down are inside the
     * encapsulated packet, so neither may be reached on the word of its own
     * length field: a header that claims more than arrived would have us send the
     * bytes that follow it in the receive buffer to the RP.
     */
    if (len < IP_HDR_MINLEN) {
	logit(LOG_WARNING, 0, "Kernel upcall too short (%zu bytes) for the packet to register", len);
	return FALSE;
    }

    pim_parse_inner(ip, &inner);
    source = inner.inner_src;
    group  = inner.inner_grp;

    pktlen = (int)inner.inner_len;
    if (pktlen < IP_HDR_MINLEN || (size_t)pktlen > len) {
	logit(LOG_WARNING, 0, "Kernel upcall for %s claims %d bytes, %zu arrived",
	      INET_FMT(group), pktlen, len);
	return FALSE;
    }

    if (IN_PIM_SSM_RANGE(group))
	return FALSE; /* Group is in PIM-SSM range, don't send register. */

    if ((vifi = find_vif_direct_local(source, TRUE)) == NO_VIF)
	return FALSE;

    if (!(uvifs[vifi].uv_flags & VIFF_DR))
	return FALSE;		/* I am not the DR for that subnet */

    if (!rp_match(group, &rp))
	return FALSE;		/* No RP for this group */

    if (local_address(rp) != NO_VIF) {
	/* I am the RP for this group, and there is nobody to register to
	 * unless it is an Anycast-RP set with other members in it */
	if (!anycast_rp_peers(rp))
	    return FALSE;
	anycast = TRUE;
    }

    mrtentry = find_route(source, group, MRTF_SG, CREATE);
    if (!mrtentry)
	return FALSE;		/* Cannot create (S,G) state */

    if (!mrtentry->group->active_rp_grp)
	return FALSE;		/* Its RP is one embedded-rp-limit refused */

    if (mrtentry->flags & MRTF_NEW) {
	/* A new entry, log it */
	reg_src = register_source(vifi);
	reg_dst = mrtentry->group->rpaddr;

	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, 0, "Send PIM REGISTER: src %s dst %s, group %s",
		  INET_FMT(reg_src), INET_FMT(reg_dst),
		  INET_FMT(group));

	mrtentry->flags &= ~MRTF_NEW;
	RESET_TIMER(mrtentry->rs_timer); /* Reset the Register-Suppression timer */
	mrtentry2 = mrtentry->group->grp_route;
	if (mrtentry2) {
	    jp_timer_fire(mrtentry2); /* Timeout the Join/Prune timer */
	    /* TODO: explicitly call this function?
	       send_pim_join_prune(mrtentry2->upstream->vifi,
	       mrtentry2->upstream,
	       PIM_JOIN_PRUNE_HOLDTIME);
	    */
	}
    }
    /* Restart the (S,G) Entry-timer */
    SET_TIMER(mrtentry->entry_timer, PIM_DATA_TIMEOUT);

    IF_TIMER_NOT_SET(mrtentry->rs_timer) {
	/* The Register-Suppression Timer is not running.
	 * Encapsulate the data and send to the RP.
	 */
#if PIM_IPV == 6
	if (register_too_big(&uvifs[vifi], anycast ? rp : mrtentry->group->rpaddr, anycast,
			     source, ip, (size_t)pktlen))
	    return TRUE;
#endif

	if (anycast) {
	    register_to_set(rp, source, group, ip, inner.inner_tos, pktlen);
	    return TRUE;
	}

	start = pim_body_writer(&w);
	pim_put_u32(&w, 0);		/* No flags set */

	/* Copy the data packet at the back of the register packet, at the
	 * length checked against what arrived at the top of this function.
	 */
	pim_put_bytes(&w, ip, (size_t)pktlen);
	if (w.full)
	    return pim_body_overrun("Register");

	pktlen = (int)pim_writer_used(&w, start); /* the headers are added by send_pim_unicast() */
	reg_src = register_source(vifi);
	if (addr_is_any(reg_src))
	    return FALSE;
	reg_dst = mrtentry->group->rpaddr;

	/* The ToS byte of the packet the source sent is the ECN bits and the
	 * DSCP RFC 7761 sec. 4.4.1 asks us to copy into the
	 * encapsulating header rather than set on our own.
	 */
	send_pim_unicast(pim_send_buf, inner.inner_tos, MAXTTL, NULL, reg_src, reg_dst, PIM_REGISTER, pktlen);

	return TRUE;
    }

    return TRUE;
}


/*
 * A Null-Register for (@source,@group), RFC 7761 sec. 4.9.3, in pim_send_buf
 * behind the room send_pim_unicast() fills with the IP and PIM headers: the
 * flags word with the N bit, and a dummy IP header carrying the source and
 * the group, written field by field at the wire's offsets rather than through
 * struct ip's bitfields, and checksummed once written.  Returns the length to
 * hand send_pim_unicast(), or 0 if it did not fit, which it always does.
 */
static int build_null_register(pim_addr_t source, pim_addr_t group)
{
    struct pim_writer w;
    uint8_t *start, *hdr;
    uint16_t sum;

    start = pim_body_writer(&w);
    /* TODO: XXX: check whether need to setup the ttl */
    if (!pim_encode_null_register(&w, source, group, MINTTL, &hdr)) {
	pim_body_overrun("Null-Register");
	return 0;
    }

    /* The sum is of network order words, and is in the order the header
     * carries it in */
#if PIM_IPV == 4
    sum = null_register_cksum(hdr, IP_HDR_MINLEN, source, group);
    memcpy(hdr + IP_OFF_SUM, &sum, sizeof(sum));
#else
    sum = null_register_cksum(hdr, IP_NULL_PIMLEN, source, group);
    memcpy(hdr + IP_HDR_MINLEN + 2, &sum, sizeof(sum));
#endif

    /* include the dummy ip header */
    return (int)pim_writer_used(&w, start);
}


int send_pim_null_register(mrtentry_t *mrtentry)
{
    int pktlen;
    vifi_t vifi;
    pim_addr_t reg_src, reg_dst;

    /* A group no RP covers has nobody to probe */
    if (!mrtentry->group->active_rp_grp)
	return FALSE;

    /* No directly connected source; no local address */
    if ((vifi = find_vif_direct_local(mrtentry->source->address, TRUE))== NO_VIF)
	return FALSE;

    /* The RP registering its own source to the rest of its Anycast-RP
     * set, see register_to_set() */
    if (local_address(mrtentry->group->rpaddr) != NO_VIF) {
	if (!anycast_rp_peers(mrtentry->group->rpaddr))
	    return FALSE;

	register_to_set(mrtentry->group->rpaddr, mrtentry->source->address,
			mrtentry->group->group, NULL, 0, 0);
	return TRUE;
    }

    pktlen = build_null_register(mrtentry->source->address, mrtentry->group->group);
    if (!pktlen)
	return FALSE;

    reg_dst = mrtentry->group->rpaddr;
    reg_src = register_source(vifi);
    if (addr_is_any(reg_src))
	return FALSE;

    send_pim_unicast(pim_send_buf, 0, MAXTTL, NULL, reg_src, reg_dst, PIM_REGISTER, pktlen);

    return TRUE;
}


/************************************************************************
 *                        PIM_REGISTER_STOP
 ************************************************************************/
/* A Register-Stop from another member of the Anycast-RP set this router is
 * registering its own source to, see register_to_set(): the RP of the group
 * is this router, and the sender is one of the members it sent to. */
static int register_stop_from_set(pim_addr_t rpaddr, pim_addr_t reg_src)
{
    return i_am_rp(rpaddr) && anycast_rp_member(rpaddr, reg_src) && local_address(reg_src) == NO_VIF;
}

/* Stop encapsulating this source to the RP: restart the Register-Suppression
 * timer and take the register vif out of the entry's outgoing interfaces.
 * age_routes() puts it back when the timer runs out.
 */
static void suppress_register(mrtentry_t *mrt)
{
    uint8_t pruned_oifs[MAXVIFS];

    SET_TIMER(mrt->rs_timer, (0.5 * PIM_REGISTER_SUPPRESSION_TIMEOUT)
	      + (RANDOM() % (PIM_REGISTER_SUPPRESSION_TIMEOUT + 1)));

    PIMD_VIFM_COPY(mrt->pruned_oifs, pruned_oifs);
    PIMD_VIFM_SET(PIMREG_VIF, pruned_oifs);
    change_interfaces(mrt, mrt->incoming,
		      mrt->joined_oifs, pruned_oifs,
		      mrt->leaves,
		      mrt->asserted_oifs, 0);
}


int receive_pim_register_stop(pim_addr_t reg_src, pim_addr_t reg_dst, char *msg, size_t len)
{
    pim_sg_msg_t rs;
    mrtentry_t *mrtentry;
    grpentry_t *grp;

    /* Checksum */
    if (pim_cksum(reg_src, reg_dst, msg, len))
	return FALSE;

    /* Every bound is pim_parse_register_stop()'s, src/pim_parse.c */
    switch (pim_parse_register_stop(msg, len, &rs)) {
	case PIM_SG_SHORT:
	    IF_DEBUG(DEBUG_PIM_REGISTER)
		logit(LOG_NOTICE, 0, "Too short Register-Stop message (%zu bytes) from RP %s to %s",
		      len, INET_FMT(reg_src), INET_FMT(reg_dst));
	    return FALSE;

	case PIM_SG_FAMILY:
	    IF_DEBUG(DEBUG_PIM_REGISTER)
		logit(LOG_NOTICE, 0, "Ignoring Register-Stop from %s, an encoded address is not IPv4",
		      INET_FMT(reg_src));
	    return FALSE;

	default:
	    break;
    }

    IF_DEBUG(DEBUG_PIM_REGISTER)
	logit(LOG_INFO, 0, "Received PIM_REGISTER_STOP from RP %s to %s for src = %s and group = %s",
	      INET_FMT(reg_src), INET_FMT(reg_dst),
	      INET_FMT(rs.source),
	      INET_FMT(rs.group));

    /* TODO: apply the group mask and do register_stop for all grp addresses */
    if (addr_is_any(rs.source)) {
	/* An old RP saying RFC 2362's "stop encapsulating all sources for
	 * this group".  RFC 7761 sec. 4.4.1 does not have us send these, but
	 * it does have us accept one, as a Register-Stop(S,G) for every
	 * (S,G) whose Register state machine is not in NoInfo -- i.e. every
	 * source we are registering right now, and none that starts later.
	 */
	grp = find_group(rs.group);
	if (!grp || !grp->active_rp_grp ||
	    (!addr_eq(grp->rpaddr, reg_src) && !register_stop_from_set(grp->rpaddr, reg_src)))
	    return FALSE;

	for (mrtentry = grp->mrtlink; mrtentry; mrtentry = mrtentry->grpnext) {
	    if (!(mrtentry->flags & MRTF_SG))
		continue;

	    /* Not registering this source, nothing to suppress. */
	    if (!PIMD_VIFM_ISSET(PIMREG_VIF, mrtentry->joined_oifs))
		continue;

	    suppress_register(mrtentry);
	}

	return TRUE;
    }

    mrtentry = find_route(rs.source, rs.group, MRTF_SG, DONT_CREATE);
    if (!mrtentry)
	return FALSE;

    /* XXX: not in the spec: check if the PIM_REGISTER_STOP originator is
     * really the RP
     */
    /* A member's Register-Stop only stops what this router is registering
     * to the set: an entry with the register vif in its oifs, as the
     * wildcard case above requires too.  Anything else would let any
     * member, or anyone sending from its address, arm the
     * Register-Suppression timer of an entry this router never
     * registered. */
    if (check_mrtentry_rp(mrtentry, reg_src) == FALSE &&
	!(mrtentry->group->active_rp_grp && PIMD_VIFM_ISSET(PIMREG_VIF, mrtentry->joined_oifs) &&
	  register_stop_from_set(mrtentry->group->rpaddr, reg_src)))
	return FALSE;

    suppress_register(mrtentry);

    return TRUE;
}


/* Unicasts a REGISTER_STOP message to the DR */
static int
send_pim_register_stop(pim_addr_t reg_src, pim_addr_t reg_dst, pim_addr_t inner_grp, pim_addr_t inner_src)
{
    struct pim_writer w;
    uint8_t *start;

    /* A Register for a group in the SSM range used to return here without
     * building anything, which left RFC 7761 sec. 4.8.1's second half
     * undone: an RP refuses to forward such a Register, which pimd does,
     * and SHOULD answer it with a Register-Stop, which is the only thing
     * that will ever quiet an SSM-unaware DR down.  Told nothing, it kept
     * encapsulating at the full data rate and the RP kept parsing and
     * discarding one Register per packet for as long as the source sent.
     *
     * The early return dates from when pimd itself might have registered
     * an SSM group; send_pim_register() refuses to build one now, so the
     * only Registers this can answer are somebody else's.
     */
    IF_DEBUG(DEBUG_PIM_REGISTER)
	logit(LOG_INFO, 0, "Send PIM REGISTER STOP from %s to router %s for src = %s and group = %s",
	      INET_FMT(reg_src), INET_FMT(reg_dst),
	      INET_FMT(inner_src), INET_FMT(inner_grp));

    start = pim_body_writer(&w);
    if (!pim_encode_register_stop(&w, inner_grp, inner_src))
	return pim_body_overrun("Register-Stop");

    send_pim_unicast(pim_send_buf, 0, MAXTTL, NULL, reg_src, reg_dst, PIM_REGISTER_STOP,
		     pim_writer_used(&w, start));

    return TRUE;
}


/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
