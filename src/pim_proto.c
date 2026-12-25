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
 *  $Id: pim_proto.c,v 1.47 2003/05/28 22:57:16 pavlin Exp $
 */

#include <arpa/inet.h>
#include "defs.h"

/*
 * Local functions definitions.
 */
static int dr_election             (struct uvif *v);
static int restart_dr_election     (struct uvif *v);
static int parse_pim_hello         (char *msg, size_t len, uint32_t src, pim_hello_opts_t *opts);
static const char *hello_opt_name  (uint16_t type);
static void cache_nbr_settings     (pim_nbr_entry_t *nbr, pim_hello_opts_t *opts);
static void cache_nbr_secaddrs     (pim_nbr_entry_t *nbr, pim_hello_opts_t *opts);


/* Effective_Override_Interval(I), defined with the rest of the LAN Prune
 * Delay plumbing further down; t_override is drawn from it. */
static uint16_t effective_override_interval(vifi_t vifi);

/*
 * t_override: the randomized delay before a triggered Join, so that routers
 * on a LAN do not all answer in the same instant.  RFC 7761 sec. 4.11 wants
 * rand(0, Effective_Override_Interval(I)), a value the link negotiates, in
 * milliseconds as the link does: the Join Timer keeps them.
 */
uint32_t jp_override_timeout(vifi_t vifi)
{
    return RANDOM() % effective_override_interval(vifi);
}

/*
 * A neighbor whose GenID changed has restarted, and with it lost the Join
 * state we sent it.  RFC 7761 sec. 4.5.4 and 4.5.5 both answer that with
 * "If the Join Timer is set to expire in more than t_override seconds,
 * reset it so that it expires after t_override seconds", for every entry
 * that neighbor is the upstream of.  Left to the periodic timer, the tree
 * upstream of us is gone for up to a whole Join/Prune period instead.
 */
static void refresh_upstream_joins(pim_nbr_entry_t *nbr)
{
    uint32_t jp_value = jp_override_timeout(nbr->vifi);
    grpentry_t *grp;
    mrtentry_t *mrt;

    for (grp = grplist; grp; grp = grp->next) {
	mrt = grp->grp_route;
	if (mrt && mrt->upstream == nbr && jp_timer_left(mrt) > jp_value)
	    jp_timer_set(mrt, jp_value);

	for (mrt = grp->mrtlink; mrt; mrt = mrt->grpnext) {
	    if (mrt->upstream == nbr && jp_timer_left(mrt) > jp_value)
		jp_timer_set(mrt, jp_value);
	}
    }
}


/************************************************************************
 *                        PIM_HELLO
 ************************************************************************/
/*
 * The triggered Hello of RFC 7761 sec. 4.3.1, answering a new neighbor or one
 * whose GenID changed "after a randomized delay between 0 and
 * Triggered_Hello_Delay", so that a whole LAN does not answer a rebooting
 * router in the same instant and converge onto its clock.
 *
 * The Bootstrap RFC 5059 sec. 3.5 has the DR unicast to that neighbor waits
 * for the Hello rather than going ahead of it, because a router drops a
 * Bootstrap from one it has had no Hello from, receive_pim_bootstrap()
 * included.  Whether we are the DR is asked when it goes, since the election
 * the new neighbor starts may have moved it by then.
 */
struct hello_cbk {
    vifi_t   vifi;
    uint32_t token;
};

static void triggered_hello_send(struct uvif *v)
{
    pim_nbr_entry_t *nbr;
    size_t bsr_length;

    v->uv_hello_trigger = 0;

    IF_DEBUG(DEBUG_PIM_HELLO)
	logit(LOG_INFO, 0, "Sending PIM HELLO on %s to new neighbors", v->uv_name);
    send_pim_hello(v, pim_timer_hello_holdtime);

    for (nbr = v->uv_pim_neighbors; nbr; nbr = nbr->next) {
	if (!nbr->bootstrap_owed)
	    continue;

	nbr->bootstrap_owed = FALSE;
	if (!(v->uv_flags & VIFF_DR))
	    continue;

	if ((bsr_length = create_pim_bootstrap_message(pim_send_buf, SEND_BUF_SIZE)))
	    send_pim_unicast(pim_send_buf, 0, MAXTTL, v->uv_mtu, v->uv_lcl_addr, nbr->address,
			     PIM_BOOTSTRAP, bsr_length);
    }
}

static void triggered_hello_timeout(void *arg)
{
    struct hello_cbk *cbk = (struct hello_cbk *)arg;

    /* A token that no longer matches is a Hello already sent, ahead of a
     * Join/Prune or an Assert, or a vif stopped since. */
    if (cbk->vifi < numvifs && uvifs[cbk->vifi].uv_hello_trigger == cbk->token)
	triggered_hello_send(&uvifs[cbk->vifi]);

    free(cbk);
}

static void trigger_hello(vifi_t vifi, pim_nbr_entry_t *nbr)
{
    static uint32_t token;
    struct uvif *v = &uvifs[vifi];
    struct hello_cbk *cbk;

    nbr->bootstrap_owed = TRUE;
    if (v->uv_hello_trigger)
	return;		/* The one pending answers this neighbor too */

    cbk = calloc(1, sizeof(*cbk));
    if (!cbk) {
	logit(LOG_ERR, 0, "Ran out of memory in %s()", __func__);
	triggered_hello_send(v);
	return;
    }

    if (!++token)
	token = 1;
    cbk->vifi  = vifi;
    cbk->token = token;

    /* timer_set_ms() frees cbk if it fails */
    if (!timer_set_ms(RANDOM() % (PIM_TRIGGERED_HELLO_DELAY * 1000 + 1),
		      triggered_hello_timeout, cbk)) {
	triggered_hello_send(v);
	return;
    }

    v->uv_hello_trigger = token;
}

/*
 * "If a router needs to send a Join/Prune to the new neighbor or send an
 * Assert message in response to an Assert message from the new neighbor
 * before this randomized delay has expired, then it MUST immediately send
 * the relevant Hello message without waiting for the Hello Timer to expire,
 * followed by the Join/Prune or Assert message", sec. 4.3.1.  Called before
 * either is written into pim_send_buf, which the Hello uses too.
 */
void hello_before_send(vifi_t vifi)
{
    if (vifi < numvifs && uvifs[vifi].uv_hello_trigger)
	triggered_hello_send(&uvifs[vifi]);
}

int receive_pim_hello(uint32_t src, uint32_t dst __attribute__((unused)), char *msg, size_t len)
{
    vifi_t vifi;
    struct uvif *v;
    pim_nbr_entry_t *nbr, *prev_nbr, *new_nbr;
    pim_hello_opts_t opts;
    srcentry_t *srcentry;
    mrtentry_t *mrtentry;

    if (inet_cksum((uint16_t *)msg, len))
	return FALSE;

    vifi = find_vif_direct(src);
    if (vifi == NO_VIF) {
	/* Either a local vif or somehow received PIM_HELLO from
	 * non-directly connected router. Ignore it. */
	if (local_address(src) == NO_VIF) {
	    IF_DEBUG(DEBUG_PIM_HELLO)
		logit(LOG_DEBUG, 0, "Ignoring PIM_HELLO from non-neighbor router %s",
		      INET_FMT(src));
	}

	return FALSE;
    }

    v = &uvifs[vifi];
    if (v->uv_flags & (VIFF_DOWN | VIFF_DISABLED | VIFF_REGISTER))
	return FALSE;    /* Shoudn't come on this interface */

    /* A passive interface forms no adjacency: the router next to it may
     * well be speaking PIM, and the point of the keyword is that this one
     * does not answer.  Refused here because this is where an adjacency
     * begins, and without one a Join/Prune, an Assert and a unicast
     * Bootstrap from that link are already refused. */
    if (v->uv_flags & VIFF_PASSIVE) {
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_DEBUG, 0, "Ignoring PIM HELLO from %s, %s is passive",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    /* RFC 7761 sec. 6.2's option, "accept-nbr-from" in pimd.conf.  This is
     * the one that does the work: a router refused here never becomes a
     * neighbor, and a Join/Prune, an Assert and a unicast Bootstrap all
     * want a neighbor.  Accepts everything while unconfigured, which the
     * same section requires of every option of this kind.
     */
    if (!pim_nbr_accepted(vifi, src)) {
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_NOTICE, 0, "Ignoring PIM HELLO from %s on %s, not in its accept-nbr-from list",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    /* Get the Holdtime (in seconds) and any DR priority from the message. Return if error. */
    if (parse_pim_hello(msg, len, src, &opts) == FALSE)
	return FALSE;

    IF_DEBUG(DEBUG_PIM_HELLO)
	logit(LOG_DEBUG, 0, "PIM HELLO from %s: holdtime %u, DR priority %u, GenID 0x%04x",
	      INET_FMT(src), opts.holdtime, opts.dr_prio, opts.genid);

    for (prev_nbr = NULL, nbr = v->uv_pim_neighbors; nbr; prev_nbr = nbr, nbr = nbr->next) {
	/* The PIM neighbors are sorted in decreasing order of the
	 * network addresses (note that to be able to compare them
	 * correctly we must translate the addresses in host order.
	 */
	if (ntohl(src) < ntohl(nbr->address))
	    continue;

	if (src == nbr->address) {
	    /* We already have an entry for this host */
	    if (0 == opts.holdtime) {
		/* Looks like we have a nice neighbor who is going down
		 * and wants to inform us by sending "holdtime=0". Thanks
		 * buddy and see you again!
		 */
		IF_DEBUG(DEBUG_PIM_HELLO)
		    logit(LOG_INFO, 0, "PIM HELLO received: neighbor %s going down",
			  INET_FMT(src));
		delete_pim_nbr(nbr);

		return TRUE;
	    }

	    /* https://tools.ietf.org/html/draft-ietf-pim-hello-genid-01 */
	    if (nbr->genid != opts.genid) {
		/* Known neighbor rebooted, update info and resend RP-Set */
		cache_nbr_settings(nbr, &opts);
		refresh_upstream_joins(nbr);
		/* It no longer knows it won any Assert, RFC 7761 sec. 4.6.1
		 * and sec. 4.6.2, "Current Winner's GenID Changes". */
		assert_neighbor_gone(vifi, src, "restarted");
		new_nbr = nbr;
		goto rebooted;
	    }

	    if (nbr->dr_prio != opts.dr_prio) {
		/* New DR priority for neighbor, restart DR election */
		cache_nbr_settings(nbr, &opts);
		goto election;
	    }

	    cache_nbr_settings(nbr, &opts);
	    return TRUE;
	}

	/* No entry for this neighbor. Exit loop to create an entry for it. */
	break;
    }

    /*
     * This is a new neighbor. Create a new entry for it.
     * It must be added right after `prev_nbr`
     */
    IF_DEBUG(DEBUG_PIM_HELLO)
	logit(LOG_INFO, 0, "Received PIM HELLO from new neighbor %s", INET_FMT(src));

    new_nbr = calloc(1, sizeof(pim_nbr_entry_t));
    if (!new_nbr) {
	logit(LOG_ERR, 0, "Ran out of memory in %s()", __func__);
	return FALSE;
    }

    new_nbr->address          = src;
    new_nbr->vifi             = vifi;
    new_nbr->uptime           = time(NULL);
    new_nbr->build_jp_message = NULL;
    new_nbr->next             = nbr;
    new_nbr->prev             = prev_nbr;

    /* Add PIM Hello options */
    cache_nbr_settings(new_nbr, &opts);

    /* Add to linked list of neighbors */
    if (prev_nbr)
	prev_nbr->next  = new_nbr;
    else
	v->uv_pim_neighbors = new_nbr;

    if (new_nbr->next)
	new_nbr->next->prev = new_nbr;

    v->uv_flags &= ~VIFF_NONBRS;
    v->uv_flags |= VIFF_PIM_NBR;

  rebooted:
    bfd_session_add(vifi, src);

    /* A new neighbour has come up, let it know we exist too */
    trigger_hello(vifi, new_nbr);

    /* And offer it the memberships this router already holds.  One that
     * was reported before this neighbour existed may have no routing
     * entry at all: find_route() cannot build one for a source whose RPF
     * neighbour is not a PIM neighbour yet, and until now nothing came
     * back to such a membership -- the host's next report was the only
     * repair.  resync_leaves() (src/igmp_proto.c) has the argument.
     */
    igmp_resync_leaves();

  election:
    if (restart_dr_election(v)) {
	/* I was the DR, but not anymore. Remove all register_vif from
	 * oif list for all directly connected sources (for vifi). */

	/* TODO: XXX: first entry is not used! */
	for (srcentry = srclist->next; srcentry; srcentry = srcentry->next) {
	    /* If not directly connected source for vifi */
	    if ((srcentry->incoming != vifi) || srcentry->upstream)
		continue;

	    for (mrtentry = srcentry->mrtlink; mrtentry; mrtentry = mrtentry->srcnext) {

		if (!(mrtentry->flags & MRTF_SG))
		    continue;  /* This is not (S,G) entry */

		/* Remove the register oif */
		PIMD_VIFM_CLR(PIMREG_VIF, mrtentry->joined_oifs);
		change_interfaces(mrtentry,
				  mrtentry->incoming,
				  mrtentry->joined_oifs,
				  mrtentry->pruned_oifs,
				  mrtentry->leaves,
				  mrtentry->asserted_oifs, 0);
	    }
	}
    }

    /*
     * It does change routing entry info, and both halves are handled above
     * rather than here: a membership that had no entry to go with it is
     * offered again by the igmp_resync_leaves() after the triggered Hello,
     * and an entry that exists is re-Joined by the refresh_upstream_joins()
     * on the path that brought us here, which is what RFC 7761 sec. 4.5.4
     * asks for when RPF'(*,G)'s GenID changes.
     */

    return TRUE;
}


/*
 * An entry that still names a neighbor on its way out falls back on the next
 * hop the unicast routing table gives, together with that next hop's metric,
 * the way RFC 7761 sec. 4.6.1 has RPF'(S,G) revert to the MRIB when the
 * assert winner's liveness timer expires.  Any assert this neighbor won on
 * the incoming interface goes with it.
 */
static void reset_upstream_router(mrtentry_t *mrt, pim_nbr_entry_t *nbr_delete)
{
    srcentry_t *src = NULL;

    if (mrt->upstream != nbr_delete)
	return;

    if (mrt->flags & MRTF_RP) {
	/* Upstream is toward the RP, not toward the source. */
	if (mrt->group->active_rp_grp)
	    src = mrt->group->active_rp_grp->rp->rpentry;
    } else {
	src = mrt->source;
    }

    if (src && src->upstream != nbr_delete) {
	mrt->upstream   = src->upstream;
	mrt->metric     = src->metric;
	mrt->preference = src->preference;
    } else {
	/* Nothing better to name; age_routes() picks an upstream up again
	 * once the unicast routing table has one.
	 */
	mrt->upstream = NULL;
    }
}


void delete_pim_nbr(pim_nbr_entry_t *nbr_delete)
{
    srcentry_t *src;
    srcentry_t *src_next;
    mrtentry_t *mrt;
    mrtentry_t *mrt_srcs;
    grpentry_t *grp;
    cand_rp_t *cand_rp;
    rp_grp_entry_t *rp_grp;
    rpentry_t  *rp;
    struct uvif *v;

    IF_DEBUG(DEBUG_PIM_HELLO)
	logit(LOG_INFO, 0, "Deleting PIM neighbor %s", INET_FMT(nbr_delete->address));

    v = &uvifs[nbr_delete->vifi];
    bfd_session_del(nbr_delete->vifi, nbr_delete->address);

    /* Delete the entry from the pim_nbrs chain */
    if (nbr_delete->prev)
	nbr_delete->prev->next = nbr_delete->next;
    else
	v->uv_pim_neighbors = nbr_delete->next;

    if (nbr_delete->next)
	nbr_delete->next->prev = nbr_delete->prev;

    /* Remove the DR neighbor reference */
    if (v->uv_pim_neighbor_dr == nbr_delete )
	v->uv_pim_neighbor_dr = NULL;

    return_jp_working_buff(nbr_delete);

    /* That neighbor could've been the DR */
    restart_dr_election(v);

    /* Update the source entries */
    for (src = srclist; src; src = src_next) {
	src_next = src->next;

	if (src->upstream != nbr_delete)
	    continue;

	/* Reset the next hop (PIM) router */
	if (set_incoming(src, PIM_IIF_SOURCE) == FALSE) {
	    /* Coudn't reset it. Sorry, the hext hop router toward that
	     * source is probably not a PIM router, or cannot find route
	     * at all, hence I cannot handle this source and have to
	     * delete it.
	     */
	    logit(LOG_WARNING, 0, "Deleting source entry for source %s", INET_FMT(src->address));
	    delete_srcentry(src);
	} else if (src->upstream) {
	    /* Ignore the local or directly connected sources */
	    /* Browse all MRT entries for this source and reset the
	     * upstream router. Note that the upstream router is not always
	     * toward the source: it could be toward the RP for example.
	     * The Join to the new one goes now, RFC 7761 sec. 4.5.5, which
	     * change_interfaces() sees to only if the interface changes too.
	     */
	    for (mrt = src->mrtlink; mrt; mrt = mrt->srcnext) {
		if (!(mrt->flags & MRTF_RP)) {
		    mrt->upstream   = src->upstream;
		    mrt->metric     = src->metric;
		    mrt->preference = src->preference;
		    change_interfaces(mrt, src->incoming,
				      mrt->joined_oifs,
				      mrt->pruned_oifs,
				      mrt->leaves,
				      mrt->asserted_oifs, 0);
		    jp_timer_fire(mrt);
		}
	    }
	}
    }

    /* Update the RP entries */
    for (cand_rp = cand_rp_list; cand_rp; cand_rp = cand_rp->next) {
	if (cand_rp->rpentry->upstream != nbr_delete)
	    continue;

	rp = cand_rp->rpentry;

	/* Reset the RP entry iif.  A FALSE from set_incoming() needs no
	 * action of its own, unlike the source loop above: there is no route
	 * to the RP, and remapping its groups on that rather than waiting for
	 * the Bootstrap mechanism would tear down every (*,G) on it, which is
	 * the same reading age_routes() applies (src/route.c).  What it does
	 * need is that the entry keep no pointer to the neighbor freed below,
	 * and set_incoming() clears it on every return.
	 */
	if (local_address(rp->address) == NO_VIF) {
	    set_incoming(rp, PIM_IIF_RP);
	} else {
	    rp->incoming = PIMREG_VIF;
	    rp->upstream = NULL;
	}

	/* Update the group entries for this RP */
	for (rp_grp = cand_rp->rp_grp_next; rp_grp; rp_grp = rp_grp->rp_grp_next) {
	    for (grp = rp_grp->grplink; grp; grp = grp->rpnext) {

		mrt = grp->grp_route;
		if (mrt) {
		    mrt->upstream   = rp->upstream;
		    mrt->metric     = rp->metric;
		    mrt->preference = rp->preference;
		    change_interfaces(mrt,
				      rp->incoming,
				      mrt->joined_oifs,
				      mrt->pruned_oifs,
				      mrt->leaves,
				      mrt->asserted_oifs, 0);
		    if (mrt->upstream)
			jp_timer_fire(mrt);
		}

		/* Update only the (S,G)RPbit entries for this group */
		for (mrt_srcs = grp->mrtlink; mrt_srcs; mrt_srcs = mrt_srcs->grpnext) {
		    if (mrt_srcs->flags & MRTF_RP) {
			mrt_srcs->upstream   = rp->upstream;
			mrt_srcs->metric     = rp->metric;
			mrt_srcs->preference = rp->preference;
			change_interfaces(mrt_srcs,
					  rp->incoming,
					  mrt_srcs->joined_oifs,
					  mrt_srcs->pruned_oifs,
					  mrt_srcs->leaves,
					  mrt_srcs->asserted_oifs, 0);
		    }
		}
	    }
	}
    }

    /*
     * Fix GitHub issue #22: Crash in (S,G) state when neighbor is lost.
     *
     * Every mrtentry_t is linked into a group list, so this sweep sees the
     * entries the loops above cannot.  One whose upstream came from a
     * received Assert names the assert winner, and that is by construction
     * a different neighbor from the one its source or its RP entry points
     * at -- receive_pim_assert() only takes that branch when the two
     * differ.  Such an entry is visited by neither loop above, so the
     * pointer would outlive the free() below and the next Join/Prune pass
     * would write through it in add_jp_entry().
     */
    for (grp = grplist; grp; grp = grp->next) {
	if (grp->grp_route)
	    reset_upstream_router(grp->grp_route, nbr_delete);

	for (mrt_srcs = grp->mrtlink; mrt_srcs; mrt_srcs = mrt_srcs->grpnext)
	    reset_upstream_router(mrt_srcs, nbr_delete);
    }

    /* "NLT Expires" in the Loser state of both Assert state machines: an
     * interface held off for a winner that is gone is loss for nothing. */
    assert_neighbor_gone(nbr_delete->vifi, nbr_delete->address, "went away");

    free(nbr_delete->secaddrs);
    free(nbr_delete);
}

/*
 * If all PIM routers on a network segment support DR-Priority we use
 * that to elect the DR, and use the highest IP address as the tie
 * breaker.  If any routers does *not* support DR-Priority all routers
 * must use the IP address to elect the DR, this for backwards compat.
 *
 * Returns TRUE if we lost the DR role, elected another router.
 */
static int dr_election(struct uvif *v)
{
    int was_dr = 0, use_dr_prio = 1;
    uint32_t best_dr_prio = 0;
    pim_nbr_entry_t *best_nbr = NULL;
    pim_nbr_entry_t *nbr;

    if (v->uv_flags & VIFF_DR)
	was_dr = 1;

    if (!v->uv_pim_neighbors) {
	/* This was our last neighbor, now we're it. */
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_INFO, 0, "All neighbor PIM routers on %s lost, we are the DR now.", v->uv_name);

	v->uv_flags &= ~VIFF_PIM_NBR;
	v->uv_flags |= (VIFF_NONBRS | VIFF_DR);
	v->uv_pim_neighbor_dr = NULL;

	return FALSE;
    }

    /* Check if all routers on segment advertise DR Priority option
     * in their PIM Hello messages.  Figure out highest prio. */
    for (nbr = v->uv_pim_neighbors; nbr; nbr = nbr->next) {
	if (!nbr->dr_prio_present) {
	    use_dr_prio = 0;
	    break;
	}

	/* Save highest prio / highest IP as best neighbor */
	if (nbr->dr_prio > best_dr_prio)
	{
	    best_nbr = nbr;
	    best_dr_prio = nbr->dr_prio;
	}
    }

    /*
     * RFC4601 sec. 4.3.2
     */
    if (use_dr_prio) {
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_INFO, 0, "All routers in %s segment support DR Priority based DR election.",
		  INET_FMT(v->uv_lcl_addr));

	if (best_dr_prio < v->uv_dr_prio) {
	    v->uv_flags |= VIFF_DR;
	    v->uv_pim_neighbor_dr = NULL;
	    return FALSE;
	}

	if (best_dr_prio == v->uv_dr_prio) {
	    /* Nobody outranked a DR priority of 0, so no neighbor was
	     * recorded above and every one of them ties with us.  The
	     * list heads on the highest address, which is the winner
	     * the tiebreak below is looking for. */
	    if (!best_nbr)
		best_nbr = v->uv_pim_neighbors;

	    goto tiebreak;
	}
    } else {
	best_nbr = v->uv_pim_neighbors;
      tiebreak:
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_INFO, 0, "Using fallback DR election on %s.", v->uv_name);

	if (ntohl(v->uv_lcl_addr) > ntohl(best_nbr->address)) {
	    /* The first address is the new potential remote
	     * DR address, but the local address is the winner. */
	    v->uv_flags |= VIFF_DR;
	    v->uv_pim_neighbor_dr = NULL;
	    return FALSE;
	}
    }

    v->uv_flags &= ~VIFF_DR;
    v->uv_pim_neighbor_dr = best_nbr;

    if (was_dr) {
	IF_DEBUG(DEBUG_PIM_HELLO)
	    logit(LOG_INFO, 0, "We lost DR role on %s in election.", v->uv_name);

	return TRUE;		/* Lost election, clean up. */
    }

    return FALSE;
}


/*
 * Run the election, then let the routing entries follow it: local members
 * count toward the outgoing interfaces only on an interface where we are the
 * DR, so gaining or losing the role changes what we forward onto that subnet.
 */
static int restart_dr_election(struct uvif *v)
{
    int was_dr = (v->uv_flags & VIFF_DR) ? 1 : 0;
    int result;

    result = dr_election(v);

    if (was_dr != ((v->uv_flags & VIFF_DR) ? 1 : 0))
	recalc_local_members(v - uvifs);

    return result;
}

static const char *hello_opt_name(uint16_t type)
{
    switch (type) {
	case PIM_HELLO_HOLDTIME:	return "Holdtime";
	case PIM_HELLO_DR_PRIO:		return "DR Priority";
	case PIM_HELLO_GENID:		return "GenID";
	case PIM_HELLO_LAN_PRUNE_DELAY:	return "LAN Prune Delay";
	default:			return "option";
    }
}

/*
 * The options of a Hello from src, decoded by pim_parse_hello()
 * (src/pim_parse.c), which does every bounds check; what is left here is
 * the logging and what an absent option means.
 */
static int parse_pim_hello(char *msg, size_t len, uint32_t src, pim_hello_opts_t *opts)
{
    switch (pim_parse_hello(msg, len, opts)) {
	case PIM_HELLO_OK:
	    break;

	case PIM_HELLO_BADOPTLEN:
	    IF_DEBUG(DEBUG_PIM_HELLO)
		logit(LOG_INFO, 0, "PIM HELLO %s from %s: invalid OptionLength = %u",
		      hello_opt_name(opts->bad_type), INET_FMT(src), opts->bad_len);
	    return FALSE;

	default:
	    return FALSE;
    }

    IF_DEBUG(DEBUG_PIM_HELLO) {
	if (opts->addr_list_refused == PIM_HELLO_ADDRS_LEN)
	    logit(LOG_INFO, 0, "PIM HELLO Address List from %s: length %u is not a list of IPv4 addresses",
		  INET_FMT(src), opts->bad_len);
	else if (opts->addr_list_refused == PIM_HELLO_ADDRS_FAMILY)
	    logit(LOG_INFO, 0, "PIM HELLO Address List from %s: address family %u type %u is not IPv4",
		  INET_FMT(src), opts->bad_family, opts->bad_etype);
    }

    /*
     * RFC 7761 sec. 4.3.2: the Neighbor Liveness Timer is reset to the
     * Holdtime option, "or to Default_Hello_Holdtime if the Hello message
     * does not contain the Holdtime option".  The option is a SHOULD, so a
     * neighbor may legitimately omit it; reading that as the holdtime 0 of
     * a router going down deleted such a neighbor on every Hello.
     */
    if (!opts->holdtime_present)
	opts->holdtime = pim_timer_hello_holdtime;

    return TRUE;
}

static void cache_nbr_settings(pim_nbr_entry_t *nbr, pim_hello_opts_t *opts)
{
    SET_TIMER(nbr->timer,  opts->holdtime);
    nbr->genid           = opts->genid;
    nbr->dr_prio         = opts->dr_prio;
    nbr->dr_prio_present = opts->dr_prio_present;

    /* RFC 7761 sec. 4.3.3.  A neighbor that stops advertising the option
     * takes the whole link back to the defaults, so the absent case is
     * recorded rather than left at what the last Hello said. */
    nbr->lan_delay_present = opts->lan_delay_present;
    nbr->tracking_support  = opts->tracking_support;
    nbr->propagation_delay = opts->propagation_delay;
    nbr->override_interval = opts->override_interval;

    cache_nbr_secaddrs(nbr, opts);
}

/* Drop addr from the secondary addresses of neighbor nbr, if it has it */
static int nbr_forget_secaddr(pim_nbr_entry_t *nbr, uint32_t addr)
{
    uint16_t i;

    for (i = 0; i < nbr->nsecaddrs; i++) {
	if (nbr->secaddrs[i] != addr)
	    continue;

	nbr->secaddrs[i] = nbr->secaddrs[--nbr->nsecaddrs];
	return TRUE;
    }

    return FALSE;
}

/*
 * RFC 7761 sec. 4.3.4.  The list in a Hello replaces the one the neighbor
 * had, and a Hello without the option leaves it none.  The neighbor's own
 * primary address is not a secondary of itself, even when it lists it.
 *
 * An address another neighbor on the link has advertised belongs to whoever
 * advertised it last, and the section wants the move reported, rate limited:
 * two routers configured with the same address would otherwise say so twice
 * a Hello period for as long as they both run.
 */
static void cache_nbr_secaddrs(pim_nbr_entry_t *nbr, pim_hello_opts_t *opts)
{
    static time_t last_conflict;
    pim_nbr_entry_t *other;
    uint32_t *list = NULL, addr;
    uint16_t num = 0, max, i;
    time_t now;

    max = opts->addr_list_len / PIM_ENCODE_UNI_ADDR_LEN;
    if (max) {
	list = calloc(max, sizeof(*list));
	if (!list)
	    logit(LOG_WARNING, errno, "Failed allocating secondary addresses of PIM neighbor %s",
		  INET_FMT(nbr->address));
    }

    for (i = 0; list && i < max; i++) {
	addr = pim_hello_addr(opts, i);
	if (addr == nbr->address || !inet_valid_host(addr))
	    continue;

	for (other = uvifs[nbr->vifi].uv_pim_neighbors; other; other = other->next) {
	    if (other == nbr || !nbr_forget_secaddr(other, addr))
		continue;

	    now = time(NULL);
	    if (now - last_conflict < PIM_TIMER_HELLO_INTERVAL)
		continue;

	    last_conflict = now;
	    logit(LOG_WARNING, 0, "PIM neighbors %s and %s on %s both advertise secondary address %s, using %s",
		  INET_FMT(other->address), INET_FMT(nbr->address),
		  uvifs[nbr->vifi].uv_name, INET_FMT(addr),
		  INET_FMT(nbr->address));
	}

	list[num++] = addr;
    }

    if (!num) {
	free(list);
	list = NULL;
    }

    free(nbr->secaddrs);
    nbr->secaddrs  = list;
    nbr->nsecaddrs = num;
}

/*
 * RFC 7761 sec. 4.3.3: "the information provided in the LAN Prune Delay
 * option is not used unless all neighbors on a link advertise the option".
 * A link with no neighbors at all answers TRUE, and the effective values
 * below are then our own, which is what a router alone on a segment would
 * have negotiated with itself.
 */
static int lan_delay_enabled(vifi_t vifi)
{
    pim_nbr_entry_t *nbr;

    for (nbr = uvifs[vifi].uv_pim_neighbors; nbr; nbr = nbr->next) {
	if (!nbr->lan_delay_present)
	    return FALSE;
    }

    return TRUE;
}

/* Effective_Propagation_Delay(I) and Effective_Override_Interval(I) of the
 * same section: the largest value anyone on the link advertises, ours
 * included, or the default where the option is not universal. */
static uint16_t effective_propagation_delay(vifi_t vifi)
{
    uint16_t delay = PIM_MSEC(PIM_PROPAGATION_DELAY);
    pim_nbr_entry_t *nbr;

    if (!lan_delay_enabled(vifi))
	return delay;

    for (nbr = uvifs[vifi].uv_pim_neighbors; nbr; nbr = nbr->next) {
	if (nbr->propagation_delay > delay)
	    delay = nbr->propagation_delay;
    }

    return delay;
}

static uint16_t effective_override_interval(vifi_t vifi)
{
    uint16_t delay = PIM_MSEC(PIM_OVERRIDE_INTERVAL);
    pim_nbr_entry_t *nbr;

    if (!lan_delay_enabled(vifi))
	return delay;

    for (nbr = uvifs[vifi].uv_pim_neighbors; nbr; nbr = nbr->next) {
	if (nbr->override_interval > delay)
	    delay = nbr->override_interval;
    }

    return delay;
}

/* The Prune-Pending Timer of sec. 4.5.1 and sec. 4.5.2, in milliseconds:
 * J/P_Override_Interval(I) of sec. 4.11, the two effective values added.
 * The point-to-point flag used to stand in for the single-neighbor test,
 * which is not the same question: a shared segment with one PIM router left
 * on it has nobody to override either. */
uint32_t prune_pending_delay(vifi_t vifi)
{
    struct uvif *v = &uvifs[vifi];

    if (!v->uv_pim_neighbors || !v->uv_pim_neighbors->next)
	return 0;

    return effective_propagation_delay(vifi) + effective_override_interval(vifi);
}

/*
 * A writer over the body of a message in pim_send_buf, behind the IP and
 * PIM headers send_pim() and send_pim_unicast() fill in, bounded by the end
 * of the buffer (src/pim_encode.c).  The body's start is returned for the
 * length.  A builder that finds the writer full afterwards sends nothing:
 * none of them comes near 128K, so it would be a builder whose own sum is
 * wrong, and a message with a field missing is not one to put on the wire.
 */
uint8_t *pim_body_writer(struct pim_writer *w)
{
    const size_t hdrs = sizeof(struct ip) + sizeof(pim_header_t);
    uint8_t *start = (uint8_t *)pim_send_buf + hdrs;

    pim_writer_init(w, start, SEND_BUF_SIZE - hdrs);

    return start;
}

/* Said for a message pim_body_writer() could not hold, and not sent */
int pim_body_overrun(const char *what)
{
    logit(LOG_WARNING, 0, "PIM %s does not fit the send buffer, not sent", what);
    return FALSE;
}

int send_pim_hello(struct uvif *v, uint16_t holdtime)
{
    struct pim_writer w;
    uint8_t *start;

    /* "phyint ... passive": IGMP on this link and no PIM, so no Hello --
     * and every other message this router would send there wants a
     * neighbour, which a link with no Hello of ours and none accepted from
     * anyone else never has.  Checked here rather than at the six places
     * that send one: a goodbye Hello on the way down is a Hello too, and a
     * passive interface has nobody to say goodbye to. */
    if (v->uv_flags & VIFF_PASSIVE)
	return TRUE;

    IF_DEBUG(DEBUG_PIM_HELLO)
	logit(LOG_DEBUG, 0, "Sending PIM HELLO on %s", v->uv_name);

    /* RFC 7761 sec. 4.3.3 wants the LAN Prune Delay on every multi-access
     * LAN, and an upstream that does not see it falls back to its own
     * defaults -- which for pimd's own downstream neighbors used to mean the
     * option was never on the wire at all.  Sec. 4.3.1: the Address List
     * MUST be included whenever the interface has secondary addresses;
     * without it a neighbor whose route to a source names one of them as
     * next hop has no PIM neighbor to join through. */
    start = pim_body_writer(&w);
    pim_encode_hello(&w, holdtime, PIM_MSEC(PIM_PROPAGATION_DELAY),
		     PIM_MSEC(PIM_OVERRIDE_INTERVAL), v->uv_dr_prio, v->uv_genid,
		     v->uv_secaddrs, v->uv_nsecaddrs);

    SET_TIMER(v->uv_hello_timer, pim_timer_hello_interval);
    if (w.full)
	return pim_body_overrun("Hello");

    send_pim(pim_send_buf, v->uv_lcl_addr, allpimrouters_group, PIM_HELLO,
	     pim_writer_used(&w, start));

    return TRUE;
}



/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
