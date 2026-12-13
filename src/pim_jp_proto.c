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
 * PIM Join/Prune, RFC 7761 sec. 4.5: the message received and acted on,
 * and the per-neighbour builder that packs the Joins and Prunes sent
 * upstream.  The downstream state machines it drives are src/pim_jp.c.
 */

#include <arpa/inet.h>
#include "defs.h"

static build_jp_message_t *get_jp_working_buff (void);
static void pack_jp_message_grp    (pim_nbr_entry_t *pim_nbr);
static void send_jp_message        (pim_nbr_entry_t *pim_nbr);
static int flush_packed_groups     (pim_nbr_entry_t *pim_nbr);
static void jp_message_restart     (pim_nbr_entry_t *pim_nbr, build_jp_message_t *bjpm);

build_jp_message_t *build_jp_message_pool;
int build_jp_message_pool_counter;

/*
 * t_suppressed: how long a router holds off its own Join after hearing an
 * equivalent one from a neighbor.  RFC 7761 sec. 4.11 draws it from
 * rand(1.1 * t_periodic, 1.4 * t_periodic), 66 to 84 seconds at the default
 * period.  The old range started at t_periodic itself, so a suppressed
 * router could still send inside the very period it was suppressed for.
 */
static uint32_t jp_suppression_timeout(void)
{
    return (PIM_JOIN_PRUNE_PERIOD * 11) / 10
	+ RANDOM() % ((PIM_JOIN_PRUNE_PERIOD * 3) / 10 + 1);
}

/*
 * RFC 7761 sec. 4.5.4 and 4.5.5, "See Join(*,G) to RPF'(*,G)" and its (S,G)
 * twin: another router on the upstream interface has just sent the Join we
 * were going to send, so ours can wait.  t_joinsuppress is the smaller of
 * t_suppressed and the HoldTime of the Join overheard, and the Join Timer is
 * only ever raised to it, never lowered.
 *
 * The HoldTime bound is what makes this safe.  The upstream router keeps the
 * interface for as long as the Join it heard asked, and not for as long as
 * we stay quiet: suppressed past that, which a short HoldTime from a router
 * with a faster t_periodic is enough for, we would let the state we want
 * expire upstream.  Silently losing a group for minutes is what this
 * suppression was taken out for, in 892acbe, rather than bounded.
 */
static void jp_suppress(mrtentry_t *mrt, uint16_t holdtime)
{
    uint32_t jp_value = MIN(jp_suppression_timeout(), holdtime) * 1000;

    if (jp_timer_left(mrt) < jp_value)
	jp_timer_set(mrt, jp_value);
}


/************************************************************************
 *                        PIM_JOIN_PRUNE
 ************************************************************************/
int join_or_prune(mrtentry_t *mrtentry, pim_nbr_entry_t *upstream_router)
{
    uint8_t entry_oifs[MAXVIFS];
    mrtentry_t *mrtentry_grp;

    if (!mrtentry || !upstream_router)
	return PIM_ACTION_NOTHING;

    calc_oifs(mrtentry, entry_oifs);
    if (mrtentry->flags & MRTF_WC) {
	if (IN_PIM_SSM_RANGE(mrtentry->group->group)) {
	    logit(LOG_DEBUG, 0, "No action for SSM (WC)");
	    return PIM_ACTION_NOTHING;
	}
	/* (*,G) entry */
	/* The (*,G) J/P messages are sent only toward the RP */
	if (upstream_router != mrtentry->upstream)
	    return PIM_ACTION_NOTHING;

	/* TODO: XXX: Can we have (*,*,RP) prune? */
	if (PIMD_VIFM_ISEMPTY(entry_oifs)) {
	    /* NULL oifs */

	    if (!(uvifs[mrtentry->incoming].uv_flags & VIFF_DR))
		/* I am not the DR for that subnet. */
		return PIM_ACTION_PRUNE;

	    if (PIMD_VIFM_ISSET(mrtentry->incoming, mrtentry->leaves))
		/* I am the DR and have local leaves */
		return PIM_ACTION_JOIN;

	    /* Probably the last local member hast timeout */
	    return PIM_ACTION_PRUNE;
	}

	return PIM_ACTION_JOIN;
    }

    if (mrtentry->flags & MRTF_SG) {
	/* (S,G) entry */
	/* TODO: check again */
	if (mrtentry->upstream == upstream_router) {
	    if (!(mrtentry->flags & MRTF_RP)) {
		/* Upstream router toward S.  RFC 7761 sec. 4.5.5 drives this
		 * machine off JoinDesired(S,G), which is state maintenance and
		 * reads the olists of sec. 4.1.5 that subtract lost_assert(S,G)
		 * -- not the one sec. 4.2 forwards off.  Asking calc_oifs()
		 * here, as pimd did, asked the forwarding question of the
		 * Join/Prune machine: a router that lost an assert on the shared
		 * tree to a winner it would beat from the shortest path tree
		 * then pruned the source whose traffic it needs to get there,
		 * and the two never resolved.
		 */
		/* The RP is no exception: sec. 4.5.7 sends Prune(S,G) to
		 * RPF'(S,G) when JoinDesired(S,G) becomes false, whoever the
		 * router is.  pimd answered nothing at the RP, after RFC
		 * 2362, so an RP that joined toward a source and then lost
		 * its receivers had the source sent to it until its Join
		 * timed out (M60). */
		if (!join_desired(mrtentry))
		    return PIM_ACTION_PRUNE;
		else {
		    return PIM_ACTION_JOIN;
		}
	    }
	    else {
		if (IN_PIM_SSM_RANGE(mrtentry->group->group)) {
		    logit(LOG_DEBUG, 0, "No action for SSM (RP)");
		    return PIM_ACTION_NOTHING;
		}
		/* Upstream router toward RP.  The same question
		 * rpt_timers_expire() (src/route.c) asks before it sends the
		 * Join(S,G,rpt) taking a Prune back, so the two cannot answer
		 * it differently and send one of each every period. */
		if (prune_desired_rpt(mrtentry))
		    return PIM_ACTION_PRUNE;
	    }
	}

	/* Looks like the case when the upstream router toward S is
	 * different from the upstream router toward RP
	 */
	if (!mrtentry->group->active_rp_grp)
	    return PIM_ACTION_NOTHING;

	mrtentry_grp = mrtentry->group->grp_route;
	if (!mrtentry_grp)
	    return PIM_ACTION_NOTHING;

	if (mrtentry_grp->upstream != upstream_router)
	    return PIM_ACTION_NOTHING; /* XXX: shoudn't happen */

	if (!(mrtentry->flags & MRTF_RP) && (mrtentry->flags & MRTF_SPT))
	    return PIM_ACTION_PRUNE;
    }

    return PIM_ACTION_NOTHING;
}

/*
 * Which of the three entry types of RFC 7761 sec. 4.9.5 an Encoded-Source
 * flag byte makes, for the log: the RPT and WC bits are the whole difference
 * between a Join(S,G), a Join(S,G,rpt) and a Join(*,G) naming the RP.
 */
static const char *jp_entry_kind(uint8_t flags)
{
    if (flags & USADDR_WC_BIT)
	return " (*,G)";
    if (flags & USADDR_RP_BIT)
	return " (S,G,rpt)";

    return "";
}

/*
 * Log PIM Join/Prune message. Send log event for every join and prune separately.
 * Format of the Join/Prune message starting from dataptr is following:
   ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
   |         Multicast Group Address 1 (Encoded-Group format)      |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |   Number of Joined Sources    |   Number of Pruned Sources    |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Joined Source Address 1 (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                             .                                 |
   |                             .                                 |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Joined Source Address n (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Pruned Source Address 1 (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                             .                                 |
   |                             .                                 |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Pruned Source Address n (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |         Multicast Group Address m (Encoded-Group format)      |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |   Number of Joined Sources    |   Number of Pruned Sources    |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Joined Source Address 1 (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                             .                                 |
   |                             .                                 |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Joined Source Address n (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Pruned Source Address 1 (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                             .                                 |
   |                             .                                 |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        Pruned Source Address n (Encoded-Source format)        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
static void log_pim_join_prune(uint32_t src, const pim_jp_t *jp, char* ifname)
{
    const uint8_t *set = jp->groups;
    pim_jp_grp_t gset;
    pim_jp_src_t esrc;
    uint8_t num_groups;
    uint32_t i;

    /* Message validity check is done by caller */
    for (num_groups = jp->num_groups; num_groups > 0; num_groups--) {
	set = pim_jp_group(set, &gset);

	for (i = 0; i < (uint32_t)gset.num_j + gset.num_p; i++) {
	    pim_jp_source(&gset, i, &esrc);
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_INFO, 0, "Received PIM %s from %s to group %s for source %s on %s%s",
		      i < gset.num_j ? "JOIN" : "PRUNE",
		      INET_FMT(src), INET_FMT(gset.group),
		      INET_FMT(esrc.addr), ifname, jp_entry_kind(esrc.flags));
	}
    }
}

/*
 * PruneEcho(*,G) and PruneEcho(S,G), RFC 7761 sec. 4.5.1 and sec. 4.5.2:
 * when the Prune-Pending Timer expires and the router really
 * does stop forwarding on the interface, it sends the Prune once more with
 * its own address in the Upstream Neighbor Address field.  "Its purpose is to
 * add additional reliability so that if a Prune that should have been
 * overridden by another router is lost locally on the LAN, then the PruneEcho
 * may be received and cause the override to happen."
 *
 * Not sent on an interface with a single PIM neighbor: there is nobody there
 * whose override could have been lost.  Built here rather than through
 * add_jp_entry(), which addresses a message to a neighbor and this one is
 * addressed to ourselves.
 */
void send_prune_echo(mrtentry_t *mrt, vifi_t vifi)
{
    struct uvif *v = &uvifs[vifi];
    uint32_t source;
    uint8_t flags = USADDR_S_BIT;
    struct pim_writer w;
    uint8_t *start;

    if (!mrt || !mrt->group)
	return;

    if (!v->uv_pim_neighbors || !v->uv_pim_neighbors->next)
	return;

    if (v->uv_flags & (VIFF_DOWN | VIFF_DISABLED | VIFF_REGISTER))
	return;

    if (mrt->flags & MRTF_SG) {
	if (!mrt->source)
	    return;

	/* "Simply a Prune(S,G)", sec. 4.5.2, whatever else the entry
	 * holds: an (S,G)RPbit entry's own Prune is the (S,G,rpt) machine's,
	 * which has no echo */
	source = mrt->source->address;
    } else {
	source = mrt->group->rpaddr;
	flags |= USADDR_RP_BIT | USADDR_WC_BIT;
    }

    start = pim_body_writer(&w);
    pim_put_euaddr(&w, v->uv_lcl_addr);	/* Upstream Neighbor Address: ours */
    pim_put_u8(&w, 0);			/* Reserved */
    pim_put_u8(&w, 1);			/* One group */
    pim_put_u16(&w, PIM_JOIN_PRUNE_HOLDTIME);
    pim_put_egaddr(&w, mrt->group->group, SINGLE_GRP_MSKLEN, 0);
    pim_put_u16(&w, 0);			/* No joined sources */
    pim_put_u16(&w, 1);			/* One pruned source */
    pim_put_esaddr(&w, source, SINGLE_SRC_MSKLEN, flags);
    if (w.full) {
	pim_body_overrun("PruneEcho");
	return;
    }

    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	logit(LOG_INFO, 0, "Send PruneEcho for (%s,%s) on %s",
	      INET_FMT(source),
	      INET_FMT(mrt->group->group), v->uv_name);

    send_pim(pim_send_buf, v->uv_lcl_addr, allpimrouters_group, PIM_JOIN_PRUNE,
	     pim_writer_used(&w, start));
}

/*
 * "Receive Prune(*,G)" and "Receive Prune(S,G)" of sec. 4.5.1 and sec. 4.5.2,
 * by jp_ds_decide() (src/pim_jp.c): Join goes to Prune-Pending with the
 * Prune-Pending Timer J/P_Override_Interval(I), or to NoInfo at once where
 * the router has no more than one neighbor on the interface and nobody is
 * left to override; NoInfo and Prune-Pending stay where they are.  The timer
 * is a deadline in `pp_expires`, acted on by expire_prune_pending_timers() in
 * src/route.c, not the Expiry Timer lowered: that is aged five seconds at a
 * time, and a 3-second interval ran out on whichever tick came first.
 * Returns TRUE where the interface left the joined set.
 */
static int jp_prune(mrtentry_t *mrt, vifi_t vifi)
{
    uint32_t delay = prune_pending_delay(vifi);

    return jp_ds_apply(mrt, vifi,
		       jp_ds_decide(jp_ds_state(mrt, vifi), JP_EV_PRUNE, delay == 0),
		       0, timer_now() + delay);
}

/*
 * The (S,G) entries made for neighbors' Prune(S,G,rpt), received or
 * overheard, which rpt-prune-limit caps.  FREE_MRTENTRY() (src/mrt.h) gives
 * one back whichever path frees the entry.
 */
uint32_t rpt_prune_entries = 0;

/*
 * An (S,G)RPbit entry for a Prune(S,G,rpt) from @src, where there is no
 * (S,G) entry to hold the machine yet, or NULL where there is none to be had.
 *
 * Any source a neighbor names gets one, and it lives as long as the HoldTime
 * the neighbor chose, up to 18 hours.  Unbounded, one neighbor could make
 * this router hold as many as it could send, and every Join/Prune that names
 * a source walks lists that long.  So the entries are counted, and past
 * rpt_prune_limit no new one is made.  Nothing here is lost that the caller
 * cannot do without: a Prune addressed to us goes unapplied and the source
 * keeps being forwarded, and an overheard one is overridden by other means,
 * see rpt_see_prune().  The limit is global rather than per neighbor
 * because the entries outlive the neighbor, and a count kept per neighbor
 * starts over when it says Hello again.
 */
static mrtentry_t *rpt_prune_entry(uint32_t src, uint32_t source, uint32_t group)
{
    static int warned = FALSE;
    mrtentry_t *mrt;

    if (rpt_prune_entries >= rpt_prune_limit) {
	if (!warned) {
	    logit(LOG_WARNING, 0, "rpt-prune-limit %u reached, no more (S,G,rpt) state for neighbors' Prunes",
		  rpt_prune_limit);
	    warned = TRUE;
	}
	IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	    logit(LOG_NOTICE, 0, "Not holding (%s,%s,rpt) for %s, rpt-prune-limit %u reached",
		  INET_FMT(source), INET_FMT(group),
		  INET_FMT(src), rpt_prune_limit);
	return NULL;
    }
    warned = FALSE;

    mrt = find_route(source, group, MRTF_SG | MRTF_RP, CREATE);
    if (!mrt)
	return NULL;

    if (mrt->flags & MRTF_NEW) {
	mrt->flags &= ~MRTF_NEW;
	mrt->limit_count = &rpt_prune_entries;
	rpt_prune_entries++;
    }

    return mrt;
}

/*
 * "Receive Prune(S,G,rpt)" in the downstream (S,G,rpt) state machine of
 * RFC 7761 sec. 4.5.3, which is a machine of its own and not the (S,G) one:
 * it takes the source off what interface I inherits from joins(*,G) and
 * leaves joins(S,G) alone.  pimd had the one (S,G) entry for both and applied
 * this Prune to its Join state, so on a LAN it cancelled the Join(S,G)
 * another router still wanted.
 *
 * rpt_ds_decide() (src/pim_jp.c) has the transitions; @wc_join says a
 * Join(*,G) earlier in the same group set has put the interface in one of
 * the two transient states, which the end of the group set resolves, see
 * receive_pim_join_prune().
 */
static void rpt_prune(mrtentry_t *mrt, vifi_t vifi, uint16_t holdtime, int wc_join)
{
    uint64_t now = timer_now();
    uint32_t delay = prune_pending_delay(vifi);
    struct jp_act act;

    act = rpt_ds_decide(rpt_ds_state(mrt, vifi, wc_join), RPT_EV_PRUNE_RPT, delay == 0);
    /* Whether the pruned set changed is not needed: the one caller runs
     * change_interfaces() after this whatever it was, the entry having
     * possibly just been made for the Prune. */
    (void)rpt_ds_apply(mrt, vifi, act,
		       holdtime == PIM_HELLO_HOLDTIME_FOREVER ? 0 : now + holdtime * 1000ULL,
		       now + delay);
}

/*
 * Does the Pruned list of group set @gset hold a Prune(S,G,rpt) for
 * @source?
 */
static int jp_prunes_rpt(const pim_jp_grp_t *gset, uint32_t source)
{
    pim_jp_src_t esrc;
    uint16_t i;

    for (i = 0; i < gset->num_p; i++) {
	pim_jp_source(gset, (uint32_t)gset->num_j + i, &esrc);
	if (esrc.addr == source &&
	    (esrc.flags & (USADDR_RP_BIT | USADDR_WC_BIT)) == USADDR_RP_BIT)
	    return TRUE;
    }

    return FALSE;
}

/*
 * "See Prune(S,G,rpt) to RPF'(S,G,rpt)" and "See Prune(S,G) to
 * RPF'(S,G,rpt)" in the upstream (S,G,rpt) machine of sec. 4.5.7: a router
 * on our upstream interface asks the router we take the shared tree from to
 * stop sending it @source, and we still want it, so the Override Timer is
 * set to t_override and a Join(S,G,rpt) goes when it runs out, see
 * rpt_timers_expire() in src/route.c.  pimd read both as (S,G) Prunes and
 * overrode only where it held (S,G) state of its own, and with a Join(S,G)
 * rather than the Join(S,G,rpt) the upstream's (S,G,rpt) machine answers to.
 *
 * RPF'(S,G,rpt) is RPF'(*,G) here, the (*,G) entry's upstream.  The machine
 * needs state per (S,G), which a router forwarding the source off its (*,G)
 * does not have, so a Prune(S,G,rpt) makes it an (S,G)RPbit entry, the same
 * one a received Prune(S,G,rpt) makes.  A Prune(S,G) does not: it is there for
 * routers written to RFC 2362, and every router on the link seeing one
 * building state for a source it may never receive is too much for that.
 */
static void rpt_see_prune(uint32_t src, uint32_t source, uint32_t group, pim_nbr_entry_t *upstream,
			  vifi_t vifi, uint16_t holdtime, int rpt)
{
    mrtentry_t *mwc, *mrt;
    uint32_t jp_value;
    uint64_t when;

    if (IN_PIM_SSM_RANGE(group))
	return;

    mwc = find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE);
    if (!mwc || !(mwc->flags & MRTF_WC) || mwc->upstream != upstream)
	return;

    /* RPTJoinDesired(G) is false, RPTNotJoined(G) */
    if (PIMD_VIFM_ISEMPTY(mwc->oifs))
	return;

    mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
    if (!mrt) {
	if (!rpt)
	    return;

	mrt = rpt_prune_entry(src, source, group);
	if (!mrt) {
	    /* No state to override with.  A Join(*,G) that does not carry
	     * the Prune overrides it too, "End of Message" in the upstream
	     * router's sec. 4.5.3 machine, so the (*,G) Join Timer is
	     * brought forward to t_override instead. */
	    jp_value = jp_override_timeout(vifi);
	    if (jp_timer_left(mwc) > jp_value)
		jp_timer_set(mwc, jp_value);
	    return;
	}

	if (mrt->entry_timer < holdtime)
	    SET_TIMER(mrt->entry_timer, holdtime);
    }

    /* Pruned(S,G,rpt): the Prune is one we want too */
    if (prune_desired_rpt(mrt))
	return;

    when = timer_now() + jp_override_timeout(vifi);
    if (!mrt->rpt_override || mrt->rpt_override > when) {
	mrt->rpt_override = when;
	route_timers_schedule(when);
    }
}

int receive_pim_join_prune(uint32_t src, uint32_t dst __attribute__((unused)), char *msg, size_t len)
{
    vifi_t vifi;
    struct uvif *v;
    pim_jp_t jp;
    pim_jp_grp_t gset;
    pim_jp_src_t esrc;
    const uint8_t *set;
    uint8_t num_groups;
    uint16_t holdtime;
    uint32_t si;
    uint32_t source;
    uint32_t group;
    uint32_t s_mask;
    uint32_t g_mask;
    uint8_t s_flags;
    rpentry_t *rpentry;
    mrtentry_t *mrt;
    mrtentry_t *mrt_srcs;
    grpentry_t *grp;
    uint32_t jp_value;
    pim_nbr_entry_t *upstream_router;
    int my_action;
    uint32_t new_join;
    int wc_join;

    if ((vifi = find_vif_direct(src)) == NO_VIF) {
	/* Either a local vif or somehow received PIM_JOIN_PRUNE from
	 * non-directly connected router. Ignore it.
	 */
	if (local_address(src) == NO_VIF) {
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_INFO, 0, "Ignoring PIM_JOIN_PRUNE from non-directly connected router %s",
		      INET_FMT(src));
	}

	return FALSE;
    }

    /* Checksum */
    if (inet_cksum((uint16_t *)msg, len))
	return FALSE;

    v = &uvifs[vifi];
    if (uvifs[vifi].uv_flags & (VIFF_DOWN | VIFF_DISABLED | VIFF_NONBRS | VIFF_REGISTER))
	return FALSE;    /* Shoudn't come on this interface */

    /* RFC 7761 sec. 4.5: a Join/Prune from an address we have had no PIM
     * Hello from is discarded without further processing.  Being on one of
     * our subnets is not the question, any host there can send this.
     */
    if (!find_pim_nbr_on_vif(vifi, src)) {
	IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	    logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, no PIM Hello seen from it",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    /* And sec. 6.2's list, which names this message.  A router refused its
     * Hello has no neighbor entry for the test above to find, so this is
     * the same answer twice -- said here because the section says it here.
     */
    if (!pim_nbr_accepted(vifi, src)) {
	IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	    logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, not in its accept-nbr-from list",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    /* Every bounds check of the message is pim_parse_jp()'s, in
     * src/pim_parse.c, and nothing below reads its bytes but through
     * pim_jp_group() and pim_jp_source().  What is left here is what to
     * say about a message it refused: the header first, then, once the
     * message is logged as received, a group set. */
    switch (pim_parse_jp(msg, len, &jp)) {
	case PIM_JP_SHORT:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_NOTICE, 0, "Too short Join/Prune message (%zu bytes) from %s on %s",
		      len, INET_FMT(src), v->uv_name);
	    return FALSE;

	case PIM_JP_UPSTREAM:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, upstream address family %u type %u is not IPv4",
		      INET_FMT(src), v->uv_name, jp.bad_family, jp.bad_etype);
	    return FALSE;

	case PIM_JP_NOGROUPS:
	    /* No indication for groups in the message */
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_NOTICE, 0, "No groups in Join/Prune message from %s on %s!",
		      INET_FMT(src), v->uv_name);
	    return FALSE;

	case PIM_JP_OK:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
	    break;

	case PIM_JP_TRUNCATED:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE) {
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
		logit(LOG_NOTICE, 0, "Join/Prune message from %s on %s is"
		      " too short to contain enough data",
		      INET_FMT(src), v->uv_name);
	    }
	    return FALSE;

	case PIM_JP_GRP_MASKLEN:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE) {
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
		logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, group mask length %u is wider than an address",
		      INET_FMT(src), v->uv_name, jp.bad_masklen);
	    }
	    return FALSE;

	case PIM_JP_GRP_FAMILY:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE) {
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
		logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, group address family %u type %u is not IPv4",
		      INET_FMT(src), v->uv_name, jp.bad_family, jp.bad_etype);
	    }
	    return FALSE;

	case PIM_JP_SRC_FAMILY:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE) {
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
		logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, source address family %u type %u is not IPv4",
		      INET_FMT(src), v->uv_name, jp.bad_family, jp.bad_etype);
	    }
	    return FALSE;

	case PIM_JP_SRC_MASKLEN:
	default:
	    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE) {
		logit(LOG_INFO, 0, "Received PIM JOIN/PRUNE from %s on %s",
		      INET_FMT(src), v->uv_name);
		logit(LOG_NOTICE, 0, "Ignoring Join/Prune from %s on %s, source mask length %u is not %u",
		      INET_FMT(src), v->uv_name, jp.bad_masklen, SINGLE_SRC_MSKLEN);
	    }
	    return FALSE;
    }

    num_groups = jp.num_groups;
    holdtime   = jp.holdtime;
    log_pim_join_prune(src, &jp, v->uv_name);

    /* RFC 7761 sec. 4.5.1 to 4.5.3: "on point-to-point links it is
     * RECOMMENDED that for backwards compatibility PIM Join/Prune messages
     * with an upstream neighbor address field of all zeros also be
     * accepted".  There is nobody else on the link it could be for. */
    if (jp.upstream == INADDR_ANY_N && (v->uv_flags & VIFF_POINT_TO_POINT))
	jp.upstream = v->uv_lcl_addr;

    if (jp.upstream != v->uv_lcl_addr) {
	/* if I am not the target of the join message */
	/* Join/Prune suppression code. This either modifies the J/P timers
	 * or triggers an overriding Join.
	 */
	/* Note that if we have (S,G) prune and (*,G) Join, we must send
	 * them in the same message. We don't bother to modify both timers
	 * here. The Join/Prune sending function will take care of that.
	 */
	upstream_router = find_pim_nbr(jp.upstream);
	if (!upstream_router)
	    return FALSE;   /* I have no such neighbor */

	set = jp.groups;
	while (num_groups--) {
	    set = pim_jp_group(set, &gset);
	    MASKLEN_TO_MASK(gset.masklen, g_mask);
	    group = gset.group;
	    if (!IN_MULTICAST(ntohl(group)))
		continue; /* Ignore this group and jump to the next */

	    /* (*,*,RP), which RFC 7761 Appendix A removed: nothing to suppress */
	    if ((ntohl(group) == CLASSD_PREFIX) && (gset.masklen == STAR_STAR_RP_MSKLEN))
		continue;

	    /* (*,G) or (S,G) suppression */
	    /* TODO: XXX: currently, accumulated groups
	     * (i.e. group_masklen < egaddress_lengt) are not
	     * implemented. Just need to create a loop and apply the
	     * procedure below for all groups matching the prefix.
	     */
	    for (si = 0; si < gset.num_j; si++) {
		pim_jp_source(&gset, si, &esrc);
		source = esrc.addr;
		if (!inet_valid_host(source))
		    continue;

		s_flags = esrc.flags;
		MASKLEN_TO_MASK(esrc.masklen, s_mask);

		if ((s_flags & USADDR_RP_BIT) && (s_flags & USADDR_WC_BIT)) {
		    /* (*,G) JOIN_REQUEST (toward the RP) */
		    mrt = find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE);
		    if (!mrt)
			continue;

		    my_action = join_or_prune(mrt, upstream_router);
		    if (my_action != PIM_ACTION_JOIN)
			continue;

		    /* (*,G) Join suppresion */
		    if (source != mrt->group->active_rp_grp->rp->rpentry->address)
			continue;  /* The RP address doesn't match. Ignore. */

		    jp_suppress(mrt, holdtime);
		    continue;
		} /* End of (*,G) Join suppression */

		if (s_flags & USADDR_RP_BIT) {
		    /* "See Join(S,G,rpt) to RPF'(S,G,rpt)", sec. 4.5.7: somebody
		     * else has overridden the Prune we were going to, so the
		     * Override Timer is cancelled.  Not a Join(S,G), and not
		     * one to suppress ours with. */
		    mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		    if (mrt && mrt->group->grp_route &&
			mrt->group->grp_route->upstream == upstream_router)
			mrt->rpt_override = 0;
		    continue;
		}

		/* (S,G) Join suppresion */
		mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		if (!mrt)
		    continue;

		my_action = join_or_prune(mrt, upstream_router);
		if (my_action != PIM_ACTION_JOIN)
		    continue;

		jp_suppress(mrt, holdtime);
		continue;
	    }

	    /* Prunes suppression */
	    for (si = gset.num_j; si < (uint32_t)gset.num_j + gset.num_p; si++) {
		pim_jp_source(&gset, si, &esrc);
		source = esrc.addr;
		if (!inet_valid_host(source))
		    continue;

		s_flags = esrc.flags;
		MASKLEN_TO_MASK(esrc.masklen, s_mask);
		if ((s_flags & USADDR_RP_BIT) && (s_flags & USADDR_WC_BIT)) {
		    /* (*,G) prune suppression.  "See Prune(*,G) to
		     * RPF'(*,G)", RFC 7761 sec. 4.5.4, whatever RP it names:
		     * the upstream acts on a Prune(*,G) "even if the RP in the
		     * message does not match RP(G)", sec. 4.5.1, and a
		     * neighbour whose group-to-RP mapping moved first names
		     * its new RP in the Prune to the old upstream.  An override
		     * kept to Prunes naming our RP let that one prune the LAN
		     * under us. */
		    mrt = find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE);
		    if (!mrt)
			continue;

		    /* "See Prune(*,G) to RPF'(*,G)" is an event of the Joined
		     * state alone, sec. 4.5.4: a router that wants a Prune
		     * too has nothing to do.  This held such a router's own
		     * Prune back, RFC 2362's suppression, which RFC 7761 does
		     * not have; a Prune goes once, on the transition, so all
		     * it held back was the Join Timer, which is also what picks
		     * up a return to Joined nothing else fires it for. */
		    my_action = join_or_prune(mrt, upstream_router);
		    if (my_action == PIM_ACTION_JOIN) {
			/* Override the Prune by scheduling a Join */
			jp_value = jp_override_timeout(vifi);
			/* TODO: XXX: TIMER implem. dependency! */
			if (jp_timer_left(mrt) > jp_value)
			    jp_timer_set(mrt, jp_value);
		    }

		    /* Check all (S,G) entries for this group.
		     * If my_action == JOIN, then send the Join and override
		     * the (*,G) Prune.
		     */
		    for (mrt_srcs = mrt->group->mrtlink; mrt_srcs; mrt_srcs = mrt_srcs->grpnext) {
			my_action = join_or_prune(mrt_srcs, upstream_router);
			if (my_action == PIM_ACTION_JOIN) {
			    jp_value = jp_override_timeout(vifi);
			    /* TODO: XXX: TIMER implem. dependency! */
			    if (jp_timer_left(mrt_srcs) > jp_value)
				jp_timer_set(mrt_srcs, jp_value);
			}
		    } /* For all (S,G) */
		    continue;  /* End of (*,G) prune suppression */
		}

		/* The upstream (S,G,rpt) machine, whether or not there is an
		 * (S,G) machine below to answer as well */
		rpt_see_prune(src, source, group, upstream_router, vifi, holdtime,
			      s_flags & USADDR_RP_BIT);

		/* (S,G) prune suppression */
		mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		if (!mrt)
		    continue;

		/* sec. 4.5.5's "See Prune(S,G) to RPF'(S,G)", the Joined
		 * state's, as for the (*,G) above */
		my_action = join_or_prune(mrt, upstream_router);
		if (my_action == PIM_ACTION_JOIN) {
		    /* Override the Prune by scheduling a Join */
		    jp_value = jp_override_timeout(vifi);
		    /* TODO: XXX: TIMER implem. dependency! */
		    if (jp_timer_left(mrt) > jp_value)
			jp_timer_set(mrt, jp_value);
		}
	    }  /* the Prunes */
	}  /* while (num_groups--) */
	return TRUE;
    }   /* End of Join/Prune suppression code */

    /* I am the target of this join, so process the message */

    /* The spec says that if there is (*,G) Join, it has priority over
     * old existing ~(S,G) prunes in the routing table.
     * However, if the (*,G) Join and the ~(S,G) prune are in
     * the same message, ~(S,G) has the priority.
     *
     * The code below do:
     *  (2) Check for Prunes. If no prunes, process the Joins.
     *  (3) If there are Prunes:
     *  (3.1) Scan the Join part for existing (*,G) Join.
     *  (3.1.1) If there is (*,G) Join, clear join interface from
     *          the pruned_oifs for all (S,G), but DO NOT flush the
     *          change to the kernel (by using change_interfaces()
     *          for example)
     *  (3.2) After the pruned_oifs are eventually cleared in (3.1.1),
     *        process the Prune part of the message normally
     *        (setting the prune_oifs and flashing the changes to the (kernel).
     *  (3.3) After the Prune part is processed, process the Join part
     *        normally (by applying any changes to the kernel)
     *
     *   If the Join/Prune list is too long, it may result in long processing
     *   overhead. The idea above is not to place any wrong info in the
     *   kernel, because it may result in short-time existing traffic
     *   forwarding on wrong interface.
     *   Hopefully, in the future will find a better way to implement it.
     */
    /* Start processing the groups.  A (*,*,RP) one, which RFC 7761 Appendix A
     * removed, is skipped. */
    set = jp.groups;
    while (num_groups--) {
	set = pim_jp_group(set, &gset);
	group = gset.group;
	if (!IN_MULTICAST(ntohl(group)))
	    continue;		/* Ignore this group and jump to the next one */

	if ((ntohl(group) == CLASSD_PREFIX)
	    && (gset.masklen == STAR_STAR_RP_MSKLEN)) {
	    /* (*,*,RP). Jump to the next group. */
	    continue;
	}

	/* May be NULL, and that is not a reason to drop the group set: only
	 * a (*,G) Join needs to agree with us on the RP.  Skipping the whole
	 * set here threw away the (S,G) Joins and every Prune along with it,
	 * so a router with no RP-map yet, or one whose map had just changed,
	 * quietly stopped building downstream state at all.
	 */
	rpentry = rp_match(group);

	wc_join = FALSE;

	/* Scan the Join part for (*,G) Join and then clear the
	 * particular interface from pruned_oifs for all (S,G).
	 * A (*,G) Join naming an RP that is not ours is dropped on its own,
	 * further down; here it only means there is no shared tree of ours
	 * to lift the (S,G) prunes off.
	 */
	for (si = 0; si < gset.num_j; si++) {
	    pim_jp_source(&gset, si, &esrc);

	    /* An SSM group has no shared tree to lift (S,G) prunes off, so
	     * there is nothing here to look for: RFC 7761 sec. 4.8.1 rule 4
	     * makes the (*,G) macros NULL for one.  See the Join arm below.
	     */
	    if (IN_PIM_SSM_RANGE(group))
		break;

	    if ((esrc.flags & USADDR_RP_BIT) && (esrc.flags & USADDR_WC_BIT)) {
		if (!rpentry || rpentry->address != esrc.addr)
		    break;

		/* "Receive Join(*,G)" of sec. 4.5.3: Prune and Prune-Pending
		 * go to their transient states for the rest of the set */
		wc_join = TRUE;

		/* And the (*,G) exists from here on, made now where it is
		 * new rather than by the Join loop below.  The Prunes are
		 * read first, and a Prune(S,G,rpt) for a group with neither
		 * an (S,G) nor a (*,G) is dropped, so in the compound
		 * Join(*,G) plus Prune(S,G,rpt) a neighbour sends to a new
		 * upstream -- the periodic message of sec. 4.5.6 -- the
		 * prune was lost and the source forwarded until the next
		 * period.  This scan has already made the checks the Join
		 * loop makes before it creates one, the SSM range and the
		 * RP, and the entry keeps MRTF_NEW for that loop's
		 * immediate Join upstream. */
		mrt = find_route(INADDR_ANY_N, group, MRTF_WC, CREATE);
		if (mrt) {
		    for (mrt_srcs = mrt->group->mrtlink;
			 mrt_srcs;
			 mrt_srcs = mrt_srcs->grpnext)
			PIMD_VIFM_CLR(vifi, mrt_srcs->pruned_oifs);
		}
		break;
	    }
	}

	/* Process the Prune part first */
	for (si = gset.num_j; si < (uint32_t)gset.num_j + gset.num_p; si++) {
	    pim_jp_source(&gset, si, &esrc);
	    source = esrc.addr;
	    if (!inet_valid_host(source))
		continue;

	    s_flags = esrc.flags;

	    /* RFC 7761 sec. 4.8.1 rule 4: a router MUST NOT forward packets
	     * based on (*,G) state for a group in the SSM range, and the
	     * (*,G) macros are NULL there.  pimd never builds such state of
	     * its own -- add_leaf() picks (S,G) inside the range and
	     * join_or_prune() refuses to send for a (*,G) in it -- but the
	     * receive path had no range test at all, so a Join(*,G) naming
	     * the right RP built one, and calc_oifs() merges a (*,G)'s
	     * joined_oifs into every (S,G) of the group.  That RP was the
	     * invented 169.254.0.1 an SSM range was given then; an SSM group
	     * has none now, and the range test stays for any router that
	     * maps SSM groups to an RP of its own.
	     *
	     * The RP bit is what marks the two entry kinds rule 4 is about,
	     * (*,G) with the WC bit beside it and (S,G,rpt) without; an
	     * (S,G) entry carries neither and is what SSM is made of.
	     */
	    if (IN_PIM_SSM_RANGE(group) && (s_flags & USADDR_RP_BIT)) {
		IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		    logit(LOG_NOTICE, 0, "Ignoring a shared tree Prune for SSM group %s from %s on %s",
			  INET_FMT(group),
			  INET_FMT(src), v->uv_name);
		continue;
	    }

	    if (!(s_flags & (USADDR_WC_BIT | USADDR_RP_BIT))) {
		/* (S,G) prune sent toward S */
		mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		if (!mrt)
		    continue;   /* I don't have (S,G) to prune. Ignore. */

		/* Joins(S,G) and nothing else: an (S,G) Prune ends the Join
		 * state of sec. 4.5.2, where marking the interface pruned took
		 * it off what the (*,G) gives the entry too */
		if (jp_prune(mrt, vifi)) {
		    change_interfaces(mrt,
				      mrt->incoming,
				      mrt->joined_oifs,
				      mrt->pruned_oifs,
				      mrt->leaves,
				      mrt->asserted_oifs, 0);
		}
		continue;
	    }

	    if ((s_flags & USADDR_RP_BIT) && (!(s_flags & USADDR_WC_BIT))) {
		/* Prune(S,G,rpt), sec. 4.5.3, see rpt_prune().  An (S,G) entry
		 * holds the machine, and one is made for it where there is only
		 * the (*,G) whose joins it prunes. */
		mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		if (!mrt) {
		    if (!find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE))
			continue;

		    mrt = rpt_prune_entry(src, source, group);
		    if (!mrt)
			continue;
		}

		/* The spec gives the entry no timer of its own, so it lives as
		 * long as the Prune may.  Only ever raised: the entry can hold
		 * (S,G) state that wants longer. */
		if (mrt->entry_timer < holdtime)
		    SET_TIMER(mrt->entry_timer, holdtime);

		rpt_prune(mrt, vifi, holdtime, wc_join);
		change_interfaces(mrt,
				  mrt->incoming,
				  mrt->joined_oifs,
				  mrt->pruned_oifs,
				  mrt->leaves,
				  mrt->asserted_oifs, 0);
		continue;
	    }

	    if ((s_flags & USADDR_RP_BIT) && (s_flags & USADDR_WC_BIT)) {
		/* (*,G) Prune */
		/* The (*,G) or nothing: find_route() makes no (*,*,RP) entry
		 * any more, and the branch that built a (*,G) out of one went
		 * with it */
		mrt = find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE);
		if (!mrt)
		    continue;

		/* No RP check here, deliberately: RFC 7761 sec. 4.5.1 has
		 * received Prune(*,G) messages "processed even if the RP in
		 * the message does not match RP(G)".  That is the case the
		 * sentence exists for -- a router tearing down the old shared
		 * tree still names the old RP -- and ignoring it left us
		 * forwarding to that router for the whole expiry time.
		 *
		 * To NoInfo, not to a Pruned state: the (*,G) machine of sec.
		 * 4.5.1 has none, and jp_ds_apply() has already taken the
		 * interface off the (S,G) entries as well (wc_join_gone()).
		 */
		if (jp_prune(mrt, vifi)) {
		    change_interfaces(mrt,
				      mrt->incoming,
				      mrt->joined_oifs,
				      mrt->pruned_oifs,
				      mrt->leaves,
				      mrt->asserted_oifs, 0);
		}
	    } /* (*,G) prune */
	} /* the Prunes */
	/* End of (S,G) and (*,G) Prune handling */

	/* "End of Message" for PruneTmp and Prune-Pending-Tmp, sec. 4.5.3:
	 * a source the Join(*,G) moved to one of them and no Prune(S,G,rpt)
	 * in the set moved back goes to NoInfo.  This is what lets the
	 * periodic Join(*,G) of sec. 4.5.6 carry its Prunes and keep them,
	 * where clearing every prune on the Join and re-running the
	 * Prune-Pending Timer on the Prune put the source back on the
	 * interface for an override interval each period.  The end of the
	 * group set is the end of the message for this machine: no other
	 * set can name the same group.
	 */
	if (wc_join && (grp = find_group(group))) {
	    for (mrt_srcs = grp->mrtlink; mrt_srcs; mrt_srcs = mrt_srcs->grpnext) {
		if (!PIMD_VIFM_ISSET(vifi, mrt_srcs->rpt_pruned_oifs) &&
		    !PIMD_VIFM_ISSET(vifi, mrt_srcs->rpt_pp_oifs))
		    continue;

		if (jp_prunes_rpt(&gset, mrt_srcs->source->address))
		    continue;

		if (rpt_ds_apply(mrt_srcs, vifi,
				 rpt_ds_decide(rpt_ds_state(mrt_srcs, vifi, TRUE), RPT_EV_EOM, 0),
				 0, 0))
		    change_interfaces(mrt_srcs,
				      mrt_srcs->incoming,
				      mrt_srcs->joined_oifs,
				      mrt_srcs->pruned_oifs,
				      mrt_srcs->leaves,
				      mrt_srcs->asserted_oifs, 0);
	    }
	}

	/* Jump back to the Join part and process it */
	for (si = 0; si < gset.num_j; si++) {
	    pim_jp_source(&gset, si, &esrc);
	    source = esrc.addr;
	    if (!inet_valid_host(source))
		continue;

	    s_flags = esrc.flags;
	    MASKLEN_TO_MASK(esrc.masklen, s_mask);

	    /* Rule 4 again, and this is the arm it is really about: the one
	     * above refuses a Prune that would have taken such state away,
	     * this one refuses to build it.  See the Prune loop for why the
	     * RP bit is the test.
	     */
	    if (IN_PIM_SSM_RANGE(group) && (s_flags & USADDR_RP_BIT)) {
		IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
		    logit(LOG_NOTICE, 0, "Ignoring a shared tree Join for SSM group %s from %s on %s",
			  INET_FMT(group),
			  INET_FMT(src), v->uv_name);
		continue;
	    }

	    if ((s_flags & USADDR_WC_BIT) && (s_flags & USADDR_RP_BIT)) {
		/* (*,G) Join toward RP.  RFC 7761 sec. 4.5.1: "If the RP in
		 * the message does not match RP(G), the Join(*,G) should be
		 * silently dropped", and only it -- the (S,G) and (S,G,rpt)
		 * entries of the same group set are still processed, above
		 * and below.
		 */
		if (!rpentry || rpentry->address != source)
		    continue;

		mrt = find_route(INADDR_ANY_N, group, MRTF_WC, CREATE);
		if (!mrt)
		    continue;

		/* "Receive Join(*,G)" of sec. 4.5.1, by jp_ds_decide() */
		jp_ds_apply(mrt, vifi, jp_ds_decide(jp_ds_state(mrt, vifi), JP_EV_JOIN, 0),
			    holdtime, 0);
		PIMD_VIFM_CLR(vifi, mrt->pruned_oifs);
		/* "Receive Join(*,G) on interface I" in the Loser state of
		 * RFC 7761 sec. 4.6.2: whoever sent it may know the winner
		 * has died, so give the interface back and let the election
		 * run again if it was wrong. */
		assert_clear(mrt, vifi);
		if (mrt->entry_timer < holdtime)
		    SET_TIMER(mrt->entry_timer, holdtime);
		change_interfaces(mrt,
				  mrt->incoming,
				  mrt->joined_oifs,
				  mrt->pruned_oifs,
				  mrt->leaves,
				  mrt->asserted_oifs, 0);
		if (mrt->flags & MRTF_NEW) {
		    mrt->flags &= ~MRTF_NEW;
		    send_pim_join(mrt->upstream, mrt, MRTF_RP | MRTF_WC, PIM_JOIN_PRUNE_HOLDTIME);
		}
		/* Need to update the (S,G) entries, because of the previous
		 * cleaning of the pruned_oifs. The reason is that if the
		 * oifs for (*,G) weren't changed, the (S,G) entries won't
		 * be updated by change_interfaces()
		 *
		 * Recomputing them is the whole of it.  A Join(*,G) used to
		 * also send a Join(S,G) to every source of the group, record
		 * the interface in each one's joined_oifs and set MRTF_SPT on
		 * them, which RFC 7761 sec. 4.5.1 does not ask for: it gives
		 * "Receive Join(*,G)" two actions, both on the (*,G)
		 * downstream state machine.  The interface reaches the (S,G)
		 * outgoing interfaces through inherited_olist() -- which is
		 * what calc_oifs() computes -- without being join state of
		 * its own, and an (S,G) still sitting on the shared tree must
		 * not claim the shortest path tree in an assert.
		 */
		for (mrt_srcs = mrt->group->mrtlink; mrt_srcs; mrt_srcs = mrt_srcs->grpnext)
		    change_interfaces(mrt_srcs,
				      mrt_srcs->incoming,
				      mrt_srcs->joined_oifs,
				      mrt_srcs->pruned_oifs,
				      mrt_srcs->leaves,
				      mrt_srcs->asserted_oifs, 0);
		continue;
	    }

	    if ((s_flags & USADDR_RP_BIT) && !(s_flags & USADDR_WC_BIT)) {
		/* "Receive Join(S,G,rpt)", sec. 4.5.3: Prune and Prune-Pending
		 * go to NoInfo, which is how another router on the LAN
		 * overrides a Prune(S,G,rpt).  pimd had no branch for it, and
		 * the source stayed pruned for the life of the Prune.  The
		 * transient states of a Join(*,G) in the set are behind us,
		 * resolved before this loop, so the state is read without. */
		mrt = find_route(source, group, MRTF_SG, DONT_CREATE);
		if (mrt && rpt_ds_apply(mrt, vifi,
					rpt_ds_decide(rpt_ds_state(mrt, vifi, FALSE),
						      RPT_EV_JOIN_RPT, 0),
					0, 0))
		    change_interfaces(mrt,
				      mrt->incoming,
				      mrt->joined_oifs,
				      mrt->pruned_oifs,
				      mrt->leaves,
				      mrt->asserted_oifs, 0);
		continue;
	    }

	    if (!(s_flags & (USADDR_WC_BIT | USADDR_RP_BIT))) {
		/* (S,G) Join toward S.  One arriving on RPF_interface(S) is
		 * kept like any other, RFC 7761 sec. 4.5.2: k_chg_mfc() takes
		 * the incoming interface out of forwarding, and JoinDesired(S,G)
		 * reads joins(S,G) as it is.  A neighbour on
		 * that link can have us as RPF'(S) while we take S from a
		 * third router there, and only our Join brings S onto it; pimd
		 * dropped the message. */
		mrt = find_route(source, group, MRTF_SG, CREATE);
		if (!mrt)
		    continue;
		/* An entry kept on the shared tree for a source with no route,
		 * see create_srcentry(): no tree to join towards it until there
		 * is one */
		if (!source_resolve(mrt->source))
		    continue;

		new_join = (PIMD_VIFM_ISSET(vifi, mrt->joined_oifs) == 0);
		/* "Receive Join(S,G)" of sec. 4.5.2, by jp_ds_decide(): the
		 * state is joins(S,G), sg_joined_oifs, which a new entry does
		 * not inherit from the (*,G) the way joined_oifs does -- see
		 * src/mrt.h and join_desired() in src/route.c */
		jp_ds_apply(mrt, vifi, jp_ds_decide(jp_ds_state(mrt, vifi), JP_EV_JOIN, 0),
			    holdtime, 0);
		PIMD_VIFM_CLR(vifi, mrt->pruned_oifs);
		/* "Receive Join(S,G) on interface I", the same transition in
		 * sec. 4.6.1. */
		assert_clear(mrt, vifi);
		if (mrt->entry_timer < holdtime)
		    SET_TIMER(mrt->entry_timer, holdtime);
		/* If this is a new entry, send immediately the
		 * Join message toward S.
		 */
		if (mrt->flags & MRTF_NEW) {
		    mrt->flags &= ~MRTF_NEW;
		    send_pim_join(mrt->upstream, mrt, MRTF_SG, PIM_JOIN_PRUNE_HOLDTIME);
		}

		/* A Join(S,G) makes JoinDesired(S,G) true, sec. 4.5.5, so an
		 * entry on the shared tree -- MRTF_RP, the (S,G,rpt) state a
		 * neighbour's Prune made -- moves to the source tree.
		 * change_interfaces() below does that on a change of
		 * interface; where S and the RP are reached through the same
		 * one it did nothing, the entry stayed on the shared tree and
		 * join_or_prune() never answered Join for it, so the router
		 * pruned S off the shared tree and never joined it.  The
		 * (S,G,rpt) state on the entry's interfaces stays. */
		if ((mrt->flags & MRTF_RP) && mrt->incoming == mrt->source->incoming) {
		    mrt->flags &= ~MRTF_RP;
		    mrt->upstream = assert_rpf_prime(mrt, mrt->source->upstream);
		    jp_timer_fire(mrt);
		}
		change_interfaces(mrt,
				  mrt->source->incoming,
				  mrt->joined_oifs,
				  mrt->pruned_oifs,
				  mrt->leaves,
				  mrt->asserted_oifs, 0);
		/* If this is join from new interface and we have incoming data
		 * start forwarding immediately.
		 */
		if (new_join) {
		    add_kernel_cache(mrt, mrt->source->address, mrt->group->group, MFC_MOVE_FORCE);
		    k_chg_mfc(igmp_socket, mrt->source->address, mrt->group->group,
			      mrt->incoming, mrt->oifs, mrt->source->address);
		}
		continue;
	    }
	} /* the Joins */
    } /* for all groups */


    return TRUE;
}

/*
 * Function for sending single PIM-JOIN instantly.
 */
void send_pim_join(pim_nbr_entry_t *pim_nbr, mrtentry_t *mrt, uint16_t flags, uint16_t holdtime)
{
    if (!pim_nbr)
        return;

    /* Joined again, so the next Prune is a transition, see jp_timer_action() */
    mrt->flags &= ~MRTF_PRUNE_SENT;

    if (flags & MRTF_SG)
        add_jp_entry(pim_nbr, holdtime, mrt->group->group,
                     SINGLE_GRP_MSKLEN, mrt->source->address,
                     SINGLE_SRC_MSKLEN, 0, PIM_ACTION_JOIN);
    else
        add_jp_entry(pim_nbr, holdtime, mrt->group->group,
                     SINGLE_GRP_MSKLEN, mrt->group->rpaddr,
                     SINGLE_SRC_MSKLEN, flags, PIM_ACTION_JOIN);
    pack_and_send_jp_message(pim_nbr);
}

/*
 * The other half of a change of upstream router: RFC 7761 sec. 4.5.4 and
 * 4.5.5 pair the Join to the new RPF' with a Prune to the old one, so that
 * the router we no longer take this group from stops forwarding it now
 * rather than when its own downstream state expires, up to a J/P holdtime
 * later.  Not for a change caused by an Assert: there the loser is on the
 * same link and the assert itself has already settled who forwards.
 */
void send_pim_prune(pim_nbr_entry_t *pim_nbr, mrtentry_t *mrt, uint16_t flags, uint16_t holdtime)
{
    if (!pim_nbr || !mrt)
	return;

    /* A (*,G) entry carries no source entry, so naming a source off one
     * would read through NULL.  The callers derive the flags from the entry
     * and cannot ask for that today; do not make them the only thing
     * standing between a future caller and a crash.
     */
    if ((flags & MRTF_SG) && !mrt->source)
	return;

    if (flags & MRTF_SG)
	add_jp_entry(pim_nbr, holdtime, mrt->group->group,
		     SINGLE_GRP_MSKLEN, mrt->source->address,
		     SINGLE_SRC_MSKLEN, 0, PIM_ACTION_PRUNE);
    else
	add_jp_entry(pim_nbr, holdtime, mrt->group->group,
		     SINGLE_GRP_MSKLEN, mrt->group->rpaddr,
		     SINGLE_SRC_MSKLEN, flags, PIM_ACTION_PRUNE);
    pack_and_send_jp_message(pim_nbr);
}

/*
 * TODO: NOT USED, probably buggy, but may need it in the future.
 */
/*
 * TODO: create two functions: periodic which timeout the timers
 * and non-periodic which only check but don't timeout the timers.
 */


/*
 * What the working buffers of a Join/Prune hold, get_jp_working_buff()
 * allocating them at these sizes and every write into them going through
 * a writer bounded by the same numbers (src/pim_encode.c), so that the
 * size check below decides when a message goes out and cannot, if it is
 * ever wrong, decide how far past a buffer one is written.
 */
#define JP_MESSAGE_CAP	(MAX_JP_MESSAGE_SIZE + sizeof(pim_jp_header_t))
#define JP_LIST_CAP	(MAX_JP_MESSAGE_SIZE - sizeof(pim_jp_encod_grp_t))

/* Said once: a write that does not fit means the size check is wrong */
static void jp_overrun(const char *what)
{
    static int said;

    if (said)
	return;

    said = 1;
    logit(LOG_WARNING, 0, "Join/Prune %s does not fit its buffer, entry left out", what);
}

/*
 * How large the Join/Prune message would be once the group set in the
 * working area is packed into it and one more source entry is added.  The
 * group set costs its own header the first time anything lands in it.
 */
static uint32_t jp_pending_size(build_jp_message_t *bjpm, int new_grp)
{
    uint32_t size = bjpm->jp_message_size;

    if (bjpm->join_list_size + bjpm->prune_list_size) {
	size += sizeof(pim_jp_encod_grp_t);
	size += bjpm->join_list_size;
	size += bjpm->prune_list_size;
    } else if (new_grp == TRUE) {
	size += sizeof(pim_jp_encod_grp_t);
    }

    /* Check also would the new entry push us over the limit. */
    return size + sizeof(pim_encod_src_addr_t);
}

/*
 * The overflow rule of RFC 7761 sec. 4.9.5.2: when more (S,G,rpt) Prunes
 * are pending than one message can carry, the ones that go are the N
 * numerically smallest source addresses in network byte order, and the rest
 * are ignored rather than sent in a message of their own.
 *
 * The list is not reordered -- sec. 4.9.5 says the order inside a source
 * list does not matter -- so this looks for the largest (S,G,rpt) Prune
 * already in it and gives up its place, or leaves the new entry out when it
 * is the largest itself.  Only the entries carrying the RP bit are the
 * section's to drop: a plain (S,G) Prune sharing the group set is a prune in
 * its own right and not a qualifier of the (*,G) Join.
 *
 * Returns TRUE either way.  An entry the section tells us to leave out is
 * not a failure to add one.
 */
static int jp_prune_keep_smallest(build_jp_message_t *bjpm, uint32_t source, uint8_t src_msklen)
{
    uint8_t *entry, *largest = NULL;
    uint32_t off, dropped;

    for (off = 0; off + PIM_ENCODE_SRC_ADDR_LEN <= bjpm->prune_list_size;
	 off += PIM_ENCODE_SRC_ADDR_LEN) {
	entry = bjpm->prune_list + off;

	if (!(entry[2] & USADDR_RP_BIT))
	    continue;

	if (!largest || memcmp(entry + 4, largest + 4, sizeof(uint32_t)) > 0)
	    largest = entry;
    }

    /* Network byte order is big endian, so memcmp() over the four address
     * bytes is the comparison the section asks for. */
    if (!largest || memcmp(largest + 4, &source, sizeof(source)) < 0) {
	IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	    logit(LOG_INFO, 0, "Join/Prune group set full, leaving out Prune(%s,G,rpt)",
		  INET_FMT(source));

	return TRUE;
    }

    memcpy(&dropped, largest + 4, sizeof(dropped));
    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	logit(LOG_INFO, 0, "Join/Prune group set full, Prune(%s,G,rpt) takes the place of %s",
	      INET_FMT(source), INET_FMT(dropped));

    /* In the place of the one it replaces, which is inside the list */
    {
	struct pim_writer w;

	pim_writer_init(&w, largest, bjpm->prune_list + bjpm->prune_list_size - largest);
	pim_encode_jp_source(&w, source, src_msklen, USADDR_S_BIT | USADDR_RP_BIT);
    }

    return TRUE;
}

int add_jp_entry(pim_nbr_entry_t *pim_nbr, uint16_t holdtime, uint32_t group,
		 uint8_t grp_msklen, uint32_t source, uint8_t src_msklen,
		 uint16_t addr_flags, uint8_t join_prune)
{
    build_jp_message_t *bjpm;
    struct pim_writer w;
    uint8_t *list;
    uint32_t *size;
    uint16_t *number;
    uint8_t flags = 0;
    int new_grp = FALSE;

    bjpm = pim_nbr->build_jp_message;

    if (bjpm) {
	if ((bjpm->curr_group != group)
	    || (bjpm->curr_group_msklen != grp_msklen)
	    || (bjpm->holdtime != holdtime)) {

	    new_grp = TRUE;
	}
    }

    if (bjpm) {
	if (new_grp == TRUE)
	    pack_jp_message_grp(pim_nbr);

	/* Check if we have already 254 groups. */
	if (*bjpm->num_groups_ptr == ((uint8_t)~0 - 1)) {
	    pack_and_send_jp_message(pim_nbr);
	    bjpm = pim_nbr->build_jp_message;	/* The buffer will be freed */
	}
    }

    if (bjpm) {
	/*
	 * RFC 7761 sec. 4.9.5.2: a group set carrying a (*,G) Joined entry
	 * says the router wants the whole group off the shared tree except
	 * for the sources it prunes in the same set, so that list of
	 * (S,G,rpt) Prunes MUST NOT be split across messages.  An upstream
	 * that reads the Join(*,G) without the tail moves every (S,G,rpt) it
	 * holds for the group to NoInfo, and the sources in the tail flood
	 * the shared tree until the next period repeats the mistake.
	 *
	 * Flushing on size alone is what split it.  Send the group sets
	 * already packed instead and leave this one in the working area, so
	 * that the split falls between sets rather than through the middle of
	 * one.
	 */
	int unsplittable = new_grp == FALSE && bjpm->curr_group_wc;

	/* TODO: Should check the jp_message_size also against MTU. */
	if (jp_pending_size(bjpm, new_grp) > MAX_JP_MESSAGE_SIZE) {
	    if (unsplittable) {
		flush_packed_groups(pim_nbr);
	    } else {
		pack_and_send_jp_message(pim_nbr);
		bjpm = pim_nbr->build_jp_message;	/* The buffer will be freed */
	    }
	}

	/* A message to itself was not enough, so more (S,G,rpt) Prunes are
	 * pending than any one message can carry.  The same section says
	 * which N to send and to ignore the rest; anything else in the set
	 * still has to go out, split or not. */
	if (bjpm && jp_pending_size(bjpm, new_grp) > MAX_JP_MESSAGE_SIZE) {
	    if (unsplittable && join_prune == PIM_ACTION_PRUNE && (addr_flags & MRTF_RP))
		return jp_prune_keep_smallest(bjpm, source, src_msklen);

	    pack_and_send_jp_message(pim_nbr);
	    bjpm = pim_nbr->build_jp_message;	/* The buffer will be freed */
	}
    }

    if (!bjpm) {
	bjpm = get_jp_working_buff();
	if (!bjpm) {
	    logit(LOG_ERR, 0, "Failed allocating working buffer in add_jp_entry()");
	    return FALSE;
	}

	pim_nbr->build_jp_message = bjpm;
	bjpm->holdtime = holdtime;
	jp_message_restart(pim_nbr, bjpm);
	new_grp = TRUE;
    }

    if (new_grp == TRUE) {
	bjpm->curr_group = group;
	bjpm->curr_group_msklen = grp_msklen;
	bjpm->curr_group_wc = FALSE;
    }

    switch (join_prune) {
	case PIM_ACTION_JOIN:
	    list   = bjpm->join_list;
	    size   = &bjpm->join_list_size;
	    number = &bjpm->join_addr_number;
	    break;

	case PIM_ACTION_PRUNE:
	    list   = bjpm->prune_list;
	    size   = &bjpm->prune_list_size;
	    number = &bjpm->prune_addr_number;
	    break;

	default:
	    return FALSE;
    }

    flags |= USADDR_S_BIT;   /* Mandatory for PIMv2 */
    if (addr_flags & MRTF_RP)
	flags |= USADDR_RP_BIT;
    if (addr_flags & MRTF_WC)
	flags |= USADDR_WC_BIT;

    pim_writer_init(&w, list + *size, JP_LIST_CAP - *size);
    if (!pim_encode_jp_source(&w, source, src_msklen, flags)) {
	jp_overrun("source list");
	return FALSE;
    }
    *size += PIM_ENCODE_SRC_ADDR_LEN;
    (*number)++;

    /* The WC bit on a Joined entry is what makes this group set one sec.
     * 4.9.5.2 will not let us split, from here until it is packed. */
    if (join_prune == PIM_ACTION_JOIN && (flags & USADDR_WC_BIT))
	bjpm->curr_group_wc = TRUE;

    return TRUE;
}


static build_jp_message_t *get_jp_working_buff(void)
{
    build_jp_message_t *bjpm;

    if (build_jp_message_pool_counter == 0) {
	bjpm = calloc(1, sizeof(build_jp_message_t));
	if (!bjpm)
	    return NULL;

	bjpm->next = NULL;

	bjpm->jp_message_size = 0;
	bjpm->jp_message = calloc(1, JP_MESSAGE_CAP);
	if (!bjpm->jp_message) {
	    free(bjpm);
	    return NULL;
	}

	bjpm->join_list_size = 0;
	bjpm->join_addr_number = 0;
	bjpm->join_list = calloc(1, JP_LIST_CAP);
	if (!bjpm->join_list) {
	    free(bjpm->jp_message);
	    free(bjpm);
	    return NULL;
	}

	bjpm->prune_list_size = 0;
	bjpm->prune_addr_number = 0;
	bjpm->prune_list = calloc(1, JP_LIST_CAP);
	if (!bjpm->prune_list) {
	    free(bjpm->join_list);
	    free(bjpm->jp_message);
	    free(bjpm);
	    return NULL;
	}

	bjpm->curr_group = INADDR_ANY_N;
	bjpm->curr_group_msklen = 0;
	bjpm->curr_group_wc = FALSE;
	bjpm->holdtime = 0;

	return bjpm;
    }

    bjpm = build_jp_message_pool;
    build_jp_message_pool = build_jp_message_pool->next;
    build_jp_message_pool_counter--;
    bjpm->jp_message_size   = 0;
    bjpm->join_list_size    = 0;
    bjpm->join_addr_number  = 0;
    bjpm->prune_list_size   = 0;
    bjpm->prune_addr_number = 0;
    bjpm->curr_group        = INADDR_ANY_N;
    bjpm->curr_group_msklen = 0;
    bjpm->curr_group_wc     = FALSE;

    return bjpm;
}


void return_jp_working_buff(pim_nbr_entry_t *pim_nbr)
{
    build_jp_message_t *bjpm = pim_nbr->build_jp_message;

    if (!bjpm)
	return;

    /* Don't waste memory by keeping too many free buffers */
    /* TODO: check/modify the definitions for POOL_NUMBER and size */
    if (build_jp_message_pool_counter >= MAX_JP_MESSAGE_POOL_NUMBER) {
	free(bjpm->jp_message);
	free(bjpm->join_list);
	free(bjpm->prune_list);
	free(bjpm);
    } else {
	bjpm->next = build_jp_message_pool;
	build_jp_message_pool = bjpm;
	build_jp_message_pool_counter++;
    }

    pim_nbr->build_jp_message = NULL;
}


static void pack_jp_message_grp(pim_nbr_entry_t *pim_nbr)
{
    build_jp_message_t *bjpm;
    struct pim_writer w;

    bjpm = pim_nbr->build_jp_message;
    if (!bjpm)
	return;

    if (bjpm->join_list_size + bjpm->prune_list_size) {
	pim_writer_init(&w, bjpm->jp_message + bjpm->jp_message_size,
			JP_MESSAGE_CAP - bjpm->jp_message_size);
	if (!pim_encode_jp_group(&w, bjpm->curr_group, bjpm->curr_group_msklen,
				 bjpm->join_addr_number, bjpm->prune_addr_number,
				 bjpm->join_list, bjpm->join_list_size,
				 bjpm->prune_list, bjpm->prune_list_size))
	    jp_overrun("group set");
	else {
	    bjpm->jp_message_size += pim_writer_used(&w, bjpm->jp_message + bjpm->jp_message_size);
	    (*bjpm->num_groups_ptr)++;
	}
	bjpm->curr_group = INADDR_ANY_N;
	bjpm->curr_group_msklen = 0;
	bjpm->curr_group_wc = FALSE;
	bjpm->join_list_size = 0;
	bjpm->join_addr_number = 0;
	bjpm->prune_list_size = 0;
	bjpm->prune_addr_number = 0;
    }
}


void pack_and_send_jp_message(pim_nbr_entry_t *pim_nbr)
{
    if (!pim_nbr)
	return;

    pack_jp_message_grp(pim_nbr);
    send_jp_message(pim_nbr);
}


/* The wire half, split out so that a group set that may not be split can
 * send the sets packed ahead of it and go on being built. */
static void jp_message_send(pim_nbr_entry_t *pim_nbr, build_jp_message_t *bjpm)
{
    vifi_t vifi = pim_nbr->vifi;
    struct pim_writer w;

    hello_before_send(vifi);
    pim_body_writer(&w);
    if (!pim_put_bytes(&w, bjpm->jp_message, bjpm->jp_message_size)) {
	pim_body_overrun("Join/Prune");
	return;
    }
    IF_DEBUG(DEBUG_PIM_JOIN_PRUNE)
	logit(LOG_INFO, 0, "Send PIM JOIN/PRUNE from %s on %s",
	      INET_FMT(uvifs[vifi].uv_lcl_addr), uvifs[vifi].uv_name);
    send_pim(pim_send_buf, uvifs[vifi].uv_lcl_addr, allpimrouters_group,
	     PIM_JOIN_PRUNE, bjpm->jp_message_size);
}

/* An empty Join/Prune message: the upstream neighbor, the holdtime already
 * chosen for this buffer, and no group sets yet. */
static void jp_message_restart(pim_nbr_entry_t *pim_nbr, build_jp_message_t *bjpm)
{
    struct pim_writer w;

    pim_writer_init(&w, bjpm->jp_message, JP_MESSAGE_CAP);
    pim_encode_jp_hdr(&w, pim_nbr->address, bjpm->holdtime, &bjpm->num_groups_ptr);
    bjpm->jp_message_size = pim_writer_used(&w, bjpm->jp_message);
}

/*
 * Send the group sets already packed and start a new message, leaving the
 * one still under construction in the working area.  RFC 7761 sec. 4.9.5.2
 * lets a router split its Join/Prune information across messages but not a
 * group set that carries a (*,G) Join, so the split has to fall between
 * sets.
 *
 * Returns TRUE if anything went out, FALSE when that set is the only thing
 * in the message and there is nothing to make room with.
 */
static int flush_packed_groups(pim_nbr_entry_t *pim_nbr)
{
    build_jp_message_t *bjpm = pim_nbr->build_jp_message;

    if (!bjpm || !bjpm->num_groups_ptr || *bjpm->num_groups_ptr == 0)
	return FALSE;

    jp_message_send(pim_nbr, bjpm);
    jp_message_restart(pim_nbr, bjpm);

    return TRUE;
}

static void send_jp_message(pim_nbr_entry_t *pim_nbr)
{
    build_jp_message_t *bjpm;

    bjpm = pim_nbr->build_jp_message;
    if (!bjpm)
	return;

    jp_message_send(pim_nbr, bjpm);
    return_jp_working_buff(pim_nbr);
}


/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
