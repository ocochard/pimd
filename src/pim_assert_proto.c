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
 * PIM Assert, RFC 7761 sec. 4.6: the per-interface assert state, the
 * message received and sent, and the timers.  The metric comparison and
 * the transitions it applies are decided in src/pim_assert.c.
 */

#include <arpa/inet.h>
#include "defs.h"

static void my_assert_metric       (mrtentry_t *mrt,
				    uint32_t *preference,
				    uint32_t *metric);
static void spt_assert_metric      (mrtentry_t *mrt,
				    uint32_t *preference,
				    uint32_t *metric);
static int  assert_send            (uint32_t source,
				    uint32_t group,
				    vifi_t vifi,
				    uint32_t preference,
				    uint32_t metric);
static void assert_noinfo          (mrtentry_t *mrt, vifi_t vifi);

/************************************************************************
 *                        PIM_ASSERT
 ************************************************************************/
/*
 * The three states of RFC 7761 sec. 4.6.1 and sec. 4.6.2: NoInfo holds no
 * winner, and the `is_winner` flag of struct assert_state tells the other
 * two apart.  Not the interface's own address, which renumber_vif() can
 * replace under an entry that is holding assert state -- see src/mrt.h.
 */
static struct assert_state *assert_state(mrtentry_t *mrt, vifi_t vifi)
{
    if (!mrt || !mrt->asserts || vifi >= numvifs)
	return NULL;

    return &mrt->asserts[vifi];
}

int assert_winner_is_me(mrtentry_t *mrt, vifi_t vifi)
{
    struct assert_state *as = assert_state(mrt, vifi);

    return as && as->winner != INADDR_ANY_N && as->is_winner;
}

int assert_lost_on(mrtentry_t *mrt, vifi_t vifi)
{
    struct assert_state *as = assert_state(mrt, vifi);

    return as && as->winner != INADDR_ANY_N && !as->is_winner;
}

/*
 * lost_assert(S,G,I) of sec. 4.6.5, which is more than "I am Assert Loser":
 * it is that, and the winner's metric being better than spt_assert_metric(S,I)
 * as well.  The Note under the macro says what the third term is for -- "the
 * transition phase when a router has (S,G) join state but has not yet set
 * the SPTbit.  In this case, it needs to ignore the assert state if it will
 * win the assert once the SPTbit is set" -- so the term is asked exactly
 * where the bit is still clear, and gating it on the bit, as pimd did, is
 * the one reading that makes it dead code.
 *
 * This is the macro the state-maintenance olists subtract, sec. 4.1.5:
 * immediate_olist(S,G), which JoinDesired(S,G) is read off, and the
 * source-specific half of inherited_olist(S,G).  Forwarding asks
 * lost_assert_rpt() below instead.  A (*,G) entry has no third term to ask:
 * lost_assert(*,G,I) stops at "not me", and so the two agree there.
 */
int lost_assert(mrtentry_t *mrt, vifi_t vifi)
{
    struct assert_state *as = assert_state(mrt, vifi);
    uint32_t preference, metric;

    /* assert_lost_on() asks assert_state() for itself and answers FALSE
     * for an entry that has none, so the first test is what the second
     * already implies.  Spelled out because every other caller of
     * assert_state() checks its answer where it takes it, and because the
     * metric comparison below is the one place that dereferences a pointer
     * whose NULL check is in another function (Coverity CID 1678722). */
    if (!as || !assert_lost_on(mrt, vifi))
	return FALSE;

    /* "if RPF_interface(S) == I: return FALSE" */
    if (vifi == mrt->incoming)
	return FALSE;

    if (!(mrt->flags & MRTF_SG) || (mrt->flags & MRTF_RP))
	return TRUE;

    spt_assert_metric(mrt, &preference, &metric);

    /* compare_metrics() answers for its first pair, so ask it whether the
     * winner beats what we would assert with from the shortest path tree. */
    return compare_metrics(as->preference, as->metric, as->winner,
			   preference, metric, uvifs[vifi].uv_lcl_addr);
}

/*
 * lost_assert(S,G,rpt,I) of the same section, and lost_assert(*,G,I) where
 * the entry is the (*,G) itself: the same winner, read without the metric
 * comparison.  This is the one the olist sec. 4.2 forwards off subtracts,
 * because until SPTbit(S,G) is set what it forwards off is
 * inherited_olist(S,G,rpt) -- a router that has decided to take the source
 * off the shared tree, and would win the election once it does, still must
 * not forward there while the winner is the one delivering the traffic.
 *
 * Keeping the two apart is what breaks the deadlock the Note describes: the
 * router goes on asking for the source it needs to reach the shortest path
 * tree while it stops forwarding what it has not got yet.
 */
int lost_assert_rpt(mrtentry_t *mrt, vifi_t vifi)
{
    if ((mrt->flags & MRTF_SG) && !(mrt->flags & MRTF_RP) && !(mrt->flags & MRTF_SPT))
	return assert_lost_on(mrt, vifi) && vifi != mrt->incoming;

    return lost_assert(mrt, vifi);
}

/* Does any interface hold assert state?  MRTF_ASSERTED mirrors that, for the
 * dumps and for the entries whose upstream came from an Assert on the iif. */
static void assert_update_flag(mrtentry_t *mrt)
{
    vifi_t vifi;

    mrt->flags &= ~MRTF_ASSERTED;
    if (!mrt->asserts)
	return;

    for (vifi = 0; vifi < numvifs; vifi++) {
	if (mrt->asserts[vifi].winner != INADDR_ANY_N) {
	    mrt->flags |= MRTF_ASSERTED;
	    return;
	}
    }
}

/* Actions A1 and A3: we sent the Assert, so we own the interface until
 * Assert_Time, and rearm short of it to resend before the losers time out. */
static void assert_won(mrtentry_t *mrt, vifi_t vifi, uint32_t source,
		       uint32_t preference, uint32_t metric)
{
    struct assert_state *as = assert_state(mrt, vifi);

    /* An interface with no address of its own has none to win an election
     * with, and a zero winner reads back as NoInfo, which would leave the
     * timer running with nothing to expire. */
    if (!as || uvifs[vifi].uv_lcl_addr == INADDR_ANY_N)
	return;

    as->winner     = uvifs[vifi].uv_lcl_addr;
    as->is_winner  = TRUE;
    as->preference = preference;
    as->metric     = metric;
    as->source     = source;
    as->expires    = timer_now() + PIM_ASSERT_WINNER_TIMEOUT * 1000;
    route_timers_schedule(as->expires);
    mrt->flags |= MRTF_ASSERTED;

    /* Which machine holds it, (S,G) or (*,G), is what the two Assert
     * sections of RFC 7761 sec. 4.6 are mostly about telling apart */
    IF_DEBUG(DEBUG_PIM_ASSERT)
	logit(LOG_DEBUG, 0, "Assert Winner on %s for (%s,%s)", uvifs[vifi].uv_name,
	      (mrt->flags & MRTF_WC) || !mrt->source ? "*" : INET_FMT(mrt->source->address),
	      mrt->group ? INET_FMT(mrt->group->group) : "?");
}

/* Actions A2 and A6: store the new winner and what it won with, and hold it
 * for Assert_Time.  The metric is the winner's, never ours to advertise. */
static void assert_lost(mrtentry_t *mrt, vifi_t vifi, uint32_t winner,
			uint32_t preference, uint32_t metric)
{
    struct assert_state *as = assert_state(mrt, vifi);

    if (!as)
	return;

    as->winner     = winner;
    as->is_winner  = FALSE;
    as->preference = preference;
    as->metric     = metric;
    as->expires    = timer_now() + PIM_ASSERT_TIMEOUT * 1000;
    route_timers_schedule(as->expires);
    mrt->flags |= MRTF_ASSERTED;

    IF_DEBUG(DEBUG_PIM_ASSERT)
	logit(LOG_INFO, 0, "Assert lost on %s for group %s, winner %s",
	      uvifs[vifi].uv_name,
	      INET_FMT(mrt->group ? mrt->group->group : INADDR_ANY_N),
	      INET_FMT(winner));
}

/* Actions A5: delete the assert information, i.e. back to NoInfo. */
static void assert_noinfo(mrtentry_t *mrt, vifi_t vifi)
{
    struct assert_state *as = assert_state(mrt, vifi);

    if (!as)
	return;

    as->winner     = INADDR_ANY_N;
    as->is_winner  = FALSE;
    as->preference = 0;
    as->metric     = 0;
    as->source     = INADDR_ANY_N;
    as->expires    = 0;
    assert_update_flag(mrt);
}

/*
 * Actions A5 on one downstream interface, plus the oif it took away.  The
 * "Receive Join(S,G) on interface I" and "Assert Timer Expires" transitions
 * of the Loser state both land here; sec. 4.6.1 wants the normal Join/Prune
 * mechanisms to operate again, and in pimd that means the interface coming
 * back out of `asserted_oifs`.
 *
 * Returns TRUE if the oif list has to be recomputed.
 */
/*
 * The routing table's answer for where an entry's traffic comes from: the
 * source, or for a (*,G) and an (S,G)RPbit the RP.  A group left holding its
 * entries but no active_rp_grp, once the RP set it matched has gone, has no
 * answer.
 */
static srcentry_t *assert_mrib_src(mrtentry_t *mrt)
{
    if (mrt->flags & MRTF_RP)
	return mrt->group && mrt->group->active_rp_grp
	    ? mrt->group->active_rp_grp->rp->rpentry
	    : NULL;

    return mrt->source;
}

/*
 * RPF' of RFC 7761 sec. 4.1.5 for an entry whose routing table neighbor is
 * @mrib: the Assert winner on its incoming interface while this router is
 * the Loser there, @mrib otherwise.  age_routes() (src/route.c) recomputes
 * upstreams from the routing table and asks this, rather than overwrite
 * the winner the Joins are to go to.
 */
pim_nbr_entry_t *assert_rpf_prime(mrtentry_t *mrt, pim_nbr_entry_t *mrib)
{
    struct assert_state *as = assert_state(mrt, mrt->incoming);
    pim_nbr_entry_t *nbr;

    /* assert_lost_on(), spelled out on the slot itself so that the slot
     * is fetched once and tested where it is used: asked twice, Coverity
     * could not see that the first answer rules a NULL out (CID 1680417) */
    if (!as || as->winner == INADDR_ANY_N || as->is_winner)
	return mrib;

    nbr = find_pim_nbr_on_vif(mrt->incoming, as->winner);

    return nbr ? nbr : mrib;
}

/*
 * RPF'(S,G,rpt) is RPF'(*,G), RFC 7761 sec. 4.1.5: an (S,G) entry on the
 * shared tree, MRTF_RP, sends its Prune(S,G,rpt) where the (*,G) sends its
 * Joins.  A new RP carries the (*,G)'s upstream over to those entries, and
 * so must an Assert that moves it, since the Assert with the RPT bit is the
 * (*,G) machine's alone -- the (S,G) entries no longer follow it themselves,
 * see assert_decide() in src/pim_assert.c.
 */
static void assert_rpt_follow(mrtentry_t *wc)
{
    mrtentry_t *mrt;

    if (!(wc->flags & MRTF_WC) || !wc->group)
	return;

    for (mrt = wc->group->mrtlink; mrt; mrt = mrt->grpnext) {
	if ((mrt->flags & MRTF_RP) && mrt->incoming == wc->incoming)
	    mrt->upstream = wc->upstream;
    }
}

/*
 * RPF'(S,G) and RPF'(*,G) of RFC 7761 sec. 4.1.5 are the Assert winner on
 * RPF_interface while there is one, and the MRIB's neighbor otherwise.  So
 * when the Loser state there ends the Joins go back to the MRIB's neighbor,
 * which "RPF'(*,G) changes due to an Assert" in sec. 4.5.4, and its (S,G)
 * twin in sec. 4.5.5, send after t_override.  Returns TRUE if it moved.
 */
static int assert_rpf_restore(mrtentry_t *mrt)
{
    srcentry_t *mrib = assert_mrib_src(mrt);
    uint32_t jp_value;

    if (!mrib || mrt->upstream == mrib->upstream)
	return FALSE;

    mrt->upstream = mrib->upstream;
    assert_rpt_follow(mrt);
    jp_value = jp_override_timeout(mrt->incoming);
    if (jp_timer_left(mrt) > jp_value)
	jp_timer_set(mrt, jp_value);

    return TRUE;
}

int assert_clear(mrtentry_t *mrt, vifi_t vifi)
{
    int restore;

    if (!assert_state(mrt, vifi))
	return FALSE;

    /* Only the Loser state has these transitions.  A Join arriving on an
     * interface we won is the downstream router asking for the traffic we
     * are already forwarding there, and dropping the winner state for it
     * would stop the resend of Actions A3 and the AssertCancel of Actions
     * A4 that the interface still owes.
     */
    if (assert_winner_is_me(mrt, vifi))
	return FALSE;

    restore = PIMD_VIFM_ISSET(vifi, mrt->asserted_oifs) != 0;
    if (restore)
	PIMD_VIFM_CLR(vifi, mrt->asserted_oifs);

    assert_noinfo(mrt, vifi);

    /* A Loser state on RPF_interface held the upstream router, not an
     * outgoing interface. */
    if (vifi == mrt->incoming && assert_rpf_restore(mrt))
	restore = TRUE;

    return restore;
}

/*
 * Actions A4: the winner is about to stop forwarding on I, so it sends an
 * Assert with an infinite metric -- the AssertCancel of sec. 4.6.4 -- and
 * returns to NoInfo.  Without it the losers wait Assert_Time out before
 * anything takes over, which is the difference between a subnet that
 * converges in a second and one that black-holes the group for three
 * minutes.  Item 8 of the design list at sec. 4.10 is the rationale.
 */
void send_pim_assert_cancel(mrtentry_t *mrt, vifi_t vifi)
{
    struct assert_state *as = assert_state(mrt, vifi);

    if (!as || !mrt->group)
	return;

    if (!(uvifs[vifi].uv_flags & (VIFF_DOWN | VIFF_DISABLED)))
	assert_send(as->source, mrt->group->group, vifi,
		    PIM_ASSERT_INFINITE_PREFERENCE, PIM_ASSERT_INFINITE_METRIC);

    assert_noinfo(mrt, vifi);
}

/*
 * The Assert Timer of sec. 4.6.1 and sec. 4.6.2, asked on every age_routes()
 * tick, and alone -- @timers_only -- on every pass route_timers_schedule()
 * runs: a winner resends and rearms (Actions A3), a loser returns to NoInfo
 * and gives the interface back (Actions A5).  One timer per interface,
 * because two LANs that assert independently expire independently.
 *
 * The Loser state has a second way out that is aged here rather than
 * timed, "my metric becomes better than the assert winner's metric": the
 * routing table moved under us and the election we lost is now ours to
 * win.  It is worth asking once per pass only because that metric is the
 * routing table's, so it can change without pimd doing anything; while it
 * was a constant from pimd.conf, nothing but a Join or the timer could
 * ever take a loser out of the state.  Both machines ask it of downstream
 * interfaces alone: on RPF_interface(S) the answer is CouldAssert(S,G,I)
 * == FALSE, i.e. an infinite metric, which is never better than anything.
 * It stays on the tick.  Asked on every pass as well, which follows every
 * change of an outgoing interface list within milliseconds, it undid an
 * election the moment it was lost wherever the two answers disagree, and
 * the LAN flapped between the routers faster than either could forward.
 *
 * Returns TRUE if any oif came back, i.e. if the caller owes a
 * change_interfaces().
 */
int age_asserts(mrtentry_t *mrt, int timers_only)
{
    int change = FALSE;
    uint64_t now;
    vifi_t vifi;

    if (!mrt->asserts || !(mrt->flags & MRTF_ASSERTED))
	return FALSE;

    now = timer_now();

    for (vifi = 0; vifi < numvifs; vifi++) {
	struct assert_state *as = &mrt->asserts[vifi];
	uint32_t preference, metric;

	if (as->winner == INADDR_ANY_N)
	    continue;

	if (!timers_only && !as->is_winner && vifi != mrt->incoming) {
	    my_assert_metric(mrt, &preference, &metric);

	    /* Actions A5, and sec. 4.6.1 lets the normal Join/Prune
	     * mechanisms operate again: we re-assert and win it back once
	     * packets from the source flow on the interface once more.
	     */
	    if (compare_metrics(preference, metric, uvifs[vifi].uv_lcl_addr,
				as->preference, as->metric, as->winner) == TRUE) {
		IF_DEBUG(DEBUG_PIM_ASSERT)
		    logit(LOG_INFO, 0, "Assert winner %s on %s no longer has the better metric, resuming",
			  INET_FMT(as->winner), uvifs[vifi].uv_name);

		if (assert_clear(mrt, vifi))
		    change = TRUE;

		continue;
	    }
	}

	if (as->expires <= now) {
	    if (!as->is_winner) {
		if (assert_clear(mrt, vifi))
		    change = TRUE;
		continue;
	    }

	    /* Actions A3, which is Actions A1 sent a second time. */
	    if (!mrt->group || !send_pim_assert(as->source, mrt->group->group, vifi, mrt))
		assert_noinfo(mrt, vifi);
	}
    }

    return change;
}

/*
 * "Current Winner's GenID Changes or NLT Expires" -- the Loser state of both
 * state machines, Actions A5.  The winner's router or interface has gone
 * down and may have come back up, so it no longer knows it won; holding the
 * interface off for the rest of Assert_Time costs up to three minutes of
 * complete loss for nothing.
 */
static void assert_forget_winner(mrtentry_t *mrt, vifi_t vifi, uint32_t addr,
				 const char *why)
{
    struct assert_state *as;

    /* No assert state on any interface, which is the usual answer: a router
     * holds it only where it has contended for a link.  One flag test, so
     * that a neighbor restarting does not cost a walk of every interface of
     * every routing entry to find nothing. */
    if (!mrt || !(mrt->flags & MRTF_ASSERTED))
	return;

    /* And only the interface the neighbor is on.  An Assert from it was
     * received there and nowhere else, so its address cannot be the winner
     * of an election held on another link -- where the same address may
     * well be some other router's, which is what two interfaces numbered
     * out of the same private range look like. */
    as = assert_state(mrt, vifi);
    if (!as || as->winner != addr)
	return;

    if (assert_clear(mrt, vifi)) {
	/* The other ways out of the Loser state each say so, and this one
	 * left no trace at all -- which also made it the one transition of
	 * sec. 4.6 that nothing could be written a test against.  `why`
	 * tells the two events that land here apart: "Current Winner's
	 * GenID Changes" is a router that is already back, "NLT Expires"
	 * is one that is not, and a graceful shutdown reaches the second
	 * through the zero holdtime Hello of cleanup() (src/main.c), so
	 * only a router that was cut off reaches the first at all. */
	IF_DEBUG(DEBUG_PIM_ASSERT)
	    logit(LOG_INFO, 0, "Assert winner %s on %s %s, resuming %s",
		  INET_FMT(addr), uvifs[vifi].uv_name, why,
		  INET_FMT(mrt->group->group));

	change_interfaces(mrt, mrt->incoming, mrt->joined_oifs,
			  mrt->pruned_oifs, mrt->leaves,
			  mrt->asserted_oifs, 0);
    }
}

/*
 * The Assert state of one entry on an interface that has gone out of service,
 * for delete_vif_from_mrt() (src/route.c).  Unconditional, where
 * assert_clear() refuses while this router is the winner: that refusal is
 * there to keep the resend of Actions A3 and the AssertCancel of A4 that a
 * won interface still owes, and an interface the kernel no longer has owes
 * nothing to anybody.  The oif lists are the caller's to recompute, so
 * nothing here ends in change_interfaces().
 */
/*
 * RFC 7761 sec. 4.6.1 and sec. 4.6.2, the Loser state's "RPF_interface(S)
 * stops being I" and "RPF_interface(RP(G)) stops being I", Actions A5: the
 * winner of an election on an interface the entry no longer takes traffic
 * from is not its RPF' any more, and that state goes to NoInfo.  Without
 * this it lasted until its Assert Timer ran out, up to 180 seconds, and
 * was read meanwhile as a downstream loss on what had become an outgoing
 * interface.  Called once mrt->incoming has moved, so that assert_clear()
 * sees a downstream interface and leaves the upstream router, which is the
 * new interface's now, alone.  Returns whether anything was cleared.
 */
int assert_iif_moved(mrtentry_t *mrt, vifi_t old_iif)
{
    if (!mrt || old_iif >= numvifs || old_iif == mrt->incoming)
	return FALSE;

    if (!assert_lost_on(mrt, old_iif))
	return FALSE;

    IF_DEBUG(DEBUG_PIM_ASSERT)
	logit(LOG_DEBUG, 0, "Assert Loser state on %s goes, it is not the RPF interface any more",
	      uvifs[old_iif].uv_name);

    return assert_clear(mrt, old_iif);
}

void assert_vif_gone(mrtentry_t *mrt, vifi_t vifi)
{
    if (!mrt || vifi >= numvifs)
	return;

    PIMD_VIFM_CLR(vifi, mrt->asserted_oifs);
    assert_noinfo(mrt, vifi);
}

void assert_neighbor_gone(vifi_t vifi, uint32_t addr, const char *why)
{
    grpentry_t *grp, *grp_next;
    mrtentry_t *mrt, *mrt_next;

    if (addr == INADDR_ANY_N || vifi >= numvifs)
	return;

    /* Every mrtentry_t is either a group's grp_route or on its mrtlink, so
     * this pair of loops is the whole routing table.  The next pointers are
     * saved because assert_forget_winner() ends in change_interfaces(). */
    for (grp = grplist; grp; grp = grp_next) {
	grp_next = grp->next;
	assert_forget_winner(grp->grp_route, vifi, addr, why);

	for (mrt = grp->mrtlink; mrt; mrt = mrt_next) {
	    mrt_next = mrt->grpnext;
	    assert_forget_winner(mrt, vifi, addr, why);
	}
    }
}

/*
 * One run of a per-interface Assert state machine: sec. 4.6.1's on an (S,G)
 * entry, sec. 4.6.2's on a (*,G) one, `wc` saying which of the two this is.
 * Which transition the message is belongs to assert_decide() in
 * src/pim_assert.c, which reads no state so that test/cbmc/assert.c can
 * prove it; this reads the entry into the view it decides on, and carries
 * out the actions it answers with.
 *
 * `mrt` is the entry this machine reads its metric and its interfaces from.
 * `own` is the entry holding its per-interface state, the same entry except
 * for an (S,G) machine that has no (S,G) entry yet: there the state is
 * NoInfo by definition, the metric and the olist are the ones the (*,G)
 * lends it through inherited_olist(S,G), and an entry of its own is created
 * only once it has Loser state to keep.
 *
 * Returns what assert_rc() makes of the decision -- ASSERT_MOVED if the
 * machine took the message, which is what keeps the (*,G) machine out of
 * it, ASSERT_CANCELLED if the winner's AssertCancel ended a Loser state,
 * which does not -- or ASSERT_REFUSED where the message was
 * this machine's and the state it would have kept had no entry to live on.
 */
static int assert_machine(mrtentry_t *mrt, mrtentry_t *own, vifi_t vifi, int wc,
			  uint32_t src, uint32_t source, uint32_t group,
			  uint32_t assert_preference, uint32_t assert_metric)
{
    struct assert_view view;
    struct assert_state *as;
    struct uvif *v;
    uint32_t jp_value;
    int act, rc;

    if (!mrt)
	return ASSERT_NOTHING;

    v = &uvifs[vifi];
    memset(&view, 0, sizeof(view));
    view.wc = wc;

    /*
     * RFC 7761 sec. 4.6.1 keys the NoInfo-to-Loser transition on
     * AssertTrackingDesired(S,G,I), which is join state, local membership or
     * the interface being upstream -- it says nothing about traffic.  pimd
     * used to require MRTF_KERNEL_CACHE here, and that cache is torn down
     * the moment the oif list empties, which is exactly what losing an
     * assert does: the loser was then deaf to every later Assert on the
     * interface, its winner's resend and the AssertCancel of sec. 4.6.4
     * included, and could only leave the Loser state when its own timer ran
     * out.  Ask whether the interface interests us, which is the question
     * the spec asks.
     */
    view.tracking = (mrt->flags & MRTF_KERNEL_CACHE) ||
	vifi == mrt->incoming ||
	PIMD_VIFM_ISSET(vifi, mrt->joined_oifs) ||
	PIMD_VIFM_ISSET(vifi, mrt->leaves) ||
	PIMD_VIFM_ISSET(vifi, mrt->asserted_oifs);

    /* An interface we lost an Assert on is no longer in `oifs` -- that is
     * what losing does -- so testing `oifs` alone made every later Assert on
     * it unreachable, the AssertCancel of RFC 7761 sec. 4.6.4 included, and
     * left the Loser state with no transition out of it but its own timer.
     * The interface is still downstream while assert state holds it out.
     *
     * An (S,G) machine with no (S,G) entry yet reads that state off the
     * (*,G) it already borrows its metric and its olist from.  Anything
     * narrower leaves it unreachable for as long as the (*,G) is the loser
     * on the interface, which is the one state a last hop router held on
     * the shared tree beside a router on the shortest path tree is in:
     * sec. 4.6.1 gates the NoInfo-to-Loser transition on
     * AssertTrackingDesired(S,G,I), which is join and membership state and
     * says nothing about the outgoing interfaces.
     */
    if (vifi != mrt->incoming &&
	(PIMD_VIFM_ISSET(vifi, mrt->oifs) || assert_lost_on(own ? own : mrt, vifi)))
	view.where = ASSERT_DOWNSTREAM;
    else if (own && own->incoming == vifi)
	view.where = ASSERT_UPSTREAM;
    else
	view.where = ASSERT_ELSEWHERE;

    as = own ? assert_state(own, vifi) : NULL;
    if (as) {
	view.has_state  = TRUE;
	view.winner     = as->winner;
	view.is_winner  = as->is_winner;
	view.win_pref   = as->preference;
	view.win_metric = as->metric;
    }

    view.spt          = (mrt->flags & MRTF_SPT) != 0;
    view.has_upstream = own && own->upstream != NULL;

    /* The local preference and metric, RPT bit included */
    my_assert_metric(mrt, &view.my_pref, &view.my_metric);
    view.my_addr = v->uv_lcl_addr;

    view.src    = src;
    view.pref   = assert_preference;
    view.metric = assert_metric;

    act = assert_decide(&view);
    rc  = assert_rc(act, assert_preference, assert_metric);

    /* Every answer but A1 and a new Loser state downstream reads state the
     * entry holds, so there is an entry: assert_decide() gives them only
     * where `own` has a slot.  Said here for gcc's analyser, which does not
     * see into src/pim_assert.c and found the dereferences below without
     * it. */
    if (!own && act != ASSERT_ACT_SEND && act != ASSERT_ACT_LOSE)
	return ASSERT_NOTHING;

    switch (act) {
	case ASSERT_ACT_SEND:
	    send_pim_assert(source, group, vifi, own ? own : mrt);
	    return rc;

	case ASSERT_ACT_STORE:
	    assert_lost(own, vifi, src, assert_preference, assert_metric);
	    return rc;

	case ASSERT_ACT_CLEAR:
	    if (view.where == ASSERT_UPSTREAM) {
		IF_DEBUG(DEBUG_PIM_ASSERT)
		    logit(LOG_INFO, 0, "Assert winner %s on %s gave up %s, back to the RPF neighbor",
			  INET_FMT(src), v->uv_name,
			  INET_FMT(group));
		assert_clear(own, vifi);

		return rc;
	    }

	    IF_DEBUG(DEBUG_PIM_ASSERT)
		logit(LOG_INFO, 0, "Assert winner %s on %s gave up %s, resuming",
		      INET_FMT(src), v->uv_name,
		      INET_FMT(group));

	    if (assert_clear(own, vifi))
		change_interfaces(own, own->incoming, own->joined_oifs,
				  own->pruned_oifs, own->leaves,
				  own->asserted_oifs, 0);

	    return rc;

	case ASSERT_ACT_LOSE:
	    if (!own) {
		/* Loser state to keep, so the (S,G) machine needs an entry of
		 * its own now.
		 */
		own = find_route(source, group, MRTF_SG, CREATE);
		/* No route to S makes no source tree entry, and sec. 4.6.1's
		 * state needs none: the interface is one the shared tree forwards
		 * S onto, so the entry goes on the shared tree, its incoming
		 * interface and upstream the (*,G)'s */
		if (!own)
		    own = find_route(source, group, MRTF_SG | MRTF_RP, CREATE);
		if (!own) {
		    /* Nowhere to keep it: no unicast route to S, no RP for
		     * the group, or an (S,G) refused for a limit.  The message
		     * is this machine's all the same, it compared metrics and
		     * lost, so it must not go on to the (*,G) machine: that
		     * one would record one source's loss as the group's and
		     * take the interface out of the olist every other source
		     * of G inherits from it.  Measured on the assert-recover
		     * scenario of test/lab.sh, one run in five: a renumbered
		     * interface leaves the route to a source on that segment
		     * unresolvable for a moment, and the DR then stopped
		     * forwarding the group for Assert_Time over an Assert
		     * naming a source it was not forwarding at all.
		     */
		    IF_DEBUG(DEBUG_PIM_ASSERT)
			logit(LOG_DEBUG, 0, "Lost the Assert for (%s,%s) on %s, no (S,G) to keep it on",
			      INET_FMT(source),
			      INET_FMT(group), v->uv_name);

		    return ASSERT_REFUSED;
		}

		if (own->flags & MRTF_NEW) {
		    own->flags &= ~MRTF_NEW;
		    /* TODO: XXX: The spec doesn't say what entry timer value
		     * to use when the routing entry is created because of
		     * asserts.
		     */
		    SET_TIMER(own->entry_timer, PIM_DATA_TIMEOUT);
		}
	    }

	    /* "I am Assert Loser" on this interface.  The interface leaves
	     * the olist with it, which is lost_assert(S,G,I) of sec. 4.6.5 as
	     * pimd spells it.
	     */
	    PIMD_VIFM_SET(vifi, own->asserted_oifs);
	    assert_lost(own, vifi, src, assert_preference, assert_metric);

	    /* TODO: XXX: check that the timer of all affected routing entries
	     * has been restarted.
	     */
	    change_interfaces(own,
			      own->incoming,
			      own->joined_oifs,
			      own->pruned_oifs,
			      own->leaves,
			      own->asserted_oifs, 0);

	    return rc;

	case ASSERT_ACT_FOLLOW:
	    /* Held even where it is the router the routing table names, so
	     * that a later, inferior Assert from another router is measured
	     * against it rather than against nothing.
	     */
	    assert_lost(own, vifi, src, assert_preference, assert_metric);

	    /* Actions A6, the (S,G) machine's way out of NoInfo here, end
	     * "If (I is RPF_interface(S)) AND (UpstreamJPState(S,G) == Joined)
	     * set SPTbit(S,G) to TRUE".  update_sptbit() asks exactly that,
	     * its last alternative being the Loser state just stored; pimd
	     * used to ask it only when data from S reached it, so without
	     * data the entry stayed an RPT forwarder. */
	    if (!wc && view.winner == 0) {
		int spt = own->flags & MRTF_SPT;

		/* PruneDesired(S,G,rpt) can go true with the bit, wherever
		 * RPF'(*,G) is not RPF'(S,G), and sec. 4.5.7, Figure 7, sends
		 * the Prune(S,G,rpt) there and then.  Where the winner is
		 * already the upstream nothing below fires the Join Timer, and
		 * the Prune waited for the next Join(*,G). */
		update_sptbit(own, vifi);
		if (!spt && (own->flags & MRTF_SPT))
		    jp_timer_fire(own);
	    }

	    if (own->upstream == find_pim_nbr_on_vif(vifi, src))
		return rc;

	    own->upstream = find_pim_nbr_on_vif(vifi, src);
	    assert_rpt_follow(own);

	    /* RFC 7761 sec. 4.5.5, "RPF'(S,G) changes due to an Assert": "If
	     * the Join Timer is set to expire in more than t_override seconds,
	     * reset it so that it expires after t_override seconds."  Our
	     * downstream receivers are behind the assert winner now, and it
	     * does not know about them until we say so; waiting for the
	     * periodic Join left them without the group for up to a whole
	     * period.
	     */
	    jp_value = jp_override_timeout(vifi);
	    if (jp_timer_left(own) > jp_value)
		jp_timer_set(own, jp_value);

	    return rc;

	default:
	    return rc;
    }
}

int receive_pim_assert(uint32_t src, uint32_t dst, char *msg, size_t len)
{
    vifi_t vifi;
    pim_sg_msg_t as;
    uint32_t source, group;
    mrtentry_t *sg, *wc;
    struct uvif *v;
    uint32_t assert_preference;
    uint32_t assert_metric;
    int held, rc;

    (void)dst;

    vifi = find_vif_direct(src);
    if (vifi == NO_VIF) {
	/* Either a local vif or somehow received PIM_ASSERT from
	 * non-directly connected router. Ignore it.
	 */
	if (local_address(src) == NO_VIF) {
	    IF_DEBUG(DEBUG_PIM_ASSERT)
		logit(LOG_INFO, 0, "Ignoring PIM_ASSERT from non-directly connected router %s",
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

    /* RFC 7761 sec. 4.6: an Assert from an address we have had no PIM Hello
     * from is discarded without further processing.  Otherwise any host on
     * the LAN can win an election it is not even taking part in.
     */
    if (!pim_nbr_accepted(vifi, src)) {
	IF_DEBUG(DEBUG_PIM_ASSERT)
	    logit(LOG_NOTICE, 0, "Ignoring Assert from %s on %s, not in its accept-nbr-from list",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    if (!find_pim_nbr_on_vif(vifi, src)) {
	IF_DEBUG(DEBUG_PIM_ASSERT)
	    logit(LOG_NOTICE, 0, "Ignoring Assert from %s on %s, no PIM Hello seen from it",
		  INET_FMT(src), v->uv_name);

	return FALSE;
    }

    /* Every bound is pim_parse_assert()'s, src/pim_parse.c */
    switch (pim_parse_assert(msg, len, &as)) {
	case PIM_SG_SHORT:
	    IF_DEBUG(DEBUG_PIM_ASSERT)
		logit(LOG_NOTICE, 0, "Too short Assert message (%zu bytes) from %s on %s",
		      len, INET_FMT(src), v->uv_name);
	    return FALSE;

	case PIM_SG_FAMILY:
	    IF_DEBUG(DEBUG_PIM_ASSERT)
		logit(LOG_NOTICE, 0, "Ignoring Assert from %s on %s, an encoded address is not IPv4",
		      INET_FMT(src), v->uv_name);
	    return FALSE;

	default:
	    break;
    }

    /* Get the metric related info */
    assert_preference = as.preference;
    assert_metric     = as.metric;

    source = as.source;
    group  = as.group;

    IF_DEBUG(DEBUG_PIM_ASSERT)
	logit(LOG_INFO, 0, "Received PIM ASSERT from %s for group %s and source %s",
	      INET_FMT(src), INET_FMT(group),
	      INET_FMT(source));

    /*
     * Both addresses are attacker input and both are about to be used as
     * routing table keys, the find_route(..., CREATE) in assert_machine()
     * included.  Every other receive_*() in this file screens them before
     * that point -- receive_pim_register() at the inner header,
     * receive_pim_join_prune() once per group and once per source -- and
     * this one did not, so an Assert could seed an entry on a group that is
     * not multicast at all, or on a loopback, class E or multicast
     * "source", and hand those on to set_incoming() and k_chg_mfc().
     *
     * A (*,G) Assert carries a zero source, RFC 7761 sec. 4.9.6, which is
     * not a host address and has to stay allowed: it is what tells
     * receive_pim_assert() below that there is no (S,G) machine to run.
     */
    if (!IN_MULTICAST(ntohl(group))) {
	IF_DEBUG(DEBUG_PIM_ASSERT)
	    logit(LOG_NOTICE, 0, "Ignoring Assert from %s on %s, %s is not a multicast group",
		  INET_FMT(src), v->uv_name,
		  INET_FMT(group));

	return FALSE;
    }

    if (source != INADDR_ANY_N && !inet_valid_host(source)) {
	IF_DEBUG(DEBUG_PIM_ASSERT)
	    logit(LOG_NOTICE, 0, "Ignoring Assert from %s on %s, %s is not a valid source",
		  INET_FMT(src), v->uv_name,
		  INET_FMT(source));

	return FALSE;
    }

    /*
     * Sec. 4.6 defines two Assert state machines, an (S,G) one and a (*,G)
     * one, and sec. 4.6.2 fixes the order they run in: the message is
     * matched against the (S,G) machine first, and reaches the (*,G) one
     * only if the (S,G) machine is in NoInfo both before and after -- an
     * Assert that moved it belongs to that machine alone.  A (*,G) Assert
     * carries the source of the data packet that triggered it or zero,
     * sec. 4.9.6, and with zero there is no (S,G) machine to run at all.
     *
     * pimd used to pick one entry for both machines, the longest match
     * preferring one with a kernel cache, and run a single election on it,
     * so a router holding both (S,G) and (*,G) state for a group could keep
     * assert state for only one of the two per interface.
     */
    wc = find_route(INADDR_ANY_N, group, MRTF_WC, DONT_CREATE);
    sg = source != INADDR_ANY_N
	? find_route(source, group, MRTF_SG, DONT_CREATE)
	: NULL;

    if (source != INADDR_ANY_N) {
	/* NoInfo before the message is the other half of what sec. 4.6.2
	 * asks: state we already hold on this interface keeps the (*,G)
	 * machine out even where this message changes nothing. */
	held = sg && (assert_lost_on(sg, vifi) || assert_winner_is_me(sg, vifi));

	rc = assert_machine(sg ? sg : wc, sg, vifi, FALSE, src, source, group,
			    assert_preference, assert_metric);

	/* The ordering of sec. 4.6.2, and the one exception pimd makes to
	 * it: see assert_wc_may_run() in src/pim_assert.c */
	if (!assert_wc_may_run(held, rc))
	    return TRUE;
    }

    assert_machine(wc, wc, vifi, TRUE, src, source, group,
		   assert_preference, assert_metric);

    return TRUE;
}


/* The wire half, shared by an Assert and the AssertCancel that is one with
 * an infinite metric, sec. 4.6.4. */
static int assert_send(uint32_t source, uint32_t group, vifi_t vifi,
		       uint32_t preference, uint32_t metric)
{
    struct pim_writer w;
    uint8_t *start;

    /* Don't send assert if the outgoing interface a tunnel or register vif */
    /* TODO: XXX: in the code above asserts are accepted over VIFF_TUNNEL.
     * Check if anything can go wrong if asserts are accepted and/or
     * sent over VIFF_TUNNEL.
     */
    if (vifi >= numvifs || (uvifs[vifi].uv_flags & (VIFF_REGISTER | VIFF_TUNNEL)))
	return FALSE;

    hello_before_send(vifi);
    start = pim_body_writer(&w);
    if (!pim_encode_assert(&w, group, source, preference, metric))
	return pim_body_overrun("Assert");

    IF_DEBUG(DEBUG_PIM_ASSERT)
	logit(LOG_INFO, 0, "Send PIM ASSERT%s from %s for group %s and source %s",
	      metric == PIM_ASSERT_INFINITE_METRIC ? " CANCEL" : "",
	      INET_FMT(uvifs[vifi].uv_lcl_addr),
	      INET_FMT(group),
	      INET_FMT(source));

    send_pim(pim_send_buf, uvifs[vifi].uv_lcl_addr, allpimrouters_group,
	     PIM_ASSERT, pim_writer_used(&w, start));

    return TRUE;
}

/*
 * Actions A1 of RFC 7761 sec. 4.6.1 and sec. 4.6.2, and Actions A3, which
 * is the same message sent again: whoever sends an Assert on an interface
 * claims it, so record ourselves as the winner there and arm the timer that
 * makes us resend before the losers give the interface back.
 */
int send_pim_assert(uint32_t source, uint32_t group, vifi_t vifi, mrtentry_t *mrt)
{
    uint32_t local_preference;
    uint32_t local_metric;

    my_assert_metric(mrt, &local_preference, &local_metric);

    if (!assert_send(source, group, vifi, local_preference, local_metric))
	return FALSE;

    assert_won(mrt, vifi, source, local_preference, local_metric);

    return TRUE;
}


/* Return TRUE if the local win, otherwise FALSE */
/*
 * RFC 7761 sec. 4.6.1, my_assert_metric(): an Assert may only carry the
 * shortest path tree metric, the one with the RPT bit clear, when
 * CouldAssert(S,G,I) holds, and that in turn requires SPTbit(S,G) to be
 * set.  Everything else forwarding the group has to assert as an RPT
 * forwarder, with the metric towards the RP and the bit set, so that a
 * neighbor which really is on the shortest path tree beats it on the bit
 * before either metric or address is looked at.
 *
 * MRTF_SPT is that SPTbit: process_cache_miss() and process_wrong_iif()
 * (src/route.c) set it once an (S,G) iif or upstream router differs from
 * the (*,G) the entry was built under, i.e. once we really did leave the
 * shared tree.  The (S,G) that a cache miss creates underneath a (*,G)
 * keeps it clear, and must not claim a tree it never joined: doing so used
 * to hand it a tie on preference and metric and let the address tiebreak
 * decide an election the spec had already answered.
 */
/*
 * spt_assert_metric(S,I), sec. 4.6.3: MRIB.pref(S)/MRIB.metric(S), so it
 * comes off the source entry rather than off this entry -- what the unicast
 * routing table says, never a value another router asserted at us.  It is
 * what we would assert with once SPTbit(S,G) is set, which is why
 * lost_assert() below weighs a winner against it.
 */
static void spt_assert_metric(mrtentry_t *mrt, uint32_t *preference, uint32_t *metric)
{
    if (mrt->source) {
	*preference = mrt->source->preference & ~PIM_ASSERT_RPT_BIT;
	*metric     = mrt->source->metric;

	return;
    }

    *preference = mrt->preference & ~PIM_ASSERT_RPT_BIT;
    *metric     = mrt->metric;
}

static void my_assert_metric(mrtentry_t *mrt, uint32_t *preference, uint32_t *metric)
{
    mrtentry_t *mrp = NULL;

    if (mrt->flags & MRTF_SPT) {
	spt_assert_metric(mrt, preference, metric);

	return;
    }

    /* rpt_assert_metric(G,I) is MRIB.pref(RP(G))/MRIB.metric(RP(G)), for the
     * same reason.  On an (S,G) that never left the shared tree that is the
     * RP's metric, not that of the entry we happen to be forwarding off. */
    if (mrt->group && mrt->group->active_rp_grp && mrt->group->active_rp_grp->rp) {
	rpentry_t *rp = mrt->group->active_rp_grp->rp->rpentry;

	*preference = rp->preference | PIM_ASSERT_RPT_BIT;
	*metric     = rp->metric;

	return;
    }

    if (mrt->group)
	mrp = mrt->group->grp_route;

    /* An (S,G) of a group no RP covers, without SPTbit: no (*,G), so
     * neither CouldAssert(S,G,I) nor CouldAssert(*,G,I) holds, and sec.
     * 4.6.3 has my_assert_metric be infinite_assert_metric().  It used to be
     * the entry's own metric with the RPT bit, a shared tree it is not on.
     * Not reachable in practice: such an entry sets SPTbit on its first
     * packet, sec. 4.2.2 -- different_iif holds with no RP -- so it never
     * forwards, nor asserts, without it. */
    if (!mrp) {
	*preference = PIM_ASSERT_INFINITE_PREFERENCE;
	*metric     = PIM_ASSERT_INFINITE_METRIC;
	return;
    }

    *preference = mrp->preference | PIM_ASSERT_RPT_BIT;
    *metric     = mrp->metric;
}


/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
