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
 *  $Id: igmp_proto.c,v 1.15 2001/09/10 20:31:36 pavlin Exp $
 */
/*
 * Part of this program has been derived from mrouted.
 * The mrouted program is covered by the license in the accompanying file
 * named "LICENSE.mrouted".
 *
 * The mrouted program is COPYRIGHT 1989 by The Board of Trustees of
 * Leland Stanford Junior University.
 *
 */

#include "defs.h"
#include "autorp.h"		/* The two groups Auto-RP itself uses */

typedef struct {
    vifi_t  vifi;
    struct listaddr *g;
    pim_addr_t source; /* Source for SSM */
    int q_time; /* IGMP Code */
    int q_len; /* Data length */
} cbk_t;


/*
 * Forward declarations.
 */
static void DelVif       (void *arg);
static int SetTimer      (vifi_t vifi, struct listaddr *g, pim_addr_t source, int delay);
static void arm_membership_timer(vifi_t vifi, struct listaddr *g, struct listaddr *s, pim_addr_t source);
static int SetVerTimer   (vifi_t vifi, struct listaddr *g);
static int DeleteTimer   (int id);
static void SendQuery    (void *arg);
static int SetQueryTimer (struct listaddr *g, vifi_t vifi, int to_expire, int q_time, int q_len);
static uint32_t igmp_group_membership_timeout(void);
static int group_accepted_on (struct uvif *v, pim_addr_t group);

/* The querier timeout depends on the configured query interval */
uint32_t igmp_query_interval  = IGMP_QUERY_INTERVAL;
uint32_t igmp_querier_timeout = IGMP_OTHER_QUERIER_PRESENT_INTERVAL;


/*
 * May a host on this interface join $2?  The list is a list of group
 * prefixes from igmp-accept-groups, and an empty one accepts everything,
 * which is what a pimd.conf without the keyword leaves.
 *
 * Two groups are never filtered, whatever the list says: 224.0.1.39 and
 * 224.0.1.40 are Auto-RP's own, and the routers of a domain -- pimd
 * included -- join them to hear the Announcements and the Discovery.
 * Refusing a neighbour's membership for those is refusing to carry the
 * protocol through this router, which is not what an operator naming the
 * groups its hosts may join is asking for.  The link local groups below
 * 224.0.0.255 need no exception: accept_group_report() returns before
 * this for them.
 */
static int group_accepted_on(struct uvif *v, pim_addr_t group)
{
    struct vif_acl *acl;

    if (!v->uv_grp_acl)
	return TRUE;

#if PIM_IPV == 4
    if (addr_eq(group, htonl(AUTORP_ANNOUNCE_GROUP)) || addr_eq(group, htonl(AUTORP_DISCOVERY_GROUP)))
	return TRUE;
#endif

    for (acl = v->uv_grp_acl; acl; acl = acl->acl_next) {
	if (addr_eq(addr_and(group, acl->acl_mask), acl->acl_addr))
	    return TRUE;
    }

    return FALSE;
}

/*
 * A membership can be held with no routing entry behind it, and until this
 * ran nothing ever came back to it: the host's next report was the only
 * repair, up to a whole query interval, 125 seconds, away.  Two ways in, and
 * a caller for each.
 *
 * add_leaf() builds (*,G) state only for a group that maps to an RP, so a
 * report for a group with none is recorded in uv_groups and goes no further.
 * RFC 7761 sec. 4.5.6 has JoinDesired(*,G) follow immediate_olist(*,G),
 * local members included, the moment RP(G) exists.  A router that has just
 * started is in exactly that position: its startup query draws the reports
 * within seconds, and the RP set can take a Bootstrap period longer to
 * arrive.  So add_rp_grp_entry() calls this when a group range gains an RP.
 *
 * The other way in wants no RP at all.  find_route() cannot build an entry
 * for a source whose RPF neighbour is not a PIM neighbour yet --
 * create_srcentry() (src/mrt.c) refuses while set_incoming() has nobody to
 * make the upstream -- so a report that arrives before the first Hello from
 * the router towards the source leaves the membership with nothing behind
 * it.  So receive_pim_hello() calls this when an adjacency comes up.
 *
 * Every membership is offered to add_leaf() again, which ignores the ones it
 * already holds, and an SSM group is offered one per source, a source being
 * what such a membership names and what (S,G) state is built from.  From a
 * zero-delay callout rather than at once, because a caller can be in the
 * middle of parsing a Bootstrap or a Hello, and the Joins a new leaf sends
 * would go out through the same send buffer.
 */
static void resync_leaves(void *arg __attribute__((unused)))
{
    struct listaddr *g;
    struct uvif *v;
    vifi_t vifi;

    for (vifi = 0, v = uvifs; vifi < numvifs; vifi++, v++) {
	if (v->uv_flags & (VIFF_DOWN | VIFF_DISABLED | VIFF_REGISTER))
	    continue;

	for (g = v->uv_groups; g; g = g->al_next) {
	    if (IN_PIM_SSM_RANGE(g->al_addr)) {
		struct listaddr *s;

		for (s = g->al_sources; s; s = s->al_next)
		    add_leaf(vifi, s->al_addr, g->al_addr);

		continue;
	    }

	    add_leaf(vifi, ADDR_ANY, g->al_addr);
	}
    }
}

void igmp_resync_leaves(void)
{
    timer_set_ms(0, resync_leaves, NULL);
}

/*
 * A query to @dst about @group, ADDR_ANY for a general one: IGMPv3's where
 * @datalen is 4, and the version before where it is 0.  In MLD that is the
 * interface's to say and not the group's, RFC 3810 sec. 8.3.2: an MLDv1 query
 * would send every host of the link back to MLDv1.
 */
static void send_query(struct uvif *v, pim_addr_t dst, pim_addr_t group, int code, int datalen)
{
#if PIM_IPV == 4
    send_igmp(igmp_send_buf, v->uv_lcl_addr, dst, IGMP_MEMBERSHIP_QUERY, code, group, datalen);
#else
    (void)datalen;
    send_mld_query(v, dst, group, code, (v->uv_flags & VIFF_IGMPV2) ? 1 : 2);
#endif
}

/*
 * Send group membership queries on that interface if I am querier.
 */
void query_groups(struct uvif *v)
{

    if (v->uv_stquery_cnt)
	v->uv_stquery_cnt--;
    if (v->uv_stquery_cnt)
	v->uv_gq_timer = igmp_query_interval / 4;
    else
	v->uv_gq_timer = igmp_query_interval;

    if (v->uv_flags & VIFF_QUERIER) {
	int datalen;
	int code;

	/* IGMPv2 and v3 */
	code = IGMP_MAX_HOST_REPORT_DELAY * IGMP_TIMER_SCALE;

	/*
	 * IGMP version to use depends on the compatibility mode of the
	 * interface, which may channge at runtime depending on version
	 * of the end devices on a segment.
	 */
	if (v->uv_flags & VIFF_IGMPV2) {
	    /*
	     * RFC 3376: When in IGMPv2 mode, routers MUST send Periodic
	     *           Queries truncated at the Group Address field
	     *           (i.e., 8 bytes long)
	     */
	    datalen = 0;
	} else {
	    /*
	     * RFC 3376: Length determines v3 or v2 query
	     */
	    datalen = 4;
	}

	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "Sending " GMP_NAME " v%d query on %s",
		  GMP_VERSION(datalen == 4 ? 3 : 2), v->uv_name);

	send_query(v, allhosts_group, ADDR_ANY, code, datalen);
    }

}


/*
 * Process an incoming host membership query
 */
void accept_membership_query(int ifi, pim_addr_t src, pim_addr_t dst, pim_addr_t group, int tmo, int igmp_version)
{
    vifi_t vifi;
    struct uvif *v;

    (void)dst;

    /* Ignore my own membership query */
    if (local_address(src) != NO_VIF)
	return;

    /* TODO: modify for DVMRP?? */
    if ((vifi = find_vif(ifi)) == NO_VIF &&
	 (vifi = find_vif_direct(src)) == NO_VIF) {
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_INFO, 0, "Ignoring group membership query from non-adjacent host %s",
		  INET_FMT(src));
	return;
    }

    v = &uvifs[vifi];

    /* Do not accept messages of higher version than current
     * compatibility mode as specified in RFC 3376 - 7.3.1
     */
    if (v->uv_querier) {
	int mode = (v->uv_flags & VIFF_IGMPV2) ? 2 : 3;

	if (igmp_version > mode) {
	    int i;

	    /*
	     * Exponentially back-off warning rate
	     */
	    i = ++v->uv_igmp_warn;
	    while (i && !(i & 1))
		i >>= 1;
	    if (i == 1)
		logit(LOG_WARNING, 0, "Received " GMP_NAME " v%d query from %s on %s,"
		      " but interface is in " GMP_NAME " v%d network compatibility mode",
		      GMP_VERSION(igmp_version), INET_FMT(src),
		      v->uv_name, GMP_VERSION(mode));
	    return;
	}
    }

    if (!v->uv_querier || !addr_eq(v->uv_querier->al_addr, src)) {
	pim_addr_t cur = v->uv_querier ? v->uv_querier->al_addr : v->uv_lcl_addr;

	/*
	 * This might be:
	 * - A query from a new querier, with a lower source address
	 *   than the current querier (who might be me)
	 * - A query from a new router that just started up and doesn't
	 *   know who the querier is.
	 * - A proxy query (source address 0.0.0.0), never wins elections
	 */
	if (addr_is_any(src)) {
	    logit(LOG_DEBUG, 0, "Ignoring proxy query on %s", v->uv_name);
	    return;
	}

	if (addr_gt(cur, src)) {
	    IF_DEBUG(DEBUG_IGMP) {
		logit(LOG_DEBUG, 0, "new querier %s (was %s) on %s", INET_FMT(src),
		      v->uv_querier ? INET_FMT(v->uv_querier->al_addr) : "me",
		      v->uv_name);
	    }

	    if (!v->uv_querier) {
		v->uv_querier = calloc(1, sizeof(struct listaddr));
		if (!v->uv_querier) {
		    logit(LOG_ERR, 0, "%s(): out of memory", __func__);
		    return;
		}

		v->uv_querier->al_next = (struct listaddr *)NULL;
		v->uv_querier->al_timer = 0;
		v->uv_querier->al_timerid = 0;
		v->uv_querier->al_query = 0;

		v->uv_flags &= ~VIFF_QUERIER;
	    }
	    v->uv_querier->al_addr = src;
	    time(&v->uv_querier->al_ctime);
	}
    }

    /*
     * Reset the timer since we've received a query.
     */
    if (v->uv_querier && addr_eq(src, v->uv_querier->al_addr))
	v->uv_querier->al_timer = 0;

    /*
     * If this is a Group-Specific query which we did not source,
     * we must set our membership timer to [Last Member Query Count] *
     * the [Max Response Time] in the packet.
     */
    if (!addr_is_any(group) && !addr_eq(src, v->uv_lcl_addr)) {
	struct listaddr *g;

	IF_DEBUG(DEBUG_IGMP) {
	    logit(LOG_DEBUG, 0, "Group-specific membership query for %s from %s on vif %d, timer %d",
		  INET_FMT(group), INET_FMT(src), vifi, tmo);
	}

	for (g = v->uv_groups; g != NULL; g = g->al_next) {
	    if (addr_eq(group, g->al_addr) && g->al_query == 0) {
		/* setup a timeout to remove the group membership */
		if (g->al_timerid)
		    g->al_timerid = DeleteTimer(g->al_timerid);

		g->al_timer = IGMP_LAST_MEMBER_QUERY_COUNT * tmo / IGMP_TIMER_SCALE;
		/* use al_query to record our presence in last-member state */
		g->al_query = -1;
		g->al_timerid = SetTimer(vifi, g, ADDR_ANY, g->al_timer);
		IF_DEBUG(DEBUG_IGMP) {
		    logit(LOG_DEBUG, 0, "Timer for grp %s on vif %d set to %u",
			  INET_FMT(group), vifi, g->al_timer);
		}
		break;
	    }
	}
    }
}


/*
 * Process an incoming group membership report.
 */
void accept_group_report(int ifi, pim_addr_t igmp_src, pim_addr_t ssm_src, pim_addr_t group, int igmp_report_type)
{
    vifi_t vifi;
    struct uvif *v;
    struct listaddr *g;
    struct listaddr *s = NULL;
    char src_str[MAX_INET_BUF_LEN], ssm_str[MAX_INET_BUF_LEN], grp_str[MAX_INET_BUF_LEN];

    inet_fmt(igmp_src, src_str, sizeof(src_str));
    inet_fmt(ssm_src, ssm_str, sizeof(ssm_str));
    inet_fmt(group, grp_str, sizeof(grp_str));

    /* Do not filter LAN scoped groups */
    if (addr_is_local_group(group)) { /* group <= 224.0.0.255? */
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "    %-16s LAN scoped group, skipping.", grp_str);
	return;
    }

    /* An IGMPv1 or v2 report carries no source list, and a group in the SSM
     * range has no any-source membership to report: RFC 4607's service
     * model has no meaning for one, and RFC 4604 has an IGMPv3 EXCLUDE for
     * such a group ignored for the same reason, which accept_membership_report()
     * below already does.
     *
     * Acting on one was worse than useless.  accept_group_report() takes the
     * source of an SSM membership as an argument and igmp.c passes the IP
     * destination of the report, which for these versions is the group
     * itself, so the membership went in under a source that is a multicast
     * address: add_leaf() asked for an (S,G) with it, and find_route() let
     * it through because the valid host test is waived inside the SSM range.
     * The router was left holding a (232.1.1.1,232.1.1.1) entry, an RPF
     * lookup for a class D address behind it -- which a default route
     * answers like any other -- and, if that landed on a PIM neighbor, an
     * upstream router to send a Join naming a multicast source to.  A v2
     * Leave did not undo it either: that path matches the stored source
     * against the message's destination, 224.0.0.2 for a Leave.
     */
    if (IN_PIM_SSM_RANGE(group) &&
	(igmp_report_type == IGMP_V1_MEMBERSHIP_REPORT ||
	 igmp_report_type == IGMP_V2_MEMBERSHIP_REPORT)) {
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "    %-16s any-source report for an SSM group, ignoring.", grp_str);
	return;
    }

    if ((vifi = find_vif(ifi)) == NO_VIF &&
	 (vifi = find_vif_direct(igmp_src)) == NO_VIF) {
	IF_DEBUG(DEBUG_IGMP) {
	    logit(LOG_INFO, 0, "Ignoring group membership report from non-adjacent host %s",
		  INET_FMT(igmp_src));
	}
	return;
    }

    IF_DEBUG(DEBUG_IGMP)
	logit(LOG_DEBUG, 0, "%s(): igmp_src %s ssm_src %s group %s report_type %i",
	      __func__, src_str, ssm_str, grp_str, igmp_report_type);

    v = &uvifs[vifi];

    /*
     * And whether a host on this link may join this group at all.  Not the
     * `scoped' boundary of RFC 2365, which is about where the traffic may
     * go: that one drops the packets and keeps the membership, so the
     * state and the shared tree a host asked for are built either way.
     * An empty list accepts every group.
     */
    if (!group_accepted_on(v, group)) {
	if (!v->uv_grp_warn) {
	    logit(LOG_WARNING, 0, "Refusing " GMP_NAME " membership for %s from %s on %s"
		  " (" GMP_KEYWORD "-accept-groups in %s says which groups are taken)",
		  grp_str, src_str, v->uv_name, config_file);
	    v->uv_grp_warn = 1;
	}

	return;
    }

    /*
     * Look for the group in our group list; if found, reset its timer.
     */
    for (g = v->uv_groups; g != NULL; g = g->al_next) {
	if (addr_eq(group, g->al_addr)) {
	    int old_report = 0;

	    if (igmp_report_type == IGMP_V1_MEMBERSHIP_REPORT) {
		old_report = 1;

		if (g->al_pv > 1) {
		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "Change IGMP compatibility mode to v1 for group %s", grp_str);
		    g->al_pv = 1;
		}
	    } else if (igmp_report_type == IGMP_V2_MEMBERSHIP_REPORT) {
		old_report = 1;

		if (g->al_pv > 2) {
		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "Change " GMP_NAME " compatibility mode to v%d for group %s",
			      GMP_VERSION(2), grp_str);
		    g->al_pv = 2;
		}
	    }

	    g->al_reporter = igmp_src;

	    /** delete old timers, set a timer for expiration **/
	    if (g->al_query)
		g->al_query = DeleteTimer(g->al_query);

	    /* Reset timer for switching version back every time an older version report is received */
	    if (g->al_pv < 3 && old_report) {
		if (g->al_versiontimer)
			g->al_versiontimer = DeleteTimer(g->al_versiontimer);

		g->al_versiontimer = SetVerTimer(vifi, g);
	    }

	    /* Find source */
	    if (IN_PIM_SSM_RANGE(group)) {
		int num = 0;

		for (s = g->al_sources; s; s = s->al_next) {
		    num++;
		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "%s(): Seek source %s, curr=%s", __func__,
			      INET_FMT(ssm_src),
			      INET_FMT(s->al_addr));
		    if (addr_eq(ssm_src, s->al_addr)) {
			IF_DEBUG(DEBUG_IGMP)
			    logit(LOG_DEBUG, 0, "%s(): Source found", __func__);
			break;
		    }
		}
		if (!s) {
		    /* A source is a membership, a timer and an (S,G) entry
		     * of its own, all of it created by a report anyone on
		     * the LAN can send.  Nothing in RFC 3376 bounds how many
		     * sources a group may name, so pimd has to. */
		    if (num >= IGMP_MAX_SOURCES) {
			logit(LOG_INFO, 0, "Ignoring source %s for group %s from %s, already"
			      " holding the %d source limit", ssm_str, grp_str, src_str, IGMP_MAX_SOURCES);
			return;
		    }

		    /* Add new source */
		    s = calloc(1, sizeof(struct listaddr));
		    if (!s) {
			logit(LOG_ERR, errno, "%s(): Ran out of memory", __func__);
			return;
		    }
		    s->al_addr = ssm_src;
		    s->al_next = g->al_sources;
		    g->al_sources = s;

		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "%s(): Source %s added to g:%p", __func__, ssm_str, g);
		}
	    }

	    arm_membership_timer(vifi, g, s, ssm_src);

	    /* TODO: might need to add a check if I am the forwarder??? */
	    /* if (v->uv_flags & VIFF_DR) */
	    if (IN_PIM_SSM_RANGE(group)) {
		IF_DEBUG(DEBUG_IGMP)
		    logit(LOG_INFO, 0, "Add leaf (%s,%s)", src_str, grp_str);
		add_leaf(vifi, ssm_src, group);
	    } else {
		IF_DEBUG(DEBUG_IGMP)
		    logit(LOG_INFO, 0, "Add leaf (*,%s)", grp_str);
		add_leaf(vifi, ADDR_ANY, group);
	    }
	    break;
	}
    }

    /*
     * If not found, add it to the list and update kernel cache.
     */
    if (!g) {
	g = calloc(1, sizeof(struct listaddr));
	if (!g) {
	    logit(LOG_ERR, errno, "%s(): Ran out of memory", __func__);
	    return;
	}

	g->al_addr = group;
	if (igmp_report_type == IGMP_V1_MEMBERSHIP_REPORT) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "Change IGMP compatibility mode to v1 for group %s", grp_str);
	    g->al_pv = 1;
	} else if (igmp_report_type == IGMP_V2_MEMBERSHIP_REPORT) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "Change " GMP_NAME " compatibility mode to v%d for group %s",
			      GMP_VERSION(2), grp_str);
	    g->al_pv = 2;
	} else {
	    g->al_pv = 3;
	}

	/* Add new source */
	if (IN_PIM_SSM_RANGE(group)) {
	    s = calloc(1, sizeof(struct listaddr));
	    if (!s) {
		/* g is not on v->uv_groups yet, so this is the one path
		 * out of here that has to give it back.  logit(LOG_ERR)
		 * exits, except in a tree configured
		 * --disable-exit-on-error -- which is what the fuzz
		 * harnesses are built as, and there this returns. */
		logit(LOG_ERR, errno, "%s(): Ran out of memory", __func__);
		free(g);
		return;
	    }
	    s->al_addr = ssm_src;
	    s->al_next = g->al_sources;
	    g->al_sources = s;
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "%s(): Source %s added to new g:%p", __func__, ssm_str, g);
	}

	/** set a timer for expiration **/
	g->al_query     = 0;
	g->al_reporter  = igmp_src;
	arm_membership_timer(vifi, g, s, ssm_src);

	/* Set timer for swithing version back if an older version report is received */
	if (g->al_pv < 3)
	    g->al_versiontimer = SetVerTimer(vifi, g);

	g->al_next      = v->uv_groups;
	v->uv_groups    = g;
	time(&g->al_ctime);

	/* TODO: might need to add a check if I am the forwarder??? */
	/* if (v->uv_flags & VIFF_DR) */
	if (IN_PIM_SSM_RANGE(group)) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_INFO, 0, "SSM group order from  %s (%s,%s)", src_str, ssm_str, grp_str);
	    add_leaf(vifi, ssm_src, group);
	} else {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_INFO, 0, "ASM group order from  %s (*,%s)", src_str, grp_str);
	    add_leaf(vifi, ADDR_ANY, group);
	}
    }
}


/* How long the other members of a link have to answer a leave */
#define LEAVE_TIMEOUT (IGMP_LAST_MEMBER_QUERY_INTERVAL * (IGMP_LAST_MEMBER_QUERY_COUNT + 1))

/*
 * A host leaves @source of the SSM group @g, or every source of it where that
 * is ADDR_ANY, as a TO_IN({}) has it.  Each goes when its timer runs out, which
 * the report of another member, arm_membership_timer(), puts off.  Returns how
 * many had not been left already.
 */
static int expire_sources(vifi_t vifi, struct listaddr *g, pim_addr_t source)
{
    struct listaddr *s;
    int num = 0;

    for (s = g->al_sources; s; s = s->al_next) {
	if (!addr_is_any(source) && !addr_eq(source, s->al_addr))
	    continue;
	if (s->al_timer <= LEAVE_TIMEOUT)
	    continue;

	if (s->al_timerid)
	    s->al_timerid = DeleteTimer(s->al_timerid);
	s->al_timer = LEAVE_TIMEOUT;
	s->al_timerid = SetTimer(vifi, g, s->al_addr, s->al_timer);
	num++;
    }

    return num;
}

/* TODO: send PIM prune message if the last member? */
void accept_leave_message(int ifi, pim_addr_t src, pim_addr_t dst, pim_addr_t group)
{
    vifi_t vifi;
    struct uvif *v;
    struct listaddr *g;
    char src_str[MAX_INET_BUF_LEN], dst_str[MAX_INET_BUF_LEN], grp_str[MAX_INET_BUF_LEN];

    inet_fmt(src, src_str, sizeof(src_str));
    inet_fmt(dst, dst_str, sizeof(dst_str));
    inet_fmt(group, grp_str, sizeof(grp_str));

    /* TODO: modify for DVMRP ??? */
    if ((vifi = find_vif(ifi)) == NO_VIF &&
	 (vifi = find_vif_direct(src)) == NO_VIF) {
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_INFO, 0, "ignoring group leave report from non-adjacent host %s",
		  INET_FMT(src));
	return;
    }

    IF_DEBUG(DEBUG_IGMP)
	logit(LOG_DEBUG, 0, "%s(): src %s dst %s group %s", __func__, src_str, dst_str, grp_str);

    v = &uvifs[vifi];

    /*
     * Look for the group in our group list in order to set up a short-timeout
     * query.
     */
    for (g = v->uv_groups; g; g = g->al_next) {
	int datalen;
	int code;
	int qver = 3;

	if (addr_eq(group, g->al_addr)) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "%s(): pv=%d query=%d", __func__, g->al_pv, g->al_query);

	    /* Ignore the leave if a version 1 host is present: RFC 2236 gives
	     * one no way to send a Leave, so this cannot have come from every
	     * member of the group.  How long one is remembered for is RFC 3376
	     * sec. 7.3.2's Older Version Host Present Interval, which al_pv and
	     * its timer already keep -- switch_version() takes the group back
	     * to v2 when it runs out.  So a group in v1 mode never reaches the
	     * query below, and that query's qver == 1 arm is there for the shape
	     * of the thing rather than for a packet pimd sends.
	     *
	     * This read al_old, which was mrouted's: DVMRP_OLD_AGE_THRESHOLD set
	     * it to 2 and query_groups() aged it by TIMER_INTERVAL, 5, so the
	     * first ageing pass zeroed it whatever the constant meant to say and
	     * a v1 host was forgotten after one query interval rather than the
	     * 3 * interval + response the RFC asks for.
	     */
	    if (g->al_pv == 1)
		return;

	    if (IN_PIM_SSM_RANGE(g->al_addr) && !expire_sources(vifi, g, dst))
		return;

	    /* still waiting for a reply to a query, ignore the leave */
	    if (g->al_query)
		return;

	    /** delete old timer set a timer for expiration **/
	    if (g->al_timerid)
		g->al_timerid = DeleteTimer(g->al_timerid);

#if IGMP_LAST_MEMBER_QUERY_COUNT != 2
/*
  This code needs to be updated to keep a counter of the number
  of queries remaining.
*/
#endif

	    /* IGMPv2 and v3 */
	    code = IGMP_LAST_MEMBER_QUERY_INTERVAL * IGMP_TIMER_SCALE;

	    /* Use lowest IGMP version */
	    if (g->al_pv == 1) {
		datalen = 0;
		code = 0;
		qver = 1;
	    } else if (v->uv_flags & VIFF_IGMPV2 || g->al_pv <= 2) {
		datalen = 0;
		qver = 2;
	    } else {
		datalen = 4;
		qver = 3;
	    }

	    /** send a group specific querry **/
	    if (v->uv_flags & VIFF_QUERIER) {
		IF_DEBUG(DEBUG_IGMP)
		    logit(LOG_DEBUG, 0, "%s(): Sending " GMP_NAME " v%d query (al_pv=%d)",
			  __func__, GMP_VERSION(qver), g->al_pv);

		send_query(v, g->al_addr, g->al_addr, code, datalen);
	    }

	    g->al_query = SetQueryTimer(g, vifi, IGMP_LAST_MEMBER_QUERY_INTERVAL, code, datalen);
	    if (!IN_PIM_SSM_RANGE(g->al_addr)) {
		g->al_timer = LEAVE_TIMEOUT;
		g->al_timerid = SetTimer(vifi, g, dst, g->al_timer);
	    }
	    break;
	}
    }
}

/*
 * Loop through and process all sources in a v3 record.
 */
static void accept_sources(int ifi, int type, pim_addr_t src, const igmpv3_rec_t *rec, int num_sources)
{
    pim_addr_t group = rec->group;
    int j;

    /* Every source of the record is inside the message, which is what
     * igmpv3_parse_record() said in handing the record out. */
    for (j = 0; j < num_sources; ++j) {
	pim_addr_t ina = igmpv3_source(rec, (uint16_t)j);

	accept_group_report(ifi, src, ina, group, type);

	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "Accepted, switch SPT (%s,%s)", INET_FMT(ina),
		  INET_FMT(group));

        switch_shortest_path(ina, group);
    }
}

/*
 * Handle IGMP v3 membership reports (join/leave)
 */
void accept_membership_report(int ifi, pim_addr_t src, pim_addr_t dst, struct igmpv3_report *report, ssize_t reportlen)
{
    struct igmpv3_cursor cur;
    igmpv3_rec_t rec;
    uint8_t report_type;
    uint16_t num_groups;
    int rc;

    /* Every bounds check of the report is igmpv3_parse_report()'s and
     * igmpv3_parse_record()'s, in src/igmp_parse.c, and nothing below reads
     * its bytes but through them and igmpv3_source(). */
    if (reportlen < 0 ||
	igmpv3_parse_report(report, (size_t)reportlen, &cur, &report_type, &num_groups) != IGMPV3_OK) {
	logit(LOG_INFO, 0, "Too short Membership Report from %s: %zd bytes",
	      INET_FMT(src), reportlen);
	return;
    }

    IF_DEBUG(DEBUG_IGMP)
	logit(LOG_DEBUG, 0, GMP_NAME " v%d report, %zd bytes, from %s to %s with %d group records.",
	      GMP_VERSION(3), reportlen, INET_FMT(src), INET_FMT(dst), num_groups);

    /* A record that does not fit ends the walk, and the records before it
     * have been acted on, as they always were. */
    while ((rc = igmpv3_parse_record(&cur, &rec)) == IGMPV3_RECORD) {
	pim_addr_t	rec_group;
	int             rec_num_sources;
	int             num_sources;
	int             j;

	rec_num_sources = rec.nsrcs;
	rec_group = rec.group;

	/*
	 * Every source in the record is looked up in, or added to, the
	 * group's source list, so a record naming 65535 of them costs
	 * that many walks of a list this router will never let past
	 * IGMP_MAX_SOURCES entries anyway.  Act on the ones that can
	 * still fit and say so.  The walk to the next record, which is
	 * igmpv3_parse_record()'s, keeps counting all of them.
	 */
	num_sources = rec_num_sources;
	if (num_sources > IGMP_MAX_SOURCES) {
	    logit(LOG_INFO, 0, "Group record for %s from %s names %d sources, using the first %d",
		  INET_FMT(rec_group), INET_FMT(src),
		  rec_num_sources, IGMP_MAX_SOURCES);
	    num_sources = IGMP_MAX_SOURCES;
	}
	switch (rec.type) {
	    case IGMP_MODE_IS_EXCLUDE:
	    case IGMP_CHANGE_TO_EXCLUDE_MODE:
		/* RFC 4604: A router SHOULD ignore a group record of
		 *           type TO_EX/IS_EX if it refers to an SSM
		 *           group.  Use ALLOW/BLOCK instead.
		 */
		if (IN_PIM_SSM_RANGE(rec_group)) {
		    logit(LOG_DEBUG, 0, "TO_EX/IS_EX %s, reserved for SSM", INET_FMT(rec_group));
		    break;
		}

		if (rec_num_sources == 0) {
		    /* RFC 5790: TO_EX({}) can be interpreted as a (*,G)
		     *           join, i.e., to include all sources.
		     */
		    accept_group_report(ifi, src, ADDR_ANY, rec_group, report_type);
		} else {
		    /* RFC 5790: LW-IGMPv3 does not use TO_EX({x}),
		     *           i.e., filter with non-null source.
		     */
		    logit(LOG_DEBUG, 0, "IS_EX/TO_EX({x}), not unsupported, RFC5790.");
		}
		break;

	    case IGMP_MODE_IS_INCLUDE:
	    case IGMP_CHANGE_TO_INCLUDE_MODE:
		if (rec_num_sources == 0) {
		    /* RFC5790: TO_IN({}) can be interpreted as an
		     *          IGMPv2 (*,G) leave.
		     */
		    accept_leave_message(ifi, src, ADDR_ANY, rec_group);
		    break;
		}

		/* RFC5790: TO_IN({x}), regular RFC3376 (S,G)
		 *          join with >= 1 source, 'S'.
		 */
		accept_sources(ifi, report_type, src, &rec, num_sources);
		break;

	    case IGMP_ALLOW_NEW_SOURCES:
		/* RFC5790: Same as TO_IN({x}) */
		accept_sources(ifi, report_type, src, &rec, num_sources);
		break;

	    case IGMP_BLOCK_OLD_SOURCES:
		/* RFC5790: Instead of TO_EX({x}) */
		for (j = 0; j < num_sources; j++) {
		    pim_addr_t gsrc = igmpv3_source(&rec, (uint16_t)j);

		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "Remove source[%d] (%s,%s)", j,
			      INET_FMT(gsrc), INET_FMT(rec_group));
		    accept_leave_message(ifi, src, gsrc, rec_group);
		    IF_DEBUG(DEBUG_IGMP)
			logit(LOG_DEBUG, 0, "Accepted");
		}
		break;

	    default:
		/* RFC3376: Unrecognized Record Type values MUST be silently ignored. */
		break;
	}
    }

    if (rc == IGMPV3_SHORT_HDR)
	logit(LOG_INFO, 0, "Invalid group report, record header past end of message");
    else if (rc == IGMPV3_SHORT_REC)
	logit(LOG_INFO, 0, "Invalid group report, %zu bytes of record with %zu left",
	      rec.size, cur.left);
}

/*
 * Calculate group membership timeout
 * Note: same as "Older Host Present Interval", RFC3376:8.13
 */
static uint32_t igmp_group_membership_timeout(void)
{
    return IGMP_ROBUSTNESS_VARIABLE * igmp_query_interval + IGMP_QUERY_RESPONSE_INTERVAL;
}

/*
 * Time out record of a group membership on a vif
 */
static void DelVif(void *arg)
{
    struct listaddr **anp;
    struct listaddr *group, *g;
    struct uvif *v;
    vifi_t vifi;
    cbk_t *cbk;

    cbk = (cbk_t *)arg;
    if (!arg)
	return;

    group = cbk->g;
    vifi = cbk->vifi;
    if (vifi >= MAXVIFS)
	return;

    v = &uvifs[vifi];

    if (IN_PIM_SSM_RANGE(group->al_addr)) {
	struct listaddr *curr, *prev = NULL;

	for (curr = group->al_sources; curr; prev = curr, curr = curr->al_next) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "DelVif: Seek source %s, curr=%s (%p)",
		      INET_FMT(cbk->source), INET_FMT(curr->al_addr), curr);

	    if (addr_eq(curr->al_addr, cbk->source)) {
		if (!prev)
		    group->al_sources = curr->al_next; /* Remove from beginning */
		else
		    prev->al_next = curr->al_next;

		/* Stop any switch_version() timer */
		timer_clear(curr->al_versiontimer);

		free(curr);
		break;
	    }
	}

	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "DelVif: %s sources left", group->al_sources ? "Still" : "No");
	if (group->al_sources) {
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_DEBUG, 0, "DelVif: Not last source, g->al_sources --> %s",
		      INET_FMT(group->al_sources->al_addr));
	    delete_leaf(vifi, cbk->source, group->al_addr);
	    free(cbk);

	    return;    /* This was not last source for this interface */
	}
    }

    /*
     * Group has expired
     * delete all kernel cache entries with this group
     */
    if (group->al_query)
	DeleteTimer(group->al_query);

    if (group->al_versiontimer)
	DeleteTimer(group->al_versiontimer);

    if (IN_PIM_SSM_RANGE(group->al_addr)) {
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "SSM range, source specific delete");

	/* delete (S,G) entry */
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "DelVif: vif:%d(%s), (S=%s,G=%s)", vifi, v->uv_name,
		  INET_FMT(cbk->source), INET_FMT(group->al_addr));
	delete_leaf(vifi, cbk->source, group->al_addr);
    } else {
	delete_leaf(vifi, ADDR_ANY, group->al_addr);
    }

    anp = &v->uv_groups;
    while ((g = *anp)) {
	if (g == group) {
	    *anp = g->al_next;

	    while (g->al_sources) {
		struct listaddr *s = g->al_sources;

		g->al_sources = s->al_next;
		timer_clear(s->al_timerid);
		timer_clear(s->al_versiontimer);
		free(s);
	    }

	    free(g);
	} else {
	    anp = &g->al_next;
	}
    }

    free(cbk);
}

/*
 * Time out old version compatibility mode
 */
static void switch_version(void *arg)
{
    cbk_t *cbk = (cbk_t *)arg;

    if (cbk->g->al_pv < 3)
	cbk->g->al_pv += 1;

    logit(LOG_INFO, 0, "Switch " GMP_NAME " compatibility mode back to v%d for group %s",
	  GMP_VERSION(cbk->g->al_pv), INET_FMT(cbk->g->al_addr));

    /* One version per timeout, and the next one needs a timer of its own:
     * RFC 3376 sec. 7.3.2 keeps an Older Version Host Present timer per
     * version, so a group a v1 host reported goes to v2 when that host has
     * been quiet for the timeout and to v3 when it has been quiet for
     * another one.  Without this it stopped at v2 and stayed there for as
     * long as the membership lasted, whatever the hosts on the link did. */
    cbk->g->al_versiontimer = 0;
    if (cbk->g->al_pv < 3)
	cbk->g->al_versiontimer = SetVerTimer(cbk->vifi, cbk->g);

    free(cbk);
}

/*
 * Set a timer to switch version back on a vif.
 */
static int SetVerTimer(vifi_t vifi, struct listaddr *g)
{
    cbk_t *cbk;

    cbk = calloc(1, sizeof(cbk_t));
    if (!cbk) {
	logit(LOG_ERR, 0, "Failed calloc() in SetVerTimer()\n");
	return 0;	/* 0 is not a valid timer ID, i.e. no timer running */
    }

    cbk->vifi = vifi;
    cbk->g = g;

    return timer_set(igmp_group_membership_timeout(), switch_version, cbk);
}

/*
 * Set a timer to delete the record of a group membership on a vif.
 */
static int SetTimer(vifi_t vifi, struct listaddr *g, pim_addr_t source, int delay)
{
    cbk_t *cbk;

    cbk = calloc(1, sizeof(cbk_t));
    if (!cbk) {
	logit(LOG_ERR, 0, "Failed calloc() in SetTimer()");
	return 0;	/* 0 is not a valid timer ID, i.e. no timer running */
    }

    cbk->vifi = vifi;
    cbk->g = g;
    cbk->source = source;

    IF_DEBUG(DEBUG_IGMP)
	logit(LOG_DEBUG, 0, "Set delete timer for group: %s", INET_FMT(g->al_addr));

    return timer_set(delay, DelVif, cbk);
}

/*
 * Arm the membership timer for whatever a report refreshed: the source it
 * named, for a group in the SSM range, and the group itself for any other.
 *
 * An SSM group is a list of (S,G) memberships that share a group address
 * and otherwise come and go one at a time, so each of them has to hold a
 * timer of its own.  With one timer per group, a report for one source
 * rearmed the timer belonging to another, and a block for whichever source
 * had armed it cancelled the only timer the group had while leaving its
 * other sources in place: nothing was left to expire them, on any
 * timescale.
 */
static void arm_membership_timer(vifi_t vifi, struct listaddr *g, struct listaddr *s, pim_addr_t source)
{
    struct listaddr *e = s ? s : g;

    if (e->al_timerid)
	e->al_timerid = DeleteTimer(e->al_timerid);

    e->al_timer = igmp_group_membership_timeout();
    e->al_timerid = SetTimer(vifi, g, source, e->al_timer);
}


/*
 * Delete a timer that was set above.
 */
static int DeleteTimer(int id)
{
    timer_clear(id);

    return 0;
}

/*
 * Send a group-specific query.
 */
static void SendQuery(void *arg)
{
    cbk_t *cbk = (cbk_t *)arg;
    struct uvif *v;

    v = &uvifs[cbk->vifi];

    if (v->uv_flags & VIFF_QUERIER) {
	pim_addr_t group = cbk->g->al_addr;

	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_DEBUG, 0, "SendQuery: Send " GMP_NAME " v%d query",
		  GMP_VERSION(cbk->q_len == 4 ? 3 : 2));

	send_query(v, group, !addr_eq(group, allhosts_group) ? group : ADDR_ANY,
		   cbk->q_time, cbk->q_len);
    }

    cbk->g->al_query = 0;
    free(cbk);
}


/*
 * Set a timer to send a group-specific query.
 */
static int SetQueryTimer(struct listaddr *g, vifi_t vifi, int to_expire, int q_time, int q_len)
{
    cbk_t *cbk;

    cbk = calloc(1, sizeof(cbk_t));
    if (!cbk) {
	logit(LOG_ERR, 0, "Failed calloc() in SetQueryTimer()");
	return 0;	/* 0 is not a valid timer ID, i.e. no timer running */
    }

    cbk->g = g;
    cbk->q_time = q_time;
    cbk->q_len = q_len;
    cbk->vifi = vifi;

    return timer_set(to_expire, SendQuery, cbk);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
