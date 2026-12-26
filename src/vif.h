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
 * Part of this program has been derived from mrouted.
 * The mrouted program is covered by the license in the accompanying file
 * named "LICENSE.mrouted".
 *
 * The mrouted program is COPYRIGHT 1989 by The Board of Trustees of
 * Leland Stanford Junior University.
 *
 */

#define	PIMD_VIFM_SET(n, m)		(m[n] = 1)
#define	PIMD_VIFM_CLR(n, m)		(m[n] = 0)
#define	PIMD_VIFM_ISSET(n, m)		(m[n] ? 1 : 0)
#define PIMD_VIFM_CLRALL(m)		(memset(m, 0, MAXVIFS))
#define PIMD_VIFM_COPY(mfrom, mto)	(memcpy(mto, mfrom, MAXVIFS))

inline static int PIMD_VIFM_SAME(uint8_t *m1, uint8_t *m2)
{
    return memcmp(m1, m2, MAXVIFS) ? 0 : 1;
}

inline static int PIMD_VIFM_ISEMPTY(uint8_t *m)
{
    int n;

    for (n = 0; n < MAXVIFS; n ++) {
	if (m[n] != 0)
	    return 0;
    }

    return 1;
}

inline static void PIMD_VIFM_CLR_MASK(uint8_t *m, uint8_t *mask)
{
    int n;

    for (n = 0; n < MAXVIFS; n ++) {
	if (mask[n] != 0)
	    m[n] = 0;
    }
}

inline static void PIMD_VIFM_MERGE(uint8_t *m1, uint8_t *m2, uint8_t *result)
{
    int n;

    for (n = 0; n < MAXVIFS; n ++)
	result[n] = m1[n] | m2[n];
}

/* Check with any oifs whether I am the last hop on some LAN */
inline static int PIMD_VIFM_LASTHOP_ROUTER(uint8_t *leaves, uint8_t *oifs)
{
    int i;

    for (i = 0; i < MAXVIFS; i++) {
        if (leaves[i] && oifs[i])
            return 1;
    }

    return 0;
}

/*
 * Secondary addresses one vif advertises in its Hello.  Each costs six bytes
 * of a message that has to fit the smallest MTU a PIM link may have, and an
 * interface carrying more than this many is not one pimd has been asked to
 * route on; config.c says so when it happens.
 */
#define MAX_SECADDRS		32

/*
 * User level Virtual Interface structure
 *
 * A "virtual interface" is either a physical, multicast-capable interface
 * (called a "phyint"), a virtual point-to-point link (called a "tunnel")
 * or a "register vif" used by PIM. The register vif is used by the
 * Designated Router (DR) to send encapsulated data packets to the
 * Rendevous Point (RP) for a particular group. The data packets are 
 * encapsulated in PIM messages (IPPROTO_PIM = 103) and then unicast to 
 * the RP.
 * (Note: all addresses, subnet numbers and masks are kept in NETWORK order.)
 */
struct uvif {
    u_int	     uv_flags;	    /* VIFF_ flags defined below            */
    uint8_t	     uv_metric;     /* cost of this vif                     */
    uint8_t	     uv_threshold;  /* min ttl required to forward on vif   */
    u_int	     uv_rate_limit; /* rate limit on this vif               */
    int              uv_mtu;        /* Initially interface MTU, then PMTU   */
    pim_addr_t	     uv_lcl_addr;   /* local address of this vif            */
    pim_addr_t	     uv_rmt_addr;   /* remote end-point addr (tunnels only) */
    pim_addr_t	     uv_subnet;     /* subnet number         (phyints only) */
    pim_addr_t	     uv_subnetmask; /* subnet mask           (phyints only) */
    pim_addr_t	     uv_subnetbcast;/* subnet broadcast addr (phyints only) */
    char	     uv_name[IFNAMSIZ]; /* interface name                   */
    struct listaddr *uv_groups;     /* list of local groups  (phyints only) */
    struct listaddr *uv_querier;    /* IGMP querier on vif                  */
    int		     uv_igmp_warn;  /* Rate-limits the version warnings */
    struct vif_acl  *uv_acl;	    /* access control list of groups        */
    struct phaddr   *uv_addrs;	    /* Additional subnets on this vif       */
    pim_addr_t	     uv_secaddrs[MAX_SECADDRS]; /* Our other addresses on the
				     * interface, for the Hello Address List
				     * option of RFC 7761 sec. 4.3.4        */
    uint8_t	     uv_secplens[MAX_SECADDRS]; /* and their prefix lengths */
    u_int	     uv_nsecaddrs;
    struct phaddr   *uv_nbr_acl;    /* Routers we accept PIM from here, RFC
				     * 7761 sec. 6.2; empty means all of
				     * them, which that section requires  */
    struct vif_acl  *uv_grp_acl;    /* Groups a host on this link may join,
				     * igmp-accept-groups; empty means any,
				     * and it is not uv_acl above: that one
				     * is the `scoped' forwarding boundary,
				     * which drops the traffic and keeps
				     * the membership                      */
    int		     uv_grp_warn;   /* Rate-limits the refusals above      */
    uint32_t	     uv_bfd_interval; /* BFD with the neighbors here, in ms;
				     * zero runs none, see src/bfd.c       */
    uint8_t	     uv_bfd_mult;   /* and its Detect Mult                 */
    uint16_t	    uv_hello_timer; /* Timer for sending PIM hello msgs     */
    uint32_t	    uv_hello_trigger;/* The triggered Hello pending, 0 none,
				     * see trigger_hello() in pim_proto.c   */
    uint32_t        uv_dr_prio;     /* PIM Hello DR Priority                */
    uint32_t        uv_genid;       /* Random PIM Hello Generation ID       */
    uint16_t	    uv_gq_timer;    /* Group Query timer        	    */
    uint16_t        uv_jp_timer;    /* The Join/Prune timer                 */
    uint16_t        uv_stquery_cnt; /* Startup Query Count */
    int             uv_local_pref;  /* default local preference for assert  */
    int             uv_local_metric;/* assert metric, where the RIB has none */
    struct pim_nbr_entry *uv_pim_neighbors; /* list of PIM neighbor routers */
    struct pim_nbr_entry *uv_pim_neighbor_dr; /* Neighbor with DR role, if any (referenced from uv_pim_neighbors) */
    int             uv_ifindex;     /* because RTNETLINK returns only index */
};

#ifndef VIFF_REGISTER
#define VIFF_REGISTER           0x000004       /* Missing on OpenBSD        */
#endif
#define VIFF_DOWN		0x000100       /* kernel state of interface */
#define VIFF_DISABLED		0x000200       /* administratively disabled */
#define VIFF_QUERIER		0x000400       /* I am the subnet's querier */
#define VIFF_ONEWAY		0x000800       /* Maybe one way interface   */
#define VIFF_LEAF		0x001000       /* all neighbors are leaves  */
#define	VIFF_REXMIT_PRUNES	0x004000       /* retransmit prunes         */
#define VIFF_PASSIVE		0x008000       /* IGMP here, no PIM on the wire */
#define	VIFF_DR			0x040000       /* designated router	    */
/* TODO: VIFF_NONBRS == VIFF_ONEWAY? */
#define	VIFF_NONBRS		0x080000       /* no neighbor on vif	    */
#define VIFF_POINT_TO_POINT     0x100000       /* point-to-point link       */
#define VIFF_PIM_NBR            0x200000       /* PIM neighbor              */
#define VIFF_DVMRP_NBR          0x400000       /* DVMRP neighbor            */
#define VIFF_IGMPV2	        0x800000       /* Act as an IGMPv2 Router   */

struct phaddr {
    struct phaddr   *pa_next;
    pim_addr_t	     pa_subnet;		/* extra subnet			*/
    pim_addr_t	     pa_subnetmask;	/* netmask of extra subnet	*/
    pim_addr_t	     pa_subnetbcast;	/* broadcast of extra subnet	*/
};

/* The Access Control List (list with scoped addresses) member */
struct vif_acl {
    struct vif_acl  *acl_next;	    /* next acl member         */
    pim_addr_t	     acl_addr;	    /* Group address           */
    pim_addr_t	     acl_mask;	    /* Group addr. mask        */
};

struct listaddr {
    struct listaddr *al_next;		/* link to next addr, MUST BE FIRST */
    pim_addr_t	     al_addr;		/* local group or neighbor address  */
    struct listaddr *al_sources;	/* link to sources                  */
    uint32_t	     al_timer;		/* for timing out group or neighbor */
    time_t	     al_ctime;		/* entry creation time		    */
    union {
	uint32_t     alu_genid;		/* generation id for neighbor       */
	pim_addr_t     alu_reporter;	/* a host which reported membership */
    } al_alu;
    uint8_t	     al_pv;		/* router protocol version	    */
    int		     al_timerid;        /* timer for group membership	    */
    int		     al_query;		/* timer for repeated leave query   */
    int		     al_versiontimer;	/* timer for version switch         */
};
#define	al_reporter	al_alu.alu_reporter

#define PIMREG_VIF	0		  /* Always first VIF */
#define NO_VIF		((vifi_t)MAXVIFS) /* An invalid vif index */
  

/*
 * MRIB.metric is not something every kernel has to tell us: the answer to
 * an RPF lookup carries one on Linux and on FreeBSD, and on the systems
 * whose routing socket has no such field it does not.  Spell "the kernel
 * said nothing" rather than let a zero -- a real metric on both of them --
 * stand in for it, so that set_incoming() knows when to fall back to the
 * `metric` of pimd.conf.
 */
#define RPF_METRIC_UNKNOWN	((uint32_t)~0)

/*
 * MRIB.pref, the administrative distance of the routing protocol that
 * installed the route, is known to even fewer kernels than the metric:
 * netlink carries the protocol in rtm_protocol on both systems, a PF_ROUTE
 * socket carries it nowhere at all.  Same sentinel, same reason -- 0 is the
 * distance of a connected route, so it cannot also mean "nothing said".
 */
#define RPF_PREF_UNKNOWN	((uint32_t)~0)

/*
 * Used to get the RPF neighbor and IIF info
 * for a given source from the unicast routing table. 
 */
struct rpfctl {
    pim_addr_t source; /* the source for which we want iif and rpfnbr */
    pim_addr_t rpfneighbor;/* next hop towards the source */
    vifi_t iif; /* the incoming interface to reach the next hop */
    uint32_t metric; /* MRIB.metric of that route, RPF_METRIC_UNKNOWN if none */
    uint32_t pref; /* MRIB.pref of it, RPF_PREF_UNKNOWN if the kernel has none */
};

/*
 * One next hop of a unicast route, as k_req_nexthops() lists them for
 * rpf_lookup() (src/route.c) to choose from.
 */
struct rpf_nexthop {
    pim_addr_t addr;	/* the gateway */
    vifi_t   vifi;	/* the interface it is reached by */
    uint32_t metric;	/* its metric, RPF_METRIC_UNKNOWN where it has none of its own */
};

/* Next hops of one route considered, more than any router is given */
#define RPF_NEXTHOPS_MAX	64

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
