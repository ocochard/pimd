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
#ifndef PIMD_DEFS_H_
#define PIMD_DEFS_H_

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>
#include <syslog.h>
#include <signal.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/igmp.h>
#include <netinet/in.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <ifaddrs.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <time.h>
#include <sys/time.h>
#ifdef __FreeBSD__
#define rtentry kernel_rtentry
#include <net/route.h>
#undef rtentry
#endif /* __FreeBSD__ */
#ifdef __linux__
#include <linux/types.h>
#include <linux/mroute.h>
#else
#include <netinet/ip_mroute.h>
#endif /* __linux__ */

#include "pim_addr.h"

/*
 * What the kernel is handed about a VIF and an MFC entry, and what it
 * counts.  The IPv6 multicast routing API is the IPv4 one with names of its
 * own; vifi_t and MAXVIFS stay the IPv4 header's, which both systems give no
 * more interfaces than MAXMIFS.
 */
#if PIM_IPV == 4
typedef struct vifctl		kern_vif_t;
typedef struct mfcctl		kern_mfc_t;
typedef struct sioc_vif_req	kern_vifcnt_t;
typedef struct sioc_sg_req	kern_sgcnt_t;
#define KERN_VIF_INDEX(vc)	((vc)->vifc_vifi)
#define KERN_MFC_PARENT(mc)	((mc)->mfcc_parent)
#else
#ifdef __linux__
#include <linux/mroute6.h>
#else
#include <netinet/ip6.h>
#include <netinet6/ip6_mroute.h>
#endif
typedef struct mif6ctl		kern_vif_t;
typedef struct mf6cctl		kern_mfc_t;
typedef struct sioc_mif_req6	kern_vifcnt_t;
typedef struct sioc_sg_req6	kern_sgcnt_t;
#define KERN_VIF_INDEX(vc)	((vc)->mif6c_mifi)
#define KERN_MFC_PARENT(mc)	((mc)->mf6cc_parent)
#endif

#include <strings.h>

typedef void (*cfunc_t)  (void *);
typedef void (*ihfunc_t) (int);

#include "dvmrp.h"     /* Added for further compatibility and convenience */
#include "pimd.h"
#include "mrt.h"
#include "igmpv2.h"
#include "igmpv3.h"
#include "text.h"
#include "vif.h"
#include "debug.h"
#include "pathnames.h"
#include "privsep.h"

/*
 * Miscellaneous constants and macros
 */

#define ENABLINGSTR(val)        (val) ? "enabling" : "disabling"
#define is_set(flag, flags)     (((flag) & (flags)) == (flag))

/*
 * Various definitions to make it working for different platforms
 */
/* The old style sockaddr definition doesn't have sa_len */
#if defined(BSD) && (BSD >= 199006) /* sa_len was added with 4.3-Reno */
#define HAVE_SA_LEN
#endif

/* Older versions of UNIX don't really give us true raw sockets.
 * Instead, they expect ip_len and ip_off in host byte order, and also
 * provide them to us in that format when receiving raw frames.
 * NetBSD still does; FreeBSD stopped in 11.0.
 */
#ifdef __NetBSD__
#define HAVE_IP_HDRINCL_BSD_ORDER
#endif

#define TRUE			1
#define FALSE			0

#ifndef MAX
#define MAX(a,b) (((a) >= (b))? (a) : (b))
#define MIN(a,b) (((a) <= (b))? (a) : (b))
#endif /* MAX & MIN */

#define CREATE                  TRUE
#define DONT_CREATE             FALSE

#define MFC_MOVE_FORCE		0x1
#define MFC_UPDATE_FORCE	0x2

#define EQUAL(s1, s2)		(strcmp((s1), (s2)) == 0)
#define NELEMS(a)		(sizeof((a)) / sizeof((a)[0]))

#define JAN_1970                2208988800UL    /* 1970 - 1900 in seconds */

#define MINTTL			1  /* min TTL in the packets send locally */

#define MAX_IP_PACKET_LEN       576
#define MIN_IP_HEADER_LEN       20 /* sizeof(struct ip) */
#define IP_IGMP_HEADER_LEN      24 /* MIN + Router Alert */
#define MAX_IP_HEADER_LEN       60


/*
 * The IGMPv2 <netinet/in.h> defines INADDR_ALLRTRS_GROUP, but earlier
 * ones don't, so we define it conditionally here.
 */
#ifndef INADDR_ALLRTRS_GROUP	/* address for multicast mtrace msg */
#define INADDR_ALLRTRS_GROUP	(in_addr_t)0xe0000002	/* 224.0.0.2 */
#endif

#ifndef INADDR_ALLRPTS_GROUP
#define INADDR_ALLRPTS_GROUP    (in_addr_t)0xe0000016	/* 224.0.0.22, IGMPv3 */
#endif

#ifndef INADDR_MAX_LOCAL_GROUP
#define INADDR_MAX_LOCAL_GROUP	(in_addr_t)0xe00000ff	/* 224.0.0.255 */
#endif

#define INADDR_ANY_N            (in_addr_t)0x00000000	/* INADDR_ANY in network order */

/* Used by DVMRP */
#define DEFAULT_METRIC		1	/* default subnet/tunnel metric     */
#define DEFAULT_THRESHOLD	1	/* default subnet/tunnel threshold  */

/* Used if no relaible unicast routing information available */
#define UCAST_DEFAULT_ROUTE_DISTANCE   101
#define UCAST_DEFAULT_ROUTE_METRIC     1024

#define TIMER_INTERVAL		5	/* 5 sec virtual timer granularity  */

/* The IP header in front of a PIM message, which send_pim() leaves room for,
 * and the packet every link carries whole: RFC 791, RFC 8200 sec. 5 */
#if PIM_IPV == 4
#define PIM_IP_HDRLEN		sizeof(struct ip)
#define PIM_IP_MINMTU		576
#else
#define PIM_IP_HDRLEN		((size_t)40)
#define PIM_IP_MINMTU		1280
#endif

/*
 * TODO: recalculate the messages sizes, probably with regard to the MTU
 */
/* We must assume "safe" maximum atleast until we handle MTU correctly. */
#define MAX_JP_MESSAGE_SIZE     (PIM_IP_MINMTU \
				- PIM_IP_HDRLEN \
				- sizeof(pim_header_t) \
				- sizeof(pim_jp_header_t))
#define MAX_JP_MESSAGE_POOL_NUMBER 8


/* Timer jitter, GenIDs and the BSR fragment tag are all values a
 * neighbor must not be able to predict, so this is arc4random()
 * everywhere, with lib/arc4random.c standing in where libc has none. */
#define RANDOM()		arc4random()

/* NetBSD 6.1, for instance, does not have IPOPT_RA defined. */
#ifndef IPOPT_RA
#define IPOPT_RA                148
#endif

/*
 * External declarations for global variables and functions.
 */
#define			SEND_BUF_SIZE (128*1024)  /* Maximum buff size to
						   * send a packet */
#define			RECV_BUF_SIZE (128*1024)  /* Maximum buff size to
						   * receive a packet */
#define                 SO_SEND_BUF_SIZE_MAX (256*1024)
#define                 SO_SEND_BUF_SIZE_MIN (48*1024)
#define                 SO_RECV_BUF_SIZE_MAX (256*1024)
#define                 SO_RECV_BUF_SIZE_MIN (48*1024)


/*
 * Global settings, from config.c
 */
extern uint16_t         pim_timer_hello_interval;
extern uint16_t         pim_timer_hello_holdtime;
extern uint32_t         rpt_prune_limit;
extern uint32_t         autorp_limit;
extern uint32_t         rp_set_limit;
extern uint32_t         embedded_rp_limit;
extern uint32_t         rp_set_entries;
extern uint32_t         local_sg_limit;
extern uint32_t         register_sg_limit;

/* TODO: describe the variables and clean up */
extern char		*igmp_recv_buf;
extern char		*igmp_send_buf;
extern char		*pim_recv_buf;
extern char		*pim_send_buf;
extern int		igmp_socket;
extern int		pim_socket;
extern pim_addr_t		allhosts_group;
extern pim_addr_t		allrouters_group;
extern pim_addr_t		allreports_group;
extern pim_addr_t		allpimrouters_group;
extern build_jp_message_t *build_jp_message_pool;
extern int		build_jp_message_pool_counter;

extern uint32_t		virtual_time;
extern char            *ident;
extern char	       *config_file;
extern char            *prognm;
extern char             versionstring[];

extern int do_vifs;
extern int retry_forever;
extern int mrt_table_id;

/*
 * Used to contol the switching to the shortest path:
 */
typedef enum {
    SPT_RATE,
    SPT_PACKETS,
    SPT_INF
} spt_mode_t;

typedef struct {
    uint8_t   mode;
    uint32_t  bytes;
    uint32_t  packets;
    uint32_t  interval;
} spt_threshold_t;
extern spt_threshold_t  spt_threshold;

extern cand_rp_t        *cand_rp_list;
extern grp_mask_t       *grp_mask_list;
extern cand_rp_t        *segmented_cand_rp_list;
extern grp_mask_t       *segmented_grp_mask_list;
extern cand_rp_t        *embedded_cand_rp_list;
extern grp_mask_t       *embedded_grp_mask_list;

extern uint16_t          curr_bsr_fragment_tag;
extern uint8_t           curr_bsr_priority;
extern pim_addr_t          curr_bsr_address;
extern pim_addr_t          curr_bsr_hash_mask;
extern uint8_t		 cand_bsr_flag;		   /* candidate BSR flag */
extern uint8_t		 cand_bsr_configured;	   /* ... and whether pimd.conf
						    * asked for one at all,
						    * which is not the same
						    * while its address is
						    * still unresolved    */
extern uint8_t           my_bsr_priority;
extern uint16_t          my_bsr_adv_period;        /* RFC5059: BS_Period */
extern uint16_t          my_bsr_timeout;           /* RFC5059: BS_Timeout */
extern uint16_t          recommended_rp_holdtime;  /* RFC5059: RP_Holdtime */
extern pim_addr_t          my_bsr_address;
extern pim_addr_t          my_bsr_hash_mask;
extern uint8_t           cand_rp_flag;              /* Candidate RP flag */
extern uint8_t           cand_rp_configured;        /* as cand_bsr_configured */
extern pim_addr_t          my_cand_rp_address;
extern uint8_t           my_cand_rp_priority;
extern uint16_t          my_cand_rp_holdtime;
extern uint16_t          my_cand_rp_adv_period;     /* The locally configured
						    * Cand-RP adv. period.
						    */
extern uint16_t          pim_bootstrap_timer;
extern uint16_t          pim_cand_rp_adv_timer;

/* route.c */
extern uint32_t		default_route_metric;
extern uint32_t		default_route_distance;
extern int		assert_pref_from_rib;
extern int		multipath_rpf;

/* igmp_proto.c */
extern uint32_t		igmp_query_interval;
extern uint32_t		igmp_querier_timeout;

/* mrt.c */
extern srcentry_t 	*srclist;
extern grpentry_t 	*grplist;
extern grpentry_t	*grp_norp_list;

/* vif.c */
extern struct uvif	uvifs[MAXVIFS];
extern vifi_t		numvifs;
extern int              total_interfaces;
extern int              phys_vif;
extern int		udp_socket;

extern int		vifs_down;

#if PIM_IPV == 4
#define MAX_INET_BUF_LEN	sizeof("255.255.255.255/32")
#define NETNAME_BUF_LEN		sizeof("255.255.255.255&0xffffffff")
#else
#define MAX_INET_BUF_LEN	(INET6_ADDRSTRLEN + 4)
#define NETNAME_BUF_LEN		MAX_INET_BUF_LEN
#endif

/* The name of the daemon, that of the group membership protocol, in a log line and in a keyword,
 * and what it calls the version that src/igmp_proto.c, IGMP's, calls @v */
#if PIM_IPV == 4
#define PIM_DAEMON_NAME		"pimd"
#define GMP_NAME		"IGMP"
#define GMP_KEYWORD		"igmp"
#define GMP_VERSION(v)		(v)
#else
#define PIM_DAEMON_NAME		"pim6d"
#define GMP_NAME		"MLD"
#define GMP_KEYWORD		"mld"
#define GMP_VERSION(v)		((v) - 1)
#endif

/* An address column of pimctl: IPv6's are as long as the usual ones, a
 * longer one being printed whole and out of line */
#define ADDR_COL		(PIM_IPV == 4 ? -15 : -25)

/*
 * An address, or a network and its mask, as text.  Each use formats into a
 * buffer of its own, a compound literal that lives until the end of the
 * enclosing block, so that two in one statement cannot print the same
 * buffer twice.  Do not keep the pointer past that block.
 */
#define INET_FMT(addr)		inet_fmt((addr), (char[MAX_INET_BUF_LEN]){ 0 }, MAX_INET_BUF_LEN)
#define NETNAME(addr, mask)	netname((addr), (mask), (char[NETNAME_BUF_LEN]){ 0 }, NETNAME_BUF_LEN)


#ifndef IGMP_MEMBERSHIP_QUERY
#define IGMP_MEMBERSHIP_QUERY		IGMP_HOST_MEMBERSHIP_QUERY
#if !(defined(NetBSD) || defined(__FreeBSD__))
#define IGMP_V1_MEMBERSHIP_REPORT	IGMP_HOST_MEMBERSHIP_REPORT
#define IGMP_V2_MEMBERSHIP_REPORT	IGMP_HOST_NEW_MEMBERSHIP_REPORT
#else
#define IGMP_V1_MEMBERSHIP_REPORT	IGMP_v1_HOST_MEMBERSHIP_REPORT
#define IGMP_V2_MEMBERSHIP_REPORT	IGMP_v2_HOST_MEMBERSHIP_REPORT
#endif
#define IGMP_V2_LEAVE_GROUP		IGMP_HOST_LEAVE_MESSAGE
#endif
#if defined(__FreeBSD__)		/* From FreeBSD 8.x */
#define IGMP_V3_MEMBERSHIP_REPORT       IGMP_v3_HOST_MEMBERSHIP_REPORT
#else
#define IGMP_V3_MEMBERSHIP_REPORT	0x22	/* Ver. 3 membership report */
#endif

#if defined(NetBSD) || defined(__FreeBSD__)
#define IGMP_MTRACE_RESP		IGMP_MTRACE_REPLY
#define IGMP_MTRACE			IGMP_MTRACE_QUERY
#endif

#ifndef IGMP_TIMER_SCALE
#define IGMP_TIMER_SCALE     10	    /* denotes that the igmp->timer filed */
				    /* specifies time in 10th of seconds  */
#endif

/* For timeout. The timers count down */
#define SET_TIMER(timer, value) (timer) = (value)
#define RESET_TIMER(timer) (timer) = 0
#define IF_TIMER_SET(timer) if ((timer) > 0)
#define IF_TIMER_NOT_SET(timer) if ((timer) <= 0)

#define IF_TIMEOUT(timer)		\
	if (!((timer) -= (MIN(timer, TIMER_INTERVAL))))

#define IF_NOT_TIMEOUT(timer)		\
	if ((timer) -= (MIN(timer, TIMER_INTERVAL)))

#define TIMEOUT(timer)			\
	(!((timer) -= (MIN(timer, TIMER_INTERVAL))))

#define ELSE else           /* To make emacs cc-mode happy */

#define MASK_TO_VAL(x, i) {		   \
	uint32_t _x = ntohl(x);		   \
	(i) = 1;			   \
	while ((_x) <<= 1)		   \
	    (i)++;			   \
    };

/*
 * External function definitions
 */

/* callout.c */
extern void	timer_init		(void);
extern void	timer_exit		(void);
extern uint64_t	timer_now		(void);
extern uint64_t	timer_now_usec		(void);
extern int	timer_secs_left		(uint64_t deadline);
extern void	timer_age_queue		(int);
extern int	timer_next_delay	(void);
extern int	timer_set		(int, cfunc_t, void *);
extern int	timer_set_ms		(int, cfunc_t, void *);
extern void	timer_clear		(int);

/* config.c */
extern void	config_vifs_from_kernel	(void);
extern void	config_resolve_addrs	(void);
extern vifi_t	config_vifs_rescan	(void);
extern void	config_vifs_from_file	(void);
extern void	config_phyints_from_file (vifi_t first);
extern int	is_ssm_group		(pim_addr_t group);
extern void	dump_ssm_ranges		(FILE *fp);
extern int	register_accepted_from	(pim_addr_t addr);
extern void	dump_reg_acl		(FILE *fp);
extern void	dump_anycast_rp		(FILE *fp);
/* The Candidate-RP group prefixes of pimd.conf, which src/pim_bsr.c
 * builds one advertisement per priority out of: RFC 5059 sec. 4.2 gives
 * a whole message one Priority, and sec. 4.1 has the BSR keep one per RP
 * per group range. */
extern void	dump_cand_rp_prefixes	(FILE *fp);
/* What a bootstrap router will act on, RFC 5059 sec. 4.1: whose
 * Candidate-RP Advertisements, and which group ranges out of them.  An
 * empty list accepts everything, as register-accept-from does. */
extern int	cand_rp_accepted_from	(pim_addr_t addr);
extern int	cand_rp_group_accepted	(pim_addr_t src, pim_addr_t group, uint32_t masklen);
extern void	dump_crp_acl		(FILE *fp);
extern int	embedded_rp_accepted	(pim_addr_t group);
extern void	dump_embedded_rp	(FILE *fp);
extern size_t	cand_rp_prefix_count	(uint8_t priority);
extern int	cand_rp_prefix_at	(uint8_t priority, size_t index,
					 pim_addr_t *group, uint32_t *masklen);
extern int	anycast_rp_configured	(pim_addr_t anycast);
extern int	anycast_rp_member	(pim_addr_t anycast, pim_addr_t addr);
extern pim_addr_t	anycast_rp_member_at	(pim_addr_t anycast, size_t index);
extern pim_addr_t	anycast_rp_local	(pim_addr_t anycast);
extern int	anycast_rp_peers	(pim_addr_t anycast);
extern void	anycast_rp_copied	(pim_addr_t anycast, pim_addr_t member);

/* igmp.c */
extern void	init_igmp		(void);
/* The dispatcher, and the one entry point of the daemon a fuzz harness can
 * hand an IGMP packet to -- or a kernel upcall, which arrives on the same
 * socket and is told apart by an IP protocol of zero.  igmp_read() has no
 * other caller, and reproducing what this does before the switch in
 * test/fuzz/fuzz_igmp.c would be a copy to keep in step with this one.
 */
extern void	accept_igmp		(int ifi, ssize_t recvlen);
extern void	send_igmp		(char *buf, pim_addr_t src, pim_addr_t dst, int type, int code, pim_addr_t group, int datalen);

/* mld.c, pim6d's igmp.c */
extern int	mld_socket		(void);
extern void	accept_mld		(int ifi, pim_addr_t src, pim_addr_t dst, int hops, ssize_t recvlen);
extern void	send_mld_query		(struct uvif *v, pim_addr_t dst, pim_addr_t group, int code, int version);

/* icmp6.c, pim6d's alone: over IPv4 a Register that does not fit is fragmented */
#if PIM_IPV == 6
extern int	icmp6_send_socket	(void);
#ifdef __linux__
extern int	pmtu_learn_socket	(void);
#endif
extern void	init_icmp6		(void);
extern void	stop_icmp6		(void);
extern size_t	path_mtu		(pim_addr_t dst);
extern void	send_packet_too_big	(const struct uvif *v, pim_addr_t source, const uint8_t *packet,
					 size_t len, size_t mtu);
#else
static inline void init_icmp6		(void) { }
static inline void stop_icmp6		(void) { }
#endif

extern void	send_igmp_ttl		(char *buf, pim_addr_t src, pim_addr_t dst, int type, int code, pim_addr_t group,
					 int datalen, uint8_t ttl);

/* igmp_proto.c */
extern void	query_groups		(struct uvif *v);
extern void	igmp_resync_leaves	(void);
extern void	accept_membership_query	(int ifi, pim_addr_t src, pim_addr_t dst, pim_addr_t group, int tmo, int igmp_version);
extern void	accept_group_report	(int ifi, pim_addr_t src, pim_addr_t dst, pim_addr_t group, int r_type);
extern void	accept_leave_message	(int ifi, pim_addr_t src, pim_addr_t dst, pim_addr_t group);
extern void	accept_membership_report(int ifi, pim_addr_t src, pim_addr_t dst, struct igmpv3_report *report, ssize_t reportlen);

/* inet.c */
extern int	inet_cksum		(uint16_t *addr, u_int len);
extern int	inet_valid_host		(pim_addr_t naddr);
extern int	inet_valid_mask		(uint32_t mask);
extern int	inet_valid_subnet	(pim_addr_t nsubnet, pim_addr_t nmask);
extern char	*inet_fmt		(pim_addr_t addr, char *s, size_t len);
extern uint16_t	pim_cksum		(pim_addr_t src, pim_addr_t dst, const void *msg, size_t cover);
extern char	*netname		(pim_addr_t addr, pim_addr_t mask, char *s, size_t len);
extern pim_addr_t	inet_parse		(char *s, int n);

/* bfd.c */
extern int	bfd_socket		(int tx);
extern void	bfd_session_add		(vifi_t vifi, pim_addr_t addr);
extern void	bfd_session_del		(vifi_t vifi, pim_addr_t addr);
extern void	stop_bfd		(void);
extern int	dump_bfd		(FILE *fp);

/* autorp.c, which IPv6 has none of: Auto-RP's messages carry IPv4 addresses */
#if PIM_IPV == 4
extern int	autorp_socket;
extern int	autorp_enabled;
extern uint32_t	autorp_entries;
extern void	init_autorp		(void);
extern void	stop_autorp		(void);
/* The dispatcher, and the one entry point of the daemon a fuzz harness can
 * hand an Auto-RP datagram to: every test a message has to survive before
 * a mapping is believed is behind it, and a harness reproducing any of
 * that would keep a copy to fall out of step with this one.
 */
extern void	accept_autorp		(pim_addr_t from, char *buf, size_t len);
extern void	age_autorp		(void);
extern int	autorp_denied		(pim_addr_t group);
extern int	dump_autorp		(FILE *fp, int detail);
extern void	autorp_config_reset	(void);
extern void	autorp_listener_set	(int on);
extern void	autorp_announce_set	(pim_addr_t addr, int interval, int holdtime, int ttl);
extern void	autorp_agent_set	(pim_addr_t addr, int interval, int holdtime, int ttl);
extern int	autorp_prefix_add	(pim_addr_t group_addr, uint8_t masklen, int negative);
extern int	autorp_accept_add	(pim_addr_t addr, uint32_t masklen);
extern void	dump_autorp_acl		(FILE *fp);
#else
static inline void init_autorp		(void) { }
static inline void stop_autorp		(void) { }
static inline void age_autorp		(void) { }
static inline int  autorp_denied	(pim_addr_t group) { (void)group; return FALSE; }
#endif

/* ipc.c */
/* Connections the pimctl socket queues before pimd accepts them.  pimctl
 * opens up to three in a row for one command -- a ping it closes at once,
 * the help it reads the command table from, then the command -- and with a
 * queue of one, the second was refused whenever the daemon had not yet
 * accepted the first, which a loaded system makes routine. */
#define IPC_BACKLOG		16

/*
 * One table of a pimctl reply, declared once and rendered twice.
 *
 * Every table pimctl prints is a list of rows of the same shape, so a row
 * is described where it is filled in -- each column's heading, its width,
 * and its value -- and one of two renderers in src/ipc.c walks it: the
 * columns pimctl has always printed, or the JSON of "pimctl -j".  Saying
 * it once is the point: a column added to the text form is in the JSON by
 * construction, and the heading cannot drift from the rows beneath it,
 * being read off the first row rather than written out a second time.
 *
 * The JSON key is the heading, lowercased, with runs of anything that is
 * not a letter or a digit turned into one underscore, so that "DR Address"
 * is .dr_address and jq(1) needs no quoting to reach it.
 *
 * IPC_NA is the one way to say a field has no value, "N/A" in the table
 * and null in the JSON; an empty string is a value like any other and
 * prints as the blank it is.
 *
 * Numbers carry no format of their own: the width is a number and the
 * renderer owns the conversion, so a caller cannot hand it a "%u" and a
 * long long.  A negative width left-aligns, as it does in printf(3), and
 * it must be at least as wide as the heading or that one line will not
 * line up with the rows.
 */
enum ipc_type {
	IPC_T_STR,
	IPC_T_NUM,
	IPC_T_NONE,		/* no value: "N/A" in a table, null in JSON */
};

struct ipc_field {
	const char   *key;	/* heading, and the JSON key; NULL ends a row */
	int	      width;	/* column width, negative to left-align	     */
	enum ipc_type type;
	const char   *str;
	long long     num;
};

#define IPC_STR(k, w, v) { (k), (w), IPC_T_STR, (v), 0 }
#define IPC_NUM(k, w, v) { (k), (w), IPC_T_NUM, NULL, (long long)(v) }
#define IPC_NA(k, w)	 { (k), (w), IPC_T_NONE, NULL, 0 }
#define IPC_END		 { NULL, 0, IPC_T_STR, NULL, 0 }

/* A number this router may not know, a neighbor's DR priority say: told
 * apart from a zero rather than printed as one. */
#define IPC_OPT(k, w, have, v) \
	{ (k), (w), (have) ? IPC_T_NUM : IPC_T_NONE, NULL, (long long)(v) }

extern int	ipc_json		(void);
extern char	*timetostr		(time_t t, char *buf, size_t len);
extern void	ipc_table		(FILE *fp, const char *title, const char *name);
extern void	ipc_row			(FILE *fp, const struct ipc_field *row);
extern void	ipc_table_end		(FILE *fp);
/* Single values, the shape of "show status", for a dump outside ipc.c that
 * renders its JSON apart from its prose */
extern void	ipc_kv_str		(FILE *fp, const char *key, const char *val);
extern void	ipc_kv_opt		(FILE *fp, const char *key, int have, long long val);
extern void	ipc_init		(char *sockfile);
/* The handler ipc_init() registers with the event loop, and the one entry
 * point of the daemon a fuzz harness can hand a pimctl command to: it is
 * where the prefix match against cmds[], the detail argument, the dispatch
 * table and the reply live, and reproducing any of that in
 * test/fuzz/fuzz_ipc.c would be a copy to keep in step with this one.
 */
extern void	ipc_handle		(int sd);
extern void	ipc_exit		(void);

/* kern.c */
extern void	k_set_sndbuf		(int socket, int bufsize, int minsize);
extern void	k_set_rcvbuf		(int socket, int bufsize, int minsize);
extern void	k_hdr_include		(int socket, int val);
extern void	k_set_recvif		(int socket, int val);
extern void	k_set_recvttl		(int socket, int val);
extern ssize_t	k_recv			(int socket, void *buf, size_t len, pim_addr_t *from, vifi_t *vifi, int *ttl);
extern void	k_set_pktinfo		(int socket, int val);
#if PIM_IPV == 6
extern ssize_t	k_recv6			(int socket, void *buf, size_t len, pim_addr_t *from, pim_addr_t *to,
					 int *ifindex, int *hops);
extern ssize_t	k_send6			(int socket, const void *buf, size_t len, pim_addr_t src, pim_addr_t dst,
					 uint16_t port, int ifindex, int hops, int tclass);
extern size_t	k_path_mtu		(int socket, pim_addr_t dst);
#endif
extern void	k_set_ttl		(int socket, int t);
#ifdef RAW_OUTPUT_IS_RAW
extern int	curttl;
#endif
extern void	k_set_loop		(int socket, int l);
extern void	k_set_if		(int socket, pim_addr_t ifa);
extern void	k_join			(int socket, pim_addr_t grp, struct uvif *v);
extern void	k_leave			(int socket, pim_addr_t grp, struct uvif *v);
/*
 * Which step of a multi-step kernel call failed, so that the caller can
 * keep the message it has always printed for each.  See kern_mrt_init().
 */
#define KERN_STEP_TABLE	1
#define KERN_STEP_INIT	2
#define KERN_STEP_PIM	3

extern int	kern_routesock		(int ifevent);
extern int	kern_mrt_init		(int sd);
extern int	kern_mrt_done		(int sd);
extern int	kern_add_vif		(int sd, kern_vif_t *vc);
extern int	kern_del_vif		(int sd, vifi_t vifi, kern_vif_t *vc);
extern int	kern_chg_mfc		(int sd, kern_mfc_t *mc);
extern int	kern_del_mfc		(int sd, kern_mfc_t *mc);
extern int	kern_vif_cnt		(int sd, kern_vifcnt_t *vreq);
extern int	kern_sg_cnt		(int sd, kern_sgcnt_t *sgreq);

extern void	k_init_pim		(int socket);
extern void	k_stop_pim		(int socket);
extern int	k_del_mfc		(int socket, pim_addr_t source, pim_addr_t group);
extern int	k_chg_mfc		(int socket, pim_addr_t source, pim_addr_t group, vifi_t iif, uint8_t *oifs,
                                         pim_addr_t rp_addr);
extern void	k_add_vif		(int socket, vifi_t vifi, struct uvif *v);
extern void	k_del_vif		(int socket, vifi_t vifi, struct uvif *v);
extern int	k_get_sg_cnt		(int socket, pim_addr_t source, pim_addr_t group, struct sg_count *retval);

/* main.c */
extern int	register_input_handler	(int fd, ihfunc_t func);
extern int      daemon_restart          (char *buf, size_t len);
extern int      daemon_kill             (char *buf, size_t len);

/* mrt.c */
extern void	init_pim_mrt		(void);
extern mrtentry_t *find_route		(pim_addr_t source, pim_addr_t group, uint16_t flags, char create);
extern grpentry_t *find_group		(pim_addr_t group);
extern void	delete_mrtentry		(mrtentry_t *mrtentry_ptr);
extern void	delete_srcentry		(srcentry_t *srcentry_ptr);
extern void	delete_grpentry		(grpentry_t *grpentry_ptr);
extern void	grp_chain_unlink	(grpentry_t *grp);
extern int	grp_keep_without_rp	(grpentry_t *grp);
extern void	delete_mrtentry_all_kernel_cache (mrtentry_t *mrtentry_ptr);
extern void	move_kernel_cache	(mrtentry_t *mrt, uint16_t flags);
extern void	delete_single_kernel_cache (mrtentry_t *mrtentry_ptr, kernel_cache_t *kernel_cache_ptr);
extern void	delete_single_kernel_cache_addr (mrtentry_t *mrtentry_ptr, pim_addr_t source, pim_addr_t group);
extern void	add_kernel_cache	(mrtentry_t *mrtentry_ptr, pim_addr_t source, pim_addr_t group, uint16_t flags);
/* pim.c */
extern void	init_pim		(void);
/* The dispatcher, and the one entry point of the daemon a fuzz harness can
 * hand a PIM message to: pim_read() has no other caller, and reproducing
 * what this does before the switch -- the header bounds, the version test,
 * the destination table of RFC 7761 sec. 4.9 -- in test/fuzz/fuzz_pim.c
 * would be a copy to keep in step with this one.  Nothing else calls it.
 */
extern void	accept_pim		(ssize_t recvlen);
extern void	pim_dispatch		(pim_addr_t src, pim_addr_t dst, uint8_t ttl, char *msg, size_t len);
extern void	send_pim		(char *buf, struct uvif *v, pim_addr_t dst, int type, size_t len);
extern void	send_pim_unicast	(char *buf, uint8_t tos, uint8_t ttl, const struct uvif *v, pim_addr_t src, pim_addr_t dst, int type, size_t len);

/* pim_proto.c */
extern int	receive_pim_hello	(pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	send_pim_hello		(struct uvif *v, uint16_t holdtime);
extern void	delete_pim_nbr		(pim_nbr_entry_t *nbr_delete);
extern uint32_t	jp_override_timeout	(vifi_t vifi);
extern void	hello_before_send	(vifi_t vifi);
extern uint32_t	prune_pending_delay	(vifi_t vifi);
extern uint8_t	*pim_body_writer	(struct pim_writer *w);
extern int	pim_body_overrun	(const char *what);

/* pim_register.c */
extern uint32_t	register_sg_entries;
extern int	receive_pim_register	(pim_addr_t src, pim_addr_t dst, uint8_t ttl, char *msg, size_t len);
extern int	send_pim_null_register	(mrtentry_t *r);
extern int	receive_pim_register_stop (pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	send_pim_register	(char *pkt, size_t len);

/* pim_jp_proto.c */
extern uint32_t	rpt_prune_entries;
extern int	receive_pim_join_prune	(pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	join_or_prune		(mrtentry_t *mrtentry_ptr, pim_nbr_entry_t *upstream_router);
extern void	send_prune_echo		(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern void     send_pim_join           (pim_nbr_entry_t *pim_nbr, mrtentry_t *mrt, uint16_t flags, uint16_t holdtime);
extern void     send_pim_prune          (pim_nbr_entry_t *pim_nbr, mrtentry_t *mrt, uint16_t flags, uint16_t holdtime);
extern int	add_jp_entry		(pim_nbr_entry_t *pim_nbr, uint16_t holdtime, pim_addr_t group, uint8_t grp_msklen,
                                         pim_addr_t source, uint8_t src_msklen,  uint16_t addr_flags, uint8_t join_prune);
extern void	pack_and_send_jp_message (pim_nbr_entry_t *pim_nbr);
extern void	return_jp_working_buff	(pim_nbr_entry_t *pim_nbr);

/* pim_assert_proto.c */
extern int	receive_pim_assert	(pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	send_pim_assert		(pim_addr_t source, pim_addr_t group, vifi_t vifi, mrtentry_t *mrtentry_ptr);
extern void	send_pim_assert_cancel	(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern int	assert_winner_is_me	(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern int	assert_lost_on		(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern int	lost_assert		(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern int	lost_assert_rpt		(mrtentry_t *mrtentry_ptr, vifi_t vifi);
extern int	age_asserts		(mrtentry_t *mrtentry_ptr, int timers_only);
extern int	assert_clear		(mrtentry_t *mrt, vifi_t vifi);
extern void	assert_neighbor_gone	(vifi_t vifi, pim_addr_t addr, const char *why);
extern void	assert_vif_gone		(mrtentry_t *mrt, vifi_t vifi);
extern int	assert_iif_moved	(mrtentry_t *mrt, vifi_t old_iif);
extern pim_nbr_entry_t *assert_rpf_prime(mrtentry_t *mrt, pim_nbr_entry_t *mrib);

/* pim_bsr.c */
extern int	receive_pim_cand_rp_adv	(pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	receive_pim_bootstrap	(pim_addr_t src, pim_addr_t dst, char *msg, size_t len);
extern int	send_pim_cand_rp_adv	(void);
extern void	send_pim_bootstrap	(void);

/* route.c */
extern uint32_t	local_sg_entries;
extern void	init_route		(void);
extern int	rpf_lookup		(pim_addr_t source, struct rpfctl *rpf);
extern int	set_incoming		(srcentry_t *srcentry_ptr, int srctype);
extern pim_nbr_entry_t *find_pim_nbr	(pim_addr_t source);
extern pim_nbr_entry_t *find_pim_nbr_on_vif (vifi_t vifi, pim_addr_t addr);
extern pim_nbr_entry_t *find_pim_nbr_nexthop (vifi_t vifi, pim_addr_t addr);
extern int	pim_nbr_accepted	(vifi_t vifi, pim_addr_t addr);
extern int	scoped_addr		(vifi_t vifi, pim_addr_t addr);
extern void	recalc_local_members	(vifi_t vifi);
extern int	add_sg_oif		(mrtentry_t *mrtentry_ptr, vifi_t vifi, uint16_t holdtime, int update_holdtime);
extern void	add_leaf		(vifi_t vifi, pim_addr_t source, pim_addr_t group);
extern void	delete_leaf		(vifi_t vifi, pim_addr_t source, pim_addr_t group);
extern int	change_interfaces	(mrtentry_t *mrtentry_ptr,  vifi_t new_iif,
                                         uint8_t *new_joined_oifs_, uint8_t *new_pruned_oifs,
                                         uint8_t *new_leaves_, uint8_t *new_asserted_oifs, uint16_t flags);
extern void	calc_oifs		(mrtentry_t *mrtentry_ptr, uint8_t *oifs_ptr);
extern int	join_desired		(mrtentry_t *mrtentry_ptr);
extern int	source_resolve		(srcentry_t *src);
extern int	prune_desired_rpt	(mrtentry_t *mrtentry_ptr);
extern void	process_kernel_call	(ssize_t recvlen);
extern int	delete_vif_from_mrt	(vifi_t vifi);
extern void	update_sptbit		(mrtentry_t *mrt, vifi_t iif);
extern void	wc_join_gone		(mrtentry_t *wc, vifi_t vifi);
extern void	prune_old_upstream	(mrtentry_t *mrt, pim_nbr_entry_t *old, uint16_t flags);
extern int	jp_ds_state		(const mrtentry_t *mrt, vifi_t vifi);
extern int	jp_ds_apply		(mrtentry_t *mrt, vifi_t vifi, struct jp_act act,
					 uint16_t holdtime, uint64_t ppt_at);
extern int	rpt_ds_state		(const mrtentry_t *mrt, vifi_t vifi, int tmp);
extern int	rpt_ds_apply		(mrtentry_t *mrt, vifi_t vifi, struct jp_act act,
					 uint64_t et_want, uint64_t ppt_at);
extern mrtentry_t *switch_shortest_path	(pim_addr_t source, pim_addr_t group);
extern void	age_routes		(void);
/* How long the last pass of it took, and the longest one so far, in
 * microseconds: doc/TODO.org's open question about the countdown timers,
 * answered by the daemon rather than by a profiler. */
extern uint32_t	route_ageing_usec;
extern uint32_t	route_ageing_peak_usec;
extern int	spt_switch_on_first_packet (void);
extern void	route_timers_schedule	(uint64_t when);
extern void	jp_timer_set		(mrtentry_t *mrt, uint32_t msec);
extern void	jp_timer_fire		(mrtentry_t *mrt);
extern uint32_t	jp_timer_left		(mrtentry_t *mrt);

/* routesock.c and netlink.c, only one of which is built */
extern int	init_routesock		(void);
extern void     routesock_clean         (void);
extern int	k_req_incoming		(pim_addr_t source, struct rpfctl *rpfp);
extern int	k_req_nexthops		(pim_addr_t source, struct rpf_nexthop *nh, int max);
extern int	routing_socket;
extern int	ifevent_socket;
extern const char *rpf_backend;

/* rp.c */
extern void	init_rp_and_bsr		(void);
extern uint16_t	bootstrap_initial_delay (void);
extern void	cand_bsr_address_set	(pim_addr_t addr);
extern void	cand_rp_address_set	(pim_addr_t addr);
extern rp_grp_entry_t *add_rp_grp_entry (cand_rp_t  **used_cand_rp_list,
                                         grp_mask_t **used_grp_mask_list,
                                         pim_addr_t rp_addr,
                                         uint8_t  rp_priority,
                                         uint16_t rp_holdtime,
                                         pim_addr_t group_addr,
                                         pim_addr_t group_mask,
                                         pim_addr_t bsr_hash_mask,
                                         uint16_t fragment_tag);
extern rp_grp_entry_t *add_rp_grp_entry_from (cand_rp_t  **used_cand_rp_list,
                                         grp_mask_t **used_grp_mask_list,
                                         pim_addr_t rp_addr,
                                         uint8_t  rp_priority,
                                         uint16_t rp_holdtime,
                                         pim_addr_t group_addr,
                                         pim_addr_t group_mask,
                                         pim_addr_t bsr_hash_mask,
                                         uint16_t fragment_tag,
                                         uint8_t  origin);
extern uint16_t	rp_grp_holdtime		(const rp_grp_entry_t *entry);
extern void	delete_rp_grp_entry	(cand_rp_t  **used_cand_rp_list, grp_mask_t **used_grp_mask_list,
                                         rp_grp_entry_t *rp_grp_entry_delete);
extern void	delete_grp_mask		(cand_rp_t  **used_cand_rp_list, grp_mask_t **used_grp_mask_list,
                                         pim_addr_t group_addr, pim_addr_t group_mask);
extern void	delete_rp		(cand_rp_t  **used_cand_rp_list, grp_mask_t **used_grp_mask_list,
                                         pim_addr_t rp_addr);
extern void	delete_rp_list		(cand_rp_t  **used_cand_rp_list, grp_mask_t **used_grp_mask_list);
extern int	i_am_rp			(pim_addr_t rp_addr);
extern int	rp_match		(pim_addr_t group, pim_addr_t *rp);
extern rp_grp_entry_t *rp_grp_match	(pim_addr_t group);
extern rp_grp_entry_t *rp_grp_obtain	(pim_addr_t group);
extern uint32_t	embedded_rp_ranges	(void);
extern cand_rp_t *rp_first		(void);
extern cand_rp_t *rp_next		(const cand_rp_t *cand_rp);
extern rpentry_t *rp_find		(pim_addr_t rp_address);
extern int	remap_grpentry		(grpentry_t *grpentry_ptr);
extern int	create_pim_bootstrap_message (char *send_buff, size_t buflen);
extern int	check_mrtentry_rp	(mrtentry_t *mrtentry_ptr, pim_addr_t rp_addr);
extern void	age_misc		(void);


/* trace.c */
/* u_int is promoted uint8_t */
extern void	accept_mtrace		(pim_addr_t src, pim_addr_t dst, pim_addr_t group, char *data, u_int no, int datalen);
extern void	accept_neighbor_request	(pim_addr_t src, pim_addr_t dst);
extern void	accept_neighbor_request2 (pim_addr_t src, pim_addr_t dst);

/* vif.c */
extern void	init_vifs		(void);
extern void	zero_vif		(struct uvif *, int);
extern void	stop_all_vifs		(void);
extern void	check_vif_state		(void);
extern void	rescan_vifs		(void);
extern void	rescan_vifs_request	(void);
extern u_int	vif_secaddrs		(struct ifaddrs *ifap, const char *ifname, pim_addr_t primary,
					 pim_addr_t *list, uint8_t *plens);
extern struct ifaddrs *vif_primary_ifa	(struct ifaddrs *ifap, const char *ifname);
extern pim_addr_t vif_global_addr	(const struct uvif *v);
extern int	vif_has_addr		(const struct uvif *v, pim_addr_t addr);
extern int	rx_ifindex;
extern vifi_t	local_address		(pim_addr_t src);
extern vifi_t	find_vif		(int ifi);
extern vifi_t	find_vif_direct		(pim_addr_t src);
extern vifi_t	find_vif_direct_local	(pim_addr_t src, int rib);
extern pim_addr_t	max_local_address	(void);
extern void	age_vifs		(void);

struct rp_hold {
	struct rp_hold *next;
	pim_addr_t	address;
	pim_addr_t	group;
	pim_addr_t	mask;
	uint8_t		priority;
};

extern struct rp_hold	*g_rp_hold;

/* compat declarations */
#ifndef HAVE_ARC4RANDOM
extern uint32_t	arc4random		(void);
#endif

#ifndef HAVE_STRLCPY
extern size_t	strlcpy			(char *, const char *, size_t);
#endif

#ifndef HAVE_STRLCAT
extern size_t	strlcat			(char *, const char *, size_t);
#endif

#ifndef HAVE_STRTONUM
extern long long strtonum		(const char *, long long, long long, const char **);
#endif

/* pidfile.c and tempfile.c, pimd's own rather than replacements */
extern int	pidfile			(const char *);
extern FILE 	*tempfile		(void);

#endif /* PIMD_DEFS_H_ */

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
