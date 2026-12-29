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
 *  $Id: pimd.h,v 1.27 2003/05/21 10:40:28 pavlin Exp $
 */

#ifndef PIMD_PIMD_H_
#define PIMD_PIMD_H_

#include <netdb.h>
#include <netinet/pim.h>

#include "pim_addr.h"

#define PIM_PROTOCOL_VERSION	2
#define PIMD_VERSION		PIM_PROTOCOL_VERSION
#define PIMD_SUBVERSION         1
#define PIM_CONSTANT            0
#define PIMD_LEVEL (PIM_CONSTANT | PIMD_VERSION | (PIMD_SUBVERSION << 8))

#define INADDR_ALL_PIM_ROUTERS  (uint32_t)0xe000000D	     /* 224.0.0.13 */
#if !defined(INADDR_UNSPEC_GROUP)
#define INADDR_UNSPEC_GROUP     (uint32_t)0xe0000000	     /* 224.0.0.0 */
#endif /* !defined(INADDR_UNSPEC_GROUP) */


/* PIM protocol timers (in seconds) */
#ifndef TIMER_INTERVAL
#define TIMER_INTERVAL		          5 /* virtual timer granularity */
#endif /* TIMER_INTERVAL */

#define PIM_REGISTER_SUPPRESSION_TIMEOUT 60
#define PIM_REGISTER_PROBE_TIME	          5 /* Used to send NULL_REGISTER */
#define PIM_DATA_TIMEOUT                210

#define PIM_TIMER_HELLO_INTERVAL         30
/* RFC 7761 sec. 4.3.1: the range a router randomizes its first Hello on an
 * interface over, so that a whole LAN does not send in the same instant.
 */
#define PIM_TRIGGERED_HELLO_DELAY         5
#define PIM_JOIN_PRUNE_PERIOD	         60
#define PIM_JOIN_PRUNE_HOLDTIME        (3.5 * PIM_JOIN_PRUNE_PERIOD)
/* How many (S,G) entries the Prune(S,G,rpt) messages of neighbors may make
 * this router hold, rpt-prune-limit in pimd.conf.  A cap on state other
 * routers create, not a protocol constant: see rpt_prune_entry().
 */
#define PIM_RPT_PRUNE_LIMIT            1024
/* How many group-to-RP mappings Auto-RP may make this router hold,
 * autorp-limit in pimd.conf.  A cap on state others create, and Auto-RP
 * creates it with no neighbour relationship behind it at all: one datagram
 * can name 255 RPs with 255 group prefixes each.  See autorp_map_get().
 */
#define PIM_AUTORP_LIMIT               1024

/*
 * rp-set-limit in pimd.conf.  How many group ranges the RP set may hold,
 * and the state behind it is a stranger's to create: a Candidate-RP
 * Advertisement is unicast to the BSR, so it needs no neighbour
 * relationship and no place on any link of this router -- one message can
 * name 255 ranges, and receive_pim_cand_rp_adv() took every one of them.
 * See add_grp_mask().
 */
#define PIM_RP_SET_LIMIT               1024
/* And how many group ranges whose addresses name another router as their RP,
 * embedded-rp-limit in pim6d.conf: a host makes one by joining a group of its
 * choosing.  See rp_grp_obtain(). */
#define PIM_EMBEDDED_RP_LIMIT          256

/*
 * How many RPs one group range may have.  The wire says 255: a Bootstrap
 * carries the count of them in a byte (RFC 5059 sec. 4.1), and
 * grp_mask_t's group_rp_number is the byte that holds it here.  Without a
 * cap the 256th Candidate-RP Advertisement for a range -- 256 unicast
 * messages from anywhere that can reach the BSR -- wraps that byte to
 * zero, which puts a false count on the wire and, worse, makes the length
 * of the message disagree with the list it is built from.
 */
#define PIM_MAX_RP_PER_RANGE           255
/* How many (S,G) entries data from directly connected sources may make this
 * router hold as their DR, local-sg-limit in pimd.conf.  Another cap on state
 * others create, not a protocol constant: see local_sg_entry().
 */
#define PIM_LOCAL_SG_LIMIT             4096
/* How many (S,G) entries PIM Register messages may make this router hold as
 * an RP, register-sg-limit in pimd.conf.  Each Register names a source and a
 * group of its sender's choosing: see register_sg_entry().
 */
#define PIM_REGISTER_SG_LIMIT          4096
/* The Registers an Anycast-RP member copies to the rest of its set, per
 * second over every set: in all, and those copied whole with their data.
 * Past the second a copy is sent as a Null-Register, past the first it is
 * not sent.  RFC 4610 leaves rate limiting to the DR, which a sender that
 * is not a DR does not do; see copy_register_to_set().
 */
#define ANYCAST_RP_COPY_RATE           256
#define ANYCAST_RP_DATA_COPY_RATE      64
/* The ICMPv6 Packet Too Big messages a DR sends, per second over every source */
#define PACKET_TOO_BIG_RATE            100
/* RFC 8200 sec. 5: every IPv6 link takes this much */
#define IPV6_LINK_MTU_MIN              1280
/* RFC 7761 sec. 4.11 Override_Interval, the range t_override is drawn from.
 * This was RFC 2362's [Random-Delay-Join-Timeout], 4.5, a different quantity.
 */
#define PIM_OVERRIDE_INTERVAL           2.5
/* Propagation_Delay(I) of sec. 4.3.3, the other half of
 * J/P_Override_Interval(I).  Both are seconds here and milliseconds on the
 * wire, which is the only unit the LAN Prune Delay option has.
 *
 * The same section asks implementers to "enforce a lower bound on the
 * permitted values for this delay to allow for scheduling and processing
 * delays within their router".  This used to be the whole of TIMER_INTERVAL,
 * because an override Join waited for age_routes() to build it; the Join
 * Timer schedules its own pass now (jp_timer_set() in src/route.c), so the
 * default is enough.
 */
#define PIM_PROPAGATION_DELAY           0.5
#define PIM_MSEC(secs)                  ((uint16_t)((secs) * 1000))

/* TODO: XXX: cannot be shorter than 10 seconds (not in the spec)
 * MAX: Cisco max value (16383) for ip pim rp-candidate interval. */
#define PIM_MIN_CAND_RP_ADV_PERIOD       10
#define PIM_DEFAULT_CAND_RP_ADV_PERIOD   60
#define PIM_MAX_CAND_RP_ADV_PERIOD       16383

#define PIM_BOOTSTRAP_PERIOD             60 /* RFC5059 section 5 */
#define PIM_MIN_BOOTSTRAP_PERIOD         10 /* RFC5059 section 5 */
/* Let RP holdtime fit in 16 bits in the BSM */
#define PIM_MAX_BOOTSTRAP_PERIOD     (65535 / 2.5)

#define PIM_TIMER_HELLO_HOLDTIME       (3.5 * PIM_TIMER_HELLO_INTERVAL)
#define PIM_ASSERT_TIMEOUT              180
#define PIM_ASSERT_OVERRIDE_INTERVAL      3
/* RFC 7761 sec. 4.6.1 Actions A1 and A3 arm the winner at Assert_Time -
 * Assert_Override_Interval so that its resend reaches the losers before
 * their own Assert_Time is out.  The Assert Timer is a deadline with a pass
 * of its own scheduled for it, see assert_won(), so the 3 seconds between
 * the two are 3 seconds and not whatever a 5-second tick leaves of them.
 */
#define PIM_ASSERT_WINNER_TIMEOUT					\
	(PIM_ASSERT_TIMEOUT - PIM_ASSERT_OVERRIDE_INTERVAL)

/* Misc definitions */
#define PIM_DEFAULT_CAND_RP_PRIORITY      0 /* 0 is the highest. Don't know
					     * why this is the default.
					     * See the PS version (Mar' 97),
					     * pp.22 bottom of the spec.
					     */
#define PIM_MAX_CAND_RP_PRIORITY        255 /* 255 is the highest. */

#define PIM_DEFAULT_BSR_PRIORITY          0 /* 0 is the lowest               */
#define PIM_MAX_CAND_BSR_PRIORITY         PIM_MAX_CAND_RP_PRIORITY

#define RP_DEFAULT_HASHMASKLEN  (PIM_ADDR_BITS - 2) /* the default group msklen used
					     * by the hash function to 
					     * calculate the group-to-RP
					     * mapping
					     */
#define SINGLE_SRC_MSKLEN	PIM_ADDR_BITS /* the single source mask length */
#define SINGLE_GRP_MSKLEN	PIM_ADDR_BITS /* the single group mask length  */
#define PIM_MAX_MSKLEN		PIM_ADDR_BITS /* the widest a mask length
					     * may be, RFC 7761 sec. 4.9.1;
					     * anything above it off the wire
					     * is refused by the parsers
					     */
#define PIM_GROUP_PREFIX_DEFAULT_MASKLEN 16 /* The default group masklen if
					     * omitted in the config file.
					     * XXX: not set to 4, because
					     * a small mis-configuration
					     * may concentrate all multicast
					     * traffic in a single RP
					     */
#define PIM_GROUP_PREFIX_MIN_MASKLEN ADDR_GROUPS_LEN /* group prefix minimum length */

/* Datarate related definitions */

/*
 * This is the threshold for the last hop router, or the RP, to
 * initiate switching to the shortest path tree.  Like Cisco we
 * change to SPT on first packet to the (S,G), but only after
 * 100 seconds (Xorp does this and Pavlin knows his PIM-SM-FU)
 */
#define SPT_THRESHOLD_DEFAULT_MODE        SPT_PACKETS
#define SPT_THRESHOLD_DEFAULT_RATE        0
#define SPT_THRESHOLD_DEFAULT_PACKETS     0
#define SPT_THRESHOLD_DEFAULT_INTERVAL    100

#define UCAST_ROUTING_CHECK_INTERVAL      20 /* Unfortunately, if the unicast
                                              * routing changes, the kernel
                                              * or any of the existing
                                              * unicast routing daemons
                                              * don't send us a signal.
                                              * Have to ask periodically the
                                              * kernel for any route changes.
                                              * Default: every 20 seconds.
                                              * Sigh.
                                              */


#define DEFAULT_PHY_RATE_LIMIT  0             /* default phyint rate limit  */
#define DEFAULT_REG_RATE_LIMIT  0             /* default register_vif rate limit  */

/**************************************************************************
 * PIM Encoded-Unicast, Encoded-Group and Encoded-Source Address formats  *
 *************************************************************************/
/* Address families definition */
#define ADDRF_RESERVED  0
#define ADDRF_IPv4      1
#define ADDRF_IPv6      2
#define ADDRF_NSAP      3
#define ADDRF_HDLC      4
#define ADDRF_BBN1822   5
#define ADDRF_802       6
#define ADDRF_ETHERNET  ADDRF_802
#define ADDRF_E163      7
#define ADDRF_E164      8
#define ADDRF_SMDS      ADDRF_E164
#define ADDRF_ATM       ADDRF_E164
#define ADDRF_F69       9
#define ADDRF_TELEX     ADDRF_F69
#define ADDRF_X121      10
#define ADDRF_X25       ADDRF_X121
#define ADDRF_IPX       11
#define ADDRF_APPLETALK 12
#define ADDRF_DECNET_IV 13
#define ADDRF_BANYAN    14
#define ADDRF_E164_NSAP 15

/* Addresses Encoding Type, the native one of either family */
#define ADDRT_NATIVE    0

/* The family every encoded address of this daemon is of */
#if PIM_IPV == 4
#define PIM_ADDRF	ADDRF_IPv4
#else
#define PIM_ADDRF	ADDRF_IPv6
#endif


/* Encoded-Unicast: 6 bytes long, 18 with IPv6 */
typedef struct pim_encod_uni_addr_ {
    uint8_t      addr_family;
    uint8_t      encod_type;
    pim_addr_t   unicast_addr;        /* XXX: Note the 32-bit boundary
				      * misalignment for  the unicast
				      * address when placed in the
				      * memory. Must read it byte-by-byte!
				      */
} pim_encod_uni_addr_t;
#define PIM_ENCODE_UNI_ADDR_LEN (2 + sizeof(pim_addr_t))

/* Encoded-Group */
typedef struct pim_encod_grp_addr_ {
    uint8_t      addr_family;
    uint8_t      encod_type;
    uint8_t      reserved;
    uint8_t      masklen;
    pim_addr_t   mcast_addr;
} pim_encod_grp_addr_t;
#define PIM_ENCODE_GRP_ADDR_LEN (4 + sizeof(pim_addr_t))

/* Encoded-Source */
typedef struct pim_encod_src_addr_ {
    uint8_t      addr_family;
    uint8_t      encod_type;
    uint8_t      flags;
    uint8_t      masklen;
    pim_addr_t   src_addr;
} pim_encod_src_addr_t;
#define PIM_ENCODE_SRC_ADDR_LEN (4 + sizeof(pim_addr_t))
/* Byte offset of the Mask Len inside an Encoded-Group or Encoded-Source
 * address, both of which carry it fourth: family, type, flags, mask len.
 * See GET_EGADDR() and GET_ESADDR() below, which read them in that order.
 */
#define PIM_ENCODE_MSKLEN_OFF   3

/* And of the address family and encoding type, which every encoded address
 * carries first and second whatever its kind.
 */
#define PIM_ENCODE_FAMILY_OFF   0
#define PIM_ENCODE_ETYPE_OFF    1

/* The third byte of an Encoded-Group: the Bidirectional-PIM bit, six
 * reserved bits and the admin-scope-zone bit, RFC 7761 sec. 4.9.1.  pimd
 * sends zero in all of it and implements neither, so a range that declares
 * itself either is a range this router cannot carry.
 */
#define EGADDR_B_BIT            0x80
#define EGADDR_Z_BIT            0x01

#define USADDR_RP_BIT 0x1
#define USADDR_WC_BIT 0x2
#define USADDR_S_BIT  0x4

/**************************************************************************
 *                       PIM Messages formats                             *
 *************************************************************************/
/* TODO: XXX: some structures are probably not used at all */

typedef struct pim pim_header_t;

/* PIM Hello */
typedef struct pim_hello_ {
    uint16_t     option_type;   /* Option type */
    uint16_t     option_length; /* Length of the Option Value field in bytes */
} pim_hello_t;

/* PIM Register */
typedef struct pim_register_ {
    uint32_t     reg_flags;
} pim_register_t;

/* PIM Register-Stop */
typedef struct pim_register_stop_ {
    pim_encod_grp_addr_t encod_grp;
    pim_encod_uni_addr_t encod_src; /* XXX: 6 bytes long, misaligned */
} pim_register_stop_t;

/* PIM Join/Prune: XXX: all 32-bit addresses misaligned! */
typedef struct pim_jp_header_ {
    pim_encod_uni_addr_t encod_upstream_nbr;
    uint8_t     reserved;
    uint8_t     num_groups;
    uint16_t    holdtime;
} pim_jp_header_t;

typedef struct pim_jp_encod_grp_ {
    pim_encod_grp_addr_t   encod_grp;
    uint16_t                number_join_src;
    uint16_t                number_prune_src;
} pim_jp_encod_grp_t;

#define PIM_ACTION_NOTHING 0
#define PIM_ACTION_JOIN    1
#define PIM_ACTION_PRUNE   2

#define PIM_IIF_SOURCE     1
#define PIM_IIF_RP         2

#define PIM_ASSERT_RPT_BIT 0x80000000

/* infinite_assert_metric(), RFC 7761 sec. 4.6.3: {1, infinity, infinity, 0}.
 * The RPT bit is the top bit of the preference field, so "infinity" is the
 * rest of it.  An Assert carrying this loses to every real metric, which is
 * the whole of what sec. 4.6.4 needs an AssertCancel to be, and
 * test/cbmc/assert.c proves it does.
 */
#define PIM_ASSERT_INFINITE_PREFERENCE	(PIM_ASSERT_RPT_BIT | 0x7fffffff)
#define PIM_ASSERT_INFINITE_METRIC	0xffffffff


/* PIM messages type */
#ifndef PIM_HELLO
#define PIM_HELLO               0
#endif
#ifndef PIM_REGISTER
#define PIM_REGISTER            1
#endif
#ifndef PIM_REGISTER_STOP
#define PIM_REGISTER_STOP       2
#endif
#ifndef PIM_JOIN_PRUNE
#define PIM_JOIN_PRUNE          3
#endif
#ifndef PIM_BOOTSTRAP
#define PIM_BOOTSTRAP		4
#endif
#ifndef PIM_ASSERT
#define PIM_ASSERT              5
#endif
#ifndef PIM_GRAFT
#define PIM_GRAFT               6
#endif
#ifndef PIM_GRAFT_ACK
#define PIM_GRAFT_ACK           7
#endif
#ifndef PIM_CAND_RP_ADV
#define PIM_CAND_RP_ADV         8
#endif

#define PIM_V2_HELLO            PIM_HELLO
#define PIM_V2_REGISTER         PIM_REGISTER
#define PIM_V2_REGISTER_STOP    PIM_REGISTER_STOP
#define PIM_V2_JOIN_PRUNE       PIM_JOIN_PRUNE
#define PIM_V2_BOOTSTRAP	PIM_BOOTSTRAP
#define PIM_V2_ASSERT           PIM_ASSERT
#define PIM_V2_GRAFT            PIM_GRAFT
#define PIM_V2_GRAFT_ACK        PIM_GRAFT_ACK
#define PIM_V2_CAND_RP_ADV      PIM_CAND_RP_ADV

#define PIM_V1_QUERY            0
#define PIM_V1_REGISTER         1
#define PIM_V1_REGISTER_STOP    2
#define PIM_V1_JOIN_PRUNE       3
#define PIM_V1_RP_REACHABILITY  4
#define PIM_V1_ASSERT           5
#define PIM_V1_GRAFT            6
#define PIM_V1_GRAFT_ACK        7

/* Vartious options from PIM messages definitions */
/* PIM_HELLO definitions */
/* The No-Forward bit, RFC 5059 sec. 4.1: the top bit of the byte every
 * other message type calls Reserved.  A Bootstrap carrying it is the quick
 * refresh of sec. 3.5.1, handed to a router that has just come up: the
 * receiver skips the RPF check the bit exists to waive, and does not pass
 * it on.
 */
#define PIM_BOOTSTRAP_NO_FORWARD	0x80

#define PIM_HELLO_HOLDTIME              1
#define PIM_HELLO_HOLDTIME_LEN          2
#define PIM_HELLO_HOLDTIME_FOREVER      0xffff

#define PIM_HELLO_LAN_PRUNE_DELAY       2
#define PIM_HELLO_LAN_PRUNE_DELAY_LEN   4
/* The T bit of sec. 4.9.2, the top bit of the Propagation_Delay field */
#define PIM_LAN_PRUNE_DELAY_T_BIT       0x8000

#define PIM_HELLO_DR_PRIO               19
#define PIM_HELLO_DR_PRIO_LEN           4
#define PIM_HELLO_DR_PRIO_DEFAULT       1

#define PIM_HELLO_GENID                 20
#define PIM_HELLO_GENID_LEN             4

/* RFC 7761 sec. 4.9.2: a run of Encoded-Unicast addresses, no count */
#define PIM_HELLO_ADDR_LIST             24

/*
 * A Hello's options, as src/pim_parse.c decodes them: bytes in, fields out,
 * every bounds check of the message in one place and no global read, so
 * that test/cbmc/ can prove it rather than sample it.  What the options
 * *mean* -- the default holdtime of an absent one, which addresses are
 * hosts, a neighbour going down -- is receive_pim_hello()'s to decide.
 *
 * The Address List is kept where it is in the message and handed out one
 * entry at a time by pim_hello_addr(), whose bound is what the decoder
 * checked: a list is there only when it is a whole number of IPv4 entries,
 * every one of them IPv4.
 */
typedef struct {
    uint16_t  holdtime;
    int8_t    holdtime_present;
    uint32_t  dr_prio;
    int8_t    dr_prio_present;
    uint32_t  genid;
    int8_t    lan_delay_present;
    int8_t    tracking_support;
    uint16_t  propagation_delay;
    uint16_t  override_interval;
    const uint8_t *addr_list;	/* Address List option, in the message */
    uint16_t  addr_list_len;

    /* Why the message, or only its Address List, was refused, for the
     * caller's log: the option and the length it came with, and the
     * address family and encoding type of the entry that was not IPv4. */
    uint16_t  bad_type;
    uint16_t  bad_len;
    int8_t    addr_list_refused;
    uint8_t   bad_family;
    uint8_t   bad_etype;
} pim_hello_opts_t;

/* What pim_parse_hello() says */
#define PIM_HELLO_OK            0	/* parsed; an Address List may be refused */
#define PIM_HELLO_SHORT         1	/* an option runs past the message	   */
#define PIM_HELLO_BADOPTLEN     2	/* a known option of a length it cannot have */

/* Why an Address List was read as no list at all */
#define PIM_HELLO_ADDRS_LEN     1	/* not a whole number of IPv4 entries	   */
#define PIM_HELLO_ADDRS_FAMILY  2	/* an entry that is not IPv4		   */

int      pim_parse_hello(const void *msg, size_t len, pim_hello_opts_t *opts);
pim_addr_t pim_hello_addr (const pim_hello_opts_t *opts, uint16_t i);

/*
 * A Join/Prune, RFC 7761 sec. 4.9.5, as src/pim_parse.c decodes it.
 * pim_parse_jp() walks the whole message once and refuses it unless every
 * group set is inside it and every address is one pimd can read; only then
 * do pim_jp_group() and pim_jp_source() hand out the sets and their entries,
 * which is the one way receive_pim_join_prune() reads them, as often and in
 * whatever order its passes want.
 */
#define PIM_JOIN_PRUNE_MINLEN	(sizeof(pim_header_t) + PIM_ENCODE_UNI_ADDR_LEN + 4)
#define PIM_JP_GRP_SET_LEN	(PIM_ENCODE_GRP_ADDR_LEN + 4)	/* group, #joins, #prunes */

typedef struct {
    pim_addr_t upstream;		/* network order */
    uint16_t holdtime;
    uint8_t  num_groups;
    const uint8_t *groups;	/* the first group set, in the message */

    /* What was refused, for the caller's log */
    uint8_t  bad_family;
    uint8_t  bad_etype;
    uint8_t  bad_masklen;
} pim_jp_t;

typedef struct {
    pim_addr_t group;		/* network order */
    uint8_t  masklen;
    uint16_t num_j;
    uint16_t num_p;
    const uint8_t *srcs;	/* num_j joined, then num_p pruned */
} pim_jp_grp_t;

typedef struct {
    pim_addr_t addr;		/* network order */
    uint8_t  flags;
    uint8_t  masklen;
} pim_jp_src_t;

/* What pim_parse_jp() says.  The first three are about the header and the
 * rest about a group set, which the caller logs after the message itself. */
#define PIM_JP_OK		0
#define PIM_JP_SHORT		1	/* shorter than the header		*/
#define PIM_JP_UPSTREAM		2	/* an upstream address that is not IPv4	*/
#define PIM_JP_NOGROUPS		3	/* a group count of zero		*/
#define PIM_JP_TRUNCATED	4	/* a group set runs past the message	*/
#define PIM_JP_GRP_MASKLEN	5	/* a group mask wider than an address	*/
#define PIM_JP_GRP_FAMILY	6	/* a group address that is not IPv4	*/
#define PIM_JP_SRC_FAMILY	7	/* a source address that is not IPv4	*/
#define PIM_JP_SRC_MASKLEN	8	/* a source mask that is not a host's	*/

int            pim_parse_jp (const void *msg, size_t len, pim_jp_t *jp);
const uint8_t *pim_jp_group (const uint8_t *set, pim_jp_grp_t *grp);
void           pim_jp_source(const pim_jp_grp_t *grp, uint32_t i, pim_jp_src_t *src);

/*
 * A Bootstrap, RFC 5059 sec. 3.1, as src/pim_parse.c decodes it: the
 * header, then num_sets group sets, each checked to be inside the message
 * with its RP records before receive_pim_bootstrap() commits to anything.
 * pim_bsr_group() and pim_bsr_rp() are then the one way to them, and the
 * next set is always where the fragment RP count says, so no reading of
 * the message can step into the middle of another set's RP records.
 *
 * A set is walked only while a whole set with one RP record still fits,
 * PIM_BSR_GRP_SET_LEN + PIM_BSR_RP_LEN bytes, which is what pimd has
 * always done: trailing bytes too few for that are not a set.
 */
#define PIM_BOOTSTRAP_MINLEN	(sizeof(pim_header_t) + 4 + PIM_ENCODE_UNI_ADDR_LEN)
#define PIM_BSR_GRP_SET_LEN	(PIM_ENCODE_GRP_ADDR_LEN + 4)	/* group, counts, reserved */
#define PIM_BSR_RP_LEN		(PIM_ENCODE_UNI_ADDR_LEN + 4)	/* RP, holdtime, priority */

typedef struct {
    uint16_t frag_tag;
    uint8_t  hash_masklen;
    uint8_t  priority;
    pim_addr_t bsr;		/* network order */
    int      no_forward;
    const uint8_t *sets;	/* the first group set, in the message */
    unsigned num_sets;

    /* What was refused, for the caller's log */
    uint8_t  bad_family;
    uint8_t  bad_etype;
    uint8_t  bad_masklen;
    uint8_t  bad_count;
} pim_bsr_t;

typedef struct {
    pim_encod_grp_addr_t grp;	/* the Encoded-Group as sent */
    uint8_t  rp_count;
    uint8_t  frag_rp_count;
    const uint8_t *rps;		/* frag_rp_count RP records */
} pim_bsr_grp_t;

typedef struct {
    pim_addr_t addr;		/* network order */
    uint16_t holdtime;
    uint8_t  priority;
} pim_bsr_rp_t;

/* What pim_parse_bsr() says: the first three about the header, which the
 * caller answers at once, the last three about a group set, which it
 * answers once it knows the message is one it would act on. */
#define PIM_BSR_OK		0
#define PIM_BSR_SHORT		1	/* shorter than the header		*/
#define PIM_BSR_FAMILY		2	/* a BSR address that is not IPv4	*/
#define PIM_BSR_HASH_MASKLEN	3	/* a hash mask wider than an address	*/
#define PIM_BSR_GRP_MASKLEN	4	/* a group mask wider than an address	*/
#define PIM_BSR_GRP_FAMILY	5	/* a group address that is not IPv4	*/
#define PIM_BSR_TRUNCATED	6	/* RP records run past the message	*/

int            pim_parse_bsr(const void *msg, size_t len, pim_bsr_t *bsr);
const uint8_t *pim_bsr_group(const uint8_t *set, pim_bsr_grp_t *grp);
void           pim_bsr_rp   (const pim_bsr_grp_t *grp, uint8_t i, pim_bsr_rp_t *rp);

/*
 * A Candidate-RP-Advertisement, RFC 5059 sec. 3.3.  The prefixes are
 * handed out by pim_crp_prefix(), and only num_prefixes of them: the ones
 * the prefix count claims and the message holds.  prefix_cnt is kept
 * apart because the two differ when the message is cut short, which the
 * caller refuses -- after acting on the prefixes before the cut, as pimd
 * always has.
 */
#define PIM_CAND_RP_ADV_MINLEN	(sizeof(pim_header_t) + 4 + PIM_ENCODE_UNI_ADDR_LEN)

typedef struct {
    uint8_t  prefix_cnt;	/* as sent */
    uint8_t  priority;
    uint16_t holdtime;
    pim_addr_t rp;		/* network order */
    const uint8_t *prefixes;
    uint8_t  num_prefixes;	/* how many of them the message holds */

    uint8_t  bad_family;
    uint8_t  bad_etype;
} pim_crp_t;

#define PIM_CRP_OK		0
#define PIM_CRP_SHORT		1	/* shorter than the header		*/
#define PIM_CRP_FAMILY		2	/* an RP address that is not IPv4	*/

int  pim_parse_crp (const void *msg, size_t len, pim_crp_t *crp);
void pim_crp_prefix(const pim_crp_t *crp, uint8_t i, pim_encod_grp_addr_t *grp);

/*
 * A Register, RFC 7761 sec. 4.9.3: the flags word and the inner IP header,
 * read at the offsets of the wire rather than through struct ip, whose
 * bitfields are the compiler's.  inner_len is the sender's ip_len and
 * bounds nothing by itself; `whole' says it is a packet the message holds,
 * which is what a copy of the Register may carry.  null_hlen is the length
 * of a Null-Register's dummy header to checksum, bounded by what arrived,
 * and zero where its checksum is zero and sec. 4.9.3 says not to look.
 */
#define PIM_REGISTER_MINLEN	(sizeof(pim_header_t) + sizeof(pim_register_t) + IP_HDR_MINLEN)

/* Offsets of the IP header fields of a Register's inner header, which
 * src/pim_parse.c reads and src/pim_encode.c writes for a Null-Register */
#if PIM_IPV == 4
#define IP_OFF_VHL	0	/* version and header length, a nibble each */
#define IP_OFF_TOS	1
#define IP_OFF_LEN	2
#define IP_OFF_TTL	8
#define IP_OFF_PROTO	9
#define IP_OFF_SUM	10
#define IP_OFF_SRC	12
#define IP_OFF_DST	16
#define IP_HDR_MINLEN	20
#define IP_HDR_VERSION	4
#else
#define IP_OFF_VTF	0	/* version, traffic class and flow label */
#define IP_OFF_LEN	4	/* of what is behind this header */
#define IP_OFF_PROTO	6
#define IP_OFF_TTL	7
#define IP_OFF_SRC	8
#define IP_OFF_DST	24
#define IP_HDR_MINLEN	40
#define IP_HDR_VERSION	6
#define IP_NULL_PIMLEN	4	/* the dummy PIM header behind it, sec. 4.9.3 */
#endif

typedef struct {
    int      is_null;
    const uint8_t *body;	/* the flags word: what a copy starts with */
    const uint8_t *inner;	/* the inner IP header */
    size_t   avail;		/* bytes from inner to the end of the message */
    uint8_t  inner_version;
    uint8_t  inner_tos;		/* or traffic class */
    uint32_t inner_len;		/* the whole packet by its header, host order */
    pim_addr_t inner_src;		/* network order */
    pim_addr_t inner_grp;		/* network order */
    int      whole;		/* inner_len bytes of packet are in the message */
    size_t   null_hlen;		/* dummy header bytes to checksum, or 0: the IPv4
				 * header, or the PIM one behind an IPv6 one */
    size_t   bad_hlen;
} pim_reg_t;

#define PIM_REG_OK		0
#define PIM_REG_SHORT		1	/* no room for one inner IP header	*/
#define PIM_REG_VERSION		2	/* a data Register of the other family	*/
#define PIM_REG_NULL_HLEN	3	/* a dummy header longer than arrived	*/

int  pim_parse_register(const void *msg, size_t len, pim_reg_t *reg);
void pim_parse_inner   (const uint8_t *hdr, pim_reg_t *reg);

/*
 * A Register-Stop, sec. 4.9.4, and an Assert, sec. 4.9.6.  The lengths are
 * everything either message holds, and everything its parser reads: pim.c
 * only guarantees a PIM header, and a message cut short to it once had
 * the parser reading whatever the previous packet left in the receive
 * buffer -- suppressing registers for the (S,G) that came out of it, in
 * the Register-Stop's case.
 */
#define PIM_REGISTER_STOP_MINLEN (sizeof(pim_header_t) + PIM_ENCODE_GRP_ADDR_LEN \
				  + PIM_ENCODE_UNI_ADDR_LEN)
#define PIM_ASSERT_MINLEN	(sizeof(pim_header_t) + PIM_ENCODE_GRP_ADDR_LEN	\
				 + PIM_ENCODE_UNI_ADDR_LEN + 2 * sizeof(uint32_t))

typedef struct {
    pim_addr_t group;		/* network order */
    pim_addr_t source;		/* network order */
    uint32_t preference;	/* Assert only, host order, RPT bit included */
    uint32_t metric;		/* Assert only, host order */
} pim_sg_msg_t;

#define PIM_SG_OK		0
#define PIM_SG_SHORT		1
#define PIM_SG_FAMILY		2	/* an encoded address that is not IPv4 */

int pim_parse_register_stop(const void *msg, size_t len, pim_sg_msg_t *rs);
int pim_parse_assert       (const void *msg, size_t len, pim_sg_msg_t *as);

/*
 * The other direction, src/pim_encode.c: a buffer, where writing has got
 * to, and how much is left.  Every put checks the room first and writes
 * nothing that does not fit; the first one that does not fit makes the
 * writer full, and a full writer writes nothing again, so a builder asks
 * once at the end whether its message is whole rather than after every
 * field.  A builder that writes only through this cannot write past its
 * buffer whatever its own arithmetic says, which test/cbmc/encode.c proves
 * of the writer once instead of of every builder.
 *
 * Addresses go in network order, as pimd keeps them, and are written as
 * the bytes they are; the 16- and 32-bit numbers go in host order and are
 * written big-endian.  It replaced the PUT_* macros this file had, which
 * wrote wherever their pointer pointed.
 */
struct pim_writer {
    uint8_t *p;			/* the next byte to write */
    size_t   left;		/* bytes from p to the end of the buffer */
    int      full;		/* a put did not fit */
};

void   pim_writer_init  (struct pim_writer *w, void *buf, size_t len);
int    pim_writer_room  (const struct pim_writer *w, size_t n);
size_t pim_writer_used  (const struct pim_writer *w, const void *buf);
int    pim_put_u8       (struct pim_writer *w, uint8_t val);
int    pim_put_u16      (struct pim_writer *w, uint16_t val);
int    pim_put_u32      (struct pim_writer *w, uint32_t val);
int    pim_put_euaddr   (struct pim_writer *w, pim_addr_t addr);
int    pim_put_egaddr   (struct pim_writer *w, pim_addr_t addr, uint8_t masklen, uint8_t reserved);
int    pim_put_esaddr   (struct pim_writer *w, pim_addr_t addr, uint8_t masklen, uint8_t flags);
int    pim_put_bytes    (struct pim_writer *w, const void *src, size_t n);
int    pim_encode_register_stop(struct pim_writer *w, pim_addr_t group, pim_addr_t source);
int    pim_encode_assert(struct pim_writer *w, pim_addr_t group, pim_addr_t source,
			 uint32_t preference, uint32_t metric);
int    pim_encode_null_register(struct pim_writer *w, pim_addr_t source, pim_addr_t group,
				uint8_t ttl, uint8_t **hdr);
int    pim_encode_bsr_hdr(struct pim_writer *w, uint16_t frag_tag, uint8_t hash_masklen,
			  uint8_t priority, pim_addr_t bsr);
int    pim_encode_bsr_group(struct pim_writer *w, pim_addr_t group, uint8_t masklen,
			    uint8_t rp_count, uint8_t frag_rp_count);
int    pim_encode_bsr_rp(struct pim_writer *w, pim_addr_t rp, uint16_t holdtime, uint8_t priority);
int    pim_encode_jp_hdr(struct pim_writer *w, pim_addr_t upstream, uint16_t holdtime,
			 uint8_t **num_groups);
int    pim_encode_jp_group(struct pim_writer *w, pim_addr_t group, uint8_t masklen,
			   uint16_t num_joins, uint16_t num_prunes,
			   const void *joins, size_t joins_len,
			   const void *prunes, size_t prunes_len);
int    pim_encode_jp_source(struct pim_writer *w, pim_addr_t source, uint8_t masklen, uint8_t flags);
int    pim_encode_hello (struct pim_writer *w, uint16_t holdtime, uint16_t propagation_delay,
			 uint16_t override_interval, uint32_t dr_prio, uint32_t genid,
			 const pim_addr_t *secaddrs, size_t nsec);
int    pim_encode_crp_hdr(struct pim_writer *w, uint8_t priority, uint16_t holdtime,
			  pim_addr_t rp, uint8_t **cnt);
int    pim_encode_crp_prefix(struct pim_writer *w, pim_addr_t group, uint8_t masklen);
int    autorp_encode_hdr(struct pim_writer *w, unsigned type, unsigned rpcnt, uint16_t holdtime);
int    autorp_encode_rp (struct pim_writer *w, pim_addr_t rp_addr, unsigned grpcnt);
int    autorp_encode_grp(struct pim_writer *w, pim_addr_t group_addr, uint8_t masklen, int negative);

/* The Assert decisions that read no state, src/pim_assert.c */
int    compare_metrics  (uint32_t local_preference, uint32_t local_metric,
			 pim_addr_t local_address, uint32_t remote_preference,
			 uint32_t remote_metric, pim_addr_t remote_address);

/*
 * Where on an entry an Assert arrived: an interface the entry forwards
 * onto, or holds out of its olist for a lost Assert; its RPF interface;
 * or neither.
 */
#define ASSERT_ELSEWHERE	0
#define ASSERT_DOWNSTREAM	1
#define ASSERT_UPSTREAM		2

/*
 * What one of the two machines of RFC 7761 sec. 4.6 sees of one interface
 * when an Assert arrives on it, everything assert_decide() reads.  The
 * winner fields are the per-interface state of the entry holding it,
 * zero where there is none; the preferences carry the RPT bit on top.
 */
struct assert_view {
    int      wc;		/* the (*,G) machine, sec. 4.6.2 */
    int      tracking;		/* the interface interests the entry */
    int      where;		/* ASSERT_DOWNSTREAM and friends */
    int      has_state;		/* the entry has a slot for the interface */
    int      spt;		/* SPTbit(S,G) */
    int      has_upstream;	/* the entry has an RPF neighbor */
    pim_addr_t winner;		/* AssertWinner, 0 in NoInfo */
    int      is_winner;		/* ... and it is this router */
    uint32_t win_pref;		/* AssertWinnerMetric */
    uint32_t win_metric;
    uint32_t my_pref;		/* my_assert_metric() */
    uint32_t my_metric;
    pim_addr_t my_addr;		/* this router's address on the interface */
    pim_addr_t src;		/* the Assert's sender */
    uint32_t pref;		/* and its metric */
    uint32_t metric;
};

/* What assert_decide() asks of the caller, by the actions of sec. 4.6 */
#define ASSERT_ACT_NONE		0	/* nothing changes */
#define ASSERT_ACT_SEND		1	/* A1, A3: send our Assert, Winner */
#define ASSERT_ACT_STORE	2	/* A2: store the sender as winner */
#define ASSERT_ACT_LOSE		3	/* A2, A6: Loser, the olist loses I */
#define ASSERT_ACT_CLEAR	4	/* A5: back to NoInfo */
#define ASSERT_ACT_FOLLOW	5	/* A2, A6 upstream: RPF' follows it */

int    assert_decide    (const struct assert_view *v);

/*
 * What one run of one of the two Assert machines did with the message, as
 * the ordering of sec. 4.6.2 needs it: ASSERT_MOVED took it, ASSERT_NOTHING
 * did not, ASSERT_CANCELLED left the Loser state on the winner's
 * AssertCancel, and ASSERT_REFUSED took it with nowhere to keep the state.
 */
#define ASSERT_NOTHING		0
#define ASSERT_MOVED		1
#define ASSERT_CANCELLED	2
#define ASSERT_REFUSED		3

int    assert_rc        (int act, uint32_t pref, uint32_t metric);
int    assert_wc_may_run(int sg_held, int sg_rc);

/*
 * The downstream machines of RFC 7761 sec. 4.5.1 to 4.5.3, src/pim_jp.c.
 * The (*,G) and (S,G) ones share a table and its states; the (S,G,rpt) one
 * has five, two of them transient while one message is read.
 */
#define JP_DS_NI		0	/* NoInfo */
#define JP_DS_J			1	/* Join */
#define JP_DS_PP		2	/* Prune-Pending */

#define JP_EV_JOIN		0	/* Receive Join(*,G) / Join(S,G) */
#define JP_EV_PRUNE		1	/* Receive Prune(*,G) / Prune(S,G) */
#define JP_EV_PPT		2	/* Prune-Pending Timer expires */
#define JP_EV_ET		3	/* Expiry Timer expires */

#define RPT_DS_NI		0	/* NoInfo */
#define RPT_DS_P		1	/* Prune */
#define RPT_DS_PP		2	/* Prune-Pending */
#define RPT_DS_PT		3	/* PruneTmp, P' */
#define RPT_DS_PPT		4	/* Prune-Pending-Tmp, PP' */

#define RPT_EV_JOIN_WC		0	/* Receive Join(*,G) */
#define RPT_EV_JOIN_RPT		1	/* Receive Join(S,G,rpt) */
#define RPT_EV_PRUNE_RPT	2	/* Receive Prune(S,G,rpt) */
#define RPT_EV_EOM		3	/* End of Message */
#define RPT_EV_PPT		4	/* Prune-Pending Timer expires */
#define RPT_EV_ET		5	/* Expiry Timer expires */

/* What becomes of the two timers */
#define JP_ET_KEEP		0
#define JP_ET_SET		1	/* to the HoldTime */
#define JP_ET_MAX		2	/* to the maximum of it and the HoldTime */
#define JP_ET_CANCEL		3
#define JP_PPT_KEEP		0
#define JP_PPT_START		1
#define JP_PPT_CANCEL		2

struct jp_act {
    uint8_t  state;		/* the next state */
    uint8_t  et;		/* JP_ET_* */
    uint8_t  ppt;		/* JP_PPT_* */
    uint8_t  echo;		/* send PruneEcho */
};

struct jp_act jp_ds_decide (int state, int event, int ppt_zero);
struct jp_act rpt_ds_decide(int state, int event, int ppt_zero);
uint64_t      rpt_et_after (int et, uint64_t cur, uint64_t want);
uint16_t      jp_et_after  (int et, uint16_t cur, uint16_t holdtime);

/*
 * One interface's bits of the bitmaps an entry keeps the downstream state
 * in, each 0 or 1: what jp_ds_state() and rpt_ds_state() (src/route.c)
 * read off the entry and what their _apply() write back, decided here so
 * that test/cbmc/jp.c proves the round trip without an mrtentry_t.
 */
struct jp_ds_bits {
    uint8_t  joined;		/* joined_oifs			*/
    uint8_t  sg_joined;		/* sg_joined_oifs, an (S,G)'s own	*/
    uint8_t  pp;		/* prune_pending_oifs		*/
};

struct rpt_ds_bits {
    uint8_t  pruned;		/* rpt_pruned_oifs		*/
    uint8_t  pp;		/* rpt_pp_oifs			*/
};

int                jp_ds_read  (struct jp_ds_bits b, int wc);
struct jp_ds_bits  jp_ds_write (struct jp_ds_bits b, int wc, int state);
int                rpt_ds_read (struct rpt_ds_bits b, int tmp);
struct rpt_ds_bits rpt_ds_write(int state);

/* PIM_REGISTER definitions */
#define PIM_REGISTER_NULL_REGISTER_BIT  0x40000000


/*
 * A bunch of macros because of the lack of 32-bit boundary alignment.
 * All because of one misalligned address format. Hopefully this will be
 * fixed in PIMv3. (cp) must be (uint8_t *) .
 */
/* Originates from Eddy Rusty's (eddy@isi.edu) PIM-SM implementation for
 * gated.
 */

#include <sys/types.h>
#if !defined(BYTE_ORDER)
#if defined(__BYTE_ORDER)
#define BYTE_ORDER	__BYTE_ORDER
#define LITTLE_ENDIAN	__LITTLE_ENDIAN
#define BIG_ENDIAN	__BIG_ENDIAN
#else
#error "BYTE_ORDER not defined! Define it to either LITTLE_ENDIAN (e.g. i386, vax) or BIG_ENDIAN (e.g.  68000, ibm, net) based on your architecture!"
#endif
#endif

/* GET_NETLONG gets the data and keeps it in "network order" in the memory
 * GET_HOSTLONG gets the data, but in the memory it is in "host order"
 * The same for all GET_{NET,HOST}{SHORT,LONG}.  Writing is the bounded
 * writer's, see struct pim_writer above.
 */
#define GET_BYTE(val, cp)       ((val) = *(cp)++)

#define GET_HOSTSHORT(val, cp)                  \
        do {                                    \
                uint16_t Xv;                    \
                Xv = (*(cp)++) << 8;            \
                Xv |= *(cp)++;                  \
                (val) = Xv;                     \
        } while (0)

#if defined(BYTE_ORDER) && (BYTE_ORDER == LITTLE_ENDIAN)
#define GET_NETSHORT(val, cp)                   \
        do {                                    \
                uint16_t Xv;                    \
                Xv = *(cp)++;                   \
                Xv |= (*(cp)++) << 8;           \
                (val) = Xv;                     \
        } while (0)
#else
#define GET_NETSHORT(val, cp) GET_HOSTSHORT(val, cp)
#endif /* GET_NETSHORT */

#define GET_HOSTLONG(val, cp)                   \
        do {                                    \
                uint32_t Xv;                    \
                Xv  = (uint32_t)(*(cp)++) << 24; \
                Xv |= (uint32_t)(*(cp)++) << 16; \
                Xv |= (uint32_t)(*(cp)++) <<  8; \
                Xv |= *(cp)++;                  \
                (val) = Xv;                     \
        } while (0)

#if defined(BYTE_ORDER) && (BYTE_ORDER == LITTLE_ENDIAN)
#define GET_NETLONG(val, cp)                    \
        do {                                    \
                uint32_t Xv;                    \
                Xv  = *(cp)++;                  \
                Xv |= (uint32_t)(*(cp)++) <<  8; \
                Xv |= (uint32_t)(*(cp)++) << 16; \
                Xv |= (uint32_t)(*(cp)++) << 24; \
                (val) = Xv;                     \
        } while (0)
#else
#define GET_NETLONG(val, cp) GET_HOSTLONG(val, cp)
#endif /* GET_NETLONG */


#define GET_ESADDR(esa, cp)                     \
        do {                                    \
            (esa)->addr_family = *(cp)++;       \
            (esa)->encod_type  = *(cp)++;       \
            (esa)->flags       = *(cp)++;       \
            (esa)->masklen     = *(cp)++;       \
            GET_ADDR((esa)->src_addr, (cp));  \
        } while(0)

#define GET_ADDR(addr, cp)                      \
        do {                                    \
            memcpy(&(addr), (cp), sizeof(addr)); \
            (cp) += sizeof(addr);               \
        } while (0)

#define GET_EGADDR(ega, cp)                     \
        do {                                    \
            (ega)->addr_family = *(cp)++;       \
            (ega)->encod_type  = *(cp)++;       \
            (ega)->reserved    = *(cp)++;       \
            (ega)->masklen     = *(cp)++;       \
            GET_ADDR((ega)->mcast_addr, (cp));  \
        } while(0)

#define GET_EUADDR(eua, cp)                     \
        do {                                    \
            (eua)->addr_family = *(cp)++;       \
            (eua)->encod_type  = *(cp)++;       \
            GET_ADDR((eua)->unicast_addr, (cp));  \
        } while(0)

/* The PIM-SSM range pimd uses until pimd.conf configures one, RFC 4607 */
#if PIM_IPV == 4
#define PIM_SSM_RANGE_DEFAULT_GROUP   htonl(0xe8000000) /* 232.0.0.0 */
#else
#define PIM_SSM_RANGE_DEFAULT_GROUP   ((pim_addr_t){ .s6_addr = { 0xff, 0x30 } }) /* ff3x:: */
#endif
#define PIM_SSM_RANGE_DEFAULT_MASKLEN (PIM_IPV == 4 ? 8 : 32)

/* Check if group is in a PIM-SSM range, x must be in network byte order */
#define IN_PIM_SSM_RANGE(x) is_ssm_group(x)
 
/* TODO: Currently not used. Probably not need at all. Delete! */
#endif /* PIMD_PIMD_H_ */
