/*
 * Copyright (c) 2026 Olivier Cochard-Labbe <olivier@cochard.me>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/*
 * Multicast Listener Discovery, MLDv1 of RFC 2710 and MLDv2 of RFC 3810, for
 * pim6d: what src/igmp.c is to pimd.  MLDv1 is IGMPv2 and MLDv2 is IGMPv3 in
 * all but the message, so the memberships are src/igmp_proto.c's either way.
 * The socket is the mrouter socket too, and the kernel's upcalls arrive on it.
 */

#include "defs.h"
#include <netinet/ip6.h>
#include <netinet/icmp6.h>

#define LINK_GROUP(last)	((pim_addr_t){ .s6_addr = { 0xff, 0x02, [15] = (last) } })

/* Max Resp Delay is in milliseconds, and in tenths of a second in IGMP and
 * so in src/igmp_proto.c */
#define MLD_MSEC_PER_TICK	(1000 / IGMP_TIMER_SCALE)

char	  *igmp_recv_buf;	/* input packet buffer               */
char	  *igmp_send_buf;	/* output packet buffer              */
int	   igmp_socket;		/* MLD, and the multicast router's   */
pim_addr_t allhosts_group;	/* All nodes, ff02::1                */
pim_addr_t allrouters_group;	/* All routers, ff02::2              */
pim_addr_t allreports_group;	/* All MLDv2-capable routers, ff02::16 */

static void mld_read(int sd);

/*
 * The socket, with the two things an unprivileged process cannot put on it or
 * must not be without: the Router Alert option every MLD message carries, RFC
 * 3810 sec. 5, and a filter.  The kernel tells its upcalls from ICMPv6 by a
 * type of 0, a type anyone can send, and they do not pass through the filter:
 * whatever arrives with a type of 0 through one that blocks it is the
 * kernel's.  Nothing is logged here, and errno says why it failed.
 */
int mld_socket(void)
{
    static const uint8_t types[] = { MLD_QUERY, MLD_REPORT_V1, MLD_DONE, MLD_REPORT_V2 };
    /* Next header, length, Router Alert (5) of length 2 saying MLD, PadN */
    uint8_t alert[8] = { 0, 0, 5, 2, 0, 0, 1, 0 };
    struct icmp6_filter filter;
    size_t i;
    int sd, err;

    sd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (sd < 0)
	return -1;

    ICMP6_FILTER_SETBLOCKALL(&filter);
    for (i = 0; i < NELEMS(types); i++)
	ICMP6_FILTER_SETPASS(types[i], &filter);

    if (setsockopt(sd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
	setsockopt(sd, IPPROTO_IPV6, IPV6_HOPOPTS, alert, sizeof(alert)) < 0) {
	err = errno;
	close(sd);
	errno = err;
	return -1;
    }

    return sd;
}

void init_igmp(void)
{
    if (!igmp_recv_buf)
	igmp_recv_buf = calloc(1, RECV_BUF_SIZE);
    if (!igmp_send_buf)
	igmp_send_buf = calloc(1, SEND_BUF_SIZE);
    if (!igmp_recv_buf || !igmp_send_buf) {
	logit(LOG_ERR, 0, "Ran out of memory in init_igmp()");
	return;
    }

    igmp_socket = priv_enabled() ? priv_socket(PRIV_SOCK_IGMP) : mld_socket();
    if (igmp_socket < 0) {
	logit(LOG_ERR, errno, "Failed creating MLD socket");
	return;
    }

    k_set_pktinfo(igmp_socket, TRUE);
    k_set_recvttl(igmp_socket, TRUE);
    k_set_sndbuf(igmp_socket, SO_SEND_BUF_SIZE_MAX, SO_SEND_BUF_SIZE_MIN);
    k_set_rcvbuf(igmp_socket, SO_RECV_BUF_SIZE_MAX, SO_RECV_BUF_SIZE_MIN);
    k_set_loop(igmp_socket, TRUE);	/* this host answers queries as well */

    allhosts_group   = LINK_GROUP(0x01);
    allrouters_group = LINK_GROUP(0x02);
    allreports_group = LINK_GROUP(0x16);

    if (register_input_handler(igmp_socket, mld_read) < 0)
	logit(LOG_ERR, 0, "Failed registering mld_read() as an input handler");
}

static void mld_read(int sd)
{
    pim_addr_t src, dst;
    int ifindex, hops;
    ssize_t len;

    while ((len = k_recv6(sd, igmp_recv_buf, RECV_BUF_SIZE, &src, &dst, &ifindex, &hops)) < 0) {
	if (errno == EINTR)
	    continue;		/* Received signal, retry syscall. */

	logit(LOG_ERR, errno, "Failed reading the MLD socket");
	return;
    }

    accept_mld(ifindex, src, dst, hops, len);
}

/*
 * The message in igmp_recv_buf, from @src to @dst on interface @ifi.  The
 * kernel has verified the checksum of anything ICMPv6.
 */
void accept_mld(int ifi, pim_addr_t src, pim_addr_t dst, int hops, ssize_t recvlen)
{
    mld_pkt_t pkt;

    switch (mld_parse_packet(igmp_recv_buf, recvlen < 0 ? 0 : (size_t)recvlen, &pkt)) {
	case MLD_PKT_UPCALL:
	    process_kernel_call(recvlen);
	    return;

	case MLD_PKT_SHORT:
	    IF_DEBUG(DEBUG_IGMP)
		logit(LOG_INFO, 0, "Ignoring MLD message from %s, too short (%zd bytes)",
		      INET_FMT(src), recvlen);
	    return;

	default:
	    break;
    }

    /* RFC 3810 sec. 5.1.14, 5.2.13 and 6.2: from a link-local address, with a
     * hop limit of 1, or from no one on this link */
    if (!addr_is_linklocal(src) || hops != 1) {
	IF_DEBUG(DEBUG_IGMP)
	    logit(LOG_INFO, 0, "Ignoring MLD message from %s with hop limit %d",
		  INET_FMT(src), hops);
	return;
    }

    IF_DEBUG(DEBUG_IGMP)
	logit(LOG_DEBUG, 0, "Received MLD message type %u from %s to %s",
	      pkt.type, INET_FMT(src), INET_FMT(dst));

    rx_ifindex = ifi;
    switch (pkt.type) {
	case MLD_QUERY:
	    if (!pkt.query_version) {
		IF_DEBUG(DEBUG_IGMP)
		    logit(LOG_NOTICE, 0, "Ignoring MLD query from %s, %zd bytes matches no version",
			  INET_FMT(src), recvlen);
		break;
	    }
	    /* IGMP's version is one more */
	    accept_membership_query(ifi, src, dst, pkt.group, (int)(pkt.max_delay / MLD_MSEC_PER_TICK),
				    pkt.query_version + 1);
	    break;

	case MLD_REPORT_V1:
	    accept_group_report(ifi, src, dst, pkt.group, IGMP_V2_MEMBERSHIP_REPORT);
	    break;

	case MLD_DONE:
	    accept_leave_message(ifi, src, dst, pkt.group);
	    break;

	case MLD_REPORT_V2:
	    accept_membership_report(ifi, src, dst, (struct igmpv3_report *)(void *)igmp_recv_buf, recvlen);
	    break;

	default:
	    break;
    }
    rx_ifindex = 0;
}

/* The floating point form of @val, of RFC 3810 sec. 5.1.3 with a 12 bit
 * mantissa and of sec. 5.1.9 with a 4 bit one, rounded down */
static unsigned mld_float(unsigned val, unsigned mant_bits)
{
    unsigned exp = 0, top = 1U << (mant_bits + 3);

    if (val < top)
	return val;

    val >>= 3;
    while (val >= (2U << mant_bits) && exp < 7) {
	val >>= 1;
	exp++;
    }
    if (val >= (2U << mant_bits))
	val = (2U << mant_bits) - 1;

    return top | (exp << mant_bits) | (val & ((1U << mant_bits) - 1));
}

/*
 * A query for @group, ADDR_ANY for a general one, on the link of @v.  @code is
 * the time the hosts have to answer, in the tenths of a second of
 * src/igmp_proto.c.
 */
void send_mld_query(struct uvif *v, pim_addr_t dst, pim_addr_t group, int code, int version)
{
    unsigned delay = (unsigned)code * MLD_MSEC_PER_TICK;
    struct pim_writer w;
    uint8_t buf[MLD_QUERY_V2_LEN];

    if (version >= 2)
	delay = mld_float(delay, 12);

    pim_writer_init(&w, buf, sizeof(buf));
    pim_put_u8(&w, MLD_QUERY);
    pim_put_u8(&w, 0);
    pim_put_u16(&w, 0);			/* Checksum, the kernel's */
    pim_put_u16(&w, (uint16_t)MIN(delay, 0xffff));
    pim_put_u16(&w, 0);
    pim_put_bytes(&w, &group, sizeof(group));
    if (version >= 2) {
	pim_put_u8(&w, IGMP_ROBUSTNESS_VARIABLE);
	pim_put_u8(&w, (uint8_t)mld_float(igmp_query_interval, 4));
	pim_put_u16(&w, 0);		/* No sources */
    }

    while (k_send6(igmp_socket, buf, pim_writer_used(&w, buf), v->uv_lcl_addr, dst, 0,
		   v->uv_ifindex, MINTTL, 0xc0) < 0) {
	if (errno == EINTR)
	    continue;		/* Received signal, retry syscall. */

	if (errno == ENETDOWN || errno == ENODEV || errno == ENXIO)
	    rescan_vifs_request();	/* not check_vif_state(), see vif.c */
	else
	    logit(LOG_WARNING, errno, "Failed sending MLD query to %s on %s",
		  INET_FMT(dst), v->uv_name);
	return;
    }
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
