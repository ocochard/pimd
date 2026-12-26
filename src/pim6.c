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
 * PIM over IPv6, for pim6d: the socket and what is sent on it.  What a
 * message says is src/pim.c's pim_dispatch() to sort out, as over IPv4.
 */

#include "defs.h"

/* RFC 7761 sec. 4.9: ALL-PIM-ROUTERS, ff02::d */
#define ALL_PIM_ROUTERS		{ .s6_addr = { 0xff, 0x02, [15] = 0x0d } }

/* CS6, Internetwork Control */
#define PIM_TCLASS		0xc0

static void pim_read(int sd);

void init_pim(void)
{
    if (!pim_recv_buf)
	pim_recv_buf = calloc(1, RECV_BUF_SIZE);
    if (!pim_send_buf)
	pim_send_buf = calloc(1, SEND_BUF_SIZE);
    if (!pim_recv_buf || !pim_send_buf) {
	logit(LOG_ERR, 0, "Ran out of memory in init_pim()");
	return;
    }

    pim_socket = priv_enabled() ? priv_socket(PRIV_SOCK_PIM)
				: socket(AF_INET6, SOCK_RAW, IPPROTO_PIM);
    if (pim_socket < 0) {
	logit(LOG_ERR, errno, "Failed creating PIM socket");
	return;
    }

    k_set_pktinfo(pim_socket, TRUE);
    k_set_recvttl(pim_socket, TRUE);
    k_set_sndbuf(pim_socket, SO_SEND_BUF_SIZE_MAX, SO_SEND_BUF_SIZE_MIN);
    k_set_rcvbuf(pim_socket, SO_RECV_BUF_SIZE_MAX, SO_RECV_BUF_SIZE_MIN);
    k_set_loop(pim_socket, FALSE);

    allpimrouters_group = (pim_addr_t)ALL_PIM_ROUTERS;

    if (register_input_handler(pim_socket, pim_read) < 0)
	logit(LOG_ERR, 0, "Failed registering pim_read() as an input handler");
}

static void pim_read(int sd)
{
    pim_addr_t src, dst;
    sigset_t block, oblock;
    ssize_t len;
    int ifindex, hops;

    while ((len = k_recv6(sd, pim_recv_buf, RECV_BUF_SIZE, &src, &dst, &ifindex, &hops)) < 0) {
	if (errno == EINTR)
	    continue;		/* Received signal, retry syscall. */

	logit(LOG_ERR, errno, "Failed reading the PIM socket");
	return;
    }

    /* RFC 7761 sec. 4.9: what goes to ALL-PIM-ROUTERS goes from the
     * link-local address of the interface, which is what a neighbor is
     * known by */
    if (addr_eq(dst, allpimrouters_group) && !addr_is_linklocal(src)) {
	IF_DEBUG(DEBUG_PIM_DETAIL)
	    logit(LOG_INFO, 0, "Ignoring PIM message from %s to %s, not from a link-local address",
		  INET_FMT(src), INET_FMT(dst));
	return;
    }

    sigemptyset(&block);
    sigaddset(&block, SIGALRM);
    if (sigprocmask(SIG_BLOCK, &block, &oblock) < 0)
	logit(LOG_ERR, errno, "sigprocmask");

    rx_ifindex = ifindex;
    pim_dispatch(src, dst, hops < 0 ? 0 : (uint8_t)hops, pim_recv_buf, (size_t)len);
    rx_ifindex = 0;

    sigprocmask(SIG_SETMASK, &oblock, (sigset_t *)NULL);
}

/* Fill in the PIM header, checksum included, and send.  The kernel builds the
 * IPv6 header and fragments, so nothing goes in the room in front. */
static void send_msg(char *buf, pim_addr_t src, pim_addr_t dst, int ifindex, int hops, int tclass,
		     int type, uint8_t reserved, size_t len)
{
    pim_header_t *pim = (pim_header_t *)(buf + PIM_IP_HDRLEN);
    size_t sendlen = sizeof(pim_header_t) + len;

    pim->pim_type     = type;
    pim->pim_vers     = PIM_PROTOCOL_VERSION;
    pim->pim_reserved = reserved;
    pim->pim_cksum    = 0;
    /* RFC 7761 sec. 4.9: a Register's is over its first eight bytes */
    pim->pim_cksum    = pim_cksum(src, dst, pim, type == PIM_REGISTER
				  ? sizeof(pim_header_t) + sizeof(pim_register_t) : sendlen);

    while (k_send6(pim_socket, pim, sendlen, src, dst, 0, ifindex, hops, tclass) < 0) {
	switch (errno) {
	    case EINTR:
		continue; /* Received signal, retry syscall. */

	    case ENETDOWN:
	    case ENETUNREACH:
	    case ENODEV:
	    case ENXIO:
		rescan_vifs_request();	/* not check_vif_state(), see vif.c */
		break;

	    default:
		logit(LOG_WARNING, errno, "Failed sending PIM message from %s to %s",
		      INET_FMT(src), INET_FMT(dst));
		break;
	}

	return;
    }

    IF_DEBUG(DEBUG_PIM_DETAIL) {
	IF_DEBUG(DEBUG_PIM) {
	    logit(LOG_DEBUG, 0, "SENT %5zu bytes %s from %-15s to %s", sendlen,
		  packet_kind(IPPROTO_PIM, type, 0), INET_FMT(src), INET_FMT(dst));
	}
    }
}

/* To every router on the link of @v.  @len is of the body in @buf, behind
 * room for the headers, see pim_body_writer(). */
void send_pim(char *buf, struct uvif *v, pim_addr_t dst, int type, size_t len)
{
    send_msg(buf, v->uv_lcl_addr, dst, v->uv_ifindex, MINTTL, PIM_TCLASS, type, 0, len);
}

/*
 * To one router, the way src/pim.c's does: a Bootstrap unicast is the one RFC
 * 5059 sec. 3.5.2 gives the No-Forward bit.  @v is the link the router is a
 * neighbor on, which a link-local address does not say, or NULL.
 */
void send_pim_unicast(char *buf, uint8_t tos, uint8_t ttl, const struct uvif *v, pim_addr_t src, pim_addr_t dst, int type, size_t len)
{
    send_msg(buf, src, dst, v ? v->uv_ifindex : 0, ttl, tos, type,
	     type == PIM_BOOTSTRAP ? PIM_BOOTSTRAP_NO_FORWARD : 0, len);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
