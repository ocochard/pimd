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
 * The ICMPv6 a DR owes a source, for pim6d: RFC 7761 sec. 4.4.1 has it find
 * the MTU of the path to the RP, and tell a source whose packets do not fit in
 * a Register over that path with a Packet Too Big message, RFC 4443 sec. 3.2.
 */

#include "defs.h"
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#ifdef __linux__
#include <linux/filter.h>
#endif

static int icmp6_socket = -1;	/* Packet Too Big is sent from this one */
static int pmtu_socket  = -1;	/* UDP, never sent on: asked for path MTUs */
#ifdef __linux__
static int learn_socket = -1;	/* Raw PIM, see pmtu_learn_socket() */
#endif

/* Neither the MLD socket, whose messages all carry a Router Alert, nor one
 * that reads anything */
int icmp6_send_socket(void)
{
    struct icmp6_filter filter;
    int sd, err;

    sd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (sd < 0)
	return -1;

    ICMP6_FILTER_SETBLOCKALL(&filter);
    if (setsockopt(sd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0) {
	err = errno;
	close(sd);
	errno = err;
	return -1;
    }

    return sd;
}

#ifdef __linux__
/*
 * Linux takes the MTU of a Packet Too Big about a raw socket's packet only
 * where one of that protocol asks for errors, or is connected.  The PIM socket
 * cannot ask, as any ICMPv6 error would then fail the next message read or
 * sent on it.  This one does, and is neither read nor sent on, so nothing but
 * errors is let into its queue.
 */
int pmtu_learn_socket(void)
{
    struct sock_filter none[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
    struct sock_fprog prog = { .len = NELEMS(none), .filter = none };
    int sd, err, on = 1;

    sd = socket(AF_INET6, SOCK_RAW, IPPROTO_PIM);
    if (sd < 0)
	return -1;

    if (setsockopt(sd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0 ||
	setsockopt(sd, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof(on)) < 0) {
	err = errno;
	close(sd);
	errno = err;
	return -1;
    }

    return sd;
}
#endif

void init_icmp6(void)
{
    icmp6_socket = priv_enabled() ? priv_socket(PRIV_SOCK_ICMP6) : icmp6_send_socket();
    if (icmp6_socket < 0)
	logit(LOG_ERR, errno, "Failed creating ICMPv6 socket");

    pmtu_socket = priv_enabled() ? priv_socket(PRIV_SOCK_PMTU) : socket(AF_INET6, SOCK_DGRAM, 0);
    if (pmtu_socket < 0)
	logit(LOG_ERR, errno, "Failed creating path MTU socket");

#ifdef __linux__
    learn_socket = priv_enabled() ? priv_socket(PRIV_SOCK_PMTU_LEARN) : pmtu_learn_socket();
    if (learn_socket < 0)
	logit(LOG_ERR, errno, "Failed creating path MTU discovery socket");
#endif
}

void stop_icmp6(void)
{
    if (icmp6_socket >= 0)
	close(icmp6_socket);
    if (pmtu_socket >= 0)
	close(pmtu_socket);

    icmp6_socket = pmtu_socket = -1;

#ifdef __linux__
    if (learn_socket >= 0)
	close(learn_socket);
    learn_socket = -1;
#endif
}

/* What the kernel knows of the MTU of the path to @dst, or 0 */
size_t path_mtu(pim_addr_t dst)
{
    return pmtu_socket < 0 ? 0 : k_path_mtu(pmtu_socket, dst);
}

/*
 * Tell @source, on the link of @v, that @mtu bytes is the most that gets
 * through.  @packet is what did not, @len bytes of it: as much of it as leaves
 * the message within the minimum MTU goes back.
 */
void send_packet_too_big(const struct uvif *v, pim_addr_t source, const uint8_t *packet, size_t len, size_t mtu)
{
    static time_t window;
    static int sent;
    uint8_t buf[IPV6_LINK_MTU_MIN - IP_HDR_MINLEN];
    struct pim_writer w;
    pim_addr_t src;
    time_t now;

    if (icmp6_socket < 0)
	return;

    /* RFC 4443 sec. 2.4 (f): the rate is not the sources' to choose */
    now = time(NULL);
    if (now != window) {
	window = now;
	sent = 0;
    }
    if (sent >= PACKET_TOO_BIG_RATE)
	return;
    sent++;

    src = vif_global_addr(v);
    if (addr_is_any(src))
	src = v->uv_lcl_addr;

    pim_writer_init(&w, buf, sizeof(buf));
    pim_put_u8(&w, ICMP6_PACKET_TOO_BIG);
    pim_put_u8(&w, 0);
    pim_put_u16(&w, 0);			/* Checksum, the kernel's */
    pim_put_u32(&w, (uint32_t)mtu);
    pim_put_bytes(&w, packet, MIN(len, sizeof(buf) - sizeof(struct icmp6_hdr)));

    while (k_send6(icmp6_socket, buf, pim_writer_used(&w, buf), src, source, 0,
		   v->uv_ifindex, MAXTTL, 0) < 0) {
	if (errno == EINTR)
	    continue;		/* Received signal, retry syscall. */

	IF_DEBUG(DEBUG_PIM_REGISTER)
	    logit(LOG_INFO, errno, "Failed sending Packet Too Big to %s on %s",
		  INET_FMT(source), v->uv_name);
	return;
    }

    IF_DEBUG(DEBUG_PIM_REGISTER)
	logit(LOG_DEBUG, 0, "Sent Packet Too Big to %s on %s, %zu bytes do not fit in %zu",
	      INET_FMT(source), v->uv_name, len, mtu);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
