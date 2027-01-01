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
 * The IPv6 half of src/kern.c: the calls about IPv6 sockets, group
 * memberships and multicast forwarding, for pim6d.  The ones the kernel asks
 * root for are the kern_*(), which the privileged process runs.
 */

#include "defs.h"
#ifndef __linux__
#include <sys/ioccom.h>
#include <netinet6/in6_var.h>
#endif

/* The BSDs have only MRT6_ASSERT or only MRT6_PIM, Linux has both */
#ifndef MRT6_PIM
#define MRT6_PIM MRT6_ASSERT
#endif

/*
 * The mrouter socket, MRT6_* below, is the ICMPv6 one that hears MLD, as it is
 * the IGMP one over IPv4.  Errors are the caller's to log, the privileged
 * process having nobody to tell but the one it is answering.
 */
int kern_mrt_init(int sd)
{
    int v = 1;

#ifdef MRT6_TABLE
    if (mrt_table_id != 0) {
	if (setsockopt(sd, IPPROTO_IPV6, MRT6_TABLE, &mrt_table_id, sizeof(mrt_table_id)) < 0)
	    return KERN_STEP_TABLE;
    }
#endif

    if (setsockopt(sd, IPPROTO_IPV6, MRT6_INIT, &v, sizeof(v)) < 0)
	return KERN_STEP_INIT;

    if (setsockopt(sd, IPPROTO_IPV6, MRT6_PIM, &v, sizeof(v)) < 0)
	return KERN_STEP_PIM;

    return 0;
}

int kern_mrt_done(int sd)
{
    int v = 0;

    if (setsockopt(sd, IPPROTO_IPV6, MRT6_PIM, &v, sizeof(v)) < 0)
	return KERN_STEP_PIM;

    if (setsockopt(sd, IPPROTO_IPV6, MRT6_DONE, NULL, 0) < 0)
	return KERN_STEP_INIT;

    return 0;
}

int kern_add_vif(int sd, kern_vif_t *vc)
{
    return setsockopt(sd, IPPROTO_IPV6, MRT6_ADD_MIF, vc, sizeof(*vc));
}

int kern_del_vif(int sd, vifi_t vifi, kern_vif_t *vc)
{
    mifi_t mifi = (mifi_t)vifi;

    (void)vc;

    return setsockopt(sd, IPPROTO_IPV6, MRT6_DEL_MIF, &mifi, sizeof(mifi));
}

int kern_chg_mfc(int sd, kern_mfc_t *mc)
{
    return setsockopt(sd, IPPROTO_IPV6, MRT6_ADD_MFC, mc, sizeof(*mc));
}

int kern_del_mfc(int sd, kern_mfc_t *mc)
{
    return setsockopt(sd, IPPROTO_IPV6, MRT6_DEL_MFC, mc, sizeof(*mc));
}

int kern_vif_cnt(int sd, kern_vifcnt_t *vreq)
{
    return ioctl(sd, SIOCGETMIFCNT_IN6, vreq);
}

int kern_sg_cnt(int sd, kern_sgcnt_t *sgreq)
{
    return ioctl(sd, SIOCGETSGCNT_IN6, sgreq);
}


static void set_opt(int sd, int opt, int val, const char *name)
{
    if (setsockopt(sd, IPPROTO_IPV6, opt, &val, sizeof(val)) < 0)
	logit(LOG_ERR, errno, "Failed setting %s to %d on socket %d", name, val, sd);
}

/* The destination and the arrival interface of what is read, RFC 3542 sec. 6 */
void k_set_pktinfo(int socket, int val)
{
    set_opt(socket, IPV6_RECVPKTINFO, val, "IPV6_RECVPKTINFO");
}

void k_set_recvif(int socket, int val)
{
    k_set_pktinfo(socket, val);
}

/* And its hop limit */
void k_set_recvttl(int socket, int val)
{
    set_opt(socket, IPV6_RECVHOPLIMIT, val, "IPV6_RECVHOPLIMIT");
}

void k_set_ttl(int socket, int t)
{
    set_opt(socket, IPV6_MULTICAST_HOPS, t, "IPV6_MULTICAST_HOPS");
}

void k_set_loop(int socket, int flag)
{
    set_opt(socket, IPV6_MULTICAST_LOOP, flag, "IPV6_MULTICAST_LOOP");
}

/*
 * One datagram, with who sent it and to whom, the index of the interface it
 * arrived on, 0 where the kernel did not say, and its hop limit, -1 likewise.
 * A raw IPv6 socket hands over no IP header, RFC 3542 sec. 3, so this is the
 * only place any of the four is.  Returns what recvmsg(2) does.
 */
ssize_t k_recv6(int socket, void *buf, size_t len, pim_addr_t *from, pim_addr_t *to, int *ifindex, int *hops)
{
    struct sockaddr_storage ss;
    struct in6_pktinfo ipi;
    struct cmsghdr *cmsg;
    struct msghdr msgh;
    union {
	struct cmsghdr hdr;
	char buf[256];
    } cmbuf;
    struct iovec iov;
    ssize_t rc;

    memset(&ss, 0, sizeof(ss));
    memset(&msgh, 0, sizeof(msgh));
    iov.iov_base        = buf;
    iov.iov_len         = len;
    msgh.msg_name       = &ss;
    msgh.msg_namelen    = sizeof(ss);
    msgh.msg_control    = cmbuf.buf;
    msgh.msg_controllen = sizeof(cmbuf.buf);
    msgh.msg_iov        = &iov;
    msgh.msg_iovlen     = 1;

    *to      = ADDR_ANY;
    *ifindex = 0;
    *hops    = -1;

    rc = recvmsg(socket, &msgh, 0);
    if (rc < 0)
	return rc;

    *from = addr_from_sa((struct sockaddr *)&ss);

    for (cmsg = CMSG_FIRSTHDR(&msgh); cmsg; cmsg = CMSG_NXTHDR(&msgh, cmsg)) {
	if (cmsg->cmsg_level != IPPROTO_IPV6)
	    continue;

	if (cmsg->cmsg_type == IPV6_PKTINFO && cmsg->cmsg_len >= CMSG_LEN(sizeof(ipi))) {
	    memcpy(&ipi, CMSG_DATA(cmsg), sizeof(ipi));
	    *to      = ipi.ipi6_addr;
	    *ifindex = (int)ipi.ipi6_ifindex;
	} else if (cmsg->cmsg_type == IPV6_HOPLIMIT && cmsg->cmsg_len >= CMSG_LEN(sizeof(*hops))) {
	    memcpy(hops, CMSG_DATA(cmsg), sizeof(*hops));
	}
    }

    return rc;
}

/* The same as src/kern.c's, for a caller that knows VIFs */
ssize_t k_recv(int socket, void *buf, size_t len, pim_addr_t *from, vifi_t *vifi, int *ttl)
{
    pim_addr_t to;
    ssize_t rc;
    int ifindex;

    rc = k_recv6(socket, buf, len, from, &to, &ifindex, ttl);
    *vifi = rc >= 0 && ifindex > 0 ? find_vif(ifindex) : NO_VIF;

    return rc;
}

/* Fill in @cmsg, if @msgh had room for it, and return the one after it. */
static struct cmsghdr *put_cmsg(struct msghdr *msgh, struct cmsghdr *cmsg, int type,
				const void *data, size_t len)
{
    if (!cmsg)
	return NULL;

    cmsg->cmsg_level = IPPROTO_IPV6;
    cmsg->cmsg_type  = type;
    cmsg->cmsg_len   = CMSG_LEN(len);
    memcpy(CMSG_DATA(cmsg), data, len);

    return CMSG_NXTHDR(msgh, cmsg);
}

/*
 * One packet to @dst, from @src where it is not ADDR_ANY and out of the
 * interface of index @ifindex where it is not 0, with a hop limit and a
 * traffic class of its own.  Neither the source nor the interface is a
 * property of the socket: a link-local address names a host on one link only,
 * and the same one may be on several.
 */
ssize_t k_send6(int socket, const void *buf, size_t len, pim_addr_t src, pim_addr_t dst,
		uint16_t port, int ifindex, int hops, int tclass)
{
    struct sockaddr_storage ss;
    struct in6_pktinfo ipi;
    struct cmsghdr *cmsg;
    struct msghdr msgh;
    union {
	struct cmsghdr hdr;
	char buf[CMSG_SPACE(sizeof(struct in6_pktinfo)) + 2 * CMSG_SPACE(sizeof(int))];
    } cmbuf;
    struct iovec iov;

#ifndef __linux__
    /* FreeBSD's ip6_output() does not read the interface of IPV6_PKTINFO for a
     * multicast packet: a group wider than the link goes by its route, if any.
     * The option goes before the scope of a link-local one, so it is set for
     * that too. */
    if (ifindex && addr_is_mcast(dst)) {
	unsigned int oif = (unsigned int)ifindex;

	if (setsockopt(socket, IPPROTO_IPV6, IPV6_MULTICAST_IF, &oif, sizeof(oif)) < 0)
	    return -1;
    }
#endif

    memset(&msgh, 0, sizeof(msgh));
    memset(&cmbuf, 0, sizeof(cmbuf));
    iov.iov_base        = (void *)(uintptr_t)buf;
    iov.iov_len         = len;
    msgh.msg_name       = &ss;
    msgh.msg_namelen    = addr_to_sa(&ss, dst, htons(port), ifindex);
    msgh.msg_control    = cmbuf.buf;
    msgh.msg_controllen = sizeof(cmbuf.buf);
    msgh.msg_iov        = &iov;
    msgh.msg_iovlen     = 1;

    memset(&ipi, 0, sizeof(ipi));
    ipi.ipi6_addr    = src;
    ipi.ipi6_ifindex = (unsigned int)ifindex;

    cmsg = CMSG_FIRSTHDR(&msgh);
    cmsg = put_cmsg(&msgh, cmsg, IPV6_PKTINFO, &ipi, sizeof(ipi));
    cmsg = put_cmsg(&msgh, cmsg, IPV6_HOPLIMIT, &hops, sizeof(hops));
    put_cmsg(&msgh, cmsg, IPV6_TCLASS, &tclass, sizeof(tclass));

    return sendmsg(socket, &msgh, 0);
}

/*
 * The MTU of the path to @dst as this kernel knows it, from the route and from
 * the Packet Too Big messages it has been sent, or 0 where it cannot say.
 * RFC 3542 sec. 11.4 has it asked of a connected socket, and @socket is
 * connected anew each time because the answer changes: a UDP one, which sends
 * nothing for it.
 */
size_t k_path_mtu(int socket, pim_addr_t dst)
{
    struct sockaddr_storage ss;
    struct ip6_mtuinfo info;
    socklen_t len;

    /* Any port, 0 being none on the BSDs */
    len = addr_to_sa(&ss, dst, htons(9), 0);
    if (connect(socket, (struct sockaddr *)&ss, len) < 0)
	return 0;

    memset(&info, 0, sizeof(info));
    len = sizeof(info);
    if (getsockopt(socket, IPPROTO_IPV6, IPV6_PATHMTU, &info, &len) < 0)
	return 0;

    return info.ip6m_mtu;
}


static void membership(int socket, int opt, pim_addr_t grp, struct uvif *v)
{
    struct ipv6_mreq mreq;

    memset(&mreq, 0, sizeof(mreq));
    mreq.ipv6mr_multiaddr = grp;
    mreq.ipv6mr_interface = (unsigned int)v->uv_ifindex;

    if (setsockopt(socket, IPPROTO_IPV6, opt, &mreq, sizeof(mreq)) < 0) {
	/* An interface that has gone took its memberships with it */
	if (opt == IPV6_LEAVE_GROUP &&
	    (errno == ENXIO || errno == ENODEV || errno == EADDRNOTAVAIL))
	    return;

	logit(LOG_WARNING, errno, "Cannot %s group %s on interface %s (ifindex %d)",
	      opt == IPV6_JOIN_GROUP ? "join" : "leave", INET_FMT(grp), v->uv_name, v->uv_ifindex);
    }
}

void k_join(int socket, pim_addr_t grp, struct uvif *v)
{
    membership(socket, IPV6_JOIN_GROUP, grp, v);
}

void k_leave(int socket, pim_addr_t grp, struct uvif *v)
{
    membership(socket, IPV6_LEAVE_GROUP, grp, v);
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
