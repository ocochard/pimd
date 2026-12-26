/*
 * Fred Griffoul <griffoul@ccrle.nec.de> sent me this file to use
 * when compiling pimd under Linux.
 *
 * There was no copyright message or author name, so I assume he was the
 * author, and deserves the copyright/credit for it: 
 *
 * COPYRIGHT/AUTHORSHIP by Fred Griffoul <griffoul@ccrle.nec.de>
 * (until proven otherwise).
 */

#include <sys/param.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdlib.h>
#include <strings.h>
#include <paths.h>
#include "defs.h"

/*
 * FreeBSD 13.2 and later speak the same protocol through netlink(4), and
 * its headers spell the RTM_*, RTN_*, RTA_* and nlmsghdr/rtmsg/rtattr the
 * parser below uses the Linux way, under "#ifndef _KERNEL" in
 * netlink/route/route.h.  Only the include line differs.
 */
#ifdef HAVE_NETLINK_NETLINK_ROUTE_H
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#else
#include <linux/rtnetlink.h>
#endif

#if PIM_IPV == 4
#define RTMGRP_IFADDR	RTMGRP_IPV4_IFADDR
#else
#define RTMGRP_IFADDR	RTMGRP_IPV6_IFADDR
#endif

const char *rpf_backend = "netlink";

/*
 * The raw socket half of the two init functions below, so that the
 * privileged parent can create them without knowing which RPF backend was
 * linked in: this file and src/routesock.c each answer for their own.
 * Both sockets are the same kind here; the groups they subscribe to are
 * set by the bind() the child does afterwards.
 */
int kern_routesock(int ifevent)
{
    (void)ifevent;

    return socket(PF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
}

int routing_socket = -1;
int ifevent_socket = -1;
static uint32_t pid; /* pid_t, but /usr/include/linux/netlink.h says __u32 ... */
static uint32_t seq;

static int getmsg(struct rtmsg *rtm, int msglen, struct rpfctl *rpf);
static int init_ifevent(void);
static void ifevent_read(int fd);
static int getroute(pim_addr_t dst, unsigned int flags, char *buf, size_t len);
static int fib_entry(pim_addr_t dst, uint32_t *metric, uint8_t *proto);

/* Room for one route in reply, its next hops included: a multipath one lists
 * each of them, in some tens of bytes apiece */
#define ROUTE_REPLY_MAX	4096

static int addattr_addr(struct nlmsghdr *n, size_t maxlen, int type, pim_addr_t addr)
{
    int len = RTA_LENGTH(sizeof(addr));
    struct rtattr *rta;

    if (NLMSG_ALIGN(n->nlmsg_len) + len > maxlen)
	return -1;

    rta = (struct rtattr *)(((char *)n) + NLMSG_ALIGN(n->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len = len;
    memcpy(RTA_DATA(rta), &addr, sizeof(addr));
    n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + len;

    return 0;
}

static int parse_rtattr(struct rtattr *tb[], int max, struct rtattr *rta, int len)
{
    while (RTA_OK(rta, len)) {
	if (rta->rta_type <= max)
	    tb[rta->rta_type] = rta;
	rta = RTA_NEXT(rta, len);
    }

    if (len)
	logit(LOG_WARNING, 0, "netlink: Deficit in rtattr %d", len);

    return 0;
}

/* open and initialize the routing socket */
int init_routesock(void)
{
    socklen_t addr_len;
    struct sockaddr_nl local;

    routing_socket = priv_enabled() ? priv_socket(PRIV_SOCK_ROUTE)
				    : kern_routesock(0);
    if (routing_socket < 0) {
	logit(LOG_ERR, errno, "Failed creating netlink socket");
	return -1;
    }

    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_groups = 0;
    if (bind(routing_socket, (struct sockaddr *)&local, sizeof(local)) < 0) {
	logit(LOG_ERR, errno, "Failed binding to netlink socket");
	return -1;
    }

    addr_len = sizeof(local);
    if (getsockname(routing_socket, (struct sockaddr *)&local, &addr_len) < 0) {
	logit(LOG_ERR, errno, "Failed netlink getsockname");
	return -1;
    }

    if (addr_len != sizeof(local)) {
	logit(LOG_ERR, 0, "Invalid netlink addr len.");
	return -1;
    }

    if (local.nl_family != AF_NETLINK) {
	logit(LOG_ERR, 0, "Invalid netlink addr family.");
	return -1;
    }

    pid = local.nl_pid;
    seq = time(NULL);

    init_ifevent();

    return 0;
}

/*
 * A second socket, subscribed to the interface and address groups, for the
 * kernel to tell us that the set of interfaces has changed.  The one above
 * cannot do it: k_req_incoming() writes a request to it and reads the
 * answer back, so a notification arriving in between is read in place of
 * that answer and thrown away, and the reply it did want is looked for in
 * a queue it has already left.  bird keeps the two apart for the same
 * reason (nl_scan and nl_req in sysdep/linux/netlink.c), and so does the
 * routing socket side of this in src/routesock.c.
 *
 * Failing to open it is not fatal: RPF lookups, which is what pimd cannot
 * run without, go through the other socket.  What is lost is noticing an
 * interface configured after start-up.
 */
static int init_ifevent(void)
{
    struct sockaddr_nl local;

    ifevent_socket = priv_enabled() ? priv_socket(PRIV_SOCK_IFEVENT)
				    : kern_routesock(1);
    if (ifevent_socket < 0) {
	logit(LOG_WARNING, errno, "Failed creating netlink socket for interface events");
	return -1;
    }

    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_groups = RTMGRP_LINK | RTMGRP_IFADDR;
    if (bind(ifevent_socket, (struct sockaddr *)&local, sizeof(local)) < 0) {
	logit(LOG_WARNING, errno, "Failed subscribing to netlink interface events");
	close(ifevent_socket);
	ifevent_socket = -1;
	return -1;
    }

    if (register_input_handler(ifevent_socket, ifevent_read) < 0) {
	logit(LOG_WARNING, 0, "Failed registering netlink interface event handler");
	close(ifevent_socket);
	ifevent_socket = -1;
	return -1;
    }

    return 0;
}

/*
 * Drain the notifications and ask for one rescan if any of them was about
 * an interface or an address.  Nothing here is parsed beyond the message
 * type: what the kernel has is read back with getifaddrs() by the scan
 * itself, which is the same view init_vifs() was built from, rather than
 * pieced together from the messages.
 */
static void ifevent_read(int fd)
{
    int changed = 0;

    while (1) {
	union {
	    struct nlmsghdr nh;	/* what the buffer is read as, and its alignment */
	    char buf[8192];
	} m;
	struct nlmsghdr *nh;
	ssize_t len;
	size_t left;

	len = recv(fd, &m, sizeof(m), MSG_DONTWAIT);
	if (len < 0) {
	    if (errno == EINTR)
		continue;

	    if (errno == EAGAIN || errno == EWOULDBLOCK)
		break;

	    /* The kernel drops notifications it cannot queue, so what we
	     * hold is no longer the whole story: scan, do not guess. */
	    if (errno == ENOBUFS) {
		logit(LOG_WARNING, 0, "Netlink interface events overflowed, rescanning");
		changed = 1;
		break;
	    }

	    logit(LOG_WARNING, errno, "Failed reading netlink interface events");
	    break;
	}

	if (!len)
	    break;

	/*
	 * Walked by hand rather than with NLMSG_OK()/NLMSG_NEXT(), because
	 * the two do not mean the same thing on the two systems this file
	 * is built for.  NLMSG_NEXT() takes NLMSG_ALIGN(nlmsg_len) off the
	 * length while NLMSG_OK() only ever promised that nlmsg_len itself
	 * fits, so a final message whose length is not a multiple of four
	 * leaves it negative; Linux compares that against an (int) and
	 * stops, FreeBSD's NL_ITEM_OK() compares it against a size_t
	 * (netlink/netlink.h), where a negative length is a very large one
	 * and every test passes -- and the next thing read is the
	 * nlmsg_len of whatever follows the buffer.  The kernel aligns the
	 * messages it writes, so this is a bound that is never reached
	 * rather than a bug being fixed, which is the reason to spell it
	 * out here instead of relying on it.
	 */
	left = (size_t)len;
	nh = &m.nh;

	while (left >= sizeof(*nh)) {
	    size_t msglen = nh->nlmsg_len;

	    if (msglen < sizeof(*nh) || msglen > left)
		break;

	    switch (nh->nlmsg_type) {
		case RTM_NEWLINK:
		case RTM_DELLINK:
		case RTM_NEWADDR:
		case RTM_DELADDR:
		    IF_DEBUG(DEBUG_IF)
			logit(LOG_DEBUG, 0, "netlink: interface event %d", nh->nlmsg_type);
		    changed = 1;
		    break;

		default:
		    break;
	    }

	    msglen = NLMSG_ALIGN(msglen);
	    if (msglen > left)
		break;		/* padding the buffer does not hold */

	    left -= msglen;
	    nh = (struct nlmsghdr *)((char *)nh + msglen);
	}
    }

    if (changed)
	rescan_vifs_request();
}

void routesock_clean(void)
{
    if (routing_socket > 0)
	close(routing_socket);
    routing_socket = 0;

    if (ifevent_socket >= 0)
	close(ifevent_socket);
    ifevent_socket = -1;
}

/* get the rpf neighbor info */
int k_req_incoming(pim_addr_t source, struct rpfctl *rpf)
{
    int l;
    char buf[ROUTE_REPLY_MAX];
    struct nlmsghdr *n = (struct nlmsghdr *)buf;

    rpf->source      = source;
    rpf->iif                = NO_VIF;     /* Initialize, will be changed in kernel */
    rpf->rpfneighbor = ADDR_ANY; /* Initialize */
    rpf->metric             = RPF_METRIC_UNKNOWN;
    rpf->pref               = RPF_PREF_UNKNOWN;

    /*
     * Nothing in 169.254/16 is ever routed, RFC 3927 sec. 2.7 forbids
     * forwarding a link-local packet at all, so whatever the kernel
     * answers here cannot be a path to it.  config.c used to give the
     * SSM range a static RP of 169.254.0.1 for exactly that reason; an
     * SSM group has no RP now, and the test stays for any other.
     */
    if (addr_is_linklocal(source)) {
	IF_DEBUG(DEBUG_RPF)
	    logit(LOG_DEBUG, 0, "k_req_incoming: link-local source %s is not routable",
		  INET_FMT(source));

	return FALSE;
    }

    IF_DEBUG(DEBUG_RPF)
	logit(LOG_DEBUG, 0, "k_req_incoming: ask path to %s", INET_FMT(rpf->source));

    /* Not just "did the read fail": everything below reads the header the
     * answer begins with, and the length handed to getmsg() is what is
     * left after it.  A reply shorter than that header would be read
     * anyway and would make that length negative (Coverity CID 1678721). */
    l = getroute(rpf->source, 0, buf, sizeof(buf));
    if (l < (int)sizeof(*n))
	return FALSE;

    if (n->nlmsg_type != RTM_NEWROUTE) {
	/* The error is the first int of an NLMSG_ERROR payload, and a reply
	 * too short to carry one says nothing about errno. */
	if (l >= (int)NLMSG_LENGTH(sizeof(int)))
	    errno = -(*(int*)NLMSG_DATA(n));
	else
	    errno = 0;

	if (n->nlmsg_type != NLMSG_ERROR)
	    logit(LOG_WARNING, 0, "Wrong netlink answer type: %d", n->nlmsg_type);
	else IF_DEBUG(DEBUG_RPF | DEBUG_KERN)
	    logit(LOG_DEBUG, errno, "Failed getting route for %s",
		  INET_FMT(rpf->source));

	return FALSE;
    }

    /* Cast, so the subtraction stays signed rather than going through
     * size_t; the check above is what keeps its result non-negative, and
     * getmsg() measures the header it reads for itself besides. */
    return getmsg(NLMSG_DATA(n), l - (int)sizeof(*n), rpf);
}

/*
 * Send one RTM_GETROUTE for dst, with rtm_flags set to flags, and read the
 * answer to it into buf.  Returns the length read, or -1.
 */
static int getroute(pim_addr_t dst, unsigned int flags, char *buf, size_t len)
{
    int l, rlen;
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    struct rtmsg *r = NLMSG_DATA(n);
    struct sockaddr_nl addr;

    if (len < NLMSG_LENGTH(sizeof(*r)))
	return -1;

    n->nlmsg_type = RTM_GETROUTE;
    n->nlmsg_flags = NLM_F_REQUEST;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(*r));
    n->nlmsg_pid = pid;
    n->nlmsg_seq = ++seq;

    memset(r, 0, sizeof(*r));
    r->rtm_family = PIM_AF;
    r->rtm_dst_len = PIM_ADDR_BITS;
    r->rtm_flags = flags;
    addattr_addr(n, len, RTA_DST, dst);
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 0;
    addr.nl_pid = 0;

    do {
	socklen_t alen = sizeof(addr);

	rlen = sendto(routing_socket, buf, n->nlmsg_len, 0, (struct sockaddr *)&addr, alen);
	if (rlen < 0) {
	    if (errno == EINTR)
		continue;	/* Received signal, retry syscall. */

	    logit(LOG_WARNING, errno, "Error writing to netlink socket");
	    return -1;
	}
    } while (rlen < 0);

    do {
	socklen_t alen = sizeof(addr);

	l = recvfrom(routing_socket, buf, len, 0, (struct sockaddr *)&addr, &alen);
	if (l < 0) {
	    if (errno == EINTR)
		continue;	/* Received signal, retry syscall. */

	    logit(LOG_WARNING, errno, "Error reading from netlink socket");
	    return -1;
	}
    } while (l < 0 || n->nlmsg_seq != seq || n->nlmsg_pid != pid);

    return l;
}

/*
 * The FIB entry that routes dst: its priority, what `ip route` prints as
 * the "metric", and the protocol that installed it.  FALSE when the kernel
 * cannot be asked, which leaves both alone.
 *
 * The ordinary RTM_GETROUTE k_req_incoming() sends is answered on Linux
 * with the route resolved for dst, and that answer carries neither:
 * `ip route get` prints no metric and no proto, `ip route get fibmatch`
 * prints both.  RTM_F_FIB_MATCH (Linux 4.13) is what asks for the entry
 * itself.  Only these two fields are taken from that answer.  The next hop
 * stays the one the ordinary lookup chose, since the entry of a multipath
 * route lists them all.
 */
static int fib_entry(pim_addr_t dst, uint32_t *metric, uint8_t *proto)
{
#ifdef RTM_F_FIB_MATCH
    int l;
    char buf[ROUTE_REPLY_MAX];
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    struct rtmsg *rtm;
    struct rtattr *rta[RTA_MAX + 1];

    l = getroute(dst, RTM_F_FIB_MATCH, buf, sizeof(buf));
    if (l < (int)NLMSG_LENGTH(sizeof(*rtm)) || n->nlmsg_type != RTM_NEWROUTE)
	return FALSE;

    rtm = NLMSG_DATA(n);
    memset(rta, 0, sizeof(rta));
    parse_rtattr(rta, RTA_MAX, RTM_RTA(rtm), l - (int)NLMSG_LENGTH(sizeof(*rtm)));

    *proto = rtm->rtm_protocol;
    if (rta[RTA_PRIORITY] && RTA_PAYLOAD(rta[RTA_PRIORITY]) >= (int)sizeof(uint32_t))
	*metric = *(uint32_t *)RTA_DATA(rta[RTA_PRIORITY]);
    else
	*metric = 0;

    return TRUE;
#else
    (void)dst;
    (void)metric;
    (void)proto;

    return FALSE;
#endif
}

/*
 * One entry of an RTA_MULTIPATH, @len bytes of it: FALSE for a next hop that
 * is of no use, with no gateway of this family, out of an interface that is no VIF, or
 * that the kernel does not forward through.
 *
 * Attributes and entries alike are walked by hand for the reason
 * ifevent_read() gives: the macros disagree on signedness between the two
 * systems, on a length whose padding is missing.
 */
static int nexthop_entry(const struct rtnexthop *rtnh, size_t len, struct rpf_nexthop *nh)
{
    const char *cp = (const char *)rtnh + NLMSG_ALIGN(sizeof(*rtnh));
    size_t left = len - NLMSG_ALIGN(sizeof(*rtnh));
    vifi_t vifi;

    if (rtnh->rtnh_flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN))
	return FALSE;

    for (vifi = 0; vifi < numvifs; vifi++) {
	if (uvifs[vifi].uv_ifindex == rtnh->rtnh_ifindex)
	    break;
    }
    if (vifi >= numvifs)
	return FALSE;

    nh->addr = ADDR_ANY;
    nh->vifi   = vifi;
    nh->metric = RPF_METRIC_UNKNOWN;

    while (left >= sizeof(struct rtattr)) {
	const struct rtattr *rta = (const struct rtattr *)cp;
	size_t alen = rta->rta_len;

	if (alen < sizeof(*rta) || alen > left)
	    break;

	if (rta->rta_type == RTA_GATEWAY && alen == RTA_LENGTH(sizeof(nh->addr)))
	    memcpy(&nh->addr, cp + RTA_LENGTH(0), sizeof(nh->addr));
	else if (rta->rta_type == RTA_PRIORITY && alen == RTA_LENGTH(sizeof(nh->metric)))
	    memcpy(&nh->metric, cp + RTA_LENGTH(0), sizeof(nh->metric));

	alen = NLMSG_ALIGN(alen);
	if (alen > left)
	    break;
	cp   += alen;
	left -= alen;
    }

    return !addr_is_any(nh->addr);
}

/*
 * The next hops of the multipath route to @source, up to @max of them, and
 * how many: 0 for a route with one.  Linux lists them for the FIB entry only,
 * having picked one already in the answer to an ordinary lookup; FreeBSD has
 * no such flag and lists them always.
 */
int k_req_nexthops(pim_addr_t source, struct rpf_nexthop *nh, int max)
{
    char buf[ROUTE_REPLY_MAX];
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    struct rtattr *rta[RTA_MAX + 1];
    unsigned int flags = 0;
    const char *cp;
    size_t left;
    int l, num = 0;

#ifdef RTM_F_FIB_MATCH
    flags = RTM_F_FIB_MATCH;
#endif
    l = getroute(source, flags, buf, sizeof(buf));
    if (l < (int)NLMSG_LENGTH(sizeof(struct rtmsg)) || n->nlmsg_type != RTM_NEWROUTE)
	return 0;

    memset(rta, 0, sizeof(rta));
    parse_rtattr(rta, RTA_MAX, RTM_RTA((struct rtmsg *)NLMSG_DATA(n)),
		 l - (int)NLMSG_LENGTH(sizeof(struct rtmsg)));
    if (!rta[RTA_MULTIPATH])
	return 0;

    cp   = RTA_DATA(rta[RTA_MULTIPATH]);
    left = (size_t)RTA_PAYLOAD(rta[RTA_MULTIPATH]);

    while (num < max && left >= NLMSG_ALIGN(sizeof(struct rtnexthop))) {
	const struct rtnexthop *rtnh = (const struct rtnexthop *)cp;
	size_t len = rtnh->rtnh_len;

	if (len < NLMSG_ALIGN(sizeof(*rtnh)) || len > left)
	    break;

	if (nexthop_entry(rtnh, len, &nh[num]))
	    num++;

	len = NLMSG_ALIGN(len);
	if (len > left)
	    break;
	cp   += len;
	left -= len;
    }

    return num;
}

/*
 * MRIB.pref of RFC 7761 sec. 4.6.3: the administrative distance of the
 * routing protocol that provided the route, which is a number the kernel
 * does not keep -- what it keeps is which protocol that was, and these are
 * the distances the rest of the industry gives them, the ones an Arista or
 * a Cisco on the same LAN will be advertising for the same route.  A
 * protocol nobody has a number for, and the ones that only say "some
 * daemon put this here" -- RTPROT_ZEBRA, RTPROT_BIRD and their kind -- are
 * answered with RPF_PREF_UNKNOWN, which leaves the `distance` of pimd.conf
 * in place rather than inventing a number that would win or lose an
 * election on nothing.
 */
static uint32_t rtprot_pref(uint8_t proto)
{
    switch (proto) {
	case RTPROT_KERNEL:		/* connected, this router's own subnet */
	    return 0;

	case RTPROT_BOOT:		/* `ip route add` and rc(8) leave this */
	case RTPROT_STATIC:
	    return 1;

#ifdef RTPROT_BGP
	case RTPROT_BGP:		/* eBGP; nothing here says which side */
	    return 20;
#endif
#ifdef RTPROT_EIGRP
	case RTPROT_EIGRP:
	    return 90;
#endif
#ifdef RTPROT_OSPF
	case RTPROT_OSPF:
	    return 110;
#endif
#ifdef RTPROT_ISIS
	case RTPROT_ISIS:
	    return 115;
#endif
#ifdef RTPROT_RIP
	case RTPROT_RIP:
	    return 120;
#endif
	default:
	    return RPF_PREF_UNKNOWN;
    }
}

static int getmsg(struct rtmsg *rtm, int msglen, struct rpfctl *rpf)
{
    int ifindex, have;
    uint8_t proto;
    vifi_t vifi;
    struct uvif *v;
    struct rtattr *rta[RTA_MAX + 1];
    
    if (!rpf) {
	logit(LOG_WARNING, 0, "Missing rpf pointer to netlink.c:getmsg()!");
	return FALSE;
    }

    /* The header this reads, before the attribute walk below is told how
     * much is left: that length is `msglen - sizeof(*rtm)`, a subtraction
     * against a size_t, so a reply too short to hold the header would not
     * come out negative there, it would come out as the address space.
     */
    if (msglen < (int)sizeof(*rtm)) {
	logit(LOG_WARNING, 0, "Short netlink reply, %d bytes", msglen);
	return FALSE;
    }

    rpf->iif = NO_VIF;
    rpf->rpfneighbor = ADDR_ANY;
    rpf->metric = RPF_METRIC_UNKNOWN;
    rpf->pref = RPF_PREF_UNKNOWN;

    /* Only Linux ever says this: FreeBSD's netlink(4) has no RTN_LOCAL
     * ("not supported" in netlink/route/route.h) and answers for one of
     * our own addresses with an ordinary RTN_UNICAST route out of lo0,
     * which is no VIF, so the lookup below fails.  That is what
     * routesock.c does there too, it matches lo0 by name and finds no
     * VIF either, so the daemon sees no change of behaviour.
     */
    if (rtm->rtm_type == RTN_LOCAL) {
	IF_DEBUG(DEBUG_RPF)
	    logit(LOG_DEBUG, 0, "netlink: local address");

	if ((rpf->iif = local_address(rpf->source)) != MAXVIFS) {
	    rpf->rpfneighbor = rpf->source;

	    return TRUE;
	}

	return FALSE;
    }
    
    if (rtm->rtm_type != RTN_UNICAST) {
	IF_DEBUG(DEBUG_RPF)
	    logit(LOG_DEBUG, 0, "netlink: route type is %d", rtm->rtm_type);
	return FALSE;
    }
    
    memset(rta, 0, sizeof(rta));
    parse_rtattr(rta, RTA_MAX, RTM_RTA(rtm), msglen - sizeof(*rtm));
    
    /* RTA_OK() only says an attribute is not longer than what is left of
     * the message, a four byte one with no payload at all passes it, so
     * every attribute read below asks for its bytes first -- as the metric
     * further down already did. */
    if (!rta[RTA_OIF] || RTA_PAYLOAD(rta[RTA_OIF]) < (int)sizeof(uint32_t)) {
	logit(LOG_WARNING, 0, "Missing outbound interface in netlink reply");
	return FALSE;
    }

    /* Get ifindex of outbound interface */
    ifindex = *(int *)RTA_DATA(rta[RTA_OIF]);

    for (vifi = 0, v = uvifs; vifi < numvifs; ++vifi, ++v) {
	if (v->uv_ifindex == ifindex)
	    break;
    }

    if (vifi >= numvifs)
	return FALSE;

    /* Found inbound interface in vifi */
    rpf->iif = vifi;

    IF_DEBUG(DEBUG_RPF)
	logit(LOG_DEBUG, 0, "netlink: vif %d, ifindex=%d", vifi, ifindex);

    if (rta[RTA_GATEWAY] && RTA_PAYLOAD(rta[RTA_GATEWAY]) >= (int)sizeof(pim_addr_t)) {
	pim_addr_t gw;

	memcpy(&gw, RTA_DATA(rta[RTA_GATEWAY]), sizeof(gw));

	IF_DEBUG(DEBUG_RPF)
	    logit(LOG_DEBUG, 0, "netlink: gateway is %s", INET_FMT(gw));
	rpf->rpfneighbor = gw;
    } else {
	rpf->rpfneighbor = rpf->source;
    }

    /* MRIB.metric, which RFC 7761 sec. 4.6.3 wants in the Assert: on Linux
     * that is the route's priority, what `ip route` prints as "metric".
     * This answer does not carry it there, see fib_entry(), which asks
     * for it; zero is what an ordinary route has, so an entry without one
     * is at metric 0 and not a missing answer.
     *
     * FreeBSD puts the attribute in this answer, filled from
     * nhop_get_metric(), which is the rt_metrics.rmx_metric `route -metric`
     * sets (sys/net/route/nhop_ctl.c), the number routesock.c reads out of
     * a routing socket reply there.  Its default is RT_DEFAULT_METRIC, 1,
     * not 0, so the second lookup is never made there.
     */
    have = rta[RTA_PRIORITY] && RTA_PAYLOAD(rta[RTA_PRIORITY]) >= (int)sizeof(uint32_t);
    if (have)
	rpf->metric = *(uint32_t *)RTA_DATA(rta[RTA_PRIORITY]);

    /* MRIB.pref, sec. 4.6.3 again: rtm_protocol says which routing protocol
     * installed the route, and rtprot_pref() turns that into the distance
     * an Assert carries.  FreeBSD fills the field in this answer, from the
     * nexthop's origin (nl_get_rtm_protocol(), sys/netlink/route/rt.c);
     * Linux leaves it RTPROT_UNSPEC here, for the same reason it leaves out
     * the priority, so the one lookup below answers both.
     */
    proto = rtm->rtm_protocol;
    if (!have || proto == RTPROT_UNSPEC) {
	uint32_t metric = 0;
	uint8_t entry = RTPROT_UNSPEC;

	if (fib_entry(rpf->source, &metric, &entry)) {
	    if (!have)
		rpf->metric = metric;
	    if (proto == RTPROT_UNSPEC)
		proto = entry;
	} else if (!have) {
	    /* Nothing to ask: an entry without a priority is at 0 there,
	     * which is a metric and not a missing answer */
	    rpf->metric = 0;
	}
    }

    rpf->pref = rtprot_pref(proto);

    IF_DEBUG(DEBUG_RPF)
	logit(LOG_DEBUG, 0, "netlink: metric is %u, protocol %u, preference %u",
	      rpf->metric, proto, rpf->pref);

    return TRUE;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
