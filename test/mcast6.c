/*
 * IPv6 multicast, from a host: the three things the IPv6 scenarios of
 * test/lab6.sh want of one.
 *
 *	mcast6 send  [-i IF] [-c COUNT] [-t MSEC] [-h HOPS] [-s LEN] GROUP
 *	mcast6 recv  -i IF [-S SOURCE] [-c COUNT] [-w SECONDS] GROUP...
 *	mcast6 mld   -i IF [-1 | -d] [-g] [-l HOPS] [-r TYPE] GROUP [SOURCE...]
 *
 * `send' sends UDP datagrams, by the route to the group without -i, which is
 * what FreeBSD wants before it heeds a Packet Too Big, `recv' joins with the
 * kernel's MLD, prints the number that arrived per group and source and exits
 * 0 when that was COUNT or more.  `mld' is no member of anything: it sends one
 * MLD message built here and exits, an MLDv2 report by default, with -1 an
 * MLDv1 one and with -d an MLDv1 Done, so that a router can be watched ageing
 * a membership no kernel goes on answering for.  -g sends it from a global
 * address and -l with another hop limit than 1, either of which RFC 3810 sec.
 * 5.2.13 has a router drop.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE	/* struct in6_pktinfo, in glibc */
#endif
#include <err.h>
#include <errno.h>
#include <ifaddrs.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>
#include <sys/socket.h>
#include <sys/types.h>

#define PORT		4321
#define MAX_FLOWS	64
#define MAX_SOURCES	64

#define MLD1_REPORT	131
#define MLD1_DONE	132
#define MLD2_REPORT	143

static int usage(void)
{
	fprintf(stderr,
		"usage: mcast6 send [-i IF] [-c COUNT] [-t MSEC] [-h HOPS] [-s LEN] GROUP\n"
		"       mcast6 recv -i IF [-S SOURCE] [-c COUNT] [-w SECONDS] GROUP...\n"
		"       mcast6 mld  -i IF [-1 | -d] [-g] [-l HOPS] [-r TYPE] GROUP [SOURCE...]\n");
	return 2;
}

static struct in6_addr parse(const char *s)
{
	struct in6_addr a;

	if (inet_pton(AF_INET6, s, &a) != 1)
		errx(2, "invalid IPv6 address %s", s);

	return a;
}

static int64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void set_opt(int sd, int level, int opt, const void *val, socklen_t len, const char *what)
{
	if (setsockopt(sd, level, opt, val, len) < 0)
		err(1, "failed setting %s", what);
}

static int do_send(const char *group, unsigned int ifindex, int count, int msec, int hops, size_t len)
{
	struct sockaddr_in6 to = { 0 };
	static char buf[65000];
	/* Linux forwards what a router itself sends from the looped copy alone,
	 * FreeBSD from the packet, and would forward the copy as well */
#ifdef __linux__
	int loop = 1;
#else
	int loop = 0;
#endif
	int sd;

	sd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (sd < 0)
		err(1, "socket");
	set_opt(sd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex), "IPV6_MULTICAST_IF");
	set_opt(sd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops), "IPV6_MULTICAST_HOPS");
	set_opt(sd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop), "IPV6_MULTICAST_LOOP");

#ifndef __linux__
	/* The BSDs fragment multicast for a path of 1280 bytes otherwise */
	set_opt(sd, IPPROTO_IPV6, IPV6_USE_MIN_MTU, &(int){ 0 }, sizeof(int), "IPV6_USE_MIN_MTU");
#endif

	to.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	to.sin6_len    = sizeof(to);
#endif
	to.sin6_port   = htons(PORT);
	to.sin6_addr   = parse(group);

	if (len > sizeof(buf))
		len = sizeof(buf);
	for (int i = 0; i < count; i++) {
		if (sendto(sd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0)
			warn("sendto");
		usleep((useconds_t)msec * 1000);
	}

	return 0;
}

static struct flow {
	struct in6_addr src;
	struct in6_addr dst;
	int num;
} flows[MAX_FLOWS];

static void count_packet(const struct in6_addr *src, const struct in6_addr *dst)
{
	static const struct in6_addr none;

	for (int i = 0; i < MAX_FLOWS; i++) {
		struct flow *f = &flows[i];

		if (!memcmp(&f->dst, &none, sizeof(none))) {
			f->src = *src;
			f->dst = *dst;
		}
		if (!memcmp(&f->src, src, sizeof(*src)) && !memcmp(&f->dst, dst, sizeof(*dst))) {
			f->num++;
			return;
		}
	}
}

static int do_recv(char **groups, int ngroups, unsigned int ifindex, const char *source,
		   int count, int seconds)
{
	struct sockaddr_in6 any = { 0 };
	int64_t end = now_ms() + (int64_t)seconds * 1000;
	int sd, on = 1, num = 0;

	sd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (sd < 0)
		err(1, "socket");
	set_opt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on), "SO_REUSEADDR");
#ifdef __FreeBSD__
	/* What a second receiver of the box needs to bind the port there */
	set_opt(sd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on), "SO_REUSEPORT");
#endif
	set_opt(sd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on), "IPV6_RECVPKTINFO");

	any.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	any.sin6_len    = sizeof(any);
#endif
	any.sin6_port   = htons(PORT);
	if (bind(sd, (struct sockaddr *)&any, sizeof(any)) < 0)
		err(1, "bind");

	for (int i = 0; i < ngroups; i++) {
		struct sockaddr_in6 sin6 = any;

		sin6.sin6_port = 0;
		sin6.sin6_addr = parse(groups[i]);
		if (source) {
			struct group_source_req gsr;

			memset(&gsr, 0, sizeof(gsr));
			gsr.gsr_interface = ifindex;
			memcpy(&gsr.gsr_group, &sin6, sizeof(sin6));
			sin6.sin6_addr = parse(source);
			memcpy(&gsr.gsr_source, &sin6, sizeof(sin6));
			set_opt(sd, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP, &gsr, sizeof(gsr),
				"MCAST_JOIN_SOURCE_GROUP");
		} else {
			struct ipv6_mreq mreq;

			mreq.ipv6mr_multiaddr = sin6.sin6_addr;
			mreq.ipv6mr_interface = ifindex;
			set_opt(sd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq), "IPV6_JOIN_GROUP");
		}
	}

	while (now_ms() < end && (count == 0 || num < count)) {
		struct pollfd pfd = { .fd = sd, .events = POLLIN };
		union { struct cmsghdr hdr; char buf[256]; } ctl;
		struct sockaddr_in6 from;
		struct cmsghdr *cm;
		struct msghdr msg;
		struct iovec iov;
		char buf[2048];

		if (poll(&pfd, 1, (int)(end - now_ms())) <= 0)
			continue;

		iov.iov_base = buf;
		iov.iov_len  = sizeof(buf);
		memset(&msg, 0, sizeof(msg));
		msg.msg_name       = &from;
		msg.msg_namelen    = sizeof(from);
		msg.msg_iov        = &iov;
		msg.msg_iovlen     = 1;
		msg.msg_control    = &ctl;
		msg.msg_controllen = sizeof(ctl);
		if (recvmsg(sd, &msg, 0) < 0)
			continue;

		for (cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
			struct in6_pktinfo pi;

			if (cm->cmsg_level != IPPROTO_IPV6 || cm->cmsg_type != IPV6_PKTINFO)
				continue;
			memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
			count_packet(&from.sin6_addr, &pi.ipi6_addr);
			num++;
		}
	}

	for (int i = 0; i < MAX_FLOWS && flows[i].num; i++) {
		char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];

		printf("%s %s %d\n", inet_ntop(AF_INET6, &flows[i].src, src, sizeof(src)),
		       inet_ntop(AF_INET6, &flows[i].dst, dst, sizeof(dst)), flows[i].num);
	}

	return num < (count ? count : 1);
}

/* The address of the interface MLD is sent from, or with @global another one */
static struct in6_addr own_addr(const char *ifname, int global)
{
	struct ifaddrs *ifap, *ifa;

	if (getifaddrs(&ifap) < 0)
		err(1, "getifaddrs");

	for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
		struct in6_addr a;

		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6 || strcmp(ifa->ifa_name, ifname))
			continue;
		memcpy(&a, &((struct sockaddr_in6 *)(void *)ifa->ifa_addr)->sin6_addr, sizeof(a));
		if (IN6_IS_ADDR_LINKLOCAL(&a) == !!global)
			continue;
		if (!global)
			a.s6_addr[2] = a.s6_addr[3] = 0;	/* the scope KAME embeds */
		return a;
	}

	errx(1, "no such address on %s", ifname);
}

static int do_mld(char **argv, int argc, const char *ifname, unsigned int ifindex,
		  int type, int rectype, int global, int hops)
{
	union { struct cmsghdr hdr; char buf[256]; } ctl;
	struct sockaddr_in6 to = { 0 };
	uint8_t buf[28 + 16 * MAX_SOURCES] = { 0 };
	struct in6_addr group = parse(argv[0]);
	struct in6_pktinfo pi;
	struct cmsghdr *cm;
	struct msghdr msg;
	struct iovec iov;
	const char *dst;
	size_t len;
	int sd;

	buf[0] = (uint8_t)type;
	if (type == MLD2_REPORT) {
		int num = argc - 1 > MAX_SOURCES ? MAX_SOURCES : argc - 1;

		buf[7]  = 1;
		buf[8]  = (uint8_t)rectype;
		buf[11] = (uint8_t)num;
		memcpy(&buf[12], &group, 16);
		for (int i = 0; i < num; i++) {
			struct in6_addr src = parse(argv[1 + i]);

			memcpy(&buf[28 + 16 * i], &src, 16);
		}
		len = 28 + 16 * (size_t)num;
		dst = "ff02::16";
	} else {
		memcpy(&buf[8], &group, 16);
		len = 24;
		dst = type == MLD1_DONE ? "ff02::2" : argv[0];
	}

	/* The kernel fills in the checksum of an ICMPv6 socket */
	sd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (sd < 0)
		err(1, "socket");
	set_opt(sd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops), "IPV6_MULTICAST_HOPS");

	to.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	to.sin6_len    = sizeof(to);
#endif
	to.sin6_addr     = parse(dst);
	to.sin6_scope_id = ifindex;

	iov.iov_base = buf;
	iov.iov_len  = len;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name    = &to;
	msg.msg_namelen = sizeof(to);
	msg.msg_iov     = &iov;
	msg.msg_iovlen  = 1;

	memset(&ctl, 0, sizeof(ctl));
	msg.msg_control    = &ctl;
	msg.msg_controllen = CMSG_SPACE(sizeof(pi)) + CMSG_SPACE(8);

	pi.ipi6_addr    = own_addr(ifname, global);
	pi.ipi6_ifindex = ifindex;
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type  = IPV6_PKTINFO;
	cm->cmsg_len   = CMSG_LEN(sizeof(pi));
	memcpy(CMSG_DATA(cm), &pi, sizeof(pi));

	/* Router Alert, RFC 2711: hop-by-hop, one option of value 0 (MLD), PadN */
	cm = CMSG_NXTHDR(&msg, cm);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type  = IPV6_HOPOPTS;
	cm->cmsg_len   = CMSG_LEN(8);
	memcpy(CMSG_DATA(cm), "\0\0\5\2\0\0\1\0", 8);

	if (sendmsg(sd, &msg, 0) < 0)
		err(1, "sendmsg");

	return 0;
}

int main(int argc, char *argv[])
{
	int c, count = -1, msec = 100, hops = -1, seconds = 10, len = 64;
	int type = MLD2_REPORT, rectype = 0, global = 0;
	const char *ifname = NULL, *source = NULL, *mode;
	unsigned int ifindex = 0;

	if (argc < 2)
		return usage();
	mode = argv[1];
	argv++;
	argc--;

	while ((c = getopt(argc, argv, "1S:c:dgh:i:l:r:s:t:w:")) != -1) {
		switch (c) {
		case '1': type = MLD1_REPORT;	 break;
		case 'S': source = optarg;	 break;
		case 'c': count = atoi(optarg);	 break;
		case 'd': type = MLD1_DONE;	 break;
		case 'g': global = 1;		 break;
		case 'h':
		case 'l': hops = atoi(optarg);	 break;
		case 'i': ifname = optarg;	 break;
		case 'r': rectype = atoi(optarg); break;
		case 's': len = atoi(optarg);	 break;
		case 't': msec = atoi(optarg);	 break;
		case 'w': seconds = atoi(optarg); break;
		default:  return usage();
		}
	}
	argv += optind;
	argc -= optind;
	if (argc < 1 || (!ifname && strcmp(mode, "send")))
		return usage();

	if (ifname) {
		ifindex = if_nametoindex(ifname);
		if (!ifindex)
			err(1, "%s", ifname);
	}

	if (!strcmp(mode, "send"))
		return do_send(argv[0], ifindex, count < 0 ? 10 : count, msec, hops < 0 ? 16 : hops, (size_t)len);
	if (!strcmp(mode, "recv"))
		return do_recv(argv, argc, ifindex, source, count < 0 ? 0 : count, seconds);
	if (!strcmp(mode, "mld")) {
		/* MODE_IS_INCLUDE with sources, MODE_IS_EXCLUDE without */
		if (!rectype)
			rectype = argc > 1 ? 1 : 2;
		return do_mld(argv, argc, ifname, ifindex, type, rectype, global, hops < 0 ? 1 : hops);
	}

	return usage();
}
