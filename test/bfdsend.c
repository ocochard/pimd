/*
 * bfdsend - build and send one BFD Control packet
 *
 * Copyright (c) 2026  Olivier Cochard-Labbe <olivier@cochard.me>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 *
 * The neighbor whose packet pimd has to refuse, or believe: one BFD Control
 * packet, RFC 5880 sec. 4.1, with every field that can be got wrong exposed
 * as an option and the TTL beside them, which is all RFC 5881 sec. 5 has
 * against a forged one.  Written from the RFC rather than on src/bfd_parse.c,
 * so that the two do not share a mistake.  UDP from a port of the kernel's
 * choosing, so it needs no root and disturbs no daemon on the same box.
 */

#include <err.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int usage(int rc)
{
	fprintf(rc ? stderr : stdout,
		"Usage: bfdsend [-h] [-c COUNT] [-d MULT] [-f FLAGS] [-i SOURCE] [-l LENGTH]\n"
		"               [-m MY-DISC] [-r MIN-RX-USEC] [-s STATE] [-t TTL]\n"
		"               [-V VERSION] [-x MIN-TX-USEC] [-y YOUR-DISC] DESTINATION\n"
		"\n"
		"  STATE is 0 AdminDown, 1 Down (default), 2 Init, 3 Up; FLAGS the six bits\n"
		"  after it, 0x20 Poll to 0x01 Multipoint; LENGTH the field, not the packet\n");
	return rc;
}

static uint32_t number(const char *arg, uint32_t max)
{
	unsigned long long val;
	char *end;

	val = strtoull(arg, &end, 0);
	if (!*arg || *arg == '-' || *end || val > max)
		errx(1, "invalid number '%s', at most %u", arg, max);

	return (uint32_t)val;
}

static void put32(uint8_t *p, uint32_t val)
{
	p[0] = (uint8_t)(val >> 24);
	p[1] = (uint8_t)(val >> 16);
	p[2] = (uint8_t)(val >> 8);
	p[3] = (uint8_t)val;
}

int main(int argc, char *argv[])
{
	uint32_t my_disc = 1, your_disc = 0, min_tx = 1000000, min_rx = 1000000, count = 1;
	uint32_t version = 1, state = 1, flags = 0, mult = 3, length = 24, ttl = 255;
	struct sockaddr_in src, dst;
	uint8_t pkt[24];
	int c, sd, val;

	memset(&src, 0, sizeof(src));
	memset(&dst, 0, sizeof(dst));
	src.sin_family = dst.sin_family = AF_INET;
	dst.sin_port = htons(3784);

	while ((c = getopt(argc, argv, "c:d:f:hi:l:m:r:s:t:V:x:y:")) != -1) {
		switch (c) {
		case 'c': count     = number(optarg, 1000000);    break;
		case 'd': mult      = number(optarg, 255);        break;
		case 'f': flags     = number(optarg, 0x3f);       break;
		case 'h': return usage(0);
		case 'i':
			if (inet_pton(AF_INET, optarg, &src.sin_addr) != 1)
				errx(1, "invalid source '%s'", optarg);
			break;
		case 'l': length    = number(optarg, 255);        break;
		case 'm': my_disc   = number(optarg, UINT32_MAX); break;
		case 'r': min_rx    = number(optarg, UINT32_MAX); break;
		case 's': state     = number(optarg, 3);          break;
		case 't': ttl       = number(optarg, 255);        break;
		case 'V': version   = number(optarg, 7);          break;
		case 'x': min_tx    = number(optarg, UINT32_MAX); break;
		case 'y': your_disc = number(optarg, UINT32_MAX); break;
		default:  return usage(1);
		}
	}
	if (optind != argc - 1)
		return usage(1);
	if (inet_pton(AF_INET, argv[optind], &dst.sin_addr) != 1)
		errx(1, "invalid destination '%s'", argv[optind]);

	pkt[0] = (uint8_t)(version << 5);
	pkt[1] = (uint8_t)(state << 6 | flags);
	pkt[2] = (uint8_t)mult;
	pkt[3] = (uint8_t)length;
	put32(pkt + 4, my_disc);
	put32(pkt + 8, your_disc);
	put32(pkt + 12, min_tx);
	put32(pkt + 16, min_rx);
	put32(pkt + 20, 0);

	sd = socket(AF_INET, SOCK_DGRAM, 0);
	if (sd < 0)
		err(1, "socket");
	val = (int)ttl;
	if (setsockopt(sd, IPPROTO_IP, IP_TTL, &val, sizeof(val)) < 0)
		err(1, "IP_TTL");
	if (bind(sd, (struct sockaddr *)&src, sizeof(src)) < 0)
		err(1, "bind");

	while (count--) {
		if (sendto(sd, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
			err(1, "sendto");
	}
	close(sd);

	return 0;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
