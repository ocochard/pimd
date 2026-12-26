/*
 * fuzz_mld - the MLD parsers and the IPv6 kernel upcalls, one message per call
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
 * fuzz_igmp.c for pim6d.  The input is one ICMPv6 message, which is all the
 * kernel hands accept_mld(), and a type of 0 is an upcall read as a struct
 * mrt6msg.  The checksum is the kernel's to verify and nothing here has one.
 *
 * What the kernel says beside the message comes from its Code byte, which MLD
 * has no use for: bit 0 is the interface it arrived on, bit 1 gives it a
 * global source address and bit 2 a hop limit that has been routed, the two
 * things RFC 3810 has a router refuse.  In an upcall that byte is the message
 * type, and none of the three is looked at.
 *
 * See test/fuzz/README.md for the corpus and for running it.
 */

#include "defs.h"

#include "router.h"
#include "topology.h"

/* Nothing in accept_mld() asks for more than a report the size of a jumbo
 * frame can hold */
#define FUZZ_MAX_SIZE	4096

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	fuzz_router_init("fuzz_mld");

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t how = size > 1 ? data[1] : 0;
	uint32_t host = (how & 0x01) ? FUZZ_NBR2_ADDR : FUZZ_SOURCE;

	if (size > FUZZ_MAX_SIZE)
		return 0;

	fuzz_router_reset();
	fuzz_router_build();

	fuzz_buf_load(igmp_recv_buf, data, size);
	accept_mld(fuzz_ifindex(host), (how & 0x02) ? fuzz_addr(host) : fuzz_link(host),
		   allreports_group, (how & 0x04) ? 2 : 1, (ssize_t)size);

	/* A membership this made goes before the next input */
	fuzz_router_reset();

	return 0;
}
