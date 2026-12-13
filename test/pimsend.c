/*
 * pimsend - send one PIM-SM message, exactly as told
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
 * A test tool for the receiving side of pimd, and the counterpart of
 * igmpv3.c on the PIM socket.
 *
 * Most of what doc/rfc7761-compliance.md still lists cannot be reproduced
 * by a lab of pimds, because the message that reproduces it is one pimd
 * will not build: every entry of the packet format section, and three of
 * the SSM one.  Two pimds share one reading of the wire, so a field pimd
 * encodes wrongly it also decodes wrongly and the lab stays green.  What
 * those entries want is a sender that will put anything in a field --
 * a mask length wider than an address, a version that is not 2, an address
 * family nobody assigned, a holdtime of 0xffff -- and then stop existing,
 * so that what the router does next is the router's own behaviour.
 *
 * That is all this is.  It builds one message, sends it once and exits --
 * or -c times in a row, for the rare test about how much of something a
 * router will take, since a process per packet cannot send fast enough.
 * Nothing here is a PIM implementation: it keeps no state, answers
 * nothing, and never becomes a neighbour of anybody unless you tell it to
 * send a Hello.
 *
 * Usage:
 *   pimsend -i IFADDR TYPE [options]
 *
 * TYPE is hello, join, prune, bootstrap, candrp, register, regstop or
 * assert.  Every message is sent to ALL-PIM-ROUTERS unless -d names a
 * destination, which is what a Register, a Register-Stop and the unicast
 * branch of a Bootstrap want.
 *
 * The options that exist to be got wrong apply to whichever message
 * carries the field:
 *
 *   -V VER     PIM version, default 2            (RFC 7761 sec. 4.9)
 *   -T TYPE    override the type nibble
 *   -K         corrupt the checksum
 *   -m LEN     group mask length, default 32     (sec. 4.9.1, 4.9.5.1)
 *   -M LEN     source mask length, default 32    (sec. 4.9.1)
 *   -f FAMILY  address family byte, default 1    (sec. 4.9.1)
 *   -e ENC     encoding type byte, default 0     (sec. 4.9.1)
 *   -B         set the Bidir bit of the group    (RFC 5059 sec. 3.6)
 *   -Z         set the admin-scope bit of the group
 *   -H TIME    holdtime, default per message     (sec. 4.9.2, 4.9.5)
 *   -A ADDR    a Hello Address List entry        (sec. 4.3.4, 4.9.2)
 *   -O MSEC    a Hello LAN Prune Delay option with this Override
 *              Interval, propagation delay 500 ms (sec. 4.3.3, 4.9.2)
 *
 * And two that build what a correct router sends, but only in a state a
 * test cannot easily put one in:
 *
 *   -R         the (S,G) entries of a Join/Prune are (S,G,rpt)  (sec. 4.5.3)
 *   -X SOURCE  a Prune(S,G,rpt) in the same group set as a (*,G) Join,
 *              the compound message of sec. 4.5.6
 *
 * And three that are about no field in particular, but about handing a
 * router bytes nobody wrote on purpose:
 *
 *   -x COUNT   flip COUNT bytes of the message before sending it
 *   -S SEED    what those flips are drawn from, default 1
 *   -t LEN     cut the message to LEN bytes before summing it
 *   -b FILE    send the bytes of FILE as the message, verbatim
 *   -o FILE    write the message to FILE instead of sending it
 *
 * -x is what the fuzz scenario of lab.sh floods a router with.  The message
 * is built as asked, COUNT bytes of its body are flipped, and the checksum
 * is computed after the flips rather than before: otherwise every mutant
 * dies at the checksum test that opens receive_pim_hello() and its kind,
 * and a flood of thousands never reaches a parser at all.  The first four
 * bytes are left alone for the same reason -- version, type and checksum
 * each have an option of their own, and a message pim.c drops at the
 * version check has tested pim.c, not the parsers behind it.
 *
 * With -c the flips are redrawn per packet, so one process sends a thousand
 * different mutants where a process per packet would send a thousand of the
 * same one, and the same -S draws the same thousand on any machine: a lab
 * that fails this way has an input somebody can send again.
 *
 * -t is the other half of that argument, and the half -x cannot make: a
 * message that stops in the middle.  Every receive_pim_*() that reads past
 * its header tests the length it was handed first, and no lab of pimds can
 * reach one of those tests -- pimd builds whole messages.  The cut is made
 * before the checksum rather than after, so the short message carries a
 * checksum that is correct over what is left of it and dies at the length
 * test rather than ahead of it, which is the same reason -x sums after the
 * flips.  Cut below the four byte header there is no checksum field left to
 * carry one, and nothing is summed: a message that short is pim.c's to
 * refuse before any parser sees it.
 *
 * -b is the other direction: a corpus file, or a crasher an in-process
 * harness found (test/fuzz/), put on the wire as it stands.  Nothing is
 * checksummed and nothing is built; what the file holds is what is sent,
 * which is the only way to replay bytes that came from somewhere else.
 *
 * -o is how such a file comes to exist in the first place: the message is
 * built exactly as it would have been sent, -x and all, and written out
 * rather than put on the wire.  No socket is opened, so this one needs
 * neither root nor an interface -- -i has nothing to apply to and is not
 * required -- and the file it leaves is a seed for the in-process harness
 * of test/fuzz/fuzz_pim.c, whose input is one PIM message and nothing
 * else.  The two halves of the round trip are -o and -b: every message
 * this tool can build is an input that harness can be handed, and every
 * input that harness crashes on is a message this tool can put on the wire
 * against a running daemon.
 *
 * Examples, each naming what it is for:
 *
 *   # F3: a group range nobody advertised, over the whole RP set
 *   pimsend -i 10.0.1.10 bootstrap -u 10.0.1.10 -g 224.0.0.0 -m 200 \
 *           -r 10.0.1.10 -p 200
 *
 *   # F3: a Join whose source carries a mask length that is not 32
 *   pimsend -i 10.0.23.3 join -u 10.0.23.2 -g 225.1.2.3 -s 10.0.1.10 -M 7
 *
 *   # A2: a Bootstrap unicast by somebody who never said hello
 *   pimsend -i 10.0.1.10 bootstrap -d 10.0.1.1 -u 10.0.1.10 \
 *           -g 224.0.0.0 -m 4 -r 10.0.1.10 -p 200
 *
 *   # F1: a version pimd does not implement
 *   pimsend -i 10.0.12.1 hello -V 3
 *
 *   # F5: "never time out this neighbour"
 *   pimsend -i 10.0.12.1 hello -H 65535
 */
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef IPPROTO_PIM
#define IPPROTO_PIM			103
#endif

#define PIM_VERSION			2
#define PIM_ALL_ROUTERS			"224.0.0.13"

/* Version and type in one byte, then reserved and the checksum: the header
 * pim.c refuses a message shorter than, and the least -t can cut to and
 * still leave a checksum field to write into. */
#define PIM_HDR_LEN			4

#define PIM_HELLO			0
#define PIM_REGISTER			1
#define PIM_REGISTER_STOP		2
#define PIM_JOIN_PRUNE			3
#define PIM_BOOTSTRAP			4
#define PIM_ASSERT			5
#define PIM_CAND_RP_ADV			8

#define PIM_HELLO_HOLDTIME		1
#define PIM_HELLO_DR_PRIO		19
#define PIM_HELLO_LAN_PRUNE_DELAY	2
#define PIM_HELLO_LAN_PRUNE_DELAY_LEN	4
#define PIM_HELLO_GENID			20
#define PIM_HELLO_ADDR_LIST		24

#define PIM_REGISTER_NULL_BIT		0x40000000
#define PIM_BOOTSTRAP_NO_FORWARD	0x80
#define PIM_ASSERT_RPT_BIT		0x80000000

/* Encoded-Source flags, RFC 7761 sec. 4.9.1 */
#define USADDR_RP_BIT			0x1
#define USADDR_WC_BIT			0x2
#define USADDR_S_BIT			0x4

/* Encoded-Group third byte, RFC 7761 sec. 4.9.1 and RFC 5059 sec. 3.6 */
#define EGADDR_B_BIT			0x80
#define EGADDR_Z_BIT			0x01

/* One message.  Big enough for the widest thing this builds -- a
 * Cand-RP-Adv of 255 group ranges, which is what the count byte allows --
 * with room to spare rather than exactly. */
#define BUFSZ				4096

/* The first byte a -x flip may land on: version and type are the byte
 * before it and the checksum the two after, and each has its own option */
#define MUTATE_FIRST			4
/* Enough for a Join(*,G) whose Prune(S,G,rpt) do not fit the 576 bytes
 * pimd packs to, which the jp-pack scenario of test/lab.sh needs in one
 * message: a second Join(*,G) would lift every prune the first carried,
 * RFC 7761 sec. 4.5.3.  128 of each list is 2K, inside BUFSZ. */
#define MAX_SOURCES			128

/* How long a -c burst waits for a full send queue, per packet: 1ms at a
 * time, up to a second, which is far longer than a queue takes to drain
 * and short enough that a destination that never drains still ends. */
#define SEND_RETRY_US			1000
#define SEND_RETRIES			1000

/*
 * How the message is put together.  Everything the caller may want wrong
 * lives here rather than being passed down through a dozen arguments, and
 * every field has the value a correct message would carry until an option
 * moves it.
 */
struct opts {
	int	 version;
	int	 type;			/* -1 until -T overrides it */
	int	 corrupt;
	unsigned gmasklen;
	unsigned smasklen;
	unsigned family;
	unsigned encoding;
	unsigned rec_family;		/* group and source records only */
	unsigned rec_encoding;
	int	 bidir;
	int	 scope;
	long	 holdtime;		/* -1 until -H overrides it */
	long	 override;		/* -1 until -O asks for LAN Prune Delay */

	struct in_addr group;
	struct in_addr upstream;	/* Join/Prune target, Bootstrap BSR */
	struct in_addr rp;
	struct in_addr sources[MAX_SOURCES];
	int	 nsources;
	struct in_addr secaddrs[MAX_SOURCES];	/* Hello Address List */
	int	 nsecaddrs;
	int	 wildcard;		/* a (*,G) entry rather than (S,G) */
	int	 null_register;
	int	 no_forward;		/* Bootstrap N bit, RFC 5059 sec. 4.1 */
	int	 zerosum;		/* leave the dummy header's checksum 0 */
	int	 rpt;			/* Assert RPT bit, or (S,G,rpt) entries */
	struct in_addr rpt_prunes[MAX_SOURCES];	/* -X, sec. 4.5.6 */
	int	 nrpt_prunes;
	unsigned pref;
	unsigned metric;
	unsigned priority;
	unsigned nprefixes;		/* -G, group ranges in a Cand-RP-Adv */
	unsigned rpcount;		/* -D, the RP count a Bootstrap claims */
};

static uint8_t buf[BUFSZ];

static uint16_t cksum(void *data, size_t len)
{
	uint16_t *w = data;
	uint32_t sum = 0;

	while (len > 1) {
		sum += *w++;
		len -= 2;
	}

	if (len == 1)
		sum += *(uint8_t *)w;

	sum = (sum >> 16) + (sum & 0xffff);
	sum += sum >> 16;

	return ~sum;
}

/*
 * xorshift32, so that a seed gives the same sequence here as it does on the
 * other system: random() and arc4random() would each draw something else,
 * and an input a lab cannot send again is an input nobody can fix a bug
 * from.  Zero is the one state this cannot start from, and the caller turns
 * a seed of 0 into 1 rather than looping forever on it.
 */
static uint32_t prng(uint32_t *state)
{
	uint32_t x = *state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;

	return (*state = x);
}

/*
 * Flip $count bytes of the $len byte message in $b, none of them in the
 * header (see MUTATE_FIRST), each by a value that cannot be zero -- a flip
 * that changes nothing is a packet spent for nothing.
 */
static void flip(uint8_t *b, size_t len, unsigned count, uint32_t *state)
{
	unsigned i;

	if (len <= MUTATE_FIRST)
		return;

	for (i = 0; i < count; i++) {
		size_t off = MUTATE_FIRST + prng(state) % (len - MUTATE_FIRST);

		b[off] ^= (uint8_t)(1 + prng(state) % 255);
	}
}

/*
 * The message, as the bytes of a file.  Refuses a file too large for the
 * buffer rather than sending the first BUFSZ bytes of it: a test that
 * quietly truncates its input asserts something nobody wrote down.
 */
static size_t load(const char *path, uint8_t *b, size_t size)
{
	size_t len;
	FILE *fp;

	fp = fopen(path, "rb");
	if (!fp)
		err(1, "failed opening %s", path);

	len = fread(b, 1, size, fp);
	if (ferror(fp))
		err(1, "failed reading %s", path);
	if (fgetc(fp) != EOF)
		errx(1, "%s is longer than %d bytes", path, (int)size);

	fclose(fp);

	return len;
}

static void save(const char *path, const uint8_t *b, size_t len)
{
	FILE *fp;

	fp = fopen(path, "wb");
	if (!fp)
		err(1, "failed creating %s", path);

	if (len && fwrite(b, 1, len, fp) != len)
		err(1, "failed writing %s", path);

	if (fclose(fp))
		err(1, "failed closing %s", path);
}

static uint8_t *put_byte(uint8_t *p, unsigned val)
{
	*p++ = val & 0xff;

	return p;
}

static uint8_t *put_short(uint8_t *p, unsigned val)
{
	*p++ = (val >> 8) & 0xff;
	*p++ = val & 0xff;

	return p;
}

static uint8_t *put_long(uint8_t *p, uint32_t val)
{
	*p++ = (val >> 24) & 0xff;
	*p++ = (val >> 16) & 0xff;
	*p++ = (val >> 8) & 0xff;
	*p++ = val & 0xff;

	return p;
}

static uint8_t *put_addr(uint8_t *p, struct in_addr addr)
{
	memcpy(p, &addr, sizeof(addr));

	return p + sizeof(addr);
}

/* Encoded-Unicast-Address: family, encoding type, address */
static uint8_t *put_euaddr(uint8_t *p, const struct opts *o, struct in_addr addr)
{
	p = put_byte(p, o->family);
	p = put_byte(p, o->encoding);

	return put_addr(p, addr);
}

/* Encoded-Group-Address: family, encoding type, B/reserved/Z, mask len */
static uint8_t *put_egaddr(uint8_t *p, const struct opts *o, struct in_addr addr)
{
	unsigned bz = 0;

	if (o->bidir)
		bz |= EGADDR_B_BIT;
	if (o->scope)
		bz |= EGADDR_Z_BIT;

	p = put_byte(p, o->rec_family);
	p = put_byte(p, o->rec_encoding);
	p = put_byte(p, bz);
	p = put_byte(p, o->gmasklen);

	return put_addr(p, addr);
}

/* Encoded-Source-Address: family, encoding type, flags, mask len */
static uint8_t *put_esaddr(uint8_t *p, const struct opts *o, struct in_addr addr,
			   unsigned flags)
{
	p = put_byte(p, o->rec_family);
	p = put_byte(p, o->rec_encoding);
	p = put_byte(p, flags);
	p = put_byte(p, o->smasklen);

	return put_addr(p, addr);
}

static uint8_t *build_hello(uint8_t *p, const struct opts *o)
{
	unsigned holdtime = o->holdtime < 0 ? 105 : (unsigned)o->holdtime;

	p = put_short(p, PIM_HELLO_HOLDTIME);
	p = put_short(p, 2);
	p = put_short(p, holdtime);

	p = put_short(p, PIM_HELLO_DR_PRIO);
	p = put_short(p, 4);
	p = put_long(p, o->priority);

	p = put_short(p, PIM_HELLO_GENID);
	p = put_short(p, 4);
	p = put_long(p, 0x0badcafe);

	/* RFC 7761 sec. 4.9.2, option 2: T bit clear, Propagation_Delay and
	 * Override_Interval in milliseconds.  Every neighbour on a link has
	 * to send it before anyone uses it, sec. 4.3.3. */
	if (o->override >= 0) {
		p = put_short(p, PIM_HELLO_LAN_PRUNE_DELAY);
		p = put_short(p, PIM_HELLO_LAN_PRUNE_DELAY_LEN);
		p = put_short(p, 500);
		p = put_short(p, (unsigned)o->override);
	}

	/* Only when asked for: a Hello without the option is the one that
	 * has to clear a neighbour's secondaries, RFC 7761 sec. 4.3.4.  -f
	 * and -e reach these addresses like any other encoded unicast one. */
	if (o->nsecaddrs) {
		int i;

		p = put_short(p, PIM_HELLO_ADDR_LIST);
		p = put_short(p, o->nsecaddrs * 6);
		for (i = 0; i < o->nsecaddrs; i++)
			p = put_euaddr(p, o, o->secaddrs[i]);
	}

	return p;
}

/*
 * One group set, its Joined list holding every -s (or the RP for a (*,G)),
 * and an empty Pruned list -- or the other way round for a Prune.
 */
static uint8_t *build_join_prune(uint8_t *p, const struct opts *o, int prune)
{
	unsigned holdtime = o->holdtime < 0 ? 210 : (unsigned)o->holdtime;
	unsigned sflags = USADDR_S_BIT | (o->rpt ? USADDR_RP_BIT : 0);
	int njoin, nprune, i;

	p = put_euaddr(p, o, o->upstream);
	p = put_byte(p, 0);		/* reserved */
	p = put_byte(p, 1);		/* one group set */
	p = put_short(p, holdtime);

	p = put_egaddr(p, o, o->group);

	njoin  = prune ? 0 : (o->wildcard ? 1 : o->nsources);
	nprune = prune ? (o->wildcard ? 1 : o->nsources) : 0;
	p = put_short(p, njoin);
	p = put_short(p, nprune + o->nrpt_prunes);

	if (o->wildcard)
		p = put_esaddr(p, o, o->rp,
			       USADDR_WC_BIT | USADDR_RP_BIT | USADDR_S_BIT);
	else
		for (i = 0; i < o->nsources; i++)
			p = put_esaddr(p, o, o->sources[i], sflags);

	/* The Pruned list follows the Joined one, so these go last */
	for (i = 0; i < o->nrpt_prunes; i++)
		p = put_esaddr(p, o, o->rpt_prunes[i],
			       USADDR_RP_BIT | USADDR_S_BIT);

	return p;
}

/*
 * One group range with one RP in it, which is the shape every entry that
 * wants a Bootstrap needs.  A fragment carrying several is a different
 * test and nothing in the compliance file asks for one yet.
 */
static uint8_t *build_bootstrap(uint8_t *p, const struct opts *o)
{
	unsigned holdtime = o->holdtime < 0 ? 150 : (unsigned)o->holdtime;

	p = put_short(p, 0x1234);	/* fragment tag */
	p = put_byte(p, o->smasklen);	/* hash mask length */
	p = put_byte(p, o->priority);	/* BSR priority */
	p = put_euaddr(p, o, o->upstream);

	/* One RP record follows, so the fragment count is one.  The total is
	 * one as well unless -D says otherwise: a total larger than the
	 * fragment is a *fragmented* RP set, RFC 5059 sec. 4.1, which the
	 * receiver has to hold in a list of its own until the rest of the
	 * group set arrives.  pimd never sends one -- it has no
	 * fragmentation -- so nothing else here can put a receiver on that
	 * path. */
	p = put_egaddr(p, o, o->group);
	p = put_byte(p, o->rpcount ? o->rpcount : 1);	/* RP count */
	p = put_byte(p, 1);				/* fragment RP count */
	p = put_short(p, 0);				/* reserved */

	p = put_euaddr(p, o, o->rp);
	p = put_short(p, holdtime);
	p = put_byte(p, o->priority);
	p = put_byte(p, 0);		/* reserved */

	return p;
}

/*
 * One Candidate-RP-Advertisement.  -G asks for more than one group range in
 * it, each the next block of the mask length after -g: the count is a byte
 * on the wire, so 255 is the most one message can carry, and what it is for
 * is the size of the RP set a BSR ends up holding -- which is what it puts
 * into every Bootstrap it sends afterwards.
 */
static uint8_t *build_cand_rp_adv(uint8_t *p, const struct opts *o)
{
	unsigned holdtime = o->holdtime < 0 ? 150 : (unsigned)o->holdtime;
	unsigned count = o->nprefixes ? o->nprefixes : 1;
	unsigned step = o->gmasklen >= 32 ? 1 : 1u << (32 - o->gmasklen);
	struct in_addr grp = o->group;
	unsigned i;

	if (count > 255)
		errx(1, "a Cand-RP-Adv carries at most 255 group ranges");
	if ((size_t)(p - buf) + 10 + count * 8 > sizeof(buf))
		errx(1, "%u group ranges do not fit in a %zu byte message",
		     count, sizeof(buf));

	p = put_byte(p, count);		/* prefix count */
	p = put_byte(p, o->priority);
	p = put_short(p, holdtime);
	p = put_euaddr(p, o, o->rp);

	for (i = 0; i < count; i++) {
		p = put_egaddr(p, o, grp);
		grp.s_addr = htonl(ntohl(grp.s_addr) + step);
	}

	return p;
}

/*
 * A Register, with an inner IP header the RP is meant to read the source
 * and group out of.  A Null-Register carries that header and nothing else,
 * which is the one sec. 4.9.3 has the RP checksum -- and F6 of the
 * compliance file is that pimd reads neither the checksum nor the protocol.
 */
static uint8_t *build_register(uint8_t *p, const struct opts *o)
{
	struct in_addr inner_src = o->nsources ? o->sources[0] : o->rp;
	uint8_t *ip;

	p = put_long(p, o->null_register ? PIM_REGISTER_NULL_BIT : 0);

	ip = p;
	p = put_byte(p, 0x45);			/* version 4, 5 word header */
	p = put_byte(p, 0);			/* ToS */
	p = put_short(p, 20);			/* total length */
	p = put_short(p, 0);			/* id */
	p = put_short(p, 0);			/* flags, fragment offset */
	p = put_byte(p, 64);			/* TTL */
	p = put_byte(p, IPPROTO_PIM);		/* sec. 4.9.3 wants 103 here */
	p = put_short(p, 0);			/* checksum, filled in below */
	p = put_addr(p, inner_src);
	p = put_addr(p, o->group);

	/* Three cases the RFC distinguishes, sec. 4.9.3: a correct checksum,
	 * a wrong one that a Null-Register must be discarded for, and a zero
	 * one that MUST NOT be checked at all.
	 */
	if (!o->zerosum) {
		uint16_t sum = cksum(ip, 20);

		if (o->corrupt)
			sum = ~sum;

		ip[10] = (sum) & 0xff;
		ip[11] = (sum >> 8) & 0xff;
	}

	return p;
}

static uint8_t *build_register_stop(uint8_t *p, const struct opts *o)
{
	struct in_addr src = o->nsources ? o->sources[0] : o->rp;

	p = put_egaddr(p, o, o->group);

	return put_euaddr(p, o, src);
}

static uint8_t *build_assert(uint8_t *p, const struct opts *o)
{
	struct in_addr src = o->nsources ? o->sources[0] : o->rp;
	uint32_t pref = o->pref;

	if (o->rpt)
		pref |= PIM_ASSERT_RPT_BIT;

	p = put_egaddr(p, o, o->group);
	p = put_euaddr(p, o, src);
	p = put_long(p, pref);

	return put_long(p, o->metric);
}

static int msgtype(const char *arg)
{
	if (!strcmp(arg, "hello"))
		return PIM_HELLO;
	if (!strcmp(arg, "register"))
		return PIM_REGISTER;
	if (!strcmp(arg, "regstop"))
		return PIM_REGISTER_STOP;
	if (!strcmp(arg, "join") || !strcmp(arg, "prune"))
		return PIM_JOIN_PRUNE;
	if (!strcmp(arg, "bootstrap"))
		return PIM_BOOTSTRAP;
	if (!strcmp(arg, "assert"))
		return PIM_ASSERT;
	if (!strcmp(arg, "candrp"))
		return PIM_CAND_RP_ADV;

	return -1;
}

static unsigned num(const char *arg, const char *what)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(arg, &end, 0);
	if (errno || *end || val < 0 || val > 0xffffffffL)
		errx(1, "invalid %s '%s'", what, arg);

	return (unsigned)val;
}

static struct in_addr addr(const char *arg, const char *what)
{
	struct in_addr in;

	if (inet_pton(AF_INET, arg, &in) != 1)
		errx(1, "invalid %s '%s'", what, arg);

	return in;
}

static int usage(int rc)
{
	fprintf(stderr,
		"usage: pimsend -i IFADDR TYPE [options]\n"
		"\n"
		"TYPE is hello, join, prune, bootstrap, candrp, register, regstop or assert.\n"
		"\n"
		"  -i IFADDR  Local address to send from, and the message's source\n"
		"  -d DST     Unicast destination, default " PIM_ALL_ROUTERS "\n"
		"  -g GROUP   Multicast group the message is about\n"
		"  -s SOURCE  Source address, repeatable for a Join/Prune\n"
		"  -A ADDR    A Hello Address List entry, repeatable\n"
		"  -O MSEC    A Hello LAN Prune Delay option, this Override Interval\n"
		"  -u ADDR    Join/Prune upstream neighbour, or the BSR of a Bootstrap\n"
		"  -r ADDR    The RP: of a Bootstrap, a candrp, or a (*,G) Join\n"
		"  -w         Make the Join/Prune a (*,G) rather than an (S,G)\n"
		"  -N         Make the Register a Null-Register\n"
		"  -n         Set the Bootstrap No-Forward bit, RFC 5059 sec. 3.5.1:\n"
		"             the receiver skips the RPF check and does not pass it on\n"
		"  -0         Leave the Register's inner header checksum zero, which\n"
		"             sec. 4.9.3 says the RP MUST NOT check\n"
		"  -p PRIO    Priority: DR, BSR or candidate RP, default 1\n"
		"  -D COUNT   The RP count a Bootstrap's group set claims, when\n"
		"             it is more than the one record sent: a fragmented\n"
		"             RP set, which the receiver holds apart until the\n"
		"             rest arrives.  Default 1\n"
		"  -G COUNT   Group ranges in a Cand-RP-Adv, consecutive blocks\n"
		"             of -m starting at -g; at most 255, the wire's own\n"
		"             limit.  Default 1\n"
		"  -P PREF    Assert metric preference, default 101\n"
		"  -C METRIC  Assert metric, default 1024\n"
		"  -R         Set the Assert RPT bit, or make a Join/Prune's (S,G)\n"
		"             entries (S,G,rpt) ones\n"
		"  -X SOURCE  Add a Prune(S,G,rpt) for SOURCE to the group set, the\n"
		"             compound Join(*,G) of RFC 7761 sec. 4.5.6, repeatable\n"
		"  -c COUNT   Send the message COUNT times in a row, default 1\n"
		"\n"
		"Fields that exist here to be got wrong:\n"
		"  -V VER     PIM version, default 2\n"
		"  -T TYPE    Override the type nibble\n"
		"  -K         Corrupt the checksum\n"
		"  -m LEN     Group mask length, default 32\n"
		"  -M LEN     Source mask length, and a Bootstrap's hash mask length\n"
		"  -f FAMILY  Address family byte, default 1 (IPv4).  Applies to every\n"
		"             encoded address in the message\n"
		"  -e ENC     Encoding type byte, default 0 (native), likewise\n"
		"  -F FAMILY  Address family of the encoded group and source records\n"
		"             only, leaving the unicast addresses alone -- which is how\n"
		"             a parser that checks one and not the other is caught\n"
		"  -E ENC     Encoding type of those records only\n"
		"  -B         Set the Bidir bit of the encoded group\n"
		"  -Z         Set the admin-scope bit of the encoded group\n"
		"  -H TIME    Holdtime, default per message type\n"
		"\n"
		"Bytes nobody wrote on purpose:\n"
		"  -t LEN     Cut the message to LEN bytes, summed over what is left so\n"
		"             that it reaches a parser's own length test rather than the\n"
		"             checksum test ahead of it\n"
		"  -x COUNT   Flip COUNT bytes of the message body before sending,\n"
		"             leaving version, type and checksum alone; the checksum\n"
		"             is computed after the flips, so the mutant reaches a\n"
		"             parser instead of dying at the checksum test.  With -c\n"
		"             the flips are redrawn per packet\n"
		"  -S SEED    What those flips are drawn from, default 1.  The same\n"
		"             seed draws the same packets on any machine\n"
		"  -b FILE    Send the bytes of FILE as the message, verbatim: no\n"
		"             header of ours, no checksum, nothing built.  For a\n"
		"             corpus file or a crasher from test/fuzz/\n"
		"  -o FILE    Write the message to FILE instead of sending it, which\n"
		"             needs no socket, no root and no -i.  For seeding the\n"
		"             corpus of test/fuzz/fuzz_pim.c\n");

	return rc;
}

/*
 * The header checksum, in place.  A Register is checksummed over its header
 * only, RFC 7761 sec. 4.9.3, which is also how pimd verifies one
 * (src/pim_register.c).  For that message -K is the inner header's checksum,
 * applied where that header is built: corrupting this one too would have
 * pim.c drop the message before receive_pim_register() ever looked at the
 * dummy header.
 *
 * A function rather than four lines in main() because -x computes it again
 * per packet, once the flips are in.
 */
static void setsum(uint8_t *b, size_t len, int type, const struct opts *o)
{
	uint16_t sum;

	b[2] = 0;
	b[3] = 0;

	sum = cksum(b, type == PIM_REGISTER && len > 8 ? 8 : len);
	if (o->corrupt && type != PIM_REGISTER)
		sum = ~sum;

	b[2] = sum & 0xff;
	b[3] = (sum >> 8) & 0xff;
}

int main(int argc, char *argv[])
{
	struct sockaddr_in sin, dst;
	struct in_addr ifaddr;
	const char *dest = PIM_ALL_ROUTERS;
	const char *rawfile = NULL;
	const char *outfile = NULL;
	struct opts o;
	uint8_t *p;
	int type, prune = 0;
	unsigned char ttl = 1;
	size_t len;
	int sd, c, on = 1, rec_set = 0;
	unsigned count = 1, n, mutate = 0, tries;
	long trunc = -1;			/* -1 until -t cuts it */
	uint32_t seed = 1;
	uint8_t orig[BUFSZ];

	memset(&o, 0, sizeof(o));
	memset(&ifaddr, 0, sizeof(ifaddr));
	o.version  = PIM_VERSION;
	o.type     = -1;
	o.holdtime = -1;
	o.override = -1;
	o.gmasklen = 32;
	o.smasklen = 32;
	o.family   = 1;			/* ADDRF_IPv4 */
	o.encoding = 0;			/* ADDRT_IPv4 */
	o.priority = 1;
	o.pref     = 101;
	o.metric   = 1024;

	/* The type is the one positional argument and comes before the
	 * options, "pimsend -i A join -g G", so getopt() has to be run
	 * twice: once for -i, which may precede it, and once for the rest.
	 */
	while ((c = getopt(argc, argv, "+h?i:")) != -1) {
		switch (c) {
		case 'i':
			ifaddr = addr(optarg, "interface address");
			break;

		default:
			return usage(c == 'h' || c == '?' ? 0 : 1);
		}
	}

	if (optind >= argc)
		return usage(1);

	type = msgtype(argv[optind]);
	if (type < 0)
		errx(1, "unknown message type '%s'", argv[optind]);
	prune = !strcmp(argv[optind], "prune");
	optind++;

	while ((c = getopt(argc, argv,
			  "0A:Bb:C:c:D:d:E:e:F:f:G:g:H:h?i:KM:m:NnO:o:p:P:Rr:S:s:T:t:u:V:wx:X:Z")) != -1) {
		switch (c) {
		case '0': o.zerosum = 1;				break;
		case 'b': rawfile = optarg;				break;
		case 'D': o.rpcount = num(optarg, "declared RP count");	break;
		case 'G': o.nprefixes = num(optarg, "group range count");	break;
		case 'S': seed = num(optarg, "mutation seed");		break;
		case 'x': mutate = num(optarg, "bytes to flip");	break;
		case 'E': o.rec_encoding = num(optarg, "encoding type"); rec_set = 1; break;
		case 'F': o.rec_family = num(optarg, "address family"); rec_set |= 2; break;
		case 'B': o.bidir = 1;					break;
		case 'C': o.metric = num(optarg, "metric");		break;
		case 'O': o.override = num(optarg, "override interval");	break;
		case 'c': count = num(optarg, "count");		break;
		case 'd': dest = optarg;				break;
		case 'e': o.encoding = num(optarg, "encoding type");	break;
		case 'f': o.family = num(optarg, "address family");	break;
		case 'g': o.group = addr(optarg, "group");		break;
		case 'H': o.holdtime = num(optarg, "holdtime");		break;
		case 'i': ifaddr = addr(optarg, "interface address");	break;
		case 'K': o.corrupt = 1;				break;
		case 'M': o.smasklen = num(optarg, "source mask length"); break;
		case 'm': o.gmasklen = num(optarg, "group mask length");	break;
		case 'N': o.null_register = 1;				break;
		case 'n': o.no_forward = 1;				break;
		case 'o': outfile = optarg;				break;
		case 'P': o.pref = num(optarg, "metric preference");	break;
		case 'p': o.priority = num(optarg, "priority");		break;
		case 'R': o.rpt = 1;					break;
		case 'r': o.rp = addr(optarg, "RP address");		break;
		case 'T': o.type = num(optarg, "message type");		break;
		case 't': trunc = num(optarg, "truncated length");	break;
		case 'u': o.upstream = addr(optarg, "upstream address");	break;
		case 'V': o.version = num(optarg, "version");		break;
		case 'w': o.wildcard = 1;				break;
		case 'Z': o.scope = 1;					break;

		case 'A':
			if (o.nsecaddrs >= MAX_SOURCES)
				errx(1, "too many secondary addresses, max %d", MAX_SOURCES);
			o.secaddrs[o.nsecaddrs++] = addr(optarg, "secondary address");
			break;

		case 's':
			if (o.nsources >= MAX_SOURCES)
				errx(1, "too many sources, max %d", MAX_SOURCES);
			o.sources[o.nsources++] = addr(optarg, "source");
			break;

		case 'X':
			if (o.nrpt_prunes >= MAX_SOURCES)
				errx(1, "too many (S,G,rpt) prunes, max %d", MAX_SOURCES);
			o.rpt_prunes[o.nrpt_prunes++] = addr(optarg, "source");
			break;

		default:
			return usage(c == 'h' || c == '?' ? 0 : 1);
		}
	}

	/* -i is the source address of a message going out, which a file has
	 * no room for: -o needs no interface and no socket to bind to one.
	 */
	if (!ifaddr.s_addr && !outfile)
		return usage(1);

	/* The record fields follow the message-wide ones unless -F or -E
	 * said otherwise, so -f alone still changes every address.
	 */
	if (!(rec_set & 2))
		o.rec_family = o.family;
	if (!(rec_set & 1))
		o.rec_encoding = o.encoding;

	if (rawfile) {
		/* Verbatim, header and all: the file is the message, and
		 * -V, -T, -K and the rest have nothing to apply to */
		len = load(rawfile, buf, sizeof(buf));
	} else {
		/* PIM header: version and type in one byte, then reserved
		 * and the checksum, which is filled in once the body is
		 * built.
		 */
		p = buf;
		p = put_byte(p, ((o.version & 0xf) << 4) |
			     ((o.type < 0 ? type : o.type) & 0xf));
		p = put_byte(p, o.no_forward ? PIM_BOOTSTRAP_NO_FORWARD : 0);
		p = put_short(p, 0);

		switch (type) {
		case PIM_HELLO:		p = build_hello(p, &o);			break;
		case PIM_JOIN_PRUNE:	p = build_join_prune(p, &o, prune);	break;
		case PIM_BOOTSTRAP:	p = build_bootstrap(p, &o);		break;
		case PIM_CAND_RP_ADV:	p = build_cand_rp_adv(p, &o);		break;
		case PIM_REGISTER:	p = build_register(p, &o);		break;
		case PIM_REGISTER_STOP:	p = build_register_stop(p, &o);		break;
		case PIM_ASSERT:	p = build_assert(p, &o);		break;
		}

		len = (size_t)(p - buf);

		/* Before the checksum, so that what is left of the message
		 * carries one that is correct over it.  A cut below the
		 * header leaves no checksum field to write into, and the
		 * zero put_short() left there stands: such a message is
		 * refused for its length by pim.c, which looks at neither.
		 */
		if (trunc >= 0) {
			if ((size_t)trunc > len)
				errx(1, "-t %ld is longer than the %zu byte message",
				     trunc, len);
			len = (size_t)trunc;
		}
		if (len >= PIM_HDR_LEN)
			setsum(buf, len, type, &o);
	}

	/* xorshift32 cannot start from zero, and -S 0 is a seed somebody
	 * meant rather than one to refuse */
	if (!seed)
		seed = 1;

	/* What every mutant is drawn from: the flips apply to the message as
	 * built, not to the one before it, so -c sends mutants of one
	 * message rather than a message that decays */
	memcpy(orig, buf, len);

	/* Written rather than sent, mutants included: one draw of the flips,
	 * since a file holds one message and -c has nothing to repeat into.
	 */
	if (outfile) {
		if (mutate) {
			flip(buf, len, mutate, &seed);
			if (!rawfile)
				setsum(buf, len, type, &o);
		}

		save(outfile, buf, len);

		return 0;
	}

	sd = socket(AF_INET, SOCK_RAW, IPPROTO_PIM);
	if (sd < 0)
		err(1, "failed creating raw PIM socket");

	if (setsockopt(sd, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, sizeof(ifaddr)))
		err(1, "failed selecting outbound interface");
	if (setsockopt(sd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)))
		err(1, "failed setting multicast TTL");
	(void)setsockopt(sd, IPPROTO_IP, IP_MULTICAST_LOOP, &on, sizeof(on));

	/* Bound so the message carries the address asked for: a PIM router
	 * decides who sent it from the IP source and nothing else.
	 */
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr = ifaddr;
	if (bind(sd, (struct sockaddr *)&sin, sizeof(sin)))
		err(1, "failed binding to %s", inet_ntoa(ifaddr));

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_addr = addr(dest, "destination");

	for (n = 0; n < count; n++) {
		if (mutate) {
			memcpy(buf, orig, len);
			flip(buf, len, mutate, &seed);

			/* After the flips, or the mutant dies at the
			 * checksum test in receive_pim_*() and never
			 * reaches a parser.  Not for -b: those bytes are
			 * the file's, checksum included.
			 */
			if (!rawfile)
				setsum(buf, len, type, &o);
		}

		/* A -c burst outruns the interface queue on a slow machine,
		 * and the kernel answers ENOBUFS rather than blocking: a
		 * raw socket has no flow control to wait on.  Giving up
		 * there would end the burst at the first full queue and
		 * send fewer packets than -c asked for without saying so,
		 * which is a test that silently stopped testing: it is the
		 * likeliest reading of an anycast lab that got 19 Registers
		 * of a burst of 600 across on a four vCPU CI machine and
		 * failed the budget it was asserting.  So wait for the
		 * queue to drain instead, and give up only if it never does.
		 */
		for (tries = 0; ;) {
			if (sendto(sd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0)
				break;
			if (errno == EINTR)
				continue;	/* signal, and not a full queue */
			if (errno != ENOBUFS || tries++ >= SEND_RETRIES)
				err(1, "failed sending to %s", dest);
			usleep(SEND_RETRY_US);
		}
	}

	close(sd);

	return 0;
}
