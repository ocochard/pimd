/*
 * roundtrip.c - prove what src/pim_encode.c writes, src/pim_parse.c reads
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
 * A harness for cbmc(1), not a program: run.sh compiles it alone, with
 * SOURCE naming src/pim_encode.c or a mutant of it, and src/pim_parse.c
 * and src/autorp_parse.c included as they are.  The other harnesses prove a decoder reads nothing
 * it should not; this one proves a decoder reads back what the encoder of
 * the same message wrote, for every value of every field:
 *
 *   proof_rt_register_stop  pim_encode_register_stop() and
 *                           pim_parse_register_stop()
 *   proof_rt_assert         pim_encode_assert() and pim_parse_assert()
 *   proof_rt_bsr            pim_encode_bsr_hdr(), _group() and _rp(), and
 *                           pim_parse_bsr(), pim_bsr_group() and
 *                           pim_bsr_rp(): a header, one group set of any
 *                           range, one RP record of any value
 *   proof_rt_jp             pim_encode_jp_hdr(), _group() and _source(),
 *                           and pim_parse_jp(), pim_jp_group() and
 *                           pim_jp_source(): a group set of any group and
 *                           mask length, one joined source and one pruned,
 *                           of any address and flags
 *   proof_rt_hello          pim_encode_hello() and pim_parse_hello():
 *                           every option, no Address List
 *   proof_rt_hello_addr     the same with one secondary address
 *   proof_rt_crp            pim_encode_crp_hdr() and _prefix(), and
 *                           pim_parse_crp() and pim_crp_prefix(): up to
 *                           CRP_MAX prefixes of any group and mask length
 *   proof_rt_null_register  pim_encode_null_register() and
 *                           pim_parse_register(): the N bit, and a dummy
 *                           header the decoder reads the source, the group
 *                           and, once the sender has checksummed it, the
 *                           header length back out of
 *   proof_rt_autorp         autorp_encode_hdr(), _rp() and _grp(), and
 *                           autorp_parse_hdr() and autorp_parse_next(): two
 *                           RP blocks, of one prefix and of two, every
 *                           field of any value, and the two bytes the
 *                           decoder skips -- the reserved word and the RP's
 *                           PIM version -- read off the buffer instead
 *   proof_rt_autorp_empty   the same with no prefix in the first block
 *
 * A PIM body is written behind a PIM header of any four bytes, into a buffer
 * allocated at exactly the message's length, so a field written past the
 * end or read past it is a violation as well as a mismatch.
 *
 * What a round trip cannot see is a field the two get wrong the same way:
 * an encoder and a decoder that agree on the wrong offset agree.  That is
 * what the FRR and vEOS labs are for, a second implementation on the wire.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include SOURCE
#include "pim_parse.c"
#if PIM_IPV == 4
#include "autorp_parse.c"
#endif
#include "addr.h"

uint32_t nondet_uint32_t(void);
uint16_t nondet_uint16_t(void);
uint8_t nondet_uint8_t(void);
int nondet_int(void);

void proof_rt_register_stop(void);
void proof_rt_assert(void);
void proof_rt_null_register(void);
void proof_rt_crp(void);
void proof_rt_hello(void);
void proof_rt_jp(void);
void proof_rt_bsr(void);
void proof_rt_hello_addr(void);
void proof_rt_autorp(void);
void proof_rt_autorp_empty(void);

/* A message of exactly @body bytes behind a PIM header of any content, and
 * a writer on its body */
static uint8_t *message(size_t body, struct pim_writer *w)
{
    uint8_t *buf = malloc(sizeof(pim_header_t) + body);
    size_t i;

    __CPROVER_assume(buf != NULL);
    for (i = 0; i < sizeof(pim_header_t); i++)
	buf[i] = nondet_uint8_t();

    pim_writer_init(w, buf + sizeof(pim_header_t), body);

    return buf;
}

/* Each bit of the group the mask length covers, and none behind it */
static pim_addr_t masked(pim_addr_t group, uint8_t masklen)
{
    uint8_t a[sizeof(group)];
    unsigned i;

    memcpy(a, &group, sizeof(a));
    for (i = 0; i < sizeof(a); i++) {
	if (masklen <= i * 8)
	    a[i] = 0;
	else if (masklen < i * 8 + 8)
	    a[i] = (uint8_t)(a[i] & (0xff00 >> (masklen - i * 8)));
    }
    memcpy(&group, a, sizeof(group));

    return group;
}

void proof_rt_register_stop(void)
{
    pim_addr_t group = nondet_pim_addr_t(), source = nondet_pim_addr_t();
    const size_t body = PIM_ENCODE_GRP_ADDR_LEN + PIM_ENCODE_UNI_ADDR_LEN;
    struct pim_writer w;
    pim_sg_msg_t rs;
    uint8_t *buf;

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_register_stop(&w, group, source), "a Register-Stop fits its length");
    __CPROVER_assert(w.left == 0, "and fills it");

    __CPROVER_assert(pim_parse_register_stop(buf, sizeof(pim_header_t) + body, &rs) == PIM_SG_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(addr_eq(rs.group, group), "the group comes back");
    __CPROVER_assert(addr_eq(rs.source, source), "the source comes back");

    free(buf);
}

void proof_rt_assert(void)
{
    pim_addr_t group = nondet_pim_addr_t(), source = nondet_pim_addr_t();
    uint32_t pref = nondet_uint32_t(), metric = nondet_uint32_t();
    const size_t body = PIM_ENCODE_GRP_ADDR_LEN + PIM_ENCODE_UNI_ADDR_LEN + 8;
    struct pim_writer w;
    pim_sg_msg_t as;
    uint8_t *buf;

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_assert(&w, group, source, pref, metric), "an Assert fits its length");
    __CPROVER_assert(w.left == 0, "and fills it");

    __CPROVER_assert(pim_parse_assert(buf, sizeof(pim_header_t) + body, &as) == PIM_SG_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(addr_eq(as.group, group), "the group comes back");
    __CPROVER_assert(addr_eq(as.source, source), "the source comes back");
    __CPROVER_assert(as.preference == pref, "the preference comes back, RPT bit and all");
    __CPROVER_assert(as.metric == metric, "the metric comes back");

    free(buf);
}

/* What is behind the dummy IP header, and where the checksum of sec. 4.9.3
 * is: in the IPv4 header, or in the PIM header behind an IPv6 one */
#if PIM_IPV == 4
#define NULL_PIMLEN	0
#define NULL_OFF_SUM	IP_OFF_SUM
#else
#define NULL_PIMLEN	IP_NULL_PIMLEN
#define NULL_OFF_SUM	(IP_HDR_MINLEN + 2)
#endif

void proof_rt_null_register(void)
{
    pim_addr_t group = nondet_pim_addr_t(), source = nondet_pim_addr_t();
    uint8_t ttl = nondet_uint8_t(), c0 = nondet_uint8_t(), c1 = nondet_uint8_t();
    const size_t body = sizeof(pim_register_t) + IP_HDR_MINLEN + NULL_PIMLEN;
    struct pim_writer w;
    uint8_t *buf, *hdr;
    pim_reg_t reg;

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_null_register(&w, source, group, ttl, &hdr), "a Null-Register fits its length");
    __CPROVER_assert(w.left == 0, "and fills it");
    __CPROVER_assert(hdr == buf + sizeof(pim_header_t) + sizeof(pim_register_t),
		     "the dummy header is where the decoder reads it");

    /* The sender's checksum, any that is not zero */
    __CPROVER_assume(c0 | c1);
    hdr[NULL_OFF_SUM] = c0;
    hdr[NULL_OFF_SUM + 1] = c1;

    __CPROVER_assert(pim_parse_register(buf, sizeof(pim_header_t) + body, &reg) == PIM_REG_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(reg.is_null, "the N bit comes back");
    __CPROVER_assert(reg.inner_version == IP_HDR_VERSION, "so does the version");
    __CPROVER_assert(reg.inner_len == IP_HDR_MINLEN + NULL_PIMLEN, "and the total length");
    __CPROVER_assert(reg.null_hlen == (PIM_IPV == 4 ? IP_HDR_MINLEN : NULL_PIMLEN), "and the length the checksum covers");
    __CPROVER_assert(addr_eq(reg.inner_src, source), "the source comes back");
    __CPROVER_assert(addr_eq(reg.inner_grp, group), "the group comes back");
    __CPROVER_assert(hdr[IP_OFF_PROTO] == IPPROTO_PIM, "the protocol is PIM's");
    __CPROVER_assert(hdr[IP_OFF_TTL] == ttl, "the TTL is the one asked for");

    free(buf);
}

/* Any number of prefixes up to CRP_MAX, or with IPv6 that many: a count the
 * checker chooses makes the length of the message symbolic, and with these
 * addresses even one of them runs past the memory limit */
#define CRP_MAX		(PIM_IPV == 4 ? 3 : 2)

void proof_rt_crp(void)
{
    uint8_t priority = nondet_uint8_t(), n = PIM_IPV == 4 ? nondet_uint8_t() : CRP_MAX;
    uint16_t holdtime = nondet_uint16_t();
    pim_addr_t rp = nondet_pim_addr_t();
    pim_addr_t group[CRP_MAX];
    uint8_t masklen[CRP_MAX];
    struct pim_writer w;
    pim_encod_grp_addr_t ega;
    uint8_t *buf, *cnt;
    pim_crp_t crp;
    size_t body;
    uint8_t i;

    __CPROVER_assume(n <= CRP_MAX);
    body = 4 + PIM_ENCODE_UNI_ADDR_LEN + (size_t)n * PIM_ENCODE_GRP_ADDR_LEN;

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_crp_hdr(&w, priority, holdtime, rp, &cnt), "the header fits");
    for (i = 0; i < n; i++) {
	group[i] = nondet_pim_addr_t();
	masklen[i] = nondet_uint8_t();
	__CPROVER_assume(masklen[i] <= PIM_ADDR_BITS);
	__CPROVER_assert(pim_encode_crp_prefix(&w, group[i], masklen[i]), "each prefix fits");
    }
    __CPROVER_assert(w.left == 0, "and they fill the message");
    *cnt = n;

    __CPROVER_assert(pim_parse_crp(buf, sizeof(pim_header_t) + body, &crp) == PIM_CRP_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(crp.prefix_cnt == n && crp.num_prefixes == n, "every prefix is counted and there");
    __CPROVER_assert(crp.priority == priority, "the priority comes back");
    __CPROVER_assert(crp.holdtime == holdtime, "the holdtime comes back");
    __CPROVER_assert(addr_eq(crp.rp, rp), "the RP comes back");

    for (i = 0; i < n; i++) {
	pim_crp_prefix(&crp, i, &ega);
	__CPROVER_assert(ega.masklen == masklen[i], "each mask length comes back");
	__CPROVER_assert(addr_eq(ega.mcast_addr, masked(group[i], masklen[i])), "each group comes back, masked");
    }

    free(buf);
}

/*
 * The number of secondary addresses is a constant per proof: left to the
 * checker, it makes every offset of the option walk symbolic, and one
 * proof over zero to two of them ran past 49G before it was stopped.
 */
static void rt_hello(size_t nsec)
{
    uint16_t holdtime = nondet_uint16_t(), prop = nondet_uint16_t(), over = nondet_uint16_t();
    uint32_t dr_prio = nondet_uint32_t(), genid = nondet_uint32_t();
    pim_addr_t sec[1];
    pim_hello_opts_t opts;
    struct pim_writer w;
    uint8_t *buf;
    size_t body, i;

    __CPROVER_assume(!(prop & PIM_LAN_PRUNE_DELAY_T_BIT));
    sec[0] = nondet_pim_addr_t();

    body = 3 * 2 + 4 * 2 + 2 * (4 + 4) + (nsec ? 4 + nsec * PIM_ENCODE_UNI_ADDR_LEN : 0);
    buf = message(body, &w);
    __CPROVER_assert(pim_encode_hello(&w, holdtime, prop, over, dr_prio, genid, sec, nsec),
		     "a Hello fits its length");
    __CPROVER_assert(w.left == 0, "and fills it");

    __CPROVER_assert(pim_parse_hello(buf, sizeof(pim_header_t) + body, &opts) == PIM_HELLO_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(opts.holdtime_present && opts.holdtime == holdtime, "the holdtime comes back");
    __CPROVER_assert(opts.lan_delay_present && !opts.tracking_support, "the LAN Prune Delay, T bit clear");
    __CPROVER_assert(opts.propagation_delay == prop, "the propagation delay comes back");
    __CPROVER_assert(opts.override_interval == over, "the override interval comes back");
    __CPROVER_assert(opts.dr_prio_present && opts.dr_prio == dr_prio, "the DR priority comes back");
    __CPROVER_assert(opts.genid == genid, "the generation ID comes back");
    __CPROVER_assert(!opts.addr_list_refused, "the Address List is taken");
    __CPROVER_assert(opts.addr_list_len == nsec * PIM_ENCODE_UNI_ADDR_LEN, "every secondary address is there");
    for (i = 0; i < nsec; i++)
	__CPROVER_assert(addr_eq(pim_hello_addr(&opts, (uint16_t)i), sec[i]), "and comes back");

    free(buf);
}

void proof_rt_hello(void)
{
    rt_hello(0);
}

void proof_rt_hello_addr(void)
{
    rt_hello(1);
}

/* One source entry, encoded the way the senders encode them, into a list
 * of its own that the group set copies */
static void jp_entry(uint8_t *entry, pim_addr_t addr, uint8_t flags)
{
    struct pim_writer w;

    pim_writer_init(&w, entry, PIM_ENCODE_SRC_ADDR_LEN);
    __CPROVER_assert(pim_encode_jp_source(&w, addr, SINGLE_SRC_MSKLEN, flags), "a source entry fits");
}

void proof_rt_jp(void)
{
    pim_addr_t upstream = nondet_pim_addr_t(), group = nondet_pim_addr_t();
    pim_addr_t jsrc = nondet_pim_addr_t(), psrc = nondet_pim_addr_t();
    uint16_t holdtime = nondet_uint16_t();
    uint8_t masklen = nondet_uint8_t(), jflags = nondet_uint8_t(), pflags = nondet_uint8_t();
    uint8_t join[PIM_ENCODE_SRC_ADDR_LEN], prune[PIM_ENCODE_SRC_ADDR_LEN];
    const size_t body = PIM_ENCODE_UNI_ADDR_LEN + 4 + PIM_JP_GRP_SET_LEN + 2 * PIM_ENCODE_SRC_ADDR_LEN;
    struct pim_writer w;
    pim_jp_grp_t grp;
    pim_jp_src_t src;
    pim_jp_t jp;
    uint8_t *buf, *num_groups;

    __CPROVER_assume(masklen <= PIM_ADDR_BITS);
    jp_entry(join, jsrc, jflags);
    jp_entry(prune, psrc, pflags);

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_jp_hdr(&w, upstream, holdtime, &num_groups), "the header fits");
    __CPROVER_assert(pim_encode_jp_group(&w, group, masklen, 1, 1, join, sizeof(join), prune, sizeof(prune)),
		     "the group set fits");
    __CPROVER_assert(w.left == 0, "and they fill the message");
    *num_groups = 1;

    __CPROVER_assert(pim_parse_jp(buf, sizeof(pim_header_t) + body, &jp) == PIM_JP_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(addr_eq(jp.upstream, upstream), "the upstream neighbor comes back");
    __CPROVER_assert(jp.holdtime == holdtime, "the holdtime comes back");
    __CPROVER_assert(jp.num_groups == 1, "the group count comes back");

    pim_jp_group(jp.groups, &grp);
    __CPROVER_assert(addr_eq(grp.group, masked(group, masklen)) && grp.masklen == masklen, "the group comes back, masked");
    __CPROVER_assert(grp.num_j == 1 && grp.num_p == 1, "both counts come back");

    pim_jp_source(&grp, 0, &src);
    __CPROVER_assert(addr_eq(src.addr, jsrc) && src.flags == jflags && src.masklen == SINGLE_SRC_MSKLEN,
		     "the joined source comes back, flags and all");
    pim_jp_source(&grp, 1, &src);
    __CPROVER_assert(addr_eq(src.addr, psrc) && src.flags == pflags && src.masklen == SINGLE_SRC_MSKLEN,
		     "the pruned source comes back after it");

    free(buf);
}

void proof_rt_bsr(void)
{
    pim_addr_t bsr_addr = nondet_pim_addr_t(), group = nondet_pim_addr_t(), rp_addr = nondet_pim_addr_t();
    uint16_t tag = nondet_uint16_t(), holdtime = nondet_uint16_t();
    uint8_t hash = nondet_uint8_t(), prio = nondet_uint8_t(), masklen = nondet_uint8_t();
    uint8_t rp_prio = nondet_uint8_t();
    const size_t body = 4 + PIM_ENCODE_UNI_ADDR_LEN + PIM_BSR_GRP_SET_LEN + PIM_BSR_RP_LEN;
    struct pim_writer w;
    pim_bsr_grp_t grp;
    pim_bsr_rp_t rp;
    pim_bsr_t bsr;
    uint8_t *buf;

    __CPROVER_assume(hash <= PIM_ADDR_BITS && masklen <= PIM_ADDR_BITS);

    buf = message(body, &w);
    __CPROVER_assert(pim_encode_bsr_hdr(&w, tag, hash, prio, bsr_addr), "the header fits");
    __CPROVER_assert(pim_encode_bsr_group(&w, group, masklen, 1, 1), "the group set fits");
    __CPROVER_assert(pim_encode_bsr_rp(&w, rp_addr, holdtime, rp_prio), "the RP record fits");
    __CPROVER_assert(w.left == 0, "and they fill the message");

    __CPROVER_assert(pim_parse_bsr(buf, sizeof(pim_header_t) + body, &bsr) == PIM_BSR_OK,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(bsr.frag_tag == tag, "the fragment tag comes back");
    __CPROVER_assert(bsr.hash_masklen == hash, "the hash mask length comes back");
    __CPROVER_assert(bsr.priority == prio, "the BSR priority comes back");
    __CPROVER_assert(addr_eq(bsr.bsr, bsr_addr), "the BSR comes back");
    __CPROVER_assert(bsr.num_sets == 1, "the group set is there");

    pim_bsr_group(bsr.sets, &grp);
    __CPROVER_assert(addr_eq(grp.grp.mcast_addr, masked(group, masklen)) && grp.grp.masklen == masklen,
		     "the range comes back, masked");
    __CPROVER_assert(grp.rp_count == 1 && grp.frag_rp_count == 1, "both counts come back");

    pim_bsr_rp(&grp, 0, &rp);
    __CPROVER_assert(addr_eq(rp.addr, rp_addr), "the RP comes back");
    __CPROVER_assert(rp.holdtime == holdtime, "its holdtime comes back");
    __CPROVER_assert(rp.priority == rp_prio, "its priority comes back");

    free(buf);
}

#if PIM_IPV == 4
/*
 * An Auto-RP message is a UDP payload, so there is no PIM header in front
 * of it: the buffer is the message.  Two shapes, written out rather than
 * walked: two RP blocks, so that a prefix put under the wrong one is a
 * case, the first with one prefix or, in proof_rt_autorp_empty, none -- a
 * block the decoder steps over -- and the second with two.  Counts left
 * nondeterministic make every offset symbolic: over nested loops that did
 * not finish in six minutes, and with only @n0 so it took 6m41s, where a
 * fixed shape takes seconds.  The mapping agent writes the RP count into
 * the header after the blocks, msg[1] of autorp_send_mapping(), the one
 * byte of the message this does not see written.
 */
static void rt_autorp(uint8_t n0)
{
    uint8_t type = nondet_uint8_t();
    uint16_t holdtime = nondet_uint16_t();
    uint32_t rp0 = nondet_uint32_t(), rp1 = nondet_uint32_t();
    uint32_t g0 = nondet_uint32_t(), g1 = nondet_uint32_t(), g2 = nondet_uint32_t();
    uint8_t m0 = nondet_uint8_t(), m1 = nondet_uint8_t(), m2 = nondet_uint8_t();
    int neg0 = nondet_int(), neg1 = nondet_int(), neg2 = nondet_int();
    struct autorp_wire_prefix pfx;
    struct autorp_cursor cur;
    struct autorp_hdr hdr;
    struct pim_writer w;
    uint8_t *buf;
    size_t len;

    __CPROVER_assume(type <= 0x0f);

    len = AUTORP_HDR_LEN + 2 * AUTORP_RP_LEN + (size_t)(n0 + 2) * AUTORP_GRP_LEN;
    buf = malloc(len);
    __CPROVER_assume(buf != NULL);
    pim_writer_init(&w, buf, len);

    __CPROVER_assert(autorp_encode_hdr(&w, type, 2, holdtime), "the header fits");
    __CPROVER_assert(autorp_encode_rp(&w, rp0, n0), "the first RP block fits");
    if (n0)
	__CPROVER_assert(autorp_encode_grp(&w, g0, m0, neg0), "its prefix fits");
    __CPROVER_assert(autorp_encode_rp(&w, rp1, 2), "the second RP block fits");
    __CPROVER_assert(autorp_encode_grp(&w, g1, m1, neg1), "its first prefix fits");
    __CPROVER_assert(autorp_encode_grp(&w, g2, m2, neg2), "and its second");
    __CPROVER_assert(w.left == 0, "and the message fills its length");

    __CPROVER_assert(autorp_parse_hdr(&cur, &hdr, buf, len) == 0,
		     "the decoder takes what the encoder wrote");
    __CPROVER_assert(hdr.version == AUTORP_VERSION, "the version is the one pimd speaks");
    __CPROVER_assert(hdr.type == type, "the type comes back");
    __CPROVER_assert(hdr.rpcnt == 2, "the RP count comes back");
    __CPROVER_assert(hdr.holdtime == holdtime, "the holdtime comes back");

    /* The two the decoder skips, read off the buffer */
    __CPROVER_assert(!buf[4] && !buf[5] && !buf[6] && !buf[7], "the reserved word goes out as zero");
    __CPROVER_assert(AUTORP_RP_PIMVER(buf[AUTORP_HDR_LEN + 4]) == PIM_VERSION,
		     "the first RP block says PIMv2");
    __CPROVER_assert(AUTORP_RP_PIMVER(buf[AUTORP_HDR_LEN + AUTORP_RP_LEN + n0 * AUTORP_GRP_LEN + 4])
		     == PIM_VERSION, "and so does the second");

    if (n0) {
	__CPROVER_assert(autorp_parse_next(&cur, &pfx) == AUTORP_PARSE_PREFIX, "the first prefix is read");
	__CPROVER_assert(pfx.rp_addr == rp0, "under the first RP");
	__CPROVER_assert(pfx.group_addr == g0, "its group comes back");
	__CPROVER_assert(pfx.masklen == m0, "its mask length comes back");
	__CPROVER_assert(pfx.negative == (neg0 != 0), "its N bit comes back");
    }
    __CPROVER_assert(autorp_parse_next(&cur, &pfx) == AUTORP_PARSE_PREFIX, "the second RP's first is read");
    __CPROVER_assert(pfx.rp_addr == rp1, "under the second RP");
    __CPROVER_assert(pfx.group_addr == g1, "its group comes back");
    __CPROVER_assert(pfx.masklen == m1, "its mask length comes back");
    __CPROVER_assert(pfx.negative == (neg1 != 0), "its N bit comes back");
    __CPROVER_assert(autorp_parse_next(&cur, &pfx) == AUTORP_PARSE_PREFIX, "and its second");
    __CPROVER_assert(pfx.rp_addr == rp1, "under the same RP");
    __CPROVER_assert(pfx.group_addr == g2, "its group comes back");
    __CPROVER_assert(pfx.masklen == m2, "its mask length comes back");
    __CPROVER_assert(pfx.negative == (neg2 != 0), "its N bit comes back");
    __CPROVER_assert(autorp_parse_next(&cur, &pfx) == AUTORP_PARSE_DONE, "and nothing else is");

    free(buf);
}

void proof_rt_autorp(void)
{
    rt_autorp(1);
}

void proof_rt_autorp_empty(void)
{
    rt_autorp(0);
}
#endif /* PIM_IPV, pim6d has no Auto-RP */
