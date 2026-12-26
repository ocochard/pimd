/*
 * igmp_parse.c - the bytes of an IGMPv3 report, and nothing else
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
 * The decoding halves of accept_igmp() in src/igmp.c and of
 * accept_membership_report() in src/igmp_proto.c, the formats of RFC 3376
 * sec. 4.  This file includes libc and igmpv3.h
 * and nothing else of the daemon's, deliberately: test/cbmc/igmp.c
 * compiles it alone and proves it reads nothing outside the buffer.  The
 * fields are read at the offsets of the wire rather than through struct
 * igmpv3_grec, whose 32-bit members a record at an odd offset would leave
 * unaligned.
 *
 * The record count and every source count are the sender's and bound
 * nothing; each step asks the buffer first.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <netinet/in.h>

#include "igmpv3.h"
#include "trace.h"

#define IGMPV3_REPORT_HDRLEN	8	/* type, reserved, checksum, reserved, count */

#if PIM_IPV == 4
/* The IPv4 header and IGMP header fields read here, at their offsets */
#define IP_HDR_MINLEN		20
#define IP_OFF_VHL		0
#define IP_OFF_PROTO		9
#define IP_OFF_SRC		12
#define IP_OFF_DST		16
#define IGMP_HDRLEN		8	/* type, code, checksum, group */

/*
 * A packet off the IGMP socket, IP header included.  The header length is
 * the sender's to choose and is held to what arrived before anything is
 * read behind it.  The checksum is the caller's, over the ipdatalen bytes
 * at igmp.  RFC 3376 sec. 7.1 tells a query's version by its length: eight
 * bytes is v1 with a zero Max Response Code and v2 without, twelve or more
 * is v3, and anything in between is no query.
 */
int igmp_parse_packet(const void *buf, size_t len, igmp_pkt_t *pkt)
{
    const uint8_t *p = buf;

    memset(pkt, 0, sizeof(*pkt));

    if (len < IP_HDR_MINLEN)
	return IGMP_PKT_SHORT;

    pkt->proto = p[IP_OFF_PROTO];
    memcpy(&pkt->src, p + IP_OFF_SRC, sizeof(pkt->src));
    memcpy(&pkt->dst, p + IP_OFF_DST, sizeof(pkt->dst));

    if (pkt->proto == 0)
	return IGMP_PKT_UPCALL;

    pkt->iphdrlen = (size_t)(p[IP_OFF_VHL] & 0x0f) << 2;
    if (pkt->iphdrlen < IP_HDR_MINLEN || pkt->iphdrlen > len)
	return IGMP_PKT_BAD_HLEN;

    pkt->ipdatalen = len - pkt->iphdrlen;
    if (pkt->ipdatalen < IGMP_HDRLEN)
	return IGMP_PKT_SHORT_IGMP;

    pkt->igmp = p + pkt->iphdrlen;
    pkt->type = pkt->igmp[0];
    pkt->code = pkt->igmp[1];
    memcpy(&pkt->group, pkt->igmp + 4, sizeof(pkt->group));

    if (pkt->ipdatalen == IGMP_HDRLEN)
	pkt->query_version = pkt->code == 0 ? 1 : 2;
    else if (pkt->ipdatalen >= IGMP_HDRLEN + 4)
	pkt->query_version = 3;

    return IGMP_PKT_OK;
}

#else
/*
 * A message off the ICMPv6 socket, which hands over no IP header.  RFC 3810
 * sec. 8.1 tells a query's version by its length: 24 bytes is v1, 28 or more
 * v2, and anything in between is no query.  The delay of a v2 query is in a
 * floating point form from 32768 up, sec. 5.1.3.
 */
int mld_parse_packet(const void *buf, size_t len, mld_pkt_t *pkt)
{
    const uint8_t *p = buf;

    memset(pkt, 0, sizeof(*pkt));

    if (len < 1)
	return MLD_PKT_SHORT;

    pkt->type = p[0];
    if (pkt->type == 0)
	return MLD_PKT_UPCALL;

    /* igmpv3_parse_report() below bounds a v2 report */
    if (pkt->type == MLD_REPORT_V2)
	return MLD_PKT_OK;

    if (len < MLD_HDRLEN)
	return MLD_PKT_SHORT;

    pkt->max_delay = ((uint32_t)p[4] << 8) | p[5];
    memcpy(&pkt->group, p + 8, sizeof(pkt->group));

    if (len == MLD_HDRLEN) {
	pkt->query_version = 1;
    } else if (len >= MLD_QUERY_V2_LEN) {
	pkt->query_version = 2;
	if (pkt->max_delay & 0x8000)
	    pkt->max_delay = ((pkt->max_delay & 0x0fff) | 0x1000) << (((pkt->max_delay >> 12) & 7) + 3);
    }

    return MLD_PKT_OK;
}
#endif /* PIM_IPV */

#define IGMPV3_REC_HDRLEN	(4 + sizeof(pim_addr_t))	/* type, aux len, source count, group */

/* The report header: its type, which accept_group_report() is told, and
 * the record count, and a cursor over the records behind it. */
int igmpv3_parse_report(const void *report, size_t len, struct igmpv3_cursor *c,
			uint8_t *type, uint16_t *ngrec)
{
    const uint8_t *p = report;

    if (len < IGMPV3_REPORT_HDRLEN)
	return IGMPV3_SHORT;

    *type  = p[0];
    *ngrec = (uint16_t)((p[6] << 8) | p[7]);

    c->p     = p + IGMPV3_REPORT_HDRLEN;
    c->left  = len - IGMPV3_REPORT_HDRLEN;
    c->ngrec = *ngrec;

    return IGMPV3_OK;
}

/*
 * The next group record, whole.  RFC 3376 sec. 4.2.6: Aux Data Len is in
 * units of 32-bit words, and the record ends behind it, which is where the
 * next one begins.  A refusal moves nothing, so asked again it says the
 * same.
 */
int igmpv3_parse_record(struct igmpv3_cursor *c, igmpv3_rec_t *rec)
{
    const uint8_t *p = c->p;

    if (c->ngrec == 0)
	return IGMPV3_DONE;

    if (c->left < IGMPV3_REC_HDRLEN)
	return IGMPV3_SHORT_HDR;

    rec->type  = p[0];
    rec->nsrcs = (uint16_t)((p[2] << 8) | p[3]);
    memcpy(&rec->group, p + 4, sizeof(rec->group));
    rec->srcs  = p + IGMPV3_REC_HDRLEN;
    rec->size  = IGMPV3_REC_HDRLEN + (size_t)rec->nsrcs * sizeof(pim_addr_t) + (size_t)p[1] * 4;

    if (c->left < rec->size)
	return IGMPV3_SHORT_REC;

    c->p     += rec->size;
    c->left  -= rec->size;
    c->ngrec -= 1;

    return IGMPV3_RECORD;
}

/* Source i of a record, i < nsrcs, in network order */
pim_addr_t igmpv3_source(const igmpv3_rec_t *rec, uint16_t i)
{
    pim_addr_t addr;

    memcpy(&addr, rec->srcs + (size_t)i * sizeof(pim_addr_t), sizeof(addr));

    return addr;
}

#if PIM_IPV == 4
/*
 * An mtrace packet's payload, behind the IGMP header: a query block of
 * QLEN bytes alone is a query, and one followed by any whole number of
 * RLEN response blocks is a query in transit.  Anything else is neither.
 */
int mtrace_parse(const void *data, size_t len, mtrace_msg_t *m)
{
    const uint8_t *p = data;

    memset(m, 0, sizeof(*m));

    if (len == QLEN)
	m->type = QUERY;
    else if (len > QLEN && (len - QLEN) % RLEN == 0)
	m->type = RESP;
    else
	return -1;

    memcpy(&m->src,   p,     sizeof(m->src));
    memcpy(&m->dst,   p + 4, sizeof(m->dst));
    memcpy(&m->raddr, p + 8, sizeof(m->raddr));
    m->rttl   = p[12];
    m->qid    = ((uint32_t)p[13] << 16) | ((uint32_t)p[14] << 8) | p[15];
    m->rcount = (unsigned)((len - QLEN) / RLEN);

    return 0;
}
#endif

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
