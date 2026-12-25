/*
 * bfd_parse.c - the BFD Control packet, and the decisions of RFC 5880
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
 * Kept apart from src/bfd.c for the reason src/autorp_parse.c is from
 * src/autorp.c: it reads no global, so test/cbmc/bfd.c compiles it alone and
 * proves it, over every packet and every state.
 */

#include <string.h>
#include <arpa/inet.h>

#include "bfd.h"

static uint32_t get_u32(const uint8_t *p)
{
    uint32_t val;

    memcpy(&val, p, sizeof(val));

    return ntohl(val);
}

static void put_u32(uint8_t *p, uint32_t val)
{
    val = htonl(val);
    memcpy(p, &val, sizeof(val));
}

int bfd_parse(struct bfd_msg *msg, const void *buf, size_t len)
{
    const uint8_t *p = buf;

    if (len < BFD_LEN)
	return -1;

    if (p[0] >> 5 != BFD_VERSION)
	return -1;

    msg->diag        = p[0] & 0x1f;
    msg->state       = p[1] >> 6;
    msg->flags       = p[1] & 0x3f;
    msg->detect_mult = p[2];

    /* The Length field, against its floor and against what arrived.  No
     * session here is authenticated, so one that carries the section is
     * refused below either way */
    if (p[3] < ((msg->flags & BFD_FLAG_AUTH) ? BFD_AUTH_MINLEN : BFD_LEN) || p[3] > len)
	return -1;

    msg->my_disc         = get_u32(p + 4);
    msg->your_disc       = get_u32(p + 8);
    msg->desired_min_tx  = get_u32(p + 12);
    msg->required_min_rx = get_u32(p + 16);
    /* p[20..23], Required Min Echo RX: no Echo packets are ever sent */

    if (!msg->detect_mult || !msg->my_disc)
	return -1;

    if (msg->flags & (BFD_FLAG_MULTIPOINT | BFD_FLAG_AUTH))
	return -1;

    if (!msg->your_disc && msg->state != BFD_DOWN && msg->state != BFD_ADMIN_DOWN)
	return -1;

    return 0;
}

void bfd_encode(uint8_t buf[BFD_LEN], const struct bfd_msg *msg)
{
    buf[0] = (uint8_t)((BFD_VERSION << 5) | (msg->diag & 0x1f));
    buf[1] = (uint8_t)(((msg->state & 0x3) << 6) | (msg->flags & 0x3f));
    buf[2] = msg->detect_mult;
    buf[3] = BFD_LEN;
    put_u32(buf + 4, msg->my_disc);
    put_u32(buf + 8, msg->your_disc);
    put_u32(buf + 12, msg->desired_min_tx);
    put_u32(buf + 16, msg->required_min_rx);
    put_u32(buf + 20, 0);		/* Required Min Echo RX: none looped back */
}

enum bfd_state bfd_next_state(enum bfd_state state, enum bfd_state rcvd)
{
    if (state == BFD_ADMIN_DOWN)
	return state;

    if (rcvd == BFD_ADMIN_DOWN)
	return BFD_DOWN;

    switch (state) {
	case BFD_DOWN:
	    if (rcvd == BFD_DOWN)
		return BFD_INIT;
	    if (rcvd == BFD_INIT)
		return BFD_UP;
	    break;

	case BFD_INIT:
	    if (rcvd == BFD_INIT || rcvd == BFD_UP)
		return BFD_UP;
	    break;

	case BFD_UP:
	    if (rcvd == BFD_DOWN)
		return BFD_DOWN;
	    break;

	default:
	    break;
    }

    return state;
}

/* Rounded up: a time cut short is a session lost for nothing */
static uint64_t usec_to_ms(uint64_t usec)
{
    return (usec + 999) / 1000;
}

uint64_t bfd_detect_time(uint8_t mult, uint32_t required_min_rx, uint32_t desired_min_tx)
{
    uint32_t interval = required_min_rx > desired_min_tx ? required_min_rx : desired_min_tx;

    return usec_to_ms((uint64_t)interval * mult);
}

/*
 * The negotiated interval less 0 to 25%, or 10 to 25% where the other end
 * gives up after one packet missed.
 */
uint64_t bfd_tx_wait(uint32_t desired_min_tx, uint32_t required_min_rx, uint8_t mult,
		     uint32_t jitter)
{
    uint64_t interval = desired_min_tx > required_min_rx ? desired_min_tx : required_min_rx;
    uint32_t least = mult == 1 ? 10 : 0;
    uint64_t wait = interval * (100 - least - jitter % (26 - least)) / 100 / 1000;

    return wait ? wait : 1;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
