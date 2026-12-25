/*
 * bfd.c - prove src/bfd_parse.c decides as RFC 5880 says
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
 * SOURCE naming src/bfd_parse.c or a mutant of it.
 *
 *   proof_parse   any datagram of any length: nothing read past its end, and
 *                 taken or refused as the rules of sec. 6.8.6 have it that
 *                 a packet can be put to alone, each field where sec. 4.1
 *                 draws it
 *   proof_encode  what bfd_encode() writes is read back, every field
 *   proof_state   bfd_next_state() against the pseudo code of sec. 6.8.6
 *
 * bfd_detect_time() and bfd_tx_wait() are not here: 64-bit products and
 * divisions are what a SAT solver is worst at, ten minutes without an answer.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include SOURCE

uint8_t nondet_uint8_t(void);
uint32_t nondet_uint32_t(void);
size_t nondet_size_t(void);

void proof_parse(void);
void proof_encode(void);
void proof_state(void);

/* A 32-bit field by its bytes, not by the ntohl() the decoder uses */
static uint32_t field(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

void proof_parse(void)
{
    size_t len = nondet_size_t();
    struct bfd_msg msg;
    uint8_t *p;
    int ok, rc;

    __CPROVER_assume(len <= 65507);
    p = malloc(len);
    __CPROVER_assume(p != NULL);

    rc = bfd_parse(&msg, p, len);

    /* The mandatory section has to be there for the rest to be asked of */
    if (len < 24) {
	__CPROVER_assert(rc < 0, "a truncated packet is refused");
	free(p);
	return;
    }

    ok = (p[0] >> 5) == 1;				/* version */
    ok = ok && p[3] >= ((p[1] & 0x04) ? 26 : 24);	/* Length, by the A bit */
    ok = ok && p[3] <= len;
    ok = ok && p[2] != 0;				/* Detect Mult */
    ok = ok && !(p[1] & 0x01);				/* Multipoint */
    ok = ok && field(p + 4) != 0;			/* My Discriminator */
    ok = ok && (field(p + 8) != 0 ||			/* Your Discriminator */
		(p[1] >> 6) == 0 || (p[1] >> 6) == 1);	/* AdminDown, Down */
    ok = ok && !(p[1] & 0x04);				/* no authentication here */

    __CPROVER_assert((rc == 0) == (ok != 0), "taken exactly when sec. 6.8.6 has it");
    if (rc == 0) {
	__CPROVER_assert(msg.diag == (p[0] & 0x1f), "Diag");
	__CPROVER_assert(msg.state == p[1] >> 6, "Sta");
	__CPROVER_assert(msg.flags == (p[1] & 0x3f), "flags");
	__CPROVER_assert(msg.detect_mult == p[2], "Detect Mult");
	__CPROVER_assert(msg.my_disc == field(p + 4), "My Discriminator");
	__CPROVER_assert(msg.your_disc == field(p + 8), "Your Discriminator");
	__CPROVER_assert(msg.desired_min_tx == field(p + 12), "Desired Min TX Interval");
	__CPROVER_assert(msg.required_min_rx == field(p + 16), "Required Min RX Interval");
    }
    free(p);
}

void proof_encode(void)
{
    struct bfd_msg in, out;
    uint8_t buf[BFD_LEN];

    in.diag            = nondet_uint8_t() & 0x1f;
    in.state           = nondet_uint8_t() & 0x3;
    in.flags           = nondet_uint8_t() & (BFD_FLAG_POLL | BFD_FLAG_FINAL | BFD_FLAG_CPI |
					     BFD_FLAG_DEMAND);
    in.detect_mult     = nondet_uint8_t();
    in.my_disc         = nondet_uint32_t();
    in.your_disc       = nondet_uint32_t();
    in.desired_min_tx  = nondet_uint32_t();
    in.required_min_rx = nondet_uint32_t();
    __CPROVER_assume(in.detect_mult && in.my_disc && (in.your_disc || in.state <= BFD_DOWN));

    bfd_encode(buf, &in);
    __CPROVER_assert(field(buf + 20) == 0, "no Echo packets asked for");
    __CPROVER_assert(bfd_parse(&out, buf, sizeof(buf)) == 0, "a packet of ours is taken");
    __CPROVER_assert(out.diag == in.diag && out.state == in.state && out.flags == in.flags &&
		     out.detect_mult == in.detect_mult, "the first word comes back");
    __CPROVER_assert(out.my_disc == in.my_disc && out.your_disc == in.your_disc, "discriminators");
    __CPROVER_assert(out.desired_min_tx == in.desired_min_tx &&
		     out.required_min_rx == in.required_min_rx, "intervals");
}

/* sec. 6.8.6, from "If bfd.SessionState is AdminDown" on, in its words */
static uint32_t spec_state(uint32_t state, uint32_t rcvd)
{
    if (state == 0)			/* AdminDown: discard the packet */
	return 0;

    if (rcvd == 0) {			/* received state is AdminDown */
	if (state != 1)
	    return 1;
	return state;
    }
    if (state == 1) {			/* Down */
	if (rcvd == 1)
	    return 2;
	else if (rcvd == 2)
	    return 3;
    } else if (state == 2) {		/* Init */
	if (rcvd == 2 || rcvd == 3)
	    return 3;
    } else {				/* Up */
	if (rcvd == 1)
	    return 1;
    }

    return state;
}

void proof_state(void)
{
    uint32_t state = nondet_uint32_t(), rcvd = nondet_uint32_t();

    __CPROVER_assume(state <= 3 && rcvd <= 3);
    __CPROVER_assert((uint32_t)bfd_next_state((enum bfd_state)state, (enum bfd_state)rcvd) ==
		     spec_state(state, rcvd), "the state sec. 6.8.6 leads to");
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
