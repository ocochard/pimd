/*
 * embedded.c - prove addr_embedded_rp() reads a group as RFC 3956 says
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
 * SOURCE naming src/pim_addr.h or a mutant of it, and for IPv6 only.
 *
 *   proof_embedded   any 16 bytes: which of them carry an RP, which carry one
 *                    that is refused, and every bit of the address
 *
 * The specification is written from the bits RFC 3956 sec. 4 draws, with the
 * first flag ignored as RFC 7371 sec. 4.2 has it.  One bit of the address,
 * any one, is compared: that is all of them, and no loop.
 */

#include <stdint.h>

#include SOURCE

pim_addr_t nondet_pim_addr_t(void);
unsigned nondet_unsigned(void);

void proof_embedded(void);

static unsigned bit(const pim_addr_t *a, unsigned n)
{
    return (a->s6_addr[n / 8] >> (7 - n % 8)) & 1;
}

void proof_embedded(void)
{
    pim_addr_t g = nondet_pim_addr_t(), rp = nondet_pim_addr_t();
    unsigned k = nondet_unsigned(), plen = g.s6_addr[3], want, first16;
    int carries, refused, rc;

    __CPROVER_assume(k < 128);
    rc = addr_embedded_rp(g, &rp);

    /* 11111111 | X R P T | scope | reserved | RIID | plen | prefix | id */
    carries = g.s6_addr[0] == 255 && bit(&g, 9) && bit(&g, 10) && bit(&g, 11) &&
	plen >= 1 && plen <= 64;

    /* The first 16 bits of the RP, all the refused ranges are told by */
    first16 = (unsigned)g.s6_addr[4] << 8 | g.s6_addr[5];
    if (plen < 16)
	first16 = first16 >> (16 - plen) << (16 - plen);
    refused = !(bit(&g, 20) || bit(&g, 21) || bit(&g, 22) || bit(&g, 23)) ||
	first16 == 0 ||					/* ::/16     */
	(first16 >= 0xfe80 && first16 <= 0xfebf) ||	/* fe80::/10 */
	first16 >= 0xff00;				/* ff00::/8  */

    if (!carries) {
	__CPROVER_assert(rc == EMBEDDED_RP_NONE, "a group that carries no RP is left to the RP set");
    } else if (refused) {
	__CPROVER_assert(rc == EMBEDDED_RP_REFUSED, "an RP no router may use is refused");
    } else {
	__CPROVER_assert(rc == EMBEDDED_RP_OK, "any other is taken");
    }

    want = 0;
    if (carries && !refused) {
	if (k < plen)
	    want = bit(&g, 32 + k);
	else if (k >= 124)
	    want = bit(&g, 20 + k - 124);
    }
    __CPROVER_assert(bit(&rp, k) == want, "the RP is the prefix, zeros and the RIID, or no address");
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
