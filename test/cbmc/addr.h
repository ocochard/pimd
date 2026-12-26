/*
 * addr.h - an address of the family proven, for the harnesses beside it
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
 */
/*
 * run.sh compiles a harness with PIM_IPV 4 or 6, as src/ is compiled for
 * pimd and for pim6d.  A is what an address takes on the wire: the offsets
 * in the harnesses are sums of it and the fields around, written here again
 * rather than taken from the constants the code under proof uses.
 */
#ifndef PIMD_CBMC_ADDR_H_
#define PIMD_CBMC_ADDR_H_

#include "pim_addr.h"

#define A	((size_t)(PIM_IPV == 4 ? 4 : 16))

pim_addr_t nondet_pim_addr_t(void);

#endif /* PIMD_CBMC_ADDR_H_ */

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
