/*
 * bfd.h - the BFD Control packet of RFC 5880, and what decides on one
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
 * Shared by src/bfd.c, src/bfd_parse.c and test/cbmc/bfd.c,
 * so it includes nothing of the daemon's.
 */
#ifndef PIMD_BFD_H_
#define PIMD_BFD_H_

#include <stddef.h>
#include <stdint.h>

/* RFC 5881 sec. 4 and 5 */
#define BFD_PORT		3784
#define BFD_SRC_PORT_MIN	49152
#define BFD_SRC_PORT_NUM	16384
#define BFD_TTL			255

/* `phyint ... bfd' in pimd.conf, in milliseconds */
#define BFD_INTERVAL_DEFAULT	300
#define BFD_INTERVAL_MIN	50
#define BFD_INTERVAL_MAX	60000
#define BFD_MULT_DEFAULT	3

/* RFC 5880 sec. 4.1, the packet without an Authentication Section */
#define BFD_VERSION		1
#define BFD_LEN			24
#define BFD_AUTH_MINLEN		26	/* the least one with it can be */

#define BFD_FLAG_POLL		0x20
#define BFD_FLAG_FINAL		0x10
#define BFD_FLAG_CPI		0x08
#define BFD_FLAG_AUTH		0x04
#define BFD_FLAG_DEMAND		0x02
#define BFD_FLAG_MULTIPOINT	0x01

/* The Sta field */
enum bfd_state {
    BFD_ADMIN_DOWN = 0,
    BFD_DOWN       = 1,
    BFD_INIT       = 2,
    BFD_UP         = 3,
};

/* The Diag field, the values pimd sends */
#define BFD_DIAG_NONE		0
#define BFD_DIAG_TIMEOUT	1	/* Control Detection Time Expired */
#define BFD_DIAG_NEIGHBOR	3	/* Neighbor Signaled Session Down */
#define BFD_DIAG_ADMIN		7	/* Administratively Down */

struct bfd_msg {
    uint8_t  diag;
    uint8_t  state;		/* enum bfd_state */
    uint8_t  flags;		/* BFD_FLAG_* */
    uint8_t  detect_mult;
    uint32_t my_disc;		/* in host byte order, as is all below */
    uint32_t your_disc;
    uint32_t desired_min_tx;	/* microseconds */
    uint32_t required_min_rx;
};

/* The tests of sec. 6.8.6 a packet can be put to on its own; -1 refuses it */
int  bfd_parse(struct bfd_msg *msg, const void *buf, size_t len);
void bfd_encode(uint8_t buf[BFD_LEN], const struct bfd_msg *msg);

/* The state machine of sec. 6.8.6, a packet in state @rcvd received */
enum bfd_state bfd_next_state(enum bfd_state state, enum bfd_state rcvd);

/* sec. 6.8.4, in milliseconds; and the wait of sec. 6.8.7, @jitter random */
uint64_t bfd_detect_time(uint8_t mult, uint32_t required_min_rx, uint32_t desired_min_tx);
uint64_t bfd_tx_wait(uint32_t desired_min_tx, uint32_t required_min_rx, uint8_t mult,
		     uint32_t jitter);

#endif /* PIMD_BFD_H_ */

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
