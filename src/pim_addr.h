/*
 * pim_addr.h - an address of the family this daemon routes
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
 * The same sources build pimd, for IPv4, and pim6d, for IPv6: PIM_IPV says
 * which.  An address is a pim_addr_t in either, in network byte order, and so
 * is a netmask.  Only the functions here look inside one: with IPv6 it is a
 * struct, so an address compared, masked or ordered in any other way does not
 * compile.
 */
#ifndef PIMD_PIM_ADDR_H_
#define PIMD_PIM_ADDR_H_

#include <stdint.h>
#include <string.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#ifndef PIM_IPV
#define PIM_IPV		4
#endif

/* What addr_embedded_rp() finds in a group address */
enum {
    EMBEDDED_RP_NONE,		/* No RP: whatever maps groups to RPs applies */
    EMBEDDED_RP_OK,		/* The address of the group's only RP	      */
    EMBEDDED_RP_REFUSED		/* One no router may use: the group has no RP */
};

#if PIM_IPV == 4

typedef uint32_t	pim_addr_t;

#define PIM_AF		AF_INET
#define PIM_ADDR_BITS	32
#define ADDR_ANY	((pim_addr_t)0)
#define ADDR_NONE	((pim_addr_t)0xffffffff)	/* no address at all: a parse failed */
#define ADDR_GROUPS	((pim_addr_t)htonl(0xe0000000))	/* every group is in this range */
#define ADDR_GROUPS_LEN	4

static inline int addr_eq(pim_addr_t a, pim_addr_t b)
{
    return a == b;
}

/* Is a the numerically higher address? */
static inline int addr_gt(pim_addr_t a, pim_addr_t b)
{
    return ntohl(a) > ntohl(b);
}

static inline pim_addr_t addr_and(pim_addr_t a, pim_addr_t mask)
{
    return a & mask;
}

/* A multicast address? */
static inline int addr_is_mcast(pim_addr_t a)
{
    return IN_MULTICAST(ntohl(a));
}

/* A group no router forwards, 224.0.0.0/24, or an address below it */
static inline int addr_is_local_group(pim_addr_t a)
{
    return ntohl(a) <= 0xe00000ff;
}

/* 169.254.0.0/16 */
static inline int addr_is_linklocal(pim_addr_t a)
{
    return (ntohl(a) & 0xffff0000) == 0xa9fe0000;
}

/* An address that names a host only together with an interface: IPv6 has
 * them on every link, and pimd takes 169.254.0.0/16 for a subnet like any */
static inline int addr_needs_iface(pim_addr_t a)
{
    (void)a;

    return 0;
}

/*
 * The mask of a length.  One wider than the address would shift by a negative
 * amount, undefined behavior rather than a wrong answer (C11 6.5.7p3, SEI CERT
 * INT34-C), and a length off the wire is a byte the sender chose.  The parsers
 * refuse one above PIM_MAX_MSKLEN; the clamp keeps a caller that forgets
 * defined, and gives it the all-ones mask such a length asks for.
 */
static inline pim_addr_t addr_mask(unsigned int len)
{
    if (len > PIM_ADDR_BITS)
	len = PIM_ADDR_BITS;

    return len ? htonl(~0U << (PIM_ADDR_BITS - len)) : 0;
}

/* And the length of a mask */
static inline unsigned int addr_masklen(pim_addr_t mask)
{
    uint32_t m = ntohl(mask);
    unsigned int len = PIM_ADDR_BITS;

    for ( ; len > 0 && !(m & 1); len--)
	m >>= 1;

    return len;
}

/* The broadcast address of a subnet, ADDR_NONE where it has none: a /31, RFC
 * 3021 */
static inline pim_addr_t addr_bcast(pim_addr_t subnet, pim_addr_t mask)
{
    return mask == htonl(0xfffffffe) ? ADDR_NONE : subnet | ~mask;
}

/* The 32 bits the hash of RFC 7761 sec. 4.7.2 is computed over */
static inline uint32_t addr_digest(pim_addr_t a)
{
    return ntohl(a);
}

/* The other end of a two-address subnet, a /31 (RFC 3021) or a /127 (RFC
 * 6164) */
static inline pim_addr_t addr_peer(pim_addr_t a)
{
    return a ^ htonl(1);
}

/* log2 of a - b as an unsigned number, 0 where they are equal */
static inline int addr_distance_log2(pim_addr_t a, pim_addr_t b)
{
    uint32_t d = ntohl(a) - ntohl(b);
    int bits = 0;

    while (d >>= 1)
	bits++;

    return bits;
}

/* The address in a sockaddr of this family */
static inline pim_addr_t addr_from_sa(const struct sockaddr *sa)
{
    return ((const struct sockaddr_in *)sa)->sin_addr.s_addr;
}

/* And back, with @port, in network order; the length of what was written */
static inline socklen_t addr_to_sa(struct sockaddr_storage *ss, pim_addr_t a, uint16_t port, int ifindex)
{
    struct sockaddr_in *sin = (struct sockaddr_in *)(void *)ss;

    (void)ifindex;
    memset(ss, 0, sizeof(*ss));
#if defined(BSD) && (BSD >= 199006)
    sin->sin_len         = sizeof(*sin);
#endif
    sin->sin_family      = AF_INET;
    sin->sin_addr.s_addr = a;
    sin->sin_port        = port;

    return sizeof(*sin);
}

/* An IPv4 group has no room for the address of its RP */
static inline int addr_embedded_rp(pim_addr_t group, pim_addr_t *rp)
{
    (void)group;
    *rp = ADDR_ANY;

    return EMBEDDED_RP_NONE;
}

static inline int addr_embedded_rp_masklen(pim_addr_t group)
{
    (void)group;

    return PIM_ADDR_BITS;
}

#elif PIM_IPV == 6

typedef struct in6_addr	pim_addr_t;

#define PIM_AF		AF_INET6
#define PIM_ADDR_BITS	128
#define ADDR_ANY	((pim_addr_t){ .s6_addr = { 0 } })
#define ADDR_NONE	((pim_addr_t){ .s6_addr = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, \
						    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } })
#define ADDR_GROUPS	((pim_addr_t){ .s6_addr = { 0xff } })
#define ADDR_GROUPS_LEN	8

static inline int addr_eq(pim_addr_t a, pim_addr_t b)
{
    return memcmp(&a, &b, sizeof(a)) == 0;
}

static inline int addr_gt(pim_addr_t a, pim_addr_t b)
{
    return memcmp(&a, &b, sizeof(a)) > 0;
}

static inline pim_addr_t addr_and(pim_addr_t a, pim_addr_t mask)
{
    int i;

    for (i = 0; i < 16; i++)
	a.s6_addr[i] &= mask.s6_addr[i];

    return a;
}

static inline int addr_is_mcast(pim_addr_t a)
{
    return IN6_IS_ADDR_MULTICAST(&a);
}

/* A group no router forwards: scopes 0 to 2, RFC 4291 sec. 2.7 */
static inline int addr_is_local_group(pim_addr_t a)
{
    return (a.s6_addr[1] & 0x0f) <= 2;
}

static inline int addr_is_linklocal(pim_addr_t a)
{
    return IN6_IS_ADDR_LINKLOCAL(&a);
}

static inline int addr_needs_iface(pim_addr_t a)
{
    return addr_is_linklocal(a);
}

static inline pim_addr_t addr_mask(unsigned int len)
{
    pim_addr_t mask = ADDR_ANY;
    unsigned int i, bits;

    if (len > PIM_ADDR_BITS)
	len = PIM_ADDR_BITS;

    for (i = 0; i < 16; i++) {
	bits = len < 8 ? len : 8;
	mask.s6_addr[i] = (uint8_t)((0xff00 >> bits) & 0xff);
	len -= bits;
    }

    return mask;
}

static inline unsigned int addr_masklen(pim_addr_t mask)
{
    unsigned int len = PIM_ADDR_BITS;

    while (len > 0 && !(mask.s6_addr[(len - 1) / 8] & (0x80 >> ((len - 1) % 8))))
	len--;

    return len;
}

/* IPv6 has no broadcast address */
static inline pim_addr_t addr_bcast(pim_addr_t subnet, pim_addr_t mask)
{
    (void)subnet;
    (void)mask;

    return ADDR_NONE;
}

/* RFC 7761 sec. 4.7.2: the exclusive-or of the four 32-bit words */
static inline uint32_t addr_digest(pim_addr_t a)
{
    uint32_t w[4];

    memcpy(w, &a, sizeof(w));

    return ntohl(w[0] ^ w[1] ^ w[2] ^ w[3]);
}

static inline pim_addr_t addr_peer(pim_addr_t a)
{
    a.s6_addr[15] ^= 1;

    return a;
}

static inline int addr_distance_log2(pim_addr_t a, pim_addr_t b)
{
    int i, d, top = 0, borrow = 0;

    for (i = 15; i >= 0; i--) {
	d = a.s6_addr[i] - b.s6_addr[i] - borrow;
	borrow = d < 0;
	d &= 0xff;
	if (d) {
	    top = (15 - i) * 8;
	    while (d >>= 1)
		top++;
	}
    }

    return top;
}

/*
 * The RP a group address carries, RFC 3956 sec. 4 as RFC 7371 sec. 4.2 updates
 * it: the flags R, P and T set, the fourth one ignored, and a prefix length of
 * 1 to 64.  The RP is that much of the prefix, zeros, and the RIID.  A group
 * is whatever a host cares to join, hence the addresses refused.  *rp is
 * ADDR_ANY unless the answer is EMBEDDED_RP_OK.
 */
static inline int addr_embedded_rp(pim_addr_t group, pim_addr_t *rp)
{
    uint8_t riid = group.s6_addr[2] & 0x0f;
    uint8_t plen = group.s6_addr[3];
    pim_addr_t addr = ADDR_ANY;

    *rp = ADDR_ANY;

    if (!addr_is_mcast(group) || (group.s6_addr[1] & 0x70) != 0x70)
	return EMBEDDED_RP_NONE;
    if (plen == 0 || plen > 64)
	return EMBEDDED_RP_NONE;

    memcpy(&addr.s6_addr[0], &group.s6_addr[4], 8);
    addr = addr_and(addr, addr_mask(plen));
    addr.s6_addr[15] = riid;

    /* RIID 0 is the subnet-router anycast address, sec. 6.3, and ::/16,
     * fe80::/10 and ff00::/8 are the ranges sec. 4 excludes */
    if (riid == 0 ||
	(addr.s6_addr[0] == 0 && addr.s6_addr[1] == 0) ||
	addr_is_linklocal(addr) || addr_is_mcast(addr))
	return EMBEDDED_RP_REFUSED;

    *rp = addr;

    return EMBEDDED_RP_OK;
}

/*
 * The length of the range @group shares its embedded RP with: the flags, the
 * scope, the RIID, the prefix length and that much of the prefix.  For a group
 * addr_embedded_rp() has answered EMBEDDED_RP_OK for.
 */
static inline int addr_embedded_rp_masklen(pim_addr_t group)
{
    return 32 + group.s6_addr[3];
}

/*
 * The BSDs carry the interface of a link-local address in its second 16 bit
 * word inside the kernel, and some interfaces hand it out that way.  An
 * address is compared, and sent, without it.
 */
static inline pim_addr_t addr_from_sa(const struct sockaddr *sa)
{
    pim_addr_t a = ((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;

#ifndef __linux__
    if (IN6_IS_ADDR_LINKLOCAL(&a) || IN6_IS_ADDR_MC_LINKLOCAL(&a))
	a.s6_addr[2] = a.s6_addr[3] = 0;
#endif

    return a;
}

/* A link-local address is on the interface of that index, which is then
 * not optional */
static inline socklen_t addr_to_sa(struct sockaddr_storage *ss, pim_addr_t a, uint16_t port, int ifindex)
{
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)(void *)ss;

    memset(ss, 0, sizeof(*ss));
#if defined(BSD) && (BSD >= 199006)
    sin6->sin6_len       = sizeof(*sin6);
#endif
    sin6->sin6_family    = AF_INET6;
    sin6->sin6_addr      = a;
    sin6->sin6_port      = port;
    if (IN6_IS_ADDR_LINKLOCAL(&a) || IN6_IS_ADDR_MC_LINKLOCAL(&a))
	sin6->sin6_scope_id = (uint32_t)ifindex;

    return sizeof(*sin6);
}

#else
#error "PIM_IPV is 4 or 6"
#endif

static inline int addr_is_any(pim_addr_t a)
{
    return addr_eq(a, ADDR_ANY);
}

/* Do a and b agree in the bits of the mask? */
static inline int addr_match(pim_addr_t a, pim_addr_t b, pim_addr_t mask)
{
    return addr_eq(addr_and(a, mask), addr_and(b, mask));
}

/* Does a have bits set outside of the mask? */
static inline int addr_has_host_bits(pim_addr_t a, pim_addr_t mask)
{
    return !addr_eq(addr_and(a, mask), a);
}

/* Is the mask that of a subnet of two addresses? */
static inline int addr_mask_is_p2p(pim_addr_t mask)
{
    return addr_eq(mask, addr_mask(PIM_ADDR_BITS - 1));
}

/* Is a on the subnet?  Its broadcast address is not a host on it, unless the
 * subnet is the one address */
static inline int addr_on_subnet(pim_addr_t a, pim_addr_t subnet, pim_addr_t mask, pim_addr_t bcast)
{
    return addr_eq(addr_and(a, mask), subnet) &&
	(addr_eq(mask, ADDR_NONE) || !addr_eq(a, bcast));
}

#endif /* PIMD_PIM_ADDR_H_ */

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
