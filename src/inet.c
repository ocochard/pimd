/*
 * The mrouted program is covered by the license in the accompanying file
 * named "LICENSE.mrouted". Use of the mrouted program represents acceptance of
 * the terms and conditions listed in that file.
 *
 * The mrouted program is COPYRIGHT 1989 by The Board of Trustees of
 * Leland Stanford Junior University.
 *
 *
 * inet.c,v 3.8.4.1 1997/01/29 19:49:33 fenner Exp
 */
#define C(x)    ((x) & 0xff)

#include "defs.h"


#if PIM_IPV == 4
/*
 * Verify that a given IP address is credible as a host address.
 * (Without a mask, cannot detect addresses of the form {subnet,0} or
 * {subnet,-1}.)
 *
 * 127/8 is rejected here, and not only as a subnet below: RFC 1122,
 * section 3.2.1.3, bans such an address from appearing outside a host, and
 * RFC 6890 marks it invalid in a datagram that transits two devices, so pimd
 * takes none as a neighbor, an RP, a BSR, or a source it forwards.  For an RP
 * on a router with no neighbors nothing would reach the wire and no RFC
 * forbids it; refusing that too is this daemon's choice, since it cannot
 * know that it will stay alone.
 */
int inet_valid_host(pim_addr_t naddr)
{
    uint32_t addr = ntohl(naddr);

    return !(IN_MULTICAST(addr) ||
	     IN_BADCLASS (addr) ||
	     (addr & 0xff000000) == 0x7f000000 ||
	     (addr & 0xff000000) == 0);
}

/*
 * Verify that a given netmask is plausible;
 * make sure that it is a series of 1's followed by
 * a series of 0's with no discontiguous 1's.
 */
int inet_valid_mask(uint32_t mask)
{
    if (~(((mask & -mask) - 1) | mask) != 0) {
        /* Mask is not contiguous */
        return FALSE;
    }

    return TRUE;
}

/*
 * Verify that a given subnet number and mask pair are credible.
 *
 * With CIDR, almost any subnet and mask are credible.  mrouted still
 * can't handle aggregated class A's, so we still check that, but
 * otherwise the only requirements are that the subnet address is
 * within the [ABC] range and that the host bits of the subnet
 * are all 0.
 */
int inet_valid_subnet(pim_addr_t nsubnet, pim_addr_t nmask)
{
    uint32_t subnet = ntohl(nsubnet);
    uint32_t mask   = ntohl(nmask);

    if ((subnet & mask) != subnet)
        return FALSE;

    if (subnet == 0)
        return mask == 0;

    if (IN_CLASSA(subnet)) {
        if (mask < 0xff000000 ||
            (subnet & 0xff000000) == 0x7f000000 ||
            (subnet & 0xff000000) == 0x00000000)
	    return FALSE;
    }
    else if (IN_CLASSD(subnet) || IN_BADCLASS(subnet)) {
        /* Above Class C address space */
        return FALSE;
    }
    if (subnet & ~mask) {
        /* Host bits are set in the subnet */
        return FALSE;
    }
    if (!inet_valid_mask(mask)) {
        /* Netmask is not contiguous */
        return FALSE;
    }

    return TRUE;
}


/*
 * Convert an IP address in uint32_t (network) format into a printable string.
 */
char *inet_fmt(pim_addr_t addr, char *s, size_t len)
{
    uint8_t *a;

    a = (uint8_t *)&addr;
    snprintf(s, len, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);

    return s;
}

/*
 * Convert the printable string representation of an IP address into the
 * uint32_t (network) format.  Return 0xffffffff on error.  (To detect the
 * legal address with that value, you must explicitly compare the string
 * with "255.255.255.255".)
 * The return value is in network order.
 */
pim_addr_t inet_parse(char *s, int n)
{
    pim_addr_t a = 0;
    u_int a0 = 0, a1 = 0, a2 = 0, a3 = 0;
    int i;
    char c;

    i = sscanf(s, "%u.%u.%u.%u%c", &a0, &a1, &a2, &a3, &c);
    if (i < n || i > 4 || a0 > 255 || a1 > 255 || a2 > 255 || a3 > 255)
        return 0xffffffff;

    ((uint8_t *)&a)[0] = a0;
    ((uint8_t *)&a)[1] = a1;
    ((uint8_t *)&a)[2] = a2;
    ((uint8_t *)&a)[3] = a3;

    return a;
}

#else /* PIM_IPV == 6 */

/*
 * Is this the address of a host a router may meet on the wire?  RFC 4291:
 * the unspecified and loopback addresses never leave a node, sec. 2.5.2 and
 * 2.5.3, and an IPv4 address mapped into IPv6, sec. 2.5.5.2, is a notation of
 * the socket API and not an address of a packet.
 */
int inet_valid_host(pim_addr_t addr)
{
    return !(IN6_IS_ADDR_MULTICAST(&addr) ||
	     IN6_IS_ADDR_UNSPECIFIED(&addr) ||
	     IN6_IS_ADDR_LOOPBACK(&addr) ||
	     IN6_IS_ADDR_V4MAPPED(&addr));
}

/* A subnet and its mask: contiguous ones, and no host bits */
int inet_valid_subnet(pim_addr_t subnet, pim_addr_t mask)
{
    return addr_eq(mask, addr_mask(addr_masklen(mask))) &&
	!addr_has_host_bits(subnet, mask) && !addr_is_mcast(subnet);
}

char *inet_fmt(pim_addr_t addr, char *s, size_t len)
{
    if (!inet_ntop(AF_INET6, &addr, s, (socklen_t)len) && len > 0)
	*s = 0;

    return s;
}

/* ADDR_NONE for anything that is not an address.  @n is for the shorthand
 * IPv4 has and IPv6 does not, and there is no scope: a link-local address of
 * pimd.conf is one of the interface it is written beside. */
pim_addr_t inet_parse(char *s, int n)
{
    pim_addr_t a;

    (void)n;
    if (inet_pton(AF_INET6, s, &a) != 1)
	return ADDR_NONE;

    return a;
}

#endif /* PIM_IPV */

/*
 * inet_cksum extracted from:
 *			P I N G . C
 *
 * Author -
 *	Mike Muuss
 *	U. S. Army Ballistic Research Laboratory
 *	December, 1983
 * Modified at Uc Berkeley
 *
 * (ping.c) Status -
 *	Public Domain.  Distribution Unlimited.
 *
 *			I N _ C K S U M
 *
 * Checksum routine for Internet Protocol family headers (C Version)
 *
 */
int inet_cksum(uint16_t *addr, u_int len)
{
        uint32_t sum = 0;
        u_int nleft = len;
        uint16_t *w = addr;
        uint16_t answer = 0;

        /*
         *  Our algorithm is simple, using a 32 bit accumulator (sum),
         *  we add sequential 16 bit words to it, and at the end, fold
         *  back all the carry bits from the top 16 bits into the lower
         *  16 bits.
         *
         *  The accumulator is unsigned because an int one is only just
         *  wide enough: the most 0xffff words an IP datagram can hold is
         *  65535/2, and 32768 * 0xffff is 2147450880, which clears INT_MAX
         *  by 32767.  It is a property of the IP length field rather than
         *  of anything here, and the buffers this is called on are twice
         *  as large as that field can describe (RECV_BUF_SIZE, src/defs.h),
         *  so the day something hands it a buffer length instead of a
         *  datagram length the overflow would be signed, which is
         *  undefined, rather than the wraparound this now has.
         */
        while (nleft > 1)  {
                sum += *w++;
                nleft -= 2;
        }

        /* mop up an odd byte, if necessary */
        if (nleft == 1) {
                *(uint8_t *) (&answer) = *(uint8_t *)w ;
                sum += answer;
        }

        /*
         * add back carry outs from top 16 bits to low 16 bits
         */
        sum = (sum >> 16) + (sum & 0xffff);	/* add hi 16 to low 16 */
        sum += (sum >> 16);			/* add carry */
        answer = ~sum;				/* truncate to 16 bits */

        return answer;
}


#if PIM_IPV == 6
/*
 * The checksum of a PIM message from @src to @dst, RFC 7761 sec. 4.9, which
 * is zero over a message that carries the right one.  Over IPv6 it takes in
 * the pseudo-header of RFC 8200 sec. 8.1, whose length is @cover, what of the
 * message the checksum is over: 8 for a Register.
 */
uint16_t pim_cksum(pim_addr_t src, pim_addr_t dst, const void *msg, size_t cover)
{
    struct {
	struct in6_addr src;
	struct in6_addr dst;
	uint32_t	len;
	uint8_t		zero[3];
	uint8_t		proto;
    } pseudo;
    const uint8_t *p = msg;
    uint32_t sum;
    size_t i;

    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.src   = src;
    pseudo.dst   = dst;
    pseudo.len   = htonl((uint32_t)cover);
    pseudo.proto = IPPROTO_PIM;

    /* The sum of the pseudo-header, which inet_cksum() has complemented,
     * and then the message: bytes, @msg being aligned to nothing here.
     * A message is 64K at most, so 32 bits hold the sum. */
    sum = (uint16_t)~ntohs((uint16_t)inet_cksum((uint16_t *)(void *)&pseudo, sizeof(pseudo)));
    for (i = 0; i + 1 < cover; i += 2)
	sum += (uint32_t)(p[i] << 8) | p[i + 1];
    if (cover & 1)
	sum += (uint32_t)(p[cover - 1] << 8);

    sum = (sum >> 16) + (sum & 0xffff);
    sum += sum >> 16;

    return htons((uint16_t)~sum);
}

/* A network and its prefix length */
char *netname(pim_addr_t addr, pim_addr_t mask, char *s, size_t len)
{
    size_t used;

    inet_fmt(addr, s, len);
    used = strlen(s);
    snprintf(s + used, len - used, "/%u", addr_masklen(mask));

    return s;
}
#else
/* The checksum of a PIM message, RFC 7761 sec. 4.9.  Zero over a message
 * that carries the right one. */
uint16_t pim_cksum(pim_addr_t src, pim_addr_t dst, const void *msg, size_t cover)
{
    (void)src;
    (void)dst;

    return (uint16_t)inet_cksum((uint16_t *)(uintptr_t)msg, (u_int)cover);
}

/*
 * Called by following netname() to create a mask specified network address.
 */
static uint32_t forgemask(uint32_t a)
{
    uint32_t m = 0;

    if (IN_CLASSA(a))
        m = IN_CLASSA_NET;
    else if (IN_CLASSB(a))
        m = IN_CLASSB_NET;
    else if (IN_CLASSC(a))
        m = IN_CLASSC_NET;

    return (m);
}

static void domask(char *dst, size_t len, uint32_t addr, uint32_t mask)
{
    int b, i;

    if (!mask || (forgemask(addr) == mask)) {
        *dst = '\0';
        return;
    }

    i = 0;
    for (b = 0; b < 32; b++) {
        if (mask & (1U << b)) {
            int bb;

            i = b;
            for (bb = b+1; bb < 32; bb++) {
                if (!(mask & (1U << bb))) {
                    i = -1; /* noncontig */
                    break;
                }
	    }
            break;
        }
    }

    if (i == -1)
        snprintf(dst, len, "&0x%x", mask);
    else
        snprintf(dst, len, "/%d", 32 - i);
}

/*
 * Write the name of the network whose address is given into s, and return s.
 * The address is assumed to be that of a net or subnet, not a host.
 */
char *netname(pim_addr_t addr, pim_addr_t mask, char *s, size_t len)
{
    uint32_t i;

    i = ntohl(addr);
    mask = ntohl(mask);
    snprintf(s, len, "%u.%u.%u.%u", C(i >> 24), C(i >> 16), C(i >> 8), C(i));
    domask(s + strlen(s), len - strlen(s), i, mask);

    return s;
}
#endif /* PIM_IPV */

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
