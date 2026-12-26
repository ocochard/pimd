/*
 * bfd.c - BFD sessions with PIM neighbors, RFC 5880 to 5882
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
 * A PIM neighbor that dies without a word is missed after its Hello Holdtime,
 * 105 seconds unless somebody changed it.  Bidirectional Forwarding Detection
 * is a few packets a second between two routers and nothing else, so that the
 * loss of a path is known within one; `phyint ... bfd' in pimd.conf runs it
 * with every PIM neighbor of the interface.
 *
 * What is implemented is what that takes: single hop IPv4, RFC 5881, in
 * Asynchronous mode, with no authentication and no Echo function.  A session
 * is made when a Hello makes the neighbor and goes with it.  It is the Up
 * session being lost that takes the neighbor down, delete_pim_nbr() the way
 * the Neighbor Liveness Timer does, and nothing short of that: a neighbor
 * that does not run BFD, one whose session has yet to come up and one that
 * says it takes its own down on purpose are all kept, RFC 5882 sec. 3.2, 3.3
 * and 4.2.  A Hello heard afterwards makes the neighbor again.
 *
 * Every number on the wire is in microseconds and every one kept here in
 * milliseconds, the resolution of the callout queue.  One callout serves all
 * the sessions, bfd_run(), at the earliest of their deadlines.
 */

#include "defs.h"
#include "bfd.h"

#include <netinet/ip.h>

/* sec. 6.8.3: no more than one packet a second until the session is up */
#define BFD_SLOW_TX_USEC	1000000

/* Packets read before anything else gets its turn */
#define BFD_READ_MAX		1024

struct bfd_session {
    struct bfd_session *next;
    vifi_t	   vifi;
    pim_addr_t	   addr;		/* the neighbor's primary address */
    enum bfd_state state;		/* bfd.SessionState ... of sec. 6.8.1 */
    enum bfd_state remote_state;
    uint32_t	   local_disc;
    uint32_t	   remote_disc;
    uint8_t	   diag;
    uint8_t	   remote_mult;
    int		   remote_demand;
    uint32_t	   desired_min_tx;	/* microseconds, these three */
    uint32_t	   remote_min_rx;
    uint32_t	   remote_min_tx;
    int		   poll;		/* a Poll Sequence is running */
    int		   lost;		/* was Up, bfd_reap() has work */
    uint64_t	   sent_at;		/* timer_now(), as are the deadlines */
    uint64_t	   tx_at;		/* 0 while nothing periodic is to go */
    uint64_t	   detect_at;		/* 0 before the first packet */
    time_t	   since;		/* the last change of state */
};

static struct bfd_session *bfd_sessions;
static int bfd_rx_socket = -1;
static int bfd_tx_socket = -1;
static int bfd_failed;			/* no sockets, and said so */
static int bfd_timer;			/* the one callout, see bfd_schedule() */
static uint64_t bfd_run_at;		/* and when it is due */

static void bfd_run(void *arg);

static const char *bfd_state_name(enum bfd_state state)
{
    switch (state) {
	case BFD_ADMIN_DOWN: return "AdminDown";
	case BFD_DOWN:	     return "Down";
	case BFD_INIT:	     return "Init";
	case BFD_UP:	     return "Up";
    }

    return "?";
}

static const char *bfd_diag_name(uint8_t diag)
{
    switch (diag) {
	case BFD_DIAG_NONE:	return "None";
	case BFD_DIAG_TIMEOUT:	return "Detection time expired";
	case BFD_DIAG_NEIGHBOR:	return "Neighbor signaled down";
	case BFD_DIAG_ADMIN:	return "Administratively down";
	default:		return "Other";
    }
}

/*
 * One of the two sockets, bound: the one that receives on port 3784, or with
 * @tx the one all sessions send from, on a port of the range RFC 5881 sec. 4
 * has.  Run by whichever process may call socket(2), the privileged one under
 * separation.  Nothing is logged here, and errno says why it failed.
 */
int bfd_socket(int tx)
{
    struct sockaddr_storage ss;
    int sd, err, tries;

    sd = socket(PIM_AF, SOCK_DGRAM, 0);
    if (sd < 0)
	return -1;

#if PIM_IPV == 6
    {
	int on = 1;

	/* The port over IPv4 is pimd's */
	if (setsockopt(sd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) < 0) {
	    err = errno;
	    close(sd);
	    errno = err;
	    return -1;
	}
    }
#endif

    for (tries = tx ? 16 : 1; tries > 0; tries--) {
	uint16_t port = tx ? BFD_SRC_PORT_MIN + arc4random() % BFD_SRC_PORT_NUM : BFD_PORT;
	socklen_t len = addr_to_sa(&ss, ADDR_ANY, htons(port), 0);

	if (!bind(sd, (struct sockaddr *)&ss, len))
	    return sd;
	if (errno != EADDRINUSE)
	    break;
    }

    err = errno;
    close(sd);
    errno = err;

    return -1;
}

/*
 * The deadline of the next periodic packet, from when the last one went,
 * sec. 6.8.7: none where the other end wants none, or has asked for silence
 * by Demand mode, a Poll Sequence excepted.
 */
static void bfd_tx_schedule(struct bfd_session *ses)
{
    struct uvif *uv = &uvifs[ses->vifi];

    if (!ses->remote_min_rx ||
	(ses->remote_demand && ses->state == BFD_UP &&
	 ses->remote_state == BFD_UP && !ses->poll)) {
	ses->tx_at = 0;
	return;
    }

    ses->tx_at = ses->sent_at + bfd_tx_wait(ses->desired_min_tx, ses->remote_min_rx,
					    uv->uv_bfd_mult, arc4random());
}

/*
 * One packet to @addr, a neighbor on the link of @uv, from the address of
 * that VIF: the other end finds its session by it, and the kernel left to
 * itself may name another one the interface has.
 */
#if PIM_IPV == 6
static ssize_t bfd_sendto(const struct uvif *uv, pim_addr_t addr, uint8_t *pkt, size_t len)
{
    return k_send6(bfd_tx_socket, pkt, len, uv->uv_lcl_addr, addr, BFD_PORT,
		   uv->uv_ifindex, BFD_TTL, 0xc0);
}
#else
static ssize_t bfd_sendto(const struct uvif *uv, pim_addr_t addr, uint8_t *pkt, size_t len)
{
    union {
	struct cmsghdr hdr;
	char buf[CMSG_SPACE(64)];
    } cmsg;
    struct sockaddr_in to;
    struct msghdr msgh;
    struct iovec iov;

    memset(&to, 0, sizeof(to));
    to.sin_family      = AF_INET;
#ifdef HAVE_SA_LEN
    to.sin_len         = sizeof(to);
#endif
    to.sin_addr.s_addr = addr;
    to.sin_port        = htons(BFD_PORT);

    iov.iov_base = pkt;
    iov.iov_len  = len;
    memset(&msgh, 0, sizeof(msgh));
    msgh.msg_name    = &to;
    msgh.msg_namelen = sizeof(to);
    msgh.msg_iov     = &iov;
    msgh.msg_iovlen  = 1;

    memset(&cmsg, 0, sizeof(cmsg));
#if defined(IP_SENDSRCADDR)
    msgh.msg_control          = cmsg.buf;
    msgh.msg_controllen       = CMSG_SPACE(sizeof(struct in_addr));
    CMSG_FIRSTHDR(&msgh)->cmsg_level = IPPROTO_IP;
    CMSG_FIRSTHDR(&msgh)->cmsg_type  = IP_SENDSRCADDR;
    CMSG_FIRSTHDR(&msgh)->cmsg_len   = CMSG_LEN(sizeof(struct in_addr));
    memcpy(CMSG_DATA(CMSG_FIRSTHDR(&msgh)), &uv->uv_lcl_addr, sizeof(struct in_addr));
#elif defined(__linux__)
    {
	struct in_pktinfo ipi;

	memset(&ipi, 0, sizeof(ipi));
	ipi.ipi_ifindex         = uv->uv_ifindex;
	ipi.ipi_spec_dst.s_addr = uv->uv_lcl_addr;

	msgh.msg_control          = cmsg.buf;
	msgh.msg_controllen       = CMSG_SPACE(sizeof(ipi));
	CMSG_FIRSTHDR(&msgh)->cmsg_level = IPPROTO_IP;
	CMSG_FIRSTHDR(&msgh)->cmsg_type  = IP_PKTINFO;
	CMSG_FIRSTHDR(&msgh)->cmsg_len   = CMSG_LEN(sizeof(ipi));
	memcpy(CMSG_DATA(CMSG_FIRSTHDR(&msgh)), &ipi, sizeof(ipi));
    }
#endif

    return sendmsg(bfd_tx_socket, &msgh, 0);
}
#endif

/* Send what the session is at now, answering a Poll with @final */
static void bfd_send(struct bfd_session *ses, int final)
{
    struct uvif *uv = &uvifs[ses->vifi];
    uint8_t pkt[BFD_LEN];
    struct bfd_msg msg;

    memset(&msg, 0, sizeof(msg));
    msg.diag            = ses->diag;
    msg.state           = (uint8_t)ses->state;
    msg.flags           = final ? BFD_FLAG_FINAL : ses->poll ? BFD_FLAG_POLL : 0;
    msg.detect_mult     = uv->uv_bfd_mult;
    msg.my_disc         = ses->local_disc;
    msg.your_disc       = ses->remote_disc;
    msg.desired_min_tx  = ses->desired_min_tx;
    msg.required_min_rx = uv->uv_bfd_interval * 1000;
    bfd_encode(pkt, &msg);

    /* A path that is down fails here, which is what the other end's silence
     * is about to say as well */
    if (bfd_sendto(uv, ses->addr, pkt, sizeof(pkt)) < 0) {
	IF_DEBUG(DEBUG_BFD)
	    logit(LOG_DEBUG, errno, "BFD: failed sending to %s on %s",
		  INET_FMT(ses->addr), uv->uv_name);
    }

    ses->sent_at = timer_now();
    bfd_tx_schedule(ses);
}

/*
 * A change of state and the packet that tells the other end, at once rather
 * than an interval later, sec. 6.8.7.  Coming up lowers the transmit interval
 * to what pimd.conf asks, which takes a Poll Sequence, sec. 6.8.3.
 */
static void bfd_set_state(struct bfd_session *ses, enum bfd_state state, uint8_t diag)
{
    struct uvif *uv = &uvifs[ses->vifi];
    enum bfd_state old = ses->state;

    if (state == old)
	return;

    ses->state = state;
    ses->since = time(NULL);
    if (state == BFD_UP) {
	ses->diag           = BFD_DIAG_NONE;
	ses->desired_min_tx = uv->uv_bfd_interval * 1000;
	ses->poll           = TRUE;
	logit(LOG_NOTICE, 0, "BFD session with %s on %s is up", INET_FMT(ses->addr), uv->uv_name);
    } else {
	if (state == BFD_DOWN)
	    ses->diag = diag;
	ses->desired_min_tx = MAX(BFD_SLOW_TX_USEC, uv->uv_bfd_interval * 1000);
	ses->poll           = FALSE;
	if (old == BFD_UP)
	    logit(LOG_NOTICE, 0, "BFD session with %s on %s is down: %s",
		  INET_FMT(ses->addr), uv->uv_name, bfd_diag_name(diag));
    }

    bfd_send(ses, FALSE);
}

static struct bfd_session *bfd_find(vifi_t vifi, pim_addr_t addr)
{
    struct bfd_session *ses;

    for (ses = bfd_sessions; ses; ses = ses->next) {
	if (ses->vifi == vifi && addr_eq(ses->addr, addr))
	    return ses;
    }

    return NULL;
}

/*
 * One packet from @from on @vifi.  The session is the sender's, and a Your
 * Discriminator, where there is one, has to be the one that session was
 * given: sec. 6.8.6 selects by it alone, and this says more, the address and
 * the interface being the only thing single hop sessions differ by.
 */
static void bfd_receive(vifi_t vifi, pim_addr_t from, const uint8_t *buf, size_t len)
{
    struct bfd_session *ses;
    enum bfd_state old, new;
    struct bfd_msg msg;

    ses = bfd_find(vifi, from);
    if (!ses || bfd_parse(&msg, buf, len) < 0 ||
	(msg.your_disc && msg.your_disc != ses->local_disc)) {
	IF_DEBUG(DEBUG_BFD)
	    logit(LOG_DEBUG, 0, "BFD: ignoring packet from %s on %s, %s",
		  INET_FMT(from), uvifs[vifi].uv_name, ses ? "invalid" : "no session");
	return;
    }

    ses->remote_disc   = msg.my_disc;
    ses->remote_state  = (enum bfd_state)msg.state;
    ses->remote_demand = (msg.flags & BFD_FLAG_DEMAND) != 0;
    ses->remote_mult   = msg.detect_mult;
    ses->remote_min_rx = msg.required_min_rx;
    ses->remote_min_tx = msg.desired_min_tx;
    if (msg.flags & BFD_FLAG_FINAL)
	ses->poll = FALSE;

    ses->detect_at = timer_now() + bfd_detect_time(msg.detect_mult,
						   uvifs[vifi].uv_bfd_interval * 1000,
						   msg.desired_min_tx);
    bfd_tx_schedule(ses);

    old = ses->state;
    new = bfd_next_state(old, ses->remote_state);
    if (old == BFD_UP && new == BFD_DOWN && ses->remote_state != BFD_ADMIN_DOWN)
	ses->lost = TRUE;
    bfd_set_state(ses, new, BFD_DIAG_NEIGHBOR);

    if (msg.flags & BFD_FLAG_POLL)
	bfd_send(ses, TRUE);
}

/*
 * The neighbors whose session was lost.  Not where it is found out: that is
 * inside a walk of the sessions, and delete_pim_nbr() takes them off the list.
 */
static void bfd_reap(void)
{
    struct bfd_session *ses;
    pim_nbr_entry_t *nbr;

    for (ses = bfd_sessions; ses; ) {
	if (!ses->lost) {
	    ses = ses->next;
	    continue;
	}

	nbr = find_pim_nbr_on_vif(ses->vifi, ses->addr);
	if (nbr)
	    delete_pim_nbr(nbr);
	else
	    bfd_session_del(ses->vifi, ses->addr);
	ses = bfd_sessions;
    }
}

/* The callout for the earliest deadline there is, and never a second one:
 * each run schedules the next, so one more would go on for good. */
static void bfd_schedule(void)
{
    struct bfd_session *ses;
    uint64_t now = timer_now();
    uint64_t when = 0;

    for (ses = bfd_sessions; ses; ses = ses->next) {
	if (ses->tx_at && (!when || ses->tx_at < when))
	    when = ses->tx_at;
	if (ses->detect_at && (!when || ses->detect_at < when))
	    when = ses->detect_at;
    }

    if (!when || (bfd_timer && bfd_run_at <= when))
	return;

    timer_clear(bfd_timer);
    bfd_timer  = timer_set_ms(when > now ? (int)MIN(when - now, INT_MAX) : 0, bfd_run, NULL);
    bfd_run_at = when;
}

/* Everything waiting on the socket */
static void bfd_drain(void)
{
    uint8_t buf[256];
    pim_addr_t from;
    ssize_t len;
    vifi_t vifi;
    int i, ttl;

    for (i = 0; i < BFD_READ_MAX; i++) {
	len = k_recv(bfd_rx_socket, buf, sizeof(buf), &from, &vifi, &ttl);
	if (len < 0) {
	    if (errno == EINTR)
		continue;
	    if (errno != EAGAIN && errno != EWOULDBLOCK)
		logit(LOG_WARNING, errno, "Failed reading the BFD socket");
	    return;
	}

	/* RFC 5881 sec. 5: a TTL of 255 is what a packet that crossed a
	 * router cannot have, and all there is against one forged off link */
	if (vifi == NO_VIF || ttl != BFD_TTL) {
	    IF_DEBUG(DEBUG_BFD)
		logit(LOG_DEBUG, 0, "BFD: ignoring packet from %s with TTL %d", INET_FMT(from), ttl);
	    continue;
	}

	bfd_receive(vifi, from, buf, (size_t)len);
    }
}

static void bfd_read(int sd)
{
    (void)sd;

    bfd_drain();
    bfd_reap();
    bfd_schedule();
}

static void bfd_run(void *arg)
{
    struct bfd_session *ses;
    uint64_t now = timer_now();

    (void)arg;
    bfd_timer = 0;
    if (!bfd_sessions)
	return;

    /* The callouts run before the sockets are read, so after a pause of this
     * daemon's own the packets that say the other end is alive are still
     * waiting: take them in before calling anyone dead. */
    for (ses = bfd_sessions; ses; ses = ses->next) {
	if (ses->detect_at && ses->detect_at <= now) {
	    bfd_drain();
	    break;
	}
    }

    for (ses = bfd_sessions; ses; ses = ses->next) {
	if (ses->detect_at && ses->detect_at <= now) {
	    /* Nothing for a Detection Time, sec. 6.8.4, after which the other
	     * end's discriminator is forgotten too, sec. 6.8.1 */
	    ses->detect_at     = 0;
	    ses->remote_disc   = 0;
	    ses->remote_state  = BFD_DOWN;
	    ses->remote_demand = FALSE;
	    ses->remote_min_rx = 1;
	    if (ses->state == BFD_UP)
		ses->lost = TRUE;
	    bfd_tx_schedule(ses);
	    bfd_set_state(ses, BFD_DOWN, BFD_DIAG_TIMEOUT);
	}

	if (ses->tx_at && ses->tx_at <= now)
	    bfd_send(ses, FALSE);
    }

    bfd_reap();
    bfd_schedule();
}

/* Both sockets, on the first neighbor that wants a session */
static int bfd_open(void)
{
#if PIM_IPV == 4
    int val;
#endif

    if (bfd_rx_socket >= 0)
	return TRUE;
    if (bfd_failed)
	return FALSE;

    bfd_rx_socket = priv_enabled() ? priv_socket(PRIV_SOCK_BFD)    : bfd_socket(FALSE);
    if (bfd_rx_socket >= 0)
	bfd_tx_socket = priv_enabled() ? priv_socket(PRIV_SOCK_BFD_TX) : bfd_socket(TRUE);
    if (bfd_rx_socket < 0 || bfd_tx_socket < 0) {
	logit(LOG_WARNING, errno, "BFD: cannot open UDP port %d, running without."
	      "  Is another BFD daemon running?", BFD_PORT);
	goto fail;
    }

    if (fcntl(bfd_rx_socket, F_SETFL, O_NONBLOCK) < 0) {
	logit(LOG_WARNING, errno, "BFD: failed setting its socket non-blocking");
	goto fail;
    }
    k_set_recvif(bfd_rx_socket, TRUE);
    k_set_recvttl(bfd_rx_socket, TRUE);

#if PIM_IPV == 4		/* and with each packet over IPv6, see bfd_sendto() */
    val = BFD_TTL;
    if (setsockopt(bfd_tx_socket, IPPROTO_IP, IP_TTL, &val, sizeof(val)) < 0) {
	logit(LOG_WARNING, errno, "BFD: failed setting a TTL of %d", BFD_TTL);
	goto fail;
    }
    /* Network control, as every other routing protocol's packets are */
    val = IPTOS_PREC_INTERNETCONTROL;
    if (setsockopt(bfd_tx_socket, IPPROTO_IP, IP_TOS, &val, sizeof(val)) < 0)
	logit(LOG_WARNING, errno, "BFD: failed setting the TOS of its packets");
#endif

    if (register_input_handler(bfd_rx_socket, bfd_read) < 0) {
	logit(LOG_WARNING, 0, "BFD: failed registering its handler");
	goto fail;
    }

    return TRUE;

  fail:
    if (bfd_rx_socket >= 0)
	close(bfd_rx_socket);
    if (bfd_tx_socket >= 0)
	close(bfd_tx_socket);
    bfd_rx_socket = -1;
    bfd_tx_socket = -1;
    bfd_failed    = TRUE;

    return FALSE;
}

/* A new neighbor, or one that has restarted, whose session starts over with
 * it: the old one would be lost to its first packet, RFC 5882 sec. 3.3. */
void bfd_session_add(vifi_t vifi, pim_addr_t addr)
{
    struct uvif *uv = &uvifs[vifi];
    struct bfd_session *ses, *other;

    if (!uv->uv_bfd_interval || !bfd_open())
	return;

    ses = bfd_find(vifi, addr);
    if (!ses) {
	ses = calloc(1, sizeof(*ses));
	if (!ses) {
	    logit(LOG_WARNING, 0, "Out of memory for a BFD session with %s", INET_FMT(addr));
	    return;
	}
	ses->next    = bfd_sessions;
	bfd_sessions = ses;
    } else {
	other = ses->next;
	memset(ses, 0, sizeof(*ses));
	ses->next = other;
    }

    ses->vifi           = vifi;
    ses->addr           = addr;
    ses->state          = BFD_DOWN;
    ses->remote_state   = BFD_DOWN;
    ses->remote_min_rx  = 1;
    ses->desired_min_tx = MAX(BFD_SLOW_TX_USEC, uv->uv_bfd_interval * 1000);
    ses->since          = time(NULL);

    /* Nonzero, and no other session's */
    do {
	ses->local_disc = arc4random();
	for (other = bfd_sessions; other; other = other->next) {
	    if (other != ses && other->local_disc == ses->local_disc)
		break;
	}
    } while (!ses->local_disc || other);

    bfd_send(ses, FALSE);
    bfd_schedule();
}

/*
 * The neighbor is going.  Unless it is BFD that found it lost, and has told
 * the other end already, say that this is on purpose.
 */
void bfd_session_del(vifi_t vifi, pim_addr_t addr)
{
    struct bfd_session **prev, *ses;

    for (prev = &bfd_sessions; (ses = *prev); prev = &ses->next) {
	if (ses->vifi != vifi || !addr_eq(ses->addr, addr))
	    continue;

	if (!ses->lost) {
	    ses->state = BFD_ADMIN_DOWN;
	    ses->diag  = BFD_DIAG_ADMIN;
	    ses->poll  = FALSE;
	    bfd_send(ses, FALSE);
	}

	*prev = ses->next;
	free(ses);
	return;
    }
}

/* Once every neighbor has gone, and the callout queue with it */
void stop_bfd(void)
{
    if (bfd_rx_socket >= 0)
	close(bfd_rx_socket);
    if (bfd_tx_socket >= 0)
	close(bfd_tx_socket);
    bfd_rx_socket = -1;
    bfd_tx_socket = -1;
    bfd_failed    = FALSE;
    bfd_timer     = 0;
}

int dump_bfd(FILE *fp)
{
    struct bfd_session *ses;

    ipc_table(fp, "BFD Session Table", "bfd");

    for (ses = bfd_sessions; ses; ses = ses->next) {
	struct uvif *uv = &uvifs[ses->vifi];
	uint32_t detect = 0;

	if (ses->detect_at)
	    detect = (uint32_t)MIN(bfd_detect_time(ses->remote_mult, uv->uv_bfd_interval * 1000,
						   ses->remote_min_tx), UINT32_MAX);

	struct ipc_field row[] = {
	    IPC_STR("Interface",  -16, uv->uv_name),
	    IPC_STR("Neighbor",	  ADDR_COL, INET_FMT(ses->addr)),
	    IPC_STR("State",	   -9, bfd_state_name(ses->state)),
	    IPC_NUM("Interval",	    8, MAX(ses->desired_min_tx, ses->remote_min_rx) / 1000),
	    IPC_NUM("Detect",	    8, detect),
	    IPC_STR("Since",	  -12, timetostr(time(NULL) - ses->since, NULL, 0)),
	    IPC_STR("Diagnostic", -22, bfd_diag_name(ses->diag)),
	    IPC_END
	};

	ipc_row(fp, row);
    }

    ipc_table_end(fp);

    return 0;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "cc-mode"
 * End:
 */
