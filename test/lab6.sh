#!/bin/sh
# The lab of pim6d: IPv6 routers in vnet jails on FreeBSD and in named network
# namespaces on Linux, as test/lab.sh has for pimd.  Needs root, and is not
# under `make check` for the reasons given there.
#
#	lab6.sh [-s SLOT] run SCENARIO... | run all
#	lab6.sh [-s SLOT] start SCENARIO	leave it up, to look at
#	lab6.sh [-s SLOT] stop
#
#	sudo sh test/lab6.sh run all
#
# What this asserts is the IPv6 half alone: the messages, the addresses, MLD,
# the kernel's MRT6 calls.  The state machines are the ones lab.sh tests, from
# the same source files.
#
#   chain	ED1 -- R1 -- R2 -- R3 -- ED2, R2 the BSR and the RP: Hellos from
#		link-local addresses, the RP set two hops away, a membership, the
#		Registers of R1, the shared tree and the move to the source tree,
#		and a source on the RP's own link
#   shared-lan	R2, R3, R4 and ED2 on one LAN behind R1: the DR, the MLD querier
#		and the Assert winner, each elected by link-local addresses, a
#		downstream router following the winner, and the winner dying
#   ssm		the chain with no RP at all: MLDv2 source lists, the (S,G) Joins
#		they make, and what is refused for a group of the SSM range
#   mld		the chain with a static RP: MLDv1 and MLDv2 hosts, the queries on
#		the wire, leaves, messages from off the link, mld-accept-groups
#   anycast	the chain, R2 and R3 an Anycast-RP set of RFC 4610, and a reload
#   bfd		the chain, R2 and R3 with BFD: R2 dies and R1, without, is the
#		control
#   renumber	the chain while its addresses change: the source's network, the
#		link between two routers, a link-local address, an interface that
#		goes away and comes back
#   embedded-rp	the chain with no RP but the one in the group's address, RFC 3956:
#		r2, which rp-address makes the RP, and what happens where it
#		does not
#   embedded-limit	the same with embedded-rp-limit 2 on r1 and r3, about five
#		minutes: what is refused, and what gets the room once there is
#		some
#   too-big	the chain with r3 the RP: a packet too large for a Register is
#		answered with an ICMPv6 Packet Too Big, on the MTU of the first
#		link and on one learned from r2, which narrows the next
#   privsep	the chain: who parses the wire, a reload through the parent, and
#		--no-privsep as the control
#   frr-rp	the chain with FRRouting's pim6d for R2: R1 the BSR, FRR the
#		Candidate-RP and the RP
#   frr-embedded	FRR and pim6d with embedded RPs alone: FRR the RP, then r1 the
#		RP and FRR the first and last hop router
#   pim6d-rp	the same the other way about: FRR the BSR, R1 the RP, and FRR
#		the first and last hop router of a network of its own, ED4's
#
# The last two put a second implementation on the wire, as frr-interop.sh does
# for pimd, and are skipped where FRR's pim6d is not found in $FRR_LIB.
#
# PIMD_SRC is the built tree, the one this script is in by default, and
# SANITIZE=yes says that it is built with sanitizers and fails a scenario
# whose daemons reported something.  Leaks are not looked for: a daemon being
# torn down is killed before a report of them would be complete.

set -u

PATH=$PATH:/sbin:/usr/sbin:/usr/local/sbin
SELF=$(cd "$(dirname "$0")" && pwd)
PIMD_SRC=${PIMD_SRC:-$(dirname "$SELF")}
PIM6D=$PIMD_SRC/src/pim6d
PIMCTL=$PIMD_SRC/src/pimctl
SANITIZE=${SANITIZE:-no}
SAN_ENV=${SAN_ENV:-ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1}
# A leak report at exit, under SANITIZE=yes and on Linux.  One process per
# router then, but in privsep, which is not checked: the seccomp filter of the
# unprivileged half kills LeakSanitizer before it reports.
SAN_LEAKS=${SAN_LEAKS:-no}
LEAK_ENV=
LEAK_ARGS=
SAN_REPORT_RE='ERROR: (Address|Leak|Memory|Thread)Sanitizer|WARNING: MemorySanitizer|runtime error:'
DEBUG=${DEBUG:--l debug -d all}
PIM6D_ARGS=${PIM6D_ARGS:-}
OS=$(uname -s)
SLOT=0
FAILED=0

ALL_SCENARIOS="chain shared-lan ssm mld anycast bfd renumber embedded-rp
	       embedded-limit too-big privsep
	       frr-rp pim6d-rp frr-embedded"

GROUP=ff0e::4:5:6
OWN_GROUP=ff0e::4:5:7	# r3 is the source of this one, on its link to r2
OWN_SRC=2001:db8:23::3
SRC=2001:db8:1::10
RP=2001:db8:12::2

die()   { echo "EXIT: $*" >&2; exit 1; }
print() { printf "\033[7m>> %-76s\033[0m\n" "$1"; }
ok()    { printf "  \033[32mok\033[0m    %s\n" "$1"; }
fail()  { printf "  \033[31mFAIL\033[0m  %s\n" "$1"; FAILED=$((FAILED + 1)); }
skip()  { printf "  \033[33mSKIP\033[0m  %s\n" "$1"; }

# assert SECONDS WHAT COMMAND...
assert() {
	as_secs=$1
	as_what=$2
	shift 2
	if wait_for "$as_secs" "$@"; then ok "$as_what"; else fail "$as_what"; return 1; fi
}

wait_for() {
	wf_left=$1
	shift
	while :; do
		"$@" >/dev/null 2>&1 && return 0
		[ "$wf_left" -gt 0 ] || return 1
		wf_left=$((wf_left - 1))
		sleep 1
	done
}

not() { ! "$@"; }

# ---------------------------------------------------------------- systems --
#
#   box_create BOX, box_destroy BOX
#   box_run BOX CMD...		run CMD in the box
#   box_daemon BOX NAME CMD...	the same detached, $WORKDIR/NAME.log its output
#   link_create BOX IF BOX IF	a link, between two running boxes
#   lan_create LAN BOX IF [BOX IF...]	a segment several of them share
#   addr_add BOX IF ADDR/LEN, addr_del BOX IF ADDR/LEN
#   linklocal BOX IF		the link-local address of an interface
#   ll_set BOX IF ADDR		and one of our choosing in its place
#   route_add BOX DEST GW, route_change BOX DEST GW
#   if_mtu BOX IF MTU, pmtu_forget BOX	and what it has learned of paths
#   mfc BOX			"SOURCE GROUP IIF OIF..." per kernel MFC entry

if [ "$OS" = Linux ]; then
LO=lo
MLDV1_REPORTS=yes
MFC_GROUP_LEN=39
box_create()  { ip netns add "$NS$1"; ip -n "$NS$1" link set lo up
		box_run "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0; }
box_destroy() { ip netns pids "$NS$1" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$NS$1" 2>/dev/null; }
box_exists()  { [ -e "/run/netns/$NS$1" ]; }
box_run()     { br_box=$1; shift; ip netns exec "$NS$br_box" "$@"; }
box_daemon()  {
	bd_box=$1; bd_name=$2; shift 2
	setsid ip netns exec "$NS$bd_box" "$@" >>"$WORKDIR/$bd_name.log" 2>&1 </dev/null &
}
router()      { box_run "$1" sysctl -qw net.ipv6.conf.all.forwarding=1; }
# A packet that goes through the daemon in a Register keeps the checksum a
# veth left for hardware to compute, so none is left to it
no_offload()  { ip netns exec "$1" ethtool -K "$2" tx off rx off >/dev/null; }
link_create() {
	ip link add name "$2" netns "$NS$1" type veth peer name "$4" netns "$NS$3"
	no_offload "$NS$1" "$2"
	no_offload "$NS$3" "$4"
	ip -n "$NS$1" link set "$2" up
	ip -n "$NS$3" link set "$4" up
}
lan_create() {
	lc_lan=$NS$1
	shift
	ip netns add "$lc_lan"
	ip -n "$lc_lan" link add br0 type bridge mcast_snooping 0
	ip -n "$lc_lan" link set br0 up
	LANS="$LANS $lc_lan"
	while [ $# -ge 2 ]; do
		ip link add name "$2" netns "$NS$1" type veth peer name "p$1" netns "$lc_lan"
		no_offload "$NS$1" "$2"
		ip -n "$lc_lan" link set "p$1" master br0 up
		ip -n "$NS$1" link set "$2" up
		shift 2
	done
}
ll_set()       {
	ip -n "$NS$1" -6 addr add "$3/64" dev "$2" nodad
	for a in $(ip -n "$NS$1" -6 -o addr show dev "$2" scope link | awk '{ print $4 }'); do
		[ "$a" = "$3/64" ] || ip -n "$NS$1" -6 addr del "$a" dev "$2"
	done
}
links_destroy() { for l in $LANS; do ip netns del "$l" 2>/dev/null; done; LANS=; }
addr_add()     { ip -n "$NS$1" -6 addr add "$3" dev "$2" nodad; }
addr_del()     { ip -n "$NS$1" -6 addr del "$3" dev "$2"; }
linklocal()    { ip -n "$NS$1" -6 -o addr show dev "$2" scope link | awk '{ sub("/.*", "", $4); print $4; exit }'; }
route_add()    { ip -n "$NS$1" -6 route add "$2" via "$3"; }
route_change() { ip -n "$NS$1" -6 route replace "$2" via "$3"; }
if_destroy()   { ip -n "$NS$1" link del "$2"; }
if_mtu()       { ip -n "$NS$1" link set "$2" mtu "$3"; }
pmtu_forget()  { ip -n "$NS$1" -6 route flush cache table all; }
mfc() {
	box_run "$1" ip -6 mroute show 2>/dev/null |
		sed -n 's/^(\([^,]*\), *\([^)]*\)) *Iif: *\([^ ]*\) *Oifs*: *\(.*[^ ]\) *State.*/\1 \2 \3 \4/p'
}
host_prepare() { :; }
host_restore() { :; }
check_host() {
	[ -e /proc/net/ip6_mr_vif ] || die "this kernel has no IPv6 multicast routing"
	command -v ethtool >/dev/null 2>&1 || die "ethtool not found"
}
else
LO=lo0
# icmp6_input() drops what is sent to a group the router has not joined, and
# an MLDv1 report goes to the group it is about: pim6d never sees one
MLDV1_REPORTS=no
# A netstat(1) can cut the group of an entry there, even with -W
MFC_GROUP_LEN=18
# With use_allow a host leaves with BLOCK({}), which asks a router for nothing,
# where RFC 3810 has TO_IN({}).  An interface takes the setting as it arrives
box_create()  { jail -c name="$NS$1" host.hostname="$1" persist vnet >/dev/null
		box_run "$1" ifconfig lo0 inet6 ::1/128 up
		box_run "$1" sysctl -q net.inet6.ip6.dad_count=0 net.inet6.ip6.auto_linklocal=1 \
			net.inet6.mld.use_allow=0 >/dev/null; }
# The links first: they come back to the host under the names they have here,
# the same one for several of them
box_destroy() {
	for l in $(box_run "$1" ifconfig -l 2>/dev/null); do
		case $l in to*) box_run "$1" ifconfig "$l" destroy 2>/dev/null ;; esac
	done
	jail -r "$NS$1" 2>/dev/null
}
box_exists()  { jls -j "$NS$1" jid >/dev/null 2>&1; }
box_run()     { br_box=$1; shift; jexec "$NS$br_box" "$@"; }
box_daemon()  { bd_box=$1; bd_name=$2; shift 2
		daemon -f -o "$WORKDIR/$bd_name.log" jexec "$NS$bd_box" "$@"; }
router()      { box_run "$1" sysctl -q net.inet6.ip6.forwarding=1 >/dev/null; }

# One end of an epair into box $2 as interface $3
end_move() {
	ifconfig "$1" vnet "$NS$2"
	box_run "$2" ifconfig "$1" name "$3" >/dev/null
	box_run "$2" ifconfig "$3" inet6 -ifdisabled auto_linklocal up
}
epair() { ep=$(ifconfig epair create group "$NS_GROUP") || die "no epair"; echo "${ep%a}"; }
link_create() {
	lk=$(epair)
	end_move "${lk}a" "$1" "$2"
	end_move "${lk}b" "$3" "$4"
}
lan_create() {
	shift
	lc_br=$(ifconfig bridge create group "$NS_GROUP")
	ifconfig "$lc_br" up
	while [ $# -ge 2 ]; do
		lk=$(epair)
		ifconfig "${lk}a" inet6 ifdisabled up
		ifconfig "$lc_br" addm "${lk}a"
		end_move "${lk}b" "$1" "$2"
		shift 2
	done
}
links_destroy() {
	sleep 1
	for l in $(ifconfig -g "$NS_GROUP" 2>/dev/null); do
		ifconfig "$l" destroy 2>/dev/null
	done
}
addr_add()     { box_run "$1" ifconfig "$2" inet6 "$3" alias; }
addr_del()     { box_run "$1" ifconfig "$2" inet6 "${3%/*}" -alias; }
linklocal()    { box_run "$1" ifconfig "$2" | awk '$1 == "inet6" && /^[ \t]*inet6 fe80/ { sub("%.*", "", $2); print $2; exit }'; }
ll_set()       {
	ls_old=$(linklocal "$1" "$2")
	box_run "$1" ifconfig "$2" inet6 "$3%$2" prefixlen 64 alias
	[ "$ls_old" = "$3" ] || box_run "$1" ifconfig "$2" inet6 "$ls_old%$2" -alias
}
route_add()    { box_run "$1" route -q -6 add "$2" "$3" >/dev/null; }
route_change() { box_run "$1" route -q -6 change "$2" "$3" >/dev/null; }
if_destroy()   { box_run "$1" ifconfig "$2" destroy; }
if_mtu()       { box_run "$1" ifconfig "$2" mtu "$3"; }
pmtu_forget()  { box_run "$1" sysctl -q net.inet.tcp.hostcache.purgenow=1 >/dev/null; }

# Two tables, the interfaces and the forwarding entries, and numbers in the
# second for the names of the first
mfc() {
	box_run "$1" netstat -g -n -W -f inet6 2>/dev/null | awk '
		/Forwarding Cache/ { entries = 1; next }
		!entries && $1 ~ /^[0-9]+$/ { name[$1] = $NF == $2 ? $2 : ($3 ~ /^reg/ ? $3 : $3) }
		entries && $1 ~ /:/ {
			line = $1 " " $2 " mif" $(NF >= 5 ? 5 : NF)
			print $0
		}'
}

# Forwarded packets come back in on the interface they left by unless this is
# 0, as net.inet.ip.mcast.loop does to lab.sh, and it is the host kernel'"'"'s, so
# the slots hold it between them
LOOP_DIR=/var/run/pimd-lab6-mcastloop
host_prepare() {
	lockf -k $LOOP_DIR.lock /bin/sh -c '
		if [ ! -d "$1" ]; then
			mkdir -p "$1" && sysctl -n net.inet6.ip6.mcast.loop > "$1/saved"
		fi
		: > "$1/slot$2"
		sysctl -q net.inet6.ip6.mcast.loop=0 >/dev/null' loop $LOOP_DIR "$SLOT"
}
host_restore() {
	[ -d $LOOP_DIR ] || return 0
	lockf -k $LOOP_DIR.lock /bin/sh -c '
		rm -f "$1/slot$2"
		ls "$1" | grep -q slot && exit 0
		sysctl -q net.inet6.ip6.mcast.loop="$(cat "$1/saved")" >/dev/null
		rm -rf "$1"' loop $LOOP_DIR "$SLOT"
}
check_host() {
	[ "$(sysctl -n kern.features.vimage 2>/dev/null)" = 1 ] || die "no VIMAGE in this kernel"
	# A kernel with options MROUTING has it built in, and no file to load
	kldstat -q -m ip6_mroute || kldload ip6_mroute || die "cannot load ip6_mroute.ko"
	kldload -n if_epair if_bridge netlink 2>/dev/null
}
fi

# --------------------------------------------------------------- topology --

config() { cat > "$WORKDIR/$1.conf"; }

# ED1 -- R1 -- R2 -- R3 -- ED2, whatever the routers are configured to do
chain_links() {
	BOXES="ed1 r1 r2 r3 ed2"
	for b in $BOXES; do box_create "$b"; done
	for b in r1 r2 r3; do router "$b"; done

	link_create ed1 tor1 r1 toed1
	link_create r1 tor2 r2 tor1
	link_create r2 tor3 r3 tor2
	link_create r3 toed2 ed2 tor3

	addr_add ed1 tor1  $SRC/64
	addr_add r1  toed1 2001:db8:1::1/64
	addr_add r1  tor2  2001:db8:12::1/64
	addr_add r2  tor1  $RP/64
	addr_add r2  tor3  2001:db8:23::2/64
	addr_add r3  tor2  2001:db8:23::3/64
	addr_add r3  toed2 2001:db8:3::1/64
	addr_add ed2 tor3  2001:db8:3::10/64

	route_add ed1 default 2001:db8:1::1
	route_add ed2 default 2001:db8:3::1
	route_add r1 2001:db8:23::/64 $RP
	route_add r1 2001:db8:3::/64  $RP
	route_add r2 2001:db8:1::/64  2001:db8:12::1
	route_add r2 2001:db8:3::/64  2001:db8:23::3
	route_add r3 2001:db8:12::/64 2001:db8:23::2
	route_add r3 2001:db8:1::/64  2001:db8:23::2
}

setup_chain() {
	chain_links
	for r in r1 r3; do
		config $r <<-EOF
		spt-threshold packets 0 interval 5
		EOF
	done
	# The DR towards r2, whatever link-local addresses the links got: the
	# DR is who registers a source of that link, see step 5
	echo "phyint tor2 dr-priority 10" >> "$WORKDIR/r3.conf"
	config r2 <<-EOF
	bsr-candidate $RP priority 5 interval 10
	rp-candidate $RP priority 20 interval 10
	group-prefix ff00::/8
	spt-threshold packets 0 interval 5
	EOF
}

# ED1 -- R1 -+- R2 -+- LAN: R2, R3, R4, ED2
#	       +- R3 -+         R4 -- ED3
# R1 is the RP.  R3 is the DR of the LAN and R4 has its routes by R2, so a
# group with members behind both has two routers forwarding it onto the LAN.
setup_shared_lan() {
	BOXES="ed1 r1 r2 r3 r4 ed2 ed3"
	for b in $BOXES; do box_create "$b"; done
	for b in r1 r2 r3 r4; do router "$b"; done

	link_create ed1 tor1 r1 toed1
	link_create r1 tor2 r2 tor1
	link_create r1 tor3 r3 tor1
	link_create r4 toed3 ed3 tor4
	lan_create lan r2 tolan r3 tolan r4 tolan ed2 tolan
	for n in 2 3 4; do ll_set r$n tolan fe80::$n; done

	addr_add ed1 tor1  $SRC/64
	addr_add r1  toed1 2001:db8:1::1/64
	addr_add r1  tor2  2001:db8:12::1/64
	addr_add r2  tor1  2001:db8:12::2/64
	addr_add r1  tor3  2001:db8:13::1/64
	addr_add r3  tor1  2001:db8:13::3/64
	for n in 2 3 4; do addr_add r$n tolan 2001:db8:50::$n/64; done
	addr_add ed2 tolan 2001:db8:50::10/64
	addr_add r4  toed3 2001:db8:4::1/64
	addr_add ed3 tor4  2001:db8:4::10/64

	route_add ed1 default 2001:db8:1::1
	route_add r2 2001:db8:1::/64 2001:db8:12::1
	route_add r3 2001:db8:1::/64 2001:db8:13::1
	route_add r4 2001:db8:1::/64 2001:db8:50::2

	for r in r1 r2 r3 r4; do
		config $r <<-EOF
		rp-address 2001:db8:1::1 ff00::/8
		spt-threshold packets 0 interval 5
		EOF
	done
	echo "phyint tolan dr-priority 10" >> "$WORKDIR/r3.conf"
}

setup_ssm() {
	chain_links
	for r in r1 r2 r3; do config $r </dev/null; done
}

setup_mld() {
	chain_links
	for r in r1 r2 r3; do
		config $r <<-EOF
		mld-query-interval 20
		rp-address $RP ff00::/8
		EOF
	done
	echo "phyint toed1 mldv1" >> "$WORKDIR/r1.conf"
	echo "phyint toed2 mld-accept-groups ff0e::/16" >> "$WORKDIR/r3.conf"
}

ANYCAST=2001:db8:ffff::1
setup_anycast() {
	chain_links
	addr_add r2 $LO $ANYCAST/128
	addr_add r3 $LO $ANYCAST/128
	route_add r1 $ANYCAST/128 $RP
	for r in r1 r2 r3; do
		config $r <<-EOF
		rp-address $ANYCAST ff00::/8
		spt-threshold packets 0 interval 5
		EOF
	done
}

setup_bfd() {
	chain_links
	for r in r1 r2 r3; do echo "rp-address $RP ff00::/8" | config $r; done
	echo "phyint tor3 bfd interval 300 multiplier 3" >> "$WORKDIR/r2.conf"
	echo "phyint tor2 bfd interval 300 multiplier 3" >> "$WORKDIR/r3.conf"
}

static_rp_chain() {
	chain_links
	for r in r1 r2 r3; do
		config $r <<-EOF
		rp-address $RP ff00::/8
		spt-threshold packets 0 interval 5
		EOF
	done
}
setup_renumber() { static_rp_chain; }
setup_privsep()  { static_rp_chain; }

# r3 stays on the shared tree, so r1 goes on sending it Registers
setup_too_big() {
	chain_links
	for r in r1 r2 r3; do
		config $r <<-EOF
		rp-address 2001:db8:23::3 ff00::/8
		spt-threshold infinity
		EOF
	done
}

# The RP is 2001:db8:12::2: interface ID 2, a /64, and that prefix
EMB=ff7e:240:2001:db8:12:0:4
EMB_RANGE=ff7e:240:2001:db8:12::/96
setup_embedded_rp() {
	chain_links
	for r in r1 r3; do echo "spt-threshold packets 0 interval 5" | config $r; done
	config r2 <<-EOF
	rp-address $RP $EMB:0/112
	spt-threshold packets 0 interval 5
	EOF
}

setup_embedded_limit() {
	chain_links
	for r in r1 r2 r3; do
		config $r <<-EOF
		embedded-rp-limit 2
		spt-threshold packets 0 interval 5
		EOF
	done
	echo "rp-address $RP ff70::/12" >> "$WORKDIR/r2.conf"
}

# FRR for r2, configured through vtysh: test/frr-interop.sh says why
frr_conf() {
	FRR_BOX=r2
	{
		printf 'interface tor1\n ipv6 pim\nexit\ninterface tor3\n ipv6 pim\nexit\n'
		cat
	} > "$WORKDIR/frr.conf"
	printf 'hostname r2\nlog file %s\n' "$WORKDIR/r2.log" > "$WORKDIR/frr-daemon.conf"
}

setup_frr_rp() {
	chain_links
	config r1 <<-EOF
	bsr-candidate 2001:db8:12::1 priority 5 interval 10
	spt-threshold packets 0 interval 5
	EOF
	echo "spt-threshold packets 0 interval 5" | config r3
	frr_conf <<-EOF
	router pim6
	 bsr candidate-rp source address $RP
	 bsr candidate-rp group ff00::/8
	exit
	EOF
}

FRR_SRC=2001:db8:4::10
setup_pim6d_rp() {
	chain_links
	BOXES="$BOXES ed4"
	box_create ed4
	link_create r2 toed4 ed4 tor2
	addr_add r2  toed4 2001:db8:4::1/64
	addr_add ed4 tor2  $FRR_SRC/64
	route_add ed4 default 2001:db8:4::1
	route_add r1 2001:db8:4::/64 $RP
	route_add r3 2001:db8:4::/64 2001:db8:23::2
	config r1 <<-EOF
	rp-candidate 2001:db8:12::1 priority 20 interval 10
	group-prefix ff00::/8
	spt-threshold packets 0 interval 5
	EOF
	echo "spt-threshold packets 0 interval 5" | config r3
	frr_conf <<-EOF
	interface toed4
	 ipv6 pim
	 ipv6 mld
	exit
	router pim6
	 bsr candidate-bsr priority 200 source address $RP
	exit
	EOF
}

# Interface ID 1 or 2 of the link between r1 and r2: r1 the RP, or FRR
FRR_EMB=ff7e:240:2001:db8:12:0:8
R1_EMB=ff7e:140:2001:db8:12:0:8
setup_frr_embedded() {
	setup_pim6d_rp
	echo "spt-threshold packets 0 interval 5" | config r3
	config r1 <<-EOF
	rp-address 2001:db8:12::1 $R1_EMB:0/112
	spt-threshold packets 0 interval 5
	EOF
	frr_conf <<-EOF
	interface toed4
	 ipv6 pim
	 ipv6 mld
	exit
	router pim6
	 embedded-rp
	exit
	EOF
}

frr()     { box_run $FRR_BOX "$VTYSH" -N "$FRR_NS" --config_dir "$WORKDIR" "$@" 2>/dev/null </dev/null; }
frr_has() { fh_what=$1; shift; frr -c "show ipv6 pim $*" | grep -qE "$fh_what"; }

frr_start() {
	mkdir -p "$FRR_RUNDIR/$FRR_NS" "$WORKDIR/$FRR_NS"
	: > "$WORKDIR/r2.log"
	: > "$WORKDIR/$FRR_NS/vtysh.conf"
	: > "$WORKDIR/$FRR_NS/frr.conf"
	chown "$FRR_USER" "$FRR_RUNDIR/$FRR_NS" "$WORKDIR/r2.log"
	chmod -R a+rX "$WORKDIR"
	for d in zebra pim6d; do
		box_run $FRR_BOX "$FRR_LIB/$d" -d -N "$FRR_NS" -f "$WORKDIR/frr-daemon.conf" \
			>>"$WORKDIR/frr-start.log" 2>&1
		wait_for 30 test -S "$FRR_RUNDIR/$FRR_NS/$d.vty" || return 1
	done
	frr -f "$WORKDIR/frr.conf" >>"$WORKDIR/frr-start.log"
}

frr_stop() {
	for d in pim6d zebra; do
		[ -f "$FRR_RUNDIR/$FRR_NS/$d.pid" ] && kill "$(cat "$FRR_RUNDIR/$FRR_NS/$d.pid")" 2>/dev/null
	done
	sleep 1
	rm -rf "${FRR_RUNDIR:?}/$FRR_NS"
}

start_router() {
	# shellcheck disable=SC2086
	box_daemon "$1" "$1" env $SAN_ENV $LEAK_ENV "$PIM6D" -n $DEBUG $PIM6D_ARGS $LEAK_ARGS -i "$1" \
		-f "$WORKDIR/$1.conf" -p "$WORKDIR/$1.pid" -u "$WORKDIR/$1.sock"
}
stop_router() {
	sr_pid=$(cat "$WORKDIR/$1.pid" 2>/dev/null)
	[ -n "$sr_pid" ] && kill "${2:--TERM}" "$sr_pid" 2>/dev/null
	wait_for 10 not is_up "$1"
	wait_for 15 pid_gone "$sr_pid"
}
pid_gone() { [ -z "$1" ] || ! kill -0 "$1" 2>/dev/null; }
routers()  { for b in $BOXES; do case $b in "$FRR_BOX") ;; r*) echo "$b" ;; esac; done; }

# --------------------------------------------------------------- questions --

ctl()      { ct_box=$1; shift; box_run "$ct_box" "$PIMCTL" -u "$WORKDIR/$ct_box.sock" "$@"; }
is_up()    { ctl "$1" show status; }
shows()    { sh_box=$1; sh_what=$2; shift 2; ctl "$sh_box" show "$@" 2>/dev/null | grep -qE "$sh_what"; }
neighbor() { ctl "$1" show neighbor 2>/dev/null | awk -v i="$2" -v a="$3" '$1 == i && $2 == a { f = 1 } END { exit !f }'; }
has_rp()   { ctl "$1" show rp 2>/dev/null | grep -qF "$2"; }
has_sg()   { ctl "$1" show mrt 2>/dev/null | awk -v s="$2" -v g="$3" '$1 == s && $2 == g { f = 1 } END { exit !f }'; }
# rp_of BOX GROUP RP|none: what the group has for its RP
rp_of()    { ctl "$1" show mrt 2>/dev/null | awk -v g="$2" -v r="$3" '$2 == g && $3 == r { f = 1 } END { exit !f }'; }
forwards() { mfc "$1" | awk -v s="$2" -v g="$3" -v l=$MFC_GROUP_LEN \
			'$1 == s && ($2 == g || $2 == substr(g, 1, l)) { f = 1 } END { exit !f }'; }
tool()     { to_box=$1; shift; box_run "$to_box" "$WORKDIR/mcast6" "$@"; }

# Packets of $1's count of group $3 from source $2 in the output of a receiver
received() { awk -v s="$2" -v g="$3" '$1 == s && $2 == g { n = $3 } END { print n + 0 }' "$WORKDIR/$1"; }

dr_on()    { ctl "$1" show interface 2>/dev/null | awk -v i="$2" -v a="$3" '$1 == i && $7 == a { f = 1 } END { exit !f }'; }
querier()  { ctl "$1" show mld interface 2>/dev/null | awk -v i="$2" -v a="$3" '$1 == i && $3 == a { f = 1 } END { exit !f }'; }
mld_ver()  { ctl "$1" show mld interface 2>/dev/null | awk -v i="$2" -v v="$3" '$1 == i && $5 == v { f = 1 } END { exit !f }'; }
# member BOX IF GROUP SOURCE|ANY [VERSION]
member()   { ctl "$1" show mld groups 2>/dev/null |
		awk -v i="$2" -v g="$3" -v s="$4" -v v="${5:-}" \
		    '$1 == i && $2 == g && $3 == s && (v == "" || $6 == v) { f = 1 } END { exit !f }'; }

# leaf BOX SOURCE GROUP: an (S,G) a member on the router's own link keeps
leaf()     { ctl "$1" show mrt detail 2>/dev/null | awk -v s="$2" -v g="$3" '
		$1 == s && $2 == g { want = 1; next }
		want && $1 == "Leaves" { f = $3 ~ /l/; exit }
		END { exit !f }'; }

# stays SECONDS WHAT CMD...: an assertion that CMD is true all along
stays() {
	as_secs=$1
	as_what=$2
	shift 2
	if wait_for "$as_secs" not "$@"; then fail "$as_what"; else ok "$as_what"; fi
}

chain_neighbors() {
	assert 20 "r1 and r2 are neighbors" neighbor r1 tor2 "$(linklocal r2 tor1)" &&
	assert 20 "r2 and r3 are neighbors" neighbor r3 tor2 "$(linklocal r2 tor3)"
}

# receiver NAME BOX IF GROUP [recv's OPTION...]
receiver() {
	rv_name=$1; rv_box=$2; rv_if=$3; rv_group=$4
	shift 4
	rm -f "$WORKDIR/$rv_name.log"
	box_daemon "$rv_box" "$rv_name" "$WORKDIR/mcast6" recv -i "$rv_if" -w 40 "$@" "$rv_group"
}

# What receiver NAME counted of the 100 packets sent from SOURCE to GROUP, in
# WHAT's words: fewer than 90 is a stream that was cut, more than MAX copies
got() {
	wait_for 45 test -s "$WORKDIR/$1.log"
	num=$(received "$1.log" "$2" "$3")
	if [ "$num" -ge 90 ] && [ "$num" -le "$4" ]; then
		ok "$5: $num of 100"
	else
		fail "$5: $num of 100"
	fi
}
source_sends() { tool ed1 send -i tor1 -c 100 -t 100 "$1"; }

# stream NAME GROUP WHAT [SOURCE]: ED2 joins at the end of the chain and ED1
# sends
stream() {
	receiver "$1" ed2 tor3 "$2"
	wait_for 15 member r3 toed2 "$2" ANY || fail "r3 has no member of $2"
	wait_for 25 has_sg r2 ANY "$2" || fail "r2 has no Join for $2"
	sleep 1
	source_sends "$2"
	got "$1" "${4:-$SRC}" "$2" 100 "$3"
}

# --------------------------------------------------------------- scenarios --

check_chain() {
	print "1. Neighbors, by their link-local addresses"
	assert 20 "r1 has r2 as neighbor" neighbor r1 tor2 "$(linklocal r2 tor1)"
	assert 20 "r2 has r1"		  neighbor r2 tor1 "$(linklocal r1 tor2)"
	assert 20 "r2 has r3"		  neighbor r2 tor3 "$(linklocal r3 tor2)"
	assert 20 "r3 has r2"		  neighbor r3 tor2 "$(linklocal r2 tor3)"

	print "2. The RP set, from r2's Bootstrap"
	for r in r1 r2 r3; do
		assert 60 "$r knows RP $RP" has_rp $r $RP
	done

	print "3. A membership, and a Join(*,G) to the RP"
	box_daemon ed2 recv "$WORKDIR/mcast6" recv -i tor3 -w 25 $GROUP
	assert 15 "r3 has the group from MLD" shows r3 "^toed2 .*$GROUP" mld groups
	assert 15 "r3 has a (*,G)" has_sg r3 ANY $GROUP
	assert 15 "the Join reached the RP" has_sg r2 ANY $GROUP

	print "4. A source: Registers, then its own tree"
	tool ed1 send -i tor1 -c 100 -t 100 $GROUP
	assert 5 "r1 has the (S,G)" has_sg r1 $SRC $GROUP
	assert 5 "r2 has the (S,G)" has_sg r2 $SRC $GROUP
	assert 5 "r3 has the (S,G)" has_sg r3 $SRC $GROUP
	assert 5 "the kernel of r3 forwards it" forwards r3 $SRC $GROUP
	wait_for 30 test -s "$WORKDIR/recv.log"	# the receiver counts to its end
	num=$(received recv.log $SRC $GROUP)
	if [ "$num" -ge 90 ] && [ "$num" -le 100 ]; then
		ok "ed2 received $num of 100"
	else
		fail "ed2 received $num of 100"
	fi

	print "5. A source on the RP's own link, which the RP is not the DR of"
	box_daemon ed2 own "$WORKDIR/mcast6" recv -i tor3 -w 25 $OWN_GROUP
	assert 15 "the Join reached the RP" has_sg r2 ANY $OWN_GROUP
	tool r3 send -i tor2 -c 100 -t 50 $OWN_GROUP
	wait_for 30 test -s "$WORKDIR/own.log"
	num=$(received own.log $OWN_SRC $OWN_GROUP)
	if [ "$num" -ge 90 ] && [ "$num" -le 100 ]; then
		ok "ed2 received $num of 100, none looped through a Register"
	else
		fail "ed2 received $num of 100"
	fi
}

check_shared_lan() {
	print "1. Three routers on one LAN"
	for n in 2 3 4; do for m in 2 3 4; do
		[ $n = $m ] || assert 20 "r$n has fe80::$m" neighbor r$n tolan fe80::$m
	done; done

	print "2. The elections: DR by priority, MLD querier by the lowest address"
	for n in 2 3 4; do
		assert 20 "r$n has r3 as the DR" dr_on r$n tolan fe80::3
	done
	assert 60 "r2 is the querier" querier r2 tolan Local
	assert 60 "r3 knows it" querier r3 tolan fe80::2
	assert 60 "r4 knows it" querier r4 tolan fe80::2

	print "3. Two forwarders, and an Assert between them"
	receiver ed2 ed2 tolan $GROUP
	receiver ed3 ed3 tor4 $GROUP
	assert 25 "r3 joins for ed2" has_sg r3 ANY $GROUP
	assert 25 "r2 joins for r4" has_sg r2 ANY $GROUP
	source_sends $GROUP
	assert 5 "r2 lost the LAN" shows r2 "^Asserted oifs.*a|^Assert.*L" mrt detail
	assert 5 "r3 won it" shows r3 "^Assert.*W" mrt detail
	assert 5 "r4 takes fe80::3 for its upstream" shows r4 "^Upstream.*fe80::3" mrt detail
	got ed2 $SRC $GROUP 110 "ed2, on the LAN"
	got ed3 $SRC $GROUP 110 "ed3, behind r4"

	print "4. The winner, and DR, dies"
	stop_router r3 -KILL
	assert 110 "r2 lost its neighbor r3" not neighbor r2 tolan fe80::3
	assert 5 "r4 is the DR" dr_on r2 tolan fe80::4
	receiver ed2b ed2 tolan $GROUP
	receiver ed3b ed3 tor4 $GROUP
	assert 15 "r4 has the group from the LAN" member r4 tolan $GROUP ANY
	sleep 3
	source_sends $GROUP
	got ed2b $SRC $GROUP 100 "ed2, by r2"
	got ed3b $SRC $GROUP 100 "ed3, by r2 and r4"
	start_router r3
	assert 20 "r3 is back, and the DR again" dr_on r2 tolan fe80::3
}

SSM=ff3e::4:5:6
check_ssm() {
	print "1. A source list, and Joins to the source"
	chain_neighbors
	receiver ssm ed2 tor3 $SSM -S $SRC
	assert 15 "r3 has the membership with its source" member r3 toed2 $SSM $SRC
	assert 15 "r3 has the (S,G)" has_sg r3 $SRC $SSM
	assert 15 "the Join(S,G) reached r1" has_sg r1 $SRC $SSM
	for r in r1 r2 r3; do
		assert 1 "$r has no (*,G)" not has_sg $r ANY $SSM
		assert 1 "$r has no RP" not has_rp $r 2001
	done
	source_sends $SSM
	got ssm $SRC $SSM 100 "ed2, from the source alone"

	print "2. The receiver leaves"
	assert 15 "r3 has no member" not member r3 toed2 $SSM $SRC
	assert 15 "the Prune(S,G) reached r1" not forwards r1 $SRC $SSM

	print "3. Reports that make no sense for the range"
	tool ed2 mld -i tor3 -1 ff3e::9
	tool ed2 mld -i tor3 -r 4 ff3e::9
	sleep 2
	assert 1 "an MLDv1 report and a TO_EX are ignored" not shows r3 ff3e::9 mld groups
	tool ed2 mld -i tor3 -r 5 ff3e::9 $SRC 2001:db8:1::11
	assert 5 "an ALLOW with two sources is not" member r3 toed2 ff3e::9 $SRC
	assert 5 "nor its second source" member r3 toed2 ff3e::9 2001:db8:1::11
	tool ed2 mld -i tor3 -r 6 ff3e::9 $SRC
	assert 5 "a BLOCK takes its source" not member r3 toed2 ff3e::9 $SRC
	assert 1 "and leaves the other" member r3 toed2 ff3e::9 2001:db8:1::11
	assert 1 "r3 forwards that one alone" not leaf r3 $SRC ff3e::9
	assert 1 "and does forward it" leaf r3 2001:db8:1::11 ff3e::9

	print "4. A TO_IN({}) leaves every source"
	tool ed2 mld -i tor3 -r 5 ff3e::a $SRC 2001:db8:1::11
	assert 5 "r3 forwards the first" leaf r3 $SRC ff3e::a
	assert 5 "and the second" leaf r3 2001:db8:1::11 ff3e::a
	tool ed2 mld -i tor3 -r 3 ff3e::a
	assert 8 "r3 has no member" not shows r3 ff3e::a mld groups
	assert 1 "the first is gone" not leaf r3 $SRC ff3e::a
	assert 1 "and the second" not leaf r3 2001:db8:1::11 ff3e::a

	print "5. One of two receivers leaves, the other answers the query"
	for rec in "6 ff3e::b $SRC" "3 ff3e::b"; do
		receiver two ed2 tor3 ff3e::b -S $SRC
		assert 15 "r3 forwards it" leaf r3 $SRC ff3e::b
		sleep 3		# past the reports the join repeats
		tool ed2 mld -i tor3 -r $rec
		stays 7 "and goes on after a report of type ${rec%% *}" leaf r3 $SRC ff3e::b
	done

	print "6. A router that stops takes its kernel entries with it"
	tool ed2 mld -i tor3 -r 5 ff3e::c $SRC
	assert 15 "r1 forwards the group" forwards r1 $SRC ff3e::c
	stop_router r1
	assert 1 "r1 removed the entry" grep -aq "Removed MFC entry .*ff3e::c" "$WORKDIR/r1.log"
	assert 1 "and no removal failed" not grep -a "Failed removing MFC entry" "$WORKDIR/r1.log"
	start_router r1
	assert 15 "r1 is back" is_up r1
}

# The queries a tcpdump of box $1 saw, the lines of its -vv for one joined
queries() { tr '\n' ' ' <"$WORKDIR/$1.log" | sed 's/IP6 (/\n&/g' | grep 'multicast listener query'; }
has_query() { [ -n "$(queries "$1")" ]; }

check_mld() {
	print "1. The static RP"
	for r in r1 r2 r3; do assert 5 "$r has it" shows $r "$RP .*Static" rp; done

	print "2. What a query is on the wire"
	box_daemon ed2 cap2 timeout 25 tcpdump -l -vv -n -i tor3 ip6 dst ff02::1
	box_daemon ed1 cap1 timeout 25 tcpdump -l -vv -n -i tor1 ip6 dst ff02::1
	assert 1 "r3 runs MLDv2" mld_ver r3 toed2 2
	assert 1 "r1 runs MLDv1 where it is told to" mld_ver r1 toed1 1
	sleep 26
	q=$(queries cap2 | grep 'query v2' | head -1)
	case $q in
	*"hlim 1,"*"$(linklocal r3 toed2) > ff02::1: "*"rtalert: 0x0000"*"query v2"*) ok "MLDv2, link-local, hop limit 1, Router Alert" ;;
	*) fail "not the MLDv2 query of RFC 3810: $q" ;;
	esac
	q=$(queries cap1 | head -1)
	case $q in
	*"hlim 1,"*"$(linklocal r1 toed1) > ff02::1: "*"rtalert: 0x0000"*"query v2"*) fail "an MLDv2 query from an MLDv1 interface: $q" ;;
	*"hlim 1,"*"$(linklocal r1 toed1) > ff02::1: "*"rtalert: 0x0000"*) ok "MLDv1 where it is told to" ;;
	*) fail "not the MLDv1 query of RFC 2710: $q" ;;
	esac

	print "3. Hosts of either version, joining and leaving"
	tool ed2 mld -i tor3 -r 4 ff0e::2
	tool ed2 mld -i tor3 -1 ff0e::1
	assert 5 "an MLDv2 member" member r3 toed2 ff0e::2 ANY 2
	if [ $MLDV1_REPORTS = yes ]; then
		assert 5 "an MLDv1 member" member r3 toed2 ff0e::1 ANY 1
	else
		skip "an MLDv1 member: this kernel does not hand its report over"
	fi
	tool ed2 mld -i tor3 -r 3 ff0e::2
	tool ed2 mld -i tor3 -d ff0e::1
	assert 8 "the MLDv2 one left" not member r3 toed2 ff0e::2 ANY
	[ $MLDV1_REPORTS = no ] || assert 8 "the MLDv1 one left" not member r3 toed2 ff0e::1 ANY

	receiver stay ed2 tor3 ff0e::6
	box_daemon ed2 cap3 timeout 15 tcpdump -l -vv -n -i tor3 ip6 dst ff0e::6
	assert 5 "another member" member r3 toed2 ff0e::6 ANY 2
	sleep 3		# past the reports the join repeats
	tool ed2 mld -i tor3 -r 3 ff0e::6
	stays 7 "which answers when a host of its link leaves" member r3 toed2 ff0e::6 ANY
	assert 10 "the query went to the group" has_query cap3

	print "4. Messages from off the link"
	tool ed2 mld -i tor3 -l 2 -r 4 ff0e::3
	tool ed2 mld -i tor3 -g -r 4 ff0e::4
	sleep 2
	assert 1 "a hop limit of 2 is refused" not shows r3 ff0e::3 mld groups
	assert 1 "a global source address is refused" not shows r3 ff0e::4 mld groups

	print "5. mld-accept-groups"
	tool ed2 mld -i tor3 -r 4 ff05::5
	tool ed2 mld -i tor3 -r 4 ff0e::5
	assert 5 "a group of the list is taken" member r3 toed2 ff0e::5 ANY
	assert 1 "a group outside is not" not shows r3 ff05::5 mld groups

	print "6. A stream, on the shared tree of a static RP"
	stream mld $GROUP "ed2"

	print "7. One packet that fills the link, in a Register"
	receiver big ed2 tor3 ff0e::7
	assert 25 "the Join reached the RP" has_sg r2 ANY ff0e::7
	tool ed1 send -i tor1 -c 1 -s 1404 ff0e::7
	wait_for 45 test -s "$WORKDIR/big.log"
	assert 1 "ed2 has it" test "$(received big.log $SRC ff0e::7)" -eq 1
}

check_anycast() {
	print "1. Two routers with the RP's address, that do not know it"
	chain_neighbors
	receiver alone ed2 tor3 $GROUP
	assert 15 "r3 is the RP of ed2's group" has_sg r3 ANY $GROUP
	source_sends $GROUP
	assert 5 "r2 has the source, from r1's Registers" has_sg r2 $SRC $GROUP
	assert 1 "r3 has not, the control" not has_sg r3 $SRC $GROUP

	print "2. The same two as a set, after a reload"
	for r in r2 r3; do
		printf 'anycast-rp %s %s\n' $ANYCAST $RP $ANYCAST 2001:db8:23::3 >> "$WORKDIR/$r.conf"
		kill -HUP "$(cat "$WORKDIR/$r.pid")"
	done
	sleep 3
	assert 10 "r2 has the set" shows r2 "$ANYCAST.*2001:db8:23::3" status
	chain_neighbors
	receiver set ed2 tor3 $OWN_GROUP
	assert 15 "r3 is the RP of ed2's group" has_sg r3 ANY $OWN_GROUP
	sleep 5
	source_sends $OWN_GROUP
	assert 5 "r3 has the source, from r2's copies" has_sg r3 $SRC $OWN_GROUP
	got set $SRC $OWN_GROUP 100 "ed2"
}

check_bfd() {
	print "1. A session over link-local addresses"
	chain_neighbors
	assert 20 "r3 has it up" shows r3 "$(linklocal r2 tor3) .*Up" bfd
	assert 20 "r2 has it up" shows r2 "$(linklocal r3 tor2) .*Up" bfd

	print "2. r2 dies"
	r2_r1=$(linklocal r2 tor1)
	r2_r3=$(linklocal r2 tor3)
	stop_router r2 -KILL
	assert 3 "r3 has lost it" not neighbor r3 tor2 "$r2_r3"
	assert 1 "r1, without BFD, has not" neighbor r1 tor2 "$r2_r1"

	print "3. And returns"
	start_router r2
	assert 40 "r3 has it as neighbor" neighbor r3 tor2 "$r2_r3"
	assert 20 "and the session up" shows r3 "$r2_r3 .*Up" bfd
}

check_renumber() {
	chain_neighbors
	print "1. The control"
	stream before $GROUP "ed2"

	print "2. Another network for the source"
	addr_add ed1 tor1 2001:db8:9::10/64
	addr_add r1 toed1 2001:db8:9::1/64
	addr_del ed1 tor1 $SRC/64
	addr_del r1 toed1 2001:db8:1::1/64
	route_add r2 2001:db8:9::/64 2001:db8:12::1
	route_add r3 2001:db8:9::/64 2001:db8:23::2
	sleep 12
	stream source ff0e::9:1 "ed2" 2001:db8:9::10

	print "3. Other global addresses between r2 and r3, the neighbors staying"
	addr_add r2 tor3 2001:db8:29::2/64
	addr_add r3 tor2 2001:db8:29::3/64
	for n in 2001:db8:12::/64 2001:db8:9::/64; do route_change r3 $n 2001:db8:29::2; done
	route_change r2 2001:db8:3::/64 2001:db8:29::3
	addr_del r2 tor3 2001:db8:23::2/64
	addr_del r3 tor2 2001:db8:23::3/64
	assert 20 "r3 has r2's new address" shows r3 "2001:db8:29::2 .*secondary" neighbor detail
	assert 5 "and not the old one" not shows r3 "2001:db8:23::2 " neighbor detail
	assert 1 "r2 is still a neighbor" neighbor r3 tor2 "$(linklocal r2 tor3)"
	stream link ff0e::9:2 "ed2" 2001:db8:9::10

	print "4. Another link-local address for r2, which is another neighbor"
	old=$(linklocal r2 tor3)
	ll_set r2 tor3 fe80::99
	assert 30 "r3 has fe80::99" neighbor r3 tor2 fe80::99
	assert 110 "r3 has lost the old one" not neighbor r3 tor2 "$old"
	stream lladdr ff0e::9:3 "ed2" 2001:db8:9::10

	print "5. An interface that goes away and comes back"
	receiver gone ed2 tor3 ff0e::9:4
	assert 15 "r3 has a member" member r3 toed2 ff0e::9:4 ANY
	if_destroy r3 toed2
	assert 20 "its interface gone, none" not member r3 toed2 ff0e::9:4 ANY
	sleep 5
	link_create r3 toed2 ed2 tor3
	addr_add r3 toed2 2001:db8:3::1/64
	addr_add ed2 tor3 2001:db8:3::10/64
	assert 30 "r3 has it back" shows r3 "^toed2 +Up" interface
	stream back ff0e::9:5 "ed2" 2001:db8:9::10
}

# too_big NAME: the MTUs the Packet Too Big messages for ed1 name, one a line
too_big() { grep -o 'packet too big, mtu [0-9]*' "$WORKDIR/$1.log" | awk '{ print $NF }'; }

# sends NAME LEN MTU ARRIVE WHAT: ed1 sends one IPv6 packet of LEN bytes, is
# told of MTU, "" for nothing, and ARRIVE (1 or 0) of it reach ed2
sends() {
	box_daemon ed1 "ptb$1" timeout 15 tcpdump -l -v -n -i tor1 icmp6 and 'ip6[40] == 2'
	receiver "rx$1" ed2 tor3 $GROUP -w 6
	sleep 2
	tool ed1 send -c 1 -s $(($2 - 48)) $GROUP
	wait_for 10 pid_gone "$(pgrep -f "$WORKDIR/mcast6 recv .*-w 6" | head -1)"
	sleep 1
	sn_mtu=$(too_big "ptb$1")
	sn_num=$(received "rx$1.log" $SRC $GROUP)
	if [ "$sn_mtu" = "$3" ] && [ "$sn_num" -eq "$4" ]; then
		ok "$5"
	else
		fail "$5: told '$sn_mtu', $sn_num arrived"
	fi
}

check_too_big() {
	chain_neighbors
	receiver member ed2 tor3 $GROUP -w 400
	assert 15 "r3 has a member" member r3 toed2 $GROUP ANY

	print "1. What fits in the link to the RP once it is in a Register, and no more"
	sends 1 1452 "" 1 "1452 bytes, the control, arrive"
	sends 2 1453 1452 0 "one more does not, and ed1 is told 1452"
	assert 1 "from r1's address there" grep -q "2001:db8:1::1 > $SRC" "$WORKDIR/ptb2.log"
	sends 3 1500 "" 1 "ed1 has learned, a packet of 1500 arrives"

	print "2. A narrower link, past the first router"
	if_mtu r2 tor3 1400
	if_mtu r3 tor2 1400
	sends 4 1452 "" 0 "r2 tells r1, and the first Register is lost"
	pmtu_forget ed1
	sends 5 1452 1352 0 "the next one r1 does not send: ed1 is told 1352"
	sends 6 1452 "" 1 "and what it sends then arrives"

	print "3. A path narrower than an IPv6 link and a Register"
	if_mtu r2 tor3 1300
	if_mtu r3 tor2 1300
	pmtu_forget ed1
	sends 7 1352 "" 0 "r2 tells r1 again"
	pmtu_forget ed1
	sends 8 1352 1280 0 "ed1 is told 1280, no less"
	pmtu_forget ed1
	sends 9 1280 "" 1 "which arrives, in a Register of two fragments"

	print "4. r1 an Anycast-RP with r3, registering to the other member"
	addr_add r1 $LO $ANYCAST/128
	reload r1 <<-EOF
	rp-address $ANYCAST ff00::/8
	anycast-rp $ANYCAST 2001:db8:12::1
	anycast-rp $ANYCAST 2001:db8:23::3
	spt-threshold infinity
	EOF
	assert 20 "r1 is the RP" has_rp r1 $ANYCAST
	pmtu_forget ed1
	sends 10 1400 1280 0 "ed1 is told 1280"
}

check_privsep() {
	print "1. Two processes, the unprivileged one the parser"
	chain_neighbors
	for r in r1 r2 r3; do
		assert 1 "$r says it is separated" shows $r "Privilege separation.*chroot" status
		parent=$(cat "$WORKDIR/$r.pid")
		child=$(ps -ax -o pid= -o ppid= -o uid= | awk -v p="$parent" '$2 == p { print $3 }')
		if [ -n "$child" ] && [ "$child" != 0 ]; then
			ok "the child of $r runs as uid $child"
		else
			fail "the child of $r runs as uid ${child:-unknown}"
		fi
	done
	stream split $GROUP "ed2"

	print "2. A reload, through the parent"
	for r in r1 r2 r3; do kill -HUP "$(cat "$WORKDIR/$r.pid")"; done
	sleep 5
	chain_neighbors
	stream reload ff0e::9:6 "ed2"

	print "3. The control, one process"
	for r in r1 r2 r3; do stop_router $r; done
	args=$PIM6D_ARGS
	PIM6D_ARGS="$args --no-privsep"
	for r in r1 r2 r3; do start_router $r; done
	PIM6D_ARGS=$args
	for r in r1 r2 r3; do
		assert 15 "$r says it is not separated" shows $r "Privilege separation.*none" status
	done
	chain_neighbors
	stream whole ff0e::9:7 "ed2"
}

# reload BOX: with the configuration on its standard input
reload() {
	config "$1"
	kill -HUP "$(cat "$WORKDIR/$1.pid")"
	sleep 3
	wait_for 15 is_up "$1"
	chain_neighbors
}

# embedded_joins GROUP: a member of it behind r3
embedded_joins() {
	receiver "m$(echo "$1" | tr -d :)" ed2 tor3 "$1"
	assert 15 "r3 has a member of $1" member r3 toed2 "$1" ANY
}

check_embedded_rp() {
	print "1. An RP nobody was told about"
	chain_neighbors
	for r in r1 r3; do assert 1 "$r has no RP set" not has_rp $r 2001; done
	stream emb $EMB:1 "ed2"

	print "2. A group beside it that carries none"
	embedded_joins ff0e::7:1
	embedded_joins $EMB:2
	assert 15 "r3 joins the one with an RP" has_sg r3 ANY $EMB:2
	assert 1 "and not the other" not has_sg r3 ANY ff0e::7:1

	print "3. An RP configured for every group: r1, on r3"
	reload r3 <<-EOF
	rp-address 2001:db8:12::1 ff00::/8
	spt-threshold packets 0 interval 5
	EOF
	stream over $EMB:3 "ed2, by the RP of the address"
	embedded_joins ff0e::7:2
	assert 15 "a group that carries none has the configured one" has_sg r3 ANY ff0e::7:2
	embedded_joins ff7e:241:2001:db8:12:0:4:1
	assert 15 "so has one with a prefix length of 65" has_sg r3 ANY ff7e:241:2001:db8:12:0:4:1
	embedded_joins ff7e:200:2001:db8:12:0:4:1
	assert 15 "and one with a prefix length of 0" has_sg r3 ANY ff7e:200:2001:db8:12:0:4:1
	embedded_joins ff7e:40:2001:db8:12:0:4:1
	embedded_joins ff7e:240:fe80::4:1
	sleep 2
	assert 1 "interface ID 0 has no RP at all" not has_sg r3 ANY ff7e:40:2001:db8:12:0:4:1
	assert 1 "nor has a link-local prefix" not has_sg r3 ANY ff7e:240:fe80::4:1

	print "4. r2 is not the RP of what its rp-address does not cover"
	embedded_joins ff7e:240:2001:db8:12:0:5:1
	assert 15 "r3 joins towards r2" has_sg r3 ANY ff7e:240:2001:db8:12:0:5:1
	source_sends ff7e:240:2001:db8:12:0:5:1
	assert 1 "r1 has the source" has_sg r1 $SRC ff7e:240:2001:db8:12:0:5:1
	assert 1 "r2 has no (*,G)" not has_sg r2 ANY ff7e:240:2001:db8:12:0:5:1
	assert 1 "nor the source of the Registers" not has_sg r2 $SRC ff7e:240:2001:db8:12:0:5:1
	assert 1 "which it answered" grep -q "PIM_REGISTER_STOP from RP $RP .*group = ff7e:240:2001:db8:12:0:5:1" "$WORKDIR/r1.log"

	print "5. Nor of anything without one, and a reload with groups held"
	receiver held ed2 tor3 $EMB:4
	assert 25 "r2 has the Join(*,G)" has_sg r2 ANY $EMB:4
	source_sends $EMB:4
	assert 1 "and the source" has_sg r2 $SRC $EMB:4
	echo "spt-threshold packets 0 interval 5" | reload r2
	embedded_joins $EMB:5
	assert 15 "r3 joins towards r2" has_sg r3 ANY $EMB:5
	sleep 2
	assert 1 "r2 has no (*,G)" not has_sg r2 ANY $EMB:5
	reload r2 <<-EOF
	rp-address $RP $EMB:0/112
	spt-threshold packets 0 interval 5
	EOF
	stream back $EMB:6 "ed2, r2 the RP again"
	echo "spt-threshold packets 0 interval 5" | reload r3
	stream again $EMB:7 "ed2, r3 reloaded with groups held"
	assert 1 "r3 lists the RP as embedded" shows r3 "$RP .*Embedded" rp

	print "6. accept-group, and disable: groups like any other"
	reload r3 <<-EOF
	embedded-rp accept-group $EMB:0/112
	rp-address 2001:db8:12::1 ff7e:240:2001:db8:12:0:6:0/112
	EOF
	embedded_joins $EMB:8
	embedded_joins ff7e:240:2001:db8:12:0:6:1
	embedded_joins ff7e:240:2001:db8:12:0:7:1
	assert 15 "one the list has goes to r2" rp_of r3 $EMB:8 $RP
	assert 15 "one it has not to the configured RP" rp_of r3 ff7e:240:2001:db8:12:0:6:1 2001:db8:12::1
	assert 1 "or to none" not has_sg r3 ANY ff7e:240:2001:db8:12:0:7:1
	reload r3 <<-EOF
	embedded-rp disable
	rp-address 2001:db8:12::1 ff00::/8
	EOF
	embedded_joins $EMB:9
	assert 15 "disabled, to the configured RP" rp_of r3 $EMB:9 2001:db8:12::1
	assert 1 "r3 says so" shows r3 "^Embedded RP +: disabled" status

	print "7. A Bootstrap from the RP of such groups, naming r1 for every group"
	echo "spt-threshold packets 0 interval 5" | reload r3
	reload r1 <<-EOF
	rp-candidate 2001:db8:12::1 priority 20 interval 10
	group-prefix ff00::/8
	spt-threshold packets 0 interval 5
	EOF
	reload r2 <<-EOF
	phyint tor3 dr-priority 10
	bsr-candidate $RP priority 5 interval 30
	rp-address $RP $EMB:0/112
	spt-threshold packets 0 interval 5
	EOF
	embedded_joins $EMB:a
	assert 25 "r2 holds an embedded range" shows r2 "^$EMB_RANGE .*Embedded" rp
	for r in r1 r3; do
		assert 100 "$r has r1 from the Bootstrap" shows $r "ff00::/8 +2001:db8:12::1 .*Dynamic" rp
		assert 1 "and not r2's embedded range" not shows $r "^$EMB_RANGE .*Dynamic" rp
	done
	embedded_joins ff0e::7:3
	assert 15 "which other groups use" rp_of r3 ff0e::7:3 2001:db8:12::1
	stream boot $EMB:b "ed2, by the RP of the address"
	assert 1 "which is r2" rp_of r3 $EMB:b $RP

	print "8. The Bootstrap r2 unicasts to r3 as it comes up, one already held"
	bs_seen=$(bootstraps ff02::d)
	assert 40 "r2 has just sent one to all" more_bootstraps ff02::d "$bs_seen"
	bs_all=$(bootstraps ff02::d) bs_one=$(bootstraps fe80:)
	# Its unprivileged half alone: r3's Hellos wait in the socket
	bs_pid=$(pgrep -P "$(cat "$WORKDIR/r2.pid")")
	kill -STOP "$bs_pid"
	kill -HUP "$(cat "$WORKDIR/r3.pid")"
	sleep 3
	wait_for 15 is_up r3
	embedded_joins $EMB:c
	assert 5 "r3 holds an embedded range" shows r3 "^$EMB_RANGE .*Embedded" rp
	assert 1 "and has no Bootstrap" not has_rp r3 "ff00::/8"
	kill -CONT "$bs_pid"
	assert 15 "r3 got one of its own" more_bootstraps fe80: "$bs_one"
	assert 2 "and took it" has_rp r3 "ff00::/8"
	assert 1 "before the next to all" not more_bootstraps ff02::d "$bs_all"
}

# How many Bootstraps r3 received for the address, and whether that is more than NUM
bootstraps()      { grep -c "RECV .*Bootstrap .* to $1" "$WORKDIR/r3.log"; }
more_bootstraps() { [ "$(bootstraps "$1")" -gt "$2" ]; }

# The groups of three ranges with one RP: only the scope differs
limit_group() { echo "$1:240:2001:db8:12:0:9:1"; }

check_embedded_limit() {
	a=$(limit_group ff7e) b=$(limit_group ff78) c=$(limit_group ff75)

	print "1. An RP address that becomes one of ours, with no rp-address for it"
	chain_neighbors
	receiver own ed2 tor3 ff7e:240:2001:db8:77:0:9:1
	assert 15 "r3 has the (*,G)" has_sg r3 ANY ff7e:240:2001:db8:77:0:9:1
	addr_add r3 $LO 2001:db8:77::2/128
	assert 60 "it is gone with the address on r3" not has_sg r3 ANY ff7e:240:2001:db8:77:0:9:1
	addr_del r3 $LO 2001:db8:77::2/128
	assert 15 "and so is its range" shows r3 "^Embedded RP ranges +: 0 " status

	print "2. Two ranges, and a third"
	box_daemon ed2 a "$WORKDIR/mcast6" recv -i tor3 -w 30 "$a"
	box_daemon ed2 b "$WORKDIR/mcast6" recv -i tor3 -w 700 "$b"
	assert 15 "r3 has the first" has_sg r3 ANY "$a"
	assert 15 "and the second" has_sg r3 ANY "$b"
	box_daemon ed2 c "$WORKDIR/mcast6" recv -i tor3 -w 700 "$c"
	assert 15 "r3 has a member of the third" member r3 toed2 "$c" ANY
	sleep 2
	assert 1 "and no RP for it" not has_sg r3 ANY "$c"
	assert 1 "which it says" grep -q "Embedded RP limit of 2" "$WORKDIR/r3.log"
	assert 1 "with 2 ranges held" shows r3 "^Embedded RP ranges +: 2 " status

	print "3. The same at the DR of a source, r1, and not at the RP"
	tool ed1 send -i tor1 -c 20 -t 100 "$a"
	tool ed1 send -i tor1 -c 20 -t 100 "$b"
	box_daemon ed1 sender "$WORKDIR/mcast6" send -i tor1 -c 7000 -t 100 "$c"
	assert 5 "r1 has the source of the third, without an RP" rp_of r1 "$c" none
	sleep 2
	assert 1 "and does not register it" not has_sg r2 $SRC "$c"
	for g in "$a" "$b"; do assert 1 "r2 has $g" has_sg r2 $SRC "$g"; done

	print "4. The first is left, and the third needs no new report"
	assert 300 "r3 has a (*,G) of the third" rp_of r3 "$c" $RP
	assert 300 "r1 registers its source" has_sg r2 $SRC "$c"
	assert 30 "which r3 forwards" forwards r3 $SRC "$c"
	assert 1 "r1 holds 2 ranges" shows r1 "^Embedded RP ranges +: 2 " status
}

frr_neighbors() {
	assert 40 "r1 has FRR as neighbor" neighbor r1 tor2 "$(linklocal r2 tor1)"
	assert 40 "r3 has FRR" neighbor r3 tor2 "$(linklocal r2 tor3)"
	assert 40 "FRR has r1" frr_has "tor1 +$(linklocal r1 tor2)" neighbor
	assert 40 "FRR has r3" frr_has "tor3 +$(linklocal r3 tor2)" neighbor
}

check_frr_rp() {
	print "1. Hellos, read by the other side"
	frr_neighbors

	print "2. FRR's Candidate-RP-Advertisement, and r1's Bootstrap through FRR"
	assert 90 "FRR has r1 as the BSR" frr_has "2001:db8:12::1" bsr
	assert 90 "r1 has FRR's candidacy, at its priority" shows r1 "ff00::/8 +$RP +192 " rp
	assert 90 "r3 has it, two hops from the BSR" shows r3 "ff00::/8 +$RP +192 " rp

	print "3. r3's Join and r1's Registers, believed by FRR"
	receiver frr ed2 tor3 $GROUP
	assert 25 "FRR has the Join(*,G)" frr_has "\\* +$GROUP" state
	source_sends $GROUP
	assert 5 "r1 took FRR's Register-Stop" grep -q "Received PIM_REGISTER_STOP from RP $RP" "$WORKDIR/r1.log"
	assert 5 "r1 has the Join(S,G) of FRR" has_sg r1 $SRC $GROUP
	got frr $SRC $GROUP 100 "ed2"
}

check_pim6d_rp() {
	print "1. Hellos, read by the other side"
	frr_neighbors

	print "2. r1's Candidate-RP-Advertisement, and FRR's Bootstrap"
	assert 90 "r1 has FRR as the BSR" shows r1 "Address +: $RP\$" status
	assert 90 "FRR has r1's candidacy" frr_has "2001:db8:12::1" rp-info
	for r in r1 r3; do
		assert 90 "$r has it from FRR's Bootstrap" shows $r "ff00::/8 +2001:db8:12::1 +20 " rp
	done

	print "3. FRR the last hop router: its Join, believed by r1"
	receiver ed4 ed4 tor2 $GROUP
	assert 25 "r1 has the Join(*,G)" has_sg r1 ANY $GROUP
	source_sends $GROUP
	got ed4 $SRC $GROUP 100 "ed4, behind FRR"

	print "4. FRR the first hop router: its Registers, and r1's Register-Stop"
	receiver reg ed2 tor3 $OWN_GROUP
	assert 25 "r1 has the Join(*,G) of r3, through FRR" has_sg r1 ANY $OWN_GROUP
	tool ed4 send -i tor2 -c 100 -t 100 $OWN_GROUP
	assert 5 "r1 has the source from the Registers" has_sg r1 $FRR_SRC $OWN_GROUP
	assert 5 "and stopped them" frr_has "$FRR_SRC +$OWN_GROUP .*RegP" upstream
	got reg $FRR_SRC $OWN_GROUP 100 "ed2"
}

check_frr_embedded() {
	print "1. Hellos, read by the other side"
	frr_neighbors

	print "2. FRR the RP, r3's Joins and r1's Registers"
	receiver frr ed2 tor3 $FRR_EMB:1
	assert 25 "FRR has the Join(*,G)" frr_has "\\* +$FRR_EMB:1" state
	source_sends $FRR_EMB:1
	assert 5 "r1 took FRR's Register-Stop" grep -q "PIM_REGISTER_STOP from RP $RP .*$FRR_EMB:1" "$WORKDIR/r1.log"
	got frr $SRC $FRR_EMB:1 100 "ed2"

	print "3. r1 the RP, FRR the last hop router"
	receiver ed4 ed4 tor2 $R1_EMB:1
	assert 25 "r1 has the Join(*,G)" has_sg r1 ANY $R1_EMB:1
	source_sends $R1_EMB:1
	got ed4 $SRC $R1_EMB:1 100 "ed4, behind FRR"

	print "4. r1 the RP, FRR the first hop router"
	receiver reg ed2 tor3 $R1_EMB:2
	assert 25 "r1 has the Join(*,G) of r3, through FRR" has_sg r1 ANY $R1_EMB:2
	tool ed4 send -i tor2 -c 100 -t 100 $R1_EMB:2
	assert 5 "r1 has the source from the Registers" has_sg r1 $FRR_SRC $R1_EMB:2
	got reg $FRR_SRC $R1_EMB:2 100 "ed2"
	for r in r1 r3; do assert 1 "$r has no RP from a Bootstrap" not shows $r "Dynamic" rp; done
}

# ------------------------------------------------------------------- runs --

start() {
	[ -x "$PIM6D" ] || die "$PIM6D is not built"
	check_host
	box_exists r1 && die "slot $SLOT is in use, run '$0 -s $SLOT stop' first"
	rm -rf "$WORKDIR"
	mkdir -p "$WORKDIR"
	cc -O2 -o "$WORKDIR/mcast6" "$SELF/mcast6.c" || die "failed building mcast6.c"
	host_prepare
	SCENARIO=$1
	LEAK_ENV=
	LEAK_ARGS=
	if [ "$SAN_LEAKS" = yes ] && [ "$1" != privsep ]; then
		LEAK_ENV="ASAN_OPTIONS=detect_leaks=1"
		LEAK_ARGS=--no-privsep
	fi
	"setup_$(echo "$1" | tr - _)"
	echo "$BOXES" > "$WORKDIR/boxes"
	[ -z "$FRR_BOX" ] || frr_start || { fail "FRR did not start, see $WORKDIR/frr-start.log"; return 1; }
	for r in $(routers); do start_router "$r"; done
	for r in $(routers); do
		wait_for 15 is_up "$r" || { fail "pim6d on $r did not start: $(tail -1 "$WORKDIR/$r.log")"; return 1; }
	done
}

# The processes are waited for, a leak report being the last thing they write
stop() {
	st_pids=
	for r in ${BOXES:-$(cat "$WORKDIR/boxes" 2>/dev/null)}; do
		[ -f "$WORKDIR/$r.pid" ] || continue
		st_pids="$st_pids $(cat "$WORKDIR/$r.pid")"
		kill "$(cat "$WORKDIR/$r.pid")" 2>/dev/null
	done
	for p in $st_pids; do wait_for 15 pid_gone "$p"; done
	[ ! -d "$FRR_RUNDIR/$FRR_NS" ] || frr_stop
	for b in ${BOXES:-$(cat "$WORKDIR/boxes" 2>/dev/null)}; do box_destroy "$b"; done
	links_destroy
	host_restore
}

check_sanitizer() {
	[ "$SANITIZE" = yes ] || return 0
	for l in "$WORKDIR"/r*.log; do
		if grep -aqE "$SAN_REPORT_RE" "$l"; then
			fail "sanitizer report in $l: $(grep -a -m1 -E "$SAN_REPORT_RE" "$l")"
		fi
	done
}

run_one() {
	print "$1"
	case $1 in frr-*|pim6d-rp)
		if [ ! -x "$FRR_LIB/pim6d" ]; then
			skip "$1: no FRR pim6d in $FRR_LIB"
			return 0
		fi ;;
	esac
	rm -rf "$WORKDIR"
	FAILED=0
	FRR_BOX=
	if start "$1"; then
		"check_$(echo "$1" | tr - _)"
		for r in $(routers); do
			is_up "$r" >/dev/null 2>&1 || fail "pim6d on $r is not running any more"
		done
	fi
	stop
	check_sanitizer
	if [ "$FAILED" -eq 0 ]; then
		print "RESULT: PASS ($1)"
	else
		rm -rf "$WORKDIR.$1.failed"
		mv "$WORKDIR" "$WORKDIR.$1.failed"
		print "RESULT: $FAILED FAILED ($1), logs in $WORKDIR.$1.failed"
	fi
	return "$FAILED"
}

while getopts s: opt; do
	case $opt in
	s) SLOT=$OPTARG ;;
	*) die "usage: $0 [-s SLOT] run SCENARIO... | start SCENARIO | stop" ;;
	esac
done
shift $((OPTIND - 1))

NS=pim6_${SLOT}_
NS_GROUP=pimsix$(echo "$SLOT" | tr 0-9 a-j)
LANS=
BOXES=
FRR_BOX=
FRR_LIB=${FRR_LIB:-/usr/lib/frr}
FRR_USER=${FRR_USER:-frr}
FRR_RUNDIR=${FRR_RUNDIR:-/var/run/frr}
FRR_NS=pimf6$SLOT
VTYSH=${VTYSH:-/usr/bin/vtysh}
WORKDIR=${WORKDIR:-/tmp/pimd-lab6.$SLOT}
[ "$(id -u)" = 0 ] || die "must be root"
if [ "$SANITIZE" = yes ]; then
	nm "$PIM6D" 2>/dev/null | grep -q '__asan_\|__ubsan_\|__msan_' ||
		die "SANITIZE=yes, but $PIM6D holds no sanitizer runtime"
fi
trap 'stop; exit 1' INT TERM

case ${1:-} in
run)
	shift
	[ "${1:-}" = all ] && set -- $ALL_SCENARIOS
	rc=0
	for s in "$@"; do run_one "$s" || rc=1; done
	exit $rc
	;;
start)	start "$2" ;;
stop)	stop ;;
*)	die "usage: $0 [-s SLOT] run SCENARIO... | start SCENARIO | stop" ;;
esac
