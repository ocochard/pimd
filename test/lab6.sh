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
#
# PIMD_SRC is the built tree, the one this script is in by default, and
# SANITIZE=yes says that it is built with sanitizers and fails a scenario
# whose daemons reported something.

set -u

PATH=$PATH:/sbin:/usr/sbin:/usr/local/sbin
SELF=$(cd "$(dirname "$0")" && pwd)
PIMD_SRC=${PIMD_SRC:-$(dirname "$SELF")}
PIM6D=$PIMD_SRC/src/pim6d
PIMCTL=$PIMD_SRC/src/pimctl
SANITIZE=${SANITIZE:-no}
DEBUG=${DEBUG:--l debug -d all}
PIM6D_ARGS=${PIM6D_ARGS:-}
OS=$(uname -s)
SLOT=0
FAILED=0

ALL_SCENARIOS="chain"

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
#   route_add BOX DEST GW, route_change BOX DEST GW
#   mfc BOX			"SOURCE GROUP IIF OIF..." per kernel MFC entry

if [ "$OS" = Linux ]; then
LO=lo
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
links_destroy() { for l in $LANS; do ip netns del "$l" 2>/dev/null; done; LANS=; }
addr_add()     { ip -n "$NS$1" -6 addr add "$3" dev "$2" nodad; }
addr_del()     { ip -n "$NS$1" -6 addr del "$3" dev "$2"; }
linklocal()    { ip -n "$NS$1" -6 -o addr show dev "$2" scope link | awk '{ sub("/.*", "", $4); print $4; exit }'; }
route_add()    { ip -n "$NS$1" -6 route add "$2" via "$3"; }
route_change() { ip -n "$NS$1" -6 route replace "$2" via "$3"; }
if_destroy()   { ip -n "$NS$1" link del "$2"; }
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
box_create()  { jail -c name="$NS$1" host.hostname="$1" persist vnet >/dev/null
		box_run "$1" ifconfig lo0 inet6 ::1/128 up
		box_run "$1" sysctl -q net.inet6.ip6.dad_count=0 net.inet6.ip6.auto_linklocal=1 >/dev/null; }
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
route_add()    { box_run "$1" route -q -6 add "$2" "$3" >/dev/null; }
route_change() { box_run "$1" route -q -6 change "$2" "$3" >/dev/null; }
if_destroy()   { box_run "$1" ifconfig "$2" destroy; }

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
	kldload -n ip6_mroute || die "cannot load ip6_mroute.ko"
	kldload -n if_epair if_bridge netlink 2>/dev/null
}
fi

# --------------------------------------------------------------- topology --

config() { cat > "$WORKDIR/$1.conf"; }

setup_chain() {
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

	for r in r1 r3; do
		config $r <<-EOF
		hello-interval 5
		spt-threshold packets 0 interval 5
		EOF
	done
	# The DR towards r2, whatever link-local addresses the links got: the
	# DR is who registers a source of that link, see step 5
	echo "phyint tor2 dr-priority 10" >> "$WORKDIR/r3.conf"
	config r2 <<-EOF
	hello-interval 5
	bsr-candidate $RP priority 5 interval 10
	rp-candidate $RP priority 20 interval 10
	group-prefix ff00::/8
	spt-threshold packets 0 interval 5
	EOF
}

start_router() {
	# shellcheck disable=SC2086
	box_daemon "$1" "$1" env ${SAN_ENV:-LAB6=$SLOT} "$PIM6D" -n $DEBUG $PIM6D_ARGS -i "$1" \
		-f "$WORKDIR/$1.conf" -p "$WORKDIR/$1.pid" -u "$WORKDIR/$1.sock"
}
stop_router() {
	[ -f "$WORKDIR/$1.pid" ] && kill "${2:--TERM}" "$(cat "$WORKDIR/$1.pid")" 2>/dev/null
	wait_for 10 not is_up "$1"
}
routers()  { for b in $BOXES; do case $b in r*) echo "$b" ;; esac; done; }

# --------------------------------------------------------------- questions --

ctl()      { ct_box=$1; shift; box_run "$ct_box" "$PIMCTL" -u "$WORKDIR/$ct_box.sock" "$@"; }
is_up()    { ctl "$1" show status; }
shows()    { sh_box=$1; sh_what=$2; shift 2; ctl "$sh_box" show "$@" 2>/dev/null | grep -qE "$sh_what"; }
neighbor() { ctl "$1" show neighbor 2>/dev/null | awk -v i="$2" -v a="$3" '$1 == i && $2 == a { f = 1 } END { exit !f }'; }
has_rp()   { ctl "$1" show rp 2>/dev/null | grep -qF "$2"; }
has_sg()   { ctl "$1" show mrt 2>/dev/null | awk -v s="$2" -v g="$3" '$1 == s && $2 == g { f = 1 } END { exit !f }'; }
forwards() { mfc "$1" | awk -v s="$2" -v g="$3" '$1 == s && $2 == g { f = 1 } END { exit !f }'; }
tool()     { to_box=$1; shift; box_run "$to_box" "$WORKDIR/mcast6" "$@"; }

# Packets of $1's count of group $3 from source $2 in the output of a receiver
received() { awk -v s="$2" -v g="$3" '$1 == s && $2 == g { n = $3 } END { print n + 0 }' "$WORKDIR/$1"; }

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
	"setup_$(echo "$1" | tr - _)"
	echo "$BOXES" > "$WORKDIR/boxes"
	for r in $(routers); do start_router "$r"; done
	for r in $(routers); do
		wait_for 15 is_up "$r" || { fail "pim6d on $r did not start: $(tail -1 "$WORKDIR/$r.log")"; return 1; }
	done
}

stop() {
	for r in ${BOXES:-$(cat "$WORKDIR/boxes" 2>/dev/null)}; do
		[ -f "$WORKDIR/$r.pid" ] && kill "$(cat "$WORKDIR/$r.pid")" 2>/dev/null
	done
	sleep 1
	for b in ${BOXES:-$(cat "$WORKDIR/boxes" 2>/dev/null)}; do box_destroy "$b"; done
	links_destroy
	host_restore
}

check_sanitizer() {
	[ "$SANITIZE" = yes ] || return 0
	for l in "$WORKDIR"/r*.log; do
		if grep -qE 'runtime error:|ERROR: AddressSanitizer|WARNING: MemorySanitizer' "$l"; then
			fail "sanitizer report in $l: $(grep -m1 -E 'runtime error:|Sanitizer' "$l")"
		fi
	done
}

run_one() {
	print "$1"
	rm -rf "$WORKDIR"
	FAILED=0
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
		print "RESULT: $FAILED FAILED ($1), logs in $WORKDIR"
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
WORKDIR=${WORKDIR:-/tmp/pimd-lab6.$SLOT}
[ "$(id -u)" = 0 ] || die "must be root"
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
