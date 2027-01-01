pimd Test Suites
================

Four labs live in this directory, and none of them is part of `make check`.

* The **vnet jail and network namespace lab**, `lab.sh`, is one set of
  scenarios over two backends: vnet jails and epairs on FreeBSD, named
  network namespaces and veth pairs on Linux.  It is the only thing that
  exercises `routesock.c` and the BSD branches of `kern.c` rather than
  merely compiling them, and on Linux it exercises `netlink.c` and the
  Linux kernel glue the same way.  It holds the scenarios that reproduce
  specific upstream issues.  CI runs it on both systems on every push.
* The **FRR interoperability lab**, `frr-interop.sh`, puts a second
  implementation on the wire: FRRouting's own `pimd`, one box of the same
  chain.  `lab.sh` has pimd on both ends of every exchange, so a message
  pimd encodes wrongly is a message pimd decodes wrongly in the same way
  and the run stays green.  This one catches that, and it is a package
  away on both systems — no VM, no vendor image, no account.
* The **Arista vEOS interoperability lab** does the same against EOS, a
  third reading of the same RFCs and one nobody here can read the source
  of.  A bug the two open source daemons happen to share is exactly the
  bug the FRR lab cannot see, so it is worth the VM it costs.
* The **IPv6 lab**, `lab6.sh`, runs `pim6d` on the same kind of chains and
  LAN, with FRR's `pim6d` for the middle router in two of its scenarios.
  CI runs it on Linux.  Do not run it on a FreeBSD machine whose kernel has
  not had its `ip6_mroute` fixed, other than a throwaway VM: it can panic.

None of them is in `TESTS`: automake drives that under an unprivileged
`unshare -mrun`, and a lab box has to outlive the command that built it,
so all of them want real root, and on FreeBSD a couple of kernel modules
loaded beforehand.
The vEOS lab also needs a licensed VM image, which is why it is the one
CI cannot run.  There used to be a fourth suite, a set of Linux-only
scripts that `make check` ran; the section below says where it went.


Table of Contents
-----------------

* [Shared tools](#shared-tools)
* [The Linux suite, and where it went](#the-linux-suite-and-where-it-went)
* [The vnet jail and network namespace lab](#the-vnet-jail-and-network-namespace-lab)
* [The FRR interoperability lab](#the-frr-interoperability-lab)
* [The IPv6 lab](#the-ipv6-lab)
* [The Arista vEOS interoperability lab](#the-arista-veos-interoperability-lab)
* [What any of it reaches](#what-any-of-it-reaches)
* [The CBMC proofs](#the-cbmc-proofs)
* [Which suite sees what](#which-suite-sees-what)


Shared tools
------------

| File        | What it is                                                  |
|-------------|-------------------------------------------------------------|
| `mping.c`   | Multicast ping.  `-s` sends to a group, `-r` joins it and answers each packet by sending to the same group, so one run builds a tree in each direction.  The sender's "packets transmitted" line counts the replies that came back, which is how every forwarding assertion is measured. |
| `pimsend.c` | Builds one PIM message of any type and sends it once, or `-c COUNT` times, with every field that can be got wrong exposed as an option: version, type, checksum, mask lengths, address family and encoding type, the B and Z bits, holdtime.  Two pimds share one reading of the wire, so a field pimd encodes wrongly it also decodes wrongly and the lab stays green; this is the way past that, and the `crafted` scenario is its user.  Write the positive control beside every "was it refused?" assertion — a parser that refuses everything passes all of them. |
| `igmpv3.c`  | Sends exactly one IGMP message and exits: a v3 membership report by default, with the record type and sources on the command line, a v2 or v1 report with `-v`, or a v2 leave with `-L`.  `-o FILE` writes the packet, IP header and all, instead of sending it, which needs no socket and no root and is how the seeds of `test/fuzz/fuzz_igmp.c` are made.  Needed wherever a test has to watch a membership *age out*: a kernel that joined a group answers every query afterwards, so the membership never expires while the emulated device is on the LAN.  The older versions and the leave are what `igmp-compat` drives -- no host sends a v1 report any more, and no kernel will send one. |

`mping`, `igmpv3` and `pimsend` are built by `configure --enable-test`;
both labs compile their own copies when they start.


The Linux suite, and where it went
----------------------------------

There is none any more: `TESTS` is empty and `make check` runs nothing.
Every script that lived here — `single.sh`, `two.sh`, `three.sh`,
`rp.sh`, `shared.sh`, `pod.sh`, `ssm.sh`, `anycast.sh` and the `lib.sh`
they shared — is a scenario of the lab below, which asserts what they did
and more of it, reads pimd and the kernel back rather than only the
traffic, and runs on FreeBSD as well.  The last to go were the three
whose shape the lab could not build until it grew `solo` and two steps
of `rpt`: a router that is BSR, RP, DR and last hop at once, a receiver
that joins after the stream has started ([issue #192][192]), and a BSR
and an RP on different routers with a losing candidate for each.

What that costs: the lab wants real root and named namespaces, where
automake ran these under an unprivileged `unshare -mrun`, so there is no
longer a test a contributor without root can run.  CI runs the lab as a
job of its own, on Linux and on FreeBSD.


The vnet jail and network namespace lab
---------------------------------------

    sh test/lab.sh run all          # every scenario, one after another
    sh test/lab.sh -j 4 run all     # four at a time, ~29 min instead of ~80
    sh test/lab.sh run rp-offpath   # one of them
    sh test/lab.sh start rpt        # build it and leave it up
    sh test/lab.sh check rpt        # assertions against a running lab
    sh test/lab.sh stop

One set of scenarios, two backends, picked by `uname -s`: vnet jails,
epairs and `if_bridge` on FreeBSD, named network namespaces, veth pairs
and Linux bridges on Linux.  Every scenario runs on both, and the
per-scenario notes below hold for both unless they say otherwise.

Deliberately **not** in `TESTS`.  automake runs that under an
unprivileged `unshare -mrun`, and a lab box has to outlive the command
that built it — `start` and `check` are separate invocations, and so is
every slot of a `-j` run.  What the lab wants instead:

| | FreeBSD | Linux |
|---|---|---|
| Privilege     | root, or passwordless `sudo` | the same |
| Kernel        | VIMAGE, in GENERIC | `CONFIG_IP_MROUTE`, `CONFIG_IP_PIMSM_V2` |
| Loaded first  | `ip_mroute.ko`, and `if_bridge.ko` for the shared segments, because a jail may not `kldload` | nothing; `ipip` is loaded by the lab for the tunnel scenarios |
| Tools         | base system | iproute2, ethtool |

Without this lab the BSD half of the tree would be compiled and never
executed; without its Linux backend, `netlink.c` and the Linux kernel
glue would be, since nothing else in the tree runs a router any more.

Run as root the lab uses no `sudo` at all; as an ordinary user it wraps
every privileged command in one, and `SUDO=` in the environment overrides
that either way.

`NETLINK=yes` runs the same scenarios against the other RPF backend, on
FreeBSD; Linux has only the one and is always netlink.
FreeBSD 13.2 and later answer the lookups `routesock.c` makes over the
routing socket through `netlink(4)` as well, and a tree configured
`--enable-netlink` builds `netlink.c` for them instead, the same file
Linux uses.  Nothing about a running lab betrays which one is in there,
both answer the same lookups, so before asserting anything the lab asks
`pimctl show status` what the daemon was built with and stops if it is
not what was asked for.  `netlink.ko` has to be loadable, for the same
reason as `ip_mroute.ko`.

`SANITIZE=yes` runs the same scenarios against a pimd built with
AddressSanitizer and UndefinedBehaviorSanitizer, and fails a scenario
whose daemons reported anything, whatever its assertions found.  Build
that tree separately and point `PIMD_SRC` at it:

    ./configure --prefix= CFLAGS="-g -O1 -fsanitize=address,undefined \
        -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined"
    SANITIZE=yes PIMD_SRC=/path/to/that/tree ./test/lab.sh -j 10 run all

The lab does not build it, and does not take the tree on trust either: it
asks the binary for a sanitizer runtime and stops if there is none.  The
reports are read out of each daemon's own log, where the runtimes print
them on their default stderr: no `log_path` is set, because the
unprivileged half is `chroot()`ed into a directory it cannot write, and a
runtime told to write a path it cannot create dies *instead of* printing
the report.  The log is read whatever the assertions found, because the
two sanitizers behave differently -- ASan stops the daemon at its first
error, which the assertions notice by themselves, while UBSan prints and
carries on, so its findings would leave with the work directory of a
scenario that passed.  The chroot also keeps the runtime from running the
symbolizer, so frames from that half come back as addresses;
`SAN_NO_PRIVSEP=yes` trades the split for a readable trace.  Leak
checking is off, ASan turning it on at exit on Linux: what leaks in a
daemon being torn down is a hunt of its own.
`SAN_ASAN_OPTIONS=detect_leaks=1 SAN_NO_PRIVSEP=yes` asks for it anyway,
both of them: the seccomp filter of the unprivileged half kills
LeakSanitizer before it can report.

Both sanitizers slow a router down, so a scenario measuring a timer can
want a smaller `-j` than the same run without them.

What makes a box a router of its own, per system: on FreeBSD
`sys/netinet/ip_mroute.c` is fully VNET-ized, so each vnet jail owns a
private forwarding cache and vif table, and `prison_priv_check()` grants
`PRIV_NETINET_MROUTE`, `PRIV_NETINET_RAW` and `PRIV_NET_BPF` to jails
with their own network stack, so pimd's raw sockets and `MRT_INIT` work
inside one.  On Linux a network namespace owns the same three things,
and `ip netns` names it so it outlives the command that made it.

The scenarios never reach either host directly.  Everything that builds a
box, runs a command in one, changes an interface or a route under it, or
reads the kernel's multicast state back is a function of the backend:
`test/lab-freebsd.sh` or `test/lab-linux.sh`, one set of the same names,
sourced by `lab.sh` on the strength of `uname -s`.  Each file's header
lists them, and a fact a scenario asserts that differs by kernel is a
variable there too — the loopback's name, and what the kernel hands pimd
of a data Register.

Most scenarios share one topology, a chain of three routers with an end
device at each end; the ones that do not say so below.  Unicast routing
is static on purpose — a static route carries a metric of its own, which
`route change -metric` moves and pimd reads back out of the kernel for
its Asserts, so a routing daemon here would only add a dependency and a
second thing to debug.  The metric preference beside it is the
`distance` in `pimd.conf` by default; `assert-preference rib` derives it
from the protocol that installed the route instead, on a build that reads
routes over netlink, and `shared-lan` step 13 moves it that way on Linux
by labelling a static route with another protocol.  That was deviation
**M4** in `doc/rfc7761-compliance.md`, and it is fixed.

An assertion that reproduces a known deviation reports **KNOWN** through
`xfail()` instead of failing the run, and turns into an `ok` the day
pimd starts doing the right thing.  None is live now: every one written
so far reports `ok` and stays as a tripwire, so a **KNOWN** line in a run
is a regression, not an expected result.

Scenarios run in parallel, several labs at a time — `-s` and `-j` below.

| Scenario              | Time | What only this one covers |
|-----------------------|------|---------------------------|
| `rpt`                 | ~4.5m | The baseline: the receiver joins and traffic has to arrive over the shared tree.  Also the only scenario where both elections are contested — R1 wins the BSR on the higher priority and loses the RP on the higher number, so a Cand-RP-Adv travels to a BSR elsewhere and comes back in its Bootstrap — and the only one that starts a stream into a group nobody has joined yet and joins it afterwards ([issue #192][192]). |
| `solo`                | ~50s | One router in every role at once: DR for the source, BSR, RP, and last hop router for a receiver on its other LAN.  The only scenario with a single PIM router, so the only one that reaches what a DR does when it is its own RP — register to nobody and forward down the shared tree itself.  It is also where `pimctl -j` is asserted, every table of it being non-empty by the time the last step runs: each command's reply has to parse as JSON, the text table beside it must not (the control), and the two renderings of each table are compared row by row and field by field -- same number of rows, same values in the same order, with a few seconds' tolerance on a timer and an uptime compared by its shape -- with two different tables as the control for that. Measured against a build whose text writer drops its last column: eight of the nine tables report it, the ninth being the neighbour table, which is empty here and is compared in `crafted` step 29 instead, where a neighbour has an Address List. |
| `scale`               | ~25s | Not an assertion about behaviour but a measurement: a DR is made to hold ten thousand (S,G), one packet per group from `mflood` so that what is built is the table and not a packet rate.  What it reads back is what that size costs — the ageing pass the daemon times for itself (`Route ageing usec` in `show status`), the wall time of the build and of `show mrt`, and the kernel MFC, empty because no group has a member.  The numbers are printed and bounded loosely rather than gated, the way the coverage job reports; the two `doc/TODO.org` entries they answer carry them with the date. |
| `keepalive`           | ~4.5m | An (S,G) with an empty outgoing interface list, kept alive while its source sends — [issue #251][251].  Runs long on purpose, it has to outlive `PIM_DATA_TIMEOUT` (210s). |
| `privsep`             | ~3m  | About the daemon's own two halves rather than PIM: the process holding root is not the one parsing the wire, neither half takes the other down when the socketpair fills (step 2b), `show status` and the kernel agree on user, sandbox and `chroot()`, a SIGHUP rebuilds every VIF from descriptors the parent hands back, and a child killed with SIGSYS takes the parent with it, exiting 1.  `--no-privsep` is the control.  On the chain, not on `solo`: a sandbox that forbids sending passes a lone router. |
| `rp-lasthop`          | ~60s | The RP *is* the last hop router for the only receiver — [issue #243][243].  Every other scenario keeps those two roles on separate routers, so the RP there never has a directly connected member. |
| `rp-offpath`          | ~50s | The only topology that is not a chain.  A triangle puts the RP off the path the traffic takes once the SPT is up, so the shared tree and the shortest path tree leave a router by different interfaces, and the last hop router is directly connected to the BSR — [issue #211][211]. |
| `gif-tunnel`          | ~50s | Two PIM routers either side of a plain unicast transit router, joined by a `gif` tunnel.  A gif is `IFF_POINTOPOINT`, so this is the only scenario reaching the point-to-point branch of `config_vifs_from_kernel()`. |
| `gif-tunnel-staticrp` | ~95s | The same tunnel with a static `rp-address` instead of an elected RP.  A different code path, not another route to the same state: `my_cand_rp_address` is only ever set while parsing `cand_rp`, so with a static RP the router that *is* the RP answers "no" to every internal test of whether it is. |
| `shared-lan`          | ~85s | Five routers over two bridges, three of them on one segment.  The only scenario with more than one PIM router on a link, so the only one where DR election, IGMP querier election and the assert election run at all.  Also the only one that gives two routers different route metrics, so an assert is decided by the routing table (step 12, `route change -metric`, FreeBSD 16 and later or Linux), and on Linux by the metric preference `assert-preference rib` derives (step 13).  Its addresses put the DR and the querier on different routers, the two elections taking opposite ends of the address range. |
| `shared-lan-spt`      | ~50s | The same LAN with the last hop router allowed onto the SPT, which by RFC 7761 4.6.1 must decide the assert on the RPT bit before either address is looked at.  Holds the first `xfail()` written — pimd took the bit straight from `MRTF_RP` and lost a comparison it should have won.  Now reports `ok`, fixed in `4cb79f1`. |
| `assert-recover`      | ~45s | The same LAN, and the only scenario about how a router *leaves* the assert state: the winner's pimd restarted so the loser meets a new GenID, the winner renumbered downwards, and (step 9) the downstream router's route to the RP moved onto a link of its own at a worse metric, so that only "RPF_interface stops being I" can end its Loser state (M18). |
| `igmp-compat`         | ~2m  | The versions of IGMP, on the same LAN: an interface pinned to v2 with `phyint ... igmpv2` beside a v3 querier, one group each at v1, v2 and v3 from `igmpv3 -v`, the climb back out of an older mode, the leaves, and (step 8) `igmp-accept-groups` refusing a group one router's list does not name while a router with no list holds it. |
| `bsr-elect`           | ~3.5m | The only scenario with two Candidate-BSRs, so the RFC 5059 sec. 3.1 election is made by two pimds only here; also what a dead BSR costs, a priority per group range in the Candidate-RP-Advertisement (step 4b), `rp-set-limit` and a bounded Bootstrap against a 10200-range flood (step 7), and `crp-accept-from` / `crp-accept-group` (step 8). |
| `passive`             | ~3m  | `phyint ... passive`: R3 runs IGMP on its receiver link and puts no PIM on it, no Hello over two periods and no adjacency with a crafted one, its link to R2 the control, and the receiver behind it served all the same, which is what separates passive from disabled. |
| `ssm`                 | ~55s | IGMPv3 (S,G) membership on the last hop router: two sources reported for one group, one blocked, the survivor ageing out once the reports stop, a report with more sources than pimd keeps, all the sources left at once, and a leave another member answers. |
| `ssm-range`           | ~5s  | The SSM range moved off 232.0.0.0/8 by `ssm-range` in `pimd.conf` — [issue #185][185].  The configured range *replaces* the default, like Cisco's, so both halves are asserted at once: a group in the new range becomes source specific and one in 232/8 stops being. |
| `alias`               | ~75s | An interface carrying a second address, on a subnet of its own, with the sender on that second subnet.  The only scenario reaching the alias branch of `config_vifs_from_kernel()`.  It runs on both systems, but only on FreeBSD is it the whole story: there a dropped alias means the DR does not believe the sender is on its LAN and never registers it.  Its last step reads state that exists only while somebody is a member -- the `(S,G)` the RP's Join built -- so the receiver stays up until that step has read it, and both halves of it poll: a machine slow enough to spend a Keepalive Timer on the steps between would otherwise read a source that is back to being register encapsulated and call it a missing Join, which is how it failed once on the FreeBSD CI VM and never here. |
| `altnet`              | ~3m   | The two `phyint` keywords about addresses: `altnet`, a subnet with no address on the link, in its three forms and five wrong ones, and `scoped`, the RFC 2365 boundary, held per interface (step 6b), in both directions, and at every place an MFC entry reaches the kernel (step 6c), with a second receiver LAN so one router has two oifs for a group (step 6d). |
| `ecmp`                | ~2m  | A diamond: R3 has two equal next hops towards the sources and the RP.  A route change reaching every group of a source (step 3), `multipath` sharing 16 sources over both routers with the kernel's own choice as its control, each Join read off the router it went to, a router that stops speaking PIM losing its sources to the other while the route still names it (step 6), and traffic across both. |
| `bfd`                 | ~2m  | The same diamond, with BFD between R3 and R4: R4's pimd is killed and its sources are on R2 within 5 s, while R1, without BFD, still lists it.  R2 runs none and is kept, a forged packet is refused at a TTL of 254 and believed at 255 (`test/bfdsend.c`), and the callouts the sessions cost are counted (step 5). |
| `ifnew`               | ~20s | An interface that appears under a running pimd: it becomes a VIF, takes a `phyint` line written before it existed, resolves `bsr-candidate` and `rp-candidate` lines that named it (`Pending` in `show status` until then), and keeps its slot when it goes and comes back. |
| `ifgone`              | ~30s | An interface destroyed under a running pimd — [issue #218][218].  FreeBSD answers `ENXIO` where Linux answers `ENODEV`, and `check_vif_state()` used to know only the Linux one.  Also asks the link that survived what groups it is still a member of, which is where the leave for the one that went used to take them. |
| `renumber`            | ~30s | The counterpart: the interface stays and its address moves, inside its own subnet.  Asserts that pimd notices, takes the VIF out of service and back in, that the neighbour on the far side sees the new address without waiting for a periodic Hello, and that neither link lost a group membership on the way — a neighbour outlives the membership that feeds it, so it has to be asked for separately. |
| `rp-nbr-gone`         | ~25s | What an RP entry holds after the link it reached the RP by has gone: `set_incoming()` used to leave the freed neighbour behind and every new (\*,G) of that RP inherited it.  A plain build passes with the bug in place, so the verdict is `SANITIZE=yes`. |
| `register-filter`     | ~95s | `register-accept-from`, RFC 7761 sec. 6.2, from both sides: a prefix that does not cover the DR's address and then one that does, told apart by the Register-Stop and the DR's Register-Suppression timer, since the kernel decapsulates before pimd sees the Register (A3). |
| `crafted`             | ~28m | The only scenario whose messages pimd did not build: `pimsend` drives the parsers with every packet format rule of `doc/rfc7761-compliance.md`, the SSM rules, the Join/Prune, Assert and (S,G,rpt) machines step by step, Bootstraps from strangers and `accept-nbr-from`, each refusal beside a positive control.  `CRAFT_STEPS="7t 9b"` runs only those steps. |
| `fuzz`                | ~10s | The same sender and topology, with five hundred `pimsend -x` mutants of every type from a fixed seed: the only test that puts a fuzzer's question to a *running* daemon.  The verdict is the sanitizers under `SANITIZE=yes`, liveness, neighbours and the RP set without them. |
| `static-rp`           | ~35s | The only scenario with an `rp-address` beside the BSR's RP set: the configured RP used to be deleted by the first Bootstrap for the same prefix, and stay gone until a SIGHUP. |
| `autorp`              | ~2.5m | Auto-RP with ED1 playing the mapping agent through `test/autorp`, so the parser meets messages pimd did not write: `autorp accept-from`, negative prefixes, a configured RP against a mapping, an RP shared with a Bootstrap, a holdtime of 0, ageing, `autorp-limit` and a reload. |
| `autorp-agent`        | ~30s | The same protocol with pimd in every role: R1 announces, R2 is the mapping agent, R3 learns the RP, and the sec. 3.2 rules are read off the listener, including a second agent on a lower address falling silent. |
| `autorp-listener`     | ~2m  | The only one where the mapping agent is not adjacent to the RP, so nothing resolves until `autorp listener` is turned on midway; the first half is the control.  Also what a relay must not do: send back out of the arrival interface, or pass on what its `autorp accept-from` refuses (step 7). |
| `anycast`             | ~5m  | RFC 4610 Anycast-RP: R2 and R3 hold the same RP address on `lo0` and copy each other Registers (Null-Registers on FreeBSD), the copy budget under a `pimsend -c` burst (step 10), and `register-sg-limit` (step 11). |
| `anycast-dr`          | ~2m  | The same set moved so that R1 is the RP and the DR of the source at once and registers it to R3 itself, and must not let a member's Register-Stop arm the suppression timer of an entry it is not registering (step 9). |
| `jp-pack`             | ~85s | The only Join/Prune larger than one message holds: a (\*,G) with 90 sources pruned off the shared tree, of which R1's periodic Join(\*,G) has to carry the numerically smallest 63, RFC 7761 sec. 4.9.5.2 (M9). |
| `mtrace`              | ~35s | The only one that asks `src/trace.c` anything, through `test/mtquery.c`: an mrinfo request to R2 and an mtrace query passed hop by hop through all three routers, the answer read off a capture on FreeBSD. |
| `soak`                | 1h   | Not in `run all`: churn in 300s cycles (joins, leaves, 1000 (S,G) built and aged, reloads, restarts) with a sample per cycle into a CSV; fails on a death, a lost neighbour, a table not back to empty, or a descriptor count that grew.  `SOAK_SECONDS` for longer. |

Set `DEBUG` at the top of the script for pimd logs; each router's log
and control socket land in `/tmp/pimd-test`, or `/tmp/pimd-testN` for a
lab started with `-s N`.

### Several labs at once

`-s SLOT`, 0 to 31, picks which lab an invocation is.  Everything the lab
puts on the host carries the slot — the jails or namespaces (`pimd3_r1`),
the epairs or veths (`epair3101a`), the bridges and the work directory
(`/tmp/pimd-test3`) — so labs in different slots cannot see, or tear
down, each other:

    sh test/lab.sh -s 1 start shared-lan    # one lab
    sh test/lab.sh -s 2 start rp-offpath    # another, beside it
    sh test/lab.sh -s 1 stop                # just that one

The addresses inside the boxes are the same in every slot and can be: a
vnet jail, like a network namespace, has an interface namespace, a
routing table and a multicast forwarding cache of its own.  What the
slots share, on FreeBSD only, is `net.inet.ip.mcast.loop`, which is not
VNET-ized, so they hold it between them under a lock and the last one to
stop puts the host value back — `freebsd-interop.sh` takes part in the
same count.  Linux needs no such thing: its equivalent is a socket
option, not a host-wide sysctl.

`-j JOBS` runs several scenarios at a time, one slot each, and prints
each one's output whole when it ends rather than interleaving them:

    sh test/lab.sh -j 4 run all
    sh test/lab.sh -j 3 run shared-lan shared-lan-spt assert-recover

`-j N run all` walks the scenarios longest first, so `crafted` starts at
once rather than last.  Measured on a 16-core FreeBSD 16 host
(2026-12-13): `-j 14` 28m52s, against the 80 minutes the per-scenario
times above add up to, which are from that same run and within a few
seconds of each scenario run alone.  `crafted` is a floor no job count
moves: at 28 minutes it outlasts the 52 minutes of every other scenario
shared out between as few as three slots, so `-j 4` ends at the same
point as `-j 14`, and only below that does the job count matter.

Every assertion here is a poll against a timeout, so a slower lab can
fail an assertion rather than merely take longer.  Measured on a 16-core
host, though, what a pool costs is not load: fourteen labs at once is a
load average under one, `-j 14` passed all fourteen scenarios, and a
scenario run alone beside three slots churning labs up and down passed
too.

What a pool does change is which states the scenarios reach, and that has
already paid for itself.  `shared-lan-spt` failed assertion 9 — *both r3
and r4 still forward, no assert settled it* — in all three `-j 4 run all`
runs while passing on its own in any slot, and it was reporting a real
pimd deviation rather than a harness artifact: R3 never set SPTbit for
the source, so it asserted as an RPT forwarder, the two `MRTF_SPT` guards
in `assert_machine()` had each router decline the other's Assert, and the
LAN was left with two forwarders permanently.  The pool is what leaves a
router the Assert loser on its own RPF interface often enough to reach
that state; a sequential run never provoked it.  Fixed in `076343d` —
`update_sptbit()` asks the shared tree's olist now, not whether a `(*,G)`
entry exists — and `-j 4 run all` has been 14 of 14 since.  Run the pool
for that, not despite it.  `rp-lasthop` failed once in four runs and has
not repeated.


The FRR interoperability lab
----------------------------

    sudo test/frr-interop.sh run all          # or: run frr-rp
    sudo test/frr-interop.sh -j 3 run all     # three at a time, a slot each

`frr-interop.sh` is the cheap half of the idea the vEOS lab is the
expensive half of.  It builds the same chain of boxes `lab.sh` does — vnet
jails on FreeBSD, named network namespaces on Linux, through the very same
`lab-freebsd.sh` and `lab-linux.sh` — and runs FRR's `zebra` and `pimd` in
the middle box instead of the pimd under test:

    ED1 --- R1 --- R2 --- R3 --- ED2          R2 is FRR
                   |
      pimd-rp adds +--- ED4

Three scenarios, and the first two are each other's mirror.  Who writes a
message and who parses it is the whole difference, because a parser that is
wrong in the same way as its own encoder passes one of them and fails the
other:

| Scenario  | Who is what | What only this one can see |
|-----------|-------------|----------------------------|
| `frr-rp`  | R1 is the BSR, FRR the Candidate-RP and so the RP | FRR's Candidate-RP-Advertisement parsed by pimd's BSR; pimd's Bootstrap parsed by FRR *and flooded on*, which is the only way R3 two hops away can hold the RP set; pimd's Register decapsulated by FRR; FRR's Register-Stop obeyed by pimd; BFD with FRR's bfdd, each side stopped in turn and missed by the other within seconds |
| `pimd-rp` | FRR is the BSR, R1 the Candidate-RP and the RP; FRR is the first and last hop router for a LAN of its own | pimd's Candidate-RP-Advertisement parsed by FRR's BSR; FRR's Bootstrap parsed by pimd; FRR's `(*,G)` Join believed by pimd; FRR's Register decapsulated by pimd; pimd's Register-Stop obeyed by FRR |
| `autorp`  | No BSR anywhere; each side announces and each side plays mapping agent in turn | Auto-RP, in both directions: pimd's Announcement resolved by FRR's agent and FRR's Discovery read back by pimd, then the roles swapped.  pimd's Auto-RP code is the newest wire format in this tree and this is the only parser for it that is not its own |

The two BSR scenarios end in traffic — `mping` from one end device to the
other, counted in replies — so a table that agrees while nothing forwards
is still a failure.  `autorp` does not, and cannot: sec. 3.3 of the
Auto-RP draft floods the two well-known groups hop by hop and neither
daemon floods them.  pimd sends its own out of every PIM interface, FRR
sends its Discovery out of the one link its source address is on, so
between them they cover one link and R3 learns nothing.  That is asserted
by not being asserted on, and written down in the script header.

Roles are the way they are for a reason found here: an FRR that is itself
the BSR never puts its own Candidate-RP into the Bootstrap it originates —
its candidate-RP database stays empty, nothing goes on the wire, and the
Bootstrap carries no RP at all.  The same FRR sends a correct
Advertisement to somebody else's BSR, and as BSR takes one from pimd and
floods it.  So each scenario gives the two daemons the roles that work,
which is also the pairing that tests the most: every Bootstrap here
carries an RP the *other* implementation wrote the Advertisement for.

Requirements: root, a built pimd tree, and FRR with its pimd daemon —
`net/frr10` on FreeBSD, the `frr` package on Debian and Ubuntu.  The
daemons are found under `/usr/local/lib/frr` or `/usr/lib/frr`, or
`$FRR_LIB`, and they run as the packaged user: FRR's `privs_init()` exits
when the user it runs as is not in the vty group, so running them as root
is not an option and the lab does not try.  Each slot keeps its FRR state
in a pathspace of its own (`-N`) under `/var/run/frr`, which is what lets
`-s` and `-j` work the way they do in the other labs.

On Ubuntu that pathspace is what AppArmor is about to refuse: the profile
the `frr` package ships grants FRR's pimd exactly `@{run}/frr/<daemon>.pid`
and `.vty`, no subdirectory, and a denied daemon looks exactly like a
crashed one.  The lab checks for it before building anything and prints
the override the profile itself points at:

    printf '@{run}/frr/*/ rw,\n@{run}/frr/** rwk,\n' | sudo tee /etc/apparmor.d/local/pimd
    sudo apparmor_parser -r /etc/apparmor.d/pimd

It is not applied automatically: a test script that edits the host's
mandatory access control policy behind your back is worse than one that
stops and tells you which two commands to run.


The IPv6 lab
------------

```sh
sudo sh test/lab6.sh run all            # or run chain ssm ...
sudo sh test/lab6.sh -s 3 run mld       # in a slot of its own
sudo sh test/lab6.sh start chain        # leave it up; then stop
```

One script with both system backends in it, `mcast6.c` for the hosts (a
sender, a receiver, and one MLD message of any kind), and `SANITIZE=yes` as
in `lab.sh`.  `SAN_LEAKS=yes` beside it asks for a leak report when each
`pim6d` exits, on Linux: one process per router then, except in `privsep`,
which is not checked.  A scenario that fails keeps its work directory as
`/tmp/pimd-lab6.SLOT.SCENARIO.failed`.

| Scenario     | What it is about |
|--------------|------------------|
| `chain`      | Bootstrap, a membership, Registers and the switch to the source tree, and a source on the RP's own link |
| `shared-lan` | Three routers on a LAN: DR and querier election, an Assert, and the winner dying |
| `ssm`        | (S,G) state from an MLDv2 source list, the reports that make no sense for the range, leaves, with and without another member, and a router that stops removing its kernel entries |
| `mld`        | Queries of both versions on the wire, joins and leaves of both, what is refused, `mld-accept-groups`, and a full size packet in a Register |
| `anycast`    | An RFC 4610 set, with the two routers that do not know each other as its control |
| `bfd`        | A neighbor lost within seconds, over link-local addresses |
| `embedded-rp` | An RP read off the group address alone (RFC 3956): over an `rp-address`, not for an address no router may use, and r2 not being the RP where its `rp-address` does not cover the group; reloads with such groups held, `accept-group` and `disable`; a Bootstrap taken beside them, sent to all and unicast to a router that comes up, and not carrying them |
| `embedded-limit` | ~5m, `embedded-rp-limit`: the range past it refused at the last hop and at the DR, not at the RP, and served once another is free; an RP address that becomes the router's own |
| `too-big`    | A packet too large for a Register: the ICMPv6 Packet Too Big its source gets, on the MTU of r1's own link, of one r1 learns about, and of an Anycast-RP member's path, and what is small enough arriving |
| `renumber`   | The source's network, the links' addresses, a link-local address, and an interface that goes and comes back |
| `privsep`    | Which user the unprivileged half runs as, a reload, and `--no-privsep` |
| `frr-rp`, `pim6d-rp` | FRR as BSR and RP, then as first and last hop router, skipped where `/usr/lib/frr/pim6d` is not there |
| `frr-embedded` | Embedded RPs and nothing else, skipped likewise: FRR as the RP, then r1 as the RP with FRR the last and the first hop router |

On FreeBSD the kernel drops an MLDv1 report before any daemon sees it, a
report being sent to the group it is about, so `mld` skips the step about one.


The Arista vEOS interoperability lab
------------------------------------

    sh test/freebsd-interop.sh -i ~/vEOS64-lab-4.36.1F.qcow2 run all
    sh test/freebsd-interop.sh -i ~/vEOS.qcow2 run pimd-rp     # one of them
    sh test/freebsd-interop.sh -i ~/vEOS.qcow2 start assert-lan # leave it up
    sh test/freebsd-interop.sh stop                            # no image needed

    sh test/freebsd-interop.sh -i ~/vEOS.qcow2 -j 3 run all    # three at a time
    sh test/freebsd-interop.sh -i ~/vEOS.qcow2 -s 2 run pimd-rp  # in slot 2

`-i` names the vEOS-lab qcow2 image, and there is no default: it is a
licensed Arista download that cannot ship with this tree, so where it
lives is yours to say.  `$VEOS_QCOW` works instead of the flag.

### Getting the image

One file, from the *Software Download* area of [arista.com][arista-dl],
under **vEOS-lab**.  It needs an Arista account, which is free to
register; the vEOS-lab licence covers lab and evaluation use, which is
what this is.

| | |
|---|---|
| File          | `vEOS64-lab-<version>.qcow2`, e.g. `vEOS64-lab-4.36.1F.qcow2` |
| Tested with   | 4.36.1F, x86_64, ~620 MiB compressed and 4 GiB raw |
| Also on offer | `Aboot-veos-serial-<version>.iso` — **not needed here** |

The Aboot ISO is the bootloader every other hypervisor pairs with the
image, and it is deliberately unused: its `kexec` into the EOS kernel
does not survive bhyve, so `veos-bhyve.sh` reads the kernel and initrd
straight out of `vEOS-lab.swi` on the image's own flash partition and
boots them with `grub-bhyve`.  Downloading it does no harm, but nothing
will read it.

Nothing else is version-specific by design, but the EOS CLI is: the
assertions parse `show ip pim interface`, `show ip mroute`, `show ip pim
rp detail` and `show ip pim bsr`, and the configuration uses the
`router pim sparse-mode` / `router pim bsr` syntax of EOS 4.3x.  A much
older or newer release may want the parsers in `eos_*()` adjusting.

This is the only test with an implementation on the wire whose source
nobody here can read; the FRR lab above is the other one with a second
implementation at all.  Everything else here has pimd at both ends of
every exchange, which answers "does pimd still do what it did yesterday"
and never "does pimd do what the RFC says".  Bootstrap and
Candidate-RP-Advertisement are the worst case: pimd both writes them
(`src/pim_encode.c`) and reads them (`src/pim_parse.c`), and outside the
two interoperability labs nothing else ever has.

Two pimd routers run in vnet jails and an Arista vEOS runs under bhyve
between them, over host bridges — one end of each middle link is a bhyve
tap and the other is a jail, and a bridge is the only thing that joins
the two.  What the Arista believes is read over eAPI, so those
assertions are the switch's own view of the exchange rather than an
inference from pimd's logs.

Five scenarios.  The first two are each other's mirror, and running both
is the point: a parser that is wrong in the same way as its encoder
passes one and fails the other.  The other three each take one exchange
another pimd would never put to pimd: the assert election, a
Join(S,G,rpt) override, and Anycast-RP.

| Scenario     | Time | Roles                                      | What it covers |
|--------------|------|---------------------------------------------|------------------|
| `arista-rp`  | ~2m  | Arista is BSR, RP and the router in the middle; R1 is first hop, R3 last hop. | pimd parses a Bootstrap and Candidate-RP-Advertisement written by EOS; EOS has to believe pimd's (\*,G) Join and decapsulate its Register.  DR election is asserted on two links and from both sides, pimd losing one and winning the other.  BFD on the link to R1, each side stopped in turn and missed by the other. |
| `pimd-rp`    | ~2m  | R1 is BSR and RP; the Arista is first *and* last hop router, for a LAN of its own. | The mirror of the above.  EOS parses pimd's Bootstrap — address, priority and hash mask length asserted separately — R3 has to learn the same RP set *through* the Arista, and pimd has to believe an EOS-built Join and decapsulate an EOS Register, then get off the register vif and have its Register-Stop honoured. |
| `assert-lan` | ~12.5m | Three PIM routers share one segment: pimd's R3 and the Arista contend on it, pimd's R5 is downstream. | The assert election, on a topology of its own.  See below — written to reach code no other test executes, and it found the deviation that kept it from doing so. |
| `rpt-override` | ~2.5m | `arista-rp`'s chain plus X3, a `pimsend` box on the link between the Arista and R3, which is held on the shared tree. | Whether EOS honours pimd's Join(S,G,rpt): X3 prunes the source off the shared tree at the Arista and R3 has to override inside the J/P_Override_Interval.  Read off R3's kernel packet counters and a capture on X3, with R3's pimd stopped as the control. |
| `anycast`    | ~6.5m | `pimd-rp`'s topology; the Arista and R3 form an RFC 4610 Anycast-RP set. | Both directions, each exchange beside its control: EOS's copy and its own-source Register believed by pimd, pimd's own-source Register, Register-Stop, data and Null-Register copies believed by EOS.  EOS's member address has to be a /32 on a loopback, or it takes the set and never acts on it. |

### `assert-lan`: what it was for, and what it found

When this scenario was written pimd's assert metric preference was a
configured constant, not the routing protocol's administrative distance
(deviation **M4** in `doc/rfc7761-compliance.md`), and the metric beside
it a constant too.  Between two pimds every router on a LAN therefore
advertised the *same* numbers: `compare_metrics()` tied and the address
decided, so the two metric comparisons RFC 7761 sec. 4.6.1 runs before
that tiebreak were dead code in every test here, and the encoding of
those fields (sec. 4.9.6) was only ever read by the code that wrote it.
EOS fills both from its own RIB, so this was the one LAN in the tree
where they could hold unequal numbers.  Both are fixed now: the metric
is the routing table's, which `shared-lan` moves, and the preference is
too where a `pimd.conf` says `assert-preference rib` and the build reads
routes over netlink.  The `rib` sub-case below is the only place a
*derived* pimd preference meets a foreign implementation's.

They did not at first, and that was the finding.  pimd evaluated SPTbit
only when an upcall reached `update_sptbit()` (`src/route.c`) rather
than on every data packet as sec. 4.2 asks, so R3 never reached the
shortest path tree here and kept asserting from `(*,G)` state with the
RPT bit set, which sec. 4.6.1 compares before either metric.  That was
deviation **M10**, and this scenario is what turned it up.  It is fixed
— `age_routes()` re-runs the check for as long as data is arriving — and
the assertion that reported it stays, as a tripwire: it goes back to
**KNOWN** if R3 ever stops reaching the tree.

So all five sub-cases below compare what they were written to compare:

| Sub-case      | Decided by | Winner | Today |
|---------------|------------|--------|-------|
| `pimd-wins`   | `metric_preference`, pimd's lower | pimd | asserted |
| `arista-wins` | `metric_preference`, the Arista's lower | Arista | asserted |
| `rib`         | `metric_preference`, pimd's derived from its static route (1) against the Arista's 100, where the number in its `pimd.conf` would lose | pimd | asserted; skipped on a routing socket build |
| `tiebreak`    | all three equal, so the address | Arista (higher) | asserted |
| `rpt-bit`     | `rpt_bit_flag`, with pimd given the *better* preference so only the bit can decide | Arista | asserted |

`rpt-bit` is the one that needs no SPT: it wants pimd held on the shared
tree, which `spt-threshold infinity` on both pimd routers does, and the
Arista has to win on the bit despite pimd advertising the better
preference.

What the scenario asserts, then, is DR and IGMP querier election on a
segment shared with a foreign implementation (won by different routers,
agreed by both ends), the RP set learned through it, all five sub-cases
of the election, and the two halves of deviation **M3**.

Those two cover what a conformant peer does that another pimd never
would.  M3 is fixed -- the assert state is per interface, with a timer
of its own -- and both now report `ok`, staying as tripwires:

- **AssertCancel** (sec. 4.6.4).  The winner sends an Assert with an
  infinite metric when it stops forwarding, so losers return to NoInfo
  at once.  pimd used to send none and ignore one; here the Arista sends
  it and pimd has to act on it.
- **Winner resends** (sec. 4.6.1).  The winner rearms at
  `Assert_Time - Assert_Override_Interval` and resends.  pimd used to arm
  nothing, so at `Assert_Time` the Arista returned to NoInfo, resumed
  forwarding, and the LAN carried every packet twice until pimd noticed
  the duplicate and asserted afresh.

The second one is why the scenario is slow, and why it polls across the
whole `Assert_Time` crossing instead of sampling once at the end: the
re-election takes one data packet, so a single late reading finds the
Arista off the LAN again and is indistinguishable from a winner that
refreshed properly.  The deviation was the *window*, not the state either
side of it.  `AL_SKIP_RESEND=yes` leaves this case out of a quick run.

ED6 hangs off R3 so that R3 is a last hop router in its own right.  That
is what makes the metric sub-cases readable: R3 plainly meets the
sec. 4.2 conditions — traffic on `RPF_interface(S)`, a non-empty
outgoing list, `RPF'(S,G) == RPF'(*,G)` — and reaches the tree off its
own traffic rather than waiting for an (S,G) Join from R5.  Without it
the contested LAN is R3's only outgoing interface, and losing an assert
empties the list, which leaves `JoinDesired(S,G)` false and no way back
onto the tree — M10 tangled up with M3.

Requirements, on top of `lab.sh`'s: `bhyve` with a VIMAGE
kernel, `sysutils/grub2-bhyve`, `emulators/qemu-tools`,
`sysutils/e2fsprogs`, `python3` (eAPI is JSON), and the image named by
`-i` above.

`-s SLOT` and `-j JOBS` work as they do in `lab.sh`, and name
the same things apart plus the taps, the bhyve VM (`veos2`) and the
management subnet eAPI is reached over (`172.20.2.0/24`).  What bounds
`-j` here is not cores: each scenario boots a vEOS of its own, 4 GiB of
guest memory and a converted 4 GiB disk apiece.

`lab.sh` must not be up **in the same slot** — the two labs use
the same 10.0.0.0/8 addresses inside their jails, and `check_req()` says
so on startup — but another slot of it may be, and
`net.inet.ip.mcast.loop` is shared between the two labs the same way it
is shared between slots.

### The VM runner

`veos-bhyve.sh` boots the vEOS and knows nothing about PIM.  The
interoperability lab drives it, and it is useful on its own:

    V=./test/veos-bhyve.sh
    Q=~/vEOS64-lab-4.36.1F.qcow2

    sudo $V -q $Q inject startup-config      # write it onto the guest flash
    sudo $V -q $Q -t tap100:br0 -D start     # boot it detached
    sudo $V console                          # attach to the console
    sudo $V cli 'show ip pim neighbor'       # or ask it over eAPI
    sudo $V -q $Q cloudinit startup-config   # the config-drive way instead
    sudo $V stop

It is `bash`, not `sh`, and every subcommand needs root.  `-q` names the
image and is needed only by the three that touch the disk — `start`,
`inject` and `cloudinit`; `stop`, `console`, `status` and `cli` do not
care where it lives.

`-n` names the VM, and several can run at once: everything belonging to
one — the raw disk converted from the qcow2, the kernel and initrd taken
out of it, the grub files, the console device, the pid file — is kept in
`$WORK/<name>`, or named after it.  Two guests cannot share a disk image
(each writes its own startup-config onto the flash, and bhyve opens it
read-write), so a new VM name converts a 4 GiB image of its own on first
boot.  A tree converted by an older version of the script has an unused
`~/veos-bhyve/<image>.raw` one level up, and can delete it.

Its header documents what booting a vEOS under bhyve actually takes, all
of it learned the hard way: the disk holds no bootloader and the kexec
Aboot would do does not survive bhyve, so the kernel and initrd are
loaded out of the SWI by `grub-bhyve`; the initrd's `flashrom` probe
faults the VM and is stubbed out; bhyve exits when the guest reboots, so
the VM runs in a restart loop; and a fresh image boots into Zero Touch
Provisioning, out of which there are two ways — a `startup-config`
written onto the guest ext4 with `debugfs`, or the vendor's
`ARISTA_CONFIG_DRIVE` day0 path, which does work under bhyve once
`EosCloudInit` is told which platform it is on.


What any of it reaches
----------------------

    ./configure --enable-coverage --enable-test CFLAGS="-O0 -g"
    make
    test/coverage.sh reset
    sudo env COVERAGE=yes sh test/lab.sh -j 4 run all
    test/coverage.sh -n lab report

`coverage.sh` runs nothing itself: it reads the counters a run left
behind in a `--enable-coverage` tree and prints a table sorted by
unreached lines, with the ranges per file beside it, which is what says
whether a file at 40% is half a parser nobody drives or one large error
path.  Two runs and two builds — the lab above, and the committed fuzz
corpus through `make check` — because `--enable-fuzz` implies
`--disable-exit-on-error` and a daemon that carries on past
`logit(LOG_ERR)` is not the daemon the lab asserts against.

`doc/README-coverage.md` has the rest, and in particular the three
things the number cannot see: the unprivileged half of a separated
daemon (hence `--no-privsep` under `COVERAGE=yes`), a daemon SIGKILLed
on purpose, and whichever of `routesock.c` and `netlink.c` the measuring
host does not compile.  `.github/workflows/coverage.yml` is the weekly
run of both.


The CBMC proofs
---------------

    sh test/cbmc/run.sh            # pkg install cbmc, or apt-get install cbmc

Everything else here tries inputs; `cbmc(1)` proves a property for every
input up to a bound, over the code as it is compiled.  Each harness in
`test/cbmc/` takes one file of `src/` that reads no global, and the
files were split so that there would be such files:

| Harness       | Proves                                                    |
|---------------|-----------------------------------------------------------|
| `autorp.c`, `pim.c`, `igmp.c` | the decoders of `src/autorp_parse.c`, `src/pim_parse.c` and `src/igmp_parse.c` read nothing past the message and keep their contracts, for every message |
| `bfd.c`       | `src/bfd_parse.c`: a BFD packet is taken exactly when RFC 5880 sec. 6.8.6 has it, one pimd writes is read back, and the state machine is the pseudo code there |
| `text.c`      | the word and line walkers of `src/text.c` that `pimd.conf` and `pimctl` are read with |
| `encode.c`    | the bounded writer of `src/pim_encode.c`: no put writes past its buffer, and a message that did not fit says so |
| `assert.c`    | `src/pim_assert.c`: the metric comparison is the order of RFC 7761 sec. 4.6.3, and `assert_decide()` and the ordering of the two machines are what sec. 4.6.1 and 4.6.2 describe -- the tables, and the prose that says which kind of Assert each event is |
| `roundtrip.c` | every message `src/pim_encode.c` writes is read back by `src/pim_parse.c`, or by `src/autorp_parse.c` for Auto-RP, field for field |
| `jp.c`        | `src/pim_jp.c`: the downstream Join/Prune machines decide as Figures 2 to 4 of RFC 7761 sec. 4.5 say, cell by cell, the (S,G,rpt) Expiry Timer is set or raised as the prose says, and every state written into an entry's bits is read back |

`run.sh` runs each proof, then each harness against mutants of its
code -- a bound removed, an offset moved, a fix undone -- and fails
unless every mutant fails, printing the property that caught it: a proof
that a broken decoder also passes proves nothing.  Proofs run in
parallel, each under a memory cap (`CBMC_MEM`, 4096 MB) with the job
count bounded by memory, because a proof whose input is too free can
take a whole host's memory before it answers.  It takes a few minutes;
it exits 77 without `cbmc`; the `CBMC proofs` job of
`.github/workflows/ci-linux.yml` runs it on every push.

What it does not cover is everything that keeps state -- the routing
table, the timers, the kernel interface -- and what a round trip cannot
see: a field the encoder and decoder get wrong the same way, which is
what the interoperability labs are for.  `AGENTS.md` has the design of
each proof and the measurements behind the bounds.


Which suite sees what
---------------------

| | lab, on FreeBSD | lab, on Linux | FRR lab | vEOS lab |
|---|---|---|---|---|
| Runs in `make check`        | no  | no  | no | no  |
| Unicast RPF lookups         | `routesock.c`, or `netlink.c` with `NETLINK=yes` | `netlink.c` | either, by system | `routesock.c` |
| Kernel glue                 | BSD `kern.c` | Linux `kern.c` | either, by system | BSD `kern.c` |
| Unicast routing             | static | static | static | static |
| Several PIM routers per link| `shared-lan*` | `shared-lan*` | no | `assert-lan` |
| Assert metrics that differ  | `shared-lan` step 12, FreeBSD 16 and later | `shared-lan` steps 12 and 13 | no | `assert-lan` |
| Point-to-point vifs         | `gif-tunnel*` | `gif-tunnel*`, over ipip | no | no |
| Interfaces changing at runtime | `ifgone`, `renumber` | `ifgone`, `renumber` | no | no |
| One router in every role    | `solo` | `solo` | no | no |
| Auto-RP against another implementation | no | no | `autorp` | no |
| A foreign implementation    | no | no | yes | yes |

A change to the PIM files (`src/pim_*.c`) or `src/route.c` wants the lab on both
systems.  A change to how a message is *encoded* —
Bootstrap, Candidate-RP-Advertisement, Join/Prune, Register, Assert — wants
an interoperability lab too, because those are the only ones that can tell
a wrong encoding from a matching pair of wrong ones: the FRR lab first,
being minutes and a package, and the vEOS lab for anything the two open
source daemons might have read the same way.  A change to a file a CBMC
harness proves -- a decoder, `src/pim_encode.c`, `src/pim_assert.c`,
`src/text.c` -- wants `test/cbmc/run.sh` as well.

[arista-dl]: https://www.arista.com/en/support/software-download
[185]: https://github.com/troglobit/pimd/issues/185
[192]: https://github.com/troglobit/pimd/issues/192
[211]: https://github.com/troglobit/pimd/issues/211
[218]: https://github.com/troglobit/pimd/issues/218
[243]: https://github.com/troglobit/pimd/issues/243
[251]: https://github.com/troglobit/pimd/issues/251
