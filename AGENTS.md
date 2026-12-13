# AGENTS.md

This file provides guidance to AI tools when working with code in this repository.

## Project

pimd is a PIM-SM/SSM multicast routing daemon (RFC 7761/4602/5059) for UNIX, plus the `pimctl` client.
This repository, https://github.com/ocochard/pimd, is where pimd is maintained; it is a fork of
https://github.com/troglobit/pimd, which has none of the work here, so never send a user, a bug
report or a support question there, and never cite its issue tracker as this project's.
Its old issue numbers are still the right citation for a bug that was reported there, spelled
`troglobit/pimd#NNN` as `src/config.c` and `test/lab.sh` already do.
IPv4 only. Version 3.4.0 (`configure.ac`).

The specs themselves are checked into `doc/`, so check behaviour against them rather than from
memory: `rfc7761.txt` is the current PIM-SM standard (STD 83) and the one to cite, `rfc4601.txt`
is the version it obsoletes, `rfc2362.txt` the experimental one much of this code was originally
written to and which several comments still reference by section number, plus `rfc4602.txt` and
`rfc5059.txt` (BSR). Section numbering differs between them, so name the RFC with the section.
For anycast RP: `rfc4610.txt` is anycast RP inside PIM itself, by Registers copied between the RPs,
which is what `anycast-rp` in `pimd.conf` implements; `rfc3618.txt` is MSDP, which pimd does not
implement (its own cross-references to "section 13" and "section 15" mean sec. 10 and sec. 11),
`rfc3446.txt` anycast RP over MSDP, and `rfc4611.txt` the MSDP deployment BCP, where the peer-RPF
relaxations for a network without BGP are.
Two are not about PIM: `rfc1122.txt` (sec. 3.2.1.3) and `rfc6890.txt` are the address rules behind
`inet_valid_host()`, and neither says anything about an RP in particular.

## Build

GNU autotools, `configure` and `Makefile.in` are generated, not in git:

```sh
./autogen.sh                                  # needs autoconf + automake
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var
make                                          # `make V=1` for full command lines
```

`configure` probes a set of warning and hardening flags rather than hardcoding one, since this
builds with gcc and clang on four systems: the ones the compiler takes land in `PIMD_CFLAGS` and
`PIMD_LDFLAGS`, which `src/Makefile.am` and `test/Makefile.am` pick up as `AM_CFLAGS` and
`AM_LDFLAGS`, so `pimd`, `pimctl`, the `lib/` replacements and the test tools all get them. The
configure summary prints what was kept. `--disable-hardening` drops the runtime half
(`_FORTIFY_SOURCE`, stack protector, `-ftrivial-auto-var-init=zero`, PIE, RELRO/BIND_NOW), which a
packager may want; `-fno-strict-aliasing` is in that half but is not optional in spirit, since
`pim.c` and `igmp.c` cast the `char *` receive buffers to `struct ip *` and friends on nearly every
path. `--enable-werror` turns the warnings into errors and is off by default -- a tarball built
with `-Werror` stops building on the next compiler, on a machine where nobody can edit the
Makefile -- and the build jobs of both CI workflows pass it.

`src/` builds every object but `main.c` into a static convenience library, `libpimd.a`, and links
`pimd` from that plus `main.c`; nothing about the binary changes, and the fuzz harnesses of
`test/fuzz/` link the daemon's own objects without a second copy of the source list.

Useful configure flags: `--enable-test` (build `test/` subdir),
`--enable-fuzz` (the fuzz harnesses, see Tests below; implies `--enable-test` and
`--disable-exit-on-error`, and adds `-fsanitize=fuzzer-no-link` to the probed flags),
`--disable-exit-on-error`,
`--enable-netlink` (RPF lookups over `netlink(4)` rather than the routing socket; implied
on Linux, needs FreeBSD 13.2 or later elsewhere).

CI (`.github/workflows/ci-linux.yml`) builds with both gcc and clang using
`./configure --prefix= --enable-test`, then `make check`.

## Tests

`TESTS` is empty unless the tree was configured `--enable-fuzz`, when it holds three entries, the fuzz
corpus replay of `test/fuzz-corpus.sh`, `test/privsep_fds`, which sends messages carrying 0 to 10
descriptors over the privsep socketpair and asserts `msg_recv()` (through `priv_msg_recv()`) leaves
none open it was not asked for -- the descriptor-table exhaustion a child could otherwise inflict on
the root parent -- and `test/jp_pack`, which drives `add_jp_entry()` inside the fuzz router, catches
each Join/Prune at `send_pim()` with the linker's `--wrap` and reads it back with `pim_parse_jp()`:
the two paths of RFC 7761 sec. 4.9.5.2 no lab reaches, `flush_packed_groups()` sending the sets
packed ahead of a (\*,G) set rather than splitting it, and `jp_prune_keep_smallest()` giving a larger
(S,G,rpt) Prune's place to a smaller one, each beside a control; in an ordinary build `make check`
still runs nothing. Every
Linux-only script that was here is a scenario of
`test/lab.sh` now, which asserts the same and more and runs on both systems; the last three went once
`solo` and two steps of `rpt` covered their shape. The labs want real root and named namespaces,
which automake's `unshare -mrun` cannot give, so CI runs `lab.sh` as a job of its own per system.

```sh
make check                       # run all, or: make check || cat test/test-suite.log
make check TESTS=rp.sh           # single test (from test/ or top dir)
```

`make check` builds `mping`, `igmpv3` and `pimsend` (`--enable-test`) and runs no test of its
own outside a fuzz build; the labs compile their own copies of the three when they start.
`DEBUG="-l debug -d all"` at the top of `lab.sh` gets pimd logs and runtime `pimctl` dumps out of
a scenario.

`test/pimsend.c` is the PIM-socket counterpart of `test/igmpv3.c`: it builds one PIM
message of any type, with every field that can be got wrong exposed as an option (version,
type nibble, checksum, group and source mask lengths, address family and encoding type, the
B and Z bits, holdtime), sends it once (or `-c COUNT` times, for a burst) and exits. `-x COUNT`
flips that many bytes of the body instead and computes the checksum afterwards, so the mutant
reaches a parser rather than dying at the checksum test, redrawn per packet under `-c` and drawn
from `-S SEED` so the same flood repeats on either system; `-b FILE` sends the bytes of a file
verbatim, which is how a corpus input or a crasher from `test/fuzz/` goes on the wire, and `-o FILE`
writes the message it would have sent instead of sending it, which needs neither a socket nor root
and is how the seeds of `test/fuzz/corpus/pim/` are built.

Most of `doc/rfc7761-compliance.md` cannot be reproduced by a lab of pimds at all -- two pimds
share one reading of the wire, so a field pimd encodes wrongly it also decodes wrongly and the
lab stays green -- and this is the way
past that. The `crafted` scenario is its first user; write the positive control beside every
"was it refused?" assertion, since a parser that refuses everything passes all of them.

`test/fuzz/` is the in-process half of the same idea, and needs no network, no root and no kernel:
`--enable-fuzz` builds five harnesses, each with a `_replay` twin driven by a `main()` of its own over
files -- which is what `make check` runs over `test/fuzz/corpus/`, so every input a fuzzer found and
every crasher it produced stays asserted everywhere, with no clang and no privileges. The sanitizers
are the verdict: build the tree `-fsanitize=address,undefined` or a run only proves the parsers do
not segfault. `fuzz_config` hands generated bytes to `config_phyints_from_file()` and
`config_vifs_from_file()` a few tens of thousands of times a second. `fuzz_pim` hands one PIM message
to `accept_pim()` and so to the `receive_pim_*()` it dispatches to, some ten thousand a second under
both sanitizers (`fuzz_igmp` seven and a half), reaching about 3600 edges from the seeds in a
minute and 3800 to 3900 over a quarter of an hour on four workers; its input is one message and
nothing else, which is byte for byte what `pimsend -o FILE` writes and `pimsend -b FILE` sends, so a
crasher goes on the wire against a live daemon and a lab mutant that killed one becomes a corpus
entry. What it *cannot* see is the four bytes before the body -- it fixes the checksum up after the
mutation, as `pimsend -x` does, and picks the destination from the type nibble -- so a bad checksum,
a bad version and a wrong destination stay `crafted`'s to assert. `fuzz_igmp` hands one IP packet to
`accept_igmp()`, which is three things behind one entry point: IGMP itself, mtrace (`trace.c`), and
the kernel upcall path of `route.c`, reached with an IP protocol of zero and read as a `struct
igmpmsg` -- deviations V5 and V6 both lived there and both were found by reading, which is the
argument for fuzzing it. Its input is the whole IP packet rather than the message, the protocol byte
and the header length being what `accept_igmp()` reads first; `igmpv3 -o FILE` writes seeds of that
shape and the three upcall seeds are committed as bytes, their layout written down in
`test/fuzz/README.md`. `fuzz_ipc` hands one pimctl command to `ipc_handle()`, the handler
`ipc_init()` registers with the event loop, over a UNIX socket of the harness's own and a connected
client per input, some fifty thousand a second: an input is the bytes a client writes and nothing
else, so the corpus is text and a crasher goes back at a live daemon with `nc -U`. Its severity is
the lowest of the five -- the socket is bound under `umask(0077)`, so the peer is already root --
and its subject is the hand-written pointer work that reads that text, the prefix match of
`ipc_read()` against `cmds[]`, `strip()`'s `memmove()` and the backwards walk in `chomp()` whose
bound exists because without it a command of newlines writes its way off the front of the buffer.
It is the one harness that builds the router once rather than per input, which is legitimate only
while no command adds protocol state: the `show_*()` are readers, `debug` and `log` move two
globals it puts back, and `restart` and `kill` are `main.c`'s and stubbed. Its `INITED` number is
therefore not comparable with the other four -- the build happens before libFuzzer resets the
counters, so its 702 edges are `ipc.c` and the `show_*()` alone -- and `FUZZ_DEBUG=1` prints the
*reply* rather than a log, `ipc.c` logging nothing. `fuzz_autorp` hands one Auto-RP datagram to
`accept_autorp()`: RP count, group count and mask length are bytes off the wire saying how much
follows, with no neighbour relationship and no checksum behind any of it, which is the shape of
every parser bug this tree has had. Its input is the UDP payload, byte for byte what
`test/autorp -o FILE` writes and `-b FILE` sends.

The router all of them run the parsers inside is `test/fuzz/router.c`, over the addresses of
`test/fuzz/topology.h`, built per input and torn down again (once, for `fuzz_ipc`): two interfaces,
three neighbours, a DR election this router wins on one link and loses on the other, an RP set with
one range of its own and one a neighbour is the RP for and a group outside both, RP-less, a BSR candidacy, a (\*,G) and an (S,G), all from a `pimd.conf`
`config.c` itself parses and a prologue of Hellos and Joins the daemon's own receive path handles.
`test/fuzz/mrib.c` answers the RPF lookups from a fixed table of its own -- it defines
`k_req_incoming()`, so neither `netlink.c` nor `routesock.c` is linked and an input answers the same
on every machine -- and `rpf_backend`, the third symbol either of them exports outside `main.c`,
which `show_status()` prints and `fuzz_ipc` therefore reaches. Every part of that state is there
because something is unreachable without it, and the way to tell is the `INITED` line of a hunt, the
edges the committed seeds reach before any mutation: 3368 for `fuzz_pim` and 3261 for
`fuzz_igmp` (the RP-less group alone added 159 and 40). It was measured, not assumed -- at the
default DR priority this router lost both elections, and `send_pim_register()` and the register half
of `process_cache_miss()` were dead code with nothing reporting it. `FUZZ_DEBUG=1` turns the daemon's
logging back on, which is the other way to tell a harness whose state is right from one that refuses
every message at the first test: both are silent, fast and green. `router.c` also poisons the receive
buffer past the end of each packet, since both buffers are 128K and an over-read otherwise lands in
stale bytes of the same allocation that ASan is happy with -- which is precisely the shape of
deviation V5, and would have been invisible to a hunt of any length. `--enable-fuzz` implies `--disable-exit-on-error`, because `logit(LOG_ERR)` calls
`exit(-1)` and a fuzzer reads that as a crash on the first input pimd refuses, and it puts
`-fsanitize=fuzzer-no-link` in the probed flags so the *daemon's* objects carry the coverage
instrumentation -- without that the harness alone is instrumented and the run explores 7 edges of
`config.c` instead of 730, at full speed, looking healthy. `test/fuzz/README.md` has the recipes;
`test/fuzz/stubs.c` supplies what `main.c` would have defined.  A second sanitizer runs over the
same five, in the `msan` job of `ci-linux.yml`: MemorySanitizer answers "was this value ever
written?" rather than "did this read something it should not have", which is the shape deviations
V5 and V6 had and which ASan is happy with, a live allocation being a live allocation.  A build is
one sanitizer or the other, so it is a job of its own, Linux and clang only; the instrumented libc
MSan usually wants turns out not to be needed here, glibc being reached through the runtime's own
interceptors.  `router.c` poisons the tail of a receive buffer for it too (`fuzz_poison()`), or the
`calloc()`ed buffers would make every byte past a packet a defined zero and the boundary would not
exist under MSan at all. Commit crashers into the corpus, not a
hunt's own corpus: the seeds there are the readable ones, one per shape of input, and a full one
rebuilds from them in a quarter of an hour (743 edges of `config.c`, 175 files after `-merge=1`,
measured). A harness must not grow per input either -- the state one input makes goes back before the
next -- and that is measured with `-runs=N` against `-runs=4N`, not assumed: `fuzz_config` leaked the
static RP list of every `rp-address` line that way, 39MB per 600k inputs, and ended a long hunt at
libFuzzer's RSS limit rather than at a bug.

`test/igmpv3.c` sends one IGMP message and exits: an IGMPv3 membership report, which is what the
`ssm` scenario of `lab.sh` drives to assert (S,G) membership state rather than forwarded traffic,
or with `-v` a v2 or v1 report and with `-L` a v2 leave, which is what `igmp-compat` drives -- no
host sends a v1 report any more and no kernel will send one, so the older versions have to come
from here. Use that tool, not a kernel join, whenever a test needs a router to age a
membership out: a kernel that joined a group answers every query afterwards, so the membership
never expires while the emulated device is on the LAN.

`test/lab.sh` is the FreeBSD counterpart (it runs on Linux too, see below) and is deliberately **not** in `TESTS`: it needs
vnet jails, root and `ip_mroute.ko` (plus `if_bridge.ko` for the shared segment scenarios), and it drives the
`routesock.c` and `kern.c` BSD branches the Linux suite can never reach. Its scenarios reach the host
only through the functions of `test/lab-freebsd.sh` (jails, epairs, bridges, addresses, routes, and
the kernel's MFC, vif and membership views), so a check that needs something from the OS gets a
function there rather than an inline `jexec`/`ifconfig`/`netstat`. `test/lab-linux.sh` implements the
same functions over named netns, veth and Linux bridges, picked by `uname -s`, so the same script runs
the same scenarios as root on Linux (not under `make check`); a fact the scenarios assert that differs
by kernel (`LOOPBACK_IF`, `REGISTER_UPCALL`) is a variable there too. `NETLINK=yes` points
it at a `--enable-netlink` build instead, so the same scenarios run over `netlink.c` on FreeBSD;
it asks `pimctl show status` which backend the daemon has rather than trust the tree. `SANITIZE=yes`
does the same for a tree built `-fsanitize=address,undefined` (asking the binary for the runtime) and
fails any scenario whose daemons wrote a sanitizer report, which is how the reload use-after-free of
`c721f76` and the undefined shifts of `8b0c103` were found; leak checking is off unless
`SAN_ASAN_OPTIONS` asks for it, and on Linux alone, LeakSanitizer being Linux only.  The reports are
read out of each daemon's own log, on the runtimes' default stderr and with no `log_path` set,
because the unprivileged half is `chroot()`ed into a directory that is unwritable by design: a
runtime told to write a path it cannot create prints `Can't open file` and dies *instead of* printing
the report, so every finding in the half that parses the wire used to be lost, and lost silently --
an empty directory reads exactly like a clean run.  What the chroot still costs is the symbolizer,
which the runtime would have to `exec()`: frames from that half come back as addresses, and
`SAN_NO_PRIVSEP=yes` trades the split for a readable trace (never on the `privsep` scenario, where
the split is the subject), the way `COVERAGE=yes` already trades it for `.gcda` files.
`CRAFT_STEPS="7t 9b"` runs only those steps of `crafted`, after its step 1 and a wait for r1's RP
set, which is twenty seconds or so a step where the whole scenario is half an hour -- what a
reproduction wants, written and run again while a fix is made.  Each step is a function of its own,
`craft_step_7t()`, walked in file order by `check_crafted()`; a step run alone is only as good as it
stands alone, some leaning on what an earlier one left, so the full run is still the gate.  sudo(8)
strips the environment: `sudo env CRAFT_STEPS=7t sh test/lab.sh run crafted`.
`.github/workflows/sanitize.yml` is that run automated, weekly on Linux and in a FreeBSD VM -- the
only sanitizer coverage `routesock.c` and the `kern.c` BSD branches get, the Linux job compiling
`netlink.c` instead -- and by `workflow_dispatch` for a scenario or two by hand.  It configures that
tree `--disable-hardening` and puts `-fno-strict-aliasing` back by hand, since
`-ftrivial-auto-var-init=zero` zeroes precisely the stack residue a short-packet read would show and
`_FORTIFY_SOURCE` wraps what ASan interposes, while the aliasing flag is in that set without being
hardening. `run all` walks its
scenarios (`rpt`, `solo`, `keepalive`, `rp-lasthop`, `rp-offpath`, `gif-tunnel`, `gif-tunnel-staticrp`,
`shared-lan`, `shared-lan-spt`, `assert-recover`, `ssm`, `ssm-range`, `alias`, `altnet`, `ifnew`, `ifgone`,
`renumber`, `rp-nbr-gone`, `register-filter`, `crafted`, `fuzz`, `static-rp`, `autorp`, `autorp-agent`,
`autorp-listener`, `anycast`, `anycast-dr`, `igmp-compat`, `bsr-elect`, `passive`, `privsep`, `scale`,
`jp-pack`, `mtrace`; `soak` only when named); see the script
header for the topologies and which upstream issue each one pins down. `keepalive` is also the
only one where a host floods a DR with groups, `local-sg-limit` capping the (S,G) state that makes
(steps 5 and 6: the flood refused at the limit, and the count given back by a reload). `-s SLOT` (0-31) puts every
host-visible name the lab creates -- jails, epairs, bridges, interface group, work directory -- in a
namespace of its own, so several labs run side by side, and `-j JOBS` runs that many scenarios at
once, a slot each (measured on 16 cores: `-j 14 run all` 6m55s, against the half hour and more the scenarios add
up to sequentially; `keepalive` alone is a floor of about 6 minutes). The addresses inside
the jails are the same in every slot, `net.inet.ip.mcast.loop` is the one piece of host state they
share, and they hold it between them under a lock in `/var/run/pimd-lab-mcastloop`, last one out
restoring it -- `freebsd-interop.sh` counts in the same place. `shared-lan`,
`shared-lan-spt`, `assert-recover` and `igmp-compat` are one topology and the only one with several
PIM routers on
a link, so DR election, IGMP querier election and the assert election only ever run there
(`shared-lan` is also the only one that gives two routers different
route metrics, with `route change -metric` (FreeBSD 16 and later, step 12 skips itself on older
route(8)), so it is the one place an assert election is decided by the routing table instead of by
the addresses -- step 13 beside it is the other field of that comparison, the metric preference
sec. 4.6.3 reads first: both routers run `assert-preference rib`, the route to the RP is labelled
with the protocol that is to look as if it installed it (`route_protos()`), and the LAN follows the
administrative distance netlink derives from that label while the metrics stay equal, which needs a
kernel whose routes carry a protocol and so runs on Linux and skips itself on the BSDs --, and
`assert-recover` is the only one about how a
router *leaves* the assert state rather than how it enters one -- it kills the winner's pimd so the
loser meets a new GenID, then renumbers the winner's interface downwards, and step 9 moves the
downstream router's route to the RP onto a link built for it, at a metric worse than the winner's so
that only sec. 4.6.2's "RPF_interface stops being I" can end its Loser state, M18),
`rp-offpath` is the only one whose topology is not a chain, so it is the only one where a router is
adjacent to the BSR and the RP and where the shared tree and the shortest path tree leave a router by
different interfaces, `bsr-elect` the only one with two Candidate-BSRs, so the election of RFC 5059
sec. 3.1 -- the higher priority, and the higher address where the priorities are equal -- is made by
two pimds there and nowhere else; it also asserts what a dead BSR costs (the other candidate takes
the role back after `2 * interval + 10`, while a router behind the one that died waits its own
default 130s, a Bootstrap being relayed hop by hop rather than flooded) and what the elected BSR
will hold, a Candidate-RP Advertisement being unicast to it and needing no neighbour relationship:
`rp-set-limit` bounds the RP set a stranger can fill, and the Bootstrap is bounded whatever the set
is -- 10200 group ranges from a host with no Hello used to walk the 128K send buffer off its end,
and step 7 is that flood.  Step 4b is the candidacy pimd *sends*, one priority per group range
(`group-prefix ... priority`), read two hops away off a router that is neither the candidate nor
the BSR, since RFC 5059 sec. 4.2 gives a whole advertisement one Priority and sec. 4.1 keeps one
per RP per range: two numbers that one message could not have carried.  Step 8 is the pair of
lists sec. 4.1 recommends, `crp-accept-from` and `crp-accept-group`, and the only place either is
exercised: ED1 is the refused sender, R1 the control beside it, and a range wider than the group
list is refused from the very router whose other range is taken --
`passive` is the only one about an interface that runs IGMP and puts no PIM on the wire, which is
`phyint ... passive`: R3's link to the receiver is passive and its link to R2 is the control in
every step, so the same daemon is speaking PIM in one direction and not the other -- no Hello of
its own on that link over two Hello periods, no adjacency with a crafted one that arrives (and the
same crafted Hello taken on a link that is not passive, which is why that step runs last: ED1's
address is higher than R1's, so the Hello makes ED1 the DR and stops the source being registered),
and the receiver behind it served all the same, which is what separates passive from disabled,
`igmp-compat` is the only one about the versions of IGMP -- an interface pinned to v2 with
`phyint ... igmpv2` on a link whose querier is in v3 mode, so that the sec. 7.3.1 refusal
has something to refuse and an interface that refuses nothing beside it; one group each at v1, v2
and v3 from `test/igmpv3.c`'s `-v`, read out of the per-group version column of `pimctl show igmp
groups`; the climb back out of an older mode, one version per timeout, with v3 reports holding the
membership up meanwhile; and the leaves, where a v2 group is asked with a v2 group-specific query
and a group a v1 host reported ignores the leave entirely.  Step 8 is the other
question about a host on a LAN, `phyint ... igmp-accept-groups`: which groups it
may join at all, which is the membership rather than the `scoped` boundary
beside it -- R3 takes the group on its list and refuses the one that is not,
while R4 on the same segment has no list and holds what R3 refused, so the
refusal is the filter and not a report that never arrived --
`ssm` and `ssm-range` are the only ones about IGMP state rather than PIM
forwarding (`ssm-range` moves the SSM range off 232/8 from `pimd.conf` and asserts both halves of
the replacement), `alias` the only one where an interface carries more than one address, so the only
one that reaches the alias branch of `config_vifs_from_kernel()`, the only one whose sender sits
on a subnet the VIF does not own, and the only one where a next hop is a router's secondary
address, reached through the Hello Address List of RFC 7761 sec. 4.3.4, `altnet` the only one that
writes the two `phyint` keywords that are about addresses rather than about PIM -- `altnet`, a
subnet the interface has no address in and pimd treats as on the link anyway, which is what `alias`
gets from the kernel said in a configuration file instead, in each of the three forms the keyword
has and five ways of getting it wrong; and `scoped`, the RFC 2365 forwarding boundary, on the
receiver's link, where a scoped group is joined and not forwarded, which is what separates it from
the `igmp-accept-groups` of `igmp-compat`, where the report is refused and no membership exists at
all.  A neighbour is what says an altnet was installed rather than only parsed, `find_vif_direct()`
walking a VIF's altnets before it asks the kernel, and that step runs last: the Hello that proves
it makes its sender the DR of that link and stops everything else in the scenario.  Step 6b is
where the boundary is shown to be the interface's rather than the router's -- `APPLY_SCOPE()`
(`src/route.c`) cleared an entry's whole oif list as soon as any vif of the router scoped the
group, so one boundary stopped the group leaving every other interface too, and the step puts a
boundary on R3's link towards R2, which is that router's incoming interface and nothing's outgoing
one, so a receiver behind it has to be served all the same (0 replies before the fix, 40 after).
Step 6c is the other bug that scenario found: a boundary was applied at two of the seven places
that install a kernel MFC entry, so an entry any of the other five reinstalled forwarded the scoped
group again -- `change_interfaces()` does that whenever a membership goes away and comes back -- and
it is asked for in `k_chg_mfc()` (`src/kern.c`) now, the one place an oif list reaches the kernel.
That step needs a membership that can be withdrawn, so it uses a v2 report and a v2 leave from
`test/igmpv3` rather than `mping`: a receiver that joined with a socket answers every
group-specific query and the membership never leaves, which is how a first attempt at it saw
nothing.  Step 6b is the other direction, which pimd did not have: a boundary is the edge of the
zone both ways, so a packet that arrives on one has crossed it and is forwarded nowhere, where
before a group scoped on a router's upstream link was carried into the zone and delivered to every
member in it.  It is also why this scenario has a second receiver LAN and `ed3`, which no other
scenario on the chain has: with inbound dropping in place, a one-oif router cannot tell "take the
boundary interface out of the list" from "forward nothing at all", so step 6d puts members on two
LANs behind R3 and scopes the group on one of them -- the only place in this file where a router
has two outgoing interfaces for one group, `ifnew`, `ifgone` and
`renumber` the only ones about what pimd does when the interfaces change underneath it, though
the last assertion of `rpt` is about that too -- it destroys the receiver's link and reads the
oif list of the group R3 was forwarding, `delete_vif_from_mrt()` having been a stub that left a
stopped VIF in every interface set of every entry; the step before it is the only place the (S,G)
Keepalive Timer of RFC 7761 sec. 4.2 is read, R3 being the one router in this file that none of
pimd's control-plane refreshes reaches -- last hop, nothing joined downstream of it, registering
nothing -- so its entry timer sits at 205 under traffic only if the data itself restarts it, and
sawtoothed from 210 down to 155 between two `spt-threshold` polls before it did -- one
appears in the first, and has to become a VIF, take the settings of a `phyint` line written before
it existed, resolve the `bsr-candidate` and `rp-candidate` lines that named it where an address was
wanted -- read as `Pending` in `show status` while it does not exist and enabled on its address
once it does, which is what a candidacy on an interface that is negotiated rather than configured
needs and what `max_local_address()` used to be substituted for, silently -- and keep its slot when
it goes and comes back; one it has a VIF on is destroyed in the
second and given a new address in the third, which is every router's static RP address in that scenario, so
that R2 has to become the RP and its (\*,G) come in on the register vif (step 10, M54) --, `rp-nbr-gone` the only one about what an RP entry
holds after the link it was reaching the RP by has gone, where `set_incoming()` used to leave the
freed neighbour behind on its no-route return and every new (\*,G) of that RP inherited it; it is
also the one scenario whose verdict is a sanitizer build and not the wire, since a plain build
passes it with the bug in place -- `crafted` the only one whose messages pimd did not build, driving
`test/pimsend.c` to assert what the parsers refuse -- the whole packet format section of
`doc/rfc7761-compliance.md` (version, destination, address family and encoding type, mask
lengths, the B and Z bits, a 0xffff holdtime, a Null-Register checksum), the two SSM rules
about what arrives (no shared tree for a group in the range, a Register for one answered
rather than dropped), a Bootstrap for the SSM range leaving pimd inventing no RP for it (S1),
Join suppression and its HoldTime bound (RFC 7761 sec. 4.5.4, the second router
played by pimsend from R2's jail), the override Join to that router's Prune, whatever RP it names
(step 7p, M39), and the
triggered Hello to a new neighbor, and R1's Prune-Pending Timer on its LAN (all timed over
several trials off the routers' logs), no PruneEcho where the Expiry Timer rather than the
Prune-Pending Timer ends a Prune-Pending, on a LAN whose two crafted neighbours advertise a 20 s
Override Interval with `pimsend -O` so the order is certain (step 9b, M37),
a longer group range taking over the groups inside it (RFC 7761 sec. 4.7.1) and the old upstream of
a group so moved pruned (step 14b, M36), a held Join(S,G) outliving a 225 s pause of its source, one of the five steps
that forward data (step 13c, M38), the RP moving its kernel entry off the register vif onto RPF_interface(S) when
the stream arrives there natively, though an Assert lost there set SPTbit first, the second (step 13d, M51), the RP joining toward a source whose Registers it stopped for want of
a receiver once one appears, sec. 4.4.2's Keepalive Timer, the third (step 13e, M52), the RP forwarding
decapsulated Registers to inherited_olist(S,G,rpt) rather than the (\*,G)'s whole list, the fourth (step 13f, M53), the RP
joining toward a source it stopped for a (\*,G) with no receiver left, once one appears, the fifth (step 13g,
M52), an Assert without the RPT
bit refused by the (\*,G) machine on the RPF interface and one with it taken, the control (step 7b, M19),
the RP winning an Assert from its shared tree on the metric of its own address, which it used to send
as infinite, and losing to that metric from a higher address, the control (step 7c, M22), an (S,G)
Loser on its RPF interface leaving on the winner's AssertCancel, which carries the RPT bit and was
dropped for it (step 7d, M23, found by `proof_decide` of `test/cbmc/assert.c`), and staying the
Loser on the winner's Assert at a worse metric, which is still acceptable there (step 7e, M24), an
Assert with the RPT bit taken by the (\*,G) machine rather than an (S,G) on the shared tree, and
RPF'(\*,G) and RPF'(S,G,rpt) both following its winner across a check of the unicast routes, read off
the "Upstream" line of `pimctl show mrt detail` (step 7f, M25), RPF'(S,G,rpt) following an (S,G)
Assert winner there as well across that check, with no Prune(S,G) sent it (step 7r, M41) -- and the Prune(S,G,rpt) riding in
the same message as the Join(\*,G) to the winner, read off r2's log of r1's messages (step 7j, M30), and an (S,G) Loser whose Assert Timer
the winner's RPT-bit Assert no longer renews (step 7g, M26), and SPTbit set on losing on the RPF
interface while joined, with no data in the scenario, Actions A6 (step 7h, M28), and cleared again when
JoinDesired(S,G) goes false with the (\*,G) still forwarding (step 7q, M40), the Joins kept with
the Assert winner when the route to the source moves to another router on the same link (step 7k,
M31), a Join(S,G) taking an (S,G) off the shared tree where the source and the RP share r1's RPF
interface, read off r2's log of r1's messages (step 7l, M32), a Prune(\*,G) taking the interface off
the sources with an (S,G) entry as well, on a link r1 gets for the step to have three interfaces
(step 7m, M33), a Join(\*,G) and a Prune(S,G,rpt) in one message for a new group, the Prune kept
(step 7n, M34), a held Prune(S,G,rpt) not cut short by a later one with a shorter holdtime (step 7o,
M35), no Prune(S,G) from an (S,G) entry an Assert made, never joined (step 7v, M43), the Prune(S,G,rpt)
an emptied inherited_olist(S,G,rpt) calls for from a source tree entry without SPTbit, on a link of its own
(step 7w, M44), a Prune(S,G,rpt) never sent bare while a neighbour's Join(\*,G) holds r1's back (step
7x, M45), a Join(S,G) on r1's RPF interface toward the source acted on (step 7y, M46), an (S,G) Assert lost for a source r1 has
no route to kept all the same (step 7z, M50), a Join(S,G) a neighbour's suppresses kept back when the
(\*,G) Join Timer fires (step 7za, M55) and when the Join(\*,G) carries its Prune(S,G,rpt) to another upstream (step 7ze), a Prune(\*,G) from the only neighbour leaving the interface NoInfo
rather than Pruned (step 7zb, M56), a Join(S,G) where the (\*,G) already
forwards going upstream at once (step 7t, M47, which passes run alone by luck and failed in a full run),
the Prune(S,G,rpt) an Assert that sets SPTbit calls for, at once (step 7u), and where that winner is the
routing table's upstream and RPF'(\*,G) another router (step 7zd, M57), a (\*,G) Winner
that an (S,G) Assert for one source no longer takes off the LAN (step 7i, M29),
the (S,G,rpt) machines of sec. 4.5.3 and 4.5.7 (a Prune(S,G,rpt) leaving another router's
Join(S,G) alone, waiting out the override interval, lifted by a Join(S,G,rpt) or a Join(*,G)
that does not carry it, and R1's own override Join(S,G,rpt) upstream, and `rpt-prune-limit` capping the (S,G) state those
Prunes make, step 13b),
the Hello Address List of sec. 4.3.4 parsed from a list pimd did not write,
a unicast Bootstrap from a host that has sent no Hello, a Bootstrap whose RP count of zero
contradicts the RP records it carries (step 31: the next group set is behind them, not inside
them), RFC 5059's No-Forward bit
(waives the RPF check, is not forwarded on), and `accept-nbr-from`, which R1 runs the whole
scenario with configured so that every other assertion is a soak test of it -- with a positive control beside each,
`fuzz` the same sender and topology with messages that are wrong in no particular way instead: five
hundred mutants of every type, `pimsend -x` flipping bytes of the body and checksumming afterwards
so they reach a parser, from a fixed seed so a failure can be sent again, and it is the only test
that puts that question to a *running* daemon rather than to a harness -- neighbours, an RP set, a
kernel MFC and a register vif behind the parser -- with the sanitizers as the verdict under
`SANITIZE=yes` and liveness, neighbour and RP-set state as the verdict without them; which RP it
holds afterwards is deliberately not asserted, a mutant Bootstrap that stays valid being a BSR
takeover and RFC 7761 sec. 4.7 working rather than a bug,
`static-rp` the only one where a router has an RP of its own configuration beside the BSR's,
`autorp` the only one where an RP is learned from neither -- ED1 plays the mapping agent with
`test/autorp`, so that the parser meets messages pimd did not write, and R1 has to learn a mapping, refuse one
from a sender `autorp accept-from` does not name -- which R1 runs the whole scenario with, so every other step is
the accepted half (step 3b) --, refuse an announcement, leave the groups under a negative prefix without an RP, keep its configured RP
against a mapping for the same range, whether the mapping names another RP or that one (step 6b), share an RP
with a Bootstrap that names it too, ED1 playing the BSR as well (step 6c), hold an RP whose mapping's holdtime
is 0, which means forever (step 7b), age a mapping out, stop at `autorp-limit` and forget the lot
across a reload; the messages reach R1 alone, nothing flooding the two well-known groups --
`autorp-listener` is the third of them and the only one where the agent is not
adjacent to the RP: R1 announces, R3 two hops away is the agent, and R2 between
them is neither -- so nothing resolves until `autorp listener` is turned on
midway through, which makes the first half of the scenario the control for the
second.  It also asserts what the relay must not do: the mapping comes back
through R2 in the other direction, the agent R1 names is R3's address and not
the relay's (sec. 3.2 reads the IP source, which is why this takes a raw socket
and why the parent opens it under privilege separation), and a tcpdump of the
R1-R2 link carries R1's datagrams alone, since a relay never goes back out of
the interface it arrived on.  Step 7 gives R2 an `autorp accept-from` naming R1
alone, and a relay passes on nothing its list refuses: R1's mapping ages out
while R3 goes on hearing R1's announcement past its holdtime, the control.
`autorp-agent` beside it is the same protocol with pimd in every role, R1 announcing itself, R2
resolving and telling the domain, R3 two hops away learning the RP, and the sec. 3.2 rules read
off the *listener* rather than off the agent's own bookkeeping: a prefix a shorter one of the same
RP covers is dropped, a deny inside that same shorter prefix is not, and a second agent on the
lower address falls silent,
`anycast` the only one where two routers are the RP for the same address, an RFC 4610
Anycast-RP set on `lo0` of R2 and R3 that copy each other Registers (Null-Registers on FreeBSD,
whose kernel hands pimd only the headers of a data Register), which also asserts the copy budget with a
`pimsend -c` burst (step 10) and `register-sg-limit` refusing Register-made state, given back by a reload
(step 11), and `anycast-dr` the same set moved so that R1 is the RP and the DR of the source at once and
has to register it to R3 itself, and must not let a member's Register-Stop arm the suppression timer of
an entry it is not registering (step 9),
`privsep` the only one about the daemon's own two halves rather than about PIM: that the
process holding root is not the one parsing the wire, that neither half takes the other down when
the socketpair between them fills (step 2b: the privileged half stopped, the unprivileged one
flooded with Registers it refuses and logs, and signalled while it blocks -- which killed the
daemon outright until `msg_send()` learned to resume a short transfer, and which asserts that more
than the socketpair holds crossed it, or the step proved nothing), that `pimctl show status` and the kernel
agree on which user, which sandbox (`seccomp` on Linux, `none` on the BSDs -- Capsicum refuses
every `sendto()` carrying a destination, so pimd cannot use it) and which `chroot()` -- compared
against what the kernel resolves the child's `/` to, `proc_root()` in the two OS files -- that a
SIGHUP to the PID file,
which names the privileged parent, rebuilds every VIF out of descriptors the parent hands back,
and, as its control, that `--no-privsep` is one root process that forwards just as well, and that a
child killed with SIGSYS -- what a seccomp allowlist miss delivers -- takes the parent with it, which
logs how and exits 1 so that a service manager restarts pimd, a clean stop being its control.  It is
on the three router chain and not on `solo` deliberately: a sandbox that forbids sending leaves a
lone router electing itself BSR and RP, answering `pimctl` and sending nothing, which is exactly
how the Capsicum attempt passed `solo` and failed everything with a neighbour in it.
`scale` is the only one that is a measurement rather than an assertion about
behaviour: a DR is made to hold ten thousand (S,G), one packet per group from
`mflood` so that what is built is the table rather than a packet rate, and what
it reads back is what that costs -- the ageing pass the daemon now times for
itself (`Route ageing usec` and `Route ageing peak` in `show status`), the wall
time of the build and of `show mrt`, and the kernel MFC, which is empty because
no group has a member and pimd installs no entry for an empty oif list --
unless `SCALE_MEMBERS=N` has ED2 join the first N groups first, which gives
those N an MFC entry each and makes every ageing pass read their counters,
one privsep round trip apiece; run beside `SAN_NO_PRIVSEP=yes` it is how the
cost of a round trip was measured (see `check_data_from_source()`).  It
bounds those numbers loosely and prints them, the way the coverage job reports
rather than gates; the two entries of `doc/TODO.org` it answers carry the
numbers and the date.
`soak` is the other measurement, and the only scenario `run all` leaves out: an hour by default,
`SOAK_SECONDS` for longer, on `scale`'s topology, in cycles of `SOAK_CYCLE` (300 s, longer than
the 210 s an (S,G) takes to age) where ED2 joins and leaves 50 groups, ED1 makes R1 build and age
out 1000 (S,G), R2 is reloaded every third cycle and R3's pimd killed and restarted every fifth,
both before anything is joined so that their aftermath has settled by the sample.  Each cycle
ends in a sample at the same quiet point -- pid, resident set and descriptors of both halves of
R1's and R2's pimd, R1's (S,G) count, table and ageing pass -- into a CSV kept beside the work
directory, and the verdict is that nothing died or restarted or lost a neighbour, the table was
back to empty at every quiet point (with the peak of every cycle as its control), and no half
held one more descriptor in the last third of the run than in the first.  Its first hour found
that every `pimctl` request left a descriptor open in the unprivileged half (`ipc_close()`,
`d6b0073`), eight a cycle; the check needs six cycles and skips below them.  Resident memory is
printed and not judged: an eight hour run had the reloaded R2's unprivileged half grow 116K in
steps on both systems, while Valgrind and LeakSanitizer over the same churn found nothing lost,
so the number is the allocator's.  A leak verdict is theirs -- `SANITIZE=yes` with
`SAN_ASAN_OPTIONS=detect_leaks=1` on Linux, where `check_sanitizer()` fails the run on a report,
or `PIMD_SRC` at a tree whose `src/pimd` execs the real one under `valgrind --leak-check=full`.
`jp-pack` is the only one where pimd builds a Join/Prune larger than one message holds: ED1 joins (\*,G) at R1
with 90 sources pruned off the shared tree in one message -- which is why `pimsend` takes 128 `-X` -- and R1's
periodic Join(\*,G) has to carry the numerically smallest that fit, 63, with nothing of the group set after it
in a message of its own, RFC 7761 sec. 4.9.5.2 (M9).
`mtrace` is the only one that asks `src/trace.c` anything, through `test/mtquery.c`, the client neither base
system ships any more: an mrinfo request from ED1 to R2, whose reply has to list R1 and R3 as its PIM
neighbours and no address that is not R2's own, and an mtrace query from ED2 for ED1's stream, passed hop by
hop through R3, R2 and R1, whose answer has to come back with three blocks that chain.  On FreeBSD the answer
is read off a capture of ED2's link rather than off the socket: `igmp_input()` drops IGMP other than DVMRP
that arrives with a TTL above one, mtrace's two types included, which is also why pimd passes a query to
its upstream router at TTL 1.  A kernel patch exempting them was written and deliberately not
submitted: this mtrace is a draft that never became an RFC, and RFC 8487's Mtrace2, over UDP, is
where a multi-hop trace on FreeBSD would come from.
`register-filter` is the only one about who an RP will accept a Register
from, `register-accept-from` and RFC 7761 sec. 6.2, which it drives from both sides: a prefix that
does not cover the address the DR registers from and then one that does, told apart by the
Register-Stop and the DR's Register-Suppression timer rather than by the RP's table, which holds
entries for the group either way because the kernel decapsulates before pimd is handed the message.
That last part is A3 of `doc/rfc7761-compliance.md`, and the scenario asserts it rather than working
around it.
Assertions that reproduce a deviation report `KNOWN` through `xfail()` instead of failing the run,
and turn into an `ok` once pimd is fixed; `shared-lan-spt` has one, for the assert
RPT bit of RFC 7761 4.6.1, and it now reports `ok` -- the deviation it guards was fixed in
`4cb79f1`, so the assertion stays as a tripwire. `crafted` has six more, steps 10, 11 and 13, for
deviation M1, the (S,G,rpt) state, and they report `ok` the same way. `test/freebsd-interop.sh` has four more and all
four report `ok` as well: two for deviation M3, now that the assert state is per interface -- an
AssertCancel is acted on and a winner resends before the losers time out -- one for M10, the SPTbit
evaluated per packet rather than only on an upcall, and one for M14, the (S,G) Assert machine
reachable after the shared tree has lost the interface. No `xfail()` in either file is live -- a
`KNOWN` line in a run is a regression, not an expected result.

`doc/rfc7761-compliance.md` is the list these come from: every entry there ends with a `Test:` note
naming what reproduces it, or `none`, so which deviations are covered and which are only written
down is answerable from that file rather than by grepping the labs.

Two tests put a second PIM implementation on the wire, and everything else here has pimd on both
ends -- where a field pimd encodes wrongly it also decodes wrongly and the run stays green.

`test/frr-interop.sh` is the cheap one, and the only interop test CI can run: FRRouting's `zebra`
and `pimd` in the middle box of the
chain `test/lab.sh` builds, through the same `lab-freebsd.sh` and `lab-linux.sh` backends, so it
runs on both systems and needs no VM, no vendor image and no account -- `net/frr10` on FreeBSD, the
`frr` package on Debian and Ubuntu, found under `$FRR_LIB` and run as the packaged user (FRR's
`privs_init()` exits when the user it runs as is not in the vty group, so root is not an option).
Three scenarios: `frr-rp` (R1 is the BSR, FRR the Candidate-RP and the RP) and `pimd-rp` (the
roles swapped, and FRR the first and last hop router for a LAN of its own, ED4) are mirrors, each
ending in traffic counted in `mping` replies rather than in tables, and `autorp` is the only test
of pimd's Auto-RP against a parser that is not pimd's -- pimd announcing to FRR's mapping agent,
then FRR announcing to pimd's, with no BSR anywhere so that any RP either side holds came off an
Auto-RP message. `autorp` ends in no traffic on purpose: sec. 3.3 of the draft floods the two
well-known groups and neither daemon does, pimd sending its own out of every PIM interface and FRR
its Discovery out of the one link its source address is on, so R3 one hop further learns nothing.
A `frr-interop` job of each CI workflow runs all three on every push, `-j 2` beside the lab job of
the same file. On Linux (`ci-linux.yml`) it wants an image whose `frr` package is 10.3 or later
(Ubuntu 26.04 carries 10.5) because `autorp` would fail rather than skip on an older one, and it
applies the AppArmor override itself, which `check_apparmor()` refuses to do on a machine somebody
owns. On FreeBSD (`ci-freebsd.yml`) it is the only thing in CI that puts a second implementation on
the routing socket and the jail backend, and it needs `net/frr10` 10.7.1_1 or newer, that being the
revision of the port that builds FRR's pimd at all -- 10.7.1 installs the daemons in `sbin` without
it. The job switches the VM from quarterly to the latest repository, asks `pkg version -t` what it
got, and skips with a line saying so rather than failing on a package no commit here can move. The
builders have caught up: since 2026-09-29 the job installs `frr10-10.7.1_1` from that repository and
runs all three scenarios, so what had only ever been asserted against FRR on Linux is asserted on
the routing socket and the jail backend too -- `pimd-rp` there has FRR's own Registers decapsulated
by a FreeBSD kernel, and `autorp` is pimd's Auto-RP against a parser that is not pimd's, in both the
announcing and the mapping-agent role.  Keep the skip: a quarterly VM or a repository that moves
backwards lands on it again, and nothing in this tree can move a package.

Two things about FRR shape the rest: an FRR that is itself the BSR never puts its own Candidate-RP
into the Bootstrap it originates (measured -- its database stays empty and the Bootstrap carries no
RP), which is why each scenario gives the two daemons the roles that work; and on Ubuntu the
AppArmor profile the `frr` package ships grants FRR's pimd no pathspace under `/var/run/frr`, which
is where a slot keeps its FRR state, so `check_apparmor()` stops the run and prints the override
instead of applying it. `-s SLOT` and `-j JOBS` work as they do in the other labs. Where the RP is
pimd its config says `spt-threshold packets 0 interval 10`, deliberately: an RP that does not want
the source tree keeps the DR encapsulating and RFC 7761 sec. 4.4.2 has it that way, pimd does it to
pimd as well, and without that line the Register-Stop assertion would report which side of a 100
second timer the stream landed on.

`test/freebsd-interop.sh` is the expensive one, and the only one with an implementation nobody here
can read the source of: an Arista vEOS in bhyve, between two pimd routers in vnet jails. A bug the
two open source daemons share is exactly the bug the FRR lab cannot see. Its two
scenarios are each other's mirror, and running both is the point -- a parser that is wrong in the
same way as its encoder passes one and fails the other:

- `arista-rp`, the Arista is the BSR, the RP and the router in the middle. pimd parses a Bootstrap
  and Candidate-RP-Advertisement written by EOS, and EOS has to believe pimd's `(*,G)` Join and
  decapsulate its Register. Also asserts DR election on two links from both sides, with pimd losing
  one and winning the other.
- `pimd-rp`, the roles reversed: R1 is the BSR and RP, the Arista is the first and last hop router
  for a LAN of its own. EOS parses pimd's Bootstrap (address, priority and hash mask length are
  asserted separately), R3 has to learn the same RP set *through* the Arista, and pimd has to
  believe an EOS-built Join and decapsulate an EOS Register -- then get off the register vif and
  have its Register-Stop honoured, measured over a second stream once the tree is up.
- `assert-lan`, the assert election, on a topology of its own: three PIM routers on one segment,
  pimd's R3 and the Arista contending on it. Written to compare *unequal* assert metrics, which no
  other test could then -- pimd advertised two configured constants rather than the MRIB's numbers
  (deviation M4), so between two pimds they always tied and the address decided, leaving the two
  comparisons RFC 7761 4.6.1 makes first as dead code. Both are fixed now: the metric is the
  routing table's and `shared-lan` moves it, and the preference is too where a `pimd.conf` says
  `assert-preference rib` and the build can read the protocol that installed a route, which is the
  `rib` sub-case here -- the only place in this tree where a *derived* pimd preference meets a
  foreign implementation's, R3 deriving 1 from its static route against the Arista's 100 while the
  `default-route-distance 150` in its own config would lose, which is what `arista-wins` beside it
  shows with that same number and no keyword. It needs a netlink build and skips itself on a
  routing socket one. Getting that far took fixing deviation M10, which this
  scenario turned up: pimd evaluated SPTbit only when an upcall reached `update_sptbit()` rather
  than per packet as sec. 4.2 asks, so R3 asserted from `(*,G)` with the RPT bit set and its metric
  was never reached. The assertion that reported it stays as a tripwire. What the scenario asserts
  is DR and IGMP querier election against a foreign implementation, the RP set learned through it,
  all five sub-cases of the election -- the three metric ones, `rib`, and `rpt-bit`, where the
  Arista must win on the bit despite pimd holding the better preference -- and the two halves of M3, an
  AssertCancel from the Arista and pimd holding the LAN past Assert_Time, both of which now report
  `ok` and stay as tripwires. `AL_SKIP_RESEND=yes` skips the 180s case, which also times pimd's
  resend against the 177 seconds of RFC 7761 sec. 4.6.1.

- `rpt-override`, whether the Arista honours pimd's Join(S,G,rpt): `arista-rp`'s chain plus X3, a
  pimsend box on the link between the Arista and R3, which is held on the shared tree with
  `spt-threshold infinity`. X3 prunes the source off the shared tree at the Arista and R3 has to
  override inside the J/P_Override_Interval. Read off R3's kernel packet counters and a tcpdump
  capture on X3 of what R3 sent, with a control first: R3's pimd stopped with SIGSTOP, so the Prune
  goes unanswered and the source has to stop, then continued, so its override has to bring the
  source back.

- `anycast`, an RFC 4610 Anycast-RP set of the Arista and R3 on `pimd-rp`'s topology, asserted in both
  directions and each exchange beside its control: EOS's copy and its own-source Register believed by
  pimd, pimd's own-source Register (and its Register-Stop) and its data and Null-Register copies
  believed by EOS. EOS's member address has to be a /32 on a loopback (`Loopback2` here): with an
  interface address EOS takes the set and never acts on it, which a first version of this scenario
  mistook for EOS not implementing half of RFC 4610.

`run all` walks all five. Not in `TESTS`: it needs bhyve and a licensed vEOS-lab image, named with
`-i` (`vEOS64-lab-<version>.qcow2` from arista.com; there is no default path). `-s` and `-j` work as
in `lab.sh` and additionally name the taps, the bhyve VM and the management subnet apart;
what bounds `-j` here is a vEOS per scenario, 4G of RAM and a converted 4G disk each. A lab in the
*same* slot of `lab.sh` is refused, one in another slot is not.
`test/veos-bhyve.sh` is the VM runner it drives (see its header for how a vEOS boots under bhyve at
all), usable on its own: `start`/`stop`/`console`, `inject` to write a startup-config onto the guest
flash with `debugfs`, `cloudinit` for the vendor `ARISTA_CONFIG_DRIVE` day0 path, and `cli` to run
EOS commands over eAPI. Everything belonging to one VM lives in `$WORK/<name>`, `-n` naming it, so
several guests run at once; sharing one raw disk image, which is what they did before, corrupts it.

Which lines of the daemon any of that reaches is measured rather than read: `--enable-coverage`
puts `--coverage` in the probed flags (and drops the hardening set, `_FORTIFY_SOURCE` wanting the
optimiser that the `-O0` a line count needs takes away), `COVERAGE=yes` runs the `lab.sh`
scenarios against such a build, and `test/coverage.sh reset` / `report` turns the counters into a
table sorted by unreached lines plus the uncovered ranges per file. Two builds and two tables, not
one number: `--enable-fuzz` implies `--disable-exit-on-error`, so the corpus replay of `make
check` cannot share a tree with the labs, which assert against a daemon that exits on
`logit(LOG_ERR)`. `.github/workflows/coverage.yml` runs both weekly and puts the tables in the job
summary; nothing fails on a number. Read `doc/README-coverage.md` before quoting one, because
three things are invisible to it: the unprivileged half of a separated daemon (a `.gcda` is an
`open(2)` the seccomp filter kills and a path the `chroot()` removed, which is why `COVERAGE=yes`
runs the scenarios `--no-privsep` and why the `privsep` scenario, which keeps the split, reports
only its parent), a daemon SIGKILLed on purpose (`restart_pimd()`, for the GenID), and whichever
of `routesock.c` and `netlink.c` the measuring host does not compile.

## Running

Needs root and a multicast-capable kernel (`CONFIG_IP_MROUTE`/`CONFIG_IP_PIMSM_V2` on Linux,
`options MROUTING`/`options PIM` on BSD). Config defaults to `/etc/pimd.conf`.

```sh
sudo ./src/pimd -n -s -l debug -d igmp,pim_jp,kernel,pim_register -f ./pimd.conf
sudo ./src/pimctl show pim            # or: show mrt / show rp / show interface / show neighbor
```

pimd learns an RP three ways now: `rp-address` in `pimd.conf`, the PIM bootstrap mechanism, and
Auto-RP (`doc/pim-autorp-spec01.txt`), whose mapping messages it listens for on 224.0.1.40, UDP
port 496, unless `autorp discovery disable` says not to. It plays the other two roles as well:
`autorp announce ADDR` with an `autorp group-prefix` line per range makes it a candidate RP over
Auto-RP (`deny` on a prefix being the one thing Auto-RP says that a Bootstrap cannot), and
`autorp mapping-agent ADDR` makes it the agent that resolves what the candidates claim -- the
three rules of sec. 3.2 and the one election there is, an agent falling silent for a higher
address on the link it heard it from. The flooding the draft assumes (sec. 3.3) is
`autorp listener`, off by default: pimd sends its own messages out of every PIM interface, and a
listener additionally passes on every datagram that arrives on the two groups, TTL decremented and
never back out of the arrival interface, which is what a domain wider than one hop needs. A configured RP wins over a
learned one, a
negative prefix means "no RP for these groups" in a daemon with no dense mode, `autorp-limit` caps
what an unauthenticated domain can make this router hold, and `pimctl show autorp` says what was
heard and from which agent. The `Type` column of `show rp` is what says which of the three a row
came from, which is what `rp_grp_entry_t`'s `origin` is for.

`-i IDENT` changes syslog name, `.conf`, PID and socket file names all at once, for running
several instances (one per `-t TABLE_ID` on Linux). `pimctl -u FILE` picks a non-default socket.
`doc/README-debug.md` has the kernel-state checklist (`/proc/net/ip_mr_vif`, `ip_mr_cache`,
`netstat -gn`).

## Architecture

Single-threaded, single process. `main.c` runs a `select()` loop over file descriptors registered
via `register_input_handler()` (IGMP socket, PIM socket, routing socket/netlink, pimctl IPC), with
`timer.c` providing a delta-queue of callbacks in milliseconds on the monotonic clock; `timer()` in
`main.c` re-arms itself every `TIMER_INTERVAL` to age most protocol state, while the Join,
Prune-Pending and Assert Timers (deadlines acted on by `route_timers_run()` in `route.c`) and the
triggered Hello schedule callouts of their own. All protocol state is global (declared `extern` in `defs.h`), so ordering of the `init_*()` calls in `main()` matters:
`init_vifs()` before `init_rp_and_bsr()` / `add_static_rp()`. `restart()` (SIGHUP, `pimctl restart`)
tears the same state down and rebuilds it in that order; state added anywhere must be reset there
too, or it leaks or goes stale across a reload.

Layers, roughly bottom-up:

- **Kernel/OS glue.** `kern.c` wraps every `setsockopt`/`MRT_*` call (add/del vif, add/change MFC,
  counters). `netlink.c` (Linux) and `routesock.c` (BSD) both implement `init_routesock()` and
  `k_req_incoming()` — the unicast RPF lookup PIM depends on; only one is compiled in, selected by
  the `NETLINK` automake conditional in `src/Makefile.am`. `include/` holds the PIM header
  every build uses and DragonFly's `ip_mroute.h`, which that system keeps elsewhere.
- **Interfaces (vifs).** `vif.h`'s `struct uvif` is one virtual interface; the `uvifs[MAXVIFS]`
  array indexed by `vifi_t` is the universal handle passed around the protocol code, and interface
  sets are bitmaps (`PIMD_VIFM_*`). `config.c` populates it from `getifaddrs()` (`config_vifs_from_kernel()`)
  then applies `pimd.conf` (`config_vifs_from_file()`, one `parse_*()` per keyword). `vif.c` starts/stops
  vifs, maintains the register vif, and ages neighbors/queriers.
- **Packet I/O.** `igmp.c` and `pim.c` own the raw sockets, receive buffers, checksums and
  fragmentation, and dispatch to the protocol handlers. `inet.c` has address helpers; a log line
  formats an address with `INET_FMT(addr)` and a network with `NETNAME(addr, mask)` (`defs.h`), each
  into a buffer of its own that lives until the end of the enclosing block, so the pointer must not
  be kept past it.
- **Protocol state machines.** One file per PIM message family, each with its
  `receive_pim_*()`/`send_pim_*()` pair: `pim_proto.c` Hello, neighbours and DR election, and the
  helpers the others share; `pim_register.c` register and register-stop, with the Anycast-RP
  copies; `pim_jp_proto.c` join/prune, with the `build_jp_message_t` per-neighbor message builder
  and `add_jp_entry()`; `pim_assert_proto.c` assert; `pim_bsr.c` bootstrap and cand-RP-adv.  The
  wire format is decoded in `pim_parse.c` and written through `pim_encode.c`, and the Join/Prune
  and Assert machines decide in `pim_jp.c` and `pim_assert.c`, which read no global.
  `igmp_proto.c` handles IGMPv1/v2/v3 membership, querier election and per-group timers.
- **Multicast routing table.** `mrt.c` owns the entry graph: `srcentry_t` (source, or RP — same
  struct aliased as `rpentry_t`) and `grpentry_t` lists, each `mrtentry_t` linked into both a source
  list and a group list, with `MRTF_*` flags distinguishing (S,G), (\*,G), (\*,\*,RP) and kernel-cache
  mirrors. `find_route(src, grp, flags, create)` is the single lookup/allocation entry point.
- **Forwarding decisions.** `route.c` reacts to kernel upcalls (`process_kernel_call()` →
  cache-miss / wrong-iif), computes incoming interface (`set_incoming()`) and outgoing interface sets
  (`calc_oifs()` folds `joined_oifs`, `pruned_oifs`, `asserted_oifs`, `leaves`), pushes changes down
  through `change_interfaces()`, and handles the RPT→SPT switch (`check_spt_threshold()`).
- **RP/BSR.** `rp.c` keeps the cand-RP list and group-mask list, the RP hash (`rp_match()`), BSR
  timers, and remapping of groups when the RP set changes.
- **Introspection.** `ipc.c` is a UNIX-socket server: `cmds[]` maps textual `pimctl` commands to
  `show_*()` functions that print to a `FILE *`. `pimctl.c` is the standalone client. `debug.c`
  holds `logit()` and the debug-subsystem bitmask (`-d`).
  Adding a `pimctl` command means adding an `IPC_*` enum value, a `cmds[]` row and a dispatch case.
  A table is declared once, in the function that fills it in -- an array of `struct ipc_field`
  (`defs.h`), one entry per column, built with `IPC_STR()`, `IPC_NUM()` and `IPC_OPT()` and handed
  to `ipc_row()` between an `ipc_table()` and an `ipc_table_end()` -- and either of two writers
  renders it, the columns or the JSON of `pimctl -j`. The heading comes off the first row, so a
  column added to one form is in the other by construction and an empty table prints no header;
  a width must be at least as wide as its heading. `show status` is the other shape, single values
  written with the `ipc_kv_*()` of `ipc.c`, where a section is a key prefix rather than an object
  and `IPC_KV_COL` keeps a space in front of every colon, so that " : " tells such a line from a
  table row.
  A dump whose text form is prose rather than a table -- `dump_anycast_rp()`, `dump_autorp()` --
  asks `ipc_json()` and renders the two separately. `show mrt detail`'s per-interface maps and
  timers have no JSON form, and JSON is the table without them.
- `trace.c` answers mtrace queries and mrinfo's DVMRP neighbour requests; pimd handles no other
  DVMRP message.

`lib/` holds fallback implementations (`strlcpy`, `strlcat`, `strtonum`, `arc4random`) pulled in
via `AC_REPLACE_FUNCS` only when libc lacks them — do not call them
conditionally, just use them.

## Conventions

Old C code with a deliberately preserved style (see `.github/CONTRIBUTING.md`): four spaces for the
first indent level, tabs beyond that, `case` indented inside `switch`, ~100 column lines, Emacs
`indent-tabs-mode: t` footer at the bottom of each file. Match the surrounding file rather than
reformatting. The warning set is the one `configure` probes (see Build above); `logit()` is
`printf`-format checked. Anything file-local is `static`, and what crosses a file is declared in
`src/defs.h` rather than by an `extern` written out again in each user -- `-Wmissing-prototypes`
and `-Wmissing-variable-declarations` are in that set and CI builds `--enable-werror`, so a new
non-static symbol without a header declaration stops the build.

Portability matters: Linux, FreeBSD, NetBSD and DragonFly are all supported targets, so guard
OS-specific code the way `defs.h` and `src/Makefile.am` already do rather than assuming Linux.

User-visible changes belong in the `[UNRELEASED]` section of `ChangeLog.md`; config keywords and
CLI flags are documented in `man/pimd.conf.5`, `man/pimd.8`, `man/pimctl.8` and the sample
`pimd.conf`, which need updating in the same change.

## Security review

`doc/security-review-prompt.md` is a review prompt, not a vulnerability disclosure policy. It covers
memory safety and buffer hygiene, allocation and free paths, integer and conversion hazards, pointer
and data-flow integrity, and input validation, each keyed to CWE and SEI CERT C rules.

Read it in full and follow it — its audit checklist and its report structure — whenever the task is
to audit or security-review C code here, instead of improvising a checklist.

Apply its checklist to your own diff as well, unasked and whatever the task was called, whenever you
write or edit:

- `src/pim_proto.c`, `src/pim_register.c`, `src/pim_jp_proto.c`, `src/pim_assert_proto.c`,
  `src/pim_bsr.c`, `src/igmp_proto.c`, `src/trace.c`, `src/pim.c`, `src/igmp.c`, `src/autorp.c`,
  and the decoders `src/pim_parse.c`, `src/igmp_parse.c`, `src/autorp_parse.c` — the files that
  walk attacker-supplied network buffers, and every `receive_*()` in them;
- anywhere else that does pointer arithmetic over a received buffer, sizes an allocation, or copies
  into a fixed-size one.

Scoping this to the words "audit" and "review" is how `receive_pim_assert()` came to parse 26 bytes
out of a message `pim.c` guarantees only 4 of. It was written, reviewed and committed as a
protocol fix, and the checklist that would have caught it went unread because nobody called the task
security work. The file being touched is the trigger, not the framing of the request.

Four rules this tree wants at the point of writing, ahead of any wider review:

- **Bound before parsing.** A decoder that reads past the header checks the message length
  first, the way the decoders of `src/pim_parse.c` use `PIM_JOIN_PRUNE_MINLEN`,
  `PIM_BOOTSTRAP_MINLEN`, `PIM_CAND_RP_ADV_MINLEN` and `PIM_ASSERT_MINLEN`. Spell the constant as
  the fields being read rather than as a number, so it stays right when the parser changes.
- **A length off the wire bounds nothing by itself.** Lengths and counts taken from a packet are
  attacker input: check them against what is left of the buffer before trusting them, as the group
  loop of `pim_parse_jp()` does. Bounds derived from a packet's own header are precisely
  the "unconstrained length" the prompt says to treat as a vulnerability.
- **Copy with the wrappers.** Use `strlcpy()`/`strlcat()`/`strtonum()` from `lib/` rather than
  introducing new bounded copies, and report through `logit()`.
- **Remediated code still follows the conventions above.** Keep the surrounding indentation style;
  a security fix is not a licence to reformat.

`rules/security.cocci` is the part of that checklist a machine can decide, as twenty-four semantic
patches for Coccinelle's `spatch(1)`. Run it with `rules/run.sh`, which makes two passes and needs
both to hold: every rule has to fire on `rules/control.c`, and `src/` and `lib/` have to stay
silent. The control pass is the point -- `spatch` prints nothing both when a rule finds nothing and
when a rule is broken, so a ruleset never proven to fire proves nothing -- and it is why a rule and
its counter-example go in together, written to look like the code the rule is meant to catch. The
tree is clean, so a line out of the second pass is a regression; each line names the rule that
found it in brackets. `rules/run.sh` exits 77, automake's "skipped", when `spatch` is not
installed, so this is not a build dependency; the `Coccinelle` job of `.github/workflows/ci-linux.yml`
installs it and runs the script. Note that `spatch` honours only the *last* `--dir` on its command
line and silently drops any earlier one, which is why the script walks `src/` and `lib/` one at a
time. Note also that it borrows its regular expressions from whatever it was built against --
`spatch --version` prints which, PCRE on FreeBSD and Str on Debian and Ubuntu -- so a `=~` constraint
must not use alternation: `"^(memcpy|memmove)$"` is a literal name under Str and matches nothing,
which reads exactly like a clean run. The names a rule cares about are lists in its
`@initialize:python@` block, tested in the script; `=~` is for anchored prefixes and character
classes, which both engines read alike.

`test/cbmc/` is the other half of that idea, a bounded model checker rather than a pattern
matcher: `cbmc(1)` (`pkg install cbmc`) over a wire decoder that reads no global, with a
nondeterministic buffer allocated at exactly its length, answers whether *any* input reads out of
bounds, overflows, or breaks the decoder's contract, where a fuzzer samples. It works only on
decoders shaped for it, which is the plan of `aidd_docs/plans/parse-then-apply.md`: each
`receive_*()` split into a decode half in a file of its own (`src/autorp_parse.c` for Auto-RP,
`src/pim_parse.c` for every PIM message, `src/igmp_parse.c` for the IGMPv3 report) and an apply half that never sees the bytes, and the decode half written as a loop-free step plus
a loop over it. The shape is measured, not taste: walking whole Auto-RP messages cost 5m19s at 64
bytes and four times more per doubling, while the loop-free step is proven for every length a UDP
payload can have in 4s, and the loop only needs a few blocks once the step is proven.
`test/cbmc/run.sh` runs each proof and then each harness against mutants of its decoder, a bound
removed or an offset moved, and fails unless every mutant fails and every mutation applied, for
the reason `rules/run.sh` has a control pass; it prints the property that caught each mutant,
since a control caught by the harness itself (an unwinding bound too small for a `memcmp()`, once)
proves nothing about the decoder. A proof with a loop names its own length bound beside it in the
script, the ones without one cover every datagram. The proofs run in parallel, `JOBS` at a time:
2m28s here, 38s on the 32-core Linux host, against 6m47s one after another, the floor being the
slowest single proof. Each runs under `ulimit -v` of `CBMC_MEM` megabytes (4096 by default), and the
default `JOBS` is the core count bounded so that every job at its limit fits in half the physical
memory -- a proof that blows up fails as one proof, which is not hypothetical: one ran this 64G host
out of memory twice before it was dropped. The peaks were measured and the costly one is the whole
Join/Prune, 2.9G, its length set by its unwind depth (seven at 38 bytes, 4.4G at eight). The same
`test/cbmc/encode.c` proves `src/pim_encode.c`, the bounded writer the message builders write
through (`aidd_docs/plans/modernise-round2.md`, item 2), one put from any writer state on a buffer
of any length, which by induction is every sequence of them. `test/cbmc/assert.c` is the first
proof of a decision rather than of memory safety: `compare_metrics()`, which every Assert election
comes down to, moved into `src/pim_assert.c` for it, proven equal to the order RFC 7761 sec. 4.6.3
writes down -- a spec built from the fields and the address bytes rather than from the code's
32-bit compares and `ntohl()` -- strict, transitive, and never letting the AssertCancel's infinite
metric beat a real one (`aidd_docs/plans/assert-proofs.md`, step 1).  `proof_decide` beside them is
the transitions themselves: `assert_decide()`, the decision half of `assert_machine()` that reads a
`struct assert_view` rather than the routing table, against the two tables of sec. 4.6.1 and 4.6.2
written out as a spec, one assertion per machine, interface and state.  It found M23 to M26 of
`doc/rfc7761-compliance.md` -- each then reproduced by a `crafted` step before it was fixed -- and
holds now for every cell, under the modelling choices its comments name: pimd's AssertTrackingDesired
approximation gates every transition (M21), and "preferred" in the Winner state is against the metric
the router would assert with now.  `proof_order` is the ordering of the two machines in
`receive_pim_assert()`, sec. 4.6.2's rule and the AssertCancel exception of M14 written as
`assert_rc()` and `assert_wc_may_run()`; it found M27, the exception granted to any inferior Assert
from the winner, which no lab reaches -- that needs an (S,G) with SPTbit, and `crafted` forwards
data in steps 13c to 13g only, none built to send that Assert.  `test/cbmc/roundtrip.c` is the other direction of the decoder proofs, step 3 of the same
plan: a body written by an encoder of `src/pim_encode.c` -- Register-Stop, Assert, Null-Register,
Candidate-RP-Advertisement, Hello, Join/Prune, Bootstrap, every message pimd builds but a data
Register, which is a copy -- behind a PIM header of any four bytes, into a buffer of exactly
its length, and read back by the decoder of `src/pim_parse.c`, every field of it, for every value.
The builders of `src/pim_*.c` and `src/rp.c` call those encoders, so it is the message on the
wire that is proven; Auto-RP's announcement and mapping go through three encoders of the same
file and are read back by `src/autorp_parse.c`, two RP blocks of fixed shape per proof, since
counts left nondeterministic made every offset symbolic and one such proof took 6m41s where the
two fixed ones take a second; the Join/Prune and Bootstrap ones write a header, a group set and an entry
apiece, and the builders keep their walks of the routing table and the RP set.  A round trip cannot see a field both halves get wrong the same way, which stays the
interop labs'.  The Hello proofs fix the number of secondary addresses per proof: left
nondeterministic it made every offset of the option walk symbolic, and one proof ran to 49G before
it was stopped, where the two that replace it take under a second.  `test/cbmc/jp.c` is the
Join/Prune counterpart of `proof_decide`, step 2 of `aidd_docs/plans/jp-machines.md`:
`src/pim_jp.c` holds the downstream machines of RFC 7761 sec. 4.5.1 to 4.5.3 as a state and an
event in and an action out -- `jp_ds_decide()` for the (\*,G) and (S,G) table, `rpt_ds_decide()`
for the (S,G,rpt) one with its two transient states, `jp_et_after()` and `rpt_et_after()` for the two
machines' Expiry Timers, the second where
D3 (M35) lived -- proven against Figures 2 to 4 written out cell by cell; every site of the three
machines in `src/pim_jp_proto.c` and `src/route.c` goes through it, the state read off the entry and
the action written back by `jp_ds_state()`/`jp_ds_apply()` and `rpt_ds_state()`/`rpt_ds_apply()`.
Which bits of the entry hold a state is decided in `src/pim_jp.c` too, by `jp_ds_read()`/`jp_ds_write()`
and `rpt_ds_read()`/`rpt_ds_write()` over one interface's bits, and `proof_ds_bits` and
`proof_rpt_bits` prove that every state written is read back, so that `route.c` keeps only the
copying between those bits and the entry's bitmaps.
An (S,G) entry's Join state is `sg_joined_oifs`, joins(S,G), and not `joined_oifs`, which also
holds the copy of joins(\*,G) a new entry is seeded with.  Cutting the (\*,G) and (S,G) table out
turned up M37, a PruneEcho on the Expiry Timer's expiry that the table does not have. It exits 77 without `cbmc`; the `CBMC proofs` job of
`.github/workflows/ci-linux.yml` installs Ubuntu's (6.6.0, against FreeBSD's 6.11.0 -- the two
were compared property for property and agree) and runs it on every push.

`sparse` is not in CI either, and for different reasons than `scan-build` below. It is not
packaged on FreeBSD at all (this ran from a source build) and it needs `--disable-hardening` to be
useful: against glibc's `_FORTIFY_SOURCE=3` headers, sparse 0.6.4 cannot parse
`__builtin_dynamic_object_size` and answers 67 `undefined identifier` errors, which *mask its real
findings* -- the one thing it found here appeared only once hardening was off, so a run with the
tree's default flags is worse than no run. What it leaves on a clean tree is 26 `0` used as a NULL
pointer, nearly all of them the third member of `getopt_long()`'s `struct option` rows, plus two
warnings from `/usr/include/.../syslog.h`. Nothing worth gating on.

It is still worth running by hand, because it earned its place once: `(uint16_t)0xffffff` in
`main.c` and `pim_proto.c`, the static-RP sentinel with an `f` too many, which the cast turned
back into the `0xffff` of `PIM_HELLO_HOLDTIME_FOREVER` -- right by truncation, and invisible to
gcc, clang, CodeQL, `-fanalyzer` and `scan-build` alike, an explicit cast being exactly what
silences the compilers' own conversion warnings. The recipe is `./configure --disable-hardening
CC=cgcc && REAL_CC=gcc make`.

What sparse is really built for is out of reach here and would be a project rather than a job:
endianness checking wants the wire types annotated `__bitwise`/`__be32`, and this daemon carries
raw `uint32_t` through `htonl()` and `ntohl()` by hand.  Annotating them would put a whole class
of byte-order bug in front of a checker rather than in front of a reviewer, and it was measured
and declined (2026-10-15): a typed `htonl()`/`ntohl()` shim alone gives 208 warnings over 18
files, the conversions sit in `rp.c`, `mrt.c`, `pim_proto.c`, `config.c` and `autorp.c` rather
than in the parse and encode files, which copy addresses as bytes, and each fix retypes one of
some 494 address, group and mask declarations -- every file of the daemon, against mistakes the
CBMC round trips and the interop labs already catch on the wire.

`scan-build`, clang's static analyser, is deliberately **not** in CI, and the reason is here so
that nobody re-derives it. Over this tree (`scan-build ./configure && scan-build make`, llvm 19)
it answers sixteen, and all sixteen are noise or cosmetics: five dead stores that change nothing
(two of them a `num_groups_tmp` reassigned identically seven lines later); six null dereferences
that cannot happen -- five in `mrt.c`, where its own path notes take `flags & (MRTF_SG|MRTF_WC)`
false and then `flags & MRTF_SG` true, and one in `rp.c`, where a defensive `rp->group != NULL` in
`age_misc()` is the only reason it believes the pointer can be NULL at all, `add_rp_grp_entry()`
setting it on every entry it links; three `errno`-after-`__builtin_object_size` artifacts of the
fortified headers; one `setsockopt(sd, IPPROTO_IP, MRT_DONE, NULL, 0)`, which is how that option
is spelled; and one leak of a block the `cmds` list owns through its `argv`. A job that fails on
that is a job somebody turns off, and the classes it is good at are already covered by CodeQL and
`-fanalyzer`. It earned its keep once, on its first run -- `try_connect()` reading `errno` after
`close()`, fixed -- so re-run it by hand after changing the daemon's error paths, and compare
against that list.

The newest two are about a length rather than a buffer, and came out of a bug rather than a
checklist: a `write()`, `send()`, `sendmsg()` or `recvmsg()` whose result is compared against the
length it was given, in the call's own expression or a few lines down, which reads a partial
transfer as an error. That is what killed a separated pimd under load (see `src/privsep.c`'s
`msg_send()`), and the pass that introduced the rule found two more of them in `src/ipc.c`, where a
reply longer than the socket buffer was truncated rather than finished. `read()` and `recv()` are
deliberately outside the rule: asking whether a buffer came back full is also how a reader asks
whether there is more, which `pimctl.c` does, and a pattern cannot tell that from an error test.

Two other rules are about this tree rather than about C, and are the ones worth adding to: a
`receive_pim_*()` that never compares its `len` argument to anything (the `receive_pim_assert()`
bug above, as a pattern), and a `uvifs[]` subscript taking a vif index straight from
`find_vif_direct()` or `local_address()` without testing it against `NO_VIF` -- which is
`MAXVIFS`, one past the end of the array.  Two more guarded the `s1..s4` static buffers `inet.c`
used to format addresses into, one call formatting two addresses into the same one and a buffer
sized by another; `INET_FMT()` and `NETNAME()` give every use a buffer of its own, so the buffers
and both rules are gone. The rest are the ordinary C classes, grouped by the section of
`doc/security-review-prompt.md` they come from. The format-string rules went in when nothing in
the build looked for a `printf()` whose format is not a literal; `configure` probes `-Wformat=2`
now, which covers the same ground, and they stay because the probe can drop it -- an older
compiler that will not take the flag still gets the `spatch` pass, which needs no compiler at all.
The mtrace copy fixed in `src/trace.c` was found this way.

Three analysers run in CI beside those rules, and they are not interchangeable (four counting
`gcc -fanalyzer`, the `analyzer` job of `.github/workflows/ci-linux.yml`, which walks each
function's paths at compile time and is seconds rather than minutes -- it found the one leak in
`accept_group_report()` that `logit(LOG_ERR)`'s usual `exit()` had been hiding):
`.github/workflows/codeql.yml` builds a CodeQL database from a real compile and runs the
`security-extended` suite on every push and pull request, which is dataflow and taint over the
whole program -- the "is there a path from this `recvfrom()` to that subscript" question, answered
on the diff that introduced it; `.github/workflows/coverity.yml` is interprocedural too but runs
weekly, its free tier capping submissions; `rules/run.sh` is the pattern matcher, and the only one
of the three that knows anything about this tree in particular. All three analyse what the Linux
build compiles, so `routesock.c` and the BSD branches of `kern.c` are in none of them, and not for
want of a FreeBSD job: `ci-freebsd.yml` and `sanitize.yml` build that half in a
`vmactions/freebsd-vm` guest on a Linux runner, but CodeQL builds its database by tracing the
compiler and its CLI is Linux, macOS and Windows only, so the analyser cannot follow the compile
into the guest. That half stays the labs' and the sanitizer VM's to cover. A CodeQL finding gets a decision, dismissed in the Security tab with a reason or fixed;
queries are not silenced one at a time without one written down.
