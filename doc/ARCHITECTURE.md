# pimd architecture

A map of the daemon for someone about to change it: how it runs, which file does what, how a
packet travels through it, and where to make a given kind of change.  It describes the code as it
is; when the two disagree, the code wins and this file is the one to fix.

The protocol itself is in `doc/`: `rfc7761.txt` (PIM-SM, the standard to cite), `rfc5059.txt`
(BSR), `rfc4610.txt` (Anycast-RP), `pim-autorp-spec01.txt` (Auto-RP).  Where pimd departs from
RFC 7761, `doc/rfc7761-compliance.md` says so and names the test that reproduces it.  Build,
style and test commands are in `AGENTS.md` and `.github/CONTRIBUTING.md`.

## Contents

1. [Process model](#1-process-model)
2. [Source map](#2-source-map)
3. [Event loop and timers](#3-event-loop-and-timers)
4. [Packet paths](#4-packet-paths)
5. [Routing table data structures](#5-routing-table-data-structures)
6. [Where to change what](#6-where-to-change-what)
7. [Testing a change](#7-testing-a-change)

## 1. Process model

pimd runs as two processes by default (`src/privsep.c`).  The kernel checks privilege on every
multicast routing call (`MRT_*` socket options and the counter ioctls), not once when the socket
is opened, so a process that dropped root could no longer add a VIF or change a forwarding entry.
The work is therefore split:

- the **privileged parent** creates the sockets, makes the calls the kernel reserves for root,
  writes the PID file, binds the `pimctl` socket and logs.  It parses nothing from the network;
- the **unprivileged child** does everything else: every parser, timer and state machine.  It
  runs as an unprivileged user, `chroot()`ed, and on Linux under a seccomp filter
  (`priv_sandbox_enter()`).

They talk over a socketpair with fixed-size messages (`struct priv_req` / `struct priv_rep`).  No
path and no format string crosses from child to parent: a socket is asked for by an enum
(`PRIV_SOCK_IGMP`, `PRIV_SOCK_PIM`, ...), file paths are fixed before the fork, and a log line
arrives already rendered.  Descriptors come back to the child as `SCM_RIGHTS`.

```mermaid
flowchart LR
    subgraph parent["privileged parent (root)"]
        PL["parent_loop()"]
        KH["kern_*()<br/>MRT_* setsockopt, ioctls"]
        PL --> KH
    end
    subgraph child["unprivileged child (chroot, user, seccomp on Linux)"]
        LOOP["main.c select() loop"]
        PROTO["parsers, state machines,<br/>routing table, timers"]
        KERN["kern.c k_*()"]
        LOOP --> PROTO --> KERN
    end
    KERN -- "priv_*() request<br/>(fixed-size struct)" --> PL
    PL -- "reply + passed fd" --> KERN
    KH --> K[("kernel<br/>multicast forwarding")]
    NET(("network")) <-- "raw IGMP / PIM / UDP sockets<br/>(fds opened by parent)" --> LOOP
    CLI["pimctl"] <-- "UNIX socket" --> LOOP
```

The boundary is `src/kern.c`: each `k_*()` that needs privilege calls the matching `priv_*()` when
separated (`priv_enabled()`) and the kernel directly when not.  `--no-privsep` gives a single root
process, which is also how the coverage and readable-sanitizer runs work.  If the child dies, the
parent logs how and exits 1 so that a service manager restarts pimd.

A change that needs a new privileged operation means a new `priv_op`, a `priv_*()` call in the
child, a case in `parent_loop()`, and on Linux possibly a syscall added to the seccomp allowlist in
`sandbox_seccomp()`.

## 2. Source map

All of `src/` except `main.c` builds into a static library, `libpimd.a`, that `pimd` links with
`main.c`; the fuzz harnesses of `test/fuzz/` link the same library.  `pimctl` is a separate,
small program (`pimctl.c`, `text.c`, `tempfile.c`).

The same files are compiled a second time with `PIM_IPV` set to 6 into
`libpim6d.a`, which is `pim6d`, the daemon for IPv6.  An address is a `pim_addr_t`, of the family
`pim_addr.h` was compiled for, and only its helpers look inside one: over IPv6 it is a struct, so
`==` or `&` on it does not compile.  Of the files below, `igmp.c`, `trace.c`, `autorp.c` and
`autorp_parse.c` are pimd's alone, and pim6d has in their place `mld.c` (the MLD socket, dispatch,
upcalls), `pim6.c` (the PIM socket), `icmp6.c` (the MTU of the path to the RP and the Packet Too Big a DR
answers with) and `kern6.c` (the `MRT6_*` calls and the packet I/O of an IPv6 socket).  Two things follow from IPv6 rather than from the code: a VIF's `uv_lcl_addr` is the
link-local address its neighbors know it by, the others being in `uv_secaddrs`
(`vif_global_addr()`), and a link-local address says nothing without the interface it came in on,
which is `rx_ifindex` while a message is being handled.

```mermaid
flowchart TB
    subgraph ctl["Control and introspection"]
        main["main.c<br/>options, init order, select loop, SIGHUP"]
        config["config.c<br/>pimd.conf parser"]
        ipc["ipc.c<br/>pimctl server, show_*()"]
        debug["debug.c<br/>logit(), -d subsystems"]
    end
    subgraph rp_layer["RP discovery"]
        rp["rp.c<br/>RP set, rp_match(), BSR timers"]
        bsr["pim_bsr.c<br/>Bootstrap, Cand-RP-Adv"]
        autorp["autorp.c<br/>Auto-RP roles"]
    end
    subgraph proto["Protocol state machines (apply)"]
        hello["pim_proto.c<br/>Hello, neighbours, DR"]
        bfd["bfd.c<br/>BFD sessions"]
        reg["pim_register.c<br/>Register, Register-Stop, Anycast-RP"]
        jpp["pim_jp_proto.c<br/>Join/Prune messages"]
        asp["pim_assert_proto.c<br/>Assert state"]
        igmpp["igmp_proto.c<br/>membership, querier"]
        trace["trace.c<br/>mtrace, mrinfo"]
        jp["pim_jp.c<br/>pure J/P machines"]
        as["pim_assert.c<br/>pure Assert decisions"]
    end
    subgraph wire["Wire format (no global state)"]
        pparse["pim_parse.c"]
        penc["pim_encode.c"]
        iparse["igmp_parse.c"]
        aparse["autorp_parse.c"]
        bparse["bfd_parse.c"]
    end
    subgraph io["Packet I/O"]
        pim["pim.c<br/>PIM socket, checksum, dispatch"]
        igmp["igmp.c<br/>IGMP socket, dispatch, upcalls"]
    end
    subgraph table["Routing table and forwarding"]
        mrt["mrt.c<br/>(S,G) / (*,G) entries"]
        route["route.c<br/>iif/oif sets, upcalls, timers"]
    end
    subgraph os["Interfaces and OS"]
        vif["vif.c<br/>VIFs, register vif"]
        kern["kern.c<br/>MRT_* wrappers"]
        rib["routesock.c (BSD) or netlink.c (Linux)<br/>unicast RPF lookups"]
        priv["privsep.c"]
    end
    pim --> hello & reg & jpp & asp & bsr
    igmp --> igmpp & trace & route
    hello & reg & jpp & asp & bsr --> pparse
    hello & reg & jpp & asp & bsr --> penc
    igmp --> iparse
    autorp --> aparse
    jpp --> jp
    asp --> as
    proto --> mrt
    proto --> route
    bsr & autorp & config --> rp
    route --> mrt
    route --> kern
    route --> rib
    vif --> kern
    kern --> priv
    ipc --> mrt & rp & vif
```

| File | Responsibility |
|------|----------------|
| `main.c` | Command line, `init_*()` order, `select()` loop, signals, `restart()` (reload) |
| `config.c` | `pimd.conf`: `config_vifs_from_kernel()` builds VIFs from `getifaddrs()`, then `config_vifs_from_file()` applies one `parse_*()` per keyword |
| `privsep.c`, `privsep.h` | Privilege separation: parent loop, request wire format, chroot, seccomp |
| `kern.c` | Every multicast routing syscall: VIF add/delete, MFC change/delete, counters |
| `routesock.c` / `netlink.c` | `k_req_incoming()`, the unicast RPF lookup, `k_req_nexthops()`, all the next hops of a route, which `rpf_lookup()` in `route.c` chooses from under `multipath enable`, and interface events; exactly one is compiled (`--enable-netlink`, implied on Linux) |
| `vif.c`, `vif.h` | `struct uvif` and `uvifs[]`, start/stop of VIFs, the register VIF, neighbour and querier ageing |
| `pim.c` | Raw PIM socket, checksum and destination checks, `accept_pim()` dispatch by type, `send_pim()` |
| `igmp.c` | Raw IGMP socket (also the mrouter socket), `accept_igmp()` dispatch, kernel upcalls |
| `pim_parse.c` | Decoders for every PIM message: bytes in, a struct out, no global state |
| `pim_encode.c` | Bounded writer (`struct pim_writer`) and encoders for every message pimd sends, Auto-RP included |
| `igmp_parse.c`, `autorp_parse.c` | Same idea for IGMP/mtrace and Auto-RP |
| `pim_proto.c` | Hello, neighbour table, DR election, helpers shared by the other `pim_*` files |
| `bfd.c` | BFD sessions with the neighbours of a `phyint ... bfd`: sockets, timers, and `delete_pim_nbr()` when one that was up is lost |
| `bfd_parse.c` | The BFD packet, both ways, and the decisions of RFC 5880: state machine, detection time, transmit wait |
| `pim_register.c` | Register, Register-Stop, Null-Register, RFC 4610 Anycast-RP copies |
| `pim_jp_proto.c` | Join/Prune receive, the per-neighbour message builder (`add_jp_entry()`, `send_jp_message()`) |
| `pim_jp.c` | The downstream J/P state machines of RFC 7761 sec. 4.5 as pure functions (`jp_ds_decide()`, `rpt_ds_decide()`) |
| `pim_assert_proto.c` | Per-interface Assert state, messages and timers (`assert_machine()`) |
| `pim_assert.c` | Assert decisions as pure functions (`compare_metrics()`, `assert_decide()`) |
| `pim_bsr.c` | Bootstrap and Candidate-RP-Advertisement messages |
| `rp.c` | The RP set, group-to-RP hash (`rp_match()`), the RPs embedded in IPv6 group addresses, which have a pair of lists of their own (`rp_grp_obtain()`), BSR election timers, remapping groups when the set changes |
| `autorp.c` | Auto-RP: listen, announce, mapping agent, listener relay |
| `igmp_proto.c` | IGMPv1/v2/v3 membership, querier election, group timers |
| `trace.c` | Answers mtrace queries and mrinfo requests |
| `mrt.c`, `mrt.h` | Routing table entries and `find_route()` |
| `route.c` | Incoming interface (`set_incoming()`), outgoing set (`calc_oifs()`), `change_interfaces()`, kernel upcalls, SPT switch, Join/Prune/Assert timers, route ageing |
| `timer.c` | Callout queue on the monotonic clock |
| `ipc.c` | `pimctl` server: `cmds[]`, `show_*()`, table and JSON writers |
| `debug.c`, `debug.h` | `logit()`, debug subsystems |
| `inet.c` | Address helpers.  Logs format with `INET_FMT(addr)` / `NETNAME(addr, mask)` (`defs.h`), each into a buffer that lives until the end of the enclosing block: never keep the pointer past it |
| `defs.h` | Global declarations: anything used across files is declared here |
| `pimctl.c` | The client |

`include/` holds the PIM header and DragonFly's `ip_mroute.h`; `lib/` holds `strlcpy()`,
`strlcat()`, `strtonum()` and `arc4random()` for systems whose libc lacks them.

### Parse, then apply

Message handling is split in two halves.  The **decode** half (`pim_parse.c`, `igmp_parse.c`,
`autorp_parse.c`) reads only the buffer it is given and fills a struct; it reads no global and is
proven free of out-of-bounds reads by `cbmc` (`test/cbmc/`).  The **apply** half
(`receive_pim_*()`, `accept_*()`) never touches the bytes, only the decoded struct, and changes
protocol state.  The send side mirrors it: builders walk the state and write through the encoders
of `pim_encode.c`.  Likewise the J/P and Assert state machines are pure functions
(`pim_jp.c`, `pim_assert.c`) proven against the RFC's tables, and the `*_proto.c` files read state
off an entry, ask the pure function, and write the action back.

New parsing code goes in the decode half; never read a received buffer from an apply function.

## 3. Event loop and timers

Single-threaded.  `main()` calls the `init_*()` functions in a fixed order (`init_vifs()` must come
before `init_rp_and_bsr()`, `add_static_rp()` and `init_autorp()`), then loops on `select()` over
the descriptors registered with `register_input_handler()`:

| Descriptor | Handler | Registered in |
|------------|---------|---------------|
| IGMP / mrouter socket | `igmp_read()` → `accept_igmp()` | `igmp.c` |
| PIM socket | `pim_read()` → `accept_pim()` | `pim.c` |
| Interface events (routing socket / netlink) | `ifevent_read()` | `routesock.c` / `netlink.c` |
| Auto-RP UDP 496 | `autorp_read()` → `accept_autorp()` | `autorp.c` |
| BFD UDP 3784 | `bfd_read()` → `bfd_receive()` | `bfd.c`, at the first neighbour that wants a session |
| `pimctl` UNIX socket | `ipc_handle()` | `ipc.c` |

Time is handled two ways:

- `timer.c` is a callout queue in milliseconds.  The Join, Prune-Pending and Assert timers are
  deadlines run by `route_timers_run()` (`route.c`); the triggered Hello has a callout of its own.
- `timer()` in `main.c` re-arms itself every `TIMER_INTERVAL` (5 s) and ages the rest:
  `age_vifs()`, `age_routes()`, `age_misc()` (RP set and BSR), `age_autorp()`.

`restart()` (SIGHUP, `pimctl restart`) tears all of this down and rebuilds it in the same order.
**State you add must be reset there too**, or it leaks or goes stale across a reload.

## 4. Packet paths

### A PIM Join/Prune arrives

```mermaid
sequenceDiagram
    participant N as neighbour
    participant P as pim.c
    participant J as pim_jp_proto.c
    participant D as pim_parse.c
    participant M as pim_jp.c
    participant T as mrt.c
    participant R as route.c
    participant K as kern.c
    participant PP as parent
    N->>P: PIM Join/Prune
    P->>P: pim_read(), accept_pim()<br/>checksum, version, destination
    P->>J: receive_pim_join_prune()
    J->>D: pim_parse_jp()
    D-->>J: pim_jp_t (groups, sources)
    loop each group and source
        J->>T: find_route(S, G, flags, CREATE)
        J->>R: jp_ds_state()
        J->>M: jp_ds_decide(state, event)
        J->>R: jp_ds_apply(action)
        J->>R: change_interfaces(entry, iif, oifs ...)
        R->>K: k_chg_mfc()
        K->>PP: priv_chg_mfc()
        PP->>PP: MRT_ADD_MFC
    end
    Note over R: a new upstream Join, if one is needed, is queued<br/>by add_jp_entry() and sent by the Join Timer
```

### A data packet with no forwarding entry (kernel upcall)

The kernel sends an upcall on the mrouter socket for a packet it has no MFC entry for, or that
arrived on the wrong interface.  It reaches `accept_igmp()` as an IP packet of protocol 0.

```mermaid
flowchart LR
    K["kernel<br/>NOCACHE / WRONGVIF / WHOLEPKT"] --> I["igmp.c accept_igmp()<br/>ip_p == 0"]
    I --> PK["route.c process_kernel_call()"]
    PK --> CM["process_cache_miss()"]
    PK --> WI["process_wrong_iif()<br/>Assert, SPT switch"]
    PK --> WP["process_whole_pkt()"]
    CM --> FR["mrt.c find_route()"]
    FR --> CI["change_interfaces() / k_chg_mfc()<br/>register vif in the oifs if DR for a local source"]
    WP --> REG["pim_register.c send_pim_register()<br/>encapsulate to the RP"]
```

### An IGMP report

`accept_igmp()` → `igmp_parse_packet()` → `accept_group_report()` / `accept_membership_report()`
(`igmp_proto.c`) → `add_leaf()` (`route.c`) → the (\*,G) or (S,G) entry gains the interface in
`leaves`, `calc_oifs()` recomputes, and `change_interfaces()` pushes the result to the kernel.  If
the router is the DR and the upstream state changed, a Join is queued toward the RP or source.

### A `pimctl` request

`pimctl` writes a text command to the UNIX socket; `ipc_handle()` reads it, matches it against
`cmds[]` and calls a `show_*()` function.  Adding a command means an `IPC_*` enum value, a
`cmds[]` row and a dispatch case.

A table is declared once, in the function that fills it in: an array of `struct ipc_field`
(`defs.h`), one entry per column, built with `IPC_STR()`, `IPC_NUM()` and `IPC_OPT()` and handed to
`ipc_row()` between an `ipc_table()` and an `ipc_table_end()`.  Either of two writers renders it,
the columns or the JSON of `pimctl -j`.  The heading comes off the first row, so a column added to
one form is in the other by construction and an empty table prints no header; a width must be at
least as wide as its heading.  `show status` is the other shape, single values written with the
`ipc_kv_*()` of `ipc.c`, where a section is a key prefix rather than an object and `IPC_KV_COL`
keeps a space in front of every colon, so that " : " tells such a line from a table row.  A dump
whose text form is prose rather than a table (`dump_anycast_rp()`, `dump_autorp()`) asks
`ipc_json()` and renders the two separately.  `show mrt detail`'s per-interface maps and timers
have no JSON form.

## 5. Routing table data structures

All protocol state is global (declared `extern` in `defs.h`).  The multicast routing table is a
graph in `mrt.h`:

```mermaid
classDiagram
    class srcentry_t {
        address
        incoming : vifi_t
        upstream : pim_nbr_entry_t neighbour
        metric, preference
        cand_rp : set when used as rpentry_t
    }
    class grpentry_t {
        group
        rpaddr
        grp_route : the wildcard entry
        active_rp_grp
    }
    class mrtentry_t {
        flags : MRTF_SG / MRTF_WC / MRTF_RP / MRTF_SPT ...
        incoming : vifi_t
        oifs, joined_oifs, sg_joined_oifs
        pruned_oifs, rpt_pruned_oifs
        asserted_oifs, leaves
        upstream, metric, preference
        timers
    }
    class rp_grp_entry_t {
        holdtime, priority, origin
    }
    class cand_rp_t
    class grp_mask_t
    class kernel_cache_t
    srcentry_t "1" --> "*" mrtentry_t : mrtlink / srcnext
    grpentry_t "1" --> "*" mrtentry_t : mrtlink / grpnext
    mrtentry_t --> srcentry_t : source
    mrtentry_t --> grpentry_t : group
    mrtentry_t --> "*" kernel_cache_t : kernel MFC mirrors
    grpentry_t --> rp_grp_entry_t : active_rp_grp
    rp_grp_entry_t --> cand_rp_t : rp
    rp_grp_entry_t --> grp_mask_t : group
```

- Each `mrtentry_t` is linked into its source's list and its group's list.  The flags say what it
  is: (S,G) (`MRTF_SG`), (\*,G) (`MRTF_WC`), (\*,\*,RP) (`MRTF_RP`), plus the SPT bit and others.
- An RP is a `srcentry_t` too, aliased `rpentry_t`, with `cand_rp` set.
- `find_route(src, grp, flags, create)` is the single place entries are looked up and created.
- Interface sets are per-VIF byte arrays indexed by `vifi_t` (`PIMD_VIFM_*` macros).  `calc_oifs()`
  folds `joined_oifs`, `pruned_oifs`, `asserted_oifs` and `leaves` into `oifs`, which is what the
  kernel is told.
- `uvifs[MAXVIFS]` (`vif.h`) is the interface table; a `vifi_t` indexes it, and `NO_VIF`
  (`MAXVIFS`, one past the end) is "none" and must be tested before indexing.
- The RP set is `cand_rp_t` (one per RP) × `grp_mask_t` (one per group range), joined by
  `rp_grp_entry_t`, whose `origin` says whether it came from `pimd.conf`, BSR or Auto-RP.

## 6. Where to change what

| To... | Touch | Also |
|-------|-------|------|
| Add a `pimd.conf` keyword | `config.c`: a `CONF_*` value, an `EQUAL()` test in `parse_option()`, a case in the keyword `switch`, a `parse_*()` | Reset it in `restart()` if it is state; `man/pimd.conf.5`, sample `pimd.conf`, `ChangeLog.md`; a `fuzz_config` seed |
| Add a `phyint` option | `parse_phyint()` in `config.c`, a field in `struct uvif` (`vif.h`) | Same docs |
| Add a `pimctl` command | `ipc.c`: an `IPC_*` value, a `cmds[]` row, a dispatch case, a `show_*()` using `ipc_table()`/`ipc_row()` | `man/pimctl.8` |
| Add a command-line option | `main.c` (`getopt_long()` table, `usage()`) | `man/pimd.8` |
| Parse a new field of a PIM message | `pim_parse.c` (decode, bounds first), then the `receive_pim_*()` in the matching `pim_*_proto.c` / `pim_bsr.c` / `pim_register.c` | `test/cbmc/` proof, `test/fuzz/corpus/pim/` seed, `crafted` step of `test/lab.sh` |
| Send a new field | `pim_encode.c`, then the builder | `test/cbmc/roundtrip.c` |
| Change Join/Prune behaviour | `pim_jp.c` (decision) and `pim_jp_proto.c` / `route.c` (apply) | `test/cbmc/jp.c`, `crafted` steps |
| Change Assert behaviour | `pim_assert.c` (decision) and `pim_assert_proto.c` (state) | `test/cbmc/assert.c`, `shared-lan`, `assert-recover` |
| Change RP selection | `rp.c`; BSR messages in `pim_bsr.c`; Auto-RP in `autorp.c` | `bsr-elect`, `static-rp`, `autorp*` scenarios |
| Change BFD | `bfd_parse.c` (packet, decisions) and `bfd.c` (sessions) | `test/cbmc/bfd.c`, the `bfd` scenario, `frr-rp` and `arista-rp` |
| Change forwarding / oif computation | `route.c` (`calc_oifs()`, `change_interfaces()`) | Most lab scenarios |
| Change IGMP behaviour | `igmp_parse.c`, `igmp_proto.c` | `ssm`, `igmp-compat` scenarios, `fuzz_igmp`; MLD shares both files |
| Change what is only MLD or IPv6 | `mld.c`, `pim6.c`, `icmp6.c`, `kern6.c`, `pim_addr.h` | `test/lab6.sh`, `fuzz_mld`, `fuzz_pim6`, `PIM_IPV=6 test/cbmc/run.sh` |
| OS-specific code | `kern.c`, `routesock.c` / `netlink.c`, guarded as `defs.h` does | Build on Linux and a BSD |
| A new privileged kernel call | `privsep.c` / `privsep.h` (op, `priv_*()`, `parent_loop()` case), `kern.c` | `privsep` scenario; seccomp allowlist on Linux |

Rules that apply whatever the change:

- Anything used across files is declared in `defs.h`; everything else is `static`.  The build
  warns otherwise and CI builds with `--enable-werror`.
- Code that reads a received buffer checks the length first and treats every length or count in
  the packet as untrusted.  Read `doc/security-review-prompt.md` before touching the parsers.
- Match the surrounding style (`.github/CONTRIBUTING.md`) and add a `ChangeLog.md` entry for
  anything user-visible.

## 7. Testing a change

| Tool | What it answers | Needs |
|------|-----------------|-------|
| `make check` (with `--enable-fuzz`) | The fuzz corpus still passes, privsep descriptor hygiene, J/P packing | clang for the fuzzers; replay runs anywhere |
| `test/fuzz/` | A parser survives arbitrary input (`fuzz_pim`, `fuzz_igmp`, `fuzz_config`, `fuzz_ipc`, `fuzz_autorp`) | clang, `--enable-fuzz` |
| `test/cbmc/run.sh` | Decoders, encoders and the pure state machines are correct for every input | `cbmc` |
| `rules/run.sh` | Coccinelle security patterns | `spatch` |
| `test/lab.sh` | Real pimd routers in vnet jails (FreeBSD) or network namespaces (Linux), one scenario per behaviour | root |
| `test/frr-interop.sh`, `test/freebsd-interop.sh` | pimd against another implementation | FRR; an Arista vEOS image |

`test/README.md` describes each scenario and tool.  For a protocol change the usual loop is: a
`crafted` step of `test/lab.sh` that fails, the fix, the step passing, then the full lab.
