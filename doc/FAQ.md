Mini FAQ
========

* Q: My RP is a Cisco router, but it doesn't work with pimd?

  If your Cisco is running PIM-SMv1, it won't work with pimd which
  implements only PIM-SMv2.  You need to upgrade/configure your Cisco to
  run PIM-SMv2.
	
  If your Cisco is indeed running PIM-SMv2, and it is the RP, this used
  to call for a `--enable-broken-crc` build.  That flag is gone, and so
  is the need for it: a PIM Register checksum covers the first 8 bytes
  only, the PIM header and the next 4, not the encapsulated data packet.
  Some older routers checksummed the whole message instead, which RFC
  7761 sec. 4.9.3 says should be accepted as well, for exactly this
  reason.  pimd sends the first form and accepts either one, see the
  checksum test in `receive_pim_register()`, `src/pim_register.c`.

* Q: Do I need to re-configure my Linux kernel to run pimd?

  Maybe, most major GNU/Linux distributions today ship with multicast
  capable Linux kernels.  However, do make a habit of verifying that
  you have at least the following:

	    CONFIG_IP_MULTICAST
		CONFIG_IP_PIMSM_V2
		CONFIG_IP_MROUTE

  `CONFIG_IP_PIMSM_V1` is not needed: pimd speaks PIM version 2 only.
  `CONFIG_IP_MROUTE_MULTIPLE_TABLES` is needed only to run pimd with
  `-t ID`, one instance per multicast routing table; pimd says so when
  it is missing.  A current distribution kernel has all of these set,
  Ubuntu 26.04's 7.0 kernel for one, so this is mostly a question for a
  kernel you configure yourself.

  Also, make sure to check that NETLINK related settings are enabled,
  because that is the interface pimd uses on Linux for its unicast
  routing lookups, not routing sockets.

  Make sure that those options are set to "y" to include the relevant
  code in the kernel; if you enable them as modules, then you may have
  to load that module after you boot with the new kernel.  One way to
  find-out if multicast routing is not working, is to use command `cat
  /proc/sys/net/ipv4/conf/eth0/mc_forwarding` after you have started
  pimd (you may use other interface name instead of `eth0`).  If it
  returns zero, multicast forwarding on that interface is not working.

* Q: I tried pimd on Linux, but I get the following error message:

		netlink socket: Address family not supported by protocol

  You need to enable the NETLINK related stuff in the kernel and
  recompile it.

* Q: pimd compiled and is running on a single machines, but when I run
  it on 2+ machines, the multicast packets do not reach the receivers.

  Without detailed debug information this cannot be answered.  Please
  file a scheme (topology map) of your network at the [GitHub issue
  tracker][tracker], along with the debug output from each router.  Note
  that the subsystems of `-d` only select what is logged, the level has
  to allow it through as well, so it takes all three flags:

        pimd -n -l debug -d all

* Q: How do I debug my multicast routing?

  Check [README-debug.md][debug] for some hints.

* Q: How do I use pimd with GRE tunnels?

  See the file [README-config.md][config] for examples.

* Q: How do I run pimd but without configuring it as a Cand-RP and/or a
  Cand-BSR?

  See the file [README-config.md][config] for details.

* Q: I have set the `phyint dr-priority` to 10, but another router is
  still elected as DR, why?

  This happens when not all routers on a LAN advertise the *DR Priority*
  option in PIM Hello messages.  Check with tcpdump or wireshark to find
  the culprit.  Versions of pimd older than v2.3.0 did not support the
  *DR Priority* option.

* Q: How do I configure pimd to do FOO?

  See file [README-config.md][config].  If the answer is not there, ask
  the question, or file a bug report, at the [GitHub issue
  tracker][tracker].


[debug]:   https://github.com/ocochard/pimd/blob/master/doc/README-debug.md
[config]:  https://github.com/ocochard/pimd/blob/master/doc/README-config.md
[tracker]: https://github.com/ocochard/pimd/issues 

<!--
  -- Local Variables:
  -- mode: markdown
  -- End:
  -->
