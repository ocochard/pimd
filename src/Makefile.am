# subdir-objects for the replacement functions in lib/
AUTOMAKE_OPTIONS  = subdir-objects

AM_CFLAGS         = @PIMD_CFLAGS@
AM_LDFLAGS        = @PIMD_LDFLAGS@
AM_CPPFLAGS       = -I$(top_srcdir)/include
AM_CPPFLAGS      += -DSYSCONFDIR=\"@sysconfdir@\" -DRUNSTATEDIR=\"@runstatedir@\"
if LINUX
AM_CPPFLAGS      += -DRAW_OUTPUT_IS_RAW -DIOCTL_OK_ON_RAW_SOCKET
endif

sbin_PROGRAMS     = pimd pim6d pimctl

pimd_SOURCES      = main.c
pimd_LDADD        = libpimd.a

pim6d_SOURCES     = main.c
pim6d_CPPFLAGS    = $(AM_CPPFLAGS) -DPIM_IPV=6
pim6d_LDADD       = libpim6d.a

pimctl_SOURCES    = pimctl.c queue.h tempfile.c text.c text.h
pimctl_LDADD      = $(LIBOBJS)

# Everything but main.c, in a convenience library rather than in
# pimd_SOURCES, so that something else can link the daemon's own objects
# without a second copy of this list: the fuzz harnesses of test/fuzz/ call
# the parsers in-process, and a harness supplies its own main().  Nothing
# about the pimd binary changes -- the library is static, built from the
# same sources with the same flags, and is not installed.
noinst_LIBRARIES  = libpimd.a libpim6d.a
common_sources    = bfd.c bfd.h bfd_parse.c config.c debug.c debug.h defs.h	\
		    dvmrp.h igmp_parse.c igmp_proto.c igmpv2.h igmpv3.h		\
		    inet.c ipc.c kern.c mrt.c mrt.h pathnames.h pim_addr.h	\
		    pim.c pim_assert.c pim_encode.c pim_jp.c pim_parse.c	\
		    pidfile.c pim_assert_proto.c pim_bsr.c pim_jp_proto.c	\
		    pim_proto.c pim_register.c pimd.h privsep.c privsep.h queue.h	\
		    route.c rp.c tempfile.c text.c text.h timer.c vif.c vif.h

# The RPF lookups, one file or the other: netlink.c always on Linux, and
# on the BSDs when configured with --enable-netlink.
if NETLINK
common_sources   += netlink.c
else
common_sources   += routesock.c
endif

libpimd_a_SOURCES = $(common_sources) autorp.c autorp.h autorp_parse.c igmp.c	\
		    trace.c trace.h

# pim6d, the daemon for IPv6: the same files compiled with PIM_IPV set to 6,
# which src/pim_addr.h turns into the type of an address, and in place of the
# ones about IPv4 alone its own.
libpim6d_a_SOURCES  = $(common_sources) icmp6.c kern6.c mld.c pim6.c
libpim6d_a_CPPFLAGS = $(AM_CPPFLAGS) -DPIM_IPV=6

# The lib/ replacements go into the archive rather than beside it, so that
# one -l is the whole daemon: a program in another directory linking
# libpimd.a would otherwise need LIBOBJS as well, and automake sets the
# path they live at only in the directory that asks for them.
libpimd_a_LIBADD  = $(LIBOBJS)
libpim6d_a_LIBADD = $(LIBOBJS)
