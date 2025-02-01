AC_INIT([osmo-cc-sip-endpoint],m4_esyscmd([./git-version-gen .tarball-version]),[jolly@eversberg.eu])

AM_INIT_AUTOMAKE([dist-bzip2])

AC_CONFIG_MACRO_DIR([m4])

dnl kernel style compile messages
m4_ifdef([AM_SILENT_RULES], [AM_SILENT_RULES([yes])])

dnl checks for programs
AC_PROG_MAKE_SET
AC_PROG_CC
AC_PROG_CXX
AC_PROG_INSTALL
AC_PROG_RANLIB

dnl Checks for typedefs, structures and compiler characteristics

AC_CANONICAL_HOST

AC_CHECK_LIB([m], [main], [], [echo "Failed to find lib!" ; exit -1])
AC_CHECK_LIB([pthread], [main], [], [echo "Failed to find lib!" ; exit -1])

PKG_CHECK_MODULES(LIBOSMOCORE, libosmocore >= 1.9.0)
PKG_CHECK_MODULES(LIBOSMOCC, libosmocc >= 2.0.0)
PKG_CHECK_MODULES(SOFIA, sofia-sip-ua >= 1.12)

AC_SUBST([ARFLAGS], [rc])

AC_CONFIG_FILES([
	src/liboptions/Makefile
	src/liblogging/Makefile
	src/sip/Makefile
	src/Makefile
	Makefile])
AC_OUTPUT
