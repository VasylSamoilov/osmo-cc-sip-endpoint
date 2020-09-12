AM_CPPFLAGS = -Wall -Wextra -g $(all_includes) $(SOFIA_CFLAGS)

bin_PROGRAMS = \
	osmo-cc-sip-endpoint

osmo_cc_sip_endpoint_SOURCES = \
	sip.c \
	main.c

osmo_cc_sip_endpoint_LDADD = \
	$(COMMON_LA) \
	../libdebug/libdebug.a \
	../liboptions/liboptions.a \
	../libtimer/libtimer.a \
	../libosmocc/libosmocc.a \
	$(SOFIA_LIBS)

