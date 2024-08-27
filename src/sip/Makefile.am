AM_CPPFLAGS = -Wall -Wextra -Wmissing-prototypes -g $(all_includes) $(SOFIA_CFLAGS)

bin_PROGRAMS = \
	osmo-cc-sip-endpoint

osmo_cc_sip_endpoint_SOURCES = \
	sip.c \
	main.c

osmo_cc_sip_endpoint_LDADD = \
	$(COMMON_LA) \
	../liboptions/liboptions.a \
	../liblogging/liblogging.a \
	$(LIBOSMOCORE_LIBS) \
	$(LIBOSMOCC_LIBS) \
	$(SOFIA_LIBS)

