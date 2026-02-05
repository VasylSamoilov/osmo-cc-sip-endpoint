/* SIP handling
 *
 * (C) 2020 by Andreas Eversberg <jolly@eversberg.eu>
 * All Rights Reserved
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include "../safestring.h"
#include <stdint.h>
#include <stdlib.h>
#include <osmocom/core/select.h>
#include <osmocom/core/timer.h>
#include <osmocom/cc/session.h>
#include <osmocom/cc/sdp.h>
#include "../liblogging/logging.h"
#include <sofia-sip/sip_status.h>
#include <sofia-sip/su_log.h>
#include <sofia-sip/sdp.h>
#include <sofia-sip/sip_header.h>
#include <sofia-sip/stun_tag.h>
#include <sofia-sip/su_md5.h>
#include <sofia-sip/msg_addr.h>
#include <sofia-sip/msg_types.h>
#include "sip.h"

#ifndef SOFIA_SIP_GCC_4_8_PATCH_APLLIED
#warning ********************************************************
#warning Please apply the sofia-sip-gcc-4.8.patch to Sofia lib !
#warning Or compile Sofia lib with "./configure CFLAGS=-O0" !
#warning ********************************************************
#endif

#undef NUTAG_AUTO100

#define NUTAG_WITH_THIS_MSG(msg) nutag_with, tag_ptr_v(msg)

static void invite_option_timeout(void *data);
static void disconnect_timeout(void *data);

static call_t *call_create(sip_endpoint_t *sip_ep)
{
	call_t *call, **call_p;

	call = calloc(1, sizeof(*call));
	if (!call) {
		LOGP(DSIP, LOGL_ERROR, "No memory!\n");
		abort();
	}

	call_p = &sip_ep->call_list;
	while (*call_p)
		call_p = &((*call_p)->next);
	*call_p = call;

	call->sip_ep = sip_ep;

	osmo_timer_setup(&call->invite_option_timer, invite_option_timeout, call);
	osmo_timer_setup(&call->disconnect_timer, disconnect_timeout, call);

	LOGP(DSIP, LOGL_DEBUG, "Created new call\n");

	return call;
}

static void call_destroy(call_t *call)
{
	call_t **call_p;

	/* detach */
	call_p = &call->sip_ep->call_list;
	while (*call_p) {
		if (*call_p == call)
			break;
		call_p = &((*call_p)->next);
	}
	*call_p = call->next;

	free(call->sdp_local);
	free(call->sdp_remote);
	osmo_timer_del(&call->invite_option_timer);
	osmo_timer_del(&call->disconnect_timer);

	free(call);

	LOGP(DSIP, LOGL_DEBUG, "destroyed call instance\n");
}

static const char *state_names[] = {
	"IDLE",
	"OUT-INVITE",
	"IN-INVITE",
	"CONNECT",
	"OUT-DISC",
	"OUT-RELEASE",
};

static void new_state(call_t *call, enum sip_state state)
{
	if (call->state == state)
		return;
	LOGP(DSIP, LOGL_DEBUG, "Changing state %s -> %s\n", state_names[call->state], state_names[state]);
	call->state = state;
}

/* replace all internet contact lines ("c=IN ") by given type and address */
static const char *sdp_replace_contact(const char *input, const char *address)
{
	static char sdp[65000];
	char line[1024], *type, *p;
	int l = 0, o = 0;

	switch (osmo_cc_address_type(address)) {
	case osmo_cc_session_addrtype_ipv4:
		type = "IP4";
		break;
	case osmo_cc_session_addrtype_ipv6:
		type = "IP6";
		break;
	default:
		LOGP(DSIP, LOGL_ERROR, "Public IP '%s' is not IPv4 nor IPv6, please correct config!\n", address);
		return input;
	}

	while (*input) {
		if (o == sizeof(sdp) - 1)
			break;
		/* start over when reading CR/LF */
		if (*input < 32) {
			l = 0;
			sdp[o++] = *input++;
			continue;
		}
		/* read line */
		while (*input >= 32)
			line[l++] = *input++;
		line[l] = '\0';

		if (!strncmp(line, "c=IN ", 5)) {
			/* replace address */
			snprintf(line, sizeof(line), "c=IN %s %s", type, address);
		} else if (!strncmp(line, "o=", 2)) {
			/* replace address */
			if ((p = strstr(line, " IN IP")))
				snprintf(p, sizeof(line) - (p - line), " IN %s %s", type, address);
		}
		/* new length */
		l = strlen(line);
		/* line */
		if (o + l >= (int)sizeof(sdp) - 1)
			break;
		memcpy(sdp + o, line, l);
		o += l;
	}

	sdp[o] = '\0';
	return sdp;
}

static void rtp_peer_nat(sip_endpoint_t *sip_ep, char **sdp_p)
{
	if (sip_ep->remote_nat_rtp && sip_ep->remote_peer[0]) {
		/* replace peer by remote contact, note that port in peer is ignored */
		char peer[256], *p;
		strcpy(peer, sip_ep->remote_contact_peer);
		p = strchr(peer, ':');
		if (*p)
			*p = '\0';
		const char *s = sdp_replace_contact(*sdp_p, peer);
		free(*sdp_p);
		*sdp_p = malloc(strlen(s) + 1);
		memcpy(*sdp_p, s, strlen(s));
		(*sdp_p)[strlen(s)] = '\0';
	}
}

/* authenticate (remote) */
static int authenticate(sip_endpoint_t *sip_ep, nua_handle_t *nh, sip_t const *sip)
{
	sip_www_authenticate_t const *authenticate = NULL;
	char const *realm = NULL;
	char const *scheme = NULL;
	int i;
	char *cur;
	char authentication[256] = "";

	LOGP(DSIP, LOGL_DEBUG, "challenge order received\n");

	if (!sip_ep->authenticate_remote) {
		LOGP(DSIP, LOGL_NOTICE, "No remote authentication enabled, cannot authenticate us towards remote peer.\n");
		return -1;
	}
	if (!sip_ep->auth_user[0]) {
		LOGP(DSIP, LOGL_NOTICE, "No credentials available\n");
		return -1;
	}

	if (sip->sip_www_authenticate) {
		authenticate = sip->sip_www_authenticate;
	} else if (sip->sip_proxy_authenticate) {
		authenticate = sip->sip_proxy_authenticate;
	} else {
		LOGP(DSIP, LOGL_NOTICE, "No authentication header found\n");
		return -1;
	}

	scheme = (char const *) authenticate->au_scheme;
	if (authenticate->au_params) {
		for (i = 0; (cur = (char *) authenticate->au_params[i]); i++) {
			if ((realm = strstr(cur, "realm="))) {
				realm += 6;
				break;
			}
		}
	}

	if (!scheme || !realm) {
		LOGP(DSIP, LOGL_NOTICE, "No scheme or no realm in authentication header found\n");
		return -1;
	}

	snprintf(authentication, sizeof(authentication), "%s:%s:%s:%s", scheme, realm, sip_ep->auth_user, sip_ep->auth_password);
	LOGP(DSIP, LOGL_DEBUG, "auth: '%s'\n", authentication);

	nua_authenticate(nh, /*SIPTAG_EXPIRES_STR("3600"),*/ NUTAG_AUTH(authentication), TAG_END());

	return 0;
}

/* some simple nonce generator */
static void generate_nonce(char *result)
{
	sprintf(result, "%08x", (uint32_t)random());
	result += 8;
	sprintf(result, "%08x", (uint32_t)random());
	result += 8;
	sprintf(result, "%08x", (uint32_t)random());
	result += 8;
	sprintf(result, "%08x", (uint32_t)random());
}

/* check authorization (local) */
static int check_authorization(sip_authorization_t const *authorization, const char *regstr, const char *check_user, const char *check_pass, const char *check_realm, const char *check_nonce, const char **auth_text)
{
	int ret = 500;
	*auth_text = "Internal Server Error";

	char *username = NULL;
	char *realm = NULL;
	char *nonce = NULL;
	char *uri = NULL;
	char *qop = NULL;
	char *cnonce = NULL;
	char *nc = NULL;
	char *response = NULL;

	int indexnum;
	const char *cur;

	char temp[256], first_digest[2 * SU_MD5_DIGEST_SIZE + 1], second_digest[2 * SU_MD5_DIGEST_SIZE + 1], third_digest[2 * SU_MD5_DIGEST_SIZE + 1];
	su_md5_t md5_ctx;

	if (!check_nonce || !check_nonce[0] || !authorization || !authorization->au_params) {
		if (!strcmp(regstr, "REGISTER")) {
			*auth_text = "Unauthorized";
			ret = 401;
		} else {
			*auth_text = "Proxy Authentication Required";
			ret = 407;
		}
		goto end;
	}

	/* parse header (stolen from freeswitch) */
	for (indexnum = 0; (cur = authorization->au_params[indexnum]); indexnum++) {
		char *var, *val, *p, *work;
		var = val = work = NULL;
		if ((work = strdup(cur))) {
			var = work;
			if ((val = strchr(var, '='))) {
				*val++ = '\0';
				while (*val == '"') {
					*val++ = '\0';
				}
				if ((p = strchr(val, '"'))) {
					*p = '\0';
				}
		
				LOGP(DSIP, LOGL_DEBUG, "Found in Auth header: %s = %s\n", var, val);
				if (!strcasecmp(var, "username")) {
					username = strdup(val);
				} else if (!strcasecmp(var, "realm")) {
					realm = strdup(val);
				} else if (!strcasecmp(var, "nonce")) {
					nonce = strdup(val);
				} else if (!strcasecmp(var, "uri")) {
					uri = strdup(val);
				} else if (!strcasecmp(var, "qop")) {
					qop = strdup(val);
				} else if (!strcasecmp(var, "cnonce")) {
					cnonce = strdup(val);
				} else if (!strcasecmp(var, "response")) {
					response = strdup(val);
				} else if (!strcasecmp(var, "nc")) {
					nc = strdup(val);
				}
			}

			free(work);
		}
	}

	if (!username || !realm || !nonce || ! uri || !response) {
		*auth_text = "Authorization header incomplete";
		ret = 400;
		goto end;
	}

	if (check_user[0] && !!strcmp(username, check_user)) {
		*auth_text = "Authorization Username Mismatch";
		ret = 403;
		goto end;
	}
	if (!!strcmp(realm, check_realm)) {
		*auth_text = "Authorization Realm Mismatch";
		ret = 403;
		goto end;
	}
	if (!!strcmp(nonce, check_nonce)) {
		*auth_text = "Authorization Nonce Mismatch";
		ret = 403;
		goto end;
	}

	if (!check_pass[0]) {
		*auth_text = "Authorization Success (no credentials checked)";
		ret = 200;
		goto end;
	}

	/* perform hash */
	snprintf(temp, sizeof(temp), "%s:%s:%s", check_user, realm, check_pass);
	LOGP(DSIP, LOGL_DEBUG, "First hash: %s\n", temp);
	su_md5_init(&md5_ctx);
	su_md5_strupdate(&md5_ctx, temp);
	su_md5_hexdigest(&md5_ctx, first_digest);
	su_md5_deinit(&md5_ctx);

	snprintf(temp, sizeof(temp), "%s:%s", regstr, uri);
	LOGP(DSIP, LOGL_DEBUG, "Second hash: %s\n", temp);
	su_md5_init(&md5_ctx);
	su_md5_strupdate(&md5_ctx, temp);
	su_md5_hexdigest(&md5_ctx, second_digest);
	su_md5_deinit(&md5_ctx);

	if (nc && cnonce && qop)
		snprintf(temp, sizeof(temp), "%s:%s:%s:%s:%s:%s", first_digest, nonce, nc, cnonce, qop, second_digest);
	else
		snprintf(temp, sizeof(temp), "%s:%s:%s", first_digest, nonce, second_digest);
	LOGP(DSIP, LOGL_DEBUG, "Third hash: %s\n", temp);
	su_md5_init(&md5_ctx);
	su_md5_strupdate(&md5_ctx, temp);
	su_md5_hexdigest(&md5_ctx, third_digest);
	su_md5_deinit(&md5_ctx);

	if (!!strcmp(response, third_digest)) {
		*auth_text = "Authorization Failed";
		ret = 403;
		goto end;
	}

	*auth_text = "Authorization Success";
	ret = 200;

end:
	free(username);
	free(realm);
	free(nonce);
	free(uri);
	free(qop);
	free(cnonce);
	free(nc);
	free(response);

	return ret;
}

static int match_prefixes(int prefixes, const char **prefix, const char *dialing)
{
	int i;

	for (i = 0; i < prefixes; i++) {
		/* One match and we are done. */
		if (!strncmp(dialing, prefix[i], strlen(prefix[i])))
			return 1;
	}

	return 0;
}

/* this will release CC, if cc_isdn_cause or cc_sip_cause is set, and if CC is not yet released
 * also this will release SIP, if isdn_cause or sip_cause is set, and if SIP is not yet released
 * if no CANCEL / BYE is sent, call instance is released
 */
static void release_and_destroy(call_t *call, uint8_t cc_isdn_cause, uint16_t cc_sip_cause, uint8_t isdn_cause, uint16_t sip_cause, const char *sip_cause_text)
{
	char isdn_cause_str[256] = "", sip_cause_str[256] = "";
	osmo_cc_msg_t *msg;
	uint32_t cc_callref = call->cc_callref;

	osmo_timer_del(&call->disconnect_timer);

	if (isdn_cause) {
		snprintf(isdn_cause_str, sizeof(isdn_cause_str), "Q.850;cause=%d;text=\"%s\"", isdn_cause, "");
	}
	if (sip_cause) {
		snprintf(sip_cause_str, sizeof(sip_cause_str), "SIP;cause=%d;text=\"%s\"", sip_cause, "");
	}

	if (cc_callref && (cc_isdn_cause || cc_sip_cause)) {
		/* create osmo-cc message */
		if (call->state == SIP_STATE_OUT_RELEASE)
			msg = osmo_cc_new_msg(OSMO_CC_MSG_REL_CNF);
		else
		if (call->state == SIP_STATE_IDLE)
			msg = osmo_cc_new_msg(OSMO_CC_MSG_REJ_IND);
		else
			msg = osmo_cc_new_msg(OSMO_CC_MSG_REL_IND);

		/* cause */
		osmo_cc_add_ie_cause(msg, OSMO_CC_LOCATION_BEYOND_INTERWORKING, cc_isdn_cause, cc_sip_cause, 0);

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, cc_callref, msg);

		/* unlink */
		call->cc_callref = 0;
	}

	if (call->nua_handle && (isdn_cause || sip_cause)) {
		if (call->state == SIP_STATE_IN_INVITE) {
			LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", sip_cause, sip_cause_text, cc_callref);
			/* If sip_cause_text is NULL, Sofia will generate it. */
			nua_respond(call->nua_handle, (sip_cause < 300) ? 486 : sip_cause, sip_cause_text,
				TAG_IF(isdn_cause_str[0], SIPTAG_REASON_STR(isdn_cause_str)),
				TAG_END());
		} else
		if (call->state == SIP_STATE_OUT_INVITE) {
			LOGP(DSIP, LOGL_INFO, "Sending CANCEL (callref %d)\n", call->cc_callref);
			nua_cancel(call->nua_handle,
				TAG_IF(sip_cause_str[0], SIPTAG_REASON_STR(sip_cause_str)),
				TAG_IF(isdn_cause_str[0], SIPTAG_REASON_STR(isdn_cause_str)),
				TAG_END());
			return;
		} else {
			LOGP(DSIP, LOGL_INFO, "Sending BYE (callref %d)\n", call->cc_callref);
			nua_bye(call->nua_handle,
				TAG_IF(sip_cause_str[0], SIPTAG_REASON_STR(sip_cause_str)),
				TAG_IF(isdn_cause_str[0], SIPTAG_REASON_STR(isdn_cause_str)),
				TAG_END());
			return;
		}
	}

	if (call->nua_handle) {
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", call->nua_handle);
		nua_handle_destroy(call->nua_handle);
		call->nua_handle = NULL;
	}

	/* call terminated */
	new_state(call, SIP_STATE_IDLE);
	call_destroy(call);
}

static const char *create_contact(sip_endpoint_t *sip_ep, char *contact, size_t contact_size, const char *user)
{
	const char *peer, *p;

	/* provide contact with correct peer */
	if (sip_ep->public_ip[0])
		peer = sip_ep->public_ip;
	else
		peer = sip_ep->local_peer;
	if (user)
		snprintf(contact, contact_size, "sip:%s@%s", user, peer);
	else
		snprintf(contact, contact_size, "sip:%s", peer);
	/* if port is not set (maybe public IP), get it from local_peer */
	if (!strchr(peer, ':')) {
		/* append port of local peer or use 5060, if not exits */
		p = osmo_cc_port_of_address(sip_ep->local_peer);
		if (!p)
			p = "5060";
		my_strlcat(contact, ":", contact_size);
		my_strlcat(contact, p, contact_size);
	}
	LOGP(DSIP, LOGL_DEBUG, " -> Contact = %s\n", contact);

	return contact;
}

/*
 * messages from from CC
 */

static void setup_req(call_t *call, osmo_cc_msg_t *msg)
{
	char from[1024] = "";
	char asserted_id[256] = "", asserted_msg[512] = "";
	uint8_t bearer_coding, bearer_cap, bearer_mode;
	char bearer_msg[512] = "";
	char to[512] = "";
	sip_cseq_t *cseq = NULL;
	uint8_t type, plan, present, screen;
	char callerid[256], dialing[256];
	const char *sdp = sdp;
	const char *user, *peer;
	int rc;

	if (!call->sip_ep->remote_peer || !call->sip_ep->remote_peer[0]) {
		LOGP(DSIP, LOGL_NOTICE, "No remote peer set or no peer has registered to us.\n");
		release_and_destroy(call, OSMO_CC_ISDN_CAUSE_DEST_OOO, 0, 0, 0, NULL);
		return;
	}

	LOGP(DSIP, LOGL_INFO, "Sending INVITE (callref %d)\n", call->cc_callref);

	call->nua_handle = nua_handle(call->sip_ep->nua, NULL, TAG_END());
	if (!call->nua_handle) {
		LOGP(DSIP, LOGL_ERROR, "Failed to create handle\n");
		release_and_destroy(call, OSMO_CC_ISDN_CAUSE_TEMP_FAILURE, 0, 0, 0, NULL);
		return;
	}
	LOGP(DSIP, LOGL_DEBUG, " -> new nua_handle %p\n", call->nua_handle);
	
	/* caller information */
	rc = osmo_cc_get_ie_calling(msg, 0, &type, &plan, &present, &screen, callerid, sizeof(callerid));
	if (rc < 0)
		callerid[0] = '\0';
	user = NULL;
	if (call->sip_ep->local_user)
		user = call->sip_ep->local_user; // high prio
	else if (callerid[0])
		user = callerid; // low prio
	/* replace from: by local peer name, if given, otherwise use public or local ip */
	if (call->sip_ep->local_peer_name)
		peer = call->sip_ep->local_peer_name;
	else if (call->sip_ep->public_ip[0])
		peer = call->sip_ep->public_ip;
	else
		peer = call->sip_ep->local_peer;
	if (user)
		snprintf(from, sizeof(from), "sip:%s@%s", user, peer);
	else
		snprintf(from, sizeof(from), "sip:%s", peer);
	LOGP(DSIP, LOGL_DEBUG, " -> From = %s\n", from);

	/* contact information */
	create_contact(call->sip_ep, call->local_contact, sizeof(call->local_contact), user);

	/* dialing information */
	rc = osmo_cc_get_ie_called(msg, 0, &type, &plan, dialing, sizeof(dialing));
	if (rc < 0)
		dialing[0] = '\0';
	user = NULL;
	if (call->sip_ep->remote_user)
		user = call->sip_ep->remote_user; // high prio
	else if (dialing[0])
		user = dialing; // mid prio
	else if (call->sip_ep->registered_user)
		user = call->sip_ep->registered_user;
	peer = call->sip_ep->remote_peer;
	if (call->sip_ep->prefixes && user && !match_prefixes(call->sip_ep->prefixes, call->sip_ep->prefix, user)) {
		LOGP(DSIP, LOGL_NOTICE, "The call has been rejected, because no prefix matches.\n");
		release_and_destroy(call, OSMO_CC_ISDN_CAUSE_CALL_REJECTED, 0, 0, 0, NULL);
		return;
	}

	if (user) {
		snprintf(to, sizeof(to), "<sip:%s@%s", user, peer);
	} else
		snprintf(to, sizeof(to), "<sip:%s", peer);
	if (call->sip_ep->registered_params && call->sip_ep->registered_params[0]) {
		my_strlcat(to, ";", sizeof(to));
		my_strlcat(to, call->sip_ep->registered_params, sizeof(to));
	}
	my_strlcat(to, ">", sizeof(to));
	LOGP(DSIP, LOGL_DEBUG, " -> To = %s\n", to);

	/* asserted id */
	if (call->sip_ep->asserted_id) {
		snprintf(asserted_id, sizeof(asserted_id), "sip:%s@%s", call->sip_ep->asserted_id, call->sip_ep->local_peer);
		snprintf(asserted_msg, sizeof(asserted_msg), "P-Asserted-Identity: <%s>", asserted_id);
		LOGP(DSIP, LOGL_DEBUG, " -> Asserted ID = %s\n", asserted_id);
	}

	/* bearer */
	rc = osmo_cc_get_ie_bearer(msg, 0, &bearer_coding, &bearer_cap, &bearer_mode);
	if (rc >= 0) {
		snprintf(bearer_msg, sizeof(bearer_msg), "X-ISDN-Bearer-Coding: %s\nX-ISDN-Bearer-Capability: %s\nX-ISDN-Bearer-Mode: %s",
				osmo_cc_coding_value2name(bearer_coding), osmo_cc_capability_value2name(bearer_cap), osmo_cc_mode_value2name(bearer_mode));
		LOGP(DSIP, LOGL_DEBUG, " -> Bearer Coding/Capability/Mode = %s/%s/%s\n",
				osmo_cc_coding_value2name(bearer_coding), osmo_cc_capability_value2name(bearer_cap), osmo_cc_mode_value2name(bearer_mode));
		bearer_msg[sizeof(bearer_msg) - 1] = '\0';
	}

	/* SDP */
	char sdp_buffer[65536];
	rc = osmo_cc_get_ie_sdp(msg, 0, sdp_buffer, sizeof(sdp_buffer));
	if (rc >= 0) {
		sdp = sdp_buffer;
		if (call->sip_ep->public_ip[0]) {
			sdp = sdp_replace_contact(sdp, call->sip_ep->public_ip);
			LOGP(DSIP, LOGL_DEBUG, " -> Modify Contact line(s) of SDP:\n");
		}
		free(call->sdp_local);
		call->sdp_local = strdup(sdp);
		osmo_cc_debug_sdp(sdp);
	} else
		sdp = NULL;

//	cseq = sip_cseq_create(sip_home, 123, SIP_METHOD_INVITE);

	nua_invite(call->nua_handle,
		TAG_IF(from[0], SIPTAG_FROM_STR(from)),
		TAG_IF(to[0], SIPTAG_TO_STR(to)),
		TAG_IF(asserted_msg[0], SIPTAG_HEADER_STR(asserted_msg)),
		TAG_IF(call->local_contact[0], SIPTAG_CONTACT_STR(call->local_contact)),
		TAG_IF(bearer_msg[0], SIPTAG_HEADER_STR(bearer_msg)),
		TAG_IF(cseq, SIPTAG_CSEQ(cseq)),
		NUTAG_MEDIA_ENABLE(0),

		TAG_IF(sdp, SIPTAG_CONTENT_TYPE_STR("application/sdp")),
		TAG_IF(sdp, SIPTAG_PAYLOAD_STR(sdp)),
		TAG_END());

	new_state(call, SIP_STATE_OUT_INVITE);

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_PROC_IND);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
}

static void send_progress_sdp(call_t *call, const char *sdp)
{
	if (call->sdp_sent)
		return;

	LOGP(DSIP, LOGL_DEBUG, " -> Reply with 183 'Session Progress'\n");

	if (call->sip_ep->public_ip[0]) {
		sdp = sdp_replace_contact(sdp, call->sip_ep->public_ip);
		LOGP(DSIP, LOGL_DEBUG, " -> Modify Contact line(s) of SDP:\n");
	}
	free(call->sdp_local);
	call->sdp_local = strdup(sdp);
	osmo_cc_debug_sdp(sdp);

	LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", SIP_183_SESSION_PROGRESS, call->cc_callref);

	nua_respond(call->nua_handle, SIP_183_SESSION_PROGRESS,
		NUTAG_MEDIA_ENABLE(0),
		TAG_IF(call->local_contact[0], SIPTAG_CONTACT_STR(call->local_contact)),
		TAG_IF(sdp, SIPTAG_CONTENT_TYPE_STR("application/sdp")),
		TAG_IF(sdp, SIPTAG_PAYLOAD_STR(sdp)),
		TAG_END());
	call->sdp_sent = 1;
}

static void setup_ack_req(call_t *call, osmo_cc_msg_t *msg)
{
	char sdp[65536];
	int rc;

	rc = osmo_cc_get_ie_sdp(msg, 0, sdp, sizeof(sdp));
	if (rc >= 0)
		send_progress_sdp(call, sdp);
}

static void proc_req(call_t *call, osmo_cc_msg_t *msg)
{
	char sdp[65536];
	int rc;

	rc = osmo_cc_get_ie_sdp(msg, 0, sdp, sizeof(sdp));
	if (rc >= 0)
		send_progress_sdp(call, sdp);
}

static void alert_req(call_t *call, osmo_cc_msg_t *msg)
{
	char sdp[65536];
	int rc;

	rc = osmo_cc_get_ie_sdp(msg, 0, sdp, sizeof(sdp));
	if (rc >= 0)
		send_progress_sdp(call, sdp);

	if (call->sdp_sent && call->sip_ep->send_no_ringing_after_progress) {
		LOGP(DSIP, LOGL_DEBUG, "Sending no 180 'Ringing' after 183 'Session Progress' with SDP.\n");
		return;
	}

	LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", SIP_180_RINGING, call->cc_callref);

	nua_respond(call->nua_handle, SIP_180_RINGING,
		TAG_IF(call->local_contact[0], SIPTAG_CONTACT_STR(call->local_contact)),
		TAG_END());
}

static void setup_rsp(call_t *call, osmo_cc_msg_t *msg)
{
	char sdp_buffer[65536];
	const char *sdp;
	int rc;

	rc = osmo_cc_get_ie_sdp(msg, 0, sdp_buffer, sizeof(sdp_buffer));
	if (rc < 0) {
		LOGP(DSIP, LOGL_DEBUG, " -> No SDP, so we re-use the one we received earlier.\n");
		sdp = call->sdp_local;
	} else
		sdp = sdp_buffer;

	if (sdp) {
		if (call->sip_ep->public_ip[0]) {
			sdp = sdp_replace_contact(sdp, call->sip_ep->public_ip);
			LOGP(DSIP, LOGL_DEBUG, " -> Modify Contact line(s) of SDP:\n");
		}
		/* Prevent use-after-free bug, by cloning sdp before freeing sdp_local. */
		sdp = strdup(sdp);
		free(call->sdp_local);
		call->sdp_local = (char*)sdp;
		osmo_cc_debug_sdp(sdp);
	} else
		LOGP(DSIP, LOGL_INFO, "There was no SDP received during PROC/ALERT/PROGRESS/SETUP-RSP from Osmo-CC. The call will fail due to missing SDP. (callref %d)\n", call->cc_callref);

	LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", SIP_200_OK, call->cc_callref);

	nua_respond(call->nua_handle, SIP_200_OK,
		NUTAG_MEDIA_ENABLE(0),
		TAG_IF(call->local_contact[0], SIPTAG_CONTACT_STR(call->local_contact)),
		TAG_IF(sdp, SIPTAG_CONTENT_TYPE_STR("application/sdp")),
		TAG_IF(sdp, SIPTAG_PAYLOAD_STR(sdp)),
		TAG_END());

	new_state(call, SIP_STATE_CONNECT);

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_SETUP_COMP_IND);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
}

static void progress_req(call_t *call, osmo_cc_msg_t *msg)
{
	char sdp[65536];
	int rc;

	rc = osmo_cc_get_ie_sdp(msg, 0, sdp, sizeof(sdp));
	if (rc >= 0)
		send_progress_sdp(call, sdp);
}

static void info_req(call_t *call, osmo_cc_msg_t *msg)
{
	uint8_t duration_ms, pause_ms, dtmf_mode;
	char digits[256];
	char dtmf_str[256];
	int rc;

	LOGP(DSIP, LOGL_NOTICE, "SIP-INFO-REQ: received from tacs/amps side (callref=%d)\n", call->cc_callref);

	rc = osmo_cc_get_ie_dtmf(msg, 0, &duration_ms, &pause_ms, &dtmf_mode, digits, sizeof(digits));
	if (rc >= 0 && digits[0]) {
		LOGP(DSIP, LOGL_NOTICE, "SIP-INFO-REQ: DTMF '%s' -> SIP INFO (callref=%d)\n",
		     digits, call->cc_callref);
		/* SIP INFO method for DTMF (RFC 2976, application/dtmf-relay) */
		snprintf(dtmf_str, sizeof(dtmf_str), "Signal=%c\r\nDuration=%d\r\n", digits[0], duration_ms);

		LOGP(DSIP, LOGL_INFO, "Sending SIP INFO DTMF '%c' (duration=%dms, callref=%d)\n",
		     digits[0], duration_ms, call->cc_callref);

		nua_info(call->nua_handle,
			NUTAG_MEDIA_ENABLE(0),
			SIPTAG_CONTENT_TYPE_STR("application/dtmf-relay"),
			SIPTAG_PAYLOAD_STR(dtmf_str), TAG_END());
	} else {
		LOGP(DSIP, LOGL_NOTICE, "SIP-INFO-REQ: no DTMF IE found (callref=%d)\n", call->cc_callref);
	}
	
}

/* Send hookflash via SIP INFO using application/dtmf-relay with Signal=!
 * This format is compatible with Asterisk/FreeSWITCH PBX systems.
 * See RFC 2976 (SIP INFO method) and draft-location-sipinfo-dtmf for DTMF relay format. */
static void notify_req(call_t *call, osmo_cc_msg_t *msg)
{
	uint8_t notify;
	int rc;

	rc = osmo_cc_get_ie_notify(msg, 0, &notify);
	if (rc < 0)
		return;

	/* Hookflash signaled as Signal=! in application/dtmf-relay body */
	switch (notify) {
	case OSMO_CC_NOTIFY_USER_SUSPENDED:
	case OSMO_CC_NOTIFY_REMOTE_HOLD:
		LOGP(DSIP, LOGL_INFO, "Sending SIP INFO hookflash Signal=! (hold) (callref=%d)\n", call->cc_callref);
		nua_info(call->nua_handle,
			NUTAG_MEDIA_ENABLE(0),
			SIPTAG_CONTENT_TYPE_STR("application/dtmf-relay"),
			SIPTAG_PAYLOAD_STR("Signal=!\r\nDuration=400\r\n"),
			TAG_END());
		break;
	case OSMO_CC_NOTIFY_USER_RESUMED:
	case OSMO_CC_NOTIFY_REMOTE_RETRIEVAL:
		LOGP(DSIP, LOGL_INFO, "Sending SIP INFO hookflash Signal=! (retrieve) (callref=%d)\n", call->cc_callref);
		nua_info(call->nua_handle,
			NUTAG_MEDIA_ENABLE(0),
			SIPTAG_CONTENT_TYPE_STR("application/dtmf-relay"),
			SIPTAG_PAYLOAD_STR("Signal=!\r\nDuration=400\r\n"),
			TAG_END());
		break;
	default:
		LOGP(DSIP, LOGL_DEBUG, "Unhandled notify type: 0x%02x (callref=%d)\n", notify, call->cc_callref);
		break;
	}
}

static void rej_req(call_t *call, osmo_cc_msg_t *msg)
{
	uint8_t location, isdn_cause, socket_cause;
	uint16_t sip_cause;
	int rc;

	rc = osmo_cc_get_ie_cause(msg, 0, &location, &isdn_cause, &sip_cause, &socket_cause);
	if (rc < 0) {
		location = OSMO_CC_LOCATION_BEYOND_INTERWORKING;
		isdn_cause = OSMO_CC_ISDN_CAUSE_NORM_CALL_CLEAR;
		sip_cause = 486;
	}

	release_and_destroy(call, 0, 0, isdn_cause, sip_cause, NULL);
}

static void disconnect_timeout(void *data)
{
	call_t *call = data;

	LOGP(DSIP, LOGL_DEBUG, "invite options timer fired\n");

	LOGP(DSIP, LOGL_INFO, "Releasing call after disconnect timeout (callref %d)\n", call->cc_callref);

	release_and_destroy(call, call->disconnect_isdn_cause, call->disconnect_sip_cause, call->disconnect_isdn_cause, call->disconnect_sip_cause, NULL);
}

static void disc_req(call_t *call, osmo_cc_msg_t *msg)
{
	uint8_t coding, location, progress, socket_cause;
	int rc;
	bool disc_audio = false;

	rc = osmo_cc_get_ie_cause(msg, 0, &location, &call->disconnect_isdn_cause, &call->disconnect_sip_cause, &socket_cause);
	if (rc < 0) {
		location = OSMO_CC_LOCATION_BEYOND_INTERWORKING;
		call->disconnect_isdn_cause = OSMO_CC_ISDN_CAUSE_NORM_CALL_CLEAR;
		call->disconnect_sip_cause = 486;
	}

	/* Do not release, if there is late audio. But only if we don't force forwarding disconnect. */
	if (call->sip_ep->disconnect_timeout) {
		rc = osmo_cc_get_ie_progress(msg, 0, &coding, &location, &progress);
		if (rc >= 0 && coding == OSMO_CC_CODING_ITU_T && (progress == 1 || progress == 8))
			disc_audio = true;
	}

	/* Answer call to play back disconnect audio. */
	if (disc_audio && call->state == SIP_STATE_IN_INVITE) {
		char sdp[65536];

		rc = osmo_cc_get_ie_sdp(msg, 0, sdp, sizeof(sdp));
		if (rc >= 0)
			send_progress_sdp(call, sdp);

		osmo_timer_del(&call->disconnect_timer);
		new_state(call, SIP_STATE_OUT_DISC);
	}

	if (disc_audio)
		osmo_timer_schedule(&call->disconnect_timer, call->sip_ep->disconnect_timeout,0);

	if (!disc_audio)
		release_and_destroy(call, call->disconnect_isdn_cause, call->disconnect_sip_cause, call->disconnect_isdn_cause, call->disconnect_sip_cause, NULL);
}

static void rel_req(call_t *call, osmo_cc_msg_t *msg)
{
	uint8_t location, isdn_cause, socket_cause;
	uint16_t sip_cause;
	int rc;

	rc = osmo_cc_get_ie_cause(msg, 0, &location, &isdn_cause, &sip_cause, &socket_cause);
	if (rc < 0) {
		location = OSMO_CC_LOCATION_BEYOND_INTERWORKING;
		isdn_cause = OSMO_CC_ISDN_CAUSE_NORM_CALL_CLEAR;
		sip_cause = 486;
	}

	new_state(call, SIP_STATE_OUT_RELEASE);

	release_and_destroy(call, isdn_cause, sip_cause, isdn_cause, sip_cause, NULL);
}

void cc_message(osmo_cc_endpoint_t *ep, uint32_t callref, osmo_cc_msg_t *msg)
{
	sip_endpoint_t *sip_ep = ep->priv;
	call_t *call;

	/* hunt for callref */
	call = sip_ep->call_list;
	while (call) {
		if (call->cc_callref == callref)
			break;
		call = call->next;
	}

	/* process SETUP */
	if (!call) {
		if (msg->type != OSMO_CC_MSG_SETUP_REQ) {
			LOGP(DSIP, LOGL_ERROR, "received message without call instance, please fix!\n");
			return;
		}
		/* creating call instance, transparent until setup with hdlc */
		call = call_create(sip_ep);
		if (!call) {
			LOGP(DSIP, LOGL_ERROR, "Cannot create calll instance.\n");
			abort();
		}
		/* link with cc */
		call->cc_callref = callref;
	}

	switch (msg->type) {
	case OSMO_CC_MSG_SETUP_REQ: /* dial-out command received from epoint */
		setup_req(call, msg);
		break;

	case OSMO_CC_MSG_SETUP_ACK_REQ: /* more information is needed */
		if (call->state != SIP_STATE_IN_INVITE)
			break;
		setup_ack_req(call, msg);
		break;

	case OSMO_CC_MSG_PROC_REQ: /* call of endpoint is proceeding */
		if (call->state != SIP_STATE_IN_INVITE)
			break;
		proc_req(call, msg);
		break;

	case OSMO_CC_MSG_ALERT_REQ: /* call of endpoint is ringing */
		if (call->state != SIP_STATE_IN_INVITE)
			break;
		alert_req(call, msg);
		break;

	case OSMO_CC_MSG_SETUP_RSP: /* call of endpoint is connected */
		if (call->state != SIP_STATE_IN_INVITE)
			break;
		setup_rsp(call, msg);
		break;

	case OSMO_CC_MSG_SETUP_COMP_REQ: /* call of endpoint is connected */
		break;

	case OSMO_CC_MSG_PROGRESS_REQ: /* progress */
		if (call->state != SIP_STATE_IN_INVITE)
			break;
		progress_req(call, msg);
		break;

	case OSMO_CC_MSG_INFO_REQ: /* overlap dialing */
		if (call->state != SIP_STATE_CONNECT)
			break;
		info_req(call, msg);
		break;

	case OSMO_CC_MSG_NOTIFY_REQ: /* display and notifications */
		if (call->state != SIP_STATE_CONNECT)
			break;
		/* send hookflash via SIP INFO (flash from mobile) */
		notify_req(call, msg);
		break;

	case OSMO_CC_MSG_REJ_REQ: /* call has been rejected */
		rej_req(call, msg);
		break;

	case OSMO_CC_MSG_DISC_REQ: /* call has been disconnected */
		disc_req(call, msg);
		break;

	case OSMO_CC_MSG_REL_REQ: /* release sip call port */
		rel_req(call, msg);
		break;

	default:
		LOGP(DSIP, LOGL_ERROR, "received an unsupported CC message: %d\n", msg->type);
	}

	osmo_cc_free_msg(msg);
}

/*
 * messages from SIP stack
 */

static void block_address(const char *block_failure, const char *src_addr, const char *why)
{
	char command[256];

	snprintf(command, sizeof(command), block_failure, src_addr);
	LOGP(DSIP, LOGL_NOTICE, "Blocking due to %s: \"%s\"\n", why, command);

	system(command);
}

static void ep_i_register(sip_endpoint_t *sip_ep, int status, nua_t *nua, nua_handle_t *nh, sip_t const *sip)
{
	nua_saved_event_t saved[1];
	nua_save_event(nua, saved);
	nua_event_data_t const *data = nua_event_data(saved);
	su_addrinfo_t *addrinfo = msg_addrinfo(data->e_msg);
	sip_authorization_t const *authorization;
	char src_addr[256];
	char contact_user[256] = "", contact_peer[512] = "",  contact_params[256] = "";
	char user_agent[256];
	const char *auth_text = NULL;
	char auth_str[256] = "";
	bool register_successful;

	LOGP(DSIP, LOGL_INFO, "Received REGISTER (registration)\n");

	getnameinfo(addrinfo->ai_addr, (socklen_t)addrinfo->ai_addrlen, src_addr, sizeof(src_addr), NULL, 0, NI_NUMERICHOST);
	LOGP(DSIP, LOGL_DEBUG, " -> from source address: %s\n", src_addr);

	if (!sip->sip_contact || !sip->sip_contact->m_url->url_host) {
		LOGP(DSIP, LOGL_NOTICE, "Not found, because we don't have a contact line\n");
		LOGP(DSIP, LOGL_INFO, "Sending REGISTER response: %d %s (registration)\n", SIP_404_NOT_FOUND);
		nua_respond(nh, SIP_403_FORBIDDEN, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_END());
		nua_destroy_event(saved);
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
		nua_handle_destroy(nh);
		return;
	}

	if (sip->sip_contact->m_url->url_user)
		my_strlcpy(contact_user, sip->sip_contact->m_url->url_user, sizeof(contact_user));
	if (sip->sip_contact->m_url->url_params)
		my_strlcpy(contact_params, sip->sip_contact->m_url->url_params, sizeof(contact_params));
	if (sip_ep->remote_nat_sip) {
		switch (addrinfo->ai_addr->sa_family) {
		case AF_INET:
			snprintf(contact_peer, sizeof(contact_peer), "%s:%d", src_addr, ntohs(((struct sockaddr_in *) addrinfo->ai_addr)->sin_port));
			break;
		case AF_INET6:
			snprintf(contact_peer, sizeof(contact_peer), "[%s]:%d", src_addr, ntohs(((struct sockaddr_in6 *) addrinfo->ai_addr)->sin6_port));
			break;
		}
		LOGP(DSIP, LOGL_DEBUG, " -> contact %s@%s (given by source address)\n", contact_user, contact_peer);
	} else {
		if (sip->sip_contact->m_url->url_host) {
			my_strlcpy(contact_peer, sip->sip_contact->m_url->url_host, sizeof(contact_peer));
			if (sip->sip_contact->m_url->url_port && sip->sip_contact->m_url->url_port[0]) {
				my_strlcat(contact_peer, ":", sizeof(contact_peer));
				my_strlcat(contact_peer, sip->sip_contact->m_url->url_port, sizeof(contact_peer));
			}
		}
		LOGP(DSIP, LOGL_DEBUG, " -> contact %s@%s (given by remote)\n", contact_user, contact_peer);
	}

	if (sip->sip_user_agent && sip->sip_user_agent->g_string) {
		my_strlcpy(user_agent, sip->sip_user_agent->g_string, sizeof(user_agent));
		LOGP(DSIP, LOGL_DEBUG, " -> User Agent \"%s\"\n", user_agent);
	}

	if (sip_ep->remote_user_agent && !!strcmp(user_agent, sip_ep->remote_user_agent)) {
		if (sip_ep->block_failure)
			block_address(sip_ep->block_failure, src_addr, "invalid remote user agent");
		LOGP(DSIP, LOGL_INFO, "Sending REGISTER response: %d %s (registration) because user agnet does not match\n", SIP_403_FORBIDDEN);
		nua_respond(nh, SIP_403_FORBIDDEN, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_END());
		nua_destroy_event(saved);
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
		nua_handle_destroy(nh);
		return;
	}

	if (!sip_ep->local_register) {
		LOGP(DSIP, LOGL_DEBUG, "forbidden, because we don't accept registration\n");
		LOGP(DSIP, LOGL_INFO, "Sending REGISTER response: %d %s (registration)\n", SIP_403_FORBIDDEN);
		nua_respond(nh, SIP_403_FORBIDDEN, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_END());
		nua_destroy_event(saved);
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
		nua_handle_destroy(nh);
		return;
	}

	if (sip_ep->authenticate_local && sip_ep->auth_realm[0]) {
		authorization = sip->sip_authorization;
		status = check_authorization(authorization, "REGISTER", sip_ep->auth_user, sip_ep->auth_password, sip_ep->auth_realm, sip_ep->register_nonce, &auth_text);
		if (status == 401) {
			if (!sip_ep->register_nonce[0])
				generate_nonce(sip_ep->register_nonce);
			snprintf(auth_str, sizeof(auth_str), "Digest realm=\"%s\", nonce=\"%s\", algorithm=MD5, qop=\"auth\"", sip_ep->auth_realm, sip_ep->register_nonce);
		}
	} else {
		status = 200;
		auth_text = "Authentication not required";
	}
	LOGP(DSIP, LOGL_DEBUG, " -> Authentication: %d %s\n", status, auth_text);
	if (sip->sip_expires)
		LOGP(DSIP, LOGL_DEBUG, " -> Expires: %d\n", (int)sip->sip_expires->ex_delta);

	if (status == 200) {
		/* Destroy old handle, if any and set new handle. */
		if (sip_ep->register_handle) {
			LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", sip_ep->register_handle);
			nua_handle_destroy(sip_ep->register_handle);
			sip_ep->register_handle = NULL;
		}
		sip_ep->register_handle = nh;
		LOGP(DSIP, LOGL_DEBUG, "assigning nua_handle %p to inbound registration\n", sip_ep->register_handle);
		register_successful = true;
		my_strlcpy(sip_ep->remote_contact_user, contact_user, sizeof(sip_ep->remote_contact_user));
		my_strlcpy(sip_ep->remote_contact_peer, contact_peer, sizeof(sip_ep->remote_contact_peer));
		my_strlcpy(sip_ep->remote_contact_params, contact_params, sizeof(sip_ep->remote_contact_params));
		sip_ep->registered_user = sip_ep->remote_contact_user;
		sip_ep->remote_peer = sip_ep->remote_contact_peer;
		sip_ep->registered_params = sip_ep->remote_contact_params;
		sip_ep->register_nonce[0] = '\0';
		if (sip->sip_expires && sip->sip_expires->ex_delta == 0) {
			LOGP(DSIP, LOGL_INFO, "This in an unregister session.\n");
			osmo_timer_del(&sip_ep->register_expire_timer);
			sip_ep->remote_peer = NULL;
		}
		if (sip->sip_expires && sip->sip_expires->ex_delta > 0) {
			LOGP(DSIP, LOGL_DEBUG, "Starting expire timer with extra 10 seconds: %d seconds\n", (int)sip->sip_expires->ex_delta + 10);
			osmo_timer_schedule(&sip_ep->register_expire_timer, sip->sip_expires->ex_delta + 10,0);
		}
		/* start option timer */
		if (sip_ep->register_options_interval) {
			LOGP(DSIP, LOGL_DEBUG, "Register ok, scheduling option timer with %d seconds\n", sip_ep->register_options_interval);
			osmo_timer_schedule(&sip_ep->register_option_timer, sip_ep->register_options_interval,0);
		}
	}

	LOGP(DSIP, LOGL_INFO, "Sending REGISTER response: %d %s (registration)\n", status, auth_text);

	nua_respond(nh, status, auth_text, SIPTAG_CONTACT(sip->sip_contact), NUTAG_WITH_THIS_MSG(data->e_msg), TAG_IF(auth_str[0], SIPTAG_WWW_AUTHENTICATE_STR(auth_str)), TAG_END());
	nua_destroy_event(saved);
	if (!register_successful) {
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
		nua_handle_destroy(nh);
	}

	if (sip_ep->block_failure && status == 403)
		block_address(sip_ep->block_failure, src_addr, "failed authentication");
}

static void ep_r_register(sip_endpoint_t *sip_ep, int status, char const *phrase, nua_handle_t *nh, sip_t const *sip)
{
	int rc;

	LOGP(DSIP, LOGL_INFO, "Received REGISTER response: %d %s (registration)\n", status, phrase);

	switch (status) {
	case 200:
		status_200:
		/* if not registered, become registered and start register interval timer */
		if (sip_ep->register_state != REGISTER_STATE_REGISTERED) {
			if (sip_ep->register_interval)
				osmo_timer_schedule(&sip_ep->register_retry_timer, sip_ep->register_interval,0);
			sip_ep->register_state = REGISTER_STATE_REGISTERED;
		}
		/* start option timer */
		if (sip_ep->register_options_interval) {
			LOGP(DSIP, LOGL_DEBUG, "Register ok, scheduling option timer with %d seconds\n", sip_ep->register_options_interval);
			osmo_timer_schedule(&sip_ep->register_option_timer, sip_ep->register_options_interval,0);
		}
		break;
	case 401:
	case 407:
		LOGP(DSIP, LOGL_DEBUG, "Register challenge received\n");
		rc = authenticate(sip_ep, nh, sip);
		if (rc < 0)
			goto status_400;
		break;
	default:
		if (status >= 200 && status <= 299)
			goto status_200;
		if (status < 400)
			break;
		status_400:
		LOGP(DSIP, LOGL_DEBUG, "Register failed, starting register timer\n");
		sip_ep->register_state = REGISTER_STATE_FAILED;
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
		nua_handle_destroy(nh);
		sip_ep->register_handle = NULL;
		/* stop option timer */
		osmo_timer_del(&sip_ep->register_option_timer);
		/* if failed, start register interval timer with REGISTER_RETRY_TIMER */
		osmo_timer_schedule(&sip_ep->register_retry_timer, REGISTER_RETRY_TIMER,0);
	}
}

static void ep_i_options(nua_t *nua, nua_handle_t *nh, sip_t const *sip)
{
	LOGP(DSIP, LOGL_INFO, "Received OPTIONS (registration)\n");

	nua_saved_event_t saved[1];
	nua_save_event(nua, saved);
	nua_event_data_t const *data = nua_event_data(saved);

	LOGP(DSIP, LOGL_INFO, "Sending OPTIONS response: %d %s (registration)\n", SIP_200_OK);

	nua_respond(nh, SIP_200_OK, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_IF(sip->sip_record_route, SIPTAG_RECORD_ROUTE(sip->sip_record_route)), TAG_END());
	nua_destroy_event(saved);
	LOGP(DSIP, LOGL_DEBUG, "nua_handle %p (register)\n", nh);

	// NOTE: nh will be destroyed by caller of this function
}

static void ep_r_options(sip_endpoint_t __attribute__((unused)) *sip_ep, int status, char const *phrase, nua_handle_t __attribute__((unused)) *nh)
{
	LOGP(DSIP, LOGL_INFO, "Received OPTIONS response: %d %s (registration)\n", status, phrase);

	if (status >= 200 && status <= 299) {
		LOGP(DSIP, LOGL_DEBUG, "options ok, scheduling option timer with %d seconds\n", sip_ep->register_options_interval);
		/* restart option timer */
		osmo_timer_schedule(&sip_ep->register_option_timer, sip_ep->register_options_interval,0);
		return;
	}

	LOGP(DSIP, LOGL_DEBUG, "Register options failed, starting register timer\n");
	sip_ep->register_state = REGISTER_STATE_FAILED;
	LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", nh);
	nua_handle_destroy(nh);
	sip_ep->register_handle = NULL;
	/* if failed, start register interval timer with REGISTER_RETRY_TIMER */
	osmo_timer_schedule(&sip_ep->register_retry_timer, REGISTER_RETRY_TIMER,0);
}

static void call_i_invite(call_t *call, nua_t *nua, nua_handle_t *nh, sip_t const *sip)
{
	nua_saved_event_t saved[1];
	nua_save_event(nua, saved);
	nua_event_data_t const *data = nua_event_data(saved);
	su_addrinfo_t *addrinfo = msg_addrinfo(data->e_msg);
	const char *from = "", *to = "", *from_name = "", *to_name = "", *from_host = "", *to_host = "";
	msg_unknown_t *msg_unk;
	const char *bearer_coding = "", *bearer_cap = "", *bearer_mode = "";
	uint8_t bearer_coding_val = OSMO_CC_CODING_ITU_T, bearer_cap_val = OSMO_CC_CAPABILITY_SPEECH, bearer_mode_val = OSMO_CC_MODE_CIRCUIT;
	char from_name_unquoted[256] = "";
	sip_authorization_t const *authorization;
	char user_agent[256] = "";
	const char *auth_text = NULL;
	char auth_str[256] = "";
	osmo_cc_msg_t *msg;
	int status;
	bool reinvite = false;
	char src_addr[256] = "";

	if (sip->sip_from) {
		if (sip->sip_from->a_url->url_user)
			from = sip->sip_from->a_url->url_user;
		if (sip->sip_from->a_display)
			from_name = sip->sip_from->a_display;
		if (sip->sip_from->a_url->url_host)
			from_host = sip->sip_from->a_url->url_host;
	}
	if (sip->sip_to) {
		if (sip->sip_to->a_url->url_user)
			to = sip->sip_to->a_url->url_user;
		if (sip->sip_to->a_display)
			to_name = sip->sip_to->a_display;
		if (sip->sip_to->a_url->url_host)
			to_host = sip->sip_to->a_url->url_host;
	}

	if (call->state != SIP_STATE_IDLE) {
		LOGP(DSIP, LOGL_INFO, "Received RE-INVITE (callref %d)\n", call->cc_callref);
		reinvite = true;
	} else {
		LOGP(DSIP, LOGL_INFO, "Received INVITE (callref %d)\n", call->cc_callref);
	}

	getnameinfo(addrinfo->ai_addr, (socklen_t)addrinfo->ai_addrlen, src_addr, sizeof(src_addr), NULL, 0, NI_NUMERICHOST);
	LOGP(DSIP, LOGL_DEBUG, " -> from source address: %s\n", src_addr);

	LOGP(DSIP, LOGL_DEBUG, " -> From = %s@%s '%s'\n", from, from_host, from_name);
	LOGP(DSIP, LOGL_DEBUG, " -> To = %s@%s '%s'\n", to, to_host, to_name);

	if (call->sip_ep->authenticate_local && call->sip_ep->auth_realm[0] && call->state == SIP_STATE_IDLE) {
		/* only authenticate remote, if we don't have a re-invite */
		authorization = sip->sip_proxy_authorization;
		status = check_authorization(authorization, "INVITE", call->sip_ep->auth_user, call->sip_ep->auth_password, call->sip_ep->auth_realm, call->sip_ep->invite_nonce, &auth_text);
		if (status == 407) {
			if (!call->sip_ep->invite_nonce[0])
				generate_nonce(call->sip_ep->invite_nonce);
			snprintf(auth_str, sizeof(auth_str), "Digest realm=\"%s\", nonce=\"%s\", algorithm=MD5, qop=\"auth\"", call->sip_ep->auth_realm, call->sip_ep->invite_nonce);
		}
	} else {
		status = 200;
		auth_text = "Authentication not required";
	}

	if (sip->sip_user_agent && sip->sip_user_agent->g_string) {
		my_strlcpy(user_agent, sip->sip_user_agent->g_string, sizeof(user_agent));
		LOGP(DSIP, LOGL_DEBUG, " -> User Agent \"%s\"\n", user_agent);
	}

	if (sip->sip_unknown) {
		msg_unk = sip->sip_unknown;
		do {
			if (!strcasecmp("X-ISDN-Bearer-Coding", msg_unk->un_name)) {
				bearer_coding = msg_unk->un_value;
				LOGP(DSIP, LOGL_DEBUG, " -> Bearer Coding \"%s\"\n", bearer_coding);
			}
			else if (!strcasecmp("X-ISDN-Bearer-Capability", msg_unk->un_name)) {
				bearer_cap = msg_unk->un_value;
				LOGP(DSIP, LOGL_DEBUG, " -> Bearer Capability \"%s\"\n", bearer_cap);
			}
			else if (!strcasecmp("X-ISDN-Bearer-Mode", msg_unk->un_name)) {
				bearer_mode = msg_unk->un_value;
				LOGP(DSIP, LOGL_DEBUG, " -> Bearer Mode \"%s\"\n", bearer_mode);
			}
			msg_unk = msg_unk->un_next;
		} while (msg_unk);
	}

	if (!reinvite && call->sip_ep->remote_user_agent && !!strcmp(user_agent, call->sip_ep->remote_user_agent)) {
		if (call->sip_ep->block_failure)
			block_address(call->sip_ep->block_failure, src_addr, "invalid remote user agent");
		LOGP(DSIP, LOGL_NOTICE, "Sending INVITE response: %d %s (callref %d) because user agent '%s' is not equal '%s'\n", SIP_403_FORBIDDEN, call->cc_callref, user_agent, call->sip_ep->remote_user_agent);
		nua_respond(nh, SIP_403_FORBIDDEN, SIPTAG_CONTACT(sip->sip_contact), TAG_END());
		nua_handle_destroy(nh);
		call_destroy(call);
		return;
	}

	if (!reinvite && call->sip_ep->match_from_host && !!strcmp(from_host, call->sip_ep->match_from_host)) {
		if (call->sip_ep->block_failure)
			block_address(call->sip_ep->block_failure, src_addr, "invalid from host");
		LOGP(DSIP, LOGL_NOTICE, "Sending INVITE response: %d %s (callref %d) because exprected From host '%s is not equal '%s'\n", SIP_403_FORBIDDEN, call->cc_callref, from_host, call->sip_ep->match_from_host);
		nua_respond(nh, SIP_403_FORBIDDEN, SIPTAG_CONTACT(sip->sip_contact), TAG_END());
		nua_handle_destroy(nh);
		call_destroy(call);
		return;
	}

	if (!reinvite && call->sip_ep->match_to_host && !!strcmp(to_host, call->sip_ep->match_to_host)) {
		if (call->sip_ep->block_failure)
			block_address(call->sip_ep->block_failure, src_addr, "invalid from host");
		LOGP(DSIP, LOGL_NOTICE, "Sending INVITE response: %d %s (callref %d) because exprected To host '%s is not equal '%s'\n", SIP_403_FORBIDDEN, call->cc_callref, to_host, call->sip_ep->match_to_host);
		nua_respond(nh, SIP_403_FORBIDDEN, SIPTAG_CONTACT(sip->sip_contact), TAG_END());
		nua_handle_destroy(nh);
		call_destroy(call);
		return;
	}

	if (status != 200) {
		if (call->sip_ep->block_failure && status == 403)

			block_address(call->sip_ep->block_failure, src_addr, "failed authentication");
		LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", status, auth_text, call->cc_callref);
		nua_respond(nh, status, auth_text, SIPTAG_CONTACT(sip->sip_contact), TAG_IF(auth_str[0], SIPTAG_PROXY_AUTHENTICATE_STR(auth_str)), TAG_END());
		nua_handle_destroy(nh);
		call_destroy(call);
		return;
	}
	call->sip_ep->invite_nonce[0] = '\0';

	if (sip->sip_payload && sip->sip_payload->pl_data && sip->sip_payload->pl_len) {
		free(call->sdp_remote);
		call->sdp_remote = malloc(sip->sip_payload->pl_len + 1);
		memcpy(call->sdp_remote, sip->sip_payload->pl_data, sip->sip_payload->pl_len);
		call->sdp_remote[sip->sip_payload->pl_len] = '\0';
		rtp_peer_nat(call->sip_ep, &call->sdp_remote);
	} else if (!reinvite) {
		LOGP(DSIP, LOGL_DEBUG, " -> No SDP in message\n");
		new_state(call, SIP_STATE_IN_INVITE);
		release_and_destroy(call, 0, 400, 0, SIP_400_BAD_REQUEST);
		return;
	}

	/* store contact information for responses */
	create_contact(call->sip_ep, call->local_contact, sizeof(call->local_contact), NULL);

	/* handle re-invite */
	if (call->state != SIP_STATE_IDLE) {
		char *sdp = call->sdp_local;
		LOGP(DSIP, LOGL_INFO, "Sending RE-INVITE response: %d %s (callref %d)\n", SIP_200_OK, call->cc_callref);
		nua_respond(call->nua_handle, SIP_200_OK,
			NUTAG_MEDIA_ENABLE(0),
			TAG_IF(sdp, SIPTAG_CONTENT_TYPE_STR("application/sdp")),
			TAG_IF(sdp, SIPTAG_PAYLOAD_STR(sdp)),
			TAG_END());
		return;
	}


	/* apply handle */
	LOGP(DSIP, LOGL_DEBUG, "assigning new nua_handle %p (invite)\n", nh);
	call->nua_handle = nh;

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_SETUP_IND);

	/* newtwork + interface */
	osmo_cc_add_ie_calling_network(msg, OSMO_CC_NETWORK_SIP_NONE, "");
	osmo_cc_add_ie_calling_interface(msg, call->sip_ep->name);

	if (call->sdp_remote) {
		/* send SDP offer from remote */
		osmo_cc_add_ie_sdp(msg, call->sdp_remote);
	}

	/* caller information */
	if (!from[0]) {
		osmo_cc_add_ie_calling(msg, OSMO_CC_TYPE_UNKNOWN, OSMO_CC_PLAN_TELEPHONY, OSMO_CC_PRESENT_NOT_AVAIL, OSMO_CC_SCREEN_NETWORK, "");
	} else {
		osmo_cc_add_ie_calling(msg, OSMO_CC_TYPE_UNKNOWN, OSMO_CC_PLAN_TELEPHONY, OSMO_CC_PRESENT_ALLOWED, OSMO_CC_SCREEN_NETWORK, from);
		if (from_name[0]) {
			/* remove quotes */
			if (from_name[0] == '"') {
				/* skip leading quote */
				my_strlcpy(from_name_unquoted, from_name + 1, sizeof(from_name_unquoted));
				/* trailing quote */
				from_name_unquoted[strlen(from_name_unquoted) - 1] = 0;
				if (from_name_unquoted[0])
					osmo_cc_add_ie_calling_name(msg, from_name_unquoted);
			}
			else
				osmo_cc_add_ie_calling_name(msg, from_name);
		}
	}

	/* dialing information */
	if (to[0]) {
		osmo_cc_add_ie_called(msg, OSMO_CC_TYPE_UNKNOWN, OSMO_CC_PLAN_TELEPHONY, to);
		if (to_name[0])
			osmo_cc_add_ie_called_name(msg, to_name);
	}

	/* bearer */
	if (bearer_coding[0] || bearer_cap[0] || bearer_mode[0]) {
		if (bearer_coding[0])
			bearer_coding_val = osmo_cc_coding_name2value(bearer_coding);
		if (bearer_cap[0])
			bearer_cap_val = osmo_cc_capability_name2value(bearer_cap);
		if (bearer_mode[0])
			bearer_mode_val = osmo_cc_mode_name2value(bearer_mode);

		osmo_cc_add_ie_bearer(msg, bearer_coding_val, bearer_cap_val, bearer_mode_val);
	}

	/* complete */
	osmo_cc_add_ie_complete(msg);

#ifdef NUTAG_AUTO100
	/* send trying (proceeding) */
	LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s (callref %d)\n", SIP_100_TRYING, call->cc_callref);
	nua_respond(nh, SIP_100_TRYING, TAG_END());
#endif

	/* create endpoint */
	osmo_cc_call_t *cc_call = osmo_cc_call_new(&call->sip_ep->cc_ep);
	call->cc_callref = cc_call->callref;
	LOGP(DSIP, LOGL_INFO, "New callref created. (callref %d)\n", call->cc_callref);

	new_state(call, SIP_STATE_IN_INVITE);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);

	/* start option timer */
	if (call->sip_ep->call_options_interval) {
		LOGP(DSIP, LOGL_DEBUG, "Invite received, scheduling option timer with %d seconds\n", call->sip_ep->call_options_interval);
		osmo_timer_schedule(&call->invite_option_timer, call->sip_ep->call_options_interval,0);
	}
}

static const char *parse_history(const char *value)
{
	const char *number = NULL, *p;
	int i;
	static char buffer[64];

	/* Find last value */
	p = value;
	while ((p = strstr(p, "sip:"))) {
		p += 4;
		number = p;
	}

	if (number) {
		for (i = 0; number[i] && i < (int)sizeof(buffer) - 1; i++) {
			if (!strchr("+0123456789*#abcde", number[i]))
				break;
			buffer[i] = number[i];
		}
		buffer[i] = '\0';

		return buffer;
	}

	return NULL;
}

static void call_r_invite(call_t *call, int status, char const *phrase, nua_handle_t *nh, sip_t const *sip)
{
	osmo_cc_msg_t *msg;
	sip_unknown_t *history_info;
	const char *redirection_nr = NULL;
	int rc;

	if (call->state == SIP_STATE_CONNECT)
		LOGP(DSIP, LOGL_INFO, "Received RE-INVITE response: %d %s (callref %d)\n", status, phrase, call->cc_callref);
	else
		LOGP(DSIP, LOGL_INFO, "Received INVITE response: %d %s (callref %d)\n", status, phrase, call->cc_callref);

	if (status == 401 || status == 407) {
		LOGP(DSIP, LOGL_DEBUG, "Invite challenge received\n");
		rc = authenticate(call->sip_ep, nh, sip);
		if (rc < 0) {
			release_and_destroy(call, 0, status, 0, 0, NULL);
		}
		return;
	}

	/* connect audio */
	if (status == 180 || status == 183 || (status >= 200 && status <= 299)) {
		if (sip->sip_payload && sip->sip_payload->pl_data && sip->sip_payload->pl_len) {
			free(call->sdp_remote);
			call->sdp_remote = malloc(sip->sip_payload->pl_len + 1);
			memcpy(call->sdp_remote, sip->sip_payload->pl_data, sip->sip_payload->pl_len);
			call->sdp_remote[sip->sip_payload->pl_len] = '\0';
			rtp_peer_nat(call->sip_ep, &call->sdp_remote);
			osmo_cc_debug_sdp(call->sdp_remote);
		} else if (!call->sdp_remote && status >= 200 && status <= 299) {
			LOGP(DSIP, LOGL_NOTICE, " -> No SDP in message\n");
			release_and_destroy(call, 0, 400, 0, SIP_400_BAD_REQUEST);
			return;
		}
	}

	switch (status) {
	case 180:
		if (call->alerting_sent)
			return;

		/* create osmo-cc message */
		msg = osmo_cc_new_msg(OSMO_CC_MSG_ALERT_IND);

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
		return;
	case 181:
		/* Get last history value. */
		for (history_info = sip->sip_unknown; history_info; history_info = history_info->un_next) {
			if (!!strcasecmp(history_info->un_name, "History-Info"))
				continue;
			redirection_nr = parse_history(history_info->un_value);
		}
		/* create osmo-cc message */
		msg = osmo_cc_new_msg(OSMO_CC_MSG_NOTIFY_IND);
		/* redirection notification */
		osmo_cc_add_ie_notify(msg, OSMO_CC_NOTIFY_CALL_IS_DIVERTING);
		/* where to redirect */
		if (redirection_nr) {
			if (redirection_nr[0] == '+')
				osmo_cc_add_ie_redir(msg, OSMO_CC_TYPE_INTERNATIONAL, OSMO_CC_PLAN_TELEPHONY, OSMO_CC_PRESENT_ALLOWED, OSMO_CC_SCREEN_NETWORK, OSMO_CC_REDIR_REASON_UNKNOWN, redirection_nr + 1);
			else
				osmo_cc_add_ie_redir(msg, OSMO_CC_TYPE_UNKNOWN, OSMO_CC_PLAN_TELEPHONY, OSMO_CC_PRESENT_ALLOWED, OSMO_CC_SCREEN_NETWORK, OSMO_CC_REDIR_REASON_UNKNOWN, redirection_nr);
		} else {
			osmo_cc_add_ie_redir(msg, OSMO_CC_TYPE_UNKNOWN, OSMO_CC_PLAN_TELEPHONY, OSMO_CC_PRESENT_NOT_AVAIL, OSMO_CC_SCREEN_NETWORK, OSMO_CC_REDIR_REASON_UNKNOWN, "");
		}

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
		return;
	case 183:
		/* create osmo-cc message */
		if (call->sip_ep->receive_no_ringing_after_progress) {
			msg = osmo_cc_new_msg(OSMO_CC_MSG_ALERT_IND);
			call->alerting_sent = 1;
		} else
			msg = osmo_cc_new_msg(OSMO_CC_MSG_PROGRESS_IND);

		if (call->sdp_remote) {
			/* progress indicator */
			osmo_cc_add_ie_progress(msg, OSMO_CC_CODING_ITU_T, OSMO_CC_LOCATION_BEYOND_INTERWORKING, OSMO_CC_PROGRESS_INBAND_INFO_AVAILABLE);

			/* send SDP answer from remote */
			osmo_cc_add_ie_sdp(msg, call->sdp_remote);
		}

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
		return;
	case 200:
		status_200:
		nua_ack(nh, TAG_END());

		/* on reinvite we are done */
		if (call->state == SIP_STATE_CONNECT)
			return;

		/* start option timer */
		if (call->sip_ep->call_options_interval) {
			LOGP(DSIP, LOGL_DEBUG, "Invite response, scheduling option timer with %d seconds\n", call->sip_ep->call_options_interval);
			osmo_timer_schedule(&call->invite_option_timer, call->sip_ep->call_options_interval,0);
		}

		/* create osmo-cc message */
		msg = osmo_cc_new_msg(OSMO_CC_MSG_SETUP_CNF);

		if (call->sdp_remote) {
			/* send SDP answer from remote */
			osmo_cc_add_ie_sdp(msg, call->sdp_remote);
		}

		new_state(call, SIP_STATE_CONNECT);

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
		return;
	default:
		if (status >= 200 && status <= 299)
			goto status_200;
		if (status < 100 || status > 199)
			break;
		LOGP(DSIP, LOGL_DEBUG, "skipping 1xx message\n");

		return;
	}

	release_and_destroy(call, 0, status, 0, 0, NULL);
}

static void call_i_options(call_t *call, nua_t *nua, nua_handle_t *nh, sip_t const *sip)
{
	nua_saved_event_t saved[1];
	nua_save_event(nua, saved);
	nua_event_data_t const *data = nua_event_data(saved);

	LOGP(DSIP, LOGL_INFO, "Received OPTIONS (callref %d)\n", call->cc_callref);

	LOGP(DSIP, LOGL_INFO, "Sending OPTIONS response: %d %s (callref %d)\n", SIP_200_OK, call->cc_callref);

	nua_respond(nh, SIP_200_OK, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_IF(sip->sip_record_route, SIPTAG_RECORD_ROUTE(sip->sip_record_route)), TAG_END());
	nua_destroy_event(saved);
}

static void call_r_options(call_t *call, int status, char const *phrase)
{
	osmo_cc_msg_t *msg;

	LOGP(DSIP, LOGL_INFO, "Received OPTIONS response: %d %s (callref %d)\n", status, phrase, call->cc_callref);

	if (status >= 200 && status <= 299) {
		LOGP(DSIP, LOGL_DEBUG, "scheduling option timer with %d seconds\n", call->sip_ep->call_options_interval);
		/* restart option timer */
		osmo_timer_schedule(&call->invite_option_timer, call->sip_ep->call_options_interval,0);
		return;
	}

	LOGP(DSIP, LOGL_DEBUG, "options failed, release call\n");

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_REL_IND);

	/* cause */
	osmo_cc_add_ie_cause(msg, OSMO_CC_LOCATION_BEYOND_INTERWORKING, 0, status, 0);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);

	LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", call->nua_handle);
	nua_handle_destroy(call->nua_handle);
	call->nua_handle = NULL;
	call_destroy(call);
}

// code stolen from freeswitch....
static char RFC2833_CHARS[] = "0123456789*#ABCDF";

static char switch_rfc2833_to_char(int event)
{
	if (event > -1 && event < (int32_t) sizeof(RFC2833_CHARS)) {
		return RFC2833_CHARS[event];
	}
	return '\0';
}

static void call_i_info(call_t *call, nua_t *nua, nua_handle_t *nh, sip_t const *sip)
{
	char digit = '\0';
	osmo_cc_msg_t *msg;
	const char *from_uri = "unknown";

	nua_saved_event_t saved[1];
	nua_save_event(nua, saved);
	nua_event_data_t const *data = nua_event_data(saved);

	if (sip && sip->sip_from && sip->sip_from->a_url->url_user)
		from_uri = sip->sip_from->a_url->url_user;

	LOGP(DSIP, LOGL_NOTICE, "SIP-I-INFO: Received SIP INFO (from=%s, callref=%d)\n",
	     from_uri, call->cc_callref);
	LOGP(DSIP, LOGL_INFO, "Received INFO (callref %d)\n", call->cc_callref);

	if (sip && sip->sip_content_type && sip->sip_content_type->c_type && sip->sip_content_type->c_subtype && sip->sip_payload && sip->sip_payload->pl_data) {
		if (!strncasecmp(sip->sip_content_type->c_type, "application", 11) && !strcasecmp(sip->sip_content_type->c_subtype, "dtmf-relay")) {
			const char *signal_ptr;
			if ((signal_ptr = strstr(sip->sip_payload->pl_data, "Signal="))) {
				int tmp;
				/* move signal_ptr where we need it (right past Signal=) */
				signal_ptr = signal_ptr + 7;

				/* handle broken devices with spaces after the = (cough) VegaStream (cough) */
				while (*signal_ptr && *signal_ptr == ' ')
					signal_ptr++;

				/* Handle hookflash (Signal=!) per application/dtmf-relay convention */
				if (*signal_ptr == '!') {
					LOGP(DSIP, LOGL_NOTICE, "SIP-I-INFO: Hookflash (Signal=!) -> NOTIFY_IND (callref=%d)\n",
					     call->cc_callref);
					LOGP(DSIP, LOGL_INFO, "Received SIP INFO flash (Signal=!) (callref=%d)\n", call->cc_callref);
					msg = osmo_cc_new_msg(OSMO_CC_MSG_NOTIFY_IND);
					osmo_cc_add_ie_notify(msg, OSMO_CC_NOTIFY_REMOTE_HOLD);
					osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
				} else if (*signal_ptr
					&& (*signal_ptr == '*' || *signal_ptr == '#' || *signal_ptr == 'A' || *signal_ptr == 'B' || *signal_ptr == 'C'
						|| *signal_ptr == 'D')) {
					digit = *signal_ptr;
				} else {
					tmp = atoi(signal_ptr);
					digit = switch_rfc2833_to_char(tmp);
				}
			}

		} else if (!strncasecmp(sip->sip_content_type->c_type, "application", 11) && !strcasecmp(sip->sip_content_type->c_subtype, "dtmf")) {
			int tmp = atoi(sip->sip_payload->pl_data);
			digit = switch_rfc2833_to_char(tmp);
		} else if (!strncasecmp(sip->sip_content_type->c_type, "application", 11) &&
		           (!strcasecmp(sip->sip_content_type->c_subtype, "hookflash") ||
		            !strcasecmp(sip->sip_content_type->c_subtype, "hook-flash"))) {
			/* Hookflash via application/hookflash content type */
			LOGP(DSIP, LOGL_NOTICE, "SIP-I-INFO: Hookflash (application/hookflash) -> NOTIFY_IND (callref=%d)\n",
			     call->cc_callref);
			LOGP(DSIP, LOGL_INFO, "Received SIP INFO hookflash (callref=%d)\n", call->cc_callref);
			msg = osmo_cc_new_msg(OSMO_CC_MSG_NOTIFY_IND);
			osmo_cc_add_ie_notify(msg, OSMO_CC_NOTIFY_REMOTE_HOLD);
			osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
		}
	}

	LOGP(DSIP, LOGL_INFO, "Sending INFO response: 200 OK (callref %d)\n", call->cc_callref);

	nua_respond(nh, SIP_200_OK, NUTAG_WITH_THIS_MSG(data->e_msg), TAG_END());
	nua_destroy_event(saved);

	if (digit) {
		char digits[2] = { digit, '\0' };

		LOGP(DSIP, LOGL_NOTICE, "SIP-I-INFO: DTMF '%c' -> INFO_IND (callref=%d)\n",
		     digit, call->cc_callref);
		LOGP(DSIP, LOGL_INFO, "Received SIP INFO DTMF '%c' (callref=%d)\n", digit, call->cc_callref);

		/* create osmo-cc message */
		msg = osmo_cc_new_msg(OSMO_CC_MSG_INFO_IND);

		/* dtmf */
		osmo_cc_add_ie_dtmf(msg, 160, 160, OSMO_CC_DTMF_MODE_DIGITS, digits);

		/* send message to osmo-cc */
		osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);
	}
}

static void call_i_bye(call_t *call, nua_handle_t *nh, sip_t const *sip)
{
	sip_reason_t *reason;
	uint8_t isdn_cause = 0;
	uint16_t sip_cause = 0;
	osmo_cc_msg_t *msg;

	LOGP(DSIP, LOGL_INFO, "Received BYE (callref %d)\n", call->cc_callref);

	for (reason = sip->sip_reason; reason; reason = reason->re_next) {
		if (!reason->re_protocol)
			continue;
		if (!isdn_cause && !strcasecmp(sip->sip_reason->re_protocol, "Q.850") && sip->sip_reason->re_cause) {
			isdn_cause = atoi(sip->sip_reason->re_cause);
			LOGP(DSIP, LOGL_INFO, " -> ISDN cause: %d\n", isdn_cause);
		}
		if (!sip_cause && !strcasecmp(sip->sip_reason->re_protocol, "SIP") && sip->sip_reason->re_cause) {
			sip_cause = atoi(sip->sip_reason->re_cause);
			LOGP(DSIP, LOGL_INFO, " -> SIP cause: %d\n", sip_cause);
		}
	}

	LOGP(DSIP, LOGL_INFO, "Sending BYE response: %d %s (callref %d)\n", SIP_200_OK, call->cc_callref);

	nua_respond(nh, SIP_200_OK, TAG_END());

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_REL_IND);

	/* cause */
	osmo_cc_add_ie_cause(msg, OSMO_CC_LOCATION_BEYOND_INTERWORKING, isdn_cause, sip_cause, 0);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);

	LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", nh);
	nua_handle_destroy(nh);
	call->nua_handle = NULL;
	call_destroy(call);
}

static void call_r_bye(call_t *call, int status, char const *phrase)
{
	LOGP(DSIP, LOGL_INFO, "Received BYE response: %d %s (callref %d)\n", status, phrase, call->cc_callref);

	release_and_destroy(call, 0, status, 0, 0, NULL);
}

static void call_i_cancel(call_t *call, nua_handle_t *nh, sip_t const *sip)
{
	sip_reason_t *reason;
	uint8_t isdn_cause = 0;
	uint16_t sip_cause = 0;
	char sip_cause_text[32] = "";
	osmo_cc_msg_t *msg;

	LOGP(DSIP, LOGL_INFO, "Received CANCEL (callref %d)\n", call->cc_callref);

	for (reason = sip->sip_reason; reason; reason = reason->re_next) {
		if (!reason->re_protocol)
			continue;
		if (!isdn_cause && !strcasecmp(sip->sip_reason->re_protocol, "Q.850") && sip->sip_reason->re_cause) {
			isdn_cause = atoi(sip->sip_reason->re_cause);
			LOGP(DSIP, LOGL_INFO, " -> ISDN cause: %d\n", isdn_cause);
		}
		if (!sip_cause && !strcasecmp(sip->sip_reason->re_protocol, "SIP") && sip->sip_reason->re_cause) {
			sip_cause = atoi(sip->sip_reason->re_cause);
			if (sip->sip_reason->re_text)
				my_strlcpy(sip_cause_text, sip->sip_reason->re_text, sizeof(sip_cause_text));
			LOGP(DSIP, LOGL_INFO, " -> SIP cause: %d (%s)\n", sip_cause, sip_cause_text);
		}
	}

	/* translate "call completed elsewhere" to isdn cause "non-selected user clearing" */
	if (sip_cause == 200 && isdn_cause == 0 && !strcasecmp(sip_cause_text, "\"Call completed elsewhere\"")) {
		isdn_cause = 26;
		LOGP(DSIP, LOGL_INFO, "Translating SIP cause %d (%s) to ISDN cause %d\n", sip_cause, sip_cause_text, isdn_cause);
	}
	/* ignore isdn cause "internetwork, unspecified" */
	if (isdn_cause == 127)
		isdn_cause = 0;

	LOGP(DSIP, LOGL_INFO, "Sending CANCEL response: %d %s (callref %d)\n", SIP_200_OK, call->cc_callref);

	nua_respond(nh, SIP_200_OK, TAG_END());

	/* create osmo-cc message */
	msg = osmo_cc_new_msg(OSMO_CC_MSG_REL_IND);

	/* cause */
	osmo_cc_add_ie_cause(msg, OSMO_CC_LOCATION_BEYOND_INTERWORKING, isdn_cause, sip_cause, 0);

	/* send message to osmo-cc */
	osmo_cc_ll_msg(&call->sip_ep->cc_ep, call->cc_callref, msg);

	LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", nh);
	nua_handle_destroy(nh);
	call->nua_handle = NULL;
	call_destroy(call);
}

static void call_r_cancel(call_t *call, int status, char const *phrase)
{
	LOGP(DSIP, LOGL_INFO, "Received CANCEL response: %d %s (callref %d)\n", status, phrase, call->cc_callref);

	release_and_destroy(call, 0, status, 0, 0, NULL);
}

static void call_i_state(call_t *call, int status, char const *phrase)
{
	LOGP(DSIP, LOGL_DEBUG, "State change received: %d %s (callref %d)\n", status, phrase, call->cc_callref);
}

/* messages from SIP stack */
static void sip_message(nua_event_t event, int status, char const *phrase, nua_t *nua, nua_magic_t *magic, nua_handle_t *nh, nua_hmagic_t __attribute__((unused)) *hmagic, sip_t const *sip, tagi_t __attribute__((unused)) tags[])
{
	sip_endpoint_t *sip_ep = (sip_endpoint_t *)magic;
	call_t *call;

	LOGP(DSIP, LOGL_DEBUG, "Event %d from SIP stack received (handle=%p)\n", event, nh);

	switch (event) {
	case nua_r_shutdown:
		sip_ep->shutdown_complete = 1;
		break;
	default:
		;
	}

	if (!nh)
		return;

	call = sip_ep->call_list;
	while (call) {
		if (call->nua_handle == nh)
			break;
		call = call->next;
	}

	/* new handle */
	switch (event) {
	case nua_i_register:
		if (!call) {
			ep_i_register(sip_ep, status, nua, nh, sip);
			return;
		}
		break;
	case nua_r_register:
		if (!call) {
			ep_r_register(sip_ep, status, phrase, nh, sip);
			return;
		}
		break;
	case nua_i_options:
		if (!call) {
			ep_i_options(nua, nh, sip);
			if (sip_ep->register_handle != nh) {
				LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", nh);
				nua_handle_destroy(nh);
			}
			return;
		}
		break;
	case nua_r_options:
		if (!call) {
			ep_r_options(sip_ep, status, phrase, nh);
			return;
		}
		break;
	case nua_i_invite:
		if (!call) {
			LOGP(DSIP, LOGL_DEBUG, "New call instance\n");

			/* create call instance */
			call = call_create(sip_ep);
			if (!call) {
				LOGP(DSIP, LOGL_ERROR, "Cannot create call instance.\n");
				abort();
			}
		}
		break;
	case nua_i_outbound:
		LOGP(DSIP, LOGL_DEBUG, "Outbound status\n");
		break;
	case nua_i_notify:
		LOGP(DSIP, LOGL_NOTICE, "Notify not supported.\n");
		return;

	default:
		;
	}

	if (!call) {
		/* terminate call, if it does not exist */
		if (nh != sip_ep->register_handle) {
			LOGP(DSIP, LOGL_ERROR, "no SIP Port found for handle %p\n", nh);
			LOGP(DSIP, LOGL_INFO, "Sending INVITE response: %d %s\n", SIP_500_INTERNAL_SERVER_ERROR);
			nua_respond(nh, SIP_500_INTERNAL_SERVER_ERROR, TAG_END());
			LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p\n", nh);
			nua_handle_destroy(nh);
		}
		return;
	}

	switch (event) {
	case nua_r_set_params:
		LOGP(DSIP, LOGL_DEBUG, "setparam response\n");
		break;
	case nua_i_error:
		LOGP(DSIP, LOGL_DEBUG, "error received\n");
		break;
	case nua_i_invite:
		call_i_invite(call, nua, nh, sip);
		break;
	case nua_r_invite:
		call_r_invite(call, status, phrase, nh, sip);
		break;
	case nua_i_ack:
		LOGP(DSIP, LOGL_DEBUG, "ack received\n");
		break;
	case nua_i_active:
		LOGP(DSIP, LOGL_DEBUG, "active received\n");
		break;
	case nua_i_options:
		call_i_options(call, nua, nh, sip);
		break;
	case nua_r_options:
		call_r_options(call, status, phrase);
		break;
	case nua_i_info:
		call_i_info(call, nua, nh, sip);
		break;
	case nua_i_bye:
		call_i_bye(call, nh, sip);
		break;
	case nua_r_bye:
		call_r_bye(call, status, phrase);
		break;
	case nua_i_cancel:
		call_i_cancel(call, nh, sip);
		break;
	case nua_r_cancel:
		call_r_cancel(call, status, phrase);
		break;
	case nua_i_state:
		call_i_state(call, status, phrase);
		break;
	case nua_i_terminated:
		LOGP(DSIP, LOGL_DEBUG, "terminated received\n");
		break;
	case nua_i_prack:
		LOGP(DSIP, LOGL_DEBUG, "prack indication received\n");
		break;
	case nua_r_prack:
		LOGP(DSIP, LOGL_DEBUG, "prack response received\n");
		break;
	default:
		LOGP(DSIP, LOGL_DEBUG, "Event %d not handled\n", event);
	}
}

static void stun_bind_cb(stun_discovery_magic_t *magic, stun_handle_t __attribute__((unused)) *sh, stun_discovery_t *sd, stun_action_t __attribute__((unused)) action, stun_state_t event)
{
	sip_endpoint_t *sip_ep = (sip_endpoint_t *)magic;
	su_sockaddr_t sa;
	socklen_t addrlen;
	char public_ip[sizeof(sip_ep->public_ip)];

	LOGP(DSIP, LOGL_DEBUG, "Event %d from STUN stack received\n", event);

	switch (event) {
	case stun_discovery_done:
		addrlen = sizeof(sa);
		memset(&sa, 0, addrlen);
		if (stun_discovery_get_address(sd, &sa, &addrlen) < 0)
			goto failed;
		su_inet_ntop(sa.su_family, SU_ADDR(&sa), public_ip, sizeof(sip_ep->public_ip));
		sip_ep->stun_state = STUN_STATE_RESOLVED;
		/* start timer for next stun request with sip_ep->stun_interval */
		osmo_timer_schedule(&sip_ep->stun_retry_timer, sip_ep->stun_interval,0);
		LOGP(DSIP, LOGL_INFO, "STUN resolved!\n");
		LOGP(DSIP, LOGL_DEBUG, " -> Public IP = %s\n", public_ip);
		/* only if IP changed and only if we do register */
		if (!!strcmp(sip_ep->public_ip, public_ip)) {
			my_strlcpy(sip_ep->public_ip, public_ip, sizeof(sip_ep->public_ip));
			if (sip_ep->register_state)
				sip_ep->register_state = REGISTER_STATE_UNREGISTERED;
		}
		break;
	default:
failed:
		LOGP(DSIP, LOGL_INFO, "STUN Resolving failed!\n");
		sip_ep->stun_state = STUN_STATE_FAILED;
		/* start timer for next stun request (after failing) with STUN_RETRY_TIMER */
		osmo_timer_schedule(&sip_ep->stun_retry_timer, STUN_RETRY_TIMER,0);
	}
}

static void invite_option_timeout(void *data)
{
	call_t *call = data;

	LOGP(DSIP, LOGL_DEBUG, "invite options timer fired\n");

	LOGP(DSIP, LOGL_INFO, "Sending OPTIONS (callref %d)\n", call->cc_callref);

	nua_options(call->nua_handle,
		TAG_END());
}

static void stun_retry_timeout(void *data)
{
	sip_endpoint_t *sip_ep = data;

	LOGP(DSIP, LOGL_DEBUG, "timeout, restart stun lookup\n");

	sip_ep->stun_state = STUN_STATE_UNRESOLVED;
}

static void register_retry_timeout(void *data)
{
	sip_endpoint_t *sip_ep = data;

	LOGP(DSIP, LOGL_DEBUG, "timeout, restart register\n");

	/* if we have a handle, destroy it and becom unregistered, so registration is
	 * triggered next */
	if (sip_ep->register_handle) {
		/* stop option timer */
		osmo_timer_del(&sip_ep->register_option_timer);
		LOGP(DSIP, LOGL_DEBUG, "destroying nua_handle %p (register)\n", sip_ep->register_handle);
		nua_handle_destroy(sip_ep->register_handle);
		sip_ep->register_handle = NULL;
	}
	sip_ep->register_state = REGISTER_STATE_UNREGISTERED;
}

static void register_expire_timeout(void *data)
{
	sip_endpoint_t *sip_ep = data;

	LOGP(DSIP, LOGL_DEBUG, "timeout, registration expired\n");

	LOGP(DSIP, LOGL_INFO, "Peer is now unregistered, due to registration timeout.\n");
	sip_ep->remote_peer = NULL;
}

static void register_option_timeout(void *data)
{
	sip_endpoint_t *sip_ep = data;

	LOGP(DSIP, LOGL_DEBUG, "register options timer fired\n");

	if (!sip_ep->register_handle) {
		LOGP(DSIP, LOGL_NOTICE, "Cannot send OPTIONS (registration), because there is no register (nua) handle.\n");
		return;
	}

	LOGP(DSIP, LOGL_INFO, "Sending OPTIONS (registration)\n");

	nua_options(sip_ep->register_handle,
		TAG_END());
}

sip_endpoint_t *sip_endpoint_create(const char *user_agent, const char *remote_user_agent, int send_no_ringing_after_progress, int receive_no_ringing_after_progress, int disconnect_timeout, const char *name, const char *local_user, const char *local_peer, const char *local_peer_name, const char *remote_user, const char *remote_peer, const char *asserted_id, int local_register, int remote_register, int remote_nat_sip, int remote_nat_rtp, const char *register_user, const char *register_peer, int authenticate_local, int authenticate_remote, const char *auth_user, const char *auth_password, const char *auth_realm, const char *public_ip, const char *stun_server, int register_interval, int register_options_interval, int call_options_interval, int stun_interval, int expires, const char *block_failure, const char *match_from_host, const char *match_to_host, int prefixes, const char **prefix)
{
	sip_endpoint_t *sip_ep;
	char local[256];
	const char *p;

	sip_ep = calloc(1, sizeof(*sip_ep));
	if (!sip_ep) {
		LOGP(DSIP, LOGL_ERROR, "No mem!\n");
		return NULL;
	}

	sip_ep->send_no_ringing_after_progress = send_no_ringing_after_progress;
	sip_ep->receive_no_ringing_after_progress = receive_no_ringing_after_progress;
	sip_ep->disconnect_timeout = disconnect_timeout;

	sip_ep->name = name;

	sip_ep->local_user = local_user;
	sip_ep->local_peer = local_peer;
	sip_ep->local_peer_name = local_peer_name;
	sip_ep->remote_user = remote_user;
	sip_ep->remote_peer = remote_peer;
	sip_ep->asserted_id = asserted_id;

	sip_ep->local_register = local_register;
	sip_ep->remote_register = remote_register;
	sip_ep->remote_nat_sip = remote_nat_sip;
	sip_ep->remote_nat_rtp = remote_nat_rtp;
	sip_ep->register_user = register_user;
	sip_ep->register_peer = register_peer;

	sip_ep->authenticate_local = authenticate_local;
	sip_ep->authenticate_remote = authenticate_remote;
	sip_ep->auth_user = auth_user;
	sip_ep->auth_password = auth_password;
	sip_ep->auth_realm = auth_realm;

	sip_ep->block_failure = block_failure;
	sip_ep->remote_user_agent = remote_user_agent;
	sip_ep->match_from_host = match_from_host;
	sip_ep->match_to_host = match_to_host;

	sip_ep->prefixes = prefixes;
	sip_ep->prefix = prefix;

	if (public_ip)
		my_strlcpy(sip_ep->public_ip, public_ip, sizeof(sip_ep->public_ip));
	sip_ep->stun_server = stun_server;

	sip_ep->register_interval = register_interval;
	sip_ep->register_options_interval = register_options_interval;
	sip_ep->call_options_interval = call_options_interval;
	sip_ep->stun_interval = stun_interval;

	/* create timers */
	osmo_timer_setup(&sip_ep->stun_retry_timer, stun_retry_timeout, sip_ep);
	osmo_timer_setup(&sip_ep->register_retry_timer, register_retry_timeout, sip_ep);
	osmo_timer_setup(&sip_ep->register_expire_timer, register_expire_timeout, sip_ep);
	osmo_timer_setup(&sip_ep->register_option_timer, register_option_timeout, sip_ep);

	/* init root object */
	sip_ep->su_root = su_root_create(sip_ep);
	if (!sip_ep->su_root) {
		LOGP(DSIP, LOGL_ERROR, "Failed to create SIP root\n");
		goto error;
	}

	snprintf(local, sizeof(local), "sip:%s",sip_ep->local_peer);
	p = osmo_cc_port_of_address(sip_ep->local_peer);
	if (!p)
		my_strlcat(local, ":5060", sizeof(local));
	sip_ep->nua = nua_create(sip_ep->su_root, sip_message, sip_ep, NUTAG_URL(local), TAG_END());
	if (!sip_ep->nua) {
		LOGP(DSIP, LOGL_ERROR, "Failed to create SIP stack object\n");
		goto error;
	}
	nua_set_params(sip_ep->nua,
		SIPTAG_USER_AGENT_STR(user_agent),
		SIPTAG_ALLOW_STR("REGISTER,INVITE,ACK,BYE,CANCEL,OPTIONS,NOTIFY,INFO"),
		NUTAG_APPL_METHOD("REGISTER"),
		NUTAG_APPL_METHOD("INVITE"),
		NUTAG_APPL_METHOD("ACK"),
		/* We want to reply to BYE, so no tag!!! */
		NUTAG_APPL_METHOD("CANCEL"),
		NUTAG_APPL_METHOD("OPTIONS"),
		NUTAG_APPL_METHOD("NOTIFY"),
		NUTAG_APPL_METHOD("INFO"),
		NUTAG_AUTOACK(0),
#ifdef NUTAG_AUTO100
		NUTAG_AUTO100(0),
#endif
		NUTAG_AUTOALERT(0),
		NUTAG_AUTOANSWER(0),
		TAG_IF(expires, NUTAG_SESSION_TIMER(expires)),
// wozu das?		NUTAG_ALLOW("INFO"),
		NUTAG_ALLOW("PRACK"),
		TAG_NULL());

	if (sip_ep->remote_register)
		sip_ep->register_state = REGISTER_STATE_UNREGISTERED;

	if (sip_ep->stun_server) {
		sip_ep->stun_handle = stun_handle_init(sip_ep->su_root,
			STUNTAG_SERVER(sip_ep->stun_server),
			TAG_NULL());
		if (!sip_ep->stun_handle) {
			LOGP(DSIP, LOGL_ERROR, "Failed to create STUN handle\n");
			goto error;
		}
		sip_ep->stun_socket = su_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		if (sip_ep->stun_socket < 0) {
			LOGP(DSIP, LOGL_ERROR, "Failed to create STUN socket\n");
			goto error;
		}
		sip_ep->stun_state = STUN_STATE_UNRESOLVED;
	}

	LOGP(DSIP, LOGL_DEBUG, "SIP endpoint created\n");

	return sip_ep;

error:
	sip_endpoint_destroy(sip_ep);

	return NULL;
}

void sip_endpoint_destroy(sip_endpoint_t *sip_ep)
{
	if (!sip_ep)
		return;
	osmo_timer_del(&sip_ep->stun_retry_timer);
	osmo_timer_del(&sip_ep->register_retry_timer);
	osmo_timer_del(&sip_ep->register_expire_timer);
	osmo_timer_del(&sip_ep->register_option_timer);
	if (sip_ep->stun_socket)
		su_close(sip_ep->stun_socket);
	if (sip_ep->stun_handle)
		stun_handle_destroy(sip_ep->stun_handle);
	if (sip_ep->register_handle)
		nua_handle_destroy(sip_ep->register_handle);
	if (sip_ep->su_root) {
		nua_shutdown(sip_ep->nua);
		while (!sip_ep->shutdown_complete) {
			su_root_step(sip_ep->su_root, 0);
			usleep(1000);
		}
		su_root_destroy(sip_ep->su_root);
	}
	if (sip_ep->nua)
		nua_destroy(sip_ep->nua);
	free(sip_ep);

	LOGP(DSIP, LOGL_DEBUG, "SIP endpoint destroyed\n");
}

extern su_log_t su_log_default[];
extern su_log_t nua_log[];

static su_home_t sip_home[1];

/* global init */
int sip_init(int debug_level)
{
	/* init SOFIA lib */
	su_init();
	su_home_init(sip_home);

	if (debug_level) {
		su_log_set_level(su_log_default, debug_level);
		su_log_set_level(nua_log, debug_level);
		//su_log_set_level(soa_log, debug_level);
	}

	LOGP(DSIP, LOGL_DEBUG, "SIP globals initialized\n");

	return 0;
}

/* global exit */
void sip_exit(void)
{
	su_home_deinit(sip_home);
	su_deinit();

	LOGP(DSIP, LOGL_DEBUG, "SIP globals de-initialized\n");
}

/* trigger stun resolver */
static void sip_handle_stun(sip_endpoint_t *sip_ep)
{
	int rc;

	switch (sip_ep->stun_state) {
	case STUN_STATE_UNRESOLVED:

		LOGP(DSIP, LOGL_INFO, "STUN resolving for public IP\n");

		rc = stun_bind(sip_ep->stun_handle, stun_bind_cb, (stun_discovery_magic_t *)sip_ep,
			STUNTAG_SOCKET(sip_ep->stun_socket),
			STUNTAG_REGISTER_EVENTS(1),
			TAG_NULL());
		if (rc < 0) {
			LOGP(DSIP, LOGL_ERROR, "Failed to call stun_bind()\n");
			sip_ep->stun_state = STUN_STATE_FAILED;
			/* start timer for next stun request (after failing) with STUN_RETRY_TIMER */
			osmo_timer_schedule(&sip_ep->stun_retry_timer, STUN_RETRY_TIMER,0);
			break;
		}

		LOGP(DSIP, LOGL_DEBUG, " -> Server = %s\n", sip_ep->stun_server);

		sip_ep->stun_state = STUN_STATE_RESOLVING;
		break;
	default:
		;
	}
}

/* trigger registration to remote */
static void sip_handle_register(sip_endpoint_t *sip_ep)
{
	char from[256] = "";
	char to[256] = "";
	char expires[256] = "";

	switch (sip_ep->register_state) {
	case REGISTER_STATE_UNREGISTERED:
		/* wait for resoved stun */
		if (sip_ep->stun_handle && sip_ep->stun_state != STUN_STATE_RESOLVED)
			return;

		LOGP(DSIP, LOGL_INFO, "Sending REGISTER\n");

		sip_ep->register_handle = nua_handle(sip_ep->nua, NULL, TAG_END());
		if (!sip_ep->register_handle) {
			LOGP(DSIP, LOGL_ERROR, "Failed to create handle\n");
			sip_ep->register_state = REGISTER_STATE_FAILED;
			break;
		}
		LOGP(DSIP, LOGL_DEBUG, "assigning new nua_handle to %p outbound registration (register)\n", sip_ep->register_handle);

		snprintf(from, sizeof(from), "sip:%s@%s", sip_ep->register_user, sip_ep->register_peer);
		LOGP(DSIP, LOGL_DEBUG, " -> From = %s\n", from);
		snprintf(to, sizeof(to), "sip:%s@%s", sip_ep->register_user, sip_ep->register_peer);
		LOGP(DSIP, LOGL_DEBUG, " -> To = %s\n", to);

		/* use public_ip if set, otherwise use local_peer */
		create_contact(sip_ep, sip_ep->local_contact, sizeof(sip_ep->local_contact), sip_ep->register_user);

		if (sip_ep->register_interval) {
			snprintf(expires, sizeof(expires), "%d", sip_ep->register_interval + 60);
			LOGP(DSIP, LOGL_DEBUG, " -> Expires = %s\n", expires);
		}

		nua_register(sip_ep->register_handle,
			TAG_IF(from[0], SIPTAG_FROM_STR(from)),
			TAG_IF(to[0], SIPTAG_TO_STR(to)),
			TAG_IF(sip_ep->local_contact[0], SIPTAG_CONTACT_STR(sip_ep->local_contact)),
			TAG_IF(expires[0], SIPTAG_EXPIRES_STR(expires)),
			NUTAG_OUTBOUND("no-validate"), // do not validate outbound
//			NUTAG_OUTBOUND("no-options-keepalive"), NUTAG_KEEPALIVE(0), // prevent sending options, but this causes outbound to validate
			TAG_END());

		sip_ep->register_state = REGISTER_STATE_REGISTERING;

		break;
	default:
		;
	}
	
}

void sip_handle(sip_endpoint_t *sip_ep)
{
	/* sofia */
	su_root_step(sip_ep->su_root, 0);

	/* stun */
	sip_handle_stun(sip_ep);

	/* register */
	sip_handle_register(sip_ep);
}

