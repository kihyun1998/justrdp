/* A server on FreeRDP's server library that sends a Server Redirection, or, without --at, reports
 * what a client connected with. See README.md. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <freerdp/crypto/certificate.h>
#include <freerdp/crypto/privatekey.h>
#include <freerdp/freerdp.h>
#include <freerdp/peer.h>
#include <freerdp/redirection.h>
#include <freerdp/settings.h>
#include <winpr/ssl.h>
#include <winpr/synch.h>
#include <winpr/winsock.h>

struct options
{
	int port;
	const char* cert;
	const char* key;
	const char* report;
	const char* at;
	const char* address;
	const char* fqdn;
	const char* token;
	const char* user;
	const char* domain;
	const char* password;
	const char* guid;
	const char* target_cert;
	UINT32 session_id;
};

static struct options options;

static void require(BOOL ok, const char* what)
{
	if (ok)
		return;
	fprintf(stderr, "redirector: %s failed\n", what);
	exit(1);
}

static void set_string(rdpRedirection* redirection, UINT32* flags, UINT32 flag, const char* text)
{
	if (!text)
		return;
	require(redirection_set_string_option(redirection, flag, text), "setting a string");
	*flags |= flag;
}

static BYTE* utf16(const char* text, size_t* length)
{
	const size_t units = strlen(text) + 1;
	BYTE* out = calloc(units, 2);
	require(out != NULL, "calloc");
	for (size_t i = 0; i < units; i++)
		out[2 * i] = (BYTE)text[i];
	*length = 2 * units;
	return out;
}

static void set_utf16(rdpRedirection* redirection, UINT32* flags, UINT32 flag, const char* text)
{
	if (!text)
		return;
	size_t length = 0;
	BYTE* bytes = utf16(text, &length);
	require(redirection_set_byte_option(redirection, flag, bytes, length), "setting UTF-16 bytes");
	free(bytes);
	*flags |= flag;
}

/* A TARGET_CERTIFICATE_CONTAINER with one element: a certificate (32) in DER (1). */
static void set_target_certificate(rdpRedirection* redirection, UINT32* flags)
{
	size_t length = 0;
	rdpCertificate* cert = freerdp_certificate_new_from_file(options.target_cert);
	require(cert != NULL, "reading the target's certificate");
	BYTE* der = freerdp_certificate_get_der(cert, &length);
	BYTE* container = calloc(1, 12 + length);
	require(der && container, "the target's certificate");
	container[0] = 32;
	container[4] = 1;
	for (int i = 0; i < 4; i++)
		container[8 + i] = (BYTE)(length >> (8 * i));
	memcpy(container + 12, der, length);
	require(redirection_set_byte_option(redirection, LB_TARGET_CERTIFICATE, container, 12 + length),
	        "setting the target's certificate");
	free(container);
	free(der);
	freerdp_certificate_free(cert);
	*flags |= LB_TARGET_CERTIFICATE;
}

static BOOL redirect(freerdp_peer* peer)
{
	UINT32 flags = 0;
	UINT32 missing = 0;
	rdpRedirection* redirection = redirection_new();
	require(redirection != NULL, "redirection_new");
	set_string(redirection, &flags, LB_TARGET_NET_ADDRESS, options.address);
	set_string(redirection, &flags, LB_TARGET_FQDN, options.fqdn);
	set_string(redirection, &flags, LB_USERNAME, options.user);
	set_string(redirection, &flags, LB_DOMAIN, options.domain);
	if (options.token)
	{
		require(redirection_set_byte_option(redirection, LB_LOAD_BALANCE_INFO,
		                                    (const BYTE*)options.token, strlen(options.token)),
		        "setting the token");
		flags |= LB_LOAD_BALANCE_INFO;
	}
	set_utf16(redirection, &flags, LB_PASSWORD, options.password);
	set_utf16(redirection, &flags, LB_REDIRECTION_GUID, options.guid);
	if (options.target_cert)
	{
		set_target_certificate(redirection, &flags);
		flags |= LB_PASSWORD_IS_PK_ENCRYPTED;
	}
	require(redirection_set_session_id(redirection, options.session_id), "setting the session");
	require(redirection_set_flags(redirection, flags), "setting the flags");
	require(redirection_settings_are_valid(redirection, &missing), "checking the redirection");
	const BOOL sent = peer->SendServerRedirection(peer, redirection);
	redirection_free(redirection);
	return sent;
}

static const char* text(const rdpSettings* settings, FreeRDP_Settings_Keys_String key)
{
	const char* value = freerdp_settings_get_string(settings, key);
	return value ? value : "";
}

static void report(freerdp_peer* peer)
{
	const rdpSettings* settings = peer->context->settings;
	DWORD length = 0;
	const char* token = freerdp_nego_get_routing_token(peer->context, &length);
	FILE* out = fopen(options.report, "a");
	require(out != NULL, "opening the report");
	fprintf(out, "user=%s domain=%s password_chars=%zu cluster=0x%02x session=%u token=",
	        text(settings, FreeRDP_Username), text(settings, FreeRDP_Domain),
	        strlen(text(settings, FreeRDP_Password)),
	        freerdp_settings_get_uint32(settings, FreeRDP_ClusterInfoFlags),
	        freerdp_settings_get_uint32(settings, FreeRDP_RedirectedSessionId));
	for (DWORD i = 0; token && i < length; i++)
		fprintf(out, "%02x", (unsigned char)token[i]);
	fputc('\n', out);
	require(fclose(out) == 0, "writing the report");
}

/* Runs between licensing and the Demand Active PDU, which FALSE keeps back while the peer closes. */
static BOOL on_capabilities(freerdp_peer* peer)
{
	if (!options.at)
		report(peer);
	else if (strcmp(options.at, "connect") == 0)
	{
		require(redirect(peer), "sending the redirection");
		return FALSE;
	}
	return TRUE;
}

static BOOL on_post_connect(freerdp_peer* peer)
{
	(void)peer;
	return TRUE;
}

static BOOL on_activate(freerdp_peer* peer)
{
	if (options.at && strcmp(options.at, "session") == 0)
		return redirect(peer);
	return TRUE;
}

/* FreeRDP compares the RDSTLS request with these settings, the password as a string. */
static void expect_rdstls(rdpSettings* settings)
{
	size_t length = 0;
	BYTE* guid = utf16(options.guid, &length);
	require(freerdp_settings_set_bool(settings, FreeRDP_RdstlsSecurity, TRUE) &&
	            freerdp_settings_set_pointer_len(settings, FreeRDP_RedirectionGuid, guid, length) &&
	            freerdp_settings_set_string(settings, FreeRDP_Username, options.user) &&
	            freerdp_settings_set_string(settings, FreeRDP_Domain, options.domain) &&
	            freerdp_settings_set_string(settings, FreeRDP_Password, options.password),
	        "the RDSTLS settings");
	free(guid);
}

static void serve(int fd)
{
	freerdp_peer* peer = freerdp_peer_new(fd);
	require(peer != NULL, "freerdp_peer_new");
	require(freerdp_peer_context_new(peer), "freerdp_peer_context_new");
	rdpSettings* settings = peer->context->settings;
	rdpPrivateKey* key = freerdp_key_new_from_file_enc(options.key, NULL);
	rdpCertificate* cert = freerdp_certificate_new_from_file(options.cert);
	require(key && cert, "reading the key and the certificate");
	require(freerdp_settings_set_pointer_len(settings, FreeRDP_RdpServerRsaKey, key, 1) &&
	            freerdp_settings_set_pointer_len(settings, FreeRDP_RdpServerCertificate, cert, 1) &&
	            freerdp_settings_set_bool(settings, FreeRDP_RdpSecurity, TRUE) &&
	            freerdp_settings_set_bool(settings, FreeRDP_TlsSecurity, TRUE) &&
	            freerdp_settings_set_bool(settings, FreeRDP_NlaSecurity, FALSE) &&
	            freerdp_settings_set_uint32(settings, FreeRDP_EncryptionLevel,
	                                        ENCRYPTION_LEVEL_CLIENT_COMPATIBLE) &&
	            freerdp_settings_set_uint32(settings, FreeRDP_ColorDepth, 32),
	        "the settings");
	if (options.report && options.guid)
		expect_rdstls(settings);
	peer->Capabilities = on_capabilities;
	peer->PostConnect = on_post_connect;
	peer->Activate = on_activate;
	require(peer->Initialize(peer), "Initialize");

	for (;;)
	{
		HANDLE handles[32];
		const DWORD count = peer->GetEventHandles(peer, handles, 32);
		if (count == 0 || WaitForMultipleObjects(count, handles, FALSE, INFINITE) == WAIT_FAILED)
			break;
		if (!peer->CheckFileDescriptor(peer))
			break;
	}
	peer->Disconnect(peer);
	freerdp_peer_context_free(peer);
	freerdp_peer_free(peer);
}

static void parse(int argc, char** argv)
{
	for (int i = 1; i + 1 < argc; i += 2)
	{
		const char* name = argv[i];
		const char* value = argv[i + 1];
		if (strcmp(name, "--port") == 0)
			options.port = atoi(value);
		else if (strcmp(name, "--cert") == 0)
			options.cert = value;
		else if (strcmp(name, "--key") == 0)
			options.key = value;
		else if (strcmp(name, "--report") == 0)
			options.report = value;
		else if (strcmp(name, "--at") == 0)
			options.at = value;
		else if (strcmp(name, "--address") == 0)
			options.address = value;
		else if (strcmp(name, "--fqdn") == 0)
			options.fqdn = value;
		else if (strcmp(name, "--token") == 0)
			options.token = value;
		else if (strcmp(name, "--user") == 0)
			options.user = value;
		else if (strcmp(name, "--domain") == 0)
			options.domain = value;
		else if (strcmp(name, "--password") == 0)
			options.password = value;
		else if (strcmp(name, "--guid") == 0)
			options.guid = value;
		else if (strcmp(name, "--target-cert") == 0)
			options.target_cert = value;
		else if (strcmp(name, "--session") == 0)
			options.session_id = (UINT32)strtoul(value, NULL, 0);
		else
			require(FALSE, name);
	}
	require(argc % 2 == 1, "pairing each option with a value");
	require(options.port && options.cert && options.key && (options.report || options.at),
	        "finding --port, --cert, --key and one of --report and --at");
	require(!options.at || strcmp(options.at, "connect") == 0 || strcmp(options.at, "session") == 0,
	        "--at");
}

int main(int argc, char** argv)
{
	parse(argc, argv);
	require(winpr_InitializeSSL(WINPR_SSL_INIT_DEFAULT), "winpr_InitializeSSL");

	const int on = 1;
	struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons((uint16_t)options.port) };
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	require(listener >= 0 &&
	            setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0 &&
	            bind(listener, (struct sockaddr*)&address, sizeof(address)) == 0 &&
	            listen(listener, 4) == 0,
	        "listening");
	for (;;)
	{
		const int fd = accept(listener, NULL, NULL);
		require(fd >= 0, "accept");
		serve(fd);
	}
}
