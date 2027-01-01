/*
 * An mbedTLS 3.6 DTLS peer with TLS_ECJPAKE_WITH_AES_128_CCM_8, set up as OpenThread's
 * SecureTransport sets up mbedTLS (DTLS 1.2 only, the one cipher suite, secp256r1, handshake
 * timeouts 8 s to 60 s, cookies on the server, the client's IPv6 address and port as the
 * transport ID), for interoperability runs against thsm (tools/dtls-interop.sh).
 *
 *   mbedtls_peer server <port> <password> [mtu] [ems 0|1]
 *   mbedtls_peer client <host> <port> <password> [mtu] [ems 0|1]
 *
 * The client sends "ping from mbedtls", prints the reply and closes with close_notify; the
 * server answers the first message with "pong from mbedtls: <message>" and waits for
 * close_notify. Both print "KEK <hex>", computed as OpenThread's
 * SecureTransport::HandleMbedtlsExportKeys does, and exit with 0 on success.
 *
 * Built by tools/dtls-interop.sh against the library sources of an mbedTLS 3.6 tree with
 * MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED defined; it needs nothing from mbedTLS's test
 * framework.
 */
#include "mbedtls/build_info.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_cookie.h"
#include "mbedtls/timing.h"
#include "psa/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int kSuites[] = {MBEDTLS_TLS_ECJPAKE_WITH_AES_128_CCM_8, 0};
static const uint16_t kGroups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, MBEDTLS_SSL_IANA_TLS_GROUP_NONE};

struct Kek {
    int have;
    unsigned char key[16];
};

static void export_keys(void *ctx, mbedtls_ssl_key_export_type type, const unsigned char *secret, size_t secret_len,
                        const unsigned char client_random[32], const unsigned char server_random[32],
                        mbedtls_tls_prf_types prf)
{
    struct Kek   *kek = ctx;
    unsigned char randoms[64], block[40], hash[32];

    if (type != MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET) {
        return;
    }
    memcpy(randoms, server_random, 32);
    memcpy(randoms + 32, client_random, 32);
    if (mbedtls_ssl_tls_prf(prf, secret, secret_len, "key expansion", randoms, sizeof(randoms), block, sizeof(block)) !=
        0) {
        return;
    }
    if (mbedtls_sha256(block, sizeof(block), hash, 0) != 0) {
        return;
    }
    memcpy(kek->key, hash, sizeof(kek->key));
    kek->have = 1;
}

static int fail(const char *what, int ret)
{
    char text[200];

    mbedtls_strerror(ret, text, sizeof(text));
    printf("mbedtls: FAILED: %s: -0x%04x %s\n", what, (unsigned) -ret, text);
    return 2;
}

static void print_kek(const struct Kek *kek)
{
    printf("mbedtls: HANDSHAKE OK\nKEK ");
    for (size_t i = 0; i < sizeof(kek->key); i++) {
        printf("%02x", kek->key[i]);
    }
    printf("\n");
}

static int handshake(mbedtls_ssl_context *ssl)
{
    int ret;

    do {
        ret = mbedtls_ssl_handshake(ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    return ret;
}

static int read_message(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len)
{
    int ret;

    do {
        ret = mbedtls_ssl_read(ssl, buf, len - 1);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    if (ret > 0) {
        buf[ret] = 0;
    }
    return ret;
}

int main(int argc, char **argv)
{
    mbedtls_net_context      listen_fd, fd;
    mbedtls_entropy_context  entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_context      ssl;
    mbedtls_ssl_config       conf;
    mbedtls_ssl_cookie_ctx   cookies;
    mbedtls_timing_delay_context timer;
    struct Kek               kek = {0};
    unsigned char            buf[2048];
    int                      server, ret, argi;
    const char              *host = "127.0.0.1", *port, *password;
    int                      mtu = 0, ems = 1;

    if (argc < 4) {
        fprintf(stderr, "usage: %s server <port> <password> [mtu] [ems] | client <host> <port> <password> [mtu] [ems]\n",
                argv[0]);
        return 2;
    }
    server = strcmp(argv[1], "server") == 0;
    argi   = 2;
    if (!server) {
        if (argc < 5) {
            return 2;
        }
        host = argv[argi++];
    }
    port     = argv[argi++];
    password = argv[argi++];
    if (argi < argc) {
        mtu = atoi(argv[argi++]);
    }
    if (argi < argc) {
        ems = atoi(argv[argi++]);
    }

    mbedtls_net_init(&listen_fd);
    mbedtls_net_init(&fd);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_cookie_init(&cookies);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    setvbuf(stdout, NULL, _IONBF, 0);

    if (psa_crypto_init() != PSA_SUCCESS) {
        return fail("psa_crypto_init", -1);
    }
    if ((ret = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0)) != 0) {
        return fail("ctr_drbg_seed", ret);
    }
    if ((ret = mbedtls_ssl_config_defaults(&conf, server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        return fail("config_defaults", ret);
    }
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&conf, kSuites);
    mbedtls_ssl_conf_groups(&conf, kGroups);
    mbedtls_ssl_conf_handshake_timeout(&conf, 8000, 60000);
    mbedtls_ssl_conf_read_timeout(&conf, 10000);
    mbedtls_ssl_conf_extended_master_secret(&conf, ems ? MBEDTLS_SSL_EXTENDED_MS_ENABLED
                                                       : MBEDTLS_SSL_EXTENDED_MS_DISABLED);
    if (server) {
        if ((ret = mbedtls_ssl_cookie_setup(&cookies, mbedtls_ctr_drbg_random, &drbg)) != 0) {
            return fail("cookie_setup", ret);
        }
        mbedtls_ssl_conf_dtls_cookies(&conf, mbedtls_ssl_cookie_write, mbedtls_ssl_cookie_check, &cookies);
    }
    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0) {
        return fail("ssl_setup", ret);
    }
    mbedtls_ssl_set_timer_cb(&ssl, &timer, mbedtls_timing_set_delay, mbedtls_timing_get_delay);
    mbedtls_ssl_set_export_keys_cb(&ssl, export_keys, &kek);

    if (server) {
        unsigned char client_ip[16];
        size_t        client_ip_len;

        if ((ret = mbedtls_net_bind(&listen_fd, host, port, MBEDTLS_NET_PROTO_UDP)) != 0) {
            return fail("net_bind", ret);
        }
        printf("mbedtls: LISTENING\n");
        for (;;) {
            /* As OpenThread does after a HelloVerifyRequest: reset, set the password again. */
            mbedtls_net_free(&fd);
            mbedtls_ssl_session_reset(&ssl);
            if ((ret = mbedtls_ssl_set_hs_ecjpake_password(&ssl, (const unsigned char *) password, strlen(password))) !=
                0) {
                return fail("set_hs_ecjpake_password", ret);
            }
            if (mtu > 0) {
                mbedtls_ssl_set_mtu(&ssl, (uint16_t) mtu);
            }
            if ((ret = mbedtls_net_accept(&listen_fd, &fd, client_ip, sizeof(client_ip), &client_ip_len)) != 0) {
                return fail("net_accept", ret);
            }
            if ((ret = mbedtls_ssl_set_client_transport_id(&ssl, client_ip, client_ip_len)) != 0) {
                return fail("set_client_transport_id", ret);
            }
            mbedtls_ssl_set_bio(&ssl, &fd, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);
            ret = handshake(&ssl);
            if (ret == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) {
                printf("mbedtls: HELLO VERIFY REQUEST sent\n");
                continue;
            }
            break;
        }
        if (ret != 0) {
            return fail("handshake", ret);
        }
        print_kek(&kek);
        if ((ret = read_message(&ssl, buf, sizeof(buf))) <= 0) {
            return fail("read", ret);
        }
        printf("mbedtls: RECEIVED %s\n", buf);
        {
            char reply[2100];
            int  n = snprintf(reply, sizeof(reply), "pong from mbedtls: %s", buf);

            if ((ret = mbedtls_ssl_write(&ssl, (const unsigned char *) reply, (size_t) n)) < 0) {
                return fail("write", ret);
            }
        }
        ret = read_message(&ssl, buf, sizeof(buf));
        if (ret != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            return fail("waiting for close_notify", ret);
        }
        mbedtls_ssl_close_notify(&ssl);
        printf("mbedtls: CLOSED\n");
    } else {
        if ((ret = mbedtls_ssl_set_hs_ecjpake_password(&ssl, (const unsigned char *) password, strlen(password))) != 0) {
            return fail("set_hs_ecjpake_password", ret);
        }
        if (mtu > 0) {
            mbedtls_ssl_set_mtu(&ssl, (uint16_t) mtu);
        }
        if ((ret = mbedtls_net_connect(&fd, host, port, MBEDTLS_NET_PROTO_UDP)) != 0) {
            return fail("net_connect", ret);
        }
        mbedtls_ssl_set_bio(&ssl, &fd, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);
        if ((ret = handshake(&ssl)) != 0) {
            return fail("handshake", ret);
        }
        print_kek(&kek);
        {
            static const char kPing[] = "ping from mbedtls";

            if ((ret = mbedtls_ssl_write(&ssl, (const unsigned char *) kPing, sizeof(kPing) - 1)) < 0) {
                return fail("write", ret);
            }
        }
        if ((ret = read_message(&ssl, buf, sizeof(buf))) <= 0) {
            return fail("read", ret);
        }
        printf("mbedtls: RECEIVED %s\n", buf);
        if (strstr((const char *) buf, "ping from mbedtls") == NULL) {
            printf("mbedtls: FAILED: the reply does not echo our message\n");
            return 2;
        }
        mbedtls_ssl_close_notify(&ssl);
        printf("mbedtls: CLOSED\n");
    }

    mbedtls_net_free(&fd);
    mbedtls_net_free(&listen_fd);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ssl_cookie_free(&cookies);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_psa_crypto_free();
    return 0;
}
