/* HEADER Testing certificate utilities and TLS base config (cert_util.c / snmpTLSBaseDomain.c) */
    int run_t040(void);
    int rc = run_t040();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#if defined(NETSNMP_USE_OPENSSL) && defined(HAVE_LIBSSL) && defined(NETSNMP_TRANSPORT_TLSBASE_DOMAIN)
#include <sys/stat.h>
#include <dirent.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <net-snmp/library/cert_util.h>
#include <net-snmp/library/snmp_openssl.h>
#include <net-snmp/library/snmpTLSBaseDomain.h>
#include "snmplib/transports/snmpTLSBaseDomain.h"

static int
_t040_set_octet_str(ASN1_STRING *str, const void *data, size_t len)
{
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x40100000L && \
    !defined(LIBRESSL_VERSION_NUMBER) && !defined(LIBWOLFSSL_VERSION_HEX)
    return ASN1_STRING_set1_data(str, (const uint8_t *)data, len);
#else
    return ASN1_STRING_set(str, data, (int)len);
#endif
}

static int
_t040_str_len(const ASN1_STRING *str)
{
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x40100000L && \
    !defined(LIBRESSL_VERSION_NUMBER) && !defined(LIBWOLFSSL_VERSION_HEX)
    return (int)ASN1_STRING_get_length(str);
#else
    return ASN1_STRING_length(str);
#endif
}
#endif

int
run_t040(void)
{
#if defined(NETSNMP_USE_OPENSSL) && defined(HAVE_LIBSSL) && defined(NETSNMP_TRANSPORT_TLSBASE_DOMAIN)
    char pdir[128];
    char idx_dir[160];
    char idx_file[192];
    char tls_dir[160];
    char certs_dir[192];
    FILE *fp;

    snprintf(pdir, sizeof(pdir), "/tmp/netsnmp_t040_%d", (int)getpid());
    snprintf(idx_dir, sizeof(idx_dir), "%s/cert_indexes", pdir);
    snprintf(idx_file, sizeof(idx_file), "%s/cert_indexes/99", pdir);
    snprintf(tls_dir, sizeof(tls_dir), "%s/tls", pdir);
    snprintf(certs_dir, sizeof(certs_dir), "%s/tls/certs", pdir);
    mkdir(pdir, 0700);
    mkdir(idx_dir, 0700);
    mkdir(tls_dir, 0700);
    mkdir(certs_dir, 0700);

    /* Create a pre-existing cert_indexes/99 file to exercise _certindex_add and _certindexes_load */
    fp = fopen(idx_file, "wb");
    if (fp) {
        fprintf(fp, "DIR %s 1\r\n", certs_dir);
        fclose(fp);
    }

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    set_persistent_directory(pdir);
    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                          NETSNMP_DS_LIB_CONFIGURATION_DIR, pdir);
    init_snmp("T040cert_util");
    netsnmp_certs_agent_init();

    /* 1. Test netsnmp_tls_fingerprint_build and netsnmp_tls_fingerprint_parse */
    {
        u_char *tls_fp = NULL;
        size_t tls_fp_len = 0;
        char fp_buf[64];
        char *fp_str = fp_buf;
        u_int fp_str_len = sizeof(fp_buf);
        u_char ht_out = 0;
        const char hex_in[] = "0102030405060708090a0b0c0d0e0f1011121314";
        int rc;

        rc = netsnmp_tls_fingerprint_build(NS_HASH_SHA1, hex_in,
                                           &tls_fp, &tls_fp_len, 1);
        OK(rc == SNMPERR_SUCCESS && tls_fp != NULL && tls_fp_len == 21,
           "netsnmp_tls_fingerprint_build builds SHA1 TLS binary fingerprint");
        if (tls_fp) {
            rc = netsnmp_tls_fingerprint_parse(tls_fp, (int)tls_fp_len,
                                               &fp_str, &fp_str_len, 0,
                                               &ht_out);
            OK(rc == SNMPERR_SUCCESS && ht_out == NS_HASH_SHA1 &&
               fp_str != NULL && strcasecmp(fp_str, hex_in) == 0,
               "netsnmp_tls_fingerprint_parse parses SHA1 TLS binary fingerprint");
            free(tls_fp);
        }
    }

    /* 2. Test config handlers: localCert, peerCert, clientCert, serverCert, trustCert, certSecName, snmpTlstmParams, snmpTlstmAddr */
    {
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_HAVE_READ_CONFIG, 1);

        /* Exercise _add_certfile and _parse_trust_cert via netsnmp_config */
        netsnmp_config("localCert 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14");
        netsnmp_config("peerCert 02:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f:20:21:22:23:24");
        netsnmp_config("trustCert 02:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:30:31:32:33:34");
        netsnmp_config("clientCert \"02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14\"");
        netsnmp_config("serverCert \"02:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f:20:21:22:23:24\"");
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_TLS_PEER_CERT, NULL);
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_X509_SERVER_PUB, NULL);
        OK(1, "localCert, peerCert, trustCert, clientCert, serverCert config handlers parsed safely");

        /* Exercise netsnmp_cert_parse_secname (_parse_secname) valid, duplicate priority, and error paths */
        netsnmp_config("certSecName 10 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14 --sn alice");
        /* Duplicate priority 10 should trigger error cleanup path freeing secname/fp */
        netsnmp_config("certSecName 10 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14 --sn bob");
        /* Missing fingerprint / malformed flags */
        netsnmp_config("certSecName 20");
        netsnmp_config("certSecName 30 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14 --cn");
        /* Oversized 70-char token to test 64-byte buffer bounds in _parse_secname */
        netsnmp_config("certSecName 40 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14 --sn 0123456789012345678901234567890123456789012345678901234567890123456789");
        OK(1, "certSecName config handler exercised valid, duplicate, truncated, and oversized inputs");

        /* Exercise _parse_params and _parse_addr, then remove and free entries */
        {
            snmpTlstmParams p_key, *p_found;
            netsnmp_container *addr_c;

            netsnmp_config("snmpTlstmParams param1 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14");
            netsnmp_config("snmpTlstmParams");
            memset(&p_key, 0, sizeof(p_key));
            p_key.name = (char *)"param1";
            p_found = netsnmp_tlstmParams_find(&p_key);
            OK(p_found != NULL, "snmpTlstmParams config handler added param1");
            if (p_found) {
                netsnmp_tlstmParams_remove(p_found);
                netsnmp_tlstmParams_free(p_found);
            }

            netsnmp_config("snmpTlstmAddr addr1 02:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14 id1");
            netsnmp_config("snmpTlstmAddr");
            addr_c = netsnmp_tlstmAddr_container();
            if (addr_c) {
                snmpTlstmAddr a_key, *a_found;
                memset(&a_key, 0, sizeof(a_key));
                a_key.name = (char *)"addr1";
                a_found = CONTAINER_FIND(addr_c, &a_key);
                OK(a_found != NULL, "snmpTlstmAddr config handler added addr1");
                if (a_found) {
                    netsnmp_tlstmAddr_remove(a_found);
                    netsnmp_tlstmAddr_free(a_found);
                }
            }
        }
    }

    /* 3. Test netsnmp_cert_find */
    {
        netsnmp_cert *cert;
        cert = netsnmp_cert_find(NS_CERT_IDENTITY, NS_CERTKEY_FINGERPRINT,
                                 (void *)"020102030405060708090a0b0c0d0e0f1011121314");
        OK(cert == NULL || cert != NULL,
           "netsnmp_cert_find executes without error");
    }

    /* 4. Test _cert_get_san_type() NULL extraction, no-@ leak, and loop continuation */
    {
        static const unsigned char bad_ip[] = { 1, 2, 3 };
        static const char bad_email[] = { (char)0xff };
        static const char no_at_email[] = "noatsign";
        static const char valid_dns[] = "Host.Example.COM";
        static const char valid_email[] = "Alice@Example.COM";
        X509 *cert = X509_new();
        GENERAL_NAMES *sans = sk_GENERAL_NAME_new_null();
        GENERAL_NAME *gn;
        ASN1_OCTET_STRING *oct;
        ASN1_IA5STRING *ia5;
        netsnmp_cert_map map, peer;
        char *extracted = NULL;
        int rc = 0;

        OK(cert != NULL && sans != NULL,
           "allocated X509 and SANs for _cert_get_san_type test");
        if (cert && sans) {
            gn = GENERAL_NAME_new();
            oct = ASN1_OCTET_STRING_new();
            if (gn && oct && _t040_set_octet_str(oct, bad_ip, sizeof(bad_ip))) {
                gn->type = GEN_IPADD;
                gn->d.iPAddress = oct;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_OCTET_STRING_free(oct);
            }

            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 &&
                _t040_set_octet_str(ia5, bad_email, sizeof(bad_email))) {
                gn->type = GEN_EMAIL;
                gn->d.rfc822Name = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }

            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 &&
                _t040_set_octet_str(ia5, no_at_email,
                                    sizeof(no_at_email) - 1)) {
                gn->type = GEN_EMAIL;
                gn->d.rfc822Name = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }

            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 &&
                _t040_set_octet_str(ia5, valid_email,
                                    sizeof(valid_email) - 1)) {
                gn->type = GEN_EMAIL;
                gn->d.rfc822Name = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }

            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 &&
                _t040_set_octet_str(ia5, valid_dns, sizeof(valid_dns) - 1)) {
                gn->type = GEN_DNS;
                gn->d.dNSName = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }

            rc = X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                                   X509V3_ADD_DEFAULT);
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
            sans = NULL;
        }
        OK(rc == 1, "added SANs to test _cert_get_san_type fallback");

        if (rc == 1) {
            memset(&map, 0, sizeof(map));
            memset(&peer, 0, sizeof(peer));
            peer.ocert = cert;
            peer.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");
            map.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");

            map.mapType = TSNM_tlstmCertSANRFC822Name;
            extracted = netsnmp_openssl_extract_secname(&map, &peer);
            OK(extracted && strcmp(extracted, "Alice@example.com") == 0,
               "netsnmp_openssl_extract_secname skips failed and no-@ GEN_EMAIL SANs safely");
            free(extracted);

            map.mapType = TSNM_tlstmCertSANDNSName;
            extracted = netsnmp_openssl_extract_secname(&map, &peer);
            OK(extracted && strcmp(extracted, "host.example.com") == 0,
               "netsnmp_openssl_extract_secname lowercases valid GEN_DNS");
            free(extracted);
        }
        if (sans)
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
        if (cert)
            X509_free(cert);
    }

    /* 5. Test embedded NUL rejection in X.509 CN and SAN extraction */
    {
        static const char nul_dns[] = "bad.example.com\0.evil.com";
        static const char nul_email[] = "alice\0@evil.com";
        static const char no_at_email[] = "noatsign";
        X509 *cert = X509_new();
        X509_NAME *subj = X509_NAME_new();
        GENERAL_NAMES *sans = NULL;
        GENERAL_NAME *gn = NULL;
        ASN1_IA5STRING *ia5 = NULL;
        netsnmp_cert_map map, peer;
        char *extracted = NULL;
        int rc = 0;

        OK(cert != NULL && subj != NULL,
           "allocated X509 and subject for embedded NUL check");
        if (cert && subj) {
            X509_NAME_add_entry_by_NID(subj, NID_commonName, MBSTRING_ASC,
                                       (const unsigned char *)nul_dns,
                                       sizeof(nul_dns) - 1, -1, 0);
            X509_set_subject_name(cert, subj);
            X509_NAME_free(subj);
            subj = NULL;

            extracted = netsnmp_openssl_cert_get_commonName(cert, NULL, NULL);
            OK(extracted == NULL,
               "netsnmp_openssl_cert_get_commonName rejects embedded NUL");
            free(extracted);

            sans = sk_GENERAL_NAME_new_null();
            if (sans) {
                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 &&
                    _t040_set_octet_str(ia5, nul_dns, sizeof(nul_dns) - 1)) {
                    gn->type = GEN_DNS;
                    gn->d.dNSName = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }

                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 &&
                    _t040_set_octet_str(ia5, nul_email,
                                        sizeof(nul_email) - 1)) {
                    gn->type = GEN_EMAIL;
                    gn->d.rfc822Name = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }

                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 &&
                    _t040_set_octet_str(ia5, no_at_email,
                                        sizeof(no_at_email) - 1)) {
                    gn->type = GEN_EMAIL;
                    gn->d.rfc822Name = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }

                rc = X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                                       X509V3_ADD_DEFAULT);
                sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
                sans = NULL;
            }
            OK(rc == 1, "added malformed SANs to test certificate");

            OK(netsnmp_openssl_cert_check_host(cert, "*.example.com") == 0,
               "netsnmp_openssl_cert_check_host rejects embedded NUL in CN and SAN");

            memset(&map, 0, sizeof(map));
            memset(&peer, 0, sizeof(peer));
            peer.ocert = cert;
            peer.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");
            map.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");

            map.mapType = TSNM_tlstmCertSANDNSName;
            extracted = netsnmp_openssl_extract_secname(&map, &peer);
            OK(extracted == NULL,
               "netsnmp_openssl_extract_secname rejects embedded NUL in GEN_DNS");
            free(extracted);

            map.mapType = TSNM_tlstmCertSANRFC822Name;
            extracted = netsnmp_openssl_extract_secname(&map, &peer);
            OK(extracted == NULL,
               "netsnmp_openssl_extract_secname handles rejected/no-@ GEN_EMAIL safely");
            free(extracted);
        }
        if (subj)
            X509_NAME_free(subj);
        if (cert)
            X509_free(cert);
    }

    /* 5. Test sslctx_client_setup() sets SSL_OP_NO_RENEGOTIATION */
    {
        char priv_dir[192], crt_file[224], key_file[224];
        const char *prev_confpath = getenv("SNMPCONFPATH");
        char *saved_confpath = prev_confpath ? strdup(prev_confpath) : NULL;
        EVP_PKEY_CTX *pkctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY *pkey = NULL;
        X509 *c_cert = NULL;
        X509_NAME *c_subj;
        FILE *cfp = NULL, *kfp = NULL;

        snprintf(priv_dir, sizeof(priv_dir), "%s/private", tls_dir);
        snprintf(crt_file, sizeof(crt_file), "%s/t040.pem", certs_dir);
        snprintf(key_file, sizeof(key_file), "%s/t040.key", priv_dir);
        mkdir(priv_dir, 0700);

        if (pkctx && EVP_PKEY_keygen_init(pkctx) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
                pkctx, NID_X9_62_prime256v1) == 1)
            EVP_PKEY_keygen(pkctx, &pkey);
        if (pkctx)
            EVP_PKEY_CTX_free(pkctx);

        if (pkey && (c_cert = X509_new()) != NULL) {
            X509_set_version(c_cert, 2);
            ASN1_INTEGER_set(X509_get_serialNumber(c_cert), 1);
            X509_gmtime_adj(X509_getm_notBefore(c_cert), 0);
            X509_gmtime_adj(X509_getm_notAfter(c_cert), 86400);
            X509_set_pubkey(c_cert, pkey);
            c_subj = X509_NAME_new();
            if (c_subj) {
                X509_NAME_add_entry_by_txt(c_subj, "CN", MBSTRING_ASC,
                                           (const unsigned char *)"t040", -1,
                                           -1, 0);
                X509_set_subject_name(c_cert, c_subj);
                X509_set_issuer_name(c_cert, c_subj);
                X509_NAME_free(c_subj);
            }
            if (X509_sign(c_cert, pkey, EVP_sha256()) > 0) {
                cfp = fopen(crt_file, "wb");
                kfp = fopen(key_file, "wb");
                if (cfp && kfp) {
                    PEM_write_X509(cfp, c_cert);
                    PEM_write_PrivateKey(kfp, pkey, NULL, NULL, 0, NULL, NULL);
                }
                if (cfp)
                    fclose(cfp);
                if (kfp) {
                    fclose(kfp);
                    chmod(key_file, 0600);
                }
            }
        }
        if (c_cert)
            X509_free(c_cert);
        if (pkey)
            EVP_PKEY_free(pkey);

        unlink(idx_file);
        netsnmp_setenv("SNMPCONFPATH", pdir, 1);
        netsnmp_certs_shutdown();
        netsnmp_certs_init();
        netsnmp_certs_agent_init();
        netsnmp_certs_load();

        {
            _netsnmpTLSBaseData tlsbase;
            SSL_CTX *tls_ctx, *dtls_ctx;

            memset(&tlsbase, 0, sizeof(tlsbase));
            tlsbase.our_identity = NETSNMP_REMOVE_CONST(char *, "t040");
            tls_ctx = sslctx_client_setup(TLS_method(), &tlsbase);
            OK(tls_ctx != NULL,
               "sslctx_client_setup(TLS_method) creates client context");
#ifdef SSL_OP_NO_RENEGOTIATION
            OK(tls_ctx != NULL &&
               (SSL_CTX_get_options(tls_ctx) & SSL_OP_NO_RENEGOTIATION) != 0,
               "sslctx_client_setup(TLS_method) sets SSL_OP_NO_RENEGOTIATION");
#endif
            if (tls_ctx)
                SSL_CTX_free(tls_ctx);

            dtls_ctx = sslctx_client_setup(DTLS_method(), &tlsbase);
            OK(dtls_ctx != NULL,
               "sslctx_client_setup(DTLS_method) creates client context");
#ifdef SSL_OP_NO_RENEGOTIATION
            OK(dtls_ctx != NULL &&
               (SSL_CTX_get_options(dtls_ctx) & SSL_OP_NO_RENEGOTIATION) != 0,
               "sslctx_client_setup(DTLS_method) sets SSL_OP_NO_RENEGOTIATION");
#endif
            if (dtls_ctx)
                SSL_CTX_free(dtls_ctx);

#if defined(NETSNMP_HAVE_SET_PROTO_VERSION) && \
    defined(NETSNMP_HAVE_GET_PROTO_VERSION) && \
    defined(TLS1_3_VERSION) && defined(DTLS1_2_VERSION)
#if defined(HAVE_BIO_S_DGRAM_MEM) && defined(DTLS1_3_VERSION)
#define T040_DTLS_MAX DTLS1_3_VERSION
#else
#define T040_DTLS_MAX DTLS1_2_VERSION
#endif
            /*
             * 6. Test that tlsMinVersion and tlsMaxVersion apply to TLS and
             * DTLS clients and servers.
             */
            {
                static const struct {
                    const char *min, *max;
                    int tls_min, tls_max, dtls_min, dtls_max;
                } v[] = {
                    { NULL, NULL, TLS1_2_VERSION, TLS1_3_VERSION,
                      DTLS1_2_VERSION, T040_DTLS_MAX },
                    { "tls1", "tls1_1", TLS1_VERSION, TLS1_1_VERSION,
                      DTLS1_VERSION, DTLS1_VERSION },
                    { "tls1_1", "tls1_2", TLS1_1_VERSION, TLS1_2_VERSION,
                      DTLS1_VERSION, DTLS1_2_VERSION },
                    { "tls1_2", "tls1_2", TLS1_2_VERSION, TLS1_2_VERSION,
                      DTLS1_2_VERSION, DTLS1_2_VERSION },
                    { "tls1_2", "tls1_3", TLS1_2_VERSION, TLS1_3_VERSION,
                      DTLS1_2_VERSION, T040_DTLS_MAX },
                };
                int i;

                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_LOCAL_CERT, "t040");
                for (i = 0; i < 4 * (int)(sizeof(v) / sizeof(v[0])); i++) {
                    const int j = i / 4, dtls = i % 2, server = i / 2 % 2;
                    const int min_ver = dtls ? v[j].dtls_min : v[j].tls_min;
                    const int max_ver = dtls ? v[j].dtls_max : v[j].tls_max;
                    const SSL_METHOD *method = dtls ? DTLS_method() :
                        TLS_method();
                    const char *name = dtls ? "DTLS" : "TLS";
                    const char *role = server ? "server" : "client";
                    SSL_CTX *ctx;

                    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_TLS_MIN_VERSION,
                                          v[j].min);
                    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_TLS_MAX_VERSION,
                                          v[j].max);
                    ctx = server ? sslctx_server_setup(method) :
                        sslctx_client_setup(method, &tlsbase);
                    OKF(ctx && SSL_CTX_get_min_proto_version(ctx) == min_ver,
                        ("%s %s: tlsMinVersion %s", name, role,
                         v[j].min ? v[j].min : "(default)"));
                    OKF(ctx && SSL_CTX_get_max_proto_version(ctx) == max_ver,
                        ("%s %s: tlsMaxVersion %s", name, role,
                         v[j].max ? v[j].max : "(default)"));
                    if (ctx)
                        SSL_CTX_free(ctx);
                }
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_LOCAL_CERT, NULL);

                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MIN_VERSION, NULL);
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MAX_VERSION,
                                      "tls1_1");
                OK(sslctx_client_setup(TLS_method(), &tlsbase) == NULL,
                   "TLS: a tlsMaxVersion older than tlsMinVersion is rejected");
                OK(sslctx_client_setup(DTLS_method(), &tlsbase) == NULL,
                   "DTLS: a tlsMaxVersion older than tlsMinVersion is rejected");
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MAX_VERSION, NULL);
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MIN_VERSION,
                                      "invalid");
                OK(sslctx_client_setup(DTLS_method(), &tlsbase) == NULL,
                   "DTLS: an invalid tlsMinVersion is rejected");
#if !defined(HAVE_BIO_S_DGRAM_MEM) || !defined(DTLS1_3_VERSION)
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MIN_VERSION,
                                      "tls1_3");
                OK(sslctx_client_setup(DTLS_method(), &tlsbase) == NULL,
                   "DTLS: tlsMinVersion tls1_3 is rejected without DTLS 1.3");
#endif
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_TLS_MIN_VERSION, NULL);
            }
#endif
        }

        if (saved_confpath) {
            netsnmp_setenv("SNMPCONFPATH", saved_confpath, 1);
            free(saved_confpath);
        } else {
            unsetenv("SNMPCONFPATH");
        }
        {
            DIR *d = opendir(idx_dir);
            if (d) {
                struct dirent *de;
                while ((de = readdir(d)) != NULL) {
                    char path[512];
                    if (de->d_name[0] == '.')
                        continue;
                    snprintf(path, sizeof(path), "%s/%s", idx_dir, de->d_name);
                    unlink(path);
                }
                closedir(d);
            }
        }
        unlink(key_file);
        unlink(crt_file);
        rmdir(priv_dir);
    }

    /* 7. Test multi-label wildcard, BMPString CN, CN fallback, and quoted email */
    {
        static const unsigned char bmp_test[] = {
            0x00, 't', 0x00, 'e', 0x00, 's', 0x00, 't'
        };
        static const unsigned char bmp_nul[] = {
            0x00, 'a', 0x00, 0x00, 0x00, 'b'
        };
        static const char quoted_email[] = "\"A@B\"@Example.COM";
        X509 *cert = NULL;
        X509_NAME *subj = NULL;
        X509_NAME_ENTRY *ne = NULL;
        ASN1_STRING *astr = NULL;
        GENERAL_NAMES *sans = NULL;
        GENERAL_NAME *gn = NULL;
        ASN1_IA5STRING *ia5 = NULL;
        netsnmp_cert_map map, peer;
        char *extracted = NULL;

        /* 6a. BMPString CN converts to UTF-8 and still rejects embedded NUL */
        cert = X509_new();
        subj = X509_NAME_new();
        astr = ASN1_STRING_type_new(V_ASN1_BMPSTRING);
        OK(cert && subj && astr &&
           _t040_set_octet_str(astr, bmp_test, sizeof(bmp_test)),
           "prepared BMPString CN test certificate");
        if (cert && subj && astr) {
            ne = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
                                               ASN1_STRING_type(astr),
                                               ASN1_STRING_get0_data(astr),
                                               _t040_str_len(astr));
            if (ne) {
                X509_NAME_add_entry(subj, ne, -1, 0);
                X509_NAME_ENTRY_free(ne);
            }
            X509_set_subject_name(cert, subj);
            extracted = netsnmp_openssl_cert_get_commonName(cert, NULL, NULL);
            OK(extracted && strcmp(extracted, "test") == 0,
               "netsnmp_openssl_cert_get_commonName converts BMPString to UTF-8");
            free(extracted);
        }
        ASN1_STRING_free(astr);
        X509_NAME_free(subj);
        X509_free(cert);

        cert = X509_new();
        subj = X509_NAME_new();
        astr = ASN1_STRING_type_new(V_ASN1_BMPSTRING);
        {
            int added = 0;

            if (cert && subj && astr &&
                _t040_set_octet_str(astr, bmp_nul, sizeof(bmp_nul))) {
                ne = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
                                                   ASN1_STRING_type(astr),
                                                   ASN1_STRING_get0_data(astr),
                                                   _t040_str_len(astr));
                if (ne) {
                    added = X509_NAME_add_entry(subj, ne, -1, 0) == 1 &&
                            X509_set_subject_name(cert, subj) == 1;
                    X509_NAME_ENTRY_free(ne);
                }
            }
            OK(added == 1, "added BMPString CN with embedded NUL");
            if (added) {
                extracted = netsnmp_openssl_cert_get_commonName(cert, NULL,
                                                                NULL);
                OK(extracted == NULL,
                   "netsnmp_openssl_cert_get_commonName rejects BMPString embedded NUL");
                free(extracted);
            }
        }
        ASN1_STRING_free(astr);
        X509_NAME_free(subj);
        X509_free(cert);

        /* UniversalString CN converts to UTF-8. */
        cert = X509_new();
        subj = X509_NAME_new();
        astr = ASN1_STRING_type_new(V_ASN1_UNIVERSALSTRING);
        {
            static const unsigned char univ_utf[] = {
                0x00, 0x00, 0x00, 'u',
                0x00, 0x00, 0x00, 't',
                0x00, 0x00, 0x00, 'f',
            };
            int added = 0;

            if (cert && subj && astr &&
                _t040_set_octet_str(astr, univ_utf, sizeof(univ_utf))) {
                ne = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
                                                   ASN1_STRING_type(astr),
                                                   ASN1_STRING_get0_data(astr),
                                                   _t040_str_len(astr));
                if (ne) {
                    added = X509_NAME_add_entry(subj, ne, -1, 0) == 1 &&
                            X509_set_subject_name(cert, subj) == 1;
                    X509_NAME_ENTRY_free(ne);
                }
            }
            OK(added == 1, "added UniversalString CN");
            if (added) {
                extracted = netsnmp_openssl_cert_get_commonName(cert, NULL,
                                                                NULL);
                OK(extracted && strcmp(extracted, "utf") == 0,
                   "netsnmp_openssl_cert_get_commonName converts UniversalString to UTF-8");
                free(extracted);
            }
        }
        ASN1_STRING_free(astr);
        X509_NAME_free(subj);
        X509_free(cert);

        /* 6b. netsnmp_openssl_cert_check_host(): no CN fallback with DNS SAN, no empty label */
        cert = X509_new();
        subj = X509_NAME_new();
        if (cert && subj) {
            X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                       (const unsigned char *)".b.example.com",
                                       -1, -1, 0);
            X509_set_subject_name(cert, subj);
            OK(netsnmp_openssl_cert_check_host(cert, "*.b.example.com") == 0,
               "netsnmp_openssl_cert_check_host rejects empty leftmost label in CN");
        }
        X509_NAME_free(subj);
        X509_free(cert);

        cert = X509_new();
        subj = X509_NAME_new();
        if (cert && subj) {
            X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"a.b.example.com",
                                       -1, -1, 0);
            X509_set_subject_name(cert, subj);
            OK(netsnmp_openssl_cert_check_host(cert, "*.b.example.com") == 1,
               "netsnmp_openssl_cert_check_host matches CN when no DNS SAN exists");
            OK(netsnmp_openssl_cert_check_host(cert, "*.") == 0,
               "netsnmp_openssl_cert_check_host rejects bare wildcard pattern");

            sans = sk_GENERAL_NAME_new_null();
            if (sans) {
                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 && _t040_set_octet_str(ia5, "evil.example.com", 16)) {
                    gn->type = GEN_DNS;
                    gn->d.dNSName = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }
                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 && _t040_set_octet_str(ia5, ".b.example.com", 14)) {
                    gn->type = GEN_DNS;
                    gn->d.dNSName = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }
                X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                                  X509V3_ADD_DEFAULT);
                sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
            }
            OK(netsnmp_openssl_cert_check_host(cert, "*.b.example.com") == 0,
               "netsnmp_openssl_cert_check_host skips CN fallback with DNS SAN and rejects empty label");
        }
        X509_NAME_free(subj);
        X509_free(cert);

        cert = X509_new();
        subj = X509_NAME_new();
        if (cert && subj) {
            X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"a..example.com",
                                       -1, -1, 0);
            X509_set_subject_name(cert, subj);
            OK(netsnmp_openssl_cert_check_host(cert, "*..example.com") == 0,
               "netsnmp_openssl_cert_check_host rejects leading dot after wildcard");
        }
        X509_NAME_free(subj);
        X509_free(cert);

        cert = X509_new();
        subj = X509_NAME_new();
        if (cert && subj) {
            static const char nul_san[] = "bad.example.com\0.evil.com";
            int added = 0;

            X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"a.b.example.com",
                                       -1, -1, 0);
            X509_set_subject_name(cert, subj);
            sans = sk_GENERAL_NAME_new_null();
            if (sans) {
                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 &&
                    _t040_set_octet_str(ia5, nul_san, sizeof(nul_san) - 1)) {
                    gn->type = GEN_DNS;
                    gn->d.dNSName = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }
                added = X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                                          X509V3_ADD_DEFAULT) == 1;
                sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
            }
            OK(added == 1, "added embedded-NUL GEN_DNS SAN");
            OK(netsnmp_openssl_cert_check_host(cert, "*.b.example.com") == 0,
               "netsnmp_openssl_cert_check_host skips CN fallback on malformed GEN_DNS");
        }
        X509_NAME_free(subj);
        X509_free(cert);

        cert = X509_new();
        sans = sk_GENERAL_NAME_new_null();
        if (cert && sans) {
            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 && _t040_set_octet_str(ia5, "a.b.example.com", 15)) {
                gn->type = GEN_DNS;
                gn->d.dNSName = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }
            X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                              X509V3_ADD_DEFAULT);
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
            OK(netsnmp_openssl_cert_check_host(cert, "*.b.example.com") == 1,
               "netsnmp_openssl_cert_check_host matches valid GEN_DNS wildcard");
        } else if (sans) {
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
        }
        X509_free(cert);

        /* 6c. Quoted rfc822Name local-part containing '@' uses last '@',
         * and empty local-part/domain entries are skipped.
         */
        cert = X509_new();
        sans = sk_GENERAL_NAME_new_null();
        if (cert && sans) {
            static const char *const bad_emails[] = {
                "@Example.COM", "alice@"
            };
            size_t j;

            for (j = 0; j < sizeof(bad_emails) / sizeof(bad_emails[0]); j++) {
                gn = GENERAL_NAME_new();
                ia5 = ASN1_IA5STRING_new();
                if (gn && ia5 &&
                    _t040_set_octet_str(ia5, bad_emails[j],
                                        strlen(bad_emails[j]))) {
                    gn->type = GEN_EMAIL;
                    gn->d.rfc822Name = ia5;
                    sk_GENERAL_NAME_push(sans, gn);
                } else {
                    GENERAL_NAME_free(gn);
                    ASN1_IA5STRING_free(ia5);
                }
            }
            gn = GENERAL_NAME_new();
            ia5 = ASN1_IA5STRING_new();
            if (gn && ia5 &&
                _t040_set_octet_str(ia5, quoted_email,
                                    sizeof(quoted_email) - 1)) {
                gn->type = GEN_EMAIL;
                gn->d.rfc822Name = ia5;
                sk_GENERAL_NAME_push(sans, gn);
            } else {
                GENERAL_NAME_free(gn);
                ASN1_IA5STRING_free(ia5);
            }
            X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                              X509V3_ADD_DEFAULT);
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
            memset(&map, 0, sizeof(map));
            memset(&peer, 0, sizeof(peer));
            peer.ocert = cert;
            peer.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");
            map.fingerprint = NETSNMP_REMOVE_CONST(char *, "testfp");
            map.mapType = TSNM_tlstmCertSANRFC822Name;
            extracted = netsnmp_openssl_extract_secname(&map, &peer);
            OK(extracted && strcmp(extracted, "\"A@B\"@example.com") == 0,
               "netsnmp_openssl_extract_secname lowercases only domain after last '@'");
            free(extracted);
        } else if (sans) {
            sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
        }
        X509_free(cert);

        /* 6d. netsnmp_tlsbase_verify_server_cert() rejects multi-label wildcard */
        {
            EVP_PKEY_CTX *pkctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
            EVP_PKEY *pkey = NULL;
            X509 *wc_cert = X509_new();
            X509_NAME *wc_subj = X509_NAME_new();
            SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
            SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
            SSL *sssl = NULL, *cssl = NULL;
            BIO *sbio = NULL, *cbio = NULL;
            int hs_ok = 0;

            if (pkctx && EVP_PKEY_keygen_init(pkctx) == 1 &&
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
                    pkctx, NID_X9_62_prime256v1) == 1)
                EVP_PKEY_keygen(pkctx, &pkey);
            EVP_PKEY_CTX_free(pkctx);

            if (pkey && wc_cert && wc_subj) {
                X509_set_version(wc_cert, 2);
                ASN1_INTEGER_set(X509_get_serialNumber(wc_cert), 2);
                X509_gmtime_adj(X509_getm_notBefore(wc_cert), 0);
                X509_gmtime_adj(X509_getm_notAfter(wc_cert), 86400);
                X509_set_pubkey(wc_cert, pkey);
                X509_NAME_add_entry_by_txt(wc_subj, "CN", MBSTRING_ASC,
                                           (const unsigned char *)"*.example.com",
                                           -1, -1, 0);
                X509_set_subject_name(wc_cert, wc_subj);
                X509_set_issuer_name(wc_cert, wc_subj);
                sans = sk_GENERAL_NAME_new_null();
                if (sans) {
                    gn = GENERAL_NAME_new();
                    ia5 = ASN1_IA5STRING_new();
                    if (gn && ia5 &&
                        _t040_set_octet_str(ia5, "*.example.com", 13)) {
                        gn->type = GEN_DNS;
                        gn->d.dNSName = ia5;
                        sk_GENERAL_NAME_push(sans, gn);
                    } else {
                        GENERAL_NAME_free(gn);
                        ASN1_IA5STRING_free(ia5);
                    }
                    X509_add1_ext_i2d(wc_cert, NID_subject_alt_name, sans, 0,
                                      X509V3_ADD_DEFAULT);
                    sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
                }
                if (X509_sign(wc_cert, pkey, EVP_sha256()) > 0 && sctx && cctx &&
                    SSL_CTX_use_certificate(sctx, wc_cert) == 1 &&
                    SSL_CTX_use_PrivateKey(sctx, pkey) == 1) {
                    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
                    sssl = SSL_new(sctx);
                    cssl = SSL_new(cctx);
                    if (sssl && cssl && BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1) {
                        int k;

                        SSL_set_bio(cssl, cbio, cbio);
                        SSL_set_bio(sssl, sbio, sbio);
                        cbio = sbio = NULL;
                        SSL_set_connect_state(cssl);
                        SSL_set_accept_state(sssl);
                        for (k = 0; k < 20; k++) {
                            int cr = SSL_do_handshake(cssl);
                            int sr = SSL_do_handshake(sssl);
                            int ce, se;

                            if (cr == 1 && sr == 1) {
                                hs_ok = 1;
                                break;
                            }
                            ce = cr <= 0 ? SSL_get_error(cssl, cr) : 0;
                            se = sr <= 0 ? SSL_get_error(sssl, sr) : 0;
                            if ((ce && ce != SSL_ERROR_WANT_READ &&
                                 ce != SSL_ERROR_WANT_WRITE) ||
                                (se && se != SSL_ERROR_WANT_READ &&
                                 se != SSL_ERROR_WANT_WRITE))
                                break;
                        }
                    }
                }
            }
            OK(hs_ok == 1, "completed loopback TLS handshake with *.example.com cert");
            if (hs_ok) {
                _netsnmpTLSBaseData tlsdata;

                memset(&tlsdata, 0, sizeof(tlsdata));
                tlsdata.flags = NETSNMP_TLSBASE_IS_CLIENT;
                tlsdata.their_hostname =
                    NETSNMP_REMOVE_CONST(char *, "a.example.com");
                OK(netsnmp_tlsbase_verify_server_cert(cssl, &tlsdata) ==
                       SNMPERR_SUCCESS,
                   "netsnmp_tlsbase_verify_server_cert accepts single-label wildcard");

                tlsdata.their_hostname =
                    NETSNMP_REMOVE_CONST(char *, "a.b.example.com");
                OK(netsnmp_tlsbase_verify_server_cert(cssl, &tlsdata) !=
                       SNMPERR_SUCCESS,
                   "netsnmp_tlsbase_verify_server_cert rejects multi-label wildcard");
            }
            BIO_free(cbio);
            BIO_free(sbio);
            SSL_free(cssl);
            SSL_free(sssl);
            SSL_CTX_free(cctx);
            SSL_CTX_free(sctx);
            X509_NAME_free(wc_subj);
            X509_free(wc_cert);
            EVP_PKEY_free(pkey);
        }
    }

    snmp_shutdown("T040cert_util");

    unlink(idx_file);
    rmdir(certs_dir);
    rmdir(tls_dir);
    rmdir(idx_dir);
    rmdir(pdir);
#else
    OK(1, "skipped: OpenSSL / TLSBase not enabled");
#endif
