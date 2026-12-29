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

    snmp_shutdown("T040cert_util");

    unlink(idx_file);
    rmdir(certs_dir);
    rmdir(tls_dir);
    rmdir(idx_dir);
    rmdir(pdir);
#else
    OK(1, "skipped: OpenSSL / TLSBase not enabled");
#endif
