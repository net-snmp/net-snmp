#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/types.h>

netsnmp_feature_require(cert_util);

#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif
#include <errno.h>
#include <ctype.h>
#include "../memcheck.h"

/* OpenSSL Includes */
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <net-snmp/config_api.h>
#include <net-snmp/library/container.h>
#include <net-snmp/library/cert_util.h>
#include <net-snmp/library/snmp_openssl.h>
#include <net-snmp/library/default_store.h>
#include <net-snmp/library/callback.h>
#include <net-snmp/library/snmp_logging.h>
#include <net-snmp/library/snmp_api.h>
#include <net-snmp/library/tools.h>
#include <net-snmp/library/snmp.h>
#include <net-snmp/library/snmp_debug.h>
#include <net-snmp/library/snmp_assert.h>
#include <net-snmp/library/snmp_impl.h>
#include <net-snmp/library/mt_support.h>
#include <net-snmp/library/snmp_transport.h>
#include <net-snmp/library/snmp_secmod.h>
#include <net-snmp/library/read_config.h>
#include <net-snmp/library/system.h>
#include <net-snmp/library/snmpTLSBaseDomain.h>
#include "snmpTLSBaseDomain.h"

/*
 * Since OpenSSL 4.1, X509_check_host() only matches the subject commonName
 * if this flag is set. Older OpenSSL versions match the commonName if the
 * certificate has no DNS subjectAltName, and also if it has one when this
 * flag is set.
 */
#ifndef X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT
#define X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT 0
#endif

#define LOGANDDIE(msg) do { snmp_log(LOG_ERR, "%s\n", msg); return 0; } while(0)

int openssl_local_index;

#ifndef HAVE_ERR_GET_ERROR_ALL
/*
 * A backport of the OpenSSL 3.0 ERR_get_error_all() function. See also
 * OpenSSL commit b13342e933c5 ("Modernise the ERR functionality further (new
 * functions and deprecations)").
 */
static unsigned long ERR_get_error_all(const char **file, int *line,
                                       const char **func,
                                       const char **data, int *flags)
{
    *func = "(?)";
#ifdef HAVE_ERR_GET_ERROR_FUNC
    ERR_get_error_func(func);
#endif
    return ERR_get_error_line_data(file, line, data, flags);
}
#endif

/* Returns the number of objects in @store. */
static int
_x509_store_num_objects(X509_STORE *store)
{
#ifdef HAVE_X509_STORE_GET1_OBJECTS
    /*
     * X509_STORE_get0_objects() has been deprecated in OpenSSL 4.0 because
     * it is not thread-safe. X509_STORE_get1_objects() is available since
     * OpenSSL 3.3.
     */
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get1_objects(store);
    int             i, num;

    if (!objs)
        return 0;
    num = sk_X509_OBJECT_num(objs);
    for (i = 0; i < num; i++) {
        X509_OBJECT    *obj = sk_X509_OBJECT_value(objs, i);

        if (obj)
            X509_OBJECT_free(obj);
    }
    sk_X509_OBJECT_free(objs);
    return num;
#else
    return sk_X509_OBJECT_num(X509_STORE_get0_objects(store));
#endif
}

int
netsnmp_tlsbase_should_log_unauth_err(netsnmp_tls_log_bucket bucket)
{
    static struct timeval last_unauth_err[NETSNMP_TLS_LOG_MAX];
    static int            has_last_unauth_err[NETSNMP_TLS_LOG_MAX];
    struct timeval        now, diff = { 0, 0 };
    int                   should_log = 0;
#if defined(WIN32) && !defined(cygwin)
    int                   saved_wsa_err = WSAGetLastError();
#endif
    int                   saved_errno = errno;

    if ((unsigned int)bucket >= NETSNMP_TLS_LOG_MAX)
        bucket = NETSNMP_TLS_LOG_VERIFY;

    netsnmp_get_monotonic_clock(&now);
    snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    if (has_last_unauth_err[bucket])
        NETSNMP_TIMERSUB(&now, &last_unauth_err[bucket], &diff);
    if (!has_last_unauth_err[bucket] || diff.tv_sec < 0 || diff.tv_sec >= 1) {
        last_unauth_err[bucket] = now;
        has_last_unauth_err[bucket] = 1;
        should_log = 1;
    }
    snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    errno = saved_errno;
#if defined(WIN32) && !defined(cygwin)
    WSASetLastError(saved_wsa_err);
#endif
    return should_log;
}

static int
_tlsbase_should_log_verify_err(SSL *ssl)
{
    if (!ssl || !SSL_is_server(ssl) || SSL_is_init_finished(ssl))
        return 1;
    return netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_VERIFY);
}

/* this is called during negotiation */
int verify_callback(int ok, X509_STORE_CTX *ctx) {
    int err, depth;
    char subject[SNMP_MAXBUF_MEDIUM], issuer[SNMP_MAXBUF_MEDIUM], *fingerprint;
    X509 *thecert;
    netsnmp_cert *cert;
    _netsnmp_verify_info *verify_info;
    SSL *ssl;

    thecert = X509_STORE_CTX_get_current_cert(ctx);
    err = X509_STORE_CTX_get_error(ctx);
    depth = X509_STORE_CTX_get_error_depth(ctx);
    
    /* things to do: */

    X509_NAME_oneline(X509_get_subject_name(thecert), subject, sizeof(subject));
    X509_NAME_oneline(X509_get_issuer_name(thecert), issuer, sizeof(issuer));
    fingerprint = netsnmp_openssl_cert_get_fingerprint(thecert, NS_HASH_SHA1);
    DEBUGMSGTL(("tls_x509:verify", " subject: %s\n", subject));
    DEBUGMSGTL(("tls_x509:verify", "  issuer: %s\n", issuer));
    DEBUGMSGTL(("tls_x509:verify", "      fp: %s\n", fingerprint ?
                fingerprint : "unknown"));

    ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    verify_info = SSL_get_ex_data(ssl, openssl_local_index);

    if (verify_info && ok && depth > 0) {
        /* remember that a parent certificate has been marked as trusted */
        verify_info->flags |= VRFY_PARENT_WAS_OK;
    }

    /* this ensures for self-signed certificates we have a valid
       locally known fingerprint and then accept it */
    if (!ok &&
        (X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT == err ||
         X509_V_ERR_CERT_UNTRUSTED == err ||
         X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE == err ||
         X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN == err ||
         X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY == err ||
         X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT == err)) {
        X509 *leaf_cert = X509_STORE_CTX_get0_cert(ctx);
        char *leaf_fp = netsnmp_openssl_cert_get_fingerprint(leaf_cert ? leaf_cert : thecert, NS_HASH_SHA1);
        cert = netsnmp_cert_find(NS_CERT_REMOTE_PEER, NS_CERTKEY_FINGERPRINT,
                                 (void*)leaf_fp);
        SNMP_FREE(leaf_fp);
        if (cert && ssl && !SSL_is_server(ssl)) {
            X509_STORE *certstore = X509_STORE_CTX_get0_store(ctx);
            int store_num = certstore ? _x509_store_num_objects(certstore) : 0;
            if (store_num == 0) {
                cert = NULL;
            }
        }
        if (cert)
            DEBUGMSGTL(("tls_x509:verify", " Found locally: %s/%s\n",
                        cert->info.dir, cert->info.filename));


        if (cert) {
            DEBUGMSGTL(("tls_x509:verify", "verify_callback called with: ok=%d ctx=%p depth=%d err=%i:%s\n", ok, ctx, depth, err, X509_verify_cert_error_string(err)));
            DEBUGMSGTL(("tls_x509:verify", "  accepting matching fp of self-signed certificate found in: %s\n",
                        cert->info.filename));
            SNMP_FREE(fingerprint);
            return 1;
        } else {
            DEBUGMSGTL(("tls_x509:verify", "  no matching fp found\n"));
            /* log where we are and why called */
            if (_tlsbase_should_log_verify_err(ssl)) {
                snmp_log(LOG_ERR,
                         "tls verification failure: ok=%d ctx=%p depth=%d fp=%s subject='%s' issuer='%s' err=%i:%s\n",
                         ok, ctx, depth,
                         fingerprint ? fingerprint : "unknown",
                         subject, issuer, err,
                         X509_verify_cert_error_string(err));
            } else {
                DEBUGMSGTL(("tls_x509:verify",
                            "tls verification failure: ok=%d ctx=%p depth=%d fp=%s subject='%s' issuer='%s' err=%i:%s\n",
                            ok, ctx, depth,
                            fingerprint ? fingerprint : "unknown",
                            subject, issuer, err,
                            X509_verify_cert_error_string(err)));
            }
            SNMP_FREE(fingerprint);
            return 0;
        }

#if 0
        /*
         * This code is unreachable because of the return statements above.
         * Comment it out to avoid that Coverity complains about this code.
         */
        if (0 == depth && verify_info &&
            (verify_info->flags & VRFY_PARENT_WAS_OK)) {
            DEBUGMSGTL(("tls_x509:verify", "verify_callback called with: ok=%d ctx=%p depth=%d err=%i:%s\n", ok, ctx, depth, err, X509_verify_cert_error_string(err)));
            DEBUGMSGTL(("tls_x509:verify", "  a parent was ok, so returning ok for this child certificate\n"));
            SNMP_FREE(fingerprint);
            return 1; /* we'll check the hostname later at this level */
        }
#endif
    }

    if (0 == ok) {
        if (_tlsbase_should_log_verify_err(ssl)) {
            snmp_log(LOG_ERR,
                     "tls verification failure: ok=%d ctx=%p depth=%d err=%i:%s\n",
                     ok, ctx, depth, err, X509_verify_cert_error_string(err));
        } else {
            DEBUGMSGTL(("tls_x509:verify",
                        "tls verification failure: ok=%d ctx=%p depth=%d err=%i:%s\n",
                        ok, ctx, depth, err,
                        X509_verify_cert_error_string(err)));
        }
    } else
        DEBUGMSGTL(("tls_x509:verify", "verify_callback called with: ok=%d ctx=%p depth=%d err=%i:%s\n", ok, ctx, depth, err, X509_verify_cert_error_string(err)));
    DEBUGMSGTL(("tls_x509:verify", "  returning the passed in value of %d\n",
                ok));
    SNMP_FREE(fingerprint);
    return(ok);
}

#define VERIFIED_FINGERPRINT      0
#define NO_FINGERPRINT_AVAILABLE  1
#define FAILED_FINGERPRINT_VERIFY 2

/*
 * Returns 1 if @cert has at least one DNS subjectAltName and 0 otherwise.
 * Used to only match the subject commonName against the expected host name
 * if the certificate has no DNS subjectAltName (RFC 6125, section 6.4.4),
 * independent of the OpenSSL version.
 */
static int
_cert_has_dns_san(X509 *cert)
{
    GENERAL_NAMES *gens;
    int            i, found = 0;

    gens = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    for (i = 0; gens && i < sk_GENERAL_NAME_num(gens); i++) {
        const GENERAL_NAME *gen = sk_GENERAL_NAME_value(gens, i);

        if (gen->type == GEN_DNS) {
            found = 1;
            break;
        }
    }
    GENERAL_NAMES_free(gens);
    return found;
}

/*
 * Verification callback for _cert_matches_name(): only report host name and
 * IP address mismatches and ignore all other verification errors since the
 * certificate chain has already been verified during the (D)TLS handshake.
 */
static int
_name_check_verify_cb(int ok, X509_STORE_CTX *ctx)
{
    switch (X509_STORE_CTX_get_error(ctx)) {
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH:
        return 0;
    default:
        return 1;
    }
}

/*
 * Returns 1 if @cert matches the host name (@is_ip == 0) or IP address
 * (@is_ip != 0) @name and 0 otherwise. @hostflags are X509_CHECK_FLAG_*
 * flags that are only used for host name checks.
 *
 * X509_check_host() and X509_check_ip_asc() have been deprecated in OpenSSL
 * 4.1. The recommended alternative is to pass the reference identity to
 * X509_verify_cert() via the verification parameters. Hence verify @cert
 * with @cert as the only trust anchor and with a verification callback that
 * only reports name mismatches. X509_verify_cert() checks the reference
 * identity with the same code as X509_check_host() and X509_check_ip_asc().
 */
static int
_cert_matches_name(X509 *cert, const char *name, int is_ip,
                   unsigned int hostflags)
{
    X509_STORE        *store = X509_STORE_new();
    X509_STORE_CTX    *ctx = X509_STORE_CTX_new();
    X509_VERIFY_PARAM *param;
    int                rc = 0;

    if (!store || !ctx || !X509_STORE_add_cert(store, cert) ||
        !X509_STORE_CTX_init(ctx, store, cert, NULL))
        goto out;
    param = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
    if (is_ip) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(param, name))
            goto out;
    } else {
        X509_VERIFY_PARAM_set_hostflags(param, hostflags);
        if (!X509_VERIFY_PARAM_set1_host(param, name, 0))
            goto out;
    }
    X509_STORE_CTX_set_verify_cb(ctx, _name_check_verify_cb);
    rc = X509_verify_cert(ctx) == 1;

out:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return rc;
}

static int
_netsnmp_tlsbase_verify_remote_fingerprint(X509 *remote_cert,
                                           _netsnmpTLSBaseData *tlsdata,
                                           int try_default) {

    char            *fingerprint;

    fingerprint =
        netsnmp_openssl_cert_get_fingerprint(remote_cert, NS_HASH_SHA1);

    if (!fingerprint) {
        /* no peer cert */
        if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) ||
            netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_FINGERPRINT))
            snmp_log(LOG_ERR, "failed to get fingerprint of remote certificate\n");
        else
            DEBUGMSGTL(("tls_x509:verify",
                        "failed to get fingerprint of remote certificate\n"));
        return FAILED_FINGERPRINT_VERIFY;
    }

    if (!tlsdata->their_fingerprint && tlsdata->their_identity) {
        /* we have an identity; try and find it's fingerprint */
        netsnmp_cert *peer_cert;
        peer_cert =
            netsnmp_cert_find(NS_CERT_REMOTE_PEER, NS_CERTKEY_MULTIPLE,
                              tlsdata->their_identity);

        if (peer_cert)
            tlsdata->their_fingerprint =
                netsnmp_openssl_cert_get_fingerprint(peer_cert->ocert, NS_HASH_SHA1);
        else
            /*
             * No such certificate in the local store. Do not ignore the
             * identity; compare it as a fingerprint so that an unexpected
             * server certificate is rejected.
             */
            tlsdata->their_fingerprint = strdup(tlsdata->their_identity);
        if (!tlsdata->their_fingerprint) {
            free(fingerprint);
            return FAILED_FINGERPRINT_VERIFY;
        }
    }

    if (!tlsdata->their_fingerprint && try_default) {
        /* try for the default instead */
        netsnmp_cert *peer_cert;
        const char   *peer_id;

        peer_cert =
            netsnmp_cert_find(NS_CERT_REMOTE_PEER, NS_CERTKEY_DEFAULT,
                              NULL);
        peer_id = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                        NETSNMP_DS_LIB_TLS_PEER_CERT);
        if (!peer_id)
            peer_id = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                            NETSNMP_DS_LIB_X509_SERVER_PUB);

        if (peer_cert)
            tlsdata->their_fingerprint =
                netsnmp_openssl_cert_get_fingerprint(peer_cert->ocert, NS_HASH_SHA1);
        else if (peer_id)
            tlsdata->their_fingerprint = strdup(peer_id);
        if ((peer_cert || peer_id) && !tlsdata->their_fingerprint) {
            free(fingerprint);
            return FAILED_FINGERPRINT_VERIFY;
        }
    }
    
    if (tlsdata->their_fingerprint) {
        netsnmp_fp_lowercase_and_strip_colon(tlsdata->their_fingerprint);
        if (0 != strcmp(tlsdata->their_fingerprint, fingerprint)) {
            if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) ||
                netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_FINGERPRINT)) {
                snmp_log(LOG_ERR, "The fingerprint from the remote side's certificate didn't match the expected\n");
                snmp_log(LOG_ERR, "  got %s, expected %s\n",
                         fingerprint, tlsdata->their_fingerprint);
            } else {
                DEBUGMSGTL(("tls_x509:verify",
                            "The fingerprint from the remote side's certificate didn't match the expected (got %s, expected %s)\n",
                            fingerprint, tlsdata->their_fingerprint));
            }
            free(fingerprint);
            return FAILED_FINGERPRINT_VERIFY;
        }
    } else {
        DEBUGMSGTL(("tls_x509:verify", "No fingerprint for the remote entity available to verify\n"));
        free(fingerprint);
        return NO_FINGERPRINT_AVAILABLE;
    }

    free(fingerprint);
    return VERIFIED_FINGERPRINT;
}

/* this is called after the connection on the client side by us to check
   other aspects about the connection */
int
netsnmp_tlsbase_verify_server_cert(SSL *ssl, _netsnmpTLSBaseData *tlsdata) {
    /* XXX */
    X509            *remote_cert = NULL;
    char            *their_hostname;
    size_t           their_hostname_len;
    int              ret;
    size_t           i;
    int              rv = SNMPERR_GENERR;

    netsnmp_assert_or_return(ssl != NULL, SNMPERR_GENERR);
    netsnmp_assert_or_return(tlsdata != NULL, SNMPERR_GENERR);

    remote_cert = SSL_get_peer_certificate(ssl);
    if (!remote_cert) {
        /* no peer cert */
        DEBUGMSGTL(("tls_x509:verify",
                    "remote connection provided no certificate (yet)\n"));
        return SNMPERR_TLS_NO_CERTIFICATE;
    }

    /* make sure that the fingerprint matches */
    ret = _netsnmp_tlsbase_verify_remote_fingerprint(remote_cert, tlsdata, 1);
    switch(ret) {
    case VERIFIED_FINGERPRINT:
        rv = SNMPERR_SUCCESS;
        goto out;

    case FAILED_FINGERPRINT_VERIFY:
        rv = SNMPERR_GENERR;
        goto out;

    case NO_FINGERPRINT_AVAILABLE:
        if (tlsdata->their_hostname && tlsdata->their_hostname[0] != '\0') {
            char *lower_hostname;

            their_hostname_len = strlen(tlsdata->their_hostname);
            their_hostname = tlsdata->their_hostname;
            
            /* RFC 6353: convert their_hostname to lowercase */
            lower_hostname = calloc(their_hostname_len + 1, sizeof(char));
            if (NULL == lower_hostname) {
                snmp_log(LOG_ERR,
                         "Failed to allocate memory to convert hostname to lowercase\n");
                rv = SNMPERR_GENERR;
                goto out;
            }
            for (i = 0; i < their_hostname_len; ++i) {
                lower_hostname[i] = tolower((unsigned char) their_hostname[i]);
            }
            /* RFC 1034 section 3.5 / RFC 6125 section 6.4.3
               Disable support for partial wildcards ("w*.example.com" and
               "*w.example.com") and multi-label wildcards.
            */
            if (_cert_matches_name(remote_cert, lower_hostname, 0,
                                   X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                                   (_cert_has_dns_san(remote_cert) ? 0 :
                                    X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT))) {
                DEBUGMSGTL(("tls_x509:verify", "Successful match on a subjectAltname of dns or a common name: %s\n", lower_hostname));
                free(lower_hostname);
                rv = SNMPERR_SUCCESS;
                goto out;
            }
            if (strchr(lower_hostname, '*') != NULL &&
                1 == netsnmp_openssl_cert_check_host(remote_cert, lower_hostname)) {
                DEBUGMSGTL(("tls_x509:verify", "Successful match on a wildcard hostname: %s\n", lower_hostname));
                free(lower_hostname);
                rv = SNMPERR_SUCCESS;
                goto out;
            }
            free(lower_hostname);
            if (_cert_matches_name(remote_cert, their_hostname, 1, 0)) {
                DEBUGMSGTL(("tls_x509:verify", "Successful match on a subjectAltname of IP: %s\n", their_hostname));
                rv = SNMPERR_SUCCESS;
                goto out;
            }
            snmp_log(LOG_ERR, "No matching names in the certificate to match the expected %s\n", their_hostname);
            rv = SNMPERR_GENERR;
            goto out;
        }
        /* XXX: check for hostname match instead */
        snmp_log(LOG_ERR, "Can not verify a remote server identity without configuration\n");
        rv = SNMPERR_GENERR;
        goto out;
    }
    DEBUGMSGTL(("tls_x509:verify", "shouldn't get here\n"));
    rv = SNMPERR_GENERR;

out:
    X509_free(remote_cert);
    return rv;
}

/* this is called after the connection on the server side by us to check
   the validity of the client's certificate */
int
netsnmp_tlsbase_verify_client_cert(SSL *ssl, _netsnmpTLSBaseData *tlsdata) {
    /* XXX */
    X509            *remote_cert = NULL;
    int ret;
    int rv = SNMPERR_GENERR;

    /* RFC5953: section 5.3.2, paragraph 1:
       A (D)TLS server should accept new session connections from any client
       that it is able to verify the client's credentials for.  This is done
       by authenticating the client's presented certificate through a
       certificate path validation process (e.g.  [RFC5280]) or through
       certificate fingerprint verification using fingerprints configured in
       the snmpTlstmCertToTSNTable.  Afterward the server will determine the
       identity of the remote entity using the following procedures.
     */
    /* Implementation notes:
       + path validation is taken care of during the openssl verify
         routines, our part of which is handled in verify_callback
         above.
       + fingerprint verification happens below.
     */
    remote_cert = SSL_get_peer_certificate(ssl);
    if (!remote_cert) {
        /* no peer cert */
        DEBUGMSGTL(("tls_x509:verify",
                    "remote connection provided no certificate (yet)\n"));
        return SNMPERR_TLS_NO_CERTIFICATE;
    }

    /* we don't force a known remote fingerprint for a client since we
       will accept any certificate we know about (and later derive the
       securityName from it and apply access control) */
    ret = _netsnmp_tlsbase_verify_remote_fingerprint(remote_cert, tlsdata, 0);
    switch(ret) {
    case FAILED_FINGERPRINT_VERIFY:
        DEBUGMSGTL(("tls_x509:verify", "failed to verify a client fingerprint\n"));
        rv = SNMPERR_GENERR;
        goto out;

    case NO_FINGERPRINT_AVAILABLE:
        DEBUGMSGTL(("tls_x509:verify", "no known fingerprint available (not a failure case)\n"));
        rv = SNMPERR_SUCCESS;
        goto out;

    case VERIFIED_FINGERPRINT:
        DEBUGMSGTL(("tls_x509:verify", "Verified client fingerprint\n"));
        tlsdata->flags |= NETSNMP_TLSBASE_CERT_FP_VERIFIED;
        rv = SNMPERR_SUCCESS;
        goto out;
    }

    DEBUGMSGTL(("tls_x509:verify", "shouldn't get here\n"));
    rv = SNMPERR_GENERR;

out:
    X509_free(remote_cert);
    return rv;
}

/* this is called after the connection on the server side by us to
   check other aspects about the connection and obtain the
   securityName from the remote certificate. */
int
netsnmp_tlsbase_extract_security_name(SSL *ssl, _netsnmpTLSBaseData *tlsdata) {
    netsnmp_container  *chain_maps;
    netsnmp_cert_map   *cert_map, *peer_cert;
    netsnmp_iterator  *itr;
    int                 rc;
    X509               *client_cert;
    char               *client_fp;

    netsnmp_assert_or_return(ssl != NULL, SNMPERR_GENERR);
    netsnmp_assert_or_return(tlsdata != NULL, SNMPERR_GENERR);

    if (NULL == (chain_maps = netsnmp_openssl_get_cert_chain(ssl)))
        return SNMPERR_GENERR;
    /*
     * map fingerprints to mapping entries
     */
    rc = netsnmp_cert_get_secname_maps(chain_maps);
    if ((-1 == rc) || (CONTAINER_SIZE(chain_maps) == 0)) {
        netsnmp_cert_map_container_free(chain_maps);
        return SNMPERR_GENERR;
    }

    client_cert = SSL_get_peer_certificate(ssl);
    client_fp = netsnmp_openssl_cert_get_fingerprint(client_cert, NS_HASH_SHA1);
    X509_free(client_cert);

    peer_cert = NULL;
    itr = CONTAINER_ITERATOR(chain_maps);
    if (NULL == itr) {
        snmp_log(LOG_ERR, "could not get iterator for secname fingerprints\n");
        free(client_fp);
        netsnmp_cert_map_container_free(chain_maps);
        return SNMPERR_GENERR;
    }
    for (cert_map = ITERATOR_FIRST(itr); cert_map; cert_map = ITERATOR_NEXT(itr)) {
        if (client_fp && cert_map->fingerprint &&
            strcmp(cert_map->fingerprint, client_fp) == 0) {
            peer_cert = cert_map;
            break;
        }
    }
    ITERATOR_RELEASE(itr);
    free(client_fp);

    if (NULL == peer_cert) {
        snmp_log(LOG_ERR, "could not find peer certificate in chain maps\n");
        netsnmp_cert_map_container_free(chain_maps);
        return SNMPERR_GENERR;
    }

    /*
     * change container to sorted (by clearing unsorted option), then
     * iterate over it until we find a map that returns a secname.
     */
    CONTAINER_SET_OPTIONS(chain_maps, 0, rc);
    itr = CONTAINER_ITERATOR(chain_maps);
    if (NULL == itr) {
        snmp_log(LOG_ERR, "could not get iterator for secname fingerprints\n");
        netsnmp_cert_map_container_free(chain_maps);
        return SNMPERR_GENERR;
    }
    cert_map = ITERATOR_FIRST(itr);
    for( ; !tlsdata->securityName && cert_map; cert_map = ITERATOR_NEXT(itr))
        tlsdata->securityName =
            netsnmp_openssl_extract_secname(cert_map, peer_cert);
    ITERATOR_RELEASE(itr);

    netsnmp_cert_map_container_free(chain_maps);
       
    return (tlsdata->securityName ? SNMPERR_SUCCESS : SNMPERR_GENERR);
}

int
_trust_this_cert(SSL_CTX *the_ctx, char *certspec) {
    netsnmp_cert *trustcert;
    netsnmp_cert *candidate;
    netsnmp_void_array *matching = NULL;

    int                 i;

    DEBUGMSGTL(("sslctx_client", "Trying to load a trusted certificate: %s\n",
                certspec));

    /* load this identifier into the trust chain */
    trustcert = netsnmp_cert_find(NS_CERT_CA,
                                  NS_CERTKEY_FINGERPRINT,
                                  certspec);

    /* loop through all CA certs in the given files */
    if (!trustcert) {
        matching = netsnmp_certs_find(NS_CERT_CA,
                                      NS_CERTKEY_FILE,
                                      certspec);
        for (i = 0; (matching) && (i < matching->size); ++i) {
            candidate = (netsnmp_cert*)matching->array[i];
            if (netsnmp_cert_trust(the_ctx, candidate) != SNMPERR_SUCCESS) {
                free(matching->array);
                free(matching);
                LOGANDDIE("failed to load trust certificate");
            }
        } /** matching loop */

        if (matching) {
            free(matching->array);
            free(matching);
            return 1;
	}
    }

    /* fall back to trusting the remote peer certificate */
    if (!trustcert)
        trustcert = netsnmp_cert_find(NS_CERT_REMOTE_PEER,
                                      NS_CERTKEY_MULTIPLE,
                                      certspec);
    if (!trustcert)
        LOGANDDIE("failed to find requested certificate to trust");

    /* Add the certificate to the context */
    if (netsnmp_cert_trust(the_ctx, trustcert) != SNMPERR_SUCCESS)
        LOGANDDIE("failed to load trust certificate");

    return 1;
}

void
_load_trusted_certs(SSL_CTX *the_ctx) {
    netsnmp_container *trusted_certs = NULL;
    netsnmp_iterator  *trusted_cert_iterator = NULL;
    char *fingerprint;

    trusted_certs = netsnmp_cert_get_trustlist();
    trusted_cert_iterator = CONTAINER_ITERATOR(trusted_certs);
    if (trusted_cert_iterator) {
        for (fingerprint = (char *) ITERATOR_FIRST(trusted_cert_iterator);
             fingerprint; fingerprint = ITERATOR_NEXT(trusted_cert_iterator)) {
            if (!_trust_this_cert(the_ctx, fingerprint))
                snmp_log(LOG_ERR, "failed to load trust cert: %s\n",
                         fingerprint);
        }
        ITERATOR_RELEASE(trusted_cert_iterator);
    }
}    

#ifndef TLS1_3_VERSION
#define TLS1_3_VERSION 0x304
#endif

/*
 * Without datagram memory BIO, the DTLS/UDP transport passes DTLS records to
 * and from OpenSSL through stream-oriented memory BIOs and sends all pending
 * records in a single UDP datagram. That works for DTLS 1.2 but not for DTLS
 * 1.3. Hence restrict DTLS to version 1.2 or older if no datagram memory BIO is
 * available. Datagram memory BIOs are available in all OpenSSL versions that
 * support DTLS 1.3.
 */
#if defined(HAVE_BIO_S_DGRAM_MEM) && defined(DTLS1_3_VERSION)
#define NETSNMP_DTLS_MAX_VERSION DTLS1_3_VERSION
#elif defined(DTLS1_2_VERSION)
#define NETSNMP_DTLS_MAX_VERSION DTLS1_2_VERSION
#endif

#ifdef NETSNMP_HAVE_SET_PROTO_VERSION
/**
 * Convert a tlsMinVersion or tlsMaxVersion value into an OpenSSL version.
 *
 * DTLS 1.0 is based on TLS 1.1 and there is no DTLS version 1.1. Hence "tls1"
 * and "tls1_1" both select DTLS 1.0 for the DTLS transport.
 *
 * @param[in] name    Value from the configuration file.
 * @param[in] is_dtls Whether to return a DTLS or a TLS version.
 *
 * @return the version, 0 if the name has not been recognized or -1 if
 *   this version is not supported.
 */
static int
_tls_version_from_name(const char *name, int is_dtls)
{
    if (is_dtls) {
#ifdef NETSNMP_DTLS_MAX_VERSION
        if (strcmp("tls1", name) == 0 || strcmp("tls1_1", name) == 0)
            return DTLS1_VERSION;
        if (strcmp("tls1_2", name) == 0)
            return DTLS1_2_VERSION;
        if (strcmp("tls1_3", name) == 0)
            return NETSNMP_DTLS_MAX_VERSION == DTLS1_2_VERSION ? -1 :
                NETSNMP_DTLS_MAX_VERSION;
#endif
        return 0;
    }
    if (strcmp("tls1", name) == 0)
        return TLS1_VERSION;
    if (strcmp("tls1_1", name) == 0)
        return TLS1_1_VERSION;
    if (strcmp("tls1_2", name) == 0)
        return TLS1_2_VERSION;
    if (strcmp("tls1_3", name) == 0)
        return TLS1_3_VERSION;
    return 0;
}
#endif

/*
 * Apply tlsMinVersion and tlsMaxVersion to an SSL context. If these have not
 * been configured, do not accept any version older than (D)TLS 1.2.
 */
static int
_sslctx_set_tls_version(SSL_CTX *the_ctx, int is_dtls)
{
#ifdef NETSNMP_HAVE_SET_PROTO_VERSION
    const char   *name;
    int           min_version = TLS1_2_VERSION;
    int           max_version = TLS1_3_VERSION;

    if (is_dtls) {
#ifdef NETSNMP_DTLS_MAX_VERSION
        min_version = DTLS1_2_VERSION;
        max_version = NETSNMP_DTLS_MAX_VERSION;
#else
        return 1;
#endif
    }

    name = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                 NETSNMP_DS_LIB_TLS_MIN_VERSION);
    if (name) {
        min_version = _tls_version_from_name(name, is_dtls);
        if (min_version == 0)
            LOGANDDIE("Invalid tlsMinVersion value");
        if (min_version < 0)
            LOGANDDIE("tlsMinVersion is not supported for DTLS");
    }
    if (SSL_CTX_set_min_proto_version(the_ctx, min_version) != 1)
        LOGANDDIE("Set tlsMinVersion failed");
    DEBUGMSGTL(("sslctx", "Set tlsMinVersion to 0x%x\n",
                (unsigned)min_version));

    name = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                 NETSNMP_DS_LIB_TLS_MAX_VERSION);
    if (name) {
        int version = _tls_version_from_name(name, is_dtls);

        if (version == 0)
            LOGANDDIE("Invalid tlsMaxVersion value");
        /* If version < 0, keep the newest version that is supported. */
        if (version > 0)
            max_version = version;
    }
    /* DTLS version numbers decrease and TLS version numbers increase. */
    if (is_dtls ? min_version < max_version : min_version > max_version)
        LOGANDDIE("tlsMinVersion is newer than tlsMaxVersion");
    if (SSL_CTX_set_max_proto_version(the_ctx, max_version) != 1)
        LOGANDDIE("Set tlsMaxVersion failed");
    DEBUGMSGTL(("sslctx", "Set tlsMaxVersion to 0x%x\n",
                (unsigned)max_version));
#endif

    return 1;
}

SSL_CTX *
_sslctx_common_setup(SSL_CTX *the_ctx, _netsnmpTLSBaseData *tlsbase) {
    char         *crlFile;
    const SSL_METHOD *method;
    char         *cipherList;
    X509_LOOKUP  *lookup;
    X509_STORE   *cert_store = NULL;

    _load_trusted_certs(the_ctx);

    /* add in the CRLs if available */

    crlFile = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                    NETSNMP_DS_LIB_X509_CRL_FILE);
    if (NULL != crlFile) {
        cert_store = SSL_CTX_get_cert_store(the_ctx);
        DEBUGMSGTL(("sslctx_common", "loading CRL: %s\n", crlFile));
        if (!cert_store) {
            SSL_CTX_free(the_ctx);
            LOGANDDIE("failed to find certificate store");
        }
        if (!(lookup = X509_STORE_add_lookup(cert_store, X509_LOOKUP_file()))) {
            SSL_CTX_free(the_ctx);
            LOGANDDIE("failed to create a lookup function for the CRL file");
        }
        if (X509_load_crl_file(lookup, crlFile, X509_FILETYPE_PEM) != 1) {
            SSL_CTX_free(the_ctx);
            LOGANDDIE("failed to load the CRL file");
        }
        /* tell openssl to check CRLs */
        X509_STORE_set_flags(cert_store,
                             X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
    }

    method = SSL_CTX_get_ssl_method(the_ctx);
    if ((method == TLS_method() || method == TLS_client_method() ||
         method == TLS_server_method()) &&
        _sslctx_set_tls_version(the_ctx, 0) == 0) {
        SSL_CTX_free(the_ctx);
        return NULL;
    }
    if ((method == DTLS_method() || method == DTLS_client_method() ||
         method == DTLS_server_method()) &&
        _sslctx_set_tls_version(the_ctx, 1) == 0) {
        SSL_CTX_free(the_ctx);
        return NULL;
    }

    cipherList = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_TLS_ALGORITMS);
    if (NULL != cipherList) {
        if (SSL_CTX_set_cipher_list(the_ctx, cipherList) != 1) {
            SSL_CTX_free(the_ctx);
            LOGANDDIE("failed to set the cipher list to the requested value");
        } else
            snmp_log(LOG_INFO,"set SSL cipher list to '%s'\n", cipherList);
    }
    SSL_CTX_set_session_cache_mode(the_ctx, SSL_SESS_CACHE_OFF);
#ifdef SSL_OP_NO_TICKET
    SSL_CTX_set_options(the_ctx, SSL_OP_NO_TICKET);
#endif
#ifdef SSL_OP_NO_RENEGOTIATION
    SSL_CTX_set_options(the_ctx, SSL_OP_NO_RENEGOTIATION);
#endif
#if defined(HAVE_SSL_CTX_SET_NUM_TICKETS) && \
    (!defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER >= 0x10101000L)
    SSL_CTX_set_num_tickets(the_ctx, 0);
#endif
    return the_ctx;
}

SSL_CTX *
sslctx_client_setup(const SSL_METHOD *method, _netsnmpTLSBaseData *tlsbase) {
    netsnmp_cert *id_cert, *peer_cert;
    SSL_CTX      *the_ctx;
    X509         *ocert;
    const char   *msg;

    /***********************************************************************
     * Set up the client context
     */
    the_ctx = SSL_CTX_new(NETSNMP_REMOVE_CONST(SSL_METHOD *, method));
    if (!the_ctx) {
        snmp_log(LOG_ERR, "ack: %p\n", the_ctx);
        msg = "can't create a new context";
        goto err;
    }
    MAKE_MEM_DEFINED(the_ctx, 256/*sizeof(*the_ctx)*/);
    SSL_CTX_set_read_ahead (the_ctx, 1); /* Required for DTLS */
        
    SSL_CTX_set_verify(the_ctx,
                       SSL_VERIFY_PEER|
                       SSL_VERIFY_FAIL_IF_NO_PEER_CERT|
                       SSL_VERIFY_CLIENT_ONCE,
                       &verify_callback);

    if (tlsbase->our_identity) {
        DEBUGMSGTL(("sslctx_client", "looking for local id: %s\n", tlsbase->our_identity));
        id_cert = netsnmp_cert_find(NS_CERT_IDENTITY, NS_CERTKEY_MULTIPLE,
                                    tlsbase->our_identity);
    } else {
        DEBUGMSGTL(("sslctx_client", "looking for default local id: %s\n", tlsbase->our_identity));
        id_cert = netsnmp_cert_find(NS_CERT_IDENTITY, NS_CERTKEY_DEFAULT, NULL);
    }

    if (!id_cert) {
        msg = "error finding client identity keys";
        goto err;
    }

    if (!id_cert->key || !id_cert->key->okey) {
        msg = "failed to load private key";
        goto err;
    }

    DEBUGMSGTL(("sslctx_client", "using public key: %s\n",
                id_cert->info.filename));
    DEBUGMSGTL(("sslctx_client", "using private key: %s\n",
                id_cert->key->info.filename));

    if (SSL_CTX_use_certificate(the_ctx, id_cert->ocert) <= 0) {
        msg = "failed to set the client certificate to use";
        goto err;
    }

    if (SSL_CTX_use_PrivateKey(the_ctx, id_cert->key->okey) <= 0) {
        msg = "failed to set the client private key to use";
        goto err;
    }

    if (!SSL_CTX_check_private_key(the_ctx)) {
        msg = "client public and private keys incompatible";
        goto err;
    }

    while (id_cert->issuer_cert) {
        id_cert = id_cert->issuer_cert;
        if (id_cert->ocert)
        {
            ocert = X509_dup(id_cert->ocert);
            DEBUGMSGTL(("sslctx_client", "adding cert-chain certificate %p", ocert));
            if (!ocert || !SSL_CTX_add_extra_chain_cert(the_ctx, ocert)) {
                X509_free(ocert);
                msg = "failed to add intermediate client certificate";
                goto err;
            }
        }
    }

    if (tlsbase->their_identity)
        peer_cert = netsnmp_cert_find(NS_CERT_REMOTE_PEER,
                                      NS_CERTKEY_MULTIPLE,
                                      tlsbase->their_identity);
    else
        peer_cert = netsnmp_cert_find(NS_CERT_REMOTE_PEER, NS_CERTKEY_DEFAULT,
                                      NULL);
    if (peer_cert) {
        DEBUGMSGTL(("sslctx_client", "server's expected public key: %s\n",
                    peer_cert ? peer_cert->info.filename : "none"));

        /* Trust the expected certificate */
        if (netsnmp_cert_trust(the_ctx, peer_cert) != SNMPERR_SUCCESS) {
            msg = "failed to set verify paths";
            goto err;
        }
    }

    /* trust a certificate (possibly a CA) specifically passed in */
    if (tlsbase->trust_cert) {
        if (!_trust_this_cert(the_ctx, tlsbase->trust_cert)) {
            SSL_CTX_free(the_ctx);
            return 0;
        }
    }

    return _sslctx_common_setup(the_ctx, tlsbase);

err:
    snmp_log(LOG_ERR, "%s\n", msg);
    SSL_CTX_free(the_ctx);
    return 0;
}

SSL_CTX *
sslctx_server_setup(const SSL_METHOD *method) {
    netsnmp_cert *id_cert;
    X509         *ocert;
    const char	 *msg;

    /***********************************************************************
     * Set up the server context
     */
    /* setting up for ssl */
    SSL_CTX *the_ctx = SSL_CTX_new(NETSNMP_REMOVE_CONST(SSL_METHOD *, method));
    if (!the_ctx) {
        msg = "can't create a new server context";
        goto err;
    }
    MAKE_MEM_DEFINED(the_ctx, 256/*sizeof(*the_ctx)*/);

    id_cert = netsnmp_cert_find(NS_CERT_IDENTITY, NS_CERTKEY_DEFAULT, NULL);
    if (!id_cert) {
        msg = "error finding server identity keys";
        goto err;
    }

    if (!id_cert->key || !id_cert->key->okey) {
        msg = "failed to load server private key";
        goto err;
    }

    DEBUGMSGTL(("sslctx_server", "using public key: %s\n",
                id_cert->info.filename));
    DEBUGMSGTL(("sslctx_server", "using private key: %s\n",
                id_cert->key->info.filename));

    if (SSL_CTX_use_certificate(the_ctx, id_cert->ocert) <= 0) {
        msg = "failed to set the server certificate to use";
        goto err;
    }

    if (SSL_CTX_use_PrivateKey(the_ctx, id_cert->key->okey) <= 0) {
        msg = "failed to set the server private key to use";
        goto err;
    }

    if (!SSL_CTX_check_private_key(the_ctx)) {
        msg ="server public and private keys incompatible";
        goto err;
    }

    while (id_cert->issuer_cert) {
        id_cert = id_cert->issuer_cert;
        if (id_cert->ocert)
        {
            ocert = X509_dup(id_cert->ocert);
            DEBUGMSGTL(("sslctx_server", "adding cert-chain certificate %p", ocert));
            if (!ocert || !SSL_CTX_add_extra_chain_cert(the_ctx, ocert)) {
                X509_free(ocert);
                msg = "failed to add intermediate server certificate";
                goto err;
            }
        }
    }

    SSL_CTX_set_read_ahead(the_ctx, 1); /* XXX: DTLS only? */

    SSL_CTX_set_verify(the_ctx,
                       SSL_VERIFY_PEER|
                       SSL_VERIFY_FAIL_IF_NO_PEER_CERT|
                       SSL_VERIFY_CLIENT_ONCE,
                       &verify_callback);

    SSL_CTX_set_options(the_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);

    return _sslctx_common_setup(the_ctx, NULL);
    
err:
    snmp_log(LOG_ERR, "%s\n", msg);
    SSL_CTX_free(the_ctx);
    return NULL;
}

int
netsnmp_tlsbase_config(struct netsnmp_transport_s *t, const char *token, const char *value) {
    _netsnmpTLSBaseData *tlsdata;

    netsnmp_assert_or_return(t != NULL, -1);
    netsnmp_assert_or_return(t->data != NULL, -1);

    tlsdata = t->data;

    if ((strcmp(token, "localCert") == 0) ||
        (strcmp(token, "our_identity") == 0)) {
        SNMP_FREE(tlsdata->our_identity);
        tlsdata->our_identity = strdup(value);
        DEBUGMSGT(("tls:config","our identity %s\n", value));
    }

    if ((strcmp(token, "peerCert") == 0) ||
        (strcmp(token, "their_identity") == 0)) {
        SNMP_FREE(tlsdata->their_identity);
        tlsdata->their_identity = strdup(value);
        DEBUGMSGT(("tls:config","their identity %s\n", value));
    }

    if ((strcmp(token, "peerHostname") == 0) ||
        (strcmp(token, "their_hostname") == 0)) {
        SNMP_FREE(tlsdata->their_hostname);
        tlsdata->their_hostname = strdup(value);
    }

    if ((strcmp(token, "trust_cert") == 0) ||
        (strcmp(token, "trustCert") == 0)) {
        SNMP_FREE(tlsdata->trust_cert);
        tlsdata->trust_cert = strdup(value);
    }
    
    return SNMPERR_SUCCESS;
}

int
netsnmp_tlsbase_session_init(struct netsnmp_transport_s *transport,
                             struct snmp_session *sess) {
    _netsnmpTLSBaseData *tlsdata = NULL;
    if (transport && transport->data)
        tlsdata = (_netsnmpTLSBaseData *)transport->data;

    /* the default security model here should be TSM; most other
       things won't work with TLS because we'll throw out the packet
       if it doesn't have a proper tmStateRef (and only TSM generates
       this at the moment */
    if (tlsdata && (tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT)) {
        if (sess->securityModel == SNMP_DEFAULT_SECMODEL) {
            sess->securityModel = SNMP_SEC_MODEL_TSM;
        } else if (sess->securityModel != SNMP_SEC_MODEL_TSM) {
            sess->securityModel = SNMP_SEC_MODEL_TSM;
            snmp_log(LOG_ERR, "A security model other than TSM is being used with (D)TLS; using TSM anyways\n");
        }

        if (NULL == sess->securityName) {
            /* client side doesn't need a real securityName */
            /* XXX: call-home issues require them to set one for VACM; but
               we don't do callhome yet */
            sess->securityName = strdup("__BOGUS__");
            sess->securityNameLen = strlen(sess->securityName);
        }

        if (sess->version != SNMP_VERSION_3) {
            sess->version = SNMP_VERSION_3;
            snmp_log(LOG_ERR, "A SNMP version other than 3 was requested with (D)TLS; using 3 anyways\n");
        }

        if (sess->securityLevel <= 0) {
            sess->securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
        }
    }
    return SNMPERR_SUCCESS;
}

static int have_done_bootstrap = 0;

static void verify_info_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                             int idx, long argl, void *argp)
{
    free(ptr);
}

static int
tls_bootstrap(int majorid, int minorid, void *serverarg, void *clientarg) {
    char indexname[] = "_netsnmp_verify_info";

    /* don't do this more than once */
    if (have_done_bootstrap)
        return 0;
    have_done_bootstrap = 1;

    netsnmp_certs_load();

    openssl_local_index =
        SSL_get_ex_new_index(0, indexname, NULL, NULL, verify_info_free);

    return 0;
}

int
tls_get_verify_info_index(void) {
    return openssl_local_index;
}

static void _parse_client_cert(const char *tok, char *line)
{
    config_pwarn("clientCert is deprecated. Clients should use localCert, servers should use peerCert");
    if (*line == '"') {
        char buf[SNMP_MAXBUF];
        copy_nword(line, buf, sizeof(buf));
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_X509_CLIENT_PUB, buf);
    } else
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_X509_CLIENT_PUB, line);
}

static void _parse_server_cert(const char *tok, char *line)
{
    config_pwarn("serverCert is deprecated. Clients should use peerCert, servers should use localCert.");
    if (*line == '"') {
        char buf[SNMP_MAXBUF];
        copy_nword(line, buf, sizeof(buf));
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_X509_SERVER_PUB, buf);
    } else
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_X509_SERVER_PUB, line);
}

void
netsnmp_tlsbase_ctor(void) {

    /* bootstrap ssl since we'll need it */
    netsnmp_init_openssl();

    /* the private client cert to authenticate with */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "extraX509SubDir",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_CERT_EXTRA_SUBDIR);

    /* Do we have a CRL list? */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "x509CRLFile",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_X509_CRL_FILE);

    /* What TLS algorithms should be use */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "tlsAlgorithms",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_TLS_ALGORITMS);

    /* What TLS version should be used at least */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "tlsMinVersion",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_TLS_MIN_VERSION);

    /* What TLS version should be used at max */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "tlsMaxVersion",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_TLS_MAX_VERSION);

    /*
     * for the client
     */

    /* the public client cert to authenticate with */
    register_config_handler("snmp", "clientCert", _parse_client_cert, NULL,
                            NULL);

    /*
     * for the server
     */

    /* The X509 server key to use */
    register_config_handler("snmp", "serverCert", _parse_server_cert, NULL,
                            NULL);
    /*
     * remove cert config ambiguity: localCert, peerCert
     */
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "localCert",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_TLS_LOCAL_CERT);
    netsnmp_ds_register_config(ASN_OCTET_STR, "snmp", "peerCert",
                               NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_TLS_PEER_CERT);

    /*
     * register our boot-strapping needs
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
			   SNMP_CALLBACK_POST_PREMIB_READ_CONFIG,
			   tls_bootstrap, NULL);

}

_netsnmpTLSBaseData *
netsnmp_tlsbase_allocate_tlsdata(netsnmp_transport *t, int isserver) {

    _netsnmpTLSBaseData *tlsdata;

    if (NULL == t)
        return NULL;

    /* allocate our TLS specific data */
    tlsdata = SNMP_MALLOC_TYPEDEF(_netsnmpTLSBaseData);
    if (NULL == tlsdata) {
        return NULL;
    }

    if (!isserver)
        tlsdata->flags |= NETSNMP_TLSBASE_IS_CLIENT;

    return tlsdata;
}

void netsnmp_tlsbase_free_tlsdata(_netsnmpTLSBaseData *tlsbase) {
    if (!tlsbase)
        return;

    DEBUGMSGTL(("tlsbase","Freeing TLS Base data for a session\n"));

    if (tlsbase->ssl)
        SSL_free(tlsbase->ssl);

    if (tlsbase->ssl_context)
        SSL_CTX_free(tlsbase->ssl_context);
    if (tlsbase->accept_bio)
        BIO_free(tlsbase->accept_bio);
#if defined(HAVE_BIO_ADDR_NEW) && \
    (!defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER >= 0x10100000L)
    if (tlsbase->listen_peer)
        BIO_ADDR_free(tlsbase->listen_peer);
#endif

    /* free the config data */
    SNMP_FREE(tlsbase->securityName);
    SNMP_FREE(tlsbase->addr_string);
    SNMP_FREE(tlsbase->our_identity);
    SNMP_FREE(tlsbase->their_identity);
    SNMP_FREE(tlsbase->their_fingerprint);
    SNMP_FREE(tlsbase->their_hostname);
    SNMP_FREE(tlsbase->trust_cert);
    SNMP_FREE(tlsbase->addr);
    SNMP_FREE(tlsbase->write_cache);

    /* free the base itself */
    SNMP_FREE(tlsbase);
}

int netsnmp_tlsbase_wrapup_recv(netsnmp_tmStateReference *tmStateRef,
                                _netsnmpTLSBaseData *tlsdata,
                                void **opaque, int *olength) {
    int no_auth, no_priv;

    if (NULL == tlsdata)
        return SNMPERR_GENERR;

    /* RFC5953 Section 5.1.2 step 2: tmSecurityLevel */
    /*
     * Don't accept null authentication. Null encryption ok.
     *
     * XXX: this should actually check for a configured list of encryption
     *      algorithms to map to NOPRIV, but for the moment we'll
     *      accept any encryption alogrithms that openssl is using.
     */
    netsnmp_openssl_null_checks(tlsdata->ssl, &no_auth, &no_priv);
    if (no_auth == 1) { /* null/unknown authentication */
        /* xxx-rks: snmp_increment_statistic(STAT_???); */
        snmp_log(LOG_ERR, "tls connection with NULL authentication\n");
        SNMP_FREE(tmStateRef);
        return SNMPERR_GENERR;
    }
    else if (no_priv == 1) /* null/unknown encryption */
        tmStateRef->transportSecurityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
    else
        tmStateRef->transportSecurityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
    DEBUGMSGTL(("tls:secLevel", "SecLevel %d\n",
                tmStateRef->transportSecurityLevel));

    /* use x509 cert to do lookup to secname if DNE in cachep yet */

    /* RFC5953: section 5.3.2, paragraph 2:
       The (D)TLS server identifies the authenticated identity from the
       (D)TLS client's principal certificate using configuration information
       from the snmpTlstmCertToTSNTable mapping table.  The (D)TLS server
       MUST request and expect a certificate from the client and MUST NOT
       accept SNMP messages over the (D)TLS connection until the client has
       sent a certificate and it has been authenticated.  The resulting
       derived tmSecurityName is recorded in the tmStateReference cache as
       tmSecurityName.  The details of the lookup process are fully
       described in the DESCRIPTION clause of the snmpTlstmCertToTSNTable
       MIB object.  If any verification fails in any way (for example
       because of failures in cryptographic verification or because of the
       lack of an appropriate row in the snmpTlstmCertToTSNTable) then the
       session establishment MUST fail, and the
       snmpTlstmSessionInvalidClientCertificates object is incremented.  If
       the session can not be opened for any reason at all, including
       cryptographic verification failures, then the
       snmpTlstmSessionOpenErrors counter is incremented and processing
       stops.
    */

    if (!tlsdata->securityName) {
        netsnmp_tlsbase_extract_security_name(tlsdata->ssl, tlsdata);
        if (NULL != tlsdata->securityName) {
            DEBUGMSGTL(("tls", "set SecName to: %s\n", tlsdata->securityName));
        } else {
	    snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCLIENTCERTIFICATES);
	    snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
            SNMP_FREE(tmStateRef);
            return SNMPERR_GENERR;
        }
    }

    /* RFC5953 Section 5.1.2 step 2: tmSecurityName */
    /* XXX: detect and throw out overflow secname sizes rather
       than truncating. */
    strlcpy(tmStateRef->securityName, tlsdata->securityName,
            sizeof(tmStateRef->securityName));
    tmStateRef->securityNameLen = strlen(tmStateRef->securityName);

    /* RFC5953 Section 5.1.2 step 2: tmSessionID */
    /* use our TLSData pointer as the session ID */
    memcpy(tmStateRef->sessionID, &tlsdata, sizeof(netsnmp_tmStateReference *));

    /* save the tmStateRef in our special pointer */
    *opaque = tmStateRef;
    *olength = sizeof(netsnmp_tmStateReference);

    return SNMPERR_SUCCESS;
}

netsnmp_feature_child_of(_x509_get_error, netsnmp_unused);
#ifndef NETSNMP_FEATURE_REMOVE__X509_GET_ERROR
const char * _x509_get_error(int x509failvalue, const char *location) {
    static const char *reason = NULL;
    
    /* XXX: use this instead: X509_verify_cert_error_string(err) */

    switch (x509failvalue) {
    case X509_V_OK:
        reason = "X509_V_OK";
        break;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
        reason = "X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT";
        break;
    case X509_V_ERR_UNABLE_TO_GET_CRL:
        reason = "X509_V_ERR_UNABLE_TO_GET_CRL";
        break;
    case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
        reason = "X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE";
        break;
    case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE:
        reason = "X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE";
        break;
    case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY:
        reason = "X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY";
        break;
    case X509_V_ERR_CERT_SIGNATURE_FAILURE:
        reason = "X509_V_ERR_CERT_SIGNATURE_FAILURE";
        break;
    case X509_V_ERR_CRL_SIGNATURE_FAILURE:
        reason = "X509_V_ERR_CRL_SIGNATURE_FAILURE";
        break;
    case X509_V_ERR_CERT_NOT_YET_VALID:
        reason = "X509_V_ERR_CERT_NOT_YET_VALID";
        break;
    case X509_V_ERR_CERT_HAS_EXPIRED:
        reason = "X509_V_ERR_CERT_HAS_EXPIRED";
        break;
    case X509_V_ERR_CRL_NOT_YET_VALID:
        reason = "X509_V_ERR_CRL_NOT_YET_VALID";
        break;
    case X509_V_ERR_CRL_HAS_EXPIRED:
        reason = "X509_V_ERR_CRL_HAS_EXPIRED";
        break;
    case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD:
        reason = "X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD";
        break;
    case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD:
        reason = "X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD";
        break;
    case X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD:
        reason = "X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD";
        break;
    case X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD:
        reason = "X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD";
        break;
    case X509_V_ERR_OUT_OF_MEM:
        reason = "X509_V_ERR_OUT_OF_MEM";
        break;
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
        reason = "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT";
        break;
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        reason = "X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN";
        break;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        reason = "X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY";
        break;
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
        reason = "X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE";
        break;
    case X509_V_ERR_CERT_CHAIN_TOO_LONG:
        reason = "X509_V_ERR_CERT_CHAIN_TOO_LONG";
        break;
    case X509_V_ERR_CERT_REVOKED:
        reason = "X509_V_ERR_CERT_REVOKED";
        break;
    case X509_V_ERR_INVALID_CA:
        reason = "X509_V_ERR_INVALID_CA";
        break;
    case X509_V_ERR_PATH_LENGTH_EXCEEDED:
        reason = "X509_V_ERR_PATH_LENGTH_EXCEEDED";
        break;
    case X509_V_ERR_INVALID_PURPOSE:
        reason = "X509_V_ERR_INVALID_PURPOSE";
        break;
    case X509_V_ERR_CERT_UNTRUSTED:
        reason = "X509_V_ERR_CERT_UNTRUSTED";
        break;
    case X509_V_ERR_CERT_REJECTED:
        reason = "X509_V_ERR_CERT_REJECTED";
        break;
    case X509_V_ERR_SUBJECT_ISSUER_MISMATCH:
        reason = "X509_V_ERR_SUBJECT_ISSUER_MISMATCH";
        break;
    case X509_V_ERR_AKID_SKID_MISMATCH:
        reason = "X509_V_ERR_AKID_SKID_MISMATCH";
        break;
    case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH:
        reason = "X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH";
        break;
    case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
        reason = "X509_V_ERR_KEYUSAGE_NO_CERTSIGN";
        break;
    case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
        reason = "X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER";
        break;
    case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION:
        reason = "X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION";
        break;
    case X509_V_ERR_KEYUSAGE_NO_CRL_SIGN:
        reason = "X509_V_ERR_KEYUSAGE_NO_CRL_SIGN";
        break;
    case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION:
        reason = "X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION";
        break;
    case X509_V_ERR_INVALID_NON_CA:
        reason = "X509_V_ERR_INVALID_NON_CA";
        break;
    case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED:
        reason = "X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED";
        break;
    case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE:
        reason = "X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE";
        break;
    case X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED:
        reason = "X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED";
        break;
#ifdef X509_V_ERR_INVALID_EXTENSION /* not avail on darwin */
    case X509_V_ERR_INVALID_EXTENSION:
        reason = "X509_V_ERR_INVALID_EXTENSION";
        break;
#endif
#ifdef X509_V_ERR_INVALID_POLICY_EXTENSION /* not avail on darwin */
    case X509_V_ERR_INVALID_POLICY_EXTENSION:
        reason = "X509_V_ERR_INVALID_POLICY_EXTENSION";
        break;
#endif
#ifdef X509_V_ERR_NO_EXPLICIT_POLICY /* not avail on darwin */
    case X509_V_ERR_NO_EXPLICIT_POLICY:
        reason = "X509_V_ERR_NO_EXPLICIT_POLICY";
        break;
#endif
#ifdef X509_V_ERR_UNNESTED_RESOURCE /* not avail on darwin */
    case X509_V_ERR_UNNESTED_RESOURCE:
        reason = "X509_V_ERR_UNNESTED_RESOURCE";
        break;
#endif
    case X509_V_ERR_APPLICATION_VERIFICATION:
        reason = "X509_V_ERR_APPLICATION_VERIFICATION";
        break;
    default:
        reason = "unknown failure code";
    }

    return reason;
}
#endif /* NETSNMP_FEATURE_REMOVE__X509_GET_ERROR */

void _openssl_log_error(int rc, SSL *con, const char *location) {
    const char     *reason, *file, *func, *data;
    unsigned long   numerical_reason;
    int             flags, line;

    snmp_log(LOG_ERR, "---- OpenSSL Related Errors: ----\n");

    /* SSL specific errors */
    if (con) {

        int sslnum = SSL_get_error(con, rc);

        switch(sslnum) {
        case SSL_ERROR_NONE:
            reason = "SSL_ERROR_NONE";
            break;

        case SSL_ERROR_SSL:
            reason = "SSL_ERROR_SSL";
            break;

        case SSL_ERROR_WANT_READ:
            reason = "SSL_ERROR_WANT_READ";
            break;

        case SSL_ERROR_WANT_WRITE:
            reason = "SSL_ERROR_WANT_WRITE";
            break;

        case SSL_ERROR_WANT_X509_LOOKUP:
            reason = "SSL_ERROR_WANT_X509_LOOKUP";
            break;

        case SSL_ERROR_SYSCALL:
            reason = "SSL_ERROR_SYSCALL";
            snmp_log(LOG_ERR, "TLS error: %s: rc=%d, sslerror = %d (%s): system_error=%d (%s)\n",
                     location, rc, sslnum, reason, errno, strerror(errno));
            snmp_log(LOG_ERR, "TLS Error: %s\n",
                     ERR_reason_error_string(ERR_get_error()));
            ERR_clear_error();
            return;

        case SSL_ERROR_ZERO_RETURN:
            reason = "SSL_ERROR_ZERO_RETURN";
            break;

        case SSL_ERROR_WANT_CONNECT:
            reason = "SSL_ERROR_WANT_CONNECT";
            break;

        case SSL_ERROR_WANT_ACCEPT:
            reason = "SSL_ERROR_WANT_ACCEPT";
            break;
            
        default:
            reason = "unknown";
        }

        snmp_log(LOG_ERR, " TLS error: %s: rc=%d, sslerror = %d (%s)\n",
                 location, rc, sslnum, reason);

        snmp_log(LOG_ERR, " TLS Error: %s\n",
                 ERR_reason_error_string(ERR_get_error()));

    }

    /* other errors */
    while ((numerical_reason =
            ERR_get_error_all(&file, &line, &func, &data, &flags)) != 0) {
        snmp_log(LOG_ERR, "%s (file %s, func %s, line %d)\n",
                 ERR_error_string(numerical_reason, NULL), file, func, line);

        /* if we have a text translation: */
        if (data && (flags & ERR_TXT_STRING)) {
            snmp_log(LOG_ERR, "  Textual Error: %s\n", data);
        }
    }
    /* clear openssl error ring buffer */
    ERR_clear_error();

    snmp_log(LOG_ERR, "---- End of OpenSSL Errors ----\n");
}
