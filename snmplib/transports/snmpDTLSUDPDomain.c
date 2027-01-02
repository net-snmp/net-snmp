/* Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 */
/*
 * Portions of this file are copyrighted by:
 * Copyright Copyright 2003 Sun Microsystems, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */
/* 
 * See the following web pages for useful documentation on this transport:
 * http://www.net-snmp.org/wiki/index.php/TUT:Using_TLS
 * http://www.net-snmp.org/wiki/index.php/Using_DTLS
 */

#include <net-snmp/net-snmp-config.h>

#ifdef HAVE_LIBSSL_DTLS

#include <net-snmp/net-snmp-features.h>

netsnmp_feature_require(cert_util);
netsnmp_feature_require(sockaddr_size);

#include "snmpIPBaseDomain.h"
#include <net-snmp/library/snmpDTLSUDPDomain.h>
#include <net-snmp/library/snmpUDPIPv6Domain.h>
#include <net-snmp/library/snmp_assert.h>
#include <net-snmp/library/snmp_impl.h>

#include <stdio.h>
#include <sys/types.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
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
#ifdef HAVE_SYS_UIO_H
#include <sys/uio.h>
#endif

#include "../memcheck.h"

#include <net-snmp/types.h>
#include <net-snmp/output_api.h>
#include <net-snmp/config_api.h>

#include <net-snmp/library/snmp_transport.h>
#include <net-snmp/library/mt_support.h>
#include <net-snmp/library/snmp_secmod.h>
#include <net-snmp/library/snmptsm.h>
#include <net-snmp/library/system.h>
#include <net-snmp/library/tools.h>
#include <net-snmp/library/callback.h>
#include <net-snmp/library/default_store.h>
#include <net-snmp/library/snmp_alarm.h>
#include <net-snmp/library/large_fd_set.h>

#include "openssl/bio.h"
#include "openssl/crypto.h"
#ifdef HAVE_OPENSSL_EVP_H
#include "openssl/evp.h"
#endif
#ifdef HAVE_OPENSSL_HMAC_H
#include "openssl/hmac.h"
#endif
#include "openssl/ssl.h"
#include "openssl/err.h"
#include "openssl/rand.h"

#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <net-snmp/library/snmpTLSBaseDomain.h>
#include <net-snmp/library/snmpUDPDomain.h>
#include <net-snmp/library/cert_util.h>
#include <net-snmp/library/snmp_openssl.h>
#include "snmpTLSBaseDomain.h"

#ifndef INADDR_NONE
#define INADDR_NONE	-1
#endif

#define WE_ARE_SERVER 0
#define WE_ARE_CLIENT 1

/*
 * Server-side DTLS bio_cache limits and timeouts. Pending handshakes are
 * bounded separately from established authenticated sessions so unauthenticated
 * peers cannot exhaust memory or evict active sessions.
 */
#define NETSNMP_DTLS_MAX_PENDING_HANDSHAKES   64
#define NETSNMP_DTLS_MAX_PENDING_PER_IP       8
#define NETSNMP_DTLS_HANDSHAKE_TIMEOUT_SEC    30
#define NETSNMP_DTLS_MAX_ESTABLISHED_SESSIONS 1024
#define NETSNMP_DTLS_IDLE_TIMEOUT_SEC         300
/*
 * A client starts a new handshake instead of using a session that has been
 * idle for this long. Must be less than NETSNMP_DTLS_IDLE_TIMEOUT_SEC such
 * that a client does not send data over a session that the server may have
 * expired.
 */
#define NETSNMP_DTLS_CLIENT_IDLE_TIMEOUT_SEC  240
#define NETSNMP_DTLS_EXPIRE_INTERVAL_SEC      30
#define NETSNMP_DTLS_COOKIE_ROTATE_SEC        60
#define NETSNMP_DTLS_CTX_RETRY_SEC            30

/*
 * SSL_set_mtu() is a macro in OpenSSL <= 3.x / LibreSSL, and may be a real
 * function in BoringSSL / AWS-LC / newer OpenSSL releases.
 */
#if defined(SSL_OP_NO_QUERY_MTU) && \
    (defined(SSL_set_mtu) || \
     (defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10000000L && \
      !defined(LIBRESSL_VERSION_NUMBER) && !defined(LIBWOLFSSL_VERSION_HEX)))
#define NETSNMP_DTLS_HAVE_SET_MTU 1
#endif

/*
 * Use DTLSv1_listen() for stateless first-flight cookie verification when
 * available (OpenSSL >= 1.1.1, which buffers the verified ClientHello
 * internally instead of relying on BIO_CTRL_DGRAM_SET_PEEK_MODE).
 * DTLSv1_listen() and SSL_OP_COOKIE_EXCHANGE only support DTLS 1.0/1.2
 * (HelloVerifyRequest) and not DTLS 1.3; cap the server SSL_CTX at DTLS 1.2
 * whenever SSL_CTX_set_max_proto_version() is available so unauthenticated
 * peers cannot bypass cookie verification or trigger DTLS 1.3
 * reflection/amplification.
 */
#if defined(HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB) && \
    defined(HAVE_DTLSV1_LISTEN) && defined(HAVE_BIO_ADDR_NEW) && \
    defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10101000L && \
    !defined(LIBRESSL_VERSION_NUMBER) && !defined(LIBWOLFSSL_VERSION_HEX) && \
    !defined(OPENSSL_IS_BORINGSSL) && defined(DTLS1_2_VERSION)
#define NETSNMP_DTLS_USE_LISTEN 1
#endif

const oid       netsnmpDTLSUDPDomain[] = { TRANSPORT_DOMAIN_DTLS_UDP_IP };
size_t          netsnmpDTLSUDPDomain_len = OID_LENGTH(netsnmpDTLSUDPDomain);

static netsnmp_tdomain dtlsudpDomain;

/* this stores openssl credentials for each connection since openssl
   can't do it for us at the moment; hopefully future versions will
   change */
typedef struct bio_cache_s {
   BIO *read_bio;  /* OpenSSL will read its incoming SSL packets from here */
   BIO *write_bio; /* OpenSSL will write its outgoing SSL packets to here */
   netsnmp_sockaddr_storage sas;
   /* Local address and interface index to send from. May be zero. */
   netsnmp_sockaddr_storage local_addr;
   int if_index;
   u_int flags;
   struct bio_cache_s *next;
   int msgnum;
   char *write_cache;
   size_t write_cache_len;
   _netsnmpTLSBaseData *tlsdata;
   netsnmp_transport *t;
   struct timeval created;
   struct timeval last_active;
   uint64_t session_id;
#ifdef NETSNMP_DTLS_USE_LISTEN
   unsigned char ch_random[32];
   int has_ch_random;
#endif
} bio_cache;

/** bio_cache flags */
#define NETSNMP_BIO_CONNECTED          0x0001 /* received decoded data */
#define NETSNMP_BIO_DISCONNECTED       0x0002 /* peer shutdown */
#define NETSNMP_BIO_AUTHENTICATED      0x0004 /* cert & wrapup verified */
#define NETSNMP_BIO_COOKIE_VERIFIED    0x0008 /* DTLS cookie verified */

static bio_cache *biocache = NULL;
static unsigned int dtls_expire_alarm_id = 0;
static struct timeval dtls_last_expire;
static int dtls_last_expire_valid = 0;
static unsigned int dtls_config_gen = 1;
static int dtlsudp_shutting_down = 0;
static uint64_t dtls_next_session_id = 0;

static int openssl_addr_index = -1;
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
static int openssl_cache_index = -1;
#endif

static void _dtlsudp_shutdown_and_free_cache(netsnmp_transport *t,
                                             bio_cache *cachep);

static char *netsnmp_dtlsudp_fmtaddr(netsnmp_transport *t, const void *data, int len,
                        const char *pfx,
                        char *(*fmt_base_addr)(const char *pfx,
                                               netsnmp_transport *t,
                                               const void *data, int len));

#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
static int netsnmp_dtls_verify_cookie(SSL *ssl,
                                      SECOND_APPVERIFY_COOKIE_CB_ARG_QUALIFIER
                                      unsigned char *cookie,
                                      unsigned int cookie_len);
static int netsnmp_dtls_gen_cookie(SSL *ssl, unsigned char *cookie,
                                   unsigned int *cookie_len);
static void _dtlsudp_cleanup_cookie_secrets(void);
#endif

static int
_dtlsudp_is_server_cache(const bio_cache *cachep)
{
    return cachep && cachep->tlsdata &&
        !(cachep->tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT);
}

static int
_dtlsudp_is_server_transport(const netsnmp_transport *t)
{
    if (!t)
        return 0;
    if (t->data && t->data_length == sizeof(_netsnmpTLSBaseData)) {
        const _netsnmpTLSBaseData *tlsbase = t->data;

        if (tlsbase->flags & NETSNMP_TLSBASE_IS_CLIENT)
            return 0;
    }
    return 1;
}

#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
static int
_dtlsudp_is_v4mapped(const struct in6_addr *addr)
{
    static const unsigned char v4mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };

    return memcmp(addr->s6_addr, v4mapped_prefix, sizeof(v4mapped_prefix)) == 0;
}
#endif

static int
_dtlsudp_sockaddr_same_ip(const netsnmp_sockaddr_storage *a,
                          const netsnmp_sockaddr_storage *b)
{
    if (a->sa.sa_family == AF_INET && b->sa.sa_family == AF_INET)
        return a->sin.sin_addr.s_addr == b->sin.sin_addr.s_addr;
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    if (a->sa.sa_family == AF_INET6 && b->sa.sa_family == AF_INET6) {
        if (_dtlsudp_is_v4mapped(&a->sin6.sin6_addr) ||
            _dtlsudp_is_v4mapped(&b->sin6.sin6_addr))
            return memcmp(a->sin6.sin6_addr.s6_addr,
                          b->sin6.sin6_addr.s6_addr,
                          sizeof(a->sin6.sin6_addr.s6_addr)) == 0;
        /*
         * Group native IPv6 peers by /64 prefix so a single /64 cannot
         * bypass the per-peer pending handshake limit.
         */
        return
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
            a->sin6.sin6_scope_id == b->sin6.sin6_scope_id &&
#endif
            memcmp(a->sin6.sin6_addr.s6_addr, b->sin6.sin6_addr.s6_addr,
                   8) == 0;
    }
    if (a->sa.sa_family == AF_INET && b->sa.sa_family == AF_INET6 &&
        _dtlsudp_is_v4mapped(&b->sin6.sin6_addr))
        return memcmp(&a->sin.sin_addr.s_addr,
                      &b->sin6.sin6_addr.s6_addr[12], 4) == 0;
    if (a->sa.sa_family == AF_INET6 && b->sa.sa_family == AF_INET &&
        _dtlsudp_is_v4mapped(&a->sin6.sin6_addr))
        return memcmp(&a->sin6.sin6_addr.s6_addr[12],
                      &b->sin.sin_addr.s_addr, 4) == 0;
#endif
    return 0;
}

static int64_t
_dtlsudp_elapsed_sec(const struct timeval *then, const struct timeval *now)
{
    int64_t sec = (int64_t)now->tv_sec - (int64_t)then->tv_sec;

    if (now->tv_usec < then->tv_usec)
        sec--;
    return sec;
}

static int
_dtlsudp_has_server_cache(void)
{
    const bio_cache *cachep;

    for (cachep = biocache; cachep; cachep = cachep->next) {
        if (_dtlsudp_is_server_cache(cachep))
            return 1;
    }
    return 0;
}

static void
_dtlsudp_maybe_stop_expire_alarm(void)
{
    if (dtls_expire_alarm_id != 0 && !_dtlsudp_has_server_cache()) {
        snmp_alarm_unregister(dtls_expire_alarm_id);
        dtls_expire_alarm_id = 0;
    }
}

static char *
_dtlsudp_fmt_sockaddr(const netsnmp_sockaddr_storage *sas)
{
    if (!sas)
        return strdup("DTLSUDP: unknown");
    if (sas->sa.sa_family == AF_INET)
        return netsnmp_ipv4_fmtaddr("DTLSUDP", NULL, &sas->sin,
                                    sizeof(sas->sin));
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    if (sas->sa.sa_family == AF_INET6)
        return netsnmp_ipv6_fmtaddr("DTLSUDP6", NULL, &sas->sin6,
                                    sizeof(sas->sin6));
#endif
    return strdup("DTLSUDP: unknown");
}

static int
_dtlsudp_cache_matches_peer(const bio_cache *cachep,
                            const netsnmp_transport *t,
                            const netsnmp_sockaddr_storage *from_addr)
{
    if (t != NULL && cachep->t != NULL && cachep->t != t) {
        DEBUGMSGTL(("dtlsudp:cache", "    transport mismatch: %p != %p\n",
                    cachep->t, t));
        return 0;
    }

    if (cachep->sas.sa.sa_family != from_addr->sa.sa_family) {
        DEBUGMSGTL(("dtlsudp:cache", "    family mismatch: %d != %d\n",
                    cachep->sas.sa.sa_family, from_addr->sa.sa_family));
        return 0;
    }

    if (from_addr->sa.sa_family == AF_INET) {
        if (cachep->sas.sin.sin_addr.s_addr != from_addr->sin.sin_addr.s_addr) {
            DEBUGMSGTL(("dtlsudp:cache", "    IP mismatch\n"));
            return 0;
        }
        if (cachep->sas.sin.sin_port != from_addr->sin.sin_port) {
            DEBUGMSGTL(("dtlsudp:cache", "    port mismatch: %d != %d\n",
                        ntohs(cachep->sas.sin.sin_port),
                        ntohs(from_addr->sin.sin_port)));
            return 0;
        }
        return 1;
    }
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    if (from_addr->sa.sa_family == AF_INET6) {
        return cachep->sas.sin6.sin6_port == from_addr->sin6.sin6_port &&
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
            cachep->sas.sin6.sin6_scope_id == from_addr->sin6.sin6_scope_id &&
#endif
            memcmp(cachep->sas.sin6.sin6_addr.s6_addr,
                   from_addr->sin6.sin6_addr.s6_addr,
                   sizeof(from_addr->sin6.sin6_addr.s6_addr)) == 0;
    }
#endif
    return 0;
}

/*
 * Search biocache for an entry matching (t, from_addr).
 * auth_filter:
 *   1: authenticated entries only
 *   0: unauthenticated entries only
 *  -1: any entry, preferring an authenticated entry when both exist
 */
static bio_cache *
_dtlsudp_find_bio_cache_filtered(netsnmp_transport *t,
                                 const netsnmp_sockaddr_storage *from_addr,
                                 int auth_filter)
{
    bio_cache *cachep, *fallback = NULL;

    if (from_addr == NULL)
        return NULL;

    DEBUGIF("dtlsudp:cache") {
        char *addr_str = _dtlsudp_fmt_sockaddr(from_addr);
        DEBUGMSGTL(("dtlsudp:cache", "find_bio_cache: searching for %s, t=%p\n",
                    addr_str ? addr_str : "unknown", t));
        free(addr_str);
    }

    for (cachep = biocache; cachep; cachep = cachep->next) {
        int is_auth;

        DEBUGIF("dtlsudp:cache") {
            if (cachep->sas.sa.sa_family == AF_INET
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
                || cachep->sas.sa.sa_family == AF_INET6
#endif
                ) {
                char *addr_str = _dtlsudp_fmt_sockaddr(&cachep->sas);
                DEBUGMSGTL(("dtlsudp:cache",
                            "  checking cachep=%p, t=%p, addr=%s\n", cachep,
                            cachep->t, addr_str ? addr_str : "unknown"));
                free(addr_str);
            }
        }

        if (!_dtlsudp_cache_matches_peer(cachep, t, from_addr))
            continue;
        is_auth = (cachep->flags & NETSNMP_BIO_AUTHENTICATED) != 0;
        if (auth_filter >= 0 && is_auth != auth_filter)
            continue;
        if (auth_filter < 0 && !is_auth) {
            if (fallback == NULL)
                fallback = cachep;
            continue;
        }
        /* found an existing connection */
        DEBUGMSGTL(("dtlsudp:cache", "    FOUND MATCH!\n"));
        return cachep;
    }
    if (fallback != NULL)
        DEBUGMSGTL(("dtlsudp:cache", "    FOUND MATCH!\n"));
    return fallback;
}

/* this stores remote connections in a list to search through */
static bio_cache *find_bio_cache(netsnmp_transport *t, const netsnmp_sockaddr_storage *from_addr)
{
    return _dtlsudp_find_bio_cache_filtered(t, from_addr, -1);
}

/* removes a single cache entry and returns SUCCESS on finding and
   removing it. */
static int remove_bio_cache(bio_cache *thiscache)
{
    bio_cache *cachep = NULL, *prevcache = NULL;

    cachep = biocache;
    while (cachep) {
        if (cachep == thiscache) {

            /* remove it from the list */
            if (NULL == prevcache) {
                /* at the first cache in the list */
                biocache = thiscache->next;
            } else {
                prevcache->next = thiscache->next;
            }

            return SNMPERR_SUCCESS;
        }
        prevcache = cachep;
        cachep = cachep->next;
    }
    return SNMPERR_GENERR;
}

/* frees the contents of a bio_cache */
static void free_bio_cache(bio_cache *cachep)
{
/* These are freed by the SSL_free() call */
/*
        BIO_free(cachep->read_bio);
        BIO_free(cachep->write_bio);
*/
    DEBUGMSGTL(("dtlsudp:bio_cache", "releasing bio_cache %p\n", cachep));
    SNMP_FREE(cachep->write_cache);
    netsnmp_tlsbase_free_tlsdata(cachep->tlsdata);
    SNMP_FREE(cachep);
}

static void remove_and_free_bio_cache(bio_cache *cachep)
{
    DEBUGMSGTL(("9:dtlsudp:bio_cache", "remove_and_free_bio_cache %p\n", cachep));
    remove_bio_cache(cachep);
    free_bio_cache(cachep);
    _dtlsudp_maybe_stop_expire_alarm();
}

static void
_dtlsudp_expire_bio_cache(int force)
{
    struct timeval  now;
    bio_cache      *cachep, *prev, *next;
    int             expired = 0;

    if (!biocache)
        return;

    netsnmp_get_monotonic_clock(&now);
    if (!force && dtls_last_expire_valid &&
        _dtlsudp_elapsed_sec(&dtls_last_expire, &now) < 1)
        return;
    dtls_last_expire = now;
    dtls_last_expire_valid = 1;

    prev = NULL;
    for (cachep = biocache; cachep; cachep = next) {
        int64_t age;
        int     is_expired = 0;

        next = cachep->next;
        if (!_dtlsudp_is_server_cache(cachep)) {
            prev = cachep;
            continue;
        }
        if (cachep->flags & NETSNMP_BIO_AUTHENTICATED) {
            age = _dtlsudp_elapsed_sec(&cachep->last_active, &now);
            if (age >= NETSNMP_DTLS_IDLE_TIMEOUT_SEC)
                is_expired = 1;
        } else {
            age = _dtlsudp_elapsed_sec(&cachep->created, &now);
            if (age >= NETSNMP_DTLS_HANDSHAKE_TIMEOUT_SEC)
                is_expired = 1;
        }
        if (is_expired) {
            if (cachep->flags & NETSNMP_BIO_AUTHENTICATED) {
                /*
                 * Send close_notify before releasing an established session so
                 * long-lived clients drop their cached epoch and re-handshake
                 * cleanly on their next request.
                 */
                _dtlsudp_shutdown_and_free_cache(cachep->t, cachep);
            } else {
                if (prev == NULL)
                    biocache = next;
                else
                    prev->next = next;
                free_bio_cache(cachep);
            }
            expired++;
        } else {
            prev = cachep;
        }
    }

    if (expired > 0) {
        DEBUGMSGTL(("dtlsudp:cache", "expired %d stale bio_cache entries\n",
                    expired));
        _dtlsudp_maybe_stop_expire_alarm();
    }
}

static int
_dtlsudp_timeval_le(const struct timeval *a, const struct timeval *b)
{
    return a->tv_sec < b->tv_sec ||
        (a->tv_sec == b->tv_sec && a->tv_usec <= b->tv_usec);
}

static void
_dtlsudp_expire_alarm(unsigned int clientreg, void *clientarg)
{
    (void)clientreg;
    (void)clientarg;
    _dtlsudp_expire_bio_cache(1);
}

static void
_dtlsudp_ensure_expire_alarm(void)
{
    /*
     * Only register a periodic alarm when signal-based SIGALRM delivery is
     * disabled (e.g., snmpd / snmptrapd). Running SSL_free() / free() from an
     * asynchronous SIGALRM handler would not be async-signal-safe.
     */
    if (dtls_expire_alarm_id == 0 &&
        netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_ALARM_DONT_USE_SIG))
        dtls_expire_alarm_id =
            snmp_alarm_register(NETSNMP_DTLS_EXPIRE_INTERVAL_SEC, SA_REPEAT,
                                _dtlsudp_expire_alarm, NULL);
}

static int
_dtlsudp_can_accept_pending(const netsnmp_sockaddr_storage *from_addr,
                            int incoming_verified)
{
    bio_cache      *cachep, *oldest_ip_unverified, *oldest_ip_verified;
    int             pending_total, pending_ip;
    int             attempt;

    for (attempt = 0; attempt < 2; attempt++) {
        pending_total = 0;
        pending_ip = 0;
        oldest_ip_unverified = NULL;
        oldest_ip_verified = NULL;

        for (cachep = biocache; cachep; cachep = cachep->next) {
            if (!_dtlsudp_is_server_cache(cachep) ||
                (cachep->flags & NETSNMP_BIO_AUTHENTICATED))
                continue;
            pending_total++;
            if (_dtlsudp_sockaddr_same_ip(&cachep->sas, from_addr)) {
                pending_ip++;
                if (cachep->flags & NETSNMP_BIO_COOKIE_VERIFIED) {
                    if (!oldest_ip_verified ||
                        _dtlsudp_timeval_le(&cachep->created,
                                            &oldest_ip_verified->created))
                        oldest_ip_verified = cachep;
                } else {
                    if (!oldest_ip_unverified ||
                        _dtlsudp_timeval_le(&cachep->created,
                                            &oldest_ip_unverified->created))
                        oldest_ip_unverified = cachep;
                }
            }
        }
        if (pending_total < NETSNMP_DTLS_MAX_PENDING_HANDSHAKES &&
            pending_ip < NETSNMP_DTLS_MAX_PENDING_PER_IP)
            return 1;
        if (attempt == 0)
            _dtlsudp_expire_bio_cache(1);
    }

    if (pending_ip >= NETSNMP_DTLS_MAX_PENDING_PER_IP) {
        /*
         * Prefer evicting an unverified entry from the same IP/prefix. Fall
         * back to oldest_ip_verified even when !incoming_verified (fallback
         * mode without DTLSv1_listen()) so 8 abandoned post-cookie handshakes
         * cannot lock out new ClientHellos from that IP for 30s; once one
         * unverified entry occupies a slot, subsequent spoofed ClientHellos
         * evict oldest_ip_unverified and leave the remaining 7 verified slots
         * intact.
         */
        bio_cache      *victim = oldest_ip_unverified ? oldest_ip_unverified :
            oldest_ip_verified;

        if (!victim)
            return 0;
        DEBUGMSGTL(("dtlsudp:cache",
                    "evicting pending DTLS handshake %p (per-IP limit %d reached)\n",
                    victim, NETSNMP_DTLS_MAX_PENDING_PER_IP));
        remove_and_free_bio_cache(victim);
        pending_ip--;
        pending_total--;
    }

    if (pending_total >= NETSNMP_DTLS_MAX_PENDING_HANDSHAKES) {
        bio_cache      *pending[NETSNMP_DTLS_MAX_PENDING_HANDSHAKES];
        bio_cache      *oldest_any_unverified = NULL;
        bio_cache      *oldest_multi_unverified = NULL;
        bio_cache      *oldest_any_verified = NULL;
        bio_cache      *oldest_multi_verified = NULL;
        bio_cache      *victim;
        int             max_multi_unverified = 0;
        int             max_multi_verified = 0;
        int             unverified_total = 0;
        size_t          n_pending = 0, i, j;

        /*
         * Prefer evicting an unverified pending handshake before a
         * cookie-verified one, and prefer peers holding the most pending
         * handshakes so a flood from a few source prefixes cannot displace a
         * legitimate peer's in-progress handshake(s). In fallback mode
         * (!incoming_verified), reserve up to NETSNMP_DTLS_MAX_PENDING_PER_IP
         * unverified slots ahead of multi-slot verified peers so 8 prefixes
         * holding abandoned verified handshakes plus a trickle of spoofed
         * ClientHellos cannot starve legitimate single-slot handshakes, while
         * never letting an unverified incoming ClientHello displace a peer's
         * single cookie-verified handshake.
         */
        for (cachep = biocache; cachep; cachep = cachep->next) {
            if (!_dtlsudp_is_server_cache(cachep) ||
                (cachep->flags & NETSNMP_BIO_AUTHENTICATED))
                continue;
            if (cachep->flags & NETSNMP_BIO_COOKIE_VERIFIED) {
                if (!oldest_any_verified ||
                    _dtlsudp_timeval_le(&cachep->created,
                                        &oldest_any_verified->created))
                    oldest_any_verified = cachep;
            } else {
                unverified_total++;
                if (!oldest_any_unverified ||
                    _dtlsudp_timeval_le(&cachep->created,
                                        &oldest_any_unverified->created))
                    oldest_any_unverified = cachep;
            }
            if (n_pending < NETSNMP_DTLS_MAX_PENDING_HANDSHAKES)
                pending[n_pending++] = cachep;
        }
        for (i = 0; i < n_pending; i++) {
            int             peer_pending = 0;

            cachep = pending[i];
            for (j = 0; j < n_pending; j++) {
                if (_dtlsudp_sockaddr_same_ip(&cachep->sas, &pending[j]->sas))
                    peer_pending++;
            }
            if (peer_pending > 1) {
                if (cachep->flags & NETSNMP_BIO_COOKIE_VERIFIED) {
                    if (peer_pending > max_multi_verified ||
                        (peer_pending == max_multi_verified &&
                         (!oldest_multi_verified ||
                          _dtlsudp_timeval_le(&cachep->created,
                                              &oldest_multi_verified->created)))) {
                        max_multi_verified = peer_pending;
                        oldest_multi_verified = cachep;
                    }
                } else {
                    if (peer_pending > max_multi_unverified ||
                        (peer_pending == max_multi_unverified &&
                         (!oldest_multi_unverified ||
                          _dtlsudp_timeval_le(&cachep->created,
                                              &oldest_multi_unverified->created)))) {
                        max_multi_unverified = peer_pending;
                        oldest_multi_unverified = cachep;
                    }
                }
            }
        }
        if (oldest_multi_unverified)
            victim = oldest_multi_unverified;
        else if (oldest_any_unverified &&
                 (incoming_verified || !oldest_multi_verified ||
                  unverified_total >= NETSNMP_DTLS_MAX_PENDING_PER_IP))
            victim = oldest_any_unverified;
        else if (oldest_multi_verified)
            victim = oldest_multi_verified;
        else if (oldest_any_unverified)
            victim = oldest_any_unverified;
        else if (incoming_verified)
            victim = oldest_any_verified;
        else
            victim = NULL;
        if (!victim)
            return 0;
        DEBUGMSGTL(("dtlsudp:cache",
                    "evicting pending DTLS handshake %p (global limit %d reached)\n",
                    victim, NETSNMP_DTLS_MAX_PENDING_HANDSHAKES));
        remove_and_free_bio_cache(victim);
        pending_total--;
    }

    return pending_total < NETSNMP_DTLS_MAX_PENDING_HANDSHAKES &&
        pending_ip < NETSNMP_DTLS_MAX_PENDING_PER_IP;
}

/*
 * Check whether @buf looks like a DTLS ClientHello plaintext record
 * (RFC 6347 / RFC 9147): handshake content type (22), DTLS 1.0/1.2 record
 * version (0xfeff or 0xfefd), epoch 0, valid record length, and an initial
 * ClientHello handshake fragment (type 1, fragment_offset 0) large enough to
 * carry client_version, random, session_id length, and cookie length.
 */
static int
_dtls_is_client_hello(const void *buf, int len)
{
    const unsigned char *p = buf;
    unsigned int         record_len, msg_len, frag_offset, frag_len;

    if (!p || len < 61)
        return 0;
    if (p[0] != 22 || p[1] != 0xfe || (p[2] != 0xff && p[2] != 0xfd) ||
        p[3] != 0 || p[4] != 0)
        return 0;
    record_len = ((unsigned int)p[11] << 8) | p[12];
    if (record_len < 48 || record_len > 16384 || (int)(13 + record_len) > len)
        return 0;
    if (p[13] != 1)
        return 0;
    msg_len = ((unsigned int)p[14] << 16) | ((unsigned int)p[15] << 8) | p[16];
    frag_offset = ((unsigned int)p[19] << 16) | ((unsigned int)p[20] << 8) |
        p[21];
    frag_len = ((unsigned int)p[22] << 16) | ((unsigned int)p[23] << 8) |
        p[24];
    if (frag_offset != 0 || frag_len < 36 || frag_len > record_len - 12 ||
        frag_len > msg_len)
        return 0;
    return 1;
}


/* XXX: lots of malloc/state cleanup needed */
#define DIEHERE(msg) do { snmp_log(LOG_ERR, "%s\n", msg); return NULL; } while(0)

/*
 * Creates a memory BIO for passing DTLS records between OpenSSL and the UDP
 * socket. A datagram memory BIO preserves datagram boundaries: each
 * BIO_write() call adds one datagram and each BIO_read() call returns one
 * datagram. That is required for DTLS 1.3 (RFC 9147). Datagram memory BIOs
 * are available since OpenSSL 3.2. Fall back to a regular memory BIO for
 * older OpenSSL versions. The DTLS version is restricted to DTLS 1.2 or older
 * if no datagram memory BIO is available (see _sslctx_common_setup()).
 */
static BIO *
_netsnmp_dtls_mem_bio_new(void)
{
    BIO *bio;

#ifdef HAVE_BIO_S_DGRAM_MEM
    bio = BIO_new(BIO_s_dgram_mem());
#else
    bio = BIO_new(BIO_s_mem());
    if (bio)
        BIO_set_mem_eof_return(bio, -1);
#endif
    return bio;
}

static void
_dtlsudp_record_ctx_failure(_netsnmpTLSBaseData *tlsbase)
{
    if (!tlsbase)
        return;
    /*
     * Fail closed: do not accept new connections with a context that has
     * been built from a previous configuration. The SSL objects of existing
     * connections keep their SSL_CTX alive.
     */
    if (tlsbase->ssl) {
        SSL_free(tlsbase->ssl);
        tlsbase->ssl = NULL;
    }
    if (tlsbase->ssl_context) {
        SSL_CTX_free(tlsbase->ssl_context);
        tlsbase->ssl_context = NULL;
    }
    tlsbase->ctx_fail_gen = dtls_config_gen;
    netsnmp_get_monotonic_clock(&tlsbase->ctx_retry_after);
    tlsbase->ctx_retry_after.tv_sec += NETSNMP_DTLS_CTX_RETRY_SEC;
}

#if defined(NETSNMP_DTLS_USE_LISTEN) || \
    (((defined(HAVE_SSL_CTX_SET_MAX_PROTO_VERSION) && \
       (!defined(OPENSSL_VERSION_NUMBER) || \
        OPENSSL_VERSION_NUMBER >= 0x10100000L)) || \
      defined(SSL_CTX_set_max_proto_version)) && \
     defined(DTLS1_2_VERSION))
#define NETSNMP_DTLS_CAP_SERVER_VERSION 1

/*
 * Cap a server context at DTLS 1.2: DTLSv1_listen() and SSL_OP_COOKIE_EXCHANGE
 * only implement DTLS 1.0/1.2 HelloVerifyRequest cookies, and DTLS 1.3 requires
 * separate stateless cookie handling to avoid unauthenticated state allocation
 * and amplification. Keep an older maximum that has been configured with
 * tlsMaxVersion.
 *
 * Returns 1 upon success and 0 upon failure.
 */
static int
_dtlsudp_cap_server_version(SSL_CTX *ctx)
{
#ifdef NETSNMP_HAVE_GET_PROTO_VERSION
    /*
     * DTLS version numbers decrease: DTLS1_3_VERSION < DTLS1_2_VERSION <
     * DTLS1_VERSION. Zero means that no limit has been set.
     */
    const long      min_version = SSL_CTX_get_min_proto_version(ctx);
    const long      max_version = SSL_CTX_get_max_proto_version(ctx);

    if (min_version != 0 && min_version < DTLS1_2_VERSION) {
        snmp_log(LOG_ERR,
                 "dtlsudp: tlsMinVersion is newer than DTLS 1.2, the newest version that is supported for servers\n");
        return 0;
    }
    if (max_version != 0 && max_version >= DTLS1_2_VERSION)
        return 1;
#endif
    if (SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) != 1) {
        snmp_log(LOG_ERR,
                 "dtlsudp: SSL_CTX_set_max_proto_version(DTLS1_2_VERSION) failed\n");
        return 0;
    }
    return 1;
}
#endif

static SSL_CTX *
_dtlsudp_get_server_ctx(netsnmp_transport *t, int *ctx_shared)
{
    _netsnmpTLSBaseData *tlsbase = NULL;
    SSL_CTX             *ctx;

    *ctx_shared = 0;
    if (t && t->data && t->data_length == sizeof(_netsnmpTLSBaseData)) {
        tlsbase = t->data;
        if (tlsbase->config_gen == dtls_config_gen) {
            if (tlsbase->ssl_context)
                *ctx_shared = 1;
            return tlsbase->ssl_context;
        }
        if (tlsbase->ctx_fail_gen == dtls_config_gen) {
            struct timeval now;

            netsnmp_get_monotonic_clock(&now);
            if (!_dtlsudp_timeval_le(&tlsbase->ctx_retry_after, &now))
                return NULL;
        }
    }

    ctx = sslctx_server_setup(DTLS_method());
    if (!ctx) {
        _dtlsudp_record_ctx_failure(tlsbase);
        return NULL;
    }

#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
    /* Set DTLS cookie generation and verification callbacks */
    SSL_CTX_set_cookie_generate_cb(ctx, netsnmp_dtls_gen_cookie);
    SSL_CTX_set_cookie_verify_cb(ctx, netsnmp_dtls_verify_cookie);
#endif
#ifdef SSL_OP_NO_RENEGOTIATION
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
#endif
#ifdef NETSNMP_DTLS_CAP_SERVER_VERSION
    if (!_dtlsudp_cap_server_version(ctx)) {
        SSL_CTX_free(ctx);
        _dtlsudp_record_ctx_failure(tlsbase);
        return NULL;
    }
#endif
#ifdef NETSNMP_DTLS_USE_LISTEN
    DEBUGMSGTL(("dtlsudp", "server stateless DTLSv1_listen enabled\n"));
#elif defined(LIBRESSL_VERSION_NUMBER) || defined(LIBWOLFSSL_VERSION_HEX) || \
    defined(OPENSSL_IS_BORINGSSL)
    DEBUGMSGTL(("dtlsudp",
                "server stateless DTLSv1_listen disabled "
                "(unsupported TLS library)\n"));
#else
    DEBUGMSGTL(("dtlsudp", "server stateless DTLSv1_listen disabled\n"));
#endif

    if (tlsbase) {
        if (tlsbase->ssl) {
            SSL_free(tlsbase->ssl);
            tlsbase->ssl = NULL;
        }
        if (tlsbase->ssl_context)
            SSL_CTX_free(tlsbase->ssl_context);
        tlsbase->ssl_context = ctx;
        tlsbase->config_gen = dtls_config_gen;
        tlsbase->ctx_fail_gen = 0;
        memset(&tlsbase->ctx_retry_after, 0, sizeof(tlsbase->ctx_retry_after));
        *ctx_shared = 1;
    }

    return ctx;
}

static SSL *
_dtlsudp_create_server_ssl(SSL_CTX *ctx, int sa_family,
                           BIO **rbio_out, BIO **wbio_out)
{
    BIO            *rbio, *wbio;
    SSL            *ssl;

    rbio = _netsnmp_dtls_mem_bio_new();
    if (!rbio)
        return NULL;
    wbio = _netsnmp_dtls_mem_bio_new();
    if (!wbio) {
        BIO_free(rbio);
        return NULL;
    }
    ssl = SSL_new(ctx);
    if (!ssl) {
        BIO_free(rbio);
        BIO_free(wbio);
        return NULL;
    }
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    SSL_set_bio(ssl, rbio, wbio);
#ifdef NETSNMP_DTLS_HAVE_SET_MTU
    /*
     * OpenSSL cannot query the path MTU through a memory BIO and hence would
     * fall back to its minimum MTU, which can split DTLS handshake messages
     * into small datagrams (and break DTLSv1_listen() on fragmented
     * ClientHellos). Use the largest UDP payload that fits in a 1500 byte
     * Ethernet frame instead.
     */
    SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
    SSL_set_mtu(ssl, sa_family == AF_INET ?
                1500 - 20 - 8 : 1500 - 40 - 8);
#else
    (void)sa_family;
#endif
    SSL_set_options(ssl, SSL_OP_COOKIE_EXCHANGE);
    SSL_set_accept_state(ssl);
    if (rbio_out)
        *rbio_out = rbio;
    if (wbio_out)
        *wbio_out = wbio;
    return ssl;
}

static bio_cache *
start_new_cached_connection(netsnmp_transport *t,
                            const netsnmp_sockaddr_storage *remote_addr,
                            int we_are_client, SSL *accepted_ssl)
{
    bio_cache *cachep = NULL;
    _netsnmpTLSBaseData *tlsdata;
    SSL_CTX *ctx = NULL;

    DEBUGTRACETOK("9:dtlsudp");

    /* RFC5953: section 5.3.1, step 1:
       1)  The snmpTlstmSessionOpens counter is incremented.
    */
    if (we_are_client)
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENS);

    if (!NETSNMP_IS_VALID_SOCKET(t->sock))
        DIEHERE("no socket passed in to start_new_cached_connection\n");
    if (!remote_addr)
        DIEHERE("no remote_addr passed in to start_new_cached_connection\n");

    if (!we_are_client &&
        !_dtlsudp_can_accept_pending(remote_addr, accepted_ssl != NULL))
        return NULL;

    cachep = SNMP_MALLOC_TYPEDEF(bio_cache);
    if (!cachep)
        return NULL;

    /* allocate our TLS specific data */
    if (NULL == (tlsdata = netsnmp_tlsbase_allocate_tlsdata(t, !we_are_client))) {
        SNMP_FREE(cachep);
        return NULL;
    }
    cachep->tlsdata = tlsdata;
    cachep->t = t;

    /* RFC5953: section 5.3.1, step 1:
       2)  The client selects the appropriate certificate and cipher_suites
           for the key agreement based on the tmSecurityName and the
           tmRequestedSecurityLevel for the session.  For sessions being
           established as a result of a SNMP-TARGET-MIB based operation, the
           certificate will potentially have been identified via the
           snmpTlstmParamsTable mapping and the cipher_suites will have to
           be taken from system-wide or implementation-specific
           configuration.  If no row in the snmpTlstmParamsTable exists then
           implementations MAY choose to establish the connection using a
           default client certificate available to the application.
           Otherwise, the certificate and appropriate cipher_suites will
           need to be passed to the openSession() ASI as supplemental
           information or configured through an implementation-dependent
           mechanism.  It is also implementation-dependent and possibly
           policy-dependent how tmRequestedSecurityLevel will be used to
           influence the security capabilities provided by the (D)TLS
           connection.  However this is done, the security capabilities
           provided by (D)TLS MUST be at least as high as the level of
           security indicated by the tmRequestedSecurityLevel parameter.
           The actual security level of the session is reported in the
           tmStateReference cache as tmSecurityLevel.  For (D)TLS to provide
           strong authentication, each principal acting as a command
           generator SHOULD have its own certificate.
    */
    /* Implementation notes:
       + This Information is passed in via the transport and default
         parameters
    */
    /* see if we have base configuration to copy in to this new one */
    if (NULL != t->data && t->data_length == sizeof(_netsnmpTLSBaseData)) {
        _netsnmpTLSBaseData *parentdata = t->data;
        if ((parentdata->our_identity &&
             !(tlsdata->our_identity = strdup(parentdata->our_identity))) ||
            (parentdata->their_identity &&
             !(tlsdata->their_identity = strdup(parentdata->their_identity))) ||
            (parentdata->their_fingerprint &&
             !(tlsdata->their_fingerprint = strdup(parentdata->their_fingerprint))) ||
            (parentdata->trust_cert &&
             !(tlsdata->trust_cert = strdup(parentdata->trust_cert))) ||
            (parentdata->their_hostname &&
             !(tlsdata->their_hostname = strdup(parentdata->their_hostname)))) {
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            return NULL;
        }
    }

    DEBUGMSGTL(("dtlsudp", "starting a new connection\n"));

    if (remote_addr->sa.sa_family == AF_INET)
        memcpy(&cachep->sas.sin, &remote_addr->sin, sizeof(remote_addr->sin));
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    else if (remote_addr->sa.sa_family == AF_INET6)
        memcpy(&cachep->sas.sin6, &remote_addr->sin6, sizeof(remote_addr->sin6));
#endif
    else {
        netsnmp_tlsbase_free_tlsdata(tlsdata);
        SNMP_FREE(cachep);
        DIEHERE("unknown address family");
    }

    if (we_are_client) {
        /* create caching memory bios for OpenSSL to read and write to */
        cachep->read_bio = _netsnmp_dtls_mem_bio_new(); /* openssl reads from */
        if (!cachep->read_bio) {
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DIEHERE("failed to create the openssl read_bio");
        }

        cachep->write_bio = _netsnmp_dtls_mem_bio_new(); /* openssl writes to */
        if (!cachep->write_bio) {
            BIO_free(cachep->read_bio);
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DIEHERE("failed to create the openssl write_bio");
        }

        /* we're the client */
        DEBUGMSGTL(("dtlsudp",
                    "starting a new connection as a client to sock: %" NETSNMP_FMT_SKT "\n",
                    t->sock));
        ctx = sslctx_client_setup(DTLS_method(), tlsdata);
        if (!ctx) {
            BIO_free(cachep->read_bio);
            BIO_free(cachep->write_bio);
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DIEHERE("failed to create the SSL Context");
        }
        tlsdata->ssl_context = ctx;
        tlsdata->ssl = SSL_new(ctx);
        if (!tlsdata->ssl) {
            BIO_free(cachep->read_bio);
            BIO_free(cachep->write_bio);
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DIEHERE("failed to create the SSL session structure");
        }

        SSL_set_mode(tlsdata->ssl, SSL_MODE_AUTO_RETRY);

        /* set the bios that openssl should read from and write to */
        /* (and we'll do the opposite) */
        SSL_set_bio(tlsdata->ssl, cachep->read_bio, cachep->write_bio);

#ifdef NETSNMP_DTLS_HAVE_SET_MTU
        /*
         * OpenSSL cannot query the path MTU through a memory BIO and hence
         * would fall back to its minimum MTU, which can split DTLS handshake
         * messages into small datagrams. Use the largest UDP payload that fits
         * in a 1500 byte Ethernet frame instead.
         */
        SSL_set_options(tlsdata->ssl, SSL_OP_NO_QUERY_MTU);
        SSL_set_mtu(tlsdata->ssl, cachep->sas.sa.sa_family == AF_INET ?
                    1500 - 20 - 8 : 1500 - 40 - 8);
#endif
        SSL_set_connect_state(tlsdata->ssl);
    } else if (accepted_ssl) {
        /*
         * Server connection already verified via DTLSv1_listen(): attach
         * ex_data before taking ownership of the handed-off SSL object so the
         * caller frees accepted_ssl on failure without a double-free. The
         * shared server SSL_CTX is owned by the listening transport.
         */
        if (openssl_addr_index < 0 ||
            !SSL_set_ex_data(accepted_ssl, openssl_addr_index, &cachep->sas)) {
            free_bio_cache(cachep);
            DIEHERE("failed to attach peer address to SSL object");
        }
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
        if (openssl_cache_index < 0 ||
            !SSL_set_ex_data(accepted_ssl, openssl_cache_index, cachep)) {
            SSL_set_ex_data(accepted_ssl, openssl_addr_index, NULL);
            free_bio_cache(cachep);
            DIEHERE("failed to attach bio_cache to SSL object");
        }
#endif
        tlsdata->ssl = accepted_ssl;
        cachep->read_bio = SSL_get_rbio(accepted_ssl);
        cachep->write_bio = SSL_get_wbio(accepted_ssl);
        cachep->flags |= NETSNMP_BIO_COOKIE_VERIFIED;
#ifdef NETSNMP_DTLS_HAVE_SET_MTU
        SSL_set_mtu(tlsdata->ssl, cachep->sas.sa.sa_family == AF_INET ?
                    1500 - 20 - 8 : 1500 - 40 - 8);
#endif
    } else {
        int ctx_shared = 0;

        /* we're the server */
        ctx = _dtlsudp_get_server_ctx(t, &ctx_shared);
        if (!ctx) {
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DEBUGMSGTL(("dtlsudp", "failed to create the SSL Context\n"));
            return NULL;
        }
        if (!ctx_shared)
            tlsdata->ssl_context = ctx;
        tlsdata->ssl = _dtlsudp_create_server_ssl(ctx, cachep->sas.sa.sa_family,
                                                  &cachep->read_bio,
                                                  &cachep->write_bio);
        if (!tlsdata->ssl) {
            netsnmp_tlsbase_free_tlsdata(tlsdata);
            SNMP_FREE(cachep);
            DIEHERE("failed to create the SSL session structure");
        }
        if (openssl_addr_index < 0 ||
            !SSL_set_ex_data(tlsdata->ssl, openssl_addr_index, &cachep->sas)) {
            free_bio_cache(cachep);
            DIEHERE("failed to attach peer address to SSL object");
        }
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
        if (openssl_cache_index < 0 ||
            !SSL_set_ex_data(tlsdata->ssl, openssl_cache_index, cachep)) {
            free_bio_cache(cachep);
            DIEHERE("failed to attach bio_cache to SSL object");
        }
#endif
    }

    netsnmp_get_monotonic_clock(&cachep->created);
    cachep->last_active = cachep->created;
    if (++dtls_next_session_id == 0)
        dtls_next_session_id = 1;
    cachep->session_id = dtls_next_session_id;

    /* RFC5953: section 5.3.1, step 1:
       6)  The TLSTM-specific session identifier (tlstmSessionID) is set in
           the tmSessionID of the tmStateReference passed to the TLS
           Transport Model to indicate that the session has been established
           successfully and to point to a specific (D)TLS connection for
           future use.  The tlstmSessionID is also stored in the LCD for
           later lookup during processing of incoming messages
           (Section 5.1.2).
    */
    /* Implementation notes:
       + our sessionID is stored as the transport's data pointer member
    */
    cachep->next = biocache;
    biocache = cachep;
    if (!we_are_client)
        _dtlsudp_ensure_expire_alarm();
    DEBUGMSGT(("9:dtlsudp:bio_cache:created", "%p\n", cachep));

    return cachep;
}

static bio_cache *
find_or_create_bio_cache(netsnmp_transport *t,
                         const netsnmp_sockaddr_storage *from_addr,
                         int we_are_client)
{
    bio_cache *cachep = find_bio_cache(t, from_addr);

    if (NULL == cachep) {
        /* none found; need to start a new context */
        cachep = start_new_cached_connection(t, from_addr, we_are_client, NULL);
        if (NULL == cachep) {
            snmp_log(LOG_ERR, "failed to open a new dtls connection\n");
        }
    } else {
        DEBUGMSGT(("9:dtlsudp:bio_cache:found", "%p\n", cachep));
    }
    return cachep;
}

/*
 * Remember the local address and the interface index from @addr_pair such
 * that DTLS records for the peer of @cachep are sent from the local address
 * that the peer has sent its datagrams to.
 */
static void
_netsnmp_bio_cache_set_local(bio_cache *cachep,
                             const netsnmp_indexed_addr_pair *addr_pair)
{
    cachep->local_addr = addr_pair->local_addr;
    cachep->if_index = addr_pair->if_index;
}

static const netsnmp_indexed_addr_pair *
_extract_addr_pair(netsnmp_transport *t, const void *opaque, int olen)
{
    if (opaque) {
        switch (olen) {
        case sizeof(netsnmp_tmStateReference): {
            const netsnmp_tmStateReference *tmStateRef = opaque;

            if (tmStateRef->have_addresses)
                return &tmStateRef->addresses;
            break;
        }
        default:
            netsnmp_assert(0);
        }
    }
    if (t && t->data) {
        switch (t->data_length) {
        case sizeof(netsnmp_indexed_addr_pair):
        case sizeof(netsnmp_scoped_addr_pair):
            return t->data;
        case sizeof(_netsnmpTLSBaseData): {
            _netsnmpTLSBaseData *tlsdata = t->data;

            return tlsdata->addr;
        }
        default:
            netsnmp_assert(0);
        }
    }

    return NULL;
}

static const struct sockaddr *
_find_remote_sockaddr(netsnmp_transport *t, const void *opaque, int olen)
{
    const netsnmp_indexed_addr_pair *addr_pair;

    addr_pair = _extract_addr_pair(t, opaque, olen);
    if (NULL == addr_pair)
        return NULL;

    return &addr_pair->remote_addr.sa;
}


static void
_dtlsudp_drain_bio(BIO *bio)
{
    unsigned char   discard[1024];

    while (BIO_ctrl_pending(bio) > 0) {
        if (BIO_read(bio, discard, sizeof(discard)) <= 0)
            break;
    }
}

/*
 * Reads data from @write_bio and sends it out the UDP port. Each chunk that
 * is read from the BIO is sent as a separate UDP datagram. A datagram memory
 * BIO returns one datagram per BIO_read() call while a regular memory BIO
 * returns all pending data at once. Sends the data from @local_addr and
 * @if_index (if non-zero) to @dest. Returns the number of bytes that have
 * been sent or -1 if sending failed.
 */
static int
_netsnmp_send_dtls_wbio(netsnmp_transport *t, BIO *write_bio,
                        const struct sockaddr *dest,
                        const netsnmp_sockaddr_storage *local_addr,
                        int if_index)
{
    int total = 0;

    for (;;) {
        netsnmp_indexed_addr_pair addr_pair;
        void *outbuf, *opaque = &addr_pair;
        size_t pending;
        int outsize, rc2, saved_errno, socksize, olen = sizeof(addr_pair);

        pending = BIO_ctrl_pending(write_bio);
        if (pending == 0)
            break;
        if (pending > INT_MAX) {
            _dtlsudp_drain_bio(write_bio);
            return -1;
        }
        outsize = (int)pending;
        outbuf = malloc(outsize);
        if (!outbuf) {
            DEBUGMSGTL(("9:dtlsudp", "buffer allocation failed\n"));
            _dtlsudp_drain_bio(write_bio);
            return -1;
        }

        DEBUGMSGTL(("dtlsudp", "have %d bytes to send\n", outsize));

        outsize = BIO_read(write_bio, outbuf, outsize);
        if (outsize <= 0) {
            free(outbuf);
            break;
        }
        MAKE_MEM_DEFINED(outbuf, outsize);
        socksize = netsnmp_sockaddr_size(dest);
        if (socksize == 0) {
            snmp_log(LOG_ERR, "%s: unsupported address family %d\n",
                     NETSNMP_FUNCTION, dest->sa_family);
            free(outbuf);
            _dtlsudp_drain_bio(write_bio);
            return -1;
        }
        /*
         * Pass an address pair instead of a bare socket address such that
         * the base transport sends the data from the local address that the
         * peer has sent its datagrams to.
         */
        memset(&addr_pair, 0, sizeof(addr_pair));
        memcpy(&addr_pair.remote_addr, dest, socksize);
        if (local_addr)
            addr_pair.local_addr = *local_addr;
        addr_pair.if_index = if_index;
        rc2 = t->base_transport->f_send(t, outbuf, outsize, &opaque, &olen);
#if defined(WIN32) && !defined(cygwin)
        saved_errno = WSAGetLastError();
#else
        saved_errno = errno;
#endif
        free(outbuf);
        if (rc2 < 0) {
            static struct {
                NETSNMP_SOCKET sock;
                struct timeval last;
                int            used;
            } slots[8];
            struct timeval now;
            int            i, match = -1, oldest = 0;
            int            should_log = 0;

            netsnmp_get_monotonic_clock(&now);
            snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
            for (i = 0; i < (int)(sizeof(slots) / sizeof(slots[0])); i++) {
                if (slots[i].used && slots[i].sock == t->sock) {
                    match = i;
                    break;
                }
                if (!slots[i].used) {
                    if (slots[oldest].used)
                        oldest = i;
                } else if (slots[oldest].used &&
                           !_dtlsudp_timeval_le(&slots[oldest].last,
                                                &slots[i].last)) {
                    oldest = i;
                }
            }
            if (match >= 0) {
                int64_t elapsed = _dtlsudp_elapsed_sec(&slots[match].last, &now);

                if (elapsed < 0 || elapsed >= 1) {
                    slots[match].last = now;
                    should_log = 1;
                }
            } else {
                slots[oldest].sock = t->sock;
                slots[oldest].last = now;
                slots[oldest].used = 1;
                should_log = 1;
            }
            snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
            if (should_log) {
                snmp_log(LOG_ERR, "failed to send a DTLS specific packet\n");
            } else {
                DEBUGMSGTL(("dtlsudp", "failed to send a DTLS specific packet\n"));
            }
            _dtlsudp_drain_bio(write_bio);
#if defined(WIN32) && !defined(cygwin)
            WSASetLastError(saved_errno);
#else
            errno = saved_errno;
#endif
            return -1;
        }
        if (total <= INT_MAX - outsize)
            total += outsize;
        else
            total = INT_MAX;
    }

    if (total == 0)
        DEBUGMSGTL(("9:dtlsudp", "have 0 bytes to send\n"));

    return total;
}

/*
 * Reads data from our internal openssl outgoing BIO and sends it out the UDP
 * port. Sends the data to @dest if @dest != NULL and otherwise to the address
 * associated with @t, or to the address in @cachep if @t has no associated
 * address. Sends the data from the local address and interface stored in
 * @cachep. Returns the number of bytes that have been sent or -1 if sending
 * failed.
 */
static int
_netsnmp_send_dtls_bio_data(netsnmp_transport *t, bio_cache *cachep,
                            const struct sockaddr *dest)
{
    const struct sockaddr *sa = dest;

    if (NULL == sa)
        sa = _find_remote_sockaddr(t, NULL, 0);
    if (NULL == sa)
        sa = &cachep->sas.sa;
    return _netsnmp_send_dtls_wbio(t, cachep->write_bio, sa,
                                   &cachep->local_addr, cachep->if_index);
}

/*
 * Reads data from our internal openssl outgoing BIO and sends any
 * queued packets out the UDP port
 */
static int
_netsnmp_send_queued_dtls_pkts(netsnmp_transport *t, bio_cache *cachep)
{
    DEBUGTRACETOK("9:dtlsudp");

    return _netsnmp_send_dtls_bio_data(t, cachep, NULL);
}

static void
_dtlsudp_shutdown_and_free_cache(netsnmp_transport *t, bio_cache *cachep)
{
    if (cachep->tlsdata && cachep->tlsdata->ssl) {
        if ((cachep->flags & NETSNMP_BIO_CONNECTED) ||
            SSL_is_init_finished(cachep->tlsdata->ssl)) {
            ERR_clear_error();
            SSL_shutdown(cachep->tlsdata->ssl);
            ERR_clear_error();
        }
        if (t && NETSNMP_IS_VALID_SOCKET(t->sock) &&
            BIO_ctrl_pending(cachep->write_bio) > 0)
            _netsnmp_send_queued_dtls_pkts(t, cachep);
    }
    remove_and_free_bio_cache(cachep);
}

#ifndef NETSNMP_NO_LISTEN_SUPPORT
static void
_dtlsudp_enforce_established_limit(bio_cache *keep)
{
    int             attempt;

    for (attempt = 0; attempt < 2; attempt++) {
        bio_cache      *cachep, *lru = NULL;
        int             established = 0;

        for (cachep = biocache; cachep; cachep = cachep->next) {
            if (!_dtlsudp_is_server_cache(cachep) ||
                !(cachep->flags & NETSNMP_BIO_AUTHENTICATED))
                continue;
            established++;
            if (cachep == keep)
                continue;
            if (!lru ||
                _dtlsudp_timeval_le(&cachep->last_active, &lru->last_active))
                lru = cachep;
        }
        if (established <= NETSNMP_DTLS_MAX_ESTABLISHED_SESSIONS)
            return;
        if (attempt == 0) {
            _dtlsudp_expire_bio_cache(1);
            continue;
        }
        if (lru) {
            DEBUGMSGTL(("dtlsudp:cache",
                        "evicting LRU established bio_cache %p\n", lru));
            _dtlsudp_shutdown_and_free_cache(lru->t, lru);
        }
    }
}
#endif /* NETSNMP_NO_LISTEN_SUPPORT */

#ifdef NETSNMP_DTLS_USE_LISTEN
/* 13-byte DTLS record header + RFC 6347 max 16384-byte plaintext fragment. */
#define NETSNMP_DTLS_MAX_LISTEN_RECORD (13 + 16384)

/*
 * Statelessly process an initial DTLS 1.0/1.2 ClientHello from an unseen peer
 * using a single reusable listener SSL object on the server transport.
 *
 * Returns:
 *   1 if the peer's DTLS cookie was verified (*accepted_ssl receives the
 *     handed-off SSL object, which has already consumed @buf),
 *   0 if the datagram was handled statelessly (HelloVerifyRequest sent,
 *     invalid cookie, or ignored packet) without creating a bio_cache entry,
 *  -1 on fatal setup error (e.g., missing server certificate).
 */
static int
_dtlsudp_stateless_listen(netsnmp_transport *t,
                          const netsnmp_indexed_addr_pair *addr_pair,
                          const void *buf, int len, SSL **accepted_ssl)
{
    _netsnmpTLSBaseData *tlsbase;
    SSL_CTX             *ctx;
    SSL                 *listen_ssl;
    BIO                 *rbio, *wbio;
    int                  ctx_shared = 0;
    int                  rc;

    *accepted_ssl = NULL;
    if (!t || !t->data || t->data_length != sizeof(_netsnmpTLSBaseData))
        return -1;
    if (len <= 0 || len > NETSNMP_DTLS_MAX_LISTEN_RECORD) {
        DEBUGMSGTL(("dtlsudp",
                    "dropping oversized ClientHello datagram (%d bytes)\n",
                    len));
        return 0;
    }

    tlsbase = t->data;
    ctx = _dtlsudp_get_server_ctx(t, &ctx_shared);
    if (!ctx)
        return -1;
    if (!ctx_shared) {
        SSL_CTX_free(ctx);
        return -1;
    }

    if (!tlsbase->ssl) {
        tlsbase->ssl = _dtlsudp_create_server_ssl(
            ctx, addr_pair->remote_addr.sa.sa_family, NULL, NULL);
        if (!tlsbase->ssl) {
            DEBUGMSGTL(("dtlsudp",
                        "_dtlsudp_create_server_ssl() failed for listener\n"));
            return -1;
        }
    }
    listen_ssl = tlsbase->ssl;
    rbio = SSL_get_rbio(listen_ssl);
    wbio = SSL_get_wbio(listen_ssl);

    if (!tlsbase->listen_peer) {
        tlsbase->listen_peer = BIO_ADDR_new();
        if (!tlsbase->listen_peer) {
            DEBUGMSGTL(("dtlsudp", "BIO_ADDR_new() failed\n"));
            return -1;
        }
    }

    if (BIO_write(rbio, buf, len) != len) {
        _dtlsudp_drain_bio(rbio);
        ERR_clear_error();
        return 0;
    }

    if (openssl_addr_index < 0 ||
        !SSL_set_ex_data(listen_ssl, openssl_addr_index,
                         NETSNMP_REMOVE_CONST(void *, &addr_pair->remote_addr))) {
        _dtlsudp_drain_bio(rbio);
        ERR_clear_error();
        return -1;
    }
    ERR_clear_error();
    rc = DTLSv1_listen(listen_ssl, tlsbase->listen_peer);
    SSL_set_ex_data(listen_ssl, openssl_addr_index, NULL);

    if (BIO_ctrl_pending(wbio) > 0) {
        (void)_netsnmp_send_dtls_wbio(t, wbio, &addr_pair->remote_addr.sa,
                                      &addr_pair->local_addr,
                                      addr_pair->if_index);
    }

    if (rc > 0) {
        if (BIO_ctrl_pending(rbio) > 0)
            _dtlsudp_drain_bio(rbio);
        if (BIO_ctrl_pending(wbio) > 0)
            _dtlsudp_drain_bio(wbio);
        *accepted_ssl = listen_ssl;
        tlsbase->ssl = NULL;
        return 1;
    }

    if (rc < 0) {
        DEBUGMSGTL(("dtlsudp", "DTLSv1_listen() returned %d; resetting listener\n",
                    rc));
        ERR_clear_error();
        SSL_free(listen_ssl);
        tlsbase->ssl = NULL;
        return 0;
    }

    _dtlsudp_drain_bio(rbio);
    if (BIO_ctrl_pending(wbio) > 0)
        _dtlsudp_drain_bio(wbio);
    ERR_clear_error();
    return 0;
}
#endif /* NETSNMP_DTLS_USE_LISTEN */

/*
 * Verify the peer certificate, cipher authentication, and securityName mapping
 * for a server bio_cache entry once its DTLS handshake has finished, promoting
 * it to NETSNMP_BIO_AUTHENTICATED.
 *
 * Returns:
 *   1 if the server session is now authenticated,
 *   0 if the client certificate has not arrived yet,
 *  -1 if verification failed (the bio_cache entry has been shut down and freed).
 */
static int
_dtlsudp_authenticate_server_cache(netsnmp_transport *t, bio_cache *cachep,
                                   const netsnmp_indexed_addr_pair *addr_pair)
{
    _netsnmpTLSBaseData *tlsdata = cachep->tlsdata;

    if (cachep->flags & NETSNMP_BIO_AUTHENTICATED)
        return 1;

    if (!(cachep->flags & NETSNMP_BIO_CONNECTED)) {
        DEBUGMSGTL(("dtlsudp", "connection established using %s\n",
                    SSL_get_version(tlsdata->ssl)));
        cachep->flags |= NETSNMP_BIO_CONNECTED;
    }

#ifndef NETSNMP_NO_LISTEN_SUPPORT
    {
        int             no_auth, no_priv;

        if (0 == (tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED)) {
            int verifyresult =
                netsnmp_tlsbase_verify_client_cert(tlsdata->ssl, tlsdata);

            if (verifyresult != SNMPERR_SUCCESS) {
                if (verifyresult == SNMPERR_TLS_NO_CERTIFICATE &&
                    !SSL_is_init_finished(tlsdata->ssl))
                    return 0;
                if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS)) {
                    snmp_log(LOG_ERR,
                             "DTLSUDP: failed to verify ssl certificate (of the client)\n");
                } else {
                    DEBUGMSGTL(("dtlsudp",
                                "DTLSUDP: failed to verify ssl certificate (of the client)\n"));
                }
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCLIENTCERTIFICATES);
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
                _dtlsudp_shutdown_and_free_cache(t, cachep);
                return -1;
            }
            tlsdata->flags |= NETSNMP_TLSBASE_CERT_FP_VERIFIED;
            DEBUGMSGTL(("dtlsudp", "Verified the client's certificate\n"));
        }

        netsnmp_openssl_null_checks(tlsdata->ssl, &no_auth, &no_priv);
        if (no_auth == 1) {
            if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS)) {
                snmp_log(LOG_ERR, "tls connection with NULL authentication\n");
            } else {
                DEBUGMSGTL(("dtlsudp",
                            "tls connection with NULL authentication\n"));
            }
            snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
            _dtlsudp_shutdown_and_free_cache(t, cachep);
            return -1;
        }

        if (!tlsdata->securityName) {
            netsnmp_tlsbase_extract_security_name(tlsdata->ssl, tlsdata);
            if (NULL != tlsdata->securityName) {
                DEBUGMSGTL(("tls", "set SecName to: %s\n",
                            tlsdata->securityName));
            } else {
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCLIENTCERTIFICATES);
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
                _dtlsudp_shutdown_and_free_cache(t, cachep);
                return -1;
            }
        }
    }

    _netsnmp_bio_cache_set_local(cachep, addr_pair);
    netsnmp_get_monotonic_clock(&cachep->last_active);
    cachep->flags |= NETSNMP_BIO_AUTHENTICATED;
    {
        bio_cache *entry, *next;

        /*
         * RFC 6347 section 4.2.8: now that the replacement handshake has
         * completed and authenticated the peer, retire any prior established
         * entry for the same (transport, peer address).
         */
        for (entry = biocache; entry; entry = next) {
            next = entry->next;
            if (entry != cachep && _dtlsudp_is_server_cache(entry) &&
                (entry->flags & NETSNMP_BIO_AUTHENTICATED) &&
                _dtlsudp_cache_matches_peer(entry, t, &cachep->sas)) {
                DEBUGMSGTL(("dtlsudp:cache",
                            "replacing established bio_cache %p with %p\n",
                            entry, cachep));
                remove_and_free_bio_cache(entry);
            }
        }
    }
    snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONACCEPTS);
    _dtlsudp_enforce_established_limit(cachep);
    return 1;
#else /* NETSNMP_NO_LISTEN_SUPPORT */
    (void)tlsdata;
    (void)addr_pair;
    _dtlsudp_shutdown_and_free_cache(t, cachep);
    return -1;
#endif /* NETSNMP_NO_LISTEN_SUPPORT */
}

/*
 * Verify the server certificate for a client bio_cache entry before allowing
 * any buffered or newly queued SNMP data to be passed to SSL_write().
 *
 * Returns:
 *   1 if the server certificate has been verified,
 *   0 if the server certificate has not arrived yet while handshaking,
 *  -1 if verification failed (the bio_cache entry has been shut down and freed).
 */
static int
_dtlsudp_verify_client_cache(netsnmp_transport *t, bio_cache *cachep)
{
    _netsnmpTLSBaseData *tlsdata = cachep->tlsdata;
    int verifyresult;

    if (tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED)
        return 1;

    verifyresult = netsnmp_tlsbase_verify_server_cert(tlsdata->ssl, tlsdata);
    if (verifyresult != SNMPERR_SUCCESS) {
        if (verifyresult == SNMPERR_TLS_NO_CERTIFICATE &&
            !SSL_is_init_finished(tlsdata->ssl))
            return 0;

        snmp_log(LOG_ERR,
                 "DTLSUDP: failed to verify ssl certificate (of the server)\n");
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONUNKNOWNSERVERCERTIFICATE);
        /* RFC 5953 section 5.3.1 step 5 says these are always incremented */
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDSERVERCERTIFICATES);
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        _dtlsudp_shutdown_and_free_cache(t, cachep);
        return -1;
    }

    if (!(cachep->flags & NETSNMP_BIO_CONNECTED)) {
        DEBUGMSGTL(("dtlsudp", "connection established using %s\n",
                    SSL_get_version(tlsdata->ssl)));
        cachep->flags |= NETSNMP_BIO_CONNECTED;
    }
    tlsdata->flags |= NETSNMP_TLSBASE_CERT_FP_VERIFIED;
    DEBUGMSGTL(("dtlsudp", "Verified the server's certificate\n"));
    return 1;
}

/*
 * Advance a client DTLS handshake without calling SSL_write(), so that the
 * server certificate is verified before any application data is encrypted and
 * transmitted.
 *
 * Returns:
 *   1 if the handshake completed and the server certificate is verified,
 *   0 if more handshake flights are needed,
 *  -1 on fatal error or verification failure (cachep has been freed),
 *  -2 if sending handshake packets failed (cachep remains valid).
 */
static int
_dtlsudp_drive_client_handshake(netsnmp_transport *t, bio_cache *cachep)
{
    _netsnmpTLSBaseData *tlsdata = cachep->tlsdata;
    int rc;

    ERR_clear_error();
    rc = SSL_do_handshake(tlsdata->ssl);
    while (rc <= 0) {
        int errnum = SSL_get_error(tlsdata->ssl, rc);
        int bytesout;

        if (errnum != SSL_ERROR_WANT_READ &&
            errnum != SSL_ERROR_WANT_WRITE) {
            DEBUGMSGTL(("dtlsudp", "ssl handshake error\n"));
            _openssl_log_error(rc, tlsdata->ssl, "SSL_do_handshake");
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
            return -1;
        }

        bytesout = _netsnmp_send_queued_dtls_pkts(t, cachep);
        if (bytesout < 0)
            return -2;
        if (bytesout == 0)
            return 0;

        ERR_clear_error();
        rc = SSL_do_handshake(tlsdata->ssl);
    }

    if (BIO_ctrl_pending(cachep->write_bio) > 0 &&
        _netsnmp_send_queued_dtls_pkts(t, cachep) < 0)
        return -2;

    return _dtlsudp_verify_client_cache(t, cachep);
}

/*
 * If we have any outgoing SNMP data queued that OpenSSL/DTLS couldn't send
 * (likely due to DTLS control packets needing to go out first)
 * then this function attempts to send them.
 */
/*
 * returns SNMPERR_SUCCESS if we succeeded in getting the data out
 * returns SNMPERR_GENERR if we still need more time
 * returns SNMPERR_ABORT if a fatal SSL error occurred and cachep was freed
 */
static int
_netsnmp_bio_try_and_write_buffered(netsnmp_transport *t, bio_cache *cachep)
{
    int rc;
    _netsnmpTLSBaseData *tlsdata;
    
    DEBUGTRACETOK("9:dtlsudp");

    tlsdata = cachep->tlsdata;

    /* make sure we have something to write */
    if (!cachep->write_cache || cachep->write_cache_len == 0)
        return SNMPERR_SUCCESS;

    if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) &&
        !(tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED)) {
        int hrc = _dtlsudp_drive_client_handshake(t, cachep);

        if (hrc == -1)
            return SNMPERR_ABORT;
        if (hrc <= 0)
            return SNMPERR_GENERR;
    }

    DEBUGMSGTL(("dtlsudp", "Trying to write %" NETSNMP_PRIz "d of buffered data\n",
                cachep->write_cache_len));

    /* try and write out the cached data */
    ERR_clear_error();
    rc = SSL_write(tlsdata->ssl, cachep->write_cache, cachep->write_cache_len);

    while (rc <= 0) {
        int errnum = SSL_get_error(tlsdata->ssl, rc);
        int bytesout;

        /* don't treat want_read/write errors as real errors */
        if (errnum != SSL_ERROR_WANT_READ &&
            errnum != SSL_ERROR_WANT_WRITE) {
            DEBUGMSGTL(("dtlsudp", "ssl_write error (of buffered data)\n"));
            _openssl_log_error(rc, tlsdata->ssl, "SSL_write");
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
            return SNMPERR_ABORT;
        }

        /* check to see if we have outgoing DTLS packets to send */
        /* (SSL_write could have created DTLS control packets) */ 
        bytesout = _netsnmp_send_queued_dtls_pkts(t, cachep);

        /* If want_read/write but failed to actually send anything
           then we need to wait for the other side, so quit */
        if (bytesout <= 0) {
            /* sending failed; must wait longer */
            return SNMPERR_GENERR;
        }

        /* retry writing */
        DEBUGMSGTL(("9:dtlsudp", "recalling ssl_write\n")); 
        ERR_clear_error();
        rc = SSL_write(tlsdata->ssl, cachep->write_cache,
                       cachep->write_cache_len);
    }

    if (rc > 0) {
        cachep->msgnum++;
        netsnmp_get_monotonic_clock(&cachep->last_active);
    }
    
    if (_netsnmp_send_queued_dtls_pkts(t, cachep) > 0) {
        SNMP_FREE(cachep->write_cache);
        cachep->write_cache_len = 0;
        DEBUGMSGTL(("dtlsudp", "  Write was successful\n"));
        return SNMPERR_SUCCESS;
    }
    DEBUGMSGTL(("dtlsudp", "  failed to send over UDP socket\n"));
    return SNMPERR_GENERR;
}

static int
_netsnmp_add_buffered_data(bio_cache *cachep, const char *buf, size_t size)
{
    if (cachep->write_cache && cachep->write_cache_len > 0) {
        size_t newsize = cachep->write_cache_len + size;

        char *newbuf = realloc(cachep->write_cache, newsize);
        if (NULL == newbuf) {
            /* ack! malloc failure */
            /* XXX: free and close */
            return SNMPERR_GENERR;
        }
        cachep->write_cache = newbuf;

        /* write the new packet to the end */
        memcpy(cachep->write_cache + cachep->write_cache_len,
               buf, size);
        cachep->write_cache_len = newsize;
    } else {
        cachep->write_cache = netsnmp_memdup(buf, size);
        if (!cachep->write_cache) {
            /* ack! malloc failure */
            /* XXX: free and close */
            return SNMPERR_GENERR;
        }
        cachep->write_cache_len = size;
    }
    return SNMPERR_SUCCESS;
}

static int
netsnmp_dtlsudp_recv(netsnmp_transport *t, void *buf, int size,
                     void **opaque, int *olength)
{
    int             rc = -1;
    int             recv_err = 0;
    int             errnum = SSL_ERROR_NONE;
    int             already_fed = 0;
    netsnmp_indexed_addr_pair addr_pair;
    netsnmp_tmStateReference *tmStateRef = NULL;
    _netsnmpTLSBaseData *tlsdata;
    bio_cache *cachep;
#ifdef NETSNMP_DTLS_USE_LISTEN
    bio_cache *stale_pend_cachep = NULL;
    uint64_t   stale_pend_session_id = 0;
#endif

    DEBUGTRACETOK("9:dtlsudp");

    if (opaque)
        *opaque = NULL;
    if (olength)
        *olength = 0;

    if (!t || !NETSNMP_IS_VALID_SOCKET(t->sock))
        return -1;

    memset(&addr_pair, 0, sizeof(addr_pair));

    while (rc < 0) {
        void *recv_opaque = NULL;
        int olen = 0;
        rc = t->base_transport->f_recv(t, buf, size, &recv_opaque, &olen);
#if defined(WIN32) && !defined(cygwin)
        recv_err = WSAGetLastError();
#else
        recv_err = errno;
#endif
        if (rc > 0 && recv_opaque != NULL && olen > 0) {
            if ((size_t)olen > sizeof(addr_pair))
                snmp_log(LOG_ERR, "%s: from address length %d > %d\n",
                         NETSNMP_FUNCTION, olen, (int)sizeof(addr_pair));
            memcpy(&addr_pair, recv_opaque,
                   SNMP_MIN(sizeof(addr_pair), (size_t)olen));
        }
        SNMP_FREE(recv_opaque);
#if defined(WIN32) && !defined(cygwin)
        if (rc < 0 && recv_err != WSAEINTR) {
            break;
        }
#else
        if (rc < 0 && recv_err != EINTR) {
            break;
        }
#endif
    }

    DEBUGMSGTL(("dtlsudp", "received %d raw bytes on way to dtls\n", rc));
    if (rc < 0) {
#if defined(WIN32) && !defined(cygwin)
        DEBUGMSGTL(("dtlsudp",
                    "recvfrom fd %" NETSNMP_FMT_SKT " err %d\n",
                    t->sock, recv_err));
        WSASetLastError(recv_err);
#else
        DEBUGMSGTL(("dtlsudp",
                    "recvfrom fd %" NETSNMP_FMT_SKT " err %d (\"%s\")\n",
                    t->sock, recv_err, strerror(recv_err)));
        errno = recv_err;
#endif
        return -1;
    }

    if (rc == 0 || addr_pair.remote_addr.sa.sa_family == 0) {
        DEBUGMSGTL(("dtlsudp",
                    "dropping %d-byte datagram with address family %d\n",
                    rc, addr_pair.remote_addr.sa.sa_family));
        t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
        return 0;
    }

    /* now that we have the from address filled in, we can look up
       the openssl context and have openssl read and process
       appropriately */

    /* RFC5953: section 5.1, step 1:
    1)  Determine the tlstmSessionID for the incoming message.  The
        tlstmSessionID MUST be a unique session identifier for this
        (D)TLS connection.  The contents and format of this identifier
        are implementation-dependent as long as it is unique to the
        session.  A session identifier MUST NOT be reused until all
        references to it are no longer in use.  The tmSessionID is equal
        to the tlstmSessionID discussed in Section 5.1.1. tmSessionID
        refers to the session identifier when stored in the
        tmStateReference and tlstmSessionID refers to the session
        identifier when stored in the LCD.  They MUST always be equal
        when processing a given session's traffic.

        If this is the first message received through this session and
        the session does not have an assigned tlstmSessionID yet then the
        snmpTlstmSessionAccepts counter is incremented and a
        tlstmSessionID for the session is created.  This will only happen
        on the server side of a connection because a client would have
        already assigned a tlstmSessionID during the openSession()
        invocation.  Implementations may have performed the procedures
        described in Section 5.3.2 prior to this point or they may
        perform them now, but the procedures described in Section 5.3.2
        MUST be performed before continuing beyond this point.
    */

    /* RFC5953: section 5.1, step 2:
       2)  Create a tmStateReference cache for the subsequent reference and
           assign the following values within it:

           tmTransportDomain  = snmpTLSTCPDomain or snmpDTLSUDPDomain as
              appropriate.

           tmTransportAddress  = The address the message originated from.

           tmSecurityLevel  = The derived tmSecurityLevel for the session,
              as discussed in Section 3.1.2 and Section 5.3.

           tmSecurityName  = The derived tmSecurityName for the session as
              discussed in Section 5.3.  This value MUST be constant during
              the lifetime of the session.

           tmSessionID  = The tlstmSessionID described in step 1 above.
    */

    /*
     * Expire stale server entries before lookup so an expired session does
     * not block a peer from reconnecting from the same source port.
     */
    _dtlsudp_expire_bio_cache(0);

    /* if we don't have a cachep for this connection then
       we're receiving something new and are the server
       side */
#ifdef NETSNMP_DTLS_USE_LISTEN
    if (_dtlsudp_is_server_transport(t)) {
        bio_cache *auth_cachep =
            _dtlsudp_find_bio_cache_filtered(t, &addr_pair.remote_addr, 1);
        bio_cache *pend_cachep =
            _dtlsudp_find_bio_cache_filtered(t, &addr_pair.remote_addr, 0);

        if (pend_cachep != NULL && _dtls_is_client_hello(buf, rc) &&
            (!pend_cachep->has_ch_random ||
             memcmp(pend_cachep->ch_random,
                    (const unsigned char *)buf + 27,
                    sizeof(pend_cachep->ch_random)) != 0)) {
            /*
             * Verify a ClientHello with a different ClientHello.random
             * statelessly whether or not auth_cachep exists, so a genuine
             * restarted client can get a HelloVerifyRequest and replace a
             * stalled pending entry (e.g. left by a replayed CH2 or an
             * aborted handshake from the same source port) without touching
             * auth_cachep, and a spoofed ClientHello cannot trigger
             * ServerHello flight retransmission amplification on pend_cachep.
             */
            stale_pend_cachep = pend_cachep;
            stale_pend_session_id = pend_cachep->session_id;
            cachep = NULL;
        } else if (auth_cachep != NULL && pend_cachep != NULL) {
            /*
             * RFC 6347 section 4.2.8: keep the established association alive
             * until the replacement handshake completes and authenticates.
             * Route epoch 0 records and epoch 1 Handshake (Finished) records
             * to pend_cachep, and all other epoch >= 1 records to auth_cachep.
             */
            const unsigned char *pkt = (const unsigned char *)buf;
            int is_handshake_flight =
                rc >= 13 &&
                ((pkt[3] == 0 && pkt[4] == 0) ||
                 (pkt[0] == 22 && pkt[3] == 0 && pkt[4] == 1));

            cachep = is_handshake_flight ? pend_cachep : auth_cachep;
        } else if (auth_cachep != NULL && _dtls_is_client_hello(buf, rc)) {
            /*
             * RFC 6347 section 4.2.8: an epoch 0 ClientHello from the address
             * of an established session indicates that the peer may have lost
             * its state, e.g. because it has been restarted. Verify the cookie
             * statelessly and start a pending replacement entry without
             * tearing down auth_cachep until the new handshake completes, so a
             * replayed second ClientHello cannot kill an active session.
             */
            cachep = NULL;
        } else {
            cachep = auth_cachep ? auth_cachep : pend_cachep;
        }
    } else {
        cachep = find_bio_cache(t, &addr_pair.remote_addr);
    }
#else
    /*
     * Without stateless DTLSv1_listen() cookie verification, do not replace an
     * established session on an epoch 0 ClientHello; if a client's 240 s idle
     * close_notify is lost, reconnecting from the same source port waits for
     * the 300 s server idle timeout.
     */
    cachep = find_bio_cache(t, &addr_pair.remote_addr);
#endif
    if (NULL == cachep) {
        if (!_dtlsudp_is_server_transport(t)) {
            DEBUGMSGTL(("dtlsudp",
                        "dropping unsolicited datagram on client transport\n"));
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
        if (!_dtls_is_client_hello(buf, rc)) {
            DEBUGMSGTL(("dtlsudp",
                        "dropping non-ClientHello datagram (%d bytes) from unknown peer\n",
                        rc));
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
#ifdef NETSNMP_DTLS_USE_LISTEN
        {
            SSL *accepted_ssl = NULL;
            int  listen_rc;

            listen_rc = _dtlsudp_stateless_listen(t, &addr_pair, buf, rc,
                                                  &accepted_ssl);
            if (listen_rc <= 0) {
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                return 0;
            }
            cachep = start_new_cached_connection(t, &addr_pair.remote_addr,
                                                 WE_ARE_SERVER, accepted_ssl);
            if (NULL == cachep) {
                SSL_free(accepted_ssl);
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                return 0;
            }
            memcpy(cachep->ch_random, (const unsigned char *)buf + 27,
                   sizeof(cachep->ch_random));
            cachep->has_ch_random = 1;
            if (stale_pend_cachep) {
                bio_cache *entry;

                for (entry = biocache; entry; entry = entry->next) {
                    if (entry == stale_pend_cachep &&
                        entry->session_id == stale_pend_session_id) {
                        remove_and_free_bio_cache(stale_pend_cachep);
                        break;
                    }
                }
            }
            already_fed = 1;
        }
#else
        cachep = start_new_cached_connection(t, &addr_pair.remote_addr,
                                             WE_ARE_SERVER, NULL);
        if (NULL == cachep) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
#endif
    } else {
        DEBUGMSGT(("9:dtlsudp:bio_cache:found", "%p\n", cachep));
    }
    if (!(cachep->flags & NETSNMP_BIO_AUTHENTICATED))
        _netsnmp_bio_cache_set_local(cachep, &addr_pair);
    tlsdata = cachep->tlsdata;
    if (NULL == tlsdata->ssl) {
        /*
         * this happens when the server starts but doesn't have an
         * identity and a client connects...
         */
        snmp_log(LOG_ERR,
                 "DTLSUDP: missing tlsdata!\n");
        /*snmp_increment_statistic( XXX-rks ??? );*/
        remove_and_free_bio_cache(cachep);
        if (_dtlsudp_is_server_transport(t)) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
        return -1;
    }

    /* Implementation notes:
       - we use the t->data memory pointer as the session ID
       - the transport domain is already the correct type if we got here
       - if we don't have a session yet (eg, no tmSessionID from the
         specs) then we create one automatically here.
    */

    /*
     * Write the received buffer to the memory-based input BIO unless
     * DTLSv1_listen() already consumed it into the handed-off SSL object.
     */
    if (!already_fed && BIO_write(cachep->read_bio, buf, rc) != rc) {
        /*
         * Drop the datagram. DTLS retransmits handshake messages and SNMP
         * applications retry requests.
         */
        DEBUGMSGTL(("dtlsudp", "failed to pass %d bytes to OpenSSL\n", rc));
        if (_dtlsudp_is_server_transport(t)) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
        return -1;
    }

    /* RFC5953: section 5.1, step 3:
       3)  The incomingMessage and incomingMessageLength are assigned values
           from the (D)TLS processing.
     */
    /* Implementation notes:
       + rc = incomingMessageLength
       + buf = IncomingMessage
    */

    /* XXX: in Wes' other example we do a SSL_pending() call
       too to ensure we're ready to read...  it's possible
       that buffered stuff in openssl won't be caught by the
       net-snmp select loop because it's already been pulled
       out; need to deal with this) */
    ERR_clear_error();
    rc = SSL_read(tlsdata->ssl, buf, size);
    MAKE_MEM_DEFINED(&rc, sizeof(rc));
    if (rc > 0)
        MAKE_MEM_DEFINED(buf, rc);

    /*
     * moved netsnmp_openssl_null_checks to netsnmp_tlsbase_wrapup_recv.
     * currently netsnmp_tlsbase_wrapup_recv is where we check for
     * algorithm compliance, but we (sometimes) know the algorithms
     * at this point, so we could bail earlier (here)...
     */

    while (rc == -1) {
        int bytesout;

        errnum = SSL_get_error(tlsdata->ssl, rc);

        /* don't treat want_read/write errors as real errors */
        if (errnum != SSL_ERROR_WANT_READ &&
            errnum != SSL_ERROR_WANT_WRITE) {
            break;
        }

        /* check to see if we have outgoing DTLS packets to send */
        /* (SSL_read could have created DTLS control packets) */ 
        bytesout = _netsnmp_send_queued_dtls_pkts(t, cachep);

        /* If want_read/write but failed to actually send
           anything then we need to wait for the other side,
           so quit */
        if (bytesout <= 0)
            break;

        /* retry reading */
        DEBUGMSGTL(("9:dtlsudp", "recalling ssl_read\n")); 
        ERR_clear_error();
        rc = SSL_read(tlsdata->ssl, buf, size);
        MAKE_MEM_DEFINED(&rc, sizeof(rc));
        if (rc > 0)
            MAKE_MEM_DEFINED(buf, rc);
    }

    if (rc == -1) {
        DEBUGMSGTL(("9:dtlsudp", "no decoded data from dtls\n"));

        if (errnum == SSL_ERROR_WANT_READ || errnum == SSL_ERROR_WANT_WRITE) {
            DEBUGMSGTL(("9:dtlsudp", "ssl error want read/write\n"));

            if (_dtlsudp_is_server_cache(cachep) &&
                !(cachep->flags & NETSNMP_BIO_AUTHENTICATED) &&
                SSL_is_init_finished(tlsdata->ssl)) {
                if (_dtlsudp_authenticate_server_cache(t, cachep,
                                                       &addr_pair) < 0) {
                    t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                    return 0;
                }
            } else if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) &&
                       !(tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED) &&
                       SSL_is_init_finished(tlsdata->ssl)) {
                if (_dtlsudp_verify_client_cache(t, cachep) < 0)
                    return -1;
            }

            /* see if we have buffered write date to send out first */
            if (cachep->write_cache &&
                _netsnmp_bio_try_and_write_buffered(t, cachep) ==
                SNMPERR_ABORT) {
                if (_dtlsudp_is_server_transport(t)) {
                    t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                    return 0;
                }
                return -1;
            }

            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            rc = 0;
        } else {
            int log_err = 1;

            if (_dtlsudp_is_server_cache(cachep) &&
                !(cachep->flags & NETSNMP_BIO_AUTHENTICATED)) {
#ifdef SSL_R_COOKIE_MISMATCH
                {
                    unsigned long ssl_err = ERR_peek_error();

                    if (ERR_GET_LIB(ssl_err) == ERR_LIB_SSL &&
                        ERR_GET_REASON(ssl_err) == SSL_R_COOKIE_MISMATCH)
                        log_err = 0;
                }
#endif
                if (log_err)
                    log_err =
                        netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS);
            }
            if (log_err) {
                _openssl_log_error(rc, tlsdata->ssl, "SSL_read");
            } else {
                DEBUGMSGTL(("dtlsudp",
                            "unauthenticated SSL_read error %d; dropping session\n",
                            errnum));
                ERR_clear_error();
            }
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
            if (_dtlsudp_is_server_transport(t)) {
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                rc = 0;
            }
        }
        return rc;
    }

    DEBUGMSGTL(("dtlsudp", "received %d decoded bytes from dtls\n", rc));

    if (0 == rc) {
        errnum = SSL_get_error(tlsdata->ssl, rc);
        if ((SSL_get_shutdown(tlsdata->ssl) & SSL_RECEIVED_SHUTDOWN) ||
            errnum == SSL_ERROR_ZERO_RETURN) {
            DEBUGMSGTL(("dtlsudp", "peer disconnected\n"));
            cachep->flags |= NETSNMP_BIO_DISCONNECTED;
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
        } else if (errnum != SSL_ERROR_NONE &&
                   errnum != SSL_ERROR_WANT_READ &&
                   errnum != SSL_ERROR_WANT_WRITE) {
            if (!_dtlsudp_is_server_cache(cachep) ||
                (cachep->flags & NETSNMP_BIO_AUTHENTICATED) ||
                netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS)) {
                _openssl_log_error(rc, tlsdata->ssl, "SSL_read");
            } else {
                DEBUGMSGTL(("dtlsudp",
                            "unauthenticated SSL_read error %d; dropping session\n",
                            errnum));
                ERR_clear_error();
            }
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
            if (!_dtlsudp_is_server_transport(t))
                return -1;
        } else if (_dtlsudp_is_server_cache(cachep) &&
                   !(cachep->flags & NETSNMP_BIO_AUTHENTICATED) &&
                   SSL_is_init_finished(tlsdata->ssl)) {
            (void)_dtlsudp_authenticate_server_cache(t, cachep, &addr_pair);
        } else if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) &&
                   !(tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED) &&
                   SSL_is_init_finished(tlsdata->ssl)) {
            if (_dtlsudp_verify_client_cache(t, cachep) < 0)
                return -1;
        }
        t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
        return rc;
    }
    if (!(cachep->flags & NETSNMP_BIO_CONNECTED))
        DEBUGMSGTL(("dtlsudp", "connection established using %s\n",
                    SSL_get_version(tlsdata->ssl)));
    cachep->flags |= NETSNMP_BIO_CONNECTED;

    /* Until we've locally assured ourselves that all is well in
       certificate-verification-land we need to be prepared to stop
       here and ensure all our required checks have been done. */ 
    if (0 == (tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED)) {
        if (tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) {
            if (_dtlsudp_verify_client_cache(t, cachep) <= 0)
                return -1;
        } else {
            if (_dtlsudp_authenticate_server_cache(t, cachep, &addr_pair) <= 0) {
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                return 0;
            }
        }
    } else if (_dtlsudp_is_server_cache(cachep) &&
               !(cachep->flags & NETSNMP_BIO_AUTHENTICATED)) {
        if (_dtlsudp_authenticate_server_cache(t, cachep, &addr_pair) <= 0) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
    }

    if (rc > 0)
        cachep->msgnum++;

    if (BIO_ctrl_pending(cachep->write_bio) > 0) {
        _netsnmp_send_queued_dtls_pkts(t, cachep);
    }

    DEBUGIF ("9:dtlsudp") {
        char *str =
            t->base_transport->f_fmtaddr(t, &addr_pair,
                                         sizeof(netsnmp_indexed_addr_pair));
        DEBUGMSGTL(("9:dtlsudp",
                    "recvfrom fd %" NETSNMP_FMT_SKT " got %d bytes (from %s)\n",
                    t->sock, rc, str));
        free(str);
    }

    /* see if we have buffered write date to send out first */
    if (cachep->write_cache) {
        if (SNMPERR_ABORT ==
            _netsnmp_bio_try_and_write_buffered(t, cachep)) {
            if (_dtlsudp_is_server_transport(t)) {
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                return 0;
            }
            return -1;
        }
    }

    /* Allocate tmStateRef only once decoded application data is ready */
    tmStateRef = SNMP_MALLOC_TYPEDEF(netsnmp_tmStateReference);
    if (tmStateRef == NULL) {
        if (_dtlsudp_is_server_transport(t)) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
        return -1;
    }

    memcpy(tmStateRef->transportDomain,
           netsnmpDTLSUDPDomain, sizeof(netsnmpDTLSUDPDomain[0]) *
           netsnmpDTLSUDPDomain_len);
    tmStateRef->transportDomainLen = netsnmpDTLSUDPDomain_len;
    tmStateRef->addresses = addr_pair;
    tmStateRef->have_addresses = 1;

    if (netsnmp_tlsbase_wrapup_recv(tmStateRef, tlsdata, opaque, olength) !=
        SNMPERR_SUCCESS) {
        _dtlsudp_shutdown_and_free_cache(t, cachep);
        if (_dtlsudp_is_server_transport(t)) {
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            return 0;
        }
        return SNMPERR_GENERR;
    }
    memcpy(tmStateRef->sessionID, &cachep->session_id,
           sizeof(cachep->session_id));

    _netsnmp_bio_cache_set_local(cachep, &addr_pair);
    netsnmp_get_monotonic_clock(&cachep->last_active);

    /* RFC5953: section 5.1, step 4:
       4)  The TLS Transport Model passes the transportDomain,
           transportAddress, incomingMessage, and incomingMessageLength to
           the Dispatcher using the receiveMessage ASI:

          statusInformation =
          receiveMessage(
          IN   transportDomain     -- snmpTLSTCPDomain or snmpDTLSUDPDomain,
          IN   transportAddress    -- address for the received message
          IN   incomingMessage        -- the whole SNMP message from (D)TLS
          IN   incomingMessageLength  -- the length of the SNMP message
          IN   tmStateReference    -- transport info
           )
    */
    /* Implementation notes: those parameters are all passed outward
       using the functions arguments and the return code below (the length) */

    return rc;
}



/*
 * A server releases sessions that have been idle for
 * NETSNMP_DTLS_IDLE_TIMEOUT_SEC seconds and silently drops data that is
 * received from unknown peers. Since the close_notify alert a server sends
 * when it releases a session may get lost, close client sessions that have
 * been idle for a long time such that a new handshake is started.
 */
static void
_dtlsudp_close_idle_client_session(netsnmp_transport *t,
                                   const netsnmp_sockaddr_storage *remote_addr)
{
    bio_cache      *cachep = find_bio_cache(t, remote_addr);
    struct timeval  now;

    if (!cachep || _dtlsudp_is_server_cache(cachep) ||
        !cachep->tlsdata || !cachep->tlsdata->ssl ||
        cachep->write_cache_len > 0)
        return;
    netsnmp_get_monotonic_clock(&now);
    if (_dtlsudp_elapsed_sec(&cachep->last_active, &now) <
        NETSNMP_DTLS_CLIENT_IDLE_TIMEOUT_SEC)
        return;
    DEBUGMSGTL(("dtlsudp:cache", "closing idle client bio_cache %p\n",
                cachep));
    _dtlsudp_shutdown_and_free_cache(t, cachep);
}

static int
netsnmp_dtlsudp_send(netsnmp_transport *t, const void *buf, int size,
                     void **opaque, int *olength)
{
    int rc = -1;
    const netsnmp_indexed_addr_pair *addr_pair = NULL;
    bio_cache *cachep = NULL;
    const netsnmp_tmStateReference *tmStateRef = NULL;
    _netsnmpTLSBaseData *tlsdata = NULL;
    
    DEBUGTRACETOK("9:dtlsudp");
    DEBUGMSGTL(("dtlsudp", "sending %d bytes\n", size));

    if (!t || !NETSNMP_IS_VALID_SOCKET(t->sock)) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCACHES);
        snmp_log(LOG_ERR, "invalid netsnmp_dtlsudp_send usage\n");
        return -1;
    }

    /* determine remote addresses */
    addr_pair = _extract_addr_pair(t, opaque ? *opaque : NULL,
                                   olength ? *olength : 0);
    if (NULL == addr_pair) {
      /* RFC5953: section 5.2, step 1:
       1)  If tmStateReference does not refer to a cache containing values
           for tmTransportDomain, tmTransportAddress, tmSecurityName,
           tmRequestedSecurityLevel, and tmSameSecurity, then increment the
           snmpTlstmSessionInvalidCaches counter, discard the message, and
           return the error indication in the statusInformation.  Processing
           of this message stops.
      */
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCACHES);
        snmp_log(LOG_ERR, "dtlsudp_send: can't get address to send to\n");
        return -1;
    }

    /* RFC5953: section 5.2, step 2:
       2)  Extract the tmSessionID, tmTransportDomain, tmTransportAddress,
           tmSecurityName, tmRequestedSecurityLevel, and tmSameSecurity
           values from the tmStateReference.  Note: The tmSessionID value
           may be undefined if no session exists yet over which the message
           can be sent.
    */
    /* Implementation notes:
       - we use the t->data memory pointer as the session ID
       - the transport domain is already the correct type if we got here
       - if we don't have a session yet (eg, no tmSessionID from the
         specs) then we create one automatically here.
    */
    if (opaque != NULL && *opaque != NULL &&
        olength != NULL && *olength == sizeof(netsnmp_tmStateReference))
        tmStateRef = *opaque;


    /* RFC5953: section 5.2, step 3:
       3)  If tmSameSecurity is true and either tmSessionID is undefined or
           refers to a session that is no longer open then increment the
           snmpTlstmSessionNoSessions counter, discard the message and
           return the error indication in the statusInformation.  Processing
           of this message stops.
    */
    /* RFC5953: section 5.2, step 4:
       4)  If tmSameSecurity is false and tmSessionID refers to a session
           that is no longer available then an implementation SHOULD open a
           new session using the openSession() ASI (described in greater
           detail in step 5b).  Instead of opening a new session an
           implementation MAY return a snmpTlstmSessionNoSessions error to
           the calling module and stop processing of the message.
    */
    /* Implementation Notes:
       - We would never get here if the sessionID was different.  We
         tie packets directly to the transport object and it could
         never be sent back over a different transport, which is what
         the above text is trying to prevent.
       - Auto-connections are handled higher in the Net-SNMP library stack
     */

    /* RFC5953: section 5.2, step 5:
       5)  If tmSessionID is undefined, then use tmTransportDomain,
           tmTransportAddress, tmSecurityName and tmRequestedSecurityLevel
           to see if there is a corresponding entry in the LCD suitable to
           send the message over.

           5a)  If there is a corresponding LCD entry, then this session
                will be used to send the message.

           5b)  If there is no corresponding LCD entry, then open a session
                using the openSession() ASI (discussed further in
                Section 5.3.1).  Implementations MAY wish to offer message
                buffering to prevent redundant openSession() calls for the
                same cache entry.  If an error is returned from
                openSession(), then discard the message, discard the
                tmStateReference, increment the snmpTlstmSessionOpenErrors,
                return an error indication to the calling module and stop
                processing of the message.
    */

    if (!_dtlsudp_is_server_transport(t))
        _dtlsudp_close_idle_client_session(t, &addr_pair->remote_addr);

    /* we're always a client if we're sending to something unknown yet */
    if (_dtlsudp_is_server_transport(t)) {
        cachep = find_bio_cache(t, &addr_pair->remote_addr);
        if (NULL == cachep || !(cachep->flags & NETSNMP_BIO_AUTHENTICATED) ||
            (tmStateRef &&
             tmStateRef->sameSecurity == NETSNMP_TM_USE_SAME_SECURITY &&
             memcmp(tmStateRef->sessionID, &cachep->session_id,
                    sizeof(cachep->session_id)) != 0)) {
            snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONNOSESSIONS);
            DEBUGMSGTL(("dtlsudp",
                        "dtlsudp_send: no matching authenticated server session for peer\n"));
            return -1;
        }
    } else if (NULL ==
        (cachep = find_or_create_bio_cache(t, &addr_pair->remote_addr,
                                           WE_ARE_CLIENT))) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        return -1;
    }
    _netsnmp_bio_cache_set_local(cachep, addr_pair);

    tlsdata = cachep->tlsdata;
    if (NULL == tlsdata || NULL == tlsdata->ssl) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONNOSESSIONS);
        snmp_log(LOG_ERR, "bad tls data or ssl ptr in netsnmp_dtlsudp_send\n");
        remove_and_free_bio_cache(cachep);
        return -1;
    }
        
    if (!tlsdata->securityName && tmStateRef &&
	tmStateRef->securityNameLen > 0) {
        tlsdata->securityName = strdup(tmStateRef->securityName);
    }

    /* see if we have previous outgoing data to send */
    if (cachep->write_cache) {
        int wrc = _netsnmp_bio_try_and_write_buffered(t, cachep);

        if (wrc == SNMPERR_ABORT)
            return -1;
        if (wrc == SNMPERR_GENERR) {
            /* we still have data that can't get out in the buffer */

            DEBUGIF ("9:dtlsudp") {
                char *str = t->base_transport->f_fmtaddr(t, addr_pair,
                                            sizeof(netsnmp_indexed_addr_pair));
                DEBUGMSGTL(("9:dtlsudp",
                            "cached %d bytes for %s on fd %" NETSNMP_FMT_SKT "\n",
                            size, str, t->sock));
                free(str);
            }

            /* add the new data to the end of the existing cache */
            if (_netsnmp_add_buffered_data(cachep, buf, size) !=
                SNMPERR_SUCCESS) {
                /* XXX: free and close */
            }
            return -1;
        }
    }

    if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) &&
        !(tlsdata->flags & NETSNMP_TLSBASE_CERT_FP_VERIFIED)) {
        int hrc = _dtlsudp_drive_client_handshake(t, cachep);

        if (hrc < 0)
            return -1;
        if (hrc == 0) {
            DEBUGMSGTL(("9:dtlsudp",
                        "cached %d bytes for fd %" NETSNMP_FMT_SKT "\n", size,
                        t->sock));
            if (_netsnmp_add_buffered_data(cachep, buf, size) !=
                SNMPERR_SUCCESS)
                return -1;
            return _netsnmp_send_dtls_bio_data(t, cachep, &cachep->sas.sa);
        }
    }

    DEBUGIF ("9:dtlsudp") {
        char *str = t->base_transport->f_fmtaddr(t, addr_pair,
                                        sizeof(netsnmp_indexed_addr_pair));
        DEBUGMSGTL(("9:dtlsudp",
                    "send %d bytes to %s on fd %" NETSNMP_FMT_SKT "\n",
                    size, str, t->sock));
        free(str);
    }

    /* RFC5953: section 5.2, step 6:
       6)  Using either the session indicated by the tmSessionID if there
           was one or the session resulting from a previous step (4 or 5),
           pass the outgoingMessage to (D)TLS for encapsulation and
           transmission.
    */
    ERR_clear_error();
    rc = SSL_write(tlsdata->ssl, buf, size);

    while (rc <= 0 && (rc < 0 || size > 0)) {
        int bytesout;
        int errnum = SSL_get_error(tlsdata->ssl, rc);

        /* don't treat want_read/write errors as real errors */
        if (errnum != SSL_ERROR_WANT_READ &&
            errnum != SSL_ERROR_WANT_WRITE) {
            DEBUGMSGTL(("dtlsudp", "ssl_write error\n"));
            _openssl_log_error(rc, tlsdata->ssl, "SSL_write");
            if (BIO_ctrl_pending(cachep->write_bio) > 0)
                _netsnmp_send_queued_dtls_pkts(t, cachep);
            remove_and_free_bio_cache(cachep);
            return -1;
        }

        /* check to see if we have outgoing DTLS packets to send */
        /* (SSL_read could have created DTLS control packets) */ 
        bytesout = _netsnmp_send_queued_dtls_pkts(t, cachep);

        /* If want_read/write but failed to actually send
           anything then we need to wait for the other side,
           so quit */
        if (bytesout <= 0) {
            /* We need more data written to or read from the socket
               but we're failing to do so and need to wait till the
               socket is ready again; unfortunately this means we need
               to buffer the SNMP data temporarily in the mean time */

            DEBUGMSGTL(("9:dtlsudp",
                        "cached %d bytes for fd %" NETSNMP_FMT_SKT "\n", size,
                        t->sock));

            /* remember the packet */
            if (_netsnmp_add_buffered_data(cachep, buf, size) !=
                SNMPERR_SUCCESS) {

                /* XXX: free and close */
                return -1;
            }

            /* exit out of the loop until we get called again from
               socket data */ 
            break;
        }
        DEBUGMSGTL(("9:dtlsudp", "recalling ssl_write\n")); 
        ERR_clear_error();
        rc = SSL_write(tlsdata->ssl, buf, size);
    }

    if (rc > 0) {
        cachep->msgnum++;
        netsnmp_get_monotonic_clock(&cachep->last_active);
    }

    /* for memory bios, we now read from openssl's write buffer (ie,
       the packet to go out) and send it out the udp port manually */
    return _netsnmp_send_dtls_bio_data(t, cachep, &cachep->sas.sa);
}



/*
 * Wait at most @usec microseconds until @sock becomes readable. Uses a large
 * file descriptor set such that sockets >= FD_SETSIZE are supported.
 */
static int
_dtlsudp_wait_readable(NETSNMP_SOCKET sock, long usec)
{
    netsnmp_large_fd_set readfs;
    struct timeval  tv;
    int             rc;

    if (!NETSNMP_IS_VALID_SOCKET(sock))
        return -1;

    netsnmp_large_fd_set_init(&readfs, FD_SETSIZE);
    NETSNMP_LARGE_FD_ZERO(&readfs);
    NETSNMP_LARGE_FD_SET(sock, &readfs);
    tv.tv_sec = 0;
    tv.tv_usec = usec;
#if defined(WIN32) && !defined(cygwin)
    rc = netsnmp_large_fd_set_select(0, &readfs, NULL, NULL, &tv);
#else
    rc = netsnmp_large_fd_set_select(sock + 1, &readfs, NULL, NULL, &tv);
#endif
    netsnmp_large_fd_set_cleanup(&readfs);
    return rc;
}

static int
netsnmp_dtlsudp_close(netsnmp_transport *t)
{
    /* XXX: issue a proper dtls closure notification(s) */

    bio_cache *cachep = NULL;
    _netsnmpTLSBaseData *tlsbase = NULL;
    int write_failed = 0;
    int rc;

    DEBUGTRACETOK("9:dtlsudp");

    DEBUGMSGTL(("dtlsudp:close", "closing dtlsudp transport %p\n", t));

    if (!t)
        return -1;

    /* RFC5953: section 5.4, step 1:
        1)  Increment either the snmpTlstmSessionClientCloses or the
            snmpTlstmSessionServerCloses counter as appropriate.
    */
    if (NETSNMP_IS_VALID_SOCKET(t->sock) || t->data != NULL) {
        if (_dtlsudp_is_server_transport(t))
            snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONSERVERCLOSES);
        else
            snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONCLIENTCLOSES);
    }

    /* RFC5953: section 5.4, step 2:
        2)  Look up the session using the tmSessionID.
    */
    /* Implementation notes:
       + Our session id is stored as the t->data pointer
    */
    if (NULL != t->data && t->data_length == sizeof(_netsnmpTLSBaseData)) {
        tlsbase = t->data;

        if (tlsbase->addr) {
            DEBUGIF("dtlsudp:close") {
                char *addr_str =
                    _dtlsudp_fmt_sockaddr(&tlsbase->addr->remote_addr);
                DEBUGMSGTL(("dtlsudp:close",
                            "netsnmp_dtlsudp_close: searching cache for %s\n",
                            addr_str ? addr_str : "unknown"));
                free(addr_str);
            }
            cachep = find_bio_cache(t, &tlsbase->addr->remote_addr);
        }
    }

    /* RFC5953: section 5.4, step 3:
        3)  If there is no open session associated with the tmSessionID, then
            closeSession processing is completed.
    */
    if (NULL == cachep) {
        bio_cache *entry, *next;

        /* Release all server-side bio_cache entries belonging to this transport */
        for (entry = biocache; entry; entry = next) {
            next = entry->next;
            if (entry->t == t)
                _dtlsudp_shutdown_and_free_cache(t, entry);
        }
        if (tlsbase) {
            netsnmp_tlsbase_free_tlsdata(tlsbase);
            t->data = NULL;
            t->data_length = 0;
        }
        return netsnmp_socketbase_close(t);
    }

    /* if we have any remaining packets to send, try to send them */
    if (cachep->write_cache_len > 0) {
        int allow_blocking_drain = dtlsudp_shutting_down ||
            !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                    NETSNMP_DS_LIB_NO_BLOCKING_CLOSE);
        int i = 0, j;
        char buf[8192];
        int rc;
        void *opaque = NULL;
        int opaque_len = 0;
 
        DEBUGMSGTL(("dtlsudp:close",
		    "%" NETSNMP_PRIz "d bytes remain in write_cache\n",
                    cachep->write_cache_len));
 
        /*
         * if negotiations have completed and we've received data, try and
         * send any queued packets.
         */
        if (1) {
            /* make configurable:
               - do this at all?
               - retries
               - timeout
            */
            for (i = 0; i < 6 && cachep && cachep->write_cache_len != 0; ++i) {

                /* first see if we can send out what we have */
                if (_netsnmp_bio_try_and_write_buffered(t, cachep) ==
                    SNMPERR_ABORT) {
                    cachep = NULL;
                    break;
                }
                if (cachep->write_cache_len == 0)
                    break;
 
                /* if we've failed that, we probably need to wait for packets */
                rc = _dtlsudp_wait_readable(t->sock,
                                            allow_blocking_drain ? 50000 : 0);
                /*
                 * A DTLS handshake flight may consist of multiple datagrams.
                 * Process all datagrams that have already been received.
                 */
                for (j = 0; rc > 0 && j < 64; j++) {
                    /* junk recv for catching negotiations still in play */
                    opaque_len = 0;
                    rc = netsnmp_dtlsudp_recv(t, buf, sizeof(buf),
                                              &opaque, &opaque_len);
                    DEBUGMSGTL(("dtlsudp:close",
                                "netsnmp_dtlsudp_recv() returned %d\n", rc));
                    SNMP_FREE(opaque);
                    /* netsnmp_dtlsudp_recv() may have freed cachep on shutdown/error */
                    cachep = find_bio_cache(t, &tlsbase->addr->remote_addr);
                    if (!cachep || rc < 0)
                        break;
                    rc = _dtlsudp_wait_readable(t->sock, 0);
                }
                if (!allow_blocking_drain)
                    break;
            } /* for loop */

            /* the handshake may have completed during the last iteration */
            if (cachep && cachep->write_cache_len != 0 &&
                _netsnmp_bio_try_and_write_buffered(t, cachep) ==
                SNMPERR_ABORT)
                cachep = NULL;
        }

        /** dump anything that wasn't sent */
        if (!cachep || cachep->write_cache_len > 0)
            write_failed = 1;
        if (cachep && cachep->write_cache_len > 0) {
            DEBUGMSGTL(("dtlsudp:close",
			"dumping %" NETSNMP_PRIz "d bytes from write_cache\n",
                        cachep->write_cache_len));
            SNMP_FREE(cachep->write_cache);
            cachep->write_cache_len = 0;
        }
    }

    /* RFC5953: section 5.4, step 4:
        4)  Have (D)TLS close the specified connection.  This MUST include
            sending a close_notify TLS Alert to inform the other side that
            session cleanup may be performed.
    */
    if (cachep) {
        DEBUGMSGTL(("dtlsudp:close", "closing SSL socket\n"));
        _dtlsudp_shutdown_and_free_cache(t, cachep);
    }
    {
        bio_cache *entry, *next;

        /* Release any remaining bio_cache entries belonging to this transport */
        for (entry = biocache; entry; entry = next) {
            next = entry->next;
            if (entry->t == t)
                _dtlsudp_shutdown_and_free_cache(t, entry);
        }
    }
    if (tlsbase) {
        netsnmp_tlsbase_free_tlsdata(tlsbase);
        t->data = NULL;
        t->data_length = 0;
    }
    rc = netsnmp_socketbase_close(t);
    return write_failed ? -1 : rc;
}

static char *
netsnmp_dtlsudp_fmtaddr(netsnmp_transport *t, const void *data, int len,
                        const char *pfx,
                        char *(*fmt_base_addr)(const char *pfx,
                                               netsnmp_transport *t,
                                               const void *data, int len))
{
    const char *label = pfx ? pfx : "DTLSUDP";

    if (t && !data) {
        data = t->data;
        len = t->data_length;
    }

    switch (data ? len : 0) {
    case sizeof(netsnmp_indexed_addr_pair):
    case sizeof(netsnmp_scoped_addr_pair):
        return fmt_base_addr(label, t, data, len);
    case sizeof(netsnmp_tmStateReference): {
        const netsnmp_tmStateReference *r = data;
        const netsnmp_indexed_addr_pair *p = &r->addresses;
        netsnmp_transport *bt = t ? t->base_transport : NULL;

        if (r->have_addresses) {
            return fmt_base_addr(label, t, p, sizeof(*p));
        } else if (bt && t->data_length == sizeof(_netsnmpTLSBaseData)) {
            _netsnmpTLSBaseData *tlsdata = t->data;

            return bt->f_fmtaddr(bt, tlsdata->addr, tlsdata->addr_len);
        } else if (bt) {
            return bt->f_fmtaddr(bt, t->data, t->data_length);
        } else {
            char *buf;

            if (asprintf(&buf, "%s: unknown", label) < 0)
                buf = NULL;
            return buf;
        }
    }
    case sizeof(_netsnmpTLSBaseData): {
        const _netsnmpTLSBaseData *b = data;
        char *buf;

        if (b->addr_string) {
            if (asprintf(&buf, "%s: %s", label, b->addr_string) < 0)
                buf = NULL;
            return buf;
        }
        if (b->addr && fmt_base_addr)
            return fmt_base_addr(label, t, b->addr, b->addr_len);
        if (asprintf(&buf, "%s: unknown", label) < 0)
            buf = NULL;
        return buf;
    }
    case 0: {
        char *buf;

        if (asprintf(&buf, "%s: unknown", label) < 0)
            buf = NULL;
        return buf;
    }
    default: {
        char *buf;

        if (asprintf(&buf, "%s: len %d", label, len) < 0)
            buf = NULL;
        return buf;
    }
    }
}

static char *
netsnmp_dtlsudp4_fmtaddr(netsnmp_transport *t, const void *data, int len)
{
    return netsnmp_dtlsudp_fmtaddr(t, data, len, "DTLSUDP",
                                   netsnmp_ipv4_fmtaddr);
}

/*
 * Open a DTLS-based transport for SNMP.  Local is TRUE if addr is the local
 * address to bind to (i.e. this is a server-type session); otherwise addr is 
 * the remote address to send things to.  
 */

static netsnmp_transport *
_transport_common(netsnmp_transport *t, int local)
{
    char *tmp = NULL;
    int tmp_len;

    DEBUGTRACETOK("9:dtlsudp");

    if (NULL == t)
        return NULL;

    /** save base transport for clients; need in send/recv functions later */
    if (t->data) { /* don't copy data */
        tmp = t->data;
        tmp_len = t->data_length;
        t->data = NULL;
    }
    t->base_transport = netsnmp_transport_copy(t);

    if (tmp) {
        t->data = tmp;
        t->data_length = tmp_len;
    }
    if (NULL == t->base_transport)
        return NULL;
    if (NULL != t->data &&
        (t->data_length == sizeof(netsnmp_indexed_addr_pair) ||
         t->data_length == sizeof(netsnmp_scoped_addr_pair))) {
        _netsnmpTLSBaseData *tlsdata =
            netsnmp_tlsbase_allocate_tlsdata(t, local);
        if (NULL == tlsdata)
            return NULL;
        tlsdata->addr = t->data;
        tlsdata->addr_len = t->data_length;
        t->data = tlsdata;
        t->data_length = sizeof(_netsnmpTLSBaseData);
    } else if (NULL == t->data && local) {
        _netsnmpTLSBaseData *tlsdata =
            netsnmp_tlsbase_allocate_tlsdata(t, local);
        if (NULL == tlsdata)
            return NULL;
        t->data = tlsdata;
        t->data_length = sizeof(_netsnmpTLSBaseData);
    }

    /*
     * Set Domain
     */
    t->domain = netsnmpDTLSUDPDomain;                                     
    t->domain_length = netsnmpDTLSUDPDomain_len;     

    t->f_recv          = netsnmp_dtlsudp_recv;
    t->f_send          = netsnmp_dtlsudp_send;
    t->f_close         = netsnmp_dtlsudp_close;
    t->f_config        = netsnmp_tlsbase_config;
    t->f_setup_session = netsnmp_tlsbase_session_init;
    t->f_fmtaddr       = netsnmp_dtlsudp4_fmtaddr;
    t->f_get_taddr     = netsnmp_ipv4_get_taddr;
    t->flags |= NETSNMP_TRANSPORT_FLAG_TUNNELED;

    return t;
}

#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
static char *
netsnmp_dtlsudp6_fmtaddr(netsnmp_transport *t, const void *data, int len);
#endif

static void
_dtlsudp_set_hostname(netsnmp_transport *t, const char *str)
{
    _netsnmpTLSBaseData *tlsdata;
    char buf[SPRINT_MAX_LEN];
    const char *cp;

    if (!t || !t->data || !str)
        return;

    tlsdata = t->data;
    /* search for a : */
    if (NULL != (cp = strrchr(str, ':'))) {
        snprintf(buf, sizeof(buf), "%.*s",
                 (int) SNMP_MIN(cp - str, sizeof(buf) - 1), str);
    } else {
        /* else the entire spec is a host name only */
        strlcpy(buf, str, sizeof(buf));
    }
    tlsdata->their_hostname = strdup(buf);
}

static netsnmp_transport *
_dtlsudp_transport_common_init(netsnmp_transport *t, int local, int is_v6)
{
    netsnmp_transport *t2;

    if (NULL == t)
        return NULL;

    t2 = _transport_common(t, local);
    if (!t2) {
        netsnmp_socketbase_close(t);
        netsnmp_transport_free(t);
        return NULL;
    }

    if (!local && t2->remote && t2->remote_length > 0) {
        /* dtls needs to bind the socket for SSL_write to work */
        if (connect(t2->sock, (const struct sockaddr *)t2->remote,
                    (socklen_t)t2->remote_length) < 0)
            snmp_log(LOG_ERR, "dtls: failed to connect\n");
    }

#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    if (is_v6) {
        /* XXX: Potentially set sock opts here (SO_SNDBUF/SO_RCV_BUF) */
        /* XXX: and buf size */
        t2->f_fmtaddr   = netsnmp_dtlsudp6_fmtaddr;
        t2->f_get_taddr = netsnmp_ipv6_get_taddr;
    }
#else
    (void)is_v6;
#endif

    return t2;
}

netsnmp_transport *
netsnmp_dtlsudp_transport(const struct netsnmp_ep *ep, int local)
{
    DEBUGTRACETOK("dtlsudp");

    return _dtlsudp_transport_common_init(netsnmp_udp_transport(ep, local),
                                          local, 0);
}


#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN

static char *
netsnmp_dtlsudp6_fmtaddr(netsnmp_transport *t, const void *data, int len)
{
    return netsnmp_dtlsudp_fmtaddr(t, data, len, "DTLSUDP6",
                                   netsnmp_ipv6_fmtaddr);
}

/*
 * Open a DTLS-based transport for SNMP.  Local is TRUE if addr is the local
 * address to bind to (i.e. this is a server-type session); otherwise addr is
 * the remote address to send things to.
 */

netsnmp_transport *
netsnmp_dtlsudp6_transport(const struct netsnmp_ep *ep, int local)
{
    DEBUGTRACETOK("dtlsudp");

    return _dtlsudp_transport_common_init(netsnmp_udp6_transport(ep, local),
                                          local, 1);
}
#endif


netsnmp_transport *
netsnmp_dtlsudp_create_tstring(const char *str, int isserver,
                               const char *default_target)
{
    struct netsnmp_ep ep;
    netsnmp_transport *t;

    if (netsnmp_sockaddr_in3(&ep, str, default_target))
        t = netsnmp_dtlsudp_transport(&ep, isserver);
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    else if (netsnmp_sockaddr_in6_3(&ep, str, default_target))
        t = netsnmp_dtlsudp6_transport(&ep, isserver);
#endif
    else
        return NULL;


    /* see if we can extract the remote hostname */
    if (!isserver)
        _dtlsudp_set_hostname(t, str);
    return t;
}

static netsnmp_transport *
netsnmp_dtlsudp_create_tspec(netsnmp_tdomain_spec *tspec)
{
    netsnmp_transport *t;
    int local;

    if (NULL == tspec)
        return NULL;

    local = tspec->flags & NETSNMP_TSPEC_LOCAL;

    t = netsnmp_udp_create_tspec(tspec);
    if (t != NULL) {
        t = _dtlsudp_transport_common_init(t, local, 0);
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    } else if ((t = netsnmp_udp6_create_tspec(tspec)) != NULL) {
        t = _dtlsudp_transport_common_init(t, local, 1);
#endif
    } else {
        return NULL;
    }

    if (t && !local)
        _dtlsudp_set_hostname(t, tspec->target);
    return t;
}


netsnmp_transport *
netsnmp_dtlsudp_create_ostring(const void *o, size_t o_len, int local)
{
    struct netsnmp_ep ep;

    memset(&ep, 0, sizeof(ep));
    if (netsnmp_ipv4_ostring_to_sockaddr(&ep.a.sin, o, o_len))
        return netsnmp_dtlsudp_transport(&ep, local);
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    else if (netsnmp_ipv6_ostring_to_sockaddr(&ep.a.sin6, o, o_len))
        return netsnmp_dtlsudp6_transport(&ep, local);
#endif
    else
        return NULL;
}

static int
_dtlsudp_post_read_config_cb(int majorid, int minorid, void *serverarg,
                             void *clientarg)
{
    (void)majorid;
    (void)minorid;
    (void)serverarg;
    (void)clientarg;
    if (++dtls_config_gen == 0)
        dtls_config_gen = 1;
    return 0;
}

static int
_dtlsudp_pre_shutdown_cb(int majorid, int minorid, void *serverarg,
                         void *clientarg)
{
    (void)majorid;
    (void)minorid;
    (void)serverarg;
    (void)clientarg;
    dtlsudp_shutting_down = 1;
    return 0;
}

static int
_dtlsudp_shutdown_cb(int majorid, int minorid, void *serverarg, void *clientarg)
{
    (void)majorid;
    (void)minorid;
    (void)serverarg;
    (void)clientarg;
    if (dtls_expire_alarm_id != 0) {
        snmp_alarm_unregister(dtls_expire_alarm_id);
        dtls_expire_alarm_id = 0;
    }
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_POST_READ_CONFIG,
                             _dtlsudp_post_read_config_cb, NULL, 1);
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
    _dtlsudp_cleanup_cookie_secrets();
#endif
    return 0;
}

void
netsnmp_dtlsudp_ctor(void)
{
    static const char indexname[] = "_netsnmp_addr_info";
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
    static const char cacheindexname[] = "_netsnmp_bio_cache";
#endif
    static const char *prefixes[] = { "dtlsudp", "dtls"
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
                                      , "dtlsudp6", "dtls6"
#endif
    };
    int i, num_prefixes = sizeof(prefixes) / sizeof(char *);

    DEBUGMSGTL(("dtlsudp", "registering DTLS constructor\n"));

    dtlsudp_shutting_down = 0;

    /* config settings */

    dtlsudpDomain.name = netsnmpDTLSUDPDomain;
    dtlsudpDomain.name_length = netsnmpDTLSUDPDomain_len;
    dtlsudpDomain.prefix = calloc(num_prefixes + 1, sizeof(char *));
    if (!dtlsudpDomain.prefix) {
        snmp_log(LOG_ERR, "calloc() failed - out of memory\n");
        return;
    }
    for (i = 0; i < num_prefixes; ++ i)
        dtlsudpDomain.prefix[i] = prefixes[i];

    dtlsudpDomain.f_create_from_tstring_new = netsnmp_dtlsudp_create_tstring;
    dtlsudpDomain.f_create_from_tspec       = netsnmp_dtlsudp_create_tspec;
    dtlsudpDomain.f_create_from_ostring     = netsnmp_dtlsudp_create_ostring;

    if (openssl_addr_index < 0)
        openssl_addr_index =
            SSL_get_ex_new_index(0, NETSNMP_REMOVE_CONST(void *, indexname),
                                 NULL, NULL, NULL);
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
    if (openssl_cache_index < 0)
        openssl_cache_index =
            SSL_get_ex_new_index(0, NETSNMP_REMOVE_CONST(void *, cacheindexname),
                                 NULL, NULL, NULL);
#endif

    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           _dtlsudp_post_read_config_cb, NULL);
    netsnmp_register_callback(SNMP_CALLBACK_LIBRARY,
                              SNMP_CALLBACK_SHUTDOWN,
                              _dtlsudp_pre_shutdown_cb, NULL,
                              NETSNMP_CALLBACK_HIGHEST_PRIORITY);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_SHUTDOWN,
                           _dtlsudp_shutdown_cb, NULL);

    netsnmp_tdomain_register(&dtlsudpDomain);
}

/*
 * Much of the code below was taken from the OpenSSL example code
 * and is subject to the OpenSSL copyright.
 */
#ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB
#define NETSNMP_COOKIE_SECRET_LENGTH 32
static int cookie_initialized = 0;
static int cookie_prev_valid = 0;
static struct timeval cookie_secret_time;
static struct timeval cookie_prev_time;
static unsigned char cookie_secret[NETSNMP_COOKIE_SECRET_LENGTH];
static unsigned char cookie_secret_prev[NETSNMP_COOKIE_SECRET_LENGTH];

static void
_dtlsudp_cleanup_cookie_secrets(void)
{
    snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    OPENSSL_cleanse(cookie_secret, sizeof(cookie_secret));
    OPENSSL_cleanse(cookie_secret_prev, sizeof(cookie_secret_prev));
    cookie_initialized = 0;
    cookie_prev_valid = 0;
    snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
}

static int
_dtlsudp_ct_memcmp(const unsigned char *a, const unsigned char *b, size_t len)
{
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10002000L
    return CRYPTO_memcmp(a, b, len);
#else
    volatile unsigned char diff = 0;
    size_t          i;

    for (i = 0; i < len; i++)
        diff |= a[i] ^ b[i];
    return diff;
#endif
}

static int
_dtlsudp_compute_cookie(const netsnmp_sockaddr_storage *peer,
                        const unsigned char *secret,
                        unsigned char *result, unsigned int *resultlength)
{
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    unsigned char   buffer[1 + sizeof(struct in6_addr) +
                           sizeof(peer->sin6.sin6_port)
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
                           + sizeof(peer->sin6.sin6_scope_id)
#endif
                          ];
#else
    unsigned char   buffer[1 + sizeof(struct in_addr) +
                           sizeof(peer->sin.sin_port)];
#endif
    unsigned int    length = 0;

    switch (peer->sa.sa_family) {
    case AF_INET:
        buffer[length++] = 4;
        memcpy(buffer + length, &peer->sin.sin_port,
               sizeof(peer->sin.sin_port));
        length += sizeof(peer->sin.sin_port);
        memcpy(buffer + length, &peer->sin.sin_addr, sizeof(struct in_addr));
        length += sizeof(struct in_addr);
        break;
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    case AF_INET6:
        buffer[length++] = 6;
        memcpy(buffer + length, &peer->sin6.sin6_port,
               sizeof(peer->sin6.sin6_port));
        length += sizeof(peer->sin6.sin6_port);
        memcpy(buffer + length, &peer->sin6.sin6_addr, sizeof(struct in6_addr));
        length += sizeof(struct in6_addr);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
        memcpy(buffer + length, &peer->sin6.sin6_scope_id,
               sizeof(peer->sin6.sin6_scope_id));
        length += sizeof(peer->sin6.sin6_scope_id);
#endif
        break;
#endif
    default:
        if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
            snmp_log(LOG_ERR, "dtls cookie: unknown address family %d\n",
                     peer->sa.sa_family);
        return 0;
    }

#ifdef HAVE_EVP_SHA224
    if (!HMAC(EVP_sha256(), secret, NETSNMP_COOKIE_SECRET_LENGTH,
              buffer, length, result, resultlength) ||
#else
    if (!HMAC(EVP_sha1(), secret, NETSNMP_COOKIE_SECRET_LENGTH,
              buffer, length, result, resultlength) ||
#endif
        *resultlength == 0) {
        if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
            snmp_log(LOG_ERR, "dtls: HMAC calculation failed\n");
        return 0;
    }

    return 1;
}

static int
_dtlsudp_get_cookie_secret(unsigned char *secret_out)
{
    struct timeval  now;
    unsigned char   new_secret[NETSNMP_COOKIE_SECRET_LENGTH];
    int64_t         elapsed;
    int             ok = 0;

    netsnmp_get_monotonic_clock(&now);
    snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    if (!cookie_initialized) {
        if (RAND_bytes(cookie_secret, NETSNMP_COOKIE_SECRET_LENGTH) != 1) {
            snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
            if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
                snmp_log(LOG_ERR, "dtls: error setting random cookie secret\n");
            return 0;
        }
        MAKE_MEM_DEFINED(cookie_secret, NETSNMP_COOKIE_SECRET_LENGTH);
        cookie_secret_time = now;
        cookie_prev_valid = 0;
        cookie_initialized = 1;
        memcpy(secret_out, cookie_secret, NETSNMP_COOKIE_SECRET_LENGTH);
        ok = 1;
    } else {
        elapsed = _dtlsudp_elapsed_sec(&cookie_secret_time, &now);
        if (elapsed >= NETSNMP_DTLS_COOKIE_ROTATE_SEC) {
            if (RAND_bytes(new_secret, NETSNMP_COOKIE_SECRET_LENGTH) != 1) {
                snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
                if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
                    snmp_log(LOG_ERR,
                             "dtls: error rotating random cookie secret\n");
                return 0;
            }
            MAKE_MEM_DEFINED(new_secret, NETSNMP_COOKIE_SECRET_LENGTH);
            if (elapsed < 2 * NETSNMP_DTLS_COOKIE_ROTATE_SEC) {
                memcpy(cookie_secret_prev, cookie_secret,
                       NETSNMP_COOKIE_SECRET_LENGTH);
                cookie_prev_time = cookie_secret_time;
                cookie_prev_valid = 1;
            } else {
                OPENSSL_cleanse(cookie_secret_prev, sizeof(cookie_secret_prev));
                cookie_prev_valid = 0;
            }
            memcpy(cookie_secret, new_secret, NETSNMP_COOKIE_SECRET_LENGTH);
            OPENSSL_cleanse(new_secret, sizeof(new_secret));
            cookie_secret_time = now;
        }
        memcpy(secret_out, cookie_secret, NETSNMP_COOKIE_SECRET_LENGTH);
        ok = 1;
    }
    snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    return ok;
}

static int
netsnmp_dtls_gen_cookie(SSL *ssl, unsigned char *cookie,
                        unsigned int *cookie_len)
{
    unsigned char   secret[NETSNMP_COOKIE_SECRET_LENGTH];
    unsigned char   result[EVP_MAX_MD_SIZE];
    unsigned int    resultlength = 0;
    const netsnmp_sockaddr_storage *peer;
    int             ok;

    if (!_dtlsudp_get_cookie_secret(secret))
        return 0;

    DEBUGMSGT(("dtlsudp:cookie", "generating cookie...\n"));

    /* Read peer information */
    peer = openssl_addr_index >= 0 ?
        SSL_get_ex_data(ssl, openssl_addr_index) : NULL;
    if (!peer) {
        OPENSSL_cleanse(secret, sizeof(secret));
        if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
            snmp_log(LOG_ERR, "dtls: failed to get the peer address\n");
        return 0;
    }

    ok = _dtlsudp_compute_cookie(peer, secret, result, &resultlength);
    OPENSSL_cleanse(secret, sizeof(secret));
    if (!ok)
        return 0;
#ifdef DTLS1_COOKIE_LENGTH
    if (resultlength > DTLS1_COOKIE_LENGTH) {
        if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
            snmp_log(LOG_ERR, "dtls: computed cookie length %u exceeds limit\n",
                     resultlength);
        return 0;
    }
#endif

    memcpy(cookie, result, resultlength);
    *cookie_len = resultlength;

    DEBUGMSGT(("9:dtlsudp:cookie", "generated %u byte cookie\n", *cookie_len));

    return 1;
}

static int
netsnmp_dtls_verify_cookie(SSL *ssl,
                           SECOND_APPVERIFY_COOKIE_CB_ARG_QUALIFIER
                           unsigned char *cookie,
                           unsigned int cookie_len)
{
    unsigned char   cur_secret[NETSNMP_COOKIE_SECRET_LENGTH];
    unsigned char   prev_secret[NETSNMP_COOKIE_SECRET_LENGTH];
    unsigned char   result[EVP_MAX_MD_SIZE];
    unsigned int    resultlength = 0;
    struct timeval  now;
    int             have_cur = 0, have_prev = 0;
    int             rc = 0;
    const netsnmp_sockaddr_storage *peer;

    DEBUGMSGT(("9:dtlsudp:cookie", "verifying %u byte cookie\n", cookie_len));

    peer = openssl_addr_index >= 0 ?
        SSL_get_ex_data(ssl, openssl_addr_index) : NULL;
    if (!peer) {
        if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_DTLS_COOKIE))
            snmp_log(LOG_ERR, "dtls: failed to get the peer address\n");
        return 0;
    }

    netsnmp_get_monotonic_clock(&now);
    snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    if (cookie_initialized) {
        if (_dtlsudp_elapsed_sec(&cookie_secret_time, &now) <
            2 * NETSNMP_DTLS_COOKIE_ROTATE_SEC) {
            memcpy(cur_secret, cookie_secret, NETSNMP_COOKIE_SECRET_LENGTH);
            have_cur = 1;
        }
        if (cookie_prev_valid &&
            _dtlsudp_elapsed_sec(&cookie_prev_time, &now) <
            2 * NETSNMP_DTLS_COOKIE_ROTATE_SEC) {
            memcpy(prev_secret, cookie_secret_prev,
                   NETSNMP_COOKIE_SECRET_LENGTH);
            have_prev = 1;
        }
    }
    snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);

    if (have_cur &&
        _dtlsudp_compute_cookie(peer, cur_secret, result, &resultlength)) {
        rc = (cookie_len == resultlength &&
              _dtlsudp_ct_memcmp(result, cookie, resultlength) == 0);
    }
    if (!rc && have_prev &&
        _dtlsudp_compute_cookie(peer, prev_secret, result, &resultlength)) {
        rc = (cookie_len == resultlength &&
              _dtlsudp_ct_memcmp(result, cookie, resultlength) == 0);
    }
    if (have_cur)
        OPENSSL_cleanse(cur_secret, sizeof(cur_secret));
    if (have_prev)
        OPENSSL_cleanse(prev_secret, sizeof(prev_secret));

    if (rc && openssl_cache_index >= 0) {
        bio_cache *cachep = SSL_get_ex_data(ssl, openssl_cache_index);

        if (cachep)
            cachep->flags |= NETSNMP_BIO_COOKIE_VERIFIED;
    }

    DEBUGMSGT(("dtlsudp:cookie", "verify cookie: %d\n", rc));

    return rc;
}
#endif /* #ifdef HAVE_SSL_CTX_SET_COOKIE_GENERATE_CB */

#endif /* HAVE_LIBSSL_DTLS */
