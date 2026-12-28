/* Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 */
/*
 * See the following web pages for useful documentation on this transport:
 * http://www.net-snmp.org/wiki/index.php/TUT:Using_TLS
 * http://www.net-snmp.org/wiki/index.php/Using_DTLS
 */
#include <net-snmp/net-snmp-config.h>

#include <net-snmp/net-snmp-features.h>

netsnmp_feature_require(cert_util);

#include <stdio.h>
#include <sys/types.h>
#include <ctype.h>
#include <errno.h>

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

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#include "../memcheck.h"

#include <net-snmp/types.h>
#include <net-snmp/output_api.h>
#include <net-snmp/config_api.h>
#include <net-snmp/library/snmp_assert.h>
#include <net-snmp/library/snmp_impl.h>
#include <net-snmp/library/large_fd_set.h>
#include <net-snmp/library/snmpIPv4BaseDomain.h>
#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <net-snmp/library/snmpTLSBaseDomain.h>
#include <net-snmp/library/snmpTLSTCPDomain.h>
#include <net-snmp/library/snmpTCPDomain.h>
#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
#include <net-snmp/library/snmpTCPIPv6Domain.h>
#include <net-snmp/library/snmpIPv6BaseDomain.h>
#endif
#include <net-snmp/library/system.h>
#include <net-snmp/library/tools.h>
#include <net-snmp/library/cert_util.h>
#include <net-snmp/library/snmp_openssl.h>
#include <net-snmp/library/callback.h>
#include <net-snmp/library/default_store.h>
#include "snmpIPBaseDomain.h"
#include "snmpTLSBaseDomain.h"

static void
_tlstcp_format_addr_string(_netsnmpTLSBaseData *tlsdata);

#include "openssl/bio.h"
#include "openssl/ssl.h"
#include "openssl/err.h"

#ifndef INADDR_NONE
#define INADDR_NONE	-1
#endif

#define WE_ARE_SERVER 0
#define WE_ARE_CLIENT 1

const oid       netsnmpTLSTCPDomain[] = { TRANSPORT_DOMAIN_TLS_TCP_IP };
size_t          netsnmpTLSTCPDomain_len = OID_LENGTH(netsnmpTLSTCPDomain);

static netsnmp_tdomain tlstcpDomain;
static int tlstcp_shutting_down = 0;

/*
 * Return a string representing the address in data, or else the "far end"
 * address if data is NULL.
 */

static char *
netsnmp_tlstcp_fmtaddr(netsnmp_transport *t, const void *data, int len)
{
    if (t && !data) {
        data = t->data;
        len = t->data_length;
    }

    switch (data ? len : 0) {
    case sizeof(netsnmp_indexed_addr_pair):
#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
        if (t && t->base_transport &&
            t->base_transport->domain == netsnmp_TCPIPv6Domain)
            return netsnmp_ipv6_fmtaddr("TLSTCP", t, data, len);
#endif
        return netsnmp_ipv4_fmtaddr("TLSTCP", t, data, len);
    case sizeof(netsnmp_tmStateReference): {
        const netsnmp_tmStateReference *r = data;
        const netsnmp_indexed_addr_pair *p = &r->addresses;

#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
        if (t && t->base_transport &&
            t->base_transport->domain == netsnmp_TCPIPv6Domain)
            return netsnmp_ipv6_fmtaddr("TLSTCP", t, p, sizeof(*p));
#endif
        return netsnmp_ipv4_fmtaddr("TLSTCP", t, p, sizeof(*p));
    }
    case sizeof(_netsnmpTLSBaseData): {
        const _netsnmpTLSBaseData *b = data;
        char *buf;

        if (asprintf(&buf, "TLSTCP: %s", b->addr_string) < 0)
            buf = NULL;
        return buf;
    }
    case 0:
        return strdup("TLSTCP: unknown");
    default: {
        char *buf;

        if (asprintf(&buf, "TLSTCP: len %d", len) < 0)
            buf = NULL;
        return buf;
    }
    }
}

static void
_tlstcp_sync_socks(netsnmp_transport *t)
{
    if (t && t->base_transport && t->base_transport->sock != t->sock) {
        DEBUGMSGTL(("tlstcp", "Syncing sockets: base %" NETSNMP_FMT_SKT " -> main %" NETSNMP_FMT_SKT "\n",
                    t->base_transport->sock, t->sock));
        t->base_transport->sock = t->sock;
    }
}

static void netsnmp_tlstcp_get_taddr(struct netsnmp_transport_s *t,
                                     void **addr, size_t *addr_len)
{
    *addr_len = t->remote_length;
    *addr = netsnmp_memdup(t->remote, *addr_len);
}

/*
 * You can write something into opaque that will subsequently get passed back
 * to your send function if you like.  For instance, you might want to
 * remember where a PDU came from, so that you can send a reply there...
 */

static int
netsnmp_tlstcp_copy(const netsnmp_transport *oldt, netsnmp_transport *newt)
{
    const _netsnmpTLSBaseData *oldtlsdata =
        (const _netsnmpTLSBaseData *) oldt->data;
    _netsnmpTLSBaseData *newtlsdata = (_netsnmpTLSBaseData *) newt->data;

    if (!oldtlsdata || !newtlsdata)
        return -1;

    memset(newtlsdata, 0, sizeof(*newtlsdata));
    newtlsdata->flags = oldtlsdata->flags;

    if (oldtlsdata->addr_string &&
        !(newtlsdata->addr_string = strdup(oldtlsdata->addr_string)))
        goto err;
    if (oldtlsdata->securityName &&
        !(newtlsdata->securityName = strdup(oldtlsdata->securityName)))
        goto err;
    if (oldtlsdata->our_identity &&
        !(newtlsdata->our_identity = strdup(oldtlsdata->our_identity)))
        goto err;
    if (oldtlsdata->their_identity &&
        !(newtlsdata->their_identity = strdup(oldtlsdata->their_identity)))
        goto err;
    if (oldtlsdata->their_fingerprint &&
        !(newtlsdata->their_fingerprint = strdup(oldtlsdata->their_fingerprint)))
        goto err;
    if (oldtlsdata->their_hostname &&
        !(newtlsdata->their_hostname = strdup(oldtlsdata->their_hostname)))
        goto err;
    if (oldtlsdata->trust_cert &&
        !(newtlsdata->trust_cert = strdup(oldtlsdata->trust_cert)))
        goto err;
    if (oldtlsdata->addr) {
        newtlsdata->addr = netsnmp_memdup(oldtlsdata->addr,
                                          sizeof(*oldtlsdata->addr));
        if (!newtlsdata->addr)
            goto err;
        newtlsdata->addr_len = sizeof(*newtlsdata->addr);
    }

    if (oldt->flags & NETSNMP_TRANSPORT_FLAG_LISTEN) {
        _netsnmp_verify_info *verify_info;
        BIO *read_bio, *write_bio;
        SSL *ssl;

        if (!oldtlsdata->ssl_context) {
            snmp_log(LOG_ERR, "TLSTCP: missing SSL_CTX on listener\n");
            goto err;
        }

        ssl = SSL_new(oldtlsdata->ssl_context);
        if (!ssl) {
            snmp_log(LOG_ERR,
                     "TLSTCP: Failed to create SSL object for accepted connection\n");
            goto err;
        }

        read_bio = BIO_new(BIO_s_mem());
        write_bio = BIO_new(BIO_s_mem());
        if (!read_bio || !write_bio) {
            snmp_log(LOG_ERR, "TLSTCP: Failed to create memory BIOs\n");
            BIO_free(read_bio);
            BIO_free(write_bio);
            SSL_free(ssl);
            goto err;
        }
        SSL_set_bio(ssl, read_bio, write_bio);
        SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
        SSL_set_read_ahead(ssl, 0);

        verify_info = SNMP_MALLOC_TYPEDEF(_netsnmp_verify_info);
        if (NULL == verify_info) {
            snmp_log(LOG_ERR, "TLSTCP: failed to allocate verify_info\n");
            SSL_free(ssl);
            goto err;
        }
        if (!SSL_set_ex_data(ssl, tls_get_verify_info_index(), verify_info)) {
            snmp_log(LOG_ERR, "TLSTCP: failed to attach verify_info\n");
            SNMP_FREE(verify_info);
            SSL_free(ssl);
            goto err;
        }

        SSL_set_accept_state(ssl);
        newtlsdata->ssl = ssl;
        newtlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_IN_PROGRESS;
        newt->flags &= ~NETSNMP_TRANSPORT_FLAG_AUTHENTICATED;

        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONACCEPTS);
    }

    return 0;

err:
    ERR_clear_error();
    netsnmp_tlsbase_free_tlsdata(newtlsdata);
    newt->data = NULL;
    newt->data_length = 0;
    return -1;
}

static int
_tlstcp_last_sock_err(void)
{
#if defined(WIN32) && !defined(cygwin)
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int
_tlstcp_is_intr(int err)
{
#if defined(WIN32) && !defined(cygwin)
    return err == WSAEINTR;
#else
    return err == EINTR;
#endif
}

static int
_tlstcp_is_wouldblock_or_intr(int err)
{
#if defined(WIN32) && !defined(cygwin)
    return err == WSAEWOULDBLOCK || err == WSAEINTR;
#else
    return err == EAGAIN ||
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        err == EWOULDBLOCK ||
#endif
        err == EINTR;
#endif
}

/*
 * Send all @len bytes over @base_transport, retrying only on EINTR/WSAEINTR.
 * EAGAIN/WSAEWOULDBLOCK is intentionally treated as fatal because transports
 * do not register writefds in the event loop; retrying would busy-spin or
 * stall the single-threaded event loop on a slow peer.
 */
static int
_tlstcp_send_all(netsnmp_transport *base_transport, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int         remaining = len;

    if (!base_transport || !base_transport->f_send)
        return -1;

    while (remaining > 0) {
        int sent =
            base_transport->f_send(base_transport, p, remaining, NULL, NULL);
        if (sent < 0) {
            if (_tlstcp_is_intr(_tlstcp_last_sock_err()))
                continue;
            return -1;
        }
        if (sent == 0)
            return -1;
        p += sent;
        remaining -= sent;
    }
    return len;
}

static int
_tlstcp_socket_send_all(NETSNMP_SOCKET sock, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int         remaining = len;
#ifdef MSG_NOSIGNAL
    const int   flags = MSG_NOSIGNAL;
#else
    const int   flags = 0;
#endif

    while (remaining > 0) {
        int sent = send(sock, p, remaining, flags);
        if (sent < 0) {
            if (_tlstcp_is_intr(_tlstcp_last_sock_err()))
                continue;
            return -1;
        }
        if (sent == 0)
            return -1;
        p += sent;
        remaining -= sent;
    }
    return len;
}

static void
_tlstcp_send_close_notify(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = (_netsnmpTLSBaseData *) t->data;
    SSL *ssl = tlsdata ? tlsdata->ssl : NULL;

    if (!ssl || (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR))
        return;

    ERR_clear_error();
    SSL_shutdown(ssl);
    {
        BIO *write_bio = SSL_get_wbio(ssl);

        if (write_bio) {
            char out_buf[4096];
            int out_bytes;

            while ((out_bytes = BIO_read(write_bio, out_buf,
                                         sizeof(out_buf))) > 0) {
                if (_tlstcp_send_all(t->base_transport, out_buf,
                                     out_bytes) < 0)
                    break;
            }
        }
    }
    ERR_clear_error();
}

static int
_tlstcp_step_handshake(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = (_netsnmpTLSBaseData *) t->data;
    SSL *ssl = tlsdata->ssl;
    BIO *write_bio;
    char out_buf[4096];
    int out_bytes;
    int rc;
    int err = SSL_ERROR_NONE;

    if (!ssl)
        return -1;

    write_bio = SSL_get_wbio(ssl);

    /* SSL_get_error() requires an empty OpenSSL error queue. */
    ERR_clear_error();
    rc = SSL_do_handshake(ssl);
    if (rc <= 0) {
        err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            if (!(tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT)) {
                if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_TLSTCP)) {
                    snmp_log(LOG_ERR, "TLSTCP: Failed SSL_accept\n");
                    _openssl_log_error(rc, ssl, "SSL_do_handshake");
                } else {
                    DEBUGMSGTL(("tlstcp", "TLSTCP: Failed SSL_accept\n"));
                    ERR_clear_error();
                }
            } else {
                snmp_log(LOG_ERR, "tlstcp: failed to ssl_connect\n");
                _openssl_log_error(rc, ssl, "SSL_do_handshake");
            }
        }
    }

    /* Flush any handshake messages or alerts produced */
    if (write_bio) {
        while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) > 0) {
            if (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)
                continue;
            if (_tlstcp_send_all(t->base_transport, out_buf, out_bytes) < 0) {
                if (rc == 1) {
                    tlsdata->flags |= NETSNMP_TLSBASE_PEER_WRITE_ERROR;
                    continue;
                }
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
        }
    }

    if (rc == 1) {
        int vrfy;
        if (tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) {
            vrfy = netsnmp_tlsbase_verify_server_cert(ssl, tlsdata);
            if (vrfy != SNMPERR_SUCCESS) {
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONUNKNOWNSERVERCERTIFICATE);
                snmp_log(LOG_ERR, "tlstcp: failed to verify ssl certificate\n");
                _tlstcp_send_close_notify(t);
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
        } else {
            int no_auth = 0, no_priv = 0;

            vrfy = netsnmp_tlsbase_verify_client_cert(ssl, tlsdata);
            if (vrfy != SNMPERR_SUCCESS) {
                if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_TLSTCP)) {
                    snmp_log(LOG_ERR, "TLSTCP: Failed checking client certificate\n");
                    snmp_log(LOG_ERR, "TLSTCP: Failed SSL_accept\n");
                } else {
                    DEBUGMSGTL(("tlstcp",
                                "TLSTCP: Failed checking client certificate\n"));
                }
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCLIENTCERTIFICATES);
                _tlstcp_send_close_notify(t);
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
            netsnmp_openssl_null_checks(ssl, &no_auth, &no_priv);
            if (no_auth == 1) {
                if (netsnmp_tlsbase_should_log_unauth_err(NETSNMP_TLS_LOG_TLSTCP)) {
                    snmp_log(LOG_ERR,
                             "TLSTCP: tls connection with NULL authentication\n");
                } else {
                    DEBUGMSGTL(("tlstcp",
                                "TLSTCP: tls connection with NULL authentication\n"));
                }
                snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
                _tlstcp_send_close_notify(t);
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
            if (!tlsdata->securityName) {
                netsnmp_tlsbase_extract_security_name(ssl, tlsdata);
                if (NULL != tlsdata->securityName) {
                    DEBUGMSGTL(("tls", "set SecName to: %s\n",
                                tlsdata->securityName));
                } else {
                    DEBUGMSGTL(("tlstcp",
                                "TLSTCP: failed to extract securityName from client certificate\n"));
                    snmp_increment_statistic(
                        STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCLIENTCERTIFICATES);
                    snmp_increment_statistic(
                        STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
                    _tlstcp_send_close_notify(t);
                    tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                    return -1;
                }
            }
        }
        tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_COMPLETE;
        t->flags |= NETSNMP_TRANSPORT_FLAG_AUTHENTICATED;
        return 1;
    }

    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;

    tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
    return -1;
}

static int
_tlstcp_add_buffered_data(_netsnmpTLSBaseData *tlsdata, const void *buf, size_t size)
{
    if (tlsdata->write_cache && tlsdata->write_cache_len > 0) {
        size_t newsize = tlsdata->write_cache_len + size;
        char *newbuf = realloc(tlsdata->write_cache, newsize);
        if (!newbuf)
            return -1;
        tlsdata->write_cache = newbuf;
        memcpy(tlsdata->write_cache + tlsdata->write_cache_len, buf, size);
        tlsdata->write_cache_len = newsize;
    } else {
        SNMP_FREE(tlsdata->write_cache);
        tlsdata->write_cache = netsnmp_memdup(buf, size);
        if (!tlsdata->write_cache)
            return -1;
        tlsdata->write_cache_len = size;
    }
    return 0;
}

static int
_tlstcp_flush_buffered_data(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = (_netsnmpTLSBaseData *) t->data;
    SSL *ssl = tlsdata->ssl;
    BIO *write_bio;
    char out_buf[4096];
    int out_bytes;
    int rc;
    int err = SSL_ERROR_NONE;

    if (!tlsdata->write_cache || tlsdata->write_cache_len == 0)
        return 0;

    if (tlsdata->handshake_state != NETSNMP_TLS_HANDSHAKE_COMPLETE)
        return 0;

    if (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)
        return -1;

    write_bio = SSL_get_wbio(ssl);

    ERR_clear_error();
    rc = SSL_write(ssl, tlsdata->write_cache, tlsdata->write_cache_len);
    if (rc > 0) {
        if ((size_t)rc >= tlsdata->write_cache_len) {
            SNMP_FREE(tlsdata->write_cache);
            tlsdata->write_cache_len = 0;
        } else {
            memmove(tlsdata->write_cache, tlsdata->write_cache + rc,
                    tlsdata->write_cache_len - rc);
            tlsdata->write_cache_len -= rc;
        }
    } else {
        err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            _openssl_log_error(rc, ssl, "SSL_write");
    }

    if (write_bio) {
        while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) > 0) {
            if (_tlstcp_send_all(t->base_transport, out_buf, out_bytes) < 0) {
                snmp_log(LOG_ERR, "TLSTCP: send failed\n");
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
        }
    }

    if (rc <= 0 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
        return -1;
    }

    return 0;
}

static int
netsnmp_tlstcp_recv(netsnmp_transport *t, void *buf, int size,
                    void **opaque, int *olength)
{
    int             rc = -1;
    netsnmp_tmStateReference *tmStateRef = NULL;
    _netsnmpTLSBaseData *tlsdata;
    int bytes_read_total = 0;
    char raw_buf[4096];
    char out_buf[4096];
    int bytes_read;
    BIO *write_bio;
    BIO *read_bio;
    int out_bytes;
    int got_eof = 0;
    int got_sock_err = 0;
    int read_drained = 0;
    SSL *ssl;
    int err;
    int pending_before;

    if (opaque)
        *opaque = NULL;
    if (olength)
        *olength = 0;

    if (!t || !NETSNMP_IS_VALID_SOCKET(t->sock) || !t->data ||
        !t->base_transport || !buf || size <= 0 || !opaque || !olength) {
        snmp_log(LOG_ERR,
                 "tlstcp received an invalid invocation with missing data\n");
        DEBUGMSGTL(("tlstcp", "recv fd %" NETSNMP_FMT_SKT " tdata = %p\n",
                    (t ? t->sock : NETSNMP_INVALID_SOCKET),
                    (t ? t->data : NULL)));
        return -1;
    }

    _tlstcp_sync_socks(t);

    tlsdata = t->data;
    ssl = tlsdata->ssl;
    if (!ssl) {
        snmp_log(LOG_ERR,
                 "tlstcp received an invalid invocation without ssl data\n");
        return -1;
    }

    read_bio = SSL_get_rbio(ssl);
    write_bio = SSL_get_wbio(ssl);

    if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_FAILED)
        return -1;

    /*
     * 1. Read raw ciphertext from base transport unless complete-handshake
     *    buffered data is already waiting to be drained. Draining buffered
     *    records first bounds read_bio memory and guarantees snmp_sess_poll()
     *    terminates instead of starving the event loop on a streaming peer.
     */
    if (tlsdata->flags & NETSNMP_TLSBASE_PEER_READ_ERROR) {
        got_eof = 1;
        got_sock_err = 1;
    } else if (tlsdata->handshake_state != NETSNMP_TLS_HANDSHAKE_COMPLETE ||
        (SSL_pending(ssl) == 0 &&
         (tlsdata->want_read || !read_bio || BIO_pending(read_bio) == 0))) {
        do {
            int to_read = SNMP_MIN((int)sizeof(raw_buf),
                                   65536 - bytes_read_total);
            int sock_err;

            bytes_read = t->base_transport->f_recv(t->base_transport, raw_buf,
                                                   to_read, NULL, NULL);
            sock_err = (bytes_read < 0) ? _tlstcp_last_sock_err() : 0;

            DEBUGMSGTL(("tlstcp", "base recv returned %d\n", bytes_read));
            if (bytes_read > 0) {
                bytes_read_total += bytes_read;
                if (!read_bio ||
                    BIO_write(read_bio, raw_buf, bytes_read) != bytes_read) {
                    DEBUGMSGTL(("tlstcp", "BIO_write failed\n"));
                    ERR_clear_error();
                    tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                    return -1;
                }
                DEBUGMSGTL(("tlstcp",
                            "wrote %d bytes of ciphertext to read_bio\n",
                            bytes_read));
            } else if (bytes_read == 0) {
                DEBUGMSGTL(("tlstcp", "remote side closed connection\n"));
                got_eof = 1;
                break;
            } else {
                if (!_tlstcp_is_wouldblock_or_intr(sock_err)) {
                    DEBUGMSGTL(("tlstcp", "base recv error: %d\n", sock_err));
                    if (bytes_read_total > 0) {
                        got_eof = 1;
                        got_sock_err = 1;
                        tlsdata->flags |= NETSNMP_TLSBASE_PEER_READ_ERROR;
                        break;
                    }
                    tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                    return -1;
                }
                if (!_tlstcp_is_intr(sock_err)) {
                    read_drained = 1;
                    if (tlsdata->flags & NETSNMP_TLSBASE_PEER_WRITE_ERROR) {
                        got_eof = 1;
                        got_sock_err = 1;
                        tlsdata->flags |= NETSNMP_TLSBASE_PEER_READ_ERROR;
                    }
                }
            }
        } while (bytes_read > 0 && bytes_read_total < 65536);
    }

    if (bytes_read_total > 0)
        tlsdata->want_read = 0;

    /* 2. Advance handshake if in progress */
    if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_IN_PROGRESS) {
        int h_rc = _tlstcp_step_handshake(t);
        if (h_rc < 0)
            return -1;
        if ((tlsdata->flags & NETSNMP_TLSBASE_PEER_READ_ERROR) ||
            ((tlsdata->flags & NETSNMP_TLSBASE_PEER_WRITE_ERROR) &&
             read_drained)) {
            got_eof = 1;
            got_sock_err = 1;
            tlsdata->flags |= NETSNMP_TLSBASE_PEER_READ_ERROR;
        }
    }

    if (tlsdata->handshake_state != NETSNMP_TLS_HANDSHAKE_COMPLETE) {
        if (got_eof) {
            tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
            return -1;
        }
        t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
        return 0;
    }

    /* 3. Flush any buffered outgoing writes */
    if (!(tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR) &&
        tlsdata->write_cache_len > 0 && _tlstcp_flush_buffered_data(t) < 0)
        return -1;

    /* 4. Read decrypted plaintext from SSL */
    tmStateRef = SNMP_MALLOC_TYPEDEF(netsnmp_tmStateReference);

    if (tmStateRef == NULL) {
        return -1;
    }

    /* Set the transportDomain */
    memcpy(tmStateRef->transportDomain,
           netsnmpTLSTCPDomain, sizeof(netsnmpTLSTCPDomain[0]) *
           netsnmpTLSTCPDomain_len);
    tmStateRef->transportDomainLen = netsnmpTLSTCPDomain_len;
    if (tlsdata->addr) {
        memcpy(&tmStateRef->addresses, tlsdata->addr,
               sizeof(netsnmp_indexed_addr_pair));
        tmStateRef->have_addresses = 1;
    } else {
        tmStateRef->have_addresses = 0;
    }

    err = SSL_ERROR_NONE;
    do {
        pending_before = read_bio ? BIO_pending(read_bio) : 0;

        ERR_clear_error();
        rc = SSL_read(ssl, buf, size);
        MAKE_MEM_DEFINED(&rc, sizeof(rc));
        if (rc > 0) {
            MAKE_MEM_DEFINED(buf, rc);
            tlsdata->want_read = 0;
            break;
        }

        err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            /*
             * Either log and clear or clear the OpenSSL error queue such
             * that a stale error does not affect SSL_get_error() calls for
             * other connections.
             */
            if (err != SSL_ERROR_ZERO_RETURN && !got_eof) {
                _openssl_log_error(rc, ssl, "SSL_read");
            } else {
                if (err == SSL_ERROR_SSL)
                    DEBUGMSGTL(("tlstcp",
                                "SSL_read error %d with peer EOF (err=0x%lx)\n",
                                err, ERR_peek_error()));
                ERR_clear_error();
            }
        }

        /* Check if SSL wants to write something */
        if (write_bio) {
            while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) >
                   0) {
                if (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)
                    continue;
                DEBUGMSGTL(("tlstcp",
                            "recv: writing %d bytes of ciphertext to base transport\n",
                            out_bytes));
                if (_tlstcp_send_all(t->base_transport, out_buf, out_bytes) <
                    0) {
                    DEBUGMSGTL(("tlstcp",
                                "recv: failed to send ciphertext reply\n"));
                    tlsdata->flags |= NETSNMP_TLSBASE_PEER_WRITE_ERROR;
                    if (read_drained) {
                        tlsdata->flags |= NETSNMP_TLSBASE_PEER_READ_ERROR;
                        got_eof = 1;
                        got_sock_err = 1;
                    }
                    continue;
                }
            }
        }

        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            break;
        if (!read_bio || BIO_pending(read_bio) >= pending_before)
            break;
    } while (read_bio && BIO_pending(read_bio) > 0);

    if (rc > 0 && write_bio) {
        /* Check if SSL wants to write something */
        while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) > 0) {
            if (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)
                continue;
            DEBUGMSGTL(("tlstcp",
                        "recv: writing %d bytes of ciphertext to base transport\n",
                        out_bytes));
            if (_tlstcp_send_all(t->base_transport, out_buf, out_bytes) < 0) {
                DEBUGMSGTL(("tlstcp", "recv: failed to send ciphertext reply\n"));
                tlsdata->flags |= NETSNMP_TLSBASE_PEER_WRITE_ERROR;
                if (read_drained)
                    tlsdata->flags |= NETSNMP_TLSBASE_PEER_READ_ERROR;
                continue;
            }
        }
    }

    if (rc <= 0) {
        if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
            !got_eof) {
            tlsdata->want_read = 1;
            DEBUGMSGTL(("tlstcp", "SSL_read wanted read/write (want_read=1)\n"));
            t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
            SNMP_FREE(tmStateRef);
            return 0;
        }
        if (rc == 0 || err == SSL_ERROR_ZERO_RETURN || got_eof) {
            DEBUGMSGTL(("tlstcp",
                        "remote side closed connection (SSL or socket)\n"));
            if (got_sock_err || err != SSL_ERROR_ZERO_RETURN)
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
            SNMP_FREE(tmStateRef);
            return -1;
        }
        tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
        SNMP_FREE(tmStateRef);
        return rc;
    }

    DEBUGMSGTL(("tlstcp", "received %d decoded bytes from tls\n", rc));

    /* log the packet */
    DEBUGIF("tlstcp") {
        char *str = netsnmp_tlstcp_fmtaddr(t, NULL, 0);
        DEBUGMSGTL(("tlstcp",
                    "recvfrom fd %" NETSNMP_FMT_SKT " got %d bytes (from %s)\n",
                    t->sock, rc, str));
        free(str);
    }

    /* Other wrap-up things common to TLS and DTLS */
    if (netsnmp_tlsbase_wrapup_recv(tmStateRef, tlsdata, opaque, olength) !=
        SNMPERR_SUCCESS)
        return SNMPERR_GENERR;

    return rc;
}

static int
netsnmp_tlstcp_pending(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = t->data;

    if (tlsdata && tlsdata->ssl) {
        if (!(t->flags & NETSNMP_TRANSPORT_FLAG_LISTEN) &&
            tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_FAILED) {
            DEBUGMSGTL(("tlstcp", "pending: handshake/stream failed\n"));
            return 1;
        }
        if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_COMPLETE) {
            BIO *read_bio = SSL_get_rbio(tlsdata->ssl);
            int ssl_p = SSL_pending(tlsdata->ssl);
            int bio_p = read_bio ? BIO_pending(read_bio) : 0;

            if ((tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR) ||
                ssl_p > 0 || (bio_p > 0 && !tlsdata->want_read)) {
                DEBUGMSGTL(("tlstcp", "pending: SSL %d, BIO %d (want_read %d)\n",
                            ssl_p, bio_p, tlsdata->want_read));
                return 1;
            }
        }
    }
    return 0;
}

static int
netsnmp_tlstcp_send(netsnmp_transport *t, const void *buf, int size,
                    void **opaque, int *olength)
{
    int rc = -1;
    const netsnmp_tmStateReference *tmStateRef = NULL;
    _netsnmpTLSBaseData *tlsdata;
    char out_buf[4096];
    BIO *write_bio;
    int out_bytes;
    SSL *ssl;

    DEBUGTRACETOK("tlstcp");

    if (opaque != NULL && *opaque != NULL &&
        *olength == sizeof(netsnmp_tmStateReference)) {
        tmStateRef = (const netsnmp_tmStateReference *) *opaque;
    } else {
        snmp_log(LOG_ERR, "TLSTCP was called with an invalid state; possibly the wrong security model is in use.  It should be 'tsm'.\n");
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONINVALIDCACHES);
        return SNMPERR_GENERR;
    }

    if (!t || !NETSNMP_IS_VALID_SOCKET(t->sock) || NULL == t->data ||
        !t->base_transport) {
        snmp_log(LOG_ERR, "netsnmp_tlstcp_send received invalid transport\n");
        return -1;
    }

    _tlstcp_sync_socks(t);

    tlsdata = t->data;
    ssl = tlsdata->ssl;

    if (!ssl) {
        snmp_log(LOG_ERR, "tlstcp_send was called without a SSL connection.\n");
        return SNMPERR_GENERR;
    }

    if ((tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) &&
        !tlsdata->securityName && tmStateRef && tmStateRef->securityNameLen > 0)
        tlsdata->securityName = strdup(tmStateRef->securityName);

    if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_FAILED ||
        (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR))
        return -1;

    /* If handshake is still in progress or we have buffered data, queue this packet */
    if (tlsdata->handshake_state != NETSNMP_TLS_HANDSHAKE_COMPLETE ||
        tlsdata->write_cache_len > 0) {
        if (_tlstcp_add_buffered_data(tlsdata, buf, size) < 0) {
            snmp_log(LOG_ERR, "tlstcp_send: failed to buffer data\n");
            return -1;
        }
        if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_IN_PROGRESS &&
            _tlstcp_step_handshake(t) < 0)
            return -1;
        if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_COMPLETE &&
            _tlstcp_flush_buffered_data(t) < 0)
            return -1;
        return size;
    }

    write_bio = SSL_get_wbio(ssl);

    ERR_clear_error();
    rc = SSL_write(ssl, buf, size);
    if (rc <= 0) {
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            /* Buffer data to be retried when socket is ready */
            if (_tlstcp_add_buffered_data(tlsdata, buf, size) < 0) {
                snmp_log(LOG_ERR, "tlstcp_send: failed to buffer data\n");
                return -1;
            }
            rc = size;
        } else {
            _openssl_log_error(rc, ssl, "SSL_write");
            tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
            rc = -1;
        }
    } else {
        DEBUGMSGTL(("tlstcp", "wrote %d bytes to ssl\n", rc));
    }

    if (write_bio) {
        while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) > 0) {
            int sent = _tlstcp_send_all(t->base_transport, out_buf, out_bytes);
            if (sent < 0) {
                snmp_log(LOG_ERR, "TLSTCP: send failed\n");
                tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_FAILED;
                return -1;
            }
        }
    }

    return rc;
}



static void
_tlstcp_drain(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = t->data;
    int i;
    char drain_buf[4096];
    void *opaque = NULL;
    int olen = 0;
    netsnmp_large_fd_set readfs;
    struct timeval deadline, now, budget, tv;
    int allow_blocking_drain;

    /*
     * Only drain client connections that have buffered outgoing data (for
     * example, unconfirmed traps queued before the TLS handshake completes).
     * Never block in select() while closing accepted or listening
     * connections. Wait for the peer for a bounded time while closing a
     * client connection, unless the application has requested not to block
     * (NETSNMP_DS_LIB_NO_BLOCKING_CLOSE, e.g. while snmpd closes its trap
     * sinks during a live reconfiguration) and the process is not shutting
     * down. In that case, only process data that has already been received.
     */
    if (!tlsdata || !tlsdata->ssl ||
        !(tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT) ||
        tlsdata->write_cache_len == 0 ||
        tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_FAILED ||
        (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR))
        return;

    allow_blocking_drain = tlstcp_shutting_down ||
        !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                NETSNMP_DS_LIB_NO_BLOCKING_CLOSE);

    if (allow_blocking_drain) {
        netsnmp_get_monotonic_clock(&now);
        budget.tv_sec = 0;
        budget.tv_usec = 500000;
        NETSNMP_TIMERADD(&now, &budget, &deadline);
        netsnmp_large_fd_set_init(&readfs, FD_SETSIZE);
    }
    for (i = 0; i < 64 && tlsdata->write_cache_len > 0 &&
                tlsdata->handshake_state != NETSNMP_TLS_HANDSHAKE_FAILED &&
                !(tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR); ++i) {
        int sel_rc, rc;

        if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_IN_PROGRESS) {
            if (_tlstcp_step_handshake(t) < 0)
                break;
        }
        if (tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_COMPLETE &&
            tlsdata->write_cache_len > 0) {
            if (_tlstcp_flush_buffered_data(t) < 0)
                break;
        }
        if (tlsdata->write_cache_len == 0)
            break;

        if (!NETSNMP_IS_VALID_SOCKET(t->sock))
            break;
        if (!allow_blocking_drain) {
            /* The socket is non-blocking: read what has been received. */
            if (i > 0)
                break;
            rc = netsnmp_tlstcp_recv(t, drain_buf, sizeof(drain_buf),
                                     &opaque, &olen);
            SNMP_FREE(opaque);
            if (rc < 0)
                break;
            continue;
        }
        netsnmp_get_monotonic_clock(&now);
        NETSNMP_TIMERSUB(&deadline, &now, &tv);
        if (tv.tv_sec < 0 || (tv.tv_sec == 0 && tv.tv_usec <= 0))
            break;
        if (tv.tv_sec > 0 || tv.tv_usec > 50000) {
            tv.tv_sec = 0;
            tv.tv_usec = 50000;
        }
        NETSNMP_LARGE_FD_ZERO(&readfs);
        NETSNMP_LARGE_FD_SET(t->sock, &readfs);
#if defined(WIN32) && !defined(cygwin)
        sel_rc = netsnmp_large_fd_set_select(0, &readfs, NULL, NULL, &tv);
#else
        sel_rc = netsnmp_large_fd_set_select(t->sock + 1, &readfs, NULL, NULL,
                                             &tv);
#endif
        if (sel_rc > 0) {
            rc = netsnmp_tlstcp_recv(t, drain_buf, sizeof(drain_buf),
                                     &opaque, &olen);
            SNMP_FREE(opaque);
            if (rc < 0)
                break;
        } else if (sel_rc < 0 &&
                   !_tlstcp_is_wouldblock_or_intr(_tlstcp_last_sock_err())) {
            break;
        }
    }
    if (allow_blocking_drain)
        netsnmp_large_fd_set_cleanup(&readfs);
    if (tlsdata->write_cache_len > 0) {
        snmp_log(LOG_WARNING,
                 "TLSTCP: closing connection with %" NETSNMP_PRIz
                 "u unsent buffered bytes\n",
                 tlsdata->write_cache_len);
    }
}

static int
netsnmp_tlstcp_close(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata;
    char out_buf[4096];
    BIO *write_bio;
    int out_bytes;
    int had_buffered;
    int close_failed = 0;
    int rc = 0;

    if (NULL == t || NULL == t->data)
        return -1;

    tlsdata = t->data;

    if (tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT)
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONCLIENTCLOSES);
    else
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONSERVERCLOSES);

    _tlstcp_sync_socks(t);

    had_buffered = tlsdata->write_cache_len > 0;
    _tlstcp_drain(t);
    if (had_buffered &&
        (tlsdata->write_cache_len > 0 ||
         tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_FAILED ||
         (tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)))
        close_failed = 1;

    DEBUGMSGTL(("tlstcp", "Shutting down SSL connection\n"));
    if (tlsdata->ssl && !(t->flags & NETSNMP_TRANSPORT_FLAG_LISTEN) &&
        NETSNMP_IS_VALID_SOCKET(t->sock) &&
        tlsdata->handshake_state == NETSNMP_TLS_HANDSHAKE_COMPLETE &&
        !(tlsdata->flags & NETSNMP_TLSBASE_PEER_ERROR)) {
        ERR_clear_error();
        SSL_shutdown(tlsdata->ssl);
        ERR_clear_error();
        /* Flush write_bio */
        write_bio = SSL_get_wbio(tlsdata->ssl);
        if (write_bio) {
            while ((out_bytes = BIO_read(write_bio, out_buf, sizeof(out_buf))) >
                   0) {
                if (t->base_transport) {
                    if (_tlstcp_send_all(t->base_transport, out_buf,
                                         out_bytes) < 0)
                        break;
                } else if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
                    if (_tlstcp_socket_send_all(t->sock, out_buf, out_bytes) <
                        0)
                        break;
                }
            }
        }
    }

    netsnmp_tlsbase_free_tlsdata(tlsdata);
    t->data = NULL;

    if (t->base_transport) {
        rc = t->base_transport->f_close(t->base_transport);
        netsnmp_transport_free(t->base_transport);
        t->base_transport = NULL;
        t->sock = NETSNMP_INVALID_SOCKET;
    } else if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
        rc = netsnmp_socketbase_close(t);
    }

    return close_failed ? -1 : rc;
}

static NETSNMP_SOCKET
netsnmp_tlstcp_accept(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = t->data;
    NETSNMP_SOCKET newsock;

    DEBUGMSGTL(("tlstcp", "netsnmp_tlstcp_accept called\n"));

    if (!t->base_transport) {
        snmp_log(LOG_ERR, "TLSTCP: missing base transport in accept\n");
        return NETSNMP_INVALID_SOCKET;
    }

    newsock = t->base_transport->f_accept(t->base_transport);
    if (!NETSNMP_IS_VALID_SOCKET(newsock))
        return NETSNMP_INVALID_SOCKET;

    if (t->base_transport->data) {
        if (!tlsdata->addr) {
            tlsdata->addr = malloc(sizeof(netsnmp_indexed_addr_pair));
        }
        if (tlsdata->addr) {
            memcpy(tlsdata->addr, t->base_transport->data,
                   sizeof(netsnmp_indexed_addr_pair));
            tlsdata->addr_len = sizeof(netsnmp_indexed_addr_pair);
            _tlstcp_format_addr_string(tlsdata);
        }
    }

    /*
     * netsnmp_tlstcp_recv() reads until no more data is available and hence
     * would block the event loop if the socket is in blocking mode.
     */
    if (netsnmp_set_non_blocking_mode(newsock, TRUE) < 0) {
        snmp_log(LOG_ERR,
                 "TLSTCP: couldn't set non-blocking mode on fd %"
                 NETSNMP_FMT_SKT "\n", newsock);
#ifdef HAVE_CLOSESOCKET
        closesocket(newsock);
#else
        close(newsock);
#endif
        return NETSNMP_INVALID_SOCKET;
    }

    DEBUGMSGTL(("tlstcp", "accept succeeded on sock %" NETSNMP_FMT_SKT "\n",
                newsock));

    return newsock;
}

static netsnmp_transport *
netsnmp_tlstcp_open_client(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata = t->data;
    _netsnmp_verify_info *verify_info;
    BIO *read_bio, *write_bio;
    SSL_CTX *ctx;
    SSL *ssl;

    snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENS);

    if (!t->base_transport) {
        snmp_log(LOG_ERR, "TLSTCP: missing base transport\n");
        return NULL;
    }

    /* set up the needed SSL context */
    tlsdata->ssl_context = ctx = sslctx_client_setup(TLS_method(), tlsdata);
    if (!ctx) {
        snmp_log(LOG_ERR, "failed to create TLS context\n");
        goto err_free_tlsdata;
    }

    DEBUGMSGTL(("tlstcp", "connecting to tlstcp %s\n",
                tlsdata->addr_string));
    SNMP_FREE(t->remote);
    t->remote = strdup(tlsdata->addr_string);
    t->remote_length = strlen(tlsdata->addr_string) + 1;

    /* Create the SSL layer */
    ssl = tlsdata->ssl = SSL_new(ctx);
    if (NULL == ssl) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        snmp_log(LOG_ERR, "tlstcp: failed to create a SSL connection\n");
        goto err_free_tlsdata;
    }

    read_bio = BIO_new(BIO_s_mem());
    write_bio = BIO_new(BIO_s_mem());
    if (!read_bio || !write_bio) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        snmp_log(LOG_ERR, "tlstcp: failed to create memory BIOs\n");
        BIO_free(read_bio);
        BIO_free(write_bio);
        goto err_free_ssl;
    }

    /* Bind the SSL layer to the BIOs */
    SSL_set_bio(ssl, read_bio, write_bio);
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    /*
     * Disable read-ahead so OpenSSL consumes one TLS record at a time from
     * read_bio; otherwise SSL_CTX_set_read_ahead(1) pulls additional records
     * out of read_bio into OpenSSL's internal rbuf where BIO_pending() and
     * SSL_pending() cannot see them.
     */
    SSL_set_read_ahead(ssl, 0);

    verify_info = SNMP_MALLOC_TYPEDEF(_netsnmp_verify_info);
    if (NULL == verify_info) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        snmp_log(LOG_ERR, "tlstcp: failed to allocate verify_info\n");
        goto err_free_ssl;
    }

    if (!SSL_set_ex_data(ssl, tls_get_verify_info_index(), verify_info)) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        snmp_log(LOG_ERR, "tlstcp: failed to attach verify_info\n");
        ERR_clear_error();
        SNMP_FREE(verify_info);
        goto err_free_ssl;
    }

    t->sock = t->base_transport->sock;
    if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
        if (netsnmp_set_non_blocking_mode(t->sock, TRUE) < 0) {
            snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
            snmp_log(LOG_ERR,
                     "tlstcp: couldn't set non-blocking mode on client fd %"
                     NETSNMP_FMT_SKT "\n", t->sock);
            goto err_free_ssl;
        }
    }

    SSL_set_connect_state(ssl);
    tlsdata->handshake_state = NETSNMP_TLS_HANDSHAKE_IN_PROGRESS;

    /* Perform initial non-blocking handshake step (sends ClientHello) */
    if (_tlstcp_step_handshake(t) < 0) {
        snmp_increment_statistic(STAT_TLSTM_SNMPTLSTMSESSIONOPENERRORS);
        snmp_log(LOG_ERR, "tlstcp: failed initial handshake step\n");
        goto err_free_ssl;
    }

    return t;

err_free_ssl:
err_free_tlsdata:
    netsnmp_tlstcp_close(t);
    return NULL;
}

static netsnmp_transport *
netsnmp_tlstcp_open_server(netsnmp_transport *t)
{
#ifndef NETSNMP_NO_LISTEN_SUPPORT
    _netsnmpTLSBaseData *tlsdata = t->data;
#endif

    if (!t->base_transport) {
        snmp_log(LOG_ERR, "TLSTCP: missing base transport\n");
        return NULL;
    }

#ifndef NETSNMP_NO_LISTEN_SUPPORT
    DEBUGMSGTL(("tlstcp", "listening on tlstcp port %s\n",
                tlsdata->addr_string));
    SNMP_FREE(t->local);
    t->local = strdup(tlsdata->addr_string);
    t->local_length = strlen(tlsdata->addr_string) + 1;

    /* create the OpenSSL TLS context */
    tlsdata->ssl_context = sslctx_server_setup(TLS_method());
    if (NULL == tlsdata->ssl_context) {
        netsnmp_tlstcp_close(t);
        return NULL;
    }

    t->sock = t->base_transport->sock;
    if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
        if (netsnmp_set_non_blocking_mode(t->sock, TRUE) < 0) {
            snmp_log(LOG_ERR,
                     "TLSTCP: couldn't set non-blocking mode on server fd %"
                     NETSNMP_FMT_SKT "\n", t->sock);
            netsnmp_tlstcp_close(t);
            return NULL;
        }
    }
    t->flags |= NETSNMP_TRANSPORT_FLAG_LISTEN;
#else /* NETSNMP_NO_LISTEN_SUPPORT */
    netsnmp_tlstcp_close(t);
    return NULL;
#endif /* NETSNMP_NO_LISTEN_SUPPORT */

    return t;
}

netsnmp_transport *
netsnmp_tlstcp_open(netsnmp_transport *t)
{
    _netsnmpTLSBaseData *tlsdata;

    netsnmp_assert_or_return(t != NULL, NULL);
    netsnmp_assert_or_return(t->data != NULL, NULL);
    netsnmp_assert_or_return(sizeof(_netsnmpTLSBaseData) == t->data_length,
                             NULL);

    tlsdata = t->data;

    if (tlsdata->flags & NETSNMP_TLSBASE_IS_CLIENT)
        return netsnmp_tlstcp_open_client(t);
    else
        return netsnmp_tlstcp_open_server(t);
}

static void
_tlstcp_format_addr_string(_netsnmpTLSBaseData *tlsdata)
{
    char buf[128];
    if (!tlsdata || !tlsdata->addr)
        return;

    if (tlsdata->addr_string) {
        free(tlsdata->addr_string);
        tlsdata->addr_string = NULL;
    }

    if (tlsdata->addr->remote_addr.sa.sa_family == AF_INET) {
        char a[16];
        snprintf(buf, sizeof(buf), "%s:%hu",
                 inet_ntop(AF_INET, &tlsdata->addr->remote_addr.sin.sin_addr,
                           a, sizeof(a)),
                 ntohs(tlsdata->addr->remote_addr.sin.sin_port));
        tlsdata->addr_string = strdup(buf);
    }
#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
    else if (tlsdata->addr->remote_addr.sa.sa_family == AF_INET6) {
        char a[64];
        snprintf(buf, sizeof(buf), "[%s]:%hu",
                 inet_ntop(AF_INET6, &tlsdata->addr->remote_addr.sin6.sin6_addr,
                           a, sizeof(a)),
                 ntohs(tlsdata->addr->remote_addr.sin6.sin6_port));
        tlsdata->addr_string = strdup(buf);
    }
#endif
}

/*
 * Create a TLS-based transport for SNMP.  Local is TRUE if addr is the local
 * address to bind to (i.e. this is a server-type session); otherwise addr is
 * the remote address to send things to.
 */

static netsnmp_transport *
_tlstcp_transport_common(netsnmp_transport *t, int local)
{
    char *tmp = NULL;
    int tmp_len = 0;

    if (NULL == t)
        return NULL;

    /* Save base transport for clients; need in send/recv functions later */
    if (t->data) {
        tmp = t->data;
        tmp_len = t->data_length;
        t->data = NULL;
    }
    t->base_transport = netsnmp_transport_copy(t);

    if (tmp) {
        t->data = tmp;
        t->data_length = tmp_len;
    }

    if (NULL == t->base_transport) {
        netsnmp_socketbase_close(t);
        netsnmp_transport_free(t);
        return NULL;
    }

    if (NULL != t->data &&
        t->data_length == sizeof(netsnmp_indexed_addr_pair)) {
        _netsnmpTLSBaseData *tlsdata =
            netsnmp_tlsbase_allocate_tlsdata(t, local);
        if (NULL == tlsdata) {
            netsnmp_socketbase_close(t);
            netsnmp_transport_free(t);
            return NULL;
        }
        tlsdata->addr = (netsnmp_indexed_addr_pair *) t->data;
        tlsdata->addr_len = t->data_length;
        t->data = tlsdata;
        t->data_length = sizeof(_netsnmpTLSBaseData);

        /* Format addr_string from tlsdata->addr */
        _tlstcp_format_addr_string(tlsdata);
    }

    t->domain = netsnmpTLSTCPDomain;
    t->domain_length = netsnmpTLSTCPDomain_len;

    t->f_recv          = netsnmp_tlstcp_recv;
    t->f_send          = netsnmp_tlstcp_send;
    t->f_open          = netsnmp_tlstcp_open;
    t->f_close         = netsnmp_tlstcp_close;
    t->f_accept        = netsnmp_tlstcp_accept;
    t->f_copy          = netsnmp_tlstcp_copy;
    t->f_pending       = netsnmp_tlstcp_pending;
    t->f_config        = netsnmp_tlsbase_config;
    t->f_setup_session = netsnmp_tlsbase_session_init;
    t->f_fmtaddr       = netsnmp_tlstcp_fmtaddr;
    t->f_get_taddr     = netsnmp_tlstcp_get_taddr;

    t->flags |= NETSNMP_TRANSPORT_FLAG_TUNNELED | NETSNMP_TRANSPORT_FLAG_STREAM;

    return t;
}

static netsnmp_transport *
netsnmp_tlstcp_transport(const struct netsnmp_ep *ep, int local)
{
    netsnmp_transport *t = NULL;

#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
    if (ep->a.sin.sin_family == AF_INET6) {
        t = netsnmp_tcp6_transport(ep, local);
    } else
#endif
    {
        t = netsnmp_tcp_transport(ep, local);
    }

    if (!t)
        return NULL;

    t = _tlstcp_transport_common(t, local);
    if (!t)
        return NULL;

    return t;
}

netsnmp_transport *
netsnmp_tlstcp_create_tstring(const char *str, int local,
                               const char *default_target)
{
    _netsnmpTLSBaseData *tlsdata;
    netsnmp_transport *t = NULL;
    struct netsnmp_ep ep;
    const char *cp;
    char buf[SPRINT_MAX_LEN];

    if (netsnmp_sockaddr_in3(&ep, str, default_target)) {
        t = netsnmp_tlstcp_transport(&ep, local);
    }
#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
    else if (netsnmp_sockaddr_in6_3(&ep, str, default_target)) {
        t = netsnmp_tlstcp_transport(&ep, local);
    }
#endif

    if (!t)
        return NULL;

    /* see if we can extract the remote hostname */
    if (!local && t->data && str) {
        tlsdata = (_netsnmpTLSBaseData *)t->data;
        /* search for a : */
        if (NULL != (cp = strrchr(str, ':'))) {
            snprintf(buf, sizeof(buf), "%.*s", (int) SNMP_MIN(cp - str, sizeof(buf) - 1),
                    str);
        } else {
            /* else the entire spec is a host name only */
            strlcpy(buf, str, sizeof(buf));
        }
        tlsdata->their_hostname = strdup(buf);
    }

    return t;
}


netsnmp_transport *
netsnmp_tlstcp_create_ostring(const void *o, size_t o_len, int local)
{
    struct netsnmp_ep ep;

    memset(&ep, 0, sizeof(ep));
    if (netsnmp_ipv4_ostring_to_sockaddr(&ep.a.sin, o, o_len))
        return netsnmp_tlstcp_transport(&ep, local);
#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
    else if (netsnmp_ipv6_ostring_to_sockaddr(&ep.a.sin6, o, o_len))
        return netsnmp_tlstcp_transport(&ep, local);
#endif
    else
        return NULL;
}

static int
_tlstcp_shutdown_cb(int majorid, int minorid, void *serverarg, void *clientarg)
{
    (void)majorid;
    (void)minorid;
    (void)serverarg;
    (void)clientarg;
    tlstcp_shutting_down = 1;
    return 0;
}

void
netsnmp_tlstcp_ctor(void)
{
    DEBUGMSGTL(("tlstcp", "registering TLS constructor\n"));

    tlstcp_shutting_down = 0;

    /* config settings */

    tlstcpDomain.name = netsnmpTLSTCPDomain;
    tlstcpDomain.name_length = netsnmpTLSTCPDomain_len;
    tlstcpDomain.prefix = calloc(3, sizeof(char *));
    if (!tlstcpDomain.prefix) {
        snmp_log(LOG_ERR, "calloc() failed - out of memory\n");
        return;
    }
    tlstcpDomain.prefix[0] = "tlstcp";
    tlstcpDomain.prefix[1] = "tls";

    tlstcpDomain.f_create_from_tstring_new = netsnmp_tlstcp_create_tstring;
    tlstcpDomain.f_create_from_ostring     = netsnmp_tlstcp_create_ostring;

    netsnmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_SHUTDOWN,
                              _tlstcp_shutdown_cb, NULL,
                              NETSNMP_CALLBACK_HIGHEST_PRIORITY);

    netsnmp_tdomain_register(&tlstcpDomain);
}
