#ifndef _TRANSPORTS_SNMPTLSBASEDOMAIN_H
#define _TRANSPORTS_SNMPTLSBASEDOMAIN_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include <net-snmp/library/snmp_transport.h>
#include <net-snmp/library/asn1.h>
#include <net-snmp/library/container.h>

/* OpenSSL Includes */
#include "openssl/bio.h"
#include "openssl/ssl.h"
#include "openssl/err.h"

/*
 * Whether the minimum and maximum protocol version of an SSL_CTX can be set and
 * queried. Depending on the TLS library, these are functions or macros.
 */
#if defined(SSL_CTX_set_min_proto_version) || \
    (defined(HAVE_SSL_CTX_SET_MIN_PROTO_VERSION) && \
     defined(HAVE_SSL_CTX_SET_MAX_PROTO_VERSION) && \
     (!defined(OPENSSL_VERSION_NUMBER) || \
      OPENSSL_VERSION_NUMBER >= 0x10100000L))
#define NETSNMP_HAVE_SET_PROTO_VERSION 1
#endif
#if defined(SSL_CTX_get_min_proto_version) || \
    (defined(HAVE_SSL_CTX_GET_MIN_PROTO_VERSION) && \
     defined(HAVE_SSL_CTX_GET_MAX_PROTO_VERSION) && \
     (!defined(OPENSSL_VERSION_NUMBER) || \
      OPENSSL_VERSION_NUMBER >= 0x10100000L))
#define NETSNMP_HAVE_GET_PROTO_VERSION 1
#endif

/*
 * Prototypes
 */

void netsnmp_init_tlsbase(void);
const char * _x509_get_error(int x509failvalue, const char *location);
void _openssl_log_error(int rc, SSL *con, const char *location);

/* will likely go away */
SSL_CTX *get_client_ctx(void);
SSL_CTX *get_server_ctx(void);

#define NETSNMP_TLSBASE_IS_CLIENT        0x01
#define NETSNMP_TLSBASE_CERT_FP_VERIFIED 0x02
#define NETSNMP_TLSBASE_PEER_READ_ERROR  0x04
#define NETSNMP_TLSBASE_PEER_WRITE_ERROR 0x08
#define NETSNMP_TLSBASE_PEER_ERROR       \
    (NETSNMP_TLSBASE_PEER_READ_ERROR | NETSNMP_TLSBASE_PEER_WRITE_ERROR)

typedef enum {
    NETSNMP_TLS_HANDSHAKE_IDLE = 0,
    NETSNMP_TLS_HANDSHAKE_IN_PROGRESS,
    NETSNMP_TLS_HANDSHAKE_COMPLETE,
    NETSNMP_TLS_HANDSHAKE_FAILED
} netsnmp_tls_handshake_state;

/*
 * _Internal_ structures
 */
typedef struct _netsnmpTLSBaseData_s {
    int                        flags;
    SSL_CTX                   *ssl_context;
    SSL                       *ssl;
    BIO                       *sslbio;
    BIO                       *accept_bio;
    char                      *securityName;
    char                      *addr_string;
    netsnmp_indexed_addr_pair *addr;
    int                        addr_len;
    char                      *our_identity;
    char                      *their_identity;
    char                      *their_fingerprint;
    char                      *their_hostname;
    char                      *trust_cert;
    int                        want_read;
    netsnmp_tls_handshake_state handshake_state;
    char                      *write_cache;
    size_t                     write_cache_len;
    unsigned int               config_gen;
    unsigned int               ctx_fail_gen;
    struct timeval             ctx_retry_after;
#if defined(HAVE_BIO_ADDR_NEW) && \
    (!defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER >= 0x10100000L)
    BIO_ADDR                  *listen_peer;
#endif
} _netsnmpTLSBaseData;

#define VRFY_PARENT_WAS_OK 1
typedef struct _netsnmp_verify_info_s {
    int flags;
} _netsnmp_verify_info;

SSL_CTX *sslctx_client_setup(const SSL_METHOD *,
                             _netsnmpTLSBaseData *tlsbase);
SSL_CTX *sslctx_server_setup(const SSL_METHOD *);

int netsnmp_tlsbase_verify_server_cert(SSL *ssl,
                                       _netsnmpTLSBaseData *tlsdata);
int netsnmp_tlsbase_verify_client_cert(SSL *ssl,
                                       _netsnmpTLSBaseData *tlsdata);
int netsnmp_tlsbase_extract_security_name(SSL *ssl, _netsnmpTLSBaseData *tlsdata);
_netsnmpTLSBaseData *netsnmp_tlsbase_allocate_tlsdata(netsnmp_transport *t,
                                                      int isserver);
int netsnmp_tlsbase_wrapup_recv(netsnmp_tmStateReference *tmStateRef,
                                _netsnmpTLSBaseData *tlsdata,
                                void **opaque, int *olength);
int netsnmp_tlsbase_config(struct netsnmp_transport_s *t,
                           const char *token, const char *value);

int netsnmp_tlsbase_session_init(struct netsnmp_transport_s *,
                                 struct snmp_session *sess);
typedef enum {
    NETSNMP_TLS_LOG_VERIFY = 0,
    NETSNMP_TLS_LOG_FINGERPRINT,
    NETSNMP_TLS_LOG_DTLS,
    NETSNMP_TLS_LOG_DTLS_COOKIE,
    NETSNMP_TLS_LOG_TLSTCP,
    NETSNMP_TLS_LOG_MAX
} netsnmp_tls_log_bucket;

int tls_get_verify_info_index(void);
int netsnmp_tlsbase_should_log_unauth_err(netsnmp_tls_log_bucket bucket);

void netsnmp_tlsbase_free_tlsdata(_netsnmpTLSBaseData *tlsbase);

#ifdef __cplusplus
}
#endif

#endif
