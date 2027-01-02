#ifndef SNMPTCPBASEDOMAIN_H
#define SNMPTCPBASEDOMAIN_H

#include <net-snmp/library/snmp_transport.h>

#ifdef __cplusplus
extern          "C" {
#endif

/*
 * Prototypes
 */
    int netsnmp_tcpbase_recv(netsnmp_transport *t, void *buf, int size,
                             void **opaque, int *olength);
    int netsnmp_tcpbase_send(netsnmp_transport *t, const void *buf, int size,
                             void **opaque, int *olength);
    int netsnmp_tcpbase_connect(NETSNMP_SOCKET sock,
                                const struct sockaddr *addr,
                                socklen_t addrlen);
    int netsnmp_tcpbase_set_accepted_nonblocking(NETSNMP_SOCKET newsock,
                                                 void *data,
                                                 const char *dbg_token);
    void netsnmp_tcpbase_set_min_sndbuf(NETSNMP_SOCKET sock);
        
#ifdef __cplusplus
}
#endif

#endif /* SNMPTCPBASEDOMAIN_H */
