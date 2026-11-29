#include <net-snmp/net-snmp-config.h>

#include <net-snmp/types.h>
#include <net-snmp/library/snmpTCPBaseDomain.h>

#include <stdio.h>
#include <sys/types.h>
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
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#include <net-snmp/types.h>
#include <net-snmp/output_api.h>

#include <net-snmp/library/snmp_transport.h>

/*
 * You can write something into opaque that will subsequently get passed back 
 * to your send function if you like.  For instance, you might want to
 * remember where a PDU came from, so that you can send a reply there...  
 */

int netsnmp_tcpbase_recv(netsnmp_transport *t, void *buf, int size,
                         void **opaque, int *olength)
{
    int rc = -1;

    if (t && NETSNMP_IS_VALID_SOCKET(t->sock)) {
        while (rc < 0) {
            rc = recvfrom(t->sock, buf, size, 0, NULL, NULL);
            if (rc < 0) {
#if defined(WIN32) && !defined(cygwin)
                int err = WSAGetLastError();
                if (err == WSAEINTR)
                    continue;
                DEBUGMSGTL(("netsnmp_tcpbase",
                            "recv fd %" NETSNMP_FMT_SKT " err %d\n",
                            t->sock, err));
                WSASetLastError(err);
                break;
#else
                int err = errno;
                if (err == EINTR)
                    continue;
                DEBUGMSGTL(("netsnmp_tcpbase",
                            "recv fd %" NETSNMP_FMT_SKT " err %d (\"%s\")\n",
                            t->sock, err, strerror(err)));
                errno = err;
                break;
#endif
            }
            DEBUGMSGTL(("netsnmp_tcpbase",
                        "recv fd %" NETSNMP_FMT_SKT " got %d bytes\n",
                        t->sock, rc));
        }
    } else {
        if (opaque != NULL)
            *opaque = NULL;
        if (olength != NULL)
            *olength = 0;
#if defined(WIN32) && !defined(cygwin)
        WSASetLastError(WSAENOTSOCK);
#else
        errno = EBADF;
#endif
        return -1;
    }

    if (opaque != NULL && olength != NULL) {
        if (rc >= 0 && t->data_length > 0) {
            if ((*opaque = malloc(t->data_length)) != NULL) {
                memcpy(*opaque, t->data, t->data_length);
                *olength = t->data_length;
            } else {
                *olength = 0;
            }
        } else {
            *opaque = NULL;
            *olength = 0;
        }
    }

    return rc;
}

int netsnmp_tcpbase_send(netsnmp_transport *t, const void *buf, int size,
                         void **opaque, int *olength) {
    int rc = -1;
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif

    if (t && NETSNMP_IS_VALID_SOCKET(t->sock)) {
        while (rc < 0) {
            rc = sendto(t->sock, buf, size, flags, NULL, 0);
            if (rc < 0) {
#if defined(WIN32) && !defined(cygwin)
                if (WSAGetLastError() == WSAEINTR)
                    continue;
#else
                if (errno == EINTR)
                    continue;
#endif
                break;
            }
        }
    } else {
#if defined(WIN32) && !defined(cygwin)
        WSASetLastError(WSAENOTSOCK);
#else
        errno = EBADF;
#endif
    }
    return rc;
}
