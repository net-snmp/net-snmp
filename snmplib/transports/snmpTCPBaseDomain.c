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

#include <net-snmp/library/large_fd_set.h>
#include <net-snmp/library/snmp_transport.h>
#include <net-snmp/library/snmpSocketBaseDomain.h>

/*
 * You can write something into opaque that will subsequently get passed back 
 * to your send function if you like.  For instance, you might want to
 * remember where a PDU came from, so that you can send a reply there...  
 */

/* Whether the last socket call failed because it would have blocked. */
static int
_tcpbase_would_block(void)
{
#if defined(WIN32) && !defined(cygwin)
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    if (errno == EWOULDBLOCK)
        return 1;
#endif
    return errno == EAGAIN;
#endif
}

int netsnmp_tcpbase_recv(netsnmp_transport *t, void *buf, int size,
                         void **opaque, int *olength)
{
    int rc = -1;

    if (t && NETSNMP_IS_VALID_SOCKET(t->sock)) {
        while (rc < 0) {
            rc = recvfrom(t->sock, buf, size, 0, NULL, NULL);
            if (rc < 0 && (t->flags & NETSNMP_TRANSPORT_FLAG_ACCEPTED) &&
                _tcpbase_would_block()) {
                /* No data yet, which is not an end-of-file. */
                t->flags |= NETSNMP_TRANSPORT_FLAG_EMPTY_PKT;
                if (opaque != NULL)
                    *opaque = NULL;
                if (olength != NULL)
                    *olength = 0;
                return 0;
            }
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

/*
 * Send a message to a peer that connected to us. Such a peer may not have
 * been authenticated and may never read what it is sent. Waiting for it would
 * suspend the entire process. Hence these sockets are in non-blocking mode and
 * the connection is shut down if a message does not fit in the send buffer.
 * See also netsnmp_tcpbase_set_min_sndbuf().
 */
static int
_tcpbase_send_accepted(netsnmp_transport *t, const void *buf,
                       int size, int flags)
{
    const char *p = buf;
    int remaining = size, rc;

    while (remaining > 0) {
        rc = sendto(t->sock, p, remaining, flags, NULL, 0);
        if (rc <= 0) {
            int err;

#if defined(WIN32) && !defined(cygwin)
            err = (rc < 0) ? WSAGetLastError() : WSAECONNRESET;
            if (rc < 0 && err == WSAEINTR)
                continue;
            shutdown(t->sock, SD_BOTH);
            WSASetLastError(err);
#else
            err = (rc < 0) ? errno : EPIPE;
            if (rc < 0 && err == EINTR)
                continue;
            /*
             * Part of the message may have been sent. Make the event loop
             * notice end-of-file and close the session.
             */
            shutdown(t->sock, SHUT_RDWR);
            errno = err;
#endif
            DEBUGMSGTL(("netsnmp_tcpbase",
                        "send fd %" NETSNMP_FMT_SKT " err %d\n", t->sock, err));
            return -1;
        }
        p += rc;
        remaining -= rc;
    }
    return size;
}

static int
_tcpbase_last_err(void)
{
#if defined(WIN32) && !defined(cygwin)
    return WSAGetLastError();
#else
    return errno;
#endif
}

static void
_tcpbase_set_err(int err)
{
#if defined(WIN32) && !defined(cygwin)
    WSASetLastError(err);
#else
    errno = err;
#endif
}

/*
 * Connect a blocking TCP socket via non-blocking connect() + select() +
 * SO_ERROR, then restore blocking mode. On OpenBSD 7.9, a blocking connect()
 * over loopback can sleep forever in WCHAN=netcon due to a lost wakeup in
 * sosleep_nsec() with the shared net lock (fixed in OpenBSD
 * sys/kern/uipc_socket2.c rev 1.189). Passing a NULL timeout to select()
 * preserves the OS connect timeout. Preserves the socket error on failure.
 */
int
netsnmp_tcpbase_connect(NETSNMP_SOCKET sock, const struct sockaddr *addr,
                        socklen_t addrlen)
{
    int rc, err = 0;

    if (!NETSNMP_IS_VALID_SOCKET(sock)) {
#if defined(WIN32) && !defined(cygwin)
        _tcpbase_set_err(WSAENOTSOCK);
#else
        _tcpbase_set_err(EBADF);
#endif
        return -1;
    }

    if (netsnmp_set_non_blocking_mode(sock, 1) < 0)
        return -1;

    rc = connect(sock, addr, addrlen);
    if (rc < 0) {
        err = _tcpbase_last_err();
#if defined(WIN32) && !defined(cygwin)
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
            netsnmp_large_fd_set wfds, efds;
#else
        if (err == EINPROGRESS || err == EINTR) {
            netsnmp_large_fd_set wfds;
#endif
            socklen_t errlen = sizeof(err);

            err = 0;
            netsnmp_large_fd_set_init(&wfds, FD_SETSIZE);
#if defined(WIN32) && !defined(cygwin)
            netsnmp_large_fd_set_init(&efds, FD_SETSIZE);
#endif
            do {
                NETSNMP_LARGE_FD_ZERO(&wfds);
                NETSNMP_LARGE_FD_SET(sock, &wfds);
#if defined(WIN32) && !defined(cygwin)
                NETSNMP_LARGE_FD_ZERO(&efds);
                NETSNMP_LARGE_FD_SET(sock, &efds);
                if (!NETSNMP_LARGE_FD_ISSET(sock, &wfds) ||
                    !NETSNMP_LARGE_FD_ISSET(sock, &efds)) {
                    rc = -1;
                    err = WSA_NOT_ENOUGH_MEMORY;
                    break;
                }
                rc = netsnmp_large_fd_set_select(0, NULL, &wfds, &efds, NULL);
#else
                if (!NETSNMP_LARGE_FD_ISSET(sock, &wfds)) {
                    rc = -1;
                    err = ENOMEM;
                    break;
                }
                rc = netsnmp_large_fd_set_select(sock + 1, NULL, &wfds, NULL,
                                                 NULL);
#endif
                if (rc < 0)
                    err = _tcpbase_last_err();
            } while (rc < 0 &&
#if defined(WIN32) && !defined(cygwin)
                     err == WSAEINTR
#else
                     err == EINTR
#endif
            );

            if (rc > 0) {
                err = 0;
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (void *)&err,
                               &errlen) != 0)
                    err = _tcpbase_last_err();
#if defined(WIN32) && !defined(cygwin)
                else if (err == 0 && !NETSNMP_LARGE_FD_ISSET(sock, &wfds))
                    err = WSAECONNREFUSED;
#endif
            } else if (rc == 0) {
#if defined(WIN32) && !defined(cygwin)
                err = WSAETIMEDOUT;
#else
                err = ETIMEDOUT;
#endif
            }
            netsnmp_large_fd_set_cleanup(&wfds);
#if defined(WIN32) && !defined(cygwin)
            netsnmp_large_fd_set_cleanup(&efds);
#endif
        }
        if (err != 0) {
            (void)netsnmp_set_non_blocking_mode(sock, 0);
            _tcpbase_set_err(err);
            return -1;
        }
    }

    if (netsnmp_set_non_blocking_mode(sock, 0) < 0)
        return -1;

    return 0;
}

/*
 * Make an accepted socket non-blocking so a peer that does not read its
 * replies cannot suspend the event loop. On failure, close the socket, free
 * associated accept state, and preserve the socket error for callers.
 */
int
netsnmp_tcpbase_set_accepted_nonblocking(NETSNMP_SOCKET newsock, void *data,
                                         const char *dbg_token)
{
    int err;

    if (netsnmp_set_non_blocking_mode(newsock, 1) >= 0)
        return 0;

#if defined(WIN32) && !defined(cygwin)
    err = WSAGetLastError();
#else
    err = errno;
#endif
    DEBUGMSGTL((dbg_token,
                "couldn't set non-blocking mode on fd %" NETSNMP_FMT_SKT
                " (err %d)\n", newsock, err));
#ifndef HAVE_CLOSESOCKET
    close(newsock);
#else
    closesocket(newsock);
#endif
    free(data);
#if defined(WIN32) && !defined(cygwin)
    WSASetLastError(err);
#else
    errno = err;
#endif
    return -1;
}

/*
 * Make sure that any single SNMP message fits in the send buffer of an accepted
 * connection. This overrides smaller serverSendBuf values. The minimum exceeds
 * 64 KB because an AgentX PDU can be several times larger than the SNMP PDU it
 * has been derived from.
 *
 * Setting SO_SNDBUF disables automatic send buffer tuning on Linux. Hence, if
 * the minimum is applied, the amount of data that can be queued for a peer that
 * does not read its replies is limited and the connection of such a peer is
 * shut down once that limit has been reached.
 */
void
netsnmp_tcpbase_set_min_sndbuf(NETSNMP_SOCKET sock)
{
#ifdef SO_SNDBUF
    const int min_size = 4 * 65536;
    int cur = 0;
    socklen_t len = sizeof(cur);

    if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, (void *)&cur, &len) == 0 &&
        cur < min_size)
        netsnmp_sock_buffer_set(sock, SO_SNDBUF, 1, min_size);
#else
    (void)sock;
#endif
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
        if (t->flags & NETSNMP_TRANSPORT_FLAG_ACCEPTED)
            return _tcpbase_send_accepted(t, buf, size, flags);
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
