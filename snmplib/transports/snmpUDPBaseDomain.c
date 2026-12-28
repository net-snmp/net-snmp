/* UDP base transport support functions
 *
 * Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 *
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */

#include <net-snmp/net-snmp-config.h>

#include <net-snmp/types.h>
#include <net-snmp/library/snmpUDPBaseDomain.h>

#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <ctype.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_NET_IF_H
#include <net/if.h>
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
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#ifdef WIN32
#include <mswsock.h>
#endif
#include <errno.h>

#include <net-snmp/types.h>
#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <net-snmp/library/snmpUDPDomain.h>
#include <net-snmp/library/snmp_debug.h>
#include <net-snmp/library/tools.h>
#include <net-snmp/library/default_store.h>
#include <net-snmp/library/system.h>
#include <net-snmp/library/snmp_assert.h>
#include <net-snmp/library/mt_support.h>

#ifdef _AIX
#define MSG_DONTWAIT MSG_NONBLOCK
#endif

#ifndef  MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif

static int
_udpbase_timeval_lt(const struct timeval *a, const struct timeval *b)
{
    return a->tv_sec < b->tv_sec ||
        (a->tv_sec == b->tv_sec && a->tv_usec < b->tv_usec);
}

static int
_udpbase_should_log_send_err(NETSNMP_SOCKET sock, int site)
{
    static struct {
        NETSNMP_SOCKET sock;
        int            site;
        struct timeval last;
        int            used;
    } slots[16];
    struct timeval now, diff = { 0, 0 };
    int            i, match = -1, oldest = 0;
    int            should_log = 0;

    netsnmp_get_monotonic_clock(&now);
    snmp_res_lock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    for (i = 0; i < (int)(sizeof(slots) / sizeof(slots[0])); i++) {
        if (slots[i].used && slots[i].sock == sock && slots[i].site == site) {
            match = i;
            break;
        }
        if (!slots[i].used) {
            if (slots[oldest].used)
                oldest = i;
        } else if (slots[oldest].used &&
                   _udpbase_timeval_lt(&slots[i].last, &slots[oldest].last)) {
            oldest = i;
        }
    }
    if (match >= 0) {
        NETSNMP_TIMERSUB(&now, &slots[match].last, &diff);
        if (diff.tv_sec < 0 || diff.tv_sec >= 1) {
            slots[match].last = now;
            should_log = 1;
        }
    } else {
        slots[oldest].sock = sock;
        slots[oldest].site = site;
        slots[oldest].last = now;
        slots[oldest].used = 1;
        should_log = 1;
    }
    snmp_res_unlock(MT_LIBRARY_ID, MT_LIB_TRANSID);
    return should_log;
}

/*
 * Make sure that the largest possible UDP packet can be sent and received. On
 * BSD systems the default send buffer size limits the size of UDP packets, e.g.
 * to 9216 bytes on FreeBSD.
 */
static void
_netsnmp_udpbase_set_min_buf(NETSNMP_SOCKET sock, int optname, int local)
{
    const int min_size = 2 * 65536;
    int cur = 0;
    socklen_t len = sizeof(cur);

    if (getsockopt(sock, SOL_SOCKET, optname, (void *)&cur, &len) == 0 &&
        cur < min_size)
        netsnmp_sock_buffer_set(sock, optname, local, min_size);
}

void
_netsnmp_udp_sockopt_set(NETSNMP_SOCKET sock, int local)
{
#ifdef  SO_BSDCOMPAT
    /*
     * Patch for Linux.  Without this, UDP packets that fail get an ICMP
     * response.  Linux turns the failed ICMP response into an error message
     * and return value, unlike all other OS's.  
     */
    if (0 == netsnmp_os_prematch("Linux","2.4"))
    {
        int             one = 1;
        DEBUGMSGTL(("socket:option", "setting socket option SO_BSDCOMPAT\n"));
        setsockopt(sock, SOL_SOCKET, SO_BSDCOMPAT, (void *) &one, sizeof(one));
    }
#endif                          /*SO_BSDCOMPAT */
    /*
     * SO_REUSEADDR will allow multiple apps to open the same port at
     * the same time. Only the last one to open the socket will get
     * data. Obviously, for an agent, this is a bad thing. There should
     * only be one listener.
     */
#ifdef ALLOW_PORT_HIJACKING
#ifdef  SO_REUSEADDR
    /*
     * Allow the same port to be specified multiple times without failing.
     *    (useful for a listener)
     */
    {
        int             one = 1;
        DEBUGMSGTL(("socket:option", "setting socket option SO_REUSEADDR\n"));
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (void *) &one, sizeof(one));
    }
#endif                          /*SO_REUSEADDR */
#endif

    /*
     * Try to set the send and receive buffers to a reasonably large value, so
     * that we can send and receive big PDUs (defaults to 8192 bytes (!) on
     * Solaris, for instance).  Don't worry too much about errors -- just
     * plough on regardless.  
     */
    _netsnmp_udpbase_set_min_buf(sock, SO_SNDBUF, local);
    _netsnmp_udpbase_set_min_buf(sock, SO_RCVBUF, local);
    netsnmp_sock_buffer_set(sock, SO_SNDBUF, local, 0);
    netsnmp_sock_buffer_set(sock, SO_RCVBUF, local, 0);
}

#if defined(HAVE_IP_PKTINFO) || (defined(HAVE_IP_RECVDSTADDR) && defined(HAVE_IP_SENDSRCADDR))

#define netsnmp_udpbase_recvfrom_sendto_defined

enum {
#if defined(HAVE_IP_PKTINFO)
    cmsg_data_size = sizeof(struct in_pktinfo)
#elif defined(HAVE_IP_RECVDSTADDR)
    cmsg_data_size = sizeof(struct in_addr)
#endif
};

#ifdef WIN32
#ifndef WSAID_WSASENDMSG
#define WSAID_WSASENDMSG \
    {0xa441e712,0x754f,0x43ca,{0x84,0xa7,0x0d,0xee,0x44,0xcf,0x60,0x6d}}
typedef INT (WINAPI * LPFN_WSASENDMSG)(SOCKET, LPWSAMSG, DWORD, LPDWORD,
                                       LPWSAOVERLAPPED,
                                       LPWSAOVERLAPPED_COMPLETION_ROUTINE);
#endif

static LPFN_WSARECVMSG pfWSARecvMsg;
static LPFN_WSASENDMSG pfWSASendMsg;
#endif

int
netsnmp_udpbase_recvfrom(NETSNMP_SOCKET sock, void *buf, int len,
                         struct sockaddr *from, socklen_t *fromlen,
                         struct sockaddr *dstip, socklen_t *dstlen,
                         int *if_index)
{
    int r;
#if !defined(WIN32)
    struct iovec iov;
    char cmsg[CMSG_SPACE(cmsg_data_size)];
    struct cmsghdr *cm;
    struct msghdr msg;

    iov.iov_base = buf;
    iov.iov_len = len;

    memset(&msg, 0, sizeof msg);
    msg.msg_name = from;
    msg.msg_namelen = *fromlen;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &cmsg;
    msg.msg_controllen = sizeof(cmsg);

    r = recvmsg(sock, &msg, MSG_DONTWAIT);
#else /* !defined(WIN32) */
    WSABUF wsabuf;
    char cmsg[WSA_CMSG_SPACE(sizeof(struct in_pktinfo))];
    WSACMSGHDR *cm;
    WSAMSG msg;
    DWORD bytes_received;

    wsabuf.buf = buf;
    wsabuf.len = len;

    msg.name = from;
    msg.namelen = *fromlen;
    msg.lpBuffers = &wsabuf;
    msg.dwBufferCount = 1;
    msg.Control.len = sizeof(cmsg);
    msg.Control.buf = cmsg;
    msg.dwFlags = 0;

    if (pfWSARecvMsg) {
        r = pfWSARecvMsg(sock, &msg, &bytes_received, NULL, NULL) == 0 ?
            bytes_received : -1;
        *fromlen = msg.namelen;
    } else {
        r = recvfrom(sock, buf, len, MSG_DONTWAIT, from, fromlen);
    }
#endif /* !defined(WIN32) */

    if (r == -1) {
        return -1;
    }

    DEBUGMSGTL(("udpbase:recv", "got source addr: %s\n",
                inet_ntoa(((struct sockaddr_in *)from)->sin_addr)));

    {
        /* Get the local port number for use in diagnostic messages */
        int r2 = getsockname(sock, dstip, dstlen);
        netsnmp_assert(r2 == 0);
    }

#if !defined(WIN32)
    for (cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(HAVE_IP_PKTINFO)
        if (cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo* src = (struct in_pktinfo *)CMSG_DATA(cm);
            netsnmp_assert(dstip->sa_family == AF_INET);
            ((struct sockaddr_in*)dstip)->sin_addr = src->ipi_addr;
            *if_index = src->ipi_ifindex;
            DEBUGMSGTL(("udpbase:recv",
                        "got destination (local) addr %s, iface %d\n",
                        inet_ntoa(src->ipi_addr), *if_index));
        }
#elif defined(HAVE_IP_RECVDSTADDR)
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RECVDSTADDR) {
            struct in_addr* src = (struct in_addr *)CMSG_DATA(cm);
            ((struct sockaddr_in*)dstip)->sin_addr = *src;
            DEBUGMSGTL(("netsnmp_udp", "got destination (local) addr %s\n",
                        inet_ntoa(*src)));
        }
#endif
    }
#else /* !defined(WIN32) */
    for (cm = WSA_CMSG_FIRSTHDR(&msg); cm; cm = WSA_CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo* src = (struct in_pktinfo *)WSA_CMSG_DATA(cm);
            netsnmp_assert(dstip->sa_family == AF_INET);
            ((struct sockaddr_in*)dstip)->sin_addr = src->ipi_addr;
            *if_index = src->ipi_ifindex;
            DEBUGMSGTL(("udpbase:recv",
                        "got destination (local) addr %s, iface %d\n",
                        inet_ntoa(src->ipi_addr), *if_index));
        }
    }
#endif /* !defined(WIN32) */
    return r;
}

#if !defined(WIN32)
int netsnmp_udpbase_sendto_unix(NETSNMP_SOCKET sock,
                                const struct in_addr *srcip, int if_index,
                                const struct sockaddr *remote, const void *data,
                                int len)
{
    struct iovec iov;
    struct msghdr m = { NULL };
    char          cmsg[CMSG_SPACE(cmsg_data_size)];
    int           rc;
    char          iface[IFNAMSIZ];
    socklen_t     ifacelen = IFNAMSIZ;

    iov.iov_base = NETSNMP_REMOVE_CONST(void *, data);
    iov.iov_len  = len;

    {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);

        if (getpeername(sock, (struct sockaddr *)&peer, &peer_len) == 0) {
            m.msg_name = NULL;
            m.msg_namelen = 0;
        } else {
            m.msg_name = NETSNMP_REMOVE_CONST(void *, remote);
            m.msg_namelen = sizeof(struct sockaddr_in);
            if (errno != ENOTCONN) {
                snmp_log(LOG_ERR, "udpbase:sendto: fd %d getpeername failed: %d (%s)\n",
                         sock, errno, strerror(errno));
            }
        }
    }
    m.msg_iov		= &iov;
    m.msg_iovlen	= 1;
    m.msg_flags		= 0;

    if (srcip && srcip->s_addr != INADDR_ANY) {
        struct cmsghdr *cm;
        struct in_pktinfo ipi;
        int use_sendto = FALSE;

        memset(cmsg, 0, sizeof(cmsg));

        m.msg_control    = &cmsg;
        m.msg_controllen = sizeof(cmsg);

        cm = CMSG_FIRSTHDR(&m);
        cm->cmsg_len = CMSG_LEN(cmsg_data_size);

#if defined(HAVE_IP_PKTINFO)
        cm->cmsg_level = SOL_IP;
        cm->cmsg_type = IP_PKTINFO;

        memset(&ipi, 0, sizeof(ipi));
#ifdef HAVE_SO_BINDTODEVICE
        /*
         * For asymmetric multihomed users, we only set ifindex to 0 to
         * let kernel handle return if there was no iface bound to the
         * socket.
         */
        if (getsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, iface,
                       &ifacelen) != 0)  {
            DEBUGMSGTL(("udpbase:sendto",
                        "getsockopt SO_BINDTODEVICE failed: %s\n",
                        strerror(errno)));
        } else if (ifacelen == 0) {
            DEBUGMSGTL(("udpbase:sendto",
                        "sendto: SO_BINDTODEVICE not set\n"));
        } else {
            DEBUGMSGTL(("udpbase:sendto",
                        "sendto: SO_BINDTODEVICE dev=%s using ifindex=%d\n",
                        iface, if_index));
            use_sendto = TRUE;
        }
#endif /* HAVE_SO_BINDTODEVICE */

#ifdef HAVE_STRUCT_IN_PKTINFO_IPI_SPEC_DST
        DEBUGMSGTL(("udpbase:sendto", "sending from %s\n",
                    inet_ntoa(*srcip)));
        ipi.ipi_spec_dst.s_addr = srcip->s_addr;
#else
        DEBUGMSGTL(("udpbase:sendto", "ignoring from address %s\n",
                    inet_ntoa(*srcip)));
#endif
        memcpy(CMSG_DATA(cm), &ipi, sizeof(ipi));

        /*
         * For Linux and VRF, use sendto() instead of sendmsg(). Do not pass a
         * cmsg with IP_PKTINFO set because that would override the bind to
         * VRF which is set by 'vrf exec' command. That would break VRF.
         */
        if (use_sendto)
            rc = sendto(sock, data, len, MSG_DONTWAIT, remote,
                        sizeof(struct sockaddr));
        else
            rc = sendmsg(sock, &m, MSG_DONTWAIT);
        if (rc >= 0 || (errno != EINVAL && errno != ENETUNREACH))
            return rc;

        /*
         * The error might be caused by broadcast srcip (i.e. we're responding
         * to a broadcast request) - sendmsg does not like it. Try to resend it
         * using the interface on which it was received
         */

        DEBUGMSGTL(("udpbase:sendto", "re-sending on iface %d\n", if_index));

        {
            struct in_pktinfo ipi;

            memset(&ipi, 0, sizeof(ipi));
            ipi.ipi_ifindex = if_index;
#ifdef HAVE_STRUCT_IN_PKTINFO_IPI_SPEC_DST
            ipi.ipi_spec_dst.s_addr = INADDR_ANY;
#endif
            memcpy(CMSG_DATA(cm), &ipi, sizeof(ipi));
        }
#elif defined(HAVE_IP_SENDSRCADDR)
        cm->cmsg_level = IPPROTO_IP;
        cm->cmsg_type = IP_SENDSRCADDR;
        memcpy((struct in_addr *)CMSG_DATA(cm), srcip, sizeof(struct in_addr));
#endif
        rc = sendmsg(sock, &m, MSG_DONTWAIT);
        if (rc >= 0 || errno != EINVAL)
            return rc;

        DEBUGMSGTL(("udpbase:sendto", "re-sending without source address\n"));
        m.msg_control = NULL;
        m.msg_controllen = 0;
    }

    rc = sendmsg(sock, &m, MSG_DONTWAIT);
    if (rc < 0) {
        int saved_errno = errno;

        if (saved_errno != EINTR) {
            if (_udpbase_should_log_send_err(sock, 0)) {
                snmp_log(LOG_ERR,
                         "udpbase:sendto: sendmsg fd %d err %d (\"%s\") msg_name=%p\n",
                         sock, saved_errno, strerror(saved_errno), m.msg_name);
            } else {
                DEBUGMSGTL(("udpbase:sendto",
                            "sendmsg fd %d err %d (\"%s\") msg_name=%p\n",
                            sock, saved_errno, strerror(saved_errno), m.msg_name));
            }
        }
        errno = saved_errno;
    }
    return rc;
}
#else /* !defined(WIN32) */
int netsnmp_udpbase_sendto_win32(NETSNMP_SOCKET sock,
                                 const struct in_addr *srcip, int if_index,
                                 const struct sockaddr *remote,
                                 const void *data, int len)
{
    WSABUF        wsabuf;
    WSAMSG        m;
    char          cmsg[WSA_CMSG_SPACE(sizeof(struct in_pktinfo))];
    DWORD         bytes_sent;
    int           rc;

    wsabuf.buf = NETSNMP_REMOVE_CONST(void *, data);
    wsabuf.len = len;

    memset(&m, 0, sizeof(m));
    m.name          = NETSNMP_REMOVE_CONST(struct sockaddr *, remote);
    m.namelen       = sizeof(struct sockaddr_in);
    m.lpBuffers     = &wsabuf;
    m.dwBufferCount = 1;

    if (pfWSASendMsg && srcip && srcip->s_addr != INADDR_ANY) {
        WSACMSGHDR *cm;

        DEBUGMSGTL(("udpbase:sendto", "sending from [%d] %s\n", if_index,
                    inet_ntoa(*srcip)));

        memset(cmsg, 0, sizeof(cmsg));

        m.Control.buf = cmsg;
        m.Control.len = sizeof(cmsg);

        cm = WSA_CMSG_FIRSTHDR(&m);
        cm->cmsg_len = WSA_CMSG_LEN(cmsg_data_size);
        cm->cmsg_level = IPPROTO_IP;
        cm->cmsg_type = IP_PKTINFO;

        {
            struct in_pktinfo ipi = { 0 };
            ipi.ipi_ifindex = if_index;
            ipi.ipi_addr.s_addr = srcip->s_addr;
            memcpy(WSA_CMSG_DATA(cm), &ipi, sizeof(ipi));
        }

        rc = pfWSASendMsg(sock, &m, 0, &bytes_sent, NULL, NULL);
        if (rc == 0)
            return bytes_sent;
        DEBUGMSGTL(("udpbase:sendto", "sending from [%d] %s failed: %d\n",
                    if_index, inet_ntoa(*srcip), WSAGetLastError()));
    }
    rc = sendto(sock, data, len, 0, remote, sizeof(struct sockaddr));
    return rc;
}
#endif /* !defined(WIN32) */

int netsnmp_udpbase_sendto(NETSNMP_SOCKET sock, const struct in_addr *srcip,
                           int if_index, const struct sockaddr *remote,
                           const void *data, int len)
{
#if !defined(WIN32)
    return netsnmp_udpbase_sendto_unix(sock, srcip, if_index, remote, data, len);
#else /* !defined(WIN32) */
    return netsnmp_udpbase_sendto_win32(sock, srcip, if_index, remote, data, len);
#endif /* !defined(WIN32) */
}
#endif /* HAVE_IP_PKTINFO || HAVE_IP_RECVDSTADDR */

/*
 * You can write something into opaque that will subsequently get passed back 
 * to your send function if you like.  For instance, you might want to
 * remember where a PDU came from, so that you can send a reply there...  
 */

int
netsnmp_udpbase_recv(netsnmp_transport *t, void *buf, int size,
                     void **opaque, int *olength)
{
    int             rc = -1;
    socklen_t       fromlen = sizeof(netsnmp_sockaddr_storage);
    netsnmp_indexed_addr_pair *addr_pair = NULL;
    struct sockaddr *from;

    if (t && NETSNMP_IS_VALID_SOCKET(t->sock)) {
        addr_pair = SNMP_MALLOC_TYPEDEF(netsnmp_indexed_addr_pair);
        if (addr_pair == NULL) {
            *opaque = NULL;
            *olength = 0;
            return -1;
        } else
            from = &addr_pair->remote_addr.sa;

	while (rc < 0) {
#ifdef netsnmp_udpbase_recvfrom_sendto_defined
            socklen_t local_addr_len = sizeof(addr_pair->local_addr);
            rc = netsnmp_udp_recvfrom(t->sock, buf, size, from, &fromlen,
                                      &addr_pair->local_addr.sa,
                                      &local_addr_len, &(addr_pair->if_index));
#else
            rc = recvfrom(t->sock, buf, size, MSG_DONTWAIT, from, &fromlen);
#endif /* netsnmp_udpbase_recvfrom_sendto_defined */
	    if (rc < 0 && errno != EINTR) {
		break;
	    }
	}

        if (rc >= 0) {
            DEBUGIF("netsnmp_udp") {
                char *str = netsnmp_udp_fmtaddr(
                    NULL, addr_pair, sizeof(netsnmp_indexed_addr_pair));
                DEBUGMSGTL(("netsnmp_udp",
                            "recvfrom fd %" NETSNMP_FMT_SKT " got %d bytes (from %s)\n",
                            t->sock, rc, str));
                free(str);
            }
        } else {
            DEBUGMSGTL(("netsnmp_udp", "recvfrom fd %" NETSNMP_FMT_SKT " err %d (\"%s\")\n",
                        t->sock, errno, strerror(errno)));
        }
        *opaque = (void *)addr_pair;
        *olength = sizeof(netsnmp_indexed_addr_pair);
    }
    return rc;
}



int
netsnmp_udpbase_send(netsnmp_transport *t, const void *buf, int size,
                     void **opaque, int *olength)
{
    int rc = -1;
    const netsnmp_indexed_addr_pair *addr_pair = NULL;
    const struct sockaddr *to = NULL;

    if (opaque && *opaque && olength) {
        if (*olength == sizeof(netsnmp_indexed_addr_pair)) {
            addr_pair = *opaque;
            to = &addr_pair->remote_addr.sa;
        } else if (*olength == sizeof(struct sockaddr_in)) {
            to = *opaque;
        } else {
            snmp_log(LOG_ERR, "unknown addr type of size %d\n", *olength);
            return SNMPERR_GENERR;
        }
    } else if (t && t->data &&
               t->data_length == sizeof(netsnmp_indexed_addr_pair)) {
        addr_pair = t->data;
        to = &addr_pair->remote_addr.sa;
    } else {
        int len = -1;

        if (t != NULL && t->data != NULL)
            len = t->data_length;
        snmp_log(LOG_ERR, "unknown addr type of size %d\n", len);
        return SNMPERR_GENERR;
    }

    if (to && t && NETSNMP_IS_VALID_SOCKET(t->sock)) {
        DEBUGIF("netsnmp_udp") {
            char *str = netsnmp_udp_fmtaddr(NULL,
                                            addr_pair ? (const void *)addr_pair : (const void *)to,
                                            addr_pair ? sizeof(netsnmp_indexed_addr_pair) : sizeof(struct sockaddr_in));
            DEBUGMSGTL(("netsnmp_udp",
                        "send %d bytes to %s on fd %" NETSNMP_FMT_SKT "\n",
                        size, str, t->sock));
            free(str);
        }
	while (rc < 0) {
#ifdef netsnmp_udpbase_recvfrom_sendto_defined
            rc = netsnmp_udp_sendto(t->sock,
                    addr_pair ? &(addr_pair->local_addr.sin.sin_addr) : NULL,
                    addr_pair ? addr_pair->if_index : 0, to, buf, size);
#else
            {
                struct sockaddr_storage peer;
                socklen_t peer_len = sizeof(peer);

                if (getpeername(t->sock, (struct sockaddr *)&peer, &peer_len) == 0) {
                    rc = sendto(t->sock, buf, size, 0, NULL, 0);
                } else {
                    rc = sendto(t->sock, buf, size, 0, to, sizeof(struct sockaddr));
                }
            }
#endif /* netsnmp_udpbase_recvfrom_sendto_defined */
            if (rc < 0) {
#if defined(WIN32) && !defined(cygwin)
                int saved_errno = WSAGetLastError();

                if (saved_errno == WSAEINTR)
                    continue;
                if (_udpbase_should_log_send_err(t->sock, 1)) {
                    snmp_log(LOG_ERR,
                             "udpbase:send: sendto fd %" NETSNMP_FMT_SKT " err %d\n",
                             t->sock, saved_errno);
                }
                DEBUGMSGTL(("netsnmp_udp", "sendto error, rc %d (err %d)\n",
                            rc, saved_errno));
                WSASetLastError(saved_errno);
                break;
#else
                int saved_errno = errno;

                if (saved_errno == EINTR)
                    continue;
                if (_udpbase_should_log_send_err(t->sock, 1)) {
                    snmp_log(LOG_ERR,
                             "udpbase:send: sendto fd %" NETSNMP_FMT_SKT " err %d (\"%s\")\n",
                             t->sock, saved_errno, strerror(saved_errno));
                }
                DEBUGMSGTL(("netsnmp_udp", "sendto error, rc %d (errno %d)\n",
                            rc, saved_errno));
                errno = saved_errno;
                break;
#endif
	    }
	}
    }
    return rc;
}

void
netsnmp_udp_base_ctor(void)
{
#if defined(WIN32) && defined(HAVE_IP_PKTINFO)
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    GUID WSARecvMsgGuid = WSAID_WSARECVMSG;
    GUID WSASendMsgGuid = WSAID_WSASENDMSG;
    DWORD nbytes;
    int result;

    netsnmp_static_assert(sizeof(in_addr_t) ==
                          sizeof((struct sockaddr_in *)NULL)->sin_addr);
    netsnmp_assert(s != SOCKET_ERROR);
    /* WSARecvMsg(): Windows XP / Windows Server 2003 and later */
    result = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
                      &WSARecvMsgGuid, sizeof(WSARecvMsgGuid),
                      &pfWSARecvMsg, sizeof(pfWSARecvMsg), &nbytes, NULL, NULL);
    if (result == SOCKET_ERROR)
        DEBUGMSGTL(("netsnmp_udp", "WSARecvMsg() not found (errno %d)\n",
                    WSAGetLastError()));

    /* WSASendMsg(): Windows Vista / Windows Server 2008 and later */
    result = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
                      &WSASendMsgGuid, sizeof(WSASendMsgGuid),
                      &pfWSASendMsg, sizeof(pfWSASendMsg), &nbytes, NULL, NULL);
    if (result == SOCKET_ERROR)
        DEBUGMSGTL(("netsnmp_udp", "WSASendMsg() not found (errno %d)\n",
                    WSAGetLastError()));

    closesocket(s);
#endif
}
