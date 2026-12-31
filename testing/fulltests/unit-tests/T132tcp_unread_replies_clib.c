/* HEADER Testing that a TCP peer that does not read replies cannot block us */
#if !defined(NETSNMP_TRANSPORT_TCP_DOMAIN) || \
    !defined(NETSNMP_SECMOD_USM) || \
    defined(NETSNMP_NO_LISTEN_SUPPORT) || \
    defined(WIN32)
printf("1..0 # skip TCP, USM, listener or alarm() not available\n");
__did_plan = 1;
return 0;
#else
    int run_t132(void);
    int rc = run_t132();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <signal.h>

/* An SNMPv3 engine ID discovery probe. It is answered with a Report. */
static const u_char t132_probe[] = {
    0x30, 0x38, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01, 0x02, 0x03,
    0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x10, 0x30,
    0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x04,
    0x00, 0x04, 0x00, 0x30, 0x11, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0b, 0x02,
    0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
};

#ifndef NETSNMP_DISABLE_SNMPV2C
static const oid t132_sysdescr[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };

/* If set, save requests instead of replying from inside the callback. */
static int t132_delegate;
static netsnmp_session *t132_delegated_session;
static netsnmp_pdu *t132_delegated_pdu;

/* Send a 60 KB reply. Returns 1 upon success and 0 upon failure. */
static int
_t132_send_large_reply(netsnmp_session *session, netsnmp_pdu *pdu)
{
    netsnmp_pdu *reply;
    u_char *payload;
    const size_t payload_len = 60000;

    reply = snmp_clone_pdu(pdu);
    if (!reply)
        return 0;
    snmp_free_varbind(reply->variables);
    reply->variables = NULL;
    reply->command = SNMP_MSG_RESPONSE;
    reply->flags &= ~UCD_MSG_FLAG_EXPECT_RESPONSE;
    reply->errstat = 0;
    reply->errindex = 0;

    payload = malloc(payload_len);
    if (payload) {
        memset(payload, 'A', payload_len);
        snmp_pdu_add_variable(reply, t132_sysdescr, OID_LENGTH(t132_sysdescr),
                              ASN_OCTET_STR, payload, payload_len);
        free(payload);
    }
    if (!snmp_send(session, reply)) {
        snmp_free_pdu(reply);
        return 0;
    }
    return 1;
}

static int
_t132_large_reply_cb(int op, netsnmp_session *session, int reqid,
                     netsnmp_pdu *pdu, void *magic)
{
    (void)reqid;
    (void)magic;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    if (t132_delegate) {
        if (!t132_delegated_pdu) {
            t132_delegated_session = session;
            t132_delegated_pdu = snmp_clone_pdu(pdu);
        }
        return 1;
    }
    _t132_send_large_reply(session, pdu);
    return 1;
}

/*
 * Build an SNMPv2c GET request. The caller must free the returned buffer.
 * Returns NULL upon failure.
 */
static u_char *
_t132_build_get(size_t *len)
{
    netsnmp_session sess;
    netsnmp_pdu *req;
    u_char *pktbuf;
    size_t offset = 0;
    int ok = 0;

    *len = 256;
    snmp_sess_init(&sess);
    sess.version = SNMP_VERSION_2c;
    sess.community = (u_char *)strdup("public");
    sess.community_len = 6;
    pktbuf = malloc(*len);
    req = snmp_pdu_create(SNMP_MSG_GET);
    if (sess.community && pktbuf && req) {
        req->version = SNMP_VERSION_2c;
        req->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
        snmp_add_null_var(req, t132_sysdescr, OID_LENGTH(t132_sysdescr));
        ok = snmp_build(&pktbuf, len, &offset, &sess, req) >= 0;
    }
    snmp_free_pdu(req);
    free(sess.community);
    if (!ok) {
        free(pktbuf);
        pktbuf = NULL;
    }
    return pktbuf;
}

/* Send an SNMPv2c GET request. Returns 1 upon success and 0 upon failure. */
static int
_t132_send_get(int fd)
{
    size_t len;
    u_char *pktbuf = _t132_build_get(&len);
    int ok;

    ok = pktbuf && send(fd, pktbuf, len,
#ifdef MSG_NOSIGNAL
                        MSG_NOSIGNAL
#else
                        0
#endif
                       ) == (ssize_t)len;
    free(pktbuf);
    return ok;
}
#endif

static void
_t132_pump_once(int extra_fd, int wait_usec)
{
    netsnmp_large_fd_set fdset;
    struct timeval timeout;
    int fds = 0, block = 0;

    netsnmp_large_fd_set_init(&fdset, FD_SETSIZE);
    NETSNMP_LARGE_FD_ZERO(&fdset);
    snmp_select_info2(&fds, &fdset, &timeout, &block);
    if (extra_fd >= 0) {
        NETSNMP_LARGE_FD_SET(extra_fd, &fdset);
        if (extra_fd + 1 > fds)
            fds = extra_fd + 1;
    }
    timeout.tv_sec = 0;
    timeout.tv_usec = wait_usec;
    if (netsnmp_large_fd_set_select(fds, &fdset, NULL, NULL, &timeout) > 0)
        snmp_read2(&fdset);
    netsnmp_large_fd_set_cleanup(&fdset);
}

/*
 * Connect a TCP socket without blocking in connect(). On OpenBSD 7.9, a
 * blocking connect() over loopback can sleep forever in "netcon" due to a
 * lost wakeup in sosleep_nsec() with a shared net lock. Takes ownership of
 * fd: returns fd configured according to nonblock on success, or closes fd
 * and returns -1 with errno preserved on failure.
 */
static int
_t132_connect(int fd, const struct sockaddr *sa, socklen_t salen, int nonblock)
{
    netsnmp_large_fd_set wfds;
    struct timeval deadline, now, tv;
    int err = 0, rc;
    socklen_t errlen = sizeof(err);

    if (fd < 0)
        return -1;
    if (netsnmp_set_non_blocking_mode(fd, TRUE) < 0) {
        err = errno;
        goto fail;
    }
    rc = connect(fd, sa, salen);
    if (rc < 0 && errno != EINPROGRESS && errno != EINTR) {
        err = errno;
        goto fail;
    }
    if (rc < 0) {
        netsnmp_get_monotonic_clock(&deadline);
        deadline.tv_sec += 5;
        netsnmp_large_fd_set_init(&wfds, FD_SETSIZE);
        do {
            netsnmp_get_monotonic_clock(&now);
            if (timercmp(&now, &deadline, >=)) {
                rc = 0;
                break;
            }
            NETSNMP_TIMERSUB(&deadline, &now, &tv);
            NETSNMP_LARGE_FD_ZERO(&wfds);
            NETSNMP_LARGE_FD_SET(fd, &wfds);
            rc = netsnmp_large_fd_set_select(fd + 1, NULL, &wfds, NULL, &tv);
        } while (rc < 0 && errno == EINTR);
        if (rc == 0)
            err = ETIMEDOUT;
        else if (rc < 0)
            err = errno;
        netsnmp_large_fd_set_cleanup(&wfds);
        if (rc <= 0)
            goto fail;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (void *)&err, &errlen) != 0) {
            err = errno;
            goto fail;
        }
        if (err != 0)
            goto fail;
    }
    if (!nonblock && netsnmp_set_non_blocking_mode(fd, FALSE) < 0) {
        err = errno;
        goto fail;
    }
    return fd;

fail:
    fprintf(stderr, "# connect failed: %s (errno %d)\n", strerror(err), err);
    close(fd);
    errno = err;
    return -1;
}

static void
_t132_test_unread_flood(const char *tag, int family, const struct sockaddr *sa,
                        socklen_t salen)
{
    enum { MAX_BYTES = 16 * 1024 * 1024 };
    int fd, fd_ok, dropped = 0, ok_got = 0;
    const u_char *req = t132_probe;
    size_t req_len = sizeof(t132_probe), sent = 0;
    u_char rbuf[512];
    ssize_t nread;
#ifndef NETSNMP_DISABLE_SNMPV2C
    /*
     * Send requests that trigger large replies. The FreeBSD TCP receive buffer
     * size limit is not effective for small messages: more than 32 MB of unread
     * replies to discovery probes can be queued.
     */
    size_t get_len;
    u_char *get_req = _t132_build_get(&get_len);

    OKF(get_req != NULL, ("%s: build GET request", tag));
    if (get_req) {
        req = get_req;
        req_len = get_len;
    }
#endif

    fd = _t132_connect(socket(family, SOCK_STREAM, 0), sa, salen, TRUE);
    OKF(fd >= 0, ("%s: flood peer connected", tag));
    if (fd < 0)
        goto free_req;

    fd_ok = _t132_connect(socket(family, SOCK_STREAM, 0), sa, salen, TRUE);
    OKF(fd_ok >= 0, ("%s: healthy peer connected", tag));

    while (sent < MAX_BYTES && !dropped) {
        int i;

        for (i = 0; i < 500; i++) {
            const size_t offset = sent % req_len;
            const ssize_t rc = send(fd, req + offset, req_len - offset,
#ifdef MSG_NOSIGNAL
                                    MSG_NOSIGNAL
#else
                                    0
#endif
            );

            if (rc > 0) {
                sent += (size_t)rc;
            } else {
                dropped = errno != EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                    && errno != EWOULDBLOCK
#endif
                    ;
                break;
            }
        }
        _t132_pump_once(-1, 1000);
    }
    OKF(dropped, ("%s: unread-reply peer dropped after %lu bytes",
                  tag, (unsigned long)sent));

    if (fd_ok >= 0) {
        ssize_t wrc = send(fd_ok, t132_probe, sizeof(t132_probe),
#ifdef MSG_NOSIGNAL
                           MSG_NOSIGNAL
#else
                           0
#endif
        );
        int iter;

        OKF(wrc == (ssize_t)sizeof(t132_probe),
            ("%s: healthy peer sent probe", tag));
        for (iter = 0; iter < 100 && !ok_got; iter++) {
            _t132_pump_once(-1, 10000);
            nread = recv(fd_ok, rbuf, sizeof(rbuf), 0);
            if (nread > 0)
                ok_got = 1;
        }
        OKF(ok_got, ("%s: healthy peer still receives reply", tag));
        close(fd_ok);
    }

    close(fd);

free_req:
#ifndef NETSNMP_DISABLE_SNMPV2C
    free(get_req);
#endif
    return;
}

int
run_t132(void)
{
    netsnmp_transport *t;
    netsnmp_session session;
    struct sockaddr_in sin;
    socklen_t sin_len = sizeof(sin);
    int fd_idle;

    /* Without protection against blocking the alarm terminates this test. */
    alarm(60);

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T132tcp_unread_replies");

    t = netsnmp_transport_open_server("snmp", "tcp:127.0.0.1:0");
    OK(t != NULL, "open a listening TCP transport");
    if (!t)
        goto done;
    OK(getsockname(t->sock, (struct sockaddr *)&sin, &sin_len) == 0,
       "query the IPv4 port number");
    snmp_sess_init(&session);
    session.isAuthoritative = SNMP_SESS_AUTHORITATIVE;
#ifndef NETSNMP_DISABLE_SNMPV2C
    session.callback = _t132_large_reply_cb;
#endif
    OK(snmp_add(&session, t, NULL, NULL) != NULL, "add the IPv4 session");

    /*
     * Verify EAGAIN on an idle accepted TCP socket sets EMPTY_PKT instead of
     * closing the connection, and that the peer can subsequently receive replies.
     */
    fd_idle = _t132_connect(socket(AF_INET, SOCK_STREAM, 0),
                            (struct sockaddr *)&sin, sizeof(sin), TRUE);
    OK(fd_idle >= 0, "connect idle TCP peer");
    if (fd_idle >= 0) {
        netsnmp_large_fd_set all_fds;
        struct timeval timeout;
        int fds = 0, block = 0, iter, got_report = 0;
        u_char rbuf[512];
        ssize_t wrc;

        _t132_pump_once(-1, 50000);

        /* Trigger a spurious read on all active sockets (including idle peer). */
        netsnmp_large_fd_set_init(&all_fds, FD_SETSIZE);
        NETSNMP_LARGE_FD_ZERO(&all_fds);
        snmp_select_info2(&fds, &all_fds, &timeout, &block);
        snmp_read2(&all_fds);
        netsnmp_large_fd_set_cleanup(&all_fds);

        wrc = send(fd_idle, t132_probe, sizeof(t132_probe),
#ifdef MSG_NOSIGNAL
                   MSG_NOSIGNAL
#else
                   0
#endif
        );
        OK(wrc == (ssize_t)sizeof(t132_probe),
           "idle peer sent probe after spurious EAGAIN read");
        for (iter = 0; iter < 100 && !got_report; iter++) {
            _t132_pump_once(-1, 10000);
            if (recv(fd_idle, rbuf, sizeof(rbuf), 0) > 0)
                got_report = 1;
        }
        OK(got_report, "idle accepted TCP session survived EAGAIN and replied");
        close(fd_idle);
    }

#ifndef NETSNMP_DISABLE_SNMPV2C
    /*
     * Verify a 60 KB reply fits and arrives intact over an accepted socket.
     * Request a small send buffer because the default send buffer size for
     * loopback connections may be so large that
     * netsnmp_tcpbase_set_min_sndbuf() does not have any effect. Use a small
     * receive buffer such that most of the reply remains in the send buffer.
     */
    {
        int fd_bulk = socket(AF_INET, SOCK_STREAM, 0);
        const int rcvbuf = 8192;

        if (fd_bulk >= 0)
            setsockopt(fd_bulk, SOL_SOCKET, SO_RCVBUF, (const void *)&rcvbuf,
                       sizeof(rcvbuf));
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_SERVERSENDBUF,
                           4096);
        fd_bulk = _t132_connect(fd_bulk, (struct sockaddr *)&sin, sizeof(sin),
                                TRUE);
        OK(fd_bulk >= 0, "connect peer for large reply");
        if (fd_bulk >= 0) {
            u_char *rxbuf = malloc(70000);
            size_t rxlen = 0, asn_len = 0;
            int iter;

            if (rxbuf && _t132_send_get(fd_bulk)) {
                for (iter = 0; iter < 200; iter++) {
                    ssize_t rrc;

                    _t132_pump_once(-1, 10000);
                    rrc = recv(fd_bulk, rxbuf + rxlen, 70000 - rxlen, 0);
                    if (rrc > 0)
                        rxlen += (size_t)rrc;
                    if (rxlen > 0) {
                        asn_len = asn_check_packet(rxbuf, rxlen);
                        if (asn_len > 0 && rxlen >= asn_len)
                            break;
                    }
                }
            }
            OK(asn_len >= 60000 && rxlen >= asn_len,
               "60 KB SNMPv2c response arrived intact over accepted TCP socket");
            free(rxbuf);
            close(fd_bulk);
        }
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_SERVERSENDBUF,
                           0);
    }

    /*
     * Verify that a session for which sending fails outside snmp_read(), e.g. a
     * delayed AgentX or proxy reply, is freed by a single snmp_select_info2()
     * call.
     */
    {
        int fd_late = _t132_connect(socket(AF_INET, SOCK_STREAM, 0),
                                    (struct sockaddr *)&sin, sizeof(sin),
                                    FALSE);

        OK(fd_late >= 0, "connect peer for delayed replies");
        if (fd_late >= 0) {
            int iter, failed = 0;

            t132_delegate = 1;
            if (_t132_send_get(fd_late)) {
                for (iter = 0; iter < 200 && !t132_delegated_pdu; iter++)
                    _t132_pump_once(-1, 10000);
            }
            t132_delegate = 0;
            OK(t132_delegated_pdu != NULL, "received request to be delayed");
            if (t132_delegated_pdu) {
                netsnmp_large_fd_set fdset;
                struct timeval timeout;
                int fds = 0, block = 1;

                for (iter = 0; iter < 500 && !failed; iter++)
                    failed = !_t132_send_large_reply(t132_delegated_session,
                                                     t132_delegated_pdu);
                OKF(failed, ("delayed reply %d failed", iter));
                OK(snmp_sess_pointer(t132_delegated_session) != NULL,
                   "session still exists after the send failure");

                timerclear(&timeout);
                netsnmp_large_fd_set_init(&fdset, FD_SETSIZE);
                NETSNMP_LARGE_FD_ZERO(&fdset);
                snmp_select_info2(&fds, &fdset, &timeout, &block);
                netsnmp_large_fd_set_cleanup(&fdset);
                OK(snmp_sess_pointer(t132_delegated_session) == NULL,
                   "a single snmp_select_info2() call freed the session");
                snmp_free_pdu(t132_delegated_pdu);
                t132_delegated_pdu = NULL;
            }
            close(fd_late);
        }
    }
#endif

    _t132_test_unread_flood("tcp4", AF_INET, (const struct sockaddr *)&sin,
                            sizeof(sin));

#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
    {
        netsnmp_transport *t6 =
            netsnmp_transport_open_server("snmp", "tcp6:[::1]:0");

        if (t6) {
            struct sockaddr_in6 sin6;
            socklen_t sin6_len = sizeof(sin6);
            netsnmp_session session6;

            OK(getsockname(t6->sock, (struct sockaddr *)&sin6, &sin6_len) == 0,
               "query the IPv6 port number");
            snmp_sess_init(&session6);
            session6.isAuthoritative = SNMP_SESS_AUTHORITATIVE;
#ifndef NETSNMP_DISABLE_SNMPV2C
            session6.callback = _t132_large_reply_cb;
#endif
            OK(snmp_add(&session6, t6, NULL, NULL) != NULL,
               "add the IPv6 session");
            _t132_test_unread_flood("tcp6", AF_INET6,
                                    (const struct sockaddr *)&sin6,
                                    sizeof(sin6));
        } else {
            OK(1, "tcp6 unread-reply test # SKIP IPv6 loopback unavailable");
        }
    }
#endif

done:
    snmp_shutdown("T132tcp_unread_replies");
    alarm(0);
    return 0;
#endif
