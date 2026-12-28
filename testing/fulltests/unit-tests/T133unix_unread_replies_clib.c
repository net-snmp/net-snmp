/* HEADER Testing that a Unix socket peer that does not read replies cannot block us */
#if !defined(NETSNMP_TRANSPORT_UNIX_DOMAIN) || \
    !defined(NETSNMP_SECMOD_USM) || \
    defined(WIN32)
printf("1..0 # skip Unix domain sockets, USM or alarm() not available\n");
__did_plan = 1;
return 0;
#else
    int run_t133(void);
    int rc = run_t133();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <net-snmp/library/snmpUnixDomain.h>
#include <signal.h>

/* An SNMPv3 engine ID discovery probe. It is answered with a Report. */
static const u_char t133_probe[] = {
    0x30, 0x38, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01, 0x02, 0x03,
    0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x10, 0x30,
    0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x04,
    0x00, 0x04, 0x00, 0x30, 0x11, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0b, 0x02,
    0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
};

/* The most recently accepted session. */
static netsnmp_session *t133_accepted;

static int
_t133_cb(int op, netsnmp_session *session, int reqid, netsnmp_pdu *pdu,
         void *magic)
{
    (void)reqid;
    (void)pdu;
    (void)magic;
    if (op == NETSNMP_CALLBACK_OP_CONNECT)
        t133_accepted = session;
    else if (op == NETSNMP_CALLBACK_OP_DISCONNECT && session == t133_accepted)
        t133_accepted = NULL;
    return 1;
}

static void
_t133_pump_once(int wait_usec)
{
    netsnmp_large_fd_set fdset;
    struct timeval timeout;
    int fds = 0, block = 0;

    netsnmp_large_fd_set_init(&fdset, FD_SETSIZE);
    NETSNMP_LARGE_FD_ZERO(&fdset);
    timerclear(&timeout);
    snmp_select_info2(&fds, &fdset, &timeout, &block);
    timeout.tv_sec = 0;
    timeout.tv_usec = wait_usec;
    if (netsnmp_large_fd_set_select(fds, &fdset, NULL, NULL, &timeout) > 0)
        snmp_read2(&fdset);
    netsnmp_large_fd_set_cleanup(&fdset);
}

/* Read from all accepted sockets, whether or not data is available. */
static void
_t133_read_all(const netsnmp_transport *listener)
{
    netsnmp_large_fd_set fdset;
    struct timeval timeout;
    int fds = 0, block = 0;

    netsnmp_large_fd_set_init(&fdset, FD_SETSIZE);
    NETSNMP_LARGE_FD_ZERO(&fdset);
    timerclear(&timeout);
    snmp_select_info2(&fds, &fdset, &timeout, &block);
    /* accept() would block. */
    NETSNMP_LARGE_FD_CLR(listener->sock, &fdset);
    snmp_read2(&fdset);
    netsnmp_large_fd_set_cleanup(&fdset);
}

static int
_t133_connect(const struct sockaddr_un *addr)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd >= 0 &&
        connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) != 0) {
        close(fd);
        fd = -1;
    }
    if (fd >= 0)
        netsnmp_set_non_blocking_mode(fd, 1);
    return fd;
}

/* Verify that a large message can be sent before the peer starts reading. */
static void
_t133_test_large_message(const struct sockaddr_un *addr)
{
    enum { MSG_SIZE = 200000 };
    netsnmp_transport *client = netsnmp_unix_transport(addr, 0), *server;
    char *msg = calloc(1, MSG_SIZE);
    int i, rc = -1, received = 0;

    OK(client && msg, "connect via the Unix transport");
    if (client && msg) {
        for (i = 0; i < 100 && !t133_accepted; i++)
            _t133_pump_once(10000);
        OK(t133_accepted != NULL, "connection accepted");
        if (t133_accepted) {
            server = snmp_sess_transport(snmp_sess_pointer(t133_accepted));
            rc = server->f_send(server, msg, MSG_SIZE, NULL, NULL);
            OKF(rc == MSG_SIZE, ("send %d bytes: %d", MSG_SIZE, rc));
            while (rc == MSG_SIZE && received < MSG_SIZE) {
                const int n = recv(client->sock, msg, MSG_SIZE, 0);

                if (n <= 0)
                    break;
                received += n;
            }
            OKF(received == MSG_SIZE, ("received %d bytes", received));
        }
    }
    free(msg);
    if (client) {
        client->f_close(client);
        netsnmp_transport_free(client);
    }
}

/* Verify that a peer that does not read replies is disconnected. */
static void
_t133_test_unread_flood(const struct sockaddr_un *addr,
                        const netsnmp_transport *listener)
{
    enum { MAX_BYTES = 16 * 1024 * 1024 };
    const int fd = _t133_connect(addr), fd_ok = _t133_connect(addr);
    int i, dropped = 0, got_reply = 0;
    size_t sent = 0;
    u_char buf[512];

    OK(fd >= 0 && fd_ok >= 0, "connect two peers");

    /* Reading from a connection without pending data must not close it. */
    for (i = 0; i < 10; i++)
        _t133_pump_once(1000);
    _t133_read_all(listener);

    while (fd >= 0 && sent < MAX_BYTES && !dropped) {
        for (i = 0; i < 500; i++) {
            const size_t offset = sent % sizeof(t133_probe);
            const int rc = send(fd, t133_probe + offset,
                                sizeof(t133_probe) - offset, 0);

            if (rc <= 0) {
                dropped = errno == EPIPE || errno == ECONNRESET;
                break;
            }
            sent += rc;
        }
        _t133_pump_once(1000);
    }
    OKF(dropped, ("unread-reply peer dropped after %lu bytes",
                  (unsigned long)sent));

    if (fd_ok >= 0 &&
        send(fd_ok, t133_probe, sizeof(t133_probe), 0) == sizeof(t133_probe)) {
        for (i = 0; i < 100 && !got_reply; i++) {
            _t133_pump_once(10000);
            got_reply = recv(fd_ok, buf, sizeof(buf), 0) > 0;
        }
    }
    OK(got_reply, "healthy peer still receives reply");
    if (fd >= 0)
        close(fd);
    if (fd_ok >= 0)
        close(fd_ok);
}

int
run_t133(void)
{
    netsnmp_transport *t;
    netsnmp_session session;
    struct sockaddr_un addr;
    char spec[sizeof(addr.sun_path) + 8];

    /* Without protection against blocking the alarm terminates this test. */
    alarm(60);
    signal(SIGPIPE, SIG_IGN);

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T133unix_unread_replies");

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/netsnmp_t133_%d",
             (int)getpid());
    snprintf(spec, sizeof(spec), "unix:%s", addr.sun_path);
    t = netsnmp_transport_open_server("snmp", spec);
    OK(t != NULL, "open a listening Unix transport");
    if (t) {
        snmp_sess_init(&session);
        session.isAuthoritative = SNMP_SESS_AUTHORITATIVE;
        session.callback = _t133_cb;
        OK(snmp_add(&session, t, NULL, NULL) != NULL, "add the session");
        _t133_test_large_message(&addr);
        _t133_test_unread_flood(&addr, t);
    }

    snmp_shutdown("T133unix_unread_replies");
    alarm(0);
    return 0;
#endif
