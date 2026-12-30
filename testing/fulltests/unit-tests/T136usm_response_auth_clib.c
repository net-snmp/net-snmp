/* HEADER Testing that SNMPv3 messages failing authentication are ignored */

#if !defined(NETSNMP_SECMOD_USM) || defined(NETSNMP_DISABLE_SHA1) || \
    !defined(NETSNMP_TRANSPORT_UDP_DOMAIN) || !defined(HAVE_FORK) || \
    defined(NETSNMP_NO_LISTEN_SUPPORT) || defined(WIN32)
printf("1..0 # skip USM, SHA1, UDP, listener or fork() not available\n");
__did_plan = 1;
return 0;
#else
    int run_t136(void);
    int rc = run_t136();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/lcd_time.h>
#include <net-snmp/library/snmpusm.h>
#include <signal.h>
#include <sys/wait.h>

struct t136_cb_state {
    int calls;
    int last_op;
    int last_errno;
    int last_cmd;
};

static int
t136_cb(int op, netsnmp_session *session, int reqid, netsnmp_pdu *pdu,
        void *magic)
{
    struct t136_cb_state *st = magic;

    (void)reqid;
    st->calls++;
    st->last_op = op;
    st->last_errno = session->s_snmp_errno;
    st->last_cmd = pdu ? pdu->command : -1;
    return 1;
}

static int
t136_ber_skip(const u_char **pp, size_t *rem, u_char *tagp,
              const u_char **valp, size_t *val_lenp)
{
    const u_char *p = *pp;
    size_t len, nbytes;

    if (*rem < 2)
        return -1;
    if (tagp)
        *tagp = p[0];
    p++;
    (*rem)--;
    if (*p < 0x80) {
        len = *p++;
        (*rem)--;
    } else {
        nbytes = *p++ & 0x7f;
        (*rem)--;
        if (nbytes == 0 || nbytes > sizeof(len) || *rem < nbytes)
            return -1;
        len = 0;
        while (nbytes--) {
            len = (len << 8) | *p++;
            (*rem)--;
        }
    }
    if (*rem < len)
        return -1;
    if (valp)
        *valp = p;
    if (val_lenp)
        *val_lenp = len;
    *pp = p + len;
    *rem -= len;
    return 0;
}

static int
t136_is_report(const u_char *buf, size_t len)
{
    const u_char *p = buf, *val;
    size_t rem = len, vlen;
    u_char tag;

    if (t136_ber_skip(&p, &rem, &tag, &val, &vlen) < 0 || tag != 0x30)
        return 0;
    p = val;
    rem = vlen;
    if (t136_ber_skip(&p, &rem, NULL, NULL, NULL) < 0 || /* msgVersion */
        t136_ber_skip(&p, &rem, NULL, NULL, NULL) < 0 || /* msgGlobalData */
        t136_ber_skip(&p, &rem, NULL, NULL, NULL) < 0 || /* msgSecurityParameters */
        t136_ber_skip(&p, &rem, &tag, &val, &vlen) < 0 || tag != 0x30)
        return 0;
    p = val;
    rem = vlen;
    if (t136_ber_skip(&p, &rem, NULL, NULL, NULL) < 0 || /* contextEngineID */
        t136_ber_skip(&p, &rem, NULL, NULL, NULL) < 0 || /* contextName */
        t136_ber_skip(&p, &rem, &tag, NULL, NULL) < 0)   /* PDU */
        return 0;
    return tag == SNMP_MSG_REPORT;
}

int
run_t136(void)
{
    /*
     * authNoPriv message for user "user" with msgID 0x11223344, request-id
     * 0x22334455 and sysLocation.0 = "forged". The 12 bytes at MAC_OFFSET are
     * the message authentication code, MSG_FLAGS_OFFSET is msgFlags, and
     * PDU_TYPE_OFFSET is the ASN.1 PDU tag.
     */
    enum {
        MSG_FLAGS_OFFSET = 20,
        MAC_OFFSET = 52,
        MAC_LEN = 12,
        PDU_TYPE_OFFSET = 80
    };
    static const u_char response_template[] = {
        0x30, 0x72, 0x02, 0x01, 0x03, 0x30, 0x11, 0x02, 0x04, 0x11, 0x22, 0x33,
        0x44, 0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x01, 0x02, 0x01, 0x03,
        0x04, 0x28, 0x30, 0x26, 0x04, 0x08, 0x80, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x03, 0x04, 0x02, 0x01, 0x01, 0x02, 0x01, 0x64, 0x04, 0x04, 0x75, 0x73,
        0x65, 0x72, 0x04, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x30, 0x30, 0x04, 0x08, 0x80, 0x00,
        0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x04, 0x00, 0xa2, 0x22, 0x02, 0x04,
        0x22, 0x33, 0x44, 0x55, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x14,
        0x30, 0x12, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00,
        0x04, 0x06, 0x66, 0x6f, 0x72, 0x67, 0x65, 0x64,
    };
    /* Same message layout with an 8-byte privParameters field for authPriv. */
    static const u_char authpriv_template[] = {
        0x30, 0x7a, 0x02, 0x01, 0x03, 0x30, 0x11, 0x02, 0x04, 0x11, 0x22, 0x33,
        0x44, 0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x07, 0x02, 0x01, 0x03,
        0x04, 0x30, 0x30, 0x2e, 0x04, 0x08, 0x80, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x03, 0x04, 0x02, 0x01, 0x01, 0x02, 0x01, 0x64, 0x04, 0x04, 0x75, 0x73,
        0x65, 0x72, 0x04, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x30, 0x30, 0x04, 0x08, 0x80, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x03, 0x04, 0x04, 0x00, 0xa0, 0x22, 0x02, 0x04, 0x22, 0x33, 0x44, 0x55,
        0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x14, 0x30, 0x12, 0x06, 0x08,
        0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00, 0x04, 0x06, 0x66, 0x6f,
        0x72, 0x67, 0x65, 0x64,
    };
    static const u_char engine_id[] = {
        0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    static const char passphrase[] = "test-passphrase";
    static const oid sys_location[] = { 1, 3, 6, 1, 2, 1, 1, 6, 0 };
    static const struct {
        const char *name;
        u_char pdu_type;
        u_char msg_flags;
        int valid_mac;
        int authoritative;
    } synch_cases[] = {
        { "valid-MAC RESPONSE", SNMP_MSG_RESPONSE, 0x01, 1,
          SNMP_SESS_UNKNOWNAUTH },
        { "wrong-MAC RESPONSE", SNMP_MSG_RESPONSE, 0x01, 0,
          SNMP_SESS_UNKNOWNAUTH },
        { "wrong-MAC GET on non-authoritative session", SNMP_MSG_GET, 0x05, 0,
          SNMP_SESS_UNKNOWNAUTH },
        { "wrong-MAC GET on authoritative session", SNMP_MSG_GET, 0x05, 0,
          SNMP_SESS_AUTHORITATIVE },
    };
    static const struct {
        const char *name;
        const u_char *tmpl;
        size_t tmpl_len;
        u_char pdu_type;
        u_char msg_flags;
        int authoritative;
        int expect_calls;
        int expect_cmd;
        int expect_report;
    } cb_cases[] = {
        { "wrong-MAC RESPONSE on authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_RESPONSE, 0x01,
          SNMP_SESS_AUTHORITATIVE, 0, -1, 0 },
        { "wrong-MAC REPORT on authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_REPORT, 0x01,
          SNMP_SESS_AUTHORITATIVE, 0, -1, 0 },
        { "wrong-MAC TRAP2 on non-authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_TRAP2, 0x01,
          SNMP_SESS_UNKNOWNAUTH, 0, -1, 0 },
        { "wrong-MAC INFORM on authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_INFORM, 0x05,
          SNMP_SESS_AUTHORITATIVE, 0, -1, 1 },
        { "wrong-MAC GET on non-authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_GET, 0x05,
          SNMP_SESS_UNKNOWNAUTH, 0, -1, 0 },
        { "wrong-MAC GET on authoritative session", response_template,
          sizeof(response_template), SNMP_MSG_GET, 0x05,
          SNMP_SESS_AUTHORITATIVE, 1, SNMP_MSG_GET, 1 },
#if defined(HAVE_AES) || !defined(NETSNMP_DISABLE_DES)
        { "wrong-MAC reportable authPriv on authoritative session",
          authpriv_template, sizeof(authpriv_template), SNMP_MSG_GET, 0x07,
          SNMP_SESS_AUTHORITATIVE, 1, 0, 1 },
        { "wrong-MAC non-reportable authPriv on authoritative session",
          authpriv_template, sizeof(authpriv_template), SNMP_MSG_GET, 0x03,
          SNMP_SESS_AUTHORITATIVE, 0, -1, 0 },
#endif
    };
    u_char ku[USM_LENGTH_KU_HASHBLOCK], kul[USM_LENGTH_KU_HASHBLOCK];
    size_t ku_len = sizeof(ku), kul_len = sizeof(kul);
    struct usmUser *user;
    size_t i;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T136usm_response_auth");

    OK(generate_Ku(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                   (const u_char *)passphrase, strlen(passphrase), ku,
                   &ku_len) == SNMPERR_SUCCESS, "generate Ku");
    OK(generate_kul(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                    engine_id, sizeof(engine_id), ku, ku_len, kul,
                    &kul_len) == SNMPERR_SUCCESS, "generate Kul");

    user = usm_create_user();
    OK(user != NULL, "create USM user");
    if (!user)
        goto out;
    user->name = strdup("user");
    user->secName = strdup("user");
    user->engineID = netsnmp_memdup(engine_id, sizeof(engine_id));
    user->engineIDLen = sizeof(engine_id);
    SNMP_FREE(user->authProtocol);
    user->authProtocol = snmp_duplicate_objid(usmHMACSHA1AuthProtocol,
                                              USM_AUTH_PROTO_SHA_LEN);
    user->authProtocolLen = USM_AUTH_PROTO_SHA_LEN;
    user->authKey = netsnmp_memdup(kul, kul_len);
    user->authKeyLen = kul_len;
#ifdef HAVE_AES
    SNMP_FREE(user->privProtocol);
    user->privProtocol = snmp_duplicate_objid(usmAESPrivProtocol,
                                              USM_PRIV_PROTO_AES_LEN);
    user->privProtocolLen = USM_PRIV_PROTO_AES_LEN;
    user->privKey = netsnmp_memdup(kul, 16);
    user->privKeyLen = 16;
#elif !defined(NETSNMP_DISABLE_DES)
    SNMP_FREE(user->privProtocol);
    user->privProtocol = snmp_duplicate_objid(usmDESPrivProtocol,
                                              USM_PRIV_PROTO_DES_LEN);
    user->privProtocolLen = USM_PRIV_PROTO_DES_LEN;
    user->privKey = netsnmp_memdup(kul, 16);
    user->privKeyLen = 16;
#endif
    user->userStatus = RS_ACTIVE;
    usm_add_user(user);
    set_exact_engineID(engine_id, sizeof(engine_id));
    set_enginetime(engine_id, sizeof(engine_id), 1, 100, TRUE);

    for (i = 0; i < sizeof(synch_cases) / sizeof(synch_cases[0]); i++) {
        u_char msg[sizeof(response_template)], request[2048];
        struct sockaddr_in sin;
        socklen_t sin_len = sizeof(sin);
        netsnmp_session session;
        void *sessp;
        netsnmp_pdu *pdu, *response = NULL;
        char peername[32];
        pid_t pid;
        int fd, status;

        memcpy(msg, response_template, sizeof(msg));
        msg[MSG_FLAGS_OFFSET] = synch_cases[i].msg_flags;
        msg[PDU_TYPE_OFFSET] = synch_cases[i].pdu_type;
        if (synch_cases[i].valid_mac) {
            u_char mac[MAC_LEN];
            size_t mac_len = sizeof(mac);

            OK(sc_generate_keyed_hash(usmHMACSHA1AuthProtocol,
                                      USM_AUTH_PROTO_SHA_LEN, kul, kul_len,
                                      msg, sizeof(msg), mac,
                                      &mac_len) == SNMPERR_SUCCESS,
               "compute the message authentication code");
            memcpy(msg + MAC_OFFSET, mac, sizeof(mac));
        }

        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        OK(fd >= 0 && bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0 &&
           getsockname(fd, (struct sockaddr *)&sin, &sin_len) == 0,
           "create the responder socket");

        fflush(stdout);
        pid = fork();
        if (pid == 0) {
            int sent = 0;

            alarm(5);
            /* Answer probe + request, but ignore REPORTs to avoid ping-pong. */
            while (sent < 2) {
                ssize_t n;

                sin_len = sizeof(sin);
                n = recvfrom(fd, request, sizeof(request), 0,
                             (struct sockaddr *)&sin, &sin_len);
                if (n < 0)
                    break;
                if (t136_is_report(request, (size_t)n))
                    continue;
                sendto(fd, msg, sizeof(msg), 0, (struct sockaddr *)&sin,
                       sin_len);
                sent++;
            }
            _exit(0);
        }
        OK(pid > 0, "start the responder");

        snprintf(peername, sizeof(peername), "udp:127.0.0.1:%d",
                 ntohs(sin.sin_port));
        snmp_sess_init(&session);
        session.version = SNMP_VERSION_3;
        session.peername = peername;
        session.timeout = 500000;
        session.retries = 0;
        session.flags |= SNMP_FLAGS_DONT_PROBE;
        session.isAuthoritative = synch_cases[i].authoritative;
        session.securityName = NETSNMP_REMOVE_CONST(char *, "user");
        session.securityNameLen = strlen(session.securityName);
        session.securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
        session.securityAuthProto =
            NETSNMP_REMOVE_CONST(oid *, usmHMACSHA1AuthProtocol);
        session.securityAuthProtoLen = USM_AUTH_PROTO_SHA_LEN;
        memcpy(session.securityAuthKey, ku, ku_len);
        session.securityAuthKeyLen = ku_len;
        session.securityEngineID = NETSNMP_REMOVE_CONST(u_char *, engine_id);
        session.securityEngineIDLen = sizeof(engine_id);
        session.contextEngineID = NETSNMP_REMOVE_CONST(u_char *, engine_id);
        session.contextEngineIDLen = sizeof(engine_id);
        sessp = snmp_sess_open(&session);
        OK(sessp, "open the SNMPv3 session");

        pdu = snmp_pdu_create(SNMP_MSG_GET);
        pdu->msgid = 0x11223344;
        pdu->reqid = 0x22334455;
        snmp_add_null_var(pdu, sys_location, OID_LENGTH(sys_location));
        status = snmp_sess_synch_response(sessp, pdu, &response);
        if (synch_cases[i].valid_mac)
            OKF(status == STAT_SUCCESS && response && response->variables,
                ("%s is accepted: status %d", synch_cases[i].name, status));
        else
            OKF(status == STAT_TIMEOUT && !response,
                ("%s times out without accepting or aborting: status %d",
                 synch_cases[i].name, status));

        snmp_free_pdu(response);
        snmp_sess_close(sessp);
        if (pid > 0) {
            kill(pid, SIGTERM);
            waitpid(pid, NULL, 0);
        }
        if (fd >= 0)
            close(fd);
    }

    for (i = 0; i < sizeof(cb_cases) / sizeof(cb_cases[0]); i++) {
        u_char msg[sizeof(authpriv_template)], reply[2048];
        netsnmp_transport *t;
        netsnmp_session session;
        void *sessp;
        struct t136_cb_state st;
        struct sockaddr_in sin;
        socklen_t sin_len = sizeof(sin);
        netsnmp_large_fd_set fds;
        fd_set rfds;
        struct timeval tv;
        int numfds = 0, block = 0, sender, count, got_report = 0;

        memset(&st, 0, sizeof(st));
        memcpy(msg, cb_cases[i].tmpl, cb_cases[i].tmpl_len);
        msg[MSG_FLAGS_OFFSET] = cb_cases[i].msg_flags;
        msg[PDU_TYPE_OFFSET + (cb_cases[i].tmpl_len -
                               sizeof(response_template))] =
            cb_cases[i].pdu_type;

        t = netsnmp_transport_open_server("T136usm_response_auth",
                                          "udp:127.0.0.1:0");
        OK(t != NULL, "open server UDP transport");
        if (!t)
            continue;
        OK(getsockname(t->sock, (struct sockaddr *)&sin, &sin_len) == 0,
           "get server UDP port");

        snmp_sess_init(&session);
        session.version = SNMP_VERSION_3;
        session.isAuthoritative = cb_cases[i].authoritative;
        session.callback = t136_cb;
        session.callback_magic = &st;
        sessp = snmp_sess_add(&session, t, NULL, NULL);
        OK(sessp != NULL, "add session with callback");
        if (!sessp) {
            netsnmp_transport_free(t);
            continue;
        }

        sender = socket(AF_INET, SOCK_DGRAM, 0);
        OK(sender >= 0 &&
           sendto(sender, msg, cb_cases[i].tmpl_len, 0,
                  (struct sockaddr *)&sin, sin_len) ==
               (ssize_t)cb_cases[i].tmpl_len,
           "send test packet");

        netsnmp_large_fd_set_init(&fds, FD_SETSIZE);
        NETSNMP_LARGE_FD_ZERO(&fds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        snmp_sess_select_info2(sessp, &numfds, &fds, &tv, &block);
        count = netsnmp_large_fd_set_select(numfds, &fds, NULL, NULL, &tv);
        if (count > 0)
            snmp_sess_read2(sessp, &fds);
        netsnmp_large_fd_set_cleanup(&fds);

        if (sender >= 0) {
            FD_ZERO(&rfds);
            FD_SET(sender, &rfds);
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
            if (select(sender + 1, &rfds, NULL, NULL, &tv) > 0 &&
                recv(sender, reply, sizeof(reply), 0) > 0)
                got_report = 1;
            close(sender);
        }

        OKF(st.calls == cb_cases[i].expect_calls &&
            (!cb_cases[i].expect_calls ||
             (st.last_op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE &&
              st.last_errno == SNMPERR_USM_AUTHENTICATIONFAILURE &&
              st.last_cmd == cb_cases[i].expect_cmd)) &&
            got_report == cb_cases[i].expect_report,
            ("%s callback calls=%d (expected %d), errno=%d, cmd=0x%x, "
             "report=%d (expected %d)",
             cb_cases[i].name, st.calls, cb_cases[i].expect_calls,
             st.last_errno, st.last_cmd, got_report,
             cb_cases[i].expect_report));

        snmp_sess_close(sessp);
    }

out:
    snmp_shutdown("T136usm_response_auth");
    return 0;
#endif
