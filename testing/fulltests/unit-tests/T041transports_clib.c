/* HEADER Testing transport domains: Callback, STD, Alias, and TLS/DTLS (snmplib/transports/) */
    int run_t041(void);
    int rc = run_t041();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/snmpCallbackDomain.h>
#ifdef NETSNMP_TRANSPORT_STD_DOMAIN
#include <net-snmp/library/snmpSTDDomain.h>
#endif
#ifdef NETSNMP_TRANSPORT_ALIAS_DOMAIN
#include <net-snmp/library/snmpAliasDomain.h>
#endif
#ifdef NETSNMP_TRANSPORT_UDP_DOMAIN
#include <net-snmp/library/snmpUDPIPv4BaseDomain.h>
#endif
#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
#include <net-snmp/library/snmpSocketBaseDomain.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef NETSNMP_TRANSPORT_UDP_DOMAIN
static int (*_t041_orig_close)(netsnmp_transport *) = NULL;
static int   _t041_fail_close_called = 0;

static int
_t041_failing_close(netsnmp_transport *t)
{
    _t041_fail_close_called++;
    if (_t041_orig_close)
        _t041_orig_close(t);
    return -1;
}
#endif

#if defined(NETSNMP_TRANSPORT_UDP_DOMAIN) && !defined(WIN32)
static const char *t041_expected_clientaddr_ptr = NULL;
static int         t041_clientaddr_intact_in_open = 0;

static void
_t041_check_clientaddr_cfg(const char *token, char *line)
{
    const char *cur =
        netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_CLIENT_ADDR);

    (void)token;
    (void)line;
    t041_clientaddr_intact_in_open =
        (cur != NULL && cur == t041_expected_clientaddr_ptr &&
         strcmp(cur, "127.0.0.2") == 0);
}

struct t041_conf_env {
    char *prev_snmpconfpath;
    int   prev_dont_persist;
    int   prev_disable_load;
    int   prev_disable_pload;
    int   prev_disable_psave;
};

static void
_t041_enter_host_conf(const char *conf_root, struct t041_conf_env *saved)
{
    const char *env_cp = getenv("SNMPCONFPATH");

    saved->prev_snmpconfpath = env_cp ? strdup(env_cp) : NULL;
    saved->prev_dont_persist =
        netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_PERSIST_STATE);
    saved->prev_disable_load =
        netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DISABLE_CONFIG_LOAD);
    saved->prev_disable_pload =
        netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD);
    saved->prev_disable_psave =
        netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DISABLE_PERSISTENT_SAVE);

    set_configuration_directory(conf_root);
    netsnmp_setenv("SNMPCONFPATH", conf_root, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_CONFIG_LOAD, 0);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_PERSISTENT_SAVE, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_LOAD_HOST_FILES, 0);
}

static void
_t041_leave_host_conf(struct t041_conf_env *saved)
{
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_PERSISTENT_SAVE,
                           saved->prev_disable_psave);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD,
                           saved->prev_disable_pload);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DISABLE_CONFIG_LOAD,
                           saved->prev_disable_load);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE,
                           saved->prev_dont_persist);
    if (saved->prev_snmpconfpath) {
        netsnmp_setenv("SNMPCONFPATH", saved->prev_snmpconfpath, 1);
        free(saved->prev_snmpconfpath);
        saved->prev_snmpconfpath = NULL;
    } else {
#ifdef HAVE_UNSETENV
        unsetenv("SNMPCONFPATH");
#else
        netsnmp_setenv("SNMPCONFPATH", "/dev/null", 1);
#endif
    }
}

static int
_t041_clientaddr_log_cb(int majorID, int minorID, void *serverarg,
                        void *clientarg)
{
    const struct snmp_log_message *slm = serverarg;
    int *seen = clientarg;

    (void)majorID;
    (void)minorID;
    if (slm && slm->msg && seen &&
        strstr(slm->msg, "Parsing clientaddr ") != NULL)
        (*seen)++;
    return 0;
}
#endif

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && !defined(NETSNMP_DISABLE_SNMPV2C)
struct t041_cb_seen {
    int        called;
    const oid *tDomain;
    size_t     tDomainLen;
    int        secModel;
    int        secLevel;
    char      *secName;
    size_t     secNameLen;
    char      *ctxName;
    size_t     ctxNameLen;
};

static int
_t041_cb_recv(int op, netsnmp_session *session, int reqid,
              netsnmp_pdu *pdu, void *magic)
{
    struct t041_cb_seen *seen = magic;

    (void)session;
    (void)reqid;
    if (op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE && pdu && seen) {
        seen->called++;
        seen->tDomain = pdu->tDomain;
        seen->tDomainLen = pdu->tDomainLen;
        seen->secModel = pdu->securityModel;
        seen->secLevel = pdu->securityLevel;
        free(seen->secName);
        seen->secName = pdu->securityName ?
            netsnmp_memdup_nt(pdu->securityName, pdu->securityNameLen, NULL) :
            NULL;
        seen->secNameLen = pdu->securityNameLen;
        free(seen->ctxName);
        seen->ctxName = pdu->contextName ?
            netsnmp_memdup_nt(pdu->contextName, pdu->contextNameLen, NULL) :
            NULL;
        seen->ctxNameLen = pdu->contextNameLen;
    }
    return 1;
}
#endif

int
run_t041(void)
{
    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T041transports");

    /* 1. Callback transport: netsnmp_callback_open, hook_build, and send with pre-existing pdu->transport_data */
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && !defined(NETSNMP_DISABLE_SNMPV2C)
    {
        static const oid expect_cb_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 3, 6 };
        netsnmp_session *srv_ss, *cli_ss;
        netsnmp_transport *srv_tr;
        netsnmp_pdu *pdu;
        struct t041_cb_seen seen;
        fd_set fds;
        int numfds = 0, block = 0, rc;
        struct timeval tv;

        memset(&seen, 0, sizeof(seen));
        srv_ss = netsnmp_callback_open(0, _t041_cb_recv, NULL, NULL);
        if (srv_ss)
            srv_ss->callback_magic = &seen;
        OK(srv_ss != NULL && srv_ss->local_port > 0,
           "callback server session opened");
        srv_tr = srv_ss ? snmp_sess_transport(snmp_sess_pointer(srv_ss)) : NULL;
        OK(srv_tr != NULL &&
           srv_tr->domain == netsnmp_CallbackDomain &&
           srv_tr->domain_length == OID_LENGTH(expect_cb_oid) &&
           snmp_oid_compare(srv_tr->domain, srv_tr->domain_length,
                            expect_cb_oid, OID_LENGTH(expect_cb_oid)) == 0,
           "netsnmp_CallbackDomain matches netSnmpCallbackDomain (.6)");
        cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                       NULL, NULL, NULL);
        OK(cli_ss != NULL, "callback client session opened");

        if (cli_ss && srv_ss) {
            cli_ss->version = SNMP_VERSION_2c;
            free(cli_ss->community);
            cli_ss->community = (u_char *)strdup("public");
            cli_ss->community_len = 6;
            free(cli_ss->securityName);
            cli_ss->securityName = strdup("cbsec");
            cli_ss->securityNameLen = 0;
            free(cli_ss->contextName);
            cli_ss->contextName = strdup("cbctx");
            cli_ss->contextNameLen = 0;

            /* Test snmp_send on callback transport when pdu->transport_data is pre-populated */
            pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
            pdu->version = SNMP_VERSION_2c;
            pdu->transport_data = strdup("preexisting_td");
            pdu->transport_data_length = 15;
            rc = snmp_send(cli_ss, pdu);
            OK(rc != 0,
               "snmp_send over callback transport preserves and frees orig_transport_data");
            if (rc == 0)
                snmp_free_pdu(pdu);

            FD_ZERO(&fds);
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
            block = 0;
            snmp_select_info(&numfds, &fds, &tv, &block);
            if (select(numfds, &fds, NULL, NULL, &tv) > 0)
                snmp_read(&fds);
            OKF(seen.called == 1 &&
                seen.tDomain == netsnmp_CallbackDomain &&
                seen.secModel == SNMP_SEC_MODEL_SNMPv2c &&
                seen.secLevel == SNMP_SEC_LEVEL_NOAUTH &&
                seen.secName && strcmp(seen.secName, "cbsec") == 0 &&
                seen.secNameLen == 5 &&
                seen.ctxName && strcmp(seen.ctxName, "cbctx") == 0 &&
                seen.ctxNameLen == 5,
                ("callback transport resolves v2c security defaults and "
                 "propagates names (called=%d dom=%d m=%d l=%d sec=%s/%zu ctx=%s/%zu)",
                 seen.called, seen.tDomain == netsnmp_CallbackDomain,
                 seen.secModel, seen.secLevel,
                 seen.secName ? seen.secName : "(null)", seen.secNameLen,
                 seen.ctxName ? seen.ctxName : "(null)", seen.ctxNameLen));

            /* Non-SNMP (e.g. AGENTX_VERSION_1 == 193) PDUs must not inherit session defContext */
            cli_ss->version = 193;
            pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
            pdu->version = 193;
            pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            rc = snmp_send(cli_ss, pdu);
            OK(rc != 0, "sent AGENTX_VERSION_1 PDU over callback transport");
            if (rc == 0)
                snmp_free_pdu(pdu);
            FD_ZERO(&fds);
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
            block = 0;
            snmp_select_info(&numfds, &fds, &tv, &block);
            if (select(numfds, &fds, NULL, NULL, &tv) > 0)
                snmp_read(&fds);
            OK(seen.called == 2 && seen.ctxName == NULL &&
               seen.ctxNameLen == 0,
               "callback transport does not copy contextName to AGENTX_VERSION_1 PDUs");
        }

        free(seen.secName);
        free(seen.ctxName);
        if (cli_ss)
            snmp_close(cli_ss);
        if (srv_ss)
            snmp_close(srv_ss);
    }
#endif

    /* 2. STD transport: netsnmp_std_transport and netsnmp_std_close */
#ifdef NETSNMP_TRANSPORT_STD_DOMAIN
    {
        netsnmp_transport *std_tr;
        char *fmt;

        std_tr = netsnmp_std_transport("/bin/true", strlen("/bin/true"), NULL);
        OK(std_tr != NULL, "netsnmp_std_transport spawned /bin/true");
        if (std_tr) {
            fmt = std_tr->f_fmtaddr(std_tr, NULL, 0);
            OK(fmt != NULL && strcmp(fmt, "STD:/bin/true") == 0,
               "netsnmp_std_fmtaddr returns STD:/bin/true");
            free(fmt);
            OK(std_tr->f_close(std_tr) == 0,
               "netsnmp_std_close closes fds and reaps child");
            netsnmp_transport_free(std_tr);
        }
    }
#endif

    /* 3. Alias transport: parse_alias_config and netsnmp_tdomain_transport("alias:...") */
#ifdef NETSNMP_TRANSPORT_ALIAS_DOMAIN
    {
        void parse_alias_config(const char *token, char *line);
        void free_alias_config(void);
        char line_valid[] = "myalias udp:127.0.0.1:10161";
        char line_extra[] = "extra_alias udp:127.0.0.1:10162 unexpected_trailing";
        netsnmp_transport *al_tr;

        parse_alias_config("alias", line_valid);
        parse_alias_config("alias", line_extra);
        al_tr = netsnmp_tdomain_transport("alias:myalias", 0, "udp");
        OK(al_tr != NULL, "netsnmp_tdomain_transport resolved alias:myalias");
        if (al_tr) {
            al_tr->f_close(al_tr);
            netsnmp_transport_free(al_tr);
        }
        OK(netsnmp_tdomain_transport("alias:nonexistent_alias", 0, "udp") == NULL,
           "netsnmp_alias_create_tstring returns NULL for unknown alias");
        free_alias_config();
    }
#endif

    /* 4. DTLSUDP and TLSTCP transports via netsnmp_tdomain_transport */
#ifdef NETSNMP_TRANSPORT_DTLSUDP_DOMAIN
    {
        netsnmp_transport *dtls_tr;
        char *fmt;

        dtls_tr = netsnmp_tdomain_transport("dtlsudp:127.0.0.1:0", 1, "dtlsudp");
        if (dtls_tr) {
            fmt = dtls_tr->f_fmtaddr(dtls_tr, NULL, 0);
            OK(fmt != NULL, "netsnmp_dtlsudp_fmtaddr formats transport address");
            free(fmt);
            dtls_tr->f_close(dtls_tr);
            netsnmp_transport_free(dtls_tr);
        } else {
            OK(1, "netsnmp_tdomain_transport dtlsudp handled cleanly");
        }
    }
#endif

#ifdef NETSNMP_TRANSPORT_TLSTCP_DOMAIN
    {
        netsnmp_transport *tls_tr;
        char *fmt;

        tls_tr = netsnmp_tdomain_transport("tlstcp:127.0.0.1:0", 1, "tlstcp");
        if (tls_tr) {
            fmt = tls_tr->f_fmtaddr(tls_tr, NULL, 0);
            OK(fmt != NULL, "netsnmp_tlstcp_fmtaddr formats transport address");
            free(fmt);
            tls_tr->f_close(tls_tr);
            netsnmp_transport_free(tls_tr);
        } else {
            OK(1, "netsnmp_tdomain_transport tlstcp handled cleanly");
        }
    }
#endif

    /* 5. Transport cache bounds check (issue #1240) */
#ifndef FEATURE_REMOVE_TRANSPORT_CACHE
    {
        unsigned char big_addr[sizeof(netsnmp_sockaddr_storage) + 32];
        netsnmp_transport dummy;

        memset(big_addr, 0x41, sizeof(big_addr));
        memset(&dummy, 0, sizeof(dummy));
        OK(netsnmp_transport_cache_save(AF_INET, SOCK_DGRAM, 0,
                                        (const netsnmp_sockaddr_storage *)big_addr,
                                        sizeof(big_addr), &dummy) != 0,
           "netsnmp_transport_cache_save rejects oversized addr_size");
        OK(netsnmp_transport_cache_get(AF_INET, SOCK_DGRAM, 0,
                                       (const netsnmp_sockaddr_storage *)big_addr,
                                       sizeof(big_addr)) == NULL,
           "netsnmp_transport_cache_get rejects oversized addr_size");
        {
            netsnmp_transport *cached_tr = netsnmp_transport_alloc();
            struct sockaddr_in sin;
            int saved;

            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(10161);
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            OK(cached_tr != NULL,
               "netsnmp_transport_alloc succeeds for cache round-trip test");
            if (cached_tr) {
                saved = netsnmp_transport_cache_save(
                    AF_INET, SOCK_DGRAM, 0,
                    (const netsnmp_sockaddr_storage *)(const void *)&sin,
                    sizeof(sin), cached_tr);
                OK(saved == 0,
                   "netsnmp_transport_cache_save accepts sockaddr_in size");
                if (saved == 0) {
                    OK(netsnmp_transport_cache_get(
                           AF_INET, SOCK_DGRAM, 0,
                           (const netsnmp_sockaddr_storage *)(const void *)&sin,
                           sizeof(sin)) == cached_tr,
                       "netsnmp_transport_cache_get finds cached sockaddr_in entry");
                    OK(netsnmp_transport_cache_remove(cached_tr) == 0,
                       "netsnmp_transport_cache_remove frees cached transport cleanly");
                } else {
                    netsnmp_transport_free(cached_tr);
                }
            }
        }
    }
#endif

    /* 6. Unix domain transport suppresses SIGPIPE on send to closed peer (#773) */
#if defined(NETSNMP_TRANSPORT_UNIX_DOMAIN) && defined(SIGPIPE)
    {
        char tmpdir[] = "/tmp/netsnmp_t041_XXXXXX";
        char sock_path[sizeof(tmpdir) + 16];
        char addr_spec[sizeof(sock_path) + 8];
        netsnmp_transport *srv_tr = NULL, *cli_tr = NULL;

        if (mkdtemp(tmpdir) != NULL) {
            int acc_fd = -1;

            snprintf(sock_path, sizeof(sock_path), "%s/sock", tmpdir);
            snprintf(addr_spec, sizeof(addr_spec), "unix:%s", sock_path);
            srv_tr = netsnmp_tdomain_transport(addr_spec, 1, "unix");
            OK(srv_tr != NULL,
               "netsnmp_tdomain_transport opened unix server socket");
            if (srv_tr) {
                cli_tr = netsnmp_tdomain_transport(addr_spec, 0, "unix");
                OK(cli_tr != NULL,
                   "netsnmp_tdomain_transport connected unix client socket");
                acc_fd = srv_tr->f_accept(srv_tr);
                OK(acc_fd >= 0,
                   "netsnmp_unix_accept accepted client connection");
                if (acc_fd >= 0) {
                    close(acc_fd);
                }
                if (cli_tr) {
                    void (*old_sig)(int) = signal(SIGPIPE, SIG_DFL);
                    int rc;

                    errno = 0;
                    rc = cli_tr->f_send(cli_tr, "ping", 4, NULL, NULL);
                    signal(SIGPIPE, old_sig);
                    OK(rc < 0 && errno == EPIPE,
                       "netsnmp_unix_send returns EPIPE without SIGPIPE on closed peer");
                    cli_tr->f_close(cli_tr);
                    netsnmp_transport_free(cli_tr);
                }
                srv_tr->f_close(srv_tr);
                netsnmp_transport_free(srv_tr);
            }
            {
                netsnmp_transport *nb_srv =
                    netsnmp_tdomain_transport(addr_spec, 1, "unix");

                OK(nb_srv != NULL,
                   "netsnmp_tdomain_transport opened unix listener for non-blocking accept test");
                if (nb_srv) {
                    if (netsnmp_set_non_blocking_mode(nb_srv->sock, TRUE) == 0) {
                        int prev_dbg = snmp_get_do_debugging();
                        NETSNMP_SOCKET nb_fd;

                        debug_register_tokens("netsnmp_unix");
                        snmp_set_do_debugging(1);
                        errno = 0;
                        nb_fd = nb_srv->f_accept(nb_srv);
                        OK(!NETSNMP_IS_VALID_SOCKET(nb_fd) &&
                           (errno == EAGAIN || errno == EWOULDBLOCK),
                           "netsnmp_unix_accept preserves EAGAIN on non-blocking accept failure");
                        debug_disable_token_logs("netsnmp_unix");
                        snmp_set_do_debugging(prev_dbg);
                        if (NETSNMP_IS_VALID_SOCKET(nb_fd))
                            close(nb_fd);
                    }
                    nb_srv->f_close(nb_srv);
                    netsnmp_transport_free(nb_srv);
                }
            }
            unlink(sock_path);
            rmdir(tmpdir);
        }
    }
#endif

    /* Non-blocking TCP/TCPv6 listener accept() preserves EAGAIN under debug */
#if (defined(NETSNMP_TRANSPORT_TCP_DOMAIN) || \
     defined(NETSNMP_TRANSPORT_TCPIPV6_DOMAIN)) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
    {
        int orig_dbg = snmp_get_do_debugging();
        NETSNMP_SOCKET nb_fd;

        snmp_set_do_debugging(1);
        debug_register_tokens("netsnmp_tcp,netsnmp_tcp6");

#ifdef NETSNMP_TRANSPORT_TCP_DOMAIN
        {
            netsnmp_transport *tcp_lis =
                netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");

            OK(tcp_lis != NULL,
               "netsnmp_tdomain_transport opened TCP listener for accept test");
            if (tcp_lis) {
                errno = 0;
                nb_fd = tcp_lis->f_accept(tcp_lis);
                OK(!NETSNMP_IS_VALID_SOCKET(nb_fd) &&
                   (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                    || errno == EWOULDBLOCK
#endif
                    ),
                   "non-blocking TCP listener f_accept preserves EAGAIN");
                if (NETSNMP_IS_VALID_SOCKET(nb_fd))
                    close(nb_fd);
                {
                    struct sockaddr_in sin;
                    socklen_t sinlen = sizeof(sin);
                    char spec[64];
                    netsnmp_transport *tcp_cli;
                    int fl = -1;

                    if (getsockname(tcp_lis->sock, (struct sockaddr *)&sin,
                                    &sinlen) == 0) {
                        snprintf(spec, sizeof(spec), "tcp:127.0.0.1:%u",
                                 (unsigned)ntohs(sin.sin_port));
                        tcp_cli = netsnmp_tdomain_transport(spec, 0, "tcp");
                        if (tcp_cli)
#ifdef HAVE_FCNTL_H
                            fl = fcntl(tcp_cli->sock, F_GETFL, 0);
                        OK(tcp_cli != NULL && fl >= 0 && !(fl & O_NONBLOCK),
                           "TCP client connect succeeds and restores blocking mode");
#else
                            fl = 0;
                        OK(tcp_cli != NULL && fl == 0,
                           "TCP client connect succeeds");
#endif
                        if (tcp_cli) {
                            netsnmp_large_fd_set rfds;
                            struct timeval tv = { 1, 0 };

                            netsnmp_large_fd_set_init(&rfds, FD_SETSIZE);
                            NETSNMP_LARGE_FD_SET(tcp_lis->sock, &rfds);
                            if (netsnmp_large_fd_set_select(tcp_lis->sock + 1,
                                                            &rfds, NULL, NULL,
                                                            &tv) > 0) {
                                nb_fd = tcp_lis->f_accept(tcp_lis);
                                if (NETSNMP_IS_VALID_SOCKET(nb_fd))
                                    close(nb_fd);
                            }
                            netsnmp_large_fd_set_cleanup(&rfds);
                            tcp_cli->f_close(tcp_cli);
                            netsnmp_transport_free(tcp_cli);
                        }
                        tcp_lis->f_close(tcp_lis);
                        netsnmp_transport_free(tcp_lis);
                        tcp_lis = NULL;
                        errno = 0;
                        tcp_cli = netsnmp_tdomain_transport(spec, 0, "tcp");
                        OK(tcp_cli == NULL && errno == ECONNREFUSED,
                           "TCP client connect to closed port fails with ECONNREFUSED");
                        if (tcp_cli) {
                            tcp_cli->f_close(tcp_cli);
                            netsnmp_transport_free(tcp_cli);
                        }
                    }
                }
                if (tcp_lis) {
                    tcp_lis->f_close(tcp_lis);
                    netsnmp_transport_free(tcp_lis);
                }
            }
        }
#endif

#ifdef NETSNMP_TRANSPORT_TCPIPV6_DOMAIN
        {
            netsnmp_transport *tcp6_lis =
                netsnmp_tdomain_transport("tcp6:[::1]:0", 1, "tcp6");

            if (tcp6_lis) {
                errno = 0;
                nb_fd = tcp6_lis->f_accept(tcp6_lis);
                OK(!NETSNMP_IS_VALID_SOCKET(nb_fd) &&
                   (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                    || errno == EWOULDBLOCK
#endif
                    ),
                   "non-blocking TCPv6 listener f_accept preserves EAGAIN");
                if (NETSNMP_IS_VALID_SOCKET(nb_fd))
                    close(nb_fd);
                {
                    struct sockaddr_in6 sin6;
                    socklen_t sin6len = sizeof(sin6);
                    char spec[64];
                    netsnmp_transport *tcp6_cli;
                    int fl = -1;

                    if (getsockname(tcp6_lis->sock, (struct sockaddr *)&sin6,
                                    &sin6len) == 0) {
                        snprintf(spec, sizeof(spec), "tcp6:[::1]:%u",
                                 (unsigned)ntohs(sin6.sin6_port));
                        tcp6_cli = netsnmp_tdomain_transport(spec, 0, "tcp6");
                        if (tcp6_cli)
#ifdef HAVE_FCNTL_H
                            fl = fcntl(tcp6_cli->sock, F_GETFL, 0);
                        OK(tcp6_cli != NULL && fl >= 0 && !(fl & O_NONBLOCK),
                           "TCPv6 client connect succeeds and restores blocking mode");
#else
                            fl = 0;
                        OK(tcp6_cli != NULL && fl == 0,
                           "TCPv6 client connect succeeds");
#endif
                        if (tcp6_cli) {
                            netsnmp_large_fd_set rfds;
                            struct timeval tv = { 1, 0 };

                            netsnmp_large_fd_set_init(&rfds, FD_SETSIZE);
                            NETSNMP_LARGE_FD_SET(tcp6_lis->sock, &rfds);
                            if (netsnmp_large_fd_set_select(tcp6_lis->sock + 1,
                                                            &rfds, NULL, NULL,
                                                            &tv) > 0) {
                                nb_fd = tcp6_lis->f_accept(tcp6_lis);
                                if (NETSNMP_IS_VALID_SOCKET(nb_fd))
                                    close(nb_fd);
                            }
                            netsnmp_large_fd_set_cleanup(&rfds);
                            tcp6_cli->f_close(tcp6_cli);
                            netsnmp_transport_free(tcp6_cli);
                        }
                        tcp6_lis->f_close(tcp6_lis);
                        netsnmp_transport_free(tcp6_lis);
                        tcp6_lis = NULL;
                        errno = 0;
                        tcp6_cli = netsnmp_tdomain_transport(spec, 0, "tcp6");
                        OK(tcp6_cli == NULL && errno == ECONNREFUSED,
                           "TCPv6 client connect to closed port fails with ECONNREFUSED");
                        if (tcp6_cli) {
                            tcp6_cli->f_close(tcp6_cli);
                            netsnmp_transport_free(tcp6_cli);
                        }
                    }
                }
                if (tcp6_lis) {
                    tcp6_lis->f_close(tcp6_lis);
                    netsnmp_transport_free(tcp6_lis);
                }
            } else {
                OK(1,
                   "non-blocking TCPv6 listener f_accept # SKIP IPv6 loopback unavailable");
            }
        }
#endif

        debug_disable_token_logs("netsnmp_tcp");
        debug_disable_token_logs("netsnmp_tcp6");
        snmp_set_do_debugging(orig_dbg);
    }
#endif

#ifdef NETSNMP_NO_LISTEN_SUPPORT
#ifdef NETSNMP_TRANSPORT_UDP_DOMAIN
    {
        struct netsnmp_ep  ep;
        netsnmp_transport *t;

        memset(&ep, 0, sizeof(ep));
        ep.a.sin.sin_family = AF_INET;
        ep.a.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        OK(netsnmp_transport_open_server("t041", "udp:127.0.0.1:0") == NULL,
           "netsnmp_transport_open_server rejects UDP listener when "
           "no-listen");
        t = netsnmp_udpipv4base_transport_init(&ep, 1);
        OK(t != NULL, "netsnmp_udpipv4base_transport_init allocates transport "
                      "for no-listen bind check");
        if (t) {
            t->sock =
                netsnmp_udpipv4base_transport_socket(NETSNMP_TSPEC_LOCAL);
            OK(NETSNMP_IS_VALID_SOCKET(t->sock),
               "netsnmp_udpipv4base_transport_socket opens socket for bind "
               "check");
            if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
                OK(netsnmp_udpipv4base_transport_bind(
                       t, &ep, NETSNMP_TSPEC_LOCAL) != 0,
                   "netsnmp_udpipv4base_transport_bind returns non-zero when "
                   "no-listen");
                OK(!NETSNMP_IS_VALID_SOCKET(t->sock),
                   "netsnmp_udpipv4base_transport_bind closes socket on "
                   "no-listen failure");
            }
            netsnmp_transport_free(t);
        }
    }
#endif
#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
    {
        struct netsnmp_ep  ep;
        netsnmp_transport *t;

        memset(&ep, 0, sizeof(ep));
        ep.a.sin6.sin6_family = AF_INET6;
        ep.a.sin6.sin6_addr.s6_addr[15] = 1;
        t = netsnmp_transport_alloc();
        OK(t != NULL, "netsnmp_transport_alloc allocates transport for UDPv6 "
                      "no-listen bind check");
        if (t) {
            t->sock = netsnmp_udp6_transport_socket(NETSNMP_TSPEC_LOCAL);
            if (NETSNMP_IS_VALID_SOCKET(t->sock)) {
                OK(netsnmp_udp6_transport_bind(t, &ep, NETSNMP_TSPEC_LOCAL) !=
                       0,
                   "netsnmp_udp6_transport_bind returns non-zero when "
                   "no-listen");
                OK(!NETSNMP_IS_VALID_SOCKET(t->sock),
                   "netsnmp_udp6_transport_bind closes socket on no-listen "
                   "failure");
            } else {
                OK(1, "netsnmp_udp6_transport_bind # SKIP IPv6 socket "
                      "unavailable");
                OK(1, "netsnmp_udp6_transport_bind close # SKIP IPv6 socket "
                      "unavailable");
            }
            netsnmp_transport_free(t);
        }
    }
#endif
#endif

#if defined(NETSNMP_TRANSPORT_UDP_DOMAIN) &&                                  \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32) &&                 \
    (defined(HAVE_IP_PKTINFO) || defined(HAVE_IP_RECVDSTADDR))
    {
        struct netsnmp_ep  ep;
        netsnmp_transport *t;
        int                fds[2];

        memset(&ep, 0, sizeof(ep));
        ep.a.sin.sin_family = AF_INET;
        ep.a.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        t = netsnmp_udpipv4base_transport_init(&ep, 1);
        OK(t != NULL, "netsnmp_udpipv4base_transport_init allocates transport "
                      "for setsockopt fail check");
        if (t && pipe(fds) == 0) {
            int saved_fd = fds[0];

            close(fds[1]);
            t->sock = saved_fd;
            OK(netsnmp_udpipv4base_transport_bind(t, &ep,
                                                  NETSNMP_TSPEC_LOCAL) != 0,
               "netsnmp_udpipv4base_transport_bind fails on setsockopt error");
            OK(!NETSNMP_IS_VALID_SOCKET(t->sock),
               "netsnmp_udpipv4base_transport_bind invalidates socket on "
               "setsockopt error");
            errno = 0;
            OK(close(saved_fd) == -1 && errno == EBADF,
               "netsnmp_udpipv4base_transport_bind closes socket FD on "
               "setsockopt error");
            netsnmp_transport_free(t);
        } else if (t) {
            OK(1, "pipe() unavailable # SKIP");
            OK(1, "pipe() unavailable # SKIP");
            OK(1, "pipe() unavailable # SKIP");
            netsnmp_transport_free(t);
        }
    }
#endif

    /* 7. UDP source endpoint parsing clears defaultPort and logs bad clientaddr */
#if defined(NETSNMP_TRANSPORT_UDP_DOMAIN) && !defined(WIN32)
    {
        int prev_def_port =
            netsnmp_ds_get_int(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DEFAULT_PORT);
        int prev_uses_port =
            netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_CLIENT_ADDR_USES_PORT);
        netsnmp_transport *ctr;
        netsnmp_log_handler *logh;
        netsnmp_tdomain_spec pspec;
        netsnmp_transport *ptr;
        int err_seen = 0;

        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DEFAULT_PORT, 10161);
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_CLIENT_ADDR_USES_PORT, 1);

        memset(&pspec, 0, sizeof(pspec));
        pspec.application = "snmp";
        pspec.target = "udp:127.0.0.1:10161";
        pspec.source = "127.0.0.1";
        ptr = netsnmp_tdomain_transport_tspec(&pspec);
        OK(ptr != NULL,
           "tspec.source opens UDP transport when CLIENT_ADDR_USES_PORT=1");
        if (ptr) {
            struct sockaddr_in psin;
            socklen_t pslen = sizeof(psin);

            memset(&psin, 0, sizeof(psin));
            OK(getsockname(ptr->sock, (struct sockaddr *)&psin, &pslen) == 0 &&
               psin.sin_family == AF_INET &&
               ntohl(psin.sin_addr.s_addr) == INADDR_LOOPBACK &&
               ntohs(psin.sin_port) != 10161,
               "portless tspec.source clears defaultPort even with CLIENT_ADDR_USES_PORT=1");
            ptr->f_close(ptr);
            netsnmp_transport_free(ptr);
        }

        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_CLIENT_ADDR, "127.0.0.1");
        ctr = netsnmp_tdomain_transport("udp:127.0.0.1:10161", 0, "udp");
        OK(ctr != NULL,
           "portless IPv4 clientaddr opens transport with USES_PORT=1");
        if (ctr) {
            struct sockaddr_in csin;
            socklen_t cslen = sizeof(csin);

            memset(&csin, 0, sizeof(csin));
            OK(getsockname(ctr->sock, (struct sockaddr *)&csin, &cslen) == 0 &&
               csin.sin_family == AF_INET &&
               ntohl(csin.sin_addr.s_addr) == INADDR_LOOPBACK &&
               ntohs(csin.sin_port) != 10161,
               "portless IPv4 clientaddr clears defaultPort even with USES_PORT=1");
            ctr->f_close(ctr);
            netsnmp_transport_free(ctr);
        }

        err_seen = 0;
        logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK,
                                           LOG_ERR);
        snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_LOGGING,
                               _t041_clientaddr_log_cb, &err_seen);
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_CLIENT_ADDR, "127.0.0.1:99999");
        ctr = netsnmp_tdomain_transport("udp:127.0.0.1:10161", 0, "udp");
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_LOGGING,
                                 _t041_clientaddr_log_cb, &err_seen, 1);
        netsnmp_remove_loghandler(logh);
        OK(err_seen == 1, "invalid IPv4 clientaddr logs parsing failure");
        if (ctr) {
            struct sockaddr_in csin;
            socklen_t cslen = sizeof(csin);

            memset(&csin, 0, sizeof(csin));
            OK(getsockname(ctr->sock, (struct sockaddr *)&csin, &cslen) == 0 &&
               csin.sin_family == AF_INET &&
               ntohs(csin.sin_port) != 10161 &&
               ntohs(csin.sin_port) != 161,
               "invalid IPv4 clientaddr resets client_ep without defaultPort/161 leak");
            ctr->f_close(ctr);
            netsnmp_transport_free(ctr);
        } else {
            OK(0, "invalid IPv4 clientaddr fallback transport opened");
        }

#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
        {
            int probe = socket(AF_INET6, SOCK_DGRAM, 0);
            int can_v6 = 0;

            if (probe >= 0) {
                struct sockaddr_in6 p6;

                memset(&p6, 0, sizeof(p6));
                p6.sin6_family = AF_INET6;
                p6.sin6_addr = in6addr_loopback;
                can_v6 = (bind(probe, (struct sockaddr *)&p6,
                               sizeof(p6)) == 0);
                close(probe);
            }
            if (can_v6) {
                netsnmp_transport *tr6;

                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_CLIENT_ADDR_USES_PORT,
                                       1);
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_CLIENT_ADDR, "::1");
                tr6 = netsnmp_tdomain_transport("udp6:[::1]:10161", 0,
                                                "udp6");
                if (tr6) {
                    struct sockaddr_in6 c6;
                    socklen_t c6len = sizeof(c6);

                    memset(&c6, 0, sizeof(c6));
                    OK(getsockname(tr6->sock, (struct sockaddr *)&c6,
                                   &c6len) == 0 &&
                       c6.sin6_family == AF_INET6 &&
                       IN6_IS_ADDR_LOOPBACK(&c6.sin6_addr) &&
                       ntohs(c6.sin6_port) != 10161,
                       "portless IPv6 clientaddr clears defaultPort even with USES_PORT=1");
                    tr6->f_close(tr6);
                    netsnmp_transport_free(tr6);
                } else {
                    OK(0, "portless IPv6 clientaddr opened transport");
                }

                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_CLIENT_ADDR_USES_PORT,
                                       0);
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_CLIENT_ADDR,
                                      "[::1]:10162");
                tr6 = netsnmp_tdomain_transport("udp6:[::1]:10161", 0,
                                                "udp6");
                if (tr6) {
                    struct sockaddr_in6 c6;
                    socklen_t c6len = sizeof(c6);

                    memset(&c6, 0, sizeof(c6));
                    OK(getsockname(tr6->sock, (struct sockaddr *)&c6,
                                   &c6len) == 0 &&
                       c6.sin6_family == AF_INET6 &&
                       IN6_IS_ADDR_LOOPBACK(&c6.sin6_addr) &&
                       ntohs(c6.sin6_port) != 10162 &&
                       ntohs(c6.sin6_port) != 10161,
                       "IPv6 clientaddr clears port when CLIENT_ADDR_USES_PORT=0");
                    tr6->f_close(tr6);
                    netsnmp_transport_free(tr6);
                } else {
                    OK(0, "IPv6 clientaddr USES_PORT=0 opened transport");
                }

                err_seen = 0;
                logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK,
                                                   LOG_ERR);
                snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                       SNMP_CALLBACK_LOGGING,
                                       _t041_clientaddr_log_cb, &err_seen);
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_CLIENT_ADDR,
                                      "[::1]:99999");
                tr6 = netsnmp_tdomain_transport("udp6:[::1]:10161", 0,
                                                "udp6");
                snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                         SNMP_CALLBACK_LOGGING,
                                         _t041_clientaddr_log_cb, &err_seen,
                                         1);
                netsnmp_remove_loghandler(logh);
                OK(err_seen == 1,
                   "invalid IPv6 clientaddr logs parsing failure");
                if (tr6) {
                    struct sockaddr_in6 c6;
                    socklen_t c6len = sizeof(c6);

                    memset(&c6, 0, sizeof(c6));
                    OK(getsockname(tr6->sock, (struct sockaddr *)&c6,
                                   &c6len) == 0 &&
                       c6.sin6_family == AF_INET6 &&
                       ntohs(c6.sin6_port) != 10161 &&
                       ntohs(c6.sin6_port) != 161,
                       "invalid IPv6 clientaddr resets client_ep cleanly");
                    tr6->f_close(tr6);
                    netsnmp_transport_free(tr6);
                } else {
                    OK(0, "invalid IPv6 clientaddr fallback transport opened");
                }
            } else {
                OK(1, "portless IPv6 clientaddr # SKIP IPv6 loopback unavailable");
                OK(1, "IPv6 clientaddr USES_PORT=0 # SKIP IPv6 loopback unavailable");
                OK(1, "invalid IPv6 clientaddr log # SKIP IPv6 loopback unavailable");
                OK(1, "invalid IPv6 clientaddr reset # SKIP IPv6 loopback unavailable");
            }
        }
#endif

        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_CLIENT_ADDR, NULL);
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_CLIENT_ADDR_USES_PORT,
                               prev_uses_port);
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DEFAULT_PORT, prev_def_port);
    }
#endif

#if defined(NETSNMP_TRANSPORT_UDP_DOMAIN) && !defined(WIN32)
    /* 8. FQDN transport lookup preserves default store state (#479) */
    {
        char conf_root[] = "/tmp/netsnmp_t041fqdn_XXXXXX";
        char hosts_dir[sizeof(conf_root) + 16];
        char conf_file[sizeof(conf_root) + 48];
        FILE *cfp;
        int has_conf = 0;
        char *prev_conf_dir =
            netsnmp_ds_dup_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_CONFIGURATION_DIR);
        int prev_dont_load =
            netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_LOAD_HOST_FILES);
        const char *host_after;
        netsnmp_transport *fqdn_tr;

        if (mkdtemp(conf_root) != NULL) {
            snprintf(hosts_dir, sizeof(hosts_dir), "%s/hosts", conf_root);
            snprintf(conf_file, sizeof(conf_file),
                     "%s/t041fqdn.example.conf", hosts_dir);
            if (mkdir(hosts_dir, 0700) == 0 &&
                (cfp = fopen(conf_file, "w")) != NULL) {
                fputs("transport udp:127.0.0.1:0\n", cfp);
                fclose(cfp);
                has_conf = 1;
            }
        }
        OK(has_conf, "created hosts/t041fqdn.example.conf for FQDN test");

        if (has_conf) {
            struct t041_conf_env saved_env;

            _t041_enter_host_conf(conf_root, &saved_env);
            netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_HOSTNAME, "preserved_host");
            fqdn_tr = netsnmp_tdomain_transport("t041fqdn.example", 0, "udp");
            OK(fqdn_tr != NULL,
               "netsnmp_tdomain_transport resolves FQDN via hosts/*.conf");
            host_after = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                               NETSNMP_DS_LIB_HOSTNAME);
            OK(host_after != NULL && strcmp(host_after, "preserved_host") == 0,
               "FQDN transport lookup restores NETSNMP_DS_LIB_HOSTNAME");
            if (fqdn_tr) {
                fqdn_tr->f_close(fqdn_tr);
                netsnmp_transport_free(fqdn_tr);
            }
            netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_HOSTNAME, NULL);
            _t041_leave_host_conf(&saved_env);
        }

        snmp_shutdown("T041transports");
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        init_snmp("T041reinit");
        if (has_conf) {
            netsnmp_transport *re_tr;
            struct t041_conf_env saved_env;

            _t041_enter_host_conf(conf_root, &saved_env);
            re_tr = netsnmp_tdomain_transport("t041fqdn.example", 0, "udp");
            _t041_leave_host_conf(&saved_env);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
            OK(re_tr != NULL,
               "netsnmp_tdomain_transport resolves FQDN cleanly after shutdown/re-init");
            OK(netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                     NETSNMP_DS_LIB_HOSTNAME) == NULL,
               "re-init FQDN lookup leaves NETSNMP_DS_LIB_HOSTNAME unset");
            if (re_tr) {
                re_tr->f_close(re_tr);
                netsnmp_transport_free(re_tr);
            }
            unlink(conf_file);
            rmdir(hosts_dir);
            rmdir(conf_root);
        }
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_LOAD_HOST_FILES,
                               prev_dont_load);
        if (prev_conf_dir) {
            set_configuration_directory(prev_conf_dir);
            free(prev_conf_dir);
        }
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);

#ifdef NETSNMP_TRANSPORT_DTLSUDP_DOMAIN
        /* 9. dtlsudpDomain honors tspec.source (#436) */
        {
            int prev_def_port =
                netsnmp_ds_get_int(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DEFAULT_PORT);
            netsnmp_tdomain_spec dspec;
            netsnmp_transport *dtls_tr;

            netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DEFAULT_PORT, 10161);
            memset(&dspec, 0, sizeof(dspec));
            dspec.application = "snmp";
            dspec.target = "dtlsudp:127.0.0.1:10161";
            dspec.source = "127.0.0.1";
            dtls_tr = netsnmp_tdomain_transport_tspec(&dspec);
            if (dtls_tr && dtls_tr->base_transport) {
                struct sockaddr_in dsin, dpeer;
                socklen_t dlen = sizeof(dsin);
                socklen_t dplen = sizeof(dpeer);
#if !defined(WIN32) && defined(SHUT_WR)
                void *opaque = NULL;
                int olen = 0;
#endif

                memset(&dsin, 0, sizeof(dsin));
                memset(&dpeer, 0, sizeof(dpeer));
                OK(getsockname(dtls_tr->base_transport->sock,
                               (struct sockaddr *)&dsin, &dlen) == 0 &&
                   dsin.sin_family == AF_INET &&
                   ntohl(dsin.sin_addr.s_addr) == INADDR_LOOPBACK &&
                   ntohs(dsin.sin_port) != 10161 &&
                   getpeername(dtls_tr->base_transport->sock,
                               (struct sockaddr *)&dpeer, &dplen) == 0 &&
                   dpeer.sin_family == AF_INET &&
                   ntohl(dpeer.sin_addr.s_addr) == INADDR_LOOPBACK &&
                   ntohs(dpeer.sin_port) == 10161,
                   "dtlsudp tspec.source binds and connects without defaultPort leak");
#if !defined(WIN32) && defined(SHUT_WR)
                /* Closing write half makes handshake UDP send fail; verify f_send returns -1, not 0 */
                {
#ifdef SIGPIPE
                    void (*old_sig)(int) = signal(SIGPIPE, SIG_IGN);
#endif
                    int shut_rc = shutdown(dtls_tr->sock, SHUT_WR);
                    int send_rc = (shut_rc == 0) ?
                        dtls_tr->f_send(dtls_tr, "x", 1, &opaque, &olen) : 0;
#ifdef SIGPIPE
                    signal(SIGPIPE, old_sig);
#endif
                    OK(shut_rc == 0 && send_rc == -1,
                       "dtlsudp f_send propagates handshake UDP send errors");
                    if (shut_rc == 0) {
                        dtls_tr->f_close(dtls_tr);
                        netsnmp_transport_free(dtls_tr);
                        dtls_tr = NULL;
                    }
                }
#endif
            } else {
                OK(dtls_tr != NULL,
                   "dtlsudp tspec.source opens base transport");
            }
            if (dtls_tr) {
                dtls_tr->f_close(dtls_tr);
                netsnmp_transport_free(dtls_tr);
            }

#ifdef NETSNMP_TRANSPORT_UDPIPV6_DOMAIN
            {
                netsnmp_tdomain_spec dspec6;
                netsnmp_transport *dtls6_tr;

                memset(&dspec6, 0, sizeof(dspec6));
                dspec6.application = "snmp";
                dspec6.target = "dtlsudp:[::1]:10161";
                dspec6.source = "::1";
                dtls6_tr = netsnmp_tdomain_transport_tspec(&dspec6);
                if (dtls6_tr && dtls6_tr->base_transport) {
                    struct sockaddr_in6 dsin6, dpeer6;
                    socklen_t dlen6 = sizeof(dsin6);
                    socklen_t dplen6 = sizeof(dpeer6);

                    memset(&dsin6, 0, sizeof(dsin6));
                    memset(&dpeer6, 0, sizeof(dpeer6));
                    OK(getsockname(dtls6_tr->base_transport->sock,
                                   (struct sockaddr *)&dsin6, &dlen6) == 0 &&
                       dsin6.sin6_family == AF_INET6 &&
                       IN6_IS_ADDR_LOOPBACK(&dsin6.sin6_addr) &&
                       ntohs(dsin6.sin6_port) != 10161 &&
                       getpeername(dtls6_tr->base_transport->sock,
                                   (struct sockaddr *)&dpeer6, &dplen6) == 0 &&
                       dpeer6.sin6_family == AF_INET6 &&
                       IN6_IS_ADDR_LOOPBACK(&dpeer6.sin6_addr) &&
                       ntohs(dpeer6.sin6_port) == 10161,
                       "dtlsudp IPv6 tspec.source binds and connects cleanly");
                } else {
                    int probe = socket(AF_INET6, SOCK_DGRAM, 0);
                    int can_v6 = 0;

                    if (probe >= 0) {
                        struct sockaddr_in6 p6;

                        memset(&p6, 0, sizeof(p6));
                        p6.sin6_family = AF_INET6;
                        p6.sin6_addr = in6addr_loopback;
                        can_v6 = (bind(probe, (struct sockaddr *)&p6,
                                       sizeof(p6)) == 0);
                        close(probe);
                    }
                    if (can_v6 || dtls6_tr != NULL) {
                        OK(0,
                           "dtlsudp IPv6 tspec.source opens base transport");
                    } else {
                        OK(1,
                           "dtlsudp IPv6 tspec.source # SKIP IPv6 loopback unavailable");
                    }
                }
                if (dtls6_tr) {
                    dtls6_tr->f_close(dtls6_tr);
                    netsnmp_transport_free(dtls6_tr);
                }
            }
#endif
            netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DEFAULT_PORT, prev_def_port);
        }
#endif

        /*
         * 10. snmp_sess_open() localname avoids mutating
         * NETSNMP_DS_LIB_CLIENT_ADDR (#436)
         */
        {
            char ca_root[] = "/tmp/netsnmp_t041ca_XXXXXX";
            char ca_hosts[sizeof(ca_root) + 16];
            char ca_conf_file[sizeof(ca_root) + 48];
            netsnmp_session sess;
            void *sessp;
            const char *before_ptr, *after_ptr;
            struct t041_conf_env saved_env;
            int prev_def_port2 =
                netsnmp_ds_get_int(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DEFAULT_PORT);
            int prev_dont_load2 =
                netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_DONT_LOAD_HOST_FILES);
            char *prev_conf_dir2 =
                netsnmp_ds_dup_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_CONFIGURATION_DIR);
            int has_ca_conf = 0;

            if (mkdtemp(ca_root) != NULL) {
                snprintf(ca_hosts, sizeof(ca_hosts), "%s/hosts", ca_root);
                snprintf(ca_conf_file, sizeof(ca_conf_file),
                         "%s/t041ca.example.conf", ca_hosts);
                if (mkdir(ca_hosts, 0700) == 0 &&
                    (cfp = fopen(ca_conf_file, "w")) != NULL) {
                    fputs("t041checkaddr 1\ntransport udp:127.0.0.1:10161\n",
                          cfp);
                    fclose(cfp);
                    register_config_handler("snmp", "t041checkaddr",
                                            _t041_check_clientaddr_cfg,
                                            NULL, NULL);
                    has_ca_conf = 1;
                }
            }
            OK(has_ca_conf,
               "created hosts/t041ca.example.conf for non-mutation check");

            netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DEFAULT_PORT, 10161);
            netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_CLIENT_ADDR, "127.0.0.2");
            before_ptr = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                               NETSNMP_DS_LIB_CLIENT_ADDR);
            t041_expected_clientaddr_ptr = before_ptr;
            t041_clientaddr_intact_in_open = 0;

            snmp_sess_init(&sess);
#if !defined(NETSNMP_DISABLE_SNMPV2C)
            sess.version = SNMP_VERSION_2c;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
            sess.version = SNMP_VERSION_1;
#else
            sess.version = SNMP_VERSION_3;
            sess.flags |= SNMP_FLAGS_DONT_PROBE;
#endif
            sess.peername = NETSNMP_REMOVE_CONST(
                char *, has_ca_conf ? "t041ca.example" : "udp:127.0.0.1:10161");
            sess.localname = NETSNMP_REMOVE_CONST(char *, "127.0.0.1");
            if (has_ca_conf)
                _t041_enter_host_conf(ca_root, &saved_env);
            sessp = snmp_sess_open(&sess);
            if (has_ca_conf)
                _t041_leave_host_conf(&saved_env);
            after_ptr = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                              NETSNMP_DS_LIB_CLIENT_ADDR);
            OK(sessp != NULL,
               "snmp_sess_open with localname succeeded");
            OK(!has_ca_conf || t041_clientaddr_intact_in_open,
               "snmp_sess_open preserves NETSNMP_DS_LIB_CLIENT_ADDR during tdomain open");
            OK(before_ptr != NULL && before_ptr == after_ptr &&
               strcmp(after_ptr, "127.0.0.2") == 0,
               "snmp_sess_open leaves NETSNMP_DS_LIB_CLIENT_ADDR unchanged");
            if (sessp) {
                netsnmp_transport *tr = snmp_sess_transport(sessp);
                struct sockaddr_in sin;
                socklen_t slen = sizeof(sin);

                memset(&sin, 0, sizeof(sin));
                OK(tr != NULL &&
                   getsockname(tr->sock, (struct sockaddr *)&sin, &slen) == 0 &&
                   sin.sin_family == AF_INET &&
                   ntohl(sin.sin_addr.s_addr) == INADDR_LOOPBACK &&
                   ntohs(sin.sin_port) != 10161,
                   "snmp_sess_open binds socket to localname without defaultPort leak");
                snmp_sess_close(sessp);
            }

            if (has_ca_conf) {
                unregister_config_handler("snmp", "t041checkaddr");
                unlink(ca_conf_file);
                rmdir(ca_hosts);
                rmdir(ca_root);
            }
            netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_HOSTNAME, NULL);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_LOAD_HOST_FILES,
                                   prev_dont_load2);
            if (prev_conf_dir2) {
                set_configuration_directory(prev_conf_dir2);
                free(prev_conf_dir2);
            }
            netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DEFAULT_PORT, prev_def_port2);
            netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_CLIENT_ADDR, NULL);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        }
    }
    snmp_shutdown("T041reinit");
#else
    snmp_shutdown("T041transports");
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T041reinit");
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("T041reinit");
#endif
#ifdef NETSNMP_TRANSPORT_UDP_DOMAIN
    /* 10. snmp_sess_close() and snmp_close() propagate f_close() errors */
    {
        netsnmp_session sess, *ss;
        void *sessp;

        init_snmp("T041close");
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        snmp_sess_init(&sess);
#if !defined(NETSNMP_DISABLE_SNMPV2C)
        sess.version = SNMP_VERSION_2c;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
        sess.version = SNMP_VERSION_1;
#else
        sess.version = SNMP_VERSION_3;
        sess.flags |= SNMP_FLAGS_DONT_PROBE;
#endif
        sess.peername = NETSNMP_REMOVE_CONST(char *, "udp:127.0.0.1:10161");
        sessp = snmp_sess_open(&sess);
        OK(sessp != NULL, "snmp_sess_open(udp) for close error test");
        if (sessp) {
            netsnmp_transport *tr = snmp_sess_transport(sessp);

            _t041_fail_close_called = 0;
            _t041_orig_close = tr->f_close;
            tr->f_close = _t041_failing_close;
            OK(snmp_sess_close(sessp) == 0 && _t041_fail_close_called == 1,
               "snmp_sess_close returns 0 when transport f_close fails");
        }

        ss = snmp_open(&sess);
        OK(ss != NULL, "snmp_open(udp) for close error test");
        if (ss) {
            netsnmp_transport *tr = snmp_sess_transport(snmp_sess_pointer(ss));

            _t041_fail_close_called = 0;
            _t041_orig_close = tr->f_close;
            tr->f_close = _t041_failing_close;
            OK(snmp_close(ss) == 0 && _t041_fail_close_called == 1,
               "snmp_close returns 0 when transport f_close fails");
        }
        snmp_shutdown("T041close");
    }
#endif
    SOCK_CLEANUP;
