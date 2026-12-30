/* HEADER Testing snmpv3_parse and USM security parameter bounds checking (issue 1065) */

{
    netsnmp_session session;
    netsnmp_pdu *pdu;
    size_t bytes_remaining;
    int rc;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T109snmpv3_parse");

    /*
     * Test 1: pov1 from issue 1065 (oss-fuzz truncated SNMPv3 packet).
     * Packet ends right after the secParams header where claimed length (17)
     * exceeds actual remaining buffer bytes (0 payload bytes).
     * Pre-fix: integer underflow in calculating 'remaining' caused heap buffer over-read.
     */
    {
        static const u_char pov1[] = {
            0x30, 0x15, 0x02, 0x01, 0x22, 0x30, 0x00, 0x02, 0x02, 0x30, 0x60,
            0x02, 0x02, 0x09, 0x93, 0x04, 0x01, 0x25, 0x02, 0x01, 0x03, 0x04,
            0x11
        };
        u_char *pov1_buf = netsnmp_memdup(pov1, sizeof(pov1));
        bytes_remaining = sizeof(pov1);
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmpv3_parse(pdu, pov1_buf, &bytes_remaining, NULL, &session);
        OKF(rc != SNMPERR_SUCCESS,
            ("snmpv3_parse rejects truncated USM packet (issue 1065 pov1): rc=%d", rc));
        snmp_free_pdu(pdu);
        free(pov1_buf);
        netsnmp_cleanup_session(&session);
    }

    /*
     * Test 2: Crafted packet from issue 1065 PoC with lying secParams/secName lengths.
     * secParams claims 200 bytes and USM sequence claims 190 bytes on a 60-byte packet.
     * Pre-fix: integer underflow allowed out-of-bounds read and returned
     * SNMPERR_USM_UNKNOWNSECURITYNAME with leaked memory in securityName.
     * Post-fix: rejected with ASN/USM parse error.
     */
    {
        static const u_char exploit_pkt[] = {
            0x30, 0x3a, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01,
            0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01,
            0x03, 0x04, 0x81, 0xc8, 0x30, 0x81, 0xbe, 0x04, 0x11, 0x80,
            0x00, 0x1f, 0x88, 0x80, 0xcb, 0x70, 0xbe, 0x39, 0xab, 0xd6,
            0x9d, 0x69, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x02,
            0x01, 0x00, 0x04, 0x20, 0x4c, 0x45, 0x41, 0x4b, 0x30, 0x00
        };
        u_char *exploit_buf = netsnmp_memdup(exploit_pkt, sizeof(exploit_pkt));
        bytes_remaining = sizeof(exploit_pkt);
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmpv3_parse(pdu, exploit_buf, &bytes_remaining, NULL, &session);
        OKF(rc != SNMPERR_SUCCESS,
            ("snmpv3_parse rejects crafted USM packet with lying lengths: rc=%d", rc));
        OKF(rc == SNMPERR_ASN_PARSE_ERR || rc == SNMPERR_USM_PARSEERROR,
            ("error is ASN/USM parse error: rc=%d", rc));
        snmp_free_pdu(pdu);
        free(exploit_buf);
        netsnmp_cleanup_session(&session);
    }

    /*
     * Test 3: Truncated security parameters in a validly framed message.
     * USM engineID claims length 0x20 (32 bytes) but only 7 bytes follow.
     */
    {
        static const u_char trunc_pkt[] = {
            0x30, 0x20, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01,
            0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01,
            0x03, 0x04, 0x0b, 0x30, 0x09, 0x04, 0x20, 0x01, 0x02, 0x03,
            0x04, 0x05, 0x06, 0x07
        };
        u_char *trunc_buf = netsnmp_memdup(trunc_pkt, sizeof(trunc_pkt));
        bytes_remaining = sizeof(trunc_pkt);
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmpv3_parse(pdu, trunc_buf, &bytes_remaining, NULL, &session);
        OKF(rc != SNMPERR_SUCCESS,
            ("snmpv3_parse rejects packet with truncated USM engineID: rc=%d", rc));
        snmp_free_pdu(pdu);
        free(trunc_buf);
        netsnmp_cleanup_session(&session);
    }

    /*
     * Test 4: Valid discovery packet parses successfully.
     */
    {
        static const u_char discovery_pkt[] = {
            0x30, 0x46, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01,
            0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01,
            0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00,
            0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30,
            0x1f, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x19, 0x02, 0x01, 0x01,
            0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
            0x05, 0x00
        };
        u_char *disc_buf = netsnmp_memdup(discovery_pkt, sizeof(discovery_pkt));
        bytes_remaining = sizeof(discovery_pkt);
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmpv3_parse(pdu, disc_buf, &bytes_remaining, NULL, &session);
        OKF(rc == SNMPERR_SUCCESS,
            ("snmpv3_parse succeeds for valid discovery packet: rc=%d", rc));
        snmp_free_pdu(pdu);
        free(disc_buf);
        netsnmp_cleanup_session(&session);

        /* snmp_parse() rejects a non-v3 msgVersion on an SNMPv3 session */
        disc_buf = netsnmp_memdup(discovery_pkt, sizeof(discovery_pkt));
#ifndef NETSNMP_DISABLE_SNMPV2C
        disc_buf[4] = SNMP_VERSION_2c;
#else
        disc_buf[4] = 99;
#endif
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        session.version = SNMP_VERSION_3;
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmp_parse(NULL, &session, pdu, disc_buf, sizeof(discovery_pkt));
        OKF(rc == SNMPERR_BAD_VERSION,
            ("snmp_parse rejects non-v3 msgVersion on v3 session: rc=%d", rc));
        snmp_free_pdu(pdu);
        free(disc_buf);
        netsnmp_cleanup_session(&session);
    }

#if !defined(NETSNMP_DISABLE_SNMPV2C) && !defined(NETSNMP_NOTIFY_ONLY) && \
    defined(NETSNMP_TRANSPORT_UDP_DOMAIN) && defined(HAVE_SYS_SOCKET_H) && \
    !defined(WIN32)
    /*
     * Test 4b: Pending SNMPv3 request on SNMP_DEFAULT_VERSION session must
     * reject a forged SNMPv2c RESPONSE with the same reqid.
     */
    {
        int srv;
        struct sockaddr_in sin_addr;
        socklen_t sin_len;
        struct sockaddr_storage cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        char peer[64];
        netsnmp_session vsess;
        void *ss;
        netsnmp_pdu *req, *resp;
        u_char req_pkt[512], *resp_pkt = NULL;
        ssize_t n;
        size_t resp_len = 0, resp_alloc = 0;
        fd_set fds;
        int numfds = 0, block = 1, send_rc, build_rc, sel_rc;
        struct timeval tv;
        uint32_t unknown_before;
        static const oid sysdescr_oid[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
        static const u_char eid[] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };

        srv = socket(AF_INET, SOCK_DGRAM, 0);
        OK(srv >= 0, "created loopback UDP socket");
        if (srv >= 0) {
            memset(&sin_addr, 0, sizeof(sin_addr));
            sin_addr.sin_family = AF_INET;
            sin_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin_len = sizeof(sin_addr);
            if (bind(srv, (struct sockaddr *)&sin_addr, sin_len) == 0 &&
                getsockname(srv, (struct sockaddr *)&sin_addr, &sin_len) == 0) {
                snprintf(peer, sizeof(peer), "udp:127.0.0.1:%u",
                         ntohs(sin_addr.sin_port));
                snmp_sess_init(&vsess);
                vsess.peername = peer;
                vsess.version = SNMP_DEFAULT_VERSION;
                vsess.community = (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
                vsess.community_len = 6;
                vsess.securityModel = SNMP_SEC_MODEL_USM;
                vsess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                vsess.securityName = NETSNMP_REMOVE_CONST(char *, "v3user");
                vsess.securityNameLen = 6;
                vsess.securityEngineID = (u_char *)netsnmp_memdup(eid, sizeof(eid));
                vsess.securityEngineIDLen = sizeof(eid);
                ss = snmp_sess_open(&vsess);
                free(vsess.securityEngineID);
                OK(ss != NULL, "opened SNMP_DEFAULT_VERSION UDP session");
                if (ss) {
                    req = snmp_pdu_create(SNMP_MSG_GET);
                    req->version = SNMP_VERSION_3;
                    req->reqid = 0x12345;
                    req->securityModel = SNMP_SEC_MODEL_USM;
                    req->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    req->securityName = strdup("v3user");
                    req->securityNameLen = 6;
                    req->securityEngineID = netsnmp_memdup(eid, sizeof(eid));
                    req->securityEngineIDLen = sizeof(eid);
                    snmp_add_null_var(req, sysdescr_oid,
                                      OID_LENGTH(sysdescr_oid));
                    send_rc = snmp_sess_async_send(ss, req, NULL, NULL);
                    OK(send_rc == 0x12345, "sent async SNMPv3 request");
                    if (send_rc == 0) {
                        snmp_free_pdu(req);
                    } else {
                        n = recvfrom(srv, req_pkt, sizeof(req_pkt), 0,
                                     (struct sockaddr *)&cli_addr, &cli_len);
                        OK(n > 0, "received outgoing SNMPv3 request packet");
                        if (n > 0) {
                            netsnmp_session r_sess;
                            u_char *wire;
                            size_t wire_len;
                            ssize_t sent;

                            snmp_sess_init(&r_sess);
                            r_sess.version = SNMP_VERSION_2c;
                            r_sess.community =
                                (u_char *)NETSNMP_REMOVE_CONST(char *,
                                                               "public");
                            r_sess.community_len = 6;
                            resp = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            resp->version = SNMP_VERSION_2c;
                            resp->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
                            resp->community = netsnmp_memdup("public", 6);
                            resp->community_len = 6;
                            resp->reqid = send_rc;
                            snmp_add_var(resp, sysdescr_oid,
                                         OID_LENGTH(sysdescr_oid), 's',
                                         "spoofed");
                            resp_alloc = 512;
                            resp_len = 0;
                            resp_pkt = malloc(resp_alloc);
                            build_rc = resp_pkt ?
                                snmp_build(&resp_pkt, &resp_alloc, &resp_len,
                                           &r_sess, resp) : -1;
                            OK(build_rc == 0,
                               "built forged SNMPv2c RESPONSE packet");
                            if (build_rc == 0) {
                                wire = resp_len ?
                                    resp_pkt + resp_alloc - resp_len : resp_pkt;
                                wire_len = resp_len ? resp_len : resp_alloc;
                                sent = sendto(srv, wire, wire_len, 0,
                                              (struct sockaddr *)&cli_addr,
                                              cli_len);
                                OK(sent == (ssize_t)wire_len,
                                   "sent forged SNMPv2c RESPONSE packet");
                                unknown_before = snmp_get_statistic(
                                    STAT_SNMPUNKNOWNPDUHANDLERS);
                                FD_ZERO(&fds);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                block = 1;
                                snmp_sess_select_info(ss, &numfds, &fds, &tv,
                                                      &block);
                                sel_rc = select(numfds, &fds, NULL, NULL, &tv);
                                OK(sel_rc > 0,
                                   "socket readable with forged SNMPv2c response");
                                if (sel_rc > 0)
                                    snmp_sess_read(ss, &fds);
                                OK(snmp_get_statistic(
                                       STAT_SNMPUNKNOWNPDUHANDLERS) ==
                                   unknown_before + 1,
                                   "forged SNMPv2c response rejected as unhandled");
                                FD_ZERO(&fds);
                                tv.tv_sec = 0;
                                tv.tv_usec = 0;
                                block = 1;
                                snmp_sess_select_info(ss, &numfds, &fds, &tv,
                                                      &block);
                                OK(block == 0,
                                   "pending SNMPv3 request ignores forged SNMPv2c response");
                            }
                            free(resp_pkt);
                            snmp_free_pdu(resp);
                            r_sess.community = NULL;
                            r_sess.community_len = 0;
                            netsnmp_cleanup_session(&r_sess);
                        }
                    }
                    snmp_sess_close(ss);
                }
            }
            close(srv);
        }
    }
#endif

    /*
     * Test 5: RFC 5343 contextEngineID probe (80:00:00:00:06) via snmp_parse
     * with debugging enabled for recv and snmp_parse tokens (exercises secLevelName
     * bounds check and free_securityStateRef on SNMPERR_JUST_A_CONTEXT_PROBE).
     */
    {
        static const u_char ctx_probe_pkt[] = {
            0x30, 0x4b, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01,
            0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x00, 0x02, 0x01,
            0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00,
            0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30,
            0x24, 0x04, 0x05, 0x80, 0x00, 0x00, 0x00, 0x06, 0x04, 0x00,
            0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01,
            0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01,
            0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00
        };
        u_char *probe_buf = netsnmp_memdup(ctx_probe_pkt, sizeof(ctx_probe_pkt));
        memset(&session, 0, sizeof(session));
        snmp_sess_init(&session);
        pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        snmp_set_do_debugging(1);
        debug_register_tokens("recv,snmp_parse,snmpv3_contextid");
        pdu->securityLevel = 99;
        rc = snmp_parse(NULL, &session, pdu, probe_buf, 20);
        OKF(rc != SNMPERR_SUCCESS,
            ("snmp_parse logs out-of-range securityLevel safely on parse error: rc=%d", rc));
        free(probe_buf);
        probe_buf = netsnmp_memdup(ctx_probe_pkt, sizeof(ctx_probe_pkt));
        rc = snmp_parse(NULL, &session, pdu, probe_buf, sizeof(ctx_probe_pkt));
        snmp_set_do_debugging(0);
        OKF(rc == SNMPERR_JUST_A_CONTEXT_PROBE && pdu->securityStateRef == NULL,
            ("snmp_parse handles RFC 5343 contextEngineID probe and frees securityStateRef: rc=%d", rc));
        snmp_free_pdu(pdu);
        free(probe_buf);
        netsnmp_cleanup_session(&session);
    }

    /*
     * Test 6: the discovery packet from test 4 with another msgVersion is
     * rejected and counted in snmpInBadVersions (issue 1250).
     */
    {
        static const u_char versions[] = { 0x00, 0x01, 0x02, 0x04, 0xff };
        size_t i;

        for (i = 0; i < sizeof(versions); i++) {
            u_char pkt[] = {
                0x30, 0x46, 0x02, 0x01, 0x03, 0x30, 0x0e, 0x02, 0x01, 0x01,
                0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01,
                0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00,
                0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30,
                0x1f, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x19, 0x02, 0x01, 0x01,
                0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
                0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
                0x05, 0x00
            };
            u_int before = snmp_get_statistic(STAT_SNMPINBADVERSIONS);

            pkt[4] = versions[i];
            bytes_remaining = sizeof(pkt);
            memset(&session, 0, sizeof(session));
            snmp_sess_init(&session);
            pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
            rc = snmpv3_parse(pdu, pkt, &bytes_remaining, NULL, &session);
            OKF(rc == SNMPERR_BAD_VERSION,
                ("snmpv3_parse rejects msgVersion 0x%02x: rc=%d", versions[i],
                 rc));
            OKF(snmp_get_statistic(STAT_SNMPINBADVERSIONS) == before + 1,
                ("snmpInBadVersions is incremented for msgVersion 0x%02x",
                 versions[i]));
            snmp_free_pdu(pdu);
            netsnmp_cleanup_session(&session);
        }
    }

    snmp_shutdown("T109snmpv3_parse");
}
