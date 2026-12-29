/* HEADER Testing that an agent ignores SNMPv3 requests for another engine ID */

#if !defined(NETSNMP_SECMOD_USM) || defined(NETSNMP_DISABLE_SHA1)
printf("1..0 # skip USM or SHA1 not available\n");
__did_plan = 1;
return 0;
#else
{
    /*
     * authNoPriv Get request for user "user" and authoritative engine ID
     * 0x8000000001020304 with engine boots 1 and engine time 100. The 12 bytes
     * starting at MAC_OFFSET are the message authentication code.
     */
    enum { MAC_OFFSET = 52, MAC_LEN = 12 };
    static const u_char request[] = {
        0x30, 0x6c, 0x02, 0x01, 0x03, 0x30, 0x11, 0x02, 0x04, 0x11, 0x22, 0x33,
        0x44, 0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x05, 0x02, 0x01, 0x03,
        0x04, 0x28, 0x30, 0x26, 0x04, 0x08, 0x80, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x03, 0x04, 0x02, 0x01, 0x01, 0x02, 0x01, 0x64, 0x04, 0x04, 0x75, 0x73,
        0x65, 0x72, 0x04, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x30, 0x2a, 0x04, 0x08, 0x80, 0x00,
        0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x04, 0x00, 0xa0, 0x1c, 0x02, 0x04,
        0x22, 0x33, 0x44, 0x55, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e,
        0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00,
        0x05, 0x00,
    };
    static const u_char engine_id[] = {
        0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    static const char passphrase[] = "test-passphrase";
    static const int auth_modes[] = {
        SNMP_SESS_AUTHORITATIVE,
        SNMP_SESS_UNKNOWNAUTH,
    };
    u_char ku[USM_LENGTH_KU_HASHBLOCK], kul[USM_LENGTH_KU_HASHBLOCK];
    size_t ku_len = sizeof(ku), kul_len = sizeof(kul);
    u_char msg[sizeof(request)], buf[sizeof(request)], mac[MAC_LEN];
    size_t mac_len = sizeof(mac), len, i;
    netsnmp_session session;
    netsnmp_pdu *pdu;
    char line[] = "-e 0x8000000001020304 user SHA test-passphrase";
    int local, rc;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T137usm_foreign_engineid");

    OK(generate_Ku(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                   (const u_char *)passphrase, strlen(passphrase), ku,
                   &ku_len) == SNMPERR_SUCCESS, "generate Ku");
    OK(generate_kul(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                    engine_id, sizeof(engine_id), ku, ku_len, kul,
                    &kul_len) == SNMPERR_SUCCESS, "generate Kul");
    memcpy(msg, request, sizeof(msg));
    OK(sc_generate_keyed_hash(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                              kul, kul_len, msg, sizeof(msg), mac,
                              &mac_len) == SNMPERR_SUCCESS,
       "compute the message authentication code");
    memcpy(msg + MAC_OFFSET, mac, sizeof(mac));

    /* A user and an engine as known by an agent that sends informs to it. */
    usm_parse_create_usmUser("createUser", line);
    OK(set_enginetime(engine_id, sizeof(engine_id), 1, 100, TRUE) ==
       SNMPERR_SUCCESS, "register the engine");

    for (local = 0; local <= 1; local++) {
        if (local) {
            /* Positive control: the same message sent to its own engine. */
            set_exact_engineID(engine_id, sizeof(engine_id));
        }
        for (i = 0; i < sizeof(auth_modes) / sizeof(auth_modes[0]); i++) {
            snmp_sess_init(&session);
            session.version = SNMP_VERSION_3;
            session.isAuthoritative = auth_modes[i];
            pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
            /* Parsing clears the message authentication code. */
            memcpy(buf, msg, sizeof(buf));
            len = sizeof(buf);
            rc = snmpv3_parse(pdu, buf, &len, NULL, &session);
            if (local)
                OKF(rc == SNMPERR_SUCCESS || rc == SNMPERR_USM_NOTINTIMEWINDOW,
                    ("request for local engine passes (mode %d): rc %d",
                     auth_modes[i], rc));
            else
                OKF(rc == SNMPERR_USM_UNKNOWNENGINEID,
                    ("request for foreign engine is rejected (mode %d): rc %d",
                     auth_modes[i], rc));
            snmp_free_pdu(pdu);
        }
    }

    snmp_shutdown("T137usm_foreign_engineid");
}
#endif
