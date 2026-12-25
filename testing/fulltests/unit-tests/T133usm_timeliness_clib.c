/* HEADER Testing USM timeliness checks and unauthenticated etimelist rules */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/library/snmpusm.h>
#include <net-snmp/library/snmp_secmod.h>
#include <net-snmp/library/lcd_time.h>
#include <net-snmp/library/transform_oids.h>

#if !defined(NETSNMP_SECMOD_USM) || defined(NETSNMP_DISABLE_MD5)
printf("1..0 # skip USM or MD5 disabled\n");
__did_plan = 1;
return 0;
#else
{
    static const u_char eid[] = { 0x80, 0x00, 0x1f, 0x88, 0x01, 0xaa, 0xbb };
    static const u_char auth_key[16] = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
};
    static const oid trap_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 5, 1 };
    netsnmp_session build_sess, recv_sess;
    struct usmUser *u;
    netsnmp_pdu *pdu, *in_pdu;
    u_char *pkt0 = NULL, *pkt1 = NULL, *tmp_pkt = NULL;
    size_t len0 = 512, len1 = 512, offset = 0;
    Enginetime et;
    int rc;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T133usm_timeliness");

    u = usm_create_user();
    OK(u != NULL, "created USM user");
    u->name = strdup("t133user");
    u->secName = strdup("t133user");
    u->engineID = netsnmp_memdup(eid, sizeof(eid));
    u->engineIDLen = sizeof(eid);
    SNMP_FREE(u->authProtocol);
    u->authProtocol = snmp_duplicate_objid(usmHMACMD5AuthProtocol,
                                           OID_LENGTH(usmHMACMD5AuthProtocol));
    u->authProtocolLen = OID_LENGTH(usmHMACMD5AuthProtocol);
    u->authKey = netsnmp_memdup(auth_key, sizeof(auth_key));
    u->authKeyLen = sizeof(auth_key);
    SNMP_FREE(u->privProtocol);
    u->privProtocol = snmp_duplicate_objid(usmNoPrivProtocol,
                                           OID_LENGTH(usmNoPrivProtocol));
    u->privProtocolLen = OID_LENGTH(usmNoPrivProtocol);
    u->userStatus = RS_ACTIVE;
    usm_add_user(u);

    /*
     * Build two authenticated SNMPv3 TRAP2 packets:
     *   pkt0: (engineBoots=0, engineTime=0)
     *   pkt1: (engineBoots=1, engineTime=100)
     */
    snmp_sess_init(&build_sess);
    build_sess.version = SNMP_VERSION_3;
    build_sess.securityModel = SNMP_SEC_MODEL_USM;
    build_sess.securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
    build_sess.securityName = strdup("t133user");
    build_sess.securityNameLen = strlen("t133user");
    build_sess.securityEngineID = netsnmp_memdup(eid, sizeof(eid));
    build_sess.securityEngineIDLen = sizeof(eid);
    build_sess.contextName = strdup("");
    build_sess.contextNameLen = 0;
    build_sess.securityAuthProto = snmp_duplicate_objid(
        usmHMACMD5AuthProtocol, OID_LENGTH(usmHMACMD5AuthProtocol));
    build_sess.securityAuthProtoLen = OID_LENGTH(usmHMACMD5AuthProtocol);

    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    pdu->version = SNMP_VERSION_3;
    pdu->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
    pdu->securityModel = SNMP_SEC_MODEL_USM;
    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
    pdu->securityName = strdup("t133user");
    pdu->securityNameLen = strlen("t133user");
    pdu->securityEngineID = netsnmp_memdup(eid, sizeof(eid));
    pdu->securityEngineIDLen = sizeof(eid);
    pdu->contextName = strdup("");
    pdu->contextNameLen = 0;
    snmp_pdu_add_variable(pdu, trap_oid, OID_LENGTH(trap_oid), ASN_OBJECT_ID,
                          trap_oid, sizeof(trap_oid));
    set_enginetime(eid, sizeof(eid), 0, 0, TRUE);
    pkt0 = malloc(len0);
    offset = 0;
    OK(snmp_build(&pkt0, &len0, &offset, &build_sess, pdu) == 0,
       "built (boots=0, time=0) trap packet");
    snmp_free_pdu(pdu);

    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    pdu->version = SNMP_VERSION_3;
    pdu->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
    pdu->securityModel = SNMP_SEC_MODEL_USM;
    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
    pdu->securityName = strdup("t133user");
    pdu->securityNameLen = strlen("t133user");
    pdu->securityEngineID = netsnmp_memdup(eid, sizeof(eid));
    pdu->securityEngineIDLen = sizeof(eid);
    pdu->contextName = strdup("");
    pdu->contextNameLen = 0;
    snmp_pdu_add_variable(pdu, trap_oid, OID_LENGTH(trap_oid), ASN_OBJECT_ID,
                          trap_oid, sizeof(trap_oid));
    set_enginetime(eid, sizeof(eid), 1, 100, TRUE);
    pkt1 = malloc(len1);
    offset = 0;
    OK(snmp_build(&pkt1, &len1, &offset, &build_sess, pdu) == 0,
       "built (boots=1, time=100) trap packet");
    snmp_free_pdu(pdu);

    netsnmp_cleanup_session(&build_sess);

    /* Case 1: Initial (0, 0) trap is accepted; replay after window fails */
    free_enginetime(NETSNMP_REMOVE_CONST(u_char *, eid), sizeof(eid));
    memset(&recv_sess, 0, sizeof(recv_sess));
    snmp_sess_init(&recv_sess);
    recv_sess.version = SNMP_VERSION_3;
    recv_sess.isAuthoritative = SNMP_SESS_UNKNOWNAUTH;

    in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
    tmp_pkt = netsnmp_memdup(pkt0, len0);
    rc = snmp_parse(NULL, &recv_sess, in_pdu, tmp_pkt, len0);
    free(tmp_pkt);
    OKF(rc == SNMPERR_SUCCESS,
        ("first authenticated (boots=0, time=0) trap accepted: rc=%d", rc));
    snmp_free_pdu(in_pdu);

    et = search_enginetime_list(eid, sizeof(eid));
    OK(et != NULL, "etimelist entry recorded for (0,0) trap");
    if (et)
        et->lastReceivedEngineTime -= USM_TIME_WINDOW + 5;

    in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
    tmp_pkt = netsnmp_memdup(pkt0, len0);
    rc = snmp_parse(NULL, &recv_sess, in_pdu, tmp_pkt, len0);
    free(tmp_pkt);
    OKF(rc == SNMPERR_USM_NOTINTIMEWINDOW,
        ("replayed (boots=0, time=0) trap past time window rejected: rc=%d", rc));
    snmp_free_pdu(in_pdu);

    /* Case 2: (1, 100) accepted, repeated within window allowed, expired rejected */
    free_enginetime(NETSNMP_REMOVE_CONST(u_char *, eid), sizeof(eid));
    in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
    tmp_pkt = netsnmp_memdup(pkt1, len1);
    rc = snmp_parse(NULL, &recv_sess, in_pdu, tmp_pkt, len1);
    free(tmp_pkt);
    OKF(rc == SNMPERR_SUCCESS,
        ("first authenticated (boots=1, time=100) trap accepted: rc=%d", rc));
    snmp_free_pdu(in_pdu);

    in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
    tmp_pkt = netsnmp_memdup(pkt1, len1);
    rc = snmp_parse(NULL, &recv_sess, in_pdu, tmp_pkt, len1);
    free(tmp_pkt);
    OKF(rc == SNMPERR_SUCCESS,
        ("equal-time trap within window accepted: rc=%d", rc));
    snmp_free_pdu(in_pdu);

    et = search_enginetime_list(eid, sizeof(eid));
    OK(et != NULL, "etimelist entry present for (1,100) trap");
    if (et)
        et->lastReceivedEngineTime -= USM_TIME_WINDOW + 5;

    in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
    tmp_pkt = netsnmp_memdup(pkt1, len1);
    rc = snmp_parse(NULL, &recv_sess, in_pdu, tmp_pkt, len1);
    free(tmp_pkt);
    OKF(rc == SNMPERR_USM_NOTINTIMEWINDOW,
        ("replayed equal-time (boots=1, time=100) trap past window rejected: rc=%d",
         rc));
    snmp_free_pdu(in_pdu);

    free(pkt0);
    free(pkt1);

    /*
     * Case 3: SNMP_SESS_UNKNOWNAUTH (snmptrapd) must reject empty secName,
     * must not create etimelist records on failed auth or unauthenticated traps,
     * and must create one only after authentication succeeds.
     */
    {
        static const u_char eid2[] = { 0x80, 0x00, 0x1f, 0x88, 0x01, 0xcc, 0xdd };
        static const u_char eid3[] = { 0x80, 0x00, 0x1f, 0x88, 0x01, 0xee, 0xff };
        struct usmUser *u2, *u3;
        netsnmp_session bs;
        u_char *p_empty = NULL, *p_badmac = NULL, *p_noauth = NULL;
        size_t l_empty = 512, l_badmac = 512, l_noauth = 512;

        u2 = usm_create_user();
        u2->name = strdup("t133user2");
        u2->secName = strdup("t133user2");
        u2->engineID = netsnmp_memdup(eid2, sizeof(eid2));
        u2->engineIDLen = sizeof(eid2);
        SNMP_FREE(u2->authProtocol);
        u2->authProtocol = snmp_duplicate_objid(
            usmHMACMD5AuthProtocol, OID_LENGTH(usmHMACMD5AuthProtocol));
        u2->authProtocolLen = OID_LENGTH(usmHMACMD5AuthProtocol);
        u2->authKey = netsnmp_memdup(auth_key, sizeof(auth_key));
        u2->authKeyLen = sizeof(auth_key);
        u2->userStatus = RS_ACTIVE;
        usm_add_user(u2);

        u3 = usm_create_user();
        u3->name = strdup("t133noauth");
        u3->secName = strdup("t133noauth");
        u3->engineID = netsnmp_memdup(eid3, sizeof(eid3));
        u3->engineIDLen = sizeof(eid3);
        u3->userStatus = RS_ACTIVE;
        usm_add_user(u3);

        /* 3a: empty secName noAuthNoPriv trap */
        snmp_sess_init(&bs);
        bs.version = SNMP_VERSION_3;
        bs.securityModel = SNMP_SEC_MODEL_USM;
        bs.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        bs.securityName = strdup("");
        bs.securityNameLen = 0;
        bs.securityEngineID = netsnmp_memdup(eid2, sizeof(eid2));
        bs.securityEngineIDLen = sizeof(eid2);
        bs.contextName = strdup("");
        bs.contextNameLen = 0;

        pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
        pdu->version = SNMP_VERSION_3;
        pdu->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
        pdu->securityModel = SNMP_SEC_MODEL_USM;
        pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        pdu->securityName = strdup("");
        pdu->securityNameLen = 0;
        pdu->securityEngineID = netsnmp_memdup(eid2, sizeof(eid2));
        pdu->securityEngineIDLen = sizeof(eid2);
        pdu->contextName = strdup("");
        pdu->contextNameLen = 0;
        snmp_pdu_add_variable(pdu, trap_oid, OID_LENGTH(trap_oid),
                              ASN_OBJECT_ID, trap_oid, sizeof(trap_oid));
        p_empty = malloc(l_empty);
        offset = 0;
        OK(snmp_build(&p_empty, &l_empty, &offset, &bs, pdu) == 0,
           "built empty-secName noAuthNoPriv trap");
        snmp_free_pdu(pdu);
        netsnmp_cleanup_session(&bs);

        free_enginetime(NETSNMP_REMOVE_CONST(u_char *, eid2), sizeof(eid2));
        in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmp_parse(NULL, &recv_sess, in_pdu, p_empty, l_empty);
        OKF(rc == SNMPERR_USM_UNKNOWNSECURITYNAME,
            ("UNKNOWNAUTH rejects empty secName (no noNameUser fallback): rc=%d",
             rc));
        OK(search_enginetime_list(eid2, sizeof(eid2)) == NULL,
           "rejected empty-secName trap creates no etimelist entry");
        snmp_free_pdu(in_pdu);
        free(p_empty);

        /* 3b: bad-MAC authNoPriv trap for known user does not populate etimelist */
        snmp_sess_init(&bs);
        bs.version = SNMP_VERSION_3;
        bs.securityModel = SNMP_SEC_MODEL_USM;
        bs.securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
        bs.securityName = strdup("t133user2");
        bs.securityNameLen = strlen("t133user2");
        bs.securityEngineID = netsnmp_memdup(eid2, sizeof(eid2));
        bs.securityEngineIDLen = sizeof(eid2);
        bs.contextName = strdup("");
        bs.contextNameLen = 0;
        bs.securityAuthProto = snmp_duplicate_objid(
            usmHMACMD5AuthProtocol, OID_LENGTH(usmHMACMD5AuthProtocol));
        bs.securityAuthProtoLen = OID_LENGTH(usmHMACMD5AuthProtocol);

        pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
        pdu->version = SNMP_VERSION_3;
        pdu->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
        pdu->securityModel = SNMP_SEC_MODEL_USM;
        pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
        pdu->securityName = strdup("t133user2");
        pdu->securityNameLen = strlen("t133user2");
        pdu->securityEngineID = netsnmp_memdup(eid2, sizeof(eid2));
        pdu->securityEngineIDLen = sizeof(eid2);
        pdu->contextName = strdup("");
        pdu->contextNameLen = 0;
        snmp_pdu_add_variable(pdu, trap_oid, OID_LENGTH(trap_oid),
                              ASN_OBJECT_ID, trap_oid, sizeof(trap_oid));
        set_enginetime(eid2, sizeof(eid2), 1, 50, TRUE);
        p_badmac = malloc(l_badmac);
        offset = 0;
        OK(snmp_build(&p_badmac, &l_badmac, &offset, &bs, pdu) == 0,
           "built authNoPriv trap for MAC tamper test");
        snmp_free_pdu(pdu);
        netsnmp_cleanup_session(&bs);

        free_enginetime(NETSNMP_REMOVE_CONST(u_char *, eid2), sizeof(eid2));
        p_badmac[l_badmac - 1] ^= 0xff;
        in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmp_parse(NULL, &recv_sess, in_pdu, p_badmac, l_badmac);
        OKF(rc == SNMPERR_USM_AUTHENTICATIONFAILURE,
            ("bad-MAC authNoPriv trap rejected: rc=%d", rc));
        OK(search_enginetime_list(eid2, sizeof(eid2)) == NULL,
           "failed authentication creates no etimelist entry");
        snmp_free_pdu(in_pdu);
        free(p_badmac);

        /* 3c: valid noAuthNoPriv trap on UNKNOWNAUTH creates no etimelist entry */
        snmp_sess_init(&bs);
        bs.version = SNMP_VERSION_3;
        bs.securityModel = SNMP_SEC_MODEL_USM;
        bs.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        bs.securityName = strdup("t133noauth");
        bs.securityNameLen = strlen("t133noauth");
        bs.securityEngineID = netsnmp_memdup(eid3, sizeof(eid3));
        bs.securityEngineIDLen = sizeof(eid3);
        bs.contextName = strdup("");
        bs.contextNameLen = 0;

        pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
        pdu->version = SNMP_VERSION_3;
        pdu->flags |= UCD_MSG_FLAG_FORWARD_ENCODE;
        pdu->securityModel = SNMP_SEC_MODEL_USM;
        pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        pdu->securityName = strdup("t133noauth");
        pdu->securityNameLen = strlen("t133noauth");
        pdu->securityEngineID = netsnmp_memdup(eid3, sizeof(eid3));
        pdu->securityEngineIDLen = sizeof(eid3);
        pdu->contextName = strdup("");
        pdu->contextNameLen = 0;
        snmp_pdu_add_variable(pdu, trap_oid, OID_LENGTH(trap_oid),
                              ASN_OBJECT_ID, trap_oid, sizeof(trap_oid));
        p_noauth = malloc(l_noauth);
        offset = 0;
        OK(snmp_build(&p_noauth, &l_noauth, &offset, &bs, pdu) == 0,
           "built valid noAuthNoPriv trap");
        snmp_free_pdu(pdu);
        netsnmp_cleanup_session(&bs);

        free_enginetime(NETSNMP_REMOVE_CONST(u_char *, eid3), sizeof(eid3));
        in_pdu = SNMP_MALLOC_TYPEDEF(netsnmp_pdu);
        rc = snmp_parse(NULL, &recv_sess, in_pdu, p_noauth, l_noauth);
        OKF(rc == SNMPERR_SUCCESS,
            ("valid configured noAuthNoPriv trap accepted: rc=%d", rc));
        OK(search_enginetime_list(eid3, sizeof(eid3)) == NULL,
           "unauthenticated trap creates no etimelist entry on UNKNOWNAUTH");
        snmp_free_pdu(in_pdu);

        /* 3d: direct USM decode with sess == NULL skips etimelist caching */
        {
            struct snmp_secmod_def *sptr = find_sec_mod(SNMP_SEC_MODEL_USM);
            struct snmp_secmod_incoming_params parms;
            u_char *p = p_noauth;
            size_t rem = l_noauth;
            size_t asn_len;
            u_char type = 0;
            long ver = 0;
            u_char *sec_params = NULL;
            u_char sec_eid[SNMP_MAX_ENG_SIZE * 2];
            size_t sec_eid_len = sizeof(sec_eid);
            char sec_name[SNMP_MAX_SEC_NAME_SIZE];
            size_t sec_name_len = sizeof(sec_name);
            u_char spdu_buf[512];
            u_char *spdu_ptr = spdu_buf;
            size_t spdu_len = sizeof(spdu_buf);
            size_t max_resp = 0;
            void *sec_state = NULL;
            netsnmp_pdu dummy_pdu;

            p = asn_parse_sequence(p, &rem, &type,
                                   (u_char)(ASN_SEQUENCE | ASN_CONSTRUCTOR),
                                   "t133 msg");
            if (p)
                p = asn_parse_int(p, &rem, &type, &ver, sizeof(ver));
            if (p) {
                asn_len = rem;
                p = asn_parse_sequence(p, &asn_len, &type,
                                       (u_char)(ASN_SEQUENCE | ASN_CONSTRUCTOR),
                                       "t133 global");
                if (p)
                    sec_params = p + asn_len;
            }
            OK(sptr != NULL && sptr->decode != NULL && sec_params != NULL,
               "extracted USM secParams for NULL-session decode test");
            if (sptr && sptr->decode && sec_params) {
                memset(&parms, 0, sizeof(parms));
                memset(&dummy_pdu, 0, sizeof(dummy_pdu));
                parms.msgProcModel = SNMP_VERSION_3;
                parms.maxMsgSize = SNMP_MAX_MSG_SIZE;
                parms.secParams = sec_params;
                parms.secModel = SNMP_SEC_MODEL_USM;
                parms.secLevel = SNMP_SEC_LEVEL_NOAUTH;
                parms.wholeMsg = p_noauth;
                parms.wholeMsgLen = l_noauth;
                parms.secEngineID = sec_eid;
                parms.secEngineIDLen = &sec_eid_len;
                parms.secName = sec_name;
                parms.secNameLen = &sec_name_len;
                parms.scopedPdu = &spdu_ptr;
                parms.scopedPduLen = &spdu_len;
                parms.maxSizeResponse = &max_resp;
                parms.secStateRef = &sec_state;
                parms.sess = NULL;
                parms.pdu = &dummy_pdu;
                parms.msg_flags = 0;
                rc = (*sptr->decode)(&parms);
                OKF(rc == SNMPERR_SUCCESS,
                    ("direct USM decode with NULL sess succeeds: rc=%d", rc));
                OK(search_enginetime_list(eid3, sizeof(eid3)) == NULL,
                   "unauthenticated decode with NULL sess creates no etimelist entry");
                if (sec_state && sptr->pdu_free_state_ref)
                    (*sptr->pdu_free_state_ref)(sec_state);
            }
        }
        free(p_noauth);
    }

    netsnmp_cleanup_session(&recv_sess);
    snmp_shutdown("T133usm_timeliness");
}
#endif
