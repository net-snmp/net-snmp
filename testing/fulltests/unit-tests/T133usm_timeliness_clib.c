/* HEADER Testing USM timeliness checks and unauthenticated etimelist rules */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/library/snmpusm.h>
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
    netsnmp_cleanup_session(&recv_sess);
    snmp_shutdown("T133usm_timeliness");
}
#endif
