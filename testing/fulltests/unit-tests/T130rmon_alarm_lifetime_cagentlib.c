/* HEADER Testing RMON alarmTable SET and alarm lifecycle (issue 1155) */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_RMON_ALARMTABLE_MODULE) || \
    defined(NETSNMP_NO_WRITE_SUPPORT) || \
    defined(NETSNMP_DISABLE_SET_SUPPORT) || \
    !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN)
printf("1..0 # skip Rmon/alarmTable or SET/callback transport disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

int test_main(void);

#include "Rmon/alarmTable.h"
#include <net-snmp/library/snmpCallbackDomain.h>

extern netsnmp_agent_session *netsnmp_processing_set;
extern int      handle_pdu(netsnmp_agent_session *asp);

static int _t130_fail_mode = -1;
static int _t130_srv_calls = 0;

static int
_t130_send_set2(const oid *o1, size_t l1, u_char t1, const void *v1, size_t vl1,
               const oid *o2, size_t l2, u_char t2, const void *v2, size_t vl2,
               const oid *o3, size_t l3, u_char t3, const void *v3, size_t vl3,
               int *out_status)
{
    netsnmp_pdu *pdu;
    netsnmp_agent_session *asp;
    int rc;

    pdu = snmp_pdu_create(SNMP_MSG_SET);
    if (!pdu)
        return SNMP_ERR_GENERR;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
#else
    pdu->version = SNMP_VERSION_2c;
#endif
    pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
    snmp_pdu_add_variable(pdu, o1, l1, t1, v1, vl1);
    if (o2)
        snmp_pdu_add_variable(pdu, o2, l2, t2, v2, vl2);
    if (o3)
        snmp_pdu_add_variable(pdu, o3, l3, t3, v3, vl3);
    asp = init_agent_snmp_session(NULL, pdu);
    snmp_free_pdu(pdu);
    if (!asp)
        return SNMP_ERR_GENERR;
    rc = handle_pdu(asp);
    if (out_status)
        *out_status = asp->status;
    if (netsnmp_processing_set == asp)
        netsnmp_processing_set = NULL;
    free_agent_snmp_session(asp);
    return rc;
}

static int
_t130_get_int(const oid *o1, size_t l1, long *out_val)
{
    netsnmp_pdu *pdu;
    netsnmp_agent_session *asp;
    int rc, ok = 0;

    pdu = snmp_pdu_create(SNMP_MSG_GET);
    if (!pdu)
        return 0;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
#else
    pdu->version = SNMP_VERSION_2c;
#endif
    pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
    snmp_add_null_var(pdu, o1, l1);
    asp = init_agent_snmp_session(NULL, pdu);
    snmp_free_pdu(pdu);
    if (!asp)
        return 0;
    rc = handle_pdu(asp);
    if (rc == SNMP_ERR_NOERROR && asp->pdu && asp->pdu->variables &&
        asp->pdu->variables->type == ASN_INTEGER &&
        asp->pdu->variables->val.integer) {
        if (out_val)
            *out_val = *asp->pdu->variables->val.integer;
        ok = 1;
    }
    if (netsnmp_processing_set == asp)
        netsnmp_processing_set = NULL;
    free_agent_snmp_session(asp);
    return ok;
}

static int
_t130_fail_handler(netsnmp_mib_handler *handler,
                   netsnmp_handler_registration *reginfo,
                   netsnmp_agent_request_info *reqinfo,
                   netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;
    if (reqinfo->mode == _t130_fail_mode) {
        netsnmp_set_request_error(reqinfo, requests, SNMP_ERR_GENERR);
        return SNMP_ERR_GENERR;
    }
    return SNMP_ERR_NOERROR;
}

static int
_t130_srv_cb(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
             void *magic)
{
    static const oid st2_oid[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 12, 2 };
    netsnmp_pdu *resp;
    long destroy_val = 4; /* RMON1_ENTRY_INVALID */
    long metric = 42;
    int rc, st = 0;

    (void)reqid;
    (void)magic;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    _t130_srv_calls++;
    /* Delete alarm index 2 while alarmTable_run() awaits netsnmp_query_get() */
    rc = _t130_send_set2(st2_oid, OID_LENGTH(st2_oid), ASN_INTEGER,
                         &destroy_val, sizeof(destroy_val),
                         NULL, 0, 0, NULL, 0,
                         NULL, 0, 0, NULL, 0, &st);
    OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
       "nested RMON1_ENTRY_INVALID delete succeeds inside netsnmp_query_get()");

    resp = snmp_clone_pdu(pdu);
    if (resp) {
        resp->command = SNMP_MSG_RESPONSE;
        resp->errstat = SNMP_ERR_NOERROR;
        resp->errindex = 0;
        snmp_free_varbind(resp->variables);
        resp->variables = NULL;
        if (pdu->variables) {
            snmp_pdu_add_variable(resp, pdu->variables->name,
                                  pdu->variables->name_length, ASN_INTEGER,
                                  &metric, sizeof(metric));
        }
        if (!snmp_send(sess, resp))
            snmp_free_pdu(resp);
    }
    return 1;
}

static void
_t130_wait_and_run_alarms(void)
{
    struct timeval now, target;
#ifndef WIN32
    struct timeval tv;
#endif

    netsnmp_get_monotonic_clock(&target);
    target.tv_usec += 2000;
    if (target.tv_usec >= 1000000) {
        target.tv_sec += 1;
        target.tv_usec -= 1000000;
    }
    do {
#ifdef WIN32
        Sleep(2);
#else
        tv.tv_sec = 0;
        tv.tv_usec = 2000;
        select(0, NULL, NULL, NULL, &tv);
#endif
        netsnmp_get_monotonic_clock(&now);
    } while (now.tv_sec < target.tv_sec ||
             (now.tv_sec == target.tv_sec && now.tv_usec < target.tv_usec));
    run_alarms();
}

int
test_main(void)
{
    static const oid fail_oid[] = { 1, 3, 6, 1, 99, 98, 77 };
    static const oid fail_inst[] = { 1, 3, 6, 1, 99, 98, 77, 0 };
    static const oid probe_oid[] = { 1, 3, 6, 1, 99, 98, 78, 0 };
    static const oid intv1[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 2, 1 };
    static const oid var1[]  = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 3, 1 };
    static const oid st1[]   = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 12, 1 };
    static const oid intv2[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 2, 2 };
    static const oid var2[]  = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 3, 2 };
    static const oid st2[]   = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 12, 2 };
    static const oid intv3[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 2, 3 };
    static const oid own3[]  = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 11, 3 };
    static const oid intv4[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 2, 4 };
    static const oid own4[]  = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 11, 4 };
    netsnmp_handler_registration *fail_reg;
    netsnmp_session *ag_srv, *cli_ss;
    long v_intv = 60, v_valid = 1, v_invalid = 4, v_dummy = 1;
    int rc, st = 0;

    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T130rmon");
    init_snmp("T130rmon");
    init_alarmTable();

    fail_reg = netsnmp_create_handler_registration(
        "t130_fail", _t130_fail_handler, fail_oid, OID_LENGTH(fail_oid),
        HANDLER_CAN_RWRITE);
    if (fail_reg)
        netsnmp_register_handler(fail_reg);

    /* 1. Multi-varbind FREE across two columns on invalid new row */
    _t130_fail_mode = MODE_SET_RESERVE2;
    rc = _t130_send_set2(intv3, OID_LENGTH(intv3), ASN_INTEGER,
                         &v_intv, sizeof(v_intv),
                         own3, OID_LENGTH(own3), ASN_OCTET_STR, "o3", 2,
                         fail_inst, OID_LENGTH(fail_inst), ASN_INTEGER,
                         &v_dummy, sizeof(v_dummy), &st);
    OK(rc != SNMP_ERR_NOERROR && st != SNMP_ERR_NOERROR,
       "alarmTable multi-varbind SET failure in MODE_SET_FREE cleans up cleanly");

    /* 2. Multi-varbind UNDO across two columns on invalid new row */
    _t130_fail_mode = MODE_SET_ACTION;
    rc = _t130_send_set2(intv4, OID_LENGTH(intv4), ASN_INTEGER,
                         &v_intv, sizeof(v_intv),
                         own4, OID_LENGTH(own4), ASN_OCTET_STR, "o4", 2,
                         fail_inst, OID_LENGTH(fail_inst), ASN_INTEGER,
                         &v_dummy, sizeof(v_dummy), &st);
    OK(rc != SNMP_ERR_NOERROR && st != SNMP_ERR_NOERROR,
       "alarmTable multi-varbind SET failure in MODE_SET_UNDO cleans up cleanly");
    _t130_fail_mode = -1;

    ag_srv = netsnmp_callback_open(0, _t130_srv_cb, NULL, NULL);
    cli_ss = ag_srv ? netsnmp_callback_open(ag_srv->local_port, NULL,
                                            NULL, NULL) : NULL;
    if (cli_ss) {
        cli_ss->timeout = 50000;
        cli_ss->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
        cli_ss->version = SNMP_VERSION_2c;
        free(cli_ss->community);
        cli_ss->community = (u_char *)strdup("public");
        cli_ss->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
        cli_ss->version = SNMP_VERSION_1;
        free(cli_ss->community);
        cli_ss->community = (u_char *)strdup("public");
        cli_ss->community_len = 6;
#else
        cli_ss->version = SNMP_VERSION_3;
        cli_ss->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        cli_ss->securityName = strdup("t130");
        cli_ss->securityNameLen =
            cli_ss->securityName ? strlen(cli_ss->securityName) : 0;
#endif
        netsnmp_query_set_default_session(cli_ss);
    }

    /*
     * 3. Multi-varbind COMMIT (RMON1_ENTRY_INVALID + another column) and
     *    cancellation of the one-shot alarm before run_alarms().
     */
    rc = _t130_send_set2(intv1, OID_LENGTH(intv1), ASN_INTEGER,
                         &v_intv, sizeof(v_intv),
                         var1, OID_LENGTH(var1), ASN_OBJECT_ID,
                         probe_oid, sizeof(probe_oid),
                         st1, OID_LENGTH(st1), ASN_INTEGER,
                         &v_valid, sizeof(v_valid), &st);
    OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
       "created and enabled alarmTable row 1");

    v_intv = 10;
    rc = _t130_send_set2(st1, OID_LENGTH(st1), ASN_INTEGER,
                         &v_invalid, sizeof(v_invalid),
                         intv1, OID_LENGTH(intv1), ASN_INTEGER,
                         &v_intv, sizeof(v_intv),
                         NULL, 0, 0, NULL, 0, &st);
    OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
       "alarmTable RMON1_ENTRY_INVALID+column COMMIT succeeds without UAF");

    _t130_srv_calls = 0;
    _t130_wait_and_run_alarms();
    OK(_t130_srv_calls == 0,
       "canceled one-shot alarm does not fire on freed alarmTable row");

    /*
     * 4. Nested RMON1_ENTRY_INVALID inside netsnmp_query_get() defers free
     *    until alarmTable_run() returns.
     */
    v_intv = 60;
    rc = _t130_send_set2(intv2, OID_LENGTH(intv2), ASN_INTEGER,
                         &v_intv, sizeof(v_intv),
                         var2, OID_LENGTH(var2), ASN_OBJECT_ID,
                         probe_oid, sizeof(probe_oid),
                         st2, OID_LENGTH(st2), ASN_INTEGER,
                         &v_valid, sizeof(v_valid), &st);
    OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
       "created and enabled alarmTable row 2");

    _t130_wait_and_run_alarms();
    OK(_t130_srv_calls == 1,
       "alarmTable_run completes safely after nested row deletion");

    /*
     * 5. COLUMN_ALARMSTATUS-only creation sets valid = 1 so a subsequent
     *    failed SET on the row does not mistakenly remove it in FREE.
     */
    {
        static const oid intv5[] = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 2, 5 };
        static const oid st5[]   = { 1, 3, 6, 1, 2, 1, 16, 3, 1, 1, 12, 5 };

        rc = _t130_send_set2(st5, OID_LENGTH(st5), ASN_INTEGER,
                             &v_valid, sizeof(v_valid),
                             NULL, 0, 0, NULL, 0,
                             NULL, 0, 0, NULL, 0, &st);
        OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
           "created alarmTable row 5 via COLUMN_ALARMSTATUS alone");

        _t130_fail_mode = MODE_SET_RESERVE2;
        v_intv = 30;
        rc = _t130_send_set2(intv5, OID_LENGTH(intv5), ASN_INTEGER,
                             &v_intv, sizeof(v_intv),
                             fail_inst, OID_LENGTH(fail_inst), ASN_INTEGER,
                             &v_dummy, sizeof(v_dummy),
                             NULL, 0, 0, NULL, 0, &st);
        _t130_fail_mode = -1;
        OK(rc != SNMP_ERR_NOERROR && st != SNMP_ERR_NOERROR,
           "failed SET on existing status-only alarmTable row triggers FREE");

        /* Row 5 must remain queryable after the failed SET's FREE phase. */
        {
            long got_status = -1;

            OK(_t130_get_int(st5, OID_LENGTH(st5), &got_status) &&
               got_status == v_valid,
               "COLUMN_ALARMSTATUS-created row persists after failed SET FREE");
        }

        rc = _t130_send_set2(st5, OID_LENGTH(st5), ASN_INTEGER,
                             &v_invalid, sizeof(v_invalid),
                             NULL, 0, 0, NULL, 0,
                             NULL, 0, 0, NULL, 0, &st);
        OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR,
           "cleaned up alarmTable row 5");
    }

    netsnmp_query_set_default_session(NULL);
    if (cli_ss)
        snmp_close(cli_ss);
    if (ag_srv)
        snmp_close(ag_srv);
    unregister_mib(NETSNMP_REMOVE_CONST(oid *, fail_oid),
                   OID_LENGTH(fail_oid));
    shutdown_alarmTable();
    snmp_shutdown("T130rmon");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
