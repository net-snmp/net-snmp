/* HEADER Testing agentx_notify() snmpTrapOID.0 validation */

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/agent_module_config.h>

#if !defined(USING_AGENTX_MASTER_ADMIN_MODULE)
printf("1..0 # skip agentx/master_admin not compiled\n");
__did_plan = 1;
return 0;
#else
extern int      open_agentx_session(netsnmp_session *session,
                                    netsnmp_pdu *pdu);
extern int      close_agentx_session(netsnmp_session *session, int sessid);
extern int      agentx_notify(netsnmp_session *session, netsnmp_pdu *pdu);

{
    static const oid sys_uptime_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    static const oid snmp_trap_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static const oid test_trap_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 3 };
    static const oid subagent_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 1 };

    netsnmp_session        master;
    netsnmp_pdu           *pdu;
    netsnmp_variable_list *vb;
    u_long                 uptime = 1234;
    int                    sessid;

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("snmpd");
    init_snmp("snmpd");

    memset(&master, 0, sizeof(master));
    master.version = AGENTX_VERSION_1;

    pdu = snmp_pdu_create(AGENTX_MSG_OPEN);
    pdu->version = AGENTX_VERSION_1;
    snmp_pdu_add_variable(pdu, subagent_oid, OID_LENGTH(subagent_oid),
                          ASN_OCTET_STR, "T124", 4);
    sessid = open_agentx_session(&master, pdu);
    snmp_free_pdu(pdu);
    OK(sessid > 0, "opened AgentX subsession");

    /* 1. Valid notify with sysUpTime.0 and OID snmpTrapOID.0 succeeds. */
    pdu = snmp_pdu_create(AGENTX_MSG_NOTIFY);
    pdu->sessid = sessid;
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, test_trap_oid, sizeof(test_trap_oid));
    OK(agentx_notify(&master, pdu) == AGENTX_ERR_NOERROR,
       "agentx_notify accepts valid OID snmpTrapOID.0");
    snmp_free_pdu(pdu);

    /* 2. Non-OID snmpTrapOID.0 at varbind #1 is rejected. */
    pdu = snmp_pdu_create(AGENTX_MSG_NOTIFY);
    pdu->sessid = sessid;
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OCTET_STR, "bad", 3);
    OK(agentx_notify(&master, pdu) == AGENTX_ERR_PROCESSING_ERROR,
       "agentx_notify rejects non-OID snmpTrapOID.0 at vb1");
    snmp_free_pdu(pdu);

    /* 3. sysUpTime.0 followed by non-OID snmpTrapOID.0 is rejected. */
    pdu = snmp_pdu_create(AGENTX_MSG_NOTIFY);
    pdu->sessid = sessid;
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OCTET_STR, "bad", 3);
    OK(agentx_notify(&master, pdu) == AGENTX_ERR_PROCESSING_ERROR,
       "agentx_notify rejects non-OID snmpTrapOID.0 after sysUpTime.0");
    snmp_free_pdu(pdu);

    /* 4. ASN_OBJECT_ID snmpTrapOID.0 with NULL val.objid is rejected. */
    pdu = snmp_pdu_create(AGENTX_MSG_NOTIFY);
    pdu->sessid = sessid;
    vb = snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                               ASN_OBJECT_ID, NULL, 0);
    if (vb) {
        vb->val.objid = NULL;
        vb->val_len = sizeof(test_trap_oid);
    }
    OK(agentx_notify(&master, pdu) == AGENTX_ERR_PROCESSING_ERROR,
       "agentx_notify rejects NULL val.objid snmpTrapOID.0");
    snmp_free_pdu(pdu);

    /* 5. Notify with sysUpTime.0 and missing snmpTrapOID.0 is rejected. */
    pdu = snmp_pdu_create(AGENTX_MSG_NOTIFY);
    pdu->sessid = sessid;
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    OK(agentx_notify(&master, pdu) == AGENTX_ERR_PROCESSING_ERROR,
       "agentx_notify rejects missing snmpTrapOID.0");
    snmp_free_pdu(pdu);

    OK(close_agentx_session(&master, sessid) == AGENTX_ERR_NOERROR,
       "closed AgentX subsession");

    snmp_shutdown("snmpd");
    shutdown_agent();
    SOCK_CLEANUP;
}
#endif /* USING_AGENTX_MASTER_ADMIN_MODULE */
