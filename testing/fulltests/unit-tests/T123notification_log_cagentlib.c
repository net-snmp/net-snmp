/* HEADER Testing notification_log snmpTrapOID.0 handling */

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_NOTIFICATION_LOG_MIB_NOTIFICATION_LOG_MODULE)
printf("1..0 # skip notification_log not compiled\n");
__did_plan = 1;
return 0;
#else
#include "notification-log-mib/notification_log.h"

extern int      handle_pdu(netsnmp_agent_session *asp);

{
    static const oid snmp_trap_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static const oid sys_uptime_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    static const oid oid_a[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 3 };
    static const oid oid_b[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 4 };
    static const oid payload_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 1, 0 };
    static const oid v1_ent[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2 };
    static const oid v1_expected[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 0, 42 };
    static const oid log_notif_prefix[] = {
        1, 3, 6, 1, 2, 1, 92, 1, 3, 1, 1, 9,
        7, 'd', 'e', 'f', 'a', 'u', 'l', 't'
    };
    static const oid log_var_prefix[] = {
        1, 3, 6, 1, 2, 1, 92, 1, 3, 2, 1
    };
    static const oid default_idx[] = {
        7, 'd', 'e', 'f', 'a', 'u', 'l', 't'
    };

    netsnmp_pdu           *trap, *get_pdu;
    netsnmp_agent_session *asp;
    netsnmp_variable_list *vb;
    oid                    qoid[MAX_OID_LEN];
    size_t                 qoid_len;
    u_long                 uptime = 12345;
    int                    status;

#define QUERY_LOG_NOTIF(log_idx) do {                                   \
    memcpy(qoid, log_notif_prefix, sizeof(log_notif_prefix));           \
    qoid_len = OID_LENGTH(log_notif_prefix);                            \
    qoid[qoid_len++] = (log_idx);                                       \
    get_pdu = snmp_pdu_create(SNMP_MSG_GET);                            \
    get_pdu->version = SNMP_VERSION_3;                                  \
    get_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;                      \
    snmp_add_null_var(get_pdu, qoid, qoid_len);                         \
    asp = init_agent_snmp_session(NULL, get_pdu);                       \
    status = asp ? handle_pdu(asp) : -1;                                \
    vb = (asp && asp->pdu) ? asp->pdu->variables : NULL;                \
} while (0)

#define QUERY_LOG_VAR(col, log_idx, var_idx) do {                       \
    memcpy(qoid, log_var_prefix, sizeof(log_var_prefix));               \
    qoid_len = OID_LENGTH(log_var_prefix);                              \
    qoid[qoid_len++] = (col);                                           \
    memcpy(qoid + qoid_len, default_idx, sizeof(default_idx));          \
    qoid_len += OID_LENGTH(default_idx);                                \
    qoid[qoid_len++] = (log_idx);                                       \
    qoid[qoid_len++] = (var_idx);                                       \
    get_pdu = snmp_pdu_create(SNMP_MSG_GET);                            \
    get_pdu->version = SNMP_VERSION_3;                                  \
    get_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;                      \
    snmp_add_null_var(get_pdu, qoid, qoid_len);                         \
    asp = init_agent_snmp_session(NULL, get_pdu);                       \
    status = asp ? handle_pdu(asp) : -1;                                \
    vb = (asp && asp->pdu) ? asp->pdu->variables : NULL;                \
} while (0)

#define END_QUERY() do {                                                \
    if (asp)                                                            \
        free_agent_snmp_session(asp);                                   \
    snmp_free_pdu(get_pdu);                                             \
} while (0)

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("snmpd");
    init_snmp("snmpd");
    init_notification_log();

    /*
     * 1. Duplicate snmpTrapOID.0 at varbind #1 and #2 (issue #1223 trigger):
     *    varbind #2 must populate nlmLogNotificationID (matching snmp_input())
     *    and varbind #1 must be logged in nlmLogVariableTable at index 1.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_a, sizeof(oid_a));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(1);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "dup snmpTrapOID.0 at vb1/vb2 selects vb2 for nlmLogNotificationID");
    END_QUERY();

    QUERY_LOG_VAR(10, 1, 1);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_a) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_a, sizeof(oid_a)) == 0,
       "dup snmpTrapOID.0 at vb1 logged in nlmLogVariableOidVal at index 1");
    END_QUERY();

    QUERY_LOG_VAR(2, 1, 2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == SNMP_NOSUCHINSTANCE,
       "no extra nlmLogVariableTable entry for log 1");
    END_QUERY();

    /*
     * 2. Standard RFC 3416 trap (sysUpTime.0, snmpTrapOID.0) with a trailing
     *    duplicate snmpTrapOID.0 at varbind #3: varbind #2 must not be
     *    overwritten by varbind #3.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_a, sizeof(oid_a));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_a) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_a, sizeof(oid_a)) == 0,
       "standard trap keeps vb2 snmpTrapOID.0 despite trailing duplicate");
    END_QUERY();

    QUERY_LOG_VAR(10, 2, 2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "trailing duplicate snmpTrapOID.0 logged in nlmLogVariableTable");
    END_QUERY();

    /*
     * 3. Non-OID snmpTrapOID.0 (ASN_OCTET_STR) at varbind #1 followed by a
     *    valid OID snmpTrapOID.0 at varbind #2.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OCTET_STR, "abc", 3);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(3);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "non-OID snmpTrapOID.0 skipped in favor of OID snmpTrapOID.0 at vb2");
    END_QUERY();

    QUERY_LOG_VAR(8, 3, 1);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OCTET_STR && vb->val_len == 3 &&
       vb->val.string != NULL && memcmp(vb->val.string, "abc", 3) == 0,
       "non-OID snmpTrapOID.0 logged in nlmLogVariableOctetStringVal");
    END_QUERY();

    /*
     * 4. Valid OID snmpTrapOID.0 at varbind #1 followed by non-OID
     *    snmpTrapOID.0 at varbind #2: fallback scan must select varbind #1.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_a, sizeof(oid_a));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OCTET_STR, "xyz", 3);
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(4);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_a) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_a, sizeof(oid_a)) == 0,
       "fallback scan selects OID snmpTrapOID.0 at vb1 when vb2 is non-OID");
    END_QUERY();

    QUERY_LOG_VAR(8, 4, 1);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OCTET_STR && vb->val_len == 3 &&
       vb->val.string != NULL && memcmp(vb->val.string, "xyz", 3) == 0,
       "non-OID snmpTrapOID.0 at vb2 logged in nlmLogVariableOctetStringVal");
    END_QUERY();

    /*
     * 5. SNMPv1 trap carrying a spoofed snmpTrapOID.0 varbind: converted
     *    trap OID at varbind #2 must win over the spoofed varbind.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP);
    trap->enterprise = (oid *) netsnmp_memdup(v1_ent, sizeof(v1_ent));
    trap->enterprise_length = OID_LENGTH(v1_ent);
    trap->trap_type = SNMP_TRAP_ENTERPRISESPECIFIC;
    trap->specific_type = 42;
    trap->time = uptime;
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_a, sizeof(oid_a));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(5);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(v1_expected) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, v1_expected, sizeof(v1_expected)) == 0,
       "SNMPv1 trap keeps converted trap OID despite spoofed snmpTrapOID.0");
    END_QUERY();

    QUERY_LOG_VAR(10, 5, 2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_a) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_a, sizeof(oid_a)) == 0,
       "spoofed snmpTrapOID.0 in SNMPv1 trap logged in nlmLogVariableTable");
    END_QUERY();

    /*
     * 6. Unsupported non-OID snmpTrapOID.0 (ASN_NULL) at varbind #1 must not
     *    create a gap in nlmLogVariableIndex before payload_oid.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_NULL, NULL, 0);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    snmp_pdu_add_variable(trap, payload_oid, OID_LENGTH(payload_oid),
                          ASN_OCTET_STR, "ok", 2);
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(6);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "ASN_NULL snmpTrapOID.0 skipped for nlmLogNotificationID");
    END_QUERY();

    QUERY_LOG_VAR(2, 6, 1);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(payload_oid) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, payload_oid, sizeof(payload_oid)) == 0,
       "skipped ASN_NULL varbind leaves no gap in nlmLogVariableIndex");
    END_QUERY();

    QUERY_LOG_VAR(2, 6, 2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == SNMP_NOSUCHINSTANCE,
       "no extra nlmLogVariableTable row after skipped ASN_NULL varbind");
    END_QUERY();

    /*
     * 7. Malformed ASN_OBJECT_ID snmpTrapOID.0 with val.objid == NULL and
     *    val_len > 0 at varbind #2 must be skipped in favor of varbind #3,
     *    and must not insert an incomplete row or index gap in
     *    nlmLogVariableTable.
     */
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    vb = snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                               ASN_OBJECT_ID, NULL, 0);
    vb->val.objid = NULL;
    vb->val_len = sizeof(oid_a);
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    snmp_pdu_add_variable(trap, payload_oid, OID_LENGTH(payload_oid),
                          ASN_OCTET_STR, "after", 5);
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(7);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "NULL val.objid snmpTrapOID.0 skipped in favor of valid vb3");
    END_QUERY();

    QUERY_LOG_VAR(2, 7, 2);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(payload_oid) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, payload_oid, sizeof(payload_oid)) == 0,
       "rejected (NULL, >0) varbind leaves no incomplete row or index gap");
    END_QUERY();

    QUERY_LOG_VAR(2, 7, 3);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == SNMP_NOSUCHINSTANCE,
       "no third nlmLogVariableTable row for log 7");
    END_QUERY();

    /*
     * 8. Verify shutdown_notification_log() unregisters handlers cleanly so
     *    subsequent log_notification() and MIB queries do not use freed
     *    datasets, and re-initialization works without leaks.
     */
    shutdown_notification_log();

    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_a, sizeof(oid_a));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(8);
    OK(status == SNMP_ERR_NOERROR && vb != NULL && vb->type == SNMP_NOSUCHOBJECT,
       "post-shutdown MIB query returns SNMP_NOSUCHOBJECT cleanly");
    END_QUERY();

    init_notification_log();
    trap = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(trap, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, oid_b, sizeof(oid_b));
    log_notification(trap, NULL);
    snmp_free_pdu(trap);

    QUERY_LOG_NOTIF(8);
    OK(status == SNMP_ERR_NOERROR && vb != NULL &&
       vb->type == ASN_OBJECT_ID && vb->val_len == sizeof(oid_b) &&
       vb->val.objid != NULL &&
       memcmp(vb->val.objid, oid_b, sizeof(oid_b)) == 0,
       "re-initialized notification_log logs notifications properly");
    END_QUERY();

    /*
     * Verify check_log_size() handles rows missing COLUMN_NLMLOGTIME or with a
     * NULL value pointer without dereferencing NULL (issue #1241).
     */
    {
        static const oid nlm_log_table_oid[] = {
            1, 3, 6, 1, 2, 1, 92, 1, 3, 1
        };
        netsnmp_subtree *sub;
        netsnmp_mib_handler *h = NULL;
        netsnmp_table_data_set *ds = NULL;
        netsnmp_table_row *bad1, *bad2;
        u_long idx0 = 0, idx1 = 1;

        shutdown_notification_log();
        init_notification_log();
        sub = netsnmp_subtree_find(nlm_log_table_oid,
                                   OID_LENGTH(nlm_log_table_oid), NULL, "");
        if (sub && sub->reginfo)
            h = netsnmp_find_handler_by_name(sub->reginfo, TABLE_DATA_SET_NAME);
        if (h)
            ds = (netsnmp_table_data_set *)h->myvoid;
        OK(ds != NULL, "located nlmLogTable dataset for check_log_size test");
        if (ds) {
            bad1 = netsnmp_create_table_data_row();
            netsnmp_table_row_add_index(bad1, ASN_OCTET_STR, "default", 7);
            netsnmp_table_row_add_index(bad1, ASN_UNSIGNED, &idx0, sizeof(idx0));
            netsnmp_table_dataset_add_row(ds, bad1);

            bad2 = netsnmp_create_table_data_row();
            netsnmp_table_row_add_index(bad2, ASN_OCTET_STR, "default", 7);
            netsnmp_table_row_add_index(bad2, ASN_UNSIGNED, &idx1, sizeof(idx1));
            netsnmp_set_row_column(bad2, 2, ASN_TIMETICKS, NULL, 0);
            netsnmp_table_dataset_add_row(ds, bad2);

            trap = snmp_pdu_create(SNMP_MSG_TRAP2);
            snmp_pdu_add_variable(trap, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                                  ASN_TIMETICKS, &uptime, sizeof(uptime));
            snmp_pdu_add_variable(trap, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                                  ASN_OBJECT_ID, oid_a, sizeof(oid_a));
            log_notification(trap, NULL);
            snmp_free_pdu(trap);
            OK(1, "check_log_size survives missing or NULL nlmLogTime column");
        }
    }

#undef QUERY_LOG_NOTIF
#undef QUERY_LOG_VAR
#undef END_QUERY

    shutdown_notification_log();
    snmp_shutdown("snmpd");
    shutdown_agent();
    SOCK_CLEANUP;
}
#endif /* USING_NOTIFICATION_LOG_MIB_NOTIFICATION_LOG_MODULE */
