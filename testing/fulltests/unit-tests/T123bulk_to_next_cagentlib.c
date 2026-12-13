/* HEADER Testing netsnmp_bulk_to_next_fix_requests() bounds */

SOCK_STARTUP;

netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                       NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
init_agent("T123bulk_to_next");
init_snmp("T123bulk_to_next");

{
    static const oid r1_oid[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
    static const oid range_end[] = { 1, 3, 6, 1, 99, 50 };
    netsnmp_variable_list *vars = NULL, *r1_0, *r1_1, *r1_2, *r2_0;
    netsnmp_request_info req;
    long val = 7;

    r1_0 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                     ASN_INTEGER, &val, sizeof(val));
    r1_1 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                     ASN_INTEGER, &val, sizeof(val));
    r1_2 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                     ASN_INTEGER, &val, sizeof(val));
    r2_0 = snmp_varlist_add_variable(&vars, NULL, 0, ASN_NULL, NULL, 0);
    OK(r1_0 && r1_1 && r1_2 && r2_0, "allocated varbind chain for test");

    /*
     * 1. Last slot of repeater 1 (orig_repeat=2) must never advance into
     *    repeater 2's r2_0, even if req.repeat was inflated to 1.
     */
    memset(&req, 0, sizeof(req));
    req.requestvb_start = r1_0;
    req.requestvb = r1_2;
    req.orig_repeat = 2;
    req.repeat = 1;
    req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
    req.range_end_len = OID_LENGTH(range_end);
    netsnmp_bulk_to_next_fix_requests(&req);
    OK(req.requestvb == r1_2 && req.repeat == 0 && r2_0->type == ASN_NULL,
       "fix_requests stops at orig_repeat and clamps repeat to 0");

    /*
     * 2. Normal advance from slot 0 with inclusive == 2 and inflated
     *    repeat clamps repeat to remaining_max (1) and clears inclusive.
     */
    snmp_set_var_objid(r1_1, NULL, 0);
    snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
    req.requestvb_start = r1_0;
    req.requestvb = r1_0;
    req.orig_repeat = 2;
    req.repeat = 5;
    req.inclusive = 2;
    netsnmp_bulk_to_next_fix_requests(&req);
    OK(req.requestvb == r1_1 && req.repeat == 1 && req.inclusive == 0 &&
       r1_1->type == ASN_PRIV_RETRY &&
       snmp_oid_compare(r1_1->name, r1_1->name_length,
                        r1_oid, OID_LENGTH(r1_oid)) == 0,
       "fix_requests advances slot 0 cleanly and clamps remaining repeat");

    /*
     * 3. SNMP_ENDOFMIBVIEW must not be advanced to the next slot.
     */
    snmp_set_var_typed_value(r1_0, SNMP_ENDOFMIBVIEW, NULL, 0);
    snmp_set_var_objid(r1_1, NULL, 0);
    snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
    req.requestvb_start = r1_0;
    req.requestvb = r1_0;
    req.orig_repeat = 2;
    req.repeat = 2;
    netsnmp_bulk_to_next_fix_requests(&req);
    OK(req.requestvb == r1_0 && req.repeat == 2 &&
       r1_0->type == SNMP_ENDOFMIBVIEW && r1_1->type == ASN_NULL,
       "fix_requests does not advance SNMP_ENDOFMIBVIEW");

    /*
     * 4. Standalone callers with requestvb_start == NULL and
     *    orig_repeat == 0 use the repeat fallback cleanly.
     */
    snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
    snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
    snmp_set_var_objid(r1_1, NULL, 0);
    snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
    memset(&req, 0, sizeof(req));
    req.requestvb = r1_0;
    req.repeat = 2;
    req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
    req.range_end_len = OID_LENGTH(range_end);
    netsnmp_bulk_to_next_fix_requests(&req);
    OK(req.requestvb == r1_1 && req.repeat == 1 &&
       r1_1->type == ASN_PRIV_RETRY,
       "fix_requests allows NULL requestvb_start with orig_repeat == 0");

    /*
     * 5. Standalone callers with requestvb_start == NULL and
     *    orig_repeat > 0 still cap repeat against orig_repeat - 1.
     */
    snmp_set_var_objid(r1_1, NULL, 0);
    snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
    req.requestvb = r1_0;
    req.orig_repeat = 2;
    req.repeat = 5;
    netsnmp_bulk_to_next_fix_requests(&req);
    OK(req.requestvb == r1_1 && req.repeat == 1 &&
       r1_1->type == ASN_PRIV_RETRY,
       "fix_requests caps NULL requestvb_start fallback using orig_repeat");

    snmp_free_varbind(vars);
}

snmp_shutdown("T123bulk_to_next");
shutdown_agent();
SOCK_CLEANUP;
