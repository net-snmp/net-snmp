/*
 * HEADER Testing SNMP handler registration and unregistration.
 * See also https://github.com/net-snmp/net-snmp/issues/983.
 */
    int run_t030(void);
    int rc = run_t030();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/agent/agent_callbacks.h>

struct t030_unreg_state {
    int calls;
    int ctx_ok;
    int oid_ok;
};

static int
_t030_unreg_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    struct register_parameters *rp = serverarg;
    struct t030_unreg_state *st = clientarg;

    (void)majorID;
    (void)minorID;
    if (!rp || !st)
        return 0;
    st->calls++;
    st->ctx_ok = (rp->contextName != NULL &&
                  strcmp(rp->contextName, "contextName") == 0);
    st->oid_ok = (rp->name != NULL && rp->namelen == 13 &&
                  rp->name[12] == 1 && rp->range_ubound == 3);
    return 0;
}

int
run_t030(void)
{
    static const oid Oid[] = { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 2, 0 };
    netsnmp_handler_registration *handler;
    netsnmp_watcher_info *watcher;
    int res;

    init_snmp("snmp");
    handler = netsnmp_create_handler_registration("handler", NULL, Oid,
                                                  OID_LENGTH(Oid),
                                                  HANDLER_CAN_RWRITE);
    OK(handler != NULL, "Handler registration");
    if (!handler)
        goto shutdown;

    handler->contextName = strdup("contextName");
    watcher = netsnmp_create_watcher_info(NULL, 0, ASN_INTEGER,
                                          WATCHER_FIXED_SIZE);
    OK(watcher, "Watcher creation");
    if (!watcher)
        goto unregister;
    res = netsnmp_register_watched_instance2(handler, watcher);
    OK(res == MIB_REGISTERED_OK, "Register watched instance");

unregister:
    netsnmp_unregister_handler(handler);

    /*
     * Test #983 follow-up: partial range registration failure with contextName
     * must roll back multiple subids without reading freed rootoid or
     * contextName in unregister_mib_table_row_session(),
     * invalidate_lookup_cache(), or SNMPD_CALLBACK_UNREGISTER_OID callbacks.
     */
    {
        static const oid Oid_conflict[] =
            { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 3, 3 };
        static const oid Oid_range[] =
            { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 3, 1 };
        netsnmp_handler_registration *h_conflict, *h_range;

        h_conflict = netsnmp_create_handler_registration(
            "conflict", NULL, Oid_conflict, OID_LENGTH(Oid_conflict),
            HANDLER_CAN_RONLY);
        h_range = netsnmp_create_handler_registration(
            "range", NULL, Oid_range, OID_LENGTH(Oid_range),
            HANDLER_CAN_RONLY);
        OK(h_conflict != NULL && h_range != NULL,
           "Range conflict handlers allocated");
        if (h_conflict && h_range) {
            struct t030_unreg_state cb_state;

            memset(&cb_state, 0, sizeof(cb_state));
            h_conflict->contextName = strdup("contextName");
            h_range->contextName = strdup("contextName");
            h_range->range_subid = OID_LENGTH(Oid_range);
            h_range->range_ubound = 3;

            res = netsnmp_register_handler(h_conflict);
            OK(res == MIB_REGISTERED_OK, "Register conflict OID");

            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_UNREGISTER_OID,
                                   _t030_unreg_cb, &cb_state);
            res = netsnmp_register_handler(h_range);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_UNREGISTER_OID,
                                     _t030_unreg_cb, &cb_state, 1);
            OK(res == MIB_DUPLICATE_REGISTRATION,
               "Partial range registration collision returns duplicate without UAF");
            OK(cb_state.calls == 1 && cb_state.ctx_ok && cb_state.oid_ok,
               "SNMPD_CALLBACK_UNREGISTER_OID sees rolled-back OID and context");

            netsnmp_unregister_handler(h_conflict);
        } else {
            netsnmp_handler_registration_free(h_conflict);
            netsnmp_handler_registration_free(h_range);
        }
    }

shutdown:
    clear_context();
    snmp_shutdown("snmp");
