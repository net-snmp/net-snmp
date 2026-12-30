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

struct t030_range_unreg_state {
    int calls;
    int ctx_ok;
    int oid_ok;
};

static int
_t030_range_unreg_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    struct register_parameters *rp = serverarg;
    struct t030_range_unreg_state *st = clientarg;

    (void)majorID;
    (void)minorID;
    if (!rp || !st)
        return 0;
    st->calls++;
    st->ctx_ok = (rp->contextName != NULL &&
                  strcmp(rp->contextName, "rangeCtx") == 0);
    st->oid_ok = (rp->name != NULL && rp->namelen == 13 &&
                  rp->name[12] == 10 && rp->range_subid == 13 &&
                  rp->range_ubound == 12);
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

    /*
     * Unregistering a non-1-based range (10..12) via unregister_mib_context()
     * must remove all subtrees without leaking, mutating name[], hitting UAF
     * on reginfo->rootoid/contextName, or leaving lookup cache disabled.
     */
    {
        static const oid Oid_non1_range[] =
            { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 4, 10 };
        oid bad_range[] =
            { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 4, 12 };
        netsnmp_handler_registration *h_non1;
        int saved_cache_size = 5;

        netsnmp_set_lookup_cache_size(saved_cache_size);
        res = unregister_mib_context(bad_range, OID_LENGTH(bad_range),
                                     DEFAULT_MIB_PRIORITY, 0, 0, "rangeCtx");
        OK(res == MIB_NO_SUCH_REGISTRATION,
           "Unregistering missing OID returns MIB_NO_SUCH_REGISTRATION");
        OK(netsnmp_get_lookup_cache_size() == saved_cache_size,
           "Lookup cache size restored after missing registration");

        res = unregister_mib_context(bad_range, OID_LENGTH(bad_range),
                                     DEFAULT_MIB_PRIORITY,
                                     OID_LENGTH(bad_range), 10, "rangeCtx");
        OK(res == MIB_NO_SUCH_REGISTRATION && bad_range[12] == 12,
           "Inverted range bounds fail cleanly without mutating OID");
        OK(netsnmp_get_lookup_cache_size() == saved_cache_size,
           "Lookup cache size restored after invalid range bounds");

        h_non1 = netsnmp_create_handler_registration(
            "non1_range", NULL, Oid_non1_range, OID_LENGTH(Oid_non1_range),
            HANDLER_CAN_RONLY);
        OK(h_non1 != NULL, "Non-1-based range handler allocated");
        if (h_non1) {
            struct t030_range_unreg_state range_cb;

            memset(&range_cb, 0, sizeof(range_cb));
            h_non1->contextName = strdup("rangeCtx");
            h_non1->range_subid = OID_LENGTH(Oid_non1_range);
            h_non1->range_ubound = 12;

            res = netsnmp_register_handler(h_non1);
            OK(res == MIB_REGISTERED_OK,
               "Register non-1-based range (10..12)");

            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_UNREGISTER_OID,
                                   _t030_range_unreg_cb, &range_cb);
            res = netsnmp_unregister_handler(h_non1);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_UNREGISTER_OID,
                                     _t030_range_unreg_cb, &range_cb, 1);
            OK(res == MIB_UNREGISTERED_OK,
               "Unregister non-1-based range (10..12) succeeds");
            OK(range_cb.calls == 1 && range_cb.ctx_ok && range_cb.oid_ok,
               "SNMPD_CALLBACK_UNREGISTER_OID receives intact OID 10..12 and context");
            OK(netsnmp_get_lookup_cache_size() == saved_cache_size,
               "Lookup cache size restored after range unregistration");
            {
                oid probe[] =
                    { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 4, 10 };
                int removed = 1;
                oid sid;

                for (sid = 10; sid <= 12; sid++) {
                    netsnmp_subtree *sub;

                    probe[12] = sid;
                    sub = netsnmp_subtree_find(
                        probe, OID_LENGTH(probe),
                        netsnmp_subtree_find_first("rangeCtx"), "rangeCtx");
                    if (sub != NULL &&
                        netsnmp_oid_equals(sub->name_a, sub->namelen,
                                           probe, OID_LENGTH(probe)) == 0)
                        removed = 0;
                    if (unregister_mib_context(probe, OID_LENGTH(probe),
                                               DEFAULT_MIB_PRIORITY, 0, 0,
                                               "rangeCtx") !=
                        MIB_NO_SUCH_REGISTRATION)
                        removed = 0;
                }
                OK(removed,
                   "Subtrees for non-1-based range (10..12) are completely removed");
            }
        }
    }

#ifndef NETSNMP_FEATURE_REMOVE_UNREGISTER_MIB_TABLE_ROW
    {
        oid valid_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 2, 4, 1, 1, 5, 1 };
        int orig_dbg = snmp_get_do_debugging();

        snmp_set_do_debugging(1);
        debug_register_tokens("register_mib");
        OK(netsnmp_unregister_mib_table_row(NULL, 1, DEFAULT_MIB_PRIORITY, 1,
                                            1, NULL) ==
           MIB_NO_SUCH_REGISTRATION,
           "netsnmp_unregister_mib_table_row rejects NULL name under debug logging");
        OK(netsnmp_unregister_mib_table_row(valid_oid, 0, DEFAULT_MIB_PRIORITY,
                                            1, 1, NULL) ==
           MIB_NO_SUCH_REGISTRATION,
           "netsnmp_unregister_mib_table_row rejects zero len under debug logging");
        OK(netsnmp_unregister_mib_table_row(valid_oid, OID_LENGTH(valid_oid),
                                            DEFAULT_MIB_PRIORITY, 0, 1, NULL) ==
           MIB_NO_SUCH_REGISTRATION,
           "netsnmp_unregister_mib_table_row rejects zero var_subid under debug logging");
        OK(netsnmp_unregister_mib_table_row(valid_oid, OID_LENGTH(valid_oid),
                                            DEFAULT_MIB_PRIORITY, -1, 1, NULL) ==
           MIB_NO_SUCH_REGISTRATION,
           "netsnmp_unregister_mib_table_row rejects negative var_subid under debug logging");
        OK(netsnmp_unregister_mib_table_row(valid_oid, 2, DEFAULT_MIB_PRIORITY,
                                            5, 5, NULL) ==
           MIB_NO_SUCH_REGISTRATION,
           "netsnmp_unregister_mib_table_row rejects out-of-bounds var_subid under debug logging");
        debug_disable_token_logs("register_mib");
        snmp_set_do_debugging(orig_dbg);
    }
#endif

shutdown:
    clear_context();
    snmp_shutdown("snmp");
