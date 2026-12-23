/* HEADER Testing netsnmp_bulk_to_next_fix_requests() bounds */

    int test_main(void);
    return test_main();
}

static int _t127_child_calls = 0;
static int _t127_child_mode = -1;
static int _t127_child_action = 0;

static int
_t127_child_handler(netsnmp_mib_handler *handler,
                    netsnmp_handler_registration *reginfo,
                    netsnmp_agent_request_info *reqinfo,
                    netsnmp_request_info *requests)
{
    static const oid next_oid[] = { 1, 3, 6, 1, 99, 10, 1, 1 };
    static const oid oor_oid[] = { 1, 3, 6, 1, 99, 50, 0 };
    long v = 99;

    (void)handler;
    (void)reginfo;

    _t127_child_calls++;
    _t127_child_mode = reqinfo ? reqinfo->mode : -1;
    if (requests && requests->requestvb) {
        if (_t127_child_action == 1) {
            snmp_set_var_typed_value(requests->requestvb, ASN_NULL, NULL, 0);
            return SNMP_ERR_GENERR;
        }
        if (_t127_child_action == 2) {
            snmp_set_var_typed_value(requests->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
            return SNMP_ERR_NOERROR;
        }
        if (_t127_child_action == 3) {
            snmp_set_var_objid(requests->requestvb, oor_oid,
                               OID_LENGTH(oor_oid));
            snmp_set_var_typed_integer(requests->requestvb, ASN_INTEGER, v);
            return SNMP_ERR_NOERROR;
        }
        snmp_set_var_objid(requests->requestvb, next_oid,
                           OID_LENGTH(next_oid));
        snmp_set_var_typed_integer(requests->requestvb, ASN_INTEGER, v);
    }
    return SNMP_ERR_NOERROR;
}

int
test_main(void)
{
    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T127bulk_to_next");
    init_snmp("T127bulk_to_next");

    {
        static const oid r1_oid[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid range_end[] = { 1, 3, 6, 1, 99, 50 };
        netsnmp_variable_list *vars = NULL, *r1_0, *r1_1, *r1_2, *r2_0, *r2_1;
        netsnmp_variable_list *detached = NULL;
        netsnmp_agent_request_info reqinfo;
        netsnmp_request_info req, req2;
        long val = 7;

        r1_0 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                         ASN_INTEGER, &val, sizeof(val));
        r1_1 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                         ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_varlist_add_variable(&vars, r1_oid, OID_LENGTH(r1_oid),
                                         ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_varlist_add_variable(&vars, NULL, 0, ASN_NULL, NULL, 0);
        r2_1 = snmp_varlist_add_variable(&vars, NULL, 0, ASN_NULL, NULL, 0);
        snmp_varlist_add_variable(&detached, r1_oid, OID_LENGTH(r1_oid),
                                  ASN_INTEGER, &val, sizeof(val));
        OK(r1_0 && r1_1 && r1_2 && r2_0 && r2_1 && detached,
           "allocated varbind chain for test");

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

        /*
         * 6. inclusive == 1 (SNMP_ENDOFMIBVIEW / ASN_PRIV_INCL_RANGE) must be
         *    cleared on slot advance and preserved when not advanced.
         */
        snmp_set_var_objid(r1_1, NULL, 0);
        snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.inclusive = 1;
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_1 && req.repeat == 1 && req.inclusive == 0 &&
           r1_1->type == ASN_PRIV_RETRY,
           "fix_requests clears inclusive == 1 when advancing slot");

        snmp_set_var_typed_value(r1_0, SNMP_ENDOFMIBVIEW, NULL, 0);
        req.requestvb = r1_0;
        req.repeat = 2;
        req.inclusive = 1;
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 2 && req.inclusive == 1,
           "fix_requests preserves inclusive == 1 when slot is not advanced");

        /*
         * 7. Guard against NULL requestvb and invalid orig_repeat / detached
         *    requestvb combinations.
         */
        memset(&req, 0, sizeof(req));
        req.requestvb = NULL;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == NULL && req.repeat == 2,
           "fix_requests safely ignores NULL requestvb");

        snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
        snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
        memset(&req, 0, sizeof(req));
        req.requestvb_start = NULL;
        req.requestvb = r1_0;
        req.orig_repeat = -1;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 0,
           "fix_requests stops when orig_repeat < 0 and start is NULL");

        memset(&req, 0, sizeof(req));
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 0;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 0,
           "fix_requests stops when orig_repeat == 0 with requestvb_start set");

        memset(&req, 0, sizeof(req));
        req.requestvb_start = r1_0;
        req.requestvb = detached;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == detached && req.repeat == 0,
           "fix_requests stops when requestvb is detached from start");

        /*
         * 8. ASN_NULL, ASN_PRIV_RETRY, and >= range_end do not advance.
         */
        snmp_set_var_typed_value(r1_0, ASN_NULL, NULL, 0);
        memset(&req, 0, sizeof(req));
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 2,
           "fix_requests skips ASN_NULL");

        snmp_set_var_typed_value(r1_0, ASN_PRIV_RETRY, NULL, 0);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 2,
           "fix_requests skips ASN_PRIV_RETRY");

        snmp_set_var_objid(r1_0, range_end, OID_LENGTH(range_end));
        snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 2,
           "fix_requests does not advance when OID reaches range_end");

        /*
         * 9. Multi-request chain (request->next != NULL) handles independent
         *    repeaters.
         */
        snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
        snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
        snmp_set_var_objid(r1_1, NULL, 0);
        snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
        snmp_set_var_objid(r2_0, r1_oid, OID_LENGTH(r1_oid));
        snmp_set_var_typed_integer(r2_0, ASN_INTEGER, val);
        memset(&req, 0, sizeof(req));
        memset(&req2, 0, sizeof(req2));
        req.next = &req2;
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        req2.requestvb_start = r2_0;
        req2.requestvb = r2_0;
        req2.orig_repeat = 0;
        req2.repeat = 1;
        req2.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req2.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_1 && req.repeat == 1 &&
           r1_1->type == ASN_PRIV_RETRY && req2.requestvb == r2_0 &&
           req2.repeat == 0 && r2_1->type == ASN_NULL,
           "fix_requests updates multi-request chain independently");

        /*
         * 10. Non-NULL agent_req_info keeps status == SNMP_ERR_NOERROR on
         *     normal advance and boundary clamping.
         */
        memset(&reqinfo, 0, sizeof(reqinfo));
        reqinfo.mode = MODE_GETBULK;
        snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
        snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
        snmp_set_var_objid(r1_1, NULL, 0);
        snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
        memset(&req, 0, sizeof(req));
        req.agent_req_info = &reqinfo;
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
        req.range_end_len = OID_LENGTH(range_end);
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_1 && req.repeat == 1 &&
           req.status == SNMP_ERR_NOERROR,
           "fix_requests leaves status clean with agent_req_info set");

        /*
         * 11. Heap-allocated OIDs longer than MAX_OID_LEN copy cleanly into the
         *     next repetition slot.
         */
        {
            oid long_oid[MAX_OID_LEN + 4];
            size_t li;

            for (li = 0; li < sizeof(long_oid) / sizeof(long_oid[0]); li++)
                long_oid[li] = (li < OID_LENGTH(r1_oid)) ? r1_oid[li] :
                    (oid)(li + 1);
            snmp_set_var_objid(r1_0, long_oid,
                               sizeof(long_oid) / sizeof(long_oid[0]));
            snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
            snmp_set_var_objid(r1_1, NULL, 0);
            snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
            memset(&req, 0, sizeof(req));
            req.agent_req_info = &reqinfo;
            req.requestvb_start = r1_0;
            req.requestvb = r1_0;
            req.orig_repeat = 2;
            req.repeat = 2;
            req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
            req.range_end_len = OID_LENGTH(range_end);
            netsnmp_bulk_to_next_fix_requests(&req);
            OK(req.requestvb == r1_1 && req.repeat == 1 &&
               r1_1->type == ASN_PRIV_RETRY &&
               r1_1->name != r1_1->name_loc &&
               r1_1->name_length == MAX_OID_LEN + 4 &&
               snmp_oid_compare(r1_1->name, r1_1->name_length, long_oid,
                                MAX_OID_LEN + 4) == 0 &&
               req.status == SNMP_ERR_NOERROR,
               "fix_requests advances heap OIDs longer than MAX_OID_LEN");
        }

        /*
         * 12. NULL range_end must never dereference or advance slot.
         */
        snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
        snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
        snmp_set_var_objid(r1_1, NULL, 0);
        snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
        memset(&req, 0, sizeof(req));
        req.requestvb_start = r1_0;
        req.requestvb = r1_0;
        req.orig_repeat = 2;
        req.repeat = 2;
        req.range_end = NULL;
        req.range_end_len = 0;
        netsnmp_bulk_to_next_fix_requests(&req);
        OK(req.requestvb == r1_0 && req.repeat == 2 && r1_1->type == ASN_NULL,
           "fix_requests ignores NULL range_end");

        /*
         * 13. netsnmp_bulk_to_next_helper() converts GETBULK -> GETNEXT for the
         *     child handler, restores GETBULK, sets OVERRIDE_ONCE, and
         *     advances.
         */
        {
            netsnmp_mib_handler *b2n, *child;
            netsnmp_handler_registration rinfo;
            int helper_rc;

            b2n = netsnmp_get_bulk_to_next_handler();
            child = netsnmp_create_handler("t127_child", _t127_child_handler);
            memset(&rinfo, 0, sizeof(rinfo));
            memset(&reqinfo, 0, sizeof(reqinfo));
            memset(&req, 0, sizeof(req));
            snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
            snmp_set_var_typed_value(r1_0, ASN_PRIV_RETRY, NULL, 0);
            snmp_set_var_objid(r1_1, NULL, 0);
            snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
            reqinfo.mode = MODE_GETBULK;
            req.agent_req_info = &reqinfo;
            req.requestvb_start = r1_0;
            req.requestvb = r1_0;
            req.orig_repeat = 2;
            req.repeat = 2;
            req.range_end = NETSNMP_REMOVE_CONST(oid *, range_end);
            req.range_end_len = OID_LENGTH(range_end);
            _t127_child_calls = 0;
            _t127_child_mode = -1;
            if (b2n && child) {
                b2n->next = child;
                child->prev = b2n;
                rinfo.handler = b2n;
                _t127_child_action = 0;
                helper_rc = netsnmp_bulk_to_next_helper(b2n, &rinfo, &reqinfo,
                                                        &req);
                OK(helper_rc == SNMP_ERR_NOERROR &&
                   _t127_child_calls == 1 && _t127_child_mode == MODE_GETNEXT &&
                   reqinfo.mode == MODE_GETBULK &&
                   (b2n->flags & MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE) &&
                   req.requestvb == r1_1 && req.repeat == 1 &&
                   r1_1->type == ASN_PRIV_RETRY,
                   "netsnmp_bulk_to_next_helper converts GETBULK and fixes "
                   "slots");

                /*
                 * 14. Child error propagates, restores MODE_GETBULK, and does
                 *     not advance ASN_NULL slots.
                 */
                b2n->flags &= ~MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE;
                snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
                snmp_set_var_typed_value(r1_0, ASN_PRIV_RETRY, NULL, 0);
                snmp_set_var_objid(r1_1, NULL, 0);
                snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
                reqinfo.mode = MODE_GETBULK;
                req.requestvb_start = r1_0;
                req.requestvb = r1_0;
                req.orig_repeat = 2;
                req.repeat = 2;
                _t127_child_calls = 0;
                _t127_child_mode = -1;
                _t127_child_action = 1;
                helper_rc = netsnmp_bulk_to_next_helper(b2n, &rinfo, &reqinfo,
                                                        &req);
                OK(helper_rc == SNMP_ERR_GENERR &&
                   _t127_child_calls == 1 && _t127_child_mode == MODE_GETNEXT &&
                   reqinfo.mode == MODE_GETBULK &&
                   (b2n->flags & MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE) &&
                   req.requestvb == r1_0 && req.repeat == 2 &&
                   r1_0->type == ASN_NULL && r1_1->type == ASN_NULL,
                   "netsnmp_bulk_to_next_helper propagates child error");

                /*
                 * 15. Child SNMP_ENDOFMIBVIEW must not advance to the next
                 *     slot.
                 */
                b2n->flags &= ~MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE;
                snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
                snmp_set_var_typed_value(r1_0, ASN_PRIV_RETRY, NULL, 0);
                snmp_set_var_objid(r1_1, NULL, 0);
                snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
                reqinfo.mode = MODE_GETBULK;
                req.requestvb = r1_0;
                req.repeat = 2;
                _t127_child_calls = 0;
                _t127_child_action = 2;
                helper_rc = netsnmp_bulk_to_next_helper(b2n, &rinfo, &reqinfo,
                                                        &req);
                OK(helper_rc == SNMP_ERR_NOERROR &&
                   _t127_child_calls == 1 && reqinfo.mode == MODE_GETBULK &&
                   req.requestvb == r1_0 && req.repeat == 2 &&
                   r1_0->type == SNMP_ENDOFMIBVIEW && r1_1->type == ASN_NULL,
                   "netsnmp_bulk_to_next_helper skips advance on ENDOFMIBVIEW");

                /*
                 * 16. Child OID >= range_end does not advance to the next slot.
                 */
                b2n->flags &= ~MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE;
                snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
                snmp_set_var_typed_value(r1_0, ASN_PRIV_RETRY, NULL, 0);
                snmp_set_var_objid(r1_1, NULL, 0);
                snmp_set_var_typed_value(r1_1, ASN_NULL, NULL, 0);
                reqinfo.mode = MODE_GETBULK;
                req.requestvb = r1_0;
                req.repeat = 2;
                _t127_child_calls = 0;
                _t127_child_action = 3;
                helper_rc = netsnmp_bulk_to_next_helper(b2n, &rinfo, &reqinfo,
                                                        &req);
                OK(helper_rc == SNMP_ERR_NOERROR &&
                   _t127_child_calls == 1 && reqinfo.mode == MODE_GETBULK &&
                   req.requestvb == r1_0 && req.repeat == 2 &&
                   r1_1->type == ASN_NULL,
                   "netsnmp_bulk_to_next_helper skips advance at range_end");

                /*
                 * 17. Non-GETBULK modes pass through untouched without calling
                 *     the child handler or setting AUTO_NEXT_OVERRIDE_ONCE.
                 */
                b2n->flags &= ~MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE;
                snmp_set_var_objid(r1_0, r1_oid, OID_LENGTH(r1_oid));
                snmp_set_var_typed_integer(r1_0, ASN_INTEGER, val);
                reqinfo.mode = MODE_GETNEXT;
                req.requestvb = r1_0;
                req.repeat = 2;
                _t127_child_calls = 0;
                _t127_child_action = 0;
                helper_rc = netsnmp_bulk_to_next_helper(b2n, &rinfo, &reqinfo,
                                                        &req);
                OK(helper_rc == SNMP_ERR_NOERROR &&
                   _t127_child_calls == 0 && reqinfo.mode == MODE_GETNEXT &&
                   !(b2n->flags & MIB_HANDLER_AUTO_NEXT_OVERRIDE_ONCE) &&
                   req.requestvb == r1_0 && req.repeat == 2,
                   "netsnmp_bulk_to_next_helper skips non-GETBULK modes");

                netsnmp_handler_free(b2n);
            } else {
                OK(0, "allocated bulk_to_next and child handlers");
                netsnmp_handler_free(b2n);
                netsnmp_handler_free(child);
            }
        }

        snmp_free_varbind(detached);
        snmp_free_varbind(vars);
    }

    snmp_shutdown("T127bulk_to_next");
    shutdown_agent();
    SOCK_CLEANUP;
