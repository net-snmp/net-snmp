/* HEADER Testing check_acm() and GETBULK handle_getnext_loop() */

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <net-snmp/agent/agent_callbacks.h>
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif

extern int      check_acm(netsnmp_agent_session *asp, u_char type);
extern int      netsnmp_create_subtree_cache(netsnmp_agent_session *asp);
extern int      handle_var_requests(netsnmp_agent_session *asp);
extern int      handle_getnext_loop(netsnmp_agent_session *asp);
extern int      netsnmp_wrap_up_request(netsnmp_agent_session *asp, int status);

static int _t128_data_free_count = 0;

static void
_t128_data_free(void *ptr)
{
    free(ptr);
    _t128_data_free_count++;
}

static void
_t128_init_single_req(netsnmp_agent_session *asp,
                      netsnmp_variable_list *start,
                      netsnmp_variable_list *vb,
                      int orig_repeat, int repeat)
{
    asp->vbcount = 1;
    asp->requests = calloc(1, sizeof(netsnmp_request_info));
    asp->treecache_len = 1;
    asp->treecache_num = 0;
    asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
    asp->treecache[0].requests_begin = &asp->requests[0];
    asp->requests[0].requestvb_start = start;
    asp->requests[0].requestvb = vb;
    asp->requests[0].orig_repeat = orig_repeat;
    asp->requests[0].repeat = repeat;
}

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
static int
_t128_capture_cb(int op, netsnmp_session *sess, int reqid,
                 netsnmp_pdu *pdu, void *magic)
{
    netsnmp_pdu **out = magic;

    (void)sess;
    (void)reqid;

    if (op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE && pdu && out && !*out)
        *out = snmp_clone_pdu(pdu);
    return 1;
}

static void
_t128_configure_loopback_session(netsnmp_session *sess, const netsnmp_pdu *pdu)
{
    sess->version = pdu->version;
    if (pdu->version == SNMP_VERSION_3) {
        sess->flags |= SNMP_FLAGS_DONT_PROBE;
        sess->securityName = strdup("restricted");
        sess->securityNameLen = sess->securityName ? 10 : 0;
        sess->securityModel = SNMP_SEC_MODEL_USM;
        sess->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else {
        free(sess->community);
        sess->community = (u_char *)strdup("restricted");
        sess->community_len = sess->community ? 10 : 0;
#endif
    }
}

static netsnmp_pdu *
_t128_run_bulk_wrapup(netsnmp_pdu *pdu)
{
    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
    netsnmp_agent_session *asp;
    netsnmp_pdu *req_copy, *captured = NULL;
    int reqid = 0, i;

    srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
    cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                   NULL, NULL, NULL);
    to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                      NULL, NULL, NULL);
    req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
    if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
        _t128_configure_loopback_session(cli_ss, pdu);
        _t128_configure_loopback_session(to_cli_ss, pdu);
        reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                &captured);
        if (reqid != 0) {
            req_copy = NULL;
            asp = init_agent_snmp_session(to_cli_ss, pdu);
            if (asp) {
                asp->vbcount = count_varbinds(asp->pdu->variables);
                asp->requests = calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                netsnmp_create_subtree_cache(asp);
                asp->mode = asp->pdu->command;
                handle_var_requests(asp);
                handle_getnext_loop(asp);
                asp->pdu->reqid = reqid;
                netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);

                for (i = 0; i < 4 && !captured; i++) {
                    fd_set fdset;
                    struct timeval tv;
                    int numfds = 0, block = 1;

                    FD_ZERO(&fdset);
                    snmp_select_info(&numfds, &fdset, &tv, &block);
                    tv.tv_sec = 0;
                    tv.tv_usec = 100000;
                    if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
                        snmp_read(&fdset);
                }
            }
        }
    }
    if (req_copy)
        snmp_free_pdu(req_copy);
    if (to_cli_ss)
        snmp_close(to_cli_ss);
    if (cli_ss)
        snmp_close(cli_ss);
    if (srv_ss)
        snmp_close(srv_ss);
    return captured;
}
#endif

static int
_oid_has_prefix(const oid *name, size_t namelen,
                const oid *prefix, size_t prefixlen)
{
    return namelen >= prefixlen &&
        snmp_oid_compare(name, prefixlen, prefix, prefixlen) == 0;
}

static int
_t128_acm_callback(int majorID, int minorID, void *serverarg, void *clientarg)
{
    static const oid allow_1[] = { 1, 3, 6, 1, 99, 10 };
    static const oid allow_4[] = { 1, 3, 6, 1, 99, 40 };
    struct view_parameters *vp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!vp || !vp->pdu)
        return 0;

    if (vp->pdu->version == SNMP_VERSION_3) {
        if (!vp->pdu->securityName || vp->pdu->securityNameLen != 10 ||
            memcmp(vp->pdu->securityName, "restricted", 10) != 0)
            return 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else if (vp->pdu->version == SNMP_VERSION_2c) {
        if (!vp->pdu->community || vp->pdu->community_len != 10 ||
            memcmp(vp->pdu->community, "restricted", 10) != 0)
            return 0;
#endif
    } else {
        return 0;
    }

    if (_oid_has_prefix(vp->name, vp->namelen, allow_1, OID_LENGTH(allow_1)) ||
        _oid_has_prefix(vp->name, vp->namelen, allow_4, OID_LENGTH(allow_4)))
        vp->errorcode = VACM_SUCCESS;
    else
        vp->errorcode = VACM_NOTINVIEW;

    return 0;
}

static netsnmp_pdu *
_t128_create_v3_bulk_pdu(int non_repeaters, int max_repetitions)
{
    netsnmp_pdu *pdu = snmp_pdu_create(SNMP_MSG_GETBULK);

    if (!pdu)
        return NULL;

    pdu->version = SNMP_VERSION_3;
    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
    pdu->securityName = strdup("restricted");
    if (!pdu->securityName) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->securityNameLen = 10;
    return pdu;
}

static netsnmp_pdu *
_t128_create_restricted_bulk_pdu(int non_repeaters, int max_repetitions)
{
#ifdef NETSNMP_DISABLE_SNMPV2C
    return _t128_create_v3_bulk_pdu(non_repeaters, max_repetitions);
#else
    netsnmp_pdu *pdu = snmp_pdu_create(SNMP_MSG_GETBULK);

    if (!pdu)
        return NULL;

    pdu->version = SNMP_VERSION_2c;
    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
    pdu->community = (u_char *)strdup("restricted");
    if (!pdu->community) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->community_len = 10;
    return pdu;
#endif
}

static int
_t128_mib_handler(netsnmp_mib_handler *handler,
                  netsnmp_handler_registration *reginfo,
                  netsnmp_agent_request_info *reqinfo,
                  netsnmp_request_info *requests)
{
    static const oid oid_10_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
    static const oid oid_10_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
    static const oid oid_20_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
    static const oid oid_40_1[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
    static const oid oid_60_1[] = { 1, 3, 6, 1, 99, 60, 1, 0 };
    netsnmp_request_info *req;

    (void)handler;

    if (reqinfo->mode != MODE_GETNEXT)
        return SNMP_ERR_NOERROR;

    for (req = requests; req; req = req->next) {
        long val;
        const oid *sub = reginfo->rootoid;

        if (reginfo->rootoid_len < 6)
            continue;

        if (sub[5] == 10) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_10_1, OID_LENGTH(oid_10_1)) < 0) {
                val = 11;
                snmp_set_var_objid(req->requestvb, oid_10_1,
                                   OID_LENGTH(oid_10_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_10_2, OID_LENGTH(oid_10_2)) < 0) {
                val = 12;
                snmp_set_var_objid(req->requestvb, oid_10_2,
                                   OID_LENGTH(oid_10_2));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 20) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_20_1, OID_LENGTH(oid_20_1)) < 0) {
                val = 21;
                snmp_set_var_objid(req->requestvb, oid_20_1,
                                   OID_LENGTH(oid_20_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 30 || sub[5] == 50) {
            /* Empty subtree mimicking empty MIB subtree in #1198. */
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 40) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_40_1, OID_LENGTH(oid_40_1)) < 0) {
                val = 41;
                snmp_set_var_objid(req->requestvb, oid_40_1,
                                   OID_LENGTH(oid_40_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 60) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_60_1, OID_LENGTH(oid_60_1)) < 0) {
                val = 61;
                snmp_set_var_objid(req->requestvb, oid_60_1,
                                   OID_LENGTH(oid_60_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        }
    }

    return SNMP_ERR_NOERROR;
}

static void
_fill_long_oid(oid *dst, size_t *len_out, oid group_subid)
{
    size_t i;

    dst[0] = 1;
    dst[1] = 3;
    dst[2] = 6;
    dst[3] = 1;
    dst[4] = 99;
    dst[5] = group_subid;
    for (i = 6; i < MAX_OID_LEN + 6; i++)
        dst[i] = (oid)(i + 100);
    *len_out = MAX_OID_LEN + 6;
}

int
test_main(void)
{
    int cb_rc;

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T128check_acm");
    init_snmp("T128check_acm");

    cb_rc = snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_ACM_CHECK,
                                   _t128_acm_callback, NULL);
    OK(cb_rc == SNMPERR_SUCCESS, "registered test ACM check callback");

    /*
     * 1. check_acm() GETBULK slot, repeat, compaction, and endOfMibView tests.
     */
    {
        static const oid ok_oid_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid ok_oid_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid deny_oid_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
        static const oid deny_oid_2[] = { 1, 3, 6, 1, 99, 30, 1, 0 };
        oid long_deny_oid[MAX_OID_LEN + 6];
        oid long_ok_oid[MAX_OID_LEN + 6];
        size_t long_deny_len, long_ok_len;
        char long_str[60];
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        netsnmp_variable_list *r1_0, *r1_1, *r1_2, *r2_0;
        long val = 100;
        int ret;

        _fill_long_oid(long_deny_oid, &long_deny_len, 20);
        _fill_long_oid(long_ok_oid, &long_ok_len, 10);
        memset(long_str, 'x', sizeof(long_str) - 1);
        long_str[sizeof(long_str) - 1] = '\0';

        /* 1a. Denied last slot must leave repeat == 0 and requestvb == r1_2 */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1a");
        r1_0 = snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_1 = snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1a");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                deny_oid_1, OID_LENGTH(deny_oid_1)) == 0 &&
               r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm keeps repeat == 0 when last slot is denied");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1b. Compaction with heap-allocated OIDs and >40-byte strings must
         *     not leak memory and must preserve list linkage and repeat count.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1b");
        r1_0 = snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_1 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1b");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && asp->requests[0].repeat == 1 &&
               asp->requests[0].requestvb == r1_1 &&
               r1_0->type == ASN_OCTET_STR &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                long_ok_oid, long_ok_len) == 0 &&
               r1_0->val_len == strlen(long_str) &&
               r1_1->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                deny_oid_2, OID_LENGTH(deny_oid_2)) == 0 &&
               r1_2->type == ASN_NULL && r1_2->name_length == 0 &&
               r1_0->next_variable == r1_1 && r1_1->next_variable == r1_2 &&
               r1_2->next_variable == r2_0 && r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm compacts accepted heap varbinds and resets tail");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1c. SNMP_ENDOFMIBVIEW on a denied OID must be skipped by check_acm().
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1c");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1c");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 1;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && r1_0->type == SNMP_ENDOFMIBVIEW &&
               asp->requests[0].repeat == 1,
               "check_acm skips SNMP_ENDOFMIBVIEW varbinds");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1d. [accept, deny, accept] sequence compacts trailing accepted slot
         *     into the hole and resumes after the furthest processed OID.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1d");
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1d");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm compacts [accept, deny, accept] and sets repeat=0");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1e. Single-varbind (orig_repeat == 0) SNMPv3 GETBULK check_acm().
         */
        pdu = _t128_create_v3_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated SNMPv3 PDU for check_acm test 1e");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1e");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 0;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY &&
               asp->requests[0].repeat == 0,
               "check_acm rejects denied orig_repeat == 0 under SNMPv3");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1f. SNMP_NOSUCHOBJECT and SNMP_NOSUCHINSTANCE on excluded OIDs must
         *     still be checked against VACM (never skipped like endOfMibView).
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated PDU for check_acm test 1f");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHOBJECT, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t128_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHOBJECT varbind");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHINSTANCE, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t128_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHINSTANCE varbind");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1g. GET/SET check_acm(..., SNMP_NOSUCHOBJECT), NULL/RETRY skipping,
         *     and requestvb_start == NULL fallback with orig_repeat > 0.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        if (pdu) {
            pdu->command = SNMP_MSG_GET;
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                  ASN_NULL, NULL, 0);
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_PRIV_RETRY, NULL, 0);
        }
        asp = pdu ? init_agent_snmp_session(NULL, pdu) : NULL;
        if (asp) {
            asp->requests = calloc(3, sizeof(netsnmp_request_info));
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            if (asp->requests && asp->treecache) {
                r1_0 = asp->pdu->variables;
                r1_1 = r1_0->next_variable;
                r1_2 = r1_1->next_variable;

                asp->vbcount = 3;
                asp->treecache_len = 1;
                asp->treecache_num = 0;
                asp->treecache[0].requests_begin = &asp->requests[0];
                asp->requests[0].next = &asp->requests[1];
                asp->requests[1].next = &asp->requests[2];
                asp->requests[0].requestvb_start = NULL;
                asp->requests[0].requestvb = r1_0;
                asp->requests[0].orig_repeat = 2;
                asp->requests[0].inclusive = 1;
                asp->requests[1].requestvb = r1_1;
                asp->requests[2].requestvb = r1_2;

                ret = check_acm(asp, SNMP_NOSUCHOBJECT);
                OK(ret == 1 && r1_0->type == SNMP_NOSUCHOBJECT &&
                   asp->requests[0].inclusive == 1 &&
                   r1_1->type == ASN_NULL && r1_2->type == ASN_PRIV_RETRY,
                   "check_acm handles GET/SET SNMP_NOSUCHOBJECT, NULL/RETRY, "
                   "and NULL requestvb_start");
            } else {
                OK(0, "allocated GET/SET check_acm test structures");
            }
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1h. All-denied [deny, deny, deny] and all-accepted [accept, accept].
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 3 && asp->requests[0].repeat == 2 &&
               asp->requests[0].requestvb == r1_0 &&
               r1_0->type == ASN_PRIV_RETRY &&
               r1_1->type == ASN_NULL && r1_2->type == ASN_NULL,
               "check_acm handles [deny, deny, deny] without losing repeat");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        pdu = _t128_create_restricted_bulk_pdu(0, 2);
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            _t128_init_single_req(asp, r1_0, r1_1, 1, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && asp->requests[0].repeat == 0 &&
               r1_0->type == ASN_INTEGER && r1_1->type == ASN_INTEGER,
               "check_acm preserves [accept, accept] unchanged");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1i. Cleared trailing slots must immediately free heap OID, heap
         *     value, and data/dataFreeHook inside check_acm().
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                              ASN_OCTET_STR, long_str, strlen(long_str));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str,
                                     strlen(long_str));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r1_2->data = malloc(16);
            r1_2->dataFreeHook = _t128_data_free;
            _t128_data_free_count = 0;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            /*
             * Mark slot 2 denied too so slot 2 is cleared as a trailing slot
             * after slot 1 compacts into slot 0 and retry moves to slot 1.
             */
            snmp_set_var_objid(r1_2, long_deny_oid, long_deny_len);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && _t128_data_free_count == 1 &&
               r1_2->type == ASN_NULL && r1_2->name == r1_2->name_loc &&
               r1_2->name_length == 0 && r1_2->val.string == r1_2->buf &&
               r1_2->data == NULL && r1_2->dataFreeHook == NULL,
               "_reset_bulk_varbind frees heap buffers and dataFreeHook");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1j. Multi-slot compaction sequences [deny, accept, accept] and
         *     [accept, deny, deny, accept] must resume from the furthest
         *     processed OID rather than overwritten or skipped slots.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm [deny, accept, accept] resumes after last accept");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        {
            static const oid ok_oid_3[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
            netsnmp_variable_list *r1_3;

            pdu = _t128_create_restricted_bulk_pdu(0, 4);
            snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, ok_oid_3, OID_LENGTH(ok_oid_3),
                                  ASN_INTEGER, &val, sizeof(val));
            asp = init_agent_snmp_session(NULL, pdu);
            if (asp) {
                r1_0 = asp->pdu->variables;
                r1_1 = r1_0->next_variable;
                r1_2 = r1_1->next_variable;
                r1_3 = r1_2->next_variable;
                _t128_init_single_req(asp, r1_0, r1_3, 3, 0);

                ret = check_acm(asp, ASN_PRIV_RETRY);
                OK(ret == 2 && asp->requests[0].repeat == 1 &&
                   asp->requests[0].requestvb == r1_2 &&
                   r1_0->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_0->name, r1_0->name_length,
                                    ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
                   r1_1->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_1->name, r1_1->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_2->type == ASN_PRIV_RETRY &&
                   snmp_oid_compare(r1_2->name, r1_2->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_3->type == ASN_NULL && r1_3->name_length == 0,
                   "check_acm [accept, deny, deny, accept] resumes "
                   "after last accept");
                free_agent_snmp_session(asp);
            } else {
                OK(0, "setup failed");
            }
            snmp_free_pdu(pdu);
        }
    }

    /*
     * 2. End-to-end handle_getnext_loop() with two GETBULK repeaters, denied
     *    middle subtree, and empty subtree between allowed subtrees.
     */
    {
        static const oid root_10[] = { 1, 3, 6, 1, 99, 10 };
        static const oid root_20[] = { 1, 3, 6, 1, 99, 20 };
        static const oid root_30[] = { 1, 3, 6, 1, 99, 30 };
        static const oid root_40[] = { 1, 3, 6, 1, 99, 40 };
        static const oid start_r2[] = { 1, 3, 6, 1, 99, 50 };
        static const oid root_60[] = { 1, 3, 6, 1, 99, 60 };
        static const oid exp_0[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid exp_1[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid exp_2[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
        netsnmp_handler_registration *reg10, *reg20, *reg30, *reg40, *reg50;
        netsnmp_handler_registration *reg60;
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        int status;

        reg10 = netsnmp_create_handler_registration("t128_10",
                                                  _t128_mib_handler,
                                                  root_10,
                                                  OID_LENGTH(root_10),
                                                  HANDLER_CAN_RONLY);
        reg20 = netsnmp_create_handler_registration("t128_20",
                                                  _t128_mib_handler,
                                                  root_20,
                                                  OID_LENGTH(root_20),
                                                  HANDLER_CAN_RONLY);
        reg30 = netsnmp_create_handler_registration("t128_30",
                                                  _t128_mib_handler,
                                                  root_30,
                                                  OID_LENGTH(root_30),
                                                  HANDLER_CAN_RONLY);
        reg40 = netsnmp_create_handler_registration("t128_40",
                                                  _t128_mib_handler,
                                                  root_40,
                                                  OID_LENGTH(root_40),
                                                  HANDLER_CAN_RONLY);
        reg50 = netsnmp_create_handler_registration("t128_50",
                                                  _t128_mib_handler,
                                                  start_r2,
                                                  OID_LENGTH(start_r2),
                                                  HANDLER_CAN_RONLY);
        reg60 = netsnmp_create_handler_registration("t128_60",
                                                  _t128_mib_handler,
                                                  root_60,
                                                  OID_LENGTH(root_60),
                                                  HANDLER_CAN_RONLY);
        OK(netsnmp_register_handler(reg10) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg20) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg30) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg40) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg50) == MIB_REGISTERED_OK,
           "registered mock subtrees for end-to-end GETBULK loop");

        /*
         * 2a. Two repeaters (Cr=3): repeater 1 skips denied .20 and empty .30
         *     without touching repeater 2's endOfMibView slot.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR, "initial handle_var_requests ok");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR, "handle_getnext_loop terminated ok");

            OKF(asp->requests[0].requestvb_start == asp->bulkcache[0],
                ("GETBULK loop preserves requestvb_start (%p == %p)",
                 (const void *)asp->requests[0].requestvb_start,
                 (const void *)asp->bulkcache[0]));
            OKF(asp->requests[0].repeat == 0,
                ("GETBULK loop ends with repeat == 0 (got %d)",
                 asp->requests[0].repeat));
            OKF(asp->bulkcache[0]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[0]->name,
                                 asp->bulkcache[0]->name_length,
                                 exp_0, OID_LENGTH(exp_0)) == 0,
                ("slot 0 returned .99.10.1.0 (type %d)",
                 asp->bulkcache[0]->type));
            OKF(asp->bulkcache[1]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[1]->name,
                                 asp->bulkcache[1]->name_length,
                                 exp_1, OID_LENGTH(exp_1)) == 0,
                ("slot 1 returned .99.10.2.0 (type %d)",
                 asp->bulkcache[1]->type));
            OKF(asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0,
                ("slot 2 skipped denied .20 and empty .30 to reach .99.40.1.0 "
                 "(type %d)", asp->bulkcache[2]->type));
            OKF(asp->requests[1].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW &&
                snmp_oid_compare(asp->bulkcache[3]->name,
                                 asp->bulkcache[3]->name_length,
                                 start_r2, OID_LENGTH(start_r2)) == 0,
                ("second repeater slot 0 stays endOfMibView at .99.50 "
                 "(type %d)", asp->bulkcache[3]->type));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 2b. Mixed non-repeaters = 1 (Cn=1, starting on excluded .20) plus
         *     two repeaters (Cr=3).
         */
        pdu = _t128_create_restricted_bulk_pdu(1, 3);
        OK(pdu != NULL, "allocated mixed PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for mixed GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded for mixed PDU");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR,
               "initial handle_var_requests ok for mixed PDU");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR,
               "handle_getnext_loop terminated ok for mixed PDU");

            OKF(asp->requests[0].orig_repeat == 0 &&
                asp->requests[0].repeat == 0 &&
                asp->requests[0].requestvb->type == ASN_INTEGER &&
                snmp_oid_compare(asp->requests[0].requestvb->name,
                                 asp->requests[0].requestvb->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[1].requestvb_start == asp->bulkcache[0] &&
                asp->requests[1].repeat == 0 &&
                asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[2].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW,
                ("mixed Cn=1 Cr=3 GETBULK resolves non-repeater and preserves "
                 "repeater bounds"));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
        OK(netsnmp_register_handler(reg60) == MIB_REGISTERED_OK,
           "registered excluded tail subtree .99.60 for reorder tests");

        /*
         * 2c. _reorder_getbulk() via netsnmp_wrap_up_request(): Cn=2 Cr=2
         *     where non-repeater 1 traverses excluded .99.60.1.0 before
         *     hitting endOfMibView and repeater i=0 hits endOfMibView.
         */
        {
            netsnmp_pdu *captured = NULL;

            pdu = _t128_create_restricted_bulk_pdu(2, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && count_varbinds(captured->variables) == 6,
               "captured reordered Cn=2 Cr=2 response");
            if (captured && count_varbinds(captured->variables) == 6) {
                netsnmp_variable_list *v0 = captured->variables;
                netsnmp_variable_list *v1 = v0->next_variable;
                netsnmp_variable_list *v2 = v1->next_variable;
                netsnmp_variable_list *v3 = v2->next_variable;
                netsnmp_variable_list *v4 = v3->next_variable;
                netsnmp_variable_list *v5 = v4->next_variable;

                OK(v0->type == ASN_INTEGER &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    root_60, OID_LENGTH(root_60)) == 0 &&
                   v2->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v3->type == ASN_INTEGER &&
                   snmp_oid_compare(v3->name, v3->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v4->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v4->name, v4->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v5->type == ASN_INTEGER &&
                   snmp_oid_compare(v5->name, v5->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0,
                   "_reorder_getbulk restores Cn=2 non-repeater and i=0 "
                   "endOfMibView OIDs without truncating row 1");
            }
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2d. _reorder_getbulk() with r == 0 (Cn=1, 1 varbind) restores
             *     the non-repeater orig_pdu OID instead of excluded .99.60.1.0.
             */
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(1, 1);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && captured->variables &&
               captured->variables->type == SNMP_ENDOFMIBVIEW &&
               snmp_oid_compare(captured->variables->name,
                                captured->variables->name_length,
                                root_60, OID_LENGTH(root_60)) == 0,
               "_reorder_getbulk restores non-repeater endOfMibView OID "
               "when r == 0");
            if (captured)
                snmp_free_pdu(captured);
            /* errstat > vbcount clamps cleanly to r == 0. */
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(100, 1);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && captured->variables &&
               captured->variables->type == SNMP_ENDOFMIBVIEW &&
               snmp_oid_compare(captured->variables->name,
                                captured->variables->name_length,
                                root_60, OID_LENGTH(root_60)) == 0,
               "_reorder_getbulk clamps errstat > vbcount cleanly");
            if (captured)
                snmp_free_pdu(captured);

            /* Direct wrap-up with negative errstat clamps n to 0. */
            {
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                int reqid = 0, step;

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(
                    srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t128_create_restricted_bulk_pdu(0, 1);
                if (pdu)
                    snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                          ASN_NULL, NULL, 0);
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t128_configure_loopback_session(cli_ss, pdu);
                    _t128_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            asp->vbcount = 1;
                            asp->requests = calloc(
                                1, sizeof(netsnmp_request_info));
                            asp->bulkcache = calloc(
                                1, sizeof(*asp->bulkcache));
                            if (asp->requests && asp->bulkcache &&
                                asp->pdu->variables) {
                                asp->requests[0].requestvb =
                                    asp->pdu->variables;
                                asp->bulkcache[0] = asp->pdu->variables;
                                asp->pdu->variables->type = ASN_NULL;
                                asp->pdu->errstat = -1;
                                asp->mode = asp->pdu->command;
                                asp->pdu->reqid = reqid;
                                netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                                for (step = 0; step < 4 && !captured; step++) {
                                    fd_set fdset;
                                    struct timeval tv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            } else {
                                free_agent_snmp_session(asp);
                            }
                        }
                    }
                }
                OK(captured != NULL && captured->variables &&
                   captured->variables->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(captured->variables->name,
                                    captured->variables->name_length,
                                    root_60, OID_LENGTH(root_60)) == 0,
                   "_reorder_getbulk clamps negative errstat cleanly");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
            }

        }

        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_60),
                       OID_LENGTH(root_60));
#else
        netsnmp_handler_registration_free(reg60);
#endif

        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_10),
                       OID_LENGTH(root_10));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_20),
                       OID_LENGTH(root_20));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_30),
                       OID_LENGTH(root_30));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_40),
                       OID_LENGTH(root_40));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, start_r2),
                       OID_LENGTH(start_r2));
    }

    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_ACM_CHECK,
                             _t128_acm_callback, NULL, 0);
    snmp_shutdown("T128check_acm");
    shutdown_agent();
    SOCK_CLEANUP;
