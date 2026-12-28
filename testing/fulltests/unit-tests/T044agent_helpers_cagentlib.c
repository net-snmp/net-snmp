/* HEADER Testing agent helpers (instance, stash_cache, override, iquery) */

    int test_main(void);
    return test_main();
}

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>
#include <net-snmp/agent/agent_module_config.h>
#include <net-snmp/agent/stash_cache.h>
#ifdef USING_UTIL_FUNCS_RESTART_MODULE
#include <signal.h>
#ifndef WIN32
#include <sys/wait.h>
#endif
#include "util_funcs/restart.h"
#endif
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif
#ifdef USING_MIBII_VACM_CONF_MODULE
#include "mibII/vacm_conf.h"
#endif
#if defined(USING_UTILITIES_IQUERY_MODULE) && !defined(NETSNMP_FEATURE_REMOVE_IQUERY)
#include "utilities/iquery.h"
#endif

extern netsnmp_stash_cache_info *netsnmp_get_new_stash_cache(void);
extern Netsnmp_Node_Handler override_handler;

int
test_main(void)
{
SOCK_STARTUP;

init_agent("snmpd");
init_snmp("snmpd");

/*
 * 1. netsnmp_instance_num_file_handler() tests (agent/helpers/instance.c)
 */
#if !defined(NETSNMP_NO_WRITE_SUPPORT) && !defined(NETSNMP_FEATURE_REMOVE_INSTANCE)
{
    char                          tmp_path[] = "/tmp/netsnmp_num_file_XXXXXX";
    int                           fd;
    FILE                         *fp;
    char                          buf[64];
    oid                           num_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 44, 1, 0 };
    netsnmp_subtree              *st;
    netsnmp_handler_registration *reginfo = NULL;
    netsnmp_mib_handler          *nf_h = NULL;
    netsnmp_agent_request_info    reqinfo;
    netsnmp_request_info          request;
    netsnmp_variable_list         vb;
    long                          val;
    int                           rc;

    fd = mkstemp(tmp_path);
    OK(fd >= 0, "mkstemp created temporary file for instance_num_file_handler");
    if (fd >= 0) {
        ssize_t wr = write(fd, "100000\n", 7);
        OK(wr == 7, "wrote initial 100000\\n to temporary file");
        close(fd);
    }

    rc = netsnmp_register_num_file_instance("test_num_file", num_oid,
                                            OID_LENGTH(num_oid), tmp_path,
                                            ASN_INTEGER, HANDLER_CAN_RWRITE,
                                            NULL, NULL);
    OK(rc == MIB_REGISTERED_OK, "netsnmp_register_num_file_instance succeeded");

    st = netsnmp_subtree_find(num_oid, OID_LENGTH(num_oid), NULL, "");
    if (st && st->reginfo) {
        reginfo = st->reginfo;
        nf_h = netsnmp_find_handler_by_name(reginfo, "test_num_file");
    }
    OK(nf_h != NULL, "located test_num_file handler in registered subtree");

    /*
     * 1a. RESERVE1 with val_len != sizeof(long) fails with SNMP_ERR_WRONGLENGTH
     */
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&vb, 0, sizeof(vb));
    val = 42;
    reqinfo.mode = MODE_SET_RESERVE1;
    vb.name = num_oid;
    vb.name_length = OID_LENGTH(num_oid);
    vb.type = ASN_INTEGER;
    vb.val.integer = &val;
    vb.val_len = 2; /* wrong length */
    request.requestvb = &vb;

    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OKF(request.status == SNMP_ERR_WRONGLENGTH,
        ("RESERVE1 with val_len != sizeof(long) rejected with SNMP_ERR_WRONGLENGTH (%d == %d)",
         request.status, SNMP_ERR_WRONGLENGTH));
    netsnmp_free_request_data_sets(&request);

    /*
     * 1b. SET sequence RESERVE1 -> RESERVE2 -> ACTION -> COMMIT writing 42
     *     Verify file is truncated to "42" (not "420000\n").
     */
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    val = 42;
    vb.val_len = sizeof(val);
    request.requestvb = &vb;

    reqinfo.mode = MODE_SET_RESERVE1;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 42 RESERVE1 succeeded");

    reqinfo.mode = MODE_SET_RESERVE2;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 42 RESERVE2 succeeded");

    reqinfo.mode = MODE_SET_ACTION;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 42 ACTION succeeded");

    reqinfo.mode = MODE_SET_COMMIT;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 42 COMMIT succeeded");
    netsnmp_free_request_data_sets(&request);

    memset(buf, 0, sizeof(buf));
    fp = fopen(tmp_path, "r");
    OK(fp != NULL, "opened temporary file after COMMIT");
    if (fp) {
        size_t nread = fread(buf, 1, sizeof(buf) - 1, fp);
        buf[nread] = '\0';
        fclose(fp);
    }
    OKF(strcmp(buf, "42") == 0,
        ("file truncated to \"42\" after COMMIT (got \"%s\")", buf));

    /*
     * 1c. SET sequence RESERVE1 -> RESERVE2 -> ACTION -> UNDO writing 999999
     *     Verify file is rewound and truncated back to "42".
     */
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    val = 999999;
    vb.val_len = sizeof(val);
    request.requestvb = &vb;

    reqinfo.mode = MODE_SET_RESERVE1;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 999999 RESERVE1 succeeded");

    reqinfo.mode = MODE_SET_RESERVE2;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 999999 RESERVE2 succeeded");

    reqinfo.mode = MODE_SET_ACTION;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 999999 ACTION succeeded");

    reqinfo.mode = MODE_SET_UNDO;
    netsnmp_instance_num_file_handler(nf_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "SET 999999 UNDO succeeded");
    netsnmp_free_request_data_sets(&request);

    memset(buf, 0, sizeof(buf));
    fp = fopen(tmp_path, "r");
    OK(fp != NULL, "opened temporary file after UNDO");
    if (fp) {
        size_t nread = fread(buf, 1, sizeof(buf) - 1, fp);
        buf[nread] = '\0';
        fclose(fp);
    }
    OKF(strcmp(buf, "42") == 0,
        ("file restored and truncated to \"42\" after UNDO (got \"%s\")", buf));

    unregister_mib(num_oid, OID_LENGTH(num_oid));
    unlink(tmp_path);
}
#endif

/*
 * 2. netsnmp_stash_cache_helper() tests (agent/helpers/stash_cache.c)
 */
#ifndef NETSNMP_FEATURE_REMOVE_STASH_CACHE
{
    oid                           root_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 44, 2 };
    oid                           oid1[] = { 1, 3, 6, 1, 4, 1, 99999, 44, 2, 1 };
    oid                           oid2[] = { 1, 3, 6, 1, 4, 1, 99999, 44, 2, 2 };
    long                          val1 = 111, val2 = 222;
    netsnmp_variable_list        *var1 = NULL, *var2 = NULL;
    netsnmp_variable_list         req_vb1, req_vb2;
    netsnmp_request_info          req1, req2;
    netsnmp_agent_request_info    reqinfo;
    netsnmp_handler_registration *reginfo;
    netsnmp_mib_handler          *sc_h;
    netsnmp_cache                *cache;
    netsnmp_stash_cache_info     *cinfo;
    int                           rc;

    reginfo = netsnmp_create_handler_registration("test_stash_cache", NULL,
                                                  root_oid,
                                                  OID_LENGTH(root_oid),
                                                  HANDLER_CAN_RONLY);
    sc_h = netsnmp_create_handler("stash_cache", netsnmp_stash_cache_helper);
    cache = netsnmp_cache_create(30, NULL, NULL, root_oid,
                                 OID_LENGTH(root_oid));
    OK(reginfo != NULL && sc_h != NULL && cache != NULL,
       "created stash_cache registration, handler, and cache");

    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&req1, 0, sizeof(req1));
    memset(&req2, 0, sizeof(req2));
    memset(&req_vb1, 0, sizeof(req_vb1));
    memset(&req_vb2, 0, sizeof(req_vb2));

    reqinfo.mode = MODE_GET;
    netsnmp_cache_reqinfo_insert(cache, &reqinfo, reginfo->handlerName);

    /* 2a. Verify NULL cinfo (cache->magic == NULL) returns SNMP_ERR_GENERR cleanly */
    cache->magic = NULL;
    rc = netsnmp_stash_cache_helper(sc_h, reginfo, &reqinfo, &req1);
    OKF(rc == SNMP_ERR_GENERR,
        ("stash_cache_helper with NULL cinfo returns SNMP_ERR_GENERR (%d)", rc));

    /* 2b. Multi-varbind MODE_GET returns each varbind's own cached value */
    cinfo = netsnmp_get_new_stash_cache();
    OK(cinfo != NULL, "netsnmp_get_new_stash_cache succeeded");
    cache->magic = cinfo;

    snmp_varlist_add_variable(&var1, oid1, OID_LENGTH(oid1), ASN_INTEGER,
                              &val1, sizeof(val1));
    snmp_varlist_add_variable(&var2, oid2, OID_LENGTH(oid2), ASN_INTEGER,
                              &val2, sizeof(val2));
    netsnmp_oid_stash_add_data(&cinfo->cache, oid1, OID_LENGTH(oid1), var1);
    netsnmp_oid_stash_add_data(&cinfo->cache, oid2, OID_LENGTH(oid2), var2);

    snmp_set_var_objid(&req_vb1, oid1, OID_LENGTH(oid1));
    req_vb1.type = ASN_NULL;
    snmp_set_var_objid(&req_vb2, oid2, OID_LENGTH(oid2));
    req_vb2.type = ASN_NULL;

    req1.requestvb = &req_vb1;
    req1.next = &req2;
    req2.requestvb = &req_vb2;
    req2.next = NULL;

    rc = netsnmp_stash_cache_helper(sc_h, reginfo, &reqinfo, &req1);
    OK(rc == SNMP_ERR_NOERROR, "multi-varbind stash_cache MODE_GET succeeded");
    OK(req_vb1.type == ASN_INTEGER && req_vb1.val.integer != NULL &&
       *req_vb1.val.integer == 111,
       "first varbind in MODE_GET received its cached value (111)");
    OK(req_vb2.type == ASN_INTEGER && req_vb2.val.integer != NULL &&
       *req_vb2.val.integer == 222,
       "second varbind in MODE_GET received its cached value (222)");

    snmp_free_var_internals(&req_vb1);
    snmp_free_var_internals(&req_vb2);
    netsnmp_free_agent_data_sets(&reqinfo);
    netsnmp_oid_stash_free(&cinfo->cache,
                           (NetSNMPStashFreeNode *) snmp_free_var);
    SNMP_FREE(cinfo);
    cache->magic = NULL;
    netsnmp_cache_remove(cache);
    netsnmp_cache_free(cache);
    netsnmp_handler_free(sc_h);
    netsnmp_handler_registration_free(reginfo);
}
#endif

/*
 * 3. override_handler() tests (agent/mibgroup/utilities/override.c)
 */
#if defined(USING_UTILITIES_OVERRIDE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
{
    struct test_override_data {
        int    type;
        void  *value;
        size_t value_len;
        void  *set_space;
        size_t set_len;
    } *od;
    oid                           ov_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 44, 3, 0 };
    netsnmp_handler_registration *reginfo;
    netsnmp_mib_handler          *ov_h;
    netsnmp_agent_request_info    reqinfo;
    netsnmp_request_info          request;
    netsnmp_variable_list         vb;
    long                          bad_int = 77;

    od = SNMP_MALLOC_TYPEDEF(struct test_override_data);
    OK(od != NULL, "allocated override_data structure");
    od->type = ASN_OCTET_STR;
    od->value = strdup("initial");
    od->value_len = strlen("initial");

    reginfo = netsnmp_create_handler_registration("test_override", NULL,
                                                  ov_oid, OID_LENGTH(ov_oid),
                                                  HANDLER_CAN_RWRITE);
    ov_h = netsnmp_create_handler("override", override_handler);
    ov_h->myvoid = od;

    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&vb, 0, sizeof(vb));
    vb.name = ov_oid;
    vb.name_length = OID_LENGTH(ov_oid);
    vb.type = ASN_OCTET_STR;
    vb.val.string = (u_char *) "updated";
    vb.val_len = strlen("updated");
    request.requestvb = &vb;

    reqinfo.mode = MODE_SET_RESERVE1;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR, "override RESERVE1 succeeded");

    reqinfo.mode = MODE_SET_RESERVE2;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR && od->set_space != NULL,
       "override RESERVE2 allocated set_space");

    reqinfo.mode = MODE_SET_ACTION;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(od->value_len == 7 && memcmp(od->value, "updated", 7) == 0,
       "override ACTION swapped in updated value");

    reqinfo.mode = MODE_SET_UNDO;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(od->value_len == 7 && memcmp(od->value, "initial", 7) == 0 &&
       od->set_space == NULL && od->set_len == 0,
       "override UNDO restored value and cleared set_space pointer");

    reqinfo.mode = MODE_SET_FREE;
    override_handler(ov_h, reginfo, &reqinfo, &request);

    /* Second failed SET (wrong type in RESERVE1 -> FREE) must not free od->value */
    memset(&request, 0, sizeof(request));
    vb.type = ASN_INTEGER;
    vb.val.integer = &bad_int;
    vb.val_len = sizeof(bad_int);
    request.requestvb = &vb;

    reqinfo.mode = MODE_SET_RESERVE1;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(request.status == SNMP_ERR_WRONGTYPE,
       "override RESERVE1 with wrong type sets SNMP_ERR_WRONGTYPE");

    reqinfo.mode = MODE_SET_FREE;
    request.processed = 0;
    override_handler(ov_h, reginfo, &reqinfo, &request);
    OK(od->value != NULL && od->value_len == 7 &&
       memcmp(od->value, "initial", 7) == 0,
       "override value remains intact after subsequent failed SET FREE");

    SNMP_FREE(od->value);
    SNMP_FREE(od->set_space);
    SNMP_FREE(od);
    netsnmp_handler_free(ov_h);
    netsnmp_handler_registration_free(reginfo);
}
#endif

/*
 * 4. netsnmp_iquery_session() NULL secName test (agent/mibgroup/utilities/iquery.c)
 */
#if defined(USING_UTILITIES_IQUERY_MODULE) && !defined(NETSNMP_FEATURE_REMOVE_IQUERY)
{
    netsnmp_session *ss;

    ss = netsnmp_iquery_session(NULL, SNMP_VERSION_3, SNMP_SEC_MODEL_USM,
                                SNMP_SEC_LEVEL_NOAUTH, NULL, 0);
    OK(ss == NULL, "netsnmp_iquery_session(NULL, ...) returns NULL without crashing");
}
#endif

/*
 * 4b. vacm_check_view_contents() rejects empty/embedded-NUL/oversized
 *     callback secName and authorizes iquery sessions end to end.
 */
#if defined(USING_MIBII_VACM_CONF_MODULE) &&                                  \
    !defined(NETSNMP_DISABLE_SNMPV2C) &&                                      \
    defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN)
{
    netsnmp_pdu pdu;
    char        empty_sn[] = "";
    char        nul_sn[] = "a\0b";
    char        ok_sn[] = "usr_ok";
    char        over_sn[SNMP_MAX_SEC_NAME_SIZE + 2];

    memset(&pdu, 0, sizeof(pdu));
    pdu.version = SNMP_VERSION_2c;
    pdu.securityModel = SNMP_SEC_MODEL_SNMPv2c;
    pdu.tDomain = netsnmp_CallbackDomain;

    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOSECNAME,
       "vacm_check_view_contents rejects NULL callback securityName");

    pdu.securityName = empty_sn;
    pdu.securityNameLen = 0;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOSECNAME,
       "vacm_check_view_contents rejects empty callback securityName");

    pdu.securityName = nul_sn;
    pdu.securityNameLen = 3;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOSECNAME,
       "vacm_check_view_contents rejects embedded-NUL callback securityName");

    memset(over_sn, 'x', sizeof(over_sn) - 1);
    over_sn[sizeof(over_sn) - 1] = '\0';
    pdu.securityName = over_sn;
    pdu.securityNameLen = sizeof(over_sn) - 1;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOSECNAME,
       "vacm_check_view_contents rejects oversized callback securityName");

    pdu.securityNameLen = 0;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOSECNAME,
       "vacm_check_view_contents rejects oversized zero-len callback securityName");

    pdu.securityName = ok_sn;
    pdu.securityNameLen = 0;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOGROUP,
       "vacm_check_view_contents accepts non-empty zero-len callback securityName");

    pdu.securityNameLen = sizeof(ok_sn) - 1;
    OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
       VACM_NOGROUP,
       "vacm_check_view_contents accepts explicit-len callback securityName");

    {
        char *non_nt_sn = malloc(sizeof(ok_sn) - 1);

        OK(non_nt_sn != NULL, "allocated non-NUL-terminated callback securityName");
        if (non_nt_sn) {
            memcpy(non_nt_sn, ok_sn, sizeof(ok_sn) - 1);
            pdu.securityName = non_nt_sn;
            pdu.securityNameLen = sizeof(ok_sn) - 1;
            OK(vacm_check_view_contents(&pdu, NULL, 0, 0, VACM_VIEW_READ,
                                        VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) ==
               VACM_NOGROUP,
               "vacm_check_view_contents copies non-NUL-terminated callback securityName safely");
            free(non_nt_sn);
        }
    }

#if defined(USING_UTILITIES_IQUERY_MODULE) &&                                \
    !defined(NETSNMP_FEATURE_REMOVE_IQUERY) &&                                \
    !defined(NETSNMP_FEATURE_REMOVE_IQUERY_PDU_SESSION)
    {
        struct vacm_viewEntry *ve;
        struct vacm_groupEntry *ge;
        struct vacm_accessEntry *ae;
        netsnmp_session *iq_ss;
        netsnmp_pdu orig_pdu;
        oid sys_oid[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
        u_char mask_val = 0xff;
        u_char pub_comm[] = "public_comm";

        ve = vacm_createViewEntry("v_cb", sys_oid, 6);
        if (ve) {
            ve->viewType = SNMP_VIEW_INCLUDED;
            ve->viewMaskLen = 1;
            memcpy(ve->viewMask, &mask_val, 1);
            ve->viewStorageType = ST_VOLATILE;
            ve->viewStatus = RS_ACTIVE;
        }
        ge = vacm_createGroupEntry(SNMP_SEC_MODEL_SNMPv2c, "cb_sec");
        if (ge) {
            strlcpy(ge->groupName, "g_cb", sizeof(ge->groupName));
            ge->storageType = ST_VOLATILE;
            ge->status = RS_ACTIVE;
        }
        ae = vacm_createAccessEntry("g_cb", "", SNMP_SEC_MODEL_SNMPv2c,
                                    SNMP_SEC_LEVEL_NOAUTH);
        if (ae) {
            ae->contextMatch = CONTEXT_MATCH_EXACT;
            strlcpy(ae->views[VACM_VIEW_READ], "v_cb",
                    sizeof(ae->views[VACM_VIEW_READ]));
            ae->storageType = ST_VOLATILE;
            ae->status = RS_ACTIVE;
        }

        memset(&orig_pdu, 0, sizeof(orig_pdu));
        orig_pdu.version = SNMP_VERSION_2c;
        orig_pdu.community = pub_comm;
        orig_pdu.community_len = sizeof(pub_comm) - 1;
        orig_pdu.securityName = NETSNMP_REMOVE_CONST(char *, "cb_sec");
        orig_pdu.securityNameLen = 6;
        iq_ss = netsnmp_iquery_pdu_session(&orig_pdu);
        OK(iq_ss != NULL && iq_ss->securityName != NULL &&
           strcmp(iq_ss->securityName, "cb_sec") == 0,
           "netsnmp_iquery_pdu_session preserves v2c cached securityName");
        if (iq_ss) {
            netsnmp_transport *iq_tr =
                snmp_sess_transport(snmp_sess_pointer(iq_ss));
            netsnmp_pdu check_pdu;

            memset(&check_pdu, 0, sizeof(check_pdu));
            check_pdu.version = iq_ss->version;
            check_pdu.securityModel = iq_ss->securityModel;
            check_pdu.securityLevel = iq_ss->securityLevel;
            check_pdu.securityName = iq_ss->securityName;
            check_pdu.securityNameLen = iq_ss->securityNameLen;
            check_pdu.tDomain = netsnmp_CallbackDomain;
            check_pdu.tDomainLen = iq_tr ? iq_tr->domain_length : 0;
            OK(vacm_check_view_contents(
                   &check_pdu, sys_oid, OID_LENGTH(sys_oid), 0, VACM_VIEW_READ,
                   VACM_CHECK_VIEW_CONTENTS_DNE_CONTEXT_OK) == VACM_SUCCESS,
               "v2c iquery session securityName passes CallbackDomain VACM check");
            snmp_close(iq_ss);
        }

        {
            char *non_nt = malloc(6);

            OK(non_nt != NULL,
               "allocated non-NUL-terminated iquery securityName");
            if (non_nt) {
                memcpy(non_nt, "cb_sec", 6);
                orig_pdu.securityName = non_nt;
                orig_pdu.securityNameLen = 6;
                iq_ss = netsnmp_iquery_pdu_session(&orig_pdu);
                OK(iq_ss != NULL && iq_ss->securityName != NULL &&
                   iq_ss->securityNameLen == 6 &&
                   strcmp(iq_ss->securityName, "cb_sec") == 0,
                   "netsnmp_iquery_pdu_session NUL-terminates explicit-len securityName");
                if (iq_ss)
                    snmp_close(iq_ss);
                free(non_nt);
            }
        }

        vacm_destroyAllAccessEntries();
        vacm_destroyAllGroupEntries();
        vacm_destroyAllViewEntries();
    }
#endif
}
#endif

/*
 * 5. netsnmp_get_cache_handler() / netsnmp_cache_create() failure handling (#880)
 */
{
    static const oid cache_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 9999, 2 };
    netsnmp_mib_handler *ch;

    ch = netsnmp_get_cache_handler(30, NULL, NULL, cache_oid, 0);
    OK(ch == NULL,
       "netsnmp_get_cache_handler rejects non-NULL rootoid with zero len");
    ch = netsnmp_get_cache_handler(30, NULL, NULL, cache_oid, -1);
    OK(ch == NULL,
       "netsnmp_get_cache_handler rejects negative rootoid_len cleanly");
    ch = netsnmp_get_cache_handler(30, NULL, NULL, cache_oid,
                                   OID_LENGTH(cache_oid));
    OK(ch != NULL && ch->myvoid != NULL,
       "netsnmp_get_cache_handler succeeds with valid cache OID");
    netsnmp_handler_free(ch);
}

/*
 * 6. netsnmp_table_build_result() resets output OID on failure
 */
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_BUILD_RESULT
{
    oid                           root_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 9999, 3 };
    netsnmp_handler_registration  reginfo;
    netsnmp_request_info          reqinfo;
    netsnmp_table_request_info    table_info;
    netsnmp_variable_list         vb, idx;
    long                          idx_val = 7;
    long                          res_val = 42;
    int                           rc;

    memset(&reginfo, 0, sizeof(reginfo));
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&table_info, 0, sizeof(table_info));
    memset(&vb, 0, sizeof(vb));
    memset(&idx, 0, sizeof(idx));

    snmp_set_var_typed_value(&idx, ASN_INTEGER, (u_char *)&idx_val,
                             sizeof(idx_val));
    table_info.colnum = 2;
    table_info.indexes = &idx;

    vb.name = calloc(3, sizeof(oid));
    OK(vb.name != NULL, "calloc allocated temporary var->name OID buffer");
    if (vb.name) {
        vb.name[0] = 1;
        vb.name[1] = 3;
        vb.name[2] = 6;
        vb.name_length = 3;
    }

    reginfo.rootoid = root_oid;
    reginfo.rootoid_len = OID_LENGTH(root_oid);
    reqinfo.requestvb = &vb;

    OK(netsnmp_table_build_result(NULL, &reqinfo, &table_info, ASN_INTEGER,
                                  (u_char *)&res_val, sizeof(res_val)) ==
       SNMPERR_GENERR,
       "netsnmp_table_build_result rejects NULL reginfo");
    reqinfo.requestvb = NULL;
    OK(netsnmp_table_build_result(&reginfo, &reqinfo, &table_info, ASN_INTEGER,
                                  (u_char *)&res_val, sizeof(res_val)) ==
       SNMPERR_GENERR,
       "netsnmp_table_build_result rejects NULL requestvb");

    reqinfo.requestvb = &vb;
    reginfo.rootoid_len = MAX_OID_LEN;
    rc = netsnmp_table_build_result(&reginfo, &reqinfo, &table_info,
                                    ASN_INTEGER, (u_char *)&res_val,
                                    sizeof(res_val));
    OK(rc == SNMPERR_GENERR && vb.name == vb.name_loc && vb.name_length == 0,
       "netsnmp_table_build_result resets vb->name and length on OID failure");

    reginfo.rootoid_len = OID_LENGTH(root_oid);
    rc = netsnmp_table_build_result(&reginfo, &reqinfo, &table_info,
                                    ASN_OCTET_STR, NULL, 4);
    OK(rc == SNMPERR_GENERR && vb.val.string == NULL && vb.val_len == 0,
       "netsnmp_table_build_result propagates snmp_set_var_typed_value() error");

    rc = netsnmp_table_build_result(&reginfo, &reqinfo, &table_info,
                                    ASN_INTEGER, (u_char *)&res_val,
                                    sizeof(res_val));
    OK(rc == SNMPERR_SUCCESS && vb.name != NULL &&
       vb.name_length == OID_LENGTH(root_oid) + 3 &&
       vb.name[OID_LENGTH(root_oid) + 2] == 7 &&
       vb.val.integer && *vb.val.integer == res_val,
       "netsnmp_table_build_result builds valid result OID and value");

    snmp_free_var_internals(&vb);
    snmp_free_var_internals(&idx);
}
#endif

#ifdef USING_AGENTX_MASTER_MODULE
{
    extern void agentx_parse_agentx_timeout(const char *token, char *cptr);
    int prev_ax_timeout =
        netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                           NETSNMP_DS_AGENT_AGENTX_TIMEOUT);
    char t_neg[] = "-5";
    char t_large[] = "1h";
    char t_valid[] = "5";

    netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                       NETSNMP_DS_AGENT_AGENTX_TIMEOUT, 12345);
    agentx_parse_agentx_timeout("agentXTimeout", t_neg);
    OK(netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                          NETSNMP_DS_AGENT_AGENTX_TIMEOUT) == 12345,
       "agentx_parse_agentx_timeout rejects negative values other than -1");

    agentx_parse_agentx_timeout("agentXTimeout", t_large);
    OK(netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                          NETSNMP_DS_AGENT_AGENTX_TIMEOUT) == INT_MAX,
       "agentx_parse_agentx_timeout clamps 1h instead of wrapping negative");

    agentx_parse_agentx_timeout("agentXTimeout", t_valid);
    OK(netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                          NETSNMP_DS_AGENT_AGENTX_TIMEOUT) == 5000000,
       "agentx_parse_agentx_timeout converts 5s to microseconds");

    netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                       NETSNMP_DS_AGENT_AGENTX_TIMEOUT, prev_ax_timeout);
}
#endif

#ifdef USING_SCTP_MIB_SCTPTABLES_COMMON_MODULE
{
    extern void sctpAssocTable_delete_invalid(netsnmp_container *);
    extern void sctpAssocRemAddrTable_delete_invalid(netsnmp_container *);
    extern void sctpAssocLocalAddrTable_delete_invalid(netsnmp_container *);
    netsnmp_container *dummy = netsnmp_container_find("binary_array");

    OK(dummy != NULL, "allocated dummy binary_array container for SCTP test");
    netsnmp_container_free_list();
    sctpAssocTable_delete_invalid(NULL);
    sctpAssocRemAddrTable_delete_invalid(NULL);
    sctpAssocLocalAddrTable_delete_invalid(NULL);
    sctpAssocTable_delete_invalid(dummy);
    sctpAssocRemAddrTable_delete_invalid(dummy);
    sctpAssocLocalAddrTable_delete_invalid(dummy);
    if (dummy)
        CONTAINER_FREE(dummy);
    OK(1, "sctp-mib invalid-row cleanup handles NULL container and lifo alloc failure");
}
#endif

#if defined(USING_UTIL_FUNCS_RESTART_MODULE) && defined(HAVE_EXECV) && !defined(NETSNMP_NO_WRITE_SUPPORT)
{
    long            val = 1;
    struct timeval  now, next_tv;
    int             rc;
    unsigned int    id1, id2;
#ifdef HAVE_SIGACTION
    struct sigaction sa_before, sa_after;
#endif

    snmp_alarm_unregister_all();
    rc = restart_hook(COMMIT, (u_char *)&val, ASN_OCTET_STR, sizeof(val),
                      NULL, NULL, 0);
    OK(rc == SNMP_ERR_WRONGTYPE,
       "restart_hook rejects non-integer var_val_type");

#ifdef HAVE_SIGACTION
    memset(&sa_before, 0, sizeof(sa_before));
    memset(&sa_after, 0, sizeof(sa_after));
    sigaction(SIGALRM, NULL, &sa_before);
#endif

    rc = restart_hook(COMMIT, (u_char *)&val, ASN_INTEGER, sizeof(val),
                      NULL, NULL, 0);
    OK(rc == SNMP_ERR_NOERROR,
       "restart_hook COMMIT schedules restart without error");

#ifdef HAVE_SIGACTION
    sigaction(SIGALRM, NULL, &sa_after);
    OK(sa_before.sa_handler == sa_after.sa_handler,
       "restart_hook schedules restart via snmp_alarm instead of SIGALRM");
#endif

    netsnmp_get_monotonic_clock(&now);
    id1 = netsnmp_get_next_alarm_time(&next_tv, &now);
    OK(id1 != 0, "restart_hook scheduled an snmp_alarm");

    rc = restart_hook(COMMIT, (u_char *)&val, ASN_INTEGER, sizeof(val),
                      NULL, NULL, 0);
    id2 = netsnmp_get_next_alarm_time(&next_tv, &now);
    OK(rc == SNMP_ERR_NOERROR && id2 != 0 && id2 == id1,
       "repeated restart_hook COMMIT reuses existing snmp_alarm");

    snmp_alarm_unregister(id1);

#ifndef WIN32
    {
        struct snmp_alarm *a;
        pid_t              pid;
        int                st = 0;

        /* Missing saved argv must return without execv() and clear alarm id */
        fflush(NULL);
        pid = fork();
        if (pid == 0) {
            unsigned int rid;

            argvrestartname = NULL;
            argvrestartp = NULL;
            if (restart_hook(COMMIT, (u_char *)&val, ASN_INTEGER,
                             sizeof(val), NULL, NULL, 0) != SNMP_ERR_NOERROR)
                _exit(2);
            a = sa_find_next();
            if (!a)
                _exit(3);
            rid = a->clientreg;
            a->t_nextM.tv_sec -= NETSNMP_RESTARTSLEEP + 5;
            run_alarms();
            if (sa_find_next() != NULL)
                _exit(4);
            /* Verify restart_alarm_id was cleared so another COMMIT succeeds */
            if (restart_hook(COMMIT, (u_char *)&val, ASN_INTEGER,
                             sizeof(val), NULL, NULL, 0) != SNMP_ERR_NOERROR)
                _exit(5);
            a = sa_find_next();
            if (!a || a->clientreg == rid)
                _exit(6);
            _exit(7);
        }
        OK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) &&
           WEXITSTATUS(st) == 7,
           "restart_doit skips execv when argvrestartname/argvrestartp are NULL");

        /* Valid NULL-terminated argvrestartp must shut down and execv() */
        fflush(NULL);
        pid = fork();
        if (pid == 0) {
            char  sh_path[] = "/bin/sh";
            char  arg0[] = "sh";
            char  arg1[] = "-c";
            char  arg2[] = "exit 42";
            char *argv_exec[] = { arg0, arg1, arg2, NULL };

            argvrestartname = sh_path;
            argvrestartp = argv_exec;
            if (restart_hook(COMMIT, (u_char *)&val, ASN_INTEGER,
                             sizeof(val), NULL, NULL, 0) != SNMP_ERR_NOERROR)
                _exit(2);
            a = sa_find_next();
            if (!a)
                _exit(3);
            a->t_nextM.tv_sec -= NETSNMP_RESTARTSLEEP + 5;
            run_alarms();
            _exit(1);
        }
        OK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) &&
           WEXITSTATUS(st) == 42,
           "restart_doit executes NULL-terminated argvrestartp via execv");
    }
#endif
}
#endif

snmp_shutdown("snmpd");
shutdown_agent();

SOCK_CLEANUP;
