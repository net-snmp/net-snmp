/* HEADER Testing OID bounds and MIB unload safety */

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>
#ifdef USING_UTIL_FUNCS_MODULE
#include "util_funcs.h"
#endif
#ifdef USING_UCD_SNMP_EXTENSIBLE_MODULE
#include "ucd-snmp/extensible.h"
#endif
#ifdef USING_UTIL_FUNCS_HEADER_SIMPLE_TABLE_MODULE
#include "util_funcs/header_simple_table.h"
#endif
#ifdef USING_HEADER_COMPLEX_MODULE
#include "header_complex.h"
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
#include "disman/traceroute/traceRouteCtlTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
#include "disman/event/mteObjects.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENT_MODULE
#include "disman/event/mteEvent.h"
#endif
#ifdef USING_HOST_DATA_ACCESS_SWRUN_MODULE
#include "host/data_access/swrun_private.h"
#endif
#ifdef USING_IP_MIB_INETNETTOMEDIATABLE_INETNETTOMEDIATABLE_DATA_ACCESS_MODULE
#include <net-snmp/data_access/arp.h>
#include "ip-mib/inetNetToMediaTable/inetNetToMediaTable.h"
#endif
#if defined(linux) && defined(USING_MIBII_IPV6_MODULE) && \
    defined(HAVE_IF_NAMEINDEX)
#include <net/if.h>
#endif
#ifdef USING_AGENT_NSMODULETABLE_MODULE
#include "agent/nsModuleTable.h"
#endif
#include "struct.h"

static u_char *
_t129_oldapi_overlong_findvar(struct variable *vp, oid *name, size_t *length,
                              int exact, size_t *var_len,
                              WriteMethod **write_method)
{
    static long val = 1;

    (void)vp;
    (void)name;
    (void)exact;
    (void)write_method;
    *length = MAX_OID_LEN + 1;
    *var_len = sizeof(val);
    return (u_char *)&val;
}

#ifdef NETSNMP_USE_LIBWRAP
static char *
_t129_null_fmtaddr(netsnmp_transport *t, const void *data, int len)
{
    (void)t;
    (void)data;
    (void)len;
    return NULL;
}
#endif

int
test_main(void)
{
    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T129security");
    init_snmp("T129security");

#if defined(USING_UTIL_FUNCS_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_PARSE_MIBOID)
    /* #1204: parse_miboid() must not write past oid[MAX_OID_LEN] */
    {
        char buf128[MAX_OID_LEN * 2 + 4];
        char buf129[(MAX_OID_LEN + 1) * 2 + 4];
        oid out[MAX_OID_LEN];
        int i, p = 0;

        for (i = 0; i < MAX_OID_LEN; i++)
            p += snprintf(buf128 + p, sizeof(buf128) - p, "%s1", i ? "." : "");
        p = 0;
        for (i = 0; i < MAX_OID_LEN + 1; i++)
            p += snprintf(buf129 + p, sizeof(buf129) - p, "%s1", i ? "." : "");

        OK(parse_miboid(buf128, out) == MAX_OID_LEN,
           "parse_miboid accepts MAX_OID_LEN subidentifiers");
        OK(parse_miboid(buf129, out) == 0,
           "parse_miboid rejects more than MAX_OID_LEN subidentifiers");
    }
#endif

    /* #1204b: struct extensible miboid and extensible_parse_config() bounds */
    OK(sizeof(((struct extensible *)0)->miboid) / sizeof(oid) >= MAX_OID_LEN,
       "struct extensible miboid accommodates MAX_OID_LEN subidentifiers");
#ifdef USING_UCD_SNMP_EXTENSIBLE_MODULE
    {
        char buf126[MAX_OID_LEN * 2 + 32];
        char buf127[MAX_OID_LEN * 2 + 32];
        int i, p = 0;

        extensible_free_config();
        for (i = 0; i < MAX_OID_LEN - 1; i++)
            p += snprintf(buf127 + p, sizeof(buf127) - p, "%s1", i ? "." : "");
        snprintf(buf127 + p, sizeof(buf127) - p, " t127 /bin/true");
        extensible_parse_config("exec", buf127);
        OK(relocs == NULL,
           "extensible_parse_config rejects MAX_OID_LEN - 1 relocatable OID");

        p = 0;
        for (i = 0; i < MAX_OID_LEN - 2; i++)
            p += snprintf(buf126 + p, sizeof(buf126) - p, "%s1", i ? "." : "");
        snprintf(buf126 + p, sizeof(buf126) - p, " t126 /bin/true");
        extensible_parse_config("exec", buf126);
        OK(relocs != NULL && relocs->miblen == MAX_OID_LEN - 2,
           "extensible_parse_config accepts MAX_OID_LEN - 2 relocatable OID");
        extensible_free_config();
    }
#endif

#ifdef USING_UTIL_FUNCS_HEADER_SIMPLE_TABLE_MODULE
    /* #1204c: header_simple_table() must reject vp->namelen >= MAX_OID_LEN */
    {
        struct variable vp;
        oid name[MAX_OID_LEN];
        size_t length = 1;
        size_t var_len = 99;
        WriteMethod *wm = NULL;
        int i;

        memset(&vp, 0, sizeof(vp));
        vp.namelen = MAX_OID_LEN;
        for (i = 0; i < MAX_OID_LEN; i++) {
            vp.name[i] = 1;
            name[i] = 1;
        }
        OK(header_simple_table(&vp, name, &length, 0, &var_len, &wm, 1) ==
           MATCH_FAILED && var_len == 0 && length == 1,
           "header_simple_table rejects vp->namelen >= MAX_OID_LEN");
    }
#endif

#ifdef USING_HEADER_COMPLEX_MODULE
    /* #1210: header_complex_generate_oid() must not overflow oid[MAX_OID_LEN] */
    {
        oid out[MAX_OID_LEN];
        size_t out_len = 0;
        netsnmp_variable_list *vars = NULL;
        char big[MAX_OID_LEN + 32];
        char okstr[16];

        memset(big, 'x', sizeof(big));
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, big,
                                  sizeof(big));
        header_complex_generate_oid(out, &out_len, NULL, 0, vars);
        OK(out_len == 0,
           "header_complex_generate_oid resets length to 0 on overflow");
        snmp_free_varbind(vars);
        vars = NULL;

        memset(okstr, 'a', sizeof(okstr));
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, okstr,
                                  sizeof(okstr));
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, big,
                                  sizeof(big));
        header_complex_generate_oid(out, &out_len, NULL, 0, vars);
        OK(out_len == 0,
           "header_complex_generate_oid resets length on second-varbind overflow");
        snmp_free_varbind(vars);

        {
            oid big_prefix[MAX_OID_LEN + 1];
            int j;

            for (j = 0; j < MAX_OID_LEN + 1; j++)
                big_prefix[j] = 1;
            out_len = 99;
            header_complex_generate_oid(out, &out_len, big_prefix,
                                        MAX_OID_LEN + 1, NULL);
            OK(out_len == 0,
               "header_complex_generate_oid resets length on prefix_len > MAX_OID_LEN");
        }
        {
            struct variable hc_vp;
            struct header_complex_index hc_over, hc_exact;
            oid over_idx = 7;
            oid search[MAX_OID_LEN];
            size_t search_len = MAX_OID_LEN;
            size_t var_len = 0;
            int exact_val = 42, over_val = 99;
            void *res;

            memset(&hc_vp, 0, sizeof(hc_vp));
            hc_vp.namelen = MAX_OID_LEN;
            for (out_len = 0; out_len < MAX_OID_LEN; out_len++) {
                hc_vp.name[out_len] = 1;
                search[out_len] = 1;
            }
            memset(&hc_over, 0, sizeof(hc_over));
            hc_over.name = &over_idx;
            hc_over.namelen = 1;
            hc_over.data = &over_val;
            hc_over.next = &hc_exact;

            memset(&hc_exact, 0, sizeof(hc_exact));
            hc_exact.namelen = 0;
            hc_exact.data = &exact_val;
            hc_exact.prev = &hc_over;

            res = header_complex(&hc_over, &hc_vp, search, &search_len, 1,
                                 &var_len, NULL);
            OK(res == &exact_val && search_len == MAX_OID_LEN,
               "header_complex skips overflowing index and matches exact MAX_OID_LEN prefix");
        }
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
        {
            extern void send_traceRoute_trap(struct traceRouteCtlTable_data *,
                                             oid *, size_t);
            struct traceRouteCtlTable_data tr_item;
            char long_owner[MAX_OID_LEN + 8];
            oid trap_oid[] = { 1, 3, 6, 1, 2, 1, 81, 0, 2 };

            memset(&tr_item, 0, sizeof(tr_item));
            memset(long_owner, 't', sizeof(long_owner) - 1);
            long_owner[sizeof(long_owner) - 1] = '\0';
            tr_item.traceRouteCtlOwnerIndex = long_owner;
            tr_item.traceRouteCtlOwnerIndexLen = MAX_OID_LEN + 1;
            tr_item.traceRouteCtlTestName = (char *)"t";
            tr_item.traceRouteCtlTestNameLen = 1;
            tr_item.traceRouteCtlTargetAddress = (char *)"127.0.0.1";
            tr_item.traceRouteCtlTargetAddressLen = 9;
            send_traceRoute_trap(&tr_item, trap_oid, OID_LENGTH(trap_oid));
            OK(1, "send_traceRoute_trap aborts cleanly on zero-length OID");
        }
#endif
    }
#endif

#ifdef NETSNMP_USE_LIBWRAP
    /* #889: netsnmp_agent_check_packet() handles NULL addr_string under libwrap */
    {
        netsnmp_transport mock_t;

        memset(&mock_t, 0, sizeof(mock_t));
        mock_t.f_fmtaddr = _t129_null_fmtaddr;
        OK(netsnmp_agent_check_packet(NULL, &mock_t, NULL, 0) >= 0,
           "netsnmp_agent_check_packet handles NULL f_fmtaddr under libwrap");
    }
#endif

    /* #1214 / #1242: netsnmp_old_api_helper() must reject > MAX_OID_LEN OIDs */
    {
        struct variable vp;
        oid req_oid[MAX_OID_LEN + 4];
        oid reg_root[] = { 1, 3, 6, 1, 4, 1, 8072, 999 };
        netsnmp_mib_handler *handler;
        netsnmp_handler_registration *reginfo;
        netsnmp_agent_request_info reqinfo;
        netsnmp_request_info req;
        netsnmp_variable_list vb;
        int i, rc;

        for (i = 0; i < MAX_OID_LEN + 4; i++)
            req_oid[i] = 1;
        memset(&vp, 0, sizeof(vp));
        vp.magic = 1;
        vp.type = ASN_INTEGER;
        vp.acl = NETSNMP_OLDAPI_RONLY;
        vp.findVar = _t129_oldapi_overlong_findvar;
        vp.namelen = 0;

        handler = netsnmp_create_handler("t129_oldapi", netsnmp_old_api_helper);
        handler->myvoid = &vp;
        reginfo = netsnmp_handler_registration_create(
            "t129_oldapi", handler, reg_root, OID_LENGTH(reg_root),
            HANDLER_CAN_RONLY);

        memset(&vb, 0, sizeof(vb));
        snmp_set_var_objid(&vb, req_oid, MAX_OID_LEN + 4);
        memset(&req, 0, sizeof(req));
        req.requestvb = &vb;
        memset(&reqinfo, 0, sizeof(reqinfo));
        reqinfo.mode = MODE_GET;
        rc = netsnmp_old_api_helper(handler, reginfo, &reqinfo, &req);
        OK(rc == SNMP_ERR_GENERR && req.status == SNMP_ERR_GENERR,
           "netsnmp_old_api_helper rejects > MAX_OID_LEN OID on MODE_GET");

#ifndef NETSNMP_NO_WRITE_SUPPORT
        vb.name_length = MAX_OID_LEN + 4;
        req.status = SNMP_ERR_NOERROR;
        reqinfo.mode = MODE_SET_ACTION;
        rc = netsnmp_old_api_helper(handler, reginfo, &reqinfo, &req);
        OK(rc == SNMP_ERR_GENERR && req.status == SNMP_ERR_GENERR,
           "netsnmp_old_api_helper rejects > MAX_OID_LEN OID on MODE_SET_ACTION");
#endif

        snmp_set_var_objid(&vb, reg_root, OID_LENGTH(reg_root));
        req.status = SNMP_ERR_NOERROR;
        reqinfo.mode = MODE_GET;
        rc = netsnmp_old_api_helper(handler, reginfo, &reqinfo, &req);
        OK(rc == SNMP_ERR_GENERR && req.status == SNMP_ERR_GENERR,
           "netsnmp_old_api_helper rejects findVar tmp_len > MAX_OID_LEN");

        snmp_reset_var_buffers(&vb);
        netsnmp_handler_registration_free(reginfo);
    }

#if defined(USING_DISMAN_EVENT_MTEOBJECTS_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE)
    /* #1200: mteObjects_vblist() must not overflow oid[MAX_OID_LEN] */
    {
        netsnmp_tdata_row *row;
        struct mteObject *obj;
        netsnmp_variable_list *vbl = NULL;
        oid sfx[50];
        int i;

        for (i = 0; i < 50; i++)
            sfx[i] = 1;
        init_objects_table_data();
        row = mteObjects_createEntry("t129", "o1200", 1, 0);
        if (row && row->data) {
            obj = (struct mteObject *)row->data;
            for (i = 0; i < 100; i++)
                obj->mteObjectID[i] = 1;
            obj->mteObjectID_len = 100;
            obj->flags |= MTE_OBJECT_FLAG_WILD | MTE_OBJECT_FLAG_VALID |
                MTE_OBJECT_FLAG_ACTIVE;
            snmp_varlist_add_variable(&vbl, obj->mteObjectID, 1, ASN_NULL,
                                      NULL, 0);
            mteObjects_vblist(vbl, "t129", "o1200", sfx, 50);
            OK(vbl != NULL && vbl->next_variable == NULL,
               "mteObjects_vblist skips overflowing wildcard suffix safely");
            mteObjects_removeEntry(row);
        } else {
            OK(0, "mteObjects_createEntry succeeded");
        }
        snmp_free_varbind(vbl);
        if (objects_table_data) {
            netsnmp_tdata_delete_table(objects_table_data);
            objects_table_data = NULL;
        }
    }
#endif

    /* #1200b: _mteEvent_fire_set() must not overflow oid[MAX_OID_LEN] */
#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY) && \
    !defined(NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE)
    {
        extern int _mteEvent_fire_set(struct mteEvent *, struct mteTrigger *,
                                      oid *, size_t);
        netsnmp_tdata_row *erow;
        struct mteEvent *ev;
        oid sfx[50];
        int i;

        for (i = 0; i < 50; i++)
            sfx[i] = 1;
        init_event_table_data();
        erow = mteEvent_createEntry("t129", "e1200", 0);
        if (erow && erow->data) {
            ev = (struct mteEvent *)erow->data;
            for (i = 0; i < 100; i++)
                ev->mteSetOID[i] = 1;
            ev->mteSetOID_len = 100;
            ev->flags |= MTE_SET_FLAG_OBJWILD | MTE_EVENT_FLAG_ENABLED |
                MTE_EVENT_FLAG_ACTIVE | MTE_EVENT_FLAG_VALID;
            OK(_mteEvent_fire_set(ev, NULL, sfx, 50) == -1,
               "_mteEvent_fire_set skips overflowing wildcard suffix safely");
            ev->mteSetOID_len = MAX_OID_LEN;
            OK(_mteEvent_fire_set(ev, NULL, sfx, 1) == -1,
               "_mteEvent_fire_set skips suffix when mteSetOID_len == MAX_OID_LEN");
            mteEvent_removeEntry(erow);
        } else {
            OK(0, "mteEvent_createEntry succeeded");
        }
        if (event_table_data) {
            netsnmp_tdata_delete_table(event_table_data);
            event_table_data = NULL;
        }
    }
#endif

#ifdef USING_DISMAN_EXPR_EXPOBJECT_MODULE
    /* #1203: _expObject_buildList() bounds wildcard suffix and root OIDs */
    {
        extern netsnmp_variable_list *_expObject_buildList(
            oid *, size_t, size_t, netsnmp_variable_list *);
        oid over_root[MAX_OID_LEN + 1];
        oid root100[100];
        oid tmpl_short[] = { 1, 3, 6 };
        oid tmpl_over[5 + 40];
        oid tmpl_ok[5 + 3];
        netsnmp_variable_list *tmpl = NULL, *qlist;
        int i;

        for (i = 0; i < MAX_OID_LEN + 1; i++)
            over_root[i] = 1;
        for (i = 0; i < 100; i++)
            root100[i] = 1;
        for (i = 0; i < 5 + 40; i++)
            tmpl_over[i] = 2;
        for (i = 0; i < 5 + 3; i++)
            tmpl_ok[i] = (i < 5) ? 3 : (oid)(i - 5 + 10);

        OK(_expObject_buildList(over_root, MAX_OID_LEN + 1, 2, NULL) == NULL,
           "_expObject_buildList rejects root_len > MAX_OID_LEN");

        snmp_varlist_add_variable(&tmpl, tmpl_short, OID_LENGTH(tmpl_short),
                                  ASN_INTEGER, NULL, 0);
        snmp_varlist_add_variable(&tmpl, tmpl_over, OID_LENGTH(tmpl_over),
                                  ASN_INTEGER, NULL, 0);
        snmp_varlist_add_variable(&tmpl, tmpl_ok, OID_LENGTH(tmpl_ok),
                                  ASN_INTEGER, NULL, 0);
        qlist = _expObject_buildList(root100, 100, 5, tmpl);
        OK(qlist != NULL && qlist->next_variable == NULL &&
           qlist->name_length == 103 && qlist->name[100] == 10 &&
           qlist->name[101] == 11 && qlist->name[102] == 12,
           "_expObject_buildList skips short/overflow templates and copies suffix");
        snmp_free_varbind(qlist);
        snmp_free_varbind(tmpl);

        {
            oid root_max[MAX_OID_LEN];
            oid tmpl_zero[5];
            oid tmpl_one[6];

            for (i = 0; i < MAX_OID_LEN; i++)
                root_max[i] = 4;
            for (i = 0; i < 6; i++) {
                if (i < 5)
                    tmpl_zero[i] = 5;
                tmpl_one[i] = 6;
            }
            tmpl = NULL;
            snmp_varlist_add_variable(&tmpl, tmpl_one, OID_LENGTH(tmpl_one),
                                      ASN_INTEGER, NULL, 0);
            snmp_varlist_add_variable(&tmpl, tmpl_zero, OID_LENGTH(tmpl_zero),
                                      ASN_INTEGER, NULL, 0);
            qlist = _expObject_buildList(root_max, MAX_OID_LEN, 5, tmpl);
            OK(qlist != NULL && qlist->next_variable == NULL &&
               qlist->name_length == MAX_OID_LEN &&
               memcmp(qlist->name, root_max, sizeof(root_max)) == 0,
               "_expObject_buildList handles root_len == MAX_OID_LEN without overrun");
            snmp_free_varbind(qlist);
            snmp_free_varbind(tmpl);
        }
    }
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    /* #1201: init_trResultsTable_ipv6() must clear strlen(hostname) bytes */
    {
        extern int traceRouteResultsTable_del(struct traceRouteCtlTable_data *);
        static const char *const ipv6_hosts[] = { "ip6-localhost", "localhost" };
        struct traceRouteCtlTable_data item;
        char owner[] = "t129";
        char tname[] = "ipv6_1201";
        int h, tested_ipv6 = 0;

        for (h = 0;
             h < (int)(sizeof(ipv6_hosts) / sizeof(ipv6_hosts[0]));
             h++) {
            memset(&item, 0, sizeof(item));
            item.traceRouteCtlOwnerIndex = owner;
            item.traceRouteCtlOwnerIndexLen = sizeof(owner) - 1;
            item.traceRouteCtlTestName = tname;
            item.traceRouteCtlTestNameLen = sizeof(tname) - 1;
            item.traceRouteCtlTargetAddressType = 2;
            item.traceRouteCtlTargetAddress = (char *)ipv6_hosts[h];
            item.traceRouteCtlTargetAddressLen = strlen(ipv6_hosts[h]);
            init_trResultsTable(&item);
            if (item.traceRouteResults != NULL &&
                item.traceRouteResults->traceRouteResultsIpTgtAddrType == 2 &&
                item.traceRouteResults->traceRouteResultsIpTgtAddr != NULL) {
                OK(strlen(item.traceRouteResults->traceRouteResultsIpTgtAddr) > 0,
                   "init_trResultsTable initializes IPv6 hostname cleanly");
                traceRouteResultsTable_del(&item);
                item.traceRouteResults = NULL;
                tested_ipv6 = 1;
                break;
            }
            traceRouteResultsTable_del(&item);
            item.traceRouteResults = NULL;
        }
        if (!tested_ipv6)
            OK(1, "init_trResultsTable IPv6 hostname buffer check # SKIP no AF_INET6 host resolved");
    }
#endif

    /* #160: netsnmp_unload_module() followed by unload_all_mibs() */
#ifndef NETSNMP_DISABLE_MIB_LOADING
    {
#ifndef NETSNMP_FEATURE_REMOVE_FIND_MODULE
        struct module *smi;
#endif

        OK(netsnmp_unload_module("SNMPv2-MIB") != 0,
           "netsnmp_unload_module unloads SNMPv2-MIB successfully");
        OK(netsnmp_unload_module("SNMPv2-SMI") != 0,
           "netsnmp_unload_module unloads no-IMPORTS root_imports module");
        netsnmp_read_module("SNMPv2-SMI");
#ifndef NETSNMP_FEATURE_REMOVE_FIND_MODULE
        smi = find_module(which_module("SNMPv2-SMI"));
        OK(smi != NULL && smi->no_imports != -1 &&
           find_tree_node("snmpModules", -1) != NULL,
           "SNMPv2-SMI reloads cleanly after netsnmp_unload_module");
#endif
        unload_all_mibs();
        OK(1, "unload_all_mibs after netsnmp_unload_module does not crash");
    }
#endif

    /* #229: netsnmp_table_build_oid[_from_index]() tmpoid[MAX_OID_LEN] bounds */
    {
        oid rootoid_buf[MAX_OID_LEN];
        netsnmp_handler_registration reginfo;
        netsnmp_request_info reqinfo;
        netsnmp_table_request_info table_info;
        netsnmp_variable_list vb;
        size_t i;

        for (i = 0; i < MAX_OID_LEN; i++)
            rootoid_buf[i] = 1;

        memset(&reginfo, 0, sizeof(reginfo));
        memset(&reqinfo, 0, sizeof(reqinfo));
        memset(&table_info, 0, sizeof(table_info));
        memset(&vb, 0, sizeof(vb));
        reqinfo.requestvb = &vb;
        reginfo.rootoid = rootoid_buf;
        table_info.colnum = 2;

        reginfo.rootoid_len = MAX_OID_LEN - 1;
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_BUILD_RESULT
        OK(netsnmp_table_build_oid(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_GENERR,
           "netsnmp_table_build_oid rejects rootoid_len + 2 > MAX_OID_LEN");
#endif
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_GENERR,
           "netsnmp_table_build_oid_from_index rejects rootoid_len + 2 > MAX_OID_LEN");

        reginfo.rootoid = NULL;
        reginfo.rootoid_len = 0;
        table_info.index_oid_len = 1;
        table_info.index_oid[0] = 5;
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_SUCCESS && vb.name_length == 3 && vb.name[2] == 5,
           "netsnmp_table_build_oid_from_index allows NULL empty rootoid cleanly");
        snmp_reset_var_buffers(&vb);

        reginfo.rootoid = rootoid_buf;
        reginfo.rootoid_len = 15;
        table_info.index_oid_len = 116;
        for (i = 0; i < MAX_OID_LEN; i++)
            table_info.index_oid[i] = 42;
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_GENERR,
           "netsnmp_table_build_oid_from_index rejects 15 + 2 + 116 > MAX_OID_LEN");

        table_info.index_oid_len = MAX_OID_LEN - 17;
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_SUCCESS && vb.name_length == MAX_OID_LEN &&
           vb.name[MAX_OID_LEN - 1] == 42,
           "netsnmp_table_build_oid_from_index accepts exact MAX_OID_LEN");
        snmp_reset_var_buffers(&vb);

        reginfo.rootoid_len = MAX_OID_LEN - 2;
        table_info.index_oid_len = 0;
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_SUCCESS && vb.name_length == MAX_OID_LEN,
           "netsnmp_table_build_oid_from_index handles MAX_OID_LEN - 2 root with empty index");
        snmp_reset_var_buffers(&vb);

        table_info.index_oid_len = 1;
        OK(netsnmp_table_build_oid_from_index(&reginfo, &reqinfo, &table_info) ==
           SNMPERR_GENERR,
           "netsnmp_table_build_oid_from_index rejects MAX_OID_LEN - 2 root with non-empty index");
        snmp_reset_var_buffers(&vb);

#ifndef NETSNMP_FEATURE_REMOVE_TABLE_CONTAINER
        {
            netsnmp_table_registration_info tabreg;
            netsnmp_container *ctr;
            netsnmp_mib_handler *tc_h;
            netsnmp_agent_request_info agtreq;
            oid long_oids[MAX_OID_LEN + 1];
            netsnmp_index long_row;

            memset(&tabreg, 0, sizeof(tabreg));
            tabreg.min_column = 1;
            tabreg.max_column = 2;
            ctr = netsnmp_container_find("table_container");
            tc_h = ctr ? netsnmp_container_table_handler_get(
                &tabreg, ctr, TABLE_CONTAINER_KEY_NETSNMP_INDEX) : NULL;
            OK(tc_h != NULL, "netsnmp_container_table_handler_get succeeded");
            if (tc_h) {
                for (i = 0; i <= MAX_OID_LEN; i++)
                    long_oids[i] = 1;
                long_row.oids = long_oids;
                long_row.len = MAX_OID_LEN + 1;
                CONTAINER_INSERT(ctr, &long_row);

                memset(&table_info, 0, sizeof(table_info));
                table_info.colnum = 2;
                table_info.reg_info = &tabreg;
                memset(&reqinfo, 0, sizeof(reqinfo));
                reqinfo.requestvb = &vb;
                netsnmp_request_add_list_data(
                    &reqinfo, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                     &table_info, NULL));
                memset(&agtreq, 0, sizeof(agtreq));
                agtreq.mode = MODE_GETNEXT;
                reginfo.rootoid_len = 5;

                tc_h->access_method(tc_h, &reginfo, &agtreq, &reqinfo);
                OK(reqinfo.status == SNMP_ERR_GENERR,
                   "table_container _data_lookup rejects row->len > MAX_OID_LEN");
                netsnmp_free_request_data_sets(&reqinfo);

                CONTAINER_REMOVE(ctr, &long_row);
                long_row.len = MAX_OID_LEN - 5;
                CONTAINER_INSERT(ctr, &long_row);
                memset(&table_info, 0, sizeof(table_info));
                table_info.colnum = 2;
                table_info.reg_info = &tabreg;
                memset(&reqinfo, 0, sizeof(reqinfo));
                reqinfo.requestvb = &vb;
                netsnmp_request_add_list_data(
                    &reqinfo, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                     &table_info, NULL));
                reginfo.rootoid_len = 10;

                tc_h->access_method(tc_h, &reginfo, &agtreq, &reqinfo);
                OK(reqinfo.status == SNMP_ERR_GENERR,
                   "table_container _data_lookup rejects build_oid_from_index overflow");
                netsnmp_free_request_data_sets(&reqinfo);
                snmp_reset_var_buffers(&vb);
                CONTAINER_FREE(ctr);
                netsnmp_handler_free(tc_h);
            }
        }
#endif
    }

    /* #871: netsnmp_check_getnext_reply() bounds and NULL/clone checks */
    {
        oid req_oid[] = { 1, 3, 6, 1, 2, 1 };
        oid prefix_oid[MAX_OID_LEN];
        netsnmp_request_info reqinfo;
        netsnmp_variable_list reqvb, newvar, *outvar = NULL;
        long idx = 5;
        size_t i;

        for (i = 0; i < MAX_OID_LEN; i++)
            prefix_oid[i] = 2;

        memset(&reqinfo, 0, sizeof(reqinfo));
        memset(&reqvb, 0, sizeof(reqvb));
        memset(&newvar, 0, sizeof(newvar));
        reqinfo.requestvb = &reqvb;
        snmp_set_var_objid(&reqvb, req_oid, OID_LENGTH(req_oid));
        snmp_set_var_typed_value(&newvar, ASN_INTEGER, &idx, sizeof(idx));

        OK(netsnmp_check_getnext_reply(&reqinfo, prefix_oid, MAX_OID_LEN,
                                       &newvar, &outvar) == 0 &&
           outvar == NULL,
           "netsnmp_check_getnext_reply rejects overlong build_oid_noalloc");
        OK(netsnmp_check_getnext_reply(&reqinfo, NULL, 1, &newvar, &outvar) == 0,
           "netsnmp_check_getnext_reply rejects NULL prefix with non-zero len");
        OK(netsnmp_check_getnext_reply(&reqinfo, prefix_oid, 4,
                                       &newvar, &outvar) == 1 &&
           outvar != NULL && outvar->name_length == 5,
           "netsnmp_check_getnext_reply clones valid getnext reply");
        idx = 3;
        snmp_set_var_typed_value(&newvar, ASN_INTEGER, &idx, sizeof(idx));
        OK(netsnmp_check_getnext_reply(&reqinfo, prefix_oid, 4,
                                       &newvar, &outvar) == 1 &&
           outvar != NULL && outvar->name_length == 5 &&
           outvar->name[4] == 3,
           "netsnmp_check_getnext_reply replaces with better outvar >= prefix_len");
        req_oid[1] = 1;
        snmp_set_var_objid(&reqvb, req_oid, 2);
        prefix_oid[0] = 1;
        OK(netsnmp_check_getnext_reply(&reqinfo, prefix_oid, 6,
                                       &newvar, &outvar) == 1 &&
           outvar != NULL && outvar->name_length == 7,
           "netsnmp_check_getnext_reply handles outvar name_length < prefix_len");
        snmp_free_varbind(outvar);
        snmp_reset_var_buffers(&newvar);
        snmp_reset_var_buffers(&reqvb);
    }

#ifdef USING_HOST_DATA_ACCESS_SWRUN_MODULE
    /* #885: hrSWRunPerfMem scaling must not overflow signed 32-bit int */
    {
        OK(netsnmp_swrun_pages_to_kb(10, 4096) == 40,
           "netsnmp_swrun_pages_to_kb scales normal page count cleanly");
        OK(netsnmp_swrun_pages_to_kb(-1, 4096) == 0,
           "netsnmp_swrun_pages_to_kb clamps negative page count to 0");
        OK(netsnmp_swrun_pages_to_kb(0x40000000LL, 4096) == 2147483647,
           "netsnmp_swrun_pages_to_kb clamps overflowing 32-bit product");
    }
#endif

    snmp_shutdown("T129security");
    shutdown_agent();

#ifdef USING_IP_MIB_INETNETTOMEDIATABLE_INETNETTOMEDIATABLE_DATA_ACCESS_MODULE
    /* #917: ARP GC must tolerate NULL access/magic and NULL lifo container */
    {
        struct netsnmp_arp_access_s access;
        netsnmp_container dummy_container;

        inetNetToMediaTable_arp_gc(NULL);
        memset(&access, 0, sizeof(access));
        inetNetToMediaTable_arp_gc(&access);
        memset(&dummy_container, 0, sizeof(dummy_container));
        access.magic = &dummy_container;
        inetNetToMediaTable_arp_gc(&access);
        OK(1, "inetNetToMediaTable_arp_gc handles NULL lifo container safely");
    }
#endif

#if defined(linux) && defined(USING_MIBII_IPV6_MODULE) && \
    defined(HAVE_IF_NAMEINDEX)
    /* #894: linux_if_nameindex cleanup must tolerate NULL and sparse indices */
    {
        extern void
        netsnmp_ipv6_free_internal_nameindex(struct if_nameindex *, int);
        extern void netsnmp_ipv6_free_if_nameindex(struct if_nameindex *);
        extern struct if_nameindex *netsnmp_ipv6_read_if_nameindex(FILE *);
        struct if_nameindex *iflist;
        FILE *fp;
        struct if_nameindex *ifndx;

        netsnmp_ipv6_free_internal_nameindex(NULL, 5);
        iflist = calloc(6, sizeof(*iflist));
        OK(iflist != NULL, "calloc sparse if_nameindex array for maxidx test");
        if (iflist) {
            iflist[2].if_index = 2;
            iflist[2].if_name = strdup("eth2");
            iflist[5].if_index = 5;
            iflist[5].if_name = strdup("eth5");
            netsnmp_ipv6_free_internal_nameindex(iflist, 5);
        }
        OK(netsnmp_ipv6_read_if_nameindex(NULL) == NULL,
           "netsnmp_ipv6_read_if_nameindex rejects NULL FILE pointer");

        fp = tmpfile();
        OK(fp != NULL, "tmpfile created for netsnmp_ipv6_read_if_nameindex test");
        if (fp) {
            fputs("00000000000000000000000000000001 05 80 10 80 eth5\n"
                  "00000000000000000000000000000001 02 80 10 80 eth2\n"
                  "00000000000000000000000000000001 00 80 10 80 skip0\n"
                  "00000000000000000000000000000001 10001 80 10 80 skipbig\n",
                  fp);
            rewind(fp);
            ifndx = netsnmp_ipv6_read_if_nameindex(fp);
            fclose(fp);
            OK(ifndx != NULL &&
               ifndx[0].if_index == 2 && strcmp(ifndx[0].if_name, "eth2") == 0 &&
               ifndx[1].if_index == 5 && strcmp(ifndx[1].if_name, "eth5") == 0 &&
               ifndx[2].if_index == 0,
               "netsnmp_ipv6_read_if_nameindex parses bounded sparse indices");
            netsnmp_ipv6_free_if_nameindex(ifndx);
        }
    }
#endif

#ifdef USING_AGENT_NSMODULETABLE_MODULE
    /* #898: nsModuleTable must handle NULL context cache without crashing */
    {
        netsnmp_variable_list idx[3];
        void *loop_ctx = NULL, *data_ctx = NULL;

        memset(idx, 0, sizeof(idx));
        idx[0].next_variable = &idx[1];
        idx[1].next_variable = &idx[2];
        OK(nsModuleTable_get_first_data_point(&loop_ctx, &data_ctx,
                                              idx, NULL) == NULL &&
           loop_ctx == NULL,
           "nsModuleTable_get_first_data_point returns NULL on empty context cache");
        OK(nsModuleTable_get_next_data_point(&loop_ctx, &data_ctx,
                                             idx, NULL) == NULL,
           "nsModuleTable_get_next_data_point rejects NULL loop context");
        free(loop_ctx);
    }
#endif

    /* build_oid() rejects NULL outputs, overlong prefixes, and handles valid indexes */
    {
        oid             prefix[] = { 1, 3, 6 };
        oid            *out = NULL;
        size_t          out_len = 99;
        long            idx = 7;
        netsnmp_variable_list var;

        memset(&var, 0, sizeof(var));
        snmp_set_var_typed_value(&var, ASN_INTEGER, &idx, sizeof(idx));

        OK(build_oid(NULL, &out_len, prefix, OID_LENGTH(prefix), &var) ==
           SNMPERR_GENERR,
           "build_oid rejects NULL out pointer");
        OK(build_oid(&out, NULL, prefix, OID_LENGTH(prefix), &var) ==
           SNMPERR_GENERR,
           "build_oid rejects NULL out_len pointer");
        OK(build_oid(&out, &out_len, prefix, MAX_OID_LEN + 1, NULL) ==
           SNMPERR_GENERR && out == NULL && out_len == 0,
           "build_oid clears out_len on overlong prefix");
        {
            oid full_prefix[MAX_OID_LEN];

            memset(full_prefix, 0, sizeof(full_prefix));
            out = NULL;
            out_len = 55;
            OK(build_oid(&out, &out_len, full_prefix, MAX_OID_LEN, &var) ==
               SNMPERR_GENERR && out == NULL && out_len == 0,
               "build_oid clears out_len when build_oid_noalloc overflows");
        }
        out_len = 0;
        OK(build_oid(&out, &out_len, prefix, OID_LENGTH(prefix), &var) ==
           SNMPERR_SUCCESS && out != NULL && out_len == 4 && out[3] == 7,
           "build_oid constructs indexed OID accurately");
        free(out);
        snmp_reset_var_buffers(&var);
    }

    SOCK_CLEANUP;
