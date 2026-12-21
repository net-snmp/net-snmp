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
#include "struct.h"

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

    snmp_shutdown("T129security");
    shutdown_agent();
    SOCK_CLEANUP;
