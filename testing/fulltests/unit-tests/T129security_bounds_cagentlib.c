/* HEADER Testing MIB unload safety */

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

int
test_main(void)
{
    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T129security");
    init_snmp("T129security");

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
