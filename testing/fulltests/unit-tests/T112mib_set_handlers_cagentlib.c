/* HEADER Testing MIB SET handlers (Target, VACM, Notify, Extend, DisMan, UCD) */

#ifdef NETSNMP_NO_WRITE_SUPPORT
    printf("1..0 # skip write support disabled\n");
    __did_plan = 1;
    return 0;
#else
    int test_main(void);
    return test_main();
}

#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>
#include <net-snmp/agent/agent_module_config.h>
#include <net-snmp/agent/mib_modules.h>
#include <net-snmp/library/vacm.h>
#include "target/snmpTargetAddrEntry_data.h"
#include "target/snmpTargetParamsEntry_data.h"
#ifdef USING_TARGET_TARGET_MODULE
#include "target/target.h"
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
#include "notification/snmpNotifyFilterProfileTable_data.h"
#endif
#include "agent/extend.h"
#include "utilities/execute.h"
#include "ucd-snmp/pass_common.h"

#ifdef USING_IP_FORWARD_MIB_INETCIDRROUTETABLE_MODULE
#include "ip-forward-mib/inetCidrRouteTable/inetCidrRouteTable.h"
#include "ip-forward-mib/inetCidrRouteTable/inetCidrRouteTable_interface.h"
#endif

#ifdef USING_IP_MIB_INETNETTOMEDIATABLE_MODULE
#include "ip-mib/inetNetToMediaTable/inetNetToMediaTable.h"
#include "ip-mib/inetNetToMediaTable/inetNetToMediaTable_interface.h"
#endif
#ifdef USING_IP_MIB_IPADDRESSTABLE_MODULE
#include "ip-mib/ipAddressTable/ipAddressTable.h"
#include "ip-mib/ipAddressTable/ipAddressTable_interface.h"
#endif

/* Target MIB WriteMethods */
extern WriteMethod write_snmpTargetAddrTDomain;
extern WriteMethod write_snmpTargetAddrTAddress;
extern WriteMethod write_snmpTargetAddrTimeout;
extern WriteMethod write_snmpTargetAddrRowStatus;
extern WriteMethod write_snmpTargetParamsMPModel;
extern WriteMethod write_snmpTargetParamsRowStatus;

/* VACM MIB WriteMethods */
extern WriteMethod write_vacmGroupName;
extern WriteMethod write_vacmSecurityToGroupStorageType;
extern WriteMethod write_vacmSecurityToGroupStatus;
extern WriteMethod write_vacmViewMask;
extern WriteMethod write_vacmViewType;
extern WriteMethod write_vacmViewStorageType;
extern WriteMethod write_vacmViewStatus;

/* Notification MIB WriteMethods */
extern WriteMethod write_snmpNotifyTag;
extern WriteMethod write_snmpNotifyRowStatus;
extern WriteMethod write_snmpNotifyFilterProfileName;
extern WriteMethod write_snmpNotifyFilterProfileStorType;
extern WriteMethod write_snmpNotifyFilterProfileRowStatus;
extern void        set_current_agent_session(netsnmp_agent_session *asp);

/* Extend and Logging handlers */
extern Netsnmp_Node_Handler handle_nsExtendConfigTable;
extern Netsnmp_Node_Handler handle_nsLoggingTable;

/* DisMan handlers and WriteMethods */
extern Netsnmp_Node_Handler mteEventTable_handler;
extern Netsnmp_Node_Handler mteObjectsTable_handler;
extern Netsnmp_Node_Handler mteTriggerTable_handler;
extern Netsnmp_Node_Handler expObjectTable_handler;
extern Netsnmp_Node_Handler schedTable_handler;
extern WriteMethod write_pingCtlRowStatus;
#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
#include "header_complex.h"
#include "disman/nslookup/lookupCtlTable.h"
#include "disman/nslookup/lookupResultsTable.h"
extern int      lookupResultsTable_add(struct lookupTable_data *thedata);
#endif
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
#include "header_complex.h"
#include "disman/ping/pingCtlTable.h"
extern void     init_resultsTable(struct pingCtlTable_data *item);
extern int      pingProbeHistoryTable_add(
    struct pingProbeHistoryTable_data *thedata);
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
#include "header_complex.h"
#include "disman/traceroute/traceRouteCtlTable.h"
#include "disman/traceroute/traceRouteResultsTable.h"
extern int      traceRouteResultsTable_add(
    struct traceRouteCtlTable_data *thedata);
extern int      traceRouteProbeHistoryTable_add(
    struct traceRouteProbeHistoryTable_data *thedata);
extern int      traceRouteHopsTable_add(
    struct traceRouteHopsTable_data *thedata);
#endif

#if defined(USING_SNMP_USM_DH_OBJECTS_MIB_USMDHUSERKEYTABLE_MODULE) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
#include "snmp-usm-dh-objects-mib/usmDHUserKeyTable/usmDHUserKeyTable.h"
#endif


/* UCD-SNMP config parsers */
extern void execfix_parse_config(const char *token, char *cptr);
extern void procfix_parse_config(const char *token, char *cptr);
extern void init_expExpressionTable(void);
extern void shutdown_expExpressionTable(void);
extern void init_dlmod(void);
extern void shutdown_dlmod(void);

int
test_main(void)
{
SOCK_STARTUP;

setenv("SNMPDLMODPATH", "/nonexistent_dir1:/nonexistent_dir2", 1);
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                       NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
init_agent("snmpd");
#ifdef USING_AGENT_EXTEND_MODULE
init_extend();
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE
init_expExpressionTable();
#endif
#ifdef USING_UCD_SNMP_DLMOD_MODULE
init_dlmod();
#endif
init_snmp("snmpd");

/*
 * 1. Target MIB tests (commit 373866795a6c)
 */
#if defined(USING_TARGET_SNMPTARGETADDRENTRY_MODULE) && defined(USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE)
{
    /* snmpTargetAddrEntry: .1.3.6.1.6.3.12.1.2.1.<col>.<name> */
    oid addr_oid[] = { 1, 3, 6, 1, 6, 3, 12, 1, 2, 1, 9, 't', '1' };
    size_t addr_oid_len = OID_LENGTH(addr_oid);
    /* snmpTargetParamsEntry: .1.3.6.1.6.3.12.1.3.1.<col>.<name> */
    oid params_oid[] = { 1, 3, 6, 1, 6, 3, 12, 1, 3, 1, 7, 'p', '1' };
    size_t params_oid_len = OID_LENGTH(params_oid);
    long val;
    int rc;
    struct targetAddrTable_struct *addr_entry;
    struct targetParamTable_struct *param_entry;

    /* 1a. write_snmpTargetAddrTDomain zero/unaligned length & TAddress NULL -> WRONGLENGTH */
    addr_oid[10] = 2; /* snmpTargetAddrTDomain */
    rc = write_snmpTargetAddrTDomain(RESERVE1, NULL, ASN_OBJECT_ID, 0,
                                     NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpTargetAddrTDomain rejects zero var_val_len with WRONGLENGTH");
    rc = write_snmpTargetAddrTDomain(RESERVE1, NULL, ASN_OBJECT_ID, 3,
                                     NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpTargetAddrTDomain rejects unaligned var_val_len with WRONGLENGTH");

    addr_oid[10] = 3; /* snmpTargetAddrTAddress */
    rc = write_snmpTargetAddrTAddress(RESERVE1, NULL, ASN_OCTET_STR, 0,
                                      NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpTargetAddrTAddress rejects NULL var_val with WRONGLENGTH");

    /* 1b. write_snmpTargetAddrRowStatus with wrong length -> WRONGLENGTH */
    addr_oid[10] = 9; /* snmpTargetAddrRowStatus */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetAddrRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                       2, NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpTargetAddrRowStatus rejects wrong var_val_len");

    /* 1c. Row creation RESERVE1 -> UNDO cleans up newly created row */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetAddrRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                       sizeof(val), NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_addrForName2("t1", 2) != NULL,
       "write_snmpTargetAddrRowStatus RESERVE1 creates row t1");
    rc = write_snmpTargetAddrRowStatus(UNDO, (u_char *)&val, ASN_INTEGER,
                                       sizeof(val), NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_addrForName2("t1", 2) == NULL,
       "write_snmpTargetAddrRowStatus UNDO removes uncommitted row t1");

    /* 1d. Create row (RESERVE1 -> ACTION -> COMMIT), test TAddress UNDO, then DESTROY */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetAddrRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                       sizeof(val), NULL, addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrRowStatus(ACTION, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrRowStatus(COMMIT, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, addr_oid, addr_oid_len);
    addr_entry = get_addrForName2("t1", 2);
    OK(rc == SNMP_ERR_NOERROR && addr_entry != NULL,
       "write_snmpTargetAddrRowStatus COMMIT creates row t1");

    addr_oid[10] = 3; /* snmpTargetAddrTAddress */
    rc = write_snmpTargetAddrTAddress(RESERVE1, (u_char *)"127.0.0.1",
                                      ASN_OCTET_STR, 9, NULL,
                                      addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrTAddress(RESERVE2, (u_char *)"127.0.0.1",
                                       ASN_OCTET_STR, 9, NULL,
                                       addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrTAddress(UNDO, (u_char *)"127.0.0.1",
                                       ASN_OCTET_STR, 9, NULL,
                                       addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_NOERROR && addr_entry->tAddress == NULL,
       "write_snmpTargetAddrTAddress UNDO restores NULL tAddress without leak");

    addr_oid[10] = 9; /* snmpTargetAddrRowStatus */
    val = RS_DESTROY;
    rc = write_snmpTargetAddrRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                       sizeof(val), NULL, addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrRowStatus(ACTION, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, addr_oid, addr_oid_len);
    rc |= write_snmpTargetAddrRowStatus(COMMIT, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, addr_oid, addr_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_addrForName2("t1", 2) == NULL,
       "write_snmpTargetAddrRowStatus RS_DESTROY deletes row t1");

    /* 1e. write_snmpTargetParamsRowStatus wrong length -> WRONGLENGTH */
    params_oid[10] = 7; /* snmpTargetParamsRowStatus */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetParamsRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                         2, NULL, params_oid, params_oid_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpTargetParamsRowStatus rejects wrong var_val_len");

    /* 1f. Params row creation RESERVE1 -> UNDO cleans up row */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetParamsRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                         sizeof(val), NULL, params_oid, params_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_paramEntry2("p1", 2) != NULL,
       "write_snmpTargetParamsRowStatus RESERVE1 creates row p1");
    rc = write_snmpTargetParamsRowStatus(UNDO, (u_char *)&val, ASN_INTEGER,
                                         sizeof(val), NULL, params_oid, params_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_paramEntry2("p1", 2) == NULL,
       "write_snmpTargetParamsRowStatus UNDO removes uncommitted row p1");

    /* 1g. Create params row, test MPModel UNDO, then DESTROY */
    val = RS_CREATEANDWAIT;
    rc = write_snmpTargetParamsRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                         sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsRowStatus(ACTION, (u_char *)&val, ASN_INTEGER,
                                          sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsRowStatus(COMMIT, (u_char *)&val, ASN_INTEGER,
                                          sizeof(val), NULL, params_oid, params_oid_len);
    param_entry = get_paramEntry2("p1", 2);
    OK(rc == SNMP_ERR_NOERROR && param_entry != NULL,
       "write_snmpTargetParamsRowStatus COMMIT creates row p1");

    params_oid[10] = 2; /* snmpTargetParamsMPModel */
    val = 3;
    rc = write_snmpTargetParamsMPModel(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                       sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsMPModel(RESERVE2, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsMPModel(UNDO, (u_char *)&val, ASN_INTEGER,
                                        sizeof(val), NULL, params_oid, params_oid_len);
    OK(rc == SNMP_ERR_NOERROR && param_entry->mpModel == -1,
       "write_snmpTargetParamsMPModel UNDO restores original mpModel");

    params_oid[10] = 7; /* snmpTargetParamsRowStatus */
    val = RS_DESTROY;
    rc = write_snmpTargetParamsRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                         sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsRowStatus(ACTION, (u_char *)&val, ASN_INTEGER,
                                          sizeof(val), NULL, params_oid, params_oid_len);
    rc |= write_snmpTargetParamsRowStatus(COMMIT, (u_char *)&val, ASN_INTEGER,
                                          sizeof(val), NULL, params_oid, params_oid_len);
    OK(rc == SNMP_ERR_NOERROR && get_paramEntry2("p1", 2) == NULL,
       "write_snmpTargetParamsRowStatus RS_DESTROY deletes row p1");

#if defined(USING_TARGET_TARGET_MODULE) && !defined(NETSNMP_DISABLE_SNMPV2C) && \
    defined(NETSNMP_TRANSPORT_UDP_DOMAIN)
    /* #884: get_target_sessions() must not overflow timeout * 10000 */
    {
        struct targetAddrTable_struct *t884;
        struct targetParamTable_struct *p884;
        netsnmp_session *sess;
        u_char taddr[6] = { 127, 0, 0, 1, 0, 162 };

        t884 = snmpTargetAddrTable_create();
        p884 = snmpTargetParamTable_create();
        OK(t884 != NULL && p884 != NULL,
           "allocated target entries for timeout overflow test (#884)");
        if (t884 && p884) {
            SNMP_FREE(t884->nameData);
            t884->nameData = strdup("t884");
            t884->nameLen = 4;
            memcpy(t884->tDomain, netsnmpUDPDomain,
                   netsnmpUDPDomain_len * sizeof(oid));
            t884->tDomainLen = netsnmpUDPDomain_len;
            SNMP_FREE(t884->tAddress);
            t884->tAddress = malloc(sizeof(taddr));
            memcpy(t884->tAddress, taddr, sizeof(taddr));
            t884->tAddressLen = sizeof(taddr);
            t884->timeout = 2147483647;
            t884->retryCount = 1;
            SNMP_FREE(t884->tagListData);
            t884->tagListData = strdup("tag884");
            t884->tagListLen = 6;
            SNMP_FREE(t884->paramsData);
            t884->paramsData = strdup("p884");
            t884->paramsLen = 4;
            t884->storageType = ST_VOLATILE;
            t884->rowStatus = RS_ACTIVE;
            snmpTargetAddrTable_add(t884);

            SNMP_FREE(p884->paramNameData);
            p884->paramNameData = strdup("p884");
            p884->paramNameLen = 4;
            p884->mpModel = SNMP_VERSION_2c;
            p884->secModel = SNMP_SEC_MODEL_SNMPv2c;
            SNMP_FREE(p884->secNameData);
            p884->secNameData = strdup("pub");
            p884->secNameLen = 3;
            p884->secLevel = SNMP_SEC_LEVEL_NOAUTH;
            p884->storageType = ST_VOLATILE;
            p884->rowStatus = RS_ACTIVE;
            snmpTargetParamTable_add(p884);

            sess = get_target_sessions(t884->tagListData, NULL, NULL);
            {
#if LONG_MAX / 10000L >= 2147483647L
                long expected_timeout = 2147483647L * 10000L;
#else
                long expected_timeout = LONG_MAX;
#endif
                OK(sess != NULL && sess->timeout == expected_timeout,
                   "get_target_sessions scales or clamps max int timeout without overflow");
            }
            t884->close_sess = 1;
            snmpTargetAddrTable_remove(t884);
            snmpTargetParamTable_remove(p884);
        } else {
            if (t884)
                snmpTargetAddrTable_dispose(t884);
            if (p884)
                snmpTargetParamTable_dispose(p884);
        }
    }
#endif
}
#endif

/*
 * 2. VACM MIB tests (commit 52e0f6a7f56b)
 */
#ifdef USING_MIBII_VACM_VARS_MODULE
{
    /* vacmSecurityToGroupEntry: .1.3.6.1.6.3.16.1.2.1.<col>.<model>.<len>.<name> */
    oid sec2grp_oid[] = { 1, 3, 6, 1, 6, 3, 16, 1, 2, 1, 3, 3, 2, 'u', '1' };
    size_t sec2grp_len = OID_LENGTH(sec2grp_oid);
    /* vacmViewTreeFamilyEntry: .1.3.6.1.6.3.16.1.5.2.1.<col>.<vlen>.<vname>.<slen>.<subtree> */
    oid view_oid[] = { 1, 3, 6, 1, 6, 3, 16, 1, 5, 2, 1, 6, 2, 'v', '1', 2, 1, 3 };
    size_t view_len = OID_LENGTH(view_oid);
    long val;
    int rc;
    struct vacm_groupEntry *ge;
    struct vacm_viewEntry *ve;
    oid subtree_oid[] = { 1, 3 };

    /* 2a. StorageType / ViewType wrong length checks */
    val = SNMP_STORAGE_NONVOLATILE;
    rc = write_vacmSecurityToGroupStorageType(RESERVE1, (u_char *)&val,
                                              ASN_INTEGER, 2, NULL,
                                              sec2grp_oid, sec2grp_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_vacmSecurityToGroupStorageType rejects wrong var_val_len");

    rc = write_vacmViewStorageType(RESERVE1, (u_char *)&val, ASN_INTEGER, 2,
                                   NULL, view_oid, view_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_vacmViewStorageType rejects wrong var_val_len");

    rc = write_vacmViewType(RESERVE1, (u_char *)&val, ASN_INTEGER, 2,
                            NULL, view_oid, view_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_vacmViewType rejects wrong var_val_len");

    /* 2b. write_vacmGroupName RESERVE1 -> RESERVE2 -> UNDO rolls back groupName */
    ge = vacm_createGroupEntry(3, "u1");
    OK(ge != NULL, "vacm_createGroupEntry created group entry for u1");
    if (ge) {
        strcpy(ge->groupName, "orig");
        ge->status = RS_ACTIVE;
        rc = write_vacmGroupName(RESERVE1, (u_char *)"newg", ASN_OCTET_STR, 4,
                                 NULL, sec2grp_oid, sec2grp_len);
        rc |= write_vacmGroupName(RESERVE2, (u_char *)"newg", ASN_OCTET_STR, 4,
                                  NULL, sec2grp_oid, sec2grp_len);
        OK(rc == SNMP_ERR_NOERROR && strcmp(ge->groupName, "newg") == 0,
           "write_vacmGroupName RESERVE2 updates groupName to newg");
        rc = write_vacmGroupName(UNDO, (u_char *)"newg", ASN_OCTET_STR, 4,
                                 NULL, sec2grp_oid, sec2grp_len);
        OK(rc == SNMP_ERR_NOERROR && strcmp(ge->groupName, "orig") == 0,
           "write_vacmGroupName UNDO restores original groupName");
    }
    vacm_destroyAllGroupEntries();

    /* 2c. Create view entry via write_vacmViewStatus, test Mask & Type UNDO */
    view_oid[11] = 6; /* vacmViewTreeFamilyStatus */
    val = RS_CREATEANDWAIT;
    rc = write_vacmViewStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                              sizeof(val), NULL, view_oid, view_len);
    rc |= write_vacmViewStatus(ACTION, (u_char *)&val, ASN_INTEGER,
                               sizeof(val), NULL, view_oid, view_len);
    rc |= write_vacmViewStatus(COMMIT, (u_char *)&val, ASN_INTEGER,
                               sizeof(val), NULL, view_oid, view_len);
    ve = vacm_getViewEntry("v1", subtree_oid, OID_LENGTH(subtree_oid),
                           VACM_MODE_IGNORE_MASK);
    OK(rc == SNMP_ERR_NOERROR && ve != NULL,
       "write_vacmViewStatus COMMIT creates view v1");

    if (ve) {
        u_char new_mask[] = { 0xff };
        view_oid[11] = 3; /* vacmViewTreeFamilyMask */
        rc = write_vacmViewMask(RESERVE1, new_mask, ASN_OCTET_STR, 1,
                                NULL, view_oid, view_len);
        rc |= write_vacmViewMask(RESERVE2, new_mask, ASN_OCTET_STR, 1,
                                 NULL, view_oid, view_len);
        OK(rc == SNMP_ERR_NOERROR && ve->viewMaskLen == 1 &&
           ve->viewMask[0] == 0xff,
           "write_vacmViewMask RESERVE2 sets new mask");
        rc = write_vacmViewMask(UNDO, new_mask, ASN_OCTET_STR, 1,
                                NULL, view_oid, view_len);
        OK(rc == SNMP_ERR_NOERROR && ve->viewMaskLen == 0,
           "write_vacmViewMask UNDO restores original empty mask");

        view_oid[11] = 4; /* vacmViewTreeFamilyType */
        val = SNMP_VIEW_EXCLUDED;
        rc = write_vacmViewType(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                sizeof(val), NULL, view_oid, view_len);
        rc |= write_vacmViewType(RESERVE2, (u_char *)&val, ASN_INTEGER,
                                 sizeof(val), NULL, view_oid, view_len);
        OK(rc == SNMP_ERR_NOERROR && ve->viewType == SNMP_VIEW_EXCLUDED,
           "write_vacmViewType RESERVE2 updates viewType");
        rc = write_vacmViewType(UNDO, (u_char *)&val, ASN_INTEGER,
                                sizeof(val), NULL, view_oid, view_len);
        OK(rc == SNMP_ERR_NOERROR && ve->viewType == SNMP_VIEW_INCLUDED,
           "write_vacmViewType UNDO restores original viewType");
    }
    vacm_destroyAllViewEntries();
}
#endif

/*
 * 3. Notification MIB tests (commit 2d9a2ff73e39)
 */
#if defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_MODULE) && defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_MODULE)
{
    /* snmpNotifyEntry: .1.3.6.1.6.3.13.1.1.1.<col>.<name> */
    oid notify_oid[] = { 1, 3, 6, 1, 6, 3, 13, 1, 1, 1, 5, 'n', '1' };
    size_t notify_len = OID_LENGTH(notify_oid);
    /* snmpNotifyFilterProfileEntry: .1.3.6.1.6.3.13.1.2.1.<col>.<paramsName> */
    oid prof_oid[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 3, 'f', '1' };
    size_t prof_len = OID_LENGTH(prof_oid);
    long val;
    int rc;

    /* 3a. write_snmpNotifyRowStatus NULL and wrong length checks */
    rc = write_snmpNotifyRowStatus(RESERVE1, NULL, ASN_INTEGER, 0,
                                   NULL, notify_oid, notify_len);
    OK(rc == SNMP_ERR_WRONGTYPE,
       "write_snmpNotifyRowStatus rejects NULL var_val");

    val = RS_CREATEANDWAIT;
    rc = write_snmpNotifyRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER, 2,
                                   NULL, notify_oid, notify_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpNotifyRowStatus rejects wrong var_val_len");

    /* 3b. Row creation RESERVE1 + Tag RESERVE2 + FREE cleans up StorageNew & undo_buf */
    val = RS_CREATEANDWAIT;
    rc = write_snmpNotifyRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                   sizeof(val), NULL, notify_oid, notify_len);
    rc |= write_snmpNotifyTag(RESERVE1, (u_char *)"tag1", ASN_OCTET_STR, 4,
                              NULL, notify_oid, notify_len);
    rc |= write_snmpNotifyTag(RESERVE2, (u_char *)"tag1", ASN_OCTET_STR, 4,
                              NULL, notify_oid, notify_len);
    rc |= write_snmpNotifyTag(FREE, (u_char *)"tag1", ASN_OCTET_STR, 4,
                              NULL, notify_oid, notify_len);
    rc |= write_snmpNotifyRowStatus(FREE, (u_char *)&val, ASN_INTEGER,
                                    sizeof(val), NULL, notify_oid, notify_len);
    OK(rc == SNMP_ERR_NOERROR,
       "write_snmpNotifyRowStatus and write_snmpNotifyTag FREE clean up StorageNew without leak");

    /* 3c. write_snmpNotifyFilterProfileRowStatus wrong length + FREE cleanup */
    rc = write_snmpNotifyFilterProfileRowStatus(RESERVE1, (u_char *)&val,
                                                ASN_INTEGER, 2, NULL,
                                                prof_oid, prof_len);
    OK(rc == SNMP_ERR_WRONGLENGTH,
       "write_snmpNotifyFilterProfileRowStatus rejects wrong var_val_len");

    rc = write_snmpNotifyFilterProfileRowStatus(RESERVE1, (u_char *)&val,
                                                ASN_INTEGER, sizeof(val), NULL,
                                                prof_oid, prof_len);
    rc |= write_snmpNotifyFilterProfileName(RESERVE1, (u_char *)"prof1",
                                            ASN_OCTET_STR, 5, NULL,
                                            prof_oid, prof_len);
    rc |= write_snmpNotifyFilterProfileName(RESERVE2, (u_char *)"prof1",
                                             ASN_OCTET_STR, 5, NULL,
                                             prof_oid, prof_len);
    rc |= write_snmpNotifyFilterProfileName(FREE, (u_char *)"prof1",
                                             ASN_OCTET_STR, 5, NULL,
                                             prof_oid, prof_len);
    rc |= write_snmpNotifyFilterProfileRowStatus(FREE, (u_char *)&val,
                                                 ASN_INTEGER, sizeof(val), NULL,
                                                 prof_oid, prof_len);
    OK(rc == SNMP_ERR_NOERROR,
       "write_snmpNotifyFilterProfileRowStatus and Name FREE clean up StorageNew without leak");
    /* 3d. snmpNotifyFilterProfileTable RS_DESTROY+sibling & multi-row SET */
    {
        extern struct snmpNotifyFilterProfileTable_data *
        snmpNotifyFilterProfileTable_find(const char *name, size_t len);
        struct snmpNotifyFilterProfileTable_data *fp1, *fp2;
        oid prof_name[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 1, 'f', '1' };
        oid prof_st[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 2, 'f', '1' };
        oid prof_rs2[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 3, 'f', '2' };
        oid prof_nm2[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 1, 'f', '2' };
        oid prof_st2[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 2, 'f', '2' };
        oid prof_rs3[] = { 1, 3, 6, 1, 6, 3, 13, 1, 2, 1, 3, 'f', '3' };
        netsnmp_agent_session asp;
        netsnmp_agent_request_info ainfo;
        long val_cw = RS_CREATEANDWAIT;
        long val_del = RS_DESTROY;
        long st_other = SNMP_STORAGE_OTHER;
        long st_vol = SNMP_STORAGE_VOLATILE;
        size_t pname_len = sizeof(prof_name) / sizeof(oid);
        size_t pst_len = sizeof(prof_st) / sizeof(oid);
        size_t prs2_len = sizeof(prof_rs2) / sizeof(oid);
        size_t pnm2_len = sizeof(prof_nm2) / sizeof(oid);
        size_t pst2_len = sizeof(prof_st2) / sizeof(oid);
        size_t prs3_len = sizeof(prof_rs3) / sizeof(oid);

        memset(&asp, 0, sizeof(asp));
        memset(&ainfo, 0, sizeof(ainfo));
        asp.reqinfo = &ainfo;
        set_current_agent_session(&asp);

        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE1, (u_char *)"prof1", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE2, (u_char *)"prof1", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            ACTION, (u_char *)"prof1", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            COMMIT, (u_char *)"prof1", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;
        OK(rc == SNMP_ERR_NOERROR,
           "created snmpNotifyFilterProfileTable row f1");

        /* Multi-row RS_CREATEANDWAIT(f2)+RS_DESTROY(f1) -> UNDO keeps f1 */
        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE1, (u_char *)"prof2m", ASN_OCTET_STR, 6,
            NULL, prof_nm2, pnm2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE2, (u_char *)"prof2m", ASN_OCTET_STR, 6,
            NULL, prof_nm2, pnm2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileName(
            ACTION, (u_char *)"prof2m", ASN_OCTET_STR, 6,
            NULL, prof_nm2, pnm2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            UNDO, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileName(
            UNDO, (u_char *)"prof2m", ASN_OCTET_STR, 6,
            NULL, prof_nm2, pnm2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;
        OK(rc == SNMP_ERR_NOERROR &&
           snmpNotifyFilterProfileTable_find("f1", 2) != NULL &&
           snmpNotifyFilterProfileTable_find("f2", 2) == NULL,
           "snmpNotifyFilterProfileTable CREATE+DESTROY multi-row UNDO succeeds");

        /* Multi-row CREATEANDWAIT(f2)+CREATEANDWAIT(f3) COMMIT + cleanup */
        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, prof_rs3, prs3_len);
        OK(rc == SNMP_ERR_NOERROR &&
           snmpNotifyFilterProfileTable_find("f2", 2) != NULL &&
           snmpNotifyFilterProfileTable_find("f3", 2) != NULL,
           "snmpNotifyFilterProfileTable multi-row CREATEANDWAIT COMMIT creates both rows");

        /* Multi-row StorType ACTION + UNDO preserves distinct rows */
        rc = write_snmpNotifyFilterProfileStorType(
            RESERVE1, (u_char *)&st_other, ASN_INTEGER, sizeof(st_other),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE2, (u_char *)&st_other, ASN_INTEGER, sizeof(st_other),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            ACTION, (u_char *)&st_other, ASN_INTEGER, sizeof(st_other),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            COMMIT, (u_char *)&st_other, ASN_INTEGER, sizeof(st_other),
            NULL, prof_st, pst_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;

        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE1, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE1, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st2, pst2_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE2, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE2, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st2, pst2_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            ACTION, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            ACTION, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st2, pst2_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            UNDO, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            UNDO, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st2, pst2_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;
        fp1 = snmpNotifyFilterProfileTable_find("f1", 2);
        fp2 = snmpNotifyFilterProfileTable_find("f2", 2);
        OK(rc == SNMP_ERR_NOERROR && fp1 != NULL && fp2 != NULL &&
           fp1->snmpNotifyFilterProfileStorType == ST_OTHER &&
           fp2->snmpNotifyFilterProfileStorType == ST_NONVOLATILE,
           "write_snmpNotifyFilterProfileStorType multi-row UNDO preserves values");

        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs3, prs3_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs2, prs2_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_rs3, prs3_len);
        OK(rc == SNMP_ERR_NOERROR,
           "cleaned up multi-row created snmpNotifyFilterProfileTable rows");

        /* RS_DESTROY (VB0) + Name (VB1) -> UNDO must preserve row and Name */
        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE1, (u_char *)"prof2", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE2, (u_char *)"prof2", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            ACTION, (u_char *)"prof2", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            UNDO, (u_char *)"prof2", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;
        OK(rc == SNMP_ERR_NOERROR,
           "snmpNotifyFilterProfileTable RS_DESTROY+Name UNDO preserves row");

        /* RS_DESTROY (VB0) + Name (VB1) + StorType (VB2) -> COMMIT succeeds */
        rc = write_snmpNotifyFilterProfileRowStatus(
            RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE1, (u_char *)"prof3", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE1, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            RESERVE2, (u_char *)"prof3", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            RESERVE2, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            ACTION, (u_char *)"prof3", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            ACTION, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        rc |= write_snmpNotifyFilterProfileRowStatus(
            COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
            NULL, prof_oid, prof_len);
        rc |= write_snmpNotifyFilterProfileName(
            COMMIT, (u_char *)"prof3", ASN_OCTET_STR, 5,
            NULL, prof_name, pname_len);
        rc |= write_snmpNotifyFilterProfileStorType(
            COMMIT, (u_char *)&st_vol, ASN_INTEGER, sizeof(st_vol),
            NULL, prof_st, pst_len);
        netsnmp_free_all_list_data(ainfo.agent_data);
        ainfo.agent_data = NULL;
        set_current_agent_session(NULL);
        OK(rc == SNMP_ERR_NOERROR,
           "snmpNotifyFilterProfileTable RS_DESTROY+Name+StorType COMMIT cleans up");
    }
}
#endif

/*
 * 4. Extend & Logging MIB tests (commits 21acfe772704, be8bf903d25e)
 */
#if defined(USING_AGENT_EXTEND_MODULE) && defined(USING_AGENT_NSLOGGING_MODULE)
{
    netsnmp_mib_handler *handler;
    netsnmp_handler_registration *reginfo;
    netsnmp_agent_request_info *reqinfo;
    netsnmp_request_info *req1;
    netsnmp_table_request_info *tinfo1;
    netsnmp_variable_list vb1;
    int rc;
#if ENABLE_EXTEND_WRITE_ACCESS
    /*
     * The nsExtendConfigTable SET tests require write access to the
     * extend MIB. See also ENABLE_EXTEND_WRITE_ACCESS in agent/extend.h.
     */
    oid ext_oid1[] = { 1, 3, 6, 1, 4, 1, 8072, 1, 3, 2, 2, 1, 21, 4, 'e', 'x', 't', '1' };
    oid ext_oid2[] = { 1, 3, 6, 1, 4, 1, 8072, 1, 3, 2, 2, 1, 3, 4, 'e', 'x', 't', '1' };
    netsnmp_request_info *req2;
    netsnmp_table_request_info *tinfo2;
    netsnmp_table_data *td;
    netsnmp_variable_list vb2;
    long status_val = RS_CREATEANDWAIT;

    handler = netsnmp_create_handler("nsExtendConfigTable",
                                     handle_nsExtendConfigTable);
    reginfo = netsnmp_handler_registration_create("nsExtendConfigTable", handler,
                                                  ext_oid1, 11,
                                                  HANDLER_CAN_RWRITE);
    td = netsnmp_create_table_data("nsExtendConfigTable");
    handler->myvoid = td;

    memset(&vb1, 0, sizeof(vb1));
    snmp_set_var_objid(&vb1, ext_oid1, OID_LENGTH(ext_oid1));
    snmp_set_var_typed_value(&vb1, ASN_INTEGER, &status_val, sizeof(status_val));

    memset(&vb2, 0, sizeof(vb2));
    snmp_set_var_objid(&vb2, ext_oid2, OID_LENGTH(ext_oid2));
    snmp_set_var_typed_value(&vb2, ASN_OCTET_STR, "-l", 2);
    vb1.next_variable = &vb2;

    reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
    req1 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
    req2 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
    req1->requestvb = &vb1;
    req1->next = req2;
    req2->requestvb = &vb2;
    req2->prev = req1;

    tinfo1 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
    tinfo1->colnum = 21; /* COLUMN_EXTCFG_STATUS */
    snmp_varlist_add_variable(&tinfo1->indexes, NULL, 0, ASN_OCTET_STR, "ext1", 4);
    netsnmp_request_add_list_data(req1,
        netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo1, NULL));

    tinfo2 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
    tinfo2->colnum = 3; /* COLUMN_EXTCFG_ARGS */
    snmp_varlist_add_variable(&tinfo2->indexes, NULL, 0, ASN_OCTET_STR, "ext1", 4);
    netsnmp_request_add_list_data(req2,
        netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo2, NULL));

    reqinfo->mode = MODE_SET_RESERVE1;
    rc = handle_nsExtendConfigTable(handler, reginfo, reqinfo, req1);
    reqinfo->mode = MODE_SET_RESERVE2;
    rc |= handle_nsExtendConfigTable(handler, reginfo, reqinfo, req1);
    OK(rc == SNMP_ERR_NOERROR &&
       netsnmp_extract_table_row(req1) != NULL &&
       netsnmp_extract_table_row(req2) != NULL,
       "handle_nsExtendConfigTable RESERVE2 creates row and links into sibling request");

    reqinfo->mode = MODE_SET_ACTION;
    rc = handle_nsExtendConfigTable(handler, reginfo, reqinfo, req1);
    reqinfo->mode = MODE_SET_UNDO;
    rc |= handle_nsExtendConfigTable(handler, reginfo, reqinfo, req1);
    OK(rc == SNMP_ERR_NOERROR &&
       netsnmp_extract_table_row(req1) == NULL &&
       netsnmp_extract_table_row(req2) == NULL,
       "handle_nsExtendConfigTable UNDO clears row from all sibling requests without use-after-free");

    snmp_free_varbind(tinfo1->indexes);
    SNMP_FREE(tinfo1);
    snmp_free_varbind(tinfo2->indexes);
    SNMP_FREE(tinfo2);
    netsnmp_free_request_data_sets(req1);
    netsnmp_free_request_data_sets(req2);
    SNMP_FREE(req1);
    SNMP_FREE(req2);
    SNMP_FREE(reqinfo);
    vb1.next_variable = NULL;
    snmp_reset_var_buffers(&vb1);
    snmp_reset_var_buffers(&vb2);
    netsnmp_table_data_delete_table(td);
    handler->myvoid = NULL;
    netsnmp_handler_registration_free(reginfo);
#else /* ENABLE_EXTEND_WRITE_ACCESS */
    {
        /* nsExtendStatus column of nsExtendConfigTable */
        oid cfg_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 1, 3, 2, 2, 1, 21 };
        netsnmp_subtree *st;

        st = netsnmp_subtree_find(cfg_oid, OID_LENGTH(cfg_oid), NULL, "");
        OK(st && st->reginfo && !(st->reginfo->modes & HANDLER_CAN_SET),
           "nsExtendConfigTable is read-only if write access is disabled");
    }
#ifndef USING_UCD_SNMP_EXTENSIBLE_MODULE
    {
        /* errorFix column of the old-style UCD-SNMP-MIB extTable */
        oid fix_oid[] = { 1, 3, 6, 1, 4, 1, 2021, 8, 1, 102 };
        netsnmp_subtree *st;

        st = netsnmp_subtree_find(fix_oid, OID_LENGTH(fix_oid), NULL, "");
        OK(st && st->reginfo && !(st->reginfo->modes & HANDLER_CAN_SET),
           "errorFix is read-only if write access is disabled");
    }
#endif
#endif /* ENABLE_EXTEND_WRITE_ACCESS */

    /* 4b. handle_nsLoggingTable: RS_DESTROY on a non-existent row (logh == NULL) */
    {
        oid log_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 1, 7, 2, 1, 5, 7, 4, 'f', 'a', 'k', 'e' };
        long destroy_val = RS_DESTROY;

        handler = netsnmp_create_handler("nsLoggingTable", handle_nsLoggingTable);
        reginfo = netsnmp_handler_registration_create("nsLoggingTable", handler,
                                                      log_oid, 11,
                                                      HANDLER_CAN_RWRITE);
        memset(&vb1, 0, sizeof(vb1));
        snmp_set_var_objid(&vb1, log_oid, OID_LENGTH(log_oid));
        snmp_set_var_typed_value(&vb1, ASN_INTEGER, &destroy_val, sizeof(destroy_val));

        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req1 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        req1->requestvb = &vb1;

        tinfo1 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
        tinfo1->colnum = 5; /* NSLOGGING_STATUS */
        netsnmp_request_add_list_data(req1,
            netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo1, NULL));

        reqinfo->mode = MODE_SET_RESERVE1;
        rc = handle_nsLoggingTable(handler, reginfo, reqinfo, req1);
        reqinfo->mode = MODE_SET_RESERVE2;
        rc |= handle_nsLoggingTable(handler, reginfo, reqinfo, req1);
        reqinfo->mode = MODE_SET_ACTION;
        rc |= handle_nsLoggingTable(handler, reginfo, reqinfo, req1);
        reqinfo->mode = MODE_SET_COMMIT;
        rc |= handle_nsLoggingTable(handler, reginfo, reqinfo, req1);
        OK(rc == SNMP_ERR_NOERROR && req1->status == SNMP_ERR_NOERROR,
           "handle_nsLoggingTable RS_DESTROY on non-existent row succeeds without NULL deref");

        SNMP_FREE(tinfo1);
        netsnmp_free_request_data_sets(req1);
        SNMP_FREE(req1);
        SNMP_FREE(reqinfo);
        snmp_reset_var_buffers(&vb1);
        netsnmp_handler_registration_free(reginfo);
    }
}
#endif

/*
 * 5. DisMan MIB tests (commits bcdc15dfe9f5, bc401bb180bf, 62d1f83e6ac0, 6fcdaff36f22)
 */
#if defined(USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTTABLE_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE) && \
    defined(USING_DISMAN_SCHEDULE_SCHEDTABLE_MODULE) && \
    defined(USING_DISMAN_PING_PINGCTLTABLE_MODULE)
{
    struct {
        const char *name;
        Netsnmp_Node_Handler *fn;
        unsigned int status_col;
    } disman_tables[6] = {
        { "mteEventTable",      mteEventTable_handler,   5  },
        { "mteObjectsTable",    mteObjectsTable_handler, 5  },
        { "mteTriggerTable",    mteTriggerTable_handler, 15 },
        { "expObjectTable",     expObjectTable_handler,  10 },
        { "schedTable",         schedTable_handler,      20 },
        { "expExpressionTable", NULL,                    9  }
    };
    oid exp_expr_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
    netsnmp_subtree *st_exp;
    size_t i;

    st_exp = netsnmp_subtree_find(exp_expr_oid, OID_LENGTH(exp_expr_oid), NULL, "");
    if (st_exp && st_exp->reginfo) {
        netsnmp_mib_handler *h;
        for (h = st_exp->reginfo->handler; h != NULL; h = h->next) {
            if (h->handler_name &&
                strcmp(h->handler_name, "expExpressionTable") == 0 &&
                h->access_method != NULL) {
                disman_tables[5].fn = h->access_method;
                break;
            }
        }
    }
    OK(disman_tables[5].fn != NULL,
       "Found static expExpressionTable_handler via subtree");

    for (i = 0; i < 6; i++) {
        oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
        netsnmp_mib_handler *handler;
        netsnmp_handler_registration *reginfo;
        netsnmp_agent_request_info *reqinfo;
        netsnmp_request_info *req;
        netsnmp_table_request_info *tinfo;
        netsnmp_variable_list vb;
        char long_idx[40];
        long val;
        int rc;

        if (!disman_tables[i].fn)
            continue;

        memset(long_idx, 'a', sizeof(long_idx));
        handler = netsnmp_create_handler(disman_tables[i].name,
                                         disman_tables[i].fn);
        reginfo = netsnmp_handler_registration_create(disman_tables[i].name,
                                                      handler, dummy_oid,
                                                      OID_LENGTH(dummy_oid),
                                                      HANDLER_CAN_RWRITE);
        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
        tinfo->colnum = disman_tables[i].status_col;
        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                  long_idx, sizeof(long_idx));
        netsnmp_request_add_list_data(req,
            netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));

        /* 5a. Oversized index (> 32 bytes) in MODE_SET_RESERVE2 -> NOCREATION */
        memset(&vb, 0, sizeof(vb));
        val = RS_CREATEANDWAIT;
        snmp_set_var_typed_value(&vb, ASN_INTEGER, &val, sizeof(val));
        req->requestvb = &vb;
        req->status = SNMP_ERR_NOERROR;
        reqinfo->mode = MODE_SET_RESERVE2;
        rc = disman_tables[i].fn(handler, reginfo, reqinfo, req);
        OKF(req->status == SNMP_ERR_NOCREATION,
            ("%s rejects oversized index (> 32 bytes) with SNMP_ERR_NOCREATION",
             disman_tables[i].name));

        /* 5b. RS_DESTROY with NULL entry in ACTION and COMMIT -> no NULL deref */
        val = RS_DESTROY;
        snmp_set_var_typed_value(&vb, ASN_INTEGER, &val, sizeof(val));
        req->status = SNMP_ERR_NOERROR;
        reqinfo->mode = MODE_SET_ACTION;
        rc = disman_tables[i].fn(handler, reginfo, reqinfo, req);
        reqinfo->mode = MODE_SET_COMMIT;
        rc |= disman_tables[i].fn(handler, reginfo, reqinfo, req);
        OKF(rc == SNMP_ERR_NOERROR && req->status == SNMP_ERR_NOERROR,
            ("%s handles RS_DESTROY on missing entry in ACTION/COMMIT without NULL deref",
             disman_tables[i].name));

        snmp_free_varbind(tinfo->indexes);
        SNMP_FREE(tinfo);
        netsnmp_free_request_data_sets(req);
        SNMP_FREE(req);
        SNMP_FREE(reqinfo);
        snmp_reset_var_buffers(&vb);
        netsnmp_handler_registration_free(reginfo);
    }

    /* 5c. pingCtlTable: RESERVE1 -> RESERVE2 -> FREE frees StorageNew without leak */
    {
        oid ping_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 't', '1' };
        long val = RS_CREATEANDWAIT;
        int rc;

        rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val, ASN_INTEGER,
                                    sizeof(val), NULL, ping_oid, OID_LENGTH(ping_oid));
        rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val, ASN_INTEGER,
                                     sizeof(val), NULL, ping_oid, OID_LENGTH(ping_oid));
        rc |= write_pingCtlRowStatus(FREE, (u_char *)&val, ASN_INTEGER,
                                     sizeof(val), NULL, ping_oid, OID_LENGTH(ping_oid));
        OK(rc == SNMP_ERR_NOERROR,
           "write_pingCtlRowStatus FREE cleans up uncommitted StorageNew without leak");
    }
    /*
     * 5d. lookupCtlRowStatus RS_DESTROY+UNDO, sibling ACTION, multi-row
     */
#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
    {
        oid lu_rs1[] = {
            1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'l', '1'
        };
        oid lu_at1[] = {
            1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'o', '1', 2, 'l', '1'
        };
        oid lu_rs2[] = {
            1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'l', '2'
        };
        size_t lrs1_len = OID_LENGTH(lu_rs1);
        size_t lat1_len = OID_LENGTH(lu_at1);
        size_t lrs2_len = OID_LENGTH(lu_rs2);
        struct lookupTable_data *lctl;
        struct lookupResultsTable_data *lres;
        long val_cw = RS_CREATEANDWAIT;
        long val_del = RS_DESTROY;
        long val_at = 2; /* ipv6 */
        int rc;

        rc = write_lookupCtlRowStatus(
            RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, lu_rs1, lrs1_len);
        rc |= write_lookupCtlRowStatus(
            RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, lu_rs1, lrs1_len);
        rc |= write_lookupCtlRowStatus(
            ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, lu_rs1, lrs1_len);
        rc |= write_lookupCtlRowStatus(
            COMMIT, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
            NULL, lu_rs1, lrs1_len);
        OK(rc == SNMP_ERR_NOERROR && lookupCtlTableStorage != NULL,
           "created lookupCtlTable row for RS_DESTROY and multi-varbind tests");

        lctl = lookupCtlTableStorage ?
            (struct lookupTable_data *)lookupCtlTableStorage->data : NULL;
        if (lctl) {
            lres = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
            if (lres) {
                lres->lookupCtlOwnerIndex = strdup("o1");
                lres->lookupCtlOwnerIndexLen = 2;
                lres->lookupCtlOperationName = strdup("l1");
                lres->lookupCtlOperationNameLen = 2;
                lres->lookupResultsIndex = 1;
                lres->lookupResultsAddressType = 1;
                lres->lookupResultsAddress = strdup("127.0.0.1");
                lres->lookupResultsAddressLen = 9;
                lctl->ResultsTable = lres;
                lookupResultsTable_add(lctl);
            }

            rc = write_lookupCtlRowStatus(
                RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlTargetAddressType(
                RESERVE1, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                NULL, lu_at1, lat1_len);
            rc |= write_lookupCtlRowStatus(
                RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlTargetAddressType(
                RESERVE2, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                NULL, lu_at1, lat1_len);
            rc |= write_lookupCtlRowStatus(
                ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlTargetAddressType(
                ACTION, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                NULL, lu_at1, lat1_len);
            OK(rc == SNMP_ERR_NOERROR && lookupCtlTableStorage != NULL &&
               lookupResultsTableStorage != NULL,
               "write_lookupCtlRowStatus RS_DESTROY keeps row visible to sibling ACTION");
            rc |= write_lookupCtlRowStatus(
                UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlTargetAddressType(
                UNDO, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                NULL, lu_at1, lat1_len);
            OK(rc == SNMP_ERR_NOERROR && lookupCtlTableStorage != NULL &&
               lookupResultsTableStorage != NULL &&
               lctl->lookupCtlTargetAddressType == 1,
               "lookupCtlTable RS_DESTROY+sibling UNDO restores field and results");

            /* Two RowStatus varbinds in one transaction */
            rc = write_lookupCtlRowStatus(
                RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlRowStatus(
                RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, lu_rs2, lrs2_len);
            rc |= write_lookupCtlRowStatus(
                RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlRowStatus(
                RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, lu_rs2, lrs2_len);
            rc |= write_lookupCtlRowStatus(
                ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlRowStatus(
                ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, lu_rs2, lrs2_len);
            rc |= write_lookupCtlRowStatus(
                UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, lu_rs1, lrs1_len);
            rc |= write_lookupCtlRowStatus(
                UNDO, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, lu_rs2, lrs2_len);
            OK(rc == SNMP_ERR_NOERROR && lookupCtlTableStorage != NULL &&
               lookupCtlTableStorage->next == NULL,
               "lookupCtlTable multi-row DESTROY+CREATEANDWAIT UNDO preserves existing row");

            /* RS_DESTROY (VB0) + TargetAddr (VB1) + AddrType (VB2) COMMIT */
            {
                oid lu_ta1[] = {
                    1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'o', '1', 2, 'l', '1'
                };
                size_t lta1_len = OID_LENGTH(lu_ta1);

                rc = write_lookupCtlRowStatus(
                    RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, lu_rs1, lrs1_len);
                rc |= write_lookupCtlTargetAddress(
                    RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    lu_ta1, lta1_len);
                rc |= write_lookupCtlTargetAddressType(
                    RESERVE1, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                    NULL, lu_at1, lat1_len);
                rc |= write_lookupCtlRowStatus(
                    RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, lu_rs1, lrs1_len);
                rc |= write_lookupCtlTargetAddress(
                    RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    lu_ta1, lta1_len);
                rc |= write_lookupCtlTargetAddressType(
                    RESERVE2, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                    NULL, lu_at1, lat1_len);
                rc |= write_lookupCtlRowStatus(
                    ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, lu_rs1, lrs1_len);
                rc |= write_lookupCtlTargetAddress(
                    ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    lu_ta1, lta1_len);
                rc |= write_lookupCtlTargetAddressType(
                    ACTION, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                    NULL, lu_at1, lat1_len);
                rc |= write_lookupCtlRowStatus(
                    COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, lu_rs1, lrs1_len);
                rc |= write_lookupCtlTargetAddress(
                    COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    lu_ta1, lta1_len);
                rc |= write_lookupCtlTargetAddressType(
                    COMMIT, (u_char *)&val_at, ASN_INTEGER, sizeof(val_at),
                    NULL, lu_at1, lat1_len);
                OK(rc == SNMP_ERR_NOERROR && lookupCtlTableStorage == NULL &&
                   lookupResultsTableStorage == NULL,
                   "lookupCtlTable RS_DESTROY+TargetAddress+AddrType COMMIT frees row without leak");
            }
        }
    }
#endif

    /*
     * 5e. Issue 1155: RS_DESTROY followed by UNDO must not free/re-add
     *     pingResults / pingProbeHistory prematurely.
     */
    {
        oid ping_oid2[] = {
            1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'p', '2'
        };
        struct pingCtlTable_data *ctl;
        struct pingProbeHistoryTable_data *hist;
        long val_create = RS_CREATEANDWAIT;
        long val_destroy = RS_DESTROY;
        int rc;

        rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_create, ASN_INTEGER,
                                    sizeof(val_create), NULL,
                                    ping_oid2, OID_LENGTH(ping_oid2));
        rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_create, ASN_INTEGER,
                                     sizeof(val_create), NULL,
                                     ping_oid2, OID_LENGTH(ping_oid2));
        rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_create, ASN_INTEGER,
                                     sizeof(val_create), NULL,
                                     ping_oid2, OID_LENGTH(ping_oid2));
        rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&val_create, ASN_INTEGER,
                                     sizeof(val_create), NULL,
                                     ping_oid2, OID_LENGTH(ping_oid2));
        OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL,
           "created pingCtlTable row for RS_DESTROY undo test");

        ctl = pingCtlTableStorage ?
            (struct pingCtlTable_data *)pingCtlTableStorage->data : NULL;
        if (ctl) {
            SNMP_FREE(ctl->pingCtlTargetAddress);
            ctl->pingCtlTargetAddress = strdup("127.0.0.1");
            ctl->pingCtlTargetAddressLen = ctl->pingCtlTargetAddress ? 9 : 0;
            init_resultsTable(ctl);

            hist = SNMP_MALLOC_STRUCT(pingProbeHistoryTable_data);
            if (hist) {
                hist->pingCtlOwnerIndex = strdup("o1");
                hist->pingCtlOwnerIndexLen = 2;
                hist->pingCtlTestName = strdup("p2");
                hist->pingCtlTestNameLen = 2;
                hist->pingProbeHistoryIndex = 1;
                hist->pingProbeHistoryTime = (u_char *)strdup("");
                hist->pingProbeHistoryTimeLen = 0;
                ctl->pingProbeHis = hist;
                pingProbeHistoryTable_add(hist);
            }

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_destroy,
                                        ASN_INTEGER, sizeof(val_destroy), NULL,
                                        ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(UNDO, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL &&
               pingResultsTableStorage != NULL &&
               pingProbeHistoryTableStorage != NULL,
               "write_pingCtlRowStatus RS_DESTROY+UNDO preserves child tables");

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_destroy,
                                        ASN_INTEGER, sizeof(val_destroy), NULL,
                                        ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&val_destroy,
                                         ASN_INTEGER, sizeof(val_destroy), NULL,
                                         ping_oid2, OID_LENGTH(ping_oid2));
            OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage == NULL &&
               pingResultsTableStorage == NULL &&
               pingProbeHistoryTableStorage == NULL,
               "write_pingCtlRowStatus RS_DESTROY+COMMIT frees row and child tables");
        }

        /*
         * Multi-varbind SET: RS_DESTROY + sibling column ACTION/UNDO keeps
         * row intact in ACTION; simultaneous RS_DESTROY + CREATEANDWAIT rolls
         * back without clobbering static StorageNew/StorageDel state.
         */
        {
            oid p_rs1[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'm', '1'
            };
            oid p_ds1[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 22, 2, 'o', '1', 2, 'm', '1'
            };
            oid p_rs2[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'm', '2'
            };
            size_t prs1_len = OID_LENGTH(p_rs1);
            size_t pds1_len = OID_LENGTH(p_ds1);
            size_t prs2_len = OID_LENGTH(p_rs2);
            long val_cw = RS_CREATEANDWAIT;
            long val_del = RS_DESTROY;
            long val_ds = 7;

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_cw,
                                        ASN_INTEGER, sizeof(val_cw), NULL,
                                        p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs1, prs1_len);
            OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL,
               "created pingCtlTable row m1 for multi-varbind SET tests");

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_del,
                                        ASN_INTEGER, sizeof(val_del), NULL,
                                        p_rs1, prs1_len);
            rc |= write_pingCtlDSField(RESERVE1, (u_char *)&val_ds,
                                       ASN_UNSIGNED, sizeof(val_ds), NULL,
                                       p_ds1, pds1_len);
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlDSField(RESERVE2, (u_char *)&val_ds,
                                       ASN_UNSIGNED, sizeof(val_ds), NULL,
                                       p_ds1, pds1_len);
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlDSField(ACTION, (u_char *)&val_ds,
                                       ASN_UNSIGNED, sizeof(val_ds), NULL,
                                       p_ds1, pds1_len);
            OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL,
               "write_pingCtlRowStatus RS_DESTROY keeps row visible to sibling ACTION");
            rc |= write_pingCtlRowStatus(UNDO, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlDSField(UNDO, (u_char *)&val_ds,
                                       ASN_UNSIGNED, sizeof(val_ds), NULL,
                                       p_ds1, pds1_len);
            ctl = pingCtlTableStorage ?
                (struct pingCtlTable_data *)pingCtlTableStorage->data : NULL;
            OK(rc == SNMP_ERR_NOERROR && ctl != NULL &&
               ctl->pingCtlDSField == 0,
               "pingCtlTable RS_DESTROY+sibling UNDO restores field and row");

            /* Two RowStatus varbinds in one SET: DESTROY m1 + CREATE m2 */
            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_del,
                                        ASN_INTEGER, sizeof(val_del), NULL,
                                        p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(RESERVE1, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs2, prs2_len);
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs2, prs2_len);
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs2, prs2_len);
            rc |= write_pingCtlRowStatus(UNDO, (u_char *)&val_del,
                                         ASN_INTEGER, sizeof(val_del), NULL,
                                         p_rs1, prs1_len);
            rc |= write_pingCtlRowStatus(UNDO, (u_char *)&val_cw,
                                         ASN_INTEGER, sizeof(val_cw), NULL,
                                         p_rs2, prs2_len);
            OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL &&
               pingCtlTableStorage->next == NULL,
               "pingCtlTable multi-row DESTROY+CREATEANDWAIT UNDO preserves existing row");

            /* Duplicate same-OID RESERVE2 rejection + FREE cleanup */
            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&val_cw,
                                        ASN_INTEGER, sizeof(val_cw), NULL,
                                        p_rs2, prs2_len);
            OK(rc == SNMP_ERR_NOERROR,
               "pingCtlRowStatus duplicate prep RESERVE1 succeeds");
            rc = write_pingCtlRowStatus(RESERVE2, (u_char *)&val_cw,
                                        ASN_INTEGER, sizeof(val_cw), NULL,
                                        p_rs2, prs2_len);
            OK(rc == SNMP_ERR_NOERROR,
               "pingCtlRowStatus first RESERVE2 succeeds");
            rc = write_pingCtlRowStatus(RESERVE2, (u_char *)&val_del,
                                        ASN_INTEGER, sizeof(val_del), NULL,
                                        p_rs2, prs2_len);
            OK(rc == SNMP_ERR_INCONSISTENTVALUE,
               "pingCtlRowStatus rejects duplicate OID in RESERVE2");
            write_pingCtlRowStatus(FREE, (u_char *)&val_cw, ASN_INTEGER,
                                   sizeof(val_cw), NULL, p_rs2, prs2_len);
            write_pingCtlRowStatus(FREE, (u_char *)&val_del, ASN_INTEGER,
                                   sizeof(val_del), NULL, p_rs2, prs2_len);

            /* RS_DESTROY (VB0) + TargetAddress (VB1) + DSField (VB2) COMMIT */
            {
                oid p_ta1[] = {
                    1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', '1', 2, 'm', '1'
                };
                size_t pta1_len = OID_LENGTH(p_ta1);

                rc = write_pingCtlRowStatus(
                    RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlTargetAddress(
                    RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    p_ta1, pta1_len);
                rc |= write_pingCtlDSField(
                    RESERVE1, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, p_ds1, pds1_len);
                rc |= write_pingCtlRowStatus(
                    RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlTargetAddress(
                    RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    p_ta1, pta1_len);
                rc |= write_pingCtlDSField(
                    RESERVE2, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, p_ds1, pds1_len);
                rc |= write_pingCtlRowStatus(
                    ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlTargetAddress(
                    ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    p_ta1, pta1_len);
                rc |= write_pingCtlDSField(
                    ACTION, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, p_ds1, pds1_len);
                rc |= write_pingCtlRowStatus(
                    COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlTargetAddress(
                    COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    p_ta1, pta1_len);
                rc |= write_pingCtlDSField(
                    COMMIT, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, p_ds1, pds1_len);
                OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage == NULL,
                   "pingCtlTable RS_DESTROY+TargetAddress+DSField COMMIT frees row without leak");
            }

            /* RS_ACTIVE AdminStatus=1 (VB0) + RS_DESTROY (VB1) COMMIT */
            {
                oid p_as1[] = {
                    1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 8, 2, 'o', '1', 2, 'm', '1'
                };
                size_t pas1_len = OID_LENGTH(p_as1);
                long val_go = RS_CREATEANDGO;
                long val_en = 1;

                rc = write_pingCtlRowStatus(
                    RESERVE1, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlRowStatus(
                    RESERVE2, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlRowStatus(
                    ACTION, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlRowStatus(
                    COMMIT, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, p_rs1, prs1_len);
                OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage != NULL,
                   "created RS_ACTIVE pingCtlTable row m1 for AdminStatus+DESTROY test");

                rc = write_pingCtlAdminStatus(
                    RESERVE1, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, p_as1, pas1_len);
                rc |= write_pingCtlRowStatus(
                    RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlAdminStatus(
                    RESERVE2, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, p_as1, pas1_len);
                rc |= write_pingCtlRowStatus(
                    RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlAdminStatus(
                    ACTION, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, p_as1, pas1_len);
                rc |= write_pingCtlRowStatus(
                    ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                rc |= write_pingCtlAdminStatus(
                    COMMIT, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, p_as1, pas1_len);
                rc |= write_pingCtlRowStatus(
                    COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, p_rs1, prs1_len);
                OK(rc == SNMP_ERR_NOERROR && pingCtlTableStorage == NULL &&
                   pingResultsTableStorage == NULL,
                   "pingCtlTable AdminStatus+RS_DESTROY COMMIT skips arming timer before destroy");
            }
        }
    }

    /*
     * 5f. Issue 1155: traceRouteCtlRowStatus RS_DESTROY followed by UNDO
     *     must not free or re-add child tables prematurely.
     */
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    {
        oid tr_oid[] = {
            1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 't', 'r'
        };
        size_t tr_len = OID_LENGTH(tr_oid);
        struct traceRouteCtlTable_data *ctl;
        struct traceRouteResultsTable_data *res;
        struct traceRouteProbeHistoryTable_data *hist;
        struct traceRouteHopsTable_data *hop;
        long val_create = RS_CREATEANDWAIT;
        long val_destroy = RS_DESTROY;
        int rc;

        rc = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&val_create,
                                          ASN_INTEGER, sizeof(val_create),
                                          NULL, tr_oid, tr_len);
        rc |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&val_create,
                                           ASN_INTEGER, sizeof(val_create),
                                           NULL, tr_oid, tr_len);
        rc |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&val_create,
                                           ASN_INTEGER, sizeof(val_create),
                                           NULL, tr_oid, tr_len);
        rc |= write_traceRouteCtlRowStatus(COMMIT, (u_char *)&val_create,
                                           ASN_INTEGER, sizeof(val_create),
                                           NULL, tr_oid, tr_len);
        OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL,
           "created traceRouteCtlTable row for RS_DESTROY undo test");

        ctl = traceRouteCtlTableStorage ?
            (struct traceRouteCtlTable_data *)traceRouteCtlTableStorage->data :
            NULL;
        if (ctl) {
            res = SNMP_MALLOC_STRUCT(traceRouteResultsTable_data);
            if (res) {
                res->traceRouteCtlOwnerIndex = strdup("o1");
                res->traceRouteCtlOwnerIndexLen = 2;
                res->traceRouteCtlTestName = strdup("tr");
                res->traceRouteCtlTestNameLen = 2;
                res->traceRouteResultsIpTgtAddrType = 1;
                res->traceRouteResultsIpTgtAddr = strdup("127.0.0.1");
                res->traceRouteResultsIpTgtAddrLen = 9;
                res->traceRouteResultsLastGoodPath = (u_char *)strdup("");
                res->traceRouteResultsLastGoodPathLen = 0;
                ctl->traceRouteResults = res;
                traceRouteResultsTable_add(ctl);
            }

            hist = SNMP_MALLOC_STRUCT(traceRouteProbeHistoryTable_data);
            if (hist) {
                hist->traceRouteCtlOwnerIndex = strdup("o1");
                hist->traceRouteCtlOwnerIndexLen = 2;
                hist->traceRouteCtlTestName = strdup("tr");
                hist->traceRouteCtlTestNameLen = 2;
                hist->traceRouteProbeHistoryIndex = 1;
                hist->traceRouteProbeHistoryHopIndex = 1;
                hist->traceRouteProbeHistoryProbeIndex = 1;
                hist->traceRouteProbeHistoryHAddr = strdup("127.0.0.1");
                hist->traceRouteProbeHistoryHAddrLen = 9;
                hist->traceRouteProbeHistoryTime = (u_char *)strdup("");
                hist->traceRouteProbeHistoryTimeLen = 0;
                ctl->traceRouteProbeHis = hist;
                traceRouteProbeHistoryTable_add(hist);
            }

            hop = SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);
            if (hop) {
                hop->traceRouteCtlOwnerIndex = strdup("o1");
                hop->traceRouteCtlOwnerIndexLen = 2;
                hop->traceRouteCtlTestName = strdup("tr");
                hop->traceRouteCtlTestNameLen = 2;
                hop->traceRouteHopsHopIndex = 1;
                hop->traceRouteHopsIpTgtAddress = strdup("127.0.0.1");
                hop->traceRouteHopsIpTgtAddressLen = 9;
                hop->traceRouteHopsLastGoodProbe = (u_char *)strdup("");
                hop->traceRouteHopsLastGoodProbeLen = 0;
                ctl->traceRouteHops = hop;
                traceRouteHopsTable_add(hop);
            }

            rc = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&val_destroy,
                                              ASN_INTEGER, sizeof(val_destroy),
                                              NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(UNDO, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL &&
               traceRouteResultsTableStorage != NULL &&
               traceRouteProbeHistoryTableStorage != NULL &&
               traceRouteHopsTableStorage != NULL,
               "write_traceRouteCtlRowStatus RS_DESTROY+UNDO preserves child tables");

            rc = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&val_destroy,
                                              ASN_INTEGER, sizeof(val_destroy),
                                              NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            rc |= write_traceRouteCtlRowStatus(COMMIT, (u_char *)&val_destroy,
                                               ASN_INTEGER, sizeof(val_destroy),
                                               NULL, tr_oid, tr_len);
            OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage == NULL &&
               traceRouteResultsTableStorage == NULL &&
               traceRouteProbeHistoryTableStorage == NULL &&
               traceRouteHopsTableStorage == NULL,
               "write_traceRouteCtlRowStatus RS_DESTROY+COMMIT frees row and child tables");
        }

        /*
         * Multi-varbind SET: RS_DESTROY + sibling DSField ACTION/UNDO and
         * simultaneous two-row DESTROY + CREATEANDWAIT rollback.
         */
        {
            oid tr_rs1[] = {
                1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 't', '1'
            };
            oid tr_ds1[] = {
                1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 11, 2, 'o', '1', 2, 't', '1'
            };
            oid tr_rs2[] = {
                1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 't', '2'
            };
            size_t rs1_len = OID_LENGTH(tr_rs1);
            size_t ds1_len = OID_LENGTH(tr_ds1);
            size_t rs2_len = OID_LENGTH(tr_rs2);
            long val_cw = RS_CREATEANDWAIT;
            long val_del = RS_DESTROY;
            long val_ds = 9;

            rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                COMMIT, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs1, rs1_len);
            OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL,
               "created traceRouteCtlTable row t1 for multi-varbind SET tests");

            rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlDSField(
                RESERVE1, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                NULL, tr_ds1, ds1_len);
            rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlDSField(
                RESERVE2, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                NULL, tr_ds1, ds1_len);
            rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlDSField(
                ACTION, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                NULL, tr_ds1, ds1_len);
            OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL,
               "write_traceRouteCtlRowStatus RS_DESTROY keeps row visible to sibling ACTION");
            rc |= write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlDSField(
                UNDO, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                NULL, tr_ds1, ds1_len);
            ctl = traceRouteCtlTableStorage ?
                (struct traceRouteCtlTable_data *)
                traceRouteCtlTableStorage->data : NULL;
            OK(rc == SNMP_ERR_NOERROR && ctl != NULL &&
               ctl->traceRouteCtlDSField == 0,
               "traceRouteCtlTable RS_DESTROY+sibling UNDO restores field and row");

            rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs2, rs2_len);
            rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs2, rs2_len);
            rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs2, rs2_len);
            rc |= write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                NULL, tr_rs1, rs1_len);
            rc |= write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&val_cw, ASN_INTEGER, sizeof(val_cw),
                NULL, tr_rs2, rs2_len);
            OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL &&
               traceRouteCtlTableStorage->next == NULL,
               "traceRouteCtlTable multi-row DESTROY+CREATEANDWAIT UNDO preserves existing row");

            /* RS_DESTROY (VB0) + TargetAddress (VB1) + DSField (VB2) COMMIT */
            {
                oid tr_ta1[] = {
                    1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 't', '1'
                };
                size_t ta1_len = OID_LENGTH(tr_ta1);

                rc = write_traceRouteCtlRowStatus(
                    RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlTargetAddress(
                    RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    tr_ta1, ta1_len);
                rc |= write_traceRouteCtlDSField(
                    RESERVE1, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, tr_ds1, ds1_len);
                rc |= write_traceRouteCtlRowStatus(
                    RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlTargetAddress(
                    RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    tr_ta1, ta1_len);
                rc |= write_traceRouteCtlDSField(
                    RESERVE2, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, tr_ds1, ds1_len);
                rc |= write_traceRouteCtlRowStatus(
                    ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlTargetAddress(
                    ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    tr_ta1, ta1_len);
                rc |= write_traceRouteCtlDSField(
                    ACTION, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, tr_ds1, ds1_len);
                rc |= write_traceRouteCtlRowStatus(
                    COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlTargetAddress(
                    COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    tr_ta1, ta1_len);
                rc |= write_traceRouteCtlDSField(
                    COMMIT, (u_char *)&val_ds, ASN_UNSIGNED, sizeof(val_ds),
                    NULL, tr_ds1, ds1_len);
                OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage == NULL,
                   "traceRouteCtlTable RS_DESTROY+TargetAddress+DSField COMMIT frees row without leak");
            }

            /* RS_ACTIVE AdminStatus=1 (VB0) + RS_DESTROY (VB1) COMMIT */
            {
                oid tr_as1[] = {
                    1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 19, 2, 'o', '1', 2, 't', '1'
                };
                size_t as1_len = OID_LENGTH(tr_as1);
                long val_go = RS_CREATEANDGO;
                long val_en = 1;

                rc = write_traceRouteCtlRowStatus(
                    RESERVE1, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlRowStatus(
                    RESERVE2, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlRowStatus(
                    ACTION, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlRowStatus(
                    COMMIT, (u_char *)&val_go, ASN_INTEGER, sizeof(val_go),
                    NULL, tr_rs1, rs1_len);
                OK(rc == SNMP_ERR_NOERROR && traceRouteCtlTableStorage != NULL,
                   "created RS_ACTIVE traceRouteCtlTable row t1 for AdminStatus+DESTROY test");

                rc = write_traceRouteCtlAdminStatus(
                    RESERVE1, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, tr_as1, as1_len);
                rc |= write_traceRouteCtlRowStatus(
                    RESERVE1, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlAdminStatus(
                    RESERVE2, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, tr_as1, as1_len);
                rc |= write_traceRouteCtlRowStatus(
                    RESERVE2, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlAdminStatus(
                    ACTION, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, tr_as1, as1_len);
                rc |= write_traceRouteCtlRowStatus(
                    ACTION, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                rc |= write_traceRouteCtlAdminStatus(
                    COMMIT, (u_char *)&val_en, ASN_INTEGER, sizeof(val_en),
                    NULL, tr_as1, as1_len);
                rc |= write_traceRouteCtlRowStatus(
                    COMMIT, (u_char *)&val_del, ASN_INTEGER, sizeof(val_del),
                    NULL, tr_rs1, rs1_len);
                OK(rc == SNMP_ERR_NOERROR &&
                   traceRouteCtlTableStorage == NULL &&
                   traceRouteResultsTableStorage == NULL,
                   "traceRouteCtlTable AdminStatus+RS_DESTROY COMMIT skips arming timer before destroy");
            }
        }
    }
#endif
}
#endif

/*
 * 6. UCD-SNMP & DLMOD tests (commits 826b979d3835, 27e86ec0472c)
 */
#if defined(USING_UCD_SNMP_PASS_COMMON_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_PASS_COMMON) && \
    defined(USING_UCD_SNMP_EXTENSIBLE_MODULE) && \
    defined(USING_UCD_SNMP_DLMOD_MODULE)
{
    char buf[64];
    char buf2[64];
    size_t var_len = 0;
    unsigned char *res;
    char long_cmd[1200];
    struct variable dummy_vp;

    /* 6a. netsnmp_internal_pass_parse with empty buf2 ("") */
    memset(&dummy_vp, 0, sizeof(dummy_vp));
    strcpy(buf, "string");
    buf2[0] = '\0';
    res = netsnmp_internal_pass_parse(buf, buf2, &var_len, &dummy_vp);
    OK(res != NULL && var_len == 0 && dummy_vp.type == ASN_OCTET_STR,
       "netsnmp_internal_pass_parse handles empty string without underflow");

    /* 6b. netsnmp_internal_pass_set_format with unknown type (ASN_NULL) */
    memset(buf, 'X', sizeof(buf));
    netsnmp_internal_pass_set_format(buf, NULL, ASN_NULL, 0);
    OK(buf[0] == '\0',
       "netsnmp_internal_pass_set_format NUL-terminates buffer on unknown type");

    /* 6c. execfix_parse_config and procfix_parse_config with oversized command */
    strcpy(long_cmd, "my_entry ");
    memset(long_cmd + 9, 'A', sizeof(long_cmd) - 10);
    long_cmd[sizeof(long_cmd) - 1] = '\0';
    execfix_parse_config("execfix", long_cmd);
    procfix_parse_config("procfix", long_cmd);
    OK(1, "execfix_parse_config and procfix_parse_config safely reject oversized command");

    /* 6d. dlmod: write_dlmodStatus length check and repeated DLMOD_LOAD */
    {
        oid dlmod_status_oid[] = { 1, 3, 6, 1, 4, 1, 2021, 13, 14, 2, 1, 5, 1 };
        oid dlmod_path_oid[]   = { 1, 3, 6, 1, 4, 1, 2021, 13, 14, 2, 1, 3, 1 };
        oid dlmod_err_oid[]    = { 1, 3, 6, 1, 4, 1, 2021, 13, 14, 2, 1, 4, 1 };
        netsnmp_subtree *st_status, *st_path, *st_err;
        struct variable *vp_status = NULL, *vp_path = NULL, *vp_err = NULL;
        netsnmp_mib_handler *h;

        st_status = netsnmp_subtree_find(dlmod_status_oid, 12, NULL, "");
        st_path   = netsnmp_subtree_find(dlmod_path_oid, 12, NULL, "");
        st_err    = netsnmp_subtree_find(dlmod_err_oid, 12, NULL, "");
        if (st_status && st_status->reginfo) {
            for (h = st_status->reginfo->handler; h; h = h->next)
                if (h->handler_name && strcmp(h->handler_name, "old_api") == 0)
                    vp_status = (struct variable *)h->myvoid;
        }
        if (st_path && st_path->reginfo) {
            for (h = st_path->reginfo->handler; h; h = h->next)
                if (h->handler_name && strcmp(h->handler_name, "old_api") == 0)
                    vp_path = (struct variable *)h->myvoid;
        }
        if (st_err && st_err->reginfo) {
            for (h = st_err->reginfo->handler; h; h = h->next)
                if (h->handler_name && strcmp(h->handler_name, "old_api") == 0)
                    vp_err = (struct variable *)h->myvoid;
        }
        OK(vp_status != NULL && vp_path != NULL && vp_err != NULL,
           "Found dlmod old_api variables via subtree");
        if (vp_status && vp_path && vp_err) {
            struct variable cvp;
            WriteMethod *write_status = NULL;
            WriteMethod *write_path   = NULL;
            size_t len = 0;
            u_char *val_ptr;
            long dval;
            int rc;
            oid name_buf[MAX_OID_LEN];
            size_t name_len;

            memset(&cvp, 0, sizeof(cvp));
            cvp.magic = vp_status->magic;
            cvp.type = vp_status->type;
            cvp.acl = vp_status->acl;
            cvp.findVar = vp_status->findVar;
            cvp.namelen = 12;
            memcpy(cvp.name, dlmod_status_oid, 12 * sizeof(oid));

            memcpy(name_buf, dlmod_status_oid, sizeof(dlmod_status_oid));
            name_len = OID_LENGTH(dlmod_status_oid);
            (void)vp_status->findVar(&cvp, name_buf, &name_len, 1,
                                     &len, &write_status);
            OK(write_status != NULL, "Found write_dlmodStatus via dlmod subtree");
            if (write_status) {
                dval = 6; /* DLMOD_CREATE */
                rc = write_status(RESERVE1, (u_char *)&dval, ASN_INTEGER, 2,
                                  NULL, dlmod_status_oid,
                                  OID_LENGTH(dlmod_status_oid));
                OK(rc == SNMP_ERR_WRONGLENGTH,
                   "write_dlmodStatus rejects wrong var_val_len");

                rc = write_status(RESERVE1, (u_char *)&dval, ASN_INTEGER,
                                  sizeof(dval), NULL, dlmod_status_oid,
                                  OID_LENGTH(dlmod_status_oid));
                rc |= write_status(RESERVE2, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                rc |= write_status(ACTION, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                rc |= write_status(COMMIT, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                OK(rc == SNMP_ERR_NOERROR, "write_dlmodStatus creates dlmod row 1");

                cvp.magic = vp_path->magic;
                cvp.type = vp_path->type;
                cvp.acl = vp_path->acl;
                cvp.findVar = vp_path->findVar;
                memcpy(cvp.name, dlmod_path_oid, 12 * sizeof(oid));

                memcpy(name_buf, dlmod_path_oid, sizeof(dlmod_path_oid));
                name_len = OID_LENGTH(dlmod_path_oid);
                (void)vp_path->findVar(&cvp, name_buf, &name_len, 1,
                                       &len, &write_path);
                if (write_path) {
                    rc = write_path(RESERVE1, (u_char *)"rel_mod", ASN_OCTET_STR,
                                    7, NULL, dlmod_path_oid,
                                    OID_LENGTH(dlmod_path_oid));
                    rc |= write_path(COMMIT, (u_char *)"rel_mod", ASN_OCTET_STR,
                                     7, NULL, dlmod_path_oid,
                                     OID_LENGTH(dlmod_path_oid));
                    OK(rc == SNMP_ERR_NOERROR,
                       "write_dlmodPath sets relative path rel_mod");
                }

                dval = 4; /* DLMOD_LOAD */
                (void)write_status(ACTION, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                (void)write_status(COMMIT, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                (void)write_status(ACTION, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));
                (void)write_status(COMMIT, (u_char *)&dval, ASN_INTEGER,
                                   sizeof(dval), NULL, dlmod_status_oid,
                                   OID_LENGTH(dlmod_status_oid));

                memcpy(name_buf, dlmod_path_oid, sizeof(dlmod_path_oid));
                name_len = OID_LENGTH(dlmod_path_oid);
                val_ptr = vp_path->findVar(&cvp, name_buf, &name_len, 1,
                                           &len, &write_path);
                OK(val_ptr != NULL && len == 7 &&
                   memcmp(val_ptr, "rel_mod", 7) == 0,
                   "dlmod_load_module preserves relative dlm->path on load failure");

                cvp.magic = vp_err->magic;
                cvp.type = vp_err->type;
                cvp.acl = vp_err->acl;
                cvp.findVar = vp_err->findVar;
                memcpy(cvp.name, dlmod_err_oid, 12 * sizeof(oid));

                memcpy(name_buf, dlmod_err_oid, sizeof(dlmod_err_oid));
                name_len = OID_LENGTH(dlmod_err_oid);
                val_ptr = vp_err->findVar(&cvp, name_buf, &name_len, 1,
                                          &len, &write_path);
                OK(val_ptr != NULL &&
                   strstr((const char *)val_ptr, "/nonexistent_dir2/rel_mod.so") != NULL,
                   "dlmod_load_module preserves colon-separated dlmod_path across loads");
            }
        }
    }
}
#endif

/*
 * 7. IP-FORWARD-MIB & IP-MIB MFD rollback/commit/post_request tests
 *    (issue 1155)
 */
#if (defined(USING_IP_FORWARD_MIB_INETCIDRROUTETABLE_MODULE) || \
     defined(USING_IP_MIB_INETNETTOMEDIATABLE_MODULE) || \
     defined(USING_IP_MIB_IPADDRESSTABLE_MODULE)) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
#define T112_TEST_MFD_TABLE(pfx, undo_alloc_stmt, rs_field, flag_val) \
do { \
    netsnmp_subtree *sub; \
    netsnmp_handler_registration *reg = NULL; \
    netsnmp_mib_handler *mux = NULL; \
    netsnmp_baby_steps_access_methods *am = NULL; \
    netsnmp_container *container; \
    size_t base_cnt = 0; \
    pfx##_rowreq_ctx *rowreq_ctx, *row2, *row3, *row4; \
    netsnmp_agent_request_info agtreq; \
    netsnmp_request_info req; \
    _##pfx##_initialize_interface(NULL, 0); \
    container = pfx##_container_get(); \
    if (container) \
        base_cnt = CONTAINER_SIZE(container); \
    sub = netsnmp_subtree_find(pfx##_oid, pfx##_oid_size, NULL, ""); \
    if (sub && sub->reginfo) { \
        reg = sub->reginfo; \
        mux = netsnmp_find_handler_by_name(reg, "baby_steps_mux"); \
        if (mux) \
            am = (netsnmp_baby_steps_access_methods *)mux->myvoid; \
    } \
    OK(container != NULL && am != NULL && am->post_request && \
       am->irreversible_commit, \
       "located " #pfx " MFD container and callbacks"); \
    rowreq_ctx = pfx##_allocate_rowreq_ctx(NULL, NULL); \
    OK(rowreq_ctx != NULL, "allocated " #pfx " rowreq_ctx"); \
    if (rowreq_ctx) { \
        undo_alloc_stmt; \
    } \
    if (rowreq_ctx && container && am) { \
        int dep_rc; \
        rowreq_ctx->oid_tmp[0] = 1; \
        rowreq_ctx->oid_idx.oids = rowreq_ctx->oid_tmp; \
        rowreq_ctx->oid_idx.len = 1; \
        OK(CONTAINER_INSERT(container, rowreq_ctx) == 0, \
           "inserted " #pfx " rowreq_ctx into container"); \
        memset(&agtreq, 0, sizeof(agtreq)); \
        memset(&req, 0, sizeof(req)); \
        netsnmp_request_add_list_data(&req, \
            netsnmp_create_data_list(TABLE_CONTAINER_ROW, rowreq_ctx, NULL)); \
        rowreq_ctx->rs_field = ROWSTATUS_DESTROY; \
        rowreq_ctx->rs_field##_undo = ROWSTATUS_ACTIVE; \
        rowreq_ctx->column_set_flags = flag_val; \
        dep_rc = pfx##_check_dependencies(rowreq_ctx); \
        OK(dep_rc == MFD_SUCCESS && \
           (rowreq_ctx->rowreq_flags & MFD_ROW_DELETED) != 0, \
           #pfx " destroy sets MFD_ROW_DELETED"); \
        pfx##_undo(rowreq_ctx); \
        OK((rowreq_ctx->rowreq_flags & MFD_ROW_DELETED) == 0, \
           #pfx "_undo clears MFD_ROW_DELETED on rollback"); \
        am->post_request(mux, reg, &agtreq, &req); \
        OK(CONTAINER_FIND(container, &rowreq_ctx->oid_idx) == rowreq_ctx, \
           #pfx " post_request keeps rolled-back live row"); \
        row2 = pfx##_allocate_rowreq_ctx(NULL, NULL); \
        if (row2) { \
            row2->oid_tmp[0] = 2; \
            row2->oid_idx.oids = row2->oid_tmp; \
            row2->oid_idx.len = 1; \
            row2->rowreq_flags = MFD_ROW_CREATED; \
            netsnmp_free_request_data_sets(&req); \
            netsnmp_request_add_list_data(&req, \
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, row2, NULL)); \
            am->irreversible_commit(mux, reg, &agtreq, &req); \
            OK((row2->rowreq_flags & MFD_ROW_CREATED) == 0 && \
               CONTAINER_SIZE(container) == base_cnt + 2, \
               #pfx " irreversible_commit inserts MFD_ROW_CREATED"); \
            row2->rowreq_flags |= MFD_ROW_DELETED; \
            am->irreversible_commit(mux, reg, &agtreq, &req); \
            OK(CONTAINER_SIZE(container) == base_cnt + 1, \
               #pfx " irreversible_commit removes MFD_ROW_DELETED"); \
            am->post_request(mux, reg, &agtreq, &req); \
            netsnmp_free_request_data_sets(&req); \
        } \
        row3 = pfx##_allocate_rowreq_ctx(NULL, NULL); \
        if (row3) { \
            int post_rc; \
            row3->rowreq_flags = MFD_ROW_CREATED; \
            netsnmp_free_request_data_sets(&req); \
            netsnmp_request_add_list_data(&req, \
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, row3, NULL)); \
            post_rc = am->post_request(mux, reg, &agtreq, &req); \
            netsnmp_free_request_data_sets(&req); \
            OK(post_rc == SNMP_ERR_NOERROR, \
               #pfx " post_request releases uncommitted row"); \
        } \
        row4 = pfx##_allocate_rowreq_ctx(NULL, NULL); \
        if (row4) { \
            row4->oid_tmp[0] = 4; \
            row4->oid_idx.oids = row4->oid_tmp; \
            row4->oid_idx.len = 1; \
            row4->rowreq_flags = MFD_ROW_DELETED; \
            netsnmp_free_request_data_sets(&req); \
            netsnmp_request_add_list_data(&req, \
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, row4, NULL)); \
            am->irreversible_commit(mux, reg, &agtreq, &req); \
            OK((row4->rowreq_flags & MFD_ROW_DELETED) == 0, \
               #pfx " irreversible_commit clears MFD_ROW_DELETED on missing remove"); \
            netsnmp_free_request_data_sets(&req); \
            pfx##_release_rowreq_ctx(row4); \
        } \
        netsnmp_free_request_data_sets(&req); \
        rowreq_ctx->rowreq_flags |= MFD_ROW_DELETED; \
        netsnmp_request_add_list_data(&req, \
            netsnmp_create_data_list(TABLE_CONTAINER_ROW, rowreq_ctx, NULL)); \
        am->irreversible_commit(mux, reg, &agtreq, &req); \
        am->post_request(mux, reg, &agtreq, &req); \
        netsnmp_free_request_data_sets(&req); \
        OK(CONTAINER_SIZE(container) == base_cnt, \
           #pfx " container restored to initial size"); \
    } else if (rowreq_ctx) { \
        pfx##_release_rowreq_ctx(rowreq_ctx); \
    } \
    unregister_mib(NETSNMP_REMOVE_CONST(oid *, pfx##_oid), pfx##_oid_size); \
    _##pfx##_shutdown_interface(NULL); \
} while (0)
#endif

#if defined(USING_IP_FORWARD_MIB_INETCIDRROUTETABLE_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_INETCIDRROUTETABLE_CONTAINER_GET) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
{
    T112_TEST_MFD_TABLE(
        inetCidrRouteTable,
        rowreq_ctx->undo = inetCidrRouteTable_allocate_data();
        if (!rowreq_ctx->undo) {
            inetCidrRouteTable_release_rowreq_ctx(rowreq_ctx);
            rowreq_ctx = NULL;
        },
        row_status, COLUMN_INETCIDRROUTESTATUS_FLAG);
}
#endif


#if defined(USING_IP_MIB_INETNETTOMEDIATABLE_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_INETNETTOMEDIATABLE_CONTAINER_GET) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
{
    T112_TEST_MFD_TABLE(inetNetToMediaTable,
        (void)0, inetNetToMediaRowStatus,
        COLUMN_INETNETTOMEDIAROWSTATUS_FLAG);
}
#endif

#if defined(USING_IP_MIB_IPADDRESSTABLE_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_IPADDRESSTABLE_CONTAINER_GET) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
{
    T112_TEST_MFD_TABLE(ipAddressTable,
        (void)0, ipAddressRowStatus, COLUMN_IPADDRESSROWSTATUS_FLAG);
}
#endif

#ifdef T112_TEST_MFD_TABLE
#undef T112_TEST_MFD_TABLE
#endif

/*
 * 8. usmDHUserKeyTable multi-varbind key-change UNDO must restore both keys
 *    and lengths without overwriting or double-clearing on Own* undo.
 */
#if defined(USING_SNMP_USM_DH_OBJECTS_MIB_USMDHUSERKEYTABLE_MODULE) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
{
    static const u_char eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };
    static const u_char orig_auth[20] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20
    };
    static const u_char orig_priv[16] = {
        21, 22, 23, 24, 25, 26, 27, 28,
        29, 30, 31, 32, 33, 34, 35, 36
    };
    struct usmUser *u;
    usmDHUserKeyTable_rowreq_ctx *dh_ctx;

    u = usm_create_user();
    dh_ctx = usmDHUserKeyTable_allocate_rowreq_ctx(NULL, NULL);
    if (u && dh_ctx) {
        dh_ctx->undo = usmDHUserKeyTable_allocate_data();
        u->engineID = (u_char *)netsnmp_memdup(eng, sizeof(eng));
        u->engineIDLen = sizeof(eng);
        u->name = strdup("t112dh");
        u->secName = strdup("t112dh");
        u->authKey = (u_char *)netsnmp_memdup(orig_auth, sizeof(orig_auth));
        u->authKeyLen = sizeof(orig_auth);
        u->privKey = (u_char *)netsnmp_memdup(orig_priv, sizeof(orig_priv));
        u->privKeyLen = sizeof(orig_priv);
        if (dh_ctx->undo && u->engineID && u->name && u->secName &&
            u->authKey && u->privKey) {
            int r1, r2;

            usm_add_user(u);
            memcpy(dh_ctx->tbl_idx.usmUserEngineID, eng, sizeof(eng));
            dh_ctx->tbl_idx.usmUserEngineID_len = sizeof(eng);
            memcpy(dh_ctx->tbl_idx.usmUserName, "t112dh", 6);
            dh_ctx->tbl_idx.usmUserName_len = 6;

            r1 = usmDHUserAuthKeyChange_undo_setup(dh_ctx);
            SNMP_FREE(u->authKey);
            u->authKey = (u_char *)malloc(12);
            if (u->authKey) {
                memset(u->authKey, 0x33, 12);
                u->authKeyLen = 12;
            }
            r2 = usmDHUserOwnAuthKeyChange_undo_setup(dh_ctx);
            SNMP_FREE(u->authKey);
            u->authKey = (u_char *)malloc(8);
            if (u->authKey) {
                memset(u->authKey, 0x44, 8);
                u->authKeyLen = 8;
            }
            usmDHUserAuthKeyChange_undo(dh_ctx);
            usmDHUserOwnAuthKeyChange_undo(dh_ctx);
            OK(r1 == MFD_SUCCESS && r2 == MFD_SUCCESS &&
               u->authKey != NULL && u->authKeyLen == sizeof(orig_auth) &&
               memcmp(u->authKey, orig_auth, sizeof(orig_auth)) == 0 &&
               dh_ctx->undo->authKey == NULL,
               "usmDHUserKeyTable multi-varbind Auth+OwnAuth UNDO restores authKey");

            r1 = usmDHUserPrivKeyChange_undo_setup(dh_ctx);
            SNMP_FREE(u->privKey);
            u->privKey = (u_char *)malloc(10);
            if (u->privKey) {
                memset(u->privKey, 0x55, 10);
                u->privKeyLen = 10;
            }
            r2 = usmDHUserOwnPrivKeyChange_undo_setup(dh_ctx);
            SNMP_FREE(u->privKey);
            u->privKey = (u_char *)malloc(6);
            if (u->privKey) {
                memset(u->privKey, 0x66, 6);
                u->privKeyLen = 6;
            }
            usmDHUserPrivKeyChange_undo(dh_ctx);
            usmDHUserOwnPrivKeyChange_undo(dh_ctx);
            OK(r1 == MFD_SUCCESS && r2 == MFD_SUCCESS &&
               u->privKey != NULL && u->privKeyLen == sizeof(orig_priv) &&
               memcmp(u->privKey, orig_priv, sizeof(orig_priv)) == 0 &&
               dh_ctx->undo->privKey == NULL,
               "usmDHUserKeyTable multi-varbind Priv+OwnPriv UNDO restores privKey");

            usm_remove_user(u);
        } else {
            OK(0, "allocated usmDHUserKeyTable test user and undo context");
        }
        usm_free_user(u);
        usmDHUserKeyTable_release_rowreq_ctx(dh_ctx);
    } else {
        if (u)
            usm_free_user(u);
        if (dh_ctx)
            usmDHUserKeyTable_release_rowreq_ctx(dh_ctx);
        OK(0, "usmDHUserKeyTable test allocation succeeded");
    }
}
#endif

free_config();
#ifdef USING_AGENT_EXTEND_MODULE
shutdown_extend();
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE
shutdown_expExpressionTable();
#endif
#ifdef USING_UCD_SNMP_DLMOD_MODULE
shutdown_dlmod();
#endif
snmp_shutdown("snmpd");
shutdown_agent();
SOCK_CLEANUP;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
