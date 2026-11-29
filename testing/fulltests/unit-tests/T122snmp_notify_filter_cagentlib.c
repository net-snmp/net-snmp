/* HEADER Testing snmpNotifyFilterTable mask conversion and row storage */

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_DATA_STORAGE_MODULE)
printf("1..0 # skip snmpNotifyFilterTable_data_storage not compiled\n");
__did_plan = 1;
return 0;
#else
#include <net-snmp/library/vacm.h>
#include "snmp-notification-mib/snmpNotifyFilterTable/snmpNotifyFilterTable_data_storage.h"

#ifdef USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_MODULE
#include <net-snmp/agent/mfd.h>
#include "snmp-notification-mib/snmpNotifyFilterTable/snmpNotifyFilterTable_constants.h"
extern void     init_snmpNotifyFilterTable(void);
extern void     shutdown_snmpNotifyFilterTable(void);
extern int      snmpNotifyFilterTable_container_should_save(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
extern netsnmp_container *snmpNotifyFilterTable_container_get(void);
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_SIZE
extern int      snmpNotifyFilterTable_container_size(void);
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_REGISTRATION_GET
extern netsnmp_data_list *snmpNotifyFilterTable_registration_get(void);
#endif
extern snmpNotifyFilterTable_rowreq_ctx *
                snmpNotifyFilterTable_allocate_rowreq_ctx(void *user_init_ctx);
extern void     snmpNotifyFilterTable_release_rowreq_ctx(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
extern int      snmpNotifyFilterTable_index_to_oid(
                    netsnmp_index *oid_idx,
                    snmpNotifyFilterTable_mib_index *mib_idx);
extern int      handle_pdu(netsnmp_agent_session *asp);
#if !(defined(NETSNMP_NO_WRITE_SUPPORT) || defined(NETSNMP_DISABLE_SET_SUPPORT))
extern void     snmpNotifyFilterTable_valid_columns_set(
                    netsnmp_column_info *vc);
extern int      snmpNotifyFilterTable_undo_setup(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
extern int      snmpNotifyFilterTable_undo(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
extern int      snmpNotifyFilterStorageType_check_value(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx,
                    u_long snmpNotifyFilterStorageType_val);
extern int      snmpNotifyFilterRowStatus_check_value(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx,
                    u_long snmpNotifyFilterRowStatus_val);
extern int      snmpNotifyFilterStorageType_undo_setup(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
extern int      snmpNotifyFilterTable_check_dependencies(
                    snmpNotifyFilterTable_rowreq_ctx *rowreq_ctx);
#endif
#endif

#define TEST_CONFIG(line) do { char _cfg[] = line; netsnmp_config(_cfg); } while (0)

static const oid test_subtree1[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 1 };
static const oid test_subtree2[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 2 };
static oid test_match_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 1 };
static oid test_match_wild[] = { 99, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 1 };
static oid test_match_miss[] = { 1, 99, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 1 };
static u_char mask16[16] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50
};
static u_char mask17[17] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51
};
static const char name32[33] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char name32_b[33] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char name32_c[33] = "cccccccccccccccccccccccccccccccc";
static const char highbit_name[] = "\x80\xff" "hi";
snmpNotifyFilter_data_storage *row1, *row2, *bad_row, *hi_row;
struct vacm_viewEntry *vp;
char long_profile[200];

SOCK_STARTUP;

netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                       NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
init_agent("snmpd");
init_snmpNotifyFilterTable_data_storage();
#ifdef USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_MODULE
init_snmpNotifyFilterTable();
#endif

/*
 * 1. Adding a 16-octet mask must succeed, and converting it via
 *    snmpNotifyFilter_vacm_view_subtree() must copy 16 bytes (not
 *    16 * sizeof(oid)) without corrupting adjacent vacm_viewEntry fields
 *    or spilling into the following element.
 */
row1 = snmpNotifyFilter_storage_add((const u_char *)"poc", 3,
                                    test_subtree1, OID_LENGTH(test_subtree1),
                                    mask16, sizeof(mask16),
                                    SNMPNOTIFYFILTERTYPE_EXCLUDED);
OK(row1 != NULL, "snmpNotifyFilter_storage_add accepts 16-octet mask");

bad_row = snmpNotifyFilter_storage_add((const u_char *)"poc", 3,
                                       test_subtree2, OID_LENGTH(test_subtree2),
                                       mask17, sizeof(mask17),
                                       SNMPNOTIFYFILTERTYPE_EXCLUDED);
OK(bad_row == NULL, "snmpNotifyFilter_storage_add rejects 17-octet mask");

bad_row = snmpNotifyFilter_storage_add((const u_char *)"", 0,
                                       test_subtree2, OID_LENGTH(test_subtree2),
                                       mask16, sizeof(mask16),
                                       SNMPNOTIFYFILTERTYPE_INCLUDED);
OK(bad_row == NULL, "snmpNotifyFilter_storage_add rejects empty profile name");

bad_row = snmpNotifyFilter_storage_add((const u_char *)"poc", 3,
                                       test_subtree2, OID_LENGTH(test_subtree2),
                                       mask16, sizeof(mask16), 99);
OK(bad_row == NULL, "snmpNotifyFilter_storage_add rejects invalid filterType");

bad_row = snmpNotifyFilter_storage_add((const u_char *)"poc", 3,
                                       test_subtree2, 0,
                                       mask16, sizeof(mask16),
                                       SNMPNOTIFYFILTERTYPE_INCLUDED);
OK(bad_row == NULL, "snmpNotifyFilter_storage_add rejects empty subtree");

{
    oid long_subtree[MAX_snmpNotifyFilterTable_IDX_LEN];
    size_t j;

    for (j = 0; j < OID_LENGTH(long_subtree); j++)
        long_subtree[j] = (oid)(j + 1);
    bad_row = snmpNotifyFilter_storage_add((const u_char *)name32, 32,
                                           long_subtree,
                                           MAX_snmpNotifyFilterTable_IDX_LEN - 32,
                                           mask16, sizeof(mask16),
                                           SNMPNOTIFYFILTERTYPE_INCLUDED);
    OK(bad_row == NULL,
       "snmpNotifyFilter_storage_add rejects combined index length > 117");
}

vp = snmpNotifyFilter_vacm_view_subtree("poc");
OK(vp != NULL, "snmpNotifyFilter_vacm_view_subtree returns entry for poc");
if (vp != NULL) {
    OK(vp[0].viewMaskLen == sizeof(mask16),
       "viewMaskLen is preserved (16 octets)");
    OK(memcmp(vp[0].viewMask, mask16, sizeof(mask16)) == 0,
       "viewMask octets match stored filter mask");
    OK(vp[0].viewType == SNMPNOTIFYFILTERTYPE_EXCLUDED,
       "viewType is preserved");
    OK(vp[0].viewStorageType == 0 && vp[0].viewStatus == 0 &&
       vp[0].bitMask == 0 && vp[0].reserved == NULL,
       "adjacent vacm_viewEntry fields are not corrupted");
    OK(vp[0].next == NULL, "single-entry list terminates cleanly");
    OK(vp[1].viewName[0] == 0, "no spill into terminator element");
    {
        struct vacm_viewEntry *matched;

        matched = netsnmp_view_get(vp, "poc", test_match_oid,
                                   OID_LENGTH(test_match_oid), VACM_MODE_FIND);
        OK(matched == &vp[0] && matched->viewType == SNMPNOTIFYFILTERTYPE_EXCLUDED,
           "netsnmp_view_get matches 16-octet mask entry");
        matched = netsnmp_view_get(vp, "poc", test_match_wild,
                                   OID_LENGTH(test_match_wild), VACM_MODE_FIND);
        OK(matched == &vp[0],
           "netsnmp_view_get wildcards 0-bit mask position");
        matched = netsnmp_view_get(vp, "poc", test_match_miss,
                                   OID_LENGTH(test_match_miss), VACM_MODE_FIND);
        OK(matched == NULL,
           "netsnmp_view_get enforces 1-bit mask position");
    }
    free(vp);
}

/*
 * 2. Multiple 16-octet mask rows in the same profile convert cleanly.
 */
row2 = snmpNotifyFilter_storage_add((const u_char *)"poc", 3,
                                    test_subtree2, OID_LENGTH(test_subtree2),
                                    mask16, sizeof(mask16),
                                    SNMPNOTIFYFILTERTYPE_INCLUDED);
OK(row2 != NULL, "second 16-octet mask row added");

vp = snmpNotifyFilter_vacm_view_subtree("poc");
OK(vp != NULL && vp[0].next == &vp[1] && vp[1].next == NULL,
   "two-entry view list linked properly");
if (vp != NULL) {
    OK(vp[0].viewMaskLen == sizeof(mask16) &&
       vp[1].viewMaskLen == sizeof(mask16),
       "both entries preserve 16-octet viewMaskLen");
    OK(vp[1].viewName[0] == 3 && memcmp(&vp[1].viewName[1], "poc", 3) == 0,
       "second entry viewName is intact");
    free(vp);
}

/*
 * 3. Oversized profile name must return NULL without stack overflow, and
 *    high-bit profile name bytes must not be sign-extended in OID indexes.
 */
memset(long_profile, 'A', sizeof(long_profile) - 1);
long_profile[sizeof(long_profile) - 1] = '\0';
vp = snmpNotifyFilter_vacm_view_subtree(long_profile);
OK(vp == NULL, "oversized profile name safely returns NULL");
free(vp);

hi_row = snmpNotifyFilter_storage_add((const u_char *)highbit_name,
                                      strlen(highbit_name),
                                      test_subtree1, OID_LENGTH(test_subtree1),
                                      mask16, sizeof(mask16),
                                      SNMPNOTIFYFILTERTYPE_INCLUDED);
OK(hi_row != NULL, "high-bit profile name row added");
vp = snmpNotifyFilter_vacm_view_subtree(highbit_name);
OK(vp != NULL && (size_t)(u_char)vp[0].viewName[0] == strlen(highbit_name) &&
   memcmp(&vp[0].viewName[1], highbit_name, strlen(highbit_name)) == 0,
   "high-bit profile name converts without sign extension");
free(vp);

/*
 * 4. Config-file parser accepts full 16-octet masks and 32-byte profile
 *    names while rejecting oversized hex and plain-string values instead
 *    of silently zeroing or truncating them.
 */
{
    netsnmp_container *sc = snmpNotifyFilter_storage_container_get();
    size_t             before_bad_hex;

    TEST_CONFIG(
        "notificationFilter cfg16 .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x41414141414141414141414141414141 excluded");
    TEST_CONFIG(
        "notificationFilter badhex17 .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x4141414141414141414141414141414142 excluded");
    TEST_CONFIG(
        "notificationFilter badstr17 .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "ABCDEFGHIJKLMNOPQ excluded");
    TEST_CONFIG(
        "notificationFilter badhxfg .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0xfg excluded");
    TEST_CONFIG(
        "notificationFilter badhxneg .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x-1 excluded");
    TEST_CONFIG(
        "notificationFilter badhxpos .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x+1 excluded");
    TEST_CONFIG(
        "notificationFilter badhx0x .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x0x excluded");
    TEST_CONFIG(
        "notificationFilter badnull NULL 0xff included");
    TEST_CONFIG(
        "notificationFilter aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
        ".1.3.6.1.4.1.8072.3.1.5.4.0.9 0xff included");
    TEST_CONFIG(
        "notificationFilter bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb "
        ".1.3.6.1.4.1.8072.3.1.5.4.0.9 0xff included");
    netsnmp_config_process_memories();

    before_bad_hex = sc ? CONTAINER_SIZE(sc) : 0;
    TEST_CONFIG(
        "notificationFilter "
        "0x636363636363636363636363636363636363636363636363636363636363636363 "
        ".1.3.6.1.4.1.8072.3.1.5.4.0.9 0xff included");
    netsnmp_config_process_memories();
    OK(sc != NULL && CONTAINER_SIZE(sc) == before_bad_hex,
       "notificationFilter 33-byte hex profile name does not insert a row");
}
vp = snmpNotifyFilter_vacm_view_subtree("cfg16");
OK(vp != NULL, "notificationFilter config line accepts 16-octet hex mask");
if (vp != NULL) {
    OK(vp[0].viewMaskLen == 16 && vp[0].viewMask[0] == 0x41 &&
       vp[0].viewMask[15] == 0x41,
       "config-parsed 16-octet mask preserved intact");
    OK(vp[0].viewType == SNMPNOTIFYFILTERTYPE_EXCLUDED,
       "config-parsed filter type preserved");
    free(vp);
}

vp = snmpNotifyFilter_vacm_view_subtree("badhex17");
OK(vp == NULL, "notificationFilter rejects 17-octet hex mask");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badstr17");
OK(vp == NULL, "notificationFilter rejects 17-char plain mask");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badhxfg");
OK(vp == NULL, "notificationFilter rejects malformed hex mask 0xfg");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badhxneg");
OK(vp == NULL, "notificationFilter rejects signed hex mask 0x-1");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badhxpos");
OK(vp == NULL, "notificationFilter rejects signed hex mask 0x+1");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badhx0x");
OK(vp == NULL, "notificationFilter rejects malformed hex mask 0x0x");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree("badnull");
OK(vp == NULL, "notificationFilter rejects empty NULL subtree");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree(name32);
OK(vp != NULL && (u_char)vp[0].viewName[0] == 32 &&
   memcmp(&vp[0].viewName[1], name32, 32) == 0,
   "notificationFilter accepts full 32-byte profile name");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree(name32_b);
OK(vp == NULL, "notificationFilter rejects 33-char plain profile name");
free(vp);

vp = snmpNotifyFilter_vacm_view_subtree(name32_c);
OK(vp == NULL, "notificationFilter does not truncate 33-byte hex profile name");
free(vp);

#ifdef USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_MODULE
/*
 * 5. MFD persistence callback and container share the exact same row type
 *    (no heap OOB read on StorageType/RowStatus).
 */
if (row1 != NULL) {
    OK(snmpNotifyFilterTable_container_should_save(row1) == 0,
       "config/storage row (readOnly) does not OOB-read and is not persisted");
}

{
    snmpNotifyFilterTable_rowreq_ctx *mfd_row;
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
    netsnmp_container *c = snmpNotifyFilterTable_container_get();
#else
    netsnmp_container *c = snmpNotifyFilter_storage_container_get();
#endif

    OK(c != NULL, "MFD container is available");
    mfd_row = (c != NULL) ? snmpNotifyFilterTable_allocate_rowreq_ctx(NULL)
                          : NULL;
    OK(mfd_row != NULL, "MFD rowreq_ctx allocated");
    if (c != NULL && mfd_row != NULL) {
        OK(snmpNotifyFilterTable_container_should_save(mfd_row) == 1,
           "nonVolatile MFD row is persisted");

        mfd_row->data.snmpNotifyFilterStorageType = SNMP_STORAGE_PERMANENT;
        OK(snmpNotifyFilterTable_container_should_save(mfd_row) == 1,
           "permanent MFD row is persisted");

        mfd_row->data.snmpNotifyFilterStorageType = SNMP_STORAGE_VOLATILE;
        OK(snmpNotifyFilterTable_container_should_save(mfd_row) == 0,
           "volatile MFD row is not persisted");

        mfd_row->data.snmpNotifyFilterStorageType = SNMP_STORAGE_OTHER;
        OK(snmpNotifyFilterTable_container_should_save(mfd_row) == 0,
           "other MFD row is not persisted");

        mfd_row->data.snmpNotifyFilterStorageType = SNMP_STORAGE_NONVOLATILE;

        memcpy(mfd_row->tbl_idx.snmpNotifyFilterProfileName, "mfdprof", 7);
        mfd_row->tbl_idx.snmpNotifyFilterProfileName_len = 7;
        memcpy(mfd_row->tbl_idx.snmpNotifyFilterSubtree, test_subtree1,
               sizeof(test_subtree1));
        mfd_row->tbl_idx.snmpNotifyFilterSubtree_len =
            OID_LENGTH(test_subtree1);
        memcpy(mfd_row->data.snmpNotifyFilterMask, mask16, sizeof(mask16));
        mfd_row->data.snmpNotifyFilterMask_len = sizeof(mask16);
        mfd_row->data.snmpNotifyFilterType = SNMPNOTIFYFILTERTYPE_INCLUDED;
        mfd_row->data.snmpNotifyFilterRowStatus = RS_NOTINSERVICE;

        mfd_row->oid_idx.len = MAX_snmpNotifyFilterTable_IDX_LEN;
        OK(snmpNotifyFilterTable_index_to_oid(&mfd_row->oid_idx,
                                              &mfd_row->tbl_idx) ==
           SNMP_ERR_NOERROR, "encoded MFD row index to OID");
        OK(CONTAINER_INSERT(c, mfd_row) == 0,
           "MFD row inserted into shared container");

        vp = snmpNotifyFilter_vacm_view_subtree("mfdprof");
        OK(vp == NULL, "inactive MFD row is skipped by notification filter");
        free(vp);

        mfd_row->data.snmpNotifyFilterRowStatus = RS_ACTIVE;
        vp = snmpNotifyFilter_vacm_view_subtree("mfdprof");
        OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16),
           "active MFD row converts 16-octet mask cleanly");
        free(vp);

#if !(defined(NETSNMP_NO_WRITE_SUPPORT) || defined(NETSNMP_DISABLE_SET_SUPPORT))
        /*
         * Verify createAndWait transitions to notInService, ST_READONLY rows
         * reject writes/destroys, and rolled-back destroy clears
         * MFD_ROW_DELETED so the existing row stays alive in the container.
         */
        {
            snmpNotifyFilterTable_rowreq_ctx *caw_row;
            int                               dep_rc;

            caw_row = snmpNotifyFilterTable_allocate_rowreq_ctx(NULL);
            OK(caw_row != NULL, "allocated row for createAndWait check");
            if (caw_row != NULL) {
                caw_row->undo = SNMP_MALLOC_TYPEDEF(snmpNotifyFilterTable_undo_data);
                OK(caw_row->undo != NULL, "allocated undo data for createAndWait check");
                if (caw_row->undo != NULL) {
                    caw_row->rowreq_flags |= MFD_ROW_CREATED;
                    snmpNotifyFilterTable_undo_setup(caw_row);
                    snmpNotifyFilterStorageType_undo_setup(caw_row);
                    OK(caw_row->undo->snmpNotifyFilterStorageType == SNMP_STORAGE_NONE,
                       "StorageType undo_setup preserves SNMP_STORAGE_NONE on created row");
                    OK(snmpNotifyFilterStorageType_check_value(caw_row, STORAGETYPE_PERMANENT) != MFD_SUCCESS &&
                       snmpNotifyFilterStorageType_check_value(caw_row, STORAGETYPE_READONLY) != MFD_SUCCESS,
                       "new row rejects permanent and readOnly StorageType");
                    caw_row->column_set_flags = COLUMN_SNMPNOTIFYFILTERROWSTATUS_FLAG;
                    caw_row->data.snmpNotifyFilterRowStatus = ROWSTATUS_CREATEANDWAIT;
                    dep_rc = snmpNotifyFilterTable_check_dependencies(caw_row);
                    OK(dep_rc == MFD_SUCCESS &&
                       caw_row->data.snmpNotifyFilterRowStatus == ROWSTATUS_NOTINSERVICE,
                       "createAndWait transitions to notInService");
                }
                snmpNotifyFilterTable_release_rowreq_ctx(caw_row);
            }

            if (row1 != NULL) {
                OK(snmpNotifyFilterStorageType_check_value(row1, STORAGETYPE_NONVOLATILE) != MFD_SUCCESS,
                   "ST_READONLY row rejects StorageType change");
                OK(snmpNotifyFilterRowStatus_check_value(row1, ROWSTATUS_DESTROY) != MFD_SUCCESS,
                   "ST_READONLY row rejects RowStatus destroy in check_value");
                row1->undo = SNMP_MALLOC_TYPEDEF(snmpNotifyFilterTable_undo_data);
                OK(row1->undo != NULL, "allocated undo data for ST_READONLY check");
                if (row1->undo != NULL) {
                    snmpNotifyFilterTable_undo_setup(row1);
                    row1->column_set_flags = COLUMN_SNMPNOTIFYFILTERROWSTATUS_FLAG;
                    row1->undo->snmpNotifyFilterRowStatus = row1->data.snmpNotifyFilterRowStatus;
                    row1->data.snmpNotifyFilterRowStatus = ROWSTATUS_DESTROY;
                    dep_rc = snmpNotifyFilterTable_check_dependencies(row1);
                    OK(dep_rc != MFD_SUCCESS,
                       "ST_READONLY row rejects RowStatus destroy");
                    row1->data.snmpNotifyFilterRowStatus = row1->undo->snmpNotifyFilterRowStatus;
                    row1->column_set_flags = 0;
                    SNMP_FREE(row1->undo);
                }
            }

            OK(snmpNotifyFilterStorageType_check_value(mfd_row, STORAGETYPE_PERMANENT) != MFD_SUCCESS &&
               snmpNotifyFilterStorageType_check_value(mfd_row, STORAGETYPE_READONLY) != MFD_SUCCESS,
               "nonVolatile row rejects transition to permanent or readOnly");

            mfd_row->data.snmpNotifyFilterStorageType = STORAGETYPE_PERMANENT;
            OK(snmpNotifyFilterStorageType_check_value(mfd_row, STORAGETYPE_NONVOLATILE) != MFD_SUCCESS,
               "permanent row rejects StorageType change");
            mfd_row->undo = SNMP_MALLOC_TYPEDEF(snmpNotifyFilterTable_undo_data);
            OK(mfd_row->undo != NULL, "allocated undo data for permanent check");
            if (mfd_row->undo != NULL) {
                snmpNotifyFilterTable_undo_setup(mfd_row);
                mfd_row->undo->snmpNotifyFilterRowStatus =
                    mfd_row->data.snmpNotifyFilterRowStatus;
                mfd_row->column_set_flags = COLUMN_SNMPNOTIFYFILTERROWSTATUS_FLAG;
                mfd_row->data.snmpNotifyFilterRowStatus = ROWSTATUS_DESTROY;
                dep_rc = snmpNotifyFilterTable_check_dependencies(mfd_row);
                OK(dep_rc != MFD_SUCCESS,
                   "permanent row rejects RowStatus destroy");
                mfd_row->data.snmpNotifyFilterRowStatus =
                    mfd_row->undo->snmpNotifyFilterRowStatus;
                mfd_row->column_set_flags = 0;
                SNMP_FREE(mfd_row->undo);
            }
            mfd_row->data.snmpNotifyFilterStorageType = STORAGETYPE_NONVOLATILE;

            mfd_row->undo = SNMP_MALLOC_TYPEDEF(snmpNotifyFilterTable_undo_data);
            OK(mfd_row->undo != NULL, "allocated undo data for destroy check");
            if (mfd_row->undo != NULL) {
                snmpNotifyFilterTable_undo_setup(mfd_row);
                mfd_row->undo->snmpNotifyFilterRowStatus =
                    mfd_row->data.snmpNotifyFilterRowStatus;
                mfd_row->column_set_flags = COLUMN_SNMPNOTIFYFILTERROWSTATUS_FLAG;
                mfd_row->data.snmpNotifyFilterRowStatus = ROWSTATUS_DESTROY;
                dep_rc = snmpNotifyFilterTable_check_dependencies(mfd_row);
                OK(dep_rc == MFD_SUCCESS &&
                   (mfd_row->rowreq_flags & MFD_ROW_DELETED) != 0,
                   "writable row destroy sets MFD_ROW_DELETED");
                snmpNotifyFilterTable_undo(mfd_row);
                mfd_row->data.snmpNotifyFilterRowStatus =
                    mfd_row->undo->snmpNotifyFilterRowStatus;
                mfd_row->column_set_flags = 0;
                SNMP_FREE(mfd_row->undo);
            }
            OK((mfd_row->rowreq_flags & MFD_ROW_DELETED) == 0,
               "undo clears MFD_ROW_DELETED so rolled-back row is not freed");

            /*
             * Verify _snmpNotifyFilterTable_check_column() rejects SETs on
             * ST_READONLY rows and a committed SET clears MFD_ROW_DIRTY.
             */
            if (row1 != NULL) {
                oid                    set_oid[MAX_OID_LEN];
                size_t                 set_oid_len = 0;
                u_char                 new_mask = 0xff;
                netsnmp_pdu           *pdu;
                netsnmp_agent_session *asp;
                int                    status;
                static const oid       col_prefix[] = {
                    1, 3, 6, 1, 6, 3, 13, 1, 3, 1, COLUMN_SNMPNOTIFYFILTERMASK
                };

                memcpy(set_oid, col_prefix, sizeof(col_prefix));
                set_oid_len = OID_LENGTH(col_prefix);
                memcpy(set_oid + set_oid_len, row1->oid_idx.oids,
                       row1->oid_idx.len * sizeof(oid));
                set_oid_len += row1->oid_idx.len;

                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, set_oid, set_oid_len,
                                      ASN_OCTET_STR, &new_mask, 1);
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for ST_READONLY SET");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    OK(status == SNMP_ERR_NOTWRITABLE,
                       "_check_column rejects SET on ST_READONLY row with notWritable");
                    OK(row1->data.snmpNotifyFilterMask_len == sizeof(mask16) &&
                       memcmp(row1->data.snmpNotifyFilterMask, mask16,
                              sizeof(mask16)) == 0,
                       "ST_READONLY row mask unchanged after rejected SET");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);
            }
            {
                oid                    set_oid[MAX_OID_LEN];
                size_t                 set_oid_len = 0;
                long                   new_type = SNMPNOTIFYFILTERTYPE_EXCLUDED;
                netsnmp_pdu           *pdu;
                netsnmp_agent_session *asp;
                int                    status;
                static const oid       col_prefix[] = {
                    1, 3, 6, 1, 6, 3, 13, 1, 3, 1, COLUMN_SNMPNOTIFYFILTERTYPE
                };

                memcpy(set_oid, col_prefix, sizeof(col_prefix));
                set_oid_len = OID_LENGTH(col_prefix);
                memcpy(set_oid + set_oid_len, mfd_row->oid_idx.oids,
                       mfd_row->oid_idx.len * sizeof(oid));
                set_oid_len += mfd_row->oid_idx.len;

                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, set_oid, set_oid_len,
                                      ASN_INTEGER, &new_type, sizeof(new_type));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for writable row SET");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    OK(status == SNMP_ERR_NOERROR &&
                       mfd_row->data.snmpNotifyFilterType ==
                       SNMPNOTIFYFILTERTYPE_EXCLUDED,
                       "handle_pdu commits SET on nonVolatile MFD row");
                    OK((mfd_row->rowreq_flags & MFD_ROW_DIRTY) == 0,
                       "irreversible_commit clears MFD_ROW_DIRTY on committed row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);
                mfd_row->data.snmpNotifyFilterType = SNMPNOTIFYFILTERTYPE_INCLUDED;
            }
            /*
             * End-to-end handle_pdu() SET lifecycle checks:
             *  - createAndWait -> notInService, then destroy
             *  - createAndGo -> active, then destroy
             *  - failed row creation releases uncommitted MFD_ROW_CREATED row
             *  - multi-row rollback of destroy on a previously committed row
             *    clears MFD_ROW_DELETED and keeps the row alive
             */
            {
                static const oid rs_prefix[] = {
                    1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                    COLUMN_SNMPNOTIFYFILTERROWSTATUS
                };
                static const oid st_prefix[] = {
                    1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                    COLUMN_SNMPNOTIFYFILTERSTORAGETYPE
                };
                /* index: "e2e" (len 3: 101, 50, 101) + .1.3.6.1.4.1.8072.3.1.5.4.0.9 */
                static const oid e2e_idx[] = {
                    3, 101, 50, 101,
                    1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                };
                oid                    rs_oid[MAX_OID_LEN];
                oid                    st_oid[MAX_OID_LEN];
                oid                    mfd_rs_oid[MAX_OID_LEN];
                oid                    perm_rs_oid[MAX_OID_LEN];
                size_t                 rs_oid_len, st_oid_len;
                size_t                 mfd_rs_oid_len, perm_rs_oid_len;
                long                   val;
                size_t                 size_before;
                netsnmp_index          find_idx;
                snmpNotifyFilterTable_rowreq_ctx *found_row;
                netsnmp_pdu           *pdu;
                netsnmp_agent_session *asp;
                int                    status;

                memcpy(rs_oid, rs_prefix, sizeof(rs_prefix));
                rs_oid_len = OID_LENGTH(rs_prefix);
                memcpy(rs_oid + rs_oid_len, e2e_idx, sizeof(e2e_idx));
                rs_oid_len += OID_LENGTH(e2e_idx);

                memcpy(st_oid, st_prefix, sizeof(st_prefix));
                st_oid_len = OID_LENGTH(st_prefix);
                memcpy(st_oid + st_oid_len, e2e_idx, sizeof(e2e_idx));
                st_oid_len += OID_LENGTH(e2e_idx);

                find_idx.oids = NETSNMP_REMOVE_CONST(oid *, e2e_idx);
                find_idx.len = OID_LENGTH(e2e_idx);

                /* 1) createAndWait -> notInService -> destroy */
                size_before = CONTAINER_SIZE(c);
                val = ROWSTATUS_CREATEANDWAIT;
                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, rs_oid, rs_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for createAndWait");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    found_row = CONTAINER_FIND(c, &find_idx);
                    OK(status == SNMP_ERR_NOERROR && found_row != NULL &&
                       found_row->data.snmpNotifyFilterRowStatus ==
                       ROWSTATUS_NOTINSERVICE,
                       "handle_pdu createAndWait creates notInService row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);

                val = ROWSTATUS_DESTROY;
                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, rs_oid, rs_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for destroy");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    OK(status == SNMP_ERR_NOERROR &&
                       CONTAINER_FIND(c, &find_idx) == NULL &&
                       CONTAINER_SIZE(c) == size_before,
                       "handle_pdu destroy removes created row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);

                /* 2) createAndGo -> active -> destroy */
                val = ROWSTATUS_CREATEANDGO;
                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, rs_oid, rs_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for createAndGo");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    found_row = CONTAINER_FIND(c, &find_idx);
                    OK(status == SNMP_ERR_NOERROR && found_row != NULL &&
                       found_row->data.snmpNotifyFilterRowStatus ==
                       ROWSTATUS_ACTIVE,
                       "handle_pdu createAndGo creates active row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);

                val = ROWSTATUS_DESTROY;
                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                snmp_pdu_add_variable(pdu, rs_oid, rs_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for createAndGo destroy");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    OK(status == SNMP_ERR_NOERROR &&
                       CONTAINER_FIND(c, &find_idx) == NULL &&
                       CONTAINER_SIZE(c) == size_before,
                       "handle_pdu destroy removes createAndGo row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);

                /* 3) Failed creation releases uncommitted MFD_ROW_CREATED row */
                pdu = snmp_pdu_create(SNMP_MSG_SET);
                pdu->version = SNMP_VERSION_3;
                pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                val = ROWSTATUS_CREATEANDGO;
                snmp_pdu_add_variable(pdu, rs_oid, rs_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                val = STORAGETYPE_PERMANENT;
                snmp_pdu_add_variable(pdu, st_oid, st_oid_len,
                                      ASN_INTEGER, &val, sizeof(val));
                asp = init_agent_snmp_session(NULL, pdu);
                OK(asp != NULL, "init_agent_snmp_session for failed row create");
                if (asp != NULL) {
                    status = handle_pdu(asp);
                    OK(status != SNMP_ERR_NOERROR &&
                       CONTAINER_FIND(c, &find_idx) == NULL &&
                       CONTAINER_SIZE(c) == size_before,
                       "handle_pdu failed create rejects ST_PERMANENT without leaking row");
                    free_agent_snmp_session(asp);
                }
                snmp_free_pdu(pdu);

                /* 4) Multi-row SET rollback on previously committed mfd_row */
                {
                    snmpNotifyFilterTable_rowreq_ctx *perm_row;

                    perm_row = snmpNotifyFilterTable_allocate_rowreq_ctx(NULL);
                    OK(perm_row != NULL, "allocated ST_PERMANENT row for rollback test");
                    if (perm_row != NULL) {
                        memcpy(perm_row->tbl_idx.snmpNotifyFilterProfileName,
                               "perm", 4);
                        perm_row->tbl_idx.snmpNotifyFilterProfileName_len = 4;
                        memcpy(perm_row->tbl_idx.snmpNotifyFilterSubtree,
                               test_subtree1, sizeof(test_subtree1));
                        perm_row->tbl_idx.snmpNotifyFilterSubtree_len =
                            OID_LENGTH(test_subtree1);
                        perm_row->data.snmpNotifyFilterStorageType =
                            STORAGETYPE_PERMANENT;
                        perm_row->data.snmpNotifyFilterRowStatus =
                            ROWSTATUS_ACTIVE;
                        perm_row->oid_idx.len =
                            MAX_snmpNotifyFilterTable_IDX_LEN;
                        OK(snmpNotifyFilterTable_index_to_oid(&perm_row->oid_idx,
                                                              &perm_row->tbl_idx) ==
                           SNMP_ERR_NOERROR,
                           "encoded ST_PERMANENT row index to OID");
                        OK(CONTAINER_INSERT(c, perm_row) == 0,
                           "inserted ST_PERMANENT row for multi-row rollback");

                        memcpy(mfd_rs_oid, rs_prefix, sizeof(rs_prefix));
                        mfd_rs_oid_len = OID_LENGTH(rs_prefix);
                        memcpy(mfd_rs_oid + mfd_rs_oid_len,
                               mfd_row->oid_idx.oids,
                               mfd_row->oid_idx.len * sizeof(oid));
                        mfd_rs_oid_len += mfd_row->oid_idx.len;

                        memcpy(perm_rs_oid, rs_prefix, sizeof(rs_prefix));
                        perm_rs_oid_len = OID_LENGTH(rs_prefix);
                        memcpy(perm_rs_oid + perm_rs_oid_len,
                               perm_row->oid_idx.oids,
                               perm_row->oid_idx.len * sizeof(oid));
                        perm_rs_oid_len += perm_row->oid_idx.len;

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        val = ROWSTATUS_DESTROY;
                        snmp_pdu_add_variable(pdu, mfd_rs_oid, mfd_rs_oid_len,
                                              ASN_INTEGER, &val, sizeof(val));
                        snmp_pdu_add_variable(pdu, perm_rs_oid, perm_rs_oid_len,
                                              ASN_INTEGER, &val, sizeof(val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for multi-row destroy rollback");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_WRONGVALUE,
                               "multi-row destroy fails with wrongValue when second row is ST_PERMANENT");
                            OK(CONTAINER_FIND(c, &mfd_row->oid_idx) == mfd_row &&
                               mfd_row->data.snmpNotifyFilterRowStatus ==
                               ROWSTATUS_ACTIVE &&
                               (mfd_row->rowreq_flags & MFD_ROW_DELETED) == 0 &&
                               perm_row->data.snmpNotifyFilterRowStatus ==
                               ROWSTATUS_ACTIVE &&
                               perm_row->undo == NULL,
                               "rolled-back multi-row destroy keeps mfd_row and perm_row active and clears MFD_ROW_DELETED");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);

                        /*
                         * Exercise MODE_SET_ACTION -> MODE_SET_UNDO rollback of
                         * MFD_ROW_DELETED: varbind 1 destroys mfd_row while
                         * varbinds 2+3 combine Mask + destroy on a second
                         * nonVolatile row (passes RESERVE1, fails in
                         * check_dependencies() during ACTION).
                         */
                        {
                            static const oid mask_prefix[] = {
                                1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                                COLUMN_SNMPNOTIFYFILTERMASK
                            };
                            oid perm_mask_oid[MAX_OID_LEN];
                            size_t perm_mask_oid_len;
                            u_char perm_new_mask[2] = { 0xaa, 0x55 };
                            u_char bad_mask[1] = { 0x22 };

                            memcpy(perm_mask_oid, mask_prefix,
                                   sizeof(mask_prefix));
                            perm_mask_oid_len = OID_LENGTH(mask_prefix);
                            memcpy(perm_mask_oid + perm_mask_oid_len,
                                   perm_row->oid_idx.oids,
                                   perm_row->oid_idx.len * sizeof(oid));
                            perm_mask_oid_len += perm_row->oid_idx.len;

                            /*
                             * RFC 2579: non-StorageType writable columns on a
                             * ST_PERMANENT row may be modified via SNMP SET.
                             */
                            pdu = snmp_pdu_create(SNMP_MSG_SET);
                            pdu->version = SNMP_VERSION_3;
                            pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            snmp_pdu_add_variable(pdu, perm_mask_oid,
                                                  perm_mask_oid_len,
                                                  ASN_OCTET_STR, perm_new_mask,
                                                  sizeof(perm_new_mask));
                            asp = init_agent_snmp_session(NULL, pdu);
                            OK(asp != NULL,
                               "init_agent_snmp_session for ST_PERMANENT Mask SET");
                            if (asp != NULL) {
                                status = handle_pdu(asp);
                                OK(status == SNMP_ERR_NOERROR &&
                                   perm_row->data.snmpNotifyFilterMask_len ==
                                   sizeof(perm_new_mask) &&
                                   memcmp(perm_row->data.snmpNotifyFilterMask,
                                          perm_new_mask,
                                          sizeof(perm_new_mask)) == 0 &&
                                   perm_row->data.snmpNotifyFilterStorageType ==
                                   STORAGETYPE_PERMANENT,
                                   "ST_PERMANENT row allows modifying Mask column");
                                free_agent_snmp_session(asp);
                            }
                            snmp_free_pdu(pdu);

                            perm_row->data.snmpNotifyFilterMask_len = 0;
                            perm_row->data.snmpNotifyFilterStorageType =
                                STORAGETYPE_NONVOLATILE;

                            pdu = snmp_pdu_create(SNMP_MSG_SET);
                            pdu->version = SNMP_VERSION_3;
                            pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            val = ROWSTATUS_DESTROY;
                            snmp_pdu_add_variable(pdu, mfd_rs_oid,
                                                  mfd_rs_oid_len, ASN_INTEGER,
                                                  &val, sizeof(val));
                            snmp_pdu_add_variable(pdu, perm_mask_oid,
                                                  perm_mask_oid_len,
                                                  ASN_OCTET_STR, bad_mask,
                                                  sizeof(bad_mask));
                            snmp_pdu_add_variable(pdu, perm_rs_oid,
                                                  perm_rs_oid_len, ASN_INTEGER,
                                                  &val, sizeof(val));
                            asp = init_agent_snmp_session(NULL, pdu);
                            OK(asp != NULL,
                               "init_agent_snmp_session for ACTION->UNDO multi-row destroy rollback");
                            if (asp != NULL) {
                                status = handle_pdu(asp);
                                OK(status == SNMP_ERR_INCONSISTENTVALUE,
                                   "multi-row destroy + Mask fails in ACTION with inconsistentValue");
                                OK(CONTAINER_FIND(c, &mfd_row->oid_idx) ==
                                   mfd_row &&
                                   mfd_row->data.snmpNotifyFilterRowStatus ==
                                   ROWSTATUS_ACTIVE &&
                                   (mfd_row->rowreq_flags & MFD_ROW_DELETED) == 0 &&
                                   perm_row->data.snmpNotifyFilterRowStatus ==
                                   ROWSTATUS_ACTIVE &&
                                   perm_row->data.snmpNotifyFilterMask_len == 0 &&
                                   perm_row->undo == NULL,
                                   "ACTION->UNDO rollback restores both rows and clears MFD_ROW_DELETED");
                                free_agent_snmp_session(asp);
                            }
                            snmp_free_pdu(pdu);
                        }
                        CONTAINER_REMOVE(c, perm_row);
                        snmpNotifyFilterTable_release_rowreq_ctx(perm_row);
                    }

                    /*
                     * Multi-varbind SET with an out-of-range column in varbind
                     * 1 followed by createAndGo on a non-existent row in
                     * varbind 2 must fail cleanly without leaking a rowreq_ctx.
                     */
                    {
                        static const oid badcol_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1, 1,
                            3, 'm', 'v', '1',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        static const oid newrow_rs_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERROWSTATUS,
                            3, 'm', 'v', '1',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        long create_val = ROWSTATUS_CREATEANDGO;

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, badcol_oid,
                                              OID_LENGTH(badcol_oid),
                                              ASN_OBJECT_ID, test_subtree1,
                                              sizeof(test_subtree1));
                        snmp_pdu_add_variable(pdu, newrow_rs_oid,
                                              OID_LENGTH(newrow_rs_oid),
                                              ASN_INTEGER, &create_val,
                                              sizeof(create_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for multi-varbind invalid-column SET");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOTWRITABLE,
                               "multi-varbind SET with column 1 + createAndGo fails with notWritable");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);
                        vp = snmpNotifyFilter_vacm_view_subtree("mv1");
                        OK(vp == NULL,
                           "failed multi-varbind SET does not create mv1 row");
                        free(vp);
                    }

                    /*
                     * Reverse order: valid createAndGo in varbind 1 followed
                     * by an out-of-range column in varbind 2 must clear
                     * table_info on varbind 1 so FREE mode does not leak or
                     * mis-dispatch to child handlers.
                     */
                    {
                        static const oid newrow2_rs_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERROWSTATUS,
                            3, 'm', 'v', '2',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        static const oid badcol2_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1, 1,
                            3, 'm', 'v', '2',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        long create_val = ROWSTATUS_CREATEANDGO;

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, newrow2_rs_oid,
                                              OID_LENGTH(newrow2_rs_oid),
                                              ASN_INTEGER, &create_val,
                                              sizeof(create_val));
                        snmp_pdu_add_variable(pdu, badcol2_oid,
                                              OID_LENGTH(badcol2_oid),
                                              ASN_OBJECT_ID, test_subtree1,
                                              sizeof(test_subtree1));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for reverse multi-varbind invalid-column SET");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOTWRITABLE,
                               "multi-varbind SET with createAndGo + column 1 fails with notWritable");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);
                        vp = snmpNotifyFilter_vacm_view_subtree("mv2");
                        OK(vp == NULL,
                           "failed reverse multi-varbind SET does not create mv2 row");
                        free(vp);
                    }

                    /*
                     * Exercise table_helper_handler() valid_columns rejection
                     * during MODE_SET_RESERVE1 for both a gap column
                     * (colnum != requested column) and a column past the last
                     * valid column (colnum == 0).
                     */
                    {
                        unsigned int vc_cols[2] = {
                            COLUMN_SNMPNOTIFYFILTERMASK,
                            COLUMN_SNMPNOTIFYFILTERSTORAGETYPE
                        };
                        netsnmp_column_info vc;
                        static const oid gap_col_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERTYPE,
                            3, 'v', 'c', '1',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        static const oid past_col_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERROWSTATUS,
                            3, 'v', 'c', '2',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        long type_val = SNMPNOTIFYFILTERTYPE_INCLUDED;
                        long rs_val = ROWSTATUS_CREATEANDGO;
                        size_t size_vc = CONTAINER_SIZE(c);

                        memset(&vc, 0, sizeof(vc));
                        vc.isRange = 0;
                        vc.list_count = 2;
                        vc.details.list = vc_cols;
                        snmpNotifyFilterTable_valid_columns_set(&vc);

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, gap_col_oid,
                                              OID_LENGTH(gap_col_oid),
                                              ASN_INTEGER, &type_val,
                                              sizeof(type_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for valid_columns gap column SET");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOTWRITABLE &&
                               CONTAINER_SIZE(c) == size_vc,
                               "SET on valid_columns gap column fails with notWritable");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, past_col_oid,
                                              OID_LENGTH(past_col_oid),
                                              ASN_INTEGER, &rs_val,
                                              sizeof(rs_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for valid_columns colnum==0 SET");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOTWRITABLE &&
                               CONTAINER_SIZE(c) == size_vc,
                               "SET past highest valid_columns entry fails with notWritable");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);

                        snmpNotifyFilterTable_valid_columns_set(NULL);
                    }

                    /*
                     * Non-existent row destroy(6) alone must succeed without
                     * creating or leaking a row; destroy(6) combined with Mask
                     * must be rejected with inconsistentValue.
                     */
                    {
                        static const oid noexist_rs_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERROWSTATUS,
                            3, 'n', 'o', 'x',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        static const oid noexist_mask_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERMASK,
                            3, 'n', 'o', 'x',
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        static const oid badidx_rs_oid[] = {
                            1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                            COLUMN_SNMPNOTIFYFILTERROWSTATUS,
                            3, 353, 354, 355,
                            1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
                        };
                        long destroy_val = ROWSTATUS_DESTROY;
                        long create_val = ROWSTATUS_CREATEANDGO;
                        u_char dummy_mask[1] = { 0xff };

                        size_before = CONTAINER_SIZE(c);

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, noexist_rs_oid,
                                              OID_LENGTH(noexist_rs_oid),
                                              ASN_INTEGER, &destroy_val,
                                              sizeof(destroy_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for non-existent row destroy");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOERROR &&
                               CONTAINER_SIZE(c) == size_before,
                               "destroy on non-existent row succeeds without adding a row");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, noexist_mask_oid,
                                              OID_LENGTH(noexist_mask_oid),
                                              ASN_OCTET_STR, dummy_mask,
                                              sizeof(dummy_mask));
                        snmp_pdu_add_variable(pdu, noexist_rs_oid,
                                              OID_LENGTH(noexist_rs_oid),
                                              ASN_INTEGER, &destroy_val,
                                              sizeof(destroy_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for non-existent row Mask+destroy");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_INCONSISTENTVALUE &&
                               CONTAINER_SIZE(c) == size_before,
                               "Mask + destroy on non-existent row rejected with inconsistentValue");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);

                        pdu = snmp_pdu_create(SNMP_MSG_SET);
                        pdu->version = SNMP_VERSION_3;
                        pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(pdu, badidx_rs_oid,
                                              OID_LENGTH(badidx_rs_oid),
                                              ASN_INTEGER, &create_val,
                                              sizeof(create_val));
                        asp = init_agent_snmp_session(NULL, pdu);
                        OK(asp != NULL,
                           "init_agent_snmp_session for unrepresentable index createAndGo");
                        if (asp != NULL) {
                            status = handle_pdu(asp);
                            OK(status == SNMP_ERR_NOCREATION &&
                               CONTAINER_SIZE(c) == size_before,
                               "createAndGo with >255 profile byte rejected with noCreation");
                            free_agent_snmp_session(asp);
                        }
                        snmp_free_pdu(pdu);
                    }
                }
            }
        }
#endif

        /*
         * SNMP GET on both an MFD row (mfdprof) and a ST_READONLY
         * notificationFilter config row (cfg16), plus GETNEXT walk entry.
         */
        {
            static const oid mfd_mask_prefix[] = {
                1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                COLUMN_SNMPNOTIFYFILTERMASK
            };
            static const oid cfg16_mask_oid[] = {
                1, 3, 6, 1, 6, 3, 13, 1, 3, 1,
                COLUMN_SNMPNOTIFYFILTERMASK,
                5, 'c', 'f', 'g', '1', '6',
                1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 9
            };
            static const oid table_root_oid[] = {
                1, 3, 6, 1, 6, 3, 13, 1, 3
            };
            static const u_char expected_cfg16[16] = {
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41
            };
            oid mfd_mask_oid[MAX_OID_LEN];
            size_t mfd_mask_oid_len;
            netsnmp_pdu *gpdu;
            netsnmp_agent_session *gasp;
            int gstatus;

            memcpy(mfd_mask_oid, mfd_mask_prefix, sizeof(mfd_mask_prefix));
            mfd_mask_oid_len = OID_LENGTH(mfd_mask_prefix);
            memcpy(mfd_mask_oid + mfd_mask_oid_len,
                   mfd_row->oid_idx.oids,
                   mfd_row->oid_idx.len * sizeof(oid));
            mfd_mask_oid_len += mfd_row->oid_idx.len;

            gpdu = snmp_pdu_create(SNMP_MSG_GET);
            gpdu->version = SNMP_VERSION_3;
            gpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            snmp_add_null_var(gpdu, mfd_mask_oid, mfd_mask_oid_len);
            gasp = init_agent_snmp_session(NULL, gpdu);
            OK(gasp != NULL,
               "init_agent_snmp_session for GET on MFD mfdprof row");
            if (gasp != NULL) {
                gstatus = handle_pdu(gasp);
                OK(gstatus == SNMP_ERR_NOERROR &&
                   gasp->pdu != NULL &&
                   gasp->pdu->variables != NULL &&
                   gasp->pdu->variables->type == ASN_OCTET_STR &&
                   gasp->pdu->variables->val_len == sizeof(mask16) &&
                   memcmp(gasp->pdu->variables->val.string, mask16,
                          sizeof(mask16)) == 0,
                   "GET returns 16-octet mask for MFD mfdprof row");
                free_agent_snmp_session(gasp);
            }
            snmp_free_pdu(gpdu);

            gpdu = snmp_pdu_create(SNMP_MSG_GET);
            gpdu->version = SNMP_VERSION_3;
            gpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            snmp_add_null_var(gpdu, cfg16_mask_oid,
                              OID_LENGTH(cfg16_mask_oid));
            gasp = init_agent_snmp_session(NULL, gpdu);
            OK(gasp != NULL,
               "init_agent_snmp_session for GET on ST_READONLY cfg16 row");
            if (gasp != NULL) {
                gstatus = handle_pdu(gasp);
                OK(gstatus == SNMP_ERR_NOERROR &&
                   gasp->pdu != NULL &&
                   gasp->pdu->variables != NULL &&
                   gasp->pdu->variables->type == ASN_OCTET_STR &&
                   gasp->pdu->variables->val_len == sizeof(expected_cfg16) &&
                   memcmp(gasp->pdu->variables->val.string, expected_cfg16,
                          sizeof(expected_cfg16)) == 0,
                   "GET returns 16-octet 0x41 mask for ST_READONLY notificationFilter row");
                free_agent_snmp_session(gasp);
            }
            snmp_free_pdu(gpdu);

            gpdu = snmp_pdu_create(SNMP_MSG_GETNEXT);
            gpdu->version = SNMP_VERSION_3;
            gpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            snmp_add_null_var(gpdu, table_root_oid,
                              OID_LENGTH(table_root_oid));
            gasp = init_agent_snmp_session(NULL, gpdu);
            OK(gasp != NULL,
               "init_agent_snmp_session for GETNEXT on snmpNotifyFilterTable");
            if (gasp != NULL) {
                gstatus = handle_pdu(gasp);
                OK(gstatus == SNMP_ERR_NOERROR &&
                   gasp->pdu != NULL &&
                   gasp->pdu->variables != NULL &&
                   gasp->pdu->variables->type == ASN_OCTET_STR &&
                   snmp_oid_ncompare(gasp->pdu->variables->name,
                                     gasp->pdu->variables->name_length,
                                     table_root_oid,
                                     OID_LENGTH(table_root_oid),
                                     OID_LENGTH(table_root_oid)) == 0,
                   "GETNEXT walks into snmpNotifyFilterTable");
                free_agent_snmp_session(gasp);
            }
            snmp_free_pdu(gpdu);
        }
    }

    /*
     * 6. Persisted row restoration accepts 0-octet, printable 16-octet, and
     *    hex 16-octet masks, rejects 17-octet masks, invalid integer columns,
     *    missing RowStatus, and empty indexes, and handles duplicates cleanly.
     */
    if (c != NULL) {
        size_t size_before, size_after;

        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.114.115.116.49.54.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0x4142434445464748494a4b4c4d4e4f50 3:2 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.114.115.116.48.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0x 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.114.115.116.113.48.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:\"\" 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.114.115.116.112.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:\"ABCDEFGHIJKLMNOP\" 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".6.114.115.116.104.49.55.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0x4142434445464748494a4b4c4d4e4f5051 3:2 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".6.114.115.116.115.49.55.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:ABCDEFGHIJKLMNOPQ 3:2 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.116.121.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:99 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.115.116.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:99 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.114.115.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 5:6 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.110.114.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 5:3 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.110.111.114.115.49.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.110.97.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:abc 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.108.116.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:0000000000000000000000000000001abc 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.113.105.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:\"1\" 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.99.111.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "4294967298:0xff 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.98.97.100.104.120.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xfg 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.108.101.103.114.111.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:5 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.108.101.103.118.111.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:2 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.108.101.103.111.116.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:1 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.114.115.116.112.109.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:4 5:1 $");
        netsnmp_config_process_memories();

        size_before = CONTAINER_SIZE(c);
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".0.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".3.101.109.112 "
            "2:0xff 3:1 4:3 5:1 $");
        netsnmp_config_process_memories();
        size_after = CONTAINER_SIZE(c);
        OK(size_after == size_before,
           "persisted rows with empty profile name or empty subtree rejected");

        {
            char   big_line[1024];
            size_t pos = 0;
            int    k;

            size_before = CONTAINER_SIZE(c);
            pos += snprintf(big_line + pos, sizeof(big_line) - pos,
                            "snmpNotifyFilterTable .32");
            for (k = 0; k < 32; k++)
                pos += snprintf(big_line + pos, sizeof(big_line) - pos, ".97");
            for (k = 0; k < 85; k++)
                pos += snprintf(big_line + pos, sizeof(big_line) - pos, ".1");
            snprintf(big_line + pos, sizeof(big_line) - pos,
                     " 2:0xff 3:1 4:3 5:1 $");
            netsnmp_config(big_line);
            netsnmp_config_process_memories();
            size_after = CONTAINER_SIZE(c);
            OK(size_after == size_before,
               "persisted row with combined index length > 117 rejected");
        }

        {
            snmpNotifyFilterTable_rowreq_ctx *leg_row;
            netsnmp_index                     leg_idx;
            oid                               leg_oids[] = {
                5, 'l', 'e', 'g', 'c', 'w',
                1, 3, 6, 1, 4, 1, 8072, 3, 1, 5, 4, 0, 7
            };

            size_before = CONTAINER_SIZE(c);
            TEST_CONFIG(
                "snmpNotifyFilterTable "
                ".5.108.101.103.99.119.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
                "2:0xff 3:1 4:3 5:5 $");
            netsnmp_config_process_memories();
            size_after = CONTAINER_SIZE(c);
            leg_idx.oids = leg_oids;
            leg_idx.len = OID_LENGTH(leg_oids);
            leg_row = CONTAINER_FIND(c, &leg_idx);
            OK(size_after == size_before + 1 && leg_row != NULL &&
               leg_row->data.snmpNotifyFilterRowStatus == RS_NOTINSERVICE,
               "persisted legacy createAndWait(5) row normalized to notInService");
            vp = snmpNotifyFilter_vacm_view_subtree("legcw");
            OK(vp == NULL,
               "restored legacy createAndWait(5) row stays inactive");
            free(vp);
        }

        size_before = CONTAINER_SIZE(c);
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".3.353.354.355.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".33.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97.97."
            "97.97.97.97.97.97.97.97.97.97.97.97.97.1.3.6.1 "
            "2:0xff 3:1 4:3 5:1 $");
        netsnmp_config_process_memories();
        size_after = CONTAINER_SIZE(c);
        OK(size_after == size_before,
           "persisted rows with out-of-range profile name index rejected");

        size_before = CONTAINER_SIZE(c);
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.49.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2: 3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.50.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "5:1 2: $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.51.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:1 4:3 5:1 $garbage");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.52.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff 3:+1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.53.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff +3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.54.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0xff -1:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.55.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:\"abc\"3:1 4:3 5:1 $");
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".4.115.112.99.56.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:\"abc");
        netsnmp_config_process_memories();
        size_after = CONTAINER_SIZE(c);
        OK(size_after == size_before,
           "persisted rows with missing mask, trailing garbage, signed numbers, or malformed quotes rejected");

        vp = snmpNotifyFilter_vacm_view_subtree("rst16");
        OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16) &&
           memcmp(vp[0].viewMask, mask16, sizeof(mask16)) == 0 &&
           vp[0].viewType == SNMPNOTIFYFILTERTYPE_EXCLUDED,
           "persisted 16-octet mask row restored cleanly");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rst0");
        OK(vp != NULL && vp[0].viewMaskLen == 0,
           "persisted 0-octet mask row restored cleanly");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rstq0");
        OK(vp != NULL && vp[0].viewMaskLen == 0,
           "persisted quoted empty mask row restored cleanly");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rstp");
        OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16) &&
           memcmp(vp[0].viewMask, mask16, sizeof(mask16)) == 0,
           "persisted printable 16-octet mask row restored cleanly");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rsth17");
        OK(vp == NULL, "persisted 17-octet hex mask row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rsts17");
        OK(vp == NULL, "persisted 17-char plain mask row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badty");
        OK(vp == NULL, "persisted invalid filterType row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badst");
        OK(vp == NULL, "persisted invalid storageType row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badrs");
        OK(vp == NULL, "persisted destroy RowStatus row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badnr");
        OK(vp == NULL, "persisted notReady RowStatus row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("nors1");
        OK(vp == NULL, "persisted row missing RowStatus rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badna");
        OK(vp == NULL, "persisted non-numeric filterType row rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badlt");
        OK(vp == NULL, "persisted >31-byte garbage integer token rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badqi");
        OK(vp == NULL, "persisted quoted integer token rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badco");
        OK(vp == NULL, "persisted overflowed column number rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("badhx");
        OK(vp == NULL, "persisted malformed hex mask 0xfg rejected");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("legro");
        OK(vp == NULL, "legacy persisted ST_READONLY row is skipped");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("legvo");
        OK(vp == NULL, "legacy persisted ST_VOLATILE row is skipped");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("legot");
        OK(vp == NULL, "legacy persisted ST_OTHER row is skipped");
        free(vp);

        vp = snmpNotifyFilter_vacm_view_subtree("rstpm");
        OK(vp != NULL && vp[0].viewMaskLen == 1 && vp[0].viewMask[0] == 0xff,
           "persisted ST_PERMANENT row restored cleanly");
        free(vp);

        size_before = CONTAINER_SIZE(c);
        TEST_CONFIG(
            "snmpNotifyFilterTable "
            ".5.114.115.116.49.54.1.3.6.1.4.1.8072.3.1.5.4.0.7 "
            "2:0x4142434445464748494a4b4c4d4e4f50 3:2 4:3 5:1 $");
        netsnmp_config_process_memories();
        size_after = CONTAINER_SIZE(c);
        OK(size_after == size_before,
           "duplicate persisted row is rejected cleanly");

        /*
         * Save-to-restore round-trip: persist the table to a temporary file,
         * verify only nonVolatile/permanent rows are written (including a
         * printable 16-octet mask, a non-printable 16-octet hex mask, and a
         * 0-octet mask), remove them, and restore them from the saved lines.
         */
        if (mfd_row != NULL) {
            static const u_char hex_mask16[16] = {
                0x80, 0xff, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef,
                0xaa, 0x55, 0x7f, 0x81, 0x10, 0x20, 0x30, 0xfe
            };
            snmpNotifyFilterTable_rowreq_ctx *hex_row;
            snmpNotifyFilterTable_rowreq_ctx *empty_row;
            const char *tmpdir = getenv("SNMP_TMPDIR");
            char        persist_file[1024];
            char        line[4096];
            char        saved_mfd[4096];
            char        saved_hex[4096];
            char        saved_empty[4096];
            int         found_mfd = 0, found_hex = 0, found_empty = 0;
            int         found_poc = 0;
            int         path_len;
            FILE       *fp;

            hex_row = snmpNotifyFilter_storage_add(
                (const u_char *)"hexprof", strlen("hexprof"),
                test_subtree1, OID_LENGTH(test_subtree1),
                NETSNMP_REMOVE_CONST(u_char *, hex_mask16), sizeof(hex_mask16),
                SNMPNOTIFYFILTERTYPE_EXCLUDED);
            OK(hex_row != NULL, "added hexprof row for hex mask persistence test");
            if (hex_row != NULL)
                hex_row->data.snmpNotifyFilterStorageType =
                    STORAGETYPE_NONVOLATILE;

            empty_row = snmpNotifyFilter_storage_add(
                (const u_char *)"empprof", strlen("empprof"),
                test_subtree1, OID_LENGTH(test_subtree1),
                NULL, 0, SNMPNOTIFYFILTERTYPE_INCLUDED);
            OK(empty_row != NULL, "added empprof row for 0-octet mask persistence test");
            if (empty_row != NULL)
                empty_row->data.snmpNotifyFilterStorageType =
                    STORAGETYPE_NONVOLATILE;

            if (!tmpdir || !tmpdir[0])
                tmpdir = getenv("TMPDIR");
            if (!tmpdir || !tmpdir[0])
                tmpdir = getenv("TEMP");
            if (!tmpdir || !tmpdir[0])
                tmpdir = getenv("TMP");
            if (!tmpdir || !tmpdir[0])
                tmpdir = "/tmp";
#ifdef HAVE_MKSTEMP
            path_len = snprintf(persist_file, sizeof(persist_file),
                                "%s/t122-notify-filter-XXXXXX", tmpdir);
#elif defined(WIN32)
            path_len = snprintf(persist_file, sizeof(persist_file),
                                "%s/t122-notify-filter-%lu.conf",
                                tmpdir, (unsigned long)GetCurrentProcessId());
#else
            path_len = snprintf(persist_file, sizeof(persist_file),
                                "%s/t122-notify-filter-%ld.conf",
                                tmpdir, (long)getpid());
#endif
            OK(path_len > 0 && (size_t)path_len < sizeof(persist_file),
               "persistence path fits in buffer");
            if (path_len > 0 && (size_t)path_len < sizeof(persist_file)) {
#ifdef HAVE_MKSTEMP
                int tmp_fd = mkstemp(persist_file);
                int tmp_ok = (tmp_fd >= 0);

                OK(tmp_ok, "mkstemp created temporary persistence file");
                if (tmp_fd >= 0)
                    close(tmp_fd);
#else
                int tmp_ok = 1;

                remove(persist_file);
#endif
                if (tmp_ok) {
                    netsnmp_setenv("SNMP_PERSISTENT_FILE", persist_file, 1);
                    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_APPTYPE, "snmpd");
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
                    snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                        SNMP_CALLBACK_STORE_DATA, NULL);
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);

                    saved_mfd[0] = '\0';
                    saved_hex[0] = '\0';
                    saved_empty[0] = '\0';
                    fp = fopen(persist_file, "r");
                    OK(fp != NULL, "persistence callback wrote temporary file");
                    if (fp != NULL) {
                        while (fgets(line, sizeof(line), fp) != NULL) {
                            char *nl = strpbrk(line, "\r\n");

                            if (nl)
                                *nl = '\0';
                            if (strstr(line, ".7.109.102.100.112.114.111.102.") != NULL) {
                                strlcpy(saved_mfd, line, sizeof(saved_mfd));
                                found_mfd = 1;
                            }
                            if (strstr(line, ".7.104.101.120.112.114.111.102.") != NULL) {
                                strlcpy(saved_hex, line, sizeof(saved_hex));
                                found_hex = 1;
                            }
                            if (strstr(line, ".7.101.109.112.112.114.111.102.") != NULL) {
                                strlcpy(saved_empty, line, sizeof(saved_empty));
                                found_empty = 1;
                            }
                            if (strstr(line, ".3.112.111.99.") != NULL)
                                found_poc = 1;
                        }
                        fclose(fp);
                    }
                    remove(persist_file);
#ifdef HAVE_UNSETENV
                    unsetenv("SNMP_PERSISTENT_FILE");
#else
                    netsnmp_setenv("SNMP_PERSISTENT_FILE", "", 1);
#endif
                    OK(found_mfd && found_hex && found_empty && !found_poc,
                       "save persisted nonVolatile rows (ascii, hex, empty masks) and omitted ST_READONLY poc row");
                    OK(strstr(saved_hex, "2:0x80ff0001deadbeefaa557f81102030fe") != NULL,
                       "save serialized non-printable 16-octet mask as hex");
                    OK(strstr(saved_empty, "2:0x ") != NULL,
                       "save serialized 0-octet mask as 0x");
                    if (found_mfd) {
                        OK(CONTAINER_REMOVE(c, mfd_row) == 0,
                           "removed mfdprof row before round-trip restore");
                        snmpNotifyFilterTable_release_rowreq_ctx(mfd_row);
                        mfd_row = NULL;
                        vp = snmpNotifyFilter_vacm_view_subtree("mfdprof");
                        OK(vp == NULL, "mfdprof absent after removal");
                        free(vp);

                        netsnmp_config(saved_mfd);
                        netsnmp_config_process_memories();
                        vp = snmpNotifyFilter_vacm_view_subtree("mfdprof");
                        OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16) &&
                           memcmp(vp[0].viewMask, mask16, sizeof(mask16)) == 0 &&
                           vp[0].viewType == SNMPNOTIFYFILTERTYPE_INCLUDED,
                           "save-to-restore round-trip preserved 16-octet mask and filterType");
                        free(vp);
                    }
                    if (found_hex && hex_row != NULL) {
                        OK(CONTAINER_REMOVE(c, hex_row) == 0,
                           "removed hexprof row before round-trip restore");
                        snmpNotifyFilterTable_release_rowreq_ctx(hex_row);
                        hex_row = NULL;
                        netsnmp_config(saved_hex);
                        netsnmp_config_process_memories();
                        vp = snmpNotifyFilter_vacm_view_subtree("hexprof");
                        OK(vp != NULL && vp[0].viewMaskLen == sizeof(hex_mask16) &&
                           memcmp(vp[0].viewMask, hex_mask16, sizeof(hex_mask16)) == 0 &&
                           vp[0].viewType == SNMPNOTIFYFILTERTYPE_EXCLUDED,
                           "save-to-restore round-trip preserved non-printable 16-octet hex mask");
                        free(vp);
                    }
                    if (found_empty && empty_row != NULL) {
                        OK(CONTAINER_REMOVE(c, empty_row) == 0,
                           "removed empprof row before round-trip restore");
                        snmpNotifyFilterTable_release_rowreq_ctx(empty_row);
                        empty_row = NULL;
                        netsnmp_config(saved_empty);
                        netsnmp_config_process_memories();
                        vp = snmpNotifyFilter_vacm_view_subtree("empprof");
                        OK(vp != NULL && vp[0].viewMaskLen == 0 &&
                           vp[0].viewType == SNMPNOTIFYFILTERTYPE_INCLUDED,
                           "save-to-restore round-trip preserved 0-octet mask");
                        free(vp);
                    }
                }
            }
        }
    }

    /*
     * 7. SIGHUP (free_config) purges ST_READONLY notificationFilter rows
     *    while preserving nonVolatile MFD/restored rows.
     */
    free_config();

    vp = snmpNotifyFilter_vacm_view_subtree("cfg16");
    OK(vp == NULL, "free_config purges ST_READONLY notificationFilter row");
    free(vp);

    vp = snmpNotifyFilter_vacm_view_subtree("poc");
    OK(vp == NULL, "free_config purges ST_READONLY storage rows");
    free(vp);

    vp = snmpNotifyFilter_vacm_view_subtree("mfdprof");
    OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16),
       "free_config preserves nonVolatile MFD row");
    free(vp);

    vp = snmpNotifyFilter_vacm_view_subtree("rst16");
    OK(vp != NULL && vp[0].viewMaskLen == sizeof(mask16),
       "free_config preserves restored nonVolatile row");
    free(vp);

    TEST_CONFIG(
        "notificationFilter cfg16 .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x41414141414141414141414141414141 excluded");
    TEST_CONFIG(
        "notificationFilter cfg0x .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "0x included");
    TEST_CONFIG(
        "notificationFilter cfgqt .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
        "\"\" included");
    netsnmp_config_process_memories();
    vp = snmpNotifyFilter_vacm_view_subtree("cfg16");
    OK(vp != NULL && vp[0].viewMaskLen == 16,
       "notificationFilter can be reloaded cleanly after free_config");
    free(vp);
    vp = snmpNotifyFilter_vacm_view_subtree("cfg0x");
    OK(vp != NULL && vp[0].viewMaskLen == 0,
       "notificationFilter accepts 0-octet 0x mask");
    free(vp);
    vp = snmpNotifyFilter_vacm_view_subtree("cfgqt");
    OK(vp != NULL && vp[0].viewMaskLen == 0,
       "notificationFilter accepts 0-octet quoted empty mask");
    free(vp);
}
#else
free_config();
vp = snmpNotifyFilter_vacm_view_subtree("cfg16");
OK(vp == NULL, "free_config purges ST_READONLY notificationFilter row");
free(vp);
#endif

/*
 * Test snmpd's real shutdown order (mib_module_shutdown.h shuts down
 * snmpNotifyFilterTable_data_storage before snmpNotifyFilterTable):
 * refcounting keeps the shared container alive while snmpNotifyFilterTable is
 * still registered and frees it once snmpNotifyFilterTable also shuts down.
 */
shutdown_snmpNotifyFilterTable_data_storage();
#ifdef USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_MODULE
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
OK(snmpNotifyFilterTable_container_get() != NULL,
   "shared container stays alive until snmpNotifyFilterTable shuts down");
#endif
shutdown_snmpNotifyFilterTable();
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_REGISTRATION_GET
OK(snmpNotifyFilterTable_registration_get() == NULL,
   "MFD registration_get returns NULL after shutdown");
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
OK(snmpNotifyFilterTable_container_get() == NULL,
   "MFD container_get returns NULL after both modules shut down");
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_SIZE
OK(snmpNotifyFilterTable_container_size() == 0,
   "MFD container_size returns 0 after both modules shut down");
#endif

/*
 * Test "-I snmpNotifyFilterTable" mode (init/shutdown_snmpNotifyFilterTable()
 * without separate init/shutdown_snmpNotifyFilterTable_data_storage() calls).
 */
init_snmpNotifyFilterTable();
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
OK(snmpNotifyFilterTable_container_get() != NULL,
   "standalone init_snmpNotifyFilterTable initializes shared storage");
#endif
TEST_CONFIG(
    "notificationFilter solo .1.3.6.1.4.1.8072.3.1.5.4.0.9 "
    "0xff included");
netsnmp_config_process_memories();
vp = snmpNotifyFilter_vacm_view_subtree("solo");
OK(vp != NULL && vp[0].viewMaskLen == 1,
   "notificationFilter works when only snmpNotifyFilterTable is initialized");
free(vp);
shutdown_snmpNotifyFilterTable();
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_REGISTRATION_GET
OK(snmpNotifyFilterTable_registration_get() == NULL,
   "MFD registration_get returns NULL after shutdown");
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_GET
OK(snmpNotifyFilterTable_container_get() == NULL,
   "standalone shutdown_snmpNotifyFilterTable frees shared storage");
#endif
#ifndef NETSNMP_FEATURE_REMOVE_SNMPNOTIFYFILTERTABLE_CONTAINER_SIZE
OK(snmpNotifyFilterTable_container_size() == 0,
   "standalone shutdown_snmpNotifyFilterTable leaves container_size 0");
#endif
#endif
snmp_shutdown("snmpd");
shutdown_agent();
SOCK_CLEANUP;
#endif
