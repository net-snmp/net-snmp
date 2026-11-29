/*
 * Note: this file was created to separate storage from MIB implementation
 *
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */
#ifndef SNMPNOTIFYFILTERTABLE_DATA_STORAGE_H
#define SNMPNOTIFYFILTERTABLE_DATA_STORAGE_H

#ifdef __cplusplus
extern          "C" {
#endif


#include <net-snmp/library/asn1.h>
#include <net-snmp/library/container.h>
#include <net-snmp/library/data_list.h>

#ifndef SNMPNOTIFYFILTERTYPE_ENUMS
#define SNMPNOTIFYFILTERTYPE_ENUMS
#define SNMPNOTIFYFILTERTYPE_INCLUDED  1
#define SNMPNOTIFYFILTERTYPE_EXCLUDED  2
#endif                          /* SNMPNOTIFYFILTERTYPE_ENUMS */

    /*
     * BE VERY CAREFUL TO TAKE INTO ACCOUNT THE MAXIMUM
     * POSSIBLE LENGHT FOR EVERY VARIABLE LENGTH INDEX!
     * Guessing 128 - col/entry(2)  - oid len(9)
     */
#define MAX_snmpNotifyFilterTable_IDX_LEN     117

    /*
     * This structure contains storage for all the columns defined in the
     * snmpNotifyFilterTable.
     */
    typedef struct snmpNotifyFilterTable_data_s {

        /*
         * snmpNotifyFilterMask(2)/OCTETSTR/ASN_OCTET_STR/char(char)//L/A/W/e/R/D/h
         */
        char            snmpNotifyFilterMask[16];
        size_t          snmpNotifyFilterMask_len;       /* # of char elements, not bytes */

        /*
         * snmpNotifyFilterType(3)/INTEGER/ASN_INTEGER/long(u_long)//l/A/W/E/r/D/h
         */
        u_long          snmpNotifyFilterType;

        /*
         * snmpNotifyFilterStorageType(4)/StorageType/ASN_INTEGER/long(u_long)//l/A/W/E/r/D/h
         */
        u_long          snmpNotifyFilterStorageType;

        /*
         * snmpNotifyFilterRowStatus(5)/RowStatus/ASN_INTEGER/long(u_long)//l/A/W/E/r/d/h
         */
        u_long          snmpNotifyFilterRowStatus;

    } snmpNotifyFilterTable_data;

    typedef snmpNotifyFilterTable_data snmpNotifyFilterTable_undo_data;

    /*
     * This structure is used to represent the index for snmpNotifyFilterTable.
     */
    typedef struct snmpNotifyFilterTable_mib_index_s {

        /*
         * snmpNotifyFilterProfileName(1)/SnmpAdminString/ASN_OCTET_STR/char(char)//L/A/W/e/R/d/H
         */
        char            snmpNotifyFilterProfileName[32];
        size_t          snmpNotifyFilterProfileName_len;

        /*
         * snmpNotifyFilterSubtree(1)/OBJECTID/ASN_OBJECT_ID/oid(oid)//L/a/w/e/r/d/h
         */
        /** 128 - 1(other indexes) - oid length(11) = 115 */
        oid             snmpNotifyFilterSubtree[115];
        size_t          snmpNotifyFilterSubtree_len;

    } snmpNotifyFilterTable_mib_index;

    /*
     * Row request (rowreq) context stored in the shared snmpNotifyFilterTable
     * container by both the MFD table implementation and the configuration
     * file / data storage layer.
     */
    typedef struct snmpNotifyFilterTable_rowreq_ctx_s {

        /** this must be first for container compare to work */
        netsnmp_index   oid_idx;
        oid             oid_tmp[MAX_snmpNotifyFilterTable_IDX_LEN];

        snmpNotifyFilterTable_mib_index tbl_idx;

        snmpNotifyFilterTable_data data;
        snmpNotifyFilterTable_undo_data *undo;
        unsigned int    column_set_flags;       /* flags for set columns */

        /*
         * flags per row. Currently, the first (lower) 8 bits are reserved
         * for the user. See mfd.h for other flags.
         */
        u_int           rowreq_flags;

        /*
         * storage for future expansion
         */
        netsnmp_data_list *snmpNotifyFilterTable_data_list;

    } snmpNotifyFilterTable_rowreq_ctx;

    typedef snmpNotifyFilterTable_rowreq_ctx snmpNotifyFilter_data_storage;

    /*
     *********************************************************************
     * function declarations
     */
    netsnmp_container *snmpNotifyFilter_storage_container_create(void);
    netsnmp_container *snmpNotifyFilter_storage_container_get(void);
    void            init_snmpNotifyFilterTable_data_storage(void);
    void            shutdown_snmpNotifyFilterTable_data_storage(void);

    snmpNotifyFilter_data_storage *
    snmpNotifyFilter_storage_alloc(void);

    snmpNotifyFilter_data_storage*
    snmpNotifyFilter_storage_create(const u_char *snmpNotifyFilterProfileName,
                                    size_t snmpNotifyFilterProfileName_len,
                                    const oid *snmpNotifyFilterSubtree,
                                    size_t snmpNotifyFilterSubtree_len);

    void
    snmpNotifyFilter_storage_dispose(snmpNotifyFilter_data_storage *data);

    int
    snmpNotifyFilter_storage_insert(snmpNotifyFilter_data_storage *data);

    snmpNotifyFilter_data_storage *
    snmpNotifyFilter_storage_add(const u_char *profile, size_t profile_len,
                                 const oid *filterSubtree,
                                 size_t filterSubtree_len, u_char *filterMask,
                                 size_t filterMask_len, u_long filterType);
    int
    snmpNotifyFilter_storage_remove(snmpNotifyFilter_data_storage *data);

    struct vacm_viewEntry *
    snmpNotifyFilter_vacm_view_subtree(const char *profile);

#ifdef __cplusplus
}
#endif
#endif                          /* SNMPNOTIFYFILTERTABLE_DATA_STORAGE_H */
/**  @} */

