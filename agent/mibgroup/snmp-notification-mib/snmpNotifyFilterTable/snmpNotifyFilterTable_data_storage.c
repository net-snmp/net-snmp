/*
 * Note: this file was created to separate data storage from MIB implementation
 *
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */

/*
 * standard Net-SNMP includes
 */
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

/*
 * include our parent header
 */
#include "snmpNotifyFilterTable_data_storage.h"
#include "notification/snmpNotifyTable_data.h"
#include "notification/snmpNotifyFilterProfileTable_data.h"

#include <net-snmp/agent/table_container.h>
#include <net-snmp/library/container.h>

#include <ctype.h>


netsnmp_feature_require(CONTAINER_FREE_ALL);


/**********************************************************************
 **********************************************************************
 ***
 *** Table snmpNotifyFilter
 ***
 **********************************************************************
 **********************************************************************/
static netsnmp_container *_container = NULL;
static int _active = 0;
static int _storage_init_count = 0;
static int _config_handler_registered = 0;

static void
_snmpNotifyFilter_parse(const char *token, char *buf);

struct _nf_readonly_list {
    snmpNotifyFilter_data_storage **rows;
    size_t                          count;
    size_t                          max;
};

static void
_snmpNotifyFilter_collect_readonly(void *data, void *context)
{
    snmpNotifyFilter_data_storage *row = data;
    struct _nf_readonly_list      *list = context;

    if (row->data.snmpNotifyFilterStorageType == ST_READONLY &&
        list->count < list->max)
        list->rows[list->count++] = row;
}

static void
_snmpNotifyFilter_free_config(void)
{
    struct _nf_readonly_list list;
    size_t                   count, i;

    if (NULL == _container)
        return;

    count = CONTAINER_SIZE(_container);
    if (0 == count)
        return;

    list.max = count;
    list.count = 0;
    list.rows = calloc(count, sizeof(*list.rows));
    if (NULL == list.rows)
        return;

    CONTAINER_FOR_EACH(_container, _snmpNotifyFilter_collect_readonly, &list);
    for (i = 0; i < list.count; ++i) {
        if (CONTAINER_REMOVE(_container, list.rows[i]) == 0)
            snmpNotifyFilter_storage_dispose(list.rows[i]);
    }
    free(list.rows);
}

static void 
_nf_free_item(void *data, void *dontcare)
{
    snmpNotifyFilter_storage_dispose((snmpNotifyFilter_data_storage *)data);
}

netsnmp_container *
snmpNotifyFilter_storage_container_create(void)
{
    if (NULL == _container) {
        _container =
            netsnmp_container_find("snmpNotifyFilter:table_container");
        if (NULL == _container) {
            snmp_log(LOG_ERR, "error creating container in "
                     "snmpNotifyFilter_storage_container_create\n");
            return NULL;
        }
        _container->container_name =
            strdup("snmpNotifyFilterTable_data_storage");
        _container->free_item = _nf_free_item;
    }
    return _container;
}

netsnmp_container *
snmpNotifyFilter_storage_container_get(void)
{
    return _container;
}

void
init_snmpNotifyFilterTable_data_storage(void)
{
    ++_storage_init_count;
    if (NULL == _container)
        (void) snmpNotifyFilter_storage_container_create();

    if (!_config_handler_registered &&
        netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                              NETSNMP_DS_LIB_APPTYPE) != NULL) {
        register_config_handler(NULL, "notificationFilter",
                                _snmpNotifyFilter_parse,
                                _snmpNotifyFilter_free_config, NULL);
        _config_handler_registered = 1;
    }

}

void
shutdown_snmpNotifyFilterTable_data_storage(void)
{
    if (_storage_init_count > 0 && --_storage_init_count > 0)
        return;

    if (_config_handler_registered) {
        if (netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                  NETSNMP_DS_LIB_APPTYPE) != NULL)
            unregister_config_handler(NULL, "notificationFilter");
        _config_handler_registered = 0;
    }

    if (NULL == _container)
        return;

    CONTAINER_FREE_ALL(_container, NULL);
    CONTAINER_FREE(_container);
    _container = NULL;
    DEBUGMSGTL(("trap:notifyFilter:storage:shutdown",
                "active count %d\n", _active));
    if (_active != 0) {
        DEBUGMSGTL(("trap:notifyFilter:storage:shutdown",
                    "unexpected count %d after cleanup!\n",_active));
        snmp_log(LOG_WARNING,
                 "notifyFilter count %d, not 0, after shutdown.\n", _active);
    }



}

snmpNotifyFilter_data_storage *
snmpNotifyFilter_storage_alloc(void)
{
    snmpNotifyFilter_data_storage *data;

    data = SNMP_MALLOC_TYPEDEF(snmpNotifyFilter_data_storage);
    if (NULL == data) {
        snmp_log(LOG_ERR, "memory allocation failed\n");
        return NULL;
    }
    data->oid_idx.oids = data->oid_tmp;
    ++_active;
    return data;
}

snmpNotifyFilter_data_storage *
snmpNotifyFilter_storage_create(const u_char *name, size_t name_len,
                                const oid *subtree, size_t subtree_len)
{
    snmpNotifyFilter_data_storage *data;
    size_t subtree_bytes;

    DEBUGMSGTL(("verbose:snmpNotifyFilter:storage:create", "called\n"));

    /*
     * check that neither Name or Subtree are larger that maximum sizes
     * and that their combined length doesn't exceed the table max index len.
     * (+ 1 is for name length)
     */
    if ((NULL == name) || (0 == name_len) ||
        (NULL == subtree) || (0 == subtree_len) ||
        (name_len > sizeof(data->tbl_idx.snmpNotifyFilterProfileName)) ||
        (subtree_len > OID_LENGTH(data->tbl_idx.snmpNotifyFilterSubtree)) ||
        ((name_len + subtree_len + 1) > MAX_snmpNotifyFilterTable_IDX_LEN)) {
        DEBUGMSGTL(("snmpNotifyFilter:storage:create",
                    "invalid index(es)\n"));
        return NULL;
    }

    /** allocate memory */
    data = snmpNotifyFilter_storage_alloc();
    if (NULL == data)
        return NULL;

    /** copy data */
    data->tbl_idx.snmpNotifyFilterProfileName_len = name_len;
    memcpy(data->tbl_idx.snmpNotifyFilterProfileName, name, name_len);

    subtree_bytes = subtree_len * sizeof(oid);
    data->tbl_idx.snmpNotifyFilterSubtree_len = subtree_len;
    memcpy(data->tbl_idx.snmpNotifyFilterSubtree, subtree, subtree_bytes);

    data->data.snmpNotifyFilterType = SNMPNOTIFYFILTERTYPE_INCLUDED;
    data->data.snmpNotifyFilterStorageType = ST_READONLY;
    data->data.snmpNotifyFilterRowStatus = RS_ACTIVE;

    return data;
}

void
snmpNotifyFilter_storage_dispose(snmpNotifyFilter_data_storage *data)
{
    if (NULL == data)
        return;
    free(data->undo);
    if (data->oid_idx.oids != NULL && data->oid_idx.oids != data->oid_tmp)
        free(data->oid_idx.oids);
    if (data->snmpNotifyFilterTable_data_list != NULL)
        netsnmp_free_all_list_data(data->snmpNotifyFilterTable_data_list);
    free(data);
    --_active;
}

int
snmpNotifyFilter_storage_insert(snmpNotifyFilter_data_storage *data)
{
    int     rc;
    size_t  i;
    oid     *pos;

    if (NULL == data || NULL == _container)
        return SNMPERR_GENERR;

    if ((0 == data->tbl_idx.snmpNotifyFilterProfileName_len) ||
        (data->tbl_idx.snmpNotifyFilterProfileName_len >
         sizeof(data->tbl_idx.snmpNotifyFilterProfileName)) ||
        (0 == data->tbl_idx.snmpNotifyFilterSubtree_len) ||
        (data->tbl_idx.snmpNotifyFilterSubtree_len >
         OID_LENGTH(data->tbl_idx.snmpNotifyFilterSubtree)) ||
        ((data->tbl_idx.snmpNotifyFilterProfileName_len +
          data->tbl_idx.snmpNotifyFilterSubtree_len + 1) >
         MAX_snmpNotifyFilterTable_IDX_LEN))
        return SNMPERR_GENERR;

    /*
     * copy oid index and insert row
     */
    if (data->oid_idx.oids != NULL && data->oid_idx.oids != data->oid_tmp)
        free(data->oid_idx.oids);
    pos = data->oid_idx.oids = data->oid_tmp;
    *pos++ = data->tbl_idx.snmpNotifyFilterProfileName_len;
    data->oid_idx.len = 1;

    /** index: name */
    for (i = 0; i < data->tbl_idx.snmpNotifyFilterProfileName_len;
         ++i, ++data->oid_idx.len)
        *pos++ = (u_char) data->tbl_idx.snmpNotifyFilterProfileName[i];

    /** index: subtree */
    memcpy(pos, data->tbl_idx.snmpNotifyFilterSubtree,
           data->tbl_idx.snmpNotifyFilterSubtree_len * sizeof(oid));
    data->oid_idx.len += data->tbl_idx.snmpNotifyFilterSubtree_len;

    DEBUGMSGTL(("internal:snmpNotifyFilter", "inserting row\n"));
    rc = CONTAINER_INSERT(_container, data);
    if (0 != rc)
        return SNMPERR_GENERR;

    return SNMPERR_SUCCESS;
}

int
snmpNotifyFilter_storage_remove(snmpNotifyFilter_data_storage *data)
{
    int     rc;

    if (NULL == data || NULL == _container)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("internal:snmpNotifyFilter", "removing row\n"));
    rc = CONTAINER_REMOVE(_container, data);
    if (0 != rc)
        return SNMPERR_GENERR;

    return SNMPERR_SUCCESS;
}

snmpNotifyFilter_data_storage *
snmpNotifyFilter_storage_add(const u_char *profileName, size_t profileName_len,
                             const oid *filterSubtree,
                             size_t filterSubtree_len, u_char *filterMask,
                             size_t filterMask_len, u_long filterType)
{
    snmpNotifyFilter_data_storage *data;

    if (filterMask_len > sizeof(data->data.snmpNotifyFilterMask) ||
        (filterMask_len > 0 && filterMask == NULL) ||
        (filterType != SNMPNOTIFYFILTERTYPE_INCLUDED &&
         filterType != SNMPNOTIFYFILTERTYPE_EXCLUDED)) {
        DEBUGMSGTL(("snmpNotifyFilter:storage:add",
                    "invalid filter mask or type\n"));
        return NULL;
    }

    data = snmpNotifyFilter_storage_create(profileName, profileName_len,
                                           filterSubtree, filterSubtree_len);
    if (NULL == data)
        return NULL;

    data->data.snmpNotifyFilterMask_len = filterMask_len;
    if (filterMask_len > 0)
        memcpy(data->data.snmpNotifyFilterMask, filterMask, filterMask_len);

    data->data.snmpNotifyFilterType = filterType;

    if (snmpNotifyFilter_storage_insert(data) != SNMPERR_SUCCESS) {
        snmpNotifyFilter_storage_dispose(data);
        return NULL;
    }

    return data;
}

/*
 * ugly, inefficient hack: create a dummy viewEntry list from the filter table
 * entries matching a profile name. This lets us use the existing vacm
 * routines for matching oids to views.
 */
struct vacm_viewEntry *
snmpNotifyFilter_vacm_view_subtree(const char *profile)
{
    oid             tmp_oid[MAX_OID_LEN];
    netsnmp_index   tmp_idx;
    size_t          i, j, profile_len;
    netsnmp_void_array *s;
    struct vacm_viewEntry *tmp;
    snmpNotifyFilter_data_storage *data;

    if ((NULL == profile) || (NULL == _container))
        return NULL;

    profile_len = strlen(profile);
    if (0 == profile_len ||
        profile_len > sizeof(data->tbl_idx.snmpNotifyFilterProfileName) ||
        profile_len + 1 > MAX_OID_LEN)
        return NULL;

    tmp_idx.oids = tmp_oid;

    /*
     * get the profile subset
     */
    tmp_idx.oids[0] = profile_len;
    tmp_idx.len = profile_len + 1;
    for (i = 0; i < profile_len; ++i)
        tmp_idx.oids[i + 1] = (u_char) profile[i];
    s = _container->get_subset(_container, &tmp_idx);
    if (NULL == s)
        return NULL;

    /*
     * allocate temporary storage
     */
    tmp = calloc(s->size + 1, sizeof(struct vacm_viewEntry));
    if (NULL == tmp) {
        snmp_log(LOG_ERR,
                 "memory allocation failed in "
                 "snmpNotifyFilter_vacm_view_subtree\n");
        free(s->array);
        free(s);
        return NULL;
    }

    /*
     * copy data
     */
    for (i = 0, j = 0; i < s->size; ++i) {
        data = (snmpNotifyFilter_data_storage *) s->array[i];

        /*
         * must match profile name exactly, and subset will return
         * longer matches, if they exist.
         */
        if (tmp_idx.oids[0] != data->tbl_idx.snmpNotifyFilterProfileName_len)
            continue;

        if (data->data.snmpNotifyFilterRowStatus != RS_ACTIVE)
            continue;

        if (data->data.snmpNotifyFilterType != SNMPNOTIFYFILTERTYPE_INCLUDED &&
            data->data.snmpNotifyFilterType != SNMPNOTIFYFILTERTYPE_EXCLUDED)
            continue;

        if (data->tbl_idx.snmpNotifyFilterProfileName_len >
                sizeof(tmp[j].viewName) - 2 ||
            0 == data->tbl_idx.snmpNotifyFilterSubtree_len ||
            data->tbl_idx.snmpNotifyFilterSubtree_len >= MAX_OID_LEN ||
            data->tbl_idx.snmpNotifyFilterSubtree_len >
                OID_LENGTH(data->tbl_idx.snmpNotifyFilterSubtree))
            continue;

        /*
         * exact match, copy data
         * vacm_viewEntry viewName and viewSubtree are prefixed with length
         */
        tmp[j].viewName[0] = data->tbl_idx.snmpNotifyFilterProfileName_len;
        memcpy(&tmp[j].viewName[1], data->tbl_idx.snmpNotifyFilterProfileName,
               (u_char) tmp[j].viewName[0]);

        tmp[j].viewSubtree[0] = data->tbl_idx.snmpNotifyFilterSubtree_len;
        memcpy(&tmp[j].viewSubtree[1], data->tbl_idx.snmpNotifyFilterSubtree,
               tmp[j].viewSubtree[0] * sizeof(oid));
        tmp[j].viewSubtreeLen = tmp[j].viewSubtree[0] + 1;

        tmp[j].viewMaskLen = data->data.snmpNotifyFilterMask_len;
        if (tmp[j].viewMaskLen > sizeof(data->data.snmpNotifyFilterMask))
            tmp[j].viewMaskLen = sizeof(data->data.snmpNotifyFilterMask);
        if (tmp[j].viewMaskLen > sizeof(tmp[j].viewMask))
            tmp[j].viewMaskLen = sizeof(tmp[j].viewMask);
        memcpy(tmp[j].viewMask, data->data.snmpNotifyFilterMask,
               tmp[j].viewMaskLen);

        tmp[j].viewType = data->data.snmpNotifyFilterType;

        tmp[j].next = &tmp[j + 1];
        ++j;
    }
    if (j)
        tmp[j - 1].next = NULL;
    else {
        SNMP_FREE(tmp);
    }

    free(s->array);
    free(s);

    return tmp;
}


/*
 * parse values from configuration file
 */
static void
_snmpNotifyFilter_parse(const char *token, char *buf)
{
    snmpNotifyFilter_data_storage *row;
    u_char                *name_buf = NULL;
    oid                    subtree[OID_LENGTH(row->tbl_idx.snmpNotifyFilterSubtree)];
    u_char                *mask_buf = NULL;
    size_t                 name_len = 0, subtree_len, mask_len = 0, len, tmp_len;
    u_long                 filter_type;
    char                   type_buf[16]; /* included/excluded */

    if (strcmp(token, "notificationFilter") != 0) {
        snmp_log(LOG_ERR,
                 "unknown token in _snmpNotifyFilter_parse\n");
        return;
    }

    if (NULL == buf)
        goto bail;

    DEBUGMSGTL(("internal:snmpNotifyFilter:parse", "line '%s'\n", buf));

    /*
     * profile name (dynamically allocated so oversized hex or plain strings
     * are detected and rejected rather than silently zeroed or truncated)
     */
    buf = read_config_read_octet_string(buf, &name_buf, &name_len);
    if (NULL == buf || NULL == name_buf || 0 == name_len ||
        name_len > sizeof(row->tbl_idx.snmpNotifyFilterProfileName))
        goto bail;

    /*
     * subtree
     */
    tmp_len = sizeof(subtree);
    buf = read_config_read_memory(ASN_OBJECT_ID, buf, (char *) subtree,
                                  &tmp_len);
    if (NULL == buf)
        goto bail;
    subtree_len = tmp_len / sizeof(oid);
    if (0 == subtree_len)
        goto bail;

    /*
     * mask (dynamically allocated so oversized hex or plain masks are
     * rejected rather than silently zeroed to a wildcard mask or truncated)
     */
    buf = read_config_read_octet_string(buf, &mask_buf, &mask_len);
    if (buf == NULL || (mask_len > 0 && mask_buf == NULL) ||
        mask_len > sizeof(row->data.snmpNotifyFilterMask))
        goto bail;

    /*
     * type
     */
    type_buf[0] = 0; /* empty string, in case read_config_read_memory fails */
    len = sizeof(type_buf);
    buf = read_config_read_memory(ASN_OCTET_STR, buf, type_buf, &len);
    if (len == sizeof("included") - 1 && strcasecmp(type_buf, "included") == 0)
        filter_type = SNMPNOTIFYFILTERTYPE_INCLUDED;
    else if (len == sizeof("excluded") - 1 &&
             strcasecmp(type_buf, "excluded") == 0)
        filter_type = SNMPNOTIFYFILTERTYPE_EXCLUDED;
    else {
        config_perror("type must be 'excluded' or 'included'");
        goto bail;
    }

    /** ignore any other data */
    if (NULL != buf)
        snmp_log(LOG_WARNING, "ignoring data after notificationFilter\n");

    row = snmpNotifyFilter_storage_add(name_buf, name_len, subtree, subtree_len,
                                       mask_buf, mask_len, filter_type);
    if (NULL == row)
        config_perror("couldn't add notification filter");

    SNMP_FREE(name_buf);
    SNMP_FREE(mask_buf);
    return;

  bail:
    SNMP_FREE(name_buf);
    SNMP_FREE(mask_buf);
    config_perror("error parsing notificationFilter");

    return;
}
