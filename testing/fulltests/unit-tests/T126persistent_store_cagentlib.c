/* HEADER Testing persistent storage serialization and truncation handling */
    int run_t126(void);
    int rc = run_t126();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <ctype.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/library/large_fd_set.h>
#include <net-snmp/agent/mib_module_config.h>
#include <net-snmp/library/vacm.h>
#include <net-snmp/library/cert_util.h>

#ifdef USING_DISMAN_EXPR_EXPEXPRESSION_MODULE
#include "disman/expr/expExpression.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPVALUETABLE_MODULE
#include "disman/expr/expValueTable.h"
#endif
#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
#include "target/snmpTargetAddrEntry_data.h"
#endif

#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
#include "target/snmpTargetParamsEntry.h"
#include "target/snmpTargetParamsEntry_data.h"
#endif

static int
t126_save_data_cb(char *buf, size_t buf_len, void *data)
{
    int             n = snprintf(buf, buf_len, "%s", (const char *)data);

    return (n < 0 || (size_t)n >= buf_len) ? 1 : 0;
}

struct t126_fmt_ctx {
    const char     *tag;
    size_t          payload_len;
};

static char *
t126_fmt_cb(void *ctx, char *buf, size_t len)
{
    const struct t126_fmt_ctx *c = ctx;
    size_t                     tlen = strlen(c->tag);
    size_t                     need = tlen + 1 + c->payload_len + 1;

    if (len < need)
        return NULL;
    memcpy(buf, c->tag, tlen);
    buf[tlen] = ' ';
    memset(buf + tlen + 1, 'X', c->payload_len);
    buf[need - 1] = '\0';
    return buf + need - 1;
}

#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
#include "if-mib/ifTable/ifTable.h"
#include "if-mib/ifXTable/ifXTable.h"
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
#include "tlstm-mib/snmpTlstmAddrTable/snmpTlstmAddrTable.h"
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
#include "tlstm-mib/snmpTlstmCertToTSNTable/snmpTlstmCertToTSNTable.h"
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
#include "tlstm-mib/snmpTlstmParamsTable/snmpTlstmParamsTable.h"
#endif

#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
#include "notification/snmpNotifyTable_data.h"
#endif

#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
#include "notification/snmpNotifyFilterProfileTable_data.h"
#endif

#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
#include "disman/event/mteObjects.h"
#endif

#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
#include "disman/event/mteObjectsConf.h"
#endif

#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
#include "disman/event/mteEvent.h"
#include "disman/event/mteEventConf.h"
#endif

#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
#include "disman/event/mteTrigger.h"
#include "disman/event/mteTriggerConf.h"
#endif

#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
#include "disman/schedule/schedCore.h"
#include "disman/schedule/schedConf.h"
#endif

#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
#include "disman/expr/expExpression.h"
#include "disman/expr/expExpressionConf.h"
#endif

#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
#include "disman/expr/expObject.h"
#include "disman/expr/expObjectConf.h"
#endif

#if defined(USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE) || \
    defined(USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE)
#include "header_complex.h"
#include "disman/nslookup/lookupCtlTable.h"
#endif

#ifdef USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE
#include "disman/nslookup/lookupResultsTable.h"
#endif

#if defined(USING_DISMAN_PING_PINGCTLTABLE_MODULE) || \
    defined(USING_DISMAN_PING_PINGRESULTSTABLE_MODULE) || \
    defined(USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE)
#include "header_complex.h"
#include "disman/ping/pingCtlTable.h"
#endif

#ifdef USING_DISMAN_PING_PINGRESULTSTABLE_MODULE
#include "disman/ping/pingResultsTable.h"
#endif

#ifdef USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE
#include "disman/ping/pingProbeHistoryTable.h"
#endif

#if defined(USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE) || \
    defined(USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE) || \
    defined(USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE) || \
    defined(USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE)
#include "header_complex.h"
#include "disman/traceroute/traceRouteCtlTable.h"
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
extern struct header_complex_index *traceRouteCtlTableStorage;
#endif
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE
#include "disman/traceroute/traceRouteResultsTable.h"
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE
#include "disman/traceroute/traceRouteProbeHistoryTable.h"
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE
#include "disman/traceroute/traceRouteHopsTable.h"
#endif

static char *
t126_find_line_payload(const char *content, const char *prefix,
                       const char *must_contain, size_t *line_len_out)
{
    const char     *p = content;
    size_t          plen = strlen(prefix);

    while (p && *p) {
        const char     *eol = strchr(p, '\n');
        size_t          llen = eol ? (size_t)(eol - p) : strlen(p);

        if (llen > plen && strncmp(p, prefix, plen) == 0) {
            size_t off = plen;
            char  *copy;

            while (off < llen && isspace((unsigned char)p[off]))
                off++;
            copy = malloc(llen - off + 1);
            if (!copy)
                return NULL;
            memcpy(copy, p + off, llen - off);
            copy[llen - off] = '\0';
            if (!must_contain || strstr(copy, must_contain) != NULL) {
                if (line_len_out)
                    *line_len_out = llen;
                return copy;
            }
            free(copy);
        }
        p = eol ? eol + 1 : NULL;
    }
    return NULL;
}

static char *
t126_fmt_with_hex(const char *prefix, size_t nbytes, const char *suffix)
{
    size_t          plen = strlen(prefix);
    size_t          slen = strlen(suffix);
    size_t          need = plen + 2 + nbytes * 2 + slen + 1;
    char           *buf = malloc(need);
    size_t          i;

    if (!buf)
        return NULL;
    memcpy(buf, prefix, plen);
    buf[plen] = '0';
    buf[plen + 1] = 'x';
    for (i = 0; i < nbytes; i++) {
        buf[plen + 2 + i * 2] = '0';
        buf[plen + 3 + i * 2] = 'a';
    }
    memcpy(buf + plen + 2 + nbytes * 2, suffix, slen + 1);
    return buf;
}

#ifdef USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE
static void
t126_clear_lookup_results(void)
{
    while (lookupResultsTableStorage) {
        struct lookupResultsTable_data *d =
            (struct lookupResultsTable_data *)
            header_complex_extract_entry(&lookupResultsTableStorage,
                                         lookupResultsTableStorage);
        if (d) {
            free(d->lookupCtlOwnerIndex);
            free(d->lookupCtlOperationName);
            free(d->lookupResultsAddress);
            free(d);
        }
    }
}
#endif

#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
static void
t126_free_ping_table(void)
{
    while (pingCtlTableStorage) {
        struct pingCtlTable_data *pd =
            (struct pingCtlTable_data *)
            header_complex_extract_entry(&pingCtlTableStorage,
                                         pingCtlTableStorage);
        if (pd) {
            free(pd->pingCtlOwnerIndex);
            free(pd->pingCtlTestName);
            free(pd->pingCtlTargetAddress);
            free(pd->pingCtlDataFill);
            free(pd->pingCtlTrapGeneration);
            free(pd->pingCtlType);
            free(pd->pingCtlDescr);
            free(pd->pingCtlSourceAddress);
            free(pd);
        }
    }
}
#endif

#ifdef USING_DISMAN_PING_PINGRESULTSTABLE_MODULE
static void
t126_clear_ping_results(void)
{
    while (pingResultsTableStorage) {
        struct pingResultsTable_data *d =
            (struct pingResultsTable_data *)
            header_complex_extract_entry(&pingResultsTableStorage,
                                         pingResultsTableStorage);
        if (d) {
            free(d->pingCtlOwnerIndex);
            free(d->pingCtlTestName);
            free(d->pingResultsIpTargetAddress);
            free(d->pingResultsLastGoodProbe);
            free(d);
        }
    }
}
#endif

#ifdef USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE
static void
t126_clear_ping_history(void)
{
    while (pingProbeHistoryTableStorage) {
        struct pingProbeHistoryTable_data *d =
            (struct pingProbeHistoryTable_data *)
            header_complex_extract_entry(&pingProbeHistoryTableStorage,
                                         pingProbeHistoryTableStorage);
        if (d) {
            free(d->pingCtlOwnerIndex);
            free(d->pingCtlTestName);
            free(d->pingProbeHistoryTime);
            free(d);
        }
    }
}
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
static void
t126_free_traceroute_table(void)
{
    while (traceRouteCtlTableStorage) {
        struct traceRouteCtlTable_data *td =
            (struct traceRouteCtlTable_data *)
            header_complex_extract_entry(&traceRouteCtlTableStorage,
                                         traceRouteCtlTableStorage);
        if (td) {
            free(td->traceRouteCtlOwnerIndex);
            free(td->traceRouteCtlTestName);
            free(td->traceRouteCtlTargetAddress);
            free(td->traceRouteCtlSourceAddress);
            free(td->traceRouteCtlMiscOptions);
            free(td->traceRouteCtlDescr);
            free(td->traceRouteCtlTrapGeneration);
            free(td->traceRouteCtlType);
            free(td);
        }
    }
}
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE
static void
t126_clear_tr_results(void)
{
    while (traceRouteResultsTableStorage) {
        struct traceRouteResultsTable_data *d =
            (struct traceRouteResultsTable_data *)
            header_complex_extract_entry(&traceRouteResultsTableStorage,
                                         traceRouteResultsTableStorage);
        if (d)
            free_traceRouteResultsTable_data(d);
    }
}
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE
static void
t126_clear_tr_history(void)
{
    while (traceRouteProbeHistoryTableStorage) {
        struct traceRouteProbeHistoryTable_data *d =
            (struct traceRouteProbeHistoryTable_data *)
            header_complex_extract_entry(&traceRouteProbeHistoryTableStorage,
                                         traceRouteProbeHistoryTableStorage);
        if (d)
            free_traceRouteProbeHistoryTable_data(d);
    }
}
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE
static void
t126_clear_tr_hops(void)
{
    while (traceRouteHopsTableStorage) {
        struct traceRouteHopsTable_data *d =
            (struct traceRouteHopsTable_data *)
            header_complex_extract_entry(&traceRouteHopsTableStorage,
                                         traceRouteHopsTableStorage);
        if (d)
            free_traceRouteHopsTable_data(d);
    }
}
#endif

static char *
t126_read_file(const char *path)
{
    FILE           *fp;
    long            fsize;
    char           *content = NULL;

    fp = fopen(path, "r");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) == 0) {
        fsize = ftell(fp);
        rewind(fp);
        if (fsize >= 0) {
            content = malloc((size_t)fsize + 1);
            if (content) {
                size_t n = fread(content, 1, (size_t)fsize, fp);
                content[n] = '\0';
            }
        }
    }
    fclose(fp);
    return content;
}

#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
static void
t126_cleanup_expr_tables(void)
{
    while (expr_table_data &&
           netsnmp_tdata_row_first(expr_table_data) != NULL)
        expExpression_removeEntry(netsnmp_tdata_row_first(expr_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
    if (expr_table_data) {
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
    }
#endif
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
    while (expObject_table_data &&
           netsnmp_tdata_row_first(expObject_table_data) != NULL)
        expObject_removeEntry(netsnmp_tdata_row_first(expObject_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
    if (expObject_table_data) {
        netsnmp_tdata_delete_table(expObject_table_data);
        expObject_table_data = NULL;
    }
#endif
#endif
}

static void
t126_unreg_expr_conf(void)
{
    shutdown_expExpressionConf();
}

struct t126_expr_log_ctx {
    const char *needle;
    int         seen;
};

static int
t126_expr_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    const struct snmp_log_message *slm =
        (const struct snmp_log_message *)serverarg;
    struct t126_expr_log_ctx *ctx = (struct t126_expr_log_ctx *)clientarg;

    (void)majorID;
    (void)minorID;
    if (slm && slm->msg && ctx && ctx->needle &&
        strstr(slm->msg, ctx->needle) != NULL)
        ctx->seen++;
    return 0;
}

static int
t126_parse_expr_logged(char *line, const char *needle)
{
    struct t126_expr_log_ctx ctx;
    netsnmp_log_handler *logh;

    ctx.needle = needle;
    ctx.seen = 0;
    logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK, LOG_ERR);
    if (!logh)
        return -1;
    logh->token = strdup("t126-expr-log");
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_LOGGING,
                           t126_expr_log_cb, &ctx);
    parse_expression("expression", line);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_LOGGING,
                             t126_expr_log_cb, &ctx, 1);
    netsnmp_disable_this_loghandler(logh);
    netsnmp_remove_loghandler(logh);
    return ctx.seen;
}

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_DISABLE_SNMPV3)
static int
t126_count_active_sessions(void)
{
    netsnmp_large_fd_set fdset;
    struct timeval       tv;
    int                  numfds = 0, block = 1, count;

    netsnmp_large_fd_set_init(&fdset, FD_SETSIZE);
    NETSNMP_LARGE_FD_ZERO(&fdset);
    timerclear(&tv);
    count = snmp_select_info2(&numfds, &fdset, &tv, &block);
    netsnmp_large_fd_set_cleanup(&fdset);
    return count;
}
#endif
#endif

static int
t126_shutdown_cb(int majorID, int minorID, void *serve, void *client)
{
#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
    shutdown_snmpNotifyFilterProfileTable_data();
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
    shutdown_snmpNotifyTable_data();
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
    shutdown_snmpTlstmParamsTable();
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
    shutdown_snmpTlstmAddrTable();
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
    shutdown_snmpTlstmCertToTSNTable();
#endif
#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
    shutdown_snmpTargetAddrEntry_data();
#endif
#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
    shutdown_snmpTargetParamsEntry();
#endif
    return SNMPERR_SUCCESS;
}

int
run_t126(void)
{
    char           *pfile = NULL;
    char           *pdir = NULL;
    char           *content;
#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
    netsnmp_container *ifx_c = NULL;
    ifXTable_rowreq_ctx *ifx_ok = NULL;
#ifndef EIGHTBIT_SUBIDS
    ifXTable_rowreq_ctx *ifx_big = NULL;
    oid             big_idx[40];
#endif
#endif

#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
    struct targetAddrTable_struct *ta_ok = NULL;
    struct targetAddrTable_struct *ta_big = NULL;
#endif
#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
    struct targetParamTable_struct *tp_ok = NULL;
    struct targetParamTable_struct *tp_big = NULL;
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
    netsnmp_cert_map *m_ok = NULL;
    netsnmp_cert_map *m_big = NULL;
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
    snmpTlstmAddr  *a_ok = NULL;
    snmpTlstmAddr  *a_big = NULL;
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
    snmpTlstmParams *p_ok = NULL;
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
    struct snmpNotifyTable_data *sn_ok = NULL;
    struct snmpNotifyTable_data *sn_big = NULL;
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
    struct snmpNotifyFilterProfileTable_data *fp_ok = NULL;
#endif
#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
    netsnmp_tdata_row *erow = NULL;
#endif
#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
    netsnmp_tdata_row *trow = NULL;
#endif
#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
    netsnmp_tdata_row *srow = NULL;
#endif
#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
    netsnmp_tdata_row *exprow = NULL;
#endif
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
    netsnmp_tdata_row *orow = NULL;
#endif
#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
    struct lookupTable_data *l_ok = NULL;
    struct lookupTable_data *l_big = NULL;
#endif
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
    struct pingCtlTable_data *p_big = NULL;
    struct pingCtlTable_data *p_ascii = NULL;
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    struct traceRouteCtlTable_data *tr_big = NULL;
#endif

    SOCK_STARTUP;

    if (asprintf(&pdir, "/tmp/netsnmp_t126_%d", (int)getpid()) < 0)
        pdir = NULL;
    if (!pdir || asprintf(&pfile, "%s/t126.conf", pdir) < 0)
        pfile = NULL;
    OK(pdir != NULL && pfile != NULL,
       "allocate persistent directory and file paths");
    if (!pdir || !pfile) {
        free(pfile);
        free(pdir);
        SOCK_CLEANUP;
        return 1;
    }
    unlink(pfile);
    set_persistent_directory(pdir);
    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_APPTYPE,
                          "t126");
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);

    init_agent("t126");
    init_snmp("t126");
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_SHUTDOWN,
                           t126_shutdown_cb, NULL);

#ifndef NETSNMP_DISABLE_SNMPV3
    /*
     * 1. USM persistence: valid user saved, oversized key rejected cleanly.
     */
    {
        static const u_char eid[] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };
        static const u_char k[] = { 0x01, 0x02, 0x03, 0x04 };
        struct usmUser *u_ok;
        struct usmUser *u_big;

        u_ok = usm_create_user();
        u_ok->engineID = netsnmp_memdup(eid, sizeof(eid));
        u_ok->engineIDLen = sizeof(eid);
        u_ok->name = strdup("t126_ok");
        u_ok->secName = strdup("t126_ok");
        u_ok->authKey = netsnmp_memdup(k, sizeof(k));
        u_ok->authKeyLen = sizeof(k);
        u_ok->privKey = netsnmp_memdup(k, sizeof(k));
        u_ok->privKeyLen = sizeof(k);
        u_ok->userPublicString = (u_char *)strdup("pub\nval");
        u_ok->userPublicStringLen = strlen("pub\nval");
        u_ok->userStorageType = ST_NONVOLATILE;
        u_ok->userStatus = RS_ACTIVE;
        usm_add_user(u_ok);

        u_big = usm_create_user();
        u_big->engineID = netsnmp_memdup(eid, sizeof(eid));
        u_big->engineIDLen = sizeof(eid);
        u_big->name = strdup("t126_over");
        u_big->secName = strdup("t126_over");
        u_big->authKeyLen = 2100;
        u_big->authKey = malloc(u_big->authKeyLen);
        memset(u_big->authKey, 0xab, u_big->authKeyLen);
        u_big->userStorageType = ST_NONVOLATILE;
        u_big->userStatus = RS_ACTIVE;
        usm_add_user(u_big);
    }
#endif

    /*
     * 2. VACM persistence: view, group, access, and auth access lines.
     */
    {
        oid             sub[] = { 1, 3, 6, 1 };
        struct vacm_viewEntry *v;
        struct vacm_viewEntry *v_ok;
        struct vacm_groupEntry *g;
        struct vacm_accessEntry *a;
        char            over_tok[4097];

        v = vacm_createViewEntry("v126", sub, OID_LENGTH(sub));
        v_ok = v;
        OK(v != NULL, "vacm_createViewEntry succeeds");
        if (v) {
            v->viewType = SNMP_VIEW_INCLUDED;
            v->viewStorageType = ST_NONVOLATILE;
            v->viewStatus = RS_ACTIVE;
        }
        v = vacm_createViewEntry("vzero", sub, 1);
        OK(v != NULL, "vacm_createViewEntry succeeds for zero-length subtree");
        if (v) {
            v->viewSubtreeLen = 0;
            v->viewType = SNMP_VIEW_INCLUDED;
            v->viewStorageType = ST_NONVOLATILE;
            v->viewStatus = RS_ACTIVE;
        }
        g = vacm_createGroupEntry(SNMP_SEC_MODEL_USM, "sec126");
        OK(g != NULL, "vacm_createGroupEntry succeeds");
        if (g) {
            strlcpy(g->groupName, "grp126", sizeof(g->groupName));
            g->storageType = ST_NONVOLATILE;
            g->status = RS_ACTIVE;
        }
        a = vacm_createAccessEntry("grp126", "ctx", SNMP_SEC_MODEL_USM,
                                   SNMP_SEC_LEVEL_AUTHPRIV);
        OK(a != NULL, "vacm_createAccessEntry succeeds");
        if (a) {
            strlcpy(a->views[VACM_VIEW_READ], "v126",
                    sizeof(a->views[VACM_VIEW_READ]));
            strlcpy(a->views[VACM_VIEW_LOG], "v126",
                    sizeof(a->views[VACM_VIEW_LOG]));
            a->storageType = ST_NONVOLATILE;
            a->status = RS_ACTIVE;
        }
        if (v_ok) {
            memcpy(over_tok, "vacm_over_", 10);
            memset(over_tok + 10, 'Q', sizeof(over_tok) - 11);
            over_tok[sizeof(over_tok) - 1] = '\0';
            vacm_save_view(v_ok, over_tok, "t126");
        }
    }

#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
    /*
     * 3. ifXTable persistence: valid row saved, oversized index aborted.
     */
    {
        ifx_c = netsnmp_container_find("table_container");
        OK(ifx_c != NULL, "created ifXTable test container");
        if (ifx_c)
            ifXTable_container_init_persistence(ifx_c);

        ifx_ok = ifTable_allocate_rowreq_ctx(NULL);
        OK(ifx_ok != NULL, "ifTable_allocate_rowreq_ctx succeeds for valid row");
        if (ifx_ok && ifx_c) {
            ifXTable_indexes_set(ifx_ok, 999999);
            ifx_ok->data.ifLinkUpDownTrapEnable = 1;
            memcpy(ifx_ok->data.ifAlias, "ok\nalias", 8);
            ifx_ok->data.ifAlias_len = 8;
            CONTAINER_INSERT(ifx_c, ifx_ok);
        }

#ifndef EIGHTBIT_SUBIDS
        {
            size_t          i;

            ifx_big = ifTable_allocate_rowreq_ctx(NULL);
            OK(ifx_big != NULL,
               "ifTable_allocate_rowreq_ctx succeeds for oversized row");
            big_idx[0] = 999998;
            for (i = 1; i < sizeof(big_idx) / sizeof(big_idx[0]); i++)
                big_idx[i] = 1000000000UL + (oid)i;
            if (ifx_big && ifx_c) {
                ifXTable_indexes_set(ifx_big, 999998);
                ifx_big->oid_idx.oids = big_idx;
                ifx_big->oid_idx.len = sizeof(big_idx) / sizeof(big_idx[0]);
                ifx_big->data.ifLinkUpDownTrapEnable = 1;
                CONTAINER_INSERT(ifx_c, ifx_big);
            }
        }
#endif
    }
#endif

#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
    /*
     * 4a. snmpTargetAddrEntry: valid row persisted, >4096-byte row rejected.
     */
    init_snmpTargetAddrEntry_data();

    ta_ok = snmpTargetAddrTable_create();
    if (ta_ok) {
        static const u_char ta_addr[] = { 0x7f, 0x00, 0x00, 0x01, 0x00, 0xa1 };

        ta_ok->nameData = strdup("ta_ok");
        ta_ok->nameLen = strlen("ta_ok");
        ta_ok->tDomain[0] = 1;
        ta_ok->tDomain[1] = 3;
        ta_ok->tDomain[2] = 6;
        ta_ok->tDomain[3] = 1;
        ta_ok->tDomainLen = 4;
        ta_ok->tAddress = netsnmp_memdup(ta_addr, sizeof(ta_addr));
        ta_ok->tAddressLen = sizeof(ta_addr);
        ta_ok->paramsData = strdup("p1");
        ta_ok->paramsLen = 2;
        ta_ok->storageType = SNMP_STORAGE_NONVOLATILE;
        ta_ok->rowStatus = SNMP_ROW_ACTIVE;
        snmpTargetAddrTable_add(ta_ok);
    }

    ta_big = snmpTargetAddrTable_create();
    if (ta_big) {
        ta_big->nameData = strdup("ta_long");
        ta_big->nameLen = strlen("ta_long");
        ta_big->tDomain[0] = 1;
        ta_big->tDomain[1] = 3;
        ta_big->tDomain[2] = 6;
        ta_big->tDomain[3] = 1;
        ta_big->tDomainLen = 4;
        ta_big->tAddressLen = 2100;
        ta_big->tAddress = malloc(ta_big->tAddressLen);
        if (ta_big->tAddress)
            memset(ta_big->tAddress, '\x80', ta_big->tAddressLen);
        ta_big->paramsData = strdup("p1");
        ta_big->paramsLen = 2;
        ta_big->storageType = SNMP_STORAGE_NONVOLATILE;
        ta_big->rowStatus = SNMP_ROW_ACTIVE;
        snmpTargetAddrTable_add(ta_big);
    }
#endif

#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
    /*
     * 4. snmpTargetParamsEntry: valid row persisted, >1024-byte row rejected.
     */
    init_snmpTargetParamsEntry();

    tp_ok = snmpTargetParamTable_create();
    tp_ok->paramNameData = strdup("tp_ok");
    tp_ok->paramNameLen = strlen("tp_ok");
    tp_ok->mpModel = 3;
    tp_ok->secModel = 3;
    tp_ok->secNameData = strdup("sec\n1");
    tp_ok->secNameLen = strlen("sec\n1");
    tp_ok->secLevel = 1;
    tp_ok->storageType = SNMP_STORAGE_NONVOLATILE;
    tp_ok->rowStatus = SNMP_ROW_ACTIVE;
    snmpTargetParamTable_add(tp_ok);

    tp_big = snmpTargetParamTable_create();
    tp_big->paramNameData = strdup("tp_long");
    tp_big->paramNameLen = strlen("tp_long");
    tp_big->mpModel = 3;
    tp_big->secModel = 3;
    tp_big->secNameLen = 600;
    tp_big->secNameData = malloc(tp_big->secNameLen + 1);
    memset(tp_big->secNameData, '\x80', tp_big->secNameLen);
    tp_big->secNameData[tp_big->secNameLen] = '\0';
    tp_big->secLevel = 1;
    tp_big->storageType = SNMP_STORAGE_NONVOLATILE;
    tp_big->rowStatus = SNMP_ROW_ACTIVE;
    snmpTargetParamTable_add(tp_big);
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
    /*
     * 5. snmpTlstmCertToTSNTable: valid _save_map persisted, oversized dropped.
     */
    init_snmpTlstmCertToTSNTable();
    m_ok = netsnmp_cert_map_alloc((char *)"01020304", NULL);
    if (m_ok) {
        m_ok->priority = 1233;
        m_ok->hashType = NS_HASH_SHA1;
        m_ok->mapType = TSNM_tlstmCertSpecified;
        m_ok->flags = NSCM_FROM_MIB | NSCM_NONVOLATILE;
        m_ok->data = strdup("map\nuser");
        netsnmp_cert_map_add(m_ok);
    }
    m_big = netsnmp_cert_map_alloc((char *)"01020304", NULL);
    if (m_big) {
        m_big->priority = 1234;
        m_big->hashType = NS_HASH_SHA1;
        m_big->mapType = TSNM_tlstmCertSpecified;
        m_big->flags = NSCM_FROM_MIB | NSCM_NONVOLATILE;
        m_big->data = malloc(2101);
        memset(m_big->data, '\x0a', 2100);
        m_big->data[2100] = '\0';
        netsnmp_cert_map_add(m_big);
    }
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
    /*
     * 6. snmpTlstmAddrTable: valid row persisted, oversized _save_addrs rejected.
     */
    init_snmpTlstmAddrTable();

    a_ok = netsnmp_tlstmAddr_create((char *)"tla_ok");
    if (a_ok) {
        a_ok->hashType = NS_HASH_SHA1;
        a_ok->fingerprint = strdup("01020304");
        a_ok->identity = strdup("host\nname");
        a_ok->flags = TLSTM_ADDR_FROM_MIB | TLSTM_ADDR_NONVOLATILE;
        netsnmp_tlstmAddr_add(a_ok);
    }

    a_big = netsnmp_tlstmAddr_create((char *)"tla_long");
    if (a_big) {
        a_big->hashType = NS_HASH_SHA1;
        a_big->fingerprint = strdup("01020304");
        a_big->identity = malloc(2101);
        memset(a_big->identity, '\x0a', 2100);
        a_big->identity[2100] = '\0';
        a_big->flags = TLSTM_ADDR_FROM_MIB | TLSTM_ADDR_NONVOLATILE;
        netsnmp_tlstmAddr_add(a_big);
    }
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
    /*
     * 7. snmpTlstmParamsTable: valid row persisted cleanly.
     */
    init_snmpTlstmParamsTable();
    p_ok = netsnmp_tlstmParams_create("tlp_ok", NS_HASH_SHA1,
                                      "01020304", 8);
    if (p_ok) {
        p_ok->flags = TLSTM_PARAMS_FROM_MIB | TLSTM_PARAMS_NONVOLATILE;
        netsnmp_tlstmParams_add(p_ok);
    }
#endif

#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
    /*
     * 8. notification/: valid rows saved via read_config_store_data2(),
     *    oversized row dropped cleanly.
     */
    init_snmpNotifyTable_data();
    sn_ok = SNMP_MALLOC_TYPEDEF(struct snmpNotifyTable_data);
    if (sn_ok) {
        sn_ok->snmpNotifyName = strdup("snok");
        sn_ok->snmpNotifyNameLen = strlen("snok");
        sn_ok->snmpNotifyTag = strdup("tag\n1");
        sn_ok->snmpNotifyTagLen = strlen("tag\n1");
        sn_ok->snmpNotifyType = SNMPNOTIFYTYPE_TRAP;
        sn_ok->snmpNotifyStorageType = ST_NONVOLATILE;
        sn_ok->snmpNotifyRowStatus = RS_ACTIVE;
        snmpNotifyTable_add(sn_ok);
    }
    sn_big = SNMP_MALLOC_TYPEDEF(struct snmpNotifyTable_data);
    if (sn_big) {
        sn_big->snmpNotifyName = strdup("snover");
        sn_big->snmpNotifyNameLen = strlen("snover");
        sn_big->snmpNotifyTagLen = 2100;
        sn_big->snmpNotifyTag = malloc(sn_big->snmpNotifyTagLen);
        memset(sn_big->snmpNotifyTag, '\x0a', sn_big->snmpNotifyTagLen);
        sn_big->snmpNotifyType = SNMPNOTIFYTYPE_TRAP;
        sn_big->snmpNotifyStorageType = ST_NONVOLATILE;
        sn_big->snmpNotifyRowStatus = RS_ACTIVE;
        snmpNotifyTable_add(sn_big);
    }
#endif

#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
    init_snmpNotifyFilterProfileTable_data();
    fp_ok = snmpNotifyFilterProfileTable_create("t126fp", 6, "prof\n1", 6);
    if (fp_ok) {
        fp_ok->snmpNotifyFilterProfileStorType = ST_NONVOLATILE;
        fp_ok->snmpNotifyFilterProfileRowStatus = RS_ACTIVE;
        snmpNotifyFilterProfileTable_add(fp_ok);
    }
#endif

#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
    init_event_table_data();
    erow = mteEvent_createEntry("o126", "evok", 0);
    if (erow && erow->data) {
        static const oid ev_oid[] = { 1, 3, 6, 1, 2, 1 };
        struct mteEvent *e = (struct mteEvent *)erow->data;

        strlcpy(e->mteEventComment, "ev\ncmt", sizeof(e->mteEventComment));
        e->mteEventActions = MTE_EVENT_NOTIFICATION | MTE_EVENT_SET;
        memcpy(e->mteNotification, ev_oid, sizeof(ev_oid));
        e->mteNotification_len = OID_LENGTH(ev_oid);
        strlcpy(e->mteNotifyOwner, "o126", sizeof(e->mteNotifyOwner));
        strlcpy(e->mteNotifyObjects, "obj1", sizeof(e->mteNotifyObjects));
        memcpy(e->mteSetOID, ev_oid, sizeof(ev_oid));
        e->mteSetOID_len = OID_LENGTH(ev_oid);
        e->mteSetValue = -42;
        strlcpy(e->mteSetTarget, "tgt", sizeof(e->mteSetTarget));
        strlcpy(e->mteSetContext, "ctx", sizeof(e->mteSetContext));
        e->flags = MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE;
    }
    store_mteETable(0, 0, NULL, NULL);
#endif

#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
    init_trigger_table_data();
    {
        char            tname[] = "t126tr";

        trow = mteTrigger_createEntry("o126", tname, 0);
    }
    if (trow && trow->data) {
        struct mteTrigger *t = (struct mteTrigger *)trow->data;
        size_t             i;

        strlcpy(t->mteTriggerComment, "tr\ncmt", sizeof(t->mteTriggerComment));
        for (i = 0; i < MAX_OID_LEN; i++) {
            t->mteTriggerValueID[i] = MAX_SUBID;
            t->mteDeltaDiscontID[i] = MAX_SUBID;
        }
        t->mteTriggerValueID_len = MAX_OID_LEN;
        t->mteDeltaDiscontID_len = MAX_OID_LEN;
        t->mteTriggerFrequency = 0x80000001UL;
        t->mteDeltaDiscontIDType = MTE_DELTAD_TSTAMP;
        t->mteTriggerTest =
            MTE_TRIGGER_EXISTENCE | MTE_TRIGGER_BOOLEAN | MTE_TRIGGER_THRESHOLD;
        t->mteTExTest = MTE_EXIST_PRESENT | MTE_EXIST_ABSENT;
        t->mteTExStartup = MTE_EXIST_PRESENT;
        strlcpy(t->mteTExObjOwner, "o126", sizeof(t->mteTExObjOwner));
        strlcpy(t->mteTExObjects, "exo", sizeof(t->mteTExObjects));
        strlcpy(t->mteTExEvOwner, "o126", sizeof(t->mteTExEvOwner));
        strlcpy(t->mteTExEvent, "exe", sizeof(t->mteTExEvent));
        t->mteTBoolComparison = MTE_BOOL_GREATER;
        t->mteTBoolValue = -17;
        strlcpy(t->mteTBoolObjOwner, "o126", sizeof(t->mteTBoolObjOwner));
        strlcpy(t->mteTBoolObjects, "blo", sizeof(t->mteTBoolObjects));
        strlcpy(t->mteTBoolEvOwner, "o126", sizeof(t->mteTBoolEvOwner));
        strlcpy(t->mteTBoolEvent, "ble", sizeof(t->mteTBoolEvent));
        t->mteTThStartup = MTE_THRESH_START_RISEFALL;
        t->mteTThRiseValue = -100;
        t->mteTThFallValue = -200;
        t->mteTThDRiseValue = -300;
        t->mteTThDFallValue = -400;
        strlcpy(t->mteTThObjOwner, "o126", sizeof(t->mteTThObjOwner));
        strlcpy(t->mteTThObjects, "tho", sizeof(t->mteTThObjects));
        strlcpy(t->mteTThRiseOwner, "o126", sizeof(t->mteTThRiseOwner));
        strlcpy(t->mteTThRiseEvent, "thre", sizeof(t->mteTThRiseEvent));
        strlcpy(t->mteTThFallOwner, "o126", sizeof(t->mteTThFallOwner));
        strlcpy(t->mteTThFallEvent, "thfe", sizeof(t->mteTThFallEvent));
        strlcpy(t->mteTThDRiseOwner, "o126", sizeof(t->mteTThDRiseOwner));
        strlcpy(t->mteTThDRiseEvent, "thdre", sizeof(t->mteTThDRiseEvent));
        strlcpy(t->mteTThDFallOwner, "o126", sizeof(t->mteTThDFallOwner));
        strlcpy(t->mteTThDFallEvent, "thdfe", sizeof(t->mteTThDFallEvent));
        t->flags = MTE_TRIGGER_FLAG_BSTART | MTE_TRIGGER_FLAG_DELTA |
                   MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                   MTE_TRIGGER_FLAG_VALID;
    }
    store_mteTTable(0, 0, NULL, NULL);
#endif

#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
    init_schedule_container();
    srow = schedTable_createEntry("o126", "schok");
    if (srow && srow->data) {
        static const oid sc_oid[] = { 1, 3, 6, 1 };
        struct schedTable_entry *s = (struct schedTable_entry *)srow->data;

        strlcpy(s->schedDescr, "sch\nd", sizeof(s->schedDescr));
        s->schedInterval = 0x80000001UL;
        s->schedHour[0] = 0x5a;
        s->schedMinute[7] = 0xa5;
        memcpy(s->schedVariable, sc_oid, sizeof(sc_oid));
        s->schedVariable_len = OID_LENGTH(sc_oid);
        s->schedValue = -99;
        s->schedType = SCHED_TYPE_PERIODIC;
        s->schedStorageType = ST_NONVOLATILE;
        s->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE;
    }
    store_schedTable(0, 0, NULL, NULL);
#endif

#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
    init_expr_table_data();
    {
        char            eowner[EXP_STR1_LEN];
        char            ename[EXP_STR1_LEN];

        memset(eowner, '\x0a', sizeof(eowner) - 1);
        eowner[sizeof(eowner) - 1] = '\0';
        memset(ename, '\x0a', sizeof(ename) - 1);
        ename[sizeof(ename) - 1] = '\0';
        exprow = expExpression_createRow(eowner, ename, 0);
    }
    if (exprow && exprow->data) {
        struct expExpression *ex = (struct expExpression *)exprow->data;
        size_t                i;

        memset(ex->expExpression, '\x0a', EXP_STR3_LEN - 1);
        ex->expExpression[EXP_STR3_LEN - 1] = '\0';
        memset(ex->expComment, '\x0a', EXP_STR2_LEN - 1);
        ex->expComment[EXP_STR2_LEN - 1] = '\0';
        for (i = 0; i < MAX_OID_LEN; i++)
            ex->expPrefix[i] = MAX_SUBID;
        ex->expPrefix_len = MAX_OID_LEN;
        ex->expValueType = EXPVALTYPE_TIMETICKS;
        ex->expDeltaInterval = 42;
        ex->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
    }
    store_expETable(0, 0, NULL, NULL);
#endif

#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
    init_expObject_table_data();
    orow = expObject_createRow("o126", "objbig", 1, 0);
    if (orow && orow->data) {
        struct expObject *o = (struct expObject *)orow->data;
        size_t          i;

        for (i = 0; i < MAX_OID_LEN; i++) {
            o->expObjectID[i] = MAX_SUBID;
            o->expObjDeltaD[i] = MAX_SUBID;
            o->expObjCond[i] = MAX_SUBID;
        }
        o->expObjectID_len = MAX_OID_LEN;
        o->expObjDeltaD_len = MAX_OID_LEN;
        o->expObjCond_len = MAX_OID_LEN;
        o->expObjectSampleType = 1;
        o->expObjDiscontinuityType = 2;
        o->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
    }
    store_expOTable(0, 0, NULL, NULL);
#endif

#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
    l_ok = SNMP_MALLOC_TYPEDEF(struct lookupTable_data);
    if (l_ok) {
        netsnmp_variable_list *vars = NULL;

        l_ok->lookupCtlOwnerIndex = strdup("lo");
        l_ok->lookupCtlOwnerIndexLen = 2;
        l_ok->lookupCtlOperationName = strdup("lnok");
        l_ok->lookupCtlOperationNameLen = 4;
        l_ok->lookupCtlTargetAddressType = 1;
        l_ok->lookupCtlTargetAddress = strdup("addr\n1");
        l_ok->lookupCtlTargetAddressLen = strlen("addr\n1");
        l_ok->lookupCtlOperStatus = 2;
        l_ok->lookupCtlTime = 5;
        l_ok->lookupCtlRc = 0;
        l_ok->lookupCtlRowStatus = RS_ACTIVE;
        l_ok->storagetype = ST_NONVOLATILE;
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  l_ok->lookupCtlOwnerIndex,
                                  l_ok->lookupCtlOwnerIndexLen);
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  l_ok->lookupCtlOperationName,
                                  l_ok->lookupCtlOperationNameLen);
        if (header_complex_add_data(&lookupCtlTableStorage, vars, l_ok) == NULL)
            snmp_free_varbind(vars);
    }
    l_big = SNMP_MALLOC_TYPEDEF(struct lookupTable_data);
    if (l_big) {
        netsnmp_variable_list *vars = NULL;

        l_big->lookupCtlOwnerIndex = strdup("lo");
        l_big->lookupCtlOwnerIndexLen = 2;
        l_big->lookupCtlOperationName = strdup("lnover");
        l_big->lookupCtlOperationNameLen = 6;
        l_big->lookupCtlTargetAddressType = 1;
        l_big->lookupCtlTargetAddressLen = 2100;
        l_big->lookupCtlTargetAddress = malloc(l_big->lookupCtlTargetAddressLen);
        memset(l_big->lookupCtlTargetAddress, '\x0a',
               l_big->lookupCtlTargetAddressLen);
        l_big->lookupCtlOperStatus = 2;
        l_big->lookupCtlTime = 5;
        l_big->lookupCtlRc = 0;
        l_big->lookupCtlRowStatus = RS_ACTIVE;
        l_big->storagetype = ST_NONVOLATILE;
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  l_big->lookupCtlOwnerIndex,
                                  l_big->lookupCtlOwnerIndexLen);
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  l_big->lookupCtlOperationName,
                                  l_big->lookupCtlOperationNameLen);
        if (header_complex_add_data(&lookupCtlTableStorage, vars, l_big) == NULL)
            snmp_free_varbind(vars);
    }
    store_lookupCtlTable(0, 0, NULL, NULL);
#endif

#ifdef USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE
    {
        char            ok[] = "\"lo\" \"lrok\" 2 -5 0x61620a63";
        char           *over = t126_fmt_with_hex("\"lo\" \"lrover\" 1 1 ",
                                                 2100, "");

        parse_lookupResultsTable("lookupResultsTable", ok);
        if (over) {
            parse_lookupResultsTable("lookupResultsTable", over);
            free(over);
        }
        store_lookupResultsTable(0, 0, NULL, NULL);
        t126_clear_lookup_results();
    }
#endif

#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
    p_big = SNMP_MALLOC_TYPEDEF(struct pingCtlTable_data);
    if (p_big) {
        netsnmp_variable_list *vars = NULL;

        p_big->pingCtlOwnerIndex = strdup("po126");
        p_big->pingCtlOwnerIndexLen = 5;
        p_big->pingCtlTestName = strdup("pbig");
        p_big->pingCtlTestNameLen = 4;
        p_big->pingCtlTargetAddressType = 1;
        p_big->pingCtlTargetAddress = strdup("127.0.0.1");
        p_big->pingCtlTargetAddressLen = strlen("127.0.0.1");
        p_big->pingCtlDataFillLen = 2100;
        p_big->pingCtlDataFill = malloc(p_big->pingCtlDataFillLen);
        memset(p_big->pingCtlDataFill, '\x0a', p_big->pingCtlDataFillLen);
        p_big->pingCtlStorageType = ST_NONVOLATILE;
        p_big->pingCtlTrapGeneration = strdup("");
        p_big->pingCtlType = malloc(2 * sizeof(oid));
        p_big->pingCtlType[0] = 0;
        p_big->pingCtlType[1] = 0;
        p_big->pingCtlTypeLen = 2;
        p_big->pingCtlDescr = strdup("pd\nscr");
        p_big->pingCtlDescrLen = strlen("pd\nscr");
        p_big->pingCtlSourceAddressType = 1;
        p_big->pingCtlSourceAddress = strdup("");
        p_big->pingCtlRowStatus = RS_ACTIVE;
        p_big->storageType = ST_NONVOLATILE;
        p_big->pingProbeHistoryMaxIndex = 77;
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  p_big->pingCtlOwnerIndex,
                                  p_big->pingCtlOwnerIndexLen);
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  p_big->pingCtlTestName,
                                  p_big->pingCtlTestNameLen);
        if (header_complex_add_data(&pingCtlTableStorage, vars, p_big) == NULL)
            snmp_free_varbind(vars);
    }
    p_ascii = SNMP_MALLOC_TYPEDEF(struct pingCtlTable_data);
    if (p_ascii) {
        netsnmp_variable_list *vars = NULL;

        p_ascii->pingCtlOwnerIndex = strdup("po126");
        p_ascii->pingCtlOwnerIndexLen = 5;
        p_ascii->pingCtlTestName = strdup("pascii");
        p_ascii->pingCtlTestNameLen = 6;
        p_ascii->pingCtlTargetAddressType = 1;
        p_ascii->pingCtlTargetAddress = strdup("127.0.0.1");
        p_ascii->pingCtlTargetAddressLen = strlen("127.0.0.1");
        p_ascii->pingCtlDataFillLen = 4200;
        p_ascii->pingCtlDataFill = malloc(p_ascii->pingCtlDataFillLen);
        memset(p_ascii->pingCtlDataFill, 'A', p_ascii->pingCtlDataFillLen);
        p_ascii->pingCtlStorageType = ST_NONVOLATILE;
        p_ascii->pingCtlTrapGeneration = strdup("");
        p_ascii->pingCtlType = malloc(2 * sizeof(oid));
        p_ascii->pingCtlType[0] = 0;
        p_ascii->pingCtlType[1] = 0;
        p_ascii->pingCtlTypeLen = 2;
        p_ascii->pingCtlDescr = strdup("pascii descr");
        p_ascii->pingCtlDescrLen = strlen("pascii descr");
        p_ascii->pingCtlSourceAddressType = 1;
        p_ascii->pingCtlSourceAddress = strdup("");
        p_ascii->pingCtlRowStatus = RS_ACTIVE;
        p_ascii->storageType = ST_NONVOLATILE;
        p_ascii->pingProbeHistoryMaxIndex = 78;
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  p_ascii->pingCtlOwnerIndex,
                                  p_ascii->pingCtlOwnerIndexLen);
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  p_ascii->pingCtlTestName,
                                  p_ascii->pingCtlTestNameLen);
        if (header_complex_add_data(&pingCtlTableStorage, vars, p_ascii) == NULL)
            snmp_free_varbind(vars);
    }
    store_pingCtlTable(0, 0, NULL, NULL);
#endif

#ifdef USING_DISMAN_PING_PINGRESULTSTABLE_MODULE
    {
        char            ok[] =
            "\"lo\" \"prok\" 2 1 \"127.0.0.1\" 10 30 20 4 5 900 0x07d00102";
        char           *over =
            t126_fmt_with_hex("\"lo\" \"prover\" 1 1 ", 2100,
                              " 10 20 15 3 3 500 0x01020304");

        parse_pingResultsTable("pingResultsTable", ok);
        if (over) {
            parse_pingResultsTable("pingResultsTable", over);
            free(over);
        }
        store_pingResultsTable(0, 0, NULL, NULL);
        t126_clear_ping_results();
    }
#endif

#ifdef USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE
    {
        char            ok[] = "\"lo\" \"phok\" 1 42 -5 -12 0x07d00102";
        char           *over =
            t126_fmt_with_hex("\"lo\" \"phover\" 1 42 -5 -12 ", 2100, "");

        parse_pingProbeHistoryTable("pingProbeHistoryTable", ok);
        if (over) {
            parse_pingProbeHistoryTable("pingProbeHistoryTable", over);
            free(over);
        }
        store_pingProbeHistoryTable(0, 0, NULL, NULL);
        t126_clear_ping_history();
    }
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    tr_big = SNMP_MALLOC_TYPEDEF(struct traceRouteCtlTable_data);
    if (tr_big) {
        netsnmp_variable_list *vars = NULL;

        tr_big->traceRouteCtlOwnerIndex = strdup("to126");
        tr_big->traceRouteCtlOwnerIndexLen = 5;
        tr_big->traceRouteCtlTestName = strdup("tbig");
        tr_big->traceRouteCtlTestNameLen = 4;
        tr_big->traceRouteCtlTargetAddressType = 1;
        tr_big->traceRouteCtlTargetAddress = strdup("127.0.0.1");
        tr_big->traceRouteCtlTargetAddressLen = strlen("127.0.0.1");
        tr_big->traceRouteCtlSourceAddressType = 1;
        tr_big->traceRouteCtlSourceAddress = strdup("");
        tr_big->traceRouteCtlMiscOptions = strdup("");
        tr_big->traceRouteCtlStorageType = ST_NONVOLATILE;
        tr_big->traceRouteCtlDescrLen = 2100;
        tr_big->traceRouteCtlDescr = malloc(tr_big->traceRouteCtlDescrLen);
        memset(tr_big->traceRouteCtlDescr, '\x0a',
               tr_big->traceRouteCtlDescrLen);
        tr_big->traceRouteCtlTrapGeneration = strdup("");
        tr_big->traceRouteCtlType = malloc(2 * sizeof(oid));
        tr_big->traceRouteCtlType[0] = 0;
        tr_big->traceRouteCtlType[1] = 0;
        tr_big->traceRouteCtlTypeLen = 2;
        tr_big->traceRouteCtlRowStatus = RS_ACTIVE;
        tr_big->storageType = ST_NONVOLATILE;
        tr_big->traceRouteProbeHistoryMaxIndex = 88;
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  tr_big->traceRouteCtlOwnerIndex,
                                  tr_big->traceRouteCtlOwnerIndexLen);
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  tr_big->traceRouteCtlTestName,
                                  tr_big->traceRouteCtlTestNameLen);
        if (header_complex_add_data(&traceRouteCtlTableStorage, vars, tr_big) == NULL)
            snmp_free_varbind(vars);
    }
    store_traceRouteCtlTable(0, 0, NULL, NULL);
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE
    {
        char            ok[] =
            "\"lo\" \"trok\" 2 7 3 1 \"127.0.0.1\" 10 9 0x07d00102";
        char           *over =
            t126_fmt_with_hex("\"lo\" \"trover\" 1 3 2 1 ", 2100,
                              " 5 4 0x07d00102");

        parse_traceRouteResultsTable("traceRouteResultsTable", ok);
        if (over) {
            parse_traceRouteResultsTable("traceRouteResultsTable", over);
            free(over);
        }
        store_traceRouteResultsTable(0, 0, NULL, NULL);
        t126_clear_tr_results();
    }
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE
    {
        char            ok[] =
            "\"lo\" \"tpok\" 11 12 13 1 \"10.0.0.1\" 55 -3 -7 0x07d00102";
        char           *over =
            t126_fmt_with_hex("\"lo\" \"tpover\" 1 2 3 1 ", 2100,
                              " 55 -3 -7 0x07d00102");

        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", ok);
        if (over) {
            parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                              over);
            free(over);
        }
        store_traceRouteProbeHistoryTable(0, 0, NULL, NULL);
        t126_clear_tr_history();
    }
#endif

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE
    {
        char            ok[] =
            "\"lo\" \"thok\" 4 1 \"10.0.0.2\" 5 15 10 200 4 3 0x07d00102";
        char           *over =
            t126_fmt_with_hex("\"lo\" \"thover\" 1 1 ", 2100,
                              " 5 15 10 200 4 4 0x07d00102");

        parse_traceRouteHopsTable("traceRouteHopsTable", ok);
        if (over) {
            parse_traceRouteHopsTable("traceRouteHopsTable", over);
            free(over);
        }
        store_traceRouteHopsTable(0, 0, NULL, NULL);
        t126_clear_tr_hops();
    }
#endif

    snmp_call_callbacks(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA, NULL);
    vacm_save("vacm", "t126");

    {
        netsnmp_data_list *dl = NULL;
        char              *big_name = malloc(2101);

        if (big_name) {
            memset(big_name, '\x0a', 2100);
            big_name[2100] = '\0';
            netsnmp_data_list_add_data(&dl, "dl\nok", strdup("val1"), free);
            netsnmp_data_list_add_data(&dl, big_name, strdup("val2"), free);
            netsnmp_save_all_data(dl, "t126", "dl126", t126_save_data_cb);
            netsnmp_free_all_list_data(dl);
            free(big_name);
        }
    }

    {
        struct t126_fmt_ctx ok_ctx = { "fmt_big", 6000 };
        struct t126_fmt_ctx over_ctx = { "fmt_over", 300000 };

        OK(snmpd_store_config_formatted("t126", NULL, NULL) == SNMPERR_GENERR,
           "snmpd_store_config_formatted rejects NULL formatter");
        OK(snmpd_store_config_formatted("t126", t126_fmt_cb, &ok_ctx) ==
           SNMPERR_SUCCESS,
           "snmpd_store_config_formatted stores >4096-byte row via heap growth");
        OK(snmpd_store_config_formatted("t126", t126_fmt_cb, &over_ctx) ==
           SNMPERR_GENERR,
           "snmpd_store_config_formatted rejects row exceeding 262144-byte cap");
    }

    content = t126_read_file(pfile);
    OK(content != NULL, "read persistent file contents");
    if (content) {
#ifndef NETSNMP_DISABLE_SNMPV3
        OK(strstr(content, "0x743132365f6f6b") != NULL &&
           strstr(content, "0x7075620a76616c") != NULL,
           "usm_save_user persists valid user with newline escaped");
        OK(strstr(content, "t126_over") == NULL &&
           strstr(content, "0x743132365f6f766572") == NULL,
           "usm_save_user drops oversized user cleanly");
#endif
        OK(strstr(content, "vacmView ") != NULL &&
           strstr(content, "vacmGroup ") != NULL &&
           strstr(content, "vacmAccess ") != NULL &&
           strstr(content, "vacmAuthAccess ") != NULL,
           "vacm_save persists view, group, access, and authAccess lines");
        OK(strstr(content, "vacmView 1 3 1 \"vzero\" NULL ") != NULL,
           "vacm_save_view handles viewSubtreeLen == 0 without underflow");
        OK(strstr(content, "vacm_over_") == NULL,
           "vacm_save_view drops oversized token line cleanly");
        OK(strstr(content, "dl126 0x646c0a6f6b val1") != NULL,
           "netsnmp_save_all_data persists valid node");
        OK(strstr(content, "val2") == NULL,
           "netsnmp_save_all_data drops oversized node cleanly");
        OK(strstr(content, "fmt_big ") != NULL &&
           strstr(content, "fmt_over ") == NULL,
           "snmpd_store_config_formatted persists fmt_big and drops fmt_over");
#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
        OK(strstr(content, "ifXTable .999999 14:1 18:0x6f6b0a616c696173 $") != NULL,
           "ifXTable persists valid row with newline-containing ifAlias");
#ifndef EIGHTBIT_SUBIDS
        OK(strstr(content, "ifXTable .999998.") == NULL,
           "ifXTable aborts oversized row without writing a partial line");
#endif
#endif
#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
        OK(strstr(content,
                  "targetAddr 0x74615f6f6b .1.3.6.1 0x7f00000100a1 1500 3 0x \"p1\" 3 1") != NULL,
           "store_snmpTargetAddrEntry persists valid row");
        OK(strstr(content, "ta_long") == NULL &&
           strstr(content, "0x74615f6c6f6e67") == NULL,
           "store_snmpTargetAddrEntry drops >4096-byte row cleanly");
#endif
#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
        OK(strstr(content, "targetParams 0x74705f6f6b 3 3 0x7365630a31 1 3 1") != NULL,
           "store_snmpTargetParamsEntry persists valid row");
        OK(strstr(content, "tp_long") == NULL &&
           strstr(content, "0x74705f6c6f6e67") == NULL,
           "store_snmpTargetParamsEntry drops >1024-byte row cleanly");
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
        OK(strstr(content, "snmpTlstmCertToTSNEntry 1233 --sha1 01020304 --sn 0x6d61700a75736572 1") != NULL,
           "snmpTlstmCertToTSNTable persists valid _save_map entry");
        OK(strstr(content, "snmpTlstmCertToTSNEntry 1234 ") == NULL,
           "snmpTlstmCertToTSNTable drops oversized _save_map entry cleanly");
        {
            char               act_line[] =
                "snmpTlstmCertToTSNEntry 1235 --sha1 01020304 --sn 0x6d61700a75736572 1";
            char               dup_line[] =
                "snmpTlstmCertToTSNEntry 1235 --sha1 01020304 --sn 0x6d61700a75736572 1";
            char               inact_line[] =
                "snmpTlstmCertToTSNEntry 1236 --sha1 01020304 --sn inactive 2";
            netsnmp_container *maps = netsnmp_cert_map_container();
            size_t             before = maps ? CONTAINER_SIZE(maps) : 0;

            OK(netsnmp_config(act_line) == SNMPERR_SUCCESS,
               "reload active snmpTlstmCertToTSNEntry line");
            OK(maps && CONTAINER_SIZE(maps) == before + 1,
               "reloaded active snmpTlstmCertToTSNEntry adds map entry");
            OK(netsnmp_config(dup_line) == SNMPERR_SUCCESS,
               "reload duplicate active snmpTlstmCertToTSNEntry line");
            OK(maps && CONTAINER_SIZE(maps) == before + 1,
               "duplicate active snmpTlstmCertToTSNEntry does not add map");
            OK(netsnmp_config(inact_line) == SNMPERR_SUCCESS,
               "reload inactive snmpTlstmCertToTSNEntry line");
            OK(maps && CONTAINER_SIZE(maps) == before + 1,
               "inactive snmpTlstmCertToTSNEntry stays out of maps container");
        }
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
        OK(strstr(content, "snmpTlstmAddrEntry 0x746c615f6f6b --sha1 01020304 0x686f73740a6e616d65 1") != NULL,
           "snmpTlstmAddrTable persists valid _save_addrs entry");
        OK(strstr(content, "tla_long") == NULL &&
           strstr(content, "0x746c615f6c6f6e67") == NULL,
           "snmpTlstmAddrTable drops oversized _save_addrs entry cleanly");
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
        OK(strstr(content, "snmpTlstmParamsEntry 0x746c705f6f6b --sha1 01020304 1") != NULL,
           "snmpTlstmParamsTable persists valid _save_params entry");
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
        OK(strstr(content, "snmpNotifyTable  \"snok\" 0x7461670a31 1 3 1") != NULL,
           "snmpNotifyTable persists valid row via read_config_store_data2()");
        OK(strstr(content, "0x736e6f766572") == NULL &&
           strstr(content, "snover") == NULL,
           "snmpNotifyTable drops >4096-byte row cleanly");
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
        OK(strstr(content, "snmpNotifyFilterProfileTable  \"t126fp\" 0x70726f660a31 3 1") != NULL,
           "snmpNotifyFilterProfileTable persists valid row via read_config_store_data2()");
#endif
#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
        OK(strstr(content, "_mteETable  \"o126\" \"evok\" 0x65760a636d74 3") != NULL &&
           strstr(content, "_mteENotTable  \"o126\" \"evok\" .1.3.6.1.2.1 \"o126\" \"obj1\"") != NULL &&
           strstr(content, "_mteESetTable  \"o126\" \"evok\" .1.3.6.1.2.1 -42 \"tgt\" \"ctx\" 0") != NULL,
           "store_mteETable persists _mteETable, _mteENotTable, and _mteESetTable");
        {
            char           *eline = t126_find_line_payload(content,
                                                           "_mteETable ",
                                                           NULL, NULL);
            char           *nline = t126_find_line_payload(content,
                                                           "_mteENotTable ",
                                                           NULL, NULL);
            char           *sline = t126_find_line_payload(content,
                                                           "_mteESetTable ",
                                                           NULL, NULL);
            struct mteEvent *e = NULL;

            if (erow) {
                e = (struct mteEvent *)
                    netsnmp_tdata_remove_and_delete_row(event_table_data,
                                                        erow);
                free(e);
                erow = NULL;
            }
            if (eline && nline && sline) {
                parse_mteETable("_mteETable", eline);
                parse_mteENotTable("_mteENotTable", nline);
                parse_mteESetTable("_mteESetTable", sline);
            }
            free(eline);
            free(nline);
            free(sline);
            erow = netsnmp_tdata_row_first(event_table_data);
            e = (erow && erow->data) ? (struct mteEvent *)erow->data : NULL;
            OK(e != NULL &&
               e->mteNotification_len == 6 &&
               e->mteSetOID_len == 6 &&
               e->mteSetValue == -42 &&
               (e->flags & (MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                            MTE_EVENT_FLAG_VALID)) ==
               (MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                MTE_EVENT_FLAG_VALID),
               "mteEventConf cold-reloads >2-subid OIDs and negative mteSetValue");
        }
#endif
#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
        {
            char           *tpayload = t126_find_line_payload(content,
                                                              "_mteTTable ",
                                                              NULL, NULL);
            char           *tdpayload = t126_find_line_payload(content,
                                                               "_mteTDTable ",
                                                               NULL, NULL);
            char           *texpayload = t126_find_line_payload(content,
                                                                "_mteTExTable ",
                                                                NULL, NULL);
            char           *tblpayload = t126_find_line_payload(content,
                                                                "_mteTBlTable ",
                                                                NULL, NULL);
            char           *tthpayload = t126_find_line_payload(content,
                                                                "_mteTThTable ",
                                                                NULL, NULL);

            OK(tpayload != NULL && tdpayload != NULL && texpayload != NULL &&
               tblpayload != NULL && tthpayload != NULL,
               "store_mteTTable persists all _mteT* subtables");
            if (trow) {
                struct mteTrigger *t =
                    (struct mteTrigger *)
                    netsnmp_tdata_remove_and_delete_row(trigger_table_data,
                                                        trow);
                free(t);
                trow = NULL;
            }
            if (tpayload && tdpayload && texpayload && tblpayload && tthpayload) {
                netsnmp_tdata_row *reloaded;
                struct mteTrigger *rt;

                parse_mteTTable("_mteTTable", tpayload);
                parse_mteTDTable("_mteTDTable", tdpayload);
                parse_mteTExTable("_mteTExTable", texpayload);
                parse_mteTBlTable("_mteTBlTable", tblpayload);
                parse_mteTThTable("_mteTThTable", tthpayload);
                reloaded = netsnmp_tdata_row_first(trigger_table_data);
                rt = reloaded ? (struct mteTrigger *)reloaded->data : NULL;
                OK(rt != NULL &&
                   strcmp(rt->mteTriggerComment, "tr\ncmt") == 0 &&
                   rt->mteTriggerValueID_len == MAX_OID_LEN &&
                   rt->mteTriggerValueID[MAX_OID_LEN - 1] == MAX_SUBID &&
                   rt->mteTriggerFrequency == 0x80000001UL &&
                   rt->mteDeltaDiscontID_len == MAX_OID_LEN &&
                   rt->mteDeltaDiscontID[MAX_OID_LEN - 1] == MAX_SUBID &&
                   rt->mteDeltaDiscontIDType == MTE_DELTAD_TSTAMP &&
                   rt->mteTExTest == (MTE_EXIST_PRESENT | MTE_EXIST_ABSENT) &&
                   rt->mteTExStartup == MTE_EXIST_PRESENT &&
                   strcmp(rt->mteTExEvent, "exe") == 0 &&
                   rt->mteTBoolComparison == MTE_BOOL_GREATER &&
                   rt->mteTBoolValue == -17 &&
                   (rt->flags & MTE_TRIGGER_FLAG_BSTART) ==
                   MTE_TRIGGER_FLAG_BSTART &&
                   rt->mteTThStartup == MTE_THRESH_START_RISEFALL &&
                   rt->mteTThRiseValue == -100 &&
                   rt->mteTThFallValue == -200 &&
                   rt->mteTThDRiseValue == -300 &&
                   rt->mteTThDFallValue == -400 &&
                   strcmp(rt->mteTThDFallEvent, "thdfe") == 0,
                   "parse_mteT*Table cold-reloads all trigger subtables intact");
            }
            free(tpayload);
            free(tdpayload);
            free(texpayload);
            free(tblpayload);
            free(tthpayload);
        }
#endif
#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
        OK(strstr(content, "_schedTable  \"o126\" \"schok\" 0x7363680a64 2147483649 0x00000000000000000000005a000000000000000000a5 0x .1.3.6.1 -99 1 3") != NULL,
           "store_schedTable persists valid _schedTable row");
        {
            char           *scpy = t126_find_line_payload(content,
                                                          "_schedTable ",
                                                          NULL, NULL);
            struct schedTable_entry *rs;

            if (scpy) {
                if (srow) {
                    struct schedTable_entry *s =
                        (struct schedTable_entry *)
                        netsnmp_tdata_remove_and_delete_row(schedule_table,
                                                            srow);
                    free(s);
                    srow = NULL;
                }
                parse_schedTable("_schedTable", scpy);
                srow = netsnmp_tdata_row_first(schedule_table);
                free(scpy);
            }
            rs = (srow && srow->data) ?
                 (struct schedTable_entry *)srow->data : NULL;
            OK(rs != NULL &&
               rs->schedInterval == 0x80000001UL &&
               rs->schedHour[0] == 0x5a &&
               rs->schedMinute[7] == 0xa5 &&
               rs->schedValue == -99 &&
               rs->schedType == SCHED_TYPE_PERIODIC &&
               (rs->flags & (SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                             SCHEDULE_FLAG_VALID)) ==
               (SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                SCHEDULE_FLAG_VALID),
               "parse_schedTable reloads _schedTable time_bits, flags, and scalars intact");
        }
#endif
#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
        {
            size_t          llen = 0;
            char           *payload = t126_find_line_payload(content,
                                                             "_expETable ",
                                                             NULL, &llen);

#ifndef EIGHTBIT_SUBIDS
            OK(payload != NULL && llen > SNMP_MAXBUF,
               "store_expETable persists >4096-byte row cleanly");
#else
            OK(payload != NULL && llen > 0,
               "store_expETable persists long expPrefix row cleanly");
#endif
            if (exprow) {
                struct expExpression *ex =
                    (struct expExpression *)
                    netsnmp_tdata_remove_and_delete_row(expr_table_data,
                                                        exprow);
                free(ex);
                exprow = NULL;
            }
            if (payload) {
                netsnmp_tdata_row    *reloaded;
                struct expExpression *re;

                parse_expETable("_expETable", payload);
                reloaded = netsnmp_tdata_row_first(expr_table_data);
                re = reloaded ? (struct expExpression *)reloaded->data : NULL;
                OK(re != NULL &&
                   strlen(re->expExpression) == EXP_STR3_LEN - 1 &&
                   (unsigned char)re->expExpression[0] == '\x0a' &&
                   (unsigned char)re->expExpression[EXP_STR3_LEN - 2] == '\x0a' &&
                   strlen(re->expComment) == EXP_STR2_LEN - 1 &&
                   re->expValueType == EXPVALTYPE_TIMETICKS &&
                   re->expDeltaInterval == 42 &&
                   re->expPrefix_len == MAX_OID_LEN &&
                   re->expPrefix[MAX_OID_LEN - 1] == MAX_SUBID &&
                   (re->flags & EXP_FLAG_ACTIVE) == EXP_FLAG_ACTIVE,
                   "parse_expETable reloads >4096-byte row intact");
                free(payload);
            }
        }
#endif
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        {
            size_t          llen = 0;
            char           *payload = t126_find_line_payload(content,
                                                             "_expOTable ",
                                                             NULL, &llen);

#ifndef EIGHTBIT_SUBIDS
            OK(payload != NULL && llen > SNMP_MAXBUF,
               "store_expOTable persists >4096-byte row cleanly");
#else
            OK(payload != NULL && llen > 0,
               "store_expOTable persists long OIDs row cleanly");
#endif
            if (orow) {
                struct expObject *o =
                    (struct expObject *)
                    netsnmp_tdata_remove_and_delete_row(expObject_table_data,
                                                        orow);
                free(o);
                orow = NULL;
            }
            if (payload) {
                netsnmp_tdata_row *reloaded;
                struct expObject  *ro;

                parse_expOTable("_expOTable", payload);
                reloaded = netsnmp_tdata_row_first(expObject_table_data);
                ro = reloaded ? (struct expObject *)reloaded->data : NULL;
                OK(ro != NULL &&
                   ro->expObjectID_len == MAX_OID_LEN &&
                   ro->expObjDeltaD_len == MAX_OID_LEN &&
                   ro->expObjCond_len == MAX_OID_LEN &&
                   ro->expObjectID[MAX_OID_LEN - 1] == MAX_SUBID,
                   "parse_expOTable reloads >4096-byte row intact");
                free(payload);
            }
        }
#endif
#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
        OK(strstr(content, "lookupCtlTable  \"lo\" \"lnok\" 1 0x616464720a31 2 5 0 1") != NULL,
           "store_lookupCtlTable persists valid row via read_config_store_data2()");
        OK(strstr(content, "0x6c6e6f766572") == NULL &&
           strstr(content, "lnover") == NULL,
           "store_lookupCtlTable drops >4096-byte row cleanly");
#endif
#ifdef USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE
        {
            char           *line = t126_find_line_payload(content,
                                                          "lookupResultsTable ",
                                                          NULL, NULL);
            struct lookupResultsTable_data *ld;

            OK(line != NULL && strstr(line, "\"lrok\"") != NULL &&
               strstr(content, "lrover") == NULL,
               "store_lookupResultsTable persists valid row and drops oversized row");
            if (line) {
                parse_lookupResultsTable("lookupResultsTable", line);
                free(line);
            }
            ld = lookupResultsTableStorage ?
                 (struct lookupResultsTable_data *)lookupResultsTableStorage->data :
                 NULL;
            OK(ld != NULL && ld->lookupResultsIndex == 2 &&
               ld->lookupResultsAddressType == -5,
               "parse_lookupResultsTable reloads index and negative AddressType");
            t126_clear_lookup_results();
        }
#endif
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
        {
            size_t          llen = 0;
            size_t          alen = 0;
            char           *payload = t126_find_line_payload(content,
                                                             "pingCtlTable ",
                                                             "\"pbig\"",
                                                             &llen);
            char           *apayload = t126_find_line_payload(content,
                                                              "pingCtlTable ",
                                                              "\"pascii\"",
                                                              &alen);

            OK(p_big != NULL && p_big->pingCtlRowStatus == RS_NOTINSERVICE,
               "store_pingCtlTable transitions active row to notInService");
            OK(payload != NULL && llen > SNMP_MAXBUF,
               "store_pingCtlTable persists >4096-byte hex row cleanly");
            OK(apayload != NULL && alen > SNMP_MAXBUF,
               "store_pingCtlTable persists >=4096-byte printable ASCII row cleanly");
            t126_free_ping_table();
            if (payload) {
                struct pingCtlTable_data *rp;

                parse_pingCtlTable("pingCtlTable", payload);
                rp = pingCtlTableStorage ?
                    (struct pingCtlTable_data *)pingCtlTableStorage->data :
                    NULL;
                OK(rp != NULL && rp->pingCtlDataFillLen == 2100 &&
                   rp->pingCtlDataFill != NULL &&
                   (unsigned char)rp->pingCtlDataFill[0] == '\x0a' &&
                   (unsigned char)rp->pingCtlDataFill[2099] == '\x0a' &&
                   rp->pingProbeHistoryMaxIndex == 77,
                   "parse_pingCtlTable reloads >4096-byte hex row intact");
                free(payload);
            }
            t126_free_ping_table();
            if (apayload) {
                struct pingCtlTable_data *rp;

                parse_pingCtlTable("pingCtlTable", apayload);
                rp = pingCtlTableStorage ?
                    (struct pingCtlTable_data *)pingCtlTableStorage->data :
                    NULL;
                OK(rp != NULL && rp->pingCtlDataFillLen == 4200 &&
                   rp->pingCtlDataFill != NULL &&
                   rp->pingCtlDataFill[0] == 'A' &&
                   rp->pingCtlDataFill[4199] == 'A' &&
                   rp->pingProbeHistoryMaxIndex == 78,
                   "parse_pingCtlTable reloads >=4096-byte ASCII row intact");
                free(apayload);
            }
        }
#endif
#ifdef USING_DISMAN_PING_PINGRESULTSTABLE_MODULE
        {
            char           *line = t126_find_line_payload(content,
                                                          "pingResultsTable ",
                                                          NULL, NULL);
            struct pingResultsTable_data *pr;

            OK(line != NULL && strstr(line, "\"prok\"") != NULL &&
               strstr(content, "prover") == NULL,
               "store_pingResultsTable persists valid row and drops oversized row");
            if (line) {
                parse_pingResultsTable("pingResultsTable", line);
                free(line);
            }
            pr = pingResultsTableStorage ?
                 (struct pingResultsTable_data *)pingResultsTableStorage->data :
                 NULL;
            OK(pr != NULL && pr->pingResultsOperStatus == 2 &&
               pr->pingResultsMinRtt == 10 &&
               pr->pingResultsMaxRtt == 30 &&
               pr->pingResultsProbeResponses == 4 &&
               pr->pingResultsRttSumOfSquares == 900,
               "parse_pingResultsTable reloads pingResults scalars intact");
            t126_clear_ping_results();
        }
#endif
#ifdef USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE
        {
            char           *line = t126_find_line_payload(content,
                                                          "pingProbeHistoryTable ",
                                                          NULL, NULL);
            struct pingProbeHistoryTable_data *ph;

            OK(line != NULL && strstr(line, "\"phok\"") != NULL &&
               strstr(content, "phover") == NULL,
               "store_pingProbeHistoryTable persists valid row and drops oversized row");
            if (line) {
                parse_pingProbeHistoryTable("pingProbeHistoryTable", line);
                free(line);
            }
            ph = pingProbeHistoryTableStorage ?
                 (struct pingProbeHistoryTable_data *)
                 pingProbeHistoryTableStorage->data : NULL;
            OK(ph != NULL && ph->pingProbeHistoryResponse == 42 &&
               ph->pingProbeHistoryStatus == -5 &&
               ph->pingProbeHistoryLastRC == -12,
               "parse_pingProbeHistoryTable reloads response and negative Status/LastRC");
            t126_clear_ping_history();
        }
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
        {
            size_t          llen = 0;
            char           *payload =
                t126_find_line_payload(content, "traceRouteCtlTable ", NULL,
                                       &llen);

            OK(payload != NULL && llen > SNMP_MAXBUF &&
               strstr(payload, "\"tbig\"") != NULL,
               "store_traceRouteCtlTable persists >4096-byte row cleanly");
            t126_free_traceroute_table();
            if (payload) {
                struct traceRouteCtlTable_data *rtr;

                parse_traceRouteCtlTable("traceRouteCtlTable", payload);
                rtr = traceRouteCtlTableStorage ?
                    (struct traceRouteCtlTable_data *)
                    traceRouteCtlTableStorage->data : NULL;
                OK(rtr != NULL && rtr->traceRouteCtlDescrLen == 2100 &&
                   rtr->traceRouteCtlDescr != NULL &&
                   (unsigned char)rtr->traceRouteCtlDescr[0] == '\x0a' &&
                   (unsigned char)rtr->traceRouteCtlDescr[2099] == '\x0a' &&
                   rtr->traceRouteProbeHistoryMaxIndex == 88,
                   "parse_traceRouteCtlTable reloads >4096-byte row intact");
                free(payload);
            }
        }
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE
        {
            char           *line = t126_find_line_payload(content,
                                                          "traceRouteResultsTable ",
                                                          NULL, NULL);
            struct traceRouteResultsTable_data *tr;

            OK(line != NULL && strstr(line, "\"trok\"") != NULL &&
               strstr(content, "trover") == NULL,
               "store_traceRouteResultsTable persists valid row and drops oversized row");
            if (line) {
                parse_traceRouteResultsTable("traceRouteResultsTable", line);
                free(line);
            }
            tr = traceRouteResultsTableStorage ?
                 (struct traceRouteResultsTable_data *)
                 traceRouteResultsTableStorage->data : NULL;
            OK(tr != NULL && tr->traceRouteResultsOperStatus == 2 &&
               tr->traceRouteResultsCurHopCount == 7 &&
               tr->traceRouteResultsCurProbeCount == 3 &&
               tr->traceRouteResultsTestSuccesses == 9,
               "parse_traceRouteResultsTable reloads ASN_GAUGE and test counts");
            t126_clear_tr_results();
        }
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE
        {
            char           *line =
                t126_find_line_payload(content, "traceRouteProbeHistoryTable ",
                                       NULL, NULL);
            struct traceRouteProbeHistoryTable_data *tp;

            OK(line != NULL && strstr(line, "\"tpok\"") != NULL &&
               strstr(content, "tpover") == NULL,
               "store_traceRouteProbeHistoryTable persists valid row and drops oversized row");
            if (line) {
                parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                                  line);
                free(line);
            }
            tp = traceRouteProbeHistoryTableStorage ?
                 (struct traceRouteProbeHistoryTable_data *)
                 traceRouteProbeHistoryTableStorage->data : NULL;
            OK(tp != NULL && tp->traceRouteProbeHistoryIndex == 11 &&
               tp->traceRouteProbeHistoryHopIndex == 12 &&
               tp->traceRouteProbeHistoryProbeIndex == 13 &&
               tp->traceRouteProbeHistoryResponse == 55 &&
               tp->traceRouteProbeHistoryStatus == -3 &&
               tp->traceRouteProbeHistoryLastRC == -7,
               "parse_traceRouteProbeHistoryTable reloads indices and negative Status/LastRC");
            t126_clear_tr_history();
        }
#endif
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE
        {
            char           *line = t126_find_line_payload(content,
                                                          "traceRouteHopsTable ",
                                                          NULL, NULL);
            struct traceRouteHopsTable_data *th;

            OK(line != NULL && strstr(line, "\"thok\"") != NULL &&
               strstr(content, "thover") == NULL,
               "store_traceRouteHopsTable persists valid row and drops oversized row");
            if (line) {
                parse_traceRouteHopsTable("traceRouteHopsTable", line);
                free(line);
            }
            th = traceRouteHopsTableStorage ?
                 (struct traceRouteHopsTable_data *)
                 traceRouteHopsTableStorage->data : NULL;
            OK(th != NULL && th->traceRouteHopsHopIndex == 4 &&
               th->traceRouteHopsMinRtt == 5 &&
               th->traceRouteHopsMaxRtt == 15 &&
               th->traceRouteHopsRttSumOfSquares == 200 &&
               th->traceRouteHopsProbeResponses == 3,
               "parse_traceRouteHopsTable reloads hop metrics intact");
            t126_clear_tr_hops();
        }
#endif
        free(content);
    }

#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    t126_free_traceroute_table();
#endif

#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
    t126_free_ping_table();
#endif

#ifdef USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE
    while (lookupCtlTableStorage) {
        struct lookupTable_data *ld =
            (struct lookupTable_data *)
            header_complex_extract_entry(&lookupCtlTableStorage,
                                         lookupCtlTableStorage);
        if (ld) {
            free(ld->lookupCtlOwnerIndex);
            free(ld->lookupCtlOperationName);
            free(ld->lookupCtlTargetAddress);
            free(ld);
        }
    }
#endif

#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
    while (expObject_table_data &&
           (orow = netsnmp_tdata_row_first(expObject_table_data)) != NULL) {
        struct expObject *o =
            (struct expObject *)
            netsnmp_tdata_remove_and_delete_row(expObject_table_data, orow);
        free(o);
    }
    if (expObject_table_data) {
        netsnmp_tdata_delete_table(expObject_table_data);
        expObject_table_data = NULL;
    }
#endif
#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
    while (expr_table_data &&
           (exprow = netsnmp_tdata_row_first(expr_table_data)) != NULL) {
        struct expExpression *ex =
            (struct expExpression *)
            netsnmp_tdata_remove_and_delete_row(expr_table_data, exprow);
        free(ex);
    }
    if (expr_table_data) {
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
    }
#endif

#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
    if (srow) {
        struct schedTable_entry *s =
            (struct schedTable_entry *)
            netsnmp_tdata_remove_and_delete_row(schedule_table, srow);
        free(s);
    }
    if (schedule_table) {
        netsnmp_tdata_delete_table(schedule_table);
        schedule_table = NULL;
    }
#endif
#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
    if (erow) {
        struct mteEvent *e =
            (struct mteEvent *)
            netsnmp_tdata_remove_and_delete_row(event_table_data, erow);
        free(e);
    }
    if (event_table_data) {
        netsnmp_tdata_delete_table(event_table_data);
        event_table_data = NULL;
    }
#endif
#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
    while (trigger_table_data &&
           (trow = netsnmp_tdata_row_first(trigger_table_data)) != NULL) {
        struct mteTrigger *t =
            (struct mteTrigger *)
            netsnmp_tdata_remove_and_delete_row(trigger_table_data, trow);
        free(t);
    }
    if (trigger_table_data) {
        netsnmp_tdata_delete_table(trigger_table_data);
        trigger_table_data = NULL;
    }
#endif

#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
    /*
     * 8b. mteObjects_createEntry() duplicate rejection and NEXT index allocation.
     */
    {
        netsnmp_tdata_row *r1;
        netsnmp_tdata_row *r2;
        netsnmp_tdata_row *rdup;
        netsnmp_tdata_row *rnext;

        init_objects_table_data();
        r1 = mteObjects_createEntry("o126", "monext", 1, 0);
        r2 = mteObjects_createEntry("o126", "monext", 2, 0);
        rdup = mteObjects_createEntry("o126", "monext", 1, 0);
        rnext = mteObjects_createEntry("o126", "monext", 1,
                                       MTE_OBJECT_FLAG_NEXT);
        OK(r1 != NULL && r2 != NULL && rdup == NULL,
           "mteObjects_createEntry rejects duplicate index when NEXT unset");
        OK(rnext != NULL && rnext->data != NULL &&
           ((struct mteObject *)rnext->data)->mteOIndex == 3 &&
           rnext->indexes != NULL &&
           rnext->indexes->next_variable != NULL &&
           rnext->indexes->next_variable->next_variable != NULL &&
           *rnext->indexes->next_variable->next_variable->val.integer == 3,
           "mteObjects_createEntry NEXT increments past colliding indexes");
        while (objects_table_data &&
               (r1 = netsnmp_tdata_row_first(objects_table_data)) != NULL) {
            struct mteObject *oe =
                (struct mteObject *)
                netsnmp_tdata_remove_and_delete_row(objects_table_data, r1);
            free(oe);
        }
        netsnmp_tdata_delete_table(objects_table_data);
        objects_table_data = NULL;
    }
#endif

#if defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE)
    /*
     * 9b. Truncated _mteETable/_mteENotTable/_mteESetTable lines on cold reload.
     */
    {
        char            tbuf[] = "\"o126\" \"evtrunc\" \"cmt\"";
        char            tnot[] = "\"o126\" \"evtrunc\"";
        char            tset[] = "\"o126\" \"evtrunc\"";
        netsnmp_variable_list ovar, nvar;
        netsnmp_tdata_row *crow;

        init_event_table_data();
        parse_mteETable("_mteETable", tbuf);
        parse_mteENotTable("_mteENotTable", tnot);
        parse_mteESetTable("_mteESetTable", tset);

        memset(&ovar, 0, sizeof(ovar));
        memset(&nvar, 0, sizeof(nvar));
        snmp_set_var_typed_value(&ovar, ASN_OCTET_STR, "o126", 4);
        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "evtrunc", 7);
        ovar.next_variable = &nvar;
        crow = netsnmp_tdata_row_get_byidx(event_table_data, &ovar);
        if (crow && crow->data) {
            struct mteEvent *ce = (struct mteEvent *)crow->data;

            OK(ce->mteNotification_len != MAX_OID_LEN &&
               ce->mteSetOID_len != MAX_OID_LEN &&
               !(ce->flags & (MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE)),
               "mteEventConf preserves defaults on truncated lines");
        } else {
            OK(0, "mteEventConf created truncated entry");
        }
        while ((crow = netsnmp_tdata_row_first(event_table_data)) != NULL) {
            struct mteEvent *ce =
                (struct mteEvent *)
                netsnmp_tdata_remove_and_delete_row(event_table_data, crow);
            free(ce);
        }
        netsnmp_tdata_delete_table(event_table_data);
        event_table_data = NULL;
    }
#endif

#if defined(USING_DISMAN_EVENT_MTEOBJECTS_MODULE) && defined(USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE)
    /*
     * 10. parse_mteOTable() handles duplicate failure and truncated lines.
     */
    {
        char            obuf1[] = "\"o126\" \"ob1\" 1 .1.3.6.1.2.1 3";
        char            obuf2[] = "\"o126\" \"ob1\" 1 .1.3.6.1.9.9 3";
        char            otrunc[] = "\"o126\" \"obtrunc\" 2";
        char            ostrunc[] = "\"o126\" \"objtrunc\" 1 .1.3.6.1 1";
        netsnmp_variable_list ovar, nvar, ivar;
        netsnmp_tdata_row *crow;
        long            idx = 2;

        init_objects_table_data();
        parse_mteOTable("_mteOTable", obuf1);
        parse_mteOTable("_mteOTable", obuf2);
        parse_mteOTable("_mteOTable", otrunc);
        parse_mteOTable("mteObjectsTable", ostrunc);

        memset(&ovar, 0, sizeof(ovar));
        memset(&nvar, 0, sizeof(nvar));
        memset(&ivar, 0, sizeof(ivar));
        snmp_set_var_typed_value(&ovar, ASN_OCTET_STR, "o126", 4);
        snmp_set_var_typed_value(&nvar, ASN_OCTET_STR, "obtrunc", 7);
        snmp_set_var_typed_value(&ivar, ASN_INTEGER, &idx, sizeof(idx));
        ovar.next_variable = &nvar;
        nvar.next_variable = &ivar;
        crow = netsnmp_tdata_row_get_byidx(objects_table_data, &ovar);
        OK(crow && crow->data &&
           ((struct mteObject *)crow->data)->mteObjectID_len != MAX_OID_LEN,
           "parse_mteOTable avoids MAX_OID_LEN on truncated line");

        idx = 1;
        snmp_set_var_typed_value(&nvar, ASN_OCTET_STR, "ob1", 3);
        snmp_set_var_typed_value(&ivar, ASN_INTEGER, &idx, sizeof(idx));
        crow = netsnmp_tdata_row_get_byidx(objects_table_data, &ovar);
        OK(crow && crow->data &&
           ((struct mteObject *)crow->data)->mteObjectID_len == 6 &&
           ((struct mteObject *)crow->data)->mteObjectID[4] == 2,
           "parse_mteOTable preserves original entry when duplicate index fails");

        snmp_set_var_typed_value(&nvar, ASN_OCTET_STR, "objtrunc", 8);
        crow = netsnmp_tdata_row_get_byidx(objects_table_data, &ovar);
        OK(crow && crow->data &&
           (((struct mteObject *)crow->data)->flags &
            MTE_OBJECT_FLAG_WILD) != 0 &&
           (((struct mteObject *)crow->data)->flags &
            MTE_OBJECT_FLAG_ACTIVE) == 0,
           "parse_mteOTable drops missing status column on truncated line");

        while ((crow = netsnmp_tdata_row_first(objects_table_data)) != NULL) {
            struct mteObject *oe =
                (struct mteObject *)
                netsnmp_tdata_remove_and_delete_row(objects_table_data, crow);
            free(oe);
        }
        netsnmp_tdata_delete_table(objects_table_data);
        objects_table_data = NULL;
    }
#endif

#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE)
    /*
     * 11. parse_mteT*Table() guard OID lengths and reused temporaries.
     */
    {
        char            ttrunc[] = "\"o126\" \"trtrunc\" \"cmt\"";
        char            tdtrunc[] = "\"o126\" \"trtrunc\"";
        char            ltrunc[] =
            "\"o126\" \"trleg\" \"c\" 0x40 2 .1.3.6.1 1 \"t\" \"x\" 1 600 \"o\" \"ob\" 1";
        char            td_strunc[] = "\"o126\" \"tdstr\" .1.3.6.1 8";
        char            ex_strunc[] = "\"o126\" \"exstr\"";
        char            bl_strunc[] = "\"o126\" \"blstr\"";
        netsnmp_variable_list ovar, nvar;
        netsnmp_tdata_row *crow;

        init_trigger_table_data();
        parse_mteTTable("_mteTTable", ttrunc);
        parse_mteTDTable("_mteTDTable", tdtrunc);
        parse_mteTriggerTable("mteTriggerTable", ltrunc);
        parse_mteTDTable("_mteTDTable", td_strunc);
        parse_mteTExTable("_mteTExTable", ex_strunc);
        parse_mteTBlTable("_mteTBlTable", bl_strunc);

        memset(&ovar, 0, sizeof(ovar));
        memset(&nvar, 0, sizeof(nvar));
        snmp_set_var_typed_value(&ovar, ASN_OCTET_STR, "o126", 4);
        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "trtrunc", 7);
        ovar.next_variable = &nvar;
        crow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
        if (crow && crow->data) {
            struct mteTrigger *te = (struct mteTrigger *)crow->data;

            OK(te->mteTriggerValueID_len != MAX_OID_LEN &&
               te->mteDeltaDiscontID_len != MAX_OID_LEN,
               "parse_mteT*Table avoids MAX_OID_LEN on truncated lines");
        } else {
            OK(0, "parse_mteT*Table created truncated entry");
        }

        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "trleg", 5);
        crow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
        if (crow && crow->data) {
            struct mteTrigger *rt_trunc = (struct mteTrigger *)crow->data;

            OK((rt_trunc->flags & MTE_TRIGGER_FLAG_ENABLED) != 0 &&
               (rt_trunc->flags & MTE_TRIGGER_FLAG_ACTIVE) == 0 &&
               (rt_trunc->flags & MTE_TRIGGER_FLAG_DWILD) == 0,
               "parse_mteTriggerTable ignores stale tmp on truncated line");
        } else {
            OK(0, "parse_mteTriggerTable created truncated entry");
        }

        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "tdstr", 5);
        crow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
        OK(crow && crow->data &&
           (((struct mteTrigger *)crow->data)->flags &
            MTE_TRIGGER_FLAG_DWILD) != 0 &&
           ((struct mteTrigger *)crow->data)->mteDeltaDiscontIDType ==
           MTE_DELTAD_TTICKS,
           "parse_mteTDTable preserves DiscontIDType on truncated line");

        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "exstr", 5);
        crow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
        OK(crow && crow->data &&
           ((struct mteTrigger *)crow->data)->mteTExTest ==
           (MTE_EXIST_PRESENT | MTE_EXIST_ABSENT) &&
           ((struct mteTrigger *)crow->data)->mteTExStartup ==
           (MTE_EXIST_PRESENT | MTE_EXIST_ABSENT),
           "parse_mteTExTable preserves Existence defaults on truncated line");

        snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "blstr", 5);
        crow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
        OK(crow && crow->data &&
           ((struct mteTrigger *)crow->data)->mteTBoolComparison ==
           MTE_BOOL_UNEQUAL,
           "parse_mteTBlTable preserves BoolComparison on truncated line");

        while ((crow = netsnmp_tdata_row_first(trigger_table_data)) != NULL) {
            struct mteTrigger *te =
                (struct mteTrigger *)
                netsnmp_tdata_remove_and_delete_row(trigger_table_data, crow);
            free(te);
        }
        netsnmp_tdata_delete_table(trigger_table_data);
        trigger_table_data = NULL;
    }
#endif

#if defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) && defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE)
    /*
     * 12. parse_schedTable() handles 22-byte time_bits and truncated lines.
     */
    {
        char            sbuf[] =
            "\"o126\" \"schbits\" \"desc\" 5 "
            "0x0102030405060708090a0b0c0d0e0f10111213141516 "
            "\"ctx\" .1.3.6.1 7 1 3";
        char            tbuf[] = "\"o126\" \"schtrunc\" \"desc\" 5";
        netsnmp_variable_list ovar, nvar;
        netsnmp_tdata_row *crow;

        init_schedule_container();
        parse_schedTable("_schedTable", sbuf);
        parse_schedTable("_schedTable", tbuf);

        memset(&ovar, 0, sizeof(ovar));
        memset(&nvar, 0, sizeof(nvar));
        snmp_set_var_typed_value(&ovar, ASN_OCTET_STR, "o126", 4);
        snmp_set_var_typed_value(&nvar, ASN_OCTET_STR, "schbits", 7);
        ovar.next_variable = &nvar;
        crow = netsnmp_tdata_row_get_byidx(schedule_table, &ovar);
        if (crow && crow->data) {
            struct schedTable_entry *se =
                (struct schedTable_entry *)crow->data;

            OK(se->schedWeekDay[0] == 0x01 &&
               se->schedMonth[1] == 0x03 &&
               se->schedDay[0] == 0x04 &&
               se->schedHour[0] == 0x0c &&
               se->schedMinute[0] == 0x0f &&
               se->schedMinute[7] == 0x16 &&
               se->schedVariable_len == 4,
               "parse_schedTable reloads 22-byte time_bits and schedVariable");
        } else {
            OK(0, "parse_schedTable created schbits entry");
        }

        snmp_set_var_typed_value(&nvar, ASN_OCTET_STR, "schtrunc", 8);
        crow = netsnmp_tdata_row_get_byidx(schedule_table, &ovar);
        if (crow && crow->data) {
            struct schedTable_entry *te =
                (struct schedTable_entry *)crow->data;

            OK(te->schedWeekDay[0] == 0 &&
               te->schedMinute[7] == 0 &&
               te->schedVariable_len == 2,
               "parse_schedTable preserves defaults on truncated line");
        } else {
            OK(0, "parse_schedTable created schtrunc entry");
        }

        while ((crow = netsnmp_tdata_row_first(schedule_table)) != NULL) {
            struct schedTable_entry *se =
                (struct schedTable_entry *)
                netsnmp_tdata_remove_and_delete_row(schedule_table, crow);
            free(se);
        }
        netsnmp_tdata_delete_table(schedule_table);
        schedule_table = NULL;
    }
#endif

#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE)
    /*
     * 13. parse_expETable() guards OID length and reused tmp on truncated lines.
     */
    {
        char            etrunc[] = "\"o126\" \"etrunc\" \"1+1\"";
        char            estale[] = "\"o126\" \"exptr\" \"1\" 3";
        struct expExpression *ee;

        init_expr_table_data();
        parse_expETable("_expETable", etrunc);
        parse_expETable("_expETable", estale);
        ee = expExpression_getEntry("o126", "etrunc");
        OK(ee && ee->expPrefix_len != MAX_OID_LEN,
           "parse_expETable avoids MAX_OID_LEN on truncated line");
        ee = expExpression_getEntry("o126", "exptr");
        OK(ee &&
           ee->expValueType == EXPVALTYPE_TIMETICKS &&
           ee->expDeltaInterval == 0 &&
           (ee->flags & EXP_FLAG_ACTIVE) == 0,
           "parse_expETable ignores stale tmp on truncated line");

        while (expr_table_data &&
               netsnmp_tdata_row_first(expr_table_data) != NULL)
            expExpression_removeEntry(netsnmp_tdata_row_first(expr_table_data));
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
    }

    /*
     * 13b. parse_expression() and expExpression_createEntry() reject
     *      index strings exceeding EXP_STR1_LEN without reading past ename[].
     */
    {
        char            long_name[EXP_STR1_LEN + 2];
        char            max_name[EXP_STR1_LEN + 1];
        char            long_line[EXP_STR1_LEN + 64];
        char            max_line[EXP_STR1_LEN + 64];
        struct expExpression *ee;

        memset(long_name, 'A', EXP_STR1_LEN + 1);
        long_name[EXP_STR1_LEN + 1] = '\0';
        memset(max_name, 'B', EXP_STR1_LEN);
        max_name[EXP_STR1_LEN] = '\0';
        snprintf(long_line, sizeof(long_line), "%s .1.3.6.1.2.1.1.1.0",
                 long_name);
        snprintf(max_line, sizeof(max_line), "%s .1.3.6.1.2.1.1.1.0",
                 max_name);

        init_expr_table_data();
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        init_expObject_table_data();
#endif
        parse_expression("expression", long_line);
        OK(netsnmp_tdata_row_first(expr_table_data) == NULL,
           "parse_expression rejects expression name longer than EXP_STR1_LEN");
        OK(expExpression_createEntry(long_name, "ok", 0) == NULL &&
           expExpression_createEntry("ok", long_name, 0) == NULL,
           "expExpression_createEntry rejects owner/name longer than EXP_STR1_LEN");

        parse_expression("expression", max_line);
        ee = expExpression_getEntry("snmpd.conf", max_name);
        OK(ee != NULL,
           "parse_expression accepts EXP_STR1_LEN expression name");
        if (ee)
            expExpression_disable(ee);

        while (expr_table_data &&
               netsnmp_tdata_row_first(expr_table_data) != NULL)
            expExpression_removeEntry(netsnmp_tdata_row_first(expr_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
#endif
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        while (expObject_table_data &&
               netsnmp_tdata_row_first(expObject_table_data) != NULL)
            expObject_removeEntry(netsnmp_tdata_row_first(expObject_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(expObject_table_data);
        expObject_table_data = NULL;
#endif
#endif
    }
#ifdef USING_DISMAN_EXPR_EXPVALUETABLE_MODULE
    /*
     * 13c. expValueTable_getEntry() does not underflow suffix length on a
     *      leaf-prefix expression (issue #1234).
     */
    {
        extern netsnmp_variable_list *
        expValueTable_getEntry(netsnmp_variable_list *, int, unsigned int);
        static const oid sys_up[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
        struct expExpression *ee;
        netsnmp_variable_list *idx = NULL, *res;

        init_expr_table_data();
        ee = expExpression_createEntry("snmpd.conf", "leaf1234", 1);
        if (ee) {
            memcpy(ee->expPrefix, sys_up, sizeof(sys_up));
            ee->expPrefix_len = OID_LENGTH(sys_up);
            ee->expValueType = EXPVALTYPE_INTEGER;
            strlcpy(ee->expExpression, "$1", sizeof(ee->expExpression));
            ee->flags |= EXP_FLAG_VALID | EXP_FLAG_ACTIVE;
            snmp_varlist_add_variable(&ee->pvars, sys_up, OID_LENGTH(sys_up),
                                      ASN_TIMETICKS, NULL, 0);
        }
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_PRIV_IMPLIED_OBJECT_ID,
                                  NULL, 0);
        res = expValueTable_getEntry(idx, MODE_GETNEXT,
                                     COLUMN_EXPVALUEINTEGER32VAL);
        OK(res == NULL,
           "expValueTable_getEntry skips leaf-prefix expression without underflow");
        if (idx->next_variable && idx->next_variable->next_variable) {
            oid one_subid = 0;

            snmp_set_var_typed_value(idx->next_variable->next_variable,
                                     ASN_PRIV_IMPLIED_OBJECT_ID,
                                     &one_subid, sizeof(one_subid));
            res = expValueTable_getEntry(idx, MODE_GETNEXT,
                                         COLUMN_EXPVALUEINTEGER32VAL);
            OK(res == NULL,
               "expValueTable_getEntry skips 1-subid leaf-prefix expression safely");
        }
        snmp_free_varbind(idx);
        idx = NULL;

        /*
         * Verify valid 1-subid wildcard suffix (issue #1234 fix preserved
         * without breaking 1-subid suffix evaluation).
         */
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        if (ee) {
            extern void init_expValue(void);
            oid wild_inst[] = { 1, 3, 6, 1, 2, 1, 1, 3, 7 };
            long val_in = 42;
            netsnmp_tdata_row *orow;

            init_expValue();
            init_expObject_table_data();
            ee->expPrefix_len = 8; /* .1.3.6.1.2.1.1.3 */
            snmp_free_varbind(ee->pvars);
            ee->pvars = NULL;
            snmp_varlist_add_variable(&ee->pvars, wild_inst,
                                      OID_LENGTH(wild_inst),
                                      ASN_TIMETICKS, NULL, 0);
            orow = expObject_createRow("snmpd.conf", "leaf1234", 1, 1);
            if (orow && orow->data) {
                struct expObject *eo = (struct expObject *)orow->data;

                memcpy(eo->expObjectID, sys_up, 8 * sizeof(oid));
                eo->expObjectID_len = 8;
                eo->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                eo->flags |= EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_VALID |
                             EXP_OBJ_FLAG_ACTIVE;
                snmp_varlist_add_variable(&eo->vars, wild_inst,
                                          OID_LENGTH(wild_inst),
                                          ASN_INTEGER, &val_in, sizeof(val_in));
            }
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_PRIV_IMPLIED_OBJECT_ID,
                                      NULL, 0);
            ee->alarm = 1;
            res = expValueTable_getEntry(idx, MODE_GETNEXT,
                                         COLUMN_EXPVALUEINTEGER32VAL);
            ee->alarm = 0;
            OK(res != NULL && res->val.integer && *res->val.integer == 42,
               "expValueTable_getEntry evaluates 1-subid wildcard suffix");
            if (res)
                snmp_free_varbind(res);
            while (expObject_table_data &&
                   netsnmp_tdata_row_first(expObject_table_data) != NULL)
                expObject_removeEntry(
                    netsnmp_tdata_row_first(expObject_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
            netsnmp_tdata_delete_table(expObject_table_data);
            expObject_table_data = NULL;
#endif
        }
#endif
        snmp_free_varbind(idx);
        while (expr_table_data &&
               netsnmp_tdata_row_first(expr_table_data) != NULL)
            expExpression_removeEntry(netsnmp_tdata_row_first(expr_table_data));
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
#endif
    }
#endif

    /*
     * 13d. expExpression_createRow() and expObject_createRow() clean up and
     *      return NULL when netsnmp_tdata_add_row() rejects a duplicate index.
     */
    {
        netsnmp_tdata_row *erow1;

        init_expr_table_data();
        erow1 = expExpression_createRow("snmpd.conf", "dup_row", 1);
        OK(erow1 != NULL &&
           expExpression_createRow("snmpd.conf", "dup_row", 1) == NULL &&
           expExpression_getEntry("snmpd.conf", "dup_row") ==
           (erow1 ? (struct expExpression *)erow1->data : NULL),
           "expExpression_createRow returns NULL on duplicate index");
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        {
            netsnmp_tdata_row *orow1;

            init_expObject_table_data();
            orow1 = expObject_createRow("snmpd.conf", "dup_row", 1, 1);
            OK(orow1 != NULL &&
               expObject_createRow("snmpd.conf", "dup_row", 1, 1) == NULL &&
               expObject_getFirst("snmpd.conf", "dup_row") == orow1,
               "expObject_createRow returns NULL on duplicate index");
        }
#endif
        t126_cleanup_expr_tables();
    }

    /*
     * 13e. free_config() frees fixed snmpd.conf expressions and objects
     *      while preserving dynamically created entries.
     */
    {
        init_expExpressionConf();
        OK(expExpression_createRow("snmpd.conf", "fix_drop", 1) != NULL &&
           expExpression_createRow("o126", "dyn_keep", 0) != NULL,
           "created fixed and dynamic expExpression rows before free_config");
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        init_expObject_table_data();
        OK(expObject_createRow("snmpd.conf", "fix_drop", 1, 1) != NULL &&
           expObject_createRow("o126", "dyn_keep", 1, 0) != NULL,
           "created fixed and dynamic expObject rows before free_config");
#endif
        free_config();
        OK(expExpression_getEntry("snmpd.conf", "fix_drop") == NULL &&
           expExpression_getEntry("o126", "dyn_keep") != NULL,
           "free_config removes fixed expressions and keeps dynamic entries");
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        OK(expObject_getFirst("snmpd.conf", "fix_drop") == NULL &&
           expObject_getFirst("o126", "dyn_keep") != NULL,
           "free_config removes fixed expObjects and keeps dynamic entries");
#endif
        t126_unreg_expr_conf();
        t126_cleanup_expr_tables();
    }

    /*
     * 13f. parse_expression() rejects option-only lines without looping,
     *      rejects invalid options and types, rejects duplicate expression
     *      names, and allows reload after free_config().
     */
    {
        char  dup_expr1[] = "dup1 1+1";
        char  dup_expr2[] = "dup1 2+2";
        char  opt_only[] = "-tc";
        char  user_only[] = "-u";
        char  unk_opt[] = "-x unk_opt 1+1";
        char  bad_usfx[] = "-ux bad_usfx 1+1";
        char  bad_type0[] = "-t bad_type0 1+1";
        char  bad_typez[] = "-tz bad_typez 1+1";
        char  bad_typex[] = "-tcx bad_typex 1+1";
        char  str_ok[] = "-ts str_ok 1+1";
        struct expExpression *ee;

        init_expr_table_data();
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        init_expObject_table_data();
#endif
        init_expExpressionConf();

        parse_expression("expression", opt_only);
        parse_expression("expression", user_only);
        OK(expExpression_getEntry("snmpd.conf", "") == NULL &&
           expExpression_getEntry("snmpd.conf", "-tc") == NULL &&
           expExpression_getEntry("snmpd.conf", "-u") == NULL,
           "parse_expression rejects option-only lines without looping");

        OK(t126_parse_expr_logged(unk_opt, "unrecognised option") == 1 &&
           expExpression_getEntry("snmpd.conf", "unk_opt") == NULL &&
           t126_parse_expr_logged(bad_usfx, "unrecognised option") == 1 &&
           expExpression_getEntry("snmpd.conf", "bad_usfx") == NULL,
           "parse_expression rejects unrecognised -x and -u* options");

        OK(t126_parse_expr_logged(bad_type0, "unknown expression type") == 1 &&
           expExpression_getEntry("snmpd.conf", "bad_type0") == NULL &&
           t126_parse_expr_logged(bad_typez, "unknown expression type") == 1 &&
           expExpression_getEntry("snmpd.conf", "bad_typez") == NULL &&
           t126_parse_expr_logged(bad_typex, "unknown expression type") == 1 &&
           expExpression_getEntry("snmpd.conf", "bad_typex") == NULL,
           "parse_expression rejects invalid -t expression types");

        parse_expression("expression", str_ok);
        ee = expExpression_getEntry("snmpd.conf", "str_ok");
        OK(ee != NULL && ee->expValueType == EXPVALTYPE_STRING,
           "parse_expression accepts valid -ts expression type");

        parse_expression("expression", dup_expr1);
        ee = expExpression_getEntry("snmpd.conf", "dup1");
        OK(ee != NULL && strcmp(ee->expExpression, "1+1") == 0,
           "parse_expression stores initial expression entry");

        OK(t126_parse_expr_logged(dup_expr2,
                                  "duplicate expression name") == 1 &&
           (ee = expExpression_getEntry("snmpd.conf", "dup1")) != NULL &&
           strcmp(ee->expExpression, "1+1") == 0,
           "parse_expression rejects duplicate expression name");

        free_config();
        OK(expExpression_getEntry("snmpd.conf", "dup1") == NULL,
           "free_config clears parse_expression entry before reload");
        parse_expression("expression", dup_expr2);
        ee = expExpression_getEntry("snmpd.conf", "dup1");
        OK(ee != NULL && strcmp(ee->expExpression, "2+2") == 0,
           "parse_expression reloads expression name after free_config");

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_DISABLE_SNMPV3)
        {
            char unk_usess[] = "-u t126user -x unk_usess 1+1";
            char dup_usess[] = "-u t126user -u t126user2 dup_usess 1+1";
            int  before_active = t126_count_active_sessions();

            OK(t126_parse_expr_logged(unk_usess, "unrecognised option") == 1 &&
               expExpression_getEntry("snmpd.conf", "unk_usess") == NULL &&
               t126_count_active_sessions() == before_active,
               "parse_expression closes -u session on option error");

            parse_expression("expression", dup_usess);
            ee = expExpression_getEntry("snmpd.conf", "dup_usess");
            OK(ee != NULL && ee->session != NULL &&
               ee->session->securityName != NULL &&
               strcmp(ee->session->securityName, "t126user2") == 0 &&
               t126_count_active_sessions() == before_active + 1,
               "parse_expression closes prior -u session on repeated -u");

            free_config();
            OK(t126_count_active_sessions() == before_active,
               "free_config closes remaining repeated -u session cleanly");
        }
#endif

#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
        {
            netsnmp_session dummy_def;
            char            u_fail[] = "-u no_fallback u_fail 1+1";
            int             prev_v3_dis =
                netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_DISABLE_V3);

            memset(&dummy_def, 0, sizeof(dummy_def));
            netsnmp_query_set_default_session(&dummy_def);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DISABLE_V3, 1);
            parse_expression("expression", u_fail);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DISABLE_V3, prev_v3_dis);
            OK(expExpression_getEntry("snmpd.conf", "u_fail") == NULL,
               "parse_expression rejects -u failure without default fallback");
            t126_unreg_expr_conf();
            t126_cleanup_expr_tables();
            netsnmp_query_set_default_session(NULL);
        }
#else
        t126_unreg_expr_conf();
        t126_cleanup_expr_tables();
#endif
    }

    /*
     * 13g. parse_expression() bounds expExpression to EXP_STR3_LEN, validates
     *      MIB object OIDs, and cleans up partial entries without removing
     *      preexisting orphan expObject rows (issue #1245).
     */
    {
        char *over_body = calloc(1, EXP_STR3_LEN + 64);
        char *exact_body = calloc(1, EXP_STR3_LEN + 64);
        struct expExpression *ee;

        init_expr_table_data();
#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        init_expObject_table_data();
#endif

        if (over_body && exact_body) {
            memcpy(over_body, "over ", 5);
            memset(over_body + 5, '.', EXP_STR3_LEN + 1);
            over_body[5 + EXP_STR3_LEN + 1] = '\0';
            parse_expression("expression", over_body);
            OK(expExpression_getEntry("snmpd.conf", "over") == NULL,
               "parse_expression rejects expression body > EXP_STR3_LEN");

            memcpy(exact_body, "fit ", 4);
            memset(exact_body + 4, '.', EXP_STR3_LEN);
            exact_body[4 + EXP_STR3_LEN] = '\0';
            parse_expression("expression", exact_body);
            ee = expExpression_getEntry("snmpd.conf", "fit");
            OK(ee != NULL && strlen(ee->expExpression) == EXP_STR3_LEN,
               "parse_expression accepts exact EXP_STR3_LEN expression body");
        } else {
            OK(0, "allocate buffers for parse_expression #1245 body tests");
        }

#if !defined(NETSNMP_DISABLE_MIB_LOADING) && \
    defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
        {
            char *param_over = calloc(1, EXP_STR3_LEN + 64);
            char *param_fit = calloc(1, EXP_STR3_LEN + 64);
            char  bad_oid[] = "badoid iso.3.6.1.2.1.1.3.0 + BogusExprObj1245";
            char  pcoll_line[] = "pcoll iso.3.6.1.2.1.1.3.0";
            netsnmp_tdata_row *orphan_row;

            if (param_over && param_fit) {
                orphan_row = expObject_createRow("snmpd.conf", "pover", 99, 1);
                memcpy(param_over, "pover iso.3.6.1.2.1.1.3.0 ", 26);
                memset(param_over + 26, '.', EXP_STR3_LEN - 4);
                strcpy(param_over + 26 + EXP_STR3_LEN - 4,
                       " iso.3.6.1.2.1.1.3.0");
                parse_expression("expression", param_over);
                OK(orphan_row != NULL &&
                   expExpression_getEntry("snmpd.conf", "pover") == NULL &&
                   expObject_getFirst("snmpd.conf", "pover") == orphan_row &&
                   expObject_getNext(orphan_row) == NULL,
                   "parse_expression rejects $N overflow and preserves orphan objects");
                if (orphan_row)
                    expObject_removeEntry(orphan_row);

                orphan_row = expObject_createRow("snmpd.conf", "pcoll", 1, 1);
                parse_expression("expression", pcoll_line);
                OK(orphan_row != NULL &&
                   expExpression_getEntry("snmpd.conf", "pcoll") == NULL &&
                   expObject_getFirst("snmpd.conf", "pcoll") == orphan_row,
                   "parse_expression preserves existing expObject on collision");
                if (orphan_row)
                    expObject_removeEntry(orphan_row);

                memcpy(param_fit, "pfit ", 5);
                memset(param_fit + 5, '.', EXP_STR3_LEN - 2);
                strcpy(param_fit + 5 + EXP_STR3_LEN - 2,
                       "iso.3.6.1.2.1.1.3.0");
                parse_expression("expression", param_fit);
                ee = expExpression_getEntry("snmpd.conf", "pfit");
                OK(ee != NULL && strlen(ee->expExpression) == EXP_STR3_LEN &&
                   expObject_getFirst("snmpd.conf", "pfit") != NULL,
                   "parse_expression accepts $1 fitting at EXP_STR3_LEN");
            } else {
                OK(0, "allocate buffers for parse_expression #1245 object tests");
            }

            parse_expression("expression", bad_oid);
            OK(expExpression_getEntry("snmpd.conf", "badoid") == NULL &&
               expObject_getFirst("snmpd.conf", "badoid") == NULL,
               "parse_expression rejects invalid object token and cleans up");

            free(param_over);
            free(param_fit);
        }
#endif

        free(over_body);
        free(exact_body);
        t126_cleanup_expr_tables();
    }
#endif

#if defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) && defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE)
    /*
     * 14. parse_expOTable() guards OID lengths and reused tmp on truncated lines.
     */
    {
        char            otrunc[] = "\"o126\" \"otrunc\" 1";
        char            ostale[] = "\"o126\" \"objtr\" 1 .1.3.6.1 3";
        netsnmp_tdata_row *crow;

        init_expObject_table_data();
        parse_expOTable("_expOTable", otrunc);
        crow = netsnmp_tdata_row_first(expObject_table_data);
        if (crow && crow->data) {
            struct expObject *eo = (struct expObject *)crow->data;

            OK(eo->expObjectID_len != MAX_OID_LEN &&
               eo->expObjDeltaD_len != MAX_OID_LEN &&
               eo->expObjCond_len != MAX_OID_LEN,
               "parse_expOTable avoids MAX_OID_LEN on truncated line");
        } else {
            OK(0, "parse_expOTable created truncated entry");
        }
        while (expObject_table_data &&
               netsnmp_tdata_row_first(expObject_table_data) != NULL)
            expObject_removeEntry(netsnmp_tdata_row_first(expObject_table_data));

        parse_expOTable("_expOTable", ostale);
        crow = netsnmp_tdata_row_first(expObject_table_data);
        if (crow && crow->data) {
            struct expObject *eo = (struct expObject *)crow->data;

            OK(eo->expObjectSampleType == EXPSAMPLETYPE_CHANGED &&
               eo->expObjDiscontinuityType == EXPDISCID_TIMETICKS &&
               (eo->flags & (EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_DDISC)) == 0,
               "parse_expOTable ignores stale tmp on truncated line");
        } else {
            OK(0, "parse_expOTable created objtr entry");
        }
        while (expObject_table_data &&
               netsnmp_tdata_row_first(expObject_table_data) != NULL)
            expObject_removeEntry(netsnmp_tdata_row_first(expObject_table_data));
        {
            char            long_name[EXP_STR1_LEN + 2];

            memset(long_name, 'A', EXP_STR1_LEN + 1);
            long_name[EXP_STR1_LEN + 1] = '\0';
            OK(expObject_createEntry(long_name, "ok", 1, 0) == NULL &&
               expObject_createEntry("ok", long_name, 1, 0) == NULL,
               "expObject_createEntry rejects owner/name longer than EXP_STR1_LEN");
        }
        netsnmp_tdata_delete_table(expObject_table_data);
        expObject_table_data = NULL;
    }
#endif

#ifdef USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE
    if (fp_ok)
        snmpNotifyFilterProfileTable_remove(fp_ok);
#endif
#ifdef USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE
    if (sn_big)
        snmpNotifyTable_remove(sn_big);
    if (sn_ok)
        snmpNotifyTable_remove(sn_ok);
#endif

#ifdef USING_TLSTM_MIB_SNMPTLSTMPARAMSTABLE_MODULE
    if (p_ok) {
        netsnmp_tlstmParams_remove(p_ok);
        netsnmp_tlstmParams_free(p_ok);
    }
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMADDRTABLE_MODULE
    if (a_big) {
        netsnmp_tlstmAddr_remove(a_big);
        netsnmp_tlstmAddr_free(a_big);
    }
    if (a_ok) {
        netsnmp_tlstmAddr_remove(a_ok);
        netsnmp_tlstmAddr_free(a_ok);
    }
#endif
#ifdef USING_TLSTM_MIB_SNMPTLSTMCERTTOTSNTABLE_MODULE
    if (m_big) {
        netsnmp_cert_map_remove(m_big);
        netsnmp_cert_map_free(m_big);
    }
    if (m_ok) {
        netsnmp_cert_map_remove(m_ok);
        netsnmp_cert_map_free(m_ok);
    }
#endif
#ifdef USING_TARGET_SNMPTARGETPARAMSENTRY_MODULE
    if (tp_ok)
        snmpTargetParamTable_remove(tp_ok);
    if (tp_big)
        snmpTargetParamTable_remove(tp_big);
#endif
#ifdef USING_TARGET_SNMPTARGETADDRENTRY_MODULE
    if (ta_ok)
        snmpTargetAddrTable_remove(ta_ok);
    if (ta_big)
        snmpTargetAddrTable_remove(ta_big);
#endif
#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
#ifndef EIGHTBIT_SUBIDS
    if (ifx_big) {
        if (ifx_c)
            CONTAINER_REMOVE(ifx_c, ifx_big);
        ifx_big->oid_idx.oids = ifx_big->oid_tmp;
        ifx_big->oid_idx.len = 1;
        ifTable_release_rowreq_ctx(ifx_big);
    }
#endif
    if (ifx_ok) {
        if (ifx_c)
            CONTAINER_REMOVE(ifx_c, ifx_ok);
        ifTable_release_rowreq_ctx(ifx_ok);
    }
#endif

    vacm_destroyAllViewEntries();
    vacm_destroyAllGroupEntries();
    vacm_destroyAllAccessEntries();
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("t126");
    shutdown_agent();
    unlink(pfile);
    rmdir(pdir);
    free(pfile);
    free(pdir);
#if defined(USING_IF_MIB_IFXTABLE_IFXTABLE_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
    if (ifx_c)
        CONTAINER_FREE(ifx_c);
#endif
    SOCK_CLEANUP;
