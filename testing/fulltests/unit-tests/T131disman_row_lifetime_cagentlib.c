/* HEADER Testing DisMan table row lifetime and query re-entrancy (issues 882, 883, 1155, 1228) */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    (!(defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && \
       defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE)) && \
     !(defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
      defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
      !defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) && \
      !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY)) && \
     !defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE))
printf("1..0 # skip callback transport or DisMan modules disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <net-snmp/library/snmpCallbackDomain.h>
#ifdef USING_DISMAN_EXPR_EXPEXPRESSION_MODULE
#include "disman/expr/expExpression.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE
#include "disman/expr/expExpressionConf.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE
#include "disman/expr/expExpressionTable.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPOBJECT_MODULE
#include "disman/expr/expObject.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPOBJECTTABLE_MODULE
#include "disman/expr/expObjectTable.h"
#endif
#ifdef USING_DISMAN_EXPR_EXPVALUE_MODULE
#include "disman/expr/expValue.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGER_MODULE
#include "disman/event/mteTrigger.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
#include "disman/event/mteTriggerTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE
#include "disman/event/mteTriggerConf.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
#include "disman/event/mteTriggerBooleanTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
#include "disman/event/mteTriggerDeltaTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
#include "disman/event/mteTriggerExistenceTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
#include "disman/event/mteTriggerThresholdTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENT_MODULE
#include "disman/event/mteEvent.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
#include "disman/event/mteEventTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
#include "disman/event/mteEventConf.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
#include "disman/event/mteEventNotificationTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
#include "disman/event/mteEventSetTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
#include "disman/event/mteObjects.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
#include "disman/event/mteObjectsTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
#include "disman/event/mteObjectsConf.h"
#endif
#ifdef USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE
#include "disman/schedule/schedCore.h"
#endif

static int _t131_srv_calls = 0;

#if !defined(NETSNMP_NO_WRITE_SUPPORT) && !defined(NETSNMP_DISABLE_SET_SUPPORT)
static int
_t131_reconfig_scalar_cb(netsnmp_mib_handler *handler,
                          netsnmp_handler_registration *reginfo,
                          netsnmp_agent_request_info *reqinfo,
                          netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;
    if (reqinfo->mode == MODE_SET_COMMIT && requests &&
        requests->requestvb && requests->requestvb->val.integer) {
        if (*requests->requestvb->val.integer == 1)
            free_config();
        else
            snmp_call_callbacks(SNMP_CALLBACK_APPLICATION,
                                SNMPD_CALLBACK_PRE_UPDATE_CONFIG, NULL);
    }
    return SNMP_ERR_NOERROR;
}
#endif

struct _t131_nested_ctx {
    netsnmp_tdata_row *obj_row;
    netsnmp_tdata_row *next_obj_row;
    netsnmp_tdata_row *expr_row;
    netsnmp_tdata_row *trig_row;
    netsnmp_tdata_row *ev_row;
    netsnmp_tdata_row *sched_row;
    int                delete_objs;
    int                delete_expr;
    int                delete_cfg;
    int                del_at_call;
    int                set_err;
    int                err_at_call;
    int                multi_inst;
    int                run_phase;
    int                set_calls;
};

static int
_t131_srv_cb(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
             void *magic)
{
    struct _t131_nested_ctx *ctx = (struct _t131_nested_ctx *)magic;
    netsnmp_pdu *resp;
    long val = 55;

    (void)reqid;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    _t131_srv_calls++;
#ifdef USING_DISMAN_EXPR_EXPOBJECT_MODULE
    if (ctx && (ctx->del_at_call == 0 || _t131_srv_calls >= ctx->del_at_call) &&
        ctx->delete_objs) {
        ctx->delete_objs = 0;
        if (ctx->obj_row) {
            expObject_removeEntry(ctx->obj_row);
            ctx->obj_row = NULL;
        }
        if (ctx->next_obj_row) {
            expObject_removeEntry(ctx->next_obj_row);
            ctx->next_obj_row = NULL;
        }
    }
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSION_MODULE
    if (ctx && (ctx->del_at_call == 0 || _t131_srv_calls >= ctx->del_at_call) &&
        ctx->delete_expr && ctx->expr_row) {
        ctx->delete_expr = 0;
        expExpression_removeEntry(ctx->expr_row);
        ctx->expr_row = NULL;
    }
#endif
#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE
    if (ctx && (ctx->del_at_call == 0 || _t131_srv_calls >= ctx->del_at_call) &&
        ctx->delete_cfg) {
        ctx->delete_cfg = 0;
        free_config();
    }
#endif
#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY)
    if (ctx && (ctx->del_at_call == 0 || _t131_srv_calls >= ctx->del_at_call)) {
        if (ctx->ev_row) {
            mteEvent_removeEntry(ctx->ev_row);
            ctx->ev_row = NULL;
        }
        if (ctx->trig_row) {
            mteTrigger_removeEntry(ctx->trig_row);
            ctx->trig_row = NULL;
        }
    }
#endif

#ifdef USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE
    if (ctx && (ctx->del_at_call == 0 || _t131_srv_calls >= ctx->del_at_call) &&
        ctx->sched_row) {
        schedTable_removeEntry(ctx->sched_row);
        ctx->sched_row = NULL;
    }
#endif

    resp = snmp_clone_pdu(pdu);
    if (resp) {
        snmp_free_varbind(resp->variables);
        resp->variables = NULL;
        resp->command = SNMP_MSG_RESPONSE;
        resp->errstat = (ctx && ctx->set_err &&
                         (ctx->err_at_call == 0 ||
                          _t131_srv_calls >= ctx->err_at_call))
                            ? SNMP_ERR_GENERR
                            : 0;
        resp->errindex = 0;
        if (pdu->variables) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
            if (ctx && pdu->command == SNMP_MSG_SET)
                ctx->set_calls++;
#endif
            if (pdu->command == SNMP_MSG_GETNEXT ||
                pdu->command == SNMP_MSG_GETBULK) {
                if (ctx && ctx->multi_inst &&
                    pdu->variables->name_length >= 7 &&
                    (pdu->variables->name[6] == 84 ||
                     pdu->variables->name[6] == 85)) {
                    oid next_oid[MAX_OID_LEN];
                    size_t next_len = pdu->variables->name_length;

                    if (pdu->variables->name_length == 7) {
                        memcpy(next_oid, pdu->variables->name,
                               next_len * sizeof(oid));
                        next_oid[next_len++] =
                            (pdu->variables->name[6] == 85 &&
                             ctx->run_phase == 0) ? 1 : 0;
                        if (pdu->variables->name[6] == 85) {
                            val = 100;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_TIMETICKS, &val,
                                                  sizeof(val));
                        } else {
                            val = 10 + ctx->run_phase * 5;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_COUNTER, &val,
                                                  sizeof(val));
                        }
                    } else if (pdu->variables->name_length == 8 &&
                               pdu->variables->name[7] == 0) {
                        memcpy(next_oid, pdu->variables->name,
                               next_len * sizeof(oid));
                        next_oid[7] = 1;
                        if (pdu->variables->name[6] == 85) {
                            val = 100;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_TIMETICKS, &val,
                                                  sizeof(val));
                        } else {
                            val = 20 + ctx->run_phase * 5;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_COUNTER, &val,
                                                  sizeof(val));
                        }
                    } else if (pdu->variables->name_length == 8 &&
                               pdu->variables->name[7] == 1 &&
                               ctx->run_phase >= 2) {
                        memcpy(next_oid, pdu->variables->name,
                               next_len * sizeof(oid));
                        next_oid[7] = 2;
                        if (pdu->variables->name[6] == 85) {
                            val = 100;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_TIMETICKS, &val,
                                                  sizeof(val));
                        } else {
                            val = 30;
                            snmp_pdu_add_variable(resp, next_oid, next_len,
                                                  ASN_COUNTER, &val,
                                                  sizeof(val));
                        }
                    } else {
                        snmp_pdu_add_variable(resp, pdu->variables->name,
                                              pdu->variables->name_length,
                                              SNMP_ENDOFMIBVIEW, NULL, 0);
                    }
                } else if (pdu->variables->name_length <= 7) {
                    oid next_oid[MAX_OID_LEN];
                    size_t next_len = pdu->variables->name_length;

                    memcpy(next_oid, pdu->variables->name,
                           next_len * sizeof(oid));
                    next_oid[next_len++] =
                        (pdu->variables->name_length == 7 &&
                         pdu->variables->name[6] == 83) ? 9 : 0;
                    snmp_pdu_add_variable(resp, next_oid, next_len, ASN_INTEGER,
                                          &val, sizeof(val));
                } else {
                    snmp_pdu_add_variable(resp, pdu->variables->name,
                                          pdu->variables->name_length,
                                          SNMP_ENDOFMIBVIEW, NULL, 0);
                }
            } else {
                snmp_pdu_add_variable(resp, pdu->variables->name,
                                      pdu->variables->name_length, ASN_INTEGER,
                                      &val, sizeof(val));
            }
        }
        if (!snmp_send(sess, resp))
            snmp_free_pdu(resp);
    }
    return 1;
}

static void
_t131_wait_and_run_alarms(void)
{
    struct timeval now, target;
#ifndef WIN32
    struct timeval tv;
#endif

    netsnmp_get_monotonic_clock(&target);
    target.tv_usec += 2000;
    if (target.tv_usec >= 1000000) {
        target.tv_sec += 1;
        target.tv_usec -= 1000000;
    }
    do {
#ifdef WIN32
        Sleep(2);
#else
        tv.tv_sec = 0;
        tv.tv_usec = 2000;
        select(0, NULL, NULL, NULL, &tv);
#endif
        netsnmp_get_monotonic_clock(&now);
    } while (now.tv_sec < target.tv_sec ||
             (now.tv_sec == target.tv_sec && now.tv_usec < target.tv_usec));
    run_alarms();
}

static void
_t131_delete_table(netsnmp_tdata **tbl)
{
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
    if (tbl && *tbl) {
        netsnmp_tdata_delete_table(*tbl);
        *tbl = NULL;
    }
#else
    (void)tbl;
#endif
}

static netsnmp_session *
_t131_open_cb_client(netsnmp_session *srv)
{
    netsnmp_session *cli;

    if (!srv)
        return NULL;
    cli = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
    if (cli) {
        cli->timeout = 50000;
        cli->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
        cli->version = SNMP_VERSION_2c;
        free(cli->community);
        cli->community = (u_char *)strdup("public");
        cli->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
        cli->version = SNMP_VERSION_1;
        free(cli->community);
        cli->community = (u_char *)strdup("public");
        cli->community_len = 6;
#else
        cli->version = SNMP_VERSION_3;
        cli->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        cli->securityName = strdup("t131");
        cli->securityNameLen =
            cli->securityName ? strlen(cli->securityName) : 0;
#endif
    }
    return cli;
}

int
test_main(void)
{
    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T131disman");
    init_snmp("T131disman");

#if defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE)
    {
        static const oid prefix_oid[] = { 1, 3, 6, 1, 99, 98, 79 };
        static const oid obj_oid[] = { 1, 3, 6, 1, 99, 98, 80, 0 };
        struct _t131_nested_ctx ctx;
        netsnmp_session *ag_srv, *cli_ss;
        netsnmp_tdata_row *erow, *orow1, *orow2;
        struct expExpression *expr;
        struct expObject *obj;

        init_expr_table_data();
        init_expObject_table_data();

        memset(&ctx, 0, sizeof(ctx));
        ag_srv = netsnmp_callback_open(0, _t131_srv_cb, NULL, NULL);
        if (ag_srv)
            ag_srv->callback_magic = &ctx;

        /*
         * 1a. expExpression_removeEntry() must cancel active alarm so
         *     run_alarms() skips expExpression_getData() on freed memory.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = expExpression_createRow("o131", "alarm_del", 0);
        OK(erow != NULL && cli_ss != NULL,
           "created expExpression row for alarm cancellation test");
        if (erow && erow->data && cli_ss) {
            unsigned int saved_alarm;

            expr = (struct expExpression *)erow->data;
            strlcpy(expr->expExpression, "$1", sizeof(expr->expExpression));
            expr->expDeltaInterval = 60;
            expr->session = cli_ss;
            expr->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            _t131_srv_calls = 0;
            expExpression_enable(expr);
            saved_alarm = expr->alarm;
            expExpression_removeEntry(erow);
            erow = NULL;
            _t131_wait_and_run_alarms();
            OK(saved_alarm != 0 && snmp_alarm_reset(saved_alarm) != 0 &&
               _t131_srv_calls == 0,
               "expExpression_removeEntry unregisters alarm before free");
        } else {
            if (cli_ss)
                snmp_close(cli_ss);
            if (erow)
                expExpression_removeEntry(erow);
        }

        /*
         * 1b. Nested expObject_removeEntry() and expExpression_removeEntry()
         *     inside netsnmp_query_get() / netsnmp_query_walk() defer freeing
         *     until expExpression_getData() returns.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = expExpression_createRow("o131", "nested", 0);
        orow1 = expObject_createRow("o131", "nested", 1, 0);
        orow2 = expObject_createRow("o131", "nested", 2, 0);
        OK(erow != NULL && orow1 != NULL && orow2 != NULL && cli_ss != NULL,
           "created expExpression and expObject rows for nested delete test");
        if (erow && erow->data && orow1 && orow1->data &&
            orow2 && orow2->data && cli_ss) {
            expr = (struct expExpression *)erow->data;
            strlcpy(expr->expExpression, "$1 + $2",
                    sizeof(expr->expExpression));
            memcpy(expr->expPrefix, prefix_oid, sizeof(prefix_oid));
            expr->expPrefix_len = OID_LENGTH(prefix_oid);
            expr->session = cli_ss;
            expr->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            obj = (struct expObject *)orow1->data;
            memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
            obj->expObjectID_len = OID_LENGTH(obj_oid);
            obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            obj = (struct expObject *)orow2->data;
            memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
            obj->expObjectID_len = OID_LENGTH(obj_oid);
            obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            ctx.obj_row = orow1;
            ctx.next_obj_row = orow2;
            ctx.expr_row = erow;
            ctx.delete_objs = 1;
            ctx.delete_expr = 1;
            _t131_srv_calls = 0;

            expExpression_getData(0, expr);
            OK(_t131_srv_calls >= 1 && ctx.expr_row == NULL,
               "expExpression_getData handles nested expr delete safely");
            if (ctx.obj_row)
                expObject_removeEntry(ctx.obj_row);
            if (ctx.next_obj_row)
                expObject_removeEntry(ctx.next_obj_row);
            if (ctx.expr_row)
                expExpression_removeEntry(ctx.expr_row);
        } else {
            if (orow1)
                expObject_removeEntry(orow1);
            if (orow2)
                expObject_removeEntry(orow2);
            if (erow)
                expExpression_removeEntry(erow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

#ifdef USING_DISMAN_EXPR_EXPVALUE_MODULE
        /* Also verify nested expObject delete without deleting expr */
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = expExpression_createRow("o131", "objdel", 0);
        orow1 = expObject_createRow("o131", "objdel", 1, 0);
        orow2 = expObject_createRow("o131", "objdel", 2, 0);
        if (erow && erow->data && orow1 && orow1->data &&
            orow2 && orow2->data && cli_ss) {
            netsnmp_variable_list *eval_res;

            expr = (struct expExpression *)erow->data;
            strlcpy(expr->expExpression, "$1", sizeof(expr->expExpression));
            expr->session = cli_ss;
            expr->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            obj = (struct expObject *)orow1->data;
            memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
            obj->expObjectID_len = OID_LENGTH(obj_oid);
            obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            obj = (struct expObject *)orow2->data;
            memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
            obj->expObjectID_len = OID_LENGTH(obj_oid);
            obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.obj_row = orow1;
            ctx.next_obj_row = orow2;
            ctx.delete_objs = 1;
            ctx.delete_expr = 0;

            eval_res = expValue_evaluateExpression(expr, NULL, 0);
            OK(eval_res == NULL && ctx.obj_row == NULL &&
               ctx.next_obj_row == NULL,
               "expValue_evaluateExpression handles nested expObject delete");
            if (eval_res)
                snmp_free_varbind(eval_res);
            expExpression_removeEntry(erow);
        } else {
            if (orow1)
                expObject_removeEntry(orow1);
            if (orow2)
                expObject_removeEntry(orow2);
            if (erow)
                expExpression_removeEntry(erow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 1c. Nested expObject_removeEntry() inside expObject_getData()
         *     across vars (call 1), dvars (call 2), and cvars (call 3).
         */
        {
            int del_call;

            for (del_call = 1; del_call <= 3; del_call++) {
                cli_ss = _t131_open_cb_client(ag_srv);
                erow = expExpression_createRow("o131", "dcvars", 0);
                orow1 = expObject_createRow("o131", "dcvars", 1, 0);
                orow2 = expObject_createRow("o131", "dcvars", 2, 0);
                if (erow && erow->data && orow1 && orow1->data &&
                    orow2 && orow2->data && cli_ss) {
                    netsnmp_variable_list *eval_res;

                    expr = (struct expExpression *)erow->data;
                    strlcpy(expr->expExpression, "$1 + $2",
                            sizeof(expr->expExpression));
                    expr->expPrefix_len = 0;
                    expr->session = cli_ss;
                    expr->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

                    obj = (struct expObject *)orow1->data;
                    memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
                    obj->expObjectID_len = OID_LENGTH(obj_oid);
                    memcpy(obj->expObjDeltaD, obj_oid, sizeof(obj_oid));
                    obj->expObjDeltaD_len = OID_LENGTH(obj_oid);
                    memcpy(obj->expObjCond, obj_oid, sizeof(obj_oid));
                    obj->expObjCond_len = OID_LENGTH(obj_oid);
                    obj->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                    obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                  EXP_OBJ_FLAG_DDISC;

                    obj = (struct expObject *)orow2->data;
                    memcpy(obj->expObjectID, obj_oid, sizeof(obj_oid));
                    obj->expObjectID_len = OID_LENGTH(obj_oid);
                    obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

                    memset(&ctx, 0, sizeof(ctx));
                    ctx.obj_row = orow1;
                    ctx.next_obj_row = orow2;
                    ctx.delete_objs = 1;
                    ctx.del_at_call = del_call;
                    _t131_srv_calls = 0;

                    eval_res = expValue_evaluateExpression(expr, NULL, 0);
                    OK(_t131_srv_calls == del_call && eval_res == NULL &&
                       ctx.obj_row == NULL && ctx.next_obj_row == NULL,
                       "expValue_evaluateExpression handles nested vars/dvars/cvars delete");
                    if (eval_res)
                        snmp_free_varbind(eval_res);
                    if (ctx.obj_row)
                        expObject_removeEntry(ctx.obj_row);
                    if (ctx.next_obj_row)
                        expObject_removeEntry(ctx.next_obj_row);
                    expExpression_removeEntry(erow);
                } else {
                    if (orow1)
                        expObject_removeEntry(orow1);
                    if (orow2)
                        expObject_removeEntry(orow2);
                    if (erow)
                        expExpression_removeEntry(erow);
                    if (cli_ss)
                        snmp_close(cli_ss);
                }
            }
        }
#endif

#if defined(USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
        /*
         * 1d_commit. Multi-varbind expExpressionTable MODE_SET_COMMIT where
         *            RS_ACTIVE -> expExpression_enable() deletes the row
         *            synchronously before the trailing sibling varbind runs.
         */
        {
            extern int handle_pdu(netsnmp_agent_session *asp);
            extern netsnmp_agent_session *netsnmp_processing_set;
            static const oid exp_status_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 1, 1, 9,
                4, 'o', '1', '3', '1',
                10, 'c', 'o', 'm', 'm', 'i', 't', '_', 'd', 'e', 'l'
            };
            static const oid exp_cmt_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 1, 1, 5,
                4, 'o', '1', '3', '1',
                10, 'c', 'o', 'm', 'm', 'i', 't', '_', 'd', 'e', 'l'
            };
            netsnmp_pdu *epdu;
            netsnmp_agent_session *easp;
            long val_active = RS_ACTIVE;

            init_expExpressionTable();
            cli_ss = _t131_open_cb_client(ag_srv);
            erow = expExpression_createRow("o131", "commit_del", 0);
            if (erow && erow->data && cli_ss) {
                expr = (struct expExpression *)erow->data;
                strlcpy(expr->expExpression, "$1",
                        sizeof(expr->expExpression));
                memcpy(expr->expPrefix, prefix_oid, sizeof(prefix_oid));
                expr->expPrefix_len = OID_LENGTH(prefix_oid);
                expr->expDeltaInterval = 60;
                expr->session = cli_ss;
                expr->flags |= EXP_FLAG_VALID;

                memset(&ctx, 0, sizeof(ctx));
                ctx.expr_row = erow;
                ctx.delete_expr = 1;
                _t131_srv_calls = 0;

                epdu = snmp_pdu_create(SNMP_MSG_SET);
                if (epdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                    epdu->version = SNMP_VERSION_3;
#else
                    epdu->version = SNMP_VERSION_2c;
#endif
                    epdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                    snmp_pdu_add_variable(epdu, exp_status_oid,
                                          OID_LENGTH(exp_status_oid),
                                          ASN_INTEGER, &val_active,
                                          sizeof(val_active));
                    snmp_pdu_add_variable(epdu, exp_cmt_oid,
                                          OID_LENGTH(exp_cmt_oid),
                                          ASN_OCTET_STR, "after_del", 9);
                    easp = init_agent_snmp_session(NULL, epdu);
                    snmp_free_pdu(epdu);
                } else {
                    easp = NULL;
                }
                if (easp) {
                    int rc = handle_pdu(easp);

                    OK(rc == SNMP_ERR_NOERROR &&
                       easp->status == SNMP_ERR_NOERROR &&
                       _t131_srv_calls >= 1 && ctx.expr_row == NULL,
                       "expExpressionTable MODE_SET_COMMIT handles synchronous delete cleanly");
                    if (netsnmp_processing_set == easp)
                        netsnmp_processing_set = NULL;
                    free_agent_snmp_session(easp);
                } else {
                    OK(0, "setup expExpressionTable MODE_SET_COMMIT test");
                }
                if (ctx.expr_row)
                    expExpression_removeEntry(ctx.expr_row);
            } else {
                if (erow)
                    expExpression_removeEntry(erow);
                if (cli_ss)
                    snmp_close(cli_ss);
            }
            shutdown_expExpressionTable();
        }

        /*
         * 1d_set. expExpressionTable MODE_SET_COMMIT defers sampling via a
         *         0-second oneshot while netsnmp_processing_set is active and
         *         expExpression_removeEntry() cancels both alarms cleanly.
         */
        {
            extern int handle_pdu(netsnmp_agent_session *asp);
            extern netsnmp_agent_session *netsnmp_processing_set;
            static const oid set_status_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 1, 1, 9,
                4, 'o', '1', '3', '1',
                9, 's', 'e', 't', '_', 'd', 'e', 'f', 'e', 'r'
            };
            netsnmp_pdu *epdu;
            netsnmp_agent_session *easp;
            long val_active = RS_ACTIVE;

            init_expExpressionTable();
            cli_ss = _t131_open_cb_client(ag_srv);
            erow = expExpression_createRow("o131", "set_defer", 0);
            OK(erow != NULL && erow->data != NULL && cli_ss != NULL,
               "created row for expExpressionTable deferred SET test");
            if (erow && erow->data && cli_ss) {
                expr = (struct expExpression *)erow->data;
                strlcpy(expr->expExpression, "$1",
                        sizeof(expr->expExpression));
                memcpy(expr->expPrefix, prefix_oid, sizeof(prefix_oid));
                expr->expPrefix_len = OID_LENGTH(prefix_oid);
                expr->expDeltaInterval = 60;
                expr->session = cli_ss;
                expr->flags |= EXP_FLAG_VALID;

                memset(&ctx, 0, sizeof(ctx));
                _t131_srv_calls = 0;

                epdu = snmp_pdu_create(SNMP_MSG_SET);
                if (epdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                    epdu->version = SNMP_VERSION_3;
#else
                    epdu->version = SNMP_VERSION_2c;
#endif
                    epdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                    snmp_pdu_add_variable(epdu, set_status_oid,
                                          OID_LENGTH(set_status_oid),
                                          ASN_INTEGER, &val_active,
                                          sizeof(val_active));
                    easp = init_agent_snmp_session(NULL, epdu);
                    snmp_free_pdu(epdu);
                } else {
                    easp = NULL;
                }
                if (easp) {
                    netsnmp_agent_session fake_set;
                    unsigned int saved_oneshot, saved_alarm;
                    int rc, st;

                    netsnmp_processing_set = easp;
                    rc = handle_pdu(easp);
                    st = easp->status;
                    if (netsnmp_processing_set == easp)
                        netsnmp_processing_set = NULL;
                    saved_oneshot = expr->oneshot_reg;
                    saved_alarm = expr->alarm;
                    OK(rc == SNMP_ERR_NOERROR && st == SNMP_ERR_NOERROR &&
                       _t131_srv_calls == 0 && saved_oneshot != 0 &&
                       saved_alarm != 0,
                       "expExpressionTable SET schedules deferred oneshot");
                    free_agent_snmp_session(easp);

                    _t131_wait_and_run_alarms();
                    OK(_t131_srv_calls >= 1 && expr->oneshot_reg == 0 &&
                       snmp_alarm_reset(saved_oneshot) != 0,
                       "expExpressionTable deferred oneshot samples after SET");

                    memset(&fake_set, 0, sizeof(fake_set));
                    netsnmp_processing_set = &fake_set;
                    _t131_srv_calls = 0;
                    expExpression_getData(expr->alarm, expr);
                    saved_oneshot = expr->oneshot_reg;
                    OK(_t131_srv_calls == 0 && saved_oneshot != 0,
                       "expExpression_getData defers sampling while SET is active");

                    expExpression_getData(expr->alarm, expr);
                    OK(_t131_srv_calls == 0 &&
                       expr->oneshot_reg == saved_oneshot,
                       "expExpression_getData preserves pending retry oneshot");

                    expExpression_getData(saved_oneshot, expr);
                    OK(_t131_srv_calls == 0 && expr->oneshot_reg != 0 &&
                       expr->oneshot_reg != saved_oneshot,
                       "expExpression_getData re-arms oneshot while SET stays active");

                    netsnmp_processing_set = NULL;
                    expExpression_getData(expr->oneshot_reg, expr);
                    OK(_t131_srv_calls >= 1 && expr->oneshot_reg == 0,
                       "expExpression_getData runs retry oneshot once SET clears");

                    netsnmp_processing_set = &fake_set;
                    _t131_srv_calls = 0;
                    expExpression_enable(expr);
                    netsnmp_processing_set = NULL;
                    saved_oneshot = expr->oneshot_reg;
                    saved_alarm = expr->alarm;
                    expExpression_removeEntry(erow);
                    erow = NULL;
                    _t131_wait_and_run_alarms();
                    OK(saved_oneshot != 0 && saved_alarm != 0 &&
                       snmp_alarm_reset(saved_oneshot) != 0 &&
                       snmp_alarm_reset(saved_alarm) != 0 &&
                       _t131_srv_calls == 0,
                       "expExpression_removeEntry cancels deferred oneshot");
                } else {
                    OK(0, "setup expExpressionTable deferred SET test");
                    expExpression_removeEntry(erow);
                }
            } else {
                if (erow)
                    expExpression_removeEntry(erow);
                if (cli_ss)
                    snmp_close(cli_ss);
            }
            shutdown_expExpressionTable();
        }
#endif

        /*
         * 1d_pfx. EXP_OBJ_FLAG_PREFIX clones expr->pvars across repeated
         *         expExpression_getData() runs without aliasing or double-free.
         */
        init_expr_table_data();
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = expExpression_createRow("o131", "pvars_re", 0);
        orow1 = expObject_createRow("o131", "pvars_re", 1, 0);
        if (erow && erow->data && orow1 && orow1->data && cli_ss) {
            expr = (struct expExpression *)erow->data;
            strlcpy(expr->expExpression, "$1", sizeof(expr->expExpression));
            memcpy(expr->expPrefix, prefix_oid, sizeof(prefix_oid));
            expr->expPrefix_len = OID_LENGTH(prefix_oid);
            expr->session = cli_ss;
            expr->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            obj = (struct expObject *)orow1->data;
            obj->flags |= EXP_OBJ_FLAG_PREFIX | EXP_OBJ_FLAG_ACTIVE |
                          EXP_OBJ_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            _t131_srv_calls = 0;
            expExpression_getData(0, expr);
            OK(_t131_srv_calls >= 1 && expr->pvars != NULL &&
               obj->vars != NULL && obj->vars != expr->pvars,
               "expObject_getData clones expr->pvars for EXP_OBJ_FLAG_PREFIX");
            expExpression_getData(0, expr);
            OK(_t131_srv_calls >= 2 && expr->pvars != NULL &&
               obj->vars != NULL && obj->vars != expr->pvars,
               "expExpression_getData replaces pvars cleanly on re-entry");
            expExpression_removeEntry(erow);
            expObject_removeEntry(orow1);
        } else {
            if (orow1)
                expObject_removeEntry(orow1);
            if (erow)
                expExpression_removeEntry(erow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

#ifdef USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE
        /*
         * 1e. parse_expression() logs before expExpression_enable() so
         *     synchronous deletion causes no UAF read, and SET reloads
         *     defer initial sampling to a 0-second oneshot alarm.
         */
        init_expr_table_data();
        init_expObject_table_data();
        init_expExpressionConf();
        cli_ss = _t131_open_cb_client(ag_srv);
        OK(cli_ss != NULL, "created callback client for parse_expression test");
        if (cli_ss) {
            extern netsnmp_agent_session *netsnmp_processing_set;
            netsnmp_agent_session fake_set;
            unsigned int saved_oneshot, saved_alarm;
#ifndef NETSNMP_DISABLE_MIB_LOADING
            char cfg_del[] = "cfg_del iso.3.6.1.2.1.1.3.0";
            char cfg_set[] = "cfg_set iso.3.6.1.2.1.1.3.0";
            char cfg_set_del[] = "cfg_set_del iso.3.6.1.2.1.1.3.0";
            char cfg_reconf[] = "cfg_reconf iso.3.6.1.2.1.1.3.0";
            char cfg_rdel[] = "cfg_rdel iso.3.6.1.2.1.1.3.0";
            int orig_dbg;
#else
            char cfg_set[] = "cfg_set 1+1";
            char cfg_set_del[] = "cfg_set_del 1+1";
            char cfg_reconf[] = "cfg_reconf 1+1";
            char cfg_rdel[] = "cfg_rdel 1+1";
#endif

            netsnmp_query_set_default_session(cli_ss);
#ifndef NETSNMP_DISABLE_MIB_LOADING
            memset(&ctx, 0, sizeof(ctx));
            ctx.delete_cfg = 1;
            _t131_srv_calls = 0;
            orig_dbg = snmp_get_do_debugging();
            debug_register_tokens("disman:expr:conf");
            snmp_set_do_debugging(1);
            parse_expression("expression", cfg_del);
            snmp_set_do_debugging(orig_dbg);
            OK(_t131_srv_calls >= 1 &&
               expExpression_getEntry("snmpd.conf", "cfg_del") == NULL,
               "parse_expression survives synchronous delete with debug on");
#endif

            memset(&fake_set, 0, sizeof(fake_set));
            memset(&ctx, 0, sizeof(ctx));
            _t131_srv_calls = 0;
            netsnmp_processing_set = &fake_set;
            parse_expression("expression", cfg_set);
            netsnmp_processing_set = NULL;
            expr = expExpression_getEntry("snmpd.conf", "cfg_set");
            saved_oneshot = expr ? expr->oneshot_reg : 0;
            OK(_t131_srv_calls == 0 && expr != NULL && expr->alarm != 0 &&
               saved_oneshot != 0,
               "parse_expression defers sampling while SET is active");

            _t131_wait_and_run_alarms();
#ifndef NETSNMP_DISABLE_MIB_LOADING
            OK(expr != NULL && expr->oneshot_reg == 0 &&
               snmp_alarm_reset(saved_oneshot) != 0 && _t131_srv_calls >= 1,
               "parse_expression deferred oneshot samples after SET");
#else
            OK(expr != NULL && expr->oneshot_reg == 0 &&
               snmp_alarm_reset(saved_oneshot) != 0,
               "parse_expression deferred oneshot runs after SET");
#endif

            memset(&fake_set, 0, sizeof(fake_set));
            memset(&ctx, 0, sizeof(ctx));
            _t131_srv_calls = 0;
            netsnmp_processing_set = &fake_set;
            parse_expression("expression", cfg_set_del);
            netsnmp_processing_set = NULL;
            expr = expExpression_getEntry("snmpd.conf", "cfg_set_del");
            saved_oneshot = expr ? expr->oneshot_reg : 0;
            saved_alarm = expr ? expr->alarm : 0;
            free_config();
            _t131_wait_and_run_alarms();
            OK(saved_oneshot != 0 && saved_alarm != 0 &&
               expExpression_getEntry("snmpd.conf", "cfg_set_del") == NULL &&
               snmp_alarm_reset(saved_oneshot) != 0 &&
               snmp_alarm_reset(saved_alarm) != 0 &&
               _t131_srv_calls == 0,
               "free_config cancels parse_expression deferred oneshot");

            memset(&ctx, 0, sizeof(ctx));
            _t131_srv_calls = 0;
            snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_PRE_READ_CONFIG, NULL);
            parse_expression("expression", cfg_reconf);
            expr = expExpression_getEntry("snmpd.conf", "cfg_reconf");
            OK(_t131_srv_calls == 0 && expr != NULL && expr->alarm == 0 &&
               expr->oneshot_reg == 0 && (expr->flags & EXP_FLAG_DEFER),
               "parse_expression defers enable during read_configs");

            snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_POST_READ_CONFIG, NULL);
            saved_oneshot = expr ? expr->oneshot_reg : 0;
            OK(_t131_srv_calls == 0 && expr != NULL &&
               !(expr->flags & EXP_FLAG_DEFER) && expr->alarm != 0 &&
               saved_oneshot != 0,
               "POST_READ_CONFIG arms deferred oneshot without polling");

            _t131_wait_and_run_alarms();
#ifndef NETSNMP_DISABLE_MIB_LOADING
            OK(expr != NULL && expr->oneshot_reg == 0 &&
               snmp_alarm_reset(saved_oneshot) != 0 && _t131_srv_calls >= 1,
               "POST_READ_CONFIG deferred oneshot samples after read_configs");
#else
            OK(expr != NULL && expr->oneshot_reg == 0 &&
               snmp_alarm_reset(saved_oneshot) != 0,
               "POST_READ_CONFIG deferred oneshot completes after read_configs");
#endif

            _t131_srv_calls = 0;
            snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_PRE_READ_CONFIG, NULL);
            parse_expression("expression", cfg_rdel);
            free_config();
            snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_POST_READ_CONFIG, NULL);
            _t131_wait_and_run_alarms();
            OK(expExpression_getEntry("snmpd.conf", "cfg_rdel") == NULL &&
               _t131_srv_calls == 0,
               "free_config cancels deferred expression before POST_READ_CONFIG");

            while (expr_table_data &&
                   (erow = netsnmp_tdata_row_first(expr_table_data)) != NULL)
                expExpression_removeEntry(erow);
            while (expObject_table_data &&
                   (orow1 = netsnmp_tdata_row_first(expObject_table_data)) !=
                   NULL)
                expObject_removeEntry(orow1);
            netsnmp_query_set_default_session(NULL);
            snmp_close(cli_ss);
        }
        shutdown_expExpressionConf();
#endif

#if defined(USING_DISMAN_EXPR_EXPOBJECTTABLE_MODULE) && \
    defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
        /*
         * 1f. Multi-varbind SET combining free_config() (free_expression())
         *     with expObjectTable column updates or RS_DESTROY must re-resolve
         *     rows by index in MODE_SET_COMMIT instead of dereferencing or
         *     double-freeing cached TABLE_CONTAINER_ROW pointers.
         */
        {
            extern int handle_pdu(netsnmp_agent_session *asp);
            extern netsnmp_agent_session *netsnmp_processing_set;
            static const oid reconfig_oid[] = {
                1, 3, 6, 1, 2, 1, 1, 99, 0
            };
            static const oid obj_stype_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 3, 1, 4,
                4, 'o', '1', '3', '1',
                8, 'o', 'b', 'j', '_', 'r', 'e', 'l', 'o', 1
            };
            static const oid obj_dwild_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 3, 1, 6,
                4, 'o', '1', '3', '1',
                8, 'o', 'b', 'j', '_', 'r', 'e', 'l', 'o', 1
            };
            static const oid obj_dest_oid[] = {
                1, 3, 6, 1, 2, 1, 90, 1, 2, 3, 1, 10,
                4, 'o', '1', '3', '1',
                9, 'o', 'b', 'j', '_', 'r', 'e', 'l', 'o', '2', 1
            };
            netsnmp_handler_registration *sreg;
            netsnmp_tdata_row *orow_d;
            netsnmp_pdu *opdu;
            netsnmp_agent_session *oasp;
            long val_reconf = 1, val_stype = 2, val_dwild = TV_TRUE;
            long val_destroy = RS_DESTROY;

            init_expObjectTable();
            init_expExpressionConf();
            sreg = netsnmp_create_handler_registration(
                "t131_reconfig_expobj", _t131_reconfig_scalar_cb,
                reconfig_oid, OID_LENGTH(reconfig_oid), HANDLER_CAN_RWRITE);
            OK(sreg != NULL && netsnmp_register_handler(sreg) == SNMP_ERR_NOERROR,
               "registered trigger scalar for expObjectTable COMMIT test");

            orow1 = expObject_createRow("o131", "obj_relo", 1, 1);
            orow_d = expObject_createRow("o131", "obj_relo2", 1, 1);
            if (orow1 && orow1->data && orow_d && orow_d->data) {
                ((struct expObject *)orow1->data)->flags |=
                    EXP_OBJ_FLAG_VALID | EXP_OBJ_FLAG_ACTIVE;
                ((struct expObject *)orow_d->data)->flags |=
                    EXP_OBJ_FLAG_VALID | EXP_OBJ_FLAG_ACTIVE;

                opdu = snmp_pdu_create(SNMP_MSG_SET);
                if (opdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                    opdu->version = SNMP_VERSION_3;
#else
                    opdu->version = SNMP_VERSION_2c;
#endif
                    opdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                    snmp_pdu_add_variable(opdu, reconfig_oid,
                                          OID_LENGTH(reconfig_oid),
                                          ASN_INTEGER, &val_reconf,
                                          sizeof(val_reconf));
                    snmp_pdu_add_variable(opdu, obj_stype_oid,
                                          OID_LENGTH(obj_stype_oid),
                                          ASN_INTEGER, &val_stype,
                                          sizeof(val_stype));
                    snmp_pdu_add_variable(opdu, obj_dwild_oid,
                                          OID_LENGTH(obj_dwild_oid),
                                          ASN_INTEGER, &val_dwild,
                                          sizeof(val_dwild));
                    snmp_pdu_add_variable(opdu, obj_dest_oid,
                                          OID_LENGTH(obj_dest_oid),
                                          ASN_INTEGER, &val_destroy,
                                          sizeof(val_destroy));
                    oasp = init_agent_snmp_session(NULL, opdu);
                    snmp_free_pdu(opdu);
                } else {
                    oasp = NULL;
                }
                if (oasp) {
                    int rc = handle_pdu(oasp);

                    OK(rc == SNMP_ERR_NOERROR &&
                       oasp->status == SNMP_ERR_NOERROR &&
                       netsnmp_tdata_row_first(expObject_table_data) == NULL,
                       "expObjectTable MODE_SET_COMMIT survives free_config deletion");
                    if (netsnmp_processing_set == oasp)
                        netsnmp_processing_set = NULL;
                    free_agent_snmp_session(oasp);
                } else {
                    OK(0, "setup expObjectTable free_config COMMIT test");
                }
            } else {
                OK(0, "create expObject rows for free_config COMMIT test");
            }
            if (sreg)
                netsnmp_unregister_handler(sreg);
            shutdown_expExpressionConf();
            shutdown_expObjectTable();
        }
#endif

        if (ag_srv)
            snmp_close(ag_srv);
        if (expr_table_data) {
            while ((erow = netsnmp_tdata_row_first(expr_table_data)) != NULL)
                expExpression_removeEntry(erow);
            _t131_delete_table(&expr_table_data);
        }
        if (expObject_table_data) {
            while ((orow1 =
                    netsnmp_tdata_row_first(expObject_table_data)) != NULL)
                expObject_removeEntry(orow1);
            _t131_delete_table(&expObject_table_data);
        }
    }
#endif

#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY)
    {
        static const oid if_oper_oid[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1 };
        static const oid trap_oid[]    = { 1, 3, 6, 1, 6, 3, 1, 1, 5, 3 };
        static const oid set_oid[]     = { 1, 3, 6, 1, 99, 98, 81, 0 };
        char tname_alarm[] = "trig_alarm";
        char tname_qdel[] = "trig_qdel";
        char tname_fdel[] = "trig_fdel";
        char ename_fdel[] = "ev_fdel";
        char ename_set[]  = "ev_set";
        struct _t131_nested_ctx ctx;
        netsnmp_session *ag_srv, *cli_ss;
        netsnmp_tdata_row *trow, *erow;
        struct mteTrigger *trig;
        struct mteEvent *ev;

        init_trigger_table_data();
        init_event_table_data();
#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
        init_objects_table_data();
#endif

        memset(&ctx, 0, sizeof(ctx));
        ag_srv = netsnmp_callback_open(0, _t131_srv_cb, NULL, NULL);
        if (ag_srv)
            ag_srv->callback_magic = &ctx;

        /*
         * 2a. mteTrigger_removeEntry() must cancel both the oneshot and
         *     repeat alarms so run_alarms() skips freed triggers.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", tname_alarm, 0);
        OK(trow != NULL && cli_ss != NULL,
           "created mteTrigger row for alarm cancellation test");
        if (trow && trow->data && cli_ss) {
            unsigned int saved_oneshot, saved_alarm;

            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerFrequency = 60;
            trig->session = cli_ss;
            trig->flags |= MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                           MTE_TRIGGER_FLAG_VALID;
            _t131_srv_calls = 0;
            mteTrigger_enable(trig);
            saved_oneshot = trig->oneshot_reg;
            saved_alarm = trig->alarm;
            mteTrigger_removeEntry(trow);
            trow = NULL;
            _t131_wait_and_run_alarms();
            OK(saved_oneshot != 0 && saved_alarm != 0 &&
               snmp_alarm_reset(saved_oneshot) != 0 &&
               snmp_alarm_reset(saved_alarm) != 0 &&
               _t131_srv_calls == 0,
               "mteTrigger_removeEntry cancels oneshot and periodic alarms");
            snmp_close(cli_ss);
        } else {
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2b. Nested mteTrigger_removeEntry() inside netsnmp_query_get() during
         *     mteTrigger_run() defers free until mteTrigger_run() unwinds.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", tname_qdel, 0);
        if (trow && trow->data && cli_ss) {
            unsigned int saved_alarm;

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, if_oper_oid, sizeof(if_oper_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(if_oper_oid);
            trig->mteTriggerFrequency = 60;
            trig->session = cli_ss;
            trig->flags |= MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                           MTE_TRIGGER_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.trig_row = trow;
            ctx.del_at_call = 1;
            _t131_srv_calls = 0;

            mteTrigger_enable(trig);
            saved_alarm = trig->alarm;
            _t131_wait_and_run_alarms();
            OK(_t131_srv_calls >= 1 && ctx.trig_row == NULL &&
               saved_alarm != 0 && snmp_alarm_reset(saved_alarm) != 0,
               "mteTrigger_run handles nested trigger deletion in query");
            if (ctx.trig_row)
                mteTrigger_removeEntry(ctx.trig_row);
            snmp_close(cli_ss);
        } else {
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2c. Boolean trigger fires notification+set event whose internal
         *     _linkUpDown query deletes both event and trigger mid-flight.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", tname_fdel, 0);
        erow = mteEvent_createEntry("o131", ename_fdel, 0);
        if (trow && trow->data && erow && erow->data && cli_ss) {
            unsigned int saved_alarm;

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, if_oper_oid, sizeof(if_oper_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(if_oper_oid);
            trig->mteTriggerFrequency = 60;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 55;
            strlcpy(trig->mteTBoolEvOwner, "o131",
                    sizeof(trig->mteTBoolEvOwner));
            strlcpy(trig->mteTBoolEvent, ename_fdel,
                    sizeof(trig->mteTBoolEvent));
            trig->session = cli_ss;
            trig->flags |= MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                           MTE_TRIGGER_FLAG_VALID | MTE_TRIGGER_FLAG_BSTART;

            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_NOTIFICATION | MTE_EVENT_SET;
            memcpy(ev->mteNotification, trap_oid, sizeof(trap_oid));
            ev->mteNotification_len = OID_LENGTH(trap_oid);
            strlcpy(ev->mteNotifyOwner, "_snmpd", sizeof(ev->mteNotifyOwner));
            strlcpy(ev->mteNotifyObjects, "_linkUpDown",
                    sizeof(ev->mteNotifyObjects));
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            ev->mteSetValue = 1;
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.trig_row = trow;
            ctx.ev_row = erow;
            ctx.del_at_call = 3;
            _t131_srv_calls = 0;

            mteTrigger_enable(trig);
            saved_alarm = trig->alarm;
            _t131_wait_and_run_alarms();
            OK(_t131_srv_calls == 3 && ctx.ev_row == NULL &&
               ctx.trig_row == NULL && saved_alarm != 0 &&
               snmp_alarm_reset(saved_alarm) != 0,
               "mteTrigger_run and mteEvent_fire survive nested delete");
            if (ctx.ev_row)
                mteEvent_removeEntry(ctx.ev_row);
            if (ctx.trig_row)
                mteTrigger_removeEntry(ctx.trig_row);
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2d. Direct mteEvent_fire() SET event deleting itself inside
         *     netsnmp_query_set() defers free until mteEvent_fire() returns.
         */
#ifndef NETSNMP_NO_WRITE_SUPPORT
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = mteEvent_createEntry("o131", ename_set, 0);
        if (erow && erow->data && cli_ss) {
            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_SET;
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            ev->mteSetValue = 7;
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.ev_row = erow;
            ctx.del_at_call = 1;
            _t131_srv_calls = 0;

            mteEvent_fire("o131", ename_set, NULL, NULL, 0);
            OK(_t131_srv_calls == 1 && ctx.ev_row == NULL,
               "mteEvent_fire handles nested event deletion in SET query");
            if (ctx.ev_row)
                mteEvent_removeEntry(ctx.ev_row);
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (cli_ss)
                snmp_close(cli_ss);
        }
#endif

        /*
         * 2d-2. Direct mteEvent_fire() and mteObjects_internal_vblist() with
         *       trigger == NULL (and entry->session == NULL) must not
         *       dereference NULL trigger pointers.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        erow = mteEvent_createEntry("o131", "ev_notif_null", 0);
        OK(erow != NULL && erow->data != NULL && cli_ss != NULL,
           "created mteEvent row for NULL trigger test");
        if (erow && erow->data && cli_ss) {
            char owner[] = "o131";
            char ev_notif_null[] = "ev_notif_null";

            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_NOTIFICATION;
            memcpy(ev->mteNotification, trap_oid, sizeof(trap_oid));
            ev->mteNotification_len = OID_LENGTH(trap_oid);
            strlcpy(ev->mteNotifyOwner, "_snmpd", sizeof(ev->mteNotifyOwner));
            strlcpy(ev->mteNotifyObjects, "_triggerFire",
                    sizeof(ev->mteNotifyObjects));
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            OK(mteEvent_fire(owner, ev_notif_null, NULL, NULL, 0) == 1,
               "mteEvent_fire handles internal notification with NULL trigger");
            mteEvent_removeEntry(erow);
            erow = NULL;

#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
            {
                char trig_fire[] = "_triggerFire";
                char ev_notif_obj[] = "ev_notif_obj";
                netsnmp_variable_list vb;
                netsnmp_tdata_row *orow;
                struct mteObject *obj;

                memset(&vb, 0, sizeof(vb));
                OK(mteObjects_internal_vblist(&vb, trig_fire, NULL,
                                              NULL) == 1 &&
                   vb.next_variable == NULL,
                   "mteObjects_internal_vblist rejects NULL trigger safely");

                orow = mteObjects_createEntry(owner, "obj_null", 1, 0);
                erow = mteEvent_createEntry(owner, ev_notif_obj, 0);
                OK(orow != NULL && orow->data != NULL &&
                   erow != NULL && erow->data != NULL,
                   "created mteObjects/mteEvent rows for NULL trigger query");
                if (orow && orow->data && erow && erow->data) {
                    obj = (struct mteObject *)orow->data;
                    memcpy(obj->mteObjectID, set_oid, sizeof(set_oid));
                    obj->mteObjectID_len = OID_LENGTH(set_oid);
                    obj->flags |= MTE_OBJECT_FLAG_VALID |
                                  MTE_OBJECT_FLAG_ACTIVE;

                    ev = (struct mteEvent *)erow->data;
                    ev->mteEventActions = MTE_EVENT_NOTIFICATION;
                    memcpy(ev->mteNotification, trap_oid, sizeof(trap_oid));
                    ev->mteNotification_len = OID_LENGTH(trap_oid);
                    strlcpy(ev->mteNotifyOwner, owner,
                            sizeof(ev->mteNotifyOwner));
                    strlcpy(ev->mteNotifyObjects, "obj_null",
                            sizeof(ev->mteNotifyObjects));
                    ev->session = NULL;
                    ev->flags |= MTE_EVENT_FLAG_ENABLED |
                                 MTE_EVENT_FLAG_ACTIVE |
                                 MTE_EVENT_FLAG_VALID;

                    memset(&ctx, 0, sizeof(ctx));
                    _t131_srv_calls = 0;
                    netsnmp_query_set_default_session(cli_ss);
                    OK(mteEvent_fire(owner, ev_notif_obj, NULL, NULL,
                                     0) == 1 && _t131_srv_calls == 1,
                       "mteEvent_fire handles object query with NULL trigger/session");
                    netsnmp_query_set_default_session(NULL);
                    _t131_srv_calls = 0;
                    OK(mteEvent_fire(owner, ev_notif_obj, NULL, NULL,
                                     0) == 1 && _t131_srv_calls == 0,
                       "mteEvent_fire handles NULL trigger without default session");
                }
                if (erow) {
                    mteEvent_removeEntry(erow);
                    erow = NULL;
                }
                if (orow)
                    mteObjects_removeEntry(orow);
            }
#endif

#ifndef NETSNMP_NO_WRITE_SUPPORT
            {
                char ev_set_null[] = "ev_set_null";

                erow = mteEvent_createEntry(owner, ev_set_null, 0);
                OK(erow != NULL && erow->data != NULL,
                   "created mteEvent SET row for NULL trigger/session test");
                if (erow && erow->data) {
                    ev = (struct mteEvent *)erow->data;
                    ev->mteEventActions = MTE_EVENT_SET;
                    memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
                    ev->mteSetOID_len = OID_LENGTH(set_oid);
                    ev->mteSetValue = 9;
                    ev->session = NULL;
                    ev->flags |= MTE_EVENT_FLAG_ENABLED |
                                 MTE_EVENT_FLAG_ACTIVE |
                                 MTE_EVENT_FLAG_VALID;

                    memset(&ctx, 0, sizeof(ctx));
                    netsnmp_query_set_default_session(cli_ss);
                    OK(mteEvent_fire(owner, ev_set_null, NULL, NULL, 0) == 1 &&
                       ctx.set_calls == 1,
                       "mteEvent_fire handles SET event with NULL trigger/session");
                    netsnmp_query_set_default_session(NULL);
                    ctx.set_calls = 0;
                    OK(mteEvent_fire(owner, ev_set_null, NULL, NULL, 0) == 1 &&
                       ctx.set_calls == 0,
                       "mteEvent_fire handles SET event without default session");
                }
                if (erow) {
                    mteEvent_removeEntry(erow);
                    erow = NULL;
                }
            }
#endif
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2e. MTE_TRIGGER_FLAG_DWILD with missing discontinuity entry inserts
         *     ASN_NULL dummy varbind and safely skips NULL val.integer across
         *     consecutive Boolean and Threshold delta evaluations.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", "trig_dwild", 0);
        erow = mteEvent_createEntry("o131", "ev_dwild_b", 0);
        if (trow && trow->data && erow && erow->data && cli_ss) {
            extern void mteTrigger_run(unsigned int, void *);
            static const oid d_val_oid[] = { 1, 3, 6, 1, 99, 98, 81 };
            static const oid d_dis_oid[] = { 1, 3, 6, 1, 99, 98, 83 };

            ev = (struct mteEvent *)erow->data;
#ifndef NETSNMP_NO_WRITE_SUPPORT
            ev->mteEventActions = MTE_EVENT_SET;
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            ev->mteSetValue = 1;
#endif
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, d_val_oid, sizeof(d_val_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(d_val_oid);
            memcpy(trig->mteDeltaDiscontID, d_dis_oid, sizeof(d_dis_oid));
            trig->mteDeltaDiscontID_len = OID_LENGTH(d_dis_oid);
            trig->mteDeltaDiscontIDType = MTE_DELTAD_TTICKS;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN | MTE_TRIGGER_THRESHOLD;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 0;
            strlcpy(trig->mteTBoolEvOwner, "o131",
                    sizeof(trig->mteTBoolEvOwner));
            strlcpy(trig->mteTBoolEvent, "ev_dwild_b",
                    sizeof(trig->mteTBoolEvent));
            strlcpy(trig->mteTThRiseOwner, "o131",
                    sizeof(trig->mteTThRiseOwner));
            strlcpy(trig->mteTThRiseEvent, "ev_dwild_b",
                    sizeof(trig->mteTThRiseEvent));
            trig->mteTThRiseValue = 5;
            trig->mteTThFallValue = 0;
            trig->session = cli_ss;
            trig->flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
            trig->flags |= MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VWILD |
                           MTE_TRIGGER_FLAG_DWILD | MTE_TRIGGER_FLAG_ENABLED |
                           MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            _t131_srv_calls = 0;
            mteTrigger_run(0, trig);
            mteTrigger_run(0, trig);
            mteTrigger_run(0, trig);
            OK(_t131_srv_calls >= 3 && ctx.set_calls == 0 &&
               trig->old_deltaDs != NULL &&
               trig->old_deltaDs->type == ASN_NULL,
               "mteTrigger_run skips consecutive ASN_NULL DWILD dummies in Bool/Thresh");
            mteEvent_removeEntry(erow);
            mteTrigger_removeEntry(trow);
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2e2. Multi-instance Boolean DWILD with missing discontinuity in Run 1 ->
         *      re-aligned in Run 2 -> new instance .2 in Run 3.
         */
#ifndef NETSNMP_NO_WRITE_SUPPORT
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", "trig_dwild_m", 0);
        erow = mteEvent_createEntry("o131", "ev_dwild_m", 0);
        if (trow && trow->data && erow && erow->data && cli_ss) {
            extern void mteTrigger_run(unsigned int, void *);
            static const oid d_val_oid[] = { 1, 3, 6, 1, 99, 98, 84 };
            static const oid d_dis_oid[] = { 1, 3, 6, 1, 99, 98, 85 };

            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_SET;
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            ev->mteSetValue = 1;
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, d_val_oid, sizeof(d_val_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(d_val_oid);
            memcpy(trig->mteDeltaDiscontID, d_dis_oid, sizeof(d_dis_oid));
            trig->mteDeltaDiscontID_len = OID_LENGTH(d_dis_oid);
            trig->mteDeltaDiscontIDType = MTE_DELTAD_TTICKS;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 5;
            strlcpy(trig->mteTBoolEvOwner, "o131",
                    sizeof(trig->mteTBoolEvOwner));
            strlcpy(trig->mteTBoolEvent, "ev_dwild_m",
                    sizeof(trig->mteTBoolEvent));
            trig->session = cli_ss;
            trig->flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
            trig->flags |= MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VWILD |
                           MTE_TRIGGER_FLAG_DWILD | MTE_TRIGGER_FLAG_ENABLED |
                           MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.multi_inst = 1;
            ctx.run_phase = 0;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 0 && trig->old_results != NULL &&
               trig->old_results->next_variable != NULL &&
               trig->old_results->next_variable->next_variable == NULL &&
               trig->old_deltaDs != NULL &&
               trig->old_deltaDs->type == ASN_NULL &&
               trig->old_deltaDs->next_variable != NULL &&
               trig->old_deltaDs->next_variable->type == ASN_TIMETICKS &&
               trig->old_deltaDs->next_variable->next_variable == NULL,
               "DWILD Run 1 aligns old_deltaDs when .0 discont is missing");

            ctx.run_phase = 1;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 1 && trig->old_results != NULL &&
               trig->old_results->next_variable != NULL &&
               trig->old_deltaDs != NULL &&
               trig->old_deltaDs->type == ASN_TIMETICKS &&
               trig->old_deltaDs->next_variable != NULL,
               "DWILD Run 2 skips .0 dummy and fires only .1 delta");

            ctx.run_phase = 2;
            ctx.set_calls = 0;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 1 && trig->old_results != NULL &&
               trig->old_results->next_variable &&
               trig->old_results->next_variable->next_variable != NULL &&
               trig->old_results->next_variable->next_variable->next_variable ==
               NULL &&
               trig->old_deltaDs != NULL &&
               trig->old_deltaDs->next_variable &&
               trig->old_deltaDs->next_variable->next_variable != NULL &&
               trig->old_deltaDs->next_variable->next_variable->next_variable ==
               NULL,
               "DWILD Run 3 adds instance .2 in old_results and old_deltaDs");

            mteEvent_removeEntry(erow);
            mteTrigger_removeEntry(trow);
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 2e3. Multi-instance Threshold DWILD exercising rising threshold
         *      evaluation with ASN_NULL dummy alignment in Run 1 -> 3.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", "trig_dwild_th", 0);
        erow = mteEvent_createEntry("o131", "ev_dwild_th", 0);
        if (trow && trow->data && erow && erow->data && cli_ss) {
            extern void mteTrigger_run(unsigned int, void *);
            static const oid d_val_oid[] = { 1, 3, 6, 1, 99, 98, 84 };
            static const oid d_dis_oid[] = { 1, 3, 6, 1, 99, 98, 85 };

            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_SET;
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            ev->mteSetValue = 1;
            ev->session = cli_ss;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, d_val_oid, sizeof(d_val_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(d_val_oid);
            memcpy(trig->mteDeltaDiscontID, d_dis_oid, sizeof(d_dis_oid));
            trig->mteDeltaDiscontID_len = OID_LENGTH(d_dis_oid);
            trig->mteDeltaDiscontIDType = MTE_DELTAD_TTICKS;
            trig->mteTriggerTest = MTE_TRIGGER_THRESHOLD;
            trig->mteTThRiseValue = 5;
            trig->mteTThFallValue = 4;
            strlcpy(trig->mteTThRiseOwner, "o131",
                    sizeof(trig->mteTThRiseOwner));
            strlcpy(trig->mteTThRiseEvent, "ev_dwild_th",
                    sizeof(trig->mteTThRiseEvent));
            trig->session = cli_ss;
            trig->flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
            trig->flags |= MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VWILD |
                           MTE_TRIGGER_FLAG_DWILD | MTE_TRIGGER_FLAG_ENABLED |
                           MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.multi_inst = 1;
            ctx.run_phase = 0;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 0 && trig->old_deltaDs != NULL &&
               trig->old_deltaDs->type == ASN_NULL &&
               trig->old_deltaDs->next_variable != NULL &&
               trig->old_deltaDs->next_variable->type == ASN_TIMETICKS,
               "Threshold DWILD Run 1 aligns old_deltaDs with ASN_NULL dummy");

            ctx.run_phase = 1;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 1,
               "Threshold DWILD Run 2 skips .0 dummy and fires .1 rising event");

            ctx.run_phase = 2;
            ctx.set_calls = 0;
            mteTrigger_run(0, trig);
            OK(ctx.set_calls == 1 && trig->old_results != NULL &&
               trig->old_results->next_variable &&
               trig->old_results->next_variable->next_variable != NULL &&
               trig->old_deltaDs != NULL &&
               trig->old_deltaDs->next_variable &&
               trig->old_deltaDs->next_variable->next_variable != NULL,
               "Threshold DWILD Run 3 fires .0 delta and aligns new .2 instance");

            mteEvent_removeEntry(erow);
            mteTrigger_removeEntry(trow);
            snmp_close(cli_ss);
        } else {
            if (erow)
                mteEvent_removeEntry(erow);
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }
#endif

        /*
         * 2f. Existence trigger with MTE_TRIGGER_FLAG_DELTA when sysUpTime.0
         *     query fails must not dereference NULL sysUT_var.val.integer.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        trow = mteTrigger_createEntry("o131", "trig_exist_d", 0);
        if (trow && trow->data && cli_ss) {
            extern void mteTrigger_run(unsigned int, void *);
            static const oid d_val_oid[] = { 1, 3, 6, 1, 99, 98, 81, 0 };

            trig = (struct mteTrigger *)trow->data;
            memcpy(trig->mteTriggerValueID, d_val_oid, sizeof(d_val_oid));
            trig->mteTriggerValueID_len = OID_LENGTH(d_val_oid);
            trig->mteTriggerTest = MTE_TRIGGER_EXISTENCE;
            trig->session = cli_ss;
            trig->flags |= MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_ENABLED |
                           MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.set_err = 1;
            ctx.err_at_call = 2;
            _t131_srv_calls = 0;
            mteTrigger_run(0, trig);
            OK(_t131_srv_calls == 2 && trig->old_results == NULL,
               "mteTrigger_run guards sysUpTime failure on existence delta");
            mteTrigger_removeEntry(trow);
            snmp_close(cli_ss);
        } else {
            if (trow)
                mteTrigger_removeEntry(trow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

#if defined(USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENTCONF_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT)
        /*
         * 2g. Multi-varbind SET combining SNMPD_CALLBACK_PRE_UPDATE_CONFIG
         *     (clear_mteTTable / clear_mteETable / clear_mteOTable) with
         *     DisMan Event MIB column writes and RS_DESTROY must re-resolve
         *     rows by index in MODE_SET_COMMIT instead of dereferencing or
         *     double-freeing cached TABLE_CONTAINER_ROW pointers.
         */
        {
            extern int handle_pdu(netsnmp_agent_session *asp);
            extern netsnmp_agent_session *netsnmp_processing_set;
            static const oid reconfig_oid[] = {
                1, 3, 6, 1, 2, 1, 1, 99, 0
            };
            static const oid trig_cmt_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 3,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'u', 'a', 'f'
            };
            static const oid trig_del_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 15,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'd', 'e', 'l'
            };
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
            static const oid trig_dwild_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 3, 1, 2,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'u', 'a', 'f'
            };
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
            static const oid trig_eobj_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 4, 1, 4,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'u', 'a', 'f'
            };
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
            static const oid trig_bval_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 5, 1, 2,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'u', 'a', 'f'
            };
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
            static const oid trig_trise_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 2, 6, 1, 2,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                't', 'r', '_', 'u', 'a', 'f'
            };
#endif
            static const oid ev_ena_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 4, 2, 1, 4,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                'e', 'v', '_', 'u', 'a', 'f'
            };
            static const oid ev_del_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 4, 2, 1, 5,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                'e', 'v', '_', 'd', 'e', 'l'
            };
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            static const oid ev_nobj_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 4, 3, 1, 3,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                'e', 'v', '_', 'u', 'a', 'f'
            };
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            static const oid ev_sval_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 4, 4, 1, 3,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                'e', 'v', '_', 'u', 'a', 'f'
            };
#endif
            static const oid ob_wild_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 3, 1, 1, 4,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                6, 'o', 'b', '_', 'u', 'a', 'f', 1
            };
            static const oid ob_del_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 3, 1, 1, 5,
                10, 's', 'n', 'm', 'p', 'd', '.', 'c', 'o', 'n', 'f',
                6, 'o', 'b', '_', 'd', 'e', 'l', 1
            };
            char tr_uaf_name[] = "tr_uaf";
            char tr_del_name[] = "tr_del";
            netsnmp_handler_registration *sreg;
            netsnmp_tdata_row *trow_u, *trow_d, *erow_u, *erow_d;
            netsnmp_tdata_row *orow_u, *orow_d;
            struct mteEvent *ev_u = NULL, *ev_d = NULL;
            struct mteObject *ob_u = NULL, *ob_d = NULL;
            netsnmp_pdu *mpdu;
            netsnmp_agent_session *masp;
            long val_reconf = 2, val_tv = TV_TRUE, val_dest = RS_DESTROY;
#if defined(USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE) || \
    defined(USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE) || \
    defined(USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE)
            long val_bval = 7;
#endif

            init_mteTriggerTable();
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
            init_mteTriggerDeltaTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
            init_mteTriggerExistenceTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
            init_mteTriggerBooleanTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
            init_mteTriggerThresholdTable();
#endif
            init_mteEventTable();
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            init_mteEventNotificationTable();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            init_mteEventSetTable();
#endif
            init_mteObjectsTable();
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                   clear_mteTTable, NULL);
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                   clear_mteETable, NULL);
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                   clear_mteOTable, NULL);

            sreg = netsnmp_create_handler_registration(
                "t131_reconfig_mte", _t131_reconfig_scalar_cb,
                reconfig_oid, OID_LENGTH(reconfig_oid), HANDLER_CAN_RWRITE);
            OK(sreg != NULL && netsnmp_register_handler(sreg) == SNMP_ERR_NOERROR,
               "registered trigger scalar for DisMan Event COMMIT test");

            trow_u = mteTrigger_createEntry("snmpd.conf", tr_uaf_name, 1);
            trow_d = mteTrigger_createEntry("snmpd.conf", tr_del_name, 1);
            erow_u = mteEvent_createEntry("snmpd.conf", "ev_uaf", 1);
            erow_d = mteEvent_createEntry("snmpd.conf", "ev_del", 1);
            orow_u = mteObjects_createEntry("snmpd.conf", "ob_uaf", 1, 1);
            orow_d = mteObjects_createEntry("snmpd.conf", "ob_del", 1, 1);
            if (trow_u && trow_u->data && trow_d && trow_d->data &&
                erow_u && erow_u->data && erow_d && erow_d->data &&
                orow_u && orow_u->data && orow_d && orow_d->data) {
                ((struct mteTrigger *)trow_u->data)->flags |=
                    MTE_TRIGGER_FLAG_VALID;
                ((struct mteTrigger *)trow_d->data)->flags |=
                    MTE_TRIGGER_FLAG_VALID;
                ev_u = (struct mteEvent *)erow_u->data;
                ev_u->flags |= MTE_EVENT_FLAG_VALID;
                ev_d = (struct mteEvent *)erow_d->data;
                ev_d->flags |= MTE_EVENT_FLAG_VALID;
                ob_u = (struct mteObject *)orow_u->data;
                ob_u->flags |= MTE_OBJECT_FLAG_VALID;
                ob_d = (struct mteObject *)orow_d->data;
                ob_d->flags |= MTE_OBJECT_FLAG_VALID;

                mpdu = snmp_pdu_create(SNMP_MSG_SET);
                if (mpdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                    mpdu->version = SNMP_VERSION_3;
#else
                    mpdu->version = SNMP_VERSION_2c;
#endif
                    mpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                    snmp_pdu_add_variable(mpdu, reconfig_oid,
                                          OID_LENGTH(reconfig_oid),
                                          ASN_INTEGER, &val_reconf,
                                          sizeof(val_reconf));
                    snmp_pdu_add_variable(mpdu, trig_cmt_oid,
                                          OID_LENGTH(trig_cmt_oid),
                                          ASN_OCTET_STR, "after_clear", 11);
                    snmp_pdu_add_variable(mpdu, trig_del_oid,
                                          OID_LENGTH(trig_del_oid),
                                          ASN_INTEGER, &val_dest,
                                          sizeof(val_dest));
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
                    snmp_pdu_add_variable(mpdu, trig_dwild_oid,
                                          OID_LENGTH(trig_dwild_oid),
                                          ASN_INTEGER, &val_tv,
                                          sizeof(val_tv));
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
                    snmp_pdu_add_variable(mpdu, trig_eobj_oid,
                                          OID_LENGTH(trig_eobj_oid),
                                          ASN_OCTET_STR, "eobj", 4);
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
                    snmp_pdu_add_variable(mpdu, trig_bval_oid,
                                          OID_LENGTH(trig_bval_oid),
                                          ASN_INTEGER, &val_bval,
                                          sizeof(val_bval));
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
                    snmp_pdu_add_variable(mpdu, trig_trise_oid,
                                          OID_LENGTH(trig_trise_oid),
                                          ASN_INTEGER, &val_bval,
                                          sizeof(val_bval));
#endif
                    snmp_pdu_add_variable(mpdu, ev_ena_oid,
                                          OID_LENGTH(ev_ena_oid),
                                          ASN_INTEGER, &val_tv,
                                          sizeof(val_tv));
                    snmp_pdu_add_variable(mpdu, ev_del_oid,
                                          OID_LENGTH(ev_del_oid),
                                          ASN_INTEGER, &val_dest,
                                          sizeof(val_dest));
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
                    snmp_pdu_add_variable(mpdu, ev_nobj_oid,
                                          OID_LENGTH(ev_nobj_oid),
                                          ASN_OCTET_STR, "nobj", 4);
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
                    snmp_pdu_add_variable(mpdu, ev_sval_oid,
                                          OID_LENGTH(ev_sval_oid),
                                          ASN_INTEGER, &val_bval,
                                          sizeof(val_bval));
#endif
                    snmp_pdu_add_variable(mpdu, ob_wild_oid,
                                          OID_LENGTH(ob_wild_oid),
                                          ASN_INTEGER, &val_tv,
                                          sizeof(val_tv));
                    snmp_pdu_add_variable(mpdu, ob_del_oid,
                                          OID_LENGTH(ob_del_oid),
                                          ASN_INTEGER, &val_dest,
                                          sizeof(val_dest));
                    masp = init_agent_snmp_session(NULL, mpdu);
                    snmp_free_pdu(mpdu);
                } else {
                    masp = NULL;
                }
                if (masp) {
                    int rc = handle_pdu(masp);

                    OK(rc == SNMP_ERR_NOERROR &&
                       masp->status == SNMP_ERR_NOERROR &&
                       netsnmp_tdata_row_first(trigger_table_data) == NULL &&
                       netsnmp_tdata_row_first(event_table_data) == NULL &&
                       netsnmp_tdata_row_first(objects_table_data) == NULL,
                       "DisMan Event MODE_SET_COMMIT survives PRE_UPDATE_CONFIG");
                    if (netsnmp_processing_set == masp)
                        netsnmp_processing_set = NULL;
                    free_agent_snmp_session(masp);
                    /*
                     * Preexisting clear_mteETable/clear_mteOTable unlink and
                     * delete rows without freeing row->data.
                     */
                    free(ev_u);
                    free(ev_d);
                    free(ob_u);
                    free(ob_d);
                } else {
                    OK(0, "setup DisMan Event PRE_UPDATE_CONFIG COMMIT test");
                    mteTrigger_removeEntry(trow_u);
                    mteTrigger_removeEntry(trow_d);
                    mteEvent_removeEntry(erow_u);
                    mteEvent_removeEntry(erow_d);
                    mteObjects_removeEntry(orow_u);
                    mteObjects_removeEntry(orow_d);
                }
            } else {
                OK(0, "create DisMan Event rows for PRE_UPDATE_CONFIG COMMIT test");
                if (trow_u)
                    mteTrigger_removeEntry(trow_u);
                if (trow_d)
                    mteTrigger_removeEntry(trow_d);
                if (erow_u)
                    mteEvent_removeEntry(erow_u);
                if (erow_d)
                    mteEvent_removeEntry(erow_d);
                if (orow_u)
                    mteObjects_removeEntry(orow_u);
                if (orow_d)
                    mteObjects_removeEntry(orow_d);
            }
            if (sreg)
                netsnmp_unregister_handler(sreg);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                     clear_mteTTable, NULL, 1);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                     clear_mteETable, NULL, 1);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                                     clear_mteOTable, NULL, 1);
            shutdown_mteTriggerTable();
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
            shutdown_mteTriggerBooleanTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
            shutdown_mteTriggerThresholdTable();
#endif
            shutdown_mteEventTable();
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            shutdown_mteEventNotificationTable();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            shutdown_mteEventSetTable();
#endif
            shutdown_mteObjectsTable();
        }
#endif

        if (ag_srv)
            snmp_close(ag_srv);
        if (trigger_table_data) {
            while ((trow = netsnmp_tdata_row_first(trigger_table_data)) != NULL)
                mteTrigger_removeEntry(trow);
            _t131_delete_table(&trigger_table_data);
        }
        if (event_table_data) {
            while ((erow = netsnmp_tdata_row_first(event_table_data)) != NULL)
                mteEvent_removeEntry(erow);
            _t131_delete_table(&event_table_data);
        }
#ifdef USING_DISMAN_EVENT_MTEOBJECTS_MODULE
        if (objects_table_data) {
            netsnmp_tdata_row *orow;

            while ((orow = netsnmp_tdata_row_first(objects_table_data)) != NULL)
                mteObjects_removeEntry(orow);
            _t131_delete_table(&objects_table_data);
        }
#endif
    }
#endif

#ifdef USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE
    {
        static const oid sched_oid[] = { 1, 3, 6, 1, 99, 98, 82, 0 };
        struct _t131_nested_ctx ctx;
        netsnmp_session *ag_srv, *cli_ss;
        netsnmp_tdata_row *srow;
        struct schedTable_entry *sched;

        init_schedule_container();

        memset(&ctx, 0, sizeof(ctx));
        ag_srv = netsnmp_callback_open(0, _t131_srv_cb, NULL, NULL);
        if (ag_srv)
            ag_srv->callback_magic = &ctx;

        /*
         * 3a. schedTable_removeEntry() must unregister schedCallbackID so
         *     an active alarm does not fire after entry destruction.
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        srow = schedTable_createEntry("o131", "sched_alarm");
        OK(srow != NULL && cli_ss != NULL,
           "created schedTable row for alarm cancellation test");
        if (srow && srow->data && cli_ss) {
            unsigned int saved_alarm;

            sched = (struct schedTable_entry *)srow->data;
            sched->schedType = SCHED_TYPE_PERIODIC;
            sched->schedInterval = 60;
            sched->session = cli_ss;
            sched->flags |= SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                            SCHEDULE_FLAG_VALID;
            sched_nextTime(sched);
            saved_alarm = sched->schedCallbackID;
            schedTable_removeEntry(srow);
            srow = NULL;
            OK(saved_alarm != 0 && snmp_alarm_reset(saved_alarm) != 0,
               "schedTable_removeEntry unregisters scheduled callback alarm");
        } else {
            if (srow)
                schedTable_removeEntry(srow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        /*
         * 3b. Nested schedTable_removeEntry() inside netsnmp_query_set() must
         *     defer freeing entry and closing entry->session until unwind and
         *     skip post-query error updates and sched_nextTime().
         */
        cli_ss = _t131_open_cb_client(ag_srv);
        srow = schedTable_createEntry("o131", "sched_nested");
        if (srow && srow->data && cli_ss) {
            unsigned int saved_alarm;

            sched = (struct schedTable_entry *)srow->data;
            sched->schedType = SCHED_TYPE_PERIODIC;
            sched->schedInterval = 60;
            memcpy(sched->schedVariable, sched_oid, sizeof(sched_oid));
            sched->schedVariable_len = OID_LENGTH(sched_oid);
            sched->schedValue = 9;
            sched->session = cli_ss;
            sched->flags |= SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                            SCHEDULE_FLAG_VALID;
            sched_nextTime(sched);
            saved_alarm = sched->schedCallbackID;

            memset(&ctx, 0, sizeof(ctx));
            ctx.sched_row = srow;
            ctx.del_at_call = 1;
            ctx.set_err = 1;
            _t131_srv_calls = 0;

            sched_callback(saved_alarm, sched);
            OK(_t131_srv_calls == 1 && ctx.sched_row == NULL &&
               saved_alarm != 0 && snmp_alarm_reset(saved_alarm) != 0,
               "sched_callback handles nested delete inside netsnmp_query_set");
            if (ctx.sched_row)
                schedTable_removeEntry(ctx.sched_row);
        } else {
            if (srow)
                schedTable_removeEntry(srow);
            if (cli_ss)
                snmp_close(cli_ss);
        }

        if (ag_srv)
            snmp_close(ag_srv);
        if (schedule_table) {
            while ((srow = netsnmp_tdata_row_first(schedule_table)) != NULL)
                schedTable_removeEntry(srow);
            _t131_delete_table(&schedule_table);
        }
    }
#endif

    snmp_shutdown("T131disman");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
