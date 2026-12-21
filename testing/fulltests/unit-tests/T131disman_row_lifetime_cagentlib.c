/* HEADER Testing DisMan DWILD discontinuity alignment (issues 882, 883) */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    !(defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
      defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
      !defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) && \
      !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY))
printf("1..0 # skip callback transport or DisMan modules disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <net-snmp/library/snmpCallbackDomain.h>
#ifdef USING_DISMAN_EVENT_MTETRIGGER_MODULE
#include "disman/event/mteTrigger.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENT_MODULE
#include "disman/event/mteEvent.h"
#endif

static int _t131_srv_calls = 0;

struct _t131_nested_ctx {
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
    resp = snmp_clone_pdu(pdu);
    if (resp) {
        snmp_free_varbind(resp->variables);
        resp->variables = NULL;
        resp->command = SNMP_MSG_RESPONSE;
        resp->errstat = 0;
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

#if defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) && \
    !defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY)
    {
        static const oid set_oid[] = { 1, 3, 6, 1, 99, 98, 81, 0 };
        struct _t131_nested_ctx ctx;
        netsnmp_session *ag_srv, *cli_ss;
        netsnmp_tdata_row *trow, *erow;
        struct mteTrigger *trig;
        struct mteEvent *ev;

        init_trigger_table_data();
        init_event_table_data();

        memset(&ctx, 0, sizeof(ctx));
        ag_srv = netsnmp_callback_open(0, _t131_srv_cb, NULL, NULL);
        if (ag_srv)
            ag_srv->callback_magic = &ctx;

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
    }
#endif

    snmp_shutdown("T131disman");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
