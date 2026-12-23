/* HEADER Testing snmp_client APIs, snmp_pdu_add_variable, snmp_synch_input, state_machine */
    int run_t110(void);
    int rc = run_t110();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#include <net-snmp/library/snmpCallbackDomain.h>
#include <net-snmp/library/snmp_client.h>

static int
t110_step_ok(netsnmp_state_machine_input *input,
             netsnmp_state_machine_step *step)
{
    int *counter = (int *)input->input_context;
    if (counter)
        (*counter)++;
    return SNMPERR_SUCCESS;
}

static int
t110_step_err(netsnmp_state_machine_input *input,
              netsnmp_state_machine_step *step)
{
    int *counter = (int *)input->input_context;
    if (counter)
        (*counter) += 10;
    return SNMPERR_GENERR;
}

static int
t110_step_cleanup(netsnmp_state_machine_input *input,
                  netsnmp_state_machine_step *step)
{
    int *counter = (int *)input->input_context;
    if (counter)
        (*counter) += 100;
    return SNMPERR_SUCCESS;
}

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1))
#ifdef NETSNMP_DISABLE_SNMPV2C
#define T110_CB_VERSION SNMP_VERSION_1
#else
#define T110_CB_VERSION SNMP_VERSION_2c
#endif
struct _t110_rpt_ctx {
    int calls;
    int last_op;
};

static int
t110_timeout_cb(int operation, netsnmp_session *session, int reqid,
                netsnmp_pdu *pdu, void *magic)
{
    int *last_op = (int *)magic;

    if (last_op)
        *last_op = operation;
    return 1;
}

static int
t110_report_cb(int operation, netsnmp_session *session, int reqid,
               netsnmp_pdu *pdu, void *magic)
{
    struct _t110_rpt_ctx *ctx = (struct _t110_rpt_ctx *)magic;

    if (ctx) {
        ctx->calls++;
        ctx->last_op = operation;
    }
    return 1;
}

struct _t110_close_send_ctx {
    void *sessp;
    netsnmp_session *idle_ss;
    void *idle_sessp;
    int cb_calls;
    int send_rc;
    int err;
    int detached_rc;
    int detached_err;
};

static int
t110_close_then_send_cb(int operation, netsnmp_session *session, int reqid,
                        netsnmp_pdu *pdu, void *magic)
{
    struct _t110_close_send_ctx *ctx = (struct _t110_close_send_ctx *)magic;
    static const oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
    netsnmp_pdu *extra, *extra2;

    (void)operation;
    (void)session;
    (void)reqid;
    (void)pdu;
    if (!ctx || !ctx->sessp)
        return 1;
    ctx->cb_calls++;
    if (ctx->idle_ss && ctx->idle_sessp) {
        snmp_close(ctx->idle_ss);
        ctx->idle_ss = NULL;
        extra2 = snmp_pdu_create(SNMP_MSG_GET);
        if (extra2) {
            snmp_add_null_var(extra2, dummy_oid, OID_LENGTH(dummy_oid));
            snmp_errno = 0;
            ctx->detached_rc = snmp_sess_send(ctx->idle_sessp, extra2);
            ctx->detached_err = snmp_errno;
            if (ctx->detached_rc == 0)
                snmp_free_pdu(extra2);
        }
    }
    snmp_sess_close(ctx->sessp);
    extra = snmp_pdu_create(SNMP_MSG_GET);
    if (extra) {
        snmp_add_null_var(extra, dummy_oid, OID_LENGTH(dummy_oid));
        snmp_errno = 0;
        ctx->send_rc = snmp_sess_send(ctx->sessp, extra);
        ctx->err = snmp_errno;
        if (ctx->send_rc == 0)
            snmp_free_pdu(extra);
    }
    return 1;
}
#endif

int
run_t110(void)
{
    netsnmp_pdu *pdu;
    oid test_oid[] = { 1, 3, 6, 1, 2, 1, 1, 1, 0 };
    long dummy_val = 42;
    netsnmp_variable_list *vb;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T110snmp_client");

    /* 1. snmp_pdu_add_variable() with invalid type frees variable and returns NULL */
    pdu = snmp_pdu_create(SNMP_MSG_GET);
    OK(pdu != NULL, "snmp_pdu_create succeeded");
    vb = snmp_pdu_add_variable(pdu, test_oid, OID_LENGTH(test_oid),
                               0xFF /* invalid type */, &dummy_val,
                               sizeof(dummy_val));
    OK(vb == NULL && pdu->variables == NULL,
       "snmp_pdu_add_variable returns NULL and frees var on unknown type");

    vb = snmp_pdu_add_variable(pdu, test_oid, OID_LENGTH(test_oid),
                               ASN_INTEGER, &dummy_val, sizeof(dummy_val));
    OK(vb != NULL && pdu->variables == vb,
       "snmp_pdu_add_variable succeeds for valid ASN_INTEGER");
    snmp_free_pdu(pdu);

    /*
     * 2. snmp_synch_input() with unexpected PDU command (pdu->command != state->waiting)
     * Use callback transport: inject an unsolicited PDU into the client
     * callback queue before calling snmp_synch_response().
     */
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1))
    {
        netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
        netsnmp_pdu *req_pdu, *unexp_pdu, *resp_pdu = NULL;
        int rc;

        srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
        OK(srv_ss != NULL, "server callback session created");
        cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                       NULL, NULL, NULL);
        OK(cli_ss != NULL, "client callback session created");
        if (cli_ss) {
            cli_ss->version = T110_CB_VERSION;
            free(cli_ss->community);
            cli_ss->community = (u_char *)strdup("public");
            cli_ss->community_len = 6;
            cli_ss->retries = 0;
            cli_ss->timeout = 50000;
        }

        to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                          NULL, NULL, NULL);
        if (to_cli_ss && cli_ss) {
            to_cli_ss->version = T110_CB_VERSION;
            free(to_cli_ss->community);
            to_cli_ss->community = (u_char *)strdup("public");
            to_cli_ss->community_len = 6;

            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));

#ifndef NETSNMP_DISABLE_SNMPV2C
            unexp_pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
#else
            unexp_pdu = snmp_pdu_create(SNMP_MSG_GETNEXT);
            snmp_add_null_var(unexp_pdu, test_oid, OID_LENGTH(test_oid));
#endif
            unexp_pdu->version = T110_CB_VERSION;
            unexp_pdu->reqid = req_pdu->reqid;
            snmp_send(to_cli_ss, unexp_pdu);

            rc = snmp_synch_response(cli_ss, req_pdu, &resp_pdu);
            OK(rc == STAT_SUCCESS || rc == STAT_ERROR,
               "snmp_synch_response processed queued unexpected PDU");
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
        }
        if (to_cli_ss)
            snmp_close(to_cli_ss);
        if (cli_ss)
            snmp_close(cli_ss);
        if (srv_ss)
            snmp_close(srv_ss);
    }

    /*
     * 2b. Large rp->timeout (> LONG_MAX usec), saturating pdu->time, and
     * negative session->timeout must not wrap deadlines or time out early.
     */
    {
        netsnmp_session *srv_ss, *cli_ss;
        void *sessp;
        netsnmp_pdu *req_pdu;
        int last_op = 0;
        int reqid = 0, numfds = 0, block = 1;
        fd_set fdset;
        struct timeval timeout;

        srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
        cli_ss = srv_ss ? netsnmp_callback_open(srv_ss->local_port, NULL, NULL,
                                                NULL) : NULL;
        OK(srv_ss != NULL && cli_ss != NULL,
           "callback sessions opened for large timeout test");
        if (cli_ss) {
            cli_ss->version = T110_CB_VERSION;
            free(cli_ss->community);
            cli_ss->community = (u_char *)strdup("public");
            cli_ss->community_len = 6;
            cli_ss->retries = 0;
            sessp = snmp_sess_pointer(cli_ss);
            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            req_pdu->flags |= UCD_MSG_FLAG_PDU_TIMEOUT;
            req_pdu->time = (u_long)(LONG_MAX / 1000000L) + 1;

            reqid = snmp_sess_async_send(sessp, req_pdu, t110_timeout_cb,
                                         &last_op);
            if (!reqid)
                snmp_free_pdu(req_pdu);
            OK(reqid != 0, "snmp_sess_async_send accepted large PDU timeout");

            FD_ZERO(&fdset);
            timerclear(&timeout);
            block = 1;
            snmp_sess_select_info(sessp, &numfds, &fdset, &timeout, &block);
            OK(block == 0 && timeout.tv_sec > 0 && timeout.tv_usec >= 0 &&
               timeout.tv_usec < 1000000L,
               "large timeout produces normalized positive select deadline");

            snmp_sess_timeout(sessp);
            OK(last_op == 0,
               "large timeout request does not time out immediately");

            /* Saturate pdu->time * 1000000UL near ULONG_MAX without wrapping */
            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            req_pdu->flags |= UCD_MSG_FLAG_PDU_TIMEOUT;
            req_pdu->time = ULONG_MAX;
            reqid = snmp_sess_async_send(sessp, req_pdu, t110_timeout_cb,
                                         &last_op);
            if (!reqid)
                snmp_free_pdu(req_pdu);
            OK(reqid != 0,
               "snmp_sess_async_send saturated ULONG_MAX pdu->time");
            FD_ZERO(&fdset);
            timerclear(&timeout);
            block = 1;
            snmp_sess_select_info(sessp, &numfds, &fdset, &timeout, &block);
            OK(block == 0 && timeout.tv_sec >= (LONG_MAX / 1000000L) &&
               timeout.tv_usec >= 0 && timeout.tv_usec < 1000000L,
               "saturated pdu->time yields large positive select deadline");

            /* Negative session->timeout falls back to positive default */
            cli_ss->timeout = -2;
            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            reqid = snmp_sess_async_send(sessp, req_pdu, t110_timeout_cb,
                                         &last_op);
            if (!reqid)
                snmp_free_pdu(req_pdu);
            OK(reqid != 0, "snmp_sess_async_send normalized negative timeout");
            FD_ZERO(&fdset);
            timerclear(&timeout);
            block = 1;
            snmp_sess_select_info(sessp, &numfds, &fdset, &timeout, &block);
            OK(block == 0 && timeout.tv_sec >= 0 && timeout.tv_sec <= 2,
               "negative session->timeout schedules ~1s select deadline");
        }
        if (cli_ss)
            snmp_close(cli_ss);
        if (srv_ss)
            snmp_close(srv_ss);
    }

    /* Negative session->timeout passed to _sess_copy() normalizes cleanly */
    {
        netsnmp_session tmpl, *srv_ss;

        srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
        snmp_sess_init(&tmpl);
        tmpl.version = T110_CB_VERSION;
        tmpl.timeout = -5;
        if (srv_ss) {
            netsnmp_transport *cb_tr =
                netsnmp_callback_transport(srv_ss->local_port);
            void *cp_sessp;

            cp_sessp = cb_tr ? snmp_sess_add(&tmpl, cb_tr, NULL, NULL) : NULL;
            if (!cp_sessp && cb_tr)
                netsnmp_transport_free(cb_tr);
            OK(cp_sessp != NULL &&
               snmp_sess_session(cp_sessp)->timeout > 0,
               "negative session->timeout normalizes to positive default");
            if (cp_sessp)
                snmp_sess_close(cp_sessp);
            snmp_close(srv_ss);
        }
    }

    /*
     * 2c. Non-time-window SNMP_MSG_REPORT invokes callback once (OP_SEC_ERROR)
     * and preserves specific report error code in snmp_synch_response().
     */
    {
        static const oid unknown_user_oid[] = {
            1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0
        };
        netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
        netsnmp_pdu *req_pdu, *rpt_pdu, *resp_pdu = NULL;
        struct _t110_rpt_ctx rpt_ctx;
        void *sessp;
        u_long zero_cnt = 1;
        int reqid, numfds = 0, block = 1, rc;
        fd_set fdset;
        struct timeval timeout;

        srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
        cli_ss = srv_ss ? netsnmp_callback_open(srv_ss->local_port, NULL, NULL,
                                                NULL) : NULL;
        to_cli_ss = cli_ss ? netsnmp_callback_open(cli_ss->local_port, NULL,
                                                   NULL, NULL) : NULL;
        OK(srv_ss != NULL && cli_ss != NULL && to_cli_ss != NULL,
           "callback sessions opened for SNMP_MSG_REPORT test");
        if (cli_ss && to_cli_ss) {
            cli_ss->version = T110_CB_VERSION;
            free(cli_ss->community);
            cli_ss->community = (u_char *)strdup("public");
            cli_ss->community_len = 6;
            cli_ss->retries = 0;
            cli_ss->timeout = 500000;
            to_cli_ss->version = T110_CB_VERSION;
            free(to_cli_ss->community);
            to_cli_ss->community = (u_char *)strdup("public");
            to_cli_ss->community_len = 6;

            sessp = snmp_sess_pointer(cli_ss);
            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            memset(&rpt_ctx, 0, sizeof(rpt_ctx));
            reqid = snmp_sess_async_send(sessp, req_pdu, t110_report_cb,
                                         &rpt_ctx);
            if (!reqid)
                snmp_free_pdu(req_pdu);

            rpt_pdu = snmp_pdu_create(SNMP_MSG_REPORT);
            rpt_pdu->version = T110_CB_VERSION;
            rpt_pdu->reqid = reqid;
            snmp_pdu_add_variable(rpt_pdu, unknown_user_oid,
                                  OID_LENGTH(unknown_user_oid),
                                  ASN_COUNTER, &zero_cnt, sizeof(zero_cnt));
            snmp_send(to_cli_ss, rpt_pdu);

            FD_ZERO(&fdset);
            timerclear(&timeout);
            block = 1;
            snmp_sess_select_info(sessp, &numfds, &fdset, &timeout, &block);
            snmp_sess_read(sessp, &fdset);
            OK(rpt_ctx.calls == 1 &&
               rpt_ctx.last_op == NETSNMP_CALLBACK_OP_SEC_ERROR,
               "SNMP_MSG_REPORT invokes async callback once with OP_SEC_ERROR");

            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            rpt_pdu = snmp_pdu_create(SNMP_MSG_REPORT);
            rpt_pdu->version = T110_CB_VERSION;
            rpt_pdu->reqid = req_pdu->reqid;
            snmp_pdu_add_variable(rpt_pdu, unknown_user_oid,
                                  OID_LENGTH(unknown_user_oid),
                                  ASN_COUNTER, &zero_cnt, sizeof(zero_cnt));
            snmp_send(to_cli_ss, rpt_pdu);

            rc = snmp_synch_response(cli_ss, req_pdu, &resp_pdu);
            OK(rc == STAT_ERROR && resp_pdu == NULL &&
               cli_ss->s_snmp_errno == SNMPERR_UNKNOWN_USER_NAME,
               "snmp_synch_response preserves SNMPERR_UNKNOWN_USER_NAME on REPORT");
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
        }
        if (to_cli_ss)
            snmp_close(to_cli_ss);
        if (cli_ss)
            snmp_close(cli_ss);
        if (srv_ss)
            snmp_close(srv_ss);
    }

    /*
     * 2d. Sending on a single-session handle after deferred close inside a
     * callback (slp != NULL, slp->session == NULL) must fail cleanly instead
     * of dereferencing slp->session in snmp_sess_async_send_cp().
     */
    {
        netsnmp_session *srv_ss, *cli_ss, *to_cli_ss, *idle_ss;
        netsnmp_pdu *req_pdu, *rsp_pdu;
        struct _t110_close_send_ctx cs_ctx;
        void *sessp;
        int reqid, numfds = 0, block = 1;
        fd_set fdset;
        struct timeval timeout;

        srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
        cli_ss = srv_ss ? netsnmp_callback_open(srv_ss->local_port, NULL, NULL,
                                                NULL) : NULL;
        to_cli_ss = cli_ss ? netsnmp_callback_open(cli_ss->local_port, NULL,
                                                   NULL, NULL) : NULL;
        idle_ss = to_cli_ss ? netsnmp_callback_open(0, NULL, NULL, NULL) : NULL;
        OK(srv_ss != NULL && cli_ss != NULL && to_cli_ss != NULL &&
           idle_ss != NULL,
           "callback sessions opened for deferred/detached close send test");
        if (cli_ss && to_cli_ss && idle_ss) {
            cli_ss->version = T110_CB_VERSION;
            free(cli_ss->community);
            cli_ss->community = (u_char *)strdup("public");
            cli_ss->community_len = 6;
            cli_ss->retries = 0;
            cli_ss->timeout = 500000;
            to_cli_ss->version = T110_CB_VERSION;
            free(to_cli_ss->community);
            to_cli_ss->community = (u_char *)strdup("public");
            to_cli_ss->community_len = 6;

            sessp = snmp_sess_pointer(cli_ss);
            req_pdu = snmp_pdu_create(SNMP_MSG_GET);
            snmp_add_null_var(req_pdu, test_oid, OID_LENGTH(test_oid));
            memset(&cs_ctx, 0, sizeof(cs_ctx));
            cs_ctx.sessp = sessp;
            cs_ctx.idle_ss = idle_ss;
            cs_ctx.idle_sessp = snmp_sess_pointer(idle_ss);
            cs_ctx.send_rc = -1;
            cs_ctx.detached_rc = -1;
            reqid = snmp_sess_async_send(sessp, req_pdu,
                                         t110_close_then_send_cb, &cs_ctx);
            if (!reqid)
                snmp_free_pdu(req_pdu);

            rsp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            rsp_pdu->version = T110_CB_VERSION;
            rsp_pdu->reqid = reqid;
            snmp_add_null_var(rsp_pdu, test_oid, OID_LENGTH(test_oid));
            snmp_send(to_cli_ss, rsp_pdu);

            FD_ZERO(&fdset);
            timerclear(&timeout);
            numfds = 0;
            block = 1;
            snmp_select_info(&numfds, &fdset, &timeout, &block);
            if (block) {
                timeout.tv_sec = 5;
                timeout.tv_usec = 0;
            }
            if (select(numfds, &fdset, NULL, NULL, &timeout) > 0)
                snmp_read(&fdset);
            OK(cs_ctx.cb_calls == 1 && cs_ctx.detached_rc == 0 &&
               cs_ctx.detached_err == SNMPERR_BAD_SESSION &&
               cs_ctx.send_rc == 0 && cs_ctx.err == SNMPERR_BAD_SESSION,
               "snmp_sess_send on detached and deferred-close sessions fails without NULL deref");
            cli_ss = NULL;
            idle_ss = cs_ctx.idle_ss;
        }
        if (idle_ss)
            snmp_close(idle_ss);
        if (to_cli_ss)
            snmp_close(to_cli_ss);
        if (cli_ss)
            snmp_close(cli_ss);
        if (srv_ss)
            snmp_close(srv_ss);
    }
#endif

    /* 3. netsnmp_state_machine_run() positive and error/cleanup paths */
    {
        int ctx = 0;
        netsnmp_state_machine_step cleanup_step = {
            "cleanup_step", 0, t110_step_cleanup, 0, NULL, NULL, 0, NULL
        };
        netsnmp_state_machine_step step2 = {
            "step2_err", 0, t110_step_err, 0, NULL, NULL, 0, NULL
        };
        netsnmp_state_machine_step step1 = {
            "step1_ok", 0, t110_step_ok, 0, &step2, NULL, 0, NULL
        };
        netsnmp_state_machine_input sm_input = {
            "test_machine", 0, &step1, &cleanup_step, NULL, &ctx
        };
        int rc;

#ifndef NETSNMP_USE_ASSERT
        OK(netsnmp_state_machine_run(NULL) == SNMPERR_GENERR,
           "netsnmp_state_machine_run rejects NULL input");
#endif
        rc = netsnmp_state_machine_run(&sm_input);
        OK(rc == SNMPERR_GENERR && ctx == 111,
           "netsnmp_state_machine_run executes steps and runs cleanup step on error");
    }

    snmp_shutdown("T110snmp_client");
