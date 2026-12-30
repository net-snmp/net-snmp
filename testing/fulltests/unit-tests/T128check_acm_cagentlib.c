/* HEADER Testing check_acm() and GETBULK handle_getnext_loop() */

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <errno.h>
#include <limits.h>
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_PROCESS_H
#include <process.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_SYS_UN_H
#include <sys/un.h>
#endif
#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/library/large_fd_set.h>
#include <net-snmp/library/snmptsm.h>
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif
extern int      snmpv3_engineID_probe(struct session_list *slp,
                                      netsnmp_session *in_session);
#if defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE) && \
    defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETADDRENTRY_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETPARAMSENTRY_DATA_MODULE) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)) && \
    defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
#include "notification/snmpNotifyTable_data.h"
#include "target/snmpTargetAddrEntry_data.h"
#include "target/snmpTargetParamsEntry_data.h"
extern int      notifyTable_unregister_all_notifications(int major, int minor,
                                                         void *serverarg,
                                                         void *clientarg);
#endif
extern int      handle_disconnect_packet(int operation,
                                         netsnmp_session *session,
                                         int reqid, netsnmp_pdu *pdu,
                                         void *magic);
#ifdef USING_UCD_SNMP_PROXY_MODULE
#include "ucd-snmp/proxy.h"
extern void     proxy_free_config(void);
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGER_MODULE
#include "disman/event/mteTrigger.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
#include "disman/event/mteTriggerTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
#include "disman/event/mteTriggerBooleanTable.h"
#endif
#ifdef USING_AGENTX_MASTER_MODULE
extern void real_init_master(void);
extern void agentx_register_session(netsnmp_session *session);
extern void agentx_unregister_session(netsnmp_session *session);
extern int close_agentx_session(netsnmp_session *session, int sessid);
extern int agentx_got_response(int operation, netsnmp_session *session,
                               int reqid, netsnmp_pdu *pdu, void *magic);
extern int agentx_master_handler(netsnmp_mib_handler *handler,
                                 netsnmp_handler_registration *reginfo,
                                 netsnmp_agent_request_info *reqinfo,
                                 netsnmp_request_info *requests);
#endif
#ifdef USING_AGENTX_SUBAGENT_MODULE
extern int      subagent_init(void);
extern int      subagent_startup(int majorID, int minorID,
                                 void *serverarg, void *clientarg);
extern int      handle_agentx_packet(int operation, netsnmp_session *session,
                                     int reqid, netsnmp_pdu *pdu, void *magic);
extern netsnmp_session *agentx_callback_sess;
#endif
extern netsnmp_agent_session *agent_delegated_list;

extern int      check_acm(netsnmp_agent_session *asp, u_char type);
extern int      netsnmp_create_subtree_cache(netsnmp_agent_session *asp);
extern int      handle_var_requests(netsnmp_agent_session *asp);
extern int      handle_getnext_loop(netsnmp_agent_session *asp);
extern int      check_delayed_request(netsnmp_agent_session *asp);
extern void     netsnmp_check_delegated_requests(void);
extern int      netsnmp_check_for_delegated(netsnmp_agent_session *asp);
extern int      handle_pdu(netsnmp_agent_session *asp);
extern int      check_getnext_results(netsnmp_agent_session *asp);
extern int      netsnmp_remove_from_delegated(netsnmp_agent_session *asp);
extern int      netsnmp_wrap_up_request(netsnmp_agent_session *asp, int status);
extern int      netsnmp_handle_request(netsnmp_agent_session *asp, int status);
extern int      netsnmp_reassign_requests(netsnmp_agent_session *asp);
extern void     netsnmp_check_outstanding_agent_requests(void);
extern int      netsnmp_check_all_requests_status(netsnmp_agent_session *asp,
                                                  int look_for_specific);
#ifndef NETSNMP_NO_WRITE_SUPPORT
extern netsnmp_agent_session *netsnmp_processing_set;
#endif
static const oid _t128_ser_r1[] = { 1, 3, 6, 1, 99, 98, 12, 1 };
static const oid _t128_ser_r2[] = { 1, 3, 6, 1, 99, 98, 12, 2 };
static int _t128_ser_calls = 0;
static int _t128_ser_req0_ret = SNMP_ERR_NOERROR;
static int _t128_ser_unreg_mode = -1;
static netsnmp_request_info *_t128_ser_clear_req = NULL;

static int
_t128_ser_handler(netsnmp_mib_handler *handler,
                  netsnmp_handler_registration *reginfo,
                  netsnmp_agent_request_info *reqinfo,
                  netsnmp_request_info *requests)
{
    netsnmp_request_info *r;

    (void)handler;
    (void)reginfo;
    for (r = requests; r; r = r->next) {
        _t128_ser_calls++;
        if (_t128_ser_clear_req && r->index == 1) {
            _t128_ser_clear_req->subtree = NULL;
            _t128_ser_clear_req->range_end = NULL;
            if (_t128_ser_req0_ret != SNMP_ERR_NOERROR)
                netsnmp_set_request_error(reqinfo, r, _t128_ser_req0_ret);
            return _t128_ser_req0_ret;
        }
        if (reqinfo->mode == _t128_ser_unreg_mode && r->index == 1) {
            unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t128_ser_r2),
                           OID_LENGTH(_t128_ser_r2));
            if (_t128_ser_req0_ret != SNMP_ERR_NOERROR)
                netsnmp_set_request_error(reqinfo, r, _t128_ser_req0_ret);
            return _t128_ser_req0_ret;
        }
    }
    return SNMP_ERR_NOERROR;
}
static int _t128_sync_next_calls = 0;

static int
_t128_sync_err_handler(netsnmp_mib_handler *handler,
                       netsnmp_handler_registration *reginfo,
                       netsnmp_agent_request_info *reqinfo,
                       netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;
    if (reqinfo && reqinfo->mode == MODE_GET) {
        netsnmp_set_request_error(reqinfo, requests, SNMP_ERR_GENERR);
        return SNMP_ERR_GENERR;
    }
    _t128_sync_next_calls++;
    return SNMP_ERR_NOERROR;
}

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
static int _t128_trap_sink1_sends = 0;
static int _t128_trap_sink2_sends = 0;
static netsnmp_session *_t128_trap_self_sess = NULL;

static int
_t128_trap_self_disconnect_send(netsnmp_transport *t, const void *buf,
                                int size, void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    _t128_trap_sink1_sends++;
    if (_t128_trap_self_sess) {
        handle_disconnect_packet(NETSNMP_CALLBACK_OP_DISCONNECT,
                                 _t128_trap_self_sess, 0, NULL, NULL);
        _t128_trap_self_sess = NULL;
    }
    return size;
}

static int
_t128_trap_sink2_send(netsnmp_transport *t, const void *buf, int size,
                      void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    _t128_trap_sink2_sends++;
    return size;
}
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */
extern void     netsnmp_subtree_join(netsnmp_subtree *root);
extern void     netsnmp_subtree_free(netsnmp_subtree *a);

static int _t128_data_free_count = 0;
static int _t128_cap_send_len = 0;
static int _t128_cap_send_calls = 0;
static u_char _t128_cap_send_buf[4096];

static int
_t128_cap_send(netsnmp_transport *t, const void *buf, int size,
               void **opaque, int *olength)
{
    (void)t;
    (void)opaque;
    (void)olength;
    _t128_cap_send_calls++;
    _t128_cap_send_len = size;
    if (buf && size > 0) {
        size_t copy_len = (size_t)size;

        if (copy_len > sizeof(_t128_cap_send_buf))
            copy_len = sizeof(_t128_cap_send_buf);
        memcpy(_t128_cap_send_buf, buf, copy_len);
    }
    return size;
}

static int
_t128_cap_close(netsnmp_transport *t)
{
    (void)t;
    return 0;
}

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
static void
_t128_close_transport(netsnmp_transport *tr)
{
    if (!tr)
        return;
    if (tr->f_close)
        tr->f_close(tr);
    netsnmp_transport_free(tr);
}

static int
_t128_accept_wait(netsnmp_transport *lis, long timeout_usec)
{
    struct timeval start, now, tv;
    netsnmp_large_fd_set fds;
    int fd = -1;

    if (!lis || !NETSNMP_IS_VALID_SOCKET(lis->sock) || !lis->f_accept)
        return -1;

    netsnmp_get_monotonic_clock(&start);
    netsnmp_large_fd_set_init(&fds, FD_SETSIZE);
    for (;;) {
        long elapsed_us, rem_us;
        int sret;

        netsnmp_get_monotonic_clock(&now);
        elapsed_us = (now.tv_sec - start.tv_sec) * 1000000L +
                     (now.tv_usec - start.tv_usec);
        rem_us = timeout_usec - elapsed_us;
        if (rem_us < 0)
            rem_us = 0;

        NETSNMP_LARGE_FD_ZERO(&fds);
        NETSNMP_LARGE_FD_SET(lis->sock, &fds);
        tv.tv_sec = rem_us / 1000000L;
        tv.tv_usec = rem_us % 1000000L;
        sret = netsnmp_large_fd_set_select(lis->sock + 1, &fds,
                                           NULL, NULL, &tv);
        if (sret > 0) {
            errno = 0;
            fd = lis->f_accept(lis);
            if (fd >= 0)
                break;
            if (errno != EINTR && errno != EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                && errno != EWOULDBLOCK
#endif
                )
                break;
        } else if (sret == 0 || errno != EINTR) {
            break;
        }
        if (rem_us == 0)
            break;
    }
    netsnmp_large_fd_set_cleanup(&fds);
    return fd;
}
#endif /* TCP_DOMAIN && !NO_LISTEN && !WIN32 */

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && !defined(WIN32)
struct _t128_synch_ctx {
    int             disconnect_calls;
    int             dummy_calls;
    int             close_in_cb;
    struct session_list *close_slp;
    snmp_callback   next_cb;
};

static int _t128_synch_resp_cb_calls = 0;

static void
_t128_synch_resp_cb(void)
{
    _t128_synch_resp_cb_calls++;
}

static int
_t128_synch_next_cb(int op, netsnmp_session *sp, int reqid,
                    netsnmp_pdu *pdu, void *magic)
{
    (void)op;
    (void)sp;
    (void)reqid;
    (void)pdu;
    (void)magic;
    return 1;
}

static struct session_list *_t128_poll_close_slp = NULL;
static int _t128_poll_pending_calls = 0;
static int _t128_poll_close_on_pending = 0;
static int _t128_poll_alive_in_pending = 0;

static int
_t128_poll_close_pending(netsnmp_transport *t)
{
    _t128_poll_pending_calls++;
    if (_t128_poll_close_on_pending && _t128_poll_close_slp) {
        snmp_sess_close(_t128_poll_close_slp);
        _t128_poll_alive_in_pending =
            (_t128_poll_close_slp->session != NULL &&
             _t128_poll_close_slp->transport == t);
        return 0;
    }
    return _t128_poll_pending_calls == 1;
}

static int
_t128_synch_orig_cb(int op, netsnmp_session *sp, int reqid,
                    netsnmp_pdu *pdu, void *magic)
{
    struct _t128_synch_ctx *ctx = magic;

    (void)reqid;
    (void)pdu;
    if (op == NETSNMP_CALLBACK_OP_DISCONNECT && ctx) {
        ctx->disconnect_calls++;
        if (ctx->next_cb && sp)
            sp->callback = ctx->next_cb;
        if (ctx->close_slp)
            snmp_sess_close(ctx->close_slp);
        else if (ctx->close_in_cb && sp)
            snmp_close(sp);
    } else if (ctx) {
        ctx->dummy_calls++;
    }
    return 1;
}
#endif /* TCP_DOMAIN && !NO_LISTEN && !DISABLE_SNMPV2C && !WIN32 */

static int
_t128_pos_hook_build(netsnmp_session *sp, netsnmp_pdu *pdu, u_char *buf,
                     size_t *len)
{
    (void)sp;
    (void)pdu;
    if (buf && *len >= 300) {
        memset(buf, 0x30, 300);
        *len = 300;
    }
    return 1;
}

static int
_t128_post_build_close_hook(netsnmp_session *sp, netsnmp_pdu *pdu,
                            u_char *buf, size_t *len)
{
    _t128_pos_hook_build(sp, pdu, buf, len);
    if (sp)
        snmp_close(sp);
    return 1;
}

static int
_t128_err_hook_rbuild(netsnmp_session *sp, netsnmp_pdu *pdu, u_char **buf,
                      size_t *buf_len, size_t *out_len)
{
    (void)pdu;
    (void)buf;
    (void)buf_len;
    *out_len = 700;
    if (sp)
        sp->s_snmp_errno = SNMPERR_GENERR;
    return -1;
}

static int _t128_close_cb_op = -1;

static int
_t128_close_on_err_cb(int op, netsnmp_session *sp, int reqid,
                      netsnmp_pdu *pdu, void *magic)
{
    int *fired = magic;

    (void)reqid;
    (void)pdu;
    _t128_close_cb_op = op;
    if (fired)
        (*fired)++;
    if (sp)
        snmp_close(sp);
    return 1;
}

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
static int _t128_sc_send_ok = -1;
static int _t128_sc_send_err = 0;

static int
_t128_stream_close_send_cb(int op, netsnmp_session *sp, int reqid,
                           netsnmp_pdu *pdu, void *magic)
{
    netsnmp_pdu *p2;

    (void)reqid;
    (void)pdu;
    (void)magic;
    if (op == NETSNMP_CALLBACK_OP_DISCONNECT && sp) {
        p2 = snmp_pdu_create(SNMP_MSG_GET);
        if (p2) {
            p2->version = sp->version;
            _t128_sc_send_ok = snmp_async_send(sp, p2, NULL, NULL);
            _t128_sc_send_err = sp->s_snmp_errno;
            if (_t128_sc_send_ok == 0)
                snmp_free_pdu(p2);
        }
    }
    return 1;
}
#endif

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
static int _t128_tsm_err_logs = 0;

static int
_t128_tsm_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    const struct snmp_log_message *slm = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (slm && slm->msg &&
        strstr(slm->msg, "needed to free transport data") != NULL)
        _t128_tsm_err_logs++;
    return 0;
}
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
static int _t128_mib_40_calls = 0;
#endif
static netsnmp_agent_session *_t128_watch_asp = NULL;
static int _t128_gc_calls = 0;
static int _t128_gc_requests = 0;

static const oid _t128_mut_root[] = { 1, 3, 6, 1, 99, 98, 9 };
static const oid _t128_mut_child[] = { 1, 3, 6, 1, 99, 98, 9, 5 };
static int _t128_mut_action = 0; /* 1 = unregister, 2 = split */
static int _t128_mut_fired = 0;
static int _t128_mut_pdu_freed = 0;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
static int
_t128_mut_send(netsnmp_transport *t, const void *buf, int size,
               void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    return size;
}

static int
_t128_mut_close(netsnmp_transport *t)
{
    (void)t;
    return 0;
}
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

static int
_t128_free_mutate_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_agent_session *asp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!asp || asp != _t128_watch_asp)
        return 0;
    _t128_mut_fired++;
    _t128_mut_pdu_freed = (asp->pdu == NULL);
    if (_t128_mut_action == 1) {
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t128_mut_root),
                       OID_LENGTH(_t128_mut_root));
    } else if (_t128_mut_action == 2) {
        netsnmp_handler_registration *reg_c;

        reg_c = netsnmp_create_handler_registration(
            "t128_mut_c", NULL, _t128_mut_child, OID_LENGTH(_t128_mut_child),
            HANDLER_CAN_RONLY);
        if (reg_c)
            netsnmp_register_handler(reg_c);
    }
    return 0;
}

static int
_t128_gc_handler(netsnmp_mib_handler *handler,
                 netsnmp_handler_registration *reginfo,
                 netsnmp_agent_request_info *reqinfo,
                 netsnmp_request_info *requests)
{
    netsnmp_request_info *r;

    (void)handler;
    (void)reginfo;
    (void)reqinfo;

    _t128_gc_calls++;
    for (r = requests; r; r = r->next)
        _t128_gc_requests++;
    return SNMP_ERR_NOERROR;
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static int _t128_watch_status = -1;
static int _t128_watch_index = -1;

static int
_t128_free_sess_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_agent_session *asp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (asp && asp == _t128_watch_asp) {
        _t128_watch_status = asp->status;
        _t128_watch_index = asp->index;
    }
    return 0;
}

static int
_t128_fail_free_handler(netsnmp_mib_handler *handler,
                        netsnmp_handler_registration *reginfo,
                        netsnmp_agent_request_info *reqinfo,
                        netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_FREE && requests) {
        netsnmp_request_set_error(requests, SNMP_ERR_GENERR);
        return SNMP_ERR_GENERR;
    }
    return SNMP_ERR_NOERROR;
}

#ifndef NETSNMP_DISABLE_SET_SUPPORT
static int
_t128_fail_action_handler(netsnmp_mib_handler *handler,
                          netsnmp_handler_registration *reginfo,
                          netsnmp_agent_request_info *reqinfo,
                          netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_ACTION && requests)
        netsnmp_request_set_error(requests, SNMP_ERR_WRONGVALUE);
    return SNMP_ERR_NOERROR;
}

static int
_t128_delegate_undo_handler(netsnmp_mib_handler *handler,
                            netsnmp_handler_registration *reginfo,
                            netsnmp_agent_request_info *reqinfo,
                            netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_UNDO && requests)
        requests->delegated = REQUEST_IS_DELEGATED;
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_DISABLE_SET_SUPPORT */
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

static void
_t128_data_free(void *ptr)
{
    free(ptr);
    _t128_data_free_count++;
}

static void
_t128_init_single_req(netsnmp_agent_session *asp,
                      netsnmp_variable_list *start,
                      netsnmp_variable_list *vb,
                      int orig_repeat, int repeat)
{
    asp->vbcount = 1;
    asp->requests = calloc(1, sizeof(netsnmp_request_info));
    asp->treecache_len = 1;
    asp->treecache_num = 0;
    asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
    asp->treecache[0].requests_begin = &asp->requests[0];
    asp->requests[0].requestvb_start = start;
    asp->requests[0].requestvb = vb;
    asp->requests[0].orig_repeat = orig_repeat;
    asp->requests[0].repeat = repeat;
}

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM) || \
     defined(USING_AGENTX_MASTER_MODULE) || \
     (defined(USING_AGENTX_SUBAGENT_MODULE) && \
      !defined(NETSNMP_FEATURE_REMOVE_AGENT_CHECK_AND_PROCESS)))
static int
_t128_capture_cb(int op, netsnmp_session *sess, int reqid,
                 netsnmp_pdu *pdu, void *magic)
{
    netsnmp_pdu **out = magic;

    (void)sess;
    (void)reqid;

    if (op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE && pdu && out && !*out)
        *out = snmp_clone_pdu(pdu);
    return 1;
}
#endif

#if defined(USING_AGENTX_SUBAGENT_MODULE) && \
    defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_FEATURE_REMOVE_AGENT_CHECK_AND_PROCESS)
static const oid _t128_sa_root[] = { 1, 3, 6, 1, 99, 95 };

static int
_t128_sa_bulk_handler(netsnmp_mib_handler *handler,
                      netsnmp_handler_registration *reginfo,
                      netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests)
{
    static const char val_str[] = "0123456789abcdefghijklmn";
    netsnmp_request_info *r;

    (void)handler;
    (void)reginfo;

    for (r = requests; r; r = r->next) {
        oid cand[OID_LENGTH(_t128_sa_root) + 2];
        size_t clen = OID_LENGTH(cand);
        int i, found = 0;

        if (reqinfo->mode != MODE_GETNEXT && reqinfo->mode != MODE_GET)
            continue;
        memcpy(cand, _t128_sa_root, sizeof(_t128_sa_root));
        cand[OID_LENGTH(_t128_sa_root) + 1] = 0;
        for (i = 1; i <= 45; i++) {
            int cmp;

            cand[OID_LENGTH(_t128_sa_root)] = (oid)i;
            cmp = snmp_oid_compare(cand, clen, r->requestvb->name,
                                   r->requestvb->name_length);
            if (reqinfo->mode == MODE_GET ? (cmp == 0)
                    : (cmp > 0 || (cmp == 0 && r->inclusive))) {
                snmp_set_var_objid(r->requestvb, cand, clen);
                snmp_set_var_typed_value(r->requestvb, ASN_OCTET_STR,
                                         val_str, sizeof(val_str) - 1);
                found = 1;
                break;
            }
        }
        if (!found) {
            snmp_set_var_typed_value(r->requestvb,
                                     reqinfo->mode == MODE_GET ?
                                     SNMP_NOSUCHINSTANCE : SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        }
    }
    return SNMP_ERR_NOERROR;
}
#endif

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
#if defined(USING_UCD_SNMP_PROXY_MODULE) && defined(NETSNMP_SECMOD_USM)
static int
_t128_drop_cb(int op, netsnmp_session *sess, int reqid,
              netsnmp_pdu *pdu, void *magic)
{
    (void)op;
    (void)sess;
    (void)reqid;
    (void)pdu;
    (void)magic;
    return 1;
}
#endif
#ifdef USING_UCD_SNMP_PROXY_MODULE
static int
_t128_fail_send(netsnmp_transport *t, const void *buf, int size,
                void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)size;
    (void)opaque;
    (void)olength;
    return -1;
}

static int
_t128_fail_close(netsnmp_transport *t)
{
    (void)t;
    return 0;
}

static int
_t128_proxy_split_dummy_handler(netsnmp_mib_handler *handler,
                                netsnmp_handler_registration *reginfo,
                                netsnmp_agent_request_info *reqinfo,
                                netsnmp_request_info *requests)
{
    static const oid oor_oid[] = { 1, 3, 6, 1, 99, 86, 10 };

    (void)handler;
    (void)reginfo;
    (void)reqinfo;

    /*
     * When registered under .1.3.6.1.99.86.5, emit an out-of-range OID at
     * .86.10 so check_getnext_results() clamps with inclusive == 2 onto
     * the following proxy subtree; otherwise leave ASN_NULL.
     */
    if (requests && requests->requestvb &&
        requests->requestvb->name_length >= 7 &&
        requests->requestvb->name[5] == 86 &&
        requests->requestvb->name[6] == 5) {
        snmp_set_var_objid(requests->requestvb, oor_oid, OID_LENGTH(oor_oid));
        snmp_set_var_typed_value(requests->requestvb, ASN_INTEGER,
                                 &requests->index, sizeof(requests->index));
    }
    return SNMP_ERR_NOERROR;
}
#endif

static void
_t128_configure_loopback_session(netsnmp_session *sess, const netsnmp_pdu *pdu)
{
    sess->version = pdu->version;
    if (pdu->version == SNMP_VERSION_3) {
        sess->flags |= SNMP_FLAGS_DONT_PROBE;
        free(sess->securityName);
        sess->securityName = strdup("restricted");
        sess->securityNameLen = sess->securityName ? 10 : 0;
        sess->securityModel = SNMP_SEC_MODEL_USM;
        sess->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else {
        free(sess->community);
        sess->community = (u_char *)strdup("restricted");
        sess->community_len = sess->community ? 10 : 0;
#endif
    }
}

static int
_t128_encode_bulk_response(const netsnmp_pdu *pdu)
{
    static const u_char dummy_engine[] = { 0x80, 0x00, 0x00, 0x01, 0x01 };
    netsnmp_session sess;
    netsnmp_pdu *copy;
    u_char *pktbuf;
    size_t pktbuf_len = 2048;
    size_t offset = 0;
    int rc;

    if (!pdu)
        return 0;
#ifdef NETSNMP_DISABLE_SNMPV2C
#ifdef NETSNMP_SECMOD_USM
    if (pdu->version != SNMP_VERSION_3)
        return 0;
#else
    return 0;
#endif
#elif !defined(NETSNMP_SECMOD_USM)
    if (pdu->version != SNMP_VERSION_2c)
        return 0;
#else
    if (pdu->version != SNMP_VERSION_2c && pdu->version != SNMP_VERSION_3)
        return 0;
#endif

    copy = snmp_clone_pdu(NETSNMP_REMOVE_CONST(netsnmp_pdu *, pdu));
    pktbuf = malloc(pktbuf_len);
    if (!copy || !pktbuf) {
        snmp_free_pdu(copy);
        free(pktbuf);
        return -1;
    }

    if (copy->version == SNMP_VERSION_3) {
        if (!copy->contextName) {
            copy->contextName = strdup("");
            copy->contextNameLen = 0;
        }
        if (copy->securityEngineIDLen == 0) {
            copy->securityEngineID =
                netsnmp_memdup(dummy_engine, sizeof(dummy_engine));
            copy->securityEngineIDLen =
                copy->securityEngineID ? sizeof(dummy_engine) : 0;
        }
    }

    snmp_sess_init(&sess);
    _t128_configure_loopback_session(&sess, copy);
    rc = snmp_build(&pktbuf, &pktbuf_len, &offset, &sess, copy);
    free(sess.community);
    free(sess.securityName);
    free(pktbuf);
    snmp_free_pdu(copy);
    return rc;
}

static netsnmp_pdu *
_t128_run_bulk_session(netsnmp_pdu *pdu, int delayed_err, int wrapup_asp_err)
{
    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
    netsnmp_agent_session *asp;
    netsnmp_pdu *req_copy, *captured = NULL;
    int reqid = 0, i;

    srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
    cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                   NULL, NULL, NULL);
    to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                      NULL, NULL, NULL);
    req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
    if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
        _t128_configure_loopback_session(cli_ss, pdu);
        _t128_configure_loopback_session(to_cli_ss, pdu);
        reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                &captured);
        if (reqid != 0) {
            req_copy = NULL;
            asp = init_agent_snmp_session(to_cli_ss, pdu);
            if (asp) {
                asp->vbcount = count_varbinds(asp->pdu->variables);
                asp->requests = calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                netsnmp_create_subtree_cache(asp);
                asp->mode = asp->pdu->command;
                if (delayed_err != SNMP_ERR_NOERROR) {
                    asp->requests[0].status = delayed_err;
                    asp->requests[0].delegated = 0;
                    asp->pdu->reqid = reqid;
                    check_delayed_request(asp);
                } else if (wrapup_asp_err != SNMP_ERR_NOERROR) {
                    asp->status = wrapup_asp_err;
                    if (asp->pdu->variables)
                        asp->pdu->variables->type = ASN_PRIV_STOP;
                    asp->pdu->reqid = reqid;
                    netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                } else {
                    handle_var_requests(asp);
                    handle_getnext_loop(asp);
                    asp->pdu->reqid = reqid;
                    netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                }

                for (i = 0; i < 4 && !captured; i++) {
                    fd_set fdset;
                    struct timeval tv;
                    int numfds = 0, block = 1;

                    FD_ZERO(&fdset);
                    snmp_select_info(&numfds, &fdset, &tv, &block);
                    tv.tv_sec = 0;
                    tv.tv_usec = 100000;
                    if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
                        snmp_read(&fdset);
                }
            }
        }
    }
    if (req_copy)
        snmp_free_pdu(req_copy);
    if (to_cli_ss)
        snmp_close(to_cli_ss);
    if (cli_ss)
        snmp_close(cli_ss);
    if (srv_ss)
        snmp_close(srv_ss);
    return captured;
}

static netsnmp_pdu *
_t128_run_bulk_wrapup(netsnmp_pdu *pdu)
{
    return _t128_run_bulk_session(pdu, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR);
}
#endif

static int
_oid_has_prefix(const oid *name, size_t namelen,
                const oid *prefix, size_t prefixlen)
{
    return namelen >= prefixlen &&
        snmp_oid_compare(name, prefixlen, prefix, prefixlen) == 0;
}

static int
_t128_acm_callback(int majorID, int minorID, void *serverarg, void *clientarg)
{
    static const oid allow_1[] = { 1, 3, 6, 1, 99, 10 };
    static const oid allow_4[] = { 1, 3, 6, 1, 99, 40 };
    static const oid allow_7[] = { 1, 3, 6, 1, 99, 70 };
    static const oid allow_80[] = { 1, 3, 6, 1, 99, 80 };
    static const oid deny_80_1[] = { 1, 3, 6, 1, 99, 80, 1 };
    static const oid allow_81[] = { 1, 3, 6, 1, 99, 81 };
    static const oid allow_82[] = { 1, 3, 6, 1, 99, 82 };
    static const oid allow_83[] = { 1, 3, 6, 1, 99, 83 };
    static const oid allow_84[] = { 1, 3, 6, 1, 99, 84 };
    static const oid allow_85[] = { 1, 3, 6, 1, 99, 85 };
    static const oid allow_86[] = { 1, 3, 6, 1, 99, 86 };
    static const oid allow_87[] = { 1, 3, 6, 1, 99, 87 };
    static const oid allow_88[] = { 1, 3, 6, 1, 99, 88 };
    static const oid allow_89[] = { 1, 3, 6, 1, 99, 89 };
    struct view_parameters *vp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!vp || !vp->pdu)
        return 0;

    if (vp->pdu->version == SNMP_VERSION_3) {
        if (!vp->pdu->securityName || vp->pdu->securityNameLen != 10 ||
            memcmp(vp->pdu->securityName, "restricted", 10) != 0)
            return 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else if (vp->pdu->version == SNMP_VERSION_2c) {
        if (!vp->pdu->community || vp->pdu->community_len != 10 ||
            memcmp(vp->pdu->community, "restricted", 10) != 0)
            return 0;
#endif
    } else {
        return 0;
    }

    if ((_oid_has_prefix(vp->name, vp->namelen, allow_1,
                         OID_LENGTH(allow_1)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_4,
                         OID_LENGTH(allow_4)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_7,
                         OID_LENGTH(allow_7)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_80,
                         OID_LENGTH(allow_80)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_81,
                         OID_LENGTH(allow_81)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_82,
                         OID_LENGTH(allow_82)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_83,
                         OID_LENGTH(allow_83)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_84,
                         OID_LENGTH(allow_84)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_85,
                         OID_LENGTH(allow_85)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_86,
                         OID_LENGTH(allow_86)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_87,
                         OID_LENGTH(allow_87)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_88,
                         OID_LENGTH(allow_88)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_89,
                         OID_LENGTH(allow_89))) &&
        !_oid_has_prefix(vp->name, vp->namelen, deny_80_1,
                         OID_LENGTH(deny_80_1)))
        vp->errorcode = VACM_SUCCESS;
    else
        vp->errorcode = VACM_NOTINVIEW;

    return 0;
}

#if defined(USING_UCD_SNMP_PROXY_MODULE) && \
    defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
static int
_t128_acm_initial_callback(int majorID, int minorID, void *serverarg,
                           void *clientarg)
{
    struct view_parameters *vp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!vp || !vp->pdu)
        return 0;

    if (vp->pdu->version == SNMP_VERSION_3) {
        if (!vp->pdu->securityName || vp->pdu->securityNameLen != 10 ||
            memcmp(vp->pdu->securityName, "restricted", 10) != 0)
            return 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else if (vp->pdu->version == SNMP_VERSION_2c) {
        if (!vp->pdu->community || vp->pdu->community_len != 10 ||
            memcmp(vp->pdu->community, "restricted", 10) != 0)
            return 0;
#endif
    } else {
        return 0;
    }

    vp->errorcode = VACM_SUCCESS;
    return 0;
}

static void
_t128_pump_agent(netsnmp_pdu **cap)
{
    int step;

    for (step = 0; step < 8 && !*cap; step++) {
        fd_set fdset;
        struct timeval tv;
        int numfds = 0, block = 1;

        FD_ZERO(&fdset);
        snmp_select_info(&numfds, &fdset, &tv, &block);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
            snmp_read(&fdset);
        netsnmp_check_outstanding_agent_requests();
    }
}
#endif

static netsnmp_pdu *
_t128_create_restricted_pdu(int command, int non_repeaters, int max_repetitions)
{
    netsnmp_pdu *pdu = snmp_pdu_create(command);

    if (!pdu)
        return NULL;

    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
    pdu->securityName = strdup("restricted");
    if (!pdu->securityName) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->securityNameLen = 10;
#else
    pdu->version = SNMP_VERSION_2c;
    pdu->community = (u_char *)strdup("restricted");
    if (!pdu->community) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->community_len = 10;
#endif
    return pdu;
}

static netsnmp_pdu *
_t128_create_v3_bulk_pdu(int non_repeaters, int max_repetitions)
{
    netsnmp_pdu *pdu = snmp_pdu_create(SNMP_MSG_GETBULK);

    if (!pdu)
        return NULL;

    pdu->version = SNMP_VERSION_3;
    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
    pdu->securityName = strdup("restricted");
    if (!pdu->securityName) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->securityNameLen = 10;
    return pdu;
}

static netsnmp_pdu *
_t128_create_restricted_bulk_pdu(int non_repeaters, int max_repetitions)
{
    return _t128_create_restricted_pdu(SNMP_MSG_GETBULK, non_repeaters,
                                       max_repetitions);
}

static int
_t128_mib_handler(netsnmp_mib_handler *handler,
                  netsnmp_handler_registration *reginfo,
                  netsnmp_agent_request_info *reqinfo,
                  netsnmp_request_info *requests)
{
    static const oid oid_10_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
    static const oid oid_10_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
    static const oid oid_20_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
    static const oid oid_40_1[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
    static const oid oid_60_1[] = { 1, 3, 6, 1, 99, 60, 1, 0 };
    static const oid oid_80_1[] = { 1, 3, 6, 1, 99, 80, 1, 0 };
    static const oid oid_81_eom[] = { 1, 3, 6, 1, 99, 20, 99, 0 };
    static const oid oid_85_1[] = { 1, 3, 6, 1, 99, 85, 1, 0 };
    static const oid oid_85_2[] = { 1, 3, 6, 1, 99, 85, 2, 0 };
    static const oid oid_85_3[] = { 1, 3, 6, 1, 99, 85, 3, 0 };
    static const oid oid_86_1[] = { 1, 3, 6, 1, 99, 86, 1, 0 };
    static const oid oid_86_2[] = { 1, 3, 6, 1, 99, 86, 2, 0 };
    netsnmp_request_info *req;

    (void)handler;

    if (reqinfo->mode == MODE_GET) {
        for (req = requests; req; req = req->next) {
            if (reginfo->rootoid_len >= 6 && reginfo->rootoid[5] == 10 &&
                snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_10_1, OID_LENGTH(oid_10_1)) == 0) {
                long gval = 11;

                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, gval);
            } else if (reginfo->rootoid_len >= 6 && reginfo->rootoid[5] == 86 &&
                       snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_86_1,
                                        OID_LENGTH(oid_86_1)) == 0) {
                snmp_set_var_typed_value(req->requestvb, SNMP_NOSUCHINSTANCE,
                                         NULL, 0);
            }
        }
        return SNMP_ERR_NOERROR;
    }

    if (reqinfo->mode != MODE_GETNEXT)
        return SNMP_ERR_NOERROR;

    for (req = requests; req; req = req->next) {
        long val;
        const oid *sub = reginfo->rootoid;

        if (reginfo->rootoid_len < 6)
            continue;

        if (sub[5] == 10) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_10_1, OID_LENGTH(oid_10_1)) < 0) {
                val = 11;
                snmp_set_var_objid(req->requestvb, oid_10_1,
                                   OID_LENGTH(oid_10_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_10_2, OID_LENGTH(oid_10_2)) < 0) {
                val = 12;
                snmp_set_var_objid(req->requestvb, oid_10_2,
                                   OID_LENGTH(oid_10_2));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 20) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_20_1, OID_LENGTH(oid_20_1)) < 0) {
                val = 21;
                snmp_set_var_objid(req->requestvb, oid_20_1,
                                   OID_LENGTH(oid_20_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 30 || sub[5] == 50) {
            /* Empty subtree mimicking empty MIB subtree in #1198. */
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 40) {
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
            _t128_mib_40_calls++;
#endif
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_40_1, OID_LENGTH(oid_40_1)) < 0) {
                val = 41;
                snmp_set_var_objid(req->requestvb, oid_40_1,
                                   OID_LENGTH(oid_40_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 60) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_60_1, OID_LENGTH(oid_60_1)) < 0) {
                val = 61;
                snmp_set_var_objid(req->requestvb, oid_60_1,
                                   OID_LENGTH(oid_60_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 70) {
            oid long_70[100];
            size_t i;

            long_70[0] = 1;
            long_70[1] = 3;
            long_70[2] = 6;
            long_70[3] = 1;
            long_70[4] = 99;
            long_70[5] = 70;
            for (i = 6; i < sizeof(long_70) / sizeof(long_70[0]); i++)
                long_70[i] = (oid)(i + 1);
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 long_70,
                                 sizeof(long_70) / sizeof(long_70[0])) < 0) {
                val = 70;
                snmp_set_var_objid(req->requestvb, long_70,
                                   sizeof(long_70) / sizeof(long_70[0]));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 80) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_80_1, OID_LENGTH(oid_80_1)) < 0) {
                val = 80;
                snmp_set_var_objid(req->requestvb, oid_80_1,
                                   OID_LENGTH(oid_80_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 81) {
            snmp_set_var_objid(req->requestvb, oid_81_eom,
                               OID_LENGTH(oid_81_eom));
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 82) {
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 85) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_85_1, OID_LENGTH(oid_85_1)) < 0) {
                static const char s16[] = "0123456789abcdef";

                snmp_set_var_objid(req->requestvb, oid_85_1,
                                   OID_LENGTH(oid_85_1));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         s16, sizeof(s16) - 1);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_85_2,
                                        OID_LENGTH(oid_85_2)) < 0) {
                static const char s68[] =
                    "0123456789abcdef0123456789abcdef"
                    "0123456789abcdef0123456789abcdef0123";

                snmp_set_var_objid(req->requestvb, oid_85_2,
                                   OID_LENGTH(oid_85_2));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         s68, sizeof(s68) - 1);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_85_3,
                                        OID_LENGTH(oid_85_3)) < 0) {
                char big[500];

                memset(big, 'A', sizeof(big));
                snmp_set_var_objid(req->requestvb, oid_85_3,
                                   OID_LENGTH(oid_85_3));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         big, sizeof(big));
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 86) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_86_2, OID_LENGTH(oid_86_2)) < 0) {
                val = 86;
                snmp_set_var_objid(req->requestvb, oid_86_2,
                                   OID_LENGTH(oid_86_2));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 87) {
            return SNMP_ERR_GENERR;
        } else if (sub[5] == 89) {
            req->delegated = REQUEST_IS_DELEGATED;
        } else if (sub[5] == 88) {
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        }
    }

    return SNMP_ERR_NOERROR;
}

static void
_fill_long_oid(oid *dst, size_t *len_out, oid group_subid)
{
    size_t i;

    dst[0] = 1;
    dst[1] = 3;
    dst[2] = 6;
    dst[3] = 1;
    dst[4] = 99;
    dst[5] = group_subid;
    for (i = 6; i < MAX_OID_LEN + 6; i++)
        dst[i] = (oid)(i + 100);
    *len_out = MAX_OID_LEN + 6;
}


static const oid _t128_batch_range_end[] = { 1, 3, 6, 1, 99, 99 };

static netsnmp_agent_session *
_t128_init_delegated_batch(const oid *o1, size_t l1,
                           const oid *o2, size_t l2,
                           int mode, long transid)
{
    netsnmp_pdu *pdu;
    netsnmp_agent_session *asp;
    int msg_type = (mode == MODE_GETBULK) ? SNMP_MSG_GETBULK : SNMP_MSG_GET;

    pdu = snmp_pdu_create(msg_type);
    if (!pdu)
        return NULL;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
#else
    pdu->version = SNMP_VERSION_2c;
#endif
    snmp_pdu_add_variable(pdu, o1, l1, ASN_NULL, NULL, 0);
    if (mode == MODE_GETBULK) {
        pdu->non_repeaters = 0;
        pdu->max_repetitions = 2;
        snmp_pdu_add_variable(pdu, NULL, 0, ASN_NULL, NULL, 0);
    }
    if (o2) {
        snmp_pdu_add_variable(pdu, o2, l2, ASN_NULL, NULL, 0);
        if (mode == MODE_GETBULK)
            snmp_pdu_add_variable(pdu, NULL, 0, ASN_NULL, NULL, 0);
    }

    asp = init_agent_snmp_session(NULL, pdu);
    snmp_free_pdu(pdu);
    if (!asp)
        return NULL;

    asp->pdu->transid = transid;
    asp->reqinfo->asp = asp;
    asp->reqinfo->mode = mode;
    asp->vbcount = o2 ? 2 : 1;
    asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
    if (!asp->requests) {
        free_agent_snmp_session(asp);
        return NULL;
    }

    asp->requests[0].index = 1;
    asp->requests[0].requestvb = asp->pdu->variables;
    asp->requests[0].requestvb_start = asp->pdu->variables;
    asp->requests[0].agent_req_info = asp->reqinfo;
    asp->requests[0].delegated = REQUEST_IS_DELEGATED;
    asp->requests[0].range_end =
        NETSNMP_REMOVE_CONST(oid *, _t128_batch_range_end);
    asp->requests[0].range_end_len = OID_LENGTH(_t128_batch_range_end);
    if (mode == MODE_GETBULK) {
        asp->requests[0].orig_repeat = 1;
        asp->requests[0].repeat = 1;
    }
    if (asp->vbcount > 1) {
        netsnmp_variable_list *vb2 = (mode == MODE_GETBULK) ?
            asp->pdu->variables->next_variable->next_variable :
            asp->pdu->variables->next_variable;

        asp->requests[0].next = &asp->requests[1];
        asp->requests[1].prev = &asp->requests[0];
        asp->requests[1].index = 2;
        asp->requests[1].requestvb = vb2;
        asp->requests[1].requestvb_start = vb2;
        asp->requests[1].agent_req_info = asp->reqinfo;
        asp->requests[1].delegated = REQUEST_IS_DELEGATED;
        asp->requests[1].range_end =
            NETSNMP_REMOVE_CONST(oid *, _t128_batch_range_end);
        asp->requests[1].range_end_len = OID_LENGTH(_t128_batch_range_end);
        if (mode == MODE_GETBULK) {
            asp->requests[1].orig_repeat = 1;
            asp->requests[1].repeat = 1;
        }
    }

    asp->next = agent_delegated_list;
    agent_delegated_list = asp;
    return asp;
}

int
test_main(void)
{
    int cb_rc;

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T128check_acm");
    init_snmp("T128check_acm");

    cb_rc = snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_ACM_CHECK,
                                   _t128_acm_callback, NULL);
    OK(cb_rc == SNMPERR_SUCCESS, "registered test ACM check callback");

    /*
     * 1. check_acm() GETBULK slot, repeat, compaction, and endOfMibView tests.
     */
    {
        static const oid ok_oid_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid ok_oid_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid deny_oid_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
        static const oid deny_oid_2[] = { 1, 3, 6, 1, 99, 30, 1, 0 };
        oid long_deny_oid[MAX_OID_LEN + 6];
        oid long_ok_oid[MAX_OID_LEN + 6];
        size_t long_deny_len, long_ok_len;
        char long_str[60];
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        netsnmp_variable_list *r1_0, *r1_1, *r1_2, *r2_0;
        long val = 100;
        int ret;

        _fill_long_oid(long_deny_oid, &long_deny_len, 20);
        _fill_long_oid(long_ok_oid, &long_ok_len, 10);
        memset(long_str, 'x', sizeof(long_str) - 1);
        long_str[sizeof(long_str) - 1] = '\0';

        /* 1a. Denied last slot must leave repeat == 0 and requestvb == r1_2 */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1a");
        r1_0 = snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_1 = snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1a");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                deny_oid_1, OID_LENGTH(deny_oid_1)) == 0 &&
               r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm keeps repeat == 0 when last slot is denied");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1b. Compaction with heap-allocated OIDs and >40-byte strings must
         *     not leak memory and must preserve list linkage and repeat count.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1b");
        r1_0 = snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_1 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1b");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && asp->requests[0].repeat == 1 &&
               asp->requests[0].requestvb == r1_1 &&
               r1_0->type == ASN_OCTET_STR &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                long_ok_oid, long_ok_len) == 0 &&
               r1_0->val_len == strlen(long_str) &&
               r1_1->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                deny_oid_2, OID_LENGTH(deny_oid_2)) == 0 &&
               r1_2->type == ASN_NULL && r1_2->name_length == 0 &&
               r1_0->next_variable == r1_1 && r1_1->next_variable == r1_2 &&
               r1_2->next_variable == r2_0 && r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm compacts accepted heap varbinds and resets tail");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1c. SNMP_ENDOFMIBVIEW on a denied OID must be skipped by check_acm().
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1c");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1c");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 1;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && r1_0->type == SNMP_ENDOFMIBVIEW &&
               asp->requests[0].repeat == 1,
               "check_acm skips SNMP_ENDOFMIBVIEW varbinds");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1d. [accept, deny, accept] sequence compacts trailing accepted slot
         *     into the hole and resumes after the furthest processed OID.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1d");
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1d");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm compacts [accept, deny, accept] and sets repeat=0");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1e. Single-varbind (orig_repeat == 0) SNMPv3 GETBULK check_acm().
         */
        pdu = _t128_create_v3_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated SNMPv3 PDU for check_acm test 1e");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1e");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 0;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY &&
               asp->requests[0].repeat == 0,
               "check_acm rejects denied orig_repeat == 0 under SNMPv3");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1f. SNMP_NOSUCHOBJECT and SNMP_NOSUCHINSTANCE on excluded OIDs must
         *     still be checked against VACM (never skipped like endOfMibView).
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated PDU for check_acm test 1f");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHOBJECT, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t128_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHOBJECT varbind");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHINSTANCE, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t128_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHINSTANCE varbind");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1g. GET/SET check_acm(..., SNMP_NOSUCHOBJECT), NULL/RETRY skipping,
         *     and requestvb_start == NULL fallback with orig_repeat > 0.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        if (pdu) {
            pdu->command = SNMP_MSG_GET;
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                  ASN_NULL, NULL, 0);
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_PRIV_RETRY, NULL, 0);
        }
        asp = pdu ? init_agent_snmp_session(NULL, pdu) : NULL;
        if (asp) {
            asp->requests = calloc(3, sizeof(netsnmp_request_info));
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            if (asp->requests && asp->treecache) {
                r1_0 = asp->pdu->variables;
                r1_1 = r1_0->next_variable;
                r1_2 = r1_1->next_variable;

                asp->vbcount = 3;
                asp->treecache_len = 1;
                asp->treecache_num = 0;
                asp->treecache[0].requests_begin = &asp->requests[0];
                asp->requests[0].next = &asp->requests[1];
                asp->requests[1].next = &asp->requests[2];
                asp->requests[0].requestvb_start = NULL;
                asp->requests[0].requestvb = r1_0;
                asp->requests[0].orig_repeat = 2;
                asp->requests[0].inclusive = 1;
                asp->requests[1].requestvb = r1_1;
                asp->requests[2].requestvb = r1_2;

                ret = check_acm(asp, SNMP_NOSUCHOBJECT);
                OK(ret == 1 && r1_0->type == SNMP_NOSUCHOBJECT &&
                   asp->requests[0].inclusive == 1 &&
                   r1_1->type == ASN_NULL && r1_2->type == ASN_PRIV_RETRY,
                   "check_acm handles GET/SET SNMP_NOSUCHOBJECT, NULL/RETRY, "
                   "and NULL requestvb_start");
            } else {
                OK(0, "allocated GET/SET check_acm test structures");
            }
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1h. All-denied [deny, deny, deny] and all-accepted [accept, accept].
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 3 && asp->requests[0].repeat == 2 &&
               asp->requests[0].requestvb == r1_0 &&
               r1_0->type == ASN_PRIV_RETRY &&
               r1_1->type == ASN_NULL && r1_2->type == ASN_NULL,
               "check_acm handles [deny, deny, deny] without losing repeat");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        pdu = _t128_create_restricted_bulk_pdu(0, 2);
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            _t128_init_single_req(asp, r1_0, r1_1, 1, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && asp->requests[0].repeat == 0 &&
               r1_0->type == ASN_INTEGER && r1_1->type == ASN_INTEGER,
               "check_acm preserves [accept, accept] unchanged");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1i. Cleared trailing slots must immediately free heap OID, heap
         *     value, and data/dataFreeHook inside check_acm().
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                              ASN_OCTET_STR, long_str, strlen(long_str));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str,
                                     strlen(long_str));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r1_2->data = malloc(16);
            r1_2->dataFreeHook = _t128_data_free;
            _t128_data_free_count = 0;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            /*
             * Mark slot 2 denied too so slot 2 is cleared as a trailing slot
             * after slot 1 compacts into slot 0 and retry moves to slot 1.
             */
            snmp_set_var_objid(r1_2, long_deny_oid, long_deny_len);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && _t128_data_free_count == 1 &&
               r1_2->type == ASN_NULL && r1_2->name == r1_2->name_loc &&
               r1_2->name_length == 0 && r1_2->val.string == r1_2->buf &&
               r1_2->data == NULL && r1_2->dataFreeHook == NULL,
               "_reset_bulk_varbind frees heap buffers and dataFreeHook");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1k. Denied retry slots (both single-varbind and compacted write_vb)
         *     must free and clear varbind data/dataFreeHook.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 1);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_0->data = malloc(16);
            r1_0->dataFreeHook = _t128_data_free;
            _t128_data_free_count = 0;
            _t128_init_single_req(asp, r1_0, r1_0, 0, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && _t128_data_free_count == 1 &&
               r1_0->type == ASN_PRIV_RETRY &&
               r1_0->data == NULL && r1_0->dataFreeHook == NULL,
               "check_acm clears dataFreeHook on single-varbind retry");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        pdu = _t128_create_restricted_bulk_pdu(0, 2);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_0->data = malloc(16);
            r1_0->dataFreeHook = _t128_data_free;
            r1_1->data = malloc(16);
            r1_1->dataFreeHook = _t128_data_free;
            _t128_data_free_count = 0;
            _t128_init_single_req(asp, r1_0, r1_1, 1, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && _t128_data_free_count == 2 &&
               r1_0->type == ASN_INTEGER && r1_0->data == NULL &&
               r1_1->type == ASN_PRIV_RETRY &&
               r1_1->data == NULL && r1_1->dataFreeHook == NULL,
               "check_acm clears dataFreeHook on compacted retry write_vb");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        /*
         * 1j. Multi-slot compaction sequences [deny, accept, accept] and
         *     [accept, deny, deny, accept] must resume from the furthest
         *     processed OID rather than overwritten or skipped slots.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm [deny, accept, accept] resumes after last accept");
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);

        {
            static const oid ok_oid_3[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
            netsnmp_variable_list *r1_3;

            pdu = _t128_create_restricted_bulk_pdu(0, 4);
            snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, ok_oid_3, OID_LENGTH(ok_oid_3),
                                  ASN_INTEGER, &val, sizeof(val));
            asp = init_agent_snmp_session(NULL, pdu);
            if (asp) {
                r1_0 = asp->pdu->variables;
                r1_1 = r1_0->next_variable;
                r1_2 = r1_1->next_variable;
                r1_3 = r1_2->next_variable;
                _t128_init_single_req(asp, r1_0, r1_3, 3, 0);

                ret = check_acm(asp, ASN_PRIV_RETRY);
                OK(ret == 2 && asp->requests[0].repeat == 1 &&
                   asp->requests[0].requestvb == r1_2 &&
                   r1_0->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_0->name, r1_0->name_length,
                                    ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
                   r1_1->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_1->name, r1_1->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_2->type == ASN_PRIV_RETRY &&
                   snmp_oid_compare(r1_2->name, r1_2->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_3->type == ASN_NULL && r1_3->name_length == 0,
                   "check_acm [accept, deny, deny, accept] resumes "
                   "after last accept");
                free_agent_snmp_session(asp);
            } else {
                OK(0, "setup failed");
            }
            snmp_free_pdu(pdu);
        }

        /*
         * 1l. [deny, accept, long_deny] with
         *     resume_vb->name_length > MAX_OID_LEN
         *     must heap-allocate the copied resume OID on write_vb without
         *     truncation or dangling name pointers.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t128_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OKF(ret == 2 && asp->requests[0].repeat == 1 &&
                asp->requests[0].requestvb == r1_1 &&
                r1_0->type == ASN_INTEGER &&
                snmp_oid_compare(r1_0->name, r1_0->name_length,
                                 ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
                r1_1->type == ASN_PRIV_RETRY &&
                r1_1->name != r1_1->name_loc &&
                r1_1->name_length == long_deny_len &&
                snmp_oid_compare(r1_1->name, r1_1->name_length,
                                 long_deny_oid, long_deny_len) == 0,
                ("check_acm copies long resume_vb OID (%lu) to write_vb "
                 "(ret=%d rep=%d len=%lu)",
                 (unsigned long)long_deny_len, ret, asp->requests[0].repeat,
                 (unsigned long)r1_1->name_length));
            free_agent_snmp_session(asp);
        } else {
            OK(0, "setup failed");
        }
        snmp_free_pdu(pdu);
    }

    /*
     * 2. End-to-end handle_getnext_loop() with two GETBULK repeaters, denied
     *    middle subtree, and empty subtree between allowed subtrees.
     */
    {
        static const oid root_10[] = { 1, 3, 6, 1, 99, 10 };
        static const oid root_20[] = { 1, 3, 6, 1, 99, 20 };
        static const oid root_30[] = { 1, 3, 6, 1, 99, 30 };
        static const oid root_40[] = { 1, 3, 6, 1, 99, 40 };
        static const oid start_r2[] = { 1, 3, 6, 1, 99, 50 };
        static const oid root_60[] = { 1, 3, 6, 1, 99, 60 };
        static const oid exp_0[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid exp_1[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid exp_2[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
        netsnmp_handler_registration *reg10, *reg20, *reg30, *reg40, *reg50;
        netsnmp_handler_registration *reg60;
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        int status;

        reg10 = netsnmp_create_handler_registration("t128_10",
                                                  _t128_mib_handler,
                                                  root_10,
                                                  OID_LENGTH(root_10),
                                                  HANDLER_CAN_RONLY);
        reg20 = netsnmp_create_handler_registration("t128_20",
                                                  _t128_mib_handler,
                                                  root_20,
                                                  OID_LENGTH(root_20),
                                                  HANDLER_CAN_RONLY);
        reg30 = netsnmp_create_handler_registration("t128_30",
                                                  _t128_mib_handler,
                                                  root_30,
                                                  OID_LENGTH(root_30),
                                                  HANDLER_CAN_RONLY);
        reg40 = netsnmp_create_handler_registration("t128_40",
                                                  _t128_mib_handler,
                                                  root_40,
                                                  OID_LENGTH(root_40),
                                                  HANDLER_CAN_RONLY);
        reg50 = netsnmp_create_handler_registration("t128_50",
                                                  _t128_mib_handler,
                                                  start_r2,
                                                  OID_LENGTH(start_r2),
                                                  HANDLER_CAN_RONLY);
        reg60 = netsnmp_create_handler_registration("t128_60",
                                                  _t128_mib_handler,
                                                  root_60,
                                                  OID_LENGTH(root_60),
                                                  HANDLER_CAN_RONLY);
        OK(netsnmp_register_handler(reg10) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg20) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg30) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg40) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg50) == MIB_REGISTERED_OK,
           "registered mock subtrees for end-to-end GETBULK loop");

        /*
         * 2a. Two repeaters (Cr=3): repeater 1 skips denied .20 and empty .30
         *     without touching repeater 2's endOfMibView slot.
         */
        pdu = _t128_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR, "initial handle_var_requests ok");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR, "handle_getnext_loop terminated ok");

            OKF(asp->requests[0].requestvb_start == asp->bulkcache[0],
                ("GETBULK loop preserves requestvb_start (%p == %p)",
                 (const void *)asp->requests[0].requestvb_start,
                 (const void *)asp->bulkcache[0]));
            OKF(asp->requests[0].repeat == 0,
                ("GETBULK loop ends with repeat == 0 (got %d)",
                 asp->requests[0].repeat));
            OKF(asp->bulkcache[0]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[0]->name,
                                 asp->bulkcache[0]->name_length,
                                 exp_0, OID_LENGTH(exp_0)) == 0,
                ("slot 0 returned .99.10.1.0 (type %d)",
                 asp->bulkcache[0]->type));
            OKF(asp->bulkcache[1]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[1]->name,
                                 asp->bulkcache[1]->name_length,
                                 exp_1, OID_LENGTH(exp_1)) == 0,
                ("slot 1 returned .99.10.2.0 (type %d)",
                 asp->bulkcache[1]->type));
            OKF(asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0,
                ("slot 2 skipped denied .20 and empty .30 to reach .99.40.1.0 "
                 "(type %d)", asp->bulkcache[2]->type));
            OKF(asp->requests[1].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW &&
                snmp_oid_compare(asp->bulkcache[3]->name,
                                 asp->bulkcache[3]->name_length,
                                 start_r2, OID_LENGTH(start_r2)) == 0,
                ("second repeater slot 0 stays endOfMibView at .99.50 "
                 "(type %d)", asp->bulkcache[3]->type));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 2b. Mixed non-repeaters = 1 (Cn=1, starting on excluded .20) plus
         *     two repeaters (Cr=3).
         */
        pdu = _t128_create_restricted_bulk_pdu(1, 3);
        OK(pdu != NULL, "allocated mixed PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for mixed GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded for mixed PDU");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR,
               "initial handle_var_requests ok for mixed PDU");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR,
               "handle_getnext_loop terminated ok for mixed PDU");

            OKF(asp->requests[0].orig_repeat == 0 &&
                asp->requests[0].repeat == 0 &&
                asp->requests[0].requestvb->type == ASN_INTEGER &&
                snmp_oid_compare(asp->requests[0].requestvb->name,
                                 asp->requests[0].requestvb->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[1].requestvb_start == asp->bulkcache[0] &&
                asp->requests[1].repeat == 0 &&
                asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[2].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW,
                ("mixed Cn=1 Cr=3 GETBULK resolves non-repeater and preserves "
                 "repeater bounds"));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
        OK(netsnmp_register_handler(reg60) == MIB_REGISTERED_OK,
           "registered excluded tail subtree .99.60 for reorder tests");

        /*
         * 2c. _reorder_getbulk() via netsnmp_wrap_up_request(): Cn=2 Cr=2
         *     where non-repeater 1 traverses excluded .99.60.1.0 before
         *     hitting endOfMibView and repeater i=0 hits endOfMibView.
         */
        {
            netsnmp_pdu *captured = NULL;

            pdu = _t128_create_restricted_bulk_pdu(2, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && count_varbinds(captured->variables) == 6,
               "captured reordered Cn=2 Cr=2 response");
            if (captured && count_varbinds(captured->variables) == 6) {
                netsnmp_variable_list *v0 = captured->variables;
                netsnmp_variable_list *v1 = v0->next_variable;
                netsnmp_variable_list *v2 = v1->next_variable;
                netsnmp_variable_list *v3 = v2->next_variable;
                netsnmp_variable_list *v4 = v3->next_variable;
                netsnmp_variable_list *v5 = v4->next_variable;

                OK(v0->type == ASN_INTEGER &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    root_60, OID_LENGTH(root_60)) == 0 &&
                   v2->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v3->type == ASN_INTEGER &&
                   snmp_oid_compare(v3->name, v3->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v4->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v4->name, v4->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v5->type == ASN_INTEGER &&
                   snmp_oid_compare(v5->name, v5->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0,
                   "_reorder_getbulk restores Cn=2 non-repeater and i=0 "
                   "endOfMibView OIDs without truncating row 1");
            }
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2d. _reorder_getbulk() with r == 0 (Cn=1, 1 varbind) restores
             *     the non-repeater orig_pdu OID instead of excluded .99.60.1.0.
             */
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(1, 1);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && captured->variables &&
               captured->variables->type == SNMP_ENDOFMIBVIEW &&
               snmp_oid_compare(captured->variables->name,
                                captured->variables->name_length,
                                root_60, OID_LENGTH(root_60)) == 0,
               "_reorder_getbulk restores non-repeater endOfMibView OID "
               "when r == 0");
            if (captured)
                snmp_free_pdu(captured);
            /* errstat > vbcount clamps cleanly to r == 0. */
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(100, 1);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && captured->variables &&
               captured->variables->type == SNMP_ENDOFMIBVIEW &&
               snmp_oid_compare(captured->variables->name,
                                captured->variables->name_length,
                                root_60, OID_LENGTH(root_60)) == 0,
               "_reorder_getbulk clamps errstat > vbcount cleanly");
            if (captured)
                snmp_free_pdu(captured);

            /* Direct wrap-up with negative errstat clamps n to 0. */
            {
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                int reqid = 0, step;

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(
                    srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t128_create_restricted_bulk_pdu(0, 1);
                if (pdu)
                    snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                          ASN_NULL, NULL, 0);
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t128_configure_loopback_session(cli_ss, pdu);
                    _t128_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            asp->vbcount = 1;
                            asp->requests = calloc(
                                1, sizeof(netsnmp_request_info));
                            asp->bulkcache = calloc(
                                1, sizeof(*asp->bulkcache));
                            if (asp->requests && asp->bulkcache &&
                                asp->pdu->variables) {
                                asp->requests[0].requestvb =
                                    asp->pdu->variables;
                                asp->bulkcache[0] = asp->pdu->variables;
                                asp->pdu->variables->type = ASN_NULL;
                                asp->pdu->errstat = -1;
                                asp->mode = asp->pdu->command;
                                asp->pdu->reqid = reqid;
                                netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                                for (step = 0; step < 4 && !captured; step++) {
                                    fd_set fdset;
                                    struct timeval tv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            } else {
                                free_agent_snmp_session(asp);
                            }
                        }
                    }
                }
                OK(captured != NULL && captured->variables &&
                   captured->variables->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(captured->variables->name,
                                    captured->variables->name_length,
                                    root_60, OID_LENGTH(root_60)) == 0,
                   "_reorder_getbulk clamps negative errstat cleanly");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
            }

            /*
             * 2e-2g. msgMaxSize truncation on GETBULK must normalize earlier
             *        ASN_PRIV_RETRY and ASN_NULL (name_length > 0) entries to
             *        endOfMibView with orig_pdu OIDs without leaving detached
             *        repeaters leaked.
             */
            {
                static const oid root_70[] = { 1, 3, 6, 1, 99, 70 };
                static const oid root_80[] = { 1, 3, 6, 1, 99, 80 };
                static const oid deny_80[] = { 1, 3, 6, 1, 99, 80, 1, 0 };
                static const oid root_81[] = { 1, 3, 6, 1, 99, 81 };
                static const oid eom_81[] = { 1, 3, 6, 1, 99, 20, 99, 0 };
                netsnmp_handler_registration *reg70, *reg80, *reg81;

                reg70 = netsnmp_create_handler_registration("t128_70",
                                                            _t128_mib_handler,
                                                            root_70,
                                                            OID_LENGTH(root_70),
                                                            HANDLER_CAN_RONLY);
                reg80 = netsnmp_create_handler_registration("t128_80",
                                                            _t128_mib_handler,
                                                            root_80,
                                                            OID_LENGTH(root_80),
                                                            HANDLER_CAN_RONLY);
                reg81 = netsnmp_create_handler_registration("t128_81",
                                                            _t128_mib_handler,
                                                            root_81,
                                                            OID_LENGTH(root_81),
                                                            HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg70) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg80) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg81) == MIB_REGISTERED_OK,
                   "registered .99.70-.99.81 subtrees for msgMaxSize tests");

                /* 2e: ASN_PRIV_RETRY before ASN_PRIV_STOP */
                {
                    int enc;
                    unsigned int reqvars_diff = 2;
#ifndef NETSNMP_FEATURE_REMOVE_STATISTICS
                    uint32_t reqvars_before, reqvars_after;
#endif

                    captured = NULL;
#ifndef NETSNMP_FEATURE_REMOVE_STATISTICS
                    reqvars_before =
                        snmp_get_statistic(STAT_SNMPINTOTALREQVARS);
#endif
                    pdu = _t128_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_80, OID_LENGTH(root_80),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
#ifndef NETSNMP_FEATURE_REMOVE_STATISTICS
                    reqvars_after =
                        snmp_get_statistic(STAT_SNMPINTOTALREQVARS);
                    reqvars_diff =
                        (unsigned int)(reqvars_after - reqvars_before);
#endif
                    enc = _t128_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable &&
                        captured->variables->next_variable->next_variable ==
                            NULL &&
                        captured->variables->type == ASN_INTEGER &&
                        snmp_oid_compare(captured->variables->name,
                                         captured->variables->name_length,
                                         exp_0, OID_LENGTH(exp_0)) == 0 &&
                        captured->variables->next_variable->type ==
                        SNMP_ENDOFMIBVIEW &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            deny_80, OID_LENGTH(deny_80)) != 0 &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            root_80, OID_LENGTH(root_80)) == 0 &&
                        reqvars_diff == 2 && enc == 0,
                        ("msgMaxSize converts ASN_PRIV_RETRY to endOfMibView "
                         "and strips ASN_PRIV_STOP "
                         "(cap=%p err=%ld v0t=%d v1t=%d cnt=%d dstat=%u "
                         "enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables) ?
                         captured->variables->type : -1,
                         (captured && captured->variables &&
                          captured->variables->next_variable) ?
                         captured->variables->next_variable->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         reqvars_diff, enc));
#ifdef USING_AGENTX_MASTER_MODULE
                    if (captured) {
                        netsnmp_session ax_s;
                        netsnmp_pdu *ax_pdu = snmp_clone_pdu(captured);
                        u_char *ax_buf = NULL;
                        size_t ax_blen = 0, ax_olen = 0;
                        int ax_rc = 0;

                        snmp_sess_init(&ax_s);
                        ax_s.version = AGENTX_VERSION_1;
                        if (ax_pdu) {
                            ax_pdu->version = AGENTX_VERSION_1;
                            ax_pdu->command = AGENTX_MSG_RESPONSE;
                            ax_rc = agentx_realloc_build(&ax_s, ax_pdu,
                                                         &ax_buf, &ax_blen,
                                                         &ax_olen);
                            snmp_free_pdu(ax_pdu);
                        }
                        OKF(ax_rc == 0 && ax_olen > 0,
                            ("agentx_realloc_build encodes truncated GETBULK "
                             "without ASN_PRIV_STOP (rc=%d len=%lu)",
                             ax_rc, (unsigned long)ax_olen));
                        free(ax_buf);
                    }
#endif /* USING_AGENTX_MASTER_MODULE */
                    if (captured)
                        snmp_free_pdu(captured);
                }

                /* 2f: ASN_NULL (from SNMP_ENDOFMIBVIEW w/ excluded OID) */
                {
                    int enc;

                    captured = NULL;
                    pdu = _t128_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_81, OID_LENGTH(root_81),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    enc = _t128_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable &&
                        captured->variables->next_variable->next_variable ==
                            NULL &&
                        captured->variables->next_variable->type ==
                        SNMP_ENDOFMIBVIEW &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            eom_81, OID_LENGTH(eom_81)) != 0 &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            root_81, OID_LENGTH(root_81)) == 0 && enc == 0,
                        ("msgMaxSize suppresses excluded ASN_NULL OID leak "
                         "(cap=%p err=%ld v1t=%d cnt=%d enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables &&
                          captured->variables->next_variable) ?
                         captured->variables->next_variable->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         enc));
                    if (captured)
                        snmp_free_pdu(captured);
                }

                /* 2g: Truncation at bulkcache[0] after Cn=1 does not leak */
                {
                    int enc;

                    captured = NULL;
                    pdu = _t128_create_restricted_bulk_pdu(1, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    enc = _t128_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable == NULL &&
                        captured->variables->type == ASN_INTEGER &&
                        snmp_oid_compare(captured->variables->name,
                                         captured->variables->name_length,
                                         exp_0, OID_LENGTH(exp_0)) == 0 &&
                        enc == 0,
                        ("msgMaxSize truncation after non-repeater clean "
                         "(cap=%p err=%ld v0t=%d cnt=%d enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables) ?
                         captured->variables->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         enc));
                    if (captured)
                        snmp_free_pdu(captured);
                }

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_70),
                               OID_LENGTH(root_70));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_80),
                               OID_LENGTH(root_80));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_81),
                               OID_LENGTH(root_81));
            }

            /*
             * 2h. check_delayed_request() with SNMP_ERR_GENERR must not walk
             *     into subsequent subtrees, and netsnmp_wrap_up_request() must
             *     honor non-zero asp->status even when status == 0.
             */
            _t128_mib_40_calls = 0;
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(0, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_session(pdu, SNMP_ERR_GENERR,
                                                  SNMP_ERR_NOERROR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                _t128_mib_40_calls == 0 &&
                captured->variables &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("check_delayed_request aborts walk on SNMP_ERR_GENERR "
                 "(cap=%p err=%ld calls=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1, _t128_mib_40_calls));
            if (captured)
                snmp_free_pdu(captured);

            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(0, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_session(pdu, SNMP_ERR_NOERROR,
                                                  SNMP_ERR_GENERR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                captured->variables &&
                captured->variables->type == ASN_NULL &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("netsnmp_wrap_up_request uses orig_pdu on bad asp->status "
                 "(cap=%p err=%ld type=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1,
                 (captured && captured->variables) ?
                 captured->variables->type : -1));
            if (captured)
                snmp_free_pdu(captured);

            /* 2h-next. Async MODE_GETNEXT error abort in delayed handler. */
            _t128_mib_40_calls = 0;
            captured = NULL;
            pdu = _t128_create_restricted_pdu(SNMP_MSG_GETNEXT, 0, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_session(pdu, SNMP_ERR_GENERR,
                                                  SNMP_ERR_NOERROR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                _t128_mib_40_calls == 0 &&
                captured->variables &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("check_delayed_request aborts GETNEXT on SNMP_ERR_GENERR "
                 "(cap=%p err=%ld calls=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1, _t128_mib_40_calls));
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2i. Cr=0 strips repeaters in netsnmp_create_subtree_cache()
             *     for both Cn=0 (empty response) and Cn=1 (non-repeater only).
             */
            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(0, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_NOERROR &&
                captured->variables == NULL,
                ("GETBULK Cn=0 Cr=0 strips all repeaters (cap=%p vars=%p)",
                 (const void *)captured,
                 (const void *)(captured ? captured->variables : NULL)));
            if (captured)
                snmp_free_pdu(captured);

            captured = NULL;
            pdu = _t128_create_restricted_bulk_pdu(1, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t128_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_NOERROR &&
                captured->variables != NULL &&
                captured->variables->type == ASN_INTEGER &&
                captured->variables->next_variable == NULL &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 exp_0, OID_LENGTH(exp_0)) == 0,
                ("GETBULK Cn=1 Cr=0 resolves non-repeater and strips repeaters "
                 "(cap=%p err=%ld next=%p)",
                 (const void *)captured,
                 captured ? captured->errstat : -1,
                 (const void *)((captured && captured->variables) ?
                                captured->variables->next_variable : NULL)));
            if (captured)
                snmp_free_pdu(captured);

#ifndef NETSNMP_FEATURE_REMOVE_REGISTER_INT_INSTANCE
            /*
             * 2j. Empty subtree (.99.82 -> SNMP_ENDOFMIBVIEW) setting
             *     inclusive=1 followed by instance helpers (.99.83.1.0,
             *     .99.84.1.0) must clear request->inclusive on slot advance so
             *     subsequent repetitions advance rather than repeating .83.1.0.
             */
            {
                static const oid root_82[] = { 1, 3, 6, 1, 99, 82 };
                static const oid oid_83_1[] = { 1, 3, 6, 1, 99, 83, 1, 0 };
                static const oid oid_84_1[] = { 1, 3, 6, 1, 99, 84, 1, 0 };
                static int inst_83 = 83;
                static int inst_84 = 84;
                netsnmp_handler_registration *reg82;
                netsnmp_variable_list *v0, *v1, *v2;

                reg82 = netsnmp_create_handler_registration("t128_82",
                                                            _t128_mib_handler,
                                                            root_82,
                                                            OID_LENGTH(root_82),
                                                            HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg82) == MIB_REGISTERED_OK &&
                   netsnmp_register_int_instance("t128_83", oid_83_1,
                                                 OID_LENGTH(oid_83_1),
                                                 &inst_83, NULL) ==
                   MIB_REGISTERED_OK &&
                   netsnmp_register_int_instance("t128_84", oid_84_1,
                                                 OID_LENGTH(oid_84_1),
                                                 &inst_84, NULL) ==
                   MIB_REGISTERED_OK,
                   "registered empty .99.82 and int instances .83/.84");

                captured = NULL;
                pdu = _t128_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, root_82, OID_LENGTH(root_82),
                                          ASN_NULL, NULL, 0);
                    captured = _t128_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OKF(captured != NULL &&
                    captured->errstat == SNMP_ERR_NOERROR &&
                    v0 && v1 && v2 &&
                    v0->type == ASN_INTEGER &&
                    v0->val.integer && *v0->val.integer == 83 &&
                    snmp_oid_compare(v0->name, v0->name_length,
                                     oid_83_1, OID_LENGTH(oid_83_1)) == 0 &&
                    v1->type == ASN_INTEGER &&
                    v1->val.integer && *v1->val.integer == 84 &&
                    snmp_oid_compare(v1->name, v1->name_length,
                                     oid_84_1, OID_LENGTH(oid_84_1)) == 0 &&
                    v2->type == SNMP_ENDOFMIBVIEW,
                    ("GETBULK clears inclusive after empty subtree -> "
                     "instance helper (v0t=%d v1t=%d v2t=%d)",
                     v0 ? v0->type : -1, v1 ? v1->type : -1,
                     v2 ? v2->type : -1));
                if (captured)
                    snmp_free_pdu(captured);

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_82),
                               OID_LENGTH(root_82));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, oid_83_1),
                               OID_LENGTH(oid_83_1));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, oid_84_1),
                               OID_LENGTH(oid_84_1));
            }
#endif

            /*
             * 2k. check_delayed_request() preserves handle_getnext_loop()
             *     non-zero status while another request in asp stays delegated.
             */
            {
                static const oid root_86[] = { 1, 3, 6, 1, 99, 86 };
                static const oid root_87[] = { 1, 3, 6, 1, 99, 87 };
                static const oid root_88[] = { 1, 3, 6, 1, 99, 88 };
                static const oid root_89[] = { 1, 3, 6, 1, 99, 89 };
                netsnmp_handler_registration *reg86, *reg87, *reg88, *reg89;
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                int reqid = 0, i;

                reg86 = netsnmp_create_handler_registration(
                    "t128_86", _t128_mib_handler, root_86, OID_LENGTH(root_86),
                    HANDLER_CAN_RONLY);
                reg87 = netsnmp_create_handler_registration(
                    "t128_87", _t128_mib_handler, root_87, OID_LENGTH(root_87),
                    HANDLER_CAN_RONLY);
                reg88 = netsnmp_create_handler_registration(
                    "t128_88", _t128_mib_handler, root_88, OID_LENGTH(root_88),
                    HANDLER_CAN_RONLY);
                reg89 = netsnmp_create_handler_registration(
                    "t128_89", _t128_mib_handler, root_89, OID_LENGTH(root_89),
                    HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg86) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg87) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg88) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg89) == MIB_REGISTERED_OK,
                   "registered subtrees .99.86-.99.89 for co-delegated test");

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                               NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t128_create_restricted_bulk_pdu(0, 1);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, root_86, OID_LENGTH(root_86),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(pdu, root_88, OID_LENGTH(root_88),
                                          ASN_NULL, NULL, 0);
                }
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t128_configure_loopback_session(cli_ss, pdu);
                    _t128_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            asp->vbcount = count_varbinds(asp->pdu->variables);
                            asp->requests =
                                calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                            netsnmp_create_subtree_cache(asp);
                            asp->mode = asp->pdu->command;
                            asp->pdu->reqid = reqid;
                            asp->next = agent_delegated_list;
                            agent_delegated_list = asp;
                            handle_var_requests(asp);
                            asp->requests[0].requestvb->type = ASN_NULL;
                            asp->requests[1].requestvb->type = ASN_NULL;
                            check_delayed_request(asp);
                            OK(asp->status == SNMP_ERR_GENERR &&
                               captured == NULL,
                               "check_delayed_request saves error while "
                               "co-delegated request remains active");
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].status = SNMP_ERR_NOERROR;
                            check_delayed_request(asp);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        } else {
                            OK(0, "setup failed");
                        }
                    }
                } else {
                    OK(0, "setup failed");
                }
                OK(captured != NULL && captured->errstat == SNMP_ERR_GENERR,
                   "preserved check_delayed_request status delivered in PDU");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_86),
                               OID_LENGTH(root_86));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_87),
                               OID_LENGTH(root_87));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_88),
                               OID_LENGTH(root_88));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_89),
                               OID_LENGTH(root_89));
            }

            /*
             * 2l. rough_size applies only to GETBULK (never GETNEXT), accounts
             *     val_len, and checks varbinds in row-major order.
             */
            {
                static const oid root_70[] = { 1, 3, 6, 1, 99, 70 };
                static const oid root_85[] = { 1, 3, 6, 1, 99, 85 };
                static const oid oid_85_1[] = { 1, 3, 6, 1, 99, 85, 1, 0 };
                netsnmp_handler_registration *reg70, *reg85;
                netsnmp_variable_list *v0, *v1, *v2;

                reg70 = netsnmp_create_handler_registration(
                    "t128_70n", _t128_mib_handler, root_70,
                    OID_LENGTH(root_70), HANDLER_CAN_RONLY);
                reg85 = netsnmp_create_handler_registration(
                    "t128_85", _t128_mib_handler, root_85,
                    OID_LENGTH(root_85), HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg70) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg85) == MIB_REGISTERED_OK,
                   "registered .99.70 and .99.85 for rough_size tests");

                captured = NULL;
                pdu = _t128_create_restricted_pdu(SNMP_MSG_GETNEXT, 0, 0);
                if (pdu) {
                    pdu->msgMaxSize = 90;
                    snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                          ASN_NULL, NULL, 0);
                    captured = _t128_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                OK(captured != NULL && captured->variables &&
                   captured->variables->type == ASN_INTEGER &&
                   !(captured->flags & UCD_MSG_FLAG_BULK_TOOBIG),
                   "handle_getnext_loop skips rough_size on GETNEXT");
                if (captured)
                    snmp_free_pdu(captured);

                captured = NULL;
                pdu = _t128_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    pdu->msgMaxSize = 100;
                    snmp_pdu_add_variable(pdu, root_85, OID_LENGTH(root_85),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                          ASN_NULL, NULL, 0);
                    captured = _t128_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 == NULL &&
                   v0->type == ASN_OCTET_STR &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    oid_85_1, OID_LENGTH(oid_85_1)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   _t128_encode_bulk_response(captured) == 0,
                   "rough_size accounts val_len and truncates row-major");
                if (captured)
                    snmp_free_pdu(captured);

                /*
                 * 2l-bis. Unresolved non-repeaters are never stopped early as
                 *         SNMP_ENDOFMIBVIEW by rough_size.
                 */
                {
                    static const oid exp_40[] = { 1, 3, 6, 1, 99, 40, 1, 0 };

                    captured = NULL;
                    pdu = _t128_create_restricted_bulk_pdu(1, 3);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_85, OID_LENGTH(root_85),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    v2 = v1 ? v1->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 && v2 == NULL &&
                       v0->type == ASN_INTEGER &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       v1->type == ASN_OCTET_STR &&
                       snmp_oid_compare(v1->name, v1->name_length,
                                        oid_85_1, OID_LENGTH(oid_85_1)) == 0 &&
                       _t128_encode_bulk_response(captured) == 0,
                       "rough_size preserves unresolved non-repeaters");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-ter. Unresolved active repeaters must retry before
                     *         a later repeater triggers msgMaxSize STOP.
                     */
                    captured = NULL;
                    pdu = _t128_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 == NULL &&
                       v0->type == ASN_INTEGER &&
                       v0->val.integer && *v0->val.integer == 41 &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       _t128_encode_bulk_response(captured) == 0,
                       "rough_size retries unresolved active repeaters");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-quater. Cn=1 Cr=1 still truncates overflowing
                     *            repeater after final non-repeater resolve.
                     */
                    captured = NULL;
                    pdu = _t128_create_restricted_bulk_pdu(1, 1);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t128_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 == NULL &&
                       v0->type == ASN_INTEGER &&
                       v0->val.integer && *v0->val.integer == 41 &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       _t128_encode_bulk_response(captured) == 0,
                       "rough_size truncates Cr=1 repeater on final pass");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-quinquies. First resolved varbind (*count == 1) must
                     *               never be replaced with ASN_PRIV_STOP so
                     *               an oversized first varbind triggers normal
                     *               encoding/tooBig instead of a 0-varbind
                     *               SNMP_ERR_NOERROR GETBULK response.
                     */
                    {
                        static const oid oid_85_2[] = {
                            1, 3, 6, 1, 99, 85, 2, 0
                        };
                        static const oid oid_85_3[] = {
                            1, 3, 6, 1, 99, 85, 3, 0
                        };
                        u_char small_buf[SNMP_MIN_MAX_LEN];
                        size_t small_len = sizeof(small_buf);
                        u_char *built;

                        captured = NULL;
                        pdu = _t128_create_restricted_bulk_pdu(0, 1);
                        if (pdu) {
                            pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                            snmp_pdu_add_variable(pdu, oid_85_2,
                                                  OID_LENGTH(oid_85_2),
                                                  ASN_NULL, NULL, 0);
                            captured = _t128_run_bulk_wrapup(pdu);
                            snmp_free_pdu(pdu);
                        }
                        v0 = captured ? captured->variables : NULL;
                        built = captured ?
                            snmp_pdu_build(captured, small_buf, &small_len) :
                            NULL;
                        OK(captured != NULL && v0 &&
                           v0->type == ASN_OCTET_STR && v0->val_len == 500 &&
                           snmp_oid_compare(v0->name, v0->name_length,
                                            oid_85_3,
                                            OID_LENGTH(oid_85_3)) == 0 &&
                           built == NULL,
                           "rough_size keeps oversized first varbind for "
                           "tooBig instead of 0-varbind NOERROR (Cr=1)");
                        if (captured)
                            snmp_free_pdu(captured);

                        captured = NULL;
                        pdu = _t128_create_restricted_bulk_pdu(0, 2);
                        if (pdu) {
                            pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                            snmp_pdu_add_variable(pdu, oid_85_2,
                                                  OID_LENGTH(oid_85_2),
                                                  ASN_NULL, NULL, 0);
                            captured = _t128_run_bulk_wrapup(pdu);
                            snmp_free_pdu(pdu);
                        }
                        v0 = captured ? captured->variables : NULL;
                        v1 = v0 ? v0->next_variable : NULL;
                        small_len = sizeof(small_buf);
                        built = captured ?
                            snmp_pdu_build(captured, small_buf, &small_len) :
                            NULL;
                        OK(captured != NULL && v0 && v1 == NULL &&
                           v0->type == ASN_OCTET_STR && v0->val_len == 500 &&
                           snmp_oid_compare(v0->name, v0->name_length,
                                            oid_85_3,
                                            OID_LENGTH(oid_85_3)) == 0 &&
                           built == NULL,
                           "rough_size retains slot 0 and stops at slot 1 "
                           "(Cr=2)");
                        if (captured)
                            snmp_free_pdu(captured);
                    }
                }

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_70),
                               OID_LENGTH(root_70));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_85),
                               OID_LENGTH(root_85));
            }

            /*
             * 2m. Inclusive GETBULK preserves Pass-1 exact matches and restores
             *     GETBULK mode for repetitions (sync via handle_pdu and async
             *     via check_delayed_request).
             */
            {
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                netsnmp_variable_list *v0, *v1, *v2;
                int reqid = 0, i;

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                               NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t128_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, exp_0, OID_LENGTH(exp_0),
                                          ASN_PRIV_INCL_RANGE, NULL, 0);
                }
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t128_configure_loopback_session(cli_ss, pdu);
                    _t128_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            int rc;

                            asp->pdu->reqid = reqid;
                            rc = handle_pdu(asp);
                            netsnmp_wrap_up_request(asp, rc);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                    }
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 &&
                   v0->type == ASN_INTEGER &&
                   v0->val.integer && *v0->val.integer == 11 &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   v1->val.integer && *v1->val.integer == 12 &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0 &&
                   v2->type == ASN_INTEGER &&
                   v2->val.integer && *v2->val.integer == 41 &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    exp_2, OID_LENGTH(exp_2)) == 0,
                   "sync inclusive GETBULK restores reqinfo->mode and repeats");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);

                captured = NULL;
                reqid = 0;
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    reqid = snmp_async_send(cli_ss, req_copy, _t128_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            long gval = 11;

                            asp->vbcount = count_varbinds(asp->pdu->variables);
                            asp->requests =
                                calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                            netsnmp_create_subtree_cache(asp);
                            asp->oldmode = asp->pdu->command;
                            asp->mode = SNMP_MSG_GET;
                            asp->reqinfo->asp = asp;
                            asp->reqinfo->mode = MODE_GET;
                            asp->requests[0].inclusive = 1;
                            snmp_set_var_typed_integer(
                                asp->requests[0].requestvb, ASN_INTEGER, gval);
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->pdu->reqid = reqid;
                            asp->next = agent_delegated_list;
                            agent_delegated_list = asp;
                            check_delayed_request(asp);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                    }
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 &&
                   v0->type == ASN_INTEGER &&
                   v0->val.integer && *v0->val.integer == 11 &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   v1->val.integer && *v1->val.integer == 12 &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0 &&
                   v2->type == ASN_INTEGER &&
                   v2->val.integer && *v2->val.integer == 41 &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    exp_2, OID_LENGTH(exp_2)) == 0,
                   "async inclusive GETBULK resumes in check_delayed_request");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
            }
        }
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_60),
                       OID_LENGTH(root_60));
#else
        netsnmp_handler_registration_free(reg60);
#endif

        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_10),
                       OID_LENGTH(root_10));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_20),
                       OID_LENGTH(root_20));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_30),
                       OID_LENGTH(root_30));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_40),
                       OID_LENGTH(root_40));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, start_r2),
                       OID_LENGTH(start_r2));
    }


#if defined(USING_UCD_SNMP_PROXY_MODULE) || defined(USING_AGENTX_MASTER_MODULE)
    /*
     * 3. Batched proxy_got_response() and agentx_got_response() error-index,
     *    varbind-count mismatch, and OID-length overflow delegated cleanup.
     */
    {
        static const oid p_oid1[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
        static const oid p_oid2[] = { 1, 3, 6, 1, 99, 90, 2, 0 };
        netsnmp_session d_sess;
        netsnmp_agent_session *asp;
        netsnmp_delegated_cache *cache;
        netsnmp_pdu *resp_pdu;
        long v = 1;

        memset(&d_sess, 0, sizeof(d_sess));

#ifdef USING_UCD_SNMP_PROXY_MODULE
        {
            static const oid p_base[] = { 1, 3, 6, 1, 99, 90 };
            static const oid r_base[] = { 1, 3, 6, 1, 99, 91 };
            static const oid r_resp[] = { 1, 3, 6, 1, 99, 91, 1, 2, 3, 4 };
            struct simple_proxy sp;
            size_t i;

            memset(&sp, 0, sizeof(sp));
            memcpy(sp.name, p_base, sizeof(p_base));
            sp.name_len = OID_LENGTH(p_base);
            memcpy(sp.base, p_base, sizeof(p_base));
            sp.base_len = OID_LENGTH(p_base);
            sp.sess = &d_sess;

            /* 3a. Proxy out-of-bounds errindex clears all delegated flags. */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9001);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_GENERR;
                resp_pdu->errindex = 99;
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 1, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR,
                   "proxy_got_response clears all delegated on bad errindex");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3b. Proxy mismatched varbind count (1 vb vs 2 requests, GETBULK).
             */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9002);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid p_oid1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, p_oid1_next,
                                      OID_LENGTH(p_oid1_next),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 2, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type ==
                   ASN_NULL &&
                   asp->requests[1].requestvb->next_variable->type ==
                   ASN_NULL,
                   "proxy_got_response clears all delegated on vb mismatch");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3c. Proxy remapped OID length overflow in 2-req batch fails
             *     cleanly across all requests.
             */
            memset(&sp, 0, sizeof(sp));
            for (i = 0; i < MAX_OID_LEN - 2; i++)
                sp.name[i] = (i < 4) ? r_base[i] : (oid)(i + 1);
            sp.name_len = MAX_OID_LEN - 2;
            memcpy(sp.base, r_base, sizeof(r_base));
            sp.base_len = OID_LENGTH(r_base);
            sp.sess = &d_sess;

            asp = _t128_init_delegated_batch(r_base, OID_LENGTH(r_base),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9003);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, r_resp, OID_LENGTH(r_resp),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, r_resp, OID_LENGTH(r_resp),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 3, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type == ASN_NULL,
                   "proxy_got_response fails safely on myname_len overflow");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3f. Proxy MODE_GETBULK timeout & SNMPv1 NOSUCHNAME advance
             *     cleanly.
             */
            memset(&sp, 0, sizeof(sp));
            memcpy(sp.name, p_base, sizeof(p_base));
            sp.name_len = OID_LENGTH(p_base);
            memcpy(sp.base, p_base, sizeof(p_base));
            sp.base_len = OID_LENGTH(p_base);
            sp.sess = &d_sess;

            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9006);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                       &d_sess, 6, NULL, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_NOERROR &&
                   asp->requests[1].status == SNMP_ERR_NOERROR,
                   "proxy_got_response clears delegated on GETBULK timeout");
            } else {
                OK(0, "setup failed");
            }
            free_agent_snmp_session(asp);

            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9007);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_NOSUCHNAME;
                resp_pdu->errindex = 1;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_NULL, NULL, 0);
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 7, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_NOERROR &&
                   asp->requests[1].status == SNMP_ERR_NOERROR,
                   "proxy_got_response ignores NOSUCHNAME in MODE_GETBULK");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3g. Proxy SEND_FAILED / DISCONNECT / SEC_ERROR clear delegated.
             */
            {
                static const int fail_ops[] = {
                    NETSNMP_CALLBACK_OP_SEND_FAILED,
                    NETSNMP_CALLBACK_OP_DISCONNECT,
                    NETSNMP_CALLBACK_OP_SEC_ERROR,
                    999
                };
                size_t oi;

                for (oi = 0; oi < sizeof(fail_ops) / sizeof(fail_ops[0]);
                     oi++) {
                    asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                     p_oid2, OID_LENGTH(p_oid2),
                                                     MODE_GET, 9008 + (long)oi);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache) {
                            proxy_got_response(fail_ops[oi], &d_sess,
                                               8 + (int)oi, NULL, cache);
                        }
                        OKF(asp->requests[0].delegated ==
                            REQUEST_IS_NOT_DELEGATED &&
                            asp->requests[1].delegated ==
                            REQUEST_IS_NOT_DELEGATED &&
                            asp->requests[0].status == SNMP_ERR_GENERR &&
                            asp->requests[1].status == SNMP_ERR_GENERR,
                            ("proxy_got_response clears delegated on op=%d",
                             fail_ops[oi]));
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp);
                }
            }

            /* 3h. Proxy invalid value length & MODE_GET OID mismatch fail. */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9012);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const u_char bad_int[7] = { 1, 2, 3, 4, 5, 6, 7 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, bad_int, sizeof(bad_int));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 12, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->type == ASN_NULL,
                   "proxy_got_response fails safely on bad int val_len");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9013);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid p_wrong[] = { 1, 3, 6, 1, 99, 90, 9, 0 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_wrong, OID_LENGTH(p_wrong),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 13, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0,
                   "proxy_got_response rejects MODE_GET OID mismatch");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /* 3i. proxy_handler() batch OID overflow & send failure cleanup. */
            {
                static const oid long_req_oid[] = {
                    1, 3, 6, 1, 99, 90, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
                };
                netsnmp_mib_handler h;
                netsnmp_handler_registration rinfo;

                memset(&sp, 0, sizeof(sp));
                for (i = 0; i < MAX_OID_LEN - 2; i++)
                    sp.base[i] = (i < 4) ? p_base[i] : (oid)(i + 1);
                sp.base_len = MAX_OID_LEN - 2;
                memcpy(sp.name, p_base, sizeof(p_base));
                sp.name_len = OID_LENGTH(p_base);
                sp.sess = &d_sess;
                d_sess.version = SNMP_DEFAULT_VERSION;
                memset(&h, 0, sizeof(h));
                memset(&rinfo, 0, sizeof(rinfo));
                h.myvoid = &sp;

                asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 long_req_oid,
                                                 OID_LENGTH(long_req_oid),
                                                 MODE_GET, 9014);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    proxy_handler(&h, &rinfo, asp->reqinfo, asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "proxy_handler fails cleanly on batch vb 2 overflow");
                } else {
                    OK(0, "setup failed");
                }
                free_agent_snmp_session(asp);

                memset(&sp, 0, sizeof(sp));
                memcpy(sp.name, p_base, sizeof(p_base));
                sp.name_len = OID_LENGTH(p_base);
                memcpy(sp.base, p_base, sizeof(p_base));
                sp.base_len = OID_LENGTH(p_base);
                sp.sess = &d_sess;
                asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 p_oid2, OID_LENGTH(p_oid2),
                                                 MODE_GET, 9015);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    proxy_handler(&h, &rinfo, asp->reqinfo, asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "proxy_handler cleans up on snmp_async_send_cp failure");
                } else {
                    OK(0, "setup failed");
                }
                free_agent_snmp_session(asp);

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3i-bis. proxy_handler() synchronous send failure callback,
                 *         OP_RESEND with expired cache -> late response, and
                 *         SNMP_MSG_REPORT double callback lifecycle.
                 */
                {
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL, *orig_cap = NULL, *resp_pdu;
                    struct timeval tv;

                    srv_ss = netsnmp_callback_open(0, _t128_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                        cli_ss->version = SNMP_VERSION_2c;
                        free(cli_ss->community);
                        cli_ss->community = (u_char *)strdup("restricted");
                        cli_ss->community_len = cli_ss->community ? 10 : 0;
                        to_cli_ss->version = SNMP_VERSION_2c;
                        free(to_cli_ss->community);
                        to_cli_ss->community = (u_char *)strdup("restricted");
                        to_cli_ss->community_len =
                            to_cli_ss->community ? 10 : 0;
#else
                        cli_ss->version = SNMP_VERSION_3;
                        cli_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                        free(cli_ss->securityName);
                        cli_ss->securityName = strdup("restricted");
                        cli_ss->securityNameLen =
                            cli_ss->securityName ? 10 : 0;
                        cli_ss->securityModel = SNMP_SEC_MODEL_USM;
                        cli_ss->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        to_cli_ss->version = SNMP_VERSION_3;
                        to_cli_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                        free(to_cli_ss->securityName);
                        to_cli_ss->securityName = strdup("restricted");
                        to_cli_ss->securityNameLen =
                            to_cli_ss->securityName ? 10 : 0;
                        to_cli_ss->securityModel = SNMP_SEC_MODEL_USM;
                        to_cli_ss->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#endif
                        /* Synchronous send failure inside _sess_async_send. */
                        {
                            netsnmp_session *gone_srv, *bad_cli;

                            gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                             NULL);
                            bad_cli = gone_srv ?
                                netsnmp_callback_open(gone_srv->local_port,
                                                      NULL, NULL, NULL) : NULL;
                            if (gone_srv)
                                snmp_close(gone_srv);
                            if (bad_cli) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                                bad_cli->version = SNMP_VERSION_2c;
                                free(bad_cli->community);
                                bad_cli->community =
                                    (u_char *)strdup("restricted");
                                bad_cli->community_len =
                                    bad_cli->community ? 10 : 0;
#else
                                bad_cli->version = SNMP_VERSION_3;
                                bad_cli->flags |= SNMP_FLAGS_DONT_PROBE;
                                free(bad_cli->securityName);
                                bad_cli->securityName = strdup("restricted");
                                bad_cli->securityNameLen =
                                    bad_cli->securityName ? 10 : 0;
                                bad_cli->securityModel = SNMP_SEC_MODEL_USM;
                                bad_cli->securityLevel =
                                    SNMP_SEC_LEVEL_NOAUTH;
#endif
                                sp.sess = bad_cli;
                                asp = _t128_init_delegated_batch(
                                    p_oid1, OID_LENGTH(p_oid1),
                                    p_oid2, OID_LENGTH(p_oid2), MODE_GET,
                                    9022);
                                if (asp) {
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    asp->requests[1].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&h, &rinfo, asp->reqinfo,
                                                  asp->requests);
                                    OK(asp->requests[0].delegated ==
                                           REQUEST_IS_NOT_DELEGATED &&
                                       asp->requests[1].delegated ==
                                           REQUEST_IS_NOT_DELEGATED &&
                                       asp->requests[0].status ==
                                           SNMP_ERR_GENERR &&
                                       asp->requests[1].status ==
                                           SNMP_ERR_GENERR,
                                       "proxy_handler cleans up on sync "
                                       "send failure");
                                } else {
                                    OK(0, "setup failed");
                                }
                                free_agent_snmp_session(asp);
                                snmp_close(bad_cli);
                            } else {
                                OK(0, "setup failed");
                            }
                        }

                        /* OP_RESEND when cache expired, then late response. */
                        sp.sess = cli_ss;
                        cli_ss->retries = 1;
                        cli_ss->timeout = 1;
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9023);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            proxy_handler(&h, &rinfo, asp->reqinfo,
                                          asp->requests);
                            for (i = 0; i < 4 && !cap; i++) {
                                fd_set fdset;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                        orig_cap = cap;
                        cap = NULL;
                        free_agent_snmp_session(asp);
                        asp = NULL;
#ifdef WIN32
                        Sleep(20);
#else
                        tv.tv_sec = 0;
                        tv.tv_usec = 2000;
                        select(0, NULL, NULL, NULL, &tv);
#endif
                        snmp_timeout();
                        for (i = 0; i < 4 && !cap; i++) {
                            fd_set fdset;
                            int numfds = 0, block = 1;

                            FD_ZERO(&fdset);
                            snmp_select_info(&numfds, &fdset, &tv, &block);
                            tv.tv_sec = 0;
                            tv.tv_usec = 50000;
                            if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
                                snmp_read(&fdset);
                        }
                        OK(orig_cap != NULL && cap != NULL &&
                           cap->reqid == orig_cap->reqid,
                           "proxy handles OP_RESEND after cache expiry and "
                           "late reply");
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (cap && resp_pdu) {
                            resp_pdu->reqid = cap->reqid;
                            resp_pdu->msgid = cap->msgid;
                            snmp_pdu_add_variable(resp_pdu, p_oid1,
                                                  OID_LENGTH(p_oid1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, p_oid2,
                                                  OID_LENGTH(p_oid2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            if (snmp_send(to_cli_ss, resp_pdu)) {
                                int j;

                                resp_pdu = NULL;
                                for (j = 0; j < 4; j++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            }
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        if (orig_cap) {
                            snmp_free_pdu(orig_cap);
                            orig_cap = NULL;
                        }
                        if (cap) {
                            snmp_free_pdu(cap);
                            cap = NULL;
                        }

                        /* SNMP_MSG_REPORT double callback cleanup. */
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9024);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            proxy_handler(&h, &rinfo, asp->reqinfo,
                                          asp->requests);
                            for (i = 0; i < 4 && !cap; i++) {
                                fd_set fdset;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                        resp_pdu = snmp_pdu_create(SNMP_MSG_REPORT);
                        if (asp && cap && resp_pdu) {
                            static const oid rep_oid[] = {
                                1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0
                            };
                            u_long cnt = 1;

                            resp_pdu->reqid = cap->reqid;
                            resp_pdu->msgid = cap->msgid;
                            snmp_pdu_add_variable(resp_pdu, rep_oid,
                                                  OID_LENGTH(rep_oid),
                                                  ASN_COUNTER, &cnt,
                                                  sizeof(cnt));
                            if (snmp_send(to_cli_ss, resp_pdu)) {
                                int j;

                                resp_pdu = NULL;
                                for (j = 0; j < 4 &&
                                         asp->requests[0].delegated;
                                     j++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            }
                        }
                        OK(asp && cap &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy handles SNMP_MSG_REPORT double callback "
                           "safely");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        if (cap)
                            snmp_free_pdu(cap);
                        free_agent_snmp_session(asp);
                    } else {
                        OK(0, "setup failed");
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

                /*
                 * 3m. Proxy GETNEXT/GETBULK bounds, progress, and
                 *     SNMP_ENDOFMIBVIEW OID preservation.
                 */
                {
                    static const oid p_pre[] = { 1, 3, 6, 1, 99 };
                    static const oid o_low[] = { 1, 3, 6, 1, 99, 89, 1, 0 };
                    static const oid o_eom[] = { 1, 3, 6, 1, 99, 90, 0, 0 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    netsnmp_subtree sub;

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_pre, sizeof(p_pre));
                    sp.name_len = OID_LENGTH(p_pre);
                    memcpy(sp.base, p_pre, sizeof(p_pre));
                    sp.base_len = OID_LENGTH(p_pre);
                    sp.sess = &d_sess;
                    d_sess.version = SNMP_DEFAULT_VERSION;

                    memset(&sub, 0, sizeof(sub));
                    sub.start_a = NETSNMP_REMOVE_CONST(oid *, p_base);
                    sub.start_len = OID_LENGTH(p_base);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9030);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, o_low,
                                              OID_LENGTH(o_low),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                30, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects GETBULK OID below subtree->start_a");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_base, sizeof(p_base));
                    sp.name_len = OID_LENGTH(p_base);
                    memcpy(sp.base, p_base, sizeof(p_base));
                    sp.base_len = OID_LENGTH(p_base);
                    sp.sess = &d_sess;

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETNEXT, 9031);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                31, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects non-progressing GETNEXT OID");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9032);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_eom,
                                              OID_LENGTH(o_eom),
                                              SNMP_ENDOFMIBVIEW, NULL, 0);
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                32, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR &&
                           asp->requests[0].requestvb->type ==
                               SNMP_ENDOFMIBVIEW &&
                           snmp_oid_compare(
                               asp->requests[0].requestvb->name,
                               asp->requests[0].requestvb->name_length,
                               p_oid1, OID_LENGTH(p_oid1)) == 0 &&
                           asp->requests[0].repeat == 1 &&
                           asp->requests[1].repeat == 0,
                           "proxy preserves request OID on SNMP_ENDOFMIBVIEW");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
                }

                /*
                 * 3n. Proxy _proxy_set_requests_error() errindex <= 0 and
                 *     errstat validation.
                 */
                {
#ifndef NETSNMP_NO_WRITE_SUPPORT
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 9033);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_READONLY;
                        resp_pdu->errindex = 0;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                33, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_READONLY &&
                           asp->requests[1].status == SNMP_ERR_READONLY,
                           "proxy SET applies errindex==0 error to all "
                           "requests");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /* Negative errindex applies error to all requests. */
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 90330);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_WRONGVALUE;
                        resp_pdu->errindex = -1;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                330, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_WRONGVALUE &&
                           asp->requests[1].status == SNMP_ERR_WRONGVALUE,
                           "proxy SET applies negative errindex error to all "
                           "requests");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

                    /* Overlong response (3 varbinds for 2 requests). */
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 90331);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                331, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy rejects overlong response varbind list");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9034);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ENDOFMIBVIEW;
                        resp_pdu->errindex = 2;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                34, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[1].requestvb->type == ASN_NULL,
                           "proxy maps errstat 130 (ENDOFMIBVIEW) to GENERR");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9035);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
#if LONG_MAX > INT_MAX
                        resp_pdu->errstat = (long)INT_MAX + 5;
#else
                        resp_pdu->errstat = -1;
#endif
                        resp_pdu->errindex = 1;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                35, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR,
                           "proxy maps out-of-int-range errstat to GENERR");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

#ifndef NETSNMP_NO_WRITE_SUPPORT
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 9049);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                49, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR,
                           "proxy accepts matching OID on MODE_SET_ACTION "
                           "response");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
#endif /* NETSNMP_NO_WRITE_SUPPORT */
                }

                /*
                 * 3o. Proxy rejects out-of-range MODE_GET response OIDs.
                 */
                {
                    static const oid o_out[] = { 1, 3, 6, 1, 99, 88, 1, 0 };

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9036);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_out,
                                              OID_LENGTH(o_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                36, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects out-of-range MODE_GET OID with "
                           "GENERR");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    sp.base_len = 0;
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9039);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_out,
                                              OID_LENGTH(o_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                39, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects out-of-range unremapped MODE_GET "
                           "OID");
                    } else {
                        OK(0, "setup failed");
                    }
                    sp.base_len = OID_LENGTH(p_base);
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    {
                        static const oid o_above[] = {
                            1, 3, 6, 1, 99, 91, 1, 0
                        };
                        static const int above_modes[] = {
                            MODE_GET
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            , MODE_SET_ACTION
#endif
                        };
                        size_t mi, ri;
                        static const int rx_op =
                            NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE;

                        for (mi = 0;
                             mi < sizeof(above_modes) / sizeof(above_modes[0]);
                             mi++) {
                            for (ri = 0; ri < 2; ri++) {
                                sp.base_len = ri ? OID_LENGTH(p_base) : 0;
                                asp = _t128_init_delegated_batch(
                                    p_oid1, OID_LENGTH(p_oid1),
                                    p_oid2, OID_LENGTH(p_oid2),
                                    above_modes[mi],
                                    (long)(9260 + mi * 2 + ri));
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (asp && resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, o_above, OID_LENGTH(o_above),
                                        ASN_INTEGER, &v, sizeof(v));
                                    snmp_pdu_add_variable(
                                        resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                        ASN_INTEGER, &v, sizeof(v));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], &sp);
                                    if (cache)
                                        proxy_got_response(
                                            rx_op, &d_sess,
                                            (int)(260 + mi * 2 + ri),
                                            resp_pdu, cache);
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[1].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_GENERR &&
                                        asp->requests[1].status ==
                                            SNMP_ERR_GENERR &&
                                        asp->requests[0].requestvb->type ==
                                            ASN_NULL,
                                        ("proxy rejects > prefix OID "
                                         "(mode=%d remap=%lu)",
                                         above_modes[mi], (unsigned long)ri));
                                } else {
                                    OK(0, "setup proxy > prefix exact test");
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                free_agent_snmp_session(asp);
                            }
                        }
                        sp.base_len = OID_LENGTH(p_base);
                    }
                }

                /*
                 * 3p. Proxy ignores timeout & NOSUCHNAME on inclusive Pass-1
                 *     GETNEXT/GETBULK (asp->oldmode).
                 */
                asp = _t128_init_delegated_batch(
                    p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                    MODE_GET, 9037);
                if (asp) {
                    asp->oldmode = SNMP_MSG_GETBULK;
                    cache = netsnmp_create_delegated_cache(
                        NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                    if (cache)
                        proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                           &d_sess, 37, NULL, cache);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_NOERROR &&
                       asp->requests[1].status == SNMP_ERR_NOERROR,
                       "proxy ignores timeout on inclusive Pass-1 GETBULK");
                } else {
                    OK(0, "setup failed");
                }
                free_agent_snmp_session(asp);

                asp = _t128_init_delegated_batch(
                    p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                    MODE_GET, 9038);
                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (asp && resp_pdu) {
                    asp->oldmode = SNMP_MSG_GETNEXT;
                    resp_pdu->errstat = SNMP_ERR_NOSUCHNAME;
                    resp_pdu->errindex = 1;
                    snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                          ASN_NULL, NULL, 0);
                    cache = netsnmp_create_delegated_cache(
                        NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                    if (cache)
                        proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                           &d_sess, 38, resp_pdu, cache);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_NOERROR &&
                       asp->requests[1].status == SNMP_ERR_NOERROR,
                       "proxy ignores NOSUCHNAME on inclusive Pass-1 GETNEXT");
                } else {
                    OK(0, "setup failed");
                }
                if (resp_pdu)
                    snmp_free_pdu(resp_pdu);
                free_agent_snmp_session(asp);

                /*
                 * 3q. Proxy rejects bad varbind types and IpAddress length.
                 */
                {
                    static const oid p1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    static const u_char bad_ip[2] = { 127, 1 };
                    static const u_char bad_int5[5] = { 1, 2, 3, 4, 5 };
                    static const struct {
                        int         mode;
                        u_char      type;
                        const char *label;
                    } bad_cases[] = {
                        { MODE_GET, ASN_IPADDRESS, "bad IpAddress len" },
                        { MODE_GET, ASN_INTEGER, "bad int val_len" },
                        { MODE_GET, ASN_NULL, "ASN_NULL on success" },
                        { MODE_GET, ASN_PRIV_INCL_RANGE,
                          "ASN_PRIV_INCL_RANGE" },
                        { MODE_GET, SNMP_ENDOFMIBVIEW, "ENDOFMIBVIEW on GET" },
                        { MODE_GETBULK, SNMP_NOSUCHOBJECT,
                          "NOSUCHOBJECT on GETBULK" },
                        { MODE_GETNEXT, SNMP_NOSUCHINSTANCE,
                          "NOSUCHINSTANCE on GETNEXT" }
                    };
                    size_t ci;

                    for (ci = 0; ci < sizeof(bad_cases) / sizeof(bad_cases[0]);
                         ci++) {
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2),
                            bad_cases[ci].mode, (int)(9040 + ci));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            const oid *o0 =
                                (bad_cases[ci].mode == MODE_GET) ? p_oid1 :
                                                                   p1_next;
                            const oid *o1 =
                                (bad_cases[ci].mode == MODE_GET) ? p_oid2 :
                                                                   p2_next;

                            if (bad_cases[ci].type == ASN_IPADDRESS) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      ASN_OCTET_STR, bad_ip,
                                                      sizeof(bad_ip));
                                resp_pdu->variables->type = ASN_IPADDRESS;
                            } else if (bad_cases[ci].type == ASN_INTEGER) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      ASN_OCTET_STR, bad_int5,
                                                      sizeof(bad_int5));
                                resp_pdu->variables->type = ASN_INTEGER;
                            } else if (bad_cases[ci].type ==
                                       ASN_PRIV_INCL_RANGE) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      ASN_PRIV_INCL_RANGE,
                                                      NULL, 0);
                            } else {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      bad_cases[ci].type,
                                                      NULL, 0);
                            }
                            snmp_pdu_add_variable(resp_pdu, o1, 8, ASN_INTEGER,
                                                  &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(40 + ci), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[1].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].status == SNMP_ERR_GENERR &&
                                asp->requests[1].status == SNMP_ERR_GENERR &&
                                asp->requests[0].requestvb->type == ASN_NULL,
                                ("proxy rejects invalid response (%s)",
                                 bad_cases[ci].label));
                        } else {
                            OK(0, "setup failed");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    {
                        static const u_char good_ip[4] = { 127, 0, 0, 1 };
                        static const oid g_oid[] = {
                            1, 3, 6, 1, 99, 89, MAX_SUBID, 1
                        };
                        static const struct {
                            u_char      type;
                            const char *label;
                        } get_ok[] = {
                            { ASN_IPADDRESS, "4-byte IpAddress" },
                            { SNMP_NOSUCHOBJECT, "NOSUCHOBJECT on GET" },
                            { SNMP_NOSUCHINSTANCE, "NOSUCHINSTANCE on GET" }
                        };
                        size_t gi2;

                        for (gi2 = 0; gi2 < sizeof(get_ok) / sizeof(get_ok[0]);
                             gi2++) {
                            asp = _t128_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GET,
                                (long)(9270 + gi2));
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                if (get_ok[gi2].type == ASN_IPADDRESS)
                                    snmp_pdu_add_variable(
                                        resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                        ASN_IPADDRESS, good_ip,
                                        sizeof(good_ip));
                                else
                                    snmp_pdu_add_variable(
                                        resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                        get_ok[gi2].type, NULL, 0);
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    &sp);
                                if (cache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(270 + gi2), resp_pdu,
                                        cache);
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].requestvb->type ==
                                        get_ok[gi2].type &&
                                    (get_ok[gi2].type != ASN_IPADDRESS ||
                                     (asp->requests[0].requestvb->val_len ==
                                          4 &&
                                      asp->requests[0].requestvb->val.string &&
                                      memcmp(asp->requests[0].
                                                 requestvb->val.string,
                                             good_ip, 4) == 0)),
                                    ("proxy accepts valid %s",
                                     get_ok[gi2].label));
                            } else {
                                OK(0, "setup proxy positive GET type test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        /* Positive MODE_GETNEXT SNMP_ENDOFMIBVIEW clears inc */
                        sp.base_len = OID_LENGTH(p_base);
                        asp = _t128_init_delegated_batch(
                            p_base, OID_LENGTH(p_base), NULL, 0, MODE_GETNEXT,
                            9274);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            asp->requests[0].inclusive = 1;
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, g_oid,
                                                  OID_LENGTH(g_oid),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 274, resp_pdu, cache);
                            snmp_free_pdu(resp_pdu);
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (resp_pdu) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                asp->requests[0].delegated =
                                    REQUEST_IS_DELEGATED;
                                snmp_pdu_add_variable(resp_pdu, p1_next,
                                                      OID_LENGTH(p1_next),
                                                      SNMP_ENDOFMIBVIEW,
                                                      NULL, 0);
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], &sp);
                                if (cache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 275, resp_pdu, cache);
                            }
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_NOERROR &&
                               asp->requests[0].inclusive == 0 &&
                               asp->requests[0].requestvb->type ==
                                   SNMP_ENDOFMIBVIEW,
                               "proxy accepts ENDOFMIBVIEW on MODE_GETNEXT");
                        } else {
                            OK(0, "setup proxy GETNEXT ENDOFMIBVIEW test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

                /*
                 * 3r. Proxy rejects errstat > MAX_SNMP_ERR (19, 127) and
                 *     maps them to SNMP_ERR_GENERR.
                 */
                {
                    static const long bad_proxy_errs[] = { 19, 127 };
                    size_t ei;

                    for (ei = 0;
                         ei < sizeof(bad_proxy_errs) /
                                  sizeof(bad_proxy_errs[0]);
                         ei++) {
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET,
                            (int)(9110 + ei));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = bad_proxy_errs[ei];
                            resp_pdu->errindex = 1;
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(110 + ei), resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_NOERROR &&
                               asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[1].delegated ==
                                   REQUEST_IS_NOT_DELEGATED,
                               "proxy maps invalid errstat > MAX_SNMP_ERR to "
                               "GENERR");
                        } else {
                            OK(0, "setup failed");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3r-2. proxy_handler() predecessor OID calculation (.1,
                 *       ...1, ...0, unremapped < sp->name) and inclusive
                 *       GETNEXT boundary handling.
                 */
                {
                    static const oid b_one[] = { 1 };
                    static const oid b_two[] = { 2 };
                    static const oid b_one_zero[] = { 1, 0 };
                    static const oid b_two_zero[] = { 2, 0 };
                    static const oid exp_b_one[] = { 0, 39, MAX_SUBID };
                    static const oid exp_b_two[] = { 1, 39, MAX_SUBID };
                    static const oid b_end1[] = { 1, 3, 6, 1, 99, 1 };
                    static const oid exp_end1[] = {
                        1, 3, 6, 1, 99, 0, MAX_SUBID
                    };
                    static const oid b_end0[] = { 1, 3, 6, 1, 99, 0 };
                    static const oid exp_end0[] = { 1, 3, 6, 1, 99 };
                    static const oid u_name[] = { 1, 3, 6, 1, 99, 90, 1 };
                    static const oid exp_uname[] = {
                        1, 3, 6, 1, 99, 90, 0, MAX_SUBID
                    };
                    static const oid req_low[] = { 1, 3, 6, 1, 99, 89 };
                    static const oid req_sub0[] = { 0, 5 };
                    static const oid req_sub1[] = { 1, 5 };
                    static const oid u_one_zero_rep[] = { 1, 0, 1 };
                    static const oid u_two_zero_rep[] = { 2, 0, 1 };
                    static const oid inc_name[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
                    static const oid inc_base[] = { 1, 3, 6, 1, 99, 2, 0 };
                    static const oid exp_inc_base[] = { 1, 3, 6, 1, 99, 2 };
                    static const oid exp_inc_unremap[] = {
                        1, 3, 6, 1, 99, 90, 1
                    };
                    oid b_max[MAX_OID_LEN], exp_b_max[MAX_OID_LEN];
                    size_t mi;
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL;

                    for (mi = 0; mi < MAX_OID_LEN - 1; mi++) {
                        b_max[mi] = (mi == 0) ? 1 : ((mi == 1) ? 3 : 1);
                        exp_b_max[mi] = b_max[mi];
                    }
                    b_max[MAX_OID_LEN - 1] = 2;
                    exp_b_max[MAX_OID_LEN - 1] = 1;

                    srv_ss = netsnmp_callback_open(0, _t128_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        struct timeval tv;
                        static const struct {
                            const oid  *name;
                            size_t      name_len;
                            const oid  *base;
                            size_t      base_len;
                            const oid  *req;
                            size_t      req_len;
                            int         inclusive;
                            const oid  *exp_wire;
                            size_t      exp_wire_len;
                            const oid  *reply_oid;
                            size_t      reply_len;
                            const char *label;
                        } p_cases[] = {
                            { p_base, OID_LENGTH(p_base), b_one,
                              OID_LENGTH(b_one), req_low, OID_LENGTH(req_low),
                              0, exp_b_one, OID_LENGTH(exp_b_one), p_oid1,
                              OID_LENGTH(p_oid1), "sp->base = .1 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_two,
                              OID_LENGTH(b_two), req_low, OID_LENGTH(req_low),
                              0, exp_b_two, OID_LENGTH(exp_b_two), p_oid1,
                              OID_LENGTH(p_oid1), "sp->base = .2 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_one_zero,
                              OID_LENGTH(b_one_zero), req_low,
                              OID_LENGTH(req_low), 0, exp_b_one,
                              OID_LENGTH(exp_b_one), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base = .1.0 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_two_zero,
                              OID_LENGTH(b_two_zero), req_low,
                              OID_LENGTH(req_low), 0, exp_b_two,
                              OID_LENGTH(exp_b_two), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base = .2.0 predecessor" },
                            { b_one_zero, OID_LENGTH(b_one_zero), NULL, 0,
                              req_sub0, OID_LENGTH(req_sub0), 0, exp_b_one,
                              OID_LENGTH(exp_b_one), u_one_zero_rep,
                              OID_LENGTH(u_one_zero_rep),
                              "unremapped .1.0 predecessor" },
                            { b_two_zero, OID_LENGTH(b_two_zero), NULL, 0,
                              req_sub1, OID_LENGTH(req_sub1), 0, exp_b_two,
                              OID_LENGTH(exp_b_two), u_two_zero_rep,
                              OID_LENGTH(u_two_zero_rep),
                              "unremapped .2.0 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_end1,
                              OID_LENGTH(b_end1), req_low, OID_LENGTH(req_low),
                              0, exp_end1, OID_LENGTH(exp_end1), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base ending in 1 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_end0,
                              OID_LENGTH(b_end0), req_low, OID_LENGTH(req_low),
                              0, exp_end0, OID_LENGTH(exp_end0), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base ending in 0 predecessor" },
                            { u_name, OID_LENGTH(u_name), NULL, 0, req_low,
                              OID_LENGTH(req_low), 0, exp_uname,
                              OID_LENGTH(exp_uname), p_oid1, OID_LENGTH(p_oid1),
                              "unremapped ourname < sp->name predecessor" },
                            { inc_name, OID_LENGTH(inc_name), inc_base,
                              OID_LENGTH(inc_base), inc_name,
                              OID_LENGTH(inc_name), 2, exp_inc_base,
                              OID_LENGTH(exp_inc_base), inc_base,
                              OID_LENGTH(inc_base),
                              "remapped inclusive=2 boundary GETNEXT" },
                            { inc_name, OID_LENGTH(inc_name), NULL, 0, inc_name,
                              OID_LENGTH(inc_name), 2, exp_inc_unremap,
                              OID_LENGTH(exp_inc_unremap), inc_name,
                              OID_LENGTH(inc_name),
                              "unremapped inclusive=2 boundary GETNEXT" }
                        };
                        size_t pi;

                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        p_h.myvoid = &sp;
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        {
                            netsnmp_pdu *dummy_pdu =
                                _t128_create_restricted_bulk_pdu(0, 1);
                            if (dummy_pdu) {
                                _t128_configure_loopback_session(cli_ss,
                                                                 dummy_pdu);
                                _t128_configure_loopback_session(to_cli_ss,
                                                                 dummy_pdu);
                                snmp_free_pdu(dummy_pdu);
                            }
                        }

                        for (pi = 0;
                             pi <= sizeof(p_cases) / sizeof(p_cases[0]); pi++) {
                            const oid *c_name, *c_base, *c_req, *c_exp, *c_rep;
                            size_t c_name_len, c_base_len, c_req_len;
                            size_t c_exp_len, c_rep_len;
                            int c_incl;
                            const char *c_label;
                            int step;
                            int ber_ok = 0;

                            if (pi < sizeof(p_cases) / sizeof(p_cases[0])) {
                                c_name = p_cases[pi].name;
                                c_name_len = p_cases[pi].name_len;
                                c_base = p_cases[pi].base;
                                c_base_len = p_cases[pi].base_len;
                                c_req = p_cases[pi].req;
                                c_req_len = p_cases[pi].req_len;
                                c_incl = p_cases[pi].inclusive;
                                c_exp = p_cases[pi].exp_wire;
                                c_exp_len = p_cases[pi].exp_wire_len;
                                c_rep = p_cases[pi].reply_oid;
                                c_rep_len = p_cases[pi].reply_len;
                                c_label = p_cases[pi].label;
                            } else {
                                c_name = p_base;
                                c_name_len = OID_LENGTH(p_base);
                                c_base = b_max;
                                c_base_len = MAX_OID_LEN;
                                c_req = req_low;
                                c_req_len = OID_LENGTH(req_low);
                                c_incl = 0;
                                c_exp = exp_b_max;
                                c_exp_len = MAX_OID_LEN;
                                c_rep = p_oid1;
                                c_rep_len = OID_LENGTH(p_oid1);
                                c_label = "sp->base MAX_OID_LEN predecessor";
                            }

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, c_name, c_name_len * sizeof(oid));
                            sp.name_len = c_name_len;
                            if (c_base_len > 0) {
                                memcpy(sp.base, c_base,
                                       c_base_len * sizeof(oid));
                                sp.base_len = c_base_len;
                                if (sp.base_len < MAX_OID_LEN)
                                    sp.base[sp.base_len] = 0xdead;
                            }
                            sp.sess = cli_ss;

                            cap = NULL;
                            asp = _t128_init_delegated_batch(
                                c_req, c_req_len, NULL, 0, MODE_GETNEXT,
                                (long)(9120 + pi));
                            if (asp) {
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[0].inclusive = c_incl;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                if (cap && cap->variables) {
                                    u_char ber_buf[1024];
                                    size_t ber_len = sizeof(ber_buf);
                                    u_char *bp;

                                    bp = asn_build_objid(
                                        ber_buf, &ber_len, ASN_OBJECT_ID,
                                        cap->variables->name,
                                        cap->variables->name_length);
                                    if (bp) {
                                        oid dec[MAX_OID_LEN];
                                        size_t dec_len = MAX_OID_LEN;
                                        size_t parse_len =
                                            (size_t)(bp - ber_buf);
                                        u_char obj_type = 0;

                                        if (asn_parse_objid(ber_buf, &parse_len,
                                                            &obj_type, dec,
                                                            &dec_len) &&
                                            dec_len == c_exp_len &&
                                            snmp_oid_compare(dec, dec_len,
                                                             c_exp,
                                                             c_exp_len) == 0)
                                            ber_ok = 1;
                                    }
                                }
                                OKF(cap != NULL && cap->variables && ber_ok &&
                                    cap->variables->name_length == c_exp_len &&
                                    snmp_oid_compare(
                                        cap->variables->name,
                                        cap->variables->name_length, c_exp,
                                        c_exp_len) == 0 &&
                                    (sp.base_len == 0 ||
                                     sp.base_len >= MAX_OID_LEN ||
                                     sp.base[sp.base_len] == 0xdead),
                                    ("proxy_handler: %s", c_label));

                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    snmp_pdu_add_variable(
                                        resp_pdu, c_rep, c_rep_len,
                                        ASN_INTEGER, &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                if (c_incl) {
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[0].inclusive == 0 &&
                                        snmp_oid_compare(
                                            asp->requests[0].requestvb->name,
                                            asp->requests[0].requestvb->
                                                name_length,
                                            c_req, c_req_len) == 0,
                                        ("proxy_got_response: %s", c_label));
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 3c-2. Proxy MODE_SET_ACTION must reject out-of-range and
                 *       mismatched response OIDs instead of leaving ASN_NULL
                 *       or mutating requestvb->name.
                 */
                {
                    static const oid ps_req1[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
                    static const oid ps_req2[] = { 1, 3, 6, 1, 99, 90, 2, 0 };
                    static const oid ps_out[] = { 1, 3, 6, 1, 99, 88, 1, 0 };
                    static const oid ps_mis[] = { 1, 3, 6, 1, 99, 90, 9, 0 };
                    struct simple_proxy set_sp;

                    memset(&set_sp, 0, sizeof(set_sp));
                    memcpy(set_sp.name, ps_req1, 6 * sizeof(oid));
                    set_sp.name_len = 6;

                    asp = _t128_init_delegated_batch(
                        ps_req1, OID_LENGTH(ps_req1),
                        ps_req2, OID_LENGTH(ps_req2), MODE_SET_ACTION, 9095);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, ps_out,
                                              OID_LENGTH(ps_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, ps_req2,
                                              OID_LENGTH(ps_req2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0],
                            &set_sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 95, resp_pdu, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED,
                           "proxy rejects out-of-range SET_ACTION OID");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        ps_req1, OID_LENGTH(ps_req1),
                        ps_req2, OID_LENGTH(ps_req2), MODE_SET_ACTION, 9096);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, ps_mis,
                                              OID_LENGTH(ps_mis),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, ps_req2,
                                              OID_LENGTH(ps_req2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0],
                            &set_sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 96, resp_pdu, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           snmp_oid_compare(asp->requests[0].requestvb->name,
                                            asp->requests[0].requestvb->
                                                name_length,
                                            ps_mis, OID_LENGTH(ps_mis)) != 0,
                           "proxy rejects mismatched SET_ACTION OID");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /* Remapped (base_len > 0) MODE_SET_ACTION validation. */
                    {
                        static const oid ps_base[] = { 1, 3, 6, 1, 99, 70 };
                        static const oid ps_rem1[] = {
                            1, 3, 6, 1, 99, 70, 1, 0
                        };
                        static const oid ps_rem2[] = {
                            1, 3, 6, 1, 99, 70, 2, 0
                        };
                        static const oid ps_rem_bad[] = {
                            1, 3, 6, 1, 99, 70, 9, 0
                        };

                        memcpy(set_sp.base, ps_base, sizeof(ps_base));
                        set_sp.base_len = OID_LENGTH(ps_base);
                        asp = _t128_init_delegated_batch(
                            ps_req1, OID_LENGTH(ps_req1),
                            ps_req2, OID_LENGTH(ps_req2),
                            MODE_SET_ACTION, 90961);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, ps_rem_bad,
                                                  OID_LENGTH(ps_rem_bad),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, ps_rem2,
                                                  OID_LENGTH(ps_rem2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &set_sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 961, resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_GENERR,
                               "proxy rejects mismatched remapped SET_ACTION "
                               "OID");
                        } else {
                            OK(0, "setup failed");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            ps_req1, OID_LENGTH(ps_req1),
                            ps_req2, OID_LENGTH(ps_req2),
                            MODE_SET_ACTION, 90962);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, ps_rem1,
                                                  OID_LENGTH(ps_rem1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, ps_rem2,
                                                  OID_LENGTH(ps_rem2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &set_sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 962, resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_NOERROR &&
                               asp->requests[1].status == SNMP_ERR_NOERROR &&
                               snmp_oid_compare(
                                   asp->requests[0].requestvb->name,
                                   asp->requests[0].requestvb->name_length,
                                   ps_req1, OID_LENGTH(ps_req1)) == 0,
                               "proxy accepts matching remapped SET_ACTION "
                               "OIDs");
                        } else {
                            OK(0, "setup failed");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

                /*
                 * 3c-3. Batched proxy MODE_SET_ACTION failure on vb 2 must not
                 *       be overwritten by SNMP_ERR_UNDOFAILED in MODE_SET_UNDO;
                 *       MODE_SET_UNDO only reports UNDOFAILED if all succeeded.
                 */
                {
                    static const oid ps_b1[] = { 1, 3, 6, 1, 99, 90, 3, 0 };
                    static const oid ps_b2[] = { 1, 3, 6, 1, 99, 90, 4, 0 };
                    netsnmp_mib_handler p_hnd;
                    netsnmp_handler_registration p_reg;
                    int undo_rc;

                    memset(&p_hnd, 0, sizeof(p_hnd));
                    memset(&p_reg, 0, sizeof(p_reg));

                    asp = _t128_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9097);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_WRONGVALUE;
                        resp_pdu->errindex = 2;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 97, resp_pdu, cache);
                        asp->mode = MODE_SET_UNDO;
                        asp->reqinfo->mode = MODE_SET_UNDO;
                        undo_rc = proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                                asp->requests);
                        OK(undo_rc == SNMP_ERR_NOERROR &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_WRONGVALUE,
                           "proxy UNDO preserves vb2 WRONGVALUE in batch");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_UNDO, 9098);
                    if (asp) {
                        undo_rc = proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                                asp->requests);
                        OK(undo_rc == SNMP_ERR_UNDOFAILED &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "proxy UNDO returns UNDOFAILED when all succeeded");
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9099);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_TIMED_OUT,
                                &d_sess, 99, NULL, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED,
                           "proxy OP_TIMED_OUT fails all SET_ACTION requests");
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9100);
                    if (asp) {
                        proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                      asp->requests);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy_handler !sp fails all SET_ACTION requests");
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp);
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3c-4. proxy_handler() split-subtree start_a lower-bound
                 *       clamping and proxy_fill_in_session() community
                 *       copy/cleanup.
                 */
                {
                    static const oid ps_root[] = { 1, 3, 6, 1, 99, 90 };
                    static const oid ps_start[] = { 1, 3, 6, 1, 99, 90, 5 };
                    static const oid ps_req[] = { 1, 3, 6, 1, 99, 90, 2 };
                    static const oid ps_u_wire[] = {
                        1, 3, 6, 1, 99, 90, 4, MAX_SUBID
                    };
                    static const oid ps_u_rep[] = {
                        1, 3, 6, 1, 99, 90, 5, 0
                    };
                    static const oid ps_base[] = { 1, 3, 6, 1, 99, 200 };
                    static const oid ps_r_wire[] = {
                        1, 3, 6, 1, 99, 200, 4, MAX_SUBID
                    };
                    static const oid ps_r_rep[] = {
                        1, 3, 6, 1, 99, 200, 5, 0
                    };
                    static const struct {
                        const oid  *base;
                        size_t      base_len;
                        const oid  *exp_wire;
                        size_t      exp_wire_len;
                        const oid  *rep_oid;
                        size_t      rep_len;
                        const char *label;
                    } split_cases[] = {
                        { NULL, 0, ps_u_wire, OID_LENGTH(ps_u_wire),
                          ps_u_rep, OID_LENGTH(ps_u_rep),
                          "unremapped split subtree start_a clamp" },
                        { ps_base, OID_LENGTH(ps_base), ps_r_wire,
                          OID_LENGTH(ps_r_wire), ps_r_rep, OID_LENGTH(ps_r_rep),
                          "remapped split subtree start_a clamp" }
                    };
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL;

                    srv_ss = netsnmp_callback_open(0, _t128_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        netsnmp_subtree split_sub;
                        struct timeval tv;
                        size_t si;

                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        memset(&split_sub, 0, sizeof(split_sub));
                        split_sub.start_a = NETSNMP_REMOVE_CONST(oid *,
                                                                 ps_start);
                        split_sub.start_len = OID_LENGTH(ps_start);
                        p_h.myvoid = &sp;
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        {
                            netsnmp_pdu *dummy_pdu =
                                _t128_create_restricted_bulk_pdu(0, 1);
                            if (dummy_pdu) {
                                _t128_configure_loopback_session(cli_ss,
                                                                 dummy_pdu);
                                _t128_configure_loopback_session(to_cli_ss,
                                                                 dummy_pdu);
                                snmp_free_pdu(dummy_pdu);
                            }
                        }

                        for (si = 0;
                             si < sizeof(split_cases) / sizeof(split_cases[0]);
                             si++) {
                            int step;

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            if (split_cases[si].base_len > 0) {
                                memcpy(sp.base, split_cases[si].base,
                                       split_cases[si].base_len * sizeof(oid));
                                sp.base_len = split_cases[si].base_len;
                            }
                            sp.sess = cli_ss;
                            cap = NULL;

                            asp = _t128_init_delegated_batch(
                                ps_req, OID_LENGTH(ps_req), NULL, 0,
                                MODE_GETNEXT, (long)(9130 + si));
                            if (asp) {
                                asp->requests[0].subtree = &split_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                OKF(cap != NULL && cap->variables &&
                                    cap->variables->name_length ==
                                        split_cases[si].exp_wire_len &&
                                    snmp_oid_compare(
                                        cap->variables->name,
                                        cap->variables->name_length,
                                        split_cases[si].exp_wire,
                                        split_cases[si].exp_wire_len) == 0,
                                    ("proxy_handler: %s",
                                     split_cases[si].label));

                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    snmp_pdu_add_variable(
                                        resp_pdu, split_cases[si].rep_oid,
                                        split_cases[si].rep_len, ASN_INTEGER,
                                        &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    snmp_oid_compare(
                                        asp->requests[0].requestvb->name,
                                        asp->requests[0].requestvb->name_length,
                                        ps_u_rep, OID_LENGTH(ps_u_rep)) == 0,
                                    ("proxy_got_response: %s",
                                     split_cases[si].label));
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }
                        }

#if !defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1)
                        {
                            int c_ver =
#ifndef NETSNMP_DISABLE_SNMPV2C
                                SNMP_VERSION_2c;
#else
                                SNMP_VERSION_1;
#endif
                            int ci;

                            cli_ss->version = c_ver;
                            to_cli_ss->version = c_ver;
                            free(to_cli_ss->community);
                            to_cli_ss->community = (u_char *)strdup("proxycom");
                            to_cli_ss->community_len =
                                to_cli_ss->community ? 8 : 0;

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            sp.sess = cli_ss;

                            /* Case 0: empty PDU community fails cleanly. */
                            free(cli_ss->community);
                            cli_ss->community = NULL;
                            cli_ss->community_len = 0;
                            cap = NULL;
                            asp = _t128_init_delegated_batch(
                                ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                MODE_GET, 9135);
                            if (asp) {
                                asp->pdu->version = c_ver;
                                free(asp->pdu->community);
                                asp->pdu->community = NULL;
                                asp->pdu->community_len = 0;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                OK(cap == NULL &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].status == SNMP_ERR_GENERR &&
                                   cli_ss->community == NULL &&
                                   cli_ss->community_len == 0,
                                   "proxy_fill_in_session fails when PDU "
                                   "lacks community");
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }

                            /*
                             * Cases 1-2: NULL community and -Cc strdup("")
                             * community copy PDU community without leaking.
                             */
                            for (ci = 0; ci < 2; ci++) {
                                int step;

                                free(cli_ss->community);
                                cli_ss->community =
                                    ci ? (u_char *)strdup("") : NULL;
                                cli_ss->community_len = 0;
                                cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                    MODE_GET, (long)(9136 + ci));
                                if (asp) {
                                    asp->pdu->version = c_ver;
                                    free(asp->pdu->community);
                                    asp->pdu->community =
                                        (u_char *)strdup("proxycom");
                                    asp->pdu->community_len =
                                        asp->pdu->community ? 8 : 0;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !cap; step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 100000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    OKF(cap != NULL &&
                                        cap->community_len == 8 &&
                                        memcmp(cap->community, "proxycom",
                                               8) == 0 &&
                                        cli_ss->community == NULL &&
                                        cli_ss->community_len == 0,
                                        ("proxy_fill_in_session copies PDU "
                                         "community (%s)",
                                         ci ? "-Cc empty string" : "NULL"));
                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (cap && resp_pdu) {
                                        resp_pdu->reqid = cap->reqid;
                                        resp_pdu->msgid = cap->msgid;
                                        snmp_pdu_add_variable(
                                            resp_pdu, ps_u_rep,
                                            OID_LENGTH(ps_u_rep), ASN_INTEGER,
                                            &v, sizeof(v));
                                        if (snmp_send(to_cli_ss, resp_pdu)) {
                                            resp_pdu = NULL;
                                            for (step = 0;
                                                 step < 4 &&
                                                     asp->requests[0].delegated;
                                                 step++) {
                                                fd_set fdset;
                                                int numfds = 0, block = 1;

                                                FD_ZERO(&fdset);
                                                snmp_select_info(&numfds,
                                                                 &fdset, &tv,
                                                                 &block);
                                                tv.tv_sec = 0;
                                                tv.tv_usec = 50000;
                                                if (select(numfds, &fdset, NULL,
                                                           NULL, &tv) > 0)
                                                    snmp_read(&fdset);
                                            }
                                        }
                                    }
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR,
                                        ("proxy_fill_in_session response "
                                         "completed (%s)",
                                         ci ? "-Cc empty string" : "NULL"));
                                    if (resp_pdu)
                                        snmp_free_pdu(resp_pdu);
                                    if (cap) {
                                        snmp_free_pdu(cap);
                                        cap = NULL;
                                    }
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup failed");
                                }
                            }
                        }
#endif /* !NETSNMP_DISABLE_SNMPV2C || !NETSNMP_DISABLE_SNMPV1 */

                        /*
                         * 3c-5. Pass-1 inclusive MODE_GET with requestvb->name
                         *       below lower_oid must skip backend send, set
                         *       SNMP_NOSUCHOBJECT, and align mixed batches.
                         */
                        {
                            static const oid lo_short[] = { 1, 3, 6, 0 };
                            static const oid lo_in_range[] = {
                                1, 3, 6, 1, 99, 90, 2, 0
                            };
                            netsnmp_pdu tmp_pdu;
                            size_t pass_i;

                            memset(&tmp_pdu, 0, sizeof(tmp_pdu));
                            cli_ss->version =
#ifndef NETSNMP_DISABLE_SNMPV2C
                                SNMP_VERSION_2c;
#else
                                SNMP_VERSION_3;
#endif
                            to_cli_ss->version = cli_ss->version;
                            tmp_pdu.version = cli_ss->version;
                            _t128_configure_loopback_session(cli_ss, &tmp_pdu);
                            _t128_configure_loopback_session(to_cli_ss,
                                                             &tmp_pdu);

                            for (pass_i = 0; pass_i < 2; pass_i++) {
                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                if (pass_i == 1) {
                                    memcpy(sp.base, p_base, sizeof(p_base));
                                    sp.base_len = OID_LENGTH(p_base);
                                }
                                sp.sess = cli_ss;
                                cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    lo_short, OID_LENGTH(lo_short), NULL, 0,
                                    MODE_GET, (long)(9140 + pass_i));
                                if (asp) {
                                    asp->oldmode = SNMP_MSG_GETNEXT;
                                    asp->requests[0].inclusive = 1;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    OKF(cap == NULL &&
                                        asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[0].inclusive == 1 &&
                                        asp->requests[0].requestvb->type ==
                                            SNMP_NOSUCHOBJECT,
                                        ("proxy Pass-1 MODE_GET < lower_oid "
                                         "returns NOSUCHOBJECT (%s)",
                                         pass_i ? "remapped short" :
                                                  "unremapped"));
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup failed");
                                }
                            }

                            /* Mixed batch: vb0 < lower_oid, vb1 >= lower_oid */
                            for (pass_i = 0; pass_i < 2; pass_i++) {
                                int step;

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                sp.sess = cli_ss;
                                cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    lo_short, OID_LENGTH(lo_short),
                                    lo_in_range, OID_LENGTH(lo_in_range),
                                    MODE_GET, (long)(9142 + pass_i));
                                if (asp) {
                                    asp->oldmode = SNMP_MSG_GETNEXT;
                                    asp->requests[0].inclusive = 1;
                                    asp->requests[1].inclusive = 1;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    asp->requests[1].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !cap; step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 100000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    resp_pdu =
                                        snmp_pdu_create(SNMP_MSG_RESPONSE);
                                    if (cap && resp_pdu) {
                                        resp_pdu->reqid = cap->reqid;
                                        resp_pdu->msgid = cap->msgid;
                                        if (pass_i == 0) {
                                            snmp_pdu_add_variable(
                                                resp_pdu, lo_in_range,
                                                OID_LENGTH(lo_in_range),
                                                ASN_INTEGER, &v, sizeof(v));
                                        } else {
                                            resp_pdu->errstat = SNMP_ERR_GENERR;
                                            resp_pdu->errindex = 1;
                                            snmp_pdu_add_variable(
                                                resp_pdu, lo_in_range,
                                                OID_LENGTH(lo_in_range),
                                                ASN_NULL, NULL, 0);
                                        }
                                        if (snmp_send(to_cli_ss, resp_pdu)) {
                                            resp_pdu = NULL;
                                            for (step = 0;
                                                 step < 4 &&
                                                     asp->requests[1].delegated;
                                                 step++) {
                                                fd_set fdset;
                                                int numfds = 0, block = 1;

                                                FD_ZERO(&fdset);
                                                snmp_select_info(&numfds,
                                                                 &fdset, &tv,
                                                                 &block);
                                                tv.tv_sec = 0;
                                                tv.tv_usec = 50000;
                                                if (select(numfds, &fdset, NULL,
                                                           NULL, &tv) > 0)
                                                    snmp_read(&fdset);
                                            }
                                        }
                                    }
                                    OKF(cap != NULL && cap->variables &&
                                        cap->variables->next_variable == NULL &&
                                        asp->requests[0].requestvb->type ==
                                            SNMP_NOSUCHOBJECT &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[1].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[1].status ==
                                            (pass_i ? SNMP_ERR_GENERR :
                                                      SNMP_ERR_NOERROR),
                                        ("proxy Pass-1 mixed batch < lower_oid "
                                         "(%s)", pass_i ? "errindex=1" :
                                                          "reply"));
                                    if (resp_pdu)
                                        snmp_free_pdu(resp_pdu);
                                    if (cap) {
                                        snmp_free_pdu(cap);
                                        cap = NULL;
                                    }
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup failed");
                                }
                            }

                            /* Mixed batch vb mismatch preserves unsent vb0 */
                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            sp.sess = cli_ss;
                            asp = _t128_init_delegated_batch(
                                lo_short, OID_LENGTH(lo_short),
                                lo_in_range, OID_LENGTH(lo_in_range),
                                MODE_GET, 9144);
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                netsnmp_delegated_cache *pcache;

                                asp->oldmode = SNMP_MSG_GETNEXT;
                                asp->requests[0].inclusive = 1;
                                asp->requests[1].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, lo_in_range,
                                    OID_LENGTH(lo_in_range),
                                    ASN_INTEGER, &v, sizeof(v));
                                snmp_pdu_add_variable(
                                    resp_pdu, lo_in_range,
                                    OID_LENGTH(lo_in_range),
                                    ASN_INTEGER, &v, sizeof(v));
                                pcache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], &sp);
                                if (pcache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        cli_ss, 9144, resp_pdu, pcache);
                                OKF(asp->requests[0].requestvb->type ==
                                        SNMP_NOSUCHOBJECT &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 1 &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status == SNMP_ERR_GENERR,
                                    ("proxy_got_response vb mismatch skips "
                                     "unsent Pass-1 MODE_GET OID "
                                     "(t0=%u s0=%d s1=%d)",
                                     (unsigned)asp->requests[0].requestvb->type,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            } else {
                                OK(0, "allocated proxy Pass-1 mismatch test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

#ifdef NETSNMP_SECMOD_USM
                        /*
                         * 3c-6. Synchronous SNMPv3 probe OP_TIMED_OUT inside
                         *       snmp_async_send_cp() returning 0 preserves
                         *       SNMP_ERR_NOERROR on walks (both off and on
                         *       agent_delegated_list) and errors on MODE_GET.
                         */
                        {
                            netsnmp_session *v3_srv, *v3_cli;

                            v3_srv = netsnmp_callback_open(0, _t128_drop_cb,
                                                           NULL, NULL);
                            v3_cli = v3_srv ?
                                netsnmp_callback_open(v3_srv->local_port, NULL,
                                                      NULL, NULL) : NULL;
                            if (v3_srv && v3_cli) {
                                int m_i;
                                static const int tm_modes[3] = {
                                    MODE_GETNEXT, MODE_GETNEXT, MODE_GET
                                };

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                sp.sess = v3_cli;
                                v3_cli->version = SNMP_VERSION_3;
                                v3_cli->retries = 0;
                                v3_cli->timeout = 1000;
                                free(v3_cli->securityName);
                                v3_cli->securityName = strdup("u1");
                                v3_cli->securityNameLen =
                                    v3_cli->securityName ? 2 : 0;
                                v3_cli->securityModel = SNMP_SEC_MODEL_USM;
                                v3_cli->securityLevel = SNMP_SEC_LEVEL_NOAUTH;

                                for (m_i = 0; m_i < 3; m_i++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval dtv;

                                    v3_cli->flags &= ~SNMP_FLAGS_DONT_PROBE;
                                    v3_cli->securityEngineIDLen = 0;
                                    SNMP_FREE(v3_cli->securityEngineID);
                                    asp = _t128_init_delegated_batch(
                                        ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                        tm_modes[m_i], (long)(9145 + m_i));
                                    if (asp) {
                                        if (m_i == 0)
                                            netsnmp_remove_from_delegated(asp);
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                        OKF(asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            asp->requests[0].status ==
                                                (tm_modes[m_i] == MODE_GET ?
                                                 SNMP_ERR_GENERR :
                                                 SNMP_ERR_NOERROR),
                                            ("proxy sync v3 OP_TIMED_OUT "
                                             "case %d", m_i));
                                        free_agent_snmp_session(asp);
                                    } else {
                                        OK(0, "setup failed");
                                    }
                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &dtv,
                                                     &block);
                                    dtv.tv_sec = 0;
                                    dtv.tv_usec = 10000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &dtv) > 0)
                                        snmp_read(&fdset);
                                }
                            } else {
                                OK(0, "setup failed");
                            }
                            if (v3_cli)
                                snmp_close(v3_cli);
                            if (v3_srv)
                                snmp_close(v3_srv);
                        }
#endif /* NETSNMP_SECMOD_USM */

                        /*
                         * 3c-10. proxy_handler() error paths mark all requests
                         *        even when agent_req_info is NULL, preserve
                         *        unsent Pass-1 requests, and avoid clamping
                         *        requests already inside (pred(start_a),
                         *        start_a) backward.
                         */
                        {
                            static const oid ps_lo_short[] = { 1, 3, 6, 0 };
                            static const oid ps_lo_in_range[] = {
                                1, 3, 6, 1, 99, 90, 2, 0
                            };
                            static const oid ps_gap_u[] = {
                                1, 3, 6, 1, 99, 90, 4, MAX_SUBID, 5
                            };
                            static const oid ps_gap_r[] = {
                                1, 3, 6, 1, 99, 200, 4, MAX_SUBID, 5
                            };
                            oid long_oid[MAX_OID_LEN];
                            netsnmp_agent_session d_asp;
                            netsnmp_pdu d_pdu;
                            netsnmp_agent_request_info d_ri;
                            netsnmp_request_info d_reqs[2];
                            netsnmp_variable_list *d_vb = NULL;
                            netsnmp_transport *fail_tr;
                            netsnmp_session fail_tmpl, *fail_ss;
                            size_t li;

                            for (li = 0; li < MAX_OID_LEN; li++)
                                long_oid[li] = (li < 6) ? ps_root[li] :
                                                          (oid)(li + 1);

                            /* Direct caller without request->agent_req_info */
                            for (si = 0; si < 3; si++) {
                                fail_tr = NULL;
                                fail_ss = NULL;
                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                d_vb = NULL;
                                memset(&d_ri, 0, sizeof(d_ri));
                                memset(d_reqs, 0, sizeof(d_reqs));
                                memset(&d_asp, 0, sizeof(d_asp));
                                memset(&d_pdu, 0, sizeof(d_pdu));
                                d_ri.mode = (si == 1) ? MODE_GETNEXT : MODE_GET;
                                if (si == 0) {
#if !defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1)
                                    sp.sess = cli_ss;
                                    free(cli_ss->community);
                                    cli_ss->community = NULL;
                                    cli_ss->community_len = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                                    cli_ss->version = SNMP_VERSION_2c;
#else
                                    cli_ss->version = SNMP_VERSION_1;
#endif
                                    snmp_varlist_add_variable(
                                        &d_vb, ps_u_rep, OID_LENGTH(ps_u_rep),
                                        ASN_NULL, NULL, 0);
                                    snmp_varlist_add_variable(
                                        &d_vb, ps_u_rep, OID_LENGTH(ps_u_rep),
                                        ASN_NULL, NULL, 0);
#else
                                    continue;
#endif
                                } else if (si == 1) {
                                    memcpy(sp.base, ps_base, sizeof(ps_base));
                                    sp.base_len = OID_LENGTH(ps_base);
                                    sp.name_len = OID_LENGTH(ps_root) - 2;
                                    sp.sess = cli_ss;
                                    snmp_varlist_add_variable(
                                        &d_vb, long_oid, MAX_OID_LEN - 1,
                                        ASN_NULL, NULL, 0);
                                    snmp_varlist_add_variable(
                                        &d_vb, long_oid, MAX_OID_LEN - 1,
                                        ASN_NULL, NULL, 0);
                                } else {
                                    fail_tr = SNMP_MALLOC_TYPEDEF(
                                        netsnmp_transport);
                                    if (fail_tr) {
                                        fail_tr->sock = NETSNMP_INVALID_SOCKET;
                                        fail_tr->msgMaxSize = 65507;
                                        fail_tr->f_send = _t128_fail_send;
                                        fail_tr->f_close = _t128_fail_close;
                                    }
                                    snmp_sess_init(&fail_tmpl);
                                    fail_tmpl.retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                                    fail_tmpl.version = SNMP_VERSION_2c;
                                    fail_tmpl.community =
                                        (u_char *)NETSNMP_REMOVE_CONST(
                                            char *, "proxycom");
                                    fail_tmpl.community_len = 8;
#elif defined(NETSNMP_SECMOD_USM)
                                    fail_tmpl.version = SNMP_VERSION_3;
                                    fail_tmpl.securityModel =
                                        SNMP_SEC_MODEL_USM;
                                    fail_tmpl.securityLevel =
                                        SNMP_SEC_LEVEL_NOAUTH;
                                    fail_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                                    fail_tmpl.securityName =
                                        NETSNMP_REMOVE_CONST(char *, "u1");
                                    fail_tmpl.securityNameLen = 2;
#endif
                                    fail_ss = fail_tr ?
                                        snmp_add(&fail_tmpl, fail_tr, NULL,
                                                 NULL) : NULL;
                                    sp.sess = fail_ss;
                                    d_asp.pdu = &d_pdu;
                                    d_ri.asp = &d_asp;
                                    snmp_varlist_add_variable(
                                        &d_vb, ps_u_rep, OID_LENGTH(ps_u_rep),
                                        ASN_NULL, NULL, 0);
                                    snmp_varlist_add_variable(
                                        &d_vb, ps_u_rep, OID_LENGTH(ps_u_rep),
                                        ASN_NULL, NULL, 0);
                                }
                                if (d_vb && d_vb->next_variable && sp.sess) {
                                    d_reqs[0].requestvb = d_vb;
                                    d_reqs[0].next = &d_reqs[1];
                                    d_reqs[1].requestvb = d_vb->next_variable;
                                    d_reqs[1].prev = &d_reqs[0];
                                    proxy_handler(&p_h, &p_r, &d_ri, d_reqs);
                                    OKF(d_reqs[0].status == SNMP_ERR_GENERR &&
                                        d_reqs[1].status == SNMP_ERR_GENERR &&
                                        d_reqs[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        d_reqs[1].delegated ==
                                            REQUEST_IS_NOT_DELEGATED,
                                        ("proxy_handler direct caller error "
                                         "marks all requests (case=%lu)",
                                         (unsigned long)si));
                                } else {
                                    OK(0, "setup proxy direct caller test");
                                }
                                snmp_free_varbind(d_vb);
                                if (fail_ss)
                                    snmp_close(fail_ss);
                                else if (fail_tr)
                                    netsnmp_transport_free(fail_tr);
                            }

                            /* Mixed Pass-1 inclusive batch preserves vb0 */
                            for (si = 0; si < 2; si++) {
                                fail_tr = NULL;
                                fail_ss = NULL;
                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                if (si == 0) {
#if !defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1)
                                    asp = _t128_init_delegated_batch(
                                        ps_lo_short, OID_LENGTH(ps_lo_short),
                                        ps_lo_in_range,
                                        OID_LENGTH(ps_lo_in_range),
                                        MODE_GET, 9150);
                                    sp.sess = cli_ss;
                                    free(cli_ss->community);
                                    cli_ss->community = NULL;
                                    cli_ss->community_len = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                                    cli_ss->version = SNMP_VERSION_2c;
                                    if (asp)
                                        asp->pdu->version = SNMP_VERSION_2c;
#else
                                    cli_ss->version = SNMP_VERSION_1;
                                    if (asp)
                                        asp->pdu->version = SNMP_VERSION_1;
#endif
                                    if (asp) {
                                        free(asp->pdu->community);
                                        asp->pdu->community = NULL;
                                        asp->pdu->community_len = 0;
                                    }
#else
                                    continue;
#endif
                                } else {
                                    asp = _t128_init_delegated_batch(
                                        ps_lo_short, OID_LENGTH(ps_lo_short),
                                        ps_lo_in_range,
                                        OID_LENGTH(ps_lo_in_range),
                                        MODE_GET, 9151);
                                    fail_tr = SNMP_MALLOC_TYPEDEF(
                                        netsnmp_transport);
                                    if (fail_tr) {
                                        fail_tr->sock = NETSNMP_INVALID_SOCKET;
                                        fail_tr->msgMaxSize = 65507;
                                        fail_tr->f_send = _t128_fail_send;
                                        fail_tr->f_close = _t128_fail_close;
                                    }
                                    snmp_sess_init(&fail_tmpl);
                                    fail_tmpl.retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                                    fail_tmpl.version = SNMP_VERSION_2c;
                                    fail_tmpl.community =
                                        (u_char *)NETSNMP_REMOVE_CONST(
                                            char *, "proxycom");
                                    fail_tmpl.community_len = 8;
                                    if (asp) {
                                        asp->pdu->version = SNMP_VERSION_2c;
                                        free(asp->pdu->community);
                                        asp->pdu->community =
                                            (u_char *)strdup("proxycom");
                                        asp->pdu->community_len =
                                            asp->pdu->community ? 8 : 0;
                                    }
#elif defined(NETSNMP_SECMOD_USM)
                                    fail_tmpl.version = SNMP_VERSION_3;
                                    fail_tmpl.securityModel =
                                        SNMP_SEC_MODEL_USM;
                                    fail_tmpl.securityLevel =
                                        SNMP_SEC_LEVEL_NOAUTH;
                                    fail_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                                    fail_tmpl.securityName =
                                        NETSNMP_REMOVE_CONST(char *, "u1");
                                    fail_tmpl.securityNameLen = 2;
                                    if (asp) {
                                        asp->pdu->version = SNMP_VERSION_3;
                                        asp->pdu->securityModel =
                                            SNMP_SEC_MODEL_USM;
                                        asp->pdu->securityLevel =
                                            SNMP_SEC_LEVEL_NOAUTH;
                                    }
#endif
                                    fail_ss = fail_tr ?
                                        snmp_add(&fail_tmpl, fail_tr, NULL,
                                                 NULL) : NULL;
                                    sp.sess = fail_ss;
                                }
                                if (asp && sp.sess) {
                                    asp->oldmode = SNMP_MSG_GETNEXT;
                                    asp->requests[0].inclusive = 1;
                                    asp->requests[1].inclusive = 1;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    asp->requests[1].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    OKF(asp->requests[0].requestvb->type ==
                                            SNMP_NOSUCHOBJECT &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[1].status ==
                                            SNMP_ERR_GENERR &&
                                        asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[1].delegated ==
                                            REQUEST_IS_NOT_DELEGATED,
                                        ("proxy_handler setup/send error skips "
                                         "unsent Pass-1 vb0 (case=%lu)",
                                         (unsigned long)si));
                                } else {
                                    OK(0, "setup proxy Pass-1 error test");
                                }
                                free_agent_snmp_session(asp);
                                if (fail_ss)
                                    snmp_close(fail_ss);
                                else if (fail_tr)
                                    netsnmp_transport_free(fail_tr);
                            }

                            /* Request in (pred(start_a), start_a) kept */
                            {
                                netsnmp_pdu *dummy_pdu =
                                    _t128_create_restricted_bulk_pdu(0, 1);

                                if (dummy_pdu) {
                                    _t128_configure_loopback_session(
                                        cli_ss, dummy_pdu);
                                    snmp_free_pdu(dummy_pdu);
                                }
                            }
                            for (si = 0; si < 2; si++) {
                                const oid *exp_g = si ? ps_gap_r : ps_gap_u;
                                size_t exp_g_len = si ?
                                    OID_LENGTH(ps_gap_r) :
                                    OID_LENGTH(ps_gap_u);
                                int step;

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                if (si) {
                                    memcpy(sp.base, ps_base, sizeof(ps_base));
                                    sp.base_len = OID_LENGTH(ps_base);
                                }
                                sp.sess = cli_ss;
                                cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    ps_gap_u, OID_LENGTH(ps_gap_u), NULL, 0,
                                    MODE_GETNEXT, (long)(9154 + si));
                                if (asp) {
                                    asp->requests[0].subtree = &split_sub;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !cap; step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 100000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    OKF(cap != NULL && cap->variables &&
                                        cap->variables->name_length ==
                                            exp_g_len &&
                                        snmp_oid_compare(
                                            cap->variables->name,
                                            cap->variables->name_length,
                                            exp_g, exp_g_len) == 0,
                                        ("proxy_handler preserves OID in "
                                         "(pred(start_a), start_a) (remap=%lu)",
                                         (unsigned long)si));
                                    if (cap) {
                                        snmp_free_pdu(cap);
                                        cap = NULL;
                                    }
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup failed");
                                }
                            }
                        }
                    } else {
                        OK(0, "opened callback sessions for proxy 3c-4");
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && !defined(WIN32)
                /*
                 * 3c-7. Invalid proxy config closes ss without leaking, and
                 *       OP_DISCONNECT + proxy_free_config() preserves
                 *       simple_proxy across pending OP_TIMED_OUT reaping.
                 */
                {
                    static const oid px_oid[] = { 1, 3, 6, 1, 3, 127 };
                    static const oid px_q[] = { 1, 3, 6, 1, 3, 127, 1, 0 };
                    netsnmp_transport *listener;
                    struct sockaddr_in sin;
                    socklen_t sinlen = sizeof(sin);
                    char px_line[128];

                    memset(&sin, 0, sizeof(sin));
                    listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1,
                                                         "tcp");
                    if (listener &&
                        getsockname(listener->sock, (struct sockaddr *)&sin,
                                    &sinlen) == 0) {
                        int cfd;
                        netsnmp_subtree *px_sub;
                        netsnmp_mib_handler *px_hnd;
                        struct simple_proxy *px_sp;
                        char cfg_line[128];

                        snprintf(px_line, sizeof(px_line),
                                 "-v2c -c public tcp:127.0.0.1:%d "
                                 ".1.3.bad..oid", ntohs(sin.sin_port));
                        strcpy(cfg_line, px_line);
                        proxy_parse_config("proxy", cfg_line);
                        {
                            int tmp_fd = _t128_accept_wait(listener, 50000);
                            if (tmp_fd >= 0)
                                close(tmp_fd);
                        }
                        px_sub = netsnmp_subtree_find(px_oid,
                                                      OID_LENGTH(px_oid), NULL,
                                                      "");
                        OK(px_sub == NULL ||
                           snmp_oid_compare(px_sub->name_a, px_sub->namelen,
                                            px_oid, OID_LENGTH(px_oid)) != 0,
                           "proxy_parse_config cleans up ss on bad OID");

                        snprintf(px_line, sizeof(px_line),
                                 "-v2c -c public tcp:127.0.0.1:%d "
                                 ".1.3.6.1.3.127 bad..base",
                                 ntohs(sin.sin_port));
                        strcpy(cfg_line, px_line);
                        proxy_parse_config("proxy", cfg_line);
                        {
                            int tmp_fd = _t128_accept_wait(listener, 50000);
                            if (tmp_fd >= 0)
                                close(tmp_fd);
                        }
                        px_sub = netsnmp_subtree_find(px_oid,
                                                      OID_LENGTH(px_oid), NULL,
                                                      "");
                        OK(px_sub == NULL ||
                           snmp_oid_compare(px_sub->name_a, px_sub->namelen,
                                            px_oid, OID_LENGTH(px_oid)) != 0,
                           "proxy_parse_config cleans up ss on bad base OID");

                        snprintf(px_line, sizeof(px_line),
                                 "-v2c -c public tcp:127.0.0.1:%d "
                                 ".1.3.6.1.3.127",
                                 ntohs(sin.sin_port));
                        strcpy(cfg_line, px_line);
                        proxy_parse_config("proxy", cfg_line);
                        cfd = _t128_accept_wait(listener, 1000000);
                        px_sub = netsnmp_subtree_find(px_oid,
                                                      OID_LENGTH(px_oid), NULL,
                                                      "");
                        px_hnd = px_sub ?
                            netsnmp_find_handler_by_name(px_sub->reginfo,
                                                         "proxy") : NULL;
                        px_sp = px_hnd ? px_hnd->myvoid : NULL;
                        if (px_sp) {
                            struct simple_proxy *px_next = px_sp->next;
                            netsnmp_subtree *px_sub2;
                            netsnmp_mib_handler *px_hnd2;

                            strcpy(cfg_line, px_line);
                            proxy_parse_config("proxy", cfg_line);
                            {
                                int tmp_fd = _t128_accept_wait(listener, 50000);
                                if (tmp_fd >= 0)
                                    close(tmp_fd);
                            }
                            px_sub2 = netsnmp_subtree_find(
                                px_oid, OID_LENGTH(px_oid), NULL, "");
                            px_hnd2 = px_sub2 ?
                                netsnmp_find_handler_by_name(px_sub2->reginfo,
                                                             "proxy") : NULL;
                            OK(px_sub2 == px_sub && px_hnd2 == px_hnd &&
                               px_hnd2->myvoid == px_sp &&
                               px_sp->next == px_next && px_sp->refcnt == 1,
                               "proxy_parse_config cleans up duplicate reg");
                        }
                        if (cfd >= 0 && px_sp && px_sp->sess) {
                            int step;

                            asp = _t128_init_delegated_batch(
                                px_q, OID_LENGTH(px_q), NULL, 0, MODE_GETNEXT,
                                9149);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                close(cfd);
                                cfd = -1;
                                for (step = 0; step < 20 && px_sp->sess;
                                     step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval ptv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(px_sp->sess == NULL,
                                   "OP_DISCONNECT clears proxy sess before "
                                   "reconfig");
                                proxy_free_config();
                                {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval ptv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                }
                                OK(asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].subtree == NULL,
                                   "OP_DISCONNECT + proxy_free_config + "
                                   "OP_TIMED_OUT finishes safely");
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }
                        } else {
                            OK(0, "setup TCP proxy OP_DISCONNECT test");
                        }
                        if (cfd >= 0)
                            close(cfd);
                        proxy_free_config();

                        /* Non-NULL -Cn context registration and teardown. */
                        {
                            static const oid p_ctx[] = {
                                1, 3, 6, 1, 3, 129
                            };
                            netsnmp_subtree *c_sub;
                            netsnmp_mib_handler *c_hnd;
                            struct simple_proxy *c_sp;
                            int c_fd = -1;

                            snprintf(px_line, sizeof(px_line),
                                     "-v2c -c public -Cn t128ctx "
                                     "tcp:127.0.0.1:%d .1.3.6.1.3.129",
                                     ntohs(sin.sin_port));
                            strcpy(cfg_line, px_line);
                            proxy_parse_config("proxy", cfg_line);
                            c_fd = _t128_accept_wait(listener, 1000000);
                            c_sub = netsnmp_subtree_find(
                                p_ctx, OID_LENGTH(p_ctx), NULL, "t128ctx");
                            c_hnd = c_sub ?
                                netsnmp_find_handler_by_name(c_sub->reginfo,
                                                             "proxy") : NULL;
                            c_sp = c_hnd ? c_hnd->myvoid : NULL;
                            OK(c_fd >= 0 && c_sub != NULL && c_sp != NULL &&
                               c_sub->reginfo->contextName &&
                               strcmp(c_sub->reginfo->contextName,
                                      "t128ctx") == 0 &&
                               c_sp->context &&
                               strcmp(c_sp->context, "t128ctx") == 0,
                               "proxy_parse_config registers -Cn context");
                            if (c_fd >= 0)
                                close(c_fd);
                            proxy_free_config();
                            c_sub = netsnmp_subtree_find(
                                p_ctx, OID_LENGTH(p_ctx), NULL, "t128ctx");
                            OK(c_sub == NULL ||
                               snmp_oid_compare(c_sub->name_a, c_sub->namelen,
                                                p_ctx, OID_LENGTH(p_ctx)) != 0,
                               "proxy_free_config unregisters -Cn context");
                        }
                    } else {
                        OK(0, "opened TCP listener for proxy 3c-7");
                    }
                    if (listener) {
                        listener->f_close(listener);
                        netsnmp_transport_free(listener);
                    }
                }
#endif /* TCP_DOMAIN && !NO_LISTEN && !DISABLE_SNMPV2C && !WIN32 */

                /*
                 * 3c-8. proxy_got_response() rejects < prefix OID regressions
                 *       on GETNEXT/GETBULK and treats OP_TIMED_OUT with NULL
                 *       localinfo as SNMP_ERR_GENERR.
                 */
                {
                    static const oid low_oid[] = { 1, 3, 6, 1, 4, 1, 1, 0 };
                    static const int wmodes[2] = {
                        MODE_GETNEXT, MODE_GETBULK
                    };
                    size_t wi;
                    long iv = 77;

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_base, sizeof(p_base));
                    sp.name_len = OID_LENGTH(p_base);
                    memcpy(sp.base, p_base, sizeof(p_base));
                    sp.base_len = OID_LENGTH(p_base);
                    sp.sess = &d_sess;

                    for (wi = 0; wi < 2; wi++) {
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                            wmodes[wi], (long)(9170 + wi));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, low_oid,
                                                  OID_LENGTH(low_oid),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(70 + wi), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].status == SNMP_ERR_GENERR &&
                                asp->requests[0].requestvb->type == ASN_NULL,
                                ("proxy_got_response rejects < prefix OID "
                                 "(mode=%d)", wmodes[wi]));
                        } else {
                            OK(0, "allocated proxy < prefix regression test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    /*
                     * Compliant OID inside (pred(prefix), prefix) is retried
                     * via ASN_PRIV_RETRY without failing, while <= pred fails.
                     */
                    {
                        static const oid gap_oid[] = {
                            1, 3, 6, 1, 99, 89, MAX_SUBID, 0
                        };
                        static const oid at_pred_oid[] = {
                            1, 3, 6, 1, 99, 89, MAX_SUBID
                        };

                        for (wi = 0; wi < 2; wi++) {
                            asp = _t128_init_delegated_batch(
                                p_base, OID_LENGTH(p_base), NULL, 0,
                                wmodes[wi], (long)(9166 + wi));
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                asp->requests[0].inclusive = 1;
                                snmp_pdu_add_variable(resp_pdu, gap_oid,
                                                      OID_LENGTH(gap_oid),
                                                      ASN_INTEGER, &iv,
                                                      sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    &sp);
                                if (cache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(66 + wi), resp_pdu,
                                        cache);
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 1 &&
                                    asp->requests[0].requestvb->type ==
                                        ASN_PRIV_RETRY &&
                                    snmp_oid_compare(
                                        asp->requests[0].requestvb->name,
                                        asp->requests[0].requestvb->name_length,
                                        p_base, OID_LENGTH(p_base)) == 0,
                                    ("proxy_got_response retries compliant OID "
                                     "in (pred, prefix) gap (mode=%d)",
                                     wmodes[wi]));
                            } else {
                                OK(0, "allocated proxy gap OID test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GETNEXT,
                            9168);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, at_pred_oid,
                                                  OID_LENGTH(at_pred_oid),
                                                  ASN_INTEGER, &iv,
                                                  sizeof(iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 68, resp_pdu, cache);
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[0].requestvb->type == ASN_NULL,
                               "proxy_got_response rejects <= pred(prefix) "
                               "regression");
                        } else {
                            OK(0, "allocated proxy pred boundary test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GETNEXT,
                        9172);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        if (cache)
                            proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                               &d_sess, 72, NULL, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR,
                           "proxy_got_response fails OP_TIMED_OUT when "
                           "localinfo is NULL");
                        free_agent_snmp_session(asp);
                    } else {
                        OK(0, "setup failed");
                    }

                    /*
                     * 3c-11. Split-subtree (pred(start_a), start_a) gap inside
                     *        prefix skips compliant OIDs cleanly while
                     *        rejecting <= pred(start_a).
                     */
                    {
                        static const oid ss_root[] = { 1, 3, 6, 1, 99, 90 };
                        static const oid ss_start[] = {
                            1, 3, 6, 1, 99, 90, 5
                        };
                        static const oid ss_req[] = { 1, 3, 6, 1, 99, 90, 2 };
                        static const oid ss_base[] = { 1, 3, 6, 1, 99, 200 };
                        static const oid ss_u_gap[] = {
                            1, 3, 6, 1, 99, 90, 4, MAX_SUBID, 1
                        };
                        static const oid ss_r_gap[] = {
                            1, 3, 6, 1, 99, 200, 4, MAX_SUBID, 1
                        };
                        static const oid ss_u_pred[] = {
                            1, 3, 6, 1, 99, 90, 4, MAX_SUBID
                        };
                        static const oid ss_r_pred[] = {
                            1, 3, 6, 1, 99, 200, 4, MAX_SUBID
                        };
                        netsnmp_subtree split_sub;
                        size_t sgi;

                        memset(&split_sub, 0, sizeof(split_sub));
                        split_sub.start_a =
                            NETSNMP_REMOVE_CONST(oid *, ss_start);
                        split_sub.start_len = OID_LENGTH(ss_start);

                        for (sgi = 0; sgi < 6; sgi++) {
                            int remap = (int)(sgi & 1);
                            int is_inc = (sgi >= 2 && sgi < 4);
                            int is_reg = (sgi >= 4);
                            const oid *req_o = is_inc ? ss_start : ss_req;
                            size_t req_l = is_inc ?
                                OID_LENGTH(ss_start) : OID_LENGTH(ss_req);
                            const oid *rep_o = is_reg ?
                                (remap ? ss_r_pred : ss_u_pred) :
                                (remap ? ss_r_gap : ss_u_gap);
                            size_t rep_l = is_reg ?
                                (remap ? OID_LENGTH(ss_r_pred) :
                                         OID_LENGTH(ss_u_pred)) :
                                (remap ? OID_LENGTH(ss_r_gap) :
                                         OID_LENGTH(ss_u_gap));

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ss_root, sizeof(ss_root));
                            sp.name_len = OID_LENGTH(ss_root);
                            if (remap) {
                                memcpy(sp.base, ss_base, sizeof(ss_base));
                                sp.base_len = OID_LENGTH(ss_base);
                            }
                            sp.sess = &d_sess;
                            asp = _t128_init_delegated_batch(
                                req_o, req_l, NULL, 0, MODE_GETNEXT,
                                (long)(9180 + sgi));
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->requests[0].subtree = &split_sub;
                                if (is_inc)
                                    asp->requests[0].inclusive = 2;
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, rep_o, rep_l, ASN_INTEGER,
                                    &iv, sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    &sp);
                                if (cache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(80 + sgi), resp_pdu,
                                        cache);
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        (is_reg ? SNMP_ERR_GENERR :
                                                  SNMP_ERR_NOERROR) &&
                                    asp->requests[0].inclusive == 0 &&
                                    asp->requests[0].requestvb->type ==
                                        (is_reg ? ASN_NULL : ASN_PRIV_RETRY) &&
                                    (is_reg ||
                                     snmp_oid_compare(
                                         asp->requests[0].requestvb->name,
                                         asp->requests[0].requestvb->
                                             name_length,
                                         ss_u_gap, OID_LENGTH(ss_u_gap)) == 0),
                                    ("proxy_got_response split-subtree gap "
                                     "case=%lu", (unsigned long)sgi));
                            } else {
                                OK(0, "allocated split-subtree gap test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        /*
                         * target > lower_oid with inclusive == 1 must retain
                         * original target and inclusive flag across multi-step
                         * predecessor-gap retries instead of accepting
                         * O2 < target.
                         */
                        {
                            static const oid ss_target[] = {
                                1, 3, 6, 1, 99, 90, 8
                            };
                            static const oid ss_t_r[] = {
                                1, 3, 6, 1, 99, 200, 8
                            };
                            static const oid ss_tg_u1[] = {
                                1, 3, 6, 1, 99, 90, 7, MAX_SUBID, 1
                            };
                            static const oid ss_tg_u2[] = {
                                1, 3, 6, 1, 99, 90, 7, MAX_SUBID, 2
                            };
                            static const oid ss_tg_r1[] = {
                                1, 3, 6, 1, 99, 200, 7, MAX_SUBID, 1
                            };
                            static const oid ss_tg_r2[] = {
                                1, 3, 6, 1, 99, 200, 7, MAX_SUBID, 2
                            };
                            long iv = 42;
                            int rm_i;
                            static const int rx_op =
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE;

                            for (rm_i = 0; rm_i < 2; rm_i++) {
                                const oid *g1 = rm_i ? ss_tg_r1 : ss_tg_u1;
                                size_t g1l = rm_i ? OID_LENGTH(ss_tg_r1) :
                                                    OID_LENGTH(ss_tg_u1);
                                const oid *g2 = rm_i ? ss_tg_r2 : ss_tg_u2;
                                size_t g2l = rm_i ? OID_LENGTH(ss_tg_r2) :
                                                    OID_LENGTH(ss_tg_u2);
                                const oid *hit = rm_i ? ss_t_r : ss_target;
                                size_t hitl = rm_i ? OID_LENGTH(ss_t_r) :
                                                     OID_LENGTH(ss_target);

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ss_root, sizeof(ss_root));
                                sp.name_len = OID_LENGTH(ss_root);
                                if (rm_i) {
                                    memcpy(sp.base, ss_base, sizeof(ss_base));
                                    sp.base_len = OID_LENGTH(ss_base);
                                }
                                sp.sess = &d_sess;
                                asp = _t128_init_delegated_batch(
                                    ss_target, OID_LENGTH(ss_target), NULL, 0,
                                    MODE_GETNEXT, (long)(9280 + rm_i));
                                if (asp) {
                                    int step1_ok = 0, step2_ok = 0;
                                    int step3_ok = 0;

                                    asp->requests[0].subtree = &split_sub;
                                    asp->requests[0].inclusive = 1;
                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (resp_pdu) {
                                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                                        resp_pdu->errindex = 0;
                                        snmp_pdu_add_variable(
                                            resp_pdu, g1, g1l, ASN_INTEGER,
                                            &iv, sizeof(iv));
                                        cache = netsnmp_create_delegated_cache(
                                            NULL, NULL, asp->reqinfo,
                                            &asp->requests[0], &sp);
                                        if (cache)
                                            proxy_got_response(
                                                rx_op, &d_sess, 280 + rm_i,
                                                resp_pdu, cache);
                                        step1_ok =
                                            (asp->requests[0].status ==
                                                 SNMP_ERR_NOERROR &&
                                             asp->requests[0].inclusive == 1 &&
                                             asp->requests[0].requestvb->type ==
                                                 ASN_PRIV_RETRY &&
                                             snmp_oid_compare(
                                                 asp->requests[0].
                                                     requestvb->name,
                                                 asp->requests[0].
                                                     requestvb->name_length,
                                                 ss_target,
                                                 OID_LENGTH(ss_target)) == 0);
                                        snmp_free_pdu(resp_pdu);
                                    }

                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (resp_pdu) {
                                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                                        resp_pdu->errindex = 0;
                                        asp->requests[0].delegated =
                                            REQUEST_IS_DELEGATED;
                                        snmp_pdu_add_variable(
                                            resp_pdu, g2, g2l, ASN_INTEGER,
                                            &iv, sizeof(iv));
                                        cache = netsnmp_create_delegated_cache(
                                            NULL, NULL, asp->reqinfo,
                                            &asp->requests[0], &sp);
                                        if (cache)
                                            proxy_got_response(
                                                rx_op, &d_sess, 282 + rm_i,
                                                resp_pdu, cache);
                                        step2_ok =
                                            (asp->requests[0].status ==
                                                 SNMP_ERR_NOERROR &&
                                             asp->requests[0].inclusive == 1 &&
                                             asp->requests[0].requestvb->type ==
                                                 ASN_PRIV_RETRY &&
                                             snmp_oid_compare(
                                                 asp->requests[0].
                                                     requestvb->name,
                                                 asp->requests[0].
                                                     requestvb->name_length,
                                                 ss_target,
                                                 OID_LENGTH(ss_target)) == 0);
                                        snmp_free_pdu(resp_pdu);
                                    }

                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (resp_pdu) {
                                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                                        resp_pdu->errindex = 0;
                                        asp->requests[0].delegated =
                                            REQUEST_IS_DELEGATED;
                                        snmp_pdu_add_variable(
                                            resp_pdu, hit, hitl, ASN_INTEGER,
                                            &iv, sizeof(iv));
                                        cache = netsnmp_create_delegated_cache(
                                            NULL, NULL, asp->reqinfo,
                                            &asp->requests[0], &sp);
                                        if (cache)
                                            proxy_got_response(
                                                rx_op, &d_sess, 284 + rm_i,
                                                resp_pdu, cache);
                                        step3_ok =
                                            (asp->requests[0].status ==
                                                 SNMP_ERR_NOERROR &&
                                             asp->requests[0].inclusive == 0 &&
                                             asp->requests[0].requestvb->type ==
                                                 ASN_INTEGER &&
                                             snmp_oid_compare(
                                                 asp->requests[0].
                                                     requestvb->name,
                                                 asp->requests[0].
                                                     requestvb->name_length,
                                                 ss_target,
                                                 OID_LENGTH(ss_target)) == 0);
                                        snmp_free_pdu(resp_pdu);
                                    }

                                    OKF(step1_ok && step2_ok && step3_ok,
                                        ("proxy inclusive target > lower_oid "
                                         "retains target across gap "
                                         "(remap=%d %d/%d/%d)",
                                         rm_i, step1_ok, step2_ok, step3_ok));
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup target > lower_oid test");
                                }
                            }
                        }

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                        /*
                         * Multi-varbind gap-cursor chaining (tail->next = cur)
                         * and unused cursor slot reuse (if (unused)).
                         */
                        {
                            static const oid mc_t1[] = {
                                1, 3, 6, 1, 99, 90, 8
                            };
                            static const oid mc_t2[] = {
                                1, 3, 6, 1, 99, 90, 9
                            };
                            static const oid mc_g1a[] = {
                                1, 3, 6, 1, 99, 200, 7, MAX_SUBID, 1
                            };
                            static const oid mc_g1b[] = {
                                1, 3, 6, 1, 99, 200, 8, MAX_SUBID, 1
                            };
                            static const oid mc_t1_r[] = {
                                1, 3, 6, 1, 99, 200, 8
                            };
                            static const oid mc_g2b[] = {
                                1, 3, 6, 1, 99, 200, 8, MAX_SUBID, 2
                            };
                            static const oid mc_g1a_alt[] = {
                                1, 3, 6, 1, 99, 200, 7, MAX_SUBID, 5
                            };
                            static const oid mc_t2_r[] = {
                                1, 3, 6, 1, 99, 200, 9
                            };
                            netsnmp_session *mc_srv, *mc_cli;
                            netsnmp_pdu *mc_cap = NULL;
                            struct simple_proxy sp_a, sp_b;
                            netsnmp_mib_handler mc_h;
                            netsnmp_handler_registration mc_r;
                            netsnmp_pdu *dummy_p;
                            int step, chain_ok = 0, reuse_ok = 0;
                            long mc_v = 9;
                            static const int rx_op =
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE;

                            mc_srv = netsnmp_callback_open(0, _t128_capture_cb,
                                                           NULL, NULL);
                            if (mc_srv)
                                mc_srv->callback_magic = &mc_cap;
                            mc_cli = mc_srv ?
                                netsnmp_callback_open(mc_srv->local_port, NULL,
                                                      NULL, NULL) : NULL;
                            dummy_p = _t128_create_restricted_bulk_pdu(0, 1);
                            if (mc_cli && dummy_p)
                                _t128_configure_loopback_session(mc_cli,
                                                                 dummy_p);
                            if (dummy_p)
                                snmp_free_pdu(dummy_p);
                            memset(&sp_a, 0, sizeof(sp_a));
                            memcpy(sp_a.name, ss_root, sizeof(ss_root));
                            sp_a.name_len = OID_LENGTH(ss_root);
                            memcpy(sp_a.base, ss_base, sizeof(ss_base));
                            sp_a.base_len = OID_LENGTH(ss_base);
                            sp_a.sess = mc_cli;
                            sp_b = sp_a;
                            memset(&mc_h, 0, sizeof(mc_h));
                            memset(&mc_r, 0, sizeof(mc_r));
                            mc_h.myvoid = &sp_a;
                            mc_r.handler = &mc_h;

                            asp = (mc_srv && mc_cli) ?
                                _t128_init_delegated_batch(
                                    mc_t1, OID_LENGTH(mc_t1),
                                    mc_t2, OID_LENGTH(mc_t2),
                                    MODE_GETNEXT, 9290) : NULL;
                            if (asp) {
                                asp->requests[0].subtree = &split_sub;
                                asp->requests[0].inclusive = 1;
                                asp->requests[1].subtree = &split_sub;
                                asp->requests[1].inclusive = 1;

                                /* Install head (r0) and tail->next (r1). */
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_g1a, OID_LENGTH(mc_g1a),
                                        ASN_INTEGER, &mc_v, sizeof(mc_v));
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_g1b, OID_LENGTH(mc_g1b),
                                        ASN_INTEGER, &mc_v, sizeof(mc_v));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], &sp_a);
                                    if (cache)
                                        proxy_got_response(rx_op, mc_cli, 290,
                                                           resp_pdu, cache);
                                    snmp_free_pdu(resp_pdu);
                                }
                                mc_cap = NULL;
                                proxy_handler(&mc_h, &mc_r, asp->reqinfo,
                                              asp->requests);
                                for (step = 0; step < 4 && !mc_cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval tv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                chain_ok =
                                    (mc_cap && mc_cap->variables &&
                                     mc_cap->variables->next_variable &&
                                     snmp_oid_compare(
                                         mc_cap->variables->name,
                                         mc_cap->variables->name_length,
                                         mc_g1a, OID_LENGTH(mc_g1a)) == 0 &&
                                     snmp_oid_compare(
                                         mc_cap->variables->next_variable->name,
                                         mc_cap->variables->next_variable->
                                             name_length,
                                         mc_g1b, OID_LENGTH(mc_g1b)) == 0);
                                if (mc_cap) {
                                    snmp_free_pdu(mc_cap);
                                    mc_cap = NULL;
                                }

                                /* Complete r0 (marks head unused) + keep r1. */
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_t1_r, OID_LENGTH(mc_t1_r),
                                        ASN_INTEGER, &mc_v, sizeof(mc_v));
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_g2b, OID_LENGTH(mc_g2b),
                                        ASN_INTEGER, &mc_v, sizeof(mc_v));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], &sp_a);
                                    if (cache)
                                        proxy_got_response(rx_op, mc_cli, 291,
                                                           resp_pdu, cache);
                                    snmp_free_pdu(resp_pdu);
                                }

                                /* Reuse head unused slot for (sp_b, vb0). */
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_DELEGATED;
                                asp->requests[0].next = NULL;
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_g1a_alt,
                                        OID_LENGTH(mc_g1a_alt), ASN_INTEGER,
                                        &mc_v, sizeof(mc_v));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], &sp_b);
                                    if (cache)
                                        proxy_got_response(rx_op, mc_cli, 292,
                                                           resp_pdu, cache);
                                    snmp_free_pdu(resp_pdu);
                                }
                                mc_h.myvoid = &sp_b;
                                mc_cap = NULL;
                                proxy_handler(&mc_h, &mc_r, asp->reqinfo,
                                              &asp->requests[0]);
                                for (step = 0; step < 4 && !mc_cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval tv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                reuse_ok =
                                    (mc_cap && mc_cap->variables &&
                                     snmp_oid_compare(
                                         mc_cap->variables->name,
                                         mc_cap->variables->name_length,
                                         mc_g1a_alt,
                                         OID_LENGTH(mc_g1a_alt)) == 0);
                                if (mc_cap) {
                                    snmp_free_pdu(mc_cap);
                                    mc_cap = NULL;
                                }

                                /* Verify r1's chained cursor remained valid. */
                                mc_h.myvoid = &sp_a;
                                proxy_handler(&mc_h, &mc_r, asp->reqinfo,
                                              &asp->requests[1]);
                                for (step = 0; step < 4 && !mc_cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval tv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                reuse_ok = reuse_ok &&
                                    (mc_cap && mc_cap->variables &&
                                     snmp_oid_compare(
                                         mc_cap->variables->name,
                                         mc_cap->variables->name_length,
                                         mc_g2b, OID_LENGTH(mc_g2b)) == 0);
                                if (mc_cap) {
                                    snmp_free_pdu(mc_cap);
                                    mc_cap = NULL;
                                }

                                asp->requests[0].next = &asp->requests[1];
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, mc_t2_r, OID_LENGTH(mc_t2_r),
                                        ASN_INTEGER, &mc_v, sizeof(mc_v));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[1], &sp_a);
                                    if (cache)
                                        proxy_got_response(rx_op, mc_cli, 293,
                                                           resp_pdu, cache);
                                    snmp_free_pdu(resp_pdu);
                                }

                                OK(chain_ok && reuse_ok,
                                   "proxy gap-cursor chains multi-varbind "
                                   "and reuses unused slots");
                                if (mc_cli) {
                                    snmp_close(mc_cli);
                                    mc_cli = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup multi-varbind gap-cursor test");
                            }
                            if (mc_cli)
                                snmp_close(mc_cli);
                            if (mc_srv)
                                snmp_close(mc_srv);
                        }
#endif /* CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */
                    }
                }

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && defined(NETSNMP_SECMOD_USM) && \
    !defined(WIN32)
                /*
                 * 3c-9. TCP SNMPv3 engineID-probe disconnect must forward
                 *       OP_DISCONNECT to proxy_session_callback() so sp->sess
                 *       is cleared before snmp_select_info2() frees it.
                 */
                {
                    static const oid p3_oid[] = { 1, 3, 6, 1, 3, 128 };
                    static const oid p3_q[] = { 1, 3, 6, 1, 3, 128, 1, 0 };
                    netsnmp_transport *listener;
                    struct sockaddr_in sin;
                    socklen_t sinlen = sizeof(sin);

                    memset(&sin, 0, sizeof(sin));
                    listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1,
                                                         "tcp");
                    if (listener &&
                        getsockname(listener->sock, (struct sockaddr *)&sin,
                                    &sinlen) == 0) {
                        char cfg_line[160];
                        int cfd;
                        netsnmp_subtree *px_sub;
                        netsnmp_mib_handler *px_hnd;
                        struct simple_proxy *px_sp;

                        snprintf(cfg_line, sizeof(cfg_line),
                                 "-v3 -l noAuthNoPriv -u t128probe -t 1 -r 0 "
                                 "tcp:127.0.0.1:%d .1.3.6.1.3.128",
                                 ntohs(sin.sin_port));
                        proxy_parse_config("proxy", cfg_line);
                        cfd = _t128_accept_wait(listener, 1000000);
                        px_sub = netsnmp_subtree_find(p3_oid,
                                                      OID_LENGTH(p3_oid), NULL,
                                                      "");
                        px_hnd = px_sub ?
                            netsnmp_find_handler_by_name(px_sub->reginfo,
                                                         "proxy") : NULL;
                        px_sp = px_hnd ? px_hnd->myvoid : NULL;
                        if (cfd >= 0 && px_sp && px_sp->sess) {
                            int cleared_immediately;
                            fd_set fds;
                            int numfds = 0, block = 1;
                            struct timeval ptv;

                            close(cfd);
                            cfd = -1;
                            asp = _t128_init_delegated_batch(
                                p3_q, OID_LENGTH(p3_q), NULL, 0, MODE_GET,
                                9173);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                free_agent_snmp_session(asp);
                            }
                            cleared_immediately = (px_sp->sess == NULL);
                            FD_ZERO(&fds);
                            snmp_select_info(&numfds, &fds, &ptv, &block);
                            asp = _t128_init_delegated_batch(
                                p3_q, OID_LENGTH(p3_q), NULL, 0, MODE_GET,
                                9174);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                free_agent_snmp_session(asp);
                            }
                            proxy_free_config();
                            OK(cleared_immediately,
                               "TCP SNMPv3 engineID-probe disconnect clears "
                               "proxy sp->sess without UAF");
                        } else {
                            OK(0, "setup TCP SNMPv3 proxy probe test");
                            if (cfd >= 0)
                                close(cfd);
                            proxy_free_config();
                        }
                    } else {
                        OK(0, "opened TCP listener for proxy probe test");
                    }
                    if (listener) {
                        listener->f_close(listener);
                        netsnmp_transport_free(listener);
                    }
                }
#endif /* TCP_DOMAIN && !NO_LISTEN && NETSNMP_SECMOD_USM && !WIN32 */

                /*
                 * 3c-12. Unremapped (base_len == 0) proxy preserves OIDs in
                 *        (pred(name), name), rejects regressions in the
                 *        < prefix handler, and clears non-Pass-1 inclusive on
                 *        synchronous aborts.
                 */
                {
                    static const oid u_name[] = {
                        1, 3, 6, 1, 4, 1, 9999, 10
                    };
                    static const oid u_in[] = {
                        1, 3, 6, 1, 4, 1, 9999, 9, MAX_SUBID, 10
                    };
                    static const oid u_reg[] = {
                        1, 3, 6, 1, 4, 1, 9999, 9, MAX_SUBID, 5
                    };
                    static const oid u_adv[] = {
                        1, 3, 6, 1, 4, 1, 9999, 9, MAX_SUBID, 15
                    };
                    static const int u_modes[2] = {
                        MODE_GETNEXT, MODE_GETBULK
                    };
                    struct simple_proxy sp12;
                    netsnmp_mib_handler h12;
                    netsnmp_handler_registration r12;
                    netsnmp_subtree sub12;
                    size_t ui;
                    long u_iv = 11;

                    memset(&sp12, 0, sizeof(sp12));
                    memcpy(sp12.name, u_name, sizeof(u_name));
                    sp12.name_len = OID_LENGTH(u_name);
                    sp12.sess = &d_sess;
                    memset(&h12, 0, sizeof(h12));
                    h12.myvoid = &sp12;
                    memset(&r12, 0, sizeof(r12));
                    r12.handler = &h12;
                    memset(&sub12, 0, sizeof(sub12));
                    sub12.name_a = NETSNMP_REMOVE_CONST(oid *, u_name);
                    sub12.namelen = OID_LENGTH(u_name);
                    sub12.start_a = NETSNMP_REMOVE_CONST(oid *, u_name);
                    sub12.start_len = OID_LENGTH(u_name);
                    sub12.reginfo = &r12;

                    for (ui = 0; ui < 4; ui++) {
                        int m12 = u_modes[ui % 2];
                        int is_gap = (ui >= 2);
                        const oid *ro = is_gap ? u_adv : u_reg;
                        size_t rl = is_gap ? OID_LENGTH(u_adv) :
                                             OID_LENGTH(u_reg);

                        asp = _t128_init_delegated_batch(
                            u_in, OID_LENGTH(u_in), NULL, 0, m12,
                            (long)(9220 + ui));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, ro, rl, ASN_INTEGER,
                                                  &u_iv, sizeof(u_iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp12);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(20 + ui), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].requestvb->type ==
                                    (is_gap ? ASN_PRIV_RETRY : ASN_NULL) &&
                                (!is_gap ||
                                 snmp_oid_compare(
                                     asp->requests[0].requestvb->name,
                                     asp->requests[0].requestvb->name_length,
                                     u_adv, OID_LENGTH(u_adv)) == 0) &&
                                asp->requests[0].status ==
                                    (is_gap ? SNMP_ERR_NOERROR :
                                              SNMP_ERR_GENERR),
                                ("unremapped proxy_got_response (pred, name) "
                                 "case=%lu st=%d",
                                 (unsigned long)ui, asp->requests[0].status));
                        } else {
                            OK(0, "setup unremapped proxy response test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    /* Equal OID on unremapped < prefix: inclusive=1 vs 0. */
                    for (ui = 0; ui < 2; ui++) {
                        int inc12 = (ui == 1);

                        asp = _t128_init_delegated_batch(
                            u_in, OID_LENGTH(u_in), NULL, 0, MODE_GETNEXT,
                            (long)(9226 + ui));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            asp->requests[0].inclusive = inc12;
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, u_in,
                                                  OID_LENGTH(u_in),
                                                  ASN_INTEGER, &u_iv,
                                                  sizeof(u_iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp12);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(26 + ui), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].inclusive == 0 &&
                                asp->requests[0].requestvb->type == ASN_NULL &&
                                asp->requests[0].status == SNMP_ERR_GENERR,
                                ("unremapped proxy equal OID inclusive=%d "
                                 "st=%d", inc12, asp->requests[0].status));
                        } else {
                            OK(0, "setup unremapped proxy equal OID test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    /*
                     * > prefix on GETNEXT/GETBULK clears cursor, non-Pass-1
                     * inclusive, and requestvb value without failing.
                     */
                    {
                        static const oid u_above[] = {
                            1, 3, 6, 1, 4, 1, 9999, 11, 0
                        };
                        static const int rx_op =
                            NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE;

                        for (ui = 0; ui < 2; ui++) {
                            int m12 = u_modes[ui];

                            asp = _t128_init_delegated_batch(
                                u_in, OID_LENGTH(u_in), NULL, 0, m12,
                                (long)(9294 + ui));
                            if (asp) {
                                asp->requests[0].inclusive = 1;
                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (resp_pdu) {
                                    resp_pdu->errstat = SNMP_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(
                                        resp_pdu, u_above, OID_LENGTH(u_above),
                                        ASN_INTEGER, &u_iv, sizeof(u_iv));
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], &sp12);
                                    if (cache)
                                        proxy_got_response(
                                            rx_op, &d_sess, (int)(294 + ui),
                                            resp_pdu, cache);
                                    snmp_free_pdu(resp_pdu);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 0 &&
                                    asp->requests[0].requestvb->type ==
                                        ASN_NULL,
                                    ("unremapped proxy > prefix mode=%d "
                                     "clears inclusive cleanly", m12));
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup unremapped proxy > prefix test");
                            }
                        }
                    }

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                    {
                        netsnmp_session *u_srv, *u_cli;
                        netsnmp_pdu *u_cap = NULL;

                        u_srv = netsnmp_callback_open(0, NULL, NULL, NULL);
                        u_cli = u_srv ?
                            netsnmp_callback_open(u_srv->local_port, NULL, NULL,
                                                  NULL) : NULL;
                        if (u_srv && u_cli) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                            u_cli->version = SNMP_VERSION_2c;
                            free(u_cli->community);
                            u_cli->community = (u_char *)strdup("public");
                            u_cli->community_len = u_cli->community ? 6 : 0;
#else
                            u_cli->version = SNMP_VERSION_3;
                            u_cli->flags |= SNMP_FLAGS_DONT_PROBE;
                            free(u_cli->securityName);
                            u_cli->securityName = strdup("restricted");
                            u_cli->securityNameLen =
                                u_cli->securityName ? 10 : 0;
                            u_cli->securityModel = SNMP_SEC_MODEL_USM;
                            u_cli->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#endif
                            sp12.sess = u_cli;
                            {
                                size_t step;

                                u_srv->callback = _t128_capture_cb;
                                u_srv->callback_magic = &u_cap;
                                u_cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    u_in, OID_LENGTH(u_in), NULL, 0,
                                    MODE_GETNEXT, 9228);
                                if (asp) {
                                    asp->requests[0].subtree = &sub12;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&h12, &r12, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !u_cap;
                                         step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;
                                        struct timeval ptv;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &ptv,
                                                         &block);
                                        ptv.tv_sec = 0;
                                        ptv.tv_usec = 50000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &ptv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    OKF(u_cap != NULL && u_cap->variables &&
                                        u_cap->variables->name_length ==
                                            OID_LENGTH(u_in) &&
                                        snmp_oid_compare(
                                            u_cap->variables->name,
                                            u_cap->variables->name_length,
                                            u_in, OID_LENGTH(u_in)) == 0,
                                        ("unremapped proxy_handler preserves "
                                         "OID in (pred, name)"));
                                    if (u_cap)
                                        snmp_free_pdu(u_cap);
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup unremapped proxy_handler");
                                }
                            }

#ifndef NETSNMP_DISABLE_SNMPV2C
                            /* Sync proxy_fill_in_session() abort clears inc. */
                            free(u_cli->community);
                            u_cli->community = NULL;
                            u_cli->community_len = 0;
                            asp = _t128_init_delegated_batch(
                                u_name, OID_LENGTH(u_name), NULL, 0,
                                MODE_GETNEXT, 9231);
                            if (asp) {
                                asp->pdu->community_len = 0;
                                asp->requests[0].subtree = &sub12;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(&h12, &r12, asp->reqinfo,
                                              asp->requests);
                                OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                                   asp->requests[0].inclusive == 0,
                                   "proxy_handler clears inclusive on "
                                   "proxy_fill_in_session() abort");
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup fill_in_session abort test");
                            }
#endif /* !NETSNMP_DISABLE_SNMPV2C */
                        } else {
                            OK(0, "opened callback sessions for 3c-12");
                        }
                        if (u_cli)
                            snmp_close(u_cli);
                        if (u_srv)
                            snmp_close(u_srv);
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

                    /* Sync !sp->sess and OID len aborts vs Pass-1 inc. */
                    sp12.sess = NULL;
                    asp = _t128_init_delegated_batch(
                        u_name, OID_LENGTH(u_name), NULL, 0, MODE_GETNEXT,
                        9232);
                    if (asp) {
                        asp->requests[0].subtree = &sub12;
                        asp->requests[0].inclusive = 1;
                        asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                        proxy_handler(&h12, &r12, asp->reqinfo, asp->requests);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[0].inclusive == 0,
                           "proxy_handler clears non-Pass-1 inclusive on "
                           "!sp->sess abort");
                        free_agent_snmp_session(asp);
                    } else {
                        OK(0, "setup !sp->sess non-Pass-1 abort test");
                    }

                    asp = _t128_init_delegated_batch(
                        u_name, OID_LENGTH(u_name), NULL, 0, MODE_GET, 9233);
                    if (asp) {
                        asp->oldmode = SNMP_MSG_GETNEXT;
                        asp->requests[0].subtree = &sub12;
                        asp->requests[0].inclusive = 1;
                        asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                        proxy_handler(&h12, &r12, asp->reqinfo, asp->requests);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[0].inclusive == 1,
                           "proxy_handler preserves Pass-1 inclusive on "
                           "!sp->sess abort");
                        free_agent_snmp_session(asp);
                    } else {
                        OK(0, "setup !sp->sess Pass-1 abort test");
                    }

                    /*
                     * 3c-13. Out-of-prefix (< base) regression vs valid
                     *        inclusive boundary predecessor-gap in
                     *        proxy_got_response().
                     */
                    {
                        static const oid r13_sub[] = {
                            1, 3, 6, 1, 4, 1, 9999, 10, 2
                        };
                        static const oid r13_base[] = {
                            1, 3, 6, 1, 2, 1, 5
                        };
                        static const oid r13_bgap[] = {
                            1, 3, 6, 1, 2, 1, 4, MAX_SUBID, 1
                        };
                        static const oid r13_upred[] = {
                            1, 3, 6, 1, 4, 1, 9999, 9, MAX_SUBID
                        };
                        static const struct {
                            int remap;
                            int mode;
                            int inc;
                            const oid *req_o;
                            size_t req_l;
                            const oid *resp_o;
                            size_t resp_l;
                            int exp_st;
                        } p13_cases[] = {
                            { 1, MODE_GETNEXT, 0,
                              r13_sub, OID_LENGTH(r13_sub),
                              r13_bgap, OID_LENGTH(r13_bgap), SNMP_ERR_GENERR },
                            { 1, MODE_GETBULK, 0,
                              r13_sub, OID_LENGTH(r13_sub),
                              r13_bgap, OID_LENGTH(r13_bgap), SNMP_ERR_GENERR },
                            { 1, MODE_GETNEXT, 1,
                              r13_sub, OID_LENGTH(r13_sub),
                              r13_bgap, OID_LENGTH(r13_bgap), SNMP_ERR_GENERR },
                            { 1, MODE_GETBULK, 1,
                              r13_sub, OID_LENGTH(r13_sub),
                              r13_bgap, OID_LENGTH(r13_bgap), SNMP_ERR_GENERR },
                            { 0, MODE_GETNEXT, 1,
                              u_name, OID_LENGTH(u_name),
                              u_adv, OID_LENGTH(u_adv), SNMP_ERR_NOERROR },
                            { 0, MODE_GETBULK, 2,
                              u_name, OID_LENGTH(u_name),
                              u_adv, OID_LENGTH(u_adv), SNMP_ERR_NOERROR },
                            { 0, MODE_GETNEXT, 1,
                              u_name, OID_LENGTH(u_name),
                              r13_upred, OID_LENGTH(r13_upred),
                              SNMP_ERR_GENERR },
                            { 1, MODE_GETNEXT, 1,
                              u_name, OID_LENGTH(u_name),
                              r13_bgap, OID_LENGTH(r13_bgap), SNMP_ERR_NOERROR }
                        };
                        size_t pi;

                        for (pi = 0;
                             pi < sizeof(p13_cases) / sizeof(p13_cases[0]);
                             pi++) {
                            struct simple_proxy sp13;

                            memset(&sp13, 0, sizeof(sp13));
                            memcpy(sp13.name, u_name, sizeof(u_name));
                            sp13.name_len = OID_LENGTH(u_name);
                            if (p13_cases[pi].remap) {
                                memcpy(sp13.base, r13_base, sizeof(r13_base));
                                sp13.base_len = OID_LENGTH(r13_base);
                            }
                            sp13.sess = &d_sess;
                            asp = _t128_init_delegated_batch(
                                p13_cases[pi].req_o, p13_cases[pi].req_l,
                                NULL, 0, p13_cases[pi].mode,
                                (long)(9240 + pi));
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->requests[0].inclusive = p13_cases[pi].inc;
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, p13_cases[pi].resp_o,
                                    p13_cases[pi].resp_l, ASN_INTEGER,
                                    &u_iv, sizeof(u_iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], &sp13);
                                if (cache) {
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(40 + pi), resp_pdu,
                                        cache);
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].inclusive ==
                                            ((pi == 7) ? p13_cases[pi].inc :
                                                         0) &&
                                        asp->requests[0].requestvb->type ==
                                            ((p13_cases[pi].exp_st ==
                                              SNMP_ERR_NOERROR) ?
                                             ASN_PRIV_RETRY : ASN_NULL) &&
                                        (pi < 4 || pi > 5 ||
                                         snmp_oid_compare(
                                             asp->requests[0].requestvb->name,
                                             asp->requests[0].requestvb->
                                                 name_length,
                                             u_adv, OID_LENGTH(u_adv)) == 0) &&
                                        asp->requests[0].status ==
                                            p13_cases[pi].exp_st,
                                        ("proxy_got_response 3c-13 case=%lu "
                                         "st=%d",
                                         (unsigned long)pi,
                                         asp->requests[0].status));
                                } else {
                                    OK(0, "allocated cache for proxy 3c-13");
                                }
                            } else {
                                OK(0, "setup proxy 3c-13 test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }
                    }

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                    /*
                     * 3c-14. End-to-end handle_pdu() / handle_getnext_loop()
                     *        retry across multi-object predecessor gaps:
                     *        unremapped (pred, sp->name), remapped (pred,
                     *        sp->base) GETBULK + inclusive==1 exact-base hit,
                     *        and split-subtree (pred, start_a).
                     */
                    {
                        netsnmp_session *ag_srv, *mgr_cli;
                        netsnmp_session *be_srv, *be_cli, *be_to_cli;
                        netsnmp_pdu *ag_req = NULL, *be_cap = NULL;

                        ag_srv = netsnmp_callback_open(0, handle_snmp_packet,
                                                       NULL, NULL);
                        mgr_cli = ag_srv ?
                            netsnmp_callback_open(ag_srv->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        be_srv = netsnmp_callback_open(0, _t128_capture_cb,
                                                       NULL, NULL);
                        if (be_srv)
                            be_srv->callback_magic = &be_cap;
                        be_cli = be_srv ?
                            netsnmp_callback_open(be_srv->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        be_to_cli = be_cli ?
                            netsnmp_callback_open(be_cli->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        if (ag_srv && mgr_cli && be_srv && be_cli &&
                            be_to_cli) {
                            static const oid g_unmap[] = {
                                1, 3, 6, 1, 99, 85, 10
                            };
                            static const oid g_umap_req[] = {
                                1, 3, 6, 1, 99, 85, 1
                            };
                            static const oid g_umap_g1[] = {
                                1, 3, 6, 1, 99, 85, 9, MAX_SUBID, 1
                            };
                            static const oid g_umap_g2[] = {
                                1, 3, 6, 1, 99, 85, 9, MAX_SUBID, 2
                            };
                            static const oid g_umap_hit[] = {
                                1, 3, 6, 1, 99, 85, 10, 1
                            };
                            static const oid g_rmap[] = {
                                1, 3, 6, 1, 99, 86, 10
                            };
                            static const oid g_rbase[] = {
                                1, 3, 6, 1, 99, 206, 10
                            };
                            static const oid g_inc_sib[] = {
                                1, 3, 6, 1, 99, 86, 5
                            };
                            static const oid g_rmap_req[] = {
                                1, 3, 6, 1, 99, 86, 1
                            };
                            static const oid g_rmap_g1[] = {
                                1, 3, 6, 1, 99, 206, 9, MAX_SUBID, 1
                            };
                            static const oid g_rmap_g2[] = {
                                1, 3, 6, 1, 99, 206, 9, MAX_SUBID, 2
                            };
                            static const oid g_rmap_bhit1[] = {
                                1, 3, 6, 1, 99, 206, 10, 1
                            };
                            static const oid g_rmap_bhit2[] = {
                                1, 3, 6, 1, 99, 206, 10, 2
                            };
                            static const oid g_rmap_lhit1[] = {
                                1, 3, 6, 1, 99, 86, 10, 1
                            };
                            static const oid g_rmap_lhit2[] = {
                                1, 3, 6, 1, 99, 86, 10, 2
                            };
                            static const oid g_split[] = {
                                1, 3, 6, 1, 99, 87
                            };
                            static const oid g_sbase[] = {
                                1, 3, 6, 1, 99, 207
                            };
                            static const oid g_smid[] = {
                                1, 3, 6, 1, 99, 87, 4
                            };
                            static const oid g_sg1[] = {
                                1, 3, 6, 1, 99, 207, 4, MAX_SUBID, 1
                            };
                            static const oid g_sg2[] = {
                                1, 3, 6, 1, 99, 207, 4, MAX_SUBID, 2
                            };
                            static const oid g_sbhit[] = {
                                1, 3, 6, 1, 99, 207, 5, 1
                            };
                            static const oid g_slhit[] = {
                                1, 3, 6, 1, 99, 87, 5, 1
                            };
                            struct simple_proxy sp_u, sp_r, sp_s;
                            netsnmp_handler_registration *reg_u, *reg_r, *reg_i,
                                                         *reg_s, *reg_m;
                            netsnmp_pdu *dummy, *mgr_cap = NULL;
                            int gi;

                            snmp_register_callback(
                                SNMP_CALLBACK_APPLICATION,
                                SNMPD_CALLBACK_ACM_CHECK_INITIAL,
                                _t128_acm_initial_callback, NULL);

                            dummy = _t128_create_restricted_bulk_pdu(0, 1);
                            if (dummy) {
                                _t128_configure_loopback_session(mgr_cli,
                                                                 dummy);
                                _t128_configure_loopback_session(ag_srv,
                                                                 dummy);
                                _t128_configure_loopback_session(be_cli,
                                                                 dummy);
                                _t128_configure_loopback_session(be_to_cli,
                                                                 dummy);
                                snmp_free_pdu(dummy);
                            }
                            be_cli->retries = 0;
                            be_cli->timeout = 1000000;
                            mgr_cli->retries = 0;
                            mgr_cli->timeout = 1000000;

                            memset(&sp_u, 0, sizeof(sp_u));
                            memcpy(sp_u.name, g_unmap, sizeof(g_unmap));
                            sp_u.name_len = OID_LENGTH(g_unmap);
                            sp_u.sess = be_cli;
                            reg_u = netsnmp_create_handler_registration(
                                "t128_pg_u", proxy_handler, g_unmap,
                                OID_LENGTH(g_unmap), HANDLER_CAN_RONLY);
                            if (reg_u) {
                                reg_u->handler->myvoid = &sp_u;
                                netsnmp_register_handler(reg_u);
                            }

                            memset(&sp_r, 0, sizeof(sp_r));
                            memcpy(sp_r.name, g_rmap, sizeof(g_rmap));
                            sp_r.name_len = OID_LENGTH(g_rmap);
                            memcpy(sp_r.base, g_rbase, sizeof(g_rbase));
                            sp_r.base_len = OID_LENGTH(g_rbase);
                            sp_r.sess = be_cli;
                            reg_r = netsnmp_create_handler_registration(
                                "t128_pg_r", proxy_handler, g_rmap,
                                OID_LENGTH(g_rmap), HANDLER_CAN_RONLY);
                            if (reg_r) {
                                reg_r->handler->myvoid = &sp_r;
                                netsnmp_register_handler(reg_r);
                            }

                            reg_i = netsnmp_create_handler_registration(
                                "t128_pg_i", _t128_proxy_split_dummy_handler,
                                g_inc_sib, OID_LENGTH(g_inc_sib),
                                HANDLER_CAN_RONLY);
                            if (reg_i)
                                netsnmp_register_handler(reg_i);

                            memset(&sp_s, 0, sizeof(sp_s));
                            memcpy(sp_s.name, g_split, sizeof(g_split));
                            sp_s.name_len = OID_LENGTH(g_split);
                            memcpy(sp_s.base, g_sbase, sizeof(g_sbase));
                            sp_s.base_len = OID_LENGTH(g_sbase);
                            sp_s.sess = be_cli;
                            reg_s = netsnmp_create_handler_registration(
                                "t128_pg_s", proxy_handler, g_split,
                                OID_LENGTH(g_split), HANDLER_CAN_RONLY);
                            if (reg_s) {
                                reg_s->handler->myvoid = &sp_s;
                                netsnmp_register_handler(reg_s);
                            }
                            reg_m = netsnmp_create_handler_registration(
                                "t128_pg_m", _t128_proxy_split_dummy_handler,
                                g_smid, OID_LENGTH(g_smid), HANDLER_CAN_RONLY);
                            if (reg_m)
                                netsnmp_register_handler(reg_m);

                            /*
                             * Helper macro-less inline driver: 4 end-to-end
                             * scenarios over handle_snmp_packet ->
                             * handle_getnext_loop() -> check_delayed_request().
                             */
                            for (gi = 0; gi < 5; gi++) {
                                const oid *seq_o[4];
                                size_t seq_l[4];
                                long seq_v[4];
                                int nsteps = (gi == 1) ? 4 :
                                    ((gi == 4) ? 2 : 3);
                                int ok_wire = 1, s_idx;

                                mgr_cap = NULL;
                                if (gi == 0) {
                                    /* Unremapped GETNEXT: 2 gaps -> .85.10.1 */
                                    ag_req = _t128_create_restricted_pdu(
                                        SNMP_MSG_GETNEXT, 0, 0);
                                    if (ag_req)
                                        snmp_pdu_add_variable(
                                            ag_req, g_umap_req,
                                            OID_LENGTH(g_umap_req), ASN_NULL,
                                            NULL, 0);
                                    seq_o[0] = g_umap_g1;
                                    seq_l[0] = OID_LENGTH(g_umap_g1);
                                    seq_v[0] = 111;
                                    seq_o[1] = g_umap_g2;
                                    seq_l[1] = OID_LENGTH(g_umap_g2);
                                    seq_v[1] = 222;
                                    seq_o[2] = g_umap_hit;
                                    seq_l[2] = OID_LENGTH(g_umap_hit);
                                    seq_v[2] = 777;
                                } else if (gi == 1) {
                                    /*
                                     * Remapped GETBULK Cr=2: 2 gaps -> .10.1,
                                     * .10.2.
                                     */
                                    ag_req = _t128_create_restricted_bulk_pdu(
                                        0, 2);
                                    if (ag_req)
                                        snmp_pdu_add_variable(
                                            ag_req, g_rmap_req,
                                            OID_LENGTH(g_rmap_req), ASN_NULL,
                                            NULL, 0);
                                    seq_o[0] = g_rmap_g1;
                                    seq_l[0] = OID_LENGTH(g_rmap_g1);
                                    seq_v[0] = 111;
                                    seq_o[1] = g_rmap_g2;
                                    seq_l[1] = OID_LENGTH(g_rmap_g2);
                                    seq_v[1] = 222;
                                    seq_o[2] = g_rmap_bhit1;
                                    seq_l[2] = OID_LENGTH(g_rmap_bhit1);
                                    seq_v[2] = 555;
                                    seq_o[3] = g_rmap_bhit2;
                                    seq_l[3] = OID_LENGTH(g_rmap_bhit2);
                                    seq_v[3] = 666;
                                } else if (gi == 2) {
                                    /*
                                     * Remapped inclusive == 2 (from .86.5 OOR):
                                     * 2 gaps then exact sp->base (.206.10).
                                     */
                                    ag_req = _t128_create_restricted_pdu(
                                        SNMP_MSG_GETNEXT, 0, 0);
                                    if (ag_req)
                                        snmp_pdu_add_variable(
                                            ag_req, g_inc_sib,
                                            OID_LENGTH(g_inc_sib), ASN_NULL,
                                            NULL, 0);
                                    seq_o[0] = g_rmap_g1;
                                    seq_l[0] = OID_LENGTH(g_rmap_g1);
                                    seq_v[0] = 111;
                                    seq_o[1] = g_rmap_g2;
                                    seq_l[1] = OID_LENGTH(g_rmap_g2);
                                    seq_v[1] = 222;
                                    seq_o[2] = g_rbase;
                                    seq_l[2] = OID_LENGTH(g_rbase);
                                    seq_v[2] = 888;
                                } else if (gi == 3) {
                                    /*
                                     * Split-subtree GETNEXT: 2 gaps -> .87.5.1.
                                     */
                                    ag_req = _t128_create_restricted_pdu(
                                        SNMP_MSG_GETNEXT, 0, 0);
                                    if (ag_req)
                                        snmp_pdu_add_variable(
                                            ag_req, g_smid, OID_LENGTH(g_smid),
                                            ASN_NULL, NULL, 0);
                                    seq_o[0] = g_sg1;
                                    seq_l[0] = OID_LENGTH(g_sg1);
                                    seq_v[0] = 111;
                                    seq_o[1] = g_sg2;
                                    seq_l[1] = OID_LENGTH(g_sg2);
                                    seq_v[1] = 222;
                                    seq_o[2] = g_sbhit;
                                    seq_l[2] = OID_LENGTH(g_sbhit);
                                    seq_v[2] = 999;
                                } else {
                                    /*
                                     * Remapped inclusive == 2: non-advancing
                                     * repeated gap OID stops after 2 queries
                                     * with GENERR (no infinite loop).
                                     */
                                    ag_req = _t128_create_restricted_pdu(
                                        SNMP_MSG_GETNEXT, 0, 0);
                                    if (ag_req)
                                        snmp_pdu_add_variable(
                                            ag_req, g_inc_sib,
                                            OID_LENGTH(g_inc_sib), ASN_NULL,
                                            NULL, 0);
                                    seq_o[0] = g_rmap_g1;
                                    seq_l[0] = OID_LENGTH(g_rmap_g1);
                                    seq_v[0] = 111;
                                    seq_o[1] = g_rmap_g1;
                                    seq_l[1] = OID_LENGTH(g_rmap_g1);
                                    seq_v[1] = 111;
                                }

                                if (ag_req)
                                    snmp_async_send(mgr_cli, ag_req,
                                                    _t128_capture_cb, &mgr_cap);

                                for (s_idx = 0; s_idx < nsteps; s_idx++) {
                                    be_cap = NULL;
                                    _t128_pump_agent(&be_cap);
                                    if (!be_cap || !be_cap->variables) {
                                        ok_wire = 0;
                                        if (be_cap) {
                                            snmp_free_pdu(be_cap);
                                            be_cap = NULL;
                                        }
                                        break;
                                    }
                                    /*
                                     * Verify each retry advances strictly to
                                     * the previously returned gap OID.
                                     */
                                    if (s_idx > 0 && s_idx < 3 &&
                                        snmp_oid_compare(
                                            be_cap->variables->name,
                                            be_cap->variables->name_length,
                                            seq_o[s_idx - 1],
                                            seq_l[s_idx - 1]) != 0)
                                        ok_wire = 0;

                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (resp_pdu) {
                                        resp_pdu->reqid = be_cap->reqid;
                                        resp_pdu->msgid = be_cap->msgid;
                                        snmp_pdu_add_variable(
                                            resp_pdu, seq_o[s_idx],
                                            seq_l[s_idx], ASN_INTEGER,
                                            &seq_v[s_idx],
                                            sizeof(seq_v[s_idx]));
                                        if (!snmp_send(be_to_cli, resp_pdu)) {
                                            snmp_free_pdu(resp_pdu);
                                            ok_wire = 0;
                                        }
                                    }
                                    snmp_free_pdu(be_cap);
                                    be_cap = NULL;
                                }

                                _t128_pump_agent(&mgr_cap);

                                if (gi == 0) {
                                    OKF(ok_wire && mgr_cap != NULL &&
                                        mgr_cap->errstat == SNMP_ERR_NOERROR &&
                                        mgr_cap->variables != NULL &&
                                        mgr_cap->variables->val.integer &&
                                        *mgr_cap->variables->val.integer ==
                                            777 &&
                                        snmp_oid_compare(
                                            mgr_cap->variables->name,
                                            mgr_cap->variables->name_length,
                                            g_umap_hit,
                                            OID_LENGTH(g_umap_hit)) == 0,
                                        ("proxy gap retry end-to-end "
                                         "unremapped GETNEXT lands on target "
                                         "(ok=%d)", ok_wire));
                                } else if (gi == 1) {
                                    netsnmp_variable_list *v2 =
                                        (mgr_cap && mgr_cap->variables) ?
                                        mgr_cap->variables->next_variable :
                                        NULL;

                                    OKF(ok_wire && mgr_cap != NULL &&
                                        mgr_cap->errstat == SNMP_ERR_NOERROR &&
                                        mgr_cap->variables != NULL &&
                                        v2 != NULL &&
                                        mgr_cap->variables->val.integer &&
                                        *mgr_cap->variables->val.integer ==
                                            555 &&
                                        v2->val.integer &&
                                        *v2->val.integer == 666 &&
                                        snmp_oid_compare(
                                            mgr_cap->variables->name,
                                            mgr_cap->variables->name_length,
                                            g_rmap_lhit1,
                                            OID_LENGTH(g_rmap_lhit1)) == 0 &&
                                        snmp_oid_compare(
                                            v2->name, v2->name_length,
                                            g_rmap_lhit2,
                                            OID_LENGTH(g_rmap_lhit2)) == 0,
                                        ("proxy gap retry end-to-end remapped "
                                         "GETBULK lands on target (ok=%d)",
                                         ok_wire));
                                } else if (gi == 2) {
                                    OKF(ok_wire && mgr_cap != NULL &&
                                        mgr_cap->errstat == SNMP_ERR_NOERROR &&
                                        mgr_cap->variables != NULL &&
                                        mgr_cap->variables->val.integer &&
                                        *mgr_cap->variables->val.integer ==
                                            888 &&
                                        snmp_oid_compare(
                                            mgr_cap->variables->name,
                                            mgr_cap->variables->name_length,
                                            g_rmap, OID_LENGTH(g_rmap)) == 0,
                                        ("proxy gap retry end-to-end inclusive "
                                         "exact base hit (ok=%d)", ok_wire));
                                } else if (gi == 3) {
                                    OKF(ok_wire && mgr_cap != NULL &&
                                        mgr_cap->errstat == SNMP_ERR_NOERROR &&
                                        mgr_cap->variables != NULL &&
                                        mgr_cap->variables->val.integer &&
                                        *mgr_cap->variables->val.integer ==
                                            999 &&
                                        snmp_oid_compare(
                                            mgr_cap->variables->name,
                                            mgr_cap->variables->name_length,
                                            g_slhit, OID_LENGTH(g_slhit)) == 0,
                                        ("proxy gap retry end-to-end split "
                                         "subtree lands on start_a (ok=%d)",
                                         ok_wire));
                                } else {
                                    OKF(ok_wire && mgr_cap != NULL &&
                                        mgr_cap->errstat == SNMP_ERR_GENERR &&
                                        be_cap == NULL,
                                        ("proxy gap retry rejects repeated "
                                         "gap OID with GENERR (ok=%d st=%ld)",
                                         ok_wire,
                                         mgr_cap ? mgr_cap->errstat : -1L));
                                }
                                if (mgr_cap)
                                    snmp_free_pdu(mgr_cap);
                            }

                            snmp_unregister_callback(
                                SNMP_CALLBACK_APPLICATION,
                                SNMPD_CALLBACK_ACM_CHECK_INITIAL,
                                _t128_acm_initial_callback, NULL, 0);

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, g_unmap),
                                           OID_LENGTH(g_unmap));
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, g_rmap),
                                           OID_LENGTH(g_rmap));
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, g_inc_sib),
                                OID_LENGTH(g_inc_sib));
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, g_smid),
                                           OID_LENGTH(g_smid));
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, g_split),
                                           OID_LENGTH(g_split));
                        } else {
                            OK(0, "setup proxy gap retry end-to-end test");
                        }
                        if (be_to_cli)
                            snmp_close(be_to_cli);
                        if (be_cli)
                            snmp_close(be_cli);
                        if (be_srv)
                            snmp_close(be_srv);
                        if (mgr_cli)
                            snmp_close(mgr_cli);
                        if (ag_srv)
                            snmp_close(ag_srv);
                    }
#endif /* CALLBACK && (V2C || USM) */
                }
            }
        }
#endif /* USING_UCD_SNMP_PROXY_MODULE */

#ifdef USING_AGENTX_MASTER_MODULE
        {
            netsnmp_refcnt_void *cache_box;

            /* 3d. AgentX out-of-bounds errindex clears all delegated flags. */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9004);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = AGENTX_ERR_PROCESSING_ERROR;
                resp_pdu->errindex = 99;
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 4, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR,
                   "agentx_got_response clears all delegated on bad errindex");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3e. AgentX mismatched varbind count (1 vb vs 2 requests,
             *     GETBULK).
             */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9005);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 5, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type ==
                   ASN_NULL &&
                   asp->requests[1].requestvb->next_variable->type ==
                   ASN_NULL,
                   "agentx_got_response clears all delegated on vb mismatch");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3j. AgentX SNMP_ENDOFMIBVIEW preserves previous OID in GETBULK.
             */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9016);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid eom_oid[] = { 1, 3, 6, 1, 99, 90, 99, 0 };
                static const oid p_oid2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, eom_oid, OID_LENGTH(eom_oid),
                                      SNMP_ENDOFMIBVIEW, NULL, 0);
                snmp_pdu_add_variable(resp_pdu, p_oid2_next,
                                      OID_LENGTH(p_oid2_next),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 16, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].repeat == 1 &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0 &&
                   asp->requests[1].repeat == 0 &&
                   asp->requests[1].requestvb->type == ASN_PRIV_RETRY,
                   "agentx_got_response preserves OID on SNMP_ENDOFMIBVIEW");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /* 3k. AgentX default: unknown op & late response raw_cache free. */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9017);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(999, &d_sess, 17, NULL, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR,
                   "agentx_got_response clears delegated on unknown op");
            } else {
                OK(0, "setup failed");
            }
            free_agent_snmp_session(asp);

            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             NULL, 0, MODE_GET, 9018);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache->transaction_id = 999999;
                    cache_box->refcnt = 2;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 18, NULL, cache_box);
                    OKF(cache_box->val == NULL && cache_box->refcnt == 1,
                        ("agentx_got_response frees raw_cache and clears "
                         "cache_box->val (refcnt=%" NETSNMP_PRIz "u)",
                         cache_box->refcnt));
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 18, NULL, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                    OK(0, "allocated late-response cache/box");
                }
            } else {
                OK(0, "setup failed");
            }
            free_agent_snmp_session(asp);

            /* 3l. AgentX bad val_len, MODE_GET mismatch, and send fail. */
            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9019);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const u_char bad_int[7] = { 1, 2, 3, 4, 5, 6, 7 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, bad_int, sizeof(bad_int));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 19, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->type == ASN_NULL,
                   "agentx_got_response fails safely on bad int val_len");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9020);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid a_wrong[] = { 1, 3, 6, 1, 99, 90, 9, 0 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, a_wrong, OID_LENGTH(a_wrong),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 20, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0,
                   "agentx_got_response rejects MODE_GET OID mismatch");
            } else {
                OK(0, "setup failed");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            {
                netsnmp_mib_handler ah;
                netsnmp_handler_registration ar;
                netsnmp_session d_subsess;

                memset(&d_sess, 0, sizeof(d_sess));
                memset(&d_subsess, 0, sizeof(d_subsess));
                d_subsess.sessid = 1;
                d_sess.version = AGENTX_VERSION_1;
                d_sess.subsession = &d_subsess;
                memset(&ah, 0, sizeof(ah));
                memset(&ar, 0, sizeof(ar));
                ah.myvoid = &d_sess;
                asp = _t128_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 p_oid2, OID_LENGTH(p_oid2),
                                                 MODE_GET, 9021);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    agentx_master_handler(&ah, &ar, asp->reqinfo,
                                          asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "agentx_master_handler cleans up on send failure");
                } else {
                    OK(0, "setup failed");
                }
                free_agent_snmp_session(asp);

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                {
                    netsnmp_session *gone_srv, *ax_cb_ss;

                    gone_srv = netsnmp_callback_open(0, NULL, NULL, NULL);
                    ax_cb_ss = gone_srv ?
                        netsnmp_callback_open(gone_srv->local_port, NULL, NULL,
                                              NULL) : NULL;
                    if (gone_srv)
                        snmp_close(gone_srv);
                    if (ax_cb_ss) {
                        ax_cb_ss->version = AGENTX_VERSION_1;
                        ax_cb_ss->subsession = &d_subsess;
                        ah.myvoid = ax_cb_ss;
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9025);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            agentx_master_handler(&ah, &ar, asp->reqinfo,
                                                  asp->requests);
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[1].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_GENERR,
                               "agentx_master_handler cleans up on sync send "
                               "failure");
                        } else {
                            OK(0, "setup failed");
                        }
                        free_agent_snmp_session(asp);
                        ax_cb_ss->subsession = NULL;
                        snmp_close(ax_cb_ss);
                    } else {
                        OK(0, "setup failed");
                    }
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                /*
                 * 3r-3. AgentX ignores OP_RESEND when cache already expired.
                 */
                {
                    int rc1 = -1, rc2 = -1;

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9050);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache->transaction_id = 999999;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            rc1 = agentx_got_response(
                                NETSNMP_CALLBACK_OP_RESEND, &d_sess, 50, NULL,
                                cache_box);
                            OK(rc1 == 0 && cache_box->val == cache &&
                               cache_box->refcnt == 1,
                               "agentx_got_response keeps box on expired "
                               "OP_RESEND");
                            rc2 = agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 50, NULL, cache_box);
                            OK(rc2 == 1,
                               "agentx_got_response frees expired box on late "
                               "reply");
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp);
                }

                /*
                 * 3s. AgentX GETNEXT/GETBULK OID bounds, progress, and
                 *     inclusive state handling.
                 */
                {
                    static const oid ax_base[] = { 1, 3, 6, 1, 99, 90 };
                    static const oid ax_low[] = { 1, 3, 6, 1, 99, 89, 1, 0 };
                    static const oid p1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    netsnmp_subtree sub;

                    memset(&sub, 0, sizeof(sub));
                    sub.start_a = NETSNMP_REMOVE_CONST(oid *, ax_base);
                    sub.start_len = OID_LENGTH(ax_base);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETNEXT, 9051);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, ax_low,
                                              OID_LENGTH(ax_low), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 51, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "agentx rejects GETNEXT OID below subtree->start_a");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9052);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 52, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "agentx rejects non-inclusive GETBULK equal OID");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9053);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].inclusive = 1;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 53, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR &&
                           asp->requests[0].inclusive == 0 &&
                           asp->requests[1].inclusive == 0 &&
                           asp->requests[0].repeat == 0 &&
                           asp->requests[1].repeat == 0,
                           "agentx accepts equal OID when inclusive and "
                           "clears inclusive");
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /*
                     * AgentX Pass-1 inclusive MODE_GET must preserve
                     * request->inclusive so check_getnext_results() keeps the
                     * exact match and advances GETBULK cleanly.
                     */
                    asp = _t128_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                        MODE_GETBULK, 9055);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp->treecache) {
                            int incl_ok = 0;

                            asp->treecache_len = 1;
                            asp->treecache_num = 0;
                            asp->treecache[0].subtree = &sub;
                            asp->treecache[0].requests_begin =
                                &asp->requests[0];
                            asp->treecache[0].requests_end = &asp->requests[0];
                            asp->mode = SNMP_MSG_GET;
                            asp->oldmode = SNMP_MSG_GETBULK;
                            asp->reqinfo->mode = MODE_GET;
                            asp->requests[0].inclusive = 1;
                            asp->requests[0].subtree = &sub;
                            resp_pdu->errstat = AGENTX_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, p_oid1,
                                                  OID_LENGTH(p_oid1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 55, resp_pdu, cache_box);
                                incl_ok = (asp->requests[0].inclusive == 1);
                                check_getnext_results(asp);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(incl_ok &&
                               asp->mode == SNMP_MSG_GETBULK &&
                               asp->reqinfo->mode == MODE_GETBULK &&
                               asp->requests[0].requestvb_start &&
                               asp->requests[0].requestvb_start->type ==
                                   ASN_INTEGER &&
                               asp->requests[0].requestvb ==
                                   asp->requests[0].
                                       requestvb_start->next_variable &&
                               asp->requests[0].requestvb->type ==
                                   ASN_PRIV_RETRY &&
                               asp->requests[0].inclusive == 0 &&
                               asp->requests[0].repeat == 0,
                               "agentx preserves Pass-1 inclusive GETBULK "
                               "match");
                        } else {
                            OK(0, "allocated AgentX Pass-1 treecache");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    {
                        static const oid ax_end[] = { 1, 3, 6, 1, 99, 91 };
                        netsnmp_session *gone_srv, *ax_cb_ss;

                        gone_srv = netsnmp_callback_open(0, NULL, NULL, NULL);
                        ax_cb_ss = gone_srv ?
                            netsnmp_callback_open(gone_srv->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        if (gone_srv)
                            snmp_close(gone_srv);
                        if (ax_cb_ss) {
                            ax_cb_ss->version = AGENTX_VERSION_1;
                            ax_cb_ss->subsession = &d_subsess;
                            ah.myvoid = ax_cb_ss;
                            asp = _t128_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1),
                                p_oid2, OID_LENGTH(p_oid2),
                                MODE_GETNEXT, 9054);
                            if (asp) {
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].subtree = &sub;
                                asp->requests[0].range_end =
                                    NETSNMP_REMOVE_CONST(oid *, ax_end);
                                asp->requests[0].range_end_len =
                                    OID_LENGTH(ax_end);
                                asp->requests[1].subtree = &sub;
                                asp->requests[1].range_end =
                                    NETSNMP_REMOVE_CONST(oid *, ax_end);
                                asp->requests[1].range_end_len =
                                    OID_LENGTH(ax_end);
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&ah, &ar, asp->reqinfo,
                                                      asp->requests);
                                OK(asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[1].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].status == SNMP_ERR_GENERR &&
                                   asp->requests[1].status == SNMP_ERR_GENERR &&
                                   asp->requests[0].inclusive == 0,
                                   "agentx_master_handler clears inclusive on "
                                   "sync send failure");
                                asp->requests[0].range_end = NULL;
                                asp->requests[0].range_end_len = 0;
                                asp->requests[1].range_end = NULL;
                                asp->requests[1].range_end_len = 0;
                            } else {
                                OK(0, "setup failed");
                            }
                            free_agent_snmp_session(asp);
                            ax_cb_ss->subsession = NULL;
                            snmp_close(ax_cb_ss);
                        } else {
                            OK(0, "setup failed");
                        }
                    }

                    /*
                     * agentx_master_handler() encodes ASN_PRIV_INCL_RANGE when
                     * clamping requestvb < start_a or request->inclusive == 1,
                     * ASN_PRIV_EXCL_RANGE when requestvb >= start_a && !inc,
                     * and skips < start_a on Pass-1 inclusive oldmode=GETNEXT.
                     */
                    {
                        static const oid ax_end[] = { 1, 3, 6, 1, 99, 91 };
                        netsnmp_session *ax_srv, *ax_cli, *ax_to_cli;
                        netsnmp_pdu *ax_cap = NULL;
                        size_t step;

                        ax_srv = netsnmp_callback_open(0, _t128_capture_cb,
                                                       NULL, NULL);
                        if (ax_srv)
                            ax_srv->callback_magic = &ax_cap;
                        ax_cli = ax_srv ?
                            netsnmp_callback_open(ax_srv->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        ax_to_cli = ax_cli ?
                            netsnmp_callback_open(ax_cli->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        if (ax_srv && ax_cli && ax_to_cli) {
                            static const oid r_before[] = {
                                1, 3, 6, 1, 99, 89, 1, 0
                            };
                            ax_cli->version = AGENTX_VERSION_1;
                            ax_cli->retries = 0;
                            ax_cli->timeout = 1000000;
                            ax_cli->subsession = &d_subsess;
                            ax_to_cli->version = AGENTX_VERSION_1;
                            ah.myvoid = ax_cli;

                            for (step = 0; step < 3; step++) {
                                const oid *r0_o = (step == 0) ? r_before :
                                                                p_oid1;
                                size_t r0_l = (step == 0) ?
                                    OID_LENGTH(r_before) : OID_LENGTH(p_oid1);
                                int req_m = (step == 2) ? MODE_GETBULK :
                                                          MODE_GETNEXT;
                                int init_inc = (step == 1) ? 1 : 0;
                                u_char exp_t = (step == 2) ?
                                    ASN_PRIV_EXCL_RANGE : ASN_PRIV_INCL_RANGE;
                                const oid *exp_n = (step == 0) ? ax_base :
                                                                 p_oid1;
                                size_t exp_nl = (step == 0) ?
                                    OID_LENGTH(ax_base) : OID_LENGTH(p_oid1);

                                ax_cap = NULL;
                                asp = _t128_init_delegated_batch(
                                    r0_o, r0_l, NULL, 0, req_m,
                                    (long)(9296 + step));
                                if (asp) {
                                    size_t w;

                                    asp->requests[0].subtree = &sub;
                                    asp->requests[0].inclusive = init_inc;
                                    asp->requests[0].range_end =
                                        NETSNMP_REMOVE_CONST(oid *, ax_end);
                                    asp->requests[0].range_end_len =
                                        OID_LENGTH(ax_end);
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    agentx_master_handler(&ah, &ar,
                                                          asp->reqinfo,
                                                          asp->requests);
                                    for (w = 0; w < 4 && !ax_cap; w++) {
                                        fd_set fdset;
                                        struct timeval tv;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 50000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    OKF(ax_cap && ax_cap->variables &&
                                        ax_cap->variables->type == exp_t &&
                                        snmp_oid_compare(
                                            ax_cap->variables->name,
                                            ax_cap->variables->name_length,
                                            exp_n, exp_nl) == 0,
                                        ("agentx range encoding case=%lu",
                                         (unsigned long)step));
                                    if (ax_cap) {
                                        snmp_free_pdu(ax_cap);
                                        ax_cap = NULL;
                                    }
                                    asp->requests[0].range_end = NULL;
                                    asp->requests[0].range_end_len = 0;
                                    free_agent_snmp_session(asp);
                                } else {
                                    OK(0, "setup AgentX range encoding test");
                                }
                            }

                            /* Pass-1 oldmode=GETNEXT skips < start_a. */
                            ax_cap = NULL;
                            asp = _t128_init_delegated_batch(
                                r_before, OID_LENGTH(r_before),
                                p_oid1, OID_LENGTH(p_oid1), MODE_GET, 9299);
                            if (asp) {
                                size_t w;

                                asp->oldmode = SNMP_MSG_GETNEXT;
                                asp->requests[0].subtree = &sub;
                                asp->requests[0].inclusive = 1;
                                asp->requests[1].subtree = &sub;
                                asp->requests[1].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&ah, &ar, asp->reqinfo,
                                                      asp->requests);
                                for (w = 0; w < 4 && !ax_cap; w++) {
                                    fd_set fdset;
                                    struct timeval tv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].requestvb->type ==
                                       SNMP_NOSUCHOBJECT &&
                                   asp->requests[1].delegated ==
                                       REQUEST_IS_DELEGATED &&
                                   ax_cap && ax_cap->variables &&
                                   ax_cap->variables->next_variable == NULL &&
                                   snmp_oid_compare(
                                       ax_cap->variables->name,
                                       ax_cap->variables->name_length,
                                       p_oid1, OID_LENGTH(p_oid1)) == 0,
                                   "agentx Pass-1 oldmode=GETNEXT skips "
                                   "< start_a");
                                if (ax_cap) {
                                    snmp_free_pdu(ax_cap);
                                    ax_cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup AgentX Pass-1 GETNEXT test");
                            }
                            ax_cli->subsession = NULL;
                        } else {
                            OK(0, "opened callback sessions for AgentX 3s");
                        }
                        if (ax_to_cli)
                            snmp_close(ax_to_cli);
                        if (ax_cli)
                            snmp_close(ax_cli);
                        if (ax_srv)
                            snmp_close(ax_srv);
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                    {
                        static const oid ax_mid[] = {
                            1, 3, 6, 1, 99, 89, 5, 0
                        };
                        static const int bn_modes[2] = {
                            MODE_GETNEXT, MODE_GETBULK
                        };
                        size_t bi;

                        /*
                         * requestvb < var->name < start_a exercises the
                         * independent < start_a check without cmp < 0.
                         */
                        for (bi = 0; bi < 2; bi++) {
                            asp = _t128_init_delegated_batch(
                                ax_low, OID_LENGTH(ax_low), NULL, 0,
                                bn_modes[bi], (long)(9300 + bi));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->requests[0].subtree = &sub;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_mid, OID_LENGTH(ax_mid),
                                    ASN_INTEGER, &v, sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(300 + bi), resp_pdu,
                                        cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status == SNMP_ERR_GENERR,
                                    ("agentx rejects requestvb < var < start_a"
                                     " mode=%d", bn_modes[bi]));
                            } else {
                                OK(0, "setup AgentX < start_a test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        /* GETNEXT cmp == 0: !inclusive fails, inc passes. */
                        for (bi = 0; bi < 2; bi++) {
                            int inc = (int)bi;

                            asp = _t128_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                                MODE_GETNEXT, (long)(9302 + bi));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->requests[0].inclusive = inc;
                                asp->requests[0].subtree = &sub;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                    ASN_INTEGER, &v, sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(302 + bi), resp_pdu,
                                        cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].inclusive == 0 &&
                                    asp->requests[0].status ==
                                        (inc ? SNMP_ERR_NOERROR :
                                               SNMP_ERR_GENERR),
                                    ("agentx GETNEXT cmp==0 inc=%d st=%d",
                                     inc, asp->requests[0].status));
                            } else {
                                OK(0, "setup AgentX GETNEXT cmp==0 test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        /* ENDOFMIBVIEW skips OID bounds (< req / < start). */
                        for (bi = 0; bi < 2; bi++) {
                            asp = _t128_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                                bn_modes[bi], (long)(9304 + bi));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->requests[0].subtree = &sub;
                                asp->requests[0].inclusive = 1;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_low, OID_LENGTH(ax_low),
                                    SNMP_ENDOFMIBVIEW, NULL, 0);
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(304 + bi), resp_pdu,
                                        cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 0 &&
                                    asp->requests[0].requestvb->type ==
                                        ASN_NULL &&
                                    snmp_oid_compare(
                                        asp->requests[0].requestvb->name,
                                        asp->requests[0].requestvb->name_length,
                                        p_oid1, OID_LENGTH(p_oid1)) == 0,
                                    ("agentx ENDOFMIBVIEW with var < start_a "
                                     "succeeds mode=%d", bn_modes[bi]));
                            } else {
                                OK(0, "setup AgentX ENDOFMIBVIEW bounds test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        /* Pass-1 oldmode=GETNEXT keeps inclusive == 1. */
                        asp = _t128_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GET,
                            9306);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            asp->oldmode = SNMP_MSG_GETNEXT;
                            asp->requests[0].inclusive = 1;
                            asp->requests[0].subtree = &sub;
                            resp_pdu->errstat = AGENTX_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(
                                resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 306, resp_pdu, cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_NOERROR &&
                               asp->requests[0].inclusive == 1 &&
                               asp->requests[0].requestvb->type == ASN_INTEGER,
                               "agentx preserves Pass-1 inclusive on "
                               "oldmode=GETNEXT");
                        } else {
                            OK(0, "setup AgentX Pass-1 GETNEXT reply test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    /*
                     * 3t. AgentX rejects invalid response varbind types and
                     *     IpAddress length.
                     */
                    {
                        static const u_char bad_ip[2] = { 127, 1 };
                        static const u_char bad_int5[5] = { 1, 2, 3, 4, 5 };
                        static const struct {
                            int         mode;
                            u_char      type;
                            const char *label;
                        } ax_bad[] = {
                            { MODE_GET, ASN_IPADDRESS, "bad IpAddress len" },
                            { MODE_GET, ASN_INTEGER, "bad int val_len" },
                            { MODE_GET, ASN_NULL, "ASN_NULL on success" },
                            { MODE_GET, ASN_PRIV_INCL_RANGE,
                              "ASN_PRIV_INCL_RANGE" },
                            { MODE_GET, SNMP_ENDOFMIBVIEW,
                              "ENDOFMIBVIEW on GET" },
                            { MODE_GETBULK, SNMP_NOSUCHOBJECT,
                              "NOSUCHOBJECT on GETBULK" },
                            { MODE_GETNEXT, SNMP_NOSUCHINSTANCE,
                              "NOSUCHINSTANCE on GETNEXT" }
                        };
                        size_t ci;

                        for (ci = 0; ci < sizeof(ax_bad) / sizeof(ax_bad[0]);
                             ci++) {
                            asp = _t128_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1),
                                p_oid2, OID_LENGTH(p_oid2),
                                ax_bad[ci].mode, (int)(9060 + ci));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                const oid *o0 =
                                    (ax_bad[ci].mode == MODE_GET) ? p_oid1 :
                                                                    p1_next;
                                const oid *o1 =
                                    (ax_bad[ci].mode == MODE_GET) ? p_oid2 :
                                                                    p2_next;

                                if (ax_bad[ci].type == ASN_IPADDRESS) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ASN_OCTET_STR,
                                                          bad_ip,
                                                          sizeof(bad_ip));
                                    resp_pdu->variables->type = ASN_IPADDRESS;
                                } else if (ax_bad[ci].type == ASN_INTEGER) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ASN_OCTET_STR,
                                                          bad_int5,
                                                          sizeof(bad_int5));
                                    resp_pdu->variables->type = ASN_INTEGER;
                                } else if (ax_bad[ci].type ==
                                           ASN_PRIV_INCL_RANGE) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ASN_PRIV_INCL_RANGE,
                                                          NULL, 0);
                                } else {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ax_bad[ci].type,
                                                          NULL, 0);
                                }
                                snmp_pdu_add_variable(resp_pdu, o1, 8,
                                                      ASN_INTEGER, &v,
                                                      sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(60 + ci), resp_pdu,
                                        cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR,
                                    ("agentx rejects invalid response (%s)",
                                     ax_bad[ci].label));
                            } else {
                                OK(0, "setup failed");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        {
                            static const u_char good_ip[4] = { 127, 0, 0, 1 };
                            static const struct {
                                int         mode;
                                u_char      type;
                                const char *label;
                            } ax_ok[] = {
                                { MODE_GET, ASN_IPADDRESS, "4-byte IpAddress" },
                                { MODE_GET, SNMP_NOSUCHOBJECT,
                                  "NOSUCHOBJECT on GET" },
                                { MODE_GET, SNMP_NOSUCHINSTANCE,
                                  "NOSUCHINSTANCE on GET" },
                                { MODE_GETNEXT, SNMP_ENDOFMIBVIEW,
                                  "ENDOFMIBVIEW on GETNEXT" }
                            };
                            size_t ai;
                            static const int rx_op =
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE;

                            for (ai = 0; ai < sizeof(ax_ok) / sizeof(ax_ok[0]);
                                 ai++) {
                                const oid *ro = (ax_ok[ai].mode == MODE_GET) ?
                                    p_oid1 : p1_next;

                                asp = _t128_init_delegated_batch(
                                    p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                                    ax_ok[ai].mode, (long)(9310 + ai));
                                resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                                if (asp && resp_pdu) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    if (ax_ok[ai].type == ASN_IPADDRESS)
                                        snmp_pdu_add_variable(
                                            resp_pdu, ro, 8, ASN_IPADDRESS,
                                            good_ip, sizeof(good_ip));
                                    else
                                        snmp_pdu_add_variable(
                                            resp_pdu, ro, 8, ax_ok[ai].type,
                                            NULL, 0);
                                    cache = netsnmp_create_delegated_cache(
                                        NULL, NULL, asp->reqinfo,
                                        &asp->requests[0], NULL);
                                    cache_box = SNMP_MALLOC_TYPEDEF(
                                        netsnmp_refcnt_void);
                                    if (cache && cache_box) {
                                        cache_box->refcnt = 1;
                                        cache_box->val = cache;
                                        agentx_got_response(
                                            rx_op, &d_sess, (int)(310 + ai),
                                            resp_pdu, cache_box);
                                    } else {
                                        netsnmp_free_delegated_cache(cache);
                                        SNMP_FREE(cache_box);
                                    }
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[0].inclusive == 0 &&
                                        asp->requests[0].requestvb->type ==
                                            ((ax_ok[ai].type ==
                                              SNMP_ENDOFMIBVIEW) ?
                                             ASN_NULL : ax_ok[ai].type) &&
                                        (ax_ok[ai].type != SNMP_ENDOFMIBVIEW ||
                                         snmp_oid_compare(
                                             asp->requests[0].requestvb->name,
                                             asp->requests[0].
                                                 requestvb->name_length,
                                             p_oid1,
                                             OID_LENGTH(p_oid1)) == 0) &&
                                        (ax_ok[ai].type != ASN_IPADDRESS ||
                                         (asp->requests[0].
                                              requestvb->val_len == 4 &&
                                          asp->requests[0].
                                              requestvb->val.string &&
                                          memcmp(asp->requests[0].
                                                     requestvb->val.string,
                                                 good_ip, 4) == 0)),
                                        ("agentx accepts valid %s",
                                         ax_ok[ai].label));
                                } else {
                                    OK(0, "setup AgentX positive type test");
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                free_agent_snmp_session(asp);
                            }
                        }
                    }

                    /*
                     * 3u. Unregistering or splitting a subtree updates/clears
                     *     live delegated request subtree & range_end pointers.
                     */
                    {
                        static const oid r91[] = { 1, 3, 6, 1, 99, 91 };
                        static const oid r91_next[] = {
                            1, 3, 6, 1, 99, 91, 1, 0
                        };
                        static const oid r92[] = { 1, 3, 6, 1, 99, 92 };
                        static const oid r92_child[] = {
                            1, 3, 6, 1, 99, 92, 5
                        };
                        static const oid r92_next[] = {
                            1, 3, 6, 1, 99, 92, 1, 0
                        };
                        netsnmp_handler_registration *reg91, *reg92, *reg92c;
                        netsnmp_subtree *tp91, *tp92;

                        reg91 = netsnmp_create_handler_registration(
                            "t128_91", _t128_mib_handler, r91,
                            OID_LENGTH(r91), HANDLER_CAN_RONLY);
                        OK(netsnmp_register_handler(reg91) == MIB_REGISTERED_OK,
                           "registered .99.91 for unregister UAF test");
                        tp91 = netsnmp_subtree_find(r91, OID_LENGTH(r91), NULL,
                                                    "");
                        asp = _t128_init_delegated_batch(
                            r91, OID_LENGTH(r91), NULL, 0, MODE_GETNEXT, 9070);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu && tp91) {
                            asp->requests[0].subtree = tp91;
                            asp->requests[0].range_end = tp91->end_a;
                            asp->requests[0].range_end_len = tp91->end_len;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r91),
                                           OID_LENGTH(r91));
                            resp_pdu->errstat = AGENTX_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, r91_next,
                                                  OID_LENGTH(r91_next),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 70, resp_pdu, cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp->requests[0].subtree == NULL &&
                               asp->requests[0].range_end == NULL &&
                               asp->requests[0].status == SNMP_ERR_GENERR,
                               "unregister invalidates live delegated "
                               "subtree");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r91),
                                           OID_LENGTH(r91));
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        reg92 = netsnmp_create_handler_registration(
                            "t128_92", _t128_mib_handler, r92,
                            OID_LENGTH(r92), HANDLER_CAN_RONLY);
                        reg92c = netsnmp_create_handler_registration(
                            "t128_92c", _t128_mib_handler, r92_child,
                            OID_LENGTH(r92_child), HANDLER_CAN_RONLY);
                        OK(netsnmp_register_handler(reg92) == MIB_REGISTERED_OK,
                           "registered .99.92 for subtree split test");
                        tp92 = netsnmp_subtree_find(r92, OID_LENGTH(r92), NULL,
                                                    "");
                        asp = _t128_init_delegated_batch(
                            r92, OID_LENGTH(r92), NULL, 0, MODE_GETNEXT, 9071);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu && tp92) {
                            asp->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp->treecache) {
                                asp->treecache_len = 1;
                                asp->treecache_num = 0;
                                asp->treecache[0].subtree = tp92;
                                asp->treecache[0].requests_begin =
                                    &asp->requests[0];
                                asp->treecache[0].requests_end =
                                    &asp->requests[0];
                                asp->requests[0].subtree = tp92;
                                asp->requests[0].range_end = tp92->end_a;
                                asp->requests[0].range_end_len = tp92->end_len;
                                OK(netsnmp_register_handler(reg92c) ==
                                       MIB_REGISTERED_OK,
                                   "registered child splitting .99.92");
                                reg92c = NULL;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, r92_next, OID_LENGTH(r92_next),
                                    ASN_INTEGER, &v, sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 71, resp_pdu, cache_box);
                                    check_getnext_results(asp);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OK(asp->requests[0].range_end == tp92->end_a &&
                                   asp->requests[0].status == SNMP_ERR_NOERROR,
                                   "subtree split updates delegated range_end");
                            } else {
                                OK(0, "allocated AgentX split treecache");
                            }
                        } else {
                            OK(0, "setup failed");
                        }
                        if (reg92c)
                            netsnmp_handler_registration_free(reg92c);
                        else
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, r92_child),
                                OID_LENGTH(r92_child));
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r92),
                                       OID_LENGTH(r92));
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    /*
                     * 3v. AgentX OP_TIMED_OUT must unregister closed sessions
                     *     from master_sessions before snmp_select_info() frees
                     *     them so shutdown_master_callback() does not UAF.
                     */
                    {
                        static const oid r93[] = { 1, 3, 6, 1, 99, 93 };
                        netsnmp_transport *ct = netsnmp_callback_transport(0);
                        netsnmp_session to_init, *to_sess = NULL;
                        int orig_role = netsnmp_ds_get_boolean(
                            NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_ROLE);
                        int orig_noroot = netsnmp_ds_get_boolean(
                            NETSNMP_DS_APPLICATION_ID,
                            NETSNMP_DS_AGENT_NO_ROOT_ACCESS);
                        const char *xsock = netsnmp_ds_get_string(
                            NETSNMP_DS_APPLICATION_ID,
                            NETSNMP_DS_AGENT_X_SOCKET);
                        char *orig_xsock = xsock ? strdup(xsock) : NULL;
                        const char *tmpdir = getenv("SNMP_TMPDIR");
                        char ax_sock[256];

                        if (!tmpdir || !tmpdir[0])
                            tmpdir = getenv("TMPDIR");
                        if (!tmpdir || !tmpdir[0])
                            tmpdir = getenv("TEMP");
                        if (!tmpdir || !tmpdir[0])
                            tmpdir = "/tmp";
                        snprintf(ax_sock, sizeof(ax_sock),
                                 "%s/t128_ax_%ld", tmpdir, (long)getpid());
#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
                        if (strlen(ax_sock) >=
                            sizeof(((struct sockaddr_un *)0)->sun_path))
                            snprintf(ax_sock, sizeof(ax_sock),
                                     "/tmp/t128_ax_%ld", (long)getpid());
#endif
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_ROLE, 0);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_NO_ROOT_ACCESS,
                                               1);
                        netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID,
                                              NETSNMP_DS_AGENT_X_SOCKET,
                                              ax_sock);
                        real_init_master();
                        remove(ax_sock);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_ROLE,
                                               orig_role);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_NO_ROOT_ACCESS,
                                               orig_noroot);
                        netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID,
                                              NETSNMP_DS_AGENT_X_SOCKET,
                                              orig_xsock);
                        free(orig_xsock);

                        snmp_sess_init(&to_init);
                        to_init.version = AGENTX_VERSION_1;
                        if (ct)
                            to_sess = snmp_add(&to_init, ct, NULL, NULL);
                        OK(to_sess != NULL,
                           "created callback AgentX session for timeout test");
                        if (to_sess) {
                            asp = _t128_init_delegated_batch(
                                r93, OID_LENGTH(r93), NULL, 0, MODE_GET, 9072);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, to_sess);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                agentx_register_session(to_sess);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_TIMED_OUT,
                                    to_sess, 72, NULL, cache_box);
                                slp = snmp_sess_pointer(to_sess);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t)
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OK(snmp_sess_pointer(to_sess) == NULL &&
                                   asp->requests[0].status == SNMP_ERR_GENERR,
                                   "OP_TIMED_OUT unregisters session before "
                                   "select teardown");
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (to_sess)
                                    snmp_close(to_sess);
                            }
                            free_agent_snmp_session(asp);
                        }
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                    /*
                     * 3w. AgentX response error codes outside 1..MAX_SNMP_ERR
                     *     (128..130 exceptions, 19, 257, <0) must map to
                     *     SNMP_ERR_GENERR instead of mutating varbinds or
                     *     forwarding non-SNMP errors.
                     */
                    {
                        static const oid r94[] = { 1, 3, 6, 1, 99, 94 };
                        static const long bad_errs[] = {
                            SNMP_NOSUCHOBJECT,
                            SNMP_NOSUCHINSTANCE,
                            SNMP_ENDOFMIBVIEW,
                            MAX_SNMP_ERR + 1,
                            AGENTX_ERR_NOT_OPEN,
                            -1
                        };
                        size_t ei;

                        for (ei = 0;
                             ei < sizeof(bad_errs) / sizeof(bad_errs[0]);
                             ei++) {
                            asp = _t128_init_delegated_batch(
                                r94, OID_LENGTH(r94), NULL, 0, MODE_GET,
                                (int)(9080 + ei));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (asp && resp_pdu && cache && cache_box) {
                                resp_pdu->errstat = bad_errs[ei];
                                resp_pdu->errindex = 1;
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(80 + ei), resp_pdu,
                                    cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[0].requestvb->type == ASN_NULL,
                               "agentx maps invalid errstat to GENERR");
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        asp = _t128_init_delegated_batch(
                            r94, OID_LENGTH(r94), NULL, 0, MODE_GET, 9089);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_RESOURCEUNAVAILABLE;
                            resp_pdu->errindex = 1;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 89, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status ==
                           SNMP_ERR_RESOURCEUNAVAILABLE,
                           "agentx preserves valid SNMP errstat <= MAX");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r94, OID_LENGTH(r94), NULL, 0, MODE_GET, 9088);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_NOTWRITABLE;
                            resp_pdu->errindex = 0;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 88, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_NOTWRITABLE,
                           "agentx preserves validated errstat when "
                           "errindex == 0");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                    /*
                     * 3x. AgentX MODE_SET_UNDO error paths must set
                     *     SNMP_ERR_UNDOFAILED instead of SNMP_ERR_GENERR.
                     */
                    {
                        static const oid r95[] = { 1, 3, 6, 1, 99, 95 };
                        netsnmp_mib_handler null_handler;

                        memset(&null_handler, 0, sizeof(null_handler));
                        asp = _t128_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9090);
                        if (asp) {
                            netsnmp_handler_registration reg95;

                            memset(&reg95, 0, sizeof(reg95));
                            agentx_master_handler(&null_handler, &reg95,
                                                  asp->reqinfo, asp->requests);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx_master_handler !ax_session UNDOFAILED");
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9091);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_TIMED_OUT,
                                &d_sess, 91, NULL, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx OP_TIMED_OUT sets UNDOFAILED in UNDO");
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9092);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_SEND_FAILED,
                                &d_sess, 92, NULL, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx OP_SEND_FAILED sets UNDOFAILED in UNDO");
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9093);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = AGENTX_ERR_PROCESSING_ERROR;
                            resp_pdu->errindex = 1;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 93, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx UNDOSET errstat maps to UNDOFAILED");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9094);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_GENERR;
                            resp_pdu->errindex = 0;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 94, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx UNDOSET errindex 0 maps to UNDOFAILED");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    /*
                     * 3y. AgentX OP_DISCONNECT and OP_SEND_FAILED unregister
                     *     master_sessions, OP_SEND_FAILED closes the
                     *     transport, and a live session registered before
                     *     exit exercises shutdown_master_callback().
                     */
                    {
                        static const oid r95d[] = { 1, 3, 6, 1, 99, 95, 1 };
                        static const int test_modes[] = {
                            MODE_GET,
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            MODE_SET_UNDO,
#endif
                        };
                        static const int exp_errs[] = {
                            SNMP_ERR_GENERR,
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            SNMP_ERR_UNDOFAILED,
#endif
                        };
                        size_t mi;

                        for (mi = 0;
                             mi < sizeof(test_modes) / sizeof(test_modes[0]);
                             mi++) {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session s_init, *s_live = NULL;

                            snmp_sess_init(&s_init);
                            s_init.version = AGENTX_VERSION_1;
                            if (ct)
                                s_live = snmp_add(&s_init, ct, NULL, NULL);
                            asp = _t128_init_delegated_batch(
                                r95d, OID_LENGTH(r95d), NULL, 0,
                                test_modes[mi], (long)(9140 + mi));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, s_live);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (s_live && asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1, closed_ok = 0;

                                agentx_register_session(s_live);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_SEND_FAILED,
                                    s_live, (int)(140 + mi), NULL, cache_box);
                                slp = snmp_sess_pointer(s_live);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t) {
#if defined(HAVE_FCNTL_H) && !defined(WIN32)
                                        closed_ok =
                                            (fcntl(t->sock, F_GETFD) == -1);
#else
                                        closed_ok = 1;
#endif
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                    }
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OKF(closed_ok &&
                                    snmp_sess_pointer(s_live) == NULL &&
                                    asp->requests[0].status == exp_errs[mi],
                                    ("OP_SEND_FAILED closes transport and maps "
                                     "mode %d", test_modes[mi]));
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (s_live)
                                    snmp_close(s_live);
                            }
                            free_agent_snmp_session(asp);
                        }

                        {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session d_init, *d_live = NULL;

                            snmp_sess_init(&d_init);
                            d_init.version = AGENTX_VERSION_1;
                            if (ct)
                                d_live = snmp_add(&d_init, ct, NULL, NULL);
                            asp = _t128_init_delegated_batch(
                                r95d, OID_LENGTH(r95d), NULL, 0, MODE_GET,
                                9145);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, d_live);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (d_live && asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                agentx_register_session(d_live);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_DISCONNECT,
                                    d_live, 145, NULL, cache_box);
                                slp = snmp_sess_pointer(d_live);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t)
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OK(snmp_sess_pointer(d_live) == NULL &&
                                   asp->requests[0].status == SNMP_ERR_GENERR,
                                   "OP_DISCONNECT unregisters session cleanly");
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (d_live)
                                    snmp_close(d_live);
                            }
                            free_agent_snmp_session(asp);
                        }

                        {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session k_init, *k_live = NULL;

                            snmp_sess_init(&k_init);
                            k_init.version = AGENTX_VERSION_1;
                            if (ct)
                                k_live = snmp_add(&k_init, ct, NULL, NULL);
                            OK(k_live != NULL,
                               "registered live AgentX session for shutdown "
                               "teardown");
                            if (k_live)
                                agentx_register_session(k_live);
                        }
                    }

                    /*
                     * 3z. AgentX contextName, CLEANUPSET / MODE_SET_COMMIT
                     *     errors, and deferred teardown on sync send fail.
                     */
                    {
                        static const oid r95z[] = { 1, 3, 6, 1, 99, 95, 40 };
                        netsnmp_session z_subsess;
                        netsnmp_mib_handler z_h;
                        netsnmp_handler_registration z_r;
                        netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                        netsnmp_pdu *cap = NULL;
                        struct timeval tv;

                        memset(&z_subsess, 0, sizeof(z_subsess));
                        z_subsess.sessid = 1;

#ifndef NETSNMP_NO_WRITE_SUPPORT
                        memset(&z_h, 0, sizeof(z_h));
                        memset(&z_r, 0, sizeof(z_r));
                        asp = _t128_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_COMMIT,
                            9150);
                        if (asp) {
                            agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                  asp->requests);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_COMMITFAILED,
                           "agentx_master_handler !ax_session COMMITFAILED");
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_FREE,
                            9150);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                  asp->requests);
                        }
                        OK(asp && asp->requests[0].status == SNMP_ERR_NOERROR,
                           "agentx_master_handler !ax_session preserves "
                           "MODE_SET_FREE");
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_FREE,
                            9150);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[0].status = SNMP_ERR_WRONGVALUE;
                            agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                  asp->requests);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_WRONGVALUE,
                           "agentx_master_handler !ax_session preserves prior "
                           "RESERVE error in MODE_SET_FREE");
                        free_agent_snmp_session(asp);

                        /*
                         * agentx_got_response() maps errors and timeouts in
                         * MODE_SET_COMMIT to SNMP_ERR_COMMITFAILED.
                         */
                        asp = _t128_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_COMMIT,
                            9315);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = AGENTX_ERR_PROCESSING_ERROR;
                            resp_pdu->errindex = 1;
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 315, resp_pdu, cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status ==
                                   SNMP_ERR_COMMITFAILED,
                               "agentx_got_response maps MODE_SET_COMMIT "
                               "error to COMMITFAILED");
                        } else {
                            OK(0, "setup AgentX COMMIT error test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t128_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_COMMIT,
                            9316);
                        if (asp) {
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_TIMED_OUT, &d_sess,
                                    316, NULL, cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status ==
                                   SNMP_ERR_COMMITFAILED,
                               "agentx_got_response maps MODE_SET_COMMIT "
                               "timeout to COMMITFAILED");
                        } else {
                            OK(0, "setup AgentX COMMIT timeout test");
                        }
                        free_agent_snmp_session(asp);

                        {
                            netsnmp_session *gone_srv, *c_cb_ss;

                            gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                             NULL);
                            c_cb_ss = gone_srv ?
                                netsnmp_callback_open(gone_srv->local_port,
                                                      NULL, NULL, NULL) : NULL;
                            if (gone_srv)
                                snmp_close(gone_srv);
                            if (c_cb_ss) {
                                static const int cm_modes[3] = {
                                    MODE_SET_COMMIT, MODE_SET_FREE,
                                    MODE_SET_FREE
                                };
                                size_t cmi;

                                c_cb_ss->version = AGENTX_VERSION_1;
                                c_cb_ss->subsession = &z_subsess;
                                z_h.myvoid = c_cb_ss;
                                for (cmi = 0; cmi < 3; cmi++) {
                                    int prior = (cmi == 2) ?
                                        SNMP_ERR_WRONGVALUE : SNMP_ERR_NOERROR;
                                    int exp_s = (cmi == 0) ?
                                        SNMP_ERR_COMMITFAILED : prior;

                                    asp = _t128_init_delegated_batch(
                                        r95z, OID_LENGTH(r95z), NULL, 0,
                                        cm_modes[cmi], (long)(9151 + cmi));
                                    if (asp) {
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        asp->requests[0].status = prior;
                                        agentx_master_handler(
                                            &z_h, &z_r, asp->reqinfo,
                                            asp->requests);
                                        OKF(asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            asp->requests[0].status == exp_s,
                                            ("agentx CLEANUPSET sync fail "
                                             "mode=%d prior=%d",
                                             cm_modes[cmi], prior));
                                    } else {
                                        OK(0, "setup failed");
                                    }
                                    free_agent_snmp_session(asp);
                                }
                                c_cb_ss->subsession = NULL;
                                snmp_close(c_cb_ss);
                            } else {
                                OK(0, "setup failed");
                            }
                        }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                        srv_ss = netsnmp_callback_open(0, _t128_capture_cb,
                                                       NULL, NULL);
                        if (srv_ss)
                            srv_ss->callback_magic = &cap;
                        cli_ss = netsnmp_callback_open(
                            srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                        to_cli_ss = netsnmp_callback_open(
                            cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                        if (srv_ss && cli_ss && to_cli_ss) {
                            int step;

                            cli_ss->version = AGENTX_VERSION_1;
                            cli_ss->retries = 0;
                            cli_ss->timeout = 1000000;
                            cli_ss->subsession = &z_subsess;
                            to_cli_ss->version = AGENTX_VERSION_1;
                            memset(&z_h, 0, sizeof(z_h));
                            memset(&z_r, 0, sizeof(z_r));
                            z_h.myvoid = cli_ss;
                            z_r.contextName = NETSNMP_REMOVE_CONST(char *,
                                                                     "ctx1");
                            cap = NULL;
                            asp = _t128_init_delegated_batch(
                                r95z, OID_LENGTH(r95z), NULL, 0, MODE_GET,
                                9153);
                            if (asp) {
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                      asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(cap != NULL &&
                                   (cap->flags &
                                    AGENTX_MSG_FLAG_NON_DEFAULT_CONTEXT) &&
                                   cap->community_len == 4 &&
                                   cap->community &&
                                   memcmp(cap->community, "ctx1", 4) == 0,
                                   "agentx_master_handler encodes contextName");
                                resp_pdu =
                                    snmp_pdu_create(AGENTX_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->version = AGENTX_VERSION_1;
                                    resp_pdu->flags &=
                                        ~UCD_MSG_FLAG_EXPECT_RESPONSE;
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    snmp_pdu_add_variable(
                                        resp_pdu, r95z, OID_LENGTH(r95z),
                                        ASN_INTEGER, &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                            {
                                static const int cu_modes[4] = {
                                    MODE_SET_COMMIT, MODE_SET_FREE,
                                    MODE_SET_ACTION, MODE_SET_UNDO
                                };
                                static const int cu_cmds[4] = {
                                    AGENTX_MSG_CLEANUPSET,
                                    AGENTX_MSG_CLEANUPSET,
                                    AGENTX_MSG_COMMITSET,
                                    AGENTX_MSG_UNDOSET
                                };
                                size_t cui;

                                for (cui = 0; cui < 4; cui++) {
                                    int want_del =
                                        (cu_cmds[cui] !=
                                         AGENTX_MSG_CLEANUPSET) ?
                                        REQUEST_IS_DELEGATED :
                                        REQUEST_IS_NOT_DELEGATED;

                                    z_r.contextName = cui ?
                                        NETSNMP_REMOVE_CONST(char *, "ctx1") :
                                        NULL;
                                    cap = NULL;
                                    asp = _t128_init_delegated_batch(
                                        r95z, OID_LENGTH(r95z), NULL, 0,
                                        cu_modes[cui], (long)(9154 + cui));
                                    if (asp) {
                                        asp->requests[0].delegated = 1;
                                        agentx_master_handler(
                                            &z_h, &z_r, asp->reqinfo,
                                            asp->requests);
                                        for (step = 0; step < 4 && !cap;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 100000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                        OKF(cap != NULL &&
                                            cap->command == cu_cmds[cui] &&
                                            cap->community == NULL &&
                                            cap->community_len == 0 &&
                                            !(cap->flags &
                                        AGENTX_MSG_FLAG_NON_DEFAULT_CONTEXT) &&
                                            cap->variables == NULL &&
                                            asp->requests[0].delegated ==
                                                want_del &&
                                            asp->requests[0].status ==
                                                SNMP_ERR_NOERROR,
                                            ("agentx sends empty SET PDU "
                                             "mode=%d cmd=%d",
                                             cu_modes[cui], cu_cmds[cui]));
                                        if (cap &&
                                            want_del == REQUEST_IS_DELEGATED) {
                                            resp_pdu = snmp_pdu_create(
                                                AGENTX_MSG_RESPONSE);
                                            if (resp_pdu) {
                                                resp_pdu->version =
                                                    AGENTX_VERSION_1;
                                                resp_pdu->flags &= ~((unsigned)
                                                    UCD_MSG_FLAG_EXPECT_RESPONSE
                                                    );
                                                resp_pdu->reqid = cap->reqid;
                                                resp_pdu->msgid = cap->msgid;
                                                resp_pdu->errstat =
                                                    AGENTX_ERR_NOERROR;
                                                if (snmp_send(to_cli_ss,
                                                              resp_pdu)) {
                                                    resp_pdu = NULL;
                                                    for (step = 0;
                                                         step < 4 &&
                                                             asp->requests[0].
                                                                 delegated;
                                                         step++) {
                                                        fd_set fdset;
                                                        int numfds = 0;
                                                        int block = 1;

                                                        FD_ZERO(&fdset);
                                                        snmp_select_info(
                                                            &numfds, &fdset,
                                                            &tv, &block);
                                                        tv.tv_sec = 0;
                                                        tv.tv_usec = 50000;
                                                        if (select(numfds,
                                                                   &fdset, NULL,
                                                                   NULL, &tv) >
                                                            0)
                                                            snmp_read(&fdset);
                                                    }
                                                }
                                                if (resp_pdu)
                                                    snmp_free_pdu(resp_pdu);
                                            }
                                        }
                                        if (cap) {
                                            snmp_free_pdu(cap);
                                            cap = NULL;
                                        }
                                        free_agent_snmp_session(asp);
                                    } else {
                                        OK(0, "setup failed");
                                    }
                                }
                            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
                            cli_ss->subsession = NULL;
                        } else {
                            OK(0, "setup failed");
                        }
                        if (to_cli_ss)
                            snmp_close(to_cli_ss);
                        if (cli_ss)
                            snmp_close(cli_ss);
                        if (srv_ss)
                            snmp_close(srv_ss);

                        /*
                         * Deferred teardown of registered master_sessions on
                         * synchronous send failure (both non-delegated !cache
                         * and live delegated asp on agent_delegated_list).
                         */
                        {
                            int sync_i;

                            for (sync_i = 0; sync_i < 2; sync_i++) {
                                oid r_ax[7];
                                netsnmp_session *sub_ax;
                                netsnmp_session *gone_srv, *reg_ss;
                                netsnmp_handler_registration *reg_ax;
                                netsnmp_subtree *tp_ax;

                                memcpy(r_ax, r95z, sizeof(r_ax));
                                r_ax[6] = (oid)(50 + sync_i);
                                gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                                 NULL);
                                reg_ss = gone_srv ?
                                    netsnmp_callback_open(gone_srv->local_port,
                                                          NULL, NULL, NULL) :
                                    NULL;
                                if (gone_srv)
                                    snmp_close(gone_srv);
                                sub_ax = calloc(1, sizeof(*sub_ax));
                                reg_ax = netsnmp_create_handler_registration(
                                    "t128_ax_sync", agentx_master_handler,
                                    r_ax, OID_LENGTH(r_ax),
                                    HANDLER_CAN_RWRITE | HANDLER_CAN_GETBULK);
                                if (reg_ss && reg_ax && sub_ax) {
                                    sub_ax->sessid = 1;
                                    sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                    sub_ax->subsession = reg_ss;
                                    reg_ss->version = AGENTX_VERSION_1;
                                    reg_ss->subsession = sub_ax;
                                    reg_ax->handler->myvoid = reg_ss;
                                }
                                if (reg_ss && reg_ax && sub_ax &&
                                    netsnmp_register_handler(reg_ax) ==
                                        MIB_REGISTERED_OK) {
                                    tp_ax = netsnmp_subtree_find(
                                        r_ax, OID_LENGTH(r_ax), NULL, "");
                                    if (tp_ax &&
                                        snmp_oid_compare(tp_ax->name_a,
                                                         tp_ax->namelen,
                                                         r_ax,
                                                         OID_LENGTH(r_ax)) ==
                                            0) {
                                        tp_ax->session = sub_ax;
                                    }
                                    agentx_register_session(reg_ss);
                                    asp = _t128_init_delegated_batch(
                                        r_ax, OID_LENGTH(r_ax), NULL, 0,
                                        MODE_GET, (long)(9158 + sync_i));
                                    if (asp) {
                                        if (sync_i == 0) {
                                            netsnmp_remove_from_delegated(asp);
                                            asp->next = NULL;
                                        }
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        netsnmp_call_handlers(
                                            reg_ax, asp->reqinfo,
                                            asp->requests);
                                        OKF(asp->requests[0].status ==
                                                SNMP_ERR_GENERR &&
                                            asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            snmp_sess_pointer(reg_ss) != NULL,
                                            ("agentx sync send failure "
                                             "defers close (%s)",
                                             sync_i ? "delegated" :
                                                      "non-delegated"));
                                        {
                                            int step;

                                            for (step = 0;
                                                 step < 5 &&
                                                 snmp_sess_pointer(reg_ss) !=
                                                     NULL;
                                                 step++) {
#ifdef WIN32
                                                Sleep(1);
#else
                                                struct timeval dt_tv;

                                                dt_tv.tv_sec = 0;
                                                dt_tv.tv_usec = 1000;
                                                select(0, NULL, NULL, NULL,
                                                       &dt_tv);
#endif
                                                run_alarms();
                                            }
                                        }
                                        tp_ax = netsnmp_subtree_find(
                                            r_ax, OID_LENGTH(r_ax), NULL, "");
                                        OKF(snmp_sess_pointer(reg_ss) == NULL &&
                                            (tp_ax == NULL ||
                                             snmp_oid_compare(
                                                 tp_ax->name_a,
                                                 tp_ax->namelen, r_ax,
                                                 OID_LENGTH(r_ax)) != 0),
                                            ("agentx deferred close cleans "
                                             "session and MIBs (%s)",
                                             sync_i ? "delegated" :
                                                      "non-delegated"));
                                        free_agent_snmp_session(asp);
                                    } else {
                                        agentx_unregister_session(reg_ss);
                                        unregister_mib(r_ax, OID_LENGTH(r_ax));
                                        snmp_close(reg_ss);
                                    }
                                } else {
                                    if (!reg_ss || reg_ss->subsession != sub_ax)
                                        free(sub_ax);
                                    if (reg_ax && (!reg_ss || !sub_ax))
                                        netsnmp_handler_registration_free(
                                            reg_ax);
                                    if (reg_ss)
                                        snmp_close(reg_ss);
                                }
                            }

                            /*
                             * Synchronous build failure (e.g., SET with
                             * ASN_BIT_STR or ASN_NSAP unsupported by AgentX)
                             * must NOT close or unregister a healthy AgentX
                             * master session.
                             */
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            {
                                oid r_ax[7];
                                netsnmp_session *alive_srv, *reg_ss = NULL;
                                netsnmp_session sess_tmpl;
                                netsnmp_session *sub_ax;
                                netsnmp_transport *ax_tr = NULL;
                                netsnmp_handler_registration *reg_ax;
                                netsnmp_subtree *tp_ax;
                                static const u_char bs_val[] = { 0x00, 0x80 };
                                static const u_char nsap_val[] = { 0x01 };
                                int ti;

                                memcpy(r_ax, r95z, sizeof(r_ax));
                                r_ax[6] = 52;
                                alive_srv = netsnmp_callback_open(0, NULL, NULL,
                                                                  NULL);
                                if (alive_srv) {
                                    ax_tr = netsnmp_callback_transport(
                                        alive_srv->local_port);
                                    if (ax_tr) {
                                        snmp_sess_init(&sess_tmpl);
                                        sess_tmpl.version = AGENTX_VERSION_1;
                                        reg_ss = snmp_add_full(
                                            &sess_tmpl, ax_tr, NULL,
                                            agentx_parse, NULL, NULL,
                                            agentx_realloc_build,
                                            agentx_check_packet, NULL);
                                    }
                                }
                                sub_ax = calloc(1, sizeof(*sub_ax));
                                reg_ax = netsnmp_create_handler_registration(
                                    "t128_ax_build_err", agentx_master_handler,
                                    r_ax, OID_LENGTH(r_ax),
                                    HANDLER_CAN_RWRITE | HANDLER_CAN_GETBULK);
                                if (reg_ss && reg_ax && sub_ax) {
                                    sub_ax->sessid = 1;
                                    sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                    sub_ax->subsession = reg_ss;
                                    reg_ss->version = AGENTX_VERSION_1;
                                    reg_ss->subsession = sub_ax;
                                    reg_ax->handler->myvoid = reg_ss;
                                }
                                if (reg_ss && reg_ax && sub_ax &&
                                    netsnmp_register_handler(reg_ax) ==
                                        MIB_REGISTERED_OK) {
                                    tp_ax = netsnmp_subtree_find(
                                        r_ax, OID_LENGTH(r_ax), NULL, "");
                                    if (tp_ax &&
                                        snmp_oid_compare(tp_ax->name_a,
                                                         tp_ax->namelen,
                                                         r_ax,
                                                         OID_LENGTH(r_ax)) ==
                                            0) {
                                        tp_ax->session = sub_ax;
                                    }
                                    agentx_register_session(reg_ss);
                                    for (ti = 0; ti < 2; ti++) {
                                        u_char bad_type = ti == 0 ?
                                            ASN_BIT_STR : ASN_NSAP;
                                        const u_char *bad_val = ti == 0 ?
                                            bs_val : nsap_val;
                                        size_t bad_len = ti == 0 ?
                                            sizeof(bs_val) : sizeof(nsap_val);

                                        asp = _t128_init_delegated_batch(
                                            r_ax, OID_LENGTH(r_ax), NULL, 0,
                                            MODE_SET_RESERVE1,
                                            (long)(9160 + ti));
                                        if (asp) {
                                            int step;

                                            netsnmp_remove_from_delegated(asp);
                                            asp->next = NULL;
                                            asp->requests[0].delegated =
                                                REQUEST_IS_NOT_DELEGATED;
                                            snmp_set_var_typed_value(
                                                asp->requests[0].requestvb,
                                                bad_type, bad_val, bad_len);
                                            netsnmp_call_handlers(
                                                reg_ax, asp->reqinfo,
                                                asp->requests);
                                            for (step = 0; step < 3; step++) {
#ifdef WIN32
                                                Sleep(1);
#else
                                                struct timeval dt_tv;

                                                dt_tv.tv_sec = 0;
                                                dt_tv.tv_usec = 1000;
                                                select(0, NULL, NULL, NULL,
                                                       &dt_tv);
#endif
                                                run_alarms();
                                            }
                                            tp_ax = netsnmp_subtree_find(
                                                r_ax, OID_LENGTH(r_ax), NULL,
                                                "");
                                            OKF(asp->requests[0].status ==
                                                    SNMP_ERR_GENERR &&
                                                asp->requests[0].delegated ==
                                                    REQUEST_IS_NOT_DELEGATED &&
                                                snmp_sess_pointer(reg_ss) !=
                                                    NULL &&
                                                tp_ax != NULL &&
                                                snmp_oid_compare(
                                                    tp_ax->name_a,
                                                    tp_ax->namelen, r_ax,
                                                    OID_LENGTH(r_ax)) == 0,
                                                ("agentx SET %s build error "
                                                 "keeps healthy session alive",
                                                 ti == 0 ? "ASN_BIT_STR" :
                                                           "ASN_NSAP"));
                                            free_agent_snmp_session(asp);
                                        } else {
                                            OK(0, "allocated AgentX SET build "
                                                  "error asp");
                                        }
                                    }
                                    agentx_unregister_session(reg_ss);
                                    close_agentx_session(reg_ss, -1);
                                    snmp_close(reg_ss);
                                } else {
                                    if (!reg_ss || reg_ss->subsession != sub_ax)
                                        free(sub_ax);
                                    if (reg_ax && (!reg_ss || !sub_ax))
                                        netsnmp_handler_registration_free(
                                            reg_ax);
                                    if (reg_ss)
                                        snmp_close(reg_ss);
                                }
                                if (alive_srv)
                                    snmp_close(alive_srv);
                            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                            /*
                             * Cancelling deferred-close alarm cleanly via
                             * agentx_unregister_session() before run_alarms(),
                             * and via shutdown_master_callback() at exit.
                             */
                            {
                                int sh_i;

                                for (sh_i = 0; sh_i < 2; sh_i++) {
                                    oid r_ax[7];
                                    char reg_nm[24];
                                    netsnmp_session *sub_ax;
                                    netsnmp_session *gone_srv, *reg_ss;
                                    netsnmp_handler_registration *reg_ax;
                                    netsnmp_subtree *tp_ax;

                                    memcpy(r_ax, r95z, sizeof(r_ax));
                                    r_ax[6] = (oid)(53 + sh_i);
                                    snprintf(reg_nm, sizeof(reg_nm),
                                             "t128_ax_c_%d", sh_i);
                                    gone_srv = netsnmp_callback_open(
                                        0, NULL, NULL, NULL);
                                    reg_ss = gone_srv ?
                                        netsnmp_callback_open(
                                            gone_srv->local_port, NULL, NULL,
                                            NULL) :
                                        NULL;
                                    if (gone_srv)
                                        snmp_close(gone_srv);
                                    sub_ax = calloc(1, sizeof(*sub_ax));
                                    reg_ax =
                                        netsnmp_create_handler_registration(
                                            reg_nm, agentx_master_handler,
                                            r_ax, OID_LENGTH(r_ax),
                                            HANDLER_CAN_RWRITE |
                                                HANDLER_CAN_GETBULK);
                                    if (reg_ss && reg_ax && sub_ax) {
                                        sub_ax->sessid = 1;
                                        sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                        sub_ax->subsession = reg_ss;
                                        reg_ss->version = AGENTX_VERSION_1;
                                        reg_ss->subsession = sub_ax;
                                        reg_ax->handler->myvoid = reg_ss;
                                    }
                                    if (reg_ss && reg_ax && sub_ax &&
                                        netsnmp_register_handler(reg_ax) ==
                                            MIB_REGISTERED_OK) {
                                        tp_ax = netsnmp_subtree_find(
                                            r_ax, OID_LENGTH(r_ax), NULL, "");
                                        if (tp_ax &&
                                            snmp_oid_compare(tp_ax->name_a,
                                                             tp_ax->namelen,
                                                             r_ax,
                                                             OID_LENGTH(r_ax))
                                                == 0) {
                                            tp_ax->session = sub_ax;
                                        }
                                        agentx_register_session(reg_ss);
                                        asp = _t128_init_delegated_batch(
                                            r_ax, OID_LENGTH(r_ax), NULL, 0,
                                            MODE_GET, (long)(9162 + sh_i));
                                        if (asp) {
                                            netsnmp_remove_from_delegated(asp);
                                            asp->next = NULL;
                                            asp->requests[0].delegated =
                                                REQUEST_IS_NOT_DELEGATED;
                                            netsnmp_call_handlers(
                                                reg_ax, asp->reqinfo,
                                                asp->requests);
                                            if (sh_i == 0) {
                                                int step;

                                                /* Cancel before run_alarms. */
                                                agentx_unregister_session(
                                                    reg_ss);
                                                close_agentx_session(reg_ss,
                                                                     -1);
                                                snmp_close(reg_ss);
                                                for (step = 0; step < 3;
                                                     step++) {
#ifdef WIN32
                                                    Sleep(1);
#else
                                                    struct timeval dt_tv;

                                                    dt_tv.tv_sec = 0;
                                                    dt_tv.tv_usec = 1000;
                                                    select(0, NULL, NULL, NULL,
                                                           &dt_tv);
#endif
                                                    run_alarms();
                                                }
                                                OK(snmp_sess_pointer(reg_ss) ==
                                                       NULL,
                                                   "agentx_unregister_session "
                                                   "cancels deferred close "
                                                   "alarm cleanly");
                                            } else {
                                                OK(snmp_sess_pointer(reg_ss) !=
                                                       NULL,
                                                   "queued deferred close "
                                                   "alarm for shutdown "
                                                   "teardown");
                                            }
                                            free_agent_snmp_session(asp);
                                        } else {
                                            OK(0, "setup AgentX alarm test");
                                            agentx_unregister_session(reg_ss);
                                            close_agentx_session(reg_ss, -1);
                                            snmp_close(reg_ss);
                                        }
                                    } else {
                                        OK(0, "registered AgentX alarm test");
                                        if (!reg_ss ||
                                            reg_ss->subsession != sub_ax)
                                            free(sub_ax);
                                        if (reg_ax && (!reg_ss || !sub_ax))
                                            netsnmp_handler_registration_free(
                                                reg_ax);
                                        if (reg_ss)
                                            snmp_close(reg_ss);
                                    }
                                }
                            }
                        }
                    }

                    /*
                     * 3aa. AgentX Pass-1 inclusive MODE_GET skips < start_a
                     *      with SNMP_NOSUCHOBJECT, keeps errindex aligned on
                     *      batched requests, and rejects MODE_GET responses
                     *      below start_a.
                     */
                    {
                        static const oid ax_pre[] = {
                            1, 3, 6, 1, 99, 94, 0
                        };
                        static const oid ax_st[] = {
                            1, 3, 6, 1, 99, 95
                        };
                        static const oid ax_in[] = {
                            1, 3, 6, 1, 99, 95, 1, 0
                        };
                        netsnmp_session *p_srv, *p_cli = NULL;
                        netsnmp_session p_subsess;
                        netsnmp_pdu *p_cap = NULL;
                        netsnmp_subtree p_st;
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        int step;

                        memset(&p_subsess, 0, sizeof(p_subsess));
                        memset(&p_st, 0, sizeof(p_st));
                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        p_subsess.sessid = 1;
                        p_st.start_a = NETSNMP_REMOVE_CONST(oid *, ax_st);
                        p_st.start_len = OID_LENGTH(ax_st);
                        p_st.name_a = p_st.start_a;
                        p_st.namelen = p_st.start_len;
                        p_srv = netsnmp_callback_open(0, _t128_capture_cb,
                                                      NULL, NULL);
                        if (p_srv) {
                            p_srv->callback_magic = &p_cap;
                            p_srv->version = AGENTX_VERSION_1;
                            p_cli = netsnmp_callback_open(
                                p_srv->local_port, NULL, NULL, NULL);
                        }
                        if (p_cli) {
                            p_cli->version = AGENTX_VERSION_1;
                            p_cli->timeout = 1000000;
                            p_cli->subsession = &p_subsess;
                            p_h.myvoid = p_cli;

                            /* Single < start_a request: skipped */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), NULL, 0, MODE_GET,
                                9180);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                {
                                    fd_set fdset;
                                    struct timeval ptv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 10000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(p_cap == NULL &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].requestvb->type ==
                                       SNMP_NOSUCHOBJECT,
                                   "agentx skips single inclusive MODE_GET "
                                   "OID < start_a");
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }

                            /* Batched [< start_a, >= start_a]: sends only r1 */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9181);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                for (step = 0; step < 4 && !p_cap; step++) {
                                    fd_set fdset;
                                    struct timeval ptv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(p_cap != NULL &&
                                   count_varbinds(p_cap->variables) == 1 &&
                                   snmp_oid_compare(
                                       p_cap->variables->name,
                                       p_cap->variables->name_length,
                                       ax_in, OID_LENGTH(ax_in)) == 0 &&
                                   asp->requests[0].requestvb->type ==
                                       SNMP_NOSUCHOBJECT &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[1].delegated ==
                                       REQUEST_IS_DELEGATED,
                                   "agentx sends only >= start_a in batched "
                                   "inclusive MODE_GET");
                                if (p_cap) {
                                    snmp_free_pdu(p_cap);
                                    p_cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }

                            /* [< start_a, >= start_a]: errindex=1 -> r1 */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9183);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                resp_pdu->errstat = SNMP_ERR_GENERR;
                                resp_pdu->errindex = 1;
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 83, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR,
                                    ("agentx aligns errindex after skipped "
                                     "inclusive MODE_GET OID "
                                     "(d1=%d s0=%d s1=%d)",
                                     asp->requests[1].delegated,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            } else {
                                OK(0, "setup failed");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);

                            /* Batched timeout blames first sent r1, not r0 */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9184);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_TIMED_OUT,
                                        &d_sess, 84, NULL, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR,
                                    ("agentx timeout blames first sent "
                                     "inclusive MODE_GET OID "
                                     "(d1=%d s0=%d s1=%d)",
                                     asp->requests[1].delegated,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                                free_agent_snmp_session(asp);
                            } else {
                                OK(0, "setup failed");
                            }

                            /* MODE_GET response OID < start_a rejected */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), NULL, 0, MODE_GET,
                                9182);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                long iv = 5;

                                asp->requests[0].subtree = &p_st;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_pre, OID_LENGTH(ax_pre),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 82, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OK(asp->requests[0].status == SNMP_ERR_GENERR,
                                   "agentx_got_response rejects MODE_GET OID "
                                   "< start_a");
                            } else {
                                OK(0, "setup failed");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);

                            /* Mixed batch vb mismatch skips unsent vb0 */
                            asp = _t128_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9185);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                long iv = 6;

                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_in, OID_LENGTH(ax_in),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_in, OID_LENGTH(ax_in),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 85, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[0].requestvb->type ==
                                        SNMP_NOSUCHOBJECT &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 1 &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status == SNMP_ERR_GENERR,
                                    ("agentx_got_response vb mismatch skips "
                                     "unsent Pass-1 MODE_GET OID "
                                     "(t0=%u s0=%d s1=%d)",
                                     (unsigned)asp->requests[0].requestvb->type,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            } else {
                                OK(0, "allocated agentx Pass-1 mismatch test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                            p_cli->subsession = NULL;
                        } else {
                            OK(0, "setup agentx inclusive MODE_GET test");
                        }
                        if (p_cli)
                            snmp_close(p_cli);
                        if (p_srv)
                            snmp_close(p_srv);
                    }
                    {
                        netsnmp_session ax_sess;
                        netsnmp_session *ax_srv = NULL;
                        netsnmp_session *ax_cli = NULL;
                        netsnmp_session *ax_cli2 = NULL;
                        netsnmp_transport *ax_t = NULL, *ax_t2 = NULL;
                        netsnmp_pdu *ax_cap = NULL;
                        netsnmp_pdu *ax_pdu = NULL;
                        int old_max;

                        old_max = netsnmp_ds_get_int(
                            NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_MSG_SEND_MAX);
                        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_MSG_SEND_MAX, 600);
                        ax_srv = netsnmp_callback_open(0, _t128_capture_cb,
                                                       NULL, NULL);
                        if (ax_srv) {
                            ax_srv->callback_magic = &ax_cap;
                            ax_srv->version = AGENTX_VERSION_1;
                            ax_t = netsnmp_callback_transport(
                                ax_srv->local_port);
                            ax_t2 = netsnmp_callback_transport(
                                ax_srv->local_port);
                        }
                        if (ax_t) {
                            snmp_sess_init(&ax_sess);
                            ax_sess.version = AGENTX_VERSION_1;
                            ax_sess.timeout = 1000000;
                            ax_cli = snmp_add_full(
                                &ax_sess, ax_t, NULL,
                                netsnmp_callback_hook_parse, NULL,
                                netsnmp_callback_hook_build, NULL,
                                netsnmp_callback_check_packet, NULL);
                        }
                        OKF(ax_cli != NULL &&
                            ax_cli->sndMsgMaxSize == SNMP_MAX_PACKET_LEN &&
                            ax_cli->rcvMsgMaxSize == SNMP_MAX_PACKET_LEN,
                            ("AGENTX_VERSION_1 ignores default "
                             "sendMessageMaxSize (snd=%" NETSNMP_PRIz "u "
                             "rcv=%" NETSNMP_PRIz "u)",
                             ax_cli ? ax_cli->sndMsgMaxSize : (size_t)0,
                             ax_cli ? ax_cli->rcvMsgMaxSize : (size_t)0));
                        if (ax_cli) {
                            static const oid ax_mo[] = {
                                1, 3, 6, 1, 99, 96, 0
                            };
                            u_char big_str[700];
                            int step;

                            memset(big_str, 'x', sizeof(big_str));
                            ax_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (ax_pdu) {
                                ax_pdu->version = AGENTX_VERSION_1;
                                ax_pdu->reqid = 1;
                                ax_pdu->transid = 1;
                                snmp_pdu_add_variable(
                                    ax_pdu, ax_mo, OID_LENGTH(ax_mo),
                                    ASN_OCTET_STR, big_str, sizeof(big_str));
                                if (!snmp_send(ax_cli, ax_pdu))
                                    snmp_free_pdu(ax_pdu);
                                ax_pdu = NULL;
                                for (step = 0; step < 4 && !ax_cap; step++) {
                                    fd_set fdset;
                                    struct timeval ptv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OKF(ax_cap != NULL &&
                                    ax_cap->msgMaxSize == SNMP_MAX_PACKET_LEN,
                                    ("AGENTX_VERSION_1 sends >600B PDU with "
                                     "transport msgMaxSize (msgMaxSize=%ld)",
                                     ax_cap ? ax_cap->msgMaxSize : -1L));
                            } else {
                                OK(0, "allocated AgentX maxsize PDU");
                            }
                        } else {
                            OK(0, "setup AGENTX_VERSION_1 default maxsize");
                        }
                        if (ax_t2) {
                            snmp_sess_init(&ax_sess);
                            ax_sess.version = AGENTX_VERSION_1;
                            ax_sess.sndMsgMaxSize = 1200;
                            ax_sess.rcvMsgMaxSize = 1200;
                            ax_cli2 = snmp_add_full(
                                &ax_sess, ax_t2, NULL,
                                netsnmp_callback_hook_parse, NULL,
                                netsnmp_callback_hook_build, NULL,
                                netsnmp_callback_check_packet, NULL);
                        }
                        OKF(ax_cli2 != NULL &&
                            ax_cli2->sndMsgMaxSize == 1200 &&
                            ax_cli2->rcvMsgMaxSize == 1200,
                            ("AGENTX_VERSION_1 keeps explicit "
                             "snd/rcvMsgMaxSize (snd=%" NETSNMP_PRIz "u "
                             "rcv=%" NETSNMP_PRIz "u)",
                             ax_cli2 ? ax_cli2->sndMsgMaxSize : (size_t)0,
                             ax_cli2 ? ax_cli2->rcvMsgMaxSize : (size_t)0));
                        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_MSG_SEND_MAX,
                                           old_max);
                        if (ax_cap)
                            snmp_free_pdu(ax_cap);
                        if (ax_cli2)
                            snmp_close(ax_cli2);
                        if (ax_cli)
                            snmp_close(ax_cli);
                        if (ax_srv)
                            snmp_close(ax_srv);
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */
                }
            }
        }
#endif /* USING_AGENTX_MASTER_MODULE */
    }
#endif /* USING_UCD_SNMP_PROXY_MODULE || USING_AGENTX_MASTER_MODULE */

#if defined(USING_AGENTX_SUBAGENT_MODULE) && \
    defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_FEATURE_REMOVE_AGENT_CHECK_AND_PROCESS)
    /*
     * 3ab. AgentX subagent callback session and handle_agentx_packet() ignore
     *      [snmp] sendMessageMaxSize so incoming AGENTX_MSG_GETBULK responses
     *      are not capped at 600 bytes.
     */
    {
        netsnmp_handler_registration *sa_reg;
        netsnmp_session *sa_srv = NULL, *sa_cli = NULL;
        netsnmp_pdu *sa_req, *sa_cap = NULL;
        int orig_role, orig_max, init_rc, step, vb_cnt = 0;

        orig_role = netsnmp_ds_get_boolean(NETSNMP_DS_APPLICATION_ID,
                                           NETSNMP_DS_AGENT_ROLE);
        orig_max = netsnmp_ds_get_int(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_MSG_SEND_MAX);
        sa_reg = netsnmp_create_handler_registration(
            "t128_sa_bulk", _t128_sa_bulk_handler,
            _t128_sa_root, OID_LENGTH(_t128_sa_root), HANDLER_CAN_RONLY);
        if (sa_reg)
            netsnmp_register_handler(sa_reg);

        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_MSG_SEND_MAX,
                           600);
        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                               NETSNMP_DS_AGENT_ROLE, 1 /* SUB_AGENT */);
        init_rc = subagent_init();
        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                               NETSNMP_DS_AGENT_ROLE, orig_role);
        OKF(init_rc == 0 && agentx_callback_sess != NULL &&
            agentx_callback_sess->sndMsgMaxSize == SNMP_MAX_PACKET_LEN &&
            agentx_callback_sess->rcvMsgMaxSize == SNMP_MAX_PACKET_LEN,
            ("subagent_init_callback_session ignores sendMessageMaxSize "
             "(rc=%d snd=%" NETSNMP_PRIz "u rcv=%" NETSNMP_PRIz "u)",
             init_rc,
             agentx_callback_sess ?
                 agentx_callback_sess->sndMsgMaxSize : (size_t)0,
             agentx_callback_sess ?
                 agentx_callback_sess->rcvMsgMaxSize : (size_t)0));

        sa_srv = netsnmp_callback_open(0, _t128_capture_cb, NULL, NULL);
        if (sa_srv) {
            sa_srv->callback_magic = &sa_cap;
            sa_srv->version = AGENTX_VERSION_1;
            sa_cli = netsnmp_callback_open(sa_srv->local_port, NULL, NULL,
                                           NULL);
        }
        if (sa_cli && agentx_callback_sess) {
            sa_cli->version = AGENTX_VERSION_1;
            sa_req = snmp_pdu_create(AGENTX_MSG_GETBULK);
            if (sa_req) {
                sa_req->version = AGENTX_VERSION_1;
                sa_req->reqid = 1;
                sa_req->transid = 1;
                sa_req->non_repeaters = 0;
                sa_req->max_repetitions = 45;
                snmp_pdu_add_variable(sa_req, _t128_sa_root,
                                      OID_LENGTH(_t128_sa_root), ASN_NULL,
                                      NULL, 0);
                handle_agentx_packet(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                     sa_cli, sa_req->reqid, sa_req, NULL);
                snmp_free_pdu(sa_req);
                for (step = 0; step < 16 && !sa_cap; step++)
                    agent_check_and_process(0);
                vb_cnt = sa_cap ? count_varbinds(sa_cap->variables) : 0;
                OKF(sa_cap != NULL && sa_cap->errstat == SNMP_ERR_NOERROR &&
                    vb_cnt == 45,
                    ("handle_agentx_packet(AGENTX_MSG_GETBULK) returns all "
                     "45 rows with sendMessageMaxSize=600 (cap=%p err=%ld "
                     "vb=%d)",
                     (const void *)sa_cap, sa_cap ? sa_cap->errstat : -1L,
                     vb_cnt));
            } else {
                OK(0, "allocated AGENTX_MSG_GETBULK PDU");
            }
        } else {
            OK(0, "setup AGENTX_MSG_GETBULK subagent test");
        }
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 subagent_startup, NULL, 0);
        if (sa_cap)
            snmp_free_pdu(sa_cap);
        if (sa_cli)
            snmp_close(sa_cli);
        if (sa_srv)
            snmp_close(sa_srv);
        if (agentx_callback_sess) {
            snmp_close(agentx_callback_sess);
            agentx_callback_sess = NULL;
        }
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_MSG_SEND_MAX,
                           orig_max);
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t128_sa_root),
                       OID_LENGTH(_t128_sa_root));
    }
#endif /* AGENTX_SUBAGENT && CALLBACK && AGENT_CHECK_AND_PROCESS */

    /*
     * 4. Subtree split non-rewind, subtree join, Sets lifecycle, completed vs
     *    active invalidation, and session-close error preservation.
     */
    {
        /*
         * 4a. Splitting a subtree below requestvb->name must migrate the
         *     request onto the upper split subtree rather than clamping
         *     range_end backwards, and joining must repoint to root.
         */
        static const oid r97[] = { 1, 3, 6, 1, 99, 97 };
        static const oid r97_c[] = { 1, 3, 6, 1, 99, 97, 5 };
        static const oid r97_low[] = { 1, 3, 6, 1, 99, 97, 2, 0 };
        static const oid r97_x[] = { 1, 3, 6, 1, 99, 97, 7, 0 };
        static const oid r97_ans[] = { 1, 3, 6, 1, 99, 97, 7, 1 };
        netsnmp_handler_registration *reg97, *reg97c;
        netsnmp_subtree *tp97, *tp97_up;
        netsnmp_agent_session *asp_split, *asp_low;
        long iv = 42;

        reg97 = netsnmp_create_handler_registration(
            "t128_97", _t128_mib_handler, r97, OID_LENGTH(r97),
            HANDLER_CAN_RONLY);
        reg97c = netsnmp_create_handler_registration(
            "t128_97c", _t128_mib_handler, r97_c, OID_LENGTH(r97_c),
            HANDLER_CAN_RONLY);
        OK(netsnmp_register_handler(reg97) == MIB_REGISTERED_OK,
           "registered .99.97 for split non-rewind and join test");
        tp97 = netsnmp_subtree_find(r97, OID_LENGTH(r97), NULL, "");
        asp_split = _t128_init_delegated_batch(r97_x, OID_LENGTH(r97_x),
                                               NULL, 0, MODE_GETNEXT, 9150);
        asp_low = _t128_init_delegated_batch(r97_low, OID_LENGTH(r97_low),
                                             r97_low, OID_LENGTH(r97_low),
                                             MODE_GETNEXT, 9151);
        if (asp_split && asp_low && tp97) {
            asp_split->mode = MODE_GETNEXT;
            asp_split->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp_low->mode = MODE_GETNEXT;
            asp_low->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            if (asp_split->treecache && asp_low->treecache) {
                asp_split->treecache_len = 1;
                asp_split->treecache_num = 0;
                asp_split->treecache[0].subtree = tp97;
                asp_split->treecache[0].requests_begin =
                    &asp_split->requests[0];
                asp_split->treecache[0].requests_end = &asp_split->requests[0];
                asp_split->requests[0].subtree = tp97;
                asp_split->requests[0].range_end = tp97->end_a;
                asp_split->requests[0].range_end_len = tp97->end_len;

                asp_low->treecache_len = 1;
                asp_low->treecache_num = 0;
                asp_low->treecache[0].subtree = tp97;
                asp_low->treecache[0].requests_begin = &asp_low->requests[0];
                asp_low->treecache[0].requests_end = &asp_low->requests[1];
                asp_low->requests[0].subtree = tp97;
                asp_low->requests[0].range_end = tp97->end_a;
                asp_low->requests[0].range_end_len = tp97->end_len;
                /* Non-matching subtree pointer sharing old_end. */
                asp_low->requests[1].subtree = NULL;
                asp_low->requests[1].range_end = tp97->end_a;
                asp_low->requests[1].range_end_len = tp97->end_len;

                OK(netsnmp_register_handler(reg97c) == MIB_REGISTERED_OK,
                   "registered child splitting .99.97 at .5");
                reg97c = NULL;
                tp97_up = asp_split->requests[0].subtree;
                OK(tp97_up != NULL && tp97_up != tp97 &&
                   asp_split->treecache[0].subtree == tp97_up &&
                   asp_split->requests[0].range_end == tp97_up->end_a &&
                   snmp_oid_compare(asp_split->requests[0].range_end,
                                    asp_split->requests[0].range_end_len,
                                    r97_x, OID_LENGTH(r97_x)) > 0,
                   "subtree split moves >= end_a request to upper half "
                   "without rewinding");
                OK(asp_low->requests[0].subtree == tp97 &&
                   asp_low->requests[0].range_end == tp97->end_a &&
                   snmp_oid_compare(asp_low->requests[0].range_end,
                                    asp_low->requests[0].range_end_len,
                                    r97_c, OID_LENGTH(r97_c)) == 0 &&
                   asp_low->requests[1].subtree == NULL &&
                   asp_low->requests[1].range_end == tp97->end_a,
                   "subtree split keeps < end_a request and updates shared "
                   "old_end");

                asp_split->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                snmp_set_var_objid(asp_split->requests[0].requestvb,
                                   r97_ans, OID_LENGTH(r97_ans));
                snmp_set_var_typed_value(asp_split->requests[0].requestvb,
                                         ASN_INTEGER, &iv, sizeof(iv));
                check_getnext_results(asp_split);
                OK(asp_split->requests[0].status == SNMP_ERR_NOERROR &&
                   asp_split->requests[0].inclusive == 0 &&
                   snmp_oid_compare(asp_split->requests[0].requestvb->name,
                                    asp_split->requests[0].requestvb->
                                        name_length,
                                    r97_ans, OID_LENGTH(r97_ans)) == 0,
                   "check_getnext_results preserves upper answer without "
                   "rewind");

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, r97_c),
                               OID_LENGTH(r97_c));
                {
                    static const oid j_s[] = { 1, 3, 6, 1, 99, 97, 1 };
                    static const oid j_m[] = { 1, 3, 6, 1, 99, 97, 2 };
                    static const oid j_n[] = { 1, 3, 6, 1, 99, 97, 3 };
                    static const oid j_e[] = { 1, 3, 6, 1, 99, 97, 4 };
                    netsnmp_subtree *jr = calloc(1, sizeof(netsnmp_subtree));
                    netsnmp_subtree *jm = calloc(1, sizeof(netsnmp_subtree));
                    netsnmp_subtree *js = calloc(1, sizeof(netsnmp_subtree));

                    if (jr && jm && js) {
                        jr->start_a = snmp_duplicate_objid(j_s,
                                                           OID_LENGTH(j_s));
                        jr->start_len = OID_LENGTH(j_s);
                        jr->end_a = snmp_duplicate_objid(j_m, OID_LENGTH(j_m));
                        jr->end_len = OID_LENGTH(j_m);
                        jm->start_a = snmp_duplicate_objid(j_m,
                                                           OID_LENGTH(j_m));
                        jm->start_len = OID_LENGTH(j_m);
                        jm->end_a = snmp_duplicate_objid(j_n, OID_LENGTH(j_n));
                        jm->end_len = OID_LENGTH(j_n);
                        js->start_a = snmp_duplicate_objid(j_n,
                                                           OID_LENGTH(j_n));
                        js->start_len = OID_LENGTH(j_n);
                        js->end_a = snmp_duplicate_objid(j_e, OID_LENGTH(j_e));
                        js->end_len = OID_LENGTH(j_e);
                        jr->next = jm;
                        jm->prev = jr;
                        jm->next = js;
                        js->prev = jm;

                        asp_split->requests[0].delegated = REQUEST_IS_DELEGATED;
                        asp_split->requests[0].subtree = js;
                        asp_split->treecache[0].subtree = js;
                        asp_split->requests[0].range_end = js->end_a;
                        asp_split->requests[0].range_end_len = js->end_len;
                        netsnmp_subtree_join(jr);
                        OK(asp_split->requests[0].subtree == jr &&
                           asp_split->treecache[0].subtree == jr &&
                           asp_split->requests[0].range_end == jr->end_a,
                           "subtree join updates live request pointers to "
                           "root");
                        snmp_set_var_objid(asp_split->requests[0].requestvb,
                                           j_e, OID_LENGTH(j_e));
                        netsnmp_agent_update_subtree_end(jr, j_e, NULL);
                        OK(asp_split->requests[0].subtree == jr &&
                           asp_split->requests[0].range_end == NULL &&
                           asp_split->requests[0].range_end_len == 0,
                           "update_subtree_end clears range_end when new_tp "
                           "is NULL");
                        netsnmp_subtree_free(jr);
                    } else {
                        netsnmp_subtree_free(jr);
                        netsnmp_subtree_free(jm);
                        netsnmp_subtree_free(js);
                        OK(0, "setup failed");
                    }
                }
            } else {
                OK(0, "setup failed");
            }
        } else {
            OK(0, "setup failed");
        }
        if (reg97c)
            netsnmp_handler_registration_free(reg97c);
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r97), OID_LENGTH(r97));
        free_agent_snmp_session(asp_split);
        free_agent_snmp_session(asp_low);

#ifndef NETSNMP_NO_WRITE_SUPPORT
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
        /*
         * 4b. Sets (agent_set_cache) entries tolerate subtree split, join,
         *     and free without UAF, mapping invalidated COMMIT/UNDO to
         *     COMMITFAILED/UNDOFAILED.
         */
        {
            static const oid r96[] = { 1, 3, 6, 1, 99, 96 };
            static const oid r96_v[] = { 1, 3, 6, 1, 99, 96, 1, 0 };
            static const oid r96_c[] = { 1, 3, 6, 1, 99, 96, 5 };
            static const struct {
                int   phase2;
                int   exp_err;
                long  transid;
                const char *label;
            } sets_cases[] = {
                { SNMP_MSG_INTERNAL_SET_UNDO, SNMP_ERR_UNDOFAILED, 9161,
                  "Sets invalidation maps INTERNAL_SET_UNDO to UNDOFAILED" },
                { SNMP_MSG_INTERNAL_SET_COMMIT, SNMP_ERR_COMMITFAILED, 9162,
                  "Sets invalidation maps INTERNAL_SET_COMMIT to COMMITFAILED" }
            };
            netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
            size_t si;

            srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
            cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                           NULL, NULL, NULL);
            to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                              NULL, NULL, NULL);
            if (srv_ss && cli_ss && to_cli_ss) {
                netsnmp_pdu *dummy = _t128_create_restricted_bulk_pdu(0, 1);

                if (dummy) {
                    _t128_configure_loopback_session(cli_ss, dummy);
                    _t128_configure_loopback_session(to_cli_ss, dummy);
                    snmp_free_pdu(dummy);
                }
                for (si = 0; si < sizeof(sets_cases) / sizeof(sets_cases[0]);
                     si++) {
                    netsnmp_handler_registration *reg96, *reg96c;
                    netsnmp_pdu *s_pdu, *u_pdu;
                    netsnmp_agent_session *asp_s;
                    int st = -1;

                    reg96 = netsnmp_create_handler_registration(
                        "t128_96", _t128_mib_handler, r96, OID_LENGTH(r96),
                        HANDLER_CAN_RWRITE);
                    reg96c = netsnmp_create_handler_registration(
                        "t128_96c", _t128_mib_handler, r96_c, OID_LENGTH(r96_c),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg96);

                    s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                    if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        s_pdu->version = SNMP_VERSION_3;
#else
                        s_pdu->version = SNMP_VERSION_2c;
#endif
                        s_pdu->transid = sets_cases[si].transid;
                        snmp_pdu_add_variable(s_pdu, r96_v, OID_LENGTH(r96_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                        snmp_free_pdu(s_pdu);
                        if (asp_s) {
                            handle_pdu(asp_s);
                            netsnmp_wrap_up_request(asp_s, SNMP_ERR_NOERROR);
                        }
                    }

                    /* Split, replace, and free subtree while cached in Sets. */
                    if (reg96c &&
                        netsnmp_register_handler(reg96c) == MIB_REGISTERED_OK) {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96_c),
                                       OID_LENGTH(r96_c));
                    }
                    {
                        netsnmp_subtree *tp96 = netsnmp_subtree_find(
                            r96, OID_LENGTH(r96), NULL, "");
                        static const oid r96_alt[] = { 1, 3, 6, 1, 99, 96, 8 };
                        netsnmp_handler_registration *reg96a;
                        netsnmp_subtree *tp96a;

                        reg96a = netsnmp_create_handler_registration(
                            "t128_96a", _t128_mib_handler, r96_alt,
                            OID_LENGTH(r96_alt), HANDLER_CAN_RWRITE);
                        if (reg96a &&
                            netsnmp_register_handler(reg96a) ==
                                MIB_REGISTERED_OK) {
                            tp96a = netsnmp_subtree_find(
                                r96_alt, OID_LENGTH(r96_alt), NULL, "");
                            if (tp96 && tp96a)
                                netsnmp_agent_replace_subtree(tp96, tp96->end_a,
                                                              tp96a);
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96_alt),
                                           OID_LENGTH(r96_alt));
                        }
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96),
                                   OID_LENGTH(r96));

                    u_pdu = snmp_pdu_create(sets_cases[si].phase2);
                    if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        u_pdu->version = SNMP_VERSION_3;
#else
                        u_pdu->version = SNMP_VERSION_2c;
#endif
                        u_pdu->transid = sets_cases[si].transid;
                        asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                        snmp_free_pdu(u_pdu);
                        if (asp_s) {
                            st = handle_pdu(asp_s);
                            free_agent_snmp_session(asp_s);
                        }
                    }
                    OKF(st == sets_cases[si].exp_err,
                        ("%s (got %d)", sets_cases[si].label, st));
                }

                /*
                 * 4b-2. Sets entries survive non-destructive subtree split
                 *       and join and complete RESERVE2 -> ACTION -> COMMIT.
                 */
                {
                    static const oid r96s[] = { 1, 3, 6, 1, 99, 96 };
                    static const oid r96s_c[] = { 1, 3, 6, 1, 99, 96, 5 };
                    static const oid r96s_v1[] = { 1, 3, 6, 1, 99, 96, 1, 0 };
                    static const oid r96s_v2[] = { 1, 3, 6, 1, 99, 96, 8, 0 };
                    static const int phases[] = {
                        SNMP_MSG_INTERNAL_SET_RESERVE2,
                        SNMP_MSG_INTERNAL_SET_ACTION,
                        SNMP_MSG_INTERNAL_SET_COMMIT
                    };
                    netsnmp_handler_registration *reg96s, *reg96sc;
                    netsnmp_subtree *tp_head = NULL, *tp_tail = NULL;
                    netsnmp_pdu *sp_pdu;
                    netsnmp_agent_session *asp_sp;
                    size_t pi;
                    int rc_sp = -1, fail_mask = 0;

                    reg96s = netsnmp_create_handler_registration(
                        "t128_96s", _t128_mib_handler, r96s, OID_LENGTH(r96s),
                        HANDLER_CAN_RWRITE);
                    reg96sc = netsnmp_create_handler_registration(
                        "t128_96sc", _t128_mib_handler, r96s_c,
                        OID_LENGTH(r96s_c), HANDLER_CAN_RWRITE);
                    if (reg96s)
                        netsnmp_register_handler(reg96s);
                    tp_head = netsnmp_subtree_find(
                        r96s, OID_LENGTH(r96s), NULL, "");
                    if (!tp_head)
                        fail_mask |= 1;

                    sp_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                    if (sp_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        sp_pdu->version = SNMP_VERSION_3;
#else
                        sp_pdu->version = SNMP_VERSION_2c;
#endif
                        sp_pdu->transid = 9163;
                        snmp_pdu_add_variable(sp_pdu, r96s_v1,
                                              OID_LENGTH(r96s_v1),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        snmp_pdu_add_variable(sp_pdu, r96s_v2,
                                              OID_LENGTH(r96s_v2),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        asp_sp = init_agent_snmp_session(to_cli_ss, sp_pdu);
                        snmp_free_pdu(sp_pdu);
                        if (asp_sp) {
                            rc_sp = handle_pdu(asp_sp);
                            if (rc_sp != SNMP_ERR_NOERROR)
                                fail_mask |= 1;
                            netsnmp_wrap_up_request(asp_sp, rc_sp);
                        } else {
                            fail_mask |= 2;
                        }
                    } else {
                        fail_mask |= 4;
                    }

                    /* Split r96s without unregistering it before RESERVE2. */
                    if (!reg96sc ||
                        netsnmp_register_handler(reg96sc) != MIB_REGISTERED_OK)
                        fail_mask |= 8;
                    else {
                        tp_tail = netsnmp_subtree_find(
                            r96s_v2, OID_LENGTH(r96s_v2), NULL, "");
                        if (!tp_tail || tp_tail == tp_head)
                            fail_mask |= 8;
                    }

                    for (pi = 0; pi < sizeof(phases) / sizeof(phases[0]);
                         pi++) {
                        netsnmp_pdu *pp;

                        /* Merge split trailing slice to head before ACTION. */
                        if (pi == 1 && tp_tail && tp_head)
                            netsnmp_agent_replace_subtree(
                                tp_tail, tp_tail->end_a, tp_head);
                        pp = snmp_pdu_create(phases[pi]);
                        if (pp) {
                            netsnmp_agent_session *ap;
                            int rc_p;

#ifdef NETSNMP_DISABLE_SNMPV2C
                            pp->version = SNMP_VERSION_3;
#else
                            pp->version = SNMP_VERSION_2c;
#endif
                            pp->transid = 9163;
                            ap = init_agent_snmp_session(to_cli_ss, pp);
                            snmp_free_pdu(pp);
                            if (ap) {
                                rc_p = handle_pdu(ap);
                                if (rc_p != SNMP_ERR_NOERROR || !ap->requests ||
                                    !ap->requests[0].subtree ||
                                    !ap->requests[1].subtree)
                                    fail_mask |= (16 << pi);
                                else if (pi == 0 &&
                                         (ap->requests[0].subtree != tp_head ||
                                          ap->requests[1].subtree != tp_tail))
                                    fail_mask |= (128 << pi);
                                else if (pi >= 1 &&
                                         (ap->requests[0].subtree != tp_head ||
                                          ap->requests[1].subtree != tp_head))
                                    fail_mask |= (1024 << pi);
                                netsnmp_wrap_up_request(ap, rc_p);
                            } else {
                                fail_mask |= 8192;
                            }
                        } else {
                            fail_mask |= 16384;
                        }
                    }
                    OKF(fail_mask == 0,
                        ("Sets completes RESERVE2/ACTION/COMMIT across live "
                         "subtree split and join (mask=0x%x)", fail_mask));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96s_c),
                                   OID_LENGTH(r96s_c));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96s),
                                   OID_LENGTH(r96s));
                }

                /*
                 * 4d. Multi-subtree Sets invalidation refreshes agent_req_info
                 *     on non-first treecache buckets instead of UAF.
                 */
                for (si = 0; si < sizeof(sets_cases) / sizeof(sets_cases[0]);
                     si++) {
                    static const oid r99a[] = { 1, 3, 6, 1, 99, 99, 10 };
                    static const oid r99b[] = { 1, 3, 6, 1, 99, 99, 20 };
                    static const oid r99a_v[] = { 1, 3, 6, 1, 99, 99, 10, 0 };
                    static const oid r99b_v[] = { 1, 3, 6, 1, 99, 99, 20, 0 };
                    netsnmp_handler_registration *reg99a, *reg99b;
                    netsnmp_pdu *s_pdu, *u_pdu;
                    netsnmp_agent_session *asp_s;
                    int st = -1;
                    int vb1_ref_ok = 0;
                    int vb1_st = -1;

                    reg99a = netsnmp_create_handler_registration(
                        "t128_99a", _t128_mib_handler, r99a, OID_LENGTH(r99a),
                        HANDLER_CAN_RWRITE);
                    reg99b = netsnmp_create_handler_registration(
                        "t128_99b", _t128_mib_handler, r99b, OID_LENGTH(r99b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg99a);
                    netsnmp_register_handler(reg99b);

                    s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                    if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        s_pdu->version = SNMP_VERSION_3;
#else
                        s_pdu->version = SNMP_VERSION_2c;
#endif
                        s_pdu->transid = sets_cases[si].transid + 100;
                        snmp_pdu_add_variable(s_pdu, r99a_v, OID_LENGTH(r99a_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        snmp_pdu_add_variable(s_pdu, r99b_v, OID_LENGTH(r99b_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                        snmp_free_pdu(s_pdu);
                        if (asp_s) {
                            handle_pdu(asp_s);
                            netsnmp_wrap_up_request(asp_s, SNMP_ERR_NOERROR);
                        }
                    }

                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99b),
                                   OID_LENGTH(r99b));

                    u_pdu = snmp_pdu_create(sets_cases[si].phase2);
                    if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        u_pdu->version = SNMP_VERSION_3;
#else
                        u_pdu->version = SNMP_VERSION_2c;
#endif
                        u_pdu->transid = sets_cases[si].transid + 100;
                        asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                        snmp_free_pdu(u_pdu);
                        if (asp_s) {
                            st = handle_pdu(asp_s);
                            if (asp_s->requests && asp_s->vbcount >= 2) {
                                vb1_ref_ok =
                                    (asp_s->requests[1].agent_req_info ==
                                     asp_s->reqinfo);
                                vb1_st = asp_s->requests[1].status;
                            }
                            free_agent_snmp_session(asp_s);
                        }
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99a),
                                   OID_LENGTH(r99a));
                    OKF(st == sets_cases[si].exp_err && vb1_ref_ok &&
                        vb1_st == sets_cases[si].exp_err,
                        ("multi-subtree %s refreshes reqinfo (got %d)",
                         sets_cases[si].label, st));
                }

                /*
                 * 4d-2. Shared global_cacheid Sets invalidation preserves
                 *       surviving subtree handler execution without
                 *       dispatching invalidated requests.
                 */
                {
                    static const oid r99c[] = { 1, 3, 6, 1, 99, 99, 30 };
                    static const oid r99d[] = { 1, 3, 6, 1, 99, 99, 40 };
                    static const oid r99c_v[] = { 1, 3, 6, 1, 99, 99, 30, 0 };
                    static const oid r99d_v[] = { 1, 3, 6, 1, 99, 99, 40, 0 };
                    static const struct {
                        int         phase2;
                        int         exp_err;
                        long        transid;
                        const char *label;
                    } gc_sets[] = {
                        { SNMP_MSG_INTERNAL_SET_RESERVE2, SNMP_ERR_GENERR, 9286,
                          "INTERNAL_SET_RESERVE2" },
                        { SNMP_MSG_INTERNAL_SET_ACTION, SNMP_ERR_GENERR, 9287,
                          "INTERNAL_SET_ACTION" },
                        { SNMP_MSG_INTERNAL_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                          9288, "INTERNAL_SET_COMMIT" },
                        { SNMP_MSG_INTERNAL_SET_UNDO, SNMP_ERR_UNDOFAILED, 9289,
                          "INTERNAL_SET_UNDO" },
                        { SNMP_MSG_INTERNAL_SET_FREE, SNMP_ERR_GENERR, 9290,
                          "INTERNAL_SET_FREE" }
                    };
                    size_t gsi;

                    for (gsi = 0; gsi < sizeof(gc_sets) / sizeof(gc_sets[0]);
                         gsi++) {
                        netsnmp_handler_registration *reg99c, *reg99d;
                        netsnmp_pdu *s_pdu, *u_pdu;
                        netsnmp_agent_session *asp_s;
                        int st = -1, vb0_st = -1, vb1_st = -1;

                        reg99c = netsnmp_create_handler_registration(
                            "t128_99c", _t128_mib_handler, r99c,
                            OID_LENGTH(r99c), HANDLER_CAN_RWRITE);
                        reg99d = netsnmp_create_handler_registration(
                            "t128_99d", _t128_gc_handler, r99d,
                            OID_LENGTH(r99d), HANDLER_CAN_RWRITE);
                        if (reg99c && reg99d) {
                            reg99c->global_cacheid = 9989;
                            reg99d->global_cacheid = 9989;
                        }
                        netsnmp_register_handler(reg99c);
                        netsnmp_register_handler(reg99d);

                        s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                        if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            s_pdu->version = SNMP_VERSION_3;
#else
                            s_pdu->version = SNMP_VERSION_2c;
#endif
                            s_pdu->transid = gc_sets[gsi].transid;
                            snmp_pdu_add_variable(
                                s_pdu, r99c_v, OID_LENGTH(r99c_v), ASN_INTEGER,
                                &iv, sizeof(iv));
                            snmp_pdu_add_variable(
                                s_pdu, r99d_v, OID_LENGTH(r99d_v), ASN_INTEGER,
                                &iv, sizeof(iv));
                            asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                            snmp_free_pdu(s_pdu);
                            if (asp_s) {
                                handle_pdu(asp_s);
                                netsnmp_wrap_up_request(asp_s,
                                                        SNMP_ERR_NOERROR);
                            }
                        }

                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99c),
                                       OID_LENGTH(r99c));
                        _t128_gc_calls = 0;
                        _t128_gc_requests = 0;
                        u_pdu = snmp_pdu_create(gc_sets[gsi].phase2);
                        if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            u_pdu->version = SNMP_VERSION_3;
#else
                            u_pdu->version = SNMP_VERSION_2c;
#endif
                            u_pdu->transid = gc_sets[gsi].transid;
                            asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                            snmp_free_pdu(u_pdu);
                            if (asp_s) {
                                st = handle_pdu(asp_s);
                                if (asp_s->requests && asp_s->vbcount >= 2) {
                                    vb0_st = asp_s->requests[0].status;
                                    vb1_st = asp_s->requests[1].status;
                                }
                                free_agent_snmp_session(asp_s);
                            }
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99d),
                                       OID_LENGTH(r99d));
                        OKF(st == gc_sets[gsi].exp_err &&
                            _t128_gc_calls == 1 && _t128_gc_requests == 1 &&
                            vb0_st == gc_sets[gsi].exp_err &&
                            vb1_st == SNMP_ERR_NOERROR,
                            ("shared global_cacheid Sets %s isolates dead vb "
                             "(st=%d calls=%d reqs=%d)",
                             gc_sets[gsi].label, st, _t128_gc_calls,
                             _t128_gc_requests));
                    }
                }
            } else {
                OK(0, "setup failed");
            }
            if (to_cli_ss)
                snmp_close(to_cli_ss);
            if (cli_ss)
                snmp_close(cli_ss);
            if (srv_ss)
                snmp_close(srv_ss);
        }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

        /*
         * 4c. Completed vs active _invalidate_subtree_request() handling,
         *     handle_getnext_loop() CANCEL_IN_PROGRESS abort, and co-delegated
         *     MODE_SET_UNDO / MODE_SET_COMMIT survival.
         */
        {
            static const oid r98a[] = { 1, 3, 6, 1, 99, 98, 1 };
            static const oid r98b[] = { 1, 3, 6, 1, 99, 98, 2 };
            static const oid r98a_v[] = { 1, 3, 6, 1, 99, 98, 1, 0 };
            static const oid r98b_v[] = { 1, 3, 6, 1, 99, 98, 2, 0 };
            netsnmp_handler_registration *reg98a, *reg98b;
            netsnmp_subtree *tp98a, *tp98b;
            netsnmp_agent_session *asp_m;

            /* Completed MODE_GET and MODE_GETNEXT requests are not errored. */
            reg98a = netsnmp_create_handler_registration(
                "t128_98a", _t128_mib_handler, r98a, OID_LENGTH(r98a),
                HANDLER_CAN_RWRITE);
            reg98b = netsnmp_create_handler_registration(
                "t128_98b", _t128_mib_handler, r98b, OID_LENGTH(r98b),
                HANDLER_CAN_RWRITE);
            netsnmp_register_handler(reg98a);
            netsnmp_register_handler(reg98b);
            tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a), NULL, "");
            tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b), NULL, "");
            asp_m = _t128_init_delegated_batch(
                r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                MODE_GETNEXT, 9170);
            if (asp_m && tp98a && tp98b) {
                asp_m->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                asp_m->mode = MODE_GETNEXT;
                asp_m->treecache = calloc(2, sizeof(netsnmp_tree_cache));
                if (asp_m->treecache) {
                    asp_m->treecache_len = 2;
                    asp_m->treecache_num = 1;
                    asp_m->treecache[0].subtree = tp98a;
                    asp_m->treecache[0].requests_begin = &asp_m->requests[0];
                    asp_m->treecache[1].subtree = tp98b;
                    asp_m->treecache[1].requests_begin = &asp_m->requests[1];
                    asp_m->requests[0].next = NULL;
                    asp_m->requests[1].prev = NULL;
                    asp_m->requests[0].subtree = tp98a;
                    asp_m->requests[0].range_end = tp98a->end_a;
                    asp_m->requests[0].range_end_len = tp98a->end_len;
                    asp_m->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    snmp_set_var_typed_value(asp_m->requests[0].requestvb,
                                             ASN_INTEGER, &iv, sizeof(iv));
                    asp_m->requests[1].subtree = tp98b;
                    asp_m->requests[1].range_end = tp98b->end_a;
                    asp_m->requests[1].range_end_len = tp98b->end_len;
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    OK(asp_m->requests[0].status == SNMP_ERR_NOERROR &&
                       asp_m->requests[0].subtree == NULL &&
                       (asp_m->flags & SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) ==
                           0 &&
                       netsnmp_check_for_delegated(asp_m) == 1,
                       "unregister preserves already-completed GETNEXT "
                       "request");
                } else {
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    OK(0, "setup failed");
                }
            } else {
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                               OID_LENGTH(r98a));
                OK(0, "setup failed");
            }
            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b), OID_LENGTH(r98b));
            free_agent_snmp_session(asp_m);

            /* handle_getnext_loop aborts cleanly on CANCEL_IN_PROGRESS. */
            asp_m = _t128_init_delegated_batch(
                r98a_v, OID_LENGTH(r98a_v), NULL, 0, MODE_GETNEXT, 9171);
            if (asp_m) {
                asp_m->mode = MODE_GETNEXT;
                asp_m->treecache = calloc(1, sizeof(netsnmp_tree_cache));
                if (asp_m->treecache) {
                    reg98a = netsnmp_create_handler_registration(
                        "t128_98a2", _t128_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98a);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    asp_m->treecache_len = 1;
                    asp_m->treecache_num = 0;
                    asp_m->treecache[0].subtree = tp98a;
                    asp_m->treecache[0].requests_begin = &asp_m->requests[0];
                    asp_m->requests[0].subtree = tp98a;
                    asp_m->requests[0].range_end = tp98a ? tp98a->end_a : NULL;
                    asp_m->requests[0].range_end_len =
                        tp98a ? tp98a->end_len : 0;
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    OK(handle_getnext_loop(asp_m) == SNMP_ERR_GENERR &&
                       (asp_m->flags & SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS),
                       "handle_getnext_loop aborts on CANCEL_IN_PROGRESS");
                } else {
                    OK(0, "setup failed");
                }
            } else {
                OK(0, "setup failed");
            }
            free_agent_snmp_session(asp_m);

#ifndef NETSNMP_NO_WRITE_SUPPORT
            /*
             * Co-delegated MODE_SET_UNDO / MODE_SET_COMMIT survival on
             * subtree invalidation and registered subagent session close.
             */
            {
                static const struct {
                    int mode;
                    int exp_err;
                    const char *label;
                } set_modes[] = {
                    { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED, "MODE_SET_UNDO" },
                    { MODE_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                      "MODE_SET_COMMIT" }
                };
                netsnmp_session sessA, sessB;
                size_t smi;

                memset(&sessA, 0, sizeof(sessA));
                memset(&sessB, 0, sizeof(sessB));
                for (smi = 0;
                     smi < sizeof(set_modes) / sizeof(set_modes[0]); smi++) {
                    /* Subtree invalidation preserves co-delegated request. */
                    reg98a = netsnmp_create_handler_registration(
                        "t128_98sa", _t128_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RWRITE);
                    reg98b = netsnmp_create_handler_registration(
                        "t128_98sb", _t128_mib_handler, r98b, OID_LENGTH(r98b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98a);
                    netsnmp_register_handler(reg98b);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b),
                                                 NULL, "");
                    asp_m = _t128_init_delegated_batch(
                        r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                        set_modes[smi].mode, (long)(9180 + smi));
                    if (asp_m && tp98a && tp98b) {
                        asp_m->mode = set_modes[smi].mode;
                        asp_m->status = SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_m->treecache) {
                            asp_m->treecache_len = 2;
                            asp_m->treecache_num = 1;
                            asp_m->treecache[0].subtree = tp98a;
                            asp_m->treecache[0].requests_begin =
                                &asp_m->requests[0];
                            asp_m->treecache[1].subtree = tp98b;
                            asp_m->treecache[1].requests_begin =
                                &asp_m->requests[1];
                            asp_m->requests[0].next = NULL;
                            asp_m->requests[1].prev = NULL;
                            asp_m->requests[0].subtree = tp98a;
                            asp_m->requests[1].subtree = tp98b;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                           OID_LENGTH(r98a));
                            OKF(asp_m->requests[0].status ==
                                    set_modes[smi].exp_err &&
                                asp_m->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp_m->requests[1].delegated ==
                                    REQUEST_IS_DELEGATED &&
                                netsnmp_check_for_delegated(asp_m) == 1 &&
                                (asp_m->flags &
                                 SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) == 0,
                                ("subtree invalidation preserves co-delegated "
                                 "%s", set_modes[smi].label));
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                           OID_LENGTH(r98a));
                            OK(0, "setup failed");
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                       OID_LENGTH(r98a));
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b),
                                   OID_LENGTH(r98b));
                    free_agent_snmp_session(asp_m);

                    /* Session close preserves error and terminates cleanly. */
                    reg98a = netsnmp_create_handler_registration(
                        "t128_98ra", _t128_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RWRITE);
                    reg98b = netsnmp_create_handler_registration(
                        "t128_98rb", _t128_mib_handler, r98b, OID_LENGTH(r98b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98a);
                    netsnmp_register_handler(reg98b);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b),
                                                 NULL, "");
                    if (tp98a)
                        tp98a->session = &sessA;
                    if (tp98b)
                        tp98b->session = &sessB;
                    asp_m = _t128_init_delegated_batch(
                        r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                        set_modes[smi].mode, (long)(9190 + smi));
                    if (asp_m && tp98a && tp98b) {
                        int rc1, rc2, final_rc;

                        asp_m->mode = set_modes[smi].mode;
                        asp_m->status = SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->index = 2;
                        asp_m->requests[1].status =
                            SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_m->treecache) {
                            asp_m->treecache_len = 2;
                            asp_m->treecache_num = 1;
                            asp_m->treecache[0].subtree = tp98a;
                            asp_m->treecache[0].requests_begin =
                                &asp_m->requests[0];
                            asp_m->treecache[1].subtree = tp98b;
                            asp_m->treecache[1].requests_begin =
                                &asp_m->requests[1];
                            asp_m->requests[0].next = NULL;
                            asp_m->requests[1].prev = NULL;
                            asp_m->requests[0].subtree = tp98a;
                            asp_m->requests[1].subtree = tp98b;

                            rc1 = netsnmp_remove_delegated_requests_for_session(
                                &sessA);
                            rc2 = netsnmp_remove_delegated_requests_for_session(
                                &sessA);
                            OKF(rc1 == 1 && rc2 == 0 &&
                                asp_m->requests[0].status ==
                                    set_modes[smi].exp_err &&
                                asp_m->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp_m->requests[1].delegated ==
                                    REQUEST_IS_DELEGATED &&
                                netsnmp_check_for_delegated(asp_m) == 1,
                                ("session close preserves %s error and waits",
                                 set_modes[smi].label));

                            _t128_watch_status = -1;
                            _t128_watch_asp = asp_m;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t128_free_sess_cb, NULL);
                            asp_m->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            final_rc = check_delayed_request(asp_m);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t128_free_sess_cb, NULL,
                                                     0);
                            _t128_watch_asp = NULL;
                            OKF(final_rc == 1 &&
                                _t128_watch_status == set_modes[smi].exp_err,
                                ("co-delegated %s finishes with expected "
                                 "status %d", set_modes[smi].label,
                                 _t128_watch_status));
                            asp_m = NULL; /* Freed by check_delayed_request */
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b),
                                   OID_LENGTH(r98b));
                    free_agent_snmp_session(asp_m);
                }
            }

            /*
             * 4e. Shared global_cacheid partial subtree invalidation reassigns
             *     treecache[0].subtree to surviving subtree so UNDO/FREE run.
             */
            {
                static const oid r98c[] = { 1, 3, 6, 1, 99, 98, 30 };
                static const oid r98d[] = { 1, 3, 6, 1, 99, 98, 40 };
                static const oid r98c_v[] = { 1, 3, 6, 1, 99, 98, 30, 0 };
                static const oid r98d_v[] = { 1, 3, 6, 1, 99, 98, 40, 0 };
                static const struct {
                    int mode;
                    int exp_err;
                    const char *label;
                } gc_modes[] = {
                    { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED, "MODE_SET_UNDO" },
                    { MODE_SET_FREE, SNMP_ERR_GENERR, "MODE_SET_FREE" }
                };
                size_t gmi;

                for (gmi = 0; gmi < sizeof(gc_modes) / sizeof(gc_modes[0]);
                     gmi++) {
                    netsnmp_handler_registration *reg98c, *reg98d;
                    netsnmp_subtree *tp98c, *tp98d;
                    netsnmp_agent_session *asp_gc;

                    reg98c = netsnmp_create_handler_registration(
                        "t128_98c", _t128_mib_handler, r98c, OID_LENGTH(r98c),
                        HANDLER_CAN_RWRITE);
                    reg98d = netsnmp_create_handler_registration(
                        "t128_98d", _t128_gc_handler, r98d, OID_LENGTH(r98d),
                        HANDLER_CAN_RWRITE);
                    if (reg98c && reg98d) {
                        reg98c->global_cacheid = 9988;
                        reg98d->global_cacheid = 9988;
                    }
                    netsnmp_register_handler(reg98c);
                    netsnmp_register_handler(reg98d);
                    tp98c = netsnmp_subtree_find(r98c, OID_LENGTH(r98c),
                                                 NULL, "");
                    tp98d = netsnmp_subtree_find(r98d, OID_LENGTH(r98d),
                                                 NULL, "");
                    asp_gc = _t128_init_delegated_batch(
                        r98c_v, OID_LENGTH(r98c_v), r98d_v, OID_LENGTH(r98d_v),
                        gc_modes[gmi].mode, (long)(9210 + gmi));
                    if (asp_gc && tp98c && tp98d) {
                        int hv_rc;

                        asp_gc->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_gc->treecache) {
                            asp_gc->treecache_len = 1;
                            asp_gc->treecache_num = 0;
                            asp_gc->treecache[0].subtree = tp98c;
                            asp_gc->treecache[0].requests_begin =
                                &asp_gc->requests[0];
                            asp_gc->requests[0].subtree = tp98c;
                            asp_gc->requests[1].subtree = tp98d;
                            asp_gc->mode = gc_modes[gmi].mode;
                            asp_gc->reqinfo->mode = gc_modes[gmi].mode;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            _t128_gc_calls = 0;
                            _t128_gc_requests = 0;
                            asp_gc->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            hv_rc = handle_var_requests(asp_gc);
                            OKF(asp_gc->treecache[0].subtree == tp98d &&
                                asp_gc->requests[0].status ==
                                    gc_modes[gmi].exp_err &&
                                asp_gc->requests[1].subtree == tp98d &&
                                _t128_gc_calls == 1 &&
                                _t128_gc_requests == 1 &&
                                hv_rc == gc_modes[gmi].exp_err,
                                ("shared global_cacheid keeps surviving %s",
                                 gc_modes[gmi].label));
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            OK(0, "setup failed");
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                       OID_LENGTH(r98c));
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98d),
                                   OID_LENGTH(r98d));
                    free_agent_snmp_session(asp_gc);
                }

                /*
                 * Simulate live MODE_SET_ACTION -> MODE_SET_UNDO mixed-bucket
                 * transition on an unsplit treecache[0].
                 */
                {
                    netsnmp_handler_registration *reg98c, *reg98d;
                    netsnmp_subtree *tp98c, *tp98d;
                    netsnmp_agent_session *asp_gc;

                    reg98c = netsnmp_create_handler_registration(
                        "t128_98c_lu", _t128_mib_handler, r98c,
                        OID_LENGTH(r98c), HANDLER_CAN_RWRITE);
                    reg98d = netsnmp_create_handler_registration(
                        "t128_98d_lu", _t128_gc_handler, r98d,
                        OID_LENGTH(r98d), HANDLER_CAN_RWRITE);
                    if (reg98c && reg98d) {
                        reg98c->global_cacheid = 9987;
                        reg98d->global_cacheid = 9987;
                    }
                    netsnmp_register_handler(reg98c);
                    netsnmp_register_handler(reg98d);
                    tp98c = netsnmp_subtree_find(r98c, OID_LENGTH(r98c),
                                                 NULL, "");
                    tp98d = netsnmp_subtree_find(r98d, OID_LENGTH(r98d),
                                                 NULL, "");
                    asp_gc = _t128_init_delegated_batch(
                        r98c_v, OID_LENGTH(r98c_v), r98d_v, OID_LENGTH(r98d_v),
                        MODE_SET_ACTION, 9215);
                    if (asp_gc && tp98c && tp98d) {
                        asp_gc->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_gc->treecache) {
                            int hv_rc;

                            asp_gc->treecache_len = 1;
                            asp_gc->treecache_num = 0;
                            asp_gc->treecache[0].subtree = tp98c;
                            asp_gc->treecache[0].requests_begin =
                                &asp_gc->requests[0];
                            asp_gc->requests[0].subtree = tp98c;
                            asp_gc->requests[1].subtree = tp98d;
                            asp_gc->mode = MODE_SET_ACTION;
                            asp_gc->reqinfo->mode = MODE_SET_ACTION;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            asp_gc->mode = MODE_SET_UNDO;
                            asp_gc->reqinfo->mode = MODE_SET_UNDO;
                            asp_gc->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            _t128_gc_calls = 0;
                            _t128_gc_requests = 0;
                            hv_rc = handle_var_requests(asp_gc);
                            OK(asp_gc->treecache[0].subtree == tp98d &&
                               asp_gc->requests[0].status ==
                                   SNMP_ERR_UNDOFAILED &&
                               asp_gc->requests[1].status ==
                                   SNMP_ERR_NOERROR &&
                               _t128_gc_calls == 1 &&
                               _t128_gc_requests == 1 &&
                               hv_rc == SNMP_ERR_UNDOFAILED,
                               "live ACTION->UNDO mixed bucket sets "
                               "UNDOFAILED on dead vb");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            OK(0, "setup failed");
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                       OID_LENGTH(r98c));
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98d),
                                   OID_LENGTH(r98d));
                    free_agent_snmp_session(asp_gc);
                }

                /*
                 * Orphaned inv_head in asp->requests[] and delegated SET
                 * COMMIT / UNDO completion preserve COMMITFAILED / UNDOFAILED
                 * over earlier errors; netsnmp_handle_request() preserves
                 * asp->status when SET first delegates in MODE_SET_UNDO.
                 */
                {
                    static const struct {
                        int mode;
                        int spec;
                        int surv_err;
                        int inv_err;
                        int init_status;
                        int init_index;
                        int exp_err;
                        const char *label;
                    } del_cases[] = {
                        { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_WRONGVALUE, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_UNDOFAILED, 2, SNMP_ERR_UNDOFAILED,
                          "UNDO orphaned UNDOFAILED" },
                        { MODE_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                          SNMP_ERR_GENERR, SNMP_ERR_COMMITFAILED,
                          SNMP_ERR_COMMITFAILED, 2, SNMP_ERR_COMMITFAILED,
                          "COMMIT orphaned COMMITFAILED" },
                        { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_WRONGVALUE, SNMP_ERR_NOERROR,
                          SNMP_ERR_WRONGVALUE, 1, SNMP_ERR_WRONGVALUE,
                          "UNDO preserves ACTION error" }
                    };
                    size_t dci;

                    for (dci = 0;
                         dci < sizeof(del_cases) / sizeof(del_cases[0]);
                         dci++) {
                        netsnmp_agent_session *asp_d;

                        asp_d = _t128_init_delegated_batch(
                            r98c_v, OID_LENGTH(r98c_v),
                            r98d_v, OID_LENGTH(r98d_v),
                            MODE_GET, (long)(9216 + dci));
                        if (asp_d) {
                            asp_d->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_d->treecache) {
                                int all_rc;

                                asp_d->treecache_len = 1;
                                asp_d->treecache_num = 0;
                                asp_d->treecache[0].requests_begin =
                                    &asp_d->requests[0];
                                asp_d->treecache[0].requests_end =
                                    &asp_d->requests[0];
                                asp_d->requests[0].next = NULL;
                                asp_d->requests[1].prev = NULL;
                                asp_d->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_d->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_d->requests[0].status =
                                    del_cases[dci].surv_err;
                                asp_d->requests[1].status =
                                    del_cases[dci].inv_err;
                                asp_d->mode = del_cases[dci].mode;
                                asp_d->reqinfo->mode = del_cases[dci].mode;
                                asp_d->status = del_cases[dci].init_status;
                                asp_d->index = del_cases[dci].init_index;
                                all_rc = netsnmp_check_all_requests_status(
                                    asp_d, del_cases[dci].spec);

                                asp_d->status = del_cases[dci].init_status;
                                asp_d->index = del_cases[dci].init_index;
                                _t128_watch_status = -1;
                                _t128_watch_asp = asp_d;
                                snmp_register_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t128_free_sess_cb, NULL);
                                netsnmp_check_delegated_requests();
                                snmp_unregister_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t128_free_sess_cb, NULL, 0);
                                _t128_watch_asp = NULL;
                                OKF(all_rc == del_cases[dci].exp_err &&
                                    _t128_watch_status ==
                                        del_cases[dci].exp_err,
                                    ("%s status=%d", del_cases[dci].label,
                                     _t128_watch_status));
                                asp_d = NULL;
                            } else {
                                OK(0, "allocated delegated SET treecache");
                            }
                            free_agent_snmp_session(asp_d);
                        } else {
                            OK(0, "allocated delegated SET check session");
                        }
                    }

#ifndef NETSNMP_DISABLE_SET_SUPPORT
                    {
                        static const oid r98e[] = { 1, 3, 6, 1, 99, 98, 45 };
                        static const oid r98f[] = { 1, 3, 6, 1, 99, 98, 46 };
                        static const oid r98e_v[] = {
                            1, 3, 6, 1, 99, 98, 45, 0
                        };
                        static const oid r98f_v[] = {
                            1, 3, 6, 1, 99, 98, 46, 0
                        };
                        netsnmp_handler_registration *reg98e, *reg98f;
                        netsnmp_pdu *set_pdu;
                        netsnmp_agent_session *asp_hr = NULL;

                        reg98e = netsnmp_create_handler_registration(
                            "t128_98e", _t128_fail_action_handler,
                            r98e, OID_LENGTH(r98e), HANDLER_CAN_RWRITE);
                        reg98f = netsnmp_create_handler_registration(
                            "t128_98f", _t128_delegate_undo_handler,
                            r98f, OID_LENGTH(r98f), HANDLER_CAN_RWRITE);
                        netsnmp_register_handler(reg98e);
                        netsnmp_register_handler(reg98f);
                        set_pdu = snmp_pdu_create(SNMP_MSG_SET);
                        if (set_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            set_pdu->version = SNMP_VERSION_3;
#else
                            set_pdu->version = SNMP_VERSION_2c;
#endif
                            set_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            snmp_pdu_add_variable(set_pdu, r98e_v,
                                                  OID_LENGTH(r98e_v),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            snmp_pdu_add_variable(set_pdu, r98f_v,
                                                  OID_LENGTH(r98f_v),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            asp_hr = init_agent_snmp_session(NULL, set_pdu);
                            snmp_free_pdu(set_pdu);
                        }
                        if (asp_hr) {
                            int hr_rc;

                            hr_rc = netsnmp_handle_request(asp_hr,
                                                           SNMP_ERR_NOERROR);
                            OK(hr_rc == 1 &&
                               asp_hr->mode == MODE_SET_UNDO &&
                               asp_hr->status == SNMP_ERR_WRONGVALUE &&
                               asp_hr->index == 1 &&
                               netsnmp_check_for_delegated(asp_hr) == 1,
                               "netsnmp_handle_request preserves status on "
                               "first SET UNDO delegation");
                            if (netsnmp_processing_set == asp_hr)
                                netsnmp_processing_set = NULL;
                            free_agent_snmp_session(asp_hr);
                        } else {
                            OK(0, "initialized netsnmp_handle_request SET asp");
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98e),
                                       OID_LENGTH(r98e));
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98f),
                                       OID_LENGTH(r98f));
                    }
#endif /* !NETSNMP_DISABLE_SET_SUPPORT */
                }
            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

            /*
             * 4f. Pass-1 inclusive GETBULK invalidation keeps repeat > 0
             *     errored while repeat == 0 remains completed.
             */
            {
                static const oid r98g[] = { 1, 3, 6, 1, 99, 98, 50 };
                static const oid r98h[] = { 1, 3, 6, 1, 99, 98, 60 };
                static const oid r98g_v[] = { 1, 3, 6, 1, 99, 98, 50, 0 };
                static const oid r98h_v[] = { 1, 3, 6, 1, 99, 98, 60, 0 };
                static const int rep_vals[] = { 2, 0 };
                size_t ri;

                for (ri = 0; ri < sizeof(rep_vals) / sizeof(rep_vals[0]);
                     ri++) {
                    netsnmp_handler_registration *reg98g, *reg98h;
                    netsnmp_subtree *tp98g, *tp98h;
                    netsnmp_agent_session *asp_gb;

                    reg98g = netsnmp_create_handler_registration(
                        "t128_98g", _t128_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RONLY);
                    reg98h = netsnmp_create_handler_registration(
                        "t128_98h", _t128_mib_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98g);
                    netsnmp_register_handler(reg98h);
                    tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                 NULL, "");
                    tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                 NULL, "");
                    asp_gb = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_GETBULK, (long)(9220 + ri));
                    if (asp_gb && tp98g && tp98h) {
                        asp_gb->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        asp_gb->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_gb->treecache) {
                            asp_gb->treecache_len = 2;
                            asp_gb->treecache_num = 1;
                            asp_gb->treecache[0].subtree = tp98g;
                            asp_gb->treecache[0].requests_begin =
                                &asp_gb->requests[0];
                            asp_gb->treecache[1].subtree = tp98h;
                            asp_gb->treecache[1].requests_begin =
                                &asp_gb->requests[1];
                            asp_gb->requests[0].next = NULL;
                            asp_gb->requests[1].prev = NULL;
                            asp_gb->requests[0].subtree = tp98g;
                            asp_gb->requests[0].range_end = tp98g->end_a;
                            asp_gb->requests[0].range_end_len = tp98g->end_len;
                            asp_gb->requests[0].inclusive = 1;
                            asp_gb->requests[0].orig_repeat = rep_vals[ri];
                            asp_gb->requests[0].repeat = rep_vals[ri];
                            asp_gb->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            snmp_set_var_typed_value(
                                asp_gb->requests[0].requestvb, ASN_INTEGER, &iv,
                                sizeof(iv));
                            asp_gb->requests[1].subtree = tp98h;
                            asp_gb->requests[1].range_end = tp98h->end_a;
                            asp_gb->requests[1].range_end_len = tp98h->end_len;
                            asp_gb->mode = MODE_GET;
                            asp_gb->oldmode = SNMP_MSG_GETBULK;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            if (rep_vals[ri] > 0) {
                                OK(asp_gb->requests[0].status ==
                                       SNMP_ERR_GENERR &&
                                   asp_gb->requests[0].range_end == NULL &&
                                   (asp_gb->flags &
                                    SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) != 0,
                                   "Pass-1 inclusive GETBULK repeat > 0 "
                                   "invalidates cleanly");
                            } else {
                                OK(asp_gb->requests[0].status ==
                                       SNMP_ERR_NOERROR &&
                                   asp_gb->requests[0].range_end == NULL &&
                                   (asp_gb->flags &
                                    SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) == 0,
                                   "Pass-1 inclusive GETBULK repeat == 0 "
                                   "stays completed");
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(0, "setup failed");
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                    free_agent_snmp_session(asp_gb);
                }

                /* Pass-1 inclusive GETNEXT completion vs NOSUCHOBJECT. */
                {
                    static const u_char gn_types[] = {
                        ASN_INTEGER, SNMP_NOSUCHOBJECT
                    };
                    size_t gi;

                    for (gi = 0; gi < sizeof(gn_types) / sizeof(gn_types[0]);
                         gi++) {
                        netsnmp_handler_registration *reg98g;
                        netsnmp_subtree *tp98g;
                        netsnmp_agent_session *asp_gn;

                        reg98g = netsnmp_create_handler_registration(
                            "t128_98gn", _t128_mib_handler, r98g,
                            OID_LENGTH(r98g), HANDLER_CAN_RONLY);
                        netsnmp_register_handler(reg98g);
                        tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                     NULL, "");
                        asp_gn = _t128_init_delegated_batch(
                            r98g_v, OID_LENGTH(r98g_v), NULL, 0,
                            MODE_GETNEXT, (long)(9225 + gi));
                        if (asp_gn && tp98g) {
                            asp_gn->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            asp_gn->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_gn->treecache) {
                                asp_gn->treecache_len = 1;
                                asp_gn->treecache_num = 0;
                                asp_gn->treecache[0].subtree = tp98g;
                                asp_gn->treecache[0].requests_begin =
                                    &asp_gn->requests[0];
                                asp_gn->requests[0].subtree = tp98g;
                                asp_gn->requests[0].range_end = tp98g->end_a;
                                asp_gn->requests[0].range_end_len =
                                    tp98g->end_len;
                                asp_gn->requests[0].inclusive = 1;
                                asp_gn->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp_gn->requests[0].requestvb,
                                    gn_types[gi],
                                    gn_types[gi] == ASN_INTEGER ? &iv : NULL,
                                    gn_types[gi] == ASN_INTEGER ?
                                        sizeof(iv) : 0);
                                asp_gn->mode = MODE_GET;
                                asp_gn->oldmode = SNMP_MSG_GETNEXT;

                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                if (gn_types[gi] == ASN_INTEGER) {
                                    OK(asp_gn->requests[0].status ==
                                           SNMP_ERR_NOERROR &&
                                       (asp_gn->flags &
                                        SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS)
                                           == 0,
                                       "Pass-1 inclusive GETNEXT answer stays "
                                       "completed");
                                } else {
                                    OK(asp_gn->requests[0].status ==
                                           SNMP_ERR_GENERR &&
                                       (asp_gn->flags &
                                        SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS)
                                           != 0,
                                       "Pass-1 inclusive GETNEXT miss "
                                       "invalidates cleanly");
                                }
                            } else {
                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                OK(0, "setup failed");
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(0, "setup failed");
                        }
                        free_agent_snmp_session(asp_gn);
                    }
                }

                /*
                 * 4g. Pre-VACM out-of-view synchronous GETNEXT, GETBULK
                 *     (including multi-slot orig_repeat > 0), and Pass-1
                 *     inclusive MODE_GET must invalidate cleanly with
                 *     asp->index set instead of clearing subtree as completed,
                 *     and netsnmp_reassign_requests() must set asp->index on
                 *     NULL subtree.
                 */
                {
                    static const oid allow_40_v[] = {
                        1, 3, 6, 1, 99, 40, 1, 0
                    };
                    static const struct {
                        int mode;
                        int oldmode;
                        int inclusive;
                        int multi_slot;
                        const char *label;
                    } vacm_cases[] = {
                        { MODE_GETNEXT, 0, 0, 0, "GETNEXT" },
                        { MODE_GETBULK, 0, 0, 0, "GETBULK repeat==0" },
                        { MODE_GETBULK, 0, 0, 1, "GETBULK multi-slot" },
                        { MODE_GET, SNMP_MSG_GETNEXT, 1, 0,
                          "Pass-1 inclusive GETNEXT" }
                    };
                    size_t vi;

                    for (vi = 0;
                         vi < sizeof(vacm_cases) / sizeof(vacm_cases[0]);
                         vi++) {
                        netsnmp_handler_registration *reg98g, *reg98h;
                        netsnmp_subtree *tp98g, *tp98h;
                        netsnmp_agent_session *asp_v;

                        reg98g = netsnmp_create_handler_registration(
                            "t128_98vg", _t128_mib_handler, r98g,
                            OID_LENGTH(r98g), HANDLER_CAN_RONLY);
                        reg98h = netsnmp_create_handler_registration(
                            "t128_98vh", _t128_mib_handler, r98h,
                            OID_LENGTH(r98h), HANDLER_CAN_RONLY);
                        netsnmp_register_handler(reg98g);
                        netsnmp_register_handler(reg98h);
                        tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                     NULL, "");
                        tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                     NULL, "");
                        asp_v = _t128_init_delegated_batch(
                            r98g_v, OID_LENGTH(r98g_v), r98h_v,
                            OID_LENGTH(r98h_v),
                            vacm_cases[vi].multi_slot ? MODE_GETBULK :
                                MODE_GETNEXT,
                            (long)(9230 + vi));
                        if (asp_v && tp98g && tp98h) {
                            asp_v->treecache =
                                calloc(2, sizeof(netsnmp_tree_cache));
                            if (asp_v->treecache) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                                SNMP_FREE(asp_v->pdu->securityName);
                                asp_v->pdu->securityName = strdup("restricted");
                                asp_v->pdu->securityNameLen =
                                    asp_v->pdu->securityName ? 10 : 0;
#else
                                SNMP_FREE(asp_v->pdu->community);
                                asp_v->pdu->community =
                                    (u_char *)strdup("restricted");
                                asp_v->pdu->community_len =
                                    asp_v->pdu->community ? 10 : 0;
#endif
                                asp_v->treecache_len = 2;
                                asp_v->treecache_num = 1;
                                asp_v->treecache[0].subtree = tp98g;
                                asp_v->treecache[0].requests_begin =
                                    &asp_v->requests[0];
                                asp_v->treecache[1].subtree = tp98h;
                                asp_v->treecache[1].requests_begin =
                                    &asp_v->requests[1];
                                asp_v->requests[0].next = NULL;
                                asp_v->requests[1].prev = NULL;
                                asp_v->requests[0].subtree = tp98g;
                                asp_v->requests[0].range_end = tp98g->end_a;
                                asp_v->requests[0].range_end_len =
                                    tp98g->end_len;
                                asp_v->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_v->requests[0].inclusive =
                                    vacm_cases[vi].inclusive;
                                asp_v->requests[0].repeat = 0;
                                snmp_set_var_typed_value(
                                    asp_v->requests[0].requestvb, ASN_INTEGER,
                                    &iv, sizeof(iv));
                                if (vacm_cases[vi].multi_slot) {
                                    netsnmp_variable_list *slot1 =
                                        asp_v->requests[0].requestvb->
                                            next_variable;

                                    snmp_set_var_objid(slot1, allow_40_v,
                                                       OID_LENGTH(allow_40_v));
                                    snmp_set_var_typed_value(slot1, ASN_INTEGER,
                                                             &iv, sizeof(iv));
                                    asp_v->requests[0].requestvb = slot1;
                                }
                                asp_v->requests[1].subtree = tp98h;
                                asp_v->requests[1].range_end = tp98h->end_a;
                                asp_v->requests[1].range_end_len =
                                    tp98h->end_len;
                                asp_v->mode = vacm_cases[vi].mode;
                                asp_v->oldmode = vacm_cases[vi].oldmode;
                                asp_v->reqinfo->mode = vacm_cases[vi].mode;

                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                OKF(asp_v->requests[0].status ==
                                        SNMP_ERR_GENERR &&
                                    asp_v->status == SNMP_ERR_GENERR &&
                                    asp_v->index == 1 &&
                                    (asp_v->flags &
                                     SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) != 0,
                                    ("pre-VACM %s invalidation sets GENERR "
                                     "and index 1", vacm_cases[vi].label));
                            } else {
                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                OK(0, "setup failed");
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(0, "setup failed");
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                       OID_LENGTH(r98h));
                        free_agent_snmp_session(asp_v);
                    }

                    /* Defensive netsnmp_reassign_requests NULL subtree. */
                    {
                        static const u_char retry_types[] = {
                            ASN_NULL, ASN_PRIV_RETRY
                        };
                        size_t rti;

                        for (rti = 0;
                             rti < sizeof(retry_types) / sizeof(retry_types[0]);
                             rti++) {
                            netsnmp_agent_session *asp_ra;

                            asp_ra = _t128_init_delegated_batch(
                                r98g_v, OID_LENGTH(r98g_v), r98h_v,
                                OID_LENGTH(r98h_v), MODE_GETNEXT,
                                (long)(9240 + rti));
                            if (asp_ra) {
                                int ra_rc;

                                asp_ra->treecache =
                                    calloc(1, sizeof(netsnmp_tree_cache));
                                asp_ra->treecache_len = 1;
                                asp_ra->treecache_num = -1;
                                asp_ra->requests[0].subtree = NULL;
                                snmp_set_var_typed_value(
                                    asp_ra->requests[0].requestvb, ASN_INTEGER,
                                    &iv, sizeof(iv));
                                asp_ra->requests[1].subtree = NULL;
                                asp_ra->requests[1].requestvb->type =
                                    retry_types[rti];
                                ra_rc = netsnmp_reassign_requests(asp_ra);
                                OKF(ra_rc == SNMP_ERR_GENERR &&
                                    asp_ra->status == SNMP_ERR_GENERR &&
                                    asp_ra->index == 2 &&
                                    asp_ra->requests[1].status ==
                                        SNMP_ERR_GENERR,
                                    ("reassign NULL subtree sets index 2 "
                                     "(type=0x%02x)", retry_types[rti]));
                                free_agent_snmp_session(asp_ra);
                            } else {
                                OK(0, "allocated reassign NULL subtree asp");
                            }
                        }
                    }
                }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 4h. Non-terminal SET invalidation preserves prior per-request
                 *     errors, and MODE_SET_FREE subtree invalidation (solo and
                 *     mixed bucket) preserves prior RESERVE1/RESERVE2 status
                 *     and index.
                 */
                {
                    netsnmp_handler_registration *reg98g, *reg98h;
                    netsnmp_subtree *tp98g, *tp98h;
                    netsnmp_agent_session *asp_s;

                    reg98g = netsnmp_create_handler_registration(
                        "t128_98sg", _t128_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RWRITE);
                    reg98h = netsnmp_create_handler_registration(
                        "t128_98sh", _t128_gc_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RWRITE);
                    if (reg98g && reg98h) {
                        reg98g->global_cacheid = 9985;
                        reg98h->global_cacheid = 9985;
                    }
                    netsnmp_register_handler(reg98g);
                    netsnmp_register_handler(reg98h);
                    tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                 NULL, "");
                    tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                 NULL, "");
                    asp_s = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_RESERVE1, 9245);
                    if (asp_s && tp98g && tp98h) {
                        asp_s->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_s->treecache) {
                            int hv_rc;

                            asp_s->treecache_len = 1;
                            asp_s->treecache_num = 0;
                            asp_s->treecache[0].subtree = tp98g;
                            asp_s->treecache[0].requests_begin =
                                &asp_s->requests[0];
                            asp_s->requests[0].subtree = tp98g;
                            asp_s->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_s->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_s->requests[1].subtree = tp98h;
                            asp_s->mode = MODE_SET_RESERVE1;
                            asp_s->reqinfo->mode = MODE_SET_RESERVE1;
                            asp_s->status = SNMP_ERR_WRONGVALUE;
                            asp_s->index = 1;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(asp_s->requests[0].status ==
                                   SNMP_ERR_WRONGVALUE &&
                               asp_s->status == SNMP_ERR_WRONGVALUE &&
                               asp_s->index == 1,
                               "RESERVE1 invalidation preserves prior "
                               "WRONGVALUE");

                            asp_s->mode = MODE_SET_FREE;
                            asp_s->reqinfo->mode = MODE_SET_FREE;
                            asp_s->status = SNMP_ERR_INCONSISTENTVALUE;
                            asp_s->index = 2;
                            asp_s->requests[0].status = SNMP_ERR_NOERROR;
                            asp_s->requests[1].status =
                                SNMP_ERR_INCONSISTENTVALUE;
                            asp_s->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            _t128_gc_calls = 0;
                            _t128_gc_requests = 0;
                            hv_rc = handle_var_requests(asp_s);
                            OK(hv_rc == SNMP_ERR_INCONSISTENTVALUE &&
                               asp_s->status == SNMP_ERR_INCONSISTENTVALUE &&
                               asp_s->index == 2 &&
                               _t128_gc_calls == 1 &&
                               _t128_gc_requests == 1,
                               "MODE_SET_FREE mixed-bucket invalidation "
                               "preserves prior RESERVE error and index");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(0, "setup failed");
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        OK(0, "setup failed");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                    free_agent_snmp_session(asp_s);
                }

                /*
                 * 4i. Queued session on netsnmp_agent_queued_list drains
                 *     cleanly after its target subtree is unregistered.
                 */
                {
                    netsnmp_handler_registration *reg98q;
                    netsnmp_pdu *q_pdu;
                    netsnmp_agent_session *asp_q = NULL, *busy_set = NULL;

                    reg98q = netsnmp_create_handler_registration(
                        "t128_98q", _t128_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98q);
                    busy_set = _t128_init_delegated_batch(
                        r98h_v, OID_LENGTH(r98h_v), NULL, 0, MODE_SET_ACTION,
                        9248);
                    if (busy_set) {
                        netsnmp_remove_from_delegated(busy_set);
                        busy_set->next = NULL;
                    }
                    q_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (q_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        q_pdu->version = SNMP_VERSION_3;
#else
                        q_pdu->version = SNMP_VERSION_2c;
#endif
                        q_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(q_pdu, r98g_v, OID_LENGTH(r98g_v),
                                              ASN_NULL, NULL, 0);
                        asp_q = init_agent_snmp_session(NULL, q_pdu);
                        snmp_free_pdu(q_pdu);
                    }
                    if (asp_q && busy_set) {
                        int q_rc;

                        netsnmp_processing_set = busy_set;
                        q_rc = netsnmp_handle_request(asp_q, SNMP_ERR_NOERROR);
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        netsnmp_processing_set = NULL;
                        _t128_watch_status = -1;
                        _t128_watch_asp = asp_q;
                        snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                               SNMP_CALLBACK_FREE_SESSION,
                                               _t128_free_sess_cb, NULL);
                        netsnmp_check_outstanding_agent_requests();
                        snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                 SNMP_CALLBACK_FREE_SESSION,
                                                 _t128_free_sess_cb, NULL, 0);
                        _t128_watch_asp = NULL;
                        OK(q_rc == 1 && _t128_watch_status == SNMP_ERR_NOERROR,
                           "queued session drains cleanly after unregister");
                        asp_q = NULL;
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        OK(0, "allocated queued session test");
                    }
                    free_agent_snmp_session(asp_q);
                    free_agent_snmp_session(busy_set);
                }

#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                /*
                 * 4i-2. Subtree free or split triggered from
                 *       SNMP_CALLBACK_FREE_SESSION during
                 *       netsnmp_wrap_up_request() must not UAF freed
                 *       asp->pdu varbinds via agent_live_list.
                 */
                {
                    static const oid r_mut_v[] = {
                        1, 3, 6, 1, 99, 98, 9, 1, 0
                    };
#ifndef NETSNMP_DISABLE_SNMPV2C
                    static u_char m_comm[] = "t128";
#elif defined(NETSNMP_SECMOD_USM)
                    static u_char m_eng[] = {
                        0x80, 0x00, 0x1f, 0x88, 0x80, 0x09
                    };
                    static char m_user[] = "t128mut";
#endif
                    netsnmp_session *m_ss = NULL;
                    int mi;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
                    {
                        netsnmp_session m_tmpl;
                        netsnmp_transport *m_tr;

                        m_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                        if (m_tr) {
                            m_tr->sock = NETSNMP_INVALID_SOCKET;
                            m_tr->msgMaxSize = 65507;
                            m_tr->f_send = _t128_mut_send;
                            m_tr->f_close = _t128_mut_close;
                            snmp_sess_init(&m_tmpl);
#ifndef NETSNMP_DISABLE_SNMPV2C
                            m_tmpl.version = SNMP_VERSION_2c;
                            m_tmpl.community = m_comm;
                            m_tmpl.community_len = 4;
#else
                            m_tmpl.version = SNMP_VERSION_3;
                            m_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                            m_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                            m_tmpl.securityName = m_user;
                            m_tmpl.securityNameLen = strlen(m_user);
                            m_tmpl.securityEngineID = m_eng;
                            m_tmpl.securityEngineIDLen = sizeof(m_eng);
#endif
                            m_ss = snmp_add(&m_tmpl, m_tr, NULL, NULL);
                        }
                    }
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

                    for (mi = 1; mi <= 2; mi++) {
                        netsnmp_handler_registration *reg_m;
                        netsnmp_pdu *m_pdu;
                        netsnmp_agent_session *asp_m;

                        reg_m = netsnmp_create_handler_registration(
                            "t128_mut_r", _t128_mib_handler, _t128_mut_root,
                            OID_LENGTH(_t128_mut_root), HANDLER_CAN_RONLY);
                        if (reg_m)
                            netsnmp_register_handler(reg_m);
                        m_pdu = snmp_pdu_create(SNMP_MSG_GET);
                        if (m_pdu) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                            m_pdu->version = SNMP_VERSION_2c;
                            m_pdu->community = netsnmp_memdup(m_comm, 4);
                            m_pdu->community_len = 4;
#elif defined(NETSNMP_SECMOD_USM)
                            m_pdu->version = SNMP_VERSION_3;
                            m_pdu->securityModel = SNMP_SEC_MODEL_USM;
                            m_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                            m_pdu->securityName = strdup(m_user);
                            m_pdu->securityNameLen = strlen(m_user);
                            m_pdu->securityEngineID =
                                netsnmp_memdup(m_eng, sizeof(m_eng));
                            m_pdu->securityEngineIDLen = sizeof(m_eng);
                            m_pdu->contextEngineID =
                                netsnmp_memdup(m_eng, sizeof(m_eng));
                            m_pdu->contextEngineIDLen = sizeof(m_eng);
#else
                            m_pdu->version = SNMP_VERSION_3;
#endif
                            m_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            snmp_add_null_var(m_pdu, r_mut_v,
                                              OID_LENGTH(r_mut_v));
                            asp_m = init_agent_snmp_session(m_ss, m_pdu);
                            snmp_free_pdu(m_pdu);
                            if (asp_m) {
                                _t128_mut_action = mi;
                                _t128_mut_fired = 0;
                                _t128_mut_pdu_freed = 0;
                                _t128_watch_asp = asp_m;
                                snmp_register_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t128_free_mutate_cb, NULL);
                                handle_pdu(asp_m);
                                netsnmp_wrap_up_request(asp_m,
                                                        SNMP_ERR_NOERROR);
                                snmp_unregister_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t128_free_mutate_cb, NULL, 0);
                                _t128_watch_asp = NULL;
                                {
                                    int mut_ok;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
                                    mut_ok = (_t128_mut_fired == 1 &&
                                              m_ss != NULL &&
                                              _t128_mut_pdu_freed == 1);
#else
                                    mut_ok = (_t128_mut_fired == 1 &&
                                              (!m_ss ||
                                               _t128_mut_pdu_freed == 1));
#endif
                                    OKF(mut_ok,
                                        ("SNMP_CALLBACK_FREE_SESSION subtree %s"
                                         " avoids agent_live_list UAF",
                                         mi == 1 ? "free" : "split"));
                                }
                            } else {
                                OK(0, "allocated free-session mutate asp");
                            }
                        } else {
                            OK(0, "allocated free-session mutate PDU");
                        }
                        if (mi == 2) {
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, _t128_mut_child),
                                OID_LENGTH(_t128_mut_child));
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, _t128_mut_root),
                                OID_LENGTH(_t128_mut_root));
                        }
                    }
                    if (m_ss)
                        snmp_close(m_ss);
                }

                /*
                 * 4i-3. handle_var_requests() still isolates and dispatches a
                 *       surviving request when treecache[0].subtree is NULL
                 *       (e.g., req0->next temporarily unlinked by serialize or
                 *       row_merge while tp1 was freed).
                 */
                {
                    static const oid r_mix1[] = { 1, 3, 6, 1, 99, 98, 10, 1 };
                    static const oid r_mix2[] = { 1, 3, 6, 1, 99, 98, 10, 2 };
                    netsnmp_handler_registration *reg1, *reg2;
                    netsnmp_pdu *mpdu;
                    netsnmp_agent_session *asp_mix;

                    reg1 = netsnmp_create_handler_registration(
                        "t128_mix1", _t128_mib_handler, r_mix1,
                        OID_LENGTH(r_mix1), HANDLER_CAN_RONLY);
                    reg2 = netsnmp_create_handler_registration(
                        "t128_mix2", _t128_gc_handler, r_mix2,
                        OID_LENGTH(r_mix2), HANDLER_CAN_RONLY);
                    if (reg1)
                        netsnmp_register_handler(reg1);
                    if (reg2)
                        netsnmp_register_handler(reg2);
                    mpdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (mpdu) {
                        mpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_add_null_var(mpdu, r_mix1, OID_LENGTH(r_mix1));
                        snmp_add_null_var(mpdu, r_mix2, OID_LENGTH(r_mix2));
                        asp_mix = init_agent_snmp_session(NULL, mpdu);
                        snmp_free_pdu(mpdu);
                    } else {
                        asp_mix = NULL;
                    }
                    if (asp_mix) {
                        netsnmp_subtree *tp1, *tp2;

                        asp_mix->mode = MODE_GET;
                        asp_mix->reqinfo->mode = MODE_GET;
                        asp_mix->vbcount = 2;
                        asp_mix->requests = calloc(
                            2, sizeof(netsnmp_request_info));
                        tp1 = netsnmp_subtree_find(r_mix1, OID_LENGTH(r_mix1),
                                                   NULL, "");
                        tp2 = netsnmp_subtree_find(r_mix2, OID_LENGTH(r_mix2),
                                                   NULL, "");
                        if (asp_mix->requests && tp1 && tp2 &&
                            netsnmp_create_subtree_cache(asp_mix) == 0) {
                            asp_mix->requests[0].subtree = tp1;
                            asp_mix->requests[0].next = &asp_mix->requests[1];
                            asp_mix->requests[1].subtree = tp2;
                            asp_mix->requests[1].next = NULL;
                            asp_mix->treecache[0].subtree = tp1;
                            asp_mix->treecache[0].requests_begin =
                                &asp_mix->requests[0];
                            asp_mix->treecache[0].requests_end =
                                &asp_mix->requests[1];
                            asp_mix->treecache_num = 0;

                            /* Simulate serialize/row_merge unlinking req0. */
                            asp_mix->requests[0].next = NULL;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                           OID_LENGTH(r_mix1));
                            asp_mix->requests[0].next = &asp_mix->requests[1];

                            _t128_gc_calls = 0;
                            _t128_gc_requests = 0;
                            if (asp_mix->treecache[0].subtree == NULL &&
                                asp_mix->requests[1].subtree == tp2)
                                handle_var_requests(asp_mix);
                            OKF(_t128_gc_calls == 1 &&
                                _t128_gc_requests == 1 &&
                                asp_mix->requests[0].status ==
                                    SNMP_ERR_GENERR &&
                                asp_mix->requests[1].status ==
                                    SNMP_ERR_NOERROR,
                                ("handle_var_requests dispatches surviving "
                                 "request when treecache.subtree is NULL "
                                 "(calls=%d reqs=%d s0=%d s1=%d)",
                                 _t128_gc_calls, _t128_gc_requests,
                                 asp_mix->requests[0].status,
                                 asp_mix->requests[1].status));
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                           OID_LENGTH(r_mix1));
                            OK(0, "setup mixed NULL-treecache.subtree test");
                        }
                        free_agent_snmp_session(asp_mix);
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                       OID_LENGTH(r_mix1));
                        OK(0, "allocated mixed NULL-treecache.subtree asp");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix2),
                                   OID_LENGTH(r_mix2));
                }

                /*
                 * 4i-4. netsnmp_serialize_helper_handler() skips invalidated
                 *       siblings across MODE_GET, RESERVE1/2/ACTION, COMMIT,
                 *       UNDO, and FREE without overwriting prior errors, and
                 *       marks trailing invalidated siblings on early return.
                 */
                {
                    static const oid s_v1[] = { 1, 3, 6, 1, 99, 98, 12, 1, 0 };
                    static const oid s_v2[] = { 1, 3, 6, 1, 99, 98, 12, 2, 0 };
                    netsnmp_handler_registration *reg_g1, *reg_g2;
                    netsnmp_mib_handler *ser_gh;
                    netsnmp_subtree *tp_g1, *tp_g2;
                    netsnmp_agent_session *asp_g;

                    reg_g1 = netsnmp_create_handler_registration(
                        "t128_sg1", _t128_ser_handler, _t128_ser_r1,
                        OID_LENGTH(_t128_ser_r1), HANDLER_CAN_RONLY);
                    reg_g2 = netsnmp_create_handler_registration(
                        "t128_sg2", _t128_ser_handler, _t128_ser_r2,
                        OID_LENGTH(_t128_ser_r2), HANDLER_CAN_RONLY);
                    ser_gh = netsnmp_get_serialize_handler();
                    if (reg_g1 && ser_gh) {
                        reg_g1->global_cacheid = 9991;
                        netsnmp_inject_handler(reg_g1, ser_gh);
                        ser_gh = NULL;
                    }
                    if (ser_gh)
                        netsnmp_handler_free(ser_gh);
                    if (reg_g2)
                        reg_g2->global_cacheid = 9991;
                    if (reg_g1)
                        netsnmp_register_handler(reg_g1);
                    if (reg_g2)
                        netsnmp_register_handler(reg_g2);
                    tp_g1 = netsnmp_subtree_find(
                        _t128_ser_r1, OID_LENGTH(_t128_ser_r1), NULL, "");
                    tp_g2 = netsnmp_subtree_find(
                        _t128_ser_r2, OID_LENGTH(_t128_ser_r2), NULL, "");
                    asp_g = _t128_init_delegated_batch(
                        s_v1, OID_LENGTH(s_v1), s_v2, OID_LENGTH(s_v2),
                        MODE_GET, 9239);
                    if (asp_g && tp_g1 && tp_g2) {
                        int hv_rc;

                        asp_g->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_g->treecache) {
                            asp_g->treecache_len = 1;
                            asp_g->treecache_num = 0;
                            asp_g->treecache[0].subtree = tp_g1;
                            asp_g->treecache[0].requests_begin =
                                &asp_g->requests[0];
                            asp_g->requests[0].subtree = tp_g1;
                            asp_g->requests[1].subtree = tp_g2;
                            asp_g->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_g->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_g->mode = MODE_GET;
                            asp_g->reqinfo->mode = MODE_GET;
                            _t128_ser_calls = 0;
                            _t128_ser_req0_ret = SNMP_ERR_NOERROR;
                            _t128_ser_unreg_mode = MODE_GET;
                            hv_rc = handle_var_requests(asp_g);
                            _t128_ser_unreg_mode = -1;
                            OK(_t128_ser_calls == 1 &&
                               asp_g->requests[1].subtree == NULL &&
                               asp_g->requests[1].status == SNMP_ERR_GENERR &&
                               hv_rc == SNMP_ERR_GENERR,
                               "serialize skips invalidated sibling "
                               "(MODE_GET)");

                            /*
                             * Direct serialize call when sibling subtree
                             * clears without live-list invalidation leaves
                             * status clear. Use tp_g1 since tp_g2 was freed
                             * by unregister_mib(_t128_ser_r2) above.
                             */
                            asp_g->requests[1].subtree = tp_g1;
                            asp_g->requests[1].status = SNMP_ERR_NOERROR;
                            asp_g->status = SNMP_ERR_NOERROR;
                            asp_g->index = 0;
                            _t128_ser_calls = 0;
                            _t128_ser_req0_ret = SNMP_ERR_NOERROR;
                            _t128_ser_clear_req = &asp_g->requests[1];
                            hv_rc = netsnmp_call_handlers(
                                reg_g1, asp_g->reqinfo, asp_g->requests);
                            _t128_ser_clear_req = NULL;
                            OK(_t128_ser_calls == 1 &&
                               asp_g->requests[1].subtree == NULL &&
                               asp_g->requests[1].status == SNMP_ERR_NOERROR &&
                               hv_rc == SNMP_ERR_NOERROR,
                               "serialize direct MODE_GET preserves NOERROR");
                        } else {
                            OK(0, "allocated serialize GET treecache");
                        }
                    } else {
                        OK(0, "setup serialize GET sibling test");
                    }
                    free_agent_snmp_session(asp_g);
                    unregister_mib(
                        NETSNMP_REMOVE_CONST(oid *, _t128_ser_r1),
                        OID_LENGTH(_t128_ser_r1));
                    unregister_mib(
                        NETSNMP_REMOVE_CONST(oid *, _t128_ser_r2),
                        OID_LENGTH(_t128_ser_r2));
                }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                {
                    static const oid s_v1[] = { 1, 3, 6, 1, 99, 98, 12, 1, 0 };
                    static const oid s_v2[] = { 1, 3, 6, 1, 99, 98, 12, 2, 0 };
                    static const struct {
                        int mode;
                        int req1_prior_err;
                        int req0_ret;
                        int exp_hv_rc;
                        int exp_r1_err;
                        const char *label;
                    } ser_cases[] = {
                        { MODE_SET_RESERVE1, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "RESERVE1 NOERROR" },
                        { MODE_SET_RESERVE2, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "RESERVE2 NOERROR" },
                        { MODE_SET_ACTION, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "ACTION NOERROR" },
                        { MODE_SET_COMMIT, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_COMMITFAILED, SNMP_ERR_COMMITFAILED,
                          "COMMIT NOERROR" },
                        { MODE_SET_UNDO, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_UNDOFAILED, SNMP_ERR_UNDOFAILED,
                          "UNDO NOERROR" },
                        { MODE_SET_FREE, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "FREE NOERROR" },
                        { MODE_SET_FREE, SNMP_ERR_WRONGTYPE, SNMP_ERR_NOERROR,
                          SNMP_ERR_WRONGTYPE, SNMP_ERR_WRONGTYPE,
                          "FREE prior error" },
                        { MODE_SET_COMMIT, SNMP_ERR_NOERROR, SNMP_ERR_GENERR,
                          SNMP_ERR_COMMITFAILED, SNMP_ERR_COMMITFAILED,
                          "COMMIT early error" },
                        { MODE_SET_UNDO, SNMP_ERR_NOERROR, SNMP_ERR_GENERR,
                          SNMP_ERR_UNDOFAILED, SNMP_ERR_UNDOFAILED,
                          "UNDO early error" },
                        { MODE_SET_FREE, SNMP_ERR_NOERROR, SNMP_ERR_GENERR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "FREE early error" },
                        { MODE_SET_FREE, SNMP_ERR_WRONGTYPE, SNMP_ERR_GENERR,
                          SNMP_ERR_WRONGTYPE, SNMP_ERR_WRONGTYPE,
                          "FREE early prior error" }
                    };
                    size_t sci;

                    for (sci = 0;
                         sci < sizeof(ser_cases) / sizeof(ser_cases[0]);
                         sci++) {
                        netsnmp_handler_registration *reg_s1, *reg_s2;
                        netsnmp_mib_handler *ser_h;
                        netsnmp_subtree *tp_s1, *tp_s2;
                        netsnmp_agent_session *asp_s;

                        reg_s1 = netsnmp_create_handler_registration(
                            "t128_ser1", _t128_ser_handler, _t128_ser_r1,
                            OID_LENGTH(_t128_ser_r1), HANDLER_CAN_RWRITE);
                        reg_s2 = netsnmp_create_handler_registration(
                            "t128_ser2", _t128_ser_handler, _t128_ser_r2,
                            OID_LENGTH(_t128_ser_r2), HANDLER_CAN_RWRITE);
                        ser_h = netsnmp_get_serialize_handler();
                        if (reg_s1 && ser_h) {
                            reg_s1->global_cacheid = 9991;
                            netsnmp_inject_handler(reg_s1, ser_h);
                            ser_h = NULL;
                        }
                        if (ser_h)
                            netsnmp_handler_free(ser_h);
                        if (reg_s2)
                            reg_s2->global_cacheid = 9991;
                        if (reg_s1)
                            netsnmp_register_handler(reg_s1);
                        if (reg_s2)
                            netsnmp_register_handler(reg_s2);
                        tp_s1 = netsnmp_subtree_find(
                            _t128_ser_r1, OID_LENGTH(_t128_ser_r1), NULL, "");
                        tp_s2 = netsnmp_subtree_find(
                            _t128_ser_r2, OID_LENGTH(_t128_ser_r2), NULL, "");
                        asp_s = _t128_init_delegated_batch(
                            s_v1, OID_LENGTH(s_v1), s_v2, OID_LENGTH(s_v2),
                            ser_cases[sci].mode, (long)(9240 + sci));
                        if (asp_s && tp_s1 && tp_s2) {
                            int hv_rc;

                            asp_s->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_s->treecache) {
                                asp_s->treecache_len = 1;
                                asp_s->treecache_num = 0;
                                asp_s->treecache[0].subtree = tp_s1;
                                asp_s->treecache[0].requests_begin =
                                    &asp_s->requests[0];
                                asp_s->requests[0].subtree = tp_s1;
                                asp_s->requests[1].subtree = tp_s2;
                                asp_s->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_s->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_s->requests[1].status =
                                    ser_cases[sci].req1_prior_err;
                                if (ser_cases[sci].req1_prior_err !=
                                    SNMP_ERR_NOERROR) {
                                    asp_s->status =
                                        ser_cases[sci].req1_prior_err;
                                    asp_s->index = 2;
                                }
                                asp_s->mode = ser_cases[sci].mode;
                                asp_s->reqinfo->mode = ser_cases[sci].mode;
                                _t128_ser_calls = 0;
                                _t128_ser_req0_ret = ser_cases[sci].req0_ret;
                                _t128_ser_unreg_mode = ser_cases[sci].mode;
                                hv_rc = handle_var_requests(asp_s);
                                _t128_ser_unreg_mode = -1;
                                OKF(_t128_ser_calls == 1 &&
                                    asp_s->requests[1].subtree == NULL &&
                                    asp_s->requests[1].status ==
                                        ser_cases[sci].exp_r1_err &&
                                    hv_rc == ser_cases[sci].exp_hv_rc,
                                    ("serialize skips invalidated sibling "
                                     "(%s calls=%d r1=%d hv=%d)",
                                     ser_cases[sci].label, _t128_ser_calls,
                                     asp_s->requests[1].status, hv_rc));
                            } else {
                                OK(0, "allocated serialize test treecache");
                            }
                        } else {
                            OK(0, "setup serialize sibling invalidation test");
                        }
                        free_agent_snmp_session(asp_s);
                        unregister_mib(
                            NETSNMP_REMOVE_CONST(oid *, _t128_ser_r1),
                            OID_LENGTH(_t128_ser_r1));
                        unregister_mib(
                            NETSNMP_REMOVE_CONST(oid *, _t128_ser_r2),
                            OID_LENGTH(_t128_ser_r2));
                    }

                    /*
                     * Direct serialize handler MODE_SET_FREE early error keeps
                     * first_err clear and returns child ret, preserving r1.
                     */
                    {
                        netsnmp_handler_registration *reg_df1, *reg_df2;
                        netsnmp_mib_handler *ser_dfh;
                        netsnmp_subtree *tp_df1, *tp_df2;
                        netsnmp_agent_session *asp_df;

                        reg_df1 = netsnmp_create_handler_registration(
                            "t128_sdf1", _t128_ser_handler, _t128_ser_r1,
                            OID_LENGTH(_t128_ser_r1), HANDLER_CAN_RWRITE);
                        reg_df2 = netsnmp_create_handler_registration(
                            "t128_sdf2", _t128_ser_handler, _t128_ser_r2,
                            OID_LENGTH(_t128_ser_r2), HANDLER_CAN_RWRITE);
                        ser_dfh = netsnmp_get_serialize_handler();
                        if (reg_df1 && ser_dfh) {
                            reg_df1->global_cacheid = 9991;
                            netsnmp_inject_handler(reg_df1, ser_dfh);
                            ser_dfh = NULL;
                        }
                        if (ser_dfh)
                            netsnmp_handler_free(ser_dfh);
                        if (reg_df2)
                            reg_df2->global_cacheid = 9991;
                        if (reg_df1)
                            netsnmp_register_handler(reg_df1);
                        if (reg_df2)
                            netsnmp_register_handler(reg_df2);
                        tp_df1 = netsnmp_subtree_find(
                            _t128_ser_r1, OID_LENGTH(_t128_ser_r1), NULL, "");
                        tp_df2 = netsnmp_subtree_find(
                            _t128_ser_r2, OID_LENGTH(_t128_ser_r2), NULL, "");
                        asp_df = _t128_init_delegated_batch(
                            s_v1, OID_LENGTH(s_v1), s_v2, OID_LENGTH(s_v2),
                            MODE_SET_FREE, 9251);
                        if (asp_df && tp_df1 && tp_df2) {
                            int ch_rc;

                            asp_df->requests[0].subtree = tp_df1;
                            asp_df->requests[1].subtree = tp_df2;
                            asp_df->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_df->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_df->requests[1].status = SNMP_ERR_WRONGTYPE;
                            asp_df->status = SNMP_ERR_WRONGTYPE;
                            asp_df->index = 2;
                            asp_df->mode = MODE_SET_FREE;
                            asp_df->reqinfo->mode = MODE_SET_FREE;
                            _t128_ser_calls = 0;
                            _t128_ser_req0_ret = SNMP_ERR_GENERR;
                            _t128_ser_unreg_mode = MODE_SET_FREE;
                            ch_rc = netsnmp_call_handlers(
                                reg_df1, asp_df->reqinfo, asp_df->requests);
                            _t128_ser_unreg_mode = -1;
                            OK(_t128_ser_calls == 1 &&
                               asp_df->requests[1].subtree == NULL &&
                               asp_df->requests[1].status ==
                                   SNMP_ERR_WRONGTYPE &&
                               ch_rc == SNMP_ERR_GENERR,
                               "serialize direct FREE early error returns "
                               "child ret");
                        } else {
                            OK(0, "setup direct serialize FREE early test");
                        }
                        free_agent_snmp_session(asp_df);
                        unregister_mib(
                            NETSNMP_REMOVE_CONST(oid *, _t128_ser_r1),
                            OID_LENGTH(_t128_ser_r1));
                        unregister_mib(
                            NETSNMP_REMOVE_CONST(oid *, _t128_ser_r2),
                            OID_LENGTH(_t128_ser_r2));
                    }
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 4j. MODE_SET_FREE handler errors, delegated completion, and
                 *     subagent session close preserve prior RESERVE1/RESERVE2
                 *     asp->status and asp->index.
                 */
                {
                    netsnmp_handler_registration *reg98fa, *reg98fb;
                    netsnmp_subtree *tp98fa, *tp98fb;
                    netsnmp_agent_session *asp_f;
                    netsnmp_session sess_f;

                    reg98fa = netsnmp_create_handler_registration(
                        "t128_98fa", _t128_fail_free_handler, r98g,
                        OID_LENGTH(r98g), HANDLER_CAN_RWRITE);
                    reg98fb = netsnmp_create_handler_registration(
                        "t128_98fb", _t128_gc_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98fa);
                    netsnmp_register_handler(reg98fb);
                    tp98fa = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                  NULL, "");
                    tp98fb = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                  NULL, "");
                    asp_f = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9250);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int hv_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_WRONGVALUE;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 2;
                            _t128_gc_calls = 0;
                            hv_rc = handle_var_requests(asp_f);
                            OK(hv_rc == SNMP_ERR_WRONGVALUE &&
                               asp_f->status == SNMP_ERR_WRONGVALUE &&
                               asp_f->index == 2 &&
                               _t128_gc_calls == 1,
                               "MODE_SET_FREE handler error preserves prior "
                               "RESERVE error and index");
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp_f);

                    /* Delegated MODE_SET_FREE completion + session close. */
                    memset(&sess_f, 0, sizeof(sess_f));
                    if (tp98fa)
                        tp98fa->session = &sess_f;
                    asp_f = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9251);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_NOERROR;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_WRONGVALUE;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 2;

                            _t128_watch_status = -1;
                            _t128_watch_index = -1;
                            _t128_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t128_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t128_free_sess_cb, NULL,
                                                     0);
                            _t128_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t128_watch_status == SNMP_ERR_WRONGVALUE &&
                               _t128_watch_index == 2,
                               "MODE_SET_FREE session close and delegated "
                               "completion preserve prior RESERVE error");
                            asp_f = NULL;
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp_f);

                    /*
                     * Closing a delegated request whose own request->status
                     * is already WRONGVALUE preserves WRONGVALUE on
                     * MODE_SET_FREE, while superseding it with UNDOFAILED on
                     * MODE_SET_UNDO; MODE_SET_FREE with no prior error still
                     * reports handler failure.
                     */
                    asp_f = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9252);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_NOERROR;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 1;

                            _t128_watch_status = -1;
                            _t128_watch_index = -1;
                            _t128_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t128_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t128_free_sess_cb, NULL,
                                                     0);
                            _t128_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t128_watch_status == SNMP_ERR_WRONGVALUE &&
                               _t128_watch_index == 1,
                               "MODE_SET_FREE session close preserves closing "
                               "request's own WRONGVALUE");
                            asp_f = NULL;
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp_f);

                    asp_f = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_UNDO, 9253);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_NOERROR;
                            asp_f->mode = MODE_SET_UNDO;
                            asp_f->reqinfo->mode = MODE_SET_UNDO;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 1;

                            _t128_watch_status = -1;
                            _t128_watch_index = -1;
                            _t128_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t128_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t128_free_sess_cb, NULL,
                                                     0);
                            _t128_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t128_watch_status == SNMP_ERR_UNDOFAILED &&
                               _t128_watch_index == 1,
                               "MODE_SET_UNDO session close supersedes "
                               "closing request's WRONGVALUE with UNDOFAILED");
                            asp_f = NULL;
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp_f);

                    asp_f = _t128_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9254);
                    if (asp_f && tp98fa && tp98fb) {
                        netsnmp_remove_from_delegated(asp_f);
                        asp_f->next = NULL;
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int hv_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_NOERROR;
                            asp_f->index = 0;
                            hv_rc = handle_var_requests(asp_f);
                            OK(hv_rc == SNMP_ERR_GENERR &&
                               asp_f->status == SNMP_ERR_GENERR &&
                               asp_f->index == 1,
                               "MODE_SET_FREE without prior error still "
                               "reports handler failure");
                        } else {
                            OK(0, "setup failed");
                        }
                    } else {
                        OK(0, "setup failed");
                    }
                    free_agent_snmp_session(asp_f);
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                   OID_LENGTH(r98g));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                /*
                 * 4k. netsnmp_callback_hook_build() frees pre-allocated empty
                 *     securityName / community buffers before populating
                 *     session defaults.
                 */
                {
                    static char cb_user[] = "cbuser";
#ifndef NETSNMP_DISABLE_SNMPV2C
                    static u_char cb_comm[] = "cbcomm";
#endif
                    netsnmp_session cb_sess;
                    netsnmp_pdu *cb_pdu;
                    u_char ptk[4];
                    size_t ptk_len;
                    int hook_rc;

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_3;
                    cb_sess.securityName = cb_user;
                    cb_sess.securityNameLen = 6;
                    cb_sess.securityModel = SNMP_SEC_MODEL_USM;
                    cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_3;
                        cb_pdu->securityName = strdup("");
                        cb_pdu->securityNameLen = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == 1 && cb_pdu->securityName != NULL &&
                           cb_pdu->securityNameLen == 6 &&
                           memcmp(cb_pdu->securityName, "cbuser", 6) == 0,
                           "callback_hook_build replaces empty securityName "
                           "without leak");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv3 callback_hook_build PDU");
                    }

                    /*
                     * SNMP_DEFAULT_SECMODEL on both session and PDU with NULL
                     * NETSNMP_DS_LIB_SECMODEL must resolve safely to USM.
                     */
                    {
                        const char *orig_sm = netsnmp_ds_get_string(
                            NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_SECMODEL);
                        char *saved_sm = orig_sm ? strdup(orig_sm) : NULL;

                        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                              NETSNMP_DS_LIB_SECMODEL, NULL);
                        memset(&cb_sess, 0, sizeof(cb_sess));
                        cb_sess.version = SNMP_VERSION_3;
                        cb_sess.securityModel = SNMP_DEFAULT_SECMODEL;
                        cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        cb_sess.securityName = cb_user;
                        cb_sess.securityNameLen = 6;
                        cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                        if (cb_pdu) {
                            cb_pdu->version = SNMP_VERSION_3;
                            cb_pdu->securityModel = SNMP_DEFAULT_SECMODEL;
                            ptk_len = sizeof(ptk);
                            hook_rc = netsnmp_callback_hook_build(
                                &cb_sess, cb_pdu, ptk, &ptk_len);
                            OKF(hook_rc == 1 &&
                                cb_pdu->securityModel == SNMP_SEC_MODEL_USM &&
                                cb_pdu->securityName != NULL &&
                                cb_pdu->securityNameLen == 6 &&
                                memcmp(cb_pdu->securityName, "cbuser", 6) == 0,
                                ("callback_hook_build resolves "
                                 "SNMP_DEFAULT_SECMODEL with NULL "
                                 "defSecurityModel (rc=%d sm=%d)",
                                 hook_rc, cb_pdu->securityModel));
                            snmp_free_pdu(cb_pdu);
                        } else {
                            OK(0,
                               "allocated NULL defSecurityModel cb_pdu");
                        }
                        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                              NETSNMP_DS_LIB_SECMODEL,
                                              saved_sm);
                        free(saved_sm);
                    }

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_3;
                    cb_sess.securityModel = SNMP_SEC_MODEL_USM;
                    cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_3;
                        cb_pdu->securityModel = -1;
                        cb_pdu->securityName = NULL;
                        cb_pdu->securityNameLen = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OKF(hook_rc == -1 &&
                            cb_sess.s_snmp_errno == SNMPERR_BAD_SEC_NAME &&
                            cb_pdu->securityName == NULL,
                            ("callback_hook_build rejects NULL USM "
                             "securityName (rc=%d err=%d)",
                             hook_rc, cb_sess.s_snmp_errno));
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated USM NULL securityName PDU");
                    }

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_3;
                    cb_sess.securityModel = SNMP_SEC_MODEL_TSM;
                    cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_3;
                        cb_pdu->securityModel = -1;
                        cb_pdu->securityName = NULL;
                        cb_pdu->securityNameLen = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OKF(hook_rc == 1 && cb_pdu->securityName != NULL &&
                            cb_pdu->securityName[0] == '\0' &&
                            cb_pdu->securityNameLen == 0,
                            ("callback_hook_build allows NULL TSM securityName "
                             "(rc=%d)", hook_rc));
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated TSM NULL securityName PDU");
                    }

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_3;
                    cb_sess.securityModel = SNMP_SEC_MODEL_USM;
                    cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_3;
                        cb_pdu->securityModel = -1;
                        cb_pdu->securityName = strdup("");
                        cb_pdu->securityNameLen = 0;
                        ptk_len = sizeof(ptk);
                        if (cb_pdu->securityName) {
                            hook_rc = netsnmp_callback_hook_build(&cb_sess,
                                                                  cb_pdu, ptk,
                                                                  &ptk_len);
                            OKF(hook_rc == 1 && cb_pdu->securityName != NULL &&
                                cb_pdu->securityName[0] == '\0' &&
                                cb_pdu->securityNameLen == 0,
                                ("callback_hook_build preserves USM probe "
                                 "empty securityName (rc=%d)", hook_rc));
                        } else {
                            OK(0, "allocated USM probe securityName string");
                        }
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated USM probe securityName PDU");
                    }

#ifndef NETSNMP_DISABLE_SNMPV2C
                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_2c;
                    cb_sess.community = cb_comm;
                    cb_sess.community_len = 6;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_2c;
                        cb_pdu->community = (u_char *)strdup("");
                        cb_pdu->community_len = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == 1 && cb_pdu->community != NULL &&
                           cb_pdu->community_len == 6 &&
                           memcmp(cb_pdu->community, "cbcomm", 6) == 0,
                           "callback_hook_build replaces empty community "
                           "without leak");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv2c callback_hook_build PDU");
                    }

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_2c;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_2c;
                        cb_pdu->community = (u_char *)strdup("");
                        cb_pdu->community_len = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == -1 &&
                           cb_sess.s_snmp_errno == SNMPERR_BAD_COMMUNITY &&
                           cb_pdu->community != NULL &&
                           cb_pdu->community_len == 0,
                           "callback_hook_build rejects empty session "
                           "community cleanly");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv2c bad-community PDU");
                    }
#endif /* !NETSNMP_DISABLE_SNMPV2C */

                    /*
                     * Calling netsnmp_callback_close() twice must be
                     * idempotent and leave descriptors/sock invalidated.
                     */
                    {
                        netsnmp_transport *cb_tr =
                            netsnmp_callback_transport(0);
                        int rc1, rc2;

                        if (cb_tr) {
                            rc1 = cb_tr->f_close(cb_tr);
                            rc2 = cb_tr->f_close(cb_tr);
                            OKF(rc1 == 0 && rc2 == 0 &&
                                cb_tr->sock == NETSNMP_INVALID_SOCKET,
                                ("netsnmp_callback_close is idempotent "
                                 "(rc1=%d rc2=%d)", rc1, rc2));
                            netsnmp_transport_free(cb_tr);
                        } else {
                            OK(0, "created callback transport for close test");
                        }
                    }
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */
            }
        }
    }

    /*
     * 4l. asn_build_sequence(), custom build hooks, snmpv3_packet_build(), and
     *     _build_initial_pdu_packet() truncate oversized GETBULK responses
     *     cleanly across SNMPv3 (reverse & forward, <= 1472 and > 1472), TSM,
     *     and SNMPv2c without 484-byte truncation, silent error masking, or
     *     spin.
     */
    {
        static const oid b_oid_base[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 40, 1 };
        char payload[600];
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        int orig_rev;

        orig_rev = netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_REVERSE_ENCODE);
#endif
        memset(payload, 'A', sizeof(payload));

        /*
         * 4l-0. asn_build_sequence() rejects lengths > 0xFFFF, and custom
         *       hook_build (> 0 return) / hook_realloc_build (< 0 return)
         *       behave cleanly when output exceeds msgMaxSize.
         */
        {
            u_char seq_buf[16];
            size_t seq_len = sizeof(seq_buf);
            u_char *seq_rc;
            netsnmp_session h_tmpl;
            netsnmp_transport *h_tr;
            struct session_list *h_slp;
            netsnmp_session *h_live;
            netsnmp_pdu *h_pdu;
            int b_rc;

            seq_rc = asn_build_sequence(seq_buf, &seq_len,
                                        ASN_SEQUENCE | ASN_CONSTRUCTOR,
                                        0x10000);
            OK(seq_rc == NULL,
               "asn_build_sequence rejects length exceeding 0xFFFF");

#if !defined(NETSNMP_DISABLE_SNMPV1) || !defined(NETSNMP_DISABLE_SNMPV2C)
            {
                u_char cs_buf[64];
                size_t cs_len = sizeof(cs_buf);
                u_char cs_comm[] = "public";
                size_t cs_clen = sizeof(cs_comm) - 1;
#ifndef NETSNMP_DISABLE_SNMPV2C
                long cs_ver = SNMP_VERSION_2c;
#else
                long cs_ver = SNMP_VERSION_1;
#endif
                u_char *cs_rc = snmp_comstr_build(cs_buf, &cs_len, cs_comm,
                                                  &cs_clen, &cs_ver, 70000);

                OK(cs_rc == NULL,
                   "snmp_comstr_build returns NULL when messagelen > 0xFFFF");

                {
                    u_char cs_big[512];
                    u_char cs_long[260];
                    size_t cs_blen = sizeof(cs_big);
                    size_t cs_lclen = sizeof(cs_long);
                    u_char *cs_end;

                    memset(cs_long, 'c', sizeof(cs_long));
                    cs_end = snmp_comstr_build(cs_big, &cs_blen, cs_long,
                                               &cs_lclen, &cs_ver, 0);
                    if (cs_end) {
                        size_t parse_len = (size_t)(cs_end - cs_big);
                        u_char parsed[300];
                        size_t parsed_len = sizeof(parsed);
                        long parsed_ver = -1;
                        u_char *p;

                        p = snmp_comstr_parse(cs_big, &parse_len, parsed,
                                              &parsed_len, &parsed_ver);
                        OKF(p == cs_end && parse_len == 0 &&
                            parsed_ver == cs_ver &&
                            parsed_len == sizeof(cs_long) &&
                            memcmp(parsed, cs_long, sizeof(cs_long)) == 0,
                            ("snmp_comstr_build preserves >=256 community "
                             "length (msg=%lu slen=%lu)",
                             (unsigned long)(cs_end - cs_big),
                             (unsigned long)parsed_len));
                    } else {
                        OK(0,
                           "snmp_comstr_build built >=256 community string");
                    }
                }
            }
#endif

            /*
             * Verify forward-mode snmp_pdu_build() (VarBindList > 0xFFFF and
             * PDU > 0xFFFF with VarBindList <= 0xFFFF) and _snmp_build()
             * (message > 0xFFFF with snmp_pdu_build() succeeding) reject >
             * 0xFFFF SEQUENCE lengths instead of truncating.
             */
            {
                static const oid sb_oid[] = { 1, 3, 6, 1, 99, 1, 0 };
                u_char *sb_buf = calloc(1, 67000);
                u_char *chunk = calloc(1, 33000);

                if (sb_buf && chunk) {
                    netsnmp_pdu *sp_pdu;
                    size_t out_len;
                    u_char *rcp;

                    memset(chunk, 'z', 33000);
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    sp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (sp_pdu) {
                        sp_pdu->reqid = 1;
                        sp_pdu->errstat = 0;
                        sp_pdu->errindex = 0;
                        snmp_pdu_add_variable(sp_pdu, sb_oid,
                                              OID_LENGTH(sb_oid),
                                              ASN_OCTET_STR, chunk, 32760);
                        snmp_pdu_add_variable(sp_pdu, sb_oid,
                                              OID_LENGTH(sb_oid),
                                              ASN_OCTET_STR, chunk, 32760);
                        out_len = 67000;
                        rcp = snmp_pdu_build(sp_pdu, sb_buf, &out_len);
                        OK(rcp == NULL,
                           "snmp_pdu_build rejects VarBindList > 0xFFFF");
                        snmp_free_pdu(sp_pdu);
                    } else {
                        OK(0, "allocated VarBindList overflow PDU");
                    }

                    sp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (sp_pdu) {
                        sp_pdu->reqid = 1;
                        sp_pdu->errstat = 0;
                        sp_pdu->errindex = 0;
                        snmp_pdu_add_variable(sp_pdu, sb_oid,
                                              OID_LENGTH(sb_oid),
                                              ASN_OCTET_STR, chunk, 32750);
                        snmp_pdu_add_variable(sp_pdu, sb_oid,
                                              OID_LENGTH(sb_oid),
                                              ASN_OCTET_STR, chunk, 32748);
                        out_len = 67000;
                        rcp = snmp_pdu_build(sp_pdu, sb_buf, &out_len);
                        OK(rcp == NULL,
                           "snmp_pdu_build rejects PDU > 0xFFFF when "
                           "VarBindList <= 0xFFFF");
                        snmp_free_pdu(sp_pdu);
                    } else {
                        OK(0, "allocated PDU sequence overflow PDU");
                    }

#if !defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1)
                    {
                        netsnmp_session sb_sess;
                        u_char sb_comm[] = "public";
                        size_t sb_off = 0;
                        int sb_rc;

                        snmp_sess_init(&sb_sess);
#ifndef NETSNMP_DISABLE_SNMPV2C
                        sb_sess.version = SNMP_VERSION_2c;
#else
                        sb_sess.version = SNMP_VERSION_1;
#endif
                        sb_sess.community = sb_comm;
                        sb_sess.community_len = sizeof(sb_comm) - 1;
                        sp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (sp_pdu) {
                            sp_pdu->version = sb_sess.version;
                            sp_pdu->reqid = 1;
                            sp_pdu->errstat = 0;
                            sp_pdu->errindex = 0;
                            snmp_pdu_add_variable(sp_pdu, sb_oid,
                                                  OID_LENGTH(sb_oid),
                                                  ASN_OCTET_STR, chunk, 32750);
                            snmp_pdu_add_variable(sp_pdu, sb_oid,
                                                  OID_LENGTH(sb_oid),
                                                  ASN_OCTET_STR, chunk, 32735);
                            out_len = 67000;
                            rcp = snmp_pdu_build(sp_pdu, sb_buf, &out_len);
                            out_len = 67000;
                            sb_rc = snmp_build(&sb_buf, &out_len, &sb_off,
                                               &sb_sess, sp_pdu);
                            OKF(rcp != NULL && sb_rc == -1,
                                ("_snmp_build rejects msg > 0xFFFF when "
                                 "snmp_pdu_build succeeds (pdu_ok=%d rc=%d)",
                                 rcp != NULL, sb_rc));
                            snmp_free_pdu(sp_pdu);
                        } else {
                            OK(0, "allocated _snmp_build overflow PDU");
                        }
                    }
#endif
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE,
                                           orig_rev);
#endif
                } else {
                    OK(0, "allocated >0xFFFF PDU build test buffers");
                }
                free(sb_buf);
                free(chunk);
            }

            /*
             * snmp_build() / snmpv3_build() with SNMP_DEFAULT_SECMODEL on both
             * session and PDU when NETSNMP_DS_LIB_SECMODEL is NULL must not
             * dereference NULL in se_find_value_in_slist().
             */
            {
                static u_char v3s_eng[] = {
                    0x80, 0x00, 0x1f, 0x88, 0x80, 0x01
                };
                static char v3s_user[] = "t128nullsm";
                const char *orig_sm = netsnmp_ds_get_string(
                    NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_SECMODEL);
                char *saved_sm = orig_sm ? strdup(orig_sm) : NULL;
                netsnmp_session sb_sess;
                netsnmp_pdu *sb_pdu;
                u_char *sb_pkt = calloc(1, 512);
                size_t sb_plen = 512, sb_off = 0;
                int sb_rc;

                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_SECMODEL, NULL);
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                snmp_sess_init(&sb_sess);
                sb_sess.version = SNMP_VERSION_3;
                sb_sess.securityModel = SNMP_DEFAULT_SECMODEL;
                sb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                sb_sess.securityName = v3s_user;
                sb_sess.securityNameLen = strlen(v3s_user);
                sb_sess.contextName = NETSNMP_REMOVE_CONST(char *, "");
                sb_sess.contextNameLen = 0;
                sb_sess.securityEngineID = v3s_eng;
                sb_sess.securityEngineIDLen = sizeof(v3s_eng);
                sb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                if (sb_pdu && sb_pkt) {
                    sb_pdu->version = SNMP_VERSION_3;
                    sb_pdu->securityModel = SNMP_DEFAULT_SECMODEL;
                    snmp_add_null_var(sb_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    sb_rc = snmp_build(&sb_pkt, &sb_plen, &sb_off, &sb_sess,
                                       sb_pdu);
#ifdef NETSNMP_SECMOD_USM
                    OKF(sb_rc == 0 &&
                        sb_pdu->securityModel == SNMP_SEC_MODEL_USM &&
                        sb_plen > 0,
                        ("snmpv3_build resolves SNMP_DEFAULT_SECMODEL with "
                         "NULL defSecurityModel (rc=%d sm=%d len=%"
                         NETSNMP_PRIz "u)",
                         sb_rc, sb_pdu->securityModel, sb_plen));
#else
                    OKF(sb_rc == -1 &&
                        sb_pdu->securityModel == SNMP_SEC_MODEL_USM,
                        ("snmpv3_build safely handles NULL defSecurityModel "
                         "without USM (rc=%d sm=%d)",
                         sb_rc, sb_pdu->securityModel));
#endif
                } else {
                    OK(0, "allocated snmpv3_build NULL defSecurityModel test");
                }
                snmp_free_pdu(sb_pdu);
                free(sb_pkt);
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, orig_rev);
#endif
                netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                      NETSNMP_DS_LIB_SECMODEL, saved_sm);
                free(saved_sm);
            }

            /*
             * snmpv3_build() checks resolved pdu->securityModel rather than
             * session->securityModel for the empty-securityName TSM fallback.
             */
            {
                static u_char v3t_eng[] = {
                    0x80, 0x00, 0x1f, 0x88, 0x80, 0x01
                };
                int orig_tsm_prefix = netsnmp_ds_get_boolean(
                    NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_TSM_USE_PREFIX);
                netsnmp_session sb_sess;
                netsnmp_pdu *sb_pdu;
                u_char *sb_pkt = calloc(1, 512);
                size_t sb_plen = 512, sb_off = 0;
                int sb_rc;

                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_TSM_USE_PREFIX, 0);
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                snmp_sess_init(&sb_sess);
                sb_sess.version = SNMP_VERSION_3;
                sb_sess.securityModel = SNMP_SEC_MODEL_TSM;
                sb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                sb_sess.contextName = NETSNMP_REMOVE_CONST(char *, "");
                sb_sess.contextNameLen = 0;
                sb_sess.securityEngineID = v3t_eng;
                sb_sess.securityEngineIDLen = sizeof(v3t_eng);
                sb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                if (sb_pdu && sb_pkt) {
                    sb_pdu->version = SNMP_VERSION_3;
                    sb_pdu->securityModel = SNMP_SEC_MODEL_USM;
                    snmp_add_null_var(sb_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    sb_rc = snmp_build(&sb_pkt, &sb_plen, &sb_off, &sb_sess,
                                       sb_pdu);
                    OKF(sb_rc == -1 &&
                        sb_sess.s_snmp_errno == SNMPERR_BAD_SEC_NAME,
                        ("snmpv3_build rejects TSM session sending empty "
                         "securityName USM PDU (rc=%d err=%d)",
                         sb_rc, sb_sess.s_snmp_errno));
                } else {
                    OK(0, "allocated snmpv3_build negative TSM fallback test");
                }
                snmp_free_pdu(sb_pdu);
                free(sb_pkt);

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                if (find_sec_mod(NETSNMP_TSM_SECURITY_MODEL) != NULL) {
                    static const int sess_models[2] = {
                        SNMP_DEFAULT_SECMODEL, SNMP_SEC_MODEL_USM
                    };
                    size_t ti;

                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 1);
                    for (ti = 0; ti < 2; ti++) {
                        snmp_sess_init(&sb_sess);
                        sb_sess.version = SNMP_VERSION_3;
                        sb_sess.securityModel = sess_models[ti];
                        sb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        sb_sess.contextName = NETSNMP_REMOVE_CONST(char *, "");
                        sb_sess.contextNameLen = 0;
                        sb_sess.securityEngineID = v3t_eng;
                        sb_sess.securityEngineIDLen = sizeof(v3t_eng);
                        sb_pkt = calloc(1, 512);
                        sb_plen = 512;
                        sb_off = 0;
                        sb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                        if (sb_pdu && sb_pkt) {
                            sb_pdu->version = SNMP_VERSION_3;
                            sb_pdu->securityModel = SNMP_SEC_MODEL_TSM;
                            snmp_add_null_var(sb_pdu, b_oid_base,
                                              OID_LENGTH(b_oid_base));
                            sb_rc = snmp_build(&sb_pkt, &sb_plen, &sb_off,
                                               &sb_sess, sb_pdu);
                            OKF(sb_rc == 0 && sb_off > 0,
                                ("snmpv3_build allows empty securityName "
                                 "for pdu->securityModel=TSM (sm=%d rc=%d "
                                 "len=%lu)",
                                 sess_models[ti], sb_rc,
                                 (unsigned long)sb_off));
                        } else {
                            OK(0, "allocated snmpv3_build TSM fallback test");
                        }
                        SNMP_FREE(sb_sess.securityName);
                        snmp_free_pdu(sb_pdu);
                        free(sb_pkt);
                    }
                }
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE,
                                       orig_rev);
#endif
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_TSM_USE_PREFIX,
                                       orig_tsm_prefix);
            }

            h_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (h_tr) {
                h_tr->sock = NETSNMP_INVALID_SOCKET;
                h_tr->msgMaxSize = 65507;
                h_tr->f_send = _t128_cap_send;
                h_tr->f_close = _t128_cap_close;
            }
            snmp_sess_init(&h_tmpl);
            h_tmpl.version = SNMP_VERSION_3;
            h_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
            h_tmpl.sndMsgMaxSize = 65507;
            h_slp = h_tr ? snmp_sess_add_ex(&h_tmpl, h_tr, NULL, NULL, NULL,
                                            _t128_pos_hook_build, NULL, NULL,
                                            NULL) : NULL;
            h_live = h_slp ? snmp_sess_session(h_slp) : NULL;
            h_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (h_slp && h_live && h_pdu) {
                h_pdu->version = SNMP_VERSION_3;
                h_pdu->msgMaxSize = 200;
                snmp_add_null_var(h_pdu, b_oid_base, OID_LENGTH(b_oid_base));
                b_rc = _build_initial_pdu_packet(h_slp, h_pdu, 1);
                OKF(b_rc == SNMPERR_GENERR &&
                    h_live->s_snmp_errno == SNMPERR_TOO_LONG,
                    ("hook_build >0 return with len > msgMaxSize yields "
                     "SNMPERR_TOO_LONG (rc=%d err=%d)",
                     b_rc, h_live->s_snmp_errno));
                if (b_rc == SNMPERR_SUCCESS &&
                    snmp_sess_send(h_slp, h_pdu) != 0)
                    h_pdu = NULL;
            } else {
                OK(0, "setup hook_build positive return test");
            }
            if (h_pdu)
                snmp_free_pdu(h_pdu);
            if (h_slp)
                snmp_sess_close(h_slp);

            h_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (h_tr) {
                h_tr->sock = NETSNMP_INVALID_SOCKET;
                h_tr->msgMaxSize = 65507;
                h_tr->f_send = _t128_cap_send;
                h_tr->f_close = _t128_cap_close;
            }
            h_slp = h_tr ? snmp_sess_add_ex(&h_tmpl, h_tr, NULL, NULL, NULL,
                                            NULL, _t128_err_hook_rbuild, NULL,
                                            NULL) : NULL;
            h_live = h_slp ? snmp_sess_session(h_slp) : NULL;
            h_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (h_slp && h_live && h_pdu) {
                h_pdu->version = SNMP_VERSION_3;
                h_pdu->msgMaxSize = 600;
                snmp_add_null_var(h_pdu, b_oid_base, OID_LENGTH(b_oid_base));
                b_rc = _build_initial_pdu_packet(h_slp, h_pdu, 1);
                OKF(b_rc == SNMPERR_GENERR &&
                    h_live->s_snmp_errno == SNMPERR_GENERR,
                    ("hook_realloc_build error clears out_len > msgMaxSize "
                     "(rc=%d err=%d)", b_rc, h_live->s_snmp_errno));
            } else {
                OK(0, "setup hook_realloc_build error test");
            }
            if (h_pdu)
                snmp_free_pdu(h_pdu);
            if (h_slp)
                snmp_sess_close(h_slp);

            /*
             * snmp_async_send() whose error callback calls snmp_close() must
             * not UAF slp->session->s_snmp_errno in snmp_sess_async_send_cp().
             */
            {
                netsnmp_transport *c_tr;
                netsnmp_session *c_ss;
                netsnmp_pdu *c_pdu;
                int c_fired = 0, c_rc;

                c_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (c_tr) {
                    c_tr->sock = NETSNMP_INVALID_SOCKET;
                    c_tr->msgMaxSize = 65507;
                    c_tr->f_send = _t128_cap_send;
                    c_tr->f_close = _t128_cap_close;
                }
                c_ss = c_tr ? snmp_add_full(&h_tmpl, c_tr, NULL, NULL, NULL,
                                            NULL, _t128_err_hook_rbuild, NULL,
                                            NULL) : NULL;
                c_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (c_ss && c_pdu) {
                    c_pdu->version = SNMP_VERSION_3;
                    c_pdu->msgMaxSize = 600;
                    snmp_add_null_var(c_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    _t128_close_cb_op = -1;
                    c_rc = snmp_async_send(c_ss, c_pdu, _t128_close_on_err_cb,
                                           &c_fired);
                    if (c_rc == 0)
                        snmp_free_pdu(c_pdu);
                    OKF(c_rc == 0 && c_fired == 1 &&
                        _t128_close_cb_op == NETSNMP_CALLBACK_OP_SEND_FAILED &&
                        snmp_sess_pointer(c_ss) == NULL,
                        ("snmp_async_send handles snmp_close() inside error "
                         "callback without UAF (rc=%d fired=%d op=%d)",
                         c_rc, c_fired, _t128_close_cb_op));
                    if (snmp_sess_pointer(c_ss) != NULL)
                        snmp_close(c_ss);
                } else {
                    if (c_pdu)
                        snmp_free_pdu(c_pdu);
                    if (c_ss)
                        snmp_close(c_ss);
                    OK(0, "setup snmp_async_send close-in-callback test");
                }
            }

            /*
             * snmp_build_var_op() writes the full encoded varbind length (not
             * the 4-byte header length) into the ASN.1 SEQUENCE header.
             */
            {
                u_char vb_buf[64];
                size_t vb_len = sizeof(vb_buf);
                long vb_val = 42;
                u_char *vb_end;
                size_t encoded_len;
                oid parsed_oid[MAX_OID_LEN];
                size_t parsed_oid_len = MAX_OID_LEN;
                u_char parsed_type = 0;
                size_t parsed_val_len = 0;
                u_char *val_p, *parsed_val = NULL;
                size_t parse_rem, vb_oid_len = OID_LENGTH(b_oid_base);
                long decoded_val = 0;

                vb_end = snmp_build_var_op(vb_buf,
                                           NETSNMP_REMOVE_CONST(oid *,
                                                                b_oid_base),
                                           &vb_oid_len,
                                           ASN_INTEGER,
                                           sizeof(vb_val), &vb_val,
                                           &vb_len);
                encoded_len = vb_end ? (size_t)(vb_end - vb_buf) : 0;
                parse_rem = encoded_len;
                val_p = vb_end ? snmp_parse_var_op(vb_buf, parsed_oid,
                                                   &parsed_oid_len,
                                                   &parsed_type,
                                                   &parsed_val_len,
                                                   &parsed_val,
                                                   &parse_rem) : NULL;
                if (val_p && parsed_val && val_p >= parsed_val &&
                    parsed_type == ASN_INTEGER) {
                    size_t vlen = (size_t)(val_p - parsed_val);

                    if (asn_parse_int(parsed_val, &vlen, &parsed_type,
                                      &decoded_val,
                                      sizeof(decoded_val)) == NULL)
                        decoded_val = -1;
                }
                OKF(vb_end != NULL && encoded_len > 4 && val_p != NULL &&
                    parse_rem == 0 && parsed_type == ASN_INTEGER &&
                    decoded_val == 42 &&
                    parsed_oid_len == OID_LENGTH(b_oid_base) &&
                    snmp_oid_compare(parsed_oid, parsed_oid_len, b_oid_base,
                                     OID_LENGTH(b_oid_base)) == 0,
                    ("snmp_build_var_op writes valid SEQUENCE length "
                     "(len=%lu rem=%lu type=%u val=%ld)",
                     (unsigned long)encoded_len, (unsigned long)parse_rem,
                     (unsigned)parsed_type, decoded_val));
            }

            /*
             * _sess_async_send() must fail with SNMPERR_BAD_SESSION and skip
             * f_send() when the session becomes close_deferred during build,
             * and snmpv3_engineID_probe() must set SNMPERR_BAD_SESSION when
             * close_deferred is already pending with s_snmp_errno == SUCCESS.
             */
            {
                netsnmp_transport *pb_tr;
                netsnmp_session *pb_ss;
                struct session_list *pb_slp;
                netsnmp_pdu *pb_pdu;
                int pb_rc;

                pb_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (pb_tr) {
                    pb_tr->sock = NETSNMP_INVALID_SOCKET;
                    pb_tr->msgMaxSize = 65507;
                    pb_tr->f_send = _t128_cap_send;
                    pb_tr->f_close = _t128_cap_close;
                }
                pb_ss = pb_tr ? snmp_add_full(&h_tmpl, pb_tr, NULL, NULL, NULL,
                                              _t128_post_build_close_hook, NULL,
                                              NULL, NULL) : NULL;
                pb_slp = pb_ss ? snmp_sess_pointer(pb_ss) : NULL;
                pb_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pb_slp && pb_pdu) {
                    pb_pdu->version = SNMP_VERSION_3;
                    pb_pdu->msgMaxSize = 600;
                    snmp_add_null_var(pb_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    _t128_cap_send_calls = 0;
                    _netsnmp_sess_pin_read_depth(pb_slp, NULL);
                    pb_rc = snmp_sess_async_send_cp(pb_slp, pb_pdu, NULL, NULL,
                                                    0);
                    if (pb_rc == 0)
                        snmp_free_pdu(pb_pdu);
                    OKF(pb_rc == 0 && _t128_cap_send_calls == 0 &&
                        pb_ss->s_snmp_errno == SNMPERR_BAD_SESSION,
                        ("_sess_async_send rejects post-build close_deferred "
                         "(rc=%d sends=%d err=%d)",
                         pb_rc, _t128_cap_send_calls, pb_ss->s_snmp_errno));
                    _netsnmp_sess_unpin_read_depth(pb_slp, NULL);
                    if (snmp_sess_pointer(pb_ss) != NULL)
                        snmp_close(pb_ss);
                } else {
                    if (pb_pdu)
                        snmp_free_pdu(pb_pdu);
                    if (pb_ss)
                        snmp_close(pb_ss);
                    OK(0, "setup post-build close_deferred send test");
                }
            }
#ifdef NETSNMP_SECMOD_USM
            {
                netsnmp_transport *ep_tr;
                netsnmp_session ep_tmpl, *ep_ss;
                struct session_list *ep_slp;
                int ep_rc;

                ep_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (ep_tr) {
                    ep_tr->sock = NETSNMP_INVALID_SOCKET;
                    ep_tr->msgMaxSize = 65507;
                    ep_tr->f_send = _t128_cap_send;
                    ep_tr->f_close = _t128_cap_close;
                }
                snmp_sess_init(&ep_tmpl);
                ep_tmpl.version = SNMP_VERSION_3;
                ep_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                ep_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                ep_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                ep_ss = ep_tr ? snmp_add(&ep_tmpl, ep_tr, NULL, NULL) : NULL;
                ep_slp = ep_ss ? snmp_sess_pointer(ep_ss) : NULL;
                if (ep_slp) {
                    _netsnmp_sess_pin_read_depth(ep_slp, NULL);
                    snmp_close(ep_ss);
                    ep_ss->s_snmp_errno = SNMPERR_SUCCESS;
                    ep_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                    ep_rc = snmpv3_engineID_probe(ep_slp, ep_ss);
                    OKF(ep_rc == 0 &&
                        ep_ss->s_snmp_errno == SNMPERR_BAD_SESSION,
                        ("snmpv3_engineID_probe sets SNMPERR_BAD_SESSION on "
                         "close_deferred (rc=%d err=%d)",
                         ep_rc, ep_ss->s_snmp_errno));
                    _netsnmp_sess_unpin_read_depth(ep_slp, NULL);
                    if (snmp_sess_pointer(ep_ss) != NULL)
                        snmp_close(ep_ss);
                } else {
                    if (ep_ss)
                        snmp_close(ep_ss);
                    OK(0, "setup snmpv3_engineID_probe close_deferred test");
                }

                /* Unknown securityModel skips probe cleanly (sptr == NULL). */
                ep_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (ep_tr) {
                    ep_tr->sock = NETSNMP_INVALID_SOCKET;
                    ep_tr->msgMaxSize = 65507;
                    ep_tr->f_send = _t128_cap_send;
                    ep_tr->f_close = _t128_cap_close;
                }
                snmp_sess_init(&ep_tmpl);
                ep_tmpl.version = SNMP_VERSION_3;
                ep_tmpl.securityModel = 9999;
                ep_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                ep_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                ep_ss = ep_tr ? snmp_add(&ep_tmpl, ep_tr, NULL, NULL) : NULL;
                ep_slp = ep_ss ? snmp_sess_pointer(ep_ss) : NULL;
                if (ep_slp) {
                    ep_ss->flags &= ~SNMP_FLAGS_DONT_PROBE;
                    ep_rc = snmpv3_engineID_probe(ep_slp, ep_ss);
                    OKF(ep_rc == 0,
                        ("snmpv3_engineID_probe handles unknown secmod "
                         "(rc=%d)", ep_rc));
                    snmp_close(ep_ss);
                } else {
                    if (ep_tr)
                        netsnmp_transport_free(ep_tr);
                    OK(0, "setup snmpv3_engineID_probe unknown secmod test");
                }
            }
#endif /* NETSNMP_SECMOD_USM */

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
            /*
             * stream_closing (with close_deferred == 0) must abort both
             * in-callback and post-disconnect _sess_async_send() calls, and
             * probe_engineid() failures must set SNMPERR_BAD_SESSION on
             * stream close.
             */
            {
                netsnmp_transport *sc_l;
                struct sockaddr_in sc_sin;
                socklen_t sc_sinlen = sizeof(sc_sin);

                memset(&sc_sin, 0, sizeof(sc_sin));
                sc_l = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
                if (sc_l &&
                    getsockname(sc_l->sock, (struct sockaddr *)&sc_sin,
                                &sc_sinlen) == 0) {
                    char sc_dest[40];
                    netsnmp_transport *sc_tr;
                    netsnmp_session sc_tmpl, *sc_ss;
                    int sc_cfd, step, post_rc = -1, post_err = 0;

                    snprintf(sc_dest, sizeof(sc_dest), "tcp:127.0.0.1:%u",
                             (unsigned)ntohs(sc_sin.sin_port));
                    sc_tr = netsnmp_tdomain_transport(sc_dest, 0, "tcp");
                    sc_cfd = sc_tr ? _t128_accept_wait(sc_l, 1000000) : -1;
                    snmp_sess_init(&sc_tmpl);
#ifndef NETSNMP_DISABLE_SNMPV2C
                    sc_tmpl.version = SNMP_VERSION_2c;
                    sc_tmpl.community =
                        (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
                    sc_tmpl.community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
                    sc_tmpl.version = SNMP_VERSION_1;
                    sc_tmpl.community =
                        (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
                    sc_tmpl.community_len = 6;
#else
                    sc_tmpl.version = SNMP_VERSION_3;
                    sc_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
#endif
                    sc_tmpl.callback = _t128_stream_close_send_cb;
                    sc_ss = (sc_tr && sc_cfd >= 0) ?
                        snmp_add(&sc_tmpl, sc_tr, NULL, NULL) : NULL;
                    if (!sc_ss)
                        _t128_close_transport(sc_tr);
                    if (sc_ss && sc_cfd >= 0) {
                        netsnmp_pdu *p3;

                        _t128_sc_send_ok = -1;
                        _t128_sc_send_err = 0;
                        close(sc_cfd);
                        sc_cfd = -1;
                        for (step = 0; step < 6 && _t128_sc_send_ok == -1;
                             step++) {
                            fd_set fdset;
                            struct timeval tv;
                            int numfds = 0, block = 1;

                            FD_ZERO(&fdset);
                            snmp_select_info(&numfds, &fdset, &tv, &block);
                            tv.tv_sec = 0;
                            tv.tv_usec = 50000;
                            if (numfds > 0 &&
                                select(numfds, &fdset, NULL, NULL, &tv) > 0)
                                snmp_read(&fdset);
                        }
                        p3 = snmp_pdu_create(SNMP_MSG_GET);
                        if (p3) {
                            p3->version = sc_ss->version;
                            sc_ss->s_snmp_errno = 0;
                            post_rc = snmp_async_send(sc_ss, p3, NULL, NULL);
                            post_err = sc_ss->s_snmp_errno;
                            if (post_rc == 0)
                                snmp_free_pdu(p3);
                        }
                        OKF(_t128_sc_send_ok == 0 &&
                            _t128_sc_send_err == SNMPERR_BAD_SESSION &&
                            snmp_sess_pointer(sc_ss) != NULL &&
                            post_rc == 0 && post_err == SNMPERR_BAD_SESSION,
                            ("_sess_async_send rejects stream_closing "
                             "(cb_rc=%d cb_err=%d post_rc=%d post_err=%d)",
                             _t128_sc_send_ok, _t128_sc_send_err,
                             post_rc, post_err));
                    } else {
                        OK(0, "setup _sess_async_send stream_closing test");
                    }
                    if (sc_cfd >= 0)
                        close(sc_cfd);
                    if (sc_ss && snmp_sess_pointer(sc_ss) != NULL)
                        snmp_close(sc_ss);

                    if (find_sec_mod(NETSNMP_TSM_SECURITY_MODEL) != NULL) {
                        netsnmp_transport *tp_tr;
                        netsnmp_session tp_tmpl, *tp_ss;
                        struct session_list *tp_slp;
                        int tp_cfd, tp_rc = -1;

                        tp_tr = netsnmp_tdomain_transport(sc_dest, 0, "tcp");
                        tp_cfd = tp_tr ?
                            _t128_accept_wait(sc_l, 1000000) : -1;
                        snmp_sess_init(&tp_tmpl);
                        tp_tmpl.version = SNMP_VERSION_3;
                        tp_tmpl.securityModel = SNMP_SEC_MODEL_TSM;
                        tp_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        tp_tmpl.retries = 0;
                        tp_tmpl.timeout = 50000;
                        tp_ss = (tp_tr && tp_cfd >= 0) ?
                            snmp_add(&tp_tmpl, tp_tr, NULL, NULL) : NULL;
                        if (!tp_ss)
                            _t128_close_transport(tp_tr);
                        tp_slp = tp_ss ? snmp_sess_pointer(tp_ss) : NULL;
                        if (tp_slp && tp_cfd >= 0) {
                            close(tp_cfd);
                            tp_cfd = -1;
                            tp_ss->flags &= ~SNMP_FLAGS_DONT_PROBE;
                            tp_ss->s_snmp_errno = SNMPERR_SUCCESS;
                            tp_rc = snmpv3_engineID_probe(tp_slp, tp_ss);
                            OKF(tp_rc == 0 &&
                                tp_ss->s_snmp_errno == SNMPERR_ABORT,
                                ("snmpv3_engineID_probe TSM stream close "
                                 "fails cleanly (rc=%d err=%d)",
                                 tp_rc, tp_ss->s_snmp_errno));
                        } else {
                            OK(0, "setup TSM stream probe close test");
                        }
                        if (tp_cfd >= 0)
                            close(tp_cfd);
                        if (tp_ss && snmp_sess_pointer(tp_ss) != NULL)
                            snmp_close(tp_ss);
                    }
                } else {
                    OK(0, "opened TCP listener for stream_closing test");
                }
                if (sc_l) {
                    sc_l->f_close(sc_l);
                    netsnmp_transport_free(sc_l);
                }
            }
#endif /* NETSNMP_TRANSPORT_TCP_DOMAIN && !NO_LISTEN_SUPPORT && !WIN32 */
        }

#ifdef NETSNMP_SECMOD_USM
        /*
         * 4l-1. Direct snmpv3_packet_build() on a 484-byte heap buffer with
         *       a >484-byte scopedPDU must fail cleanly without overflowing.
         */
        {
            static u_char v3_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x01 };
            static char v3_user[] = "t128v3user";
            netsnmp_session v3_sess;
            netsnmp_pdu *v3_pdu;
            u_char *small_buf;
            size_t out_len;
            int b_rc, i;

            snmp_sess_init(&v3_sess);
            v3_sess.version = SNMP_VERSION_3;
            v3_sess.securityModel = SNMP_SEC_MODEL_USM;
            v3_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
            v3_sess.securityName = v3_user;
            v3_sess.securityNameLen = strlen(v3_user);
            v3_sess.securityEngineID = v3_eng;
            v3_sess.securityEngineIDLen = sizeof(v3_eng);

            v3_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            small_buf = malloc(SNMP_MIN_MAX_LEN);
            if (v3_pdu && small_buf) {
                v3_pdu->version = SNMP_VERSION_3;
                v3_pdu->msgid = 1001;
                v3_pdu->reqid = 1001;
                v3_pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                v3_pdu->securityModel = SNMP_SEC_MODEL_USM;
                v3_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                v3_pdu->securityName = strdup(v3_user);
                v3_pdu->securityNameLen = strlen(v3_user);
                v3_pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                v3_pdu->securityEngineIDLen = sizeof(v3_eng);
                v3_pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                         sizeof(v3_eng));
                v3_pdu->contextEngineIDLen = sizeof(v3_eng);
                for (i = 0; i < 5; i++) {
                    oid o[10];

                    memcpy(o, b_oid_base, sizeof(b_oid_base));
                    o[9] = (oid)(i + 1);
                    snmp_pdu_add_variable(v3_pdu, o, OID_LENGTH(o),
                                          ASN_OCTET_STR, payload, 120);
                }
                out_len = SNMP_MIN_MAX_LEN;
                b_rc = snmpv3_packet_build(&v3_sess, v3_pdu, small_buf,
                                           &out_len, NULL, 0);
                OK(b_rc != 0,
                   "snmpv3_packet_build rejects >484B scopedPDU on 484B "
                   "buffer without heap overflow");
            } else {
                OK(0, "allocated snmpv3_packet_build overflow test buffers");
            }
            free(small_buf);
            if (v3_pdu)
                snmp_free_pdu(v3_pdu);

            /*
             * 4l-1b. ScopedPDU (~436B) fits inside sec_params_len (~459B) so
             *        snmp_pdu_build() succeeds, but total message (~501B)
             *        exceeds 484B: usm_generate_out_msg() must return
             *        SNMPERR_TOO_LONG without overflowing small_buf.
             */
            v3_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            small_buf = malloc(SNMP_MIN_MAX_LEN);
            if (v3_pdu && small_buf) {
                v3_pdu->version = SNMP_VERSION_3;
                v3_pdu->msgid = 1002;
                v3_pdu->reqid = 1002;
                v3_pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                v3_pdu->securityModel = SNMP_SEC_MODEL_USM;
                v3_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                v3_pdu->securityName = strdup(v3_user);
                v3_pdu->securityNameLen = strlen(v3_user);
                v3_pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                v3_pdu->securityEngineIDLen = sizeof(v3_eng);
                v3_pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                         sizeof(v3_eng));
                v3_pdu->contextEngineIDLen = sizeof(v3_eng);
                snmp_pdu_add_variable(v3_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base),
                                      ASN_OCTET_STR, payload, 380);
                out_len = SNMP_MIN_MAX_LEN;
                b_rc = snmpv3_packet_build(&v3_sess, v3_pdu, small_buf,
                                           &out_len, NULL, 0);
                OKF(b_rc == SNMPERR_TOO_LONG,
                    ("snmpv3_packet_build returns SNMPERR_TOO_LONG when "
                     "USM envelope overflows 484B buffer (rc=%d)", b_rc));
            } else {
                OK(0, "allocated snmpv3_packet_build USM overflow buffers");
            }
            free(small_buf);
            if (v3_pdu)
                snmp_free_pdu(v3_pdu);

            /*
             * 4l-1b2. Forward USM encode_forward() rejects messages > 0xFFFF.
             */
            {
                struct snmp_secmod_def *usm_mod =
                    find_sec_mod(SNMP_SEC_MODEL_USM);
                u_char *ug_whole = calloc(1, 66560);
                u_char *ug_spdu = calloc(1, 65540);
                u_char ug_sec[256];
                size_t ug_wlen = 66560, ug_slen = sizeof(ug_sec);
                u_char *ug_out = NULL;

                if (usm_mod && usm_mod->encode_forward && ug_whole && ug_spdu) {
                    struct snmp_secmod_outgoing_params parms;
                    int u_rc;

                    memset(&parms, 0, sizeof(parms));
                    ug_whole[0] = (u_char)(ASN_SEQUENCE | ASN_CONSTRUCTOR);
                    ug_whole[1] = 0x82;
                    parms.globalData = ug_whole;
                    parms.globalDataLen = 16;
                    parms.maxMsgSize = 66560;
                    parms.secModel = SNMP_SEC_MODEL_USM;
                    parms.secEngineID = v3_eng;
                    parms.secEngineIDLen = sizeof(v3_eng);
                    parms.secName = v3_user;
                    parms.secNameLen = strlen(v3_user);
                    parms.secLevel = SNMP_SEC_LEVEL_NOAUTH;
                    parms.scopedPdu = ug_spdu;
                    parms.scopedPduLen = 65540;
                    parms.secParams = ug_sec;
                    parms.secParamsLen = &ug_slen;
                    parms.wholeMsg = &ug_out;
                    parms.wholeMsgLen = &ug_wlen;
                    parms.session = &v3_sess;
                    u_rc = (*usm_mod->encode_forward)(&parms);
                    OKF(u_rc == SNMPERR_TOO_LONG && ug_wlen == 66560,
                        ("usm_generate_out_msg encode_forward rejects >0xFFFF "
                         "msg without clobbering len (rc=%d len=%"
                         NETSNMP_PRIz "u)", u_rc, ug_wlen));
                } else {
                    OK(0, "allocated usm_generate_out_msg overflow buffers");
                }
                free(ug_whole);
                free(ug_spdu);
            }

            /*
             * 4l-1c. netsnmp_wrap_up_request() translates SNMPERR_TOO_LONG
             *        from _build_initial_pdu_packet() into SNMP_ERR_TOOBIG.
             */
            {
                netsnmp_transport *wu_tr;
                netsnmp_session wu_tmpl, *wu_ss;
                struct usmUser *wu_u;
                netsnmp_pdu *wu_orig, *wu_parsed = NULL;
                netsnmp_agent_session *wu_asp;
                int wu_rc = -1, wu_parse_rc = -1;
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                int wu_orig_rev = netsnmp_ds_get_boolean(
                    NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_REVERSE_ENCODE);

                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                wu_u = usm_create_user();
                if (wu_u) {
                    wu_u->engineID = netsnmp_memdup(v3_eng, sizeof(v3_eng));
                    wu_u->engineIDLen = sizeof(v3_eng);
                    wu_u->name = strdup(v3_user);
                    wu_u->secName = strdup(v3_user);
                    usm_add_user(wu_u);
                }
                wu_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (wu_tr) {
                    wu_tr->sock = NETSNMP_INVALID_SOCKET;
                    wu_tr->msgMaxSize = 65507;
                    wu_tr->f_send = _t128_cap_send;
                    wu_tr->f_close = _t128_cap_close;
                }
                snmp_sess_init(&wu_tmpl);
                wu_tmpl.version = SNMP_VERSION_3;
                wu_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                wu_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                wu_tmpl.securityName = v3_user;
                wu_tmpl.securityNameLen = strlen(v3_user);
                wu_tmpl.securityEngineID = v3_eng;
                wu_tmpl.securityEngineIDLen = sizeof(v3_eng);
                wu_tmpl.flags |= SNMP_FLAGS_DONT_PROBE |
                                 SNMP_FLAGS_USER_CREATED;
                wu_ss = wu_tr ? snmp_add(&wu_tmpl, wu_tr, NULL, NULL) : NULL;
                wu_orig = snmp_pdu_create(SNMP_MSG_GET);
                if (wu_orig) {
                    wu_orig->version = SNMP_VERSION_3;
                    wu_orig->msgid = 1003;
                    wu_orig->reqid = 1003;
                    wu_orig->msgMaxSize = SNMP_MIN_MAX_LEN;
                    wu_orig->securityModel = SNMP_SEC_MODEL_USM;
                    wu_orig->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    wu_orig->securityName = strdup(v3_user);
                    wu_orig->securityNameLen = strlen(v3_user);
                    wu_orig->securityEngineID = netsnmp_memdup(
                        v3_eng, sizeof(v3_eng));
                    wu_orig->securityEngineIDLen = sizeof(v3_eng);
                    wu_orig->contextEngineID = netsnmp_memdup(
                        v3_eng, sizeof(v3_eng));
                    wu_orig->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(wu_orig, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_NULL, NULL, 0);
                }
                wu_asp = (wu_ss && wu_orig) ?
                    init_agent_snmp_session(wu_ss, wu_orig) : NULL;
                if (wu_orig)
                    snmp_free_pdu(wu_orig);
                if (wu_asp && wu_asp->pdu) {
                    snmp_free_varbind(wu_asp->pdu->variables);
                    wu_asp->pdu->variables = NULL;
                    snmp_pdu_add_variable(wu_asp->pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 380);
                    _t128_cap_send_calls = 0;
                    _t128_cap_send_len = 0;
                    wu_rc = netsnmp_wrap_up_request(wu_asp, SNMP_ERR_NOERROR);
                    wu_parsed = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (wu_parsed && _t128_cap_send_len > 0)
                        wu_parse_rc = snmp_parse(NULL, wu_ss, wu_parsed,
                                                 _t128_cap_send_buf,
                                                 (size_t)_t128_cap_send_len);
                }
                OKF(wu_rc == 1 && _t128_cap_send_calls == 1 &&
                    wu_parse_rc == SNMPERR_SUCCESS && wu_parsed &&
                    wu_parsed->errstat == SNMP_ERR_TOOBIG,
                    ("netsnmp_wrap_up_request maps SNMPERR_TOO_LONG to "
                     "SNMP_ERR_TOOBIG (rc=%d calls=%d prc=%d err=%ld)",
                     wu_rc, _t128_cap_send_calls, wu_parse_rc,
                     wu_parsed ? wu_parsed->errstat : -1));
                if (wu_parsed)
                    snmp_free_pdu(wu_parsed);
                if (wu_ss)
                    snmp_close(wu_ss);
                if (wu_u) {
                    usm_remove_user(wu_u);
                    usm_free_user(wu_u);
                }
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE,
                                       wu_orig_rev);
#endif
            }
        }

        /*
         * 4l-2. _build_initial_pdu_packet() bulk truncation for SNMPv3:
         *       - msgMaxSize=600 (reverse & forward) fits <= 600B
         *       - msgMaxSize=2048 (reverse) exceeds old 1472B spdu_buf cap
         *       - msgMaxSize=484 single oversized varbind returns TOO_LONG
         *       - ASN_PRIV_STOP sentinel, bulk=0, unknown-user error,
         *         SNMP_DEFAULT_SECMODEL forward mode, and TSM retry restore
         */
        {
            static u_char v3_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x02 };
            static char v3_user[] = "t128v3bulk";
            netsnmp_session tmpl;
            netsnmp_transport *tr;
            struct session_list *slp;
            netsnmp_session *sp_live;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt, mode_i;

            tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tr) {
                tr->sock = NETSNMP_INVALID_SOCKET;
                tr->msgMaxSize = 65507;
                tr->f_send = _t128_cap_send;
                tr->f_close = _t128_cap_close;
            }
            snmp_sess_init(&tmpl);
            tmpl.version = SNMP_VERSION_3;
            tmpl.securityModel = SNMP_SEC_MODEL_USM;
            tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
            tmpl.securityName = v3_user;
            tmpl.securityNameLen = strlen(v3_user);
            tmpl.securityEngineID = v3_eng;
            tmpl.securityEngineIDLen = sizeof(v3_eng);
            tmpl.sndMsgMaxSize = 65507;
            tmpl.rcvMsgMaxSize = 65507;
            slp = tr ? snmp_sess_add(&tmpl, tr, NULL, NULL) : NULL;
            sp_live = slp ? snmp_sess_session(slp) : NULL;

            if (slp && sp_live) {
                for (mode_i = 0; mode_i < 2; mode_i++) {
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE,
                                           mode_i == 0 ? 1 : 0);
#else
                    if (mode_i == 0)
                        continue;
#endif
                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        pdu->version = SNMP_VERSION_3;
                        pdu->msgid = 1100 + mode_i;
                        pdu->reqid = 1100 + mode_i;
                        pdu->msgMaxSize = 600;
                        pdu->securityModel = SNMP_SEC_MODEL_USM;
                        pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        pdu->securityName = strdup(v3_user);
                        pdu->securityNameLen = strlen(v3_user);
                        pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                               sizeof(v3_eng));
                        pdu->securityEngineIDLen = sizeof(v3_eng);
                        pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                              sizeof(v3_eng));
                        pdu->contextEngineIDLen = sizeof(v3_eng);
                        for (i = 0; i < 12; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 90);
                        }
                        _t128_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS &&
                            vb_cnt >= 1 && vb_cnt < 12 &&
                            _t128_cap_send_len > SNMP_MIN_MAX_LEN &&
                            _t128_cap_send_len <= 600,
                            ("_build_initial_pdu_packet SNMPv3 msgMaxSize=600 "
                             "truncates cleanly (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t128_cap_send_len));
                    } else {
                        OK(0, "allocated SNMPv3 msgMaxSize=600 bulk PDU");
                    }
                }

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 1);
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1102;
                    pdu->reqid = 1102;
                    pdu->msgMaxSize = 2048;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 30; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 100);
                    }
                    _t128_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt > 10 && vb_cnt < 30 &&
                        _t128_cap_send_len > SNMP_MAX_MSG_SIZE &&
                        _t128_cap_send_len <= 2048,
                        ("_build_initial_pdu_packet SNMPv3 msgMaxSize=2048 "
                         "exceeds 1472B cap cleanly (vb=%d, len=%d)",
                         vb_cnt, _t128_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 msgMaxSize=2048 bulk PDU");
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1103;
                    pdu->reqid = 1103;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 500);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OK(rc == SNMPERR_GENERR &&
                       sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                       "_build_initial_pdu_packet SNMPv3 oversized first "
                       "varbind returns SNMPERR_TOO_LONG");
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 single oversized varbind PDU");
                }

                /* ASN_PRIV_STOP sentinel truncates within active prefix. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1104;
                    pdu->reqid = 1104;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload,
                                                   150);
                        if (i == 4 && vp)
                            vp->type = ASN_PRIV_STOP;
                    }
                    _t128_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt >= 1 && vb_cnt < 4 &&
                        _t128_cap_send_len > 0 &&
                        _t128_cap_send_len <= 600,
                        ("_build_initial_pdu_packet trims active prefix "
                         "before ASN_PRIV_STOP (vb=%d, len=%d)",
                         vb_cnt, _t128_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 ASN_PRIV_STOP PDU");
                }

                /* Non-bulk oversized PDU (bulk == 0) returns TOO_LONG. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1105;
                    pdu->reqid = 1105;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 0);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet non-bulk oversized PDU "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 non-bulk oversized PDU");
                }

                /*
                 * Reverse build failure after scopedPDU > msgMaxSize
                 * (unknown auth user) must not trigger TOO_LONG assert.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    static const char nouser[] = "t128_nouser";

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1106;
                    pdu->reqid = 1106;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
                    pdu->securityName = strdup(nouser);
                    pdu->securityNameLen = strlen(nouser);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno ==
                            SNMPERR_USM_UNKNOWNSECURITYNAME,
                        ("_build_initial_pdu_packet reverse error with "
                         "oversized scopedPDU fails cleanly (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 unknown-user oversized PDU");
                }
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */

                /*
                 * Forward mode with pdu->securityModel=SNMP_DEFAULT_SECMODEL
                 * must resolve session->securityModel and trim cleanly.
                 */
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1108;
                    pdu->reqid = 1108;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_DEFAULT_SECMODEL;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 12; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 90);
                    }
                    _t128_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt >= 1 && vb_cnt < 12 &&
                        _t128_cap_send_len > SNMP_MIN_MAX_LEN &&
                        _t128_cap_send_len <= 600,
                        ("_build_initial_pdu_packet forward mode resolves "
                         "SNMP_DEFAULT_SECMODEL (vb=%d, len=%d)",
                         vb_cnt, _t128_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 default-secmodel forward PDU");
                }

                /*
                 * Forward mode with BOTH session->securityModel and
                 * pdu->securityModel == SNMP_DEFAULT_SECMODEL when
                 * NETSNMP_DS_LIB_SECMODEL is NULL must not segfault.
                 */
                {
                    int orig_sess_sm = sp_live->securityModel;
                    const char *orig_sm = netsnmp_ds_get_string(
                        NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_SECMODEL);
                    char *saved_sm = orig_sm ? strdup(orig_sm) : NULL;

                    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_SECMODEL, NULL);
                    sp_live->securityModel = SNMP_DEFAULT_SECMODEL;
                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        pdu->version = SNMP_VERSION_3;
                        pdu->msgid = 1109;
                        pdu->reqid = 1109;
                        pdu->msgMaxSize = 600;
                        pdu->securityModel = SNMP_DEFAULT_SECMODEL;
                        pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        pdu->securityName = strdup(v3_user);
                        pdu->securityNameLen = strlen(v3_user);
                        pdu->securityEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        pdu->securityEngineIDLen = sizeof(v3_eng);
                        pdu->contextEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        pdu->contextEngineIDLen = sizeof(v3_eng);
                        for (i = 0; i < 12; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 90);
                        }
                        _t128_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS &&
                            vb_cnt >= 1 && vb_cnt < 12 &&
                            _t128_cap_send_len > SNMP_MIN_MAX_LEN &&
                            _t128_cap_send_len <= 600,
                            ("_build_initial_pdu_packet forward mode resolves "
                             "NULL defSecurityModel (vb=%d, len=%d)",
                             vb_cnt, _t128_cap_send_len));
                    } else {
                        OK(0, "allocated NULL defSecurityModel bulk PDU");
                    }
                    sp_live->securityModel = orig_sess_sm;
                    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_SECMODEL, saved_sm);
                    free(saved_sm);
                }

                /*
                 * Forward mode single varbind overflowing USM envelope on
                 * msgMaxSize=484 must return SNMPERR_TOO_LONG.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1109;
                    pdu->reqid = 1109;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 380);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward USM overflow "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 forward oversized varbind PDU");
                }

                /*
                 * Forward mode GETBULK with orig_count == 2 (vb0=380B fits
                 * spdu_buf but overflows USM; vb0+vb1 overflows spdu_buf) must
                 * still return SNMPERR_TOO_LONG rather than BAD_ASN1_BUILD.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    oid o2[10];

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1110;
                    pdu->reqid = 1110;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 380);
                    memcpy(o2, b_oid_base, sizeof(b_oid_base));
                    o2[9] = 2;
                    snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                          ASN_OCTET_STR, payload, 20);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward USM 2-vb overflow "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward 2-vb USM overflow PDU");
                }

                /*
                 * Forward mode GETBULK with invalid varbind at k=1 must return
                 * SNMPERR_BAD_ASN1_BUILD instead of silently truncating.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;
                    oid o[10];

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1111;
                    pdu->reqid = 1111;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 3; i++) {
                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload, 20);
                        if (i == 1 && vp)
                            vp->type = 0xff;
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_BAD_ASN1_BUILD,
                        ("_build_initial_pdu_packet forward invalid vb k=1 "
                         "returns BAD_ASN1_BUILD (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward invalid vb PDU");
                }

                /* Forward-mode ASN_PRIV_STOP, bulk=0, unknown-user, & parse. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1112;
                    pdu->reqid = 1112;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload, 150);
                        if (i == 4 && vp)
                            vp->type = ASN_PRIV_STOP;
                    }
                    _t128_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS && vb_cnt >= 1 && vb_cnt < 4 &&
                        _t128_cap_send_len > 0 && _t128_cap_send_len <= 600,
                        ("_build_initial_pdu_packet forward ASN_PRIV_STOP "
                         "trims active prefix (vb=%d, len=%d)",
                         vb_cnt, _t128_cap_send_len));
                    if (rc == SNMPERR_SUCCESS && _t128_cap_send_len > 0 &&
                        (size_t)_t128_cap_send_len <=
                            sizeof(_t128_cap_send_buf)) {
                        netsnmp_pdu *parsed = snmp_pdu_create(0);

                        if (parsed) {
                            int p_rc = snmp_parse(NULL, sp_live, parsed,
                                                  _t128_cap_send_buf,
                                                  (size_t)_t128_cap_send_len);

                            OKF(p_rc == SNMPERR_SUCCESS &&
                                parsed->command == SNMP_MSG_RESPONSE &&
                                count_varbinds(parsed->variables) == vb_cnt,
                                ("forward-encoded SNMPv3 trimmed packet "
                                 "parses cleanly (rc=%d, vb=%d)",
                                 p_rc, count_varbinds(parsed->variables)));
                            snmp_free_pdu(parsed);
                        } else {
                            OK(0, "allocated forward SNMPv3 parse PDU");
                        }
                    }
                } else {
                    OK(0, "allocated forward ASN_PRIV_STOP PDU");
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1113;
                    pdu->reqid = 1113;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 0);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward non-bulk returns "
                         "SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward non-bulk SNMPv3 PDU");
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    static const char nouser[] = "t128_nouser_fwd";

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1114;
                    pdu->reqid = 1114;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
                    pdu->securityName = strdup(nouser);
                    pdu->securityNameLen = strlen(nouser);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 40);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno ==
                            SNMPERR_USM_UNKNOWNSECURITYNAME,
                        ("_build_initial_pdu_packet forward unknown auth user "
                         "fails cleanly (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward unknown-user SNMPv3 PDU");
                }

                /*
                 * Forward-mode snmpv3_packet_build() handles ~2500B scopedPDU
                 * (> 1472B stack ceiling) via heap spdu_alloc and parses back.
                 */
                {
                    u_char *big_buf = calloc(1, 4096);
                    size_t big_len = 4096;
                    netsnmp_pdu *big_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);

                    if (big_buf && big_pdu) {
                        int b_rc;

                        big_pdu->version = SNMP_VERSION_3;
                        big_pdu->msgid = 1119;
                        big_pdu->reqid = 1119;
                        big_pdu->msgMaxSize = 4096;
                        big_pdu->securityModel = SNMP_SEC_MODEL_USM;
                        big_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        big_pdu->securityName = strdup(v3_user);
                        big_pdu->securityNameLen = strlen(v3_user);
                        big_pdu->securityEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        big_pdu->securityEngineIDLen = sizeof(v3_eng);
                        big_pdu->contextEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        big_pdu->contextEngineIDLen = sizeof(v3_eng);
                        for (i = 0; i < 5; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(big_pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        b_rc = snmpv3_packet_build(sp_live, big_pdu, big_buf,
                                                   &big_len, NULL, 0);
                        if (b_rc == 0 && big_len > SNMP_MAX_MSG_SIZE &&
                            big_len <= 4096) {
                            netsnmp_pdu *parsed = snmp_pdu_create(0);

                            if (parsed) {
                                int p_rc = snmp_parse(NULL, sp_live, parsed,
                                                      big_buf, big_len);

                                OKF(p_rc == SNMPERR_SUCCESS &&
                                    count_varbinds(parsed->variables) == 5,
                                    ("snmpv3_packet_build ~2500B scopedPDU "
                                     "builds via heap and parses (len=%"
                                     NETSNMP_PRIz "u, rc=%d)", big_len, p_rc));
                                snmp_free_pdu(parsed);
                            } else {
                                OK(0, "allocated parsed PDU for ~2500B build");
                            }
                        } else {
                            OKF(0, ("snmpv3_packet_build ~2500B scopedPDU "
                                    "failed (rc=%d, len=%" NETSNMP_PRIz "u)",
                                    b_rc, big_len));
                        }

                        {
                            u_char *spdu_in = malloc(4096);

                            if (spdu_in) {
                                size_t spdu_in_rem = 4096;
                                u_char *spdu_end = snmp_pdu_build(
                                    big_pdu, spdu_in, &spdu_in_rem);

                                if (spdu_end) {
                                    size_t spdu_in_len =
                                        (size_t)(spdu_end - spdu_in);
                                    size_t pd_len = 4096;
                                    int pd_rc = snmpv3_packet_build(
                                        sp_live, big_pdu, big_buf, &pd_len,
                                        spdu_in, spdu_in_len);
                                    netsnmp_pdu *pd_parsed = (pd_rc == 0) ?
                                        snmp_pdu_create(0) : NULL;
                                    int pd_prc = pd_parsed ?
                                        snmp_parse(NULL, sp_live, pd_parsed,
                                                   big_buf, pd_len) : -1;
                                    size_t tiny_len = SNMP_MIN_MAX_LEN;
                                    u_char *tiny_buf = malloc(SNMP_MIN_MAX_LEN);
                                    int over_rc = tiny_buf ?
                                        snmpv3_packet_build(
                                            sp_live, big_pdu, tiny_buf,
                                            &tiny_len, spdu_in, spdu_in_len) :
                                        0;

                                    OKF(pd_rc == 0 &&
                                        pd_len > SNMP_MAX_MSG_SIZE &&
                                        pd_parsed != NULL &&
                                        pd_prc == SNMPERR_SUCCESS &&
                                        count_varbinds(pd_parsed->variables) ==
                                            5 &&
                                        over_rc != 0,
                                        ("snmpv3_packet_build handles non-NULL "
                                         "pdu_data fit and overflow (rc=%d "
                                         "len=%" NETSNMP_PRIz "u prc=%d "
                                         "over=%d)",
                                         pd_rc, pd_len, pd_prc, over_rc));
                                    free(tiny_buf);
                                    if (pd_parsed)
                                        snmp_free_pdu(pd_parsed);
                                } else {
                                    OK(0, "pre-encoded ~2500B pdu_data");
                                }
                                free(spdu_in);
                            } else {
                                OK(0, "allocated spdu_in for pdu_data test");
                            }
                        }
                    } else {
                        OK(0, "allocated snmpv3_packet_build ~2500B buffers");
                    }
                    free(big_buf);
                    if (big_pdu)
                        snmp_free_pdu(big_pdu);
                }

                /* Forward-mode retransmit > 2048B SNMPv3/USM PDU. */
                {
                    netsnmp_session v3r_tmpl;
                    netsnmp_transport *v3r_tr;
                    struct session_list *v3r_slp;
                    netsnmp_pdu *v3r_pdu;

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    v3r_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                    if (v3r_tr) {
                        v3r_tr->sock = NETSNMP_INVALID_SOCKET;
                        v3r_tr->msgMaxSize = 4096;
                        v3r_tr->f_send = _t128_cap_send;
                        v3r_tr->f_close = _t128_cap_close;
                    }
                    snmp_sess_init(&v3r_tmpl);
                    v3r_tmpl.version = SNMP_VERSION_3;
                    v3r_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                    v3r_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                    v3r_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    v3r_tmpl.securityName = v3_user;
                    v3r_tmpl.securityNameLen = strlen(v3_user);
                    v3r_tmpl.securityEngineID = v3_eng;
                    v3r_tmpl.securityEngineIDLen = sizeof(v3_eng);
                    v3r_tmpl.timeout = 1000;
                    v3r_tmpl.retries = 1;
                    v3r_tmpl.sndMsgMaxSize = 4096;
                    v3r_slp = v3r_tr ? snmp_sess_add(&v3r_tmpl, v3r_tr,
                                                     NULL, NULL) : NULL;
                    if (v3r_slp && snmp_sess_session(v3r_slp))
                        snmp_sess_session(v3r_slp)->flags |=
                            SNMP_FLAGS_DONT_PROBE;
                    v3r_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (v3r_slp && v3r_pdu) {
                        v3r_pdu->version = SNMP_VERSION_3;
                        v3r_pdu->msgid = 1120;
                        v3r_pdu->reqid = 1120;
                        v3r_pdu->msgMaxSize = 4096;
                        v3r_pdu->securityModel = SNMP_SEC_MODEL_USM;
                        v3r_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        v3r_pdu->securityName = strdup(v3_user);
                        v3r_pdu->securityNameLen = strlen(v3_user);
                        v3r_pdu->securityEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        v3r_pdu->securityEngineIDLen = sizeof(v3_eng);
                        v3r_pdu->contextEngineID = netsnmp_memdup(
                            v3_eng, sizeof(v3_eng));
                        v3r_pdu->contextEngineIDLen = sizeof(v3_eng);
                        for (i = 0; i < 5; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(v3r_pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        _t128_cap_send_calls = 0;
                        _t128_cap_send_len = 0;
                        if (snmp_sess_send(v3r_slp, v3r_pdu) == 0) {
                            snmp_free_pdu(v3r_pdu);
                            OK(0, "sent >2048B forward SNMPv3/USM GET");
                        } else {
                            int first_len = _t128_cap_send_len;
                            struct timeval r_start, r_now;

                            netsnmp_get_monotonic_clock(&r_start);
                            _t128_cap_send_len = 0;
                            while (_t128_cap_send_calls < 2) {
#ifdef WIN32
                                Sleep(2);
#else
                                struct timeval rtv;

                                rtv.tv_sec = 0;
                                rtv.tv_usec = 2000;
                                select(0, NULL, NULL, NULL, &rtv);
#endif
                                snmp_sess_timeout(v3r_slp);
                                netsnmp_get_monotonic_clock(&r_now);
                                if ((r_now.tv_sec - r_start.tv_sec) *
                                    1000000L +
                                    (r_now.tv_usec - r_start.tv_usec) >=
                                    100000)
                                    break;
                            }
                            {
                                netsnmp_session *v3r_ss =
                                    snmp_sess_session(v3r_slp);
                                netsnmp_pdu *v3r_parsed = NULL;
                                int p_rc = -1;

                                if (_t128_cap_send_calls == 2 &&
                                    _t128_cap_send_len > 2048 &&
                                    (size_t)_t128_cap_send_len <=
                                        sizeof(_t128_cap_send_buf) && v3r_ss) {
                                    v3r_parsed = snmp_pdu_create(0);
                                    if (v3r_parsed)
                                        p_rc = snmp_parse(NULL, v3r_ss,
                                                          v3r_parsed,
                                                          _t128_cap_send_buf,
                                                          (size_t)
                                                          _t128_cap_send_len);
                                }
                                OKF(_t128_cap_send_calls == 2 &&
                                    first_len > 2048 && first_len <= 4096 &&
                                    _t128_cap_send_len > 2048 &&
                                    _t128_cap_send_len <= 4096 &&
                                    p_rc == SNMPERR_SUCCESS &&
                                    v3r_parsed != NULL &&
                                    count_varbinds(v3r_parsed->variables) == 5,
                                    ("snmp_sess_timeout retransmits >2048B "
                                     "forward SNMPv3/USM PDU "
                                     "(calls=%d first=%d resend=%d parse=%d)",
                                     _t128_cap_send_calls, first_len,
                                     _t128_cap_send_len, p_rc));
                                if (v3r_parsed)
                                    snmp_free_pdu(v3r_parsed);
                            }
                        }
                    } else {
                        if (v3r_pdu)
                            snmp_free_pdu(v3r_pdu);
                        OK(0, "setup forward >2048B SNMPv3 retransmit test");
                    }
                    if (v3r_slp)
                        snmp_sess_close(v3r_slp);
                }

#if defined(NETSNMP_CAN_DO_CRYPTO) && \
    defined(NETSNMP_ENABLE_SCAPI_AUTHPRIV) && \
    ((defined(NETSNMP_USE_OPENSSL) && defined(HAVE_AES)) || \
     ((defined(NETSNMP_USE_OPENSSL) || \
       defined(NETSNMP_USE_INTERNAL_CRYPTO) || \
       defined(NETSNMP_USE_PKCS11)) && !defined(NETSNMP_DISABLE_DES)))
                /*
                 * Forward-mode authPriv snmpv3_packet_build() + snmp_parse()
                 * across all 8 scopedPduLen mod-8 alignments and the 255-byte
                 * length-prediction boundary (AES and DES).
                 */
                {
                    static const u_char ap_eng[] = {
                        0x80, 0x00, 0x1f, 0x88, 0x80, 0x09
                    };
                    static const struct {
                        const char *label;
                        const char *uname;
                        const oid  *priv_proto;
                        size_t      priv_len;
                    } priv_cases[] = {
#if defined(NETSNMP_USE_OPENSSL) && defined(HAVE_AES)
                        { "AES", "t128v3aes", usmAESPrivProtocol,
                          OID_LENGTH(usmAESPrivProtocol) },
#endif
#if (defined(NETSNMP_USE_OPENSSL) || \
     defined(NETSNMP_USE_INTERNAL_CRYPTO) || \
     defined(NETSNMP_USE_PKCS11)) && !defined(NETSNMP_DISABLE_DES)
                        { "DES", "t128v3des", usmDESPrivProtocol,
                          OID_LENGTH(usmDESPrivProtocol) },
#endif
                    };
                    static const size_t ap_plens[] = {
                        16, 17, 18, 19, 20, 21, 22, 23,
                        202, 203, 204, 205, 206, 501
                    };
                    u_char ap_auth[20] = {
                        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
                        0x67, 0x68, 0x69, 0x6a
                    };
                    u_char ap_priv[16] = {
                        0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
                        0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70
                    };
                    u_char ap_pay[501];
                    size_t ap_i;

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    for (ap_i = 0; ap_i < sizeof(ap_pay); ap_i++)
                        ap_pay[ap_i] = (u_char)((ap_i & 0x7f) + 1);

                    for (ap_i = 0;
                         ap_i < sizeof(priv_cases) / sizeof(priv_cases[0]);
                         ap_i++) {
                        netsnmp_session ap_sess;
                        struct usmUser *ap_usr;
                        size_t len_i;
                        size_t pass_cnt = 0;
                        size_t n_plens =
                            sizeof(ap_plens) / sizeof(ap_plens[0]);
                        int et_rc;

                        snmp_sess_init(&ap_sess);
                        ap_sess.version = SNMP_VERSION_3;
                        ap_sess.securityModel = SNMP_SEC_MODEL_USM;
                        ap_sess.securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                        ap_sess.securityName = strdup(priv_cases[ap_i].uname);
                        ap_sess.securityNameLen =
                            strlen(priv_cases[ap_i].uname);
                        ap_sess.securityEngineID =
                            netsnmp_memdup(ap_eng, sizeof(ap_eng));
                        ap_sess.securityEngineIDLen = sizeof(ap_eng);
                        ap_sess.securityAuthProto = snmp_duplicate_objid(
                            usmHMACSHA1AuthProtocol,
                            OID_LENGTH(usmHMACSHA1AuthProtocol));
                        ap_sess.securityAuthProtoLen =
                            OID_LENGTH(usmHMACSHA1AuthProtocol);
                        ap_sess.securityPrivProto = snmp_duplicate_objid(
                            priv_cases[ap_i].priv_proto,
                            priv_cases[ap_i].priv_len);
                        ap_sess.securityPrivProtoLen =
                            priv_cases[ap_i].priv_len;
                        ap_sess.securityAuthLocalKey =
                            netsnmp_memdup(ap_auth, sizeof(ap_auth));
                        ap_sess.securityAuthLocalKeyLen = sizeof(ap_auth);
                        ap_sess.securityPrivLocalKey =
                            netsnmp_memdup(ap_priv, sizeof(ap_priv));
                        ap_sess.securityPrivLocalKeyLen = sizeof(ap_priv);
                        ap_sess.engineBoots = 2;
                        ap_sess.engineTime = 100;

                        if (usm_create_user_from_session(&ap_sess) !=
                            SNMPERR_SUCCESS) {
                            OKF(0, ("usm_create_user_from_session failed "
                                    "for forward %s", priv_cases[ap_i].label));
                            netsnmp_cleanup_session(&ap_sess);
                            continue;
                        }
                        et_rc = set_enginetime(ap_eng, sizeof(ap_eng),
                                               2, 100, TRUE);
                        if (et_rc != SNMPERR_SUCCESS) {
                            OKF(0, ("set_enginetime failed for forward %s "
                                    "(rc=%d)", priv_cases[ap_i].label, et_rc));
                            ap_usr = usm_get_user(ap_eng, sizeof(ap_eng),
                                                  priv_cases[ap_i].uname);
                            if (ap_usr) {
                                usm_remove_user(ap_usr);
                                usm_free_user(ap_usr);
                            }
                            netsnmp_cleanup_session(&ap_sess);
                            continue;
                        }

                        for (len_i = 0; len_i < n_plens; len_i++) {
                            u_char ap_buf[1024];
                            size_t ap_len = sizeof(ap_buf);
                            netsnmp_pdu *ap_pdu;
                            netsnmp_pdu *ap_parsed;
                            int b_rc;

                            ap_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            ap_parsed = snmp_pdu_create(0);
                            if (!ap_pdu || !ap_parsed) {
                                if (ap_pdu)
                                    snmp_free_pdu(ap_pdu);
                                if (ap_parsed)
                                    snmp_free_pdu(ap_parsed);
                                break;
                            }
                            ap_pdu->version = SNMP_VERSION_3;
                            ap_pdu->msgid = (long)(1200 + ap_i * 16 + len_i);
                            ap_pdu->reqid = ap_pdu->msgid;
                            ap_pdu->msgMaxSize = sizeof(ap_buf);
                            ap_pdu->securityModel = SNMP_SEC_MODEL_USM;
                            ap_pdu->securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                            ap_pdu->securityName =
                                strdup(priv_cases[ap_i].uname);
                            ap_pdu->securityNameLen =
                                strlen(priv_cases[ap_i].uname);
                            ap_pdu->securityEngineID =
                                netsnmp_memdup(ap_eng, sizeof(ap_eng));
                            ap_pdu->securityEngineIDLen = sizeof(ap_eng);
                            ap_pdu->contextEngineID =
                                netsnmp_memdup(ap_eng, sizeof(ap_eng));
                            ap_pdu->contextEngineIDLen = sizeof(ap_eng);
                            snmp_pdu_add_variable(ap_pdu, b_oid_base,
                                                  OID_LENGTH(b_oid_base),
                                                  ASN_OCTET_STR, ap_pay,
                                                  ap_plens[len_i]);
                            b_rc = snmpv3_packet_build(&ap_sess, ap_pdu,
                                                       ap_buf, &ap_len,
                                                       NULL, 0);
                            if (b_rc == 0 &&
                                snmp_parse(NULL, &ap_sess, ap_parsed,
                                           ap_buf, ap_len) ==
                                    SNMPERR_SUCCESS &&
                                ap_parsed->variables &&
                                ap_parsed->variables->type == ASN_OCTET_STR &&
                                ap_parsed->variables->val_len ==
                                    ap_plens[len_i] &&
                                memcmp(ap_parsed->variables->val.string,
                                       ap_pay, ap_plens[len_i]) == 0) {
                                pass_cnt++;
                            }
                            snmp_free_pdu(ap_pdu);
                            snmp_free_pdu(ap_parsed);
                        }
                        OKF(pass_cnt == n_plens,
                            ("forward authPriv %s snmpv3_packet_build and "
                             "snmp_parse round-trip (pass=%" NETSNMP_PRIz
                             "u/%" NETSNMP_PRIz "u)",
                             priv_cases[ap_i].label, pass_cnt, n_plens));

                        ap_usr = usm_get_user(ap_eng, sizeof(ap_eng),
                                              priv_cases[ap_i].uname);
                        if (ap_usr) {
                            usm_remove_user(ap_usr);
                            usm_free_user(ap_usr);
                        }
                        netsnmp_cleanup_session(&ap_sess);
                    }
                }
#endif /* authPriv forward round-trip */

                /*
                 * Forward 0-varbind header overflow (contextName) maps to
                 * SNMPERR_TOO_LONG, and _forward_all_varbinds_valid() >64000B
                 * distinguishes valid OCTET_STR from bad BIT_STR / non-str.
                 */
                {
                    netsnmp_pdu *z_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    u_char *big64 = calloc(1, 64001);

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    if (z_pdu && big64) {
                        char *ctx = malloc(450);

                        if (ctx) {
                            memset(ctx, 'c', 450);
                            z_pdu->version = SNMP_VERSION_3;
                            z_pdu->msgid = 1290;
                            z_pdu->reqid = 1290;
                            z_pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                            z_pdu->securityModel = SNMP_SEC_MODEL_USM;
                            z_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                            z_pdu->securityName = strdup(v3_user);
                            z_pdu->securityNameLen = strlen(v3_user);
                            z_pdu->securityEngineID =
                                netsnmp_memdup(v3_eng, sizeof(v3_eng));
                            z_pdu->securityEngineIDLen = sizeof(v3_eng);
                            z_pdu->contextEngineID =
                                netsnmp_memdup(v3_eng, sizeof(v3_eng));
                            z_pdu->contextEngineIDLen = sizeof(v3_eng);
                            z_pdu->contextName = ctx;
                            z_pdu->contextNameLen = 450;
                            sp_live->s_snmp_errno = 0;
                            rc = _build_initial_pdu_packet(slp, z_pdu, 1);
                            OKF(rc != SNMPERR_SUCCESS &&
                                sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                                ("_build_initial_pdu_packet 0-vb forward "
                                 "contextName overflow returns TOO_LONG "
                                 "(rc=%d err=%d)", rc, sp_live->s_snmp_errno));
                        } else {
                            OK(0, "allocated 0-vb forward contextName");
                        }
                    } else {
                        OK(0, "allocated 0-vb forward overflow buffers");
                    }
                    if (z_pdu)
                        snmp_free_pdu(z_pdu);

                    if (big64) {
                        static const struct {
                            u_char      add_type;
                            u_char      mut_type;
                            u_char      first_byte;
                            int         exp_err;
                            const char *desc;
                        } v64_cases[] = {
                            { ASN_OCTET_STR, ASN_OCTET_STR, 0,
                              SNMPERR_TOO_LONG, "valid >64000B OCTET_STR" },
                            { ASN_BIT_STR, ASN_BIT_STR, 8,
                              SNMPERR_BAD_ASN1_BUILD,
                              "invalid >64000B BIT_STR" },
                            { ASN_OCTET_STR, ASN_COUNTER, 0,
                              SNMPERR_BAD_ASN1_BUILD,
                              ">64000B non-string varbind" }
                        };
                        size_t vi;

                        for (vi = 0;
                             vi < sizeof(v64_cases) / sizeof(v64_cases[0]);
                             vi++) {
                            netsnmp_pdu *bp;
                            netsnmp_variable_list *vp0;
                            oid o2[10];

                            bp = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (bp) {
                                bp->version = SNMP_VERSION_3;
                                bp->msgid = (long)(1291 + vi);
                                bp->reqid = bp->msgid;
                                bp->msgMaxSize = 600;
                                bp->securityModel = SNMP_SEC_MODEL_USM;
                                bp->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                                bp->securityName = strdup(v3_user);
                                bp->securityNameLen = strlen(v3_user);
                                bp->securityEngineID =
                                    netsnmp_memdup(v3_eng, sizeof(v3_eng));
                                bp->securityEngineIDLen = sizeof(v3_eng);
                                bp->contextEngineID =
                                    netsnmp_memdup(v3_eng, sizeof(v3_eng));
                                bp->contextEngineIDLen = sizeof(v3_eng);
                                big64[0] = v64_cases[vi].first_byte;
                                memcpy(o2, b_oid_base, sizeof(b_oid_base));
                                o2[9] = 1;
                                vp0 = snmp_pdu_add_variable(
                                    bp, o2, OID_LENGTH(o2),
                                    v64_cases[vi].add_type, big64, 64001);
                                o2[9] = 2;
                                snmp_pdu_add_variable(
                                    bp, o2, OID_LENGTH(o2),
                                    ASN_OCTET_STR, payload, 20);
                                if (vp0)
                                    vp0->type = v64_cases[vi].mut_type;
                                sp_live->s_snmp_errno = 0;
                                rc = _build_initial_pdu_packet(slp, bp, 1);
                                OKF(rc != SNMPERR_SUCCESS &&
                                    sp_live->s_snmp_errno ==
                                        v64_cases[vi].exp_err,
                                    ("_forward_all_varbinds_valid %s "
                                     "(rc=%d err=%d)", v64_cases[vi].desc,
                                     rc, sp_live->s_snmp_errno));
                                snmp_free_pdu(bp);
                            } else {
                                OK(0, "allocated >64000B forward PDU");
                            }
                        }

                        /* Mid-size (2000B/3000B) heap_buf growth and fail. */
                        {
                            static const struct {
                                u_char      mut_type1;
                                u_char      mut_type2;
                                size_t      len1;
                                size_t      len2;
                                int         exp_err;
                                const char *desc;
                            } h_cases[] = {
                                { ASN_OCTET_STR, ASN_OCTET_STR, 2000, 3000,
                                  SNMPERR_TOO_LONG,
                                  "valid 2000B/3000B heap_buf growth" },
                                { ASN_COUNTER, ASN_OCTET_STR, 2000, 0,
                                  SNMPERR_BAD_ASN1_BUILD,
                                  "invalid 2000B non-int frees heap_buf" },
                                { ASN_OCTET_STR, ASN_COUNTER, 2000, 3000,
                                  SNMPERR_BAD_ASN1_BUILD,
                                  "invalid 3000B vb2 frees realloc heap_buf" }
                            };
                            size_t hi;

                            big64[0] = 0;
                            for (hi = 0;
                                 hi < sizeof(h_cases) / sizeof(h_cases[0]);
                                 hi++) {
                                netsnmp_pdu *hp =
                                    snmp_pdu_create(SNMP_MSG_RESPONSE);
                                netsnmp_variable_list *hv1, *hv2;
                                oid ho[10];

                                if (hp) {
                                    hp->version = SNMP_VERSION_3;
                                    hp->msgid = (long)(1295 + hi);
                                    hp->reqid = hp->msgid;
                                    hp->msgMaxSize = 600;
                                    hp->securityModel = SNMP_SEC_MODEL_USM;
                                    hp->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                                    hp->securityName = strdup(v3_user);
                                    hp->securityNameLen = strlen(v3_user);
                                    hp->securityEngineID =
                                        netsnmp_memdup(v3_eng, sizeof(v3_eng));
                                    hp->securityEngineIDLen = sizeof(v3_eng);
                                    hp->contextEngineID =
                                        netsnmp_memdup(v3_eng, sizeof(v3_eng));
                                    hp->contextEngineIDLen = sizeof(v3_eng);
                                    memcpy(ho, b_oid_base, sizeof(b_oid_base));
                                    ho[9] = 1;
                                    hv1 = snmp_pdu_add_variable(
                                        hp, ho, OID_LENGTH(ho),
                                        ASN_OCTET_STR, big64,
                                        h_cases[hi].len1);
                                    if (hv1)
                                        hv1->type = h_cases[hi].mut_type1;
                                    if (h_cases[hi].len2 > 0) {
                                        ho[9] = 2;
                                        hv2 = snmp_pdu_add_variable(
                                            hp, ho, OID_LENGTH(ho),
                                            ASN_OCTET_STR, big64,
                                            h_cases[hi].len2);
                                        if (hv2)
                                            hv2->type = h_cases[hi].mut_type2;
                                    }
                                    sp_live->s_snmp_errno = 0;
                                    rc = _build_initial_pdu_packet(slp, hp, 1);
                                    OKF(rc != SNMPERR_SUCCESS &&
                                        sp_live->s_snmp_errno ==
                                            h_cases[hi].exp_err,
                                        ("_forward_all_varbinds_valid %s "
                                         "(rc=%d err=%d)", h_cases[hi].desc,
                                         rc, sp_live->s_snmp_errno));
                                    snmp_free_pdu(hp);
                                } else {
                                    OK(0, "allocated mid-size forward PDU");
                                }
                            }
                        }
                    }
                    free(big64);
                }

                snmp_sess_close(slp);
            } else {
                if (slp)
                    snmp_sess_close(slp);
                OK(0, "opened in-memory capture session for SNMPv3");
            }
        }
#endif /* NETSNMP_SECMOD_USM */

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        /*
         * 4l-2b. TSM bulk trimming clones/restores securityStateRef and clears
         *        transport_data so tsm_rgenerate_out_msg() emits zero
         *        "needed to free transport data" errors.
         */
        if (find_sec_mod(NETSNMP_TSM_SECURITY_MODEL) != NULL) {
            static u_char tsm_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x02 };
            static char tsm_user[] = "t128tsmbulk";
            netsnmp_session tsm_tmpl;
            netsnmp_transport *tsm_tr;
            struct session_list *tsm_slp;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt;

            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_REVERSE_ENCODE, 1);
            tsm_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tsm_tr) {
                tsm_tr->sock = NETSNMP_INVALID_SOCKET;
                tsm_tr->msgMaxSize = 65507;
                tsm_tr->f_send = _t128_cap_send;
                tsm_tr->f_close = _t128_cap_close;
            }
            snmp_sess_init(&tsm_tmpl);
            tsm_tmpl.version = SNMP_VERSION_3;
            tsm_tmpl.securityModel = NETSNMP_TSM_SECURITY_MODEL;
            tsm_tmpl.securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
            tsm_tmpl.securityName = tsm_user;
            tsm_tmpl.securityNameLen = strlen(tsm_user);
            tsm_tmpl.sndMsgMaxSize = 65507;
            tsm_tmpl.rcvMsgMaxSize = 65507;
            tsm_slp = tsm_tr ?
                snmp_sess_add(&tsm_tmpl, tsm_tr, NULL, NULL) : NULL;
            if (tsm_slp) {
                netsnmp_tsmSecurityReference *tsm_ref;
                netsnmp_tmStateReference *tm_ref;
                netsnmp_log_handler *logh;
                int had_tm_data = 0;

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                tsm_ref = SNMP_MALLOC_TYPEDEF(netsnmp_tsmSecurityReference);
                tm_ref = SNMP_MALLOC_TYPEDEF(netsnmp_tmStateReference);
                if (pdu && tsm_ref && tm_ref) {
                    strcpy(tm_ref->securityName, tsm_user);
                    tm_ref->securityNameLen = strlen(tsm_user);
                    tm_ref->transportSecurityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                    tsm_ref->tmStateRef = tm_ref;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1107;
                    pdu->reqid = 1107;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = NETSNMP_TSM_SECURITY_MODEL;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                    pdu->securityName = strdup(tsm_user);
                    pdu->securityNameLen = strlen(tsm_user);
                    pdu->contextEngineID =
                        netsnmp_memdup(tsm_eng, sizeof(tsm_eng));
                    pdu->contextEngineIDLen = sizeof(tsm_eng);
                    pdu->securityStateRef = tsm_ref;
                    for (i = 0; i < 10; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 100);
                    }
                    _t128_tsm_err_logs = 0;
                    logh = netsnmp_register_loghandler(
                        NETSNMP_LOGHANDLER_CALLBACK, LOG_DEBUG);
                    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                           SNMP_CALLBACK_LOGGING,
                                           _t128_tsm_log_cb, NULL);
                    _t128_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(tsm_slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    had_tm_data = (pdu->transport_data != NULL &&
                                   pdu->transport_data_length ==
                                       sizeof(*tm_ref));
                    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                             SNMP_CALLBACK_LOGGING,
                                             _t128_tsm_log_cb, NULL, 0);
                    netsnmp_remove_loghandler(logh);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(tsm_slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS && vb_cnt >= 1 && vb_cnt < 10 &&
                        _t128_cap_send_len > 0 && _t128_cap_send_len <= 600 &&
                        had_tm_data && _t128_tsm_err_logs == 0,
                        ("_build_initial_pdu_packet TSM trims cleanly "
                         "without transport_data LOG_ERR "
                         "(vb=%d, len=%d, errs=%d)",
                         vb_cnt, _t128_cap_send_len, _t128_tsm_err_logs));
                } else {
                    free(tm_ref);
                    free(tsm_ref);
                    if (pdu)
                        snmp_free_pdu(pdu);
                    OK(0, "allocated SNMPv3 TSM bulk PDU");
                }
                snmp_sess_close(tsm_slp);
            } else {
                OK(0, "opened in-memory capture session for TSM");
            }
        }
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */

#ifndef NETSNMP_DISABLE_SNMPV2C
        /*
         * 4l-3. _build_initial_pdu_packet() bulk truncation for SNMPv2c:
         *       - msgMaxSize=1472 with 3 x 500B varbinds (reverse & forward)
         *         keeps 2 varbinds (>1000B, <=1472B) and parses cleanly
         *       - msgMaxSize=1472 with 3 x 600B varbinds keeps 2 varbinds
         *         (>1200B, <=1472B) instead of returning GENERR
         */
        {
            static u_char v2_comm[] = "t128comm";
            netsnmp_session tmpl;
            netsnmp_transport *tr;
            struct session_list *slp;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt, mode_i;

            tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tr) {
                tr->sock = NETSNMP_INVALID_SOCKET;
                tr->msgMaxSize = 65507;
                tr->f_send = _t128_cap_send;
                tr->f_close = _t128_cap_close;
            }
            snmp_sess_init(&tmpl);
            tmpl.version = SNMP_VERSION_2c;
            tmpl.community = v2_comm;
            tmpl.community_len = 8;
            tmpl.sndMsgMaxSize = 65507;
            tmpl.rcvMsgMaxSize = 65507;
            slp = tr ? snmp_sess_add(&tmpl, tr, NULL, NULL) : NULL;

            if (slp) {
                for (mode_i = 0; mode_i < 2; mode_i++) {
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE,
                                           mode_i == 0 ? 1 : 0);
#else
                    if (mode_i == 0)
                        continue;
#endif
                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        pdu->version = SNMP_VERSION_2c;
                        pdu->reqid = 1200 + mode_i;
                        pdu->msgMaxSize = SNMP_MAX_MSG_SIZE;
                        pdu->community = netsnmp_memdup(v2_comm, 8);
                        pdu->community_len = 8;
                        for (i = 0; i < 3; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        _t128_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS && vb_cnt == 2 &&
                            _t128_cap_send_len > 1000 &&
                            _t128_cap_send_len <= SNMP_MAX_MSG_SIZE,
                            ("_build_initial_pdu_packet SNMPv2c 3x500B keeps "
                             "2 varbinds within 1472B (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t128_cap_send_len));
                        if (rc == SNMPERR_SUCCESS &&
                            _t128_cap_send_len > 0 &&
                            (size_t)_t128_cap_send_len <=
                                sizeof(_t128_cap_send_buf)) {
                            netsnmp_session p_sess;
                            netsnmp_pdu *parsed = snmp_pdu_create(0);

                            snmp_sess_init(&p_sess);
                            p_sess.version = SNMP_VERSION_2c;
                            if (parsed) {
                                int p_rc = snmp_parse(NULL, &p_sess, parsed,
                                                      _t128_cap_send_buf,
                                                      (size_t)
                                                      _t128_cap_send_len);

                                OKF(p_rc == SNMPERR_SUCCESS &&
                                    parsed->command == SNMP_MSG_RESPONSE &&
                                    parsed->errstat == SNMP_ERR_NOERROR &&
                                    count_varbinds(parsed->variables) == 2,
                                    ("_build_initial_pdu_packet SNMPv2c "
                                     "trimmed wire packet parses cleanly "
                                     "(%s, rc=%d, vb=%d)",
                                     mode_i == 0 ? "reverse" : "forward",
                                     p_rc,
                                     count_varbinds(parsed->variables)));
                                snmp_free_pdu(parsed);
                            } else {
                                OK(0, "allocated SNMPv2c wire parse PDU");
                            }
                        }
                    } else {
                        OK(0, "allocated SNMPv2c 3x500B bulk PDU");
                    }

                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        oid o2[10];

                        pdu->version = SNMP_VERSION_2c;
                        pdu->reqid = 1210 + mode_i;
                        pdu->msgMaxSize = SNMP_MAX_MSG_SIZE;
                        pdu->community = netsnmp_memdup(v2_comm, 8);
                        pdu->community_len = 8;
                        snmp_pdu_add_variable(pdu, b_oid_base,
                                              OID_LENGTH(b_oid_base),
                                              ASN_OCTET_STR, payload, 600);
                        memcpy(o2, b_oid_base, sizeof(b_oid_base));
                        o2[9] = 2;
                        snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                              ASN_OCTET_STR, payload, 600);
                        o2[9] = 3;
                        snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                              ASN_OCTET_STR, payload, 600);
                        _t128_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS && vb_cnt == 2 &&
                            _t128_cap_send_len > 1200 &&
                            _t128_cap_send_len <= SNMP_MAX_MSG_SIZE,
                            ("_build_initial_pdu_packet SNMPv2c >484B first "
                             "varbind succeeds (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t128_cap_send_len));
                    } else {
                        OK(0, "allocated SNMPv2c >484B first varbind PDU");
                    }
                }
                /* Forward-mode retransmit via snmp_sess_timeout() > 2048B. */
                {
                    netsnmp_session r_tmpl;
                    netsnmp_transport *r_tr;
                    struct session_list *r_slp;
                    netsnmp_pdu *r_pdu;

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    r_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                    if (r_tr) {
                        r_tr->sock = NETSNMP_INVALID_SOCKET;
                        r_tr->msgMaxSize = 4096;
                        r_tr->f_send = _t128_cap_send;
                        r_tr->f_close = _t128_cap_close;
                    }
                    snmp_sess_init(&r_tmpl);
                    r_tmpl.version = SNMP_VERSION_2c;
                    r_tmpl.community = v2_comm;
                    r_tmpl.community_len = 8;
                    r_tmpl.timeout = 1000;
                    r_tmpl.retries = 1;
                    r_tmpl.sndMsgMaxSize = 4096;
                    r_slp = r_tr ? snmp_sess_add(&r_tmpl, r_tr, NULL, NULL) :
                        NULL;
                    r_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (r_slp && r_pdu) {
                        r_pdu->version = SNMP_VERSION_2c;
                        r_pdu->reqid = 1220;
                        r_pdu->msgMaxSize = 4096;
                        r_pdu->community = netsnmp_memdup(v2_comm, 8);
                        r_pdu->community_len = 8;
                        for (i = 0; i < 5; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(r_pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        _t128_cap_send_calls = 0;
                        _t128_cap_send_len = 0;
                        if (snmp_sess_send(r_slp, r_pdu) == 0) {
                            snmp_free_pdu(r_pdu);
                            OK(0, "sent >2048B forward SNMPv2c GET");
                        } else {
                            int first_len = _t128_cap_send_len;
                            struct timeval r_start, r_now;

                            netsnmp_get_monotonic_clock(&r_start);
                            _t128_cap_send_len = 0;
                            while (_t128_cap_send_calls < 2) {
#ifdef WIN32
                                Sleep(2);
#else
                                struct timeval rtv;

                                rtv.tv_sec = 0;
                                rtv.tv_usec = 2000;
                                select(0, NULL, NULL, NULL, &rtv);
#endif
                                snmp_sess_timeout(r_slp);
                                netsnmp_get_monotonic_clock(&r_now);
                                if ((r_now.tv_sec - r_start.tv_sec) * 1000000L +
                                    (r_now.tv_usec - r_start.tv_usec) >= 100000)
                                    break;
                            }
                            OKF(_t128_cap_send_calls == 2 &&
                                first_len > 2048 && first_len <= 4096 &&
                                _t128_cap_send_len == first_len,
                                ("snmp_sess_timeout retransmits >2048B forward "
                                 "PDU (calls=%d first=%d resend=%d)",
                                 _t128_cap_send_calls, first_len,
                                 _t128_cap_send_len));
                        }
                    } else {
                        if (r_pdu)
                            snmp_free_pdu(r_pdu);
                        OK(0, "setup forward >2048B retransmit test");
                    }
                    if (r_slp)
                        snmp_sess_close(r_slp);
                }
                snmp_sess_close(slp);
            } else {
                OK(0, "opened in-memory capture session for SNMPv2c");
            }
        }
#endif /* !NETSNMP_DISABLE_SNMPV2C */

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_REVERSE_ENCODE, orig_rev);
#endif

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && !defined(WIN32)
        /*
         * 4l-4. snmp_synch_response_cb() forwards OP_DISCONNECT to orig_cb,
         *       gates SNMP_FLAGS_RESP_CALLBACK on !lstate.disconnected,
         *       preserves callback overrides made in orig_cb, and pins
         *       read_depth when orig_cb closes the session.
         */
        {
            netsnmp_transport *sc_lis;
            struct sockaddr_in sc_sin;
            socklen_t sc_sinlen = sizeof(sc_sin);

            memset(&sc_sin, 0, sizeof(sc_sin));
            sc_lis = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
            if (sc_lis &&
                getsockname(sc_lis->sock, (struct sockaddr *)&sc_sin,
                            &sc_sinlen) == 0) {
                static u_char sc_comm[] = "public";
                char sc_dest[32];
                size_t sc_i;

                snprintf(sc_dest, sizeof(sc_dest), "tcp:127.0.0.1:%u",
                         (unsigned)ntohs(sc_sin.sin_port));
                OK(_t128_accept_wait(sc_lis, 1000) < 0,
                   "_t128_accept_wait times out cleanly without pending peer");
                for (sc_i = 0; sc_i < 6; sc_i++) {
                    netsnmp_transport *sc_tr;
                    netsnmp_session sc_tmpl, *sc_ss = NULL;
                    struct session_list *sc_slp = NULL;
                    struct _t128_synch_ctx sc_ctx;
                    void (*resp_fn)(void) = _t128_synch_resp_cb;
                    int sc_cfd;

                    sc_tr = netsnmp_tdomain_transport(sc_dest, 0, "tcp");
                    sc_cfd = sc_tr ? _t128_accept_wait(sc_lis, 1000000) : -1;
                    snmp_sess_init(&sc_tmpl);
                    sc_tmpl.version = SNMP_VERSION_2c;
                    sc_tmpl.retries = 0;
                    sc_tmpl.timeout = 500000;
                    sc_tmpl.community = sc_comm;
                    sc_tmpl.community_len = sizeof(sc_comm) - 1;
                    memset(&sc_ctx, 0, sizeof(sc_ctx));
                    sc_ctx.close_in_cb = (sc_i == 0 || sc_i == 4 || sc_i == 5);
                    sc_ctx.next_cb = _t128_synch_next_cb;
                    if (sc_i != 2) {
                        sc_tmpl.callback = _t128_synch_orig_cb;
                        sc_tmpl.callback_magic = &sc_ctx;
                    }
                    sc_tmpl.flags |= SNMP_FLAGS_RESP_CALLBACK;
                    memcpy(&sc_tmpl.myvoid, &resp_fn, sizeof(sc_tmpl.myvoid));
                    if (sc_tr && sc_cfd >= 0) {
                        if (sc_i == 3 || sc_i == 5) {
                            sc_slp = snmp_sess_add(&sc_tmpl, sc_tr,
                                                   NULL, NULL);
                            sc_ss = sc_slp ? snmp_sess_session(sc_slp) : NULL;
                            if (sc_i == 5)
                                sc_ctx.close_slp = sc_slp;
                        } else {
                            sc_ss = snmp_add(&sc_tmpl, sc_tr, NULL, NULL);
                            if (sc_i == 4 && sc_ss)
                                sc_slp = snmp_sess_pointer(sc_ss);
                        }
                    }
                    if (sc_ss && sc_cfd >= 0 &&
                        (sc_i < 3 || sc_slp != NULL)) {
                        netsnmp_pdu *sc_req, *sc_resp = NULL;
                        int sc_rc;

                        close(sc_cfd);
                        sc_cfd = -1;
                        _t128_synch_resp_cb_calls = 0;
                        sc_req = snmp_pdu_create(SNMP_MSG_GET);
                        if (sc_req) {
                            snmp_add_null_var(sc_req, b_oid_base,
                                              OID_LENGTH(b_oid_base));
                            if (sc_i >= 3)
                                sc_rc = snmp_sess_synch_response(
                                    sc_slp, sc_req, &sc_resp);
                            else
                                sc_rc = snmp_synch_response(
                                    sc_ss, sc_req, &sc_resp);
                        } else {
                            sc_rc = -999;
                        }
                        if (sc_i == 0 || sc_i == 4 || sc_i == 5) {
                            OKF(sc_rc == STAT_ERROR && sc_resp == NULL &&
                                sc_ctx.disconnect_calls == 1 &&
                                sc_ctx.dummy_calls == 0 &&
                                _t128_synch_resp_cb_calls == 0 &&
                                (sc_i == 5 || snmp_sess_pointer(sc_ss) == NULL),
                                ("%s close-in-cb disconnect "
                                 "(rc=%d dc=%d rcb=%d)",
                                 sc_i == 0 ? "snmp_synch_response_cb" :
                                 sc_i == 5 ? "single-session snmp_sess_close" :
                                             "snmp_sess_synch_response",
                                 sc_rc, sc_ctx.disconnect_calls,
                                 _t128_synch_resp_cb_calls));
                        } else if (sc_i == 2) {
                            OKF(sc_rc == STAT_ERROR && sc_resp == NULL &&
                                _t128_synch_resp_cb_calls == 0 &&
                                sc_ss->callback == NULL &&
                                sc_ss->callback_magic == NULL,
                                ("snmp_synch_response_cb NULL orig_cb "
                                 "disconnect suppresses RESP_CALLBACK "
                                 "(rc=%d rcb=%d)",
                                 sc_rc, _t128_synch_resp_cb_calls));
                            snmp_close(sc_ss);
                        } else {
                            OKF(sc_rc == STAT_ERROR && sc_resp == NULL &&
                                sc_ctx.disconnect_calls == 1 &&
                                sc_ctx.dummy_calls == 0 &&
                                _t128_synch_resp_cb_calls == 0 &&
                                sc_ss->callback == _t128_synch_next_cb,
                                ("%s preserves swapped cb "
                                 "(rc=%d dc=%d rcb=%d)",
                                 sc_i == 1 ? "snmp_synch_response_cb" :
                                             "snmp_sess_synch_response",
                                 sc_rc, sc_ctx.disconnect_calls,
                                 _t128_synch_resp_cb_calls));
                            if (sc_i == 3)
                                snmp_sess_close(sc_slp);
                            else
                                snmp_close(sc_ss);
                        }
                        if (sc_resp)
                            snmp_free_pdu(sc_resp);
                    } else {
                        OK(0, "setup snmp_synch_response_cb disconnect test");
                        if (sc_cfd >= 0)
                            close(sc_cfd);
                        if ((sc_i == 3 || sc_i == 5) && sc_slp)
                            snmp_sess_close(sc_slp);
                        else if (sc_ss)
                            snmp_close(sc_ss);
                        else
                            _t128_close_transport(sc_tr);
                    }
                }
                for (sc_i = 0; sc_i < 2; sc_i++) {
                    netsnmp_transport *sc_tr;
                    netsnmp_session sc_tmpl, *sc_ss = NULL;
                    struct session_list *sc_slp = NULL;
                    struct _t128_synch_ctx sc_ctx;
                    int sc_cfd;

                    sc_tr = netsnmp_tdomain_transport(sc_dest, 0, "tcp");
                    sc_cfd = sc_tr ? _t128_accept_wait(sc_lis, 1000000) : -1;
                    snmp_sess_init(&sc_tmpl);
                    sc_tmpl.version = SNMP_VERSION_2c;
                    sc_tmpl.retries = 0;
                    sc_tmpl.timeout = 500000;
                    sc_tmpl.community = sc_comm;
                    sc_tmpl.community_len = sizeof(sc_comm) - 1;
                    memset(&sc_ctx, 0, sizeof(sc_ctx));
                    sc_tmpl.callback = _t128_synch_orig_cb;
                    sc_tmpl.callback_magic = &sc_ctx;
                    if (sc_tr && sc_cfd >= 0) {
                        sc_slp = snmp_sess_add(&sc_tmpl, sc_tr, NULL, NULL);
                        sc_ss = sc_slp ? snmp_sess_session(sc_slp) : NULL;
                    }
                    if (sc_ss && sc_cfd >= 0) {
                        _t128_poll_close_slp = sc_slp;
                        _t128_poll_pending_calls = 0;
                        _t128_poll_close_on_pending = (sc_i == 0);
                        _t128_poll_alive_in_pending = 0;
                        if (sc_i == 1) {
                            sc_ctx.close_slp = sc_slp;
                            close(sc_cfd);
                            sc_cfd = -1;
                        }
                        sc_tr->f_pending = _t128_poll_close_pending;
                        snmp_sess_poll(sc_slp);
                        _t128_poll_close_slp = NULL;
                        if (sc_cfd >= 0) {
                            close(sc_cfd);
                            sc_cfd = -1;
                        }
                        if (sc_i == 0) {
                            OKF(_t128_poll_pending_calls == 1 &&
                                _t128_poll_alive_in_pending == 1,
                                ("snmp_sess_poll defers close while "
                                 "poll_depth > 0 (calls=%d alive=%d)",
                                 _t128_poll_pending_calls,
                                 _t128_poll_alive_in_pending));
                        } else {
                            OKF(_t128_poll_pending_calls == 1 &&
                                sc_ctx.disconnect_calls == 1,
                                ("snmp_sess_poll disconnect callback "
                                 "defers close (calls=%d dc=%d)",
                                 _t128_poll_pending_calls,
                                 sc_ctx.disconnect_calls));
                        }
                    } else {
                        OK(0, "setup snmp_sess_poll close-deferral test");
                        if (sc_cfd >= 0)
                            close(sc_cfd);
                        if (sc_slp)
                            snmp_sess_close(sc_slp);
                        else
                            _t128_close_transport(sc_tr);
                    }
                }
            } else {
                OK(0, "opened TCP listener for snmp_synch_response_cb test");
            }
            if (sc_lis) {
                sc_lis->f_close(sc_lis);
                netsnmp_transport_free(sc_lis);
            }
        }
#endif /* TCP_DOMAIN && !NO_LISTEN && !DISABLE_SNMPV2C && !WIN32 */
    }

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
    /*
     * 4m. handle_disconnect_packet() guards NULL paramName, unlinks sinks,
     *     netsnmp_send_traps() advances safely via next_sink, and
     *     notifyTable_register_notifications() populates ss->paramName early.
     */
    {
        netsnmp_transport *t1_tr, *t2_tr;
        netsnmp_session t_tmpl, *t1_ss, *t2_ss;
#ifdef NETSNMP_DISABLE_SNMPV2C
        static u_char t_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x0b };
        static char t_user[] = "t128trap";
#else
        static u_char t_comm[] = "public";
#endif
        int t_ver =
#ifndef NETSNMP_DISABLE_SNMPV2C
            SNMP_VERSION_2c;
#else
            SNMP_VERSION_3;
#endif
        int add1 = 0, add2 = 0;

        snmpd_free_trapsinks();
        snmp_sess_init(&t_tmpl);
        t_tmpl.version = t_ver;
        t_tmpl.callback = handle_disconnect_packet;
#ifndef NETSNMP_DISABLE_SNMPV2C
        t_tmpl.community = t_comm;
        t_tmpl.community_len = sizeof(t_comm) - 1;
#else
        t_tmpl.securityModel = SNMP_SEC_MODEL_USM;
        t_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        t_tmpl.securityName = t_user;
        t_tmpl.securityNameLen = strlen(t_user);
        t_tmpl.securityEngineID = t_eng;
        t_tmpl.securityEngineIDLen = sizeof(t_eng);
#endif
        t2_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
        t1_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
        if (t2_tr) {
            t2_tr->sock = NETSNMP_INVALID_SOCKET;
            t2_tr->msgMaxSize = 65507;
            t2_tr->f_send = _t128_trap_sink2_send;
            t2_tr->f_close = _t128_cap_close;
        }
        if (t1_tr) {
            t1_tr->sock = NETSNMP_INVALID_SOCKET;
            t1_tr->msgMaxSize = 65507;
            t1_tr->f_send = _t128_trap_self_disconnect_send;
            t1_tr->f_close = _t128_cap_close;
        }
        t2_ss = t2_tr ? snmp_add(&t_tmpl, t2_tr, NULL, NULL) : NULL;
        t1_ss = t1_tr ? snmp_add(&t_tmpl, t1_tr, NULL, NULL) : NULL;
        if (t2_ss && t1_ss) {
            int rem_res = 0;

            add2 = add_trap_session(t2_ss, SNMP_MSG_TRAP2, 0, t_ver);
            add1 = add_trap_session(t1_ss, SNMP_MSG_TRAP2, 0, t_ver);

            _t128_trap_sink1_sends = 0;
            _t128_trap_sink2_sends = 0;
            _t128_trap_self_sess = t1_ss;
            if (add1 && add2)
                send_easy_trap(SNMP_TRAP_COLDSTART, 0);
#ifndef NETSNMP_FEATURE_REMOVE_REMOVE_TRAP_SESSION
            rem_res = remove_trap_session(t1_ss);
#endif
            OKF(add1 && add2 && _t128_trap_sink1_sends == 1 &&
                _t128_trap_sink2_sends == 1 && _t128_trap_self_sess == NULL &&
                rem_res == 0,
                ("netsnmp_send_traps survives mid-loop sink unlink with NULL "
                 "paramName (s1=%d s2=%d)",
                 _t128_trap_sink1_sends, _t128_trap_sink2_sends));

            /* Duplicate add_trap_session(t1_ss) x2 before t2_ss. */
            {
                int add1a, add1b, rem_dup = 0;

                add1a = add_trap_session(t1_ss, SNMP_MSG_TRAP2, 0, t_ver);
                add1b = add_trap_session(t1_ss, SNMP_MSG_TRAP2, 0, t_ver);
                _t128_trap_sink1_sends = 0;
                _t128_trap_sink2_sends = 0;
                _t128_trap_self_sess = t1_ss;
                if (add1a && add1b)
                    send_easy_trap(SNMP_TRAP_COLDSTART, 0);
#ifndef NETSNMP_FEATURE_REMOVE_REMOVE_TRAP_SESSION
                rem_dup = remove_trap_session(t1_ss);
#endif
                OKF(add1a && add1b && _t128_trap_sink1_sends == 1 &&
                    _t128_trap_sink2_sends == 1 &&
                    _t128_trap_self_sess == NULL && rem_dup == 0,
                    ("netsnmp_send_traps survives duplicate sink unlink "
                     "(s1=%d s2=%d)",
                     _t128_trap_sink1_sends, _t128_trap_sink2_sends));
            }
            snmpd_free_trapsinks();
            if (snmp_sess_pointer(t1_ss) != NULL)
                snmp_close(t1_ss);

            /* Non-head middle sink unlink: [nh_s[2], nh_s[1], nh_s[0]]. */
            {
                netsnmp_session *nh_s[3] = {NULL, NULL, NULL};
                int nh_ok = 1;
                int nh_i;

                for (nh_i = 0; nh_i < 3; nh_i++) {
                    netsnmp_transport *nh_tr =
                        SNMP_MALLOC_TYPEDEF(netsnmp_transport);

                    if (!nh_tr) {
                        nh_ok = 0;
                        break;
                    }
                    nh_tr->sock = NETSNMP_INVALID_SOCKET;
                    nh_tr->msgMaxSize = 65507;
                    nh_tr->f_send = (nh_i == 1)
                        ? _t128_trap_self_disconnect_send
                        : _t128_trap_sink2_send;
                    nh_tr->f_close = _t128_cap_close;
                    nh_s[nh_i] = snmp_add(&t_tmpl, nh_tr, NULL, NULL);
                    if (!nh_s[nh_i] ||
                        !add_trap_session(nh_s[nh_i], SNMP_MSG_TRAP2, 0,
                                          t_ver)) {
                        nh_ok = 0;
                        break;
                    }
                }
                _t128_trap_sink1_sends = 0;
                _t128_trap_sink2_sends = 0;
                _t128_trap_self_sess = nh_s[1];
                if (nh_ok) {
                    send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                    send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                }
                OKF(nh_ok && _t128_trap_sink1_sends == 1 &&
                    _t128_trap_sink2_sends == 4 &&
                    _t128_trap_self_sess == NULL,
                    ("netsnmp_send_traps unlinks non-head sink cleanly "
                     "(s1=%d s2=%d)",
                     _t128_trap_sink1_sends, _t128_trap_sink2_sends));
                snmpd_free_trapsinks();
                for (nh_i = 0; nh_i < 3; nh_i++) {
                    if (nh_s[nh_i] && snmp_sess_pointer(nh_s[nh_i]) != NULL)
                        snmp_close(nh_s[nh_i]);
                }
            }
        } else {
            if (t1_ss)
                snmp_close(t1_ss);
            if (t2_ss)
                snmp_close(t2_ss);
            OK(0, "setup trap sink mid-loop disconnect test");
        }
    }
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

#if defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE) && \
    defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETADDRENTRY_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETPARAMSENTRY_DATA_MODULE) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)) && \
    defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_NO_LISTEN_SUPPORT) && !defined(WIN32)
    {
        netsnmp_transport *t_listener;
        struct sockaddr_in t_sin;
        socklen_t t_sinlen = sizeof(t_sin);

        snmpd_free_trapsinks();
        init_snmpTargetAddrEntry_data();
        init_snmpTargetParamsEntry_data();
        init_snmpNotifyTable_data();

        memset(&t_sin, 0, sizeof(t_sin));
        t_listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
        if (t_listener &&
            getsockname(t_listener->sock, (struct sockaddr *)&t_sin,
                        &t_sinlen) == 0) {
            char port_s[16];

            snprintf(port_s, sizeof(port_s), "%u",
                     (unsigned)ntohs(t_sin.sin_port));

#ifndef NETSNMP_DISABLE_SNMPV2C
            {
                netsnmp_session *early_ss;
                int t_cfd;

                early_ss = netsnmp_create_v1v2_notification_session(
                    "tcp:127.0.0.1", port_s, "public", NULL, SNMP_VERSION_2c,
                    SNMP_MSG_TRAP2, "t128early", "t128tag", NULL);
                t_cfd = early_ss ? _t128_accept_wait(t_listener, 1000000) : -1;
                if (early_ss && t_cfd >= 0) {
                    int early_populated = (early_ss->paramName != NULL &&
                                           strcmp(early_ss->paramName,
                                                  "t128early") == 0);
                    int addr_before =
                        (get_addrForName2("t128early", 9) != NULL &&
                         get_notifyTable2("t128early", 9) != NULL);
                    int step;

                    close(t_cfd);
                    t_cfd = -1;
                    for (step = 0;
                         step < 6 && snmp_sess_pointer(early_ss) != NULL;
                         step++) {
                        fd_set fdset;
                        struct timeval tv;
                        int numfds = 0, block = 1;

                        FD_ZERO(&fdset);
                        snmp_select_info(&numfds, &fdset, &tv, &block);
                        if (snmp_sess_pointer(early_ss) == NULL)
                            break;
                        tv.tv_sec = 0;
                        tv.tv_usec = 50000;
                        if (numfds > 0 &&
                            select(numfds, &fdset, NULL, NULL, &tv) > 0)
                            snmp_read(&fdset);
                    }
                    send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                    OKF(early_populated && addr_before &&
                        get_addrForName2("t128early", 9) == NULL &&
                        get_notifyTable2("t128early", 9) == NULL &&
                        snmp_sess_pointer(early_ss) == NULL,
                        ("early TCP trap disconnect cleans notify tables and "
                         "prevents UAF (pop=%d addr=%d)",
                         early_populated, addr_before));
                } else {
                    OK(0, "setup early TCP trap disconnect notify test");
                    if (t_cfd >= 0)
                        close(t_cfd);
                    if (early_ss && snmp_sess_pointer(early_ss) != NULL)
                        snmp_close(early_ss);
                }
            }

            /* Payload-carrying send_v2trap() / v1 early TCP disconnect. */
            {
                static const oid tp_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
                static const oid cs_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 5, 1 };
                static const oid pv_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 40,
                                              1, 0 };
                netsnmp_session *pv2_ss;
                int pv2_cfd;

                pv2_ss = netsnmp_create_v1v2_notification_session(
                    "tcp:127.0.0.1", port_s, "public", NULL, SNMP_VERSION_2c,
                    SNMP_MSG_TRAP2, "t128pv2", "t128pvtag", NULL);
                pv2_cfd = pv2_ss ?
                    _t128_accept_wait(t_listener, 1000000) : -1;
                if (pv2_ss && pv2_cfd >= 0) {
                    int pop = (pv2_ss->paramName != NULL &&
                               strcmp(pv2_ss->paramName, "t128pv2") == 0);
                    int ab = (get_addrForName2("t128pv2", 7) != NULL &&
                              get_notifyTable2("t128pv2", 7) != NULL);
                    netsnmp_variable_list *tvars = NULL;
                    int step;

                    close(pv2_cfd);
                    pv2_cfd = -1;
                    for (step = 0;
                         step < 6 && snmp_sess_pointer(pv2_ss) != NULL;
                         step++) {
                        fd_set fdset;
                        struct timeval tv;
                        int numfds = 0, block = 1;

                        FD_ZERO(&fdset);
                        snmp_select_info(&numfds, &fdset, &tv, &block);
                        if (snmp_sess_pointer(pv2_ss) == NULL)
                            break;
                        tv.tv_sec = 0;
                        tv.tv_usec = 50000;
                        if (numfds > 0 &&
                            select(numfds, &fdset, NULL, NULL, &tv) > 0)
                            snmp_read(&fdset);
                    }
                    snmp_varlist_add_variable(&tvars, tp_oid,
                                              OID_LENGTH(tp_oid),
                                              ASN_OBJECT_ID, cs_oid,
                                              sizeof(cs_oid));
                    snmp_varlist_add_variable(&tvars, pv_oid,
                                              OID_LENGTH(pv_oid),
                                              ASN_OCTET_STR, "pv2", 3);
                    if (tvars) {
                        send_v2trap(tvars);
                        snmp_free_varbind(tvars);
                    }
                    OKF(pop && ab &&
                        get_addrForName2("t128pv2", 7) == NULL &&
                        get_notifyTable2("t128pv2", 7) == NULL &&
                        snmp_sess_pointer(pv2_ss) == NULL,
                        ("payload send_v2trap() early TCP disconnect cleans "
                         "tables safely (pop=%d ab=%d)", pop, ab));
                } else {
                    OK(0, "setup payload send_v2trap() early TCP test");
                    if (pv2_cfd >= 0)
                        close(pv2_cfd);
                    if (pv2_ss && snmp_sess_pointer(pv2_ss) != NULL)
                        snmp_close(pv2_ss);
                }
            }
#ifndef NETSNMP_DISABLE_SNMPV1
            {
                static const oid ent_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 41 };
                static const oid pv_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 40,
                                              2, 0 };
                netsnmp_session *pv1_ss;
                int pv1_cfd;

                pv1_ss = netsnmp_create_v1v2_notification_session(
                    "tcp:127.0.0.1", port_s, "public", NULL, SNMP_VERSION_1,
                    SNMP_MSG_TRAP, "t128pv1", "t128pv1tag", NULL);
                pv1_cfd = pv1_ss ?
                    _t128_accept_wait(t_listener, 1000000) : -1;
                if (pv1_ss && pv1_cfd >= 0) {
                    int pop = (pv1_ss->paramName != NULL &&
                               strcmp(pv1_ss->paramName, "t128pv1") == 0);
                    int ab = (get_addrForName2("t128pv1", 7) != NULL &&
                              get_notifyTable2("t128pv1", 7) != NULL);
                    netsnmp_variable_list *tvars = NULL;
                    int step;

                    close(pv1_cfd);
                    pv1_cfd = -1;
                    for (step = 0;
                         step < 6 && snmp_sess_pointer(pv1_ss) != NULL;
                         step++) {
                        fd_set fdset;
                        struct timeval tv;
                        int numfds = 0, block = 1;

                        FD_ZERO(&fdset);
                        snmp_select_info(&numfds, &fdset, &tv, &block);
                        if (snmp_sess_pointer(pv1_ss) == NULL)
                            break;
                        tv.tv_sec = 0;
                        tv.tv_usec = 50000;
                        if (numfds > 0 &&
                            select(numfds, &fdset, NULL, NULL, &tv) > 0)
                            snmp_read(&fdset);
                    }
                    snmp_varlist_add_variable(&tvars, pv_oid,
                                              OID_LENGTH(pv_oid),
                                              ASN_OCTET_STR, "pv1", 3);
                    if (tvars) {
                        send_enterprise_trap_vars(6, 1, ent_oid,
                                                  OID_LENGTH(ent_oid), tvars);
                        snmp_free_varbind(tvars);
                    }
                    OKF(pop && ab &&
                        get_addrForName2("t128pv1", 7) == NULL &&
                        get_notifyTable2("t128pv1", 7) == NULL &&
                        snmp_sess_pointer(pv1_ss) == NULL,
                        ("payload SNMPv1 early TCP trap disconnect cleans "
                         "tables safely (pop=%d ab=%d)", pop, ab));
                } else {
                    OK(0, "setup payload SNMPv1 early TCP test");
                    if (pv1_cfd >= 0)
                        close(pv1_cfd);
                    if (pv1_ss && snmp_sess_pointer(pv1_ss) != NULL)
                        snmp_close(pv1_ss);
                }
            }
#endif /* !NETSNMP_DISABLE_SNMPV1 */
#endif /* !NETSNMP_DISABLE_SNMPV2C */

#ifdef NETSNMP_SECMOD_USM
            /*
             * 4m-2. TCP SNMPv3 INFORM probe disconnect inside
             *       send_notifications() / send_trap_to_sess() survives
             *       notify/target unregistration and close_sess==1 reap.
             */
            {
                static char v3_tuser[] = "t128v3trap";
                u_char local_eid[SNMP_MAXBUF_SMALL];
                size_t local_eid_len;
                struct usmUser *t_user;
                char t_dest[40];

                snprintf(t_dest, sizeof(t_dest), "tcp:127.0.0.1:%s", port_s);
                local_eid_len = snmpv3_get_engineID(local_eid,
                                                    sizeof(local_eid));
                t_user = usm_create_user();
                if (t_user) {
                    t_user->engineID = netsnmp_memdup(local_eid, local_eid_len);
                    t_user->engineIDLen = local_eid_len;
                    t_user->name = strdup(v3_tuser);
                    t_user->secName = strdup(v3_tuser);
                    usm_add_user(t_user);
                }

                /* 4m-2a: netsnmp_create_v3user_notification_session() */
                {
                    netsnmp_session *v3a, *v3b;
                    int cfd_a = -1, cfd_b = -1;

                    v3a = netsnmp_create_v3user_notification_session(
                        t_dest, v3_tuser, SNMP_SEC_LEVEL_NOAUTH, NULL,
                        SNMP_MSG_INFORM, NULL, 0, NULL, "t128v3a", "t128v3tag",
                        NULL);
                    cfd_a = v3a ? _t128_accept_wait(t_listener, 1000000) : -1;
                    v3b = netsnmp_create_v3user_notification_session(
                        t_dest, v3_tuser, SNMP_SEC_LEVEL_NOAUTH, NULL,
                        SNMP_MSG_INFORM, NULL, 0, NULL, "t128v3b", "t128v3tag",
                        NULL);
                    cfd_b = v3b ? _t128_accept_wait(t_listener, 1000000) : -1;
                    if (v3a && v3b && cfd_a >= 0 && cfd_b >= 0) {
                        close(cfd_a);
                        close(cfd_b);
                        cfd_a = -1;
                        cfd_b = -1;
                        send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                        OK(get_notifyTable2("t128v3a", 7) == NULL &&
                           get_notifyTable2("t128v3b", 7) == NULL &&
                           get_addrForName2("t128v3a", 7) == NULL &&
                           get_addrForName2("t128v3b", 7) == NULL,
                           "v3user TCP INFORM probe disconnect survives "
                           "send_notifications()");
                    } else {
                        OK(0, "setup v3user TCP INFORM probe test");
                    }
                    if (cfd_a >= 0)
                        close(cfd_a);
                    if (cfd_b >= 0)
                        close(cfd_b);
                    if (v3a && snmp_sess_pointer(v3a) != NULL)
                        snmp_close(v3a);
                    if (v3b && snmp_sess_pointer(v3b) != NULL)
                        snmp_close(v3b);
                }

                /* 4m-2b: snmpd_parse_config_trapsess() TCP v3 INFORM */
                {
                    char ts_line[160];
                    netsnmp_session *ts_sess = NULL;
                    struct targetAddrTable_struct *ts_ta;
                    int ts_cfd;

                    snprintf(ts_line, sizeof(ts_line),
                             "-name t128ts -tag t128ts -Ci -v3 -l noAuthNoPriv "
                             "-u %s -t 1 -r 0 %s", v3_tuser, t_dest);
                    snmpd_parse_config_trapsess("trapsess", ts_line);
                    ts_ta = get_addrForName2("t128ts", 6);
                    ts_sess = ts_ta ? ts_ta->sess : NULL;
                    ts_cfd = ts_sess ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    if (ts_sess && ts_cfd >= 0) {
                        close(ts_cfd);
                        ts_cfd = -1;
                        send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                        OK(get_notifyTable2("t128ts", 6) == NULL &&
                           get_addrForName2("t128ts", 6) == NULL,
                           "trapsess TCP v3 INFORM probe disconnect cleans "
                           "notify table cleanly");
                    } else {
                        OK(0, "setup trapsess TCP v3 INFORM probe test");
                    }
                    if (ts_cfd >= 0)
                        close(ts_cfd);
                    if (ts_sess && snmp_sess_pointer(ts_sess) != NULL)
                        snmp_close(ts_sess);
                }

                /* 4m-2c: close_sess == 1 frees sess inside send_trap_to_sess */
                {
                    netsnmp_transport *cs_tr;
                    netsnmp_session cs_tmpl, *cs_ss;
                    int cs_cfd = -1, cs_added = 0;

                    cs_tr = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    cs_cfd = cs_tr ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    snmp_sess_init(&cs_tmpl);
                    cs_tmpl.version = SNMP_VERSION_3;
                    cs_tmpl.retries = 0;
                    cs_tmpl.timeout = 500000;
                    cs_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                    cs_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cs_tmpl.securityName = v3_tuser;
                    cs_tmpl.securityNameLen = strlen(v3_tuser);
                    cs_tmpl.callback = handle_disconnect_packet;
                    cs_ss = (cs_tr && cs_cfd >= 0) ?
                        snmp_add(&cs_tmpl, cs_tr, NULL, NULL) : NULL;
                    if (cs_ss) {
                        cs_added = netsnmp_add_notification_session(
                            cs_ss, SNMP_MSG_INFORM, 1, SNMP_VERSION_3,
                            "t128cs1", "t128cs1", NULL);
                    } else if (cs_tr) {
                        _t128_close_transport(cs_tr);
                    }
                    if (cs_added && cs_cfd >= 0) {
                        close(cs_cfd);
                        cs_cfd = -1;
                        send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                        OK(snmp_sess_pointer(cs_ss) == NULL &&
                           get_notifyTable2("t128cs1", 7) == NULL &&
                           get_addrForName2("t128cs1", 7) == NULL,
                           "close_sess == 1 TCP v3 INFORM probe disconnect "
                           "frees sess safely");
                    } else {
                        OK(0, "setup close_sess==1 TCP v3 INFORM probe test");
                        if (cs_cfd >= 0)
                            close(cs_cfd);
                        if (cs_ss && snmp_sess_pointer(cs_ss) != NULL)
                            snmp_close(cs_ss);
                    }
                }

                /*
                 * 4m-2d: send_notifications() 3 rows (H1 -> H2 -> H3) where
                 * dispatching H1 unregisters shared-tag H2 and H3 still runs.
                 */
                {
                    netsnmp_session *h1, *h2, *h3;
                    int cfd1 = -1, cfd2 = -1, cfd3 = -1;

                    h1 = netsnmp_create_v3user_notification_session(
                        t_dest, v3_tuser, SNMP_SEC_LEVEL_NOAUTH, NULL,
                        SNMP_MSG_INFORM, NULL, 0, NULL, "t128h1", "t128sh",
                        NULL);
                    cfd1 = h1 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    h2 = netsnmp_create_v3user_notification_session(
                        t_dest, v3_tuser, SNMP_SEC_LEVEL_NOAUTH, NULL,
                        SNMP_MSG_INFORM, NULL, 0, NULL, "t128h2", "t128sh",
                        NULL);
                    cfd2 = h2 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    h3 = netsnmp_create_v3user_notification_session(
                        t_dest, v3_tuser, SNMP_SEC_LEVEL_NOAUTH, NULL,
                        SNMP_MSG_TRAP2, NULL, 0, NULL, "t128h3", "t128h3t",
                        NULL);
                    cfd3 = h3 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    if (h1 && h2 && h3 &&
                        cfd1 >= 0 && cfd2 >= 0 && cfd3 >= 0) {
                        u_char rxbuf[256];
                        fd_set rset;
                        struct timeval rtv;
                        ssize_t rx = 0;

                        close(cfd1);
                        close(cfd2);
                        cfd1 = -1;
                        cfd2 = -1;
                        send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                        FD_ZERO(&rset);
                        FD_SET(cfd3, &rset);
                        rtv.tv_sec = 0;
                        rtv.tv_usec = 50000;
                        if (select(cfd3 + 1, &rset, NULL, NULL, &rtv) > 0)
                            rx = recv(cfd3, rxbuf, sizeof(rxbuf), 0);
                        OKF(rx > 0 &&
                            get_notifyTable2("t128h1", 6) == NULL &&
                            get_notifyTable2("t128h2", 6) == NULL &&
                            get_notifyTable2("t128h3", 6) != NULL &&
                            get_addrForName2("t128h3", 6) != NULL,
                            ("send_notifications H1->H2->H3 delivers H3 after "
                             "H2 unlink (rx=%ld)", (long)rx));
                        netsnmp_unregister_notification("t128h3", 6);
                        if (snmp_sess_pointer(h3) != NULL)
                            snmp_close(h3);
                        h3 = NULL;
                    } else {
                        OK(0, "setup 3-row send_notifications cursor test");
                    }
                    if (cfd1 >= 0)
                        close(cfd1);
                    if (cfd2 >= 0)
                        close(cfd2);
                    if (cfd3 >= 0)
                        close(cfd3);
                    if (h1 && snmp_sess_pointer(h1) != NULL)
                        snmp_close(h1);
                    if (h2 && snmp_sess_pointer(h2) != NULL)
                        snmp_close(h2);
                    if (h3 && snmp_sess_pointer(h3) != NULL)
                        snmp_close(h3);
                }

                /*
                 * 4m-2e: notifyTable_register_notifications() close_sess==0
                 * leaves caller's session open on failure, and duplicate name
                 * preserves prior TargetAddr/TargetParam/NotifyTable rows.
                 */
                {
                    netsnmp_session ns_tmpl, *ns_ss = NULL, *bad_ss;
                    netsnmp_transport *ns_tr = NULL, *bad_tr;
                    struct session_list *bad_slp;
                    netsnmp_session *dup1 = NULL, *dup2 = NULL, *dup3 = NULL;
                    netsnmp_transport *dt1 = NULL, *dt2 = NULL, *dt3 = NULL;
                    int c_bad = -1, c_ns = -1, c1 = -1, c2 = -1, c3 = -1;
                    int bad_rc = -1, ns_rc = -1;
                    int d1_rc = 0, d2_rc = -1, d3_rc = -1;

                    bad_tr = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    c_bad = bad_tr ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    snmp_sess_init(&ns_tmpl);
                    ns_tmpl.version = SNMP_VERSION_3;
                    ns_tmpl.retries = 0;
                    ns_tmpl.timeout = 50000;
                    ns_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                    ns_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                    ns_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    ns_tmpl.securityEngineID = local_eid;
                    ns_tmpl.securityEngineIDLen = local_eid_len;
                    bad_slp = (bad_tr && c_bad >= 0) ?
                        snmp_sess_add(&ns_tmpl, bad_tr, NULL, NULL) : NULL;
                    bad_ss = bad_slp ? snmp_sess_session(bad_slp) : NULL;
                    if (bad_ss)
                        bad_rc = add_trap_session(bad_ss, SNMP_MSG_TRAP2, 0,
                                                  SNMP_VERSION_3);
                    else if (c_bad < 0)
                        _t128_close_transport(bad_tr);

                    ns_tr = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    c_ns = ns_tr ? _t128_accept_wait(t_listener, 1000000) : -1;
                    ns_ss = (ns_tr && c_ns >= 0) ?
                        snmp_add(&ns_tmpl, ns_tr, NULL, NULL) : NULL;
                    if (ns_ss) {
                        ns_rc = add_trap_session(ns_ss, SNMP_MSG_TRAP2, 0,
                                                 SNMP_VERSION_3);
                    } else if (c_ns < 0) {
                        _t128_close_transport(ns_tr);
                    }
                    OKF(bad_rc == 0 && bad_slp != NULL && ns_rc == 0 &&
                        ns_ss != NULL && snmp_sess_pointer(ns_ss) != NULL &&
                        ns_ss->paramName == NULL,
                        ("close_sess==0 leaves caller session open on reg "
                         "failure (bad_rc=%d ns_rc=%d)", bad_rc, ns_rc));
                    if (bad_slp)
                        snmp_sess_close(bad_slp);
                    if (ns_ss && snmp_sess_pointer(ns_ss) != NULL)
                        snmp_close(ns_ss);
                    if (c_bad >= 0)
                        close(c_bad);
                    if (c_ns >= 0)
                        close(c_ns);

                    ns_tmpl.securityName = v3_tuser;
                    ns_tmpl.securityNameLen = strlen(v3_tuser);
                    dt1 = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    c1 = dt1 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    dup1 = (dt1 && c1 >= 0) ?
                        snmp_add(&ns_tmpl, dt1, NULL, NULL) : NULL;
                    if (c1 < 0)
                        _t128_close_transport(dt1);

                    dt2 = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    c2 = dt2 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    dup2 = (dt2 && c2 >= 0) ?
                        snmp_add(&ns_tmpl, dt2, NULL, NULL) : NULL;
                    if (c2 < 0)
                        _t128_close_transport(dt2);

                    dt3 = netsnmp_tdomain_transport(t_dest, 0, "tcp");
                    c3 = dt3 ? _t128_accept_wait(t_listener, 1000000) : -1;
                    dup3 = (dt3 && c3 >= 0) ?
                        snmp_add(&ns_tmpl, dt3, NULL, NULL) : NULL;
                    if (c3 < 0)
                        _t128_close_transport(dt3);

                    if (dup1 && dup2 && dup3) {
                        d1_rc = netsnmp_add_closable_notification_session(
                            dup1, 0, SNMP_MSG_TRAP2, 0, SNMP_VERSION_3,
                            "t128dup", "t128dup", NULL);
                        d2_rc = netsnmp_add_closable_notification_session(
                            dup2, 0, SNMP_MSG_TRAP2, 0, SNMP_VERSION_3,
                            "t128dup", "t128dup", NULL);
                        d3_rc = netsnmp_add_closable_notification_session(
                            dup3, 1, SNMP_MSG_TRAP2, 0, SNMP_VERSION_3,
                            "t128dup", "t128dup", NULL);
                        OKF(d1_rc == 1 && d2_rc == 0 && d3_rc == 0 &&
                            snmp_sess_pointer(dup2) != NULL &&
                            dup2->paramName == NULL &&
                            snmp_sess_pointer(dup3) == NULL &&
                            get_addrForName2("t128dup", 7) != NULL &&
                            get_paramEntry2("t128dup", 7) != NULL &&
                            get_notifyTable2("t128dup", 7) != NULL &&
                            dup1->paramName != NULL &&
                            strcmp(dup1->paramName, "t128dup") == 0,
                            ("duplicate explicit name preserves prior rows "
                             "(d1=%d d2=%d d3=%d)", d1_rc, d2_rc, d3_rc));
                        netsnmp_unregister_notification("t128dup", 7);
                    } else {
                        OK(0, "setup duplicate explicit name reg test");
                    }
                    if (dup1 && snmp_sess_pointer(dup1) != NULL)
                        snmp_close(dup1);
                    if (dup2 && snmp_sess_pointer(dup2) != NULL)
                        snmp_close(dup2);
                    if (dup3 && snmp_sess_pointer(dup3) != NULL)
                        snmp_close(dup3);
                    if (c1 >= 0)
                        close(c1);
                    if (c2 >= 0)
                        close(c2);
                    if (c3 >= 0)
                        close(c3);
                }

                if (t_user) {
                    usm_remove_user(t_user);
                    usm_free_user(t_user);
                }
            }
#endif /* NETSNMP_SECMOD_USM */

            /*
             * 4m-3. notifyTable_register_notifications() bail cleanup handles
             *       filter profile creation failures without double-freeing
             *       nptr, leaking session strings, or double-closing ss.
             */
#ifndef NETSNMP_DISABLE_SNMPV2C
            {
                netsnmp_session *b2_ss;
                int b2_cfd;

                b2_ss = netsnmp_create_v1v2_notification_session(
                    "tcp:127.0.0.1", port_s, "public", NULL, SNMP_VERSION_2c,
                    SNMP_MSG_TRAP2, "t128bail2", "t128bail2", "");
                b2_cfd = _t128_accept_wait(t_listener, 50000);
                if (b2_cfd >= 0)
                    close(b2_cfd);
                OK(b2_ss == NULL &&
                   get_notifyTable2("t128bail2", 9) == NULL &&
                   get_addrForName2("t128bail2", 9) == NULL &&
                   get_paramEntry2("t128bail2", 9) == NULL,
                   "notifyTable_register_notifications v1v2 filter bail "
                   "cleans up without double-free or leak");
#ifdef NETSNMP_TRANSPORT_UDP_DOMAIN
                b2_ss = netsnmp_create_v1v2_notification_session(
                    "udp:127.0.0.1", "162", "public", NULL, SNMP_VERSION_2c,
                    SNMP_MSG_TRAP2, "t128bailu", "t128bailu", "");
                OK(b2_ss == NULL &&
                   get_notifyTable2("t128bailu", 9) == NULL &&
                   get_addrForName2("t128bailu", 9) == NULL,
                   "notifyTable_register_notifications close_sess=1 bail "
                   "cleans up cleanly");
#endif
            }
#endif /* !NETSNMP_DISABLE_SNMPV2C */
#ifdef NETSNMP_SECMOD_USM
            {
                static char b3_user[] = "t128v3bail";
                u_char b3_eid[SNMP_MAXBUF_SMALL];
                size_t b3_eid_len;
                struct usmUser *b3_u;
                netsnmp_session *b3_ss;
                char b3_dest[40];
                int b3_cfd;

                snprintf(b3_dest, sizeof(b3_dest), "tcp:127.0.0.1:%s", port_s);
                b3_eid_len = snmpv3_get_engineID(b3_eid, sizeof(b3_eid));
                b3_u = usm_create_user();
                if (b3_u) {
                    b3_u->engineID = netsnmp_memdup(b3_eid, b3_eid_len);
                    b3_u->engineIDLen = b3_eid_len;
                    b3_u->name = strdup(b3_user);
                    b3_u->secName = strdup(b3_user);
                    usm_add_user(b3_u);
                }
                b3_ss = netsnmp_create_v3user_notification_session(
                    b3_dest, b3_user, SNMP_SEC_LEVEL_NOAUTH, NULL,
                    SNMP_MSG_INFORM, NULL, 0, NULL, "t128bail3", "t128bail3",
                    "");
                b3_cfd = _t128_accept_wait(t_listener, 50000);
                if (b3_cfd >= 0)
                    close(b3_cfd);
                OK(b3_ss == NULL &&
                   get_notifyTable2("t128bail3", 9) == NULL &&
                   get_addrForName2("t128bail3", 9) == NULL &&
                   get_paramEntry2("t128bail3", 9) == NULL,
                   "notifyTable_register_notifications v3user filter bail "
                   "cleans up without double-close or leak");
                if (b3_u) {
                    usm_remove_user(b3_u);
                    usm_free_user(b3_u);
                }
            }
#endif /* NETSNMP_SECMOD_USM */

            /*
             * 4m-4. trapsess -T config failure closes/frees transport,
             *       notifyTable_unregister_all_notifications() (SIGHUP) closes
             *       stream trapsess sessions, and stale unowned
             *       handle_disconnect_packet() does not remove replacement
             *       notification rows sharing the same paramName.
             */
            {
                char t4_dest[40];
                char t4_auth[96];
#ifndef NETSNMP_DISABLE_SNMPV2C
                int t4_ver = SNMP_VERSION_2c;
#else
                static char t4_user[] = "t128t4u";
                u_char t4_eid[SNMP_MAXBUF_SMALL];
                size_t t4_eid_len = snmpv3_get_engineID(t4_eid, sizeof(t4_eid));
                struct usmUser *t4_u = usm_create_user();
                int t4_ver = SNMP_VERSION_3;

                if (t4_u) {
                    t4_u->engineID = netsnmp_memdup(t4_eid, t4_eid_len);
                    t4_u->engineIDLen = t4_eid_len;
                    t4_u->name = strdup(t4_user);
                    t4_u->secName = strdup(t4_user);
                    usm_add_user(t4_u);
                }
                snprintf(t4_auth, sizeof(t4_auth),
                         "-v3 -l noAuthNoPriv -u %s", t4_user);
#endif
                snprintf(t4_dest, sizeof(t4_dest), "tcp:127.0.0.1:%s", port_s);
#ifndef NETSNMP_DISABLE_SNMPV2C
                snprintf(t4_auth, sizeof(t4_auth), "-v2c -c public");
#endif
                /* 4m-4a: trapsess -T foo=bar closes and frees transport. */
                {
                    char bad_line[192];
                    int bad_cfd;
                    fd_set rset;
                    struct timeval rtv;
                    char eof_buf[8];
                    ssize_t rx = -1;

                    snprintf(bad_line, sizeof(bad_line),
                             "-name t128badt -tag t128badt -T foo=bar %s %s",
                             t4_auth, t4_dest);
                    snmpd_parse_config_trapsess("trapsess", bad_line);
                    bad_cfd = _t128_accept_wait(t_listener, 1000000);
                    if (bad_cfd >= 0) {
                        FD_ZERO(&rset);
                        FD_SET(bad_cfd, &rset);
                        rtv.tv_sec = 0;
                        rtv.tv_usec = 200000;
                        if (select(bad_cfd + 1, &rset, NULL, NULL, &rtv) > 0)
                            rx = recv(bad_cfd, eof_buf, sizeof(eof_buf), 0);
                        close(bad_cfd);
                    }
                    OKF(bad_cfd >= 0 && rx == 0 &&
                        get_addrForName2("t128badt", 8) == NULL,
                        ("trapsess -T error closes and frees transport "
                         "(cfd=%d rx=%ld)", bad_cfd, (long)rx));
                }

                /*
                 * 4m-4b: notifyTable_unregister_all_notifications() closes
                 *        stream trapsess sessions on SIGHUP-equivalent reload.
                 */
                {
                    char sh_line[192];
                    struct targetAddrTable_struct *sh_ta;
                    netsnmp_session *sh_sess;
                    int sh_cfd, had_sess = 0;
                    ssize_t rx = -1;
                    fd_set rset;
                    struct timeval rtv;
                    char eof_buf[8];

                    snprintf(sh_line, sizeof(sh_line),
                             "-name t128sighup -tag t128sighup %s %s",
                             t4_auth, t4_dest);
                    snmpd_parse_config_trapsess("trapsess", sh_line);
                    sh_ta = get_addrForName2("t128sighup", 10);
                    sh_sess = sh_ta ? sh_ta->sess : NULL;
                    sh_cfd = sh_sess ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    had_sess = (sh_sess != NULL);
                    notifyTable_unregister_all_notifications(
                        SNMP_CALLBACK_APPLICATION,
                        SNMPD_CALLBACK_PRE_UPDATE_CONFIG, NULL, NULL);
                    if (sh_cfd >= 0) {
                        FD_ZERO(&rset);
                        FD_SET(sh_cfd, &rset);
                        rtv.tv_sec = 0;
                        rtv.tv_usec = 200000;
                        if (select(sh_cfd + 1, &rset, NULL, NULL, &rtv) > 0)
                            rx = recv(sh_cfd, eof_buf, sizeof(eof_buf), 0);
                        close(sh_cfd);
                    }
                    OKF(had_sess && sh_cfd >= 0 && rx == 0 &&
                        snmp_sess_pointer(sh_sess) == NULL &&
                        get_addrForName2("t128sighup", 10) == NULL &&
                        get_notifyTable2("t128sighup", 10) == NULL &&
                        get_paramEntry2("t128sighup", 10) == NULL,
                        ("SIGHUP unregister closes stream trapsess (rx=%ld)",
                         (long)rx));
                }

                /*
                 * 4m-4c: Stale unowned (close_sess == 0) session disconnect
                 *        does not delete replacement rows sharing paramName.
                 */
                {
                    netsnmp_session rel_tmpl;
                    netsnmp_transport *rt_old, *rt_new;
                    netsnmp_session *rel_old, *rel_new;
                    int c_old = -1, c_new = -1;
                    int ok_setup = 0;

                    snmp_sess_init(&rel_tmpl);
                    rel_tmpl.version = t4_ver;
                    rel_tmpl.callback = handle_disconnect_packet;
#ifndef NETSNMP_DISABLE_SNMPV2C
                    rel_tmpl.community =
                        (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
                    rel_tmpl.community_len = 6;
#else
                    rel_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                    rel_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                    rel_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    rel_tmpl.securityName = t4_user;
                    rel_tmpl.securityNameLen = strlen(t4_user);
#endif
                    rt_old = netsnmp_tdomain_transport(t4_dest, 0, "tcp");
                    c_old = rt_old ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    rel_old = (rt_old && c_old >= 0) ?
                        snmp_add(&rel_tmpl, rt_old, NULL, NULL) : NULL;
                    if (!rel_old)
                        _t128_close_transport(rt_old);

                    rt_new = netsnmp_tdomain_transport(t4_dest, 0, "tcp");
                    c_new = rt_new ?
                        _t128_accept_wait(t_listener, 1000000) : -1;
                    rel_new = (rt_new && c_new >= 0) ?
                        snmp_add(&rel_tmpl, rt_new, NULL, NULL) : NULL;
                    if (!rel_new)
                        _t128_close_transport(rt_new);

                    if (rel_old && rel_new &&
                        netsnmp_add_closable_notification_session(
                            rel_old, 0, SNMP_MSG_TRAP2, 0, t4_ver,
                            "t128rel", "t128relt", NULL) == 1) {
                        struct targetAddrTable_struct *rel_ta;

                        netsnmp_unregister_notification("t128rel", 7);
                        if (snmp_sess_pointer(rel_old) != NULL &&
                            rel_old->paramName != NULL &&
                            strcmp(rel_old->paramName, "t128rel") == 0 &&
                            netsnmp_add_closable_notification_session(
                                rel_new, 1, SNMP_MSG_TRAP2, 0, t4_ver,
                                "t128rel", "t128relt", NULL) == 1) {
                            rel_ta = get_addrForName2("t128rel", 7);
                            ok_setup = (rel_ta != NULL &&
                                        rel_ta->sess == rel_new);
                            handle_disconnect_packet(
                                NETSNMP_CALLBACK_OP_DISCONNECT, rel_old,
                                0, NULL, NULL);
                            OK(ok_setup &&
                               get_addrForName2("t128rel", 7) == rel_ta &&
                               rel_ta->sess == rel_new &&
                               get_notifyTable2("t128rel", 7) != NULL &&
                               get_paramEntry2("t128rel", 7) != NULL,
                               "stale unowned handle_disconnect_packet keeps "
                               "replacement rows");
                        } else {
                            OK(0, "re-registered t128rel replacement row");
                        }
                        netsnmp_unregister_notification("t128rel", 7);
                    } else {
                        OK(0, "setup stale unowned disconnect test");
                    }
                    if (rel_old && snmp_sess_pointer(rel_old) != NULL)
                        snmp_close(rel_old);
                    if (rel_new && snmp_sess_pointer(rel_new) != NULL)
                        snmp_close(rel_new);
                    if (c_old >= 0)
                        close(c_old);
                    if (c_new >= 0)
                        close(c_new);
                }
#ifdef NETSNMP_DISABLE_SNMPV2C
                if (t4_u) {
                    usm_remove_user(t4_u);
                    usm_free_user(t4_u);
                }
#endif
            }
        } else {
            OK(0, "opened TCP listener for early trap disconnect test");
        }
        if (t_listener) {
            t_listener->f_close(t_listener);
            netsnmp_transport_free(t_listener);
        }
        shutdown_snmpNotifyTable_data();
        shutdown_snmpTargetAddrEntry_data();
        shutdown_snmpTargetParamsEntry_data();
        snmpd_free_trapsinks();
    }
#endif

    /*
     * 4n. Synchronous handle_pdu() Pass-1 inclusive MODE_GET failure returns
     *     the error immediately without calling handle_getnext_loop().
     */
    {
        static const oid se_oid[] = { 1, 3, 6, 1, 99, 96, 1 };
        netsnmp_handler_registration *se_reg;
        netsnmp_session se_sess;
        netsnmp_pdu *se_pdu;
        netsnmp_agent_session *se_asp;
        int se_rc = SNMP_ERR_NOERROR;

        se_reg = netsnmp_create_handler_registration(
            "t128_sync_err", _t128_sync_err_handler, se_oid,
            OID_LENGTH(se_oid), HANDLER_CAN_RONLY);
        if (se_reg)
            netsnmp_register_handler(se_reg);
        snmp_sess_init(&se_sess);
#ifndef NETSNMP_DISABLE_SNMPV2C
        se_sess.version = SNMP_VERSION_2c;
        se_sess.community = (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
        se_sess.community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
        se_sess.version = SNMP_VERSION_1;
        se_sess.community = (u_char *)NETSNMP_REMOVE_CONST(char *, "public");
        se_sess.community_len = 6;
#elif defined(NETSNMP_SECMOD_USM)
        se_sess.version = SNMP_VERSION_3;
        se_sess.securityModel = SNMP_SEC_MODEL_USM;
        se_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        se_sess.securityName = NETSNMP_REMOVE_CONST(char *, "t128sync");
        se_sess.securityNameLen = 8;
#else
        se_sess.version = SNMP_VERSION_3;
        se_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        se_sess.securityName = NETSNMP_REMOVE_CONST(char *, "t128sync");
        se_sess.securityNameLen = 8;
#endif
        se_pdu = snmp_pdu_create(SNMP_MSG_GETNEXT);
        if (se_pdu) {
            se_pdu->version = se_sess.version;
            snmp_pdu_add_variable(se_pdu, se_oid, OID_LENGTH(se_oid),
                                  ASN_PRIV_INCL_RANGE, NULL, 0);
        }
        se_asp = se_pdu ? init_agent_snmp_session(&se_sess, se_pdu) : NULL;
        if (se_pdu)
            snmp_free_pdu(se_pdu);
        _t128_sync_next_calls = 0;
        if (se_asp) {
            se_rc = handle_pdu(se_asp);
            OKF(se_rc == SNMP_ERR_GENERR && se_asp->status == SNMP_ERR_GENERR &&
                _t128_sync_next_calls == 0,
                ("handle_pdu sync Pass-1 inclusive error aborts immediately "
                 "(rc=%d st=%d next=%d)",
                 se_rc, se_asp->status, _t128_sync_next_calls));
            free_agent_snmp_session(se_asp);
        } else {
            OK(0, "setup sync handle_pdu Pass-1 error test");
        }
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, se_oid),
                       OID_LENGTH(se_oid));
    }

    /*
     * 4o. Issue 1155: netsnmp_container_table_row_remove() detaches row from
     *     processed requests and all sibling requests in asp->requests.
     */
#if !defined(NETSNMP_FEATURE_REMOVE_TABLE_CONTAINER) && \
    !defined(NETSNMP_FEATURE_REMOVE_TABLE_CONTAINER_ROW_REMOVE)
    {
        netsnmp_agent_session *cr_asp;
        netsnmp_agent_request_info *cr_reqinfo;
        netsnmp_request_info *cr_reqs;
        netsnmp_table_request_info *t0 = NULL, *t1 = NULL;
        netsnmp_index dummy_row;
        oid idx_val = 42;
        long dummy_oid_val = 7;

        dummy_row.oids = &idx_val;
        dummy_row.len = 1;

        cr_asp = SNMP_MALLOC_TYPEDEF(netsnmp_agent_session);
        cr_reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        cr_reqs = calloc(3, sizeof(netsnmp_request_info));
        OK(cr_asp != NULL && cr_reqinfo != NULL && cr_reqs != NULL,
           "allocated table_container_row_remove test structs");
        if (cr_asp && cr_reqinfo && cr_reqs) {
            cr_reqinfo->asp = cr_asp;
            cr_asp->reqinfo = cr_reqinfo;
            cr_asp->requests = cr_reqs;
            cr_asp->vbcount = 3;

            /* Handler list has req[0] (processed=1) and req[1]; req[2] is sibling */
            cr_reqs[0].next = &cr_reqs[1];
            cr_reqs[1].prev = &cr_reqs[0];
            cr_reqs[0].processed = 1;
            cr_reqs[0].agent_req_info = cr_reqinfo;
            cr_reqs[1].agent_req_info = cr_reqinfo;
            cr_reqs[2].agent_req_info = cr_reqinfo;

            t0 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            t1 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            snmp_varlist_add_variable(&t0->indexes, NULL, 0, ASN_INTEGER,
                                      &dummy_oid_val, sizeof(dummy_oid_val));
            snmp_varlist_add_variable(&t1->indexes, NULL, 0, ASN_INTEGER,
                                      &dummy_oid_val, sizeof(dummy_oid_val));
            netsnmp_request_add_list_data(&cr_reqs[0],
                netsnmp_create_data_list(TABLE_HANDLER_NAME, t0, NULL));
            netsnmp_request_add_list_data(&cr_reqs[1],
                netsnmp_create_data_list(TABLE_HANDLER_NAME, t1, NULL));

            netsnmp_request_add_list_data(
                &cr_reqs[0],
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, &dummy_row,
                                         NULL));
            netsnmp_request_add_list_data(
                &cr_reqs[1],
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, &dummy_row,
                                         NULL));
            netsnmp_request_add_list_data(
                &cr_reqs[2],
                netsnmp_create_data_list(TABLE_CONTAINER_ROW, &dummy_row,
                                         NULL));

            netsnmp_container_table_row_remove(&cr_reqs[1], &dummy_row);

            OK(netsnmp_container_table_row_extract(&cr_reqs[0]) == NULL &&
               netsnmp_container_table_row_extract(&cr_reqs[1]) == NULL &&
               netsnmp_container_table_row_extract(&cr_reqs[2]) == NULL,
               "netsnmp_container_table_row_remove clears processed and sibling rows");
        }
        if (t0) {
            snmp_free_varbind(t0->indexes);
            free(t0);
        }
        if (t1) {
            snmp_free_varbind(t1->indexes);
            free(t1);
        }
        if (cr_reqs) {
            netsnmp_free_request_data_sets(&cr_reqs[0]);
            netsnmp_free_request_data_sets(&cr_reqs[1]);
            netsnmp_free_request_data_sets(&cr_reqs[2]);
            free(cr_reqs);
        }
        free(cr_reqinfo);
        free(cr_asp);
    }
#endif

#if !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    !defined(NETSNMP_DISABLE_SET_SUPPORT) && \
    !defined(NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE) && \
    defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) && \
    defined(USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE)
    {
        /* Destroy mteTriggerTable row while mteTriggerBooleanTable shares it */
        static const oid tr_status_oid[] = {
            1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 15,
            5, 'o', '1', '1', '5', '5', 'r', 'o', 'w'
        };
        static const oid tr_bool_oid[] = {
            1, 3, 6, 1, 2, 1, 88, 1, 2, 5, 1, 2,
            5, 'o', '1', '1', '5', '5', 'r', 'o', 'w'
        };
        static const oid tr_c_status_oid[] = {
            1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 15,
            5, 'o', '1', '1', '5', '5', 'c', 'r', 'e'
        };
        static const oid tr_c_cmt_oid[] = {
            1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 3,
            5, 'o', '1', '1', '5', '5', 'c', 'r', 'e'
        };
        static const oid tr_over_oid[] = {
            1, 3, 6, 1, 2, 1, 88, 1, 2, 2, 1, 15,
            5, 'o', '1', '1', '5', '5',
            33, 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x',
            'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x',
            'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x'
        };
        static const oid tr_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1, 2, 2 };
        static const oid tr_bool_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1, 2, 5 };
        char tname[] = "row";
        netsnmp_tdata_row *trow;
        netsnmp_pdu *tpdu;
        netsnmp_agent_session *tasp;
        long val_destroy = RS_DESTROY;
        long val_bool = 77;
        long val_create = RS_CREATEANDWAIT;

        init_trigger_table_data();
        init_mteTriggerTable();
        init_mteTriggerBooleanTable();

        trow = mteTrigger_createEntry("o1155", tname, 0);
        OK(trow != NULL, "created mteTrigger entry for sibling destroy test");
        if (trow && trow->data) {
            struct mteTrigger *te = (struct mteTrigger *)trow->data;
            te->flags |= MTE_TRIGGER_FLAG_VALID;
        }

        tpdu = snmp_pdu_create(SNMP_MSG_SET);
        if (tpdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
            tpdu->version = SNMP_VERSION_3;
#else
            tpdu->version = SNMP_VERSION_2c;
#endif
            tpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            snmp_pdu_add_variable(tpdu, tr_status_oid,
                                  OID_LENGTH(tr_status_oid), ASN_INTEGER,
                                  &val_destroy, sizeof(val_destroy));
            snmp_pdu_add_variable(tpdu, tr_bool_oid,
                                  OID_LENGTH(tr_bool_oid), ASN_INTEGER,
                                  &val_bool, sizeof(val_bool));
            tasp = init_agent_snmp_session(NULL, tpdu);
            snmp_free_pdu(tpdu);
        } else {
            tasp = NULL;
        }
        if (tasp) {
            int rc = handle_pdu(tasp);

            OKF(rc == SNMP_ERR_NOERROR && tasp->status == SNMP_ERR_NOERROR &&
                CONTAINER_SIZE(trigger_table_data->container) == 0,
                ("multi-table mteTrigger destroy+boolean SET succeeded "
                 "(rc=%d status=%d)", rc, tasp->status));
            if (netsnmp_processing_set == tasp)
                netsnmp_processing_set = NULL;
            free_agent_snmp_session(tasp);
        } else {
            OK(0, "setup multi-table mteTrigger destroy+boolean SET");
        }

        /* Failed createAndWait + comment in RESERVE2 triggers MODE_SET_FREE cleanly */
        tpdu = snmp_pdu_create(SNMP_MSG_SET);
        if (tpdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
            tpdu->version = SNMP_VERSION_3;
#else
            tpdu->version = SNMP_VERSION_2c;
#endif
            tpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
            snmp_pdu_add_variable(tpdu, tr_c_status_oid,
                                  OID_LENGTH(tr_c_status_oid), ASN_INTEGER,
                                  &val_create, sizeof(val_create));
            snmp_pdu_add_variable(tpdu, tr_c_cmt_oid,
                                  OID_LENGTH(tr_c_cmt_oid), ASN_OCTET_STR,
                                  "hi", 2);
            snmp_pdu_add_variable(tpdu, tr_over_oid,
                                  OID_LENGTH(tr_over_oid), ASN_INTEGER,
                                  &val_create, sizeof(val_create));
            tasp = init_agent_snmp_session(NULL, tpdu);
            snmp_free_pdu(tpdu);
        } else {
            tasp = NULL;
        }
        if (tasp) {
            int rc = handle_pdu(tasp);

            OKF(rc == SNMP_ERR_NOCREATION && tasp->status == SNMP_ERR_NOCREATION &&
                CONTAINER_SIZE(trigger_table_data->container) == 0,
                ("failed createAndWait+comment mteTrigger SET rolled back "
                 "(rc=%d status=%d)", rc, tasp->status));
            if (netsnmp_processing_set == tasp)
                netsnmp_processing_set = NULL;
            free_agent_snmp_session(tasp);
        } else {
            OK(0, "setup failed mteTrigger createAndWait SET");
        }

        unregister_mib(NETSNMP_REMOVE_CONST(oid *, tr_tbl_oid),
                       OID_LENGTH(tr_tbl_oid));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, tr_bool_tbl_oid),
                       OID_LENGTH(tr_bool_tbl_oid));
        shutdown_mteTriggerTable();
        shutdown_mteTriggerBooleanTable();
        if (trigger_table_data) {
            netsnmp_tdata_delete_table(trigger_table_data);
            trigger_table_data = NULL;
        }
    }
#endif

    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_ACM_CHECK,
                             _t128_acm_callback, NULL, 0);
    snmp_shutdown("T128check_acm");
    shutdown_agent();
    SOCK_CLEANUP;
