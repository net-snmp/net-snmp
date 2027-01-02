/* Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 */
/*
 * Portions of this file are copyrighted by:
 * Copyright @ 2009 Sun Microsystems, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 *
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>

#include <limits.h>
#include <sys/types.h>
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "proxy.h"

netsnmp_feature_require(handler_mark_requests_as_delegated);
netsnmp_feature_require(request_set_error_idx);

static struct simple_proxy *proxies = NULL;

/*
 * this must be standardized somewhere, right? 
 */
#define MAX_ARGS 128

char           *context_string;

static void
proxyOptProc(int argc, char *const *argv, int opt)
{
    switch (opt) {
    case 'C':
        while (*optarg) {
            switch (*optarg++) {
            case 'n':
                optind++;
                if (optind < argc) {
                    context_string = argv[optind - 1];
                } else {
                    config_perror("No context name passed to -Cn");
                }
                break;
            case 'c':
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_IGNORE_NO_COMMUNITY, 1);
                break;
            default:
                config_perror("unknown argument passed to -C");
                break;
            }
        }
        break;
    default:
        break;
        /*
         * shouldn't get here 
         */
    }
}

static struct simple_proxy *
_proxy_get(struct simple_proxy *sp)
{
    if (sp && sp->refcnt > 0)
        sp->refcnt++;
    return sp;
}

static void
_proxy_put(struct simple_proxy *sp)
{
    if (sp && sp->refcnt > 0 && --sp->refcnt == 0) {
        SNMP_FREE(sp->context);
        SNMP_FREE(sp);
    }
}

/*
 * The library frees a stream session after its peer has closed the
 * connection, so forget it here. Requests for this proxy fail from then on.
 */
static int
proxy_session_callback(int operation, netsnmp_session *session, int reqid,
                       netsnmp_pdu *pdu, void *magic)
{
    struct simple_proxy *sp = magic;

    if (operation == NETSNMP_CALLBACK_OP_DISCONNECT && sp &&
        sp->sess == session) {
        snmp_log(LOG_WARNING, "proxy: session closed by the proxied agent; "
                 "re-opening of TCP connection is not supported.\n");
        session->callback = NULL;
        session->callback_magic = NULL;
        sp->sess = NULL;
    }
    return 1;
}

void
proxy_parse_config(const char *token, char *line)
{
    /*
     * proxy args [base-oid] [remap-to-remote-oid] 
     */

    netsnmp_session session, *ss;
    struct simple_proxy *newp, **listpp;
    char           *argv[MAX_ARGS];
    int             argn, arg;
    char           *cp;
    char           *buff;
    netsnmp_handler_registration *reg;

    context_string = NULL;

    DEBUGMSGTL(("proxy_config", "entering\n"));

    /* Put the first string into the array */
    argv[0] = strdup("snmpd-proxy");
    if (!argv[0]) {
        config_perror("could not allocate memory for argv[0]");
        return;
    }
    /*
     * create the argv[] like array 
     */
    /* Allocates memory to store the parameters value */     
    buff = (char *) malloc (strlen(line)+1);
    if (!buff) {
        config_perror("could not allocate memory for buff");
         /* Free the memory allocated */
        SNMP_FREE(argv[0]);
        return;
    }

    for (argn = 1, cp = line; cp && argn < MAX_ARGS;) {
        /* Copy a parameter into the buff */
        cp = copy_nword(cp, buff, strlen(cp)+1);
        argv[argn] = strdup(buff);
        if (!argv[argn]) {
            config_perror("could not allocate memory for argv[n]");
            SNMP_FREE(buff);
            goto free_argv;
        }
	argn++;
    }
    SNMP_FREE(buff);

#ifdef NETSNMP_ENABLE_TESTING_CODE
    for (arg = 0; arg < argn; arg++) {
        /* logs passphrases */
        DEBUGMSGTL(("proxy_args", "final args: %d = %s\n", arg,
                    argv[arg]));
    }
#endif

    memset(&session, 0, sizeof(session));

    DEBUGMSGTL(("proxy_config", "parsing args: %d\n", argn));
    /* Call special parse_args that allows for no specified community string */
    arg = netsnmp_parse_args(argn, argv, &session, "C:", proxyOptProc,
                             NETSNMP_PARSE_ARGS_NOLOGGING |
                             NETSNMP_PARSE_ARGS_NOZERO);

    /* reset this in case we modified it */
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_IGNORE_NO_COMMUNITY, 0);
    
    if (arg < 0) {
        config_perror("failed to parse proxy args");
        goto cleanup_session;
    }
    DEBUGMSGTL(("proxy_config", "done parsing args\n"));

    if (arg >= argn) {
        config_perror("missing base oid");
        goto cleanup_session;
    }

    /*
     * usm_set_reportErrorOnUnknownID(0); 
     *
     * hack, stupid v3 ASIs. 
     */
    /*
     * XXX: on a side note, we don't really need to be a reference
     * platform any more so the proper thing to do would be to fix
     * snmplib/snmpusm.c to pass in the pdu type to usm_process_incoming
     * so this isn't needed. 
     */
    ss = snmp_open(&session);
    SNMP_FREE(session.community);
    /*
     * usm_set_reportErrorOnUnknownID(1); 
     */
    if (ss == NULL) {
        /*
         * diagnose snmp_open errors with the input netsnmp_session pointer 
         */
        snmp_sess_perror("snmpget", &session);
        goto cleanup_session;
    }

    newp = calloc(1, sizeof(struct simple_proxy));
    if (!newp) {
        config_perror("could not allocate memory for proxy");
        goto cleanup_proxy;
    }

    newp->refcnt = 1;
    newp->sess = ss;
    DEBUGMSGTL(("proxy_init", "name = %s\n", argv[arg]));
    newp->name_len = MAX_OID_LEN;
    if (!snmp_parse_oid(argv[arg++], newp->name, &newp->name_len)) {
        snmp_perror("proxy");
        config_perror("illegal proxy oid specified\n");
        goto cleanup_proxy;
    }

    if (arg < argn) {
        DEBUGMSGTL(("proxy_init", "base = %s\n", argv[arg]));
        newp->base_len = MAX_OID_LEN;
        if (!snmp_parse_oid(argv[arg++], newp->base, &newp->base_len)) {
            snmp_perror("proxy");
            config_perror("illegal variable name specified (base oid)\n");
            goto cleanup_proxy;
        }
    }
    if (context_string) {
        newp->context = strdup(context_string);
        if (!newp->context) {
            config_perror("could not allocate memory for proxy context");
            goto cleanup_proxy;
        }
    }

    ss->callback = proxy_session_callback;
    ss->callback_magic = newp;

    DEBUGMSGTL(("proxy_init", "registering at: "));
    DEBUGMSGOID(("proxy_init", newp->name, newp->name_len));
    DEBUGMSG(("proxy_init", "\n"));

    reg = netsnmp_create_handler_registration("proxy",
                                              proxy_handler,
                                              newp->name,
                                              newp->name_len,
                                              HANDLER_CAN_RWRITE);
    if (!reg) {
        config_perror("could not create proxy handler registration");
        goto cleanup_proxy;
    }
    reg->handler->myvoid = newp;
    if (context_string) {
        reg->contextName = strdup(context_string);
        if (!reg->contextName) {
            config_perror(
                "could not allocate memory for registration context");
            netsnmp_handler_registration_free(reg);
            goto cleanup_proxy;
        }
    }

    if (netsnmp_register_handler(reg) != MIB_REGISTERED_OK) {
        config_perror("failed to register proxy handler");
        goto cleanup_proxy;
    }

    /*
     * add to our chain
     * must be sorted!
     */
    listpp = &proxies;
    while (*listpp &&
           snmp_oid_compare(newp->name, newp->name_len,
                            (*listpp)->name, (*listpp)->name_len) > 0) {
        listpp = &((*listpp)->next);
    }

    if (*listpp)
        newp->next = *listpp;
    *listpp = newp;
    goto cleanup_session;

cleanup_proxy:
    ss->callback = NULL;
    ss->callback_magic = NULL;
    snmp_close(ss);
    _proxy_put(newp);

cleanup_session:
    netsnmp_cleanup_session(&session);

free_argv:
    /* Free the memory allocated */
    while(argn--)
        SNMP_FREE(argv[argn]);
}

void
proxy_free_config(void)
{
    struct simple_proxy *rm;

    DEBUGMSGTL(("proxy_free_config", "Free config\n"));
    while (proxies) {
        rm = proxies;
        proxies = rm->next;

        DEBUGMSGTL(( "proxy_free_config", "freeing "));
        DEBUGMSGOID(("proxy_free_config", rm->name, rm->name_len));
        DEBUGMSG((   "proxy_free_config", " (%s)\n",
                     rm->context ? rm->context : ""));
        unregister_mib_context(rm->name, rm->name_len,
                               DEFAULT_MIB_PRIORITY, 0, 0,
                               rm->context);
        if (rm->sess) {
            rm->sess->callback = NULL;
            rm->sess->callback_magic = NULL;
            snmp_close(rm->sess);
            rm->sess = NULL;
        }
        _proxy_put(rm);
    }
}

/*
 * Configure special parameters on the session.
 * Currently takes the parameter configured and changes it if something 
 * was configured.  It becomes "-c" if the community string from the pdu
 * is placed on the session.
 */
int
proxy_fill_in_session(netsnmp_mib_handler *handler,
                      netsnmp_agent_request_info *reqinfo,
                      void **configured)
{
    netsnmp_session *session;
    struct simple_proxy *sp;

    sp = (struct simple_proxy *) handler->myvoid;
    if (!sp) {
        return 0;
    }
    session = sp->sess;
    if (!session) {
        return 0;
    }

#if !defined(NETSNMP_DISABLE_SNMPV1) || !defined(NETSNMP_DISABLE_SNMPV2C)
    if (
#ifndef NETSNMP_DISABLE_SNMPV1
        ((session->version == SNMP_VERSION_1) &&
         !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                 NETSNMP_DS_LIB_DISABLE_V1)) ||
#endif
#ifndef NETSNMP_DISABLE_SNMPV2C
        ((session->version == SNMP_VERSION_2c) &&
         !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                 NETSNMP_DS_LIB_DISABLE_V2c)) ||
#endif
        0 ) { /* 0 to terminate '||' above */

        /*
         * Check if session has community string defined for it.
         * If not, need to extract community string from the pdu.
         * Copy to session and set 'configured' to indicate this.
         */
        if (session->community_len == 0) {
            DEBUGMSGTL(("proxy", "session has no community string\n"));
            if (reqinfo->asp == NULL || reqinfo->asp->pdu == NULL ||
                reqinfo->asp->pdu->community_len == 0) {
                return 0;
            }

            *configured = strdup("-c");
            if (*configured == NULL)
                return 0;
            DEBUGMSGTL(("proxy", "pdu has community string\n"));
            free(session->community);
            session->community = NULL;
            if (asprintf((char **)&session->community, "%.*s",
                         (int)reqinfo->asp->pdu->community_len,
                         (const char *)reqinfo->asp->pdu->community) < 0) {
                free(*configured);
                *configured = NULL;
                session->community = NULL;
                session->community_len = 0;
                return 0;
            }
            session->community_len = reqinfo->asp->pdu->community_len;
        }
    }
#endif

    return 1;
}

/*
 * Free any specially configured parameters used on the session.
 */
void
proxy_free_filled_in_session_args(netsnmp_session *session, void **configured)
{

    /* Only do comparisions, etc., if something was configured */
    if (*configured == NULL) {
        return;
    }

    /* If used community string from pdu, release it from session now */
    if (session != NULL && strcmp((const char *)(*configured), "-c") == 0) {
        free(session->community);
        session->community = NULL;
        session->community_len = 0;
    }

    free(*configured);
    *configured = NULL;
}

void
init_proxy(void)
{
    snmpd_register_config_handler("proxy", proxy_parse_config,
                                  proxy_free_config,
                                  "[snmpcmd args] host oid [remoteoid]");
}

void
shutdown_proxy(void)
{
    proxy_free_config();
}

struct proxy_delegated_box {
    netsnmp_refcnt_void  base;
    int                  last_op;
    struct simple_proxy *sp;
};

static int
_proxy_is_inclusive_pass1(const netsnmp_agent_request_info *reqinfo)
{
    return reqinfo && reqinfo->mode == MODE_GET && reqinfo->asp &&
        (reqinfo->asp->oldmode == SNMP_MSG_GETNEXT ||
         reqinfo->asp->oldmode == SNMP_MSG_GETBULK);
}

static void
_proxy_clear_inclusive(const netsnmp_agent_request_info *reqinfo,
                       netsnmp_request_info *requests)
{
    netsnmp_request_info *request;

    if (_proxy_is_inclusive_pass1(reqinfo))
        return;

    for (request = requests; request; request = request->next)
        request->inclusive = 0;
}

static netsnmp_request_info *
_proxy_next_sent_request(const netsnmp_agent_request_info *reqinfo,
                         netsnmp_request_info *request)
{
    if (!_proxy_is_inclusive_pass1(reqinfo))
        return request;

    while (request && request->requestvb &&
           request->requestvb->type == SNMP_NOSUCHOBJECT)
        request = request->next;
    return request;
}

#define PROXY_GAP_CURSOR_DATA "proxy_gap_cursor"

struct proxy_gap_cursor {
    const struct simple_proxy *sp;
    const netsnmp_variable_list *vb;
    oid             next_oid[MAX_OID_LEN];
    size_t          next_oid_len;
    struct proxy_gap_cursor *next;
};

static void
_proxy_free_gap_cursors(void *data)
{
    struct proxy_gap_cursor *cur = data;

    while (cur) {
        struct proxy_gap_cursor *next = cur->next;

        free(cur);
        cur = next;
    }
}

static struct proxy_gap_cursor *
_proxy_find_gap_cursor(const netsnmp_agent_request_info *reqinfo,
                       const struct simple_proxy *sp,
                       const netsnmp_variable_list *vb)
{
    struct proxy_gap_cursor *cur;

    if (!reqinfo || !sp || !vb)
        return NULL;

    cur = netsnmp_agent_get_list_data(
        NETSNMP_REMOVE_CONST(netsnmp_agent_request_info *, reqinfo),
        PROXY_GAP_CURSOR_DATA);
    while (cur) {
        if (cur->sp == sp && cur->vb == vb && cur->next_oid_len > 0)
            return cur;
        cur = cur->next;
    }
    return NULL;
}

static int
_proxy_set_gap_cursor(netsnmp_agent_request_info *reqinfo,
                      const struct simple_proxy *sp,
                      const netsnmp_variable_list *vb,
                      const oid *next_oid, size_t next_oid_len)
{
    struct proxy_gap_cursor *head, *cur, *tail = NULL, *unused = NULL;

    if (!reqinfo || !sp || !vb || !next_oid || next_oid_len == 0 ||
        next_oid_len > MAX_OID_LEN)
        return 0;

    head = netsnmp_agent_get_list_data(reqinfo, PROXY_GAP_CURSOR_DATA);
    for (cur = head; cur; cur = cur->next) {
        if (cur->sp == sp && cur->vb == vb)
            break;
        if (!unused && cur->next_oid_len == 0)
            unused = cur;
        tail = cur;
    }
    if (!cur) {
        if (unused) {
            cur = unused;
            cur->sp = sp;
            cur->vb = vb;
        } else {
            cur = calloc(1, sizeof(*cur));
            if (!cur)
                return 0;
            cur->sp = sp;
            cur->vb = vb;
            if (!head) {
                netsnmp_data_list *node =
                    netsnmp_create_data_list(PROXY_GAP_CURSOR_DATA, cur,
                                             _proxy_free_gap_cursors);
                if (!node) {
                    free(cur);
                    return 0;
                }
                netsnmp_agent_add_list_data(reqinfo, node);
            } else {
                tail->next = cur;
            }
        }
    }
    memcpy(cur->next_oid, next_oid, next_oid_len * sizeof(oid));
    cur->next_oid_len = next_oid_len;
    return 1;
}

static void
_proxy_clear_gap_cursor(const netsnmp_agent_request_info *reqinfo,
                        const struct simple_proxy *sp,
                        const netsnmp_variable_list *vb)
{
    struct proxy_gap_cursor *cur = _proxy_find_gap_cursor(reqinfo, sp, vb);

    if (cur)
        cur->next_oid_len = 0;
}

static void
_proxy_clear_gap_cursors(const netsnmp_agent_request_info *reqinfo,
                         const struct simple_proxy *sp,
                         netsnmp_request_info *requests)
{
    netsnmp_request_info *request;

    for (request = requests; request; request = request->next)
        _proxy_clear_gap_cursor(reqinfo, sp, request->requestvb);
}

static int
_proxy_retry_gap_oid(netsnmp_agent_request_info *reqinfo,
                     netsnmp_request_info *request,
                     const struct simple_proxy *sp,
                     const oid *next_oid, size_t next_oid_len, int remote)
{
    if (remote) {
        if (!_proxy_set_gap_cursor(reqinfo, sp, request->requestvb,
                                   next_oid, next_oid_len)) {
            snmp_set_var_typed_value(request->requestvb, ASN_NULL, NULL, 0);
            return 0;
        }
    } else {
        _proxy_clear_gap_cursor(reqinfo, sp, request->requestvb);
        if (snmp_set_var_objid(request->requestvb, next_oid, next_oid_len)) {
            request->requestvb->name = request->requestvb->name_loc;
            request->requestvb->name_length = 0;
            snmp_set_var_typed_value(request->requestvb, ASN_NULL, NULL, 0);
            return 0;
        }
        if (!_proxy_is_inclusive_pass1(reqinfo))
            request->inclusive = 0;
    }
    snmp_set_var_typed_value(request->requestvb, ASN_PRIV_RETRY, NULL, 0);
    return 1;
}

static int
_proxy_is_getnext_or_getbulk(const netsnmp_agent_request_info *reqinfo)
{
    if (!reqinfo)
        return 0;

    return reqinfo->mode == MODE_GETNEXT || reqinfo->mode == MODE_GETBULK ||
        _proxy_is_inclusive_pass1(reqinfo);
}

/**
 * Allocate a reference-counted box around a delegated cache pointer for safe
 * post-send cleanup across synchronous and deferred snmp_async_send_cp() paths.
 */
static struct proxy_delegated_box *
_proxy_create_delegated_box(void *val_ptr, struct simple_proxy *sp)
{
    struct proxy_delegated_box *box;

    box = SNMP_MALLOC_TYPEDEF(struct proxy_delegated_box);
    if (box) {
        box->base.refcnt = 1;
        box->base.val = val_ptr;
        box->sp = _proxy_get(sp);
    }
    return box;
}

/**
 * Release one reference to a proxy delegated box without clearing base.val.
 */
static void
_proxy_release_delegated_box(struct proxy_delegated_box *box)
{
    if (box && box->base.refcnt > 0) {
        box->base.refcnt--;
        if (box->base.refcnt == 0) {
            _proxy_put(box->sp);
            SNMP_FREE(box);
        }
    }
}

/**
 * Dispatch an asynchronous proxy callback with a boxed delegated cache and
 * release the callback reference once terminal processing completes.
 */
static int
_proxy_async_got_response(int operation, netsnmp_session *sess, int reqid,
                          netsnmp_pdu *pdu, void *magic)
{
    struct proxy_delegated_box *cache_box = magic;
    void *raw_cache = cache_box ? cache_box->base.val : NULL;
    int rc;

    if (operation == NETSNMP_CALLBACK_OP_RESEND)
        return proxy_got_response(operation, sess, reqid, pdu, raw_cache);

    /*
     * A prior callback in the same dispatch (e.g. SNMP_MSG_REPORT emitting
     * OP_SEC_ERROR before falling through to OP_RECEIVED_MESSAGE) already
     * released the callback reference; still return 1 on OP_RECEIVED_MESSAGE
     * so snmplib dequeues the finished request.
     */
    if (cache_box && raw_cache == NULL)
        return (operation == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE) ?
            1 : SNMP_ERR_NOERROR;

    rc = proxy_got_response(operation, sess, reqid, pdu, raw_cache);
    if (cache_box) {
        cache_box->base.val = NULL;
        cache_box->last_op = operation;
        _proxy_put(cache_box->sp);
        cache_box->sp = NULL;
        _proxy_release_delegated_box(cache_box);
    }
    return rc;
}

static void
_proxy_mark_error_all(netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests, int err)
{
    netsnmp_request_info *request;
    int marked = 0;

    if (!reqinfo || !_proxy_is_inclusive_pass1(reqinfo)) {
        for (request = requests; request; request = request->next)
            netsnmp_set_request_error(reqinfo, request, err);
        return;
    }
    for (request = _proxy_next_sent_request(reqinfo, requests); request;
         request = _proxy_next_sent_request(reqinfo, request->next)) {
        netsnmp_set_request_error(reqinfo, request, err);
        marked = 1;
    }
    if (!marked) {
        for (request = requests; request; request = request->next)
            netsnmp_set_request_error(reqinfo, request, err);
    }
}

static void
_proxy_predecessor_oid(oid *name, size_t *name_len)
{
    if (*name_len == 0)
        return;

    if ((*name_len == 1 || (*name_len == 2 && name[1] == 0)) &&
        (name[0] == 1 || name[0] == 2)) {
        name[0]--;
        name[1] = 39;
#if MAX_OID_LEN >= 3
        name[2] = MAX_SUBID;
        *name_len = 3;
#else
        *name_len = 2;
#endif
        return;
    }

    if (name[*name_len - 1] == 0) {
        if (*name_len > 1)
            (*name_len)--;
    } else {
        name[*name_len - 1]--;
        if (*name_len < MAX_OID_LEN)
            name[(*name_len)++] = MAX_SUBID;
    }
}

static int
_proxy_remap_oid(const struct simple_proxy *sp, const oid *ourname,
                 size_t ourlength, oid *adjusted, size_t *outlen)
{
    if (ourlength < sp->name_len ||
        (ourlength - sp->name_len + sp->base_len) > MAX_OID_LEN)
        return 0;

    memcpy(adjusted, sp->base, sp->base_len * sizeof(oid));
    if (ourlength > sp->name_len)
        memcpy(&adjusted[sp->base_len], &ourname[sp->name_len],
               sizeof(oid) * (ourlength - sp->name_len));
    *outlen = ourlength - sp->name_len + sp->base_len;
    return 1;
}

static void
_proxy_lower_bound(const struct simple_proxy *sp,
                   const netsnmp_request_info *request,
                   const oid **lower_oid, size_t *lower_len)
{
    if (request->subtree && request->subtree->start_a &&
        snmp_oid_compare(request->subtree->start_a,
                         request->subtree->start_len,
                         sp->name, sp->name_len) > 0) {
        *lower_oid = request->subtree->start_a;
        *lower_len = request->subtree->start_len;
    } else {
        *lower_oid = sp->name;
        *lower_len = sp->name_len;
    }
}

static int
_proxy_copy_or_remap_oid(const struct simple_proxy *sp, const oid *src,
                         size_t src_len, oid *out, size_t *out_len)
{
    if (sp->base_len > 0)
        return _proxy_remap_oid(sp, src, src_len, out, out_len);
    if (src_len > MAX_OID_LEN)
        return 0;
    memcpy(out, src, src_len * sizeof(oid));
    *out_len = src_len;
    return 1;
}

static int
_proxy_build_next_oid(const netsnmp_agent_request_info *reqinfo,
                      const struct simple_proxy *sp,
                      const netsnmp_request_info *request,
                      int inclusive, oid *out, size_t *out_len)
{
    const struct proxy_gap_cursor *cursor;
    const oid *lower_oid;
    size_t lower_len;
    const oid *ourname = request->requestvb->name;
    size_t ourlength = request->requestvb->name_length;

    _proxy_lower_bound(sp, request, &lower_oid, &lower_len);
    if (snmp_oid_compare(ourname, ourlength, lower_oid, lower_len) < 0) {
        oid cand[MAX_OID_LEN];
        size_t cand_len = MAX_OID_LEN;

        if (!_proxy_copy_or_remap_oid(sp, lower_oid, lower_len, out, out_len))
            return 0;
        _proxy_predecessor_oid(out, out_len);
        /*
         * Preserve requests already strictly inside (pred(lower_oid),
         * lower_oid) so clamping never steps backward before ourname.
         */
        if ((sp->base_len == 0 ||
             (ourlength >= sp->name_len &&
              snmp_oid_compare(ourname, sp->name_len,
                               sp->name, sp->name_len) == 0)) &&
            _proxy_copy_or_remap_oid(sp, ourname, ourlength,
                                     cand, &cand_len) &&
            snmp_oid_compare(cand, cand_len, out, *out_len) > 0) {
            memcpy(out, cand, cand_len * sizeof(oid));
            *out_len = cand_len;
        }
    } else {
        if (!_proxy_copy_or_remap_oid(sp, ourname, ourlength, out, out_len))
            return 0;
        if (inclusive)
            _proxy_predecessor_oid(out, out_len);
    }

    cursor = _proxy_find_gap_cursor(reqinfo, sp, request->requestvb);
    if (cursor &&
        snmp_oid_compare(cursor->next_oid, cursor->next_oid_len,
                         out, *out_len) > 0) {
        memcpy(out, cursor->next_oid, cursor->next_oid_len * sizeof(oid));
        *out_len = cursor->next_oid_len;
    }
    return 1;
}

static int
_proxy_abort_handler(netsnmp_agent_request_info *reqinfo,
                     netsnmp_request_info *requests, netsnmp_pdu *pdu)
{
    _proxy_clear_inclusive(reqinfo, requests);
    netsnmp_handler_mark_requests_as_delegated(requests,
                                               REQUEST_IS_NOT_DELEGATED);
    _proxy_mark_error_all(reqinfo, requests, SNMP_ERR_GENERR);
    if (pdu)
        snmp_free_pdu(pdu);
    return SNMP_ERR_NOERROR;
}

static int
_proxy_abort_oid_len(netsnmp_agent_request_info *reqinfo,
                     netsnmp_request_info *requests, netsnmp_pdu *pdu)
{
    snmp_log(LOG_ERR, "proxy oid request length is too long\n");
    return _proxy_abort_handler(reqinfo, requests, pdu);
}

int
proxy_handler(netsnmp_mib_handler *handler,
              netsnmp_handler_registration *reginfo,
              netsnmp_agent_request_info *reqinfo,
              netsnmp_request_info *requests)
{

    netsnmp_pdu    *pdu;
    struct simple_proxy *sp;
    oid            *ourname;
    oid             adjusted[MAX_OID_LEN];
    size_t          ourlength;
    netsnmp_request_info *request = requests;
    u_char         *configured = NULL;
    netsnmp_delegated_cache *cache;
    struct proxy_delegated_box *cache_box;
    int             result, sent_count = 0;

    DEBUGMSGTL(("proxy", "proxy handler starting, mode = %d\n",
                reqinfo->mode));

    switch (reqinfo->mode) {
    case MODE_GET:
    case MODE_GETNEXT:
    case MODE_GETBULK:         /* WWWXXX */
        pdu = snmp_pdu_create(reqinfo->mode);
        break;

#ifndef NETSNMP_NO_WRITE_SUPPORT
    case MODE_SET_ACTION:
        pdu = snmp_pdu_create(SNMP_MSG_SET);
        break;

    case MODE_SET_UNDO:
        /*
         *  All varbinds in this batch were sent in one atomic SET PDU. If any
         *  failed, the backend did not apply the batch and UNDO is not needed.
         *  Only report UNDOFAILED when all varbinds in the batch succeeded.
         */
        for (request = requests; request; request = request->next) {
            if (request->status != SNMP_ERR_NOERROR)
                return SNMP_ERR_NOERROR;
        }
        netsnmp_set_request_error(reqinfo, requests, SNMP_ERR_UNDOFAILED);
        return SNMP_ERR_UNDOFAILED;

    case MODE_SET_RESERVE1:
    case MODE_SET_RESERVE2:
    case MODE_SET_FREE:
    case MODE_SET_COMMIT:
        /*
         *  Nothing to do in this pass
         */
        return SNMP_ERR_NOERROR;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    default:
        snmp_log(LOG_WARNING, "unsupported mode for proxy called (%d)\n",
                               reqinfo->mode);
        return SNMP_ERR_NOERROR;
    }

    sp = (struct simple_proxy *) handler->myvoid;

    if (!pdu || !sp || !sp->sess)
        return _proxy_abort_handler(reqinfo, requests, pdu);

    while (request) {
        const oid *lower_oid;
        size_t lower_len;

        _proxy_lower_bound(sp, request, &lower_oid, &lower_len);
        ourname = request->requestvb->name;
        ourlength = request->requestvb->name_length;

        if (_proxy_is_inclusive_pass1(reqinfo) &&
            snmp_oid_compare(ourname, ourlength, lower_oid, lower_len) < 0) {
            DEBUGMSGTL(("proxy", "Pass-1 inclusive GET below range\n"));
            request->delegated = REQUEST_IS_NOT_DELEGATED;
            snmp_set_var_typed_value(request->requestvb, SNMP_NOSUCHOBJECT,
                                     NULL, 0);
            request = request->next;
            continue;
        }

        if ((reqinfo->mode == MODE_GETNEXT ||
             reqinfo->mode == MODE_GETBULK) &&
            (snmp_oid_compare(ourname, ourlength, lower_oid, lower_len) < 0 ||
             request->inclusive ||
             _proxy_find_gap_cursor(reqinfo, sp, request->requestvb) != NULL)) {
            if (snmp_oid_compare(ourname, ourlength,
                                 lower_oid, lower_len) < 0) {
                DEBUGMSGTL(("proxy", "request is out of registered range\n"));
            }
            if (!_proxy_build_next_oid(reqinfo, sp, request,
                                       request->inclusive, adjusted,
                                       &ourlength)) {
                _proxy_clear_gap_cursors(reqinfo, sp, requests);
                return _proxy_abort_oid_len(reqinfo, requests, pdu);
            }
            ourname = adjusted;
        } else if (sp->base_len > 0) {
            DEBUGMSGTL(("proxy", "length=%d, base_len=%d, name_len=%d\n",
                        (int)ourlength, (int)sp->base_len, (int)sp->name_len));
            if (!_proxy_remap_oid(sp, ourname, ourlength, adjusted,
                                  &ourlength)) {
                _proxy_clear_gap_cursors(reqinfo, sp, requests);
                return _proxy_abort_oid_len(reqinfo, requests, pdu);
            }
            ourname = adjusted;
        }

        if (snmp_pdu_add_variable(pdu, ourname, ourlength,
                                  request->requestvb->type,
                                  request->requestvb->val.string,
                                  request->requestvb->val_len) == NULL) {
            _proxy_clear_gap_cursors(reqinfo, sp, requests);
            return _proxy_abort_handler(reqinfo, requests, pdu);
        }
        sent_count++;
        request = request->next;
    }

    if (sent_count == 0) {
        snmp_free_pdu(pdu);
        return SNMP_ERR_NOERROR;
    }

    /*
     * Customize session parameters based on request information
     */
    if (!proxy_fill_in_session(handler, reqinfo, (void **)&configured)) {
        _proxy_clear_gap_cursors(reqinfo, sp, requests);
        return _proxy_abort_handler(reqinfo, requests, pdu);
    }

    /*
     * send the request out 
     */
    DEBUGMSGTL(("proxy", "sending pdu\n"));
    cache = netsnmp_create_delegated_cache(handler, reginfo, reqinfo, requests,
                                           (void *)sp);
    cache_box = _proxy_create_delegated_box(cache, sp);
    if (!cache || !cache_box) {
        _proxy_clear_gap_cursors(reqinfo, sp, requests);
        netsnmp_free_delegated_cache(cache);
        _proxy_release_delegated_box(cache_box);
        proxy_free_filled_in_session_args(sp->sess, (void **)&configured);
        return _proxy_abort_handler(reqinfo, requests, pdu);
    }
    /* Hold one reference across snmp_async_send_cp() for send errors. */
    cache_box->base.refcnt++;
    for (request = _proxy_next_sent_request(reqinfo, requests); request;
         request = _proxy_next_sent_request(reqinfo, request->next)) {
        request->delegated = REQUEST_IS_DELEGATED;
    }
    result = snmp_async_send_cp(sp->sess, pdu, _proxy_async_got_response,
                                cache_box, 1);
    if (result == 0) {
        snmp_free_pdu(pdu);
        _proxy_clear_gap_cursors(reqinfo, sp, requests);
        _proxy_clear_inclusive(reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        if (cache_box->base.val != NULL) {
            _proxy_mark_error_all(reqinfo, requests, SNMP_ERR_GENERR);
            netsnmp_free_delegated_cache(cache);
            cache_box->base.val = NULL;
            _proxy_release_delegated_box(cache_box);
        } else if (cache_box->last_op != NETSNMP_CALLBACK_OP_TIMED_OUT ||
                   !_proxy_is_getnext_or_getbulk(reqinfo)) {
            /*
             * Synchronous callback ran with a non-timeout error or non-walk
             * timeout; ensure GENERR is set even if asp was not yet on
             * agent_delegated_list (where check_cache returns NULL).
             */
            _proxy_mark_error_all(reqinfo, requests, SNMP_ERR_GENERR);
        }
        _proxy_release_delegated_box(cache_box);
    } else {
        _proxy_release_delegated_box(cache_box);
    }

    /* Free any special parameters generated on the session */
    proxy_free_filled_in_session_args(sp->sess, (void **)&configured);

    return SNMP_ERR_NOERROR;
}

/**
 * Mark all requests in the batch not-delegated and assign errstat using
 * errindex, falling back to all requests when errindex is out of range.
 */
static void
_proxy_set_requests_error(netsnmp_agent_request_info *reqinfo,
                          netsnmp_request_info *requests,
                          long errstat, long errindex)
{
    int err;

    if (errstat < 0 || errstat > MAX_SNMP_ERR)
        err = SNMP_ERR_GENERR;
    else
        err = errstat;

    netsnmp_handler_mark_requests_as_delegated(requests,
                                               REQUEST_IS_NOT_DELEGATED);
    if (errindex > 0 && _proxy_is_inclusive_pass1(reqinfo)) {
        netsnmp_request_info *err_req = _proxy_next_sent_request(reqinfo,
                                                                 requests);
        long i = 1;

        while (err_req && i < errindex) {
            err_req = _proxy_next_sent_request(reqinfo, err_req->next);
            i++;
        }
        if (err_req)
            netsnmp_set_request_error(reqinfo, err_req, err);
        else
            _proxy_mark_error_all(reqinfo, requests, err);
    } else if (errindex <= 0 || errindex > INT_MAX ||
               netsnmp_request_set_error_idx(requests, err, errindex) !=
               SNMPERR_SUCCESS) {
        _proxy_mark_error_all(reqinfo, requests, err);
    }
}

static int
_proxy_valid_response_varbind(int mode, const netsnmp_variable_list *var)
{
    switch (var->type) {
    case ASN_NULL:
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
    case ASN_APP_UNION:
#endif
    case ASN_PRIV_INCL_RANGE:
    case ASN_PRIV_EXCL_RANGE:
    case ASN_PRIV_DELEGATED:
    case ASN_PRIV_IMPLIED_OCTET_STR:
    case ASN_PRIV_IMPLIED_OBJECT_ID:
    case ASN_PRIV_RETRY:
    case ASN_PRIV_STOP:
        return 0;
    case ASN_IPADDRESS:
        return var->val_len == 4;
    case SNMP_NOSUCHOBJECT:
    case SNMP_NOSUCHINSTANCE:
        return mode == MODE_GET;
    case SNMP_ENDOFMIBVIEW:
        return mode == MODE_GETNEXT || mode == MODE_GETBULK;
    default:
        return 1;
    }
}

static int
_proxy_mode_expects_exact_oid(int mode)
{
#ifndef NETSNMP_NO_WRITE_SUPPORT
    if (mode == MODE_SET_ACTION)
        return 1;
#endif
    return mode == MODE_GET;
}

int
proxy_got_response(int operation, netsnmp_session * sess, int reqid,
                   netsnmp_pdu *pdu, void *cb_data)
{
    netsnmp_delegated_cache *raw_cache = cb_data;
    netsnmp_delegated_cache *cache;
    netsnmp_request_info  *requests, *request = NULL;
    netsnmp_variable_list *vars,     *var     = NULL;

    struct simple_proxy *sp;
    const oid      *prefix;
    size_t          prefix_len;
    oid             myname[MAX_OID_LEN];
    size_t          myname_len = MAX_OID_LEN;

    if (operation == NETSNMP_CALLBACK_OP_RESEND) {
        DEBUGMSGTL(("proxy", "resend on session %8p req=0x%x\n",
                    sess, (unsigned)reqid));
        return 0;
    }

    cache = netsnmp_handler_check_cache(raw_cache);

    if (!cache) {
        DEBUGMSGTL(("proxy", "a proxy request was no longer valid.\n"));
        netsnmp_free_delegated_cache(raw_cache);
        return (operation == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE) ?
            1 : SNMP_ERR_NOERROR;
    }

    requests = cache->requests;


    sp = (struct simple_proxy *) cache->localinfo;

    if (!sp) {
        DEBUGMSGTL(("proxy", "a proxy request was no longer valid.\n"));
        goto fail_response;
    }

    switch (operation) {
    case NETSNMP_CALLBACK_OP_TIMED_OUT:
        /*
         * WWWXXX: don't leave requests delayed if operation is
         * something like TIMEOUT 
         */
        DEBUGMSGTL(("proxy", "got timed out... requests = %8p\n", requests));

        _proxy_clear_gap_cursors(cache->reqinfo, sp, requests);
        _proxy_clear_inclusive(cache->reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        if (!_proxy_is_getnext_or_getbulk(cache->reqinfo)) {
            DEBUGMSGTL(("proxy", "  ignoring timeout\n"));
            _proxy_mark_error_all(cache->reqinfo, requests, SNMP_ERR_GENERR);
        }
        netsnmp_free_delegated_cache(cache);
        return 0;
    case NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE:
        prefix = sp->base_len ? sp->base : sp->name;
        prefix_len = sp->base_len ? sp->base_len : sp->name_len;

        vars = pdu->variables;

        if (pdu->errstat != SNMP_ERR_NOERROR) {
            _proxy_clear_gap_cursors(cache->reqinfo, sp, requests);
            /*
             *  If we receive an error from the proxy agent, pass it on up.
             *  The higher-level processing seems to Do The Right Thing.
             *
             * 2005/06 rks: actually, it doesn't do the right thing for
             * a get-next request that returns NOSUCHNAME. If we do nothing,
             * it passes that error back to the command initiator. What it should
             * do is ignore the error and move on to the next tree. To
             * accomplish that, all we need to do is clear the delegated flag.
             * Not sure if any other error codes need the same treatment. Left
             * as an exercise to the reader...
             */
            DEBUGMSGTL(("proxy", "got error response (%ld)\n", pdu->errstat));
            _proxy_clear_inclusive(cache->reqinfo, requests);
            if (_proxy_is_getnext_or_getbulk(cache->reqinfo) &&
                (SNMP_ERR_NOSUCHNAME == pdu->errstat)) {
                DEBUGMSGTL(("proxy", "  ignoring error response\n"));
                netsnmp_handler_mark_requests_as_delegated(requests,
                                                           REQUEST_IS_NOT_DELEGATED);
            }
#ifndef NETSNMP_NO_WRITE_SUPPORT
	    else if (cache->reqinfo->mode == MODE_SET_ACTION) {
		/*
		 * In order for netsnmp_wrap_up_request to consider the
		 * SET request complete,
		 * there must be no delegated requests pending.
		 * https://sourceforge.net/tracker/
		 *	?func=detail&atid=112694&aid=1554261&group_id=12694
		 */
                DEBUGMSGTL(("proxy", "got SET error %s, index %ld\n",
                            snmp_errstring(pdu->errstat), pdu->errindex));
                _proxy_set_requests_error(cache->reqinfo, requests,
                                          pdu->errstat, pdu->errindex);
            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
            else {
                _proxy_set_requests_error(cache->reqinfo, requests,
                                          pdu->errstat, pdu->errindex);
            }

        /*
         * update the original request varbinds with the results 
         */
        } else for (var = vars,
                    request = _proxy_next_sent_request(cache->reqinfo,
                                                       requests);
             request && var;
             request = _proxy_next_sent_request(cache->reqinfo, request->next),
             var = var->next_variable) {
            if (!_proxy_valid_response_varbind(cache->reqinfo->mode, var)) {
                DEBUGMSGTL(("proxy",
                            "invalid response varbind type 0x%02x (len=%d)\n",
                            var->type, (int)var->val_len));
                snmp_set_var_typed_value(request->requestvb, ASN_NULL, NULL, 0);
                goto fail_response;
            }
            if ((cache->reqinfo->mode == MODE_GETNEXT ||
                 cache->reqinfo->mode == MODE_GETBULK) &&
                var->type == SNMP_ENDOFMIBVIEW) {
                _proxy_clear_gap_cursor(cache->reqinfo, sp,
                                        request->requestvb);
                snmp_set_var_typed_value(request->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
                if (!_proxy_is_inclusive_pass1(cache->reqinfo))
                    request->inclusive = 0;
                request->delegated = 0;
                continue;
            }
            if (snmp_set_var_typed_value(request->requestvb, var->type,
                                         var->val.string, var->val_len)) {
                snmp_set_var_typed_value(request->requestvb, ASN_NULL, NULL, 0);
                goto fail_response;
            }

            DEBUGMSGTL(("proxy", "got response... "));
            DEBUGMSGOID(("proxy", var->name, var->name_length));
            DEBUGMSG(("proxy", "\n"));
            request->delegated = 0;

            /*
             * Check the response oid is legitimate,
             *   and discard the value if not.
             */
            if (prefix_len > 0 &&
                (var->name_length < prefix_len ||
                 snmp_oid_compare(var->name, prefix_len, prefix,
                                  prefix_len) != 0)) {
                int was_inclusive = request->inclusive;

                DEBUGMSGTL(("proxy",
                            sp->base_len ? "out of registered range... " :
                                           "out of registered base range... "));
                DEBUGMSGOID(("proxy", var->name, var->name_length));
                DEBUGMSG((   "proxy", " (%d) != ", (int)prefix_len));
                DEBUGMSGOID(("proxy", prefix, prefix_len));
                DEBUGMSG((   "proxy", "\n"));
                snmp_set_var_typed_value(request->requestvb, ASN_NULL, NULL, 0);
                if (_proxy_mode_expects_exact_oid(cache->reqinfo->mode))
                    goto fail_response;
                if (snmp_oid_compare(var->name, var->name_length, prefix,
                                     prefix_len) < 0) {
                    const oid *lower_oid;
                    size_t lower_len;
                    oid pred[MAX_OID_LEN];
                    size_t pred_len = prefix_len;
                    oid sent_oid[MAX_OID_LEN];
                    size_t sent_len = MAX_OID_LEN;
                    int cmp;

                    _proxy_lower_bound(sp, request, &lower_oid, &lower_len);
                    if (!_proxy_is_getnext_or_getbulk(cache->reqinfo) ||
                        (snmp_oid_compare(request->requestvb->name,
                                          request->requestvb->name_length,
                                          lower_oid, lower_len) >= 0 &&
                         !was_inclusive) ||
                        !_proxy_build_next_oid(cache->reqinfo, sp, request,
                                               was_inclusive,
                                               sent_oid, &sent_len))
                        goto fail_response;
                    cmp = snmp_oid_compare(var->name, var->name_length,
                                           sent_oid, sent_len);
                    if (cmp <= 0)
                        goto fail_response;
                    if (pred_len <= MAX_OID_LEN) {
                        memcpy(pred, prefix, pred_len * sizeof(oid));
                        _proxy_predecessor_oid(pred, &pred_len);
                        if (snmp_oid_compare(var->name, var->name_length,
                                             pred, pred_len) > 0) {
                            if (!_proxy_retry_gap_oid(cache->reqinfo, request,
                                                      sp, var->name,
                                                      var->name_length,
                                                      sp->base_len > 0))
                                goto fail_response;
                            continue;
                        }
                    }
                    goto fail_response;
                }
                _proxy_clear_gap_cursor(cache->reqinfo, sp,
                                        request->requestvb);
                if (!_proxy_is_inclusive_pass1(cache->reqinfo))
                    request->inclusive = 0;
                continue;
            } else {
                const oid *res_oid = var->name;
                size_t res_oid_len = var->name_length;

                /*
                 * If the returned OID is legitimate, then update
                 *   the original request varbind accordingly.
                 */
                if (sp->base_len) {
                    /*
                     * XXX: oid size maxed? 
                     */
                    memcpy(myname, sp->name, sizeof(oid) * sp->name_len);
                    myname_len =
                        sp->name_len + var->name_length - sp->base_len;
                    if (myname_len > MAX_OID_LEN) {
                        snmp_log(LOG_WARNING,
                                 "proxy OID return length too long.\n");
                        snmp_set_var_typed_value(request->requestvb, ASN_NULL,
                                                 NULL, 0);
                        goto fail_response;
                    }

                    if (var->name_length > sp->base_len)
                        memcpy(&myname[sp->name_len],
                               &var->name[sp->base_len],
                               sizeof(oid) * (var->name_length -
                                              sp->base_len));
                    res_oid = myname;
                    res_oid_len = myname_len;
                }
                if (_proxy_mode_expects_exact_oid(cache->reqinfo->mode)) {
                    if (snmp_oid_compare(
                            res_oid, res_oid_len, request->requestvb->name,
                            request->requestvb->name_length) != 0) {
                        DEBUGMSGTL(("proxy",
                                    "response OID mismatch (mode %d)\n",
                                    cache->reqinfo->mode));
                        snmp_set_var_typed_value(request->requestvb, ASN_NULL,
                                                 NULL, 0);
                        goto fail_response;
                    }
                } else {
                    if (cache->reqinfo->mode == MODE_GETNEXT ||
                        cache->reqinfo->mode == MODE_GETBULK) {
                        const oid *lower_oid;
                        size_t lower_len;
                        oid sent_oid[MAX_OID_LEN];
                        size_t sent_len = MAX_OID_LEN;
                        int cmp = snmp_oid_compare(
                            res_oid, res_oid_len, request->requestvb->name,
                            request->requestvb->name_length);

                        _proxy_lower_bound(sp, request, &lower_oid, &lower_len);
                        if ((snmp_oid_compare(request->requestvb->name,
                                              request->requestvb->name_length,
                                              lower_oid, lower_len) < 0 ||
                             request->inclusive) &&
                            _proxy_build_next_oid(cache->reqinfo, sp, request,
                                                  request->inclusive,
                                                  sent_oid, &sent_len) &&
                            snmp_oid_compare(var->name, var->name_length,
                                             sent_oid, sent_len) > 0 &&
                            (snmp_oid_compare(res_oid, res_oid_len, lower_oid,
                                              lower_len) < 0 ||
                             cmp < 0)) {
                            int keep_target = request->inclusive &&
                                snmp_oid_compare(
                                    request->requestvb->name,
                                    request->requestvb->name_length,
                                    lower_oid, lower_len) > 0;

                            DEBUGMSGTL(("proxy",
                                        "GETNEXT/GETBULK response OID in "
                                        "predecessor gap\n"));
                            if (!_proxy_retry_gap_oid(
                                    cache->reqinfo, request, sp,
                                    keep_target ? var->name : res_oid,
                                    keep_target ? var->name_length
                                                : res_oid_len,
                                    keep_target))
                                goto fail_response;
                            continue;
                        }
                        if (snmp_oid_compare(res_oid, res_oid_len,
                                             lower_oid, lower_len) < 0 ||
                            cmp < 0 || (cmp == 0 && !request->inclusive)) {
                            DEBUGMSGTL(("proxy",
                                        "GETNEXT/GETBULK response OID "
                                        "invalid\n"));
                            snmp_set_var_typed_value(request->requestvb,
                                                     ASN_NULL, NULL, 0);
                            goto fail_response;
                        }
                    }
                    _proxy_clear_gap_cursor(cache->reqinfo, sp,
                                            request->requestvb);
                    if (snmp_set_var_objid(request->requestvb, res_oid,
                                           res_oid_len)) {
                        request->requestvb->name = request->requestvb->name_loc;
                        request->requestvb->name_length = 0;
                        snmp_set_var_typed_value(request->requestvb, ASN_NULL,
                                                 NULL, 0);
                        goto fail_response;
                    }
                    if (!_proxy_is_inclusive_pass1(cache->reqinfo))
                        request->inclusive = 0;
                }
            }
        }

        if (request || var) {
            /*
             * ack, this is bad.  The # of varbinds don't match and
             * there is no way to fix the problem 
             */
            snmp_log(LOG_ERR,
                     "response to proxy request illegal.  We're screwed.\n");
            _proxy_clear_inclusive(cache->reqinfo, requests);
            netsnmp_handler_mark_requests_as_delegated(
                requests, REQUEST_IS_NOT_DELEGATED);
            _proxy_mark_error_all(cache->reqinfo, requests, SNMP_ERR_GENERR);
        } else if (cache->reqinfo->mode == MODE_GETBULK) {
            /* fix bulk_to_next operations */
            netsnmp_bulk_to_next_fix_requests(requests);
        }
        
	break;

fail_response:
        if (sp)
            _proxy_clear_gap_cursors(cache->reqinfo, sp, requests);
        _proxy_clear_inclusive(cache->reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        _proxy_mark_error_all(cache->reqinfo, requests, SNMP_ERR_GENERR);
        netsnmp_free_delegated_cache(cache);
        return 1;

    case NETSNMP_CALLBACK_OP_SEND_FAILED:
    case NETSNMP_CALLBACK_OP_DISCONNECT:
    case NETSNMP_CALLBACK_OP_SEC_ERROR:
    default:
        DEBUGMSGTL(("proxy", "no response received: op = %d\n",
                    operation));
        goto fail_response;
    }

    netsnmp_free_delegated_cache(cache);
    return 1;
}
