/*
 *  AgentX master agent
 */
/* Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 */
/*
 * Portions of this file are copyrighted by:
 * Copyright © 2003 Sun Microsystems, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */


#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#ifdef HAVE_IO_H
#include <io.h>
#endif

#include <stdio.h>
#include <sys/types.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif
#ifdef HAVE_SYS_UN_H
#include <sys/un.h>
#endif
#include <errno.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/library/snmpUnixDomain.h>
#include "snmpd.h"
#include "agentx/protocol.h"
#include "agentx/master_admin.h"

netsnmp_feature_require(handler_mark_requests_as_delegated);
netsnmp_feature_require(unix_socket_paths);
netsnmp_feature_require(free_agent_snmp_session_by_session);

struct agentx_master_session_el {
    netsnmp_session *session;
    struct agentx_master_session_el *next;
    unsigned int alarm_id;
};
static struct agentx_master_session_el *master_sessions = NULL;
static netsnmp_session *active_send_session = NULL;

static struct agentx_master_session_el *
_agentx_find_master_session(const netsnmp_session *session)
{
    struct agentx_master_session_el *el = master_sessions;

    while (el) {
        if (el->session == session)
            return el;
        el = el->next;
    }
    return NULL;
}

void agentx_register_session(netsnmp_session *session)
{
    struct agentx_master_session_el *el;

    if (_agentx_find_master_session(session))
        return;
    el = calloc(1, sizeof(*el));
    if (el) {
        el->session = session;
        el->next = master_sessions;
        master_sessions = el;
    } else {
        snmp_log(LOG_ERR, "agentx/master: failed to register session\n");
        snmp_close(session);
    }
}

void agentx_unregister_session(netsnmp_session *session)
{
    struct agentx_master_session_el *el = master_sessions, *prev = NULL;
    while (el) {
        if (el->session == session) {
            if (prev)
                prev->next = el->next;
            else
                master_sessions = el->next;
            if (el->alarm_id != 0)
                snmp_alarm_unregister(el->alarm_id);
            free(el);
            return;
        }
        prev = el;
        el = el->next;
    }
}

static int
shutdown_master_callback(int majorID, int minorID, void *serve, void *client)
{
    struct agentx_master_session_el *el;

    while ((el = master_sessions) != NULL) {
        netsnmp_session *session = el->session;

        master_sessions = el->next;
        if (el->alarm_id != 0)
            snmp_alarm_unregister(el->alarm_id);
        free(el);
        close_agentx_session(session, -1);
        snmp_close(session);
    }
    return SNMPERR_SUCCESS;
}

static void
_agentx_deferred_close_cb(unsigned int clientreg, void *clientarg)
{
    netsnmp_session *session = clientarg;
    struct agentx_master_session_el *el;

    (void)clientreg;
    el = _agentx_find_master_session(session);
    if (!el)
        return;
    el->alarm_id = 0;
    agentx_unregister_session(session);
    close_agentx_session(session, -1);
    snmp_close(session);
}

static void
_agentx_schedule_close_master_session(netsnmp_session *session)
{
    struct agentx_master_session_el *el =
        _agentx_find_master_session(session);

    if (!el || el->alarm_id != 0)
        return;
    el->alarm_id = snmp_alarm_register(0, 0, _agentx_deferred_close_cb,
                                       session);
    if (el->alarm_id == 0)
        snmp_log(LOG_ERR, "agentx/master: failed to schedule session close\n");
}

static void
log_agentx_listening_address(netsnmp_transport *t)
{
    struct sockaddr_storage sa;
    socklen_t len = sizeof(sa);
    char name[256], serv[16];

    if (getsockname(t->sock, (void *)&sa, &len) < 0)
        return;

#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
    if (sa.ss_family == AF_UNIX) {
        struct sockaddr_un *sun_addr = (struct sockaddr_un *)&sa;
        snmp_log(LOG_INFO, "AgentX master listening on %s\n",
                 sun_addr->sun_path[0] ? sun_addr->sun_path : "abstract");
        return;
    }
#endif

    if (getnameinfo((void *)&sa, len, name, sizeof(name), serv,
                    sizeof(serv), NI_NUMERICHOST | NI_NUMERICSERV) < 0)

        return;

    snmp_log(LOG_INFO, "AgentX master listening on %s:%s\n", name, serv);
}

void
real_init_master(void)
{
    netsnmp_session sess, *session = NULL;
    char *agentx_sockets;
    char *cp1;
    static int once = 0;

    if (netsnmp_ds_get_boolean(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_ROLE) != MASTER_AGENT)
        return;

    if (once == 0) {
        once = 1;
        snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_SHUTDOWN,
                               shutdown_master_callback, NULL);
    }

    if (netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID,
                              NETSNMP_DS_AGENT_X_SOCKET)) {
       agentx_sockets = strdup(netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID,
                                                     NETSNMP_DS_AGENT_X_SOCKET));
#ifdef NETSNMP_AGENTX_DOM_SOCK_ONLY
       if (agentx_sockets[0] != '/') {
           /* unix:/path */
           if (agentx_sockets[5] != '/') {
               snmp_log(LOG_ERR,
                    "Error: %s transport is not supported, disabling agentx/master.\n", agentx_sockets);
               SNMP_FREE(agentx_sockets);
               return;
           }
       }
#endif
    } else {
        agentx_sockets = strdup("");
    }


    DEBUGMSGTL(("agentx/master", "initializing...\n"));
    snmp_sess_init(&sess);
    sess.version = AGENTX_VERSION_1;
    sess.rcvMsgMaxSize = SNMP_MAX_PACKET_LEN;
    sess.sndMsgMaxSize = SNMP_MAX_PACKET_LEN;
    sess.flags |= SNMP_FLAGS_STREAM_SOCKET;
    sess.timeout = netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                                      NETSNMP_DS_AGENT_AGENTX_TIMEOUT);
    sess.retries = netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                                      NETSNMP_DS_AGENT_AGENTX_RETRIES);

#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
    {
	int agentx_dir_perm =
	    netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
			       NETSNMP_DS_AGENT_X_DIR_PERM);
	if (agentx_dir_perm == 0)
	    agentx_dir_perm = NETSNMP_AGENT_DIRECTORY_MODE;
	netsnmp_unix_create_path_with_mode(agentx_dir_perm);
    }
#endif

    cp1 = agentx_sockets;
    while (cp1) {
        netsnmp_transport *t;
        /*
         *  If the AgentX socket string contains multiple descriptors,
         *  then pick this apart and handle them one by one.
         *
         */
        sess.peername = cp1;
        cp1 = strchr(sess.peername, ',');
        if (cp1 != NULL) {
            *cp1++ = '\0';
	}

        /*
         *  Let 'snmp_open' interpret the descriptor.
         */
        sess.local_port = AGENTX_PORT;      /* Indicate server & set default port */
        sess.callback = handle_master_agentx_packet;
        errno = 0;
        t = netsnmp_transport_open_server("agentx", sess.peername);
        if (t == NULL) {
            /*
             * diagnose snmp_open errors with the input netsnmp_session
             * pointer.
             */
            char buf[1024];
            if (!netsnmp_ds_get_boolean(NETSNMP_DS_APPLICATION_ID,
                                        NETSNMP_DS_AGENT_NO_ROOT_ACCESS)) {
                snprintf(buf, sizeof(buf),
                         "Error: Couldn't open a master agentx socket to "
                         "listen on (%s)", sess.peername);
                snmp_sess_perror(buf, &sess);
                exit(1);
            } else {
                snprintf(buf, sizeof(buf),
                         "Warning: Couldn't open a master agentx socket to "
                         "listen on (%s)", sess.peername);
                netsnmp_sess_log_error(LOG_WARNING, buf, &sess);
            }
        } else {
            log_agentx_listening_address(t);
#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
            if (t->domain == netsnmp_UnixDomain && t->local != NULL) {
                /*
                 * Apply any settings to the ownership/permissions of the
                 * AgentX socket
                 */
                int agentx_sock_perm =
                    netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                                       NETSNMP_DS_AGENT_X_SOCK_PERM);
                int agentx_sock_user =
                    netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                                       NETSNMP_DS_AGENT_X_SOCK_USER);
                int agentx_sock_group =
                    netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID,
                                       NETSNMP_DS_AGENT_X_SOCK_GROUP);

                char name[sizeof(struct sockaddr_un) + 1];
                memcpy(name, t->local, t->local_length);
                name[t->local_length] = '\0';

                if (agentx_sock_perm != 0)
                    chmod(name, agentx_sock_perm);

                if (agentx_sock_user || agentx_sock_group) {
                    /*
                     * If either of user or group haven't been set,
                     *  then leave them unchanged.
                     */
                    if (agentx_sock_user == 0 )
                        agentx_sock_user = -1;
                    if (agentx_sock_group == 0 )
                        agentx_sock_group = -1;
                    NETSNMP_IGNORE_RESULT(chown(name, agentx_sock_user,
                                                agentx_sock_group));
                }
            }
#endif
            session =
                snmp_add_full(&sess, t, NULL, agentx_parse, NULL, NULL,
                              agentx_realloc_build, agentx_check_packet, NULL);
            /* snmp_add_full() frees 't' upon failure. */
            if (!session) {
                t = NULL;
            } else {
                agentx_register_session(session);
            }
        }
        if (session == NULL) {
            netsnmp_transport_free(t);
        }
    }

#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
    netsnmp_unix_dont_create_path();
#endif

    SNMP_FREE(agentx_sockets);
    DEBUGMSGTL(("agentx/master", "initializing...   DONE\n"));
}


static netsnmp_refcnt_void *
netsnmp_create_delegated_box(void *val_ptr)
{
    netsnmp_refcnt_void * box = NULL;

    box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
    if (box) {
        box->refcnt = 1;
        box->val = val_ptr;
    }
      
    return box;
}

static void
netsnmp_release_delegated_box(netsnmp_refcnt_void *box)
{
    if (box) {
        box->refcnt--;
        if (box->refcnt <= 0)
            SNMP_FREE(box);
    }
}

static void
netsnmp_delete_delegated_box(netsnmp_refcnt_void * box)
{
    if (box) {
        box->val = 0;
        netsnmp_release_delegated_box(box);
    }
}

static int
_agentx_error_for_mode(int mode)
{
#ifndef NETSNMP_NO_WRITE_SUPPORT
    if (mode == MODE_SET_UNDO)
        return SNMP_ERR_UNDOFAILED;
    if (mode == MODE_SET_COMMIT)
        return SNMP_ERR_COMMITFAILED;
#else
    (void)mode;
#endif
    return SNMP_ERR_GENERR;
}

static void
_agentx_set_sent_error_all(netsnmp_agent_request_info *reqinfo,
                           netsnmp_request_info *requests, int err);

static void
_agentx_set_mode_error(netsnmp_agent_request_info *reqinfo,
                       netsnmp_request_info *requests, int all)
{
#ifndef NETSNMP_NO_WRITE_SUPPORT
    /*
     * MODE_SET_FREE only cleans up after an earlier RESERVE1/RESERVE2 error;
     * do not overwrite request->status with SNMP_ERR_GENERR.
     */
    if (reqinfo->mode == MODE_SET_FREE)
        return;
#endif
    if (all)
        _agentx_set_sent_error_all(reqinfo, requests,
                                   _agentx_error_for_mode(reqinfo->mode));
    else
        netsnmp_set_request_error(reqinfo, requests,
                                  _agentx_error_for_mode(reqinfo->mode));
}


static int
_agentx_is_inclusive_pass1(const netsnmp_agent_request_info *reqinfo)
{
    return reqinfo && reqinfo->mode == MODE_GET && reqinfo->asp &&
        (reqinfo->asp->oldmode == SNMP_MSG_GETNEXT ||
         reqinfo->asp->oldmode == SNMP_MSG_GETBULK);
}

static netsnmp_request_info *
_agentx_next_sent_request(const netsnmp_agent_request_info *reqinfo,
                          netsnmp_request_info *request)
{
    if (!_agentx_is_inclusive_pass1(reqinfo))
        return request;

    while (request && request->requestvb &&
           request->requestvb->type == SNMP_NOSUCHOBJECT)
        request = request->next;
    return request;
}

static void
_agentx_clear_inclusive(const netsnmp_agent_request_info *reqinfo,
                        netsnmp_request_info *requests)
{
    netsnmp_request_info *request;

    if (_agentx_is_inclusive_pass1(reqinfo))
        return;

    for (request = requests; request; request = request->next)
        request->inclusive = 0;
}

static void
_agentx_set_sent_error_all(netsnmp_agent_request_info *reqinfo,
                           netsnmp_request_info *requests, int err)
{
    netsnmp_request_info *request;
    int marked = 0;

    if (!reqinfo || !_agentx_is_inclusive_pass1(reqinfo)) {
        netsnmp_request_set_error_all(requests, err);
        return;
    }
    for (request = _agentx_next_sent_request(reqinfo, requests); request;
         request = _agentx_next_sent_request(reqinfo, request->next)) {
        netsnmp_set_request_error(reqinfo, request, err);
        marked = 1;
    }
    if (!marked)
        netsnmp_request_set_error_all(requests, err);
}

static int
_agentx_fail_response(netsnmp_delegated_cache *cache,
                      netsnmp_refcnt_void *cache_box,
                      netsnmp_request_info *requests)
{
    _agentx_clear_inclusive(cache ? cache->reqinfo : NULL, requests);
    netsnmp_handler_mark_requests_as_delegated(requests,
                                               REQUEST_IS_NOT_DELEGATED);
    _agentx_set_sent_error_all(cache ? cache->reqinfo : NULL, requests,
                               SNMP_ERR_GENERR);
    netsnmp_free_delegated_cache(cache);
    netsnmp_delete_delegated_box(cache_box);
    return 1;
}

static int
_agentx_valid_response_varbind(int mode, const netsnmp_variable_list *var)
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
        return mode != MODE_GET;
    default:
        return 1;
    }
}

static void
_agentx_close_master_session(netsnmp_session *session, int close_transport,
                             int close_on_null_sess)
{
    struct session_list *s = close_transport ? snmp_sess_pointer(session) :
        NULL;

    agentx_unregister_session(session);
    if (s != NULL) {
        netsnmp_transport *t = snmp_sess_transport(s);

        close_agentx_session(session, -1);
        if (t != NULL) {
            DEBUGMSGTL(("agentx/master", "close transport\n"));
            t->f_close(t);
        } else {
            DEBUGMSGTL(("agentx/master", "NULL transport??\n"));
        }
    } else if (close_on_null_sess) {
        close_agentx_session(session, -1);
    } else {
        DEBUGMSGTL(("agentx/master", "NULL sess_pointer??\n"));
    }
}

        /*
         * Handle the response from an AgentX subagent,
         *   merging the answers back into the original query
         */
int
agentx_got_response(int operation,
                    netsnmp_session * session,
                    int reqid, netsnmp_pdu *pdu, void *magic)
{
    netsnmp_refcnt_void *cache_box = magic;
    netsnmp_delegated_cache *raw_cache = cache_box ? cache_box->val : NULL;
    netsnmp_delegated_cache *cache;
    int             i, ret;
    netsnmp_request_info *requests, *request;
    netsnmp_variable_list *var;

    if (operation == NETSNMP_CALLBACK_OP_RESEND) {
        DEBUGMSGTL(("agentx/master", "resend on session %8p req=0x%x\n",
                    session, (unsigned)reqid));
        return 0;
    }

    cache = netsnmp_handler_check_cache(raw_cache);
    if (!cache) {
        DEBUGMSGTL(("agentx/master", "response too late on session %8p\n",
                    session));
        /* response is too late, free the cache */
        if (raw_cache)
            netsnmp_free_delegated_cache(raw_cache);
        if (magic)
            netsnmp_delete_delegated_box(cache_box);
        return 1;
    }
    requests = cache->requests;

    switch (operation) {
    case NETSNMP_CALLBACK_OP_TIMED_OUT: {
        netsnmp_request_info *first_sent;

        DEBUGMSGTL(("agentx/master", "timeout on session %8p req=0x%x\n",
                    session, (unsigned)reqid));

        _agentx_clear_inclusive(cache->reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        first_sent = _agentx_next_sent_request(cache->reqinfo, requests);
        netsnmp_set_request_error(cache->reqinfo,
                                  first_sent ? first_sent : requests,
                                  /* XXXWWW: should be index=0 */
                                  _agentx_error_for_mode(
                                      cache->reqinfo->mode));

        /*
         * This is a bit sledgehammer because the other sessions on this
         * transport may be okay (e.g. some thread in the subagent has
         * wedged, but the others are alright).  OTOH the overwhelming
         * probability is that the whole agent has died somehow.
         */
        if (session != active_send_session)
            _agentx_close_master_session(session, 1, 0);
        netsnmp_free_delegated_cache(cache);
        netsnmp_delete_delegated_box(cache_box);
        return 0;
    }

    case NETSNMP_CALLBACK_OP_DISCONNECT:
    case NETSNMP_CALLBACK_OP_SEND_FAILED: {
        netsnmp_request_info *first_sent;

        if (operation == NETSNMP_CALLBACK_OP_DISCONNECT) {
            DEBUGMSGTL(("agentx/master", "disconnect on session %8p\n",
                        session));
        } else {
            DEBUGMSGTL(("agentx/master", "send failed on session %8p\n",
                        session));
        }
        _agentx_clear_inclusive(cache->reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        first_sent = _agentx_next_sent_request(cache->reqinfo, requests);
        netsnmp_set_request_error(cache->reqinfo,
                                  first_sent ? first_sent : requests,
                                  /* XXXWWW: should be index=0 */
                                  _agentx_error_for_mode(
                                      cache->reqinfo->mode));
        if (session != active_send_session)
            _agentx_close_master_session(
                session, operation == NETSNMP_CALLBACK_OP_SEND_FAILED, 1);
        netsnmp_free_delegated_cache(cache);
        netsnmp_delete_delegated_box(cache_box);
        return 0;
    }

    case NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE:
        /*
         * This session is alive 
         */
        CLEAR_SNMP_STRIKE_FLAGS(session->flags);
        break;
    default:
        snmp_log(LOG_ERR, "Unknown operation %d in agentx_got_response\n",
                 operation);
        _agentx_clear_inclusive(cache->reqinfo, requests);
        netsnmp_handler_mark_requests_as_delegated(requests,
                                                   REQUEST_IS_NOT_DELEGATED);
        _agentx_set_sent_error_all(cache->reqinfo, requests,
                                   _agentx_error_for_mode(
                                       cache->reqinfo->mode));
        netsnmp_free_delegated_cache(cache);
        netsnmp_delete_delegated_box(cache_box);
        return 0;
    }

    DEBUGMSGTL(("agentx/master", "got response errstat=%ld, (req=0x%x,trans="
                "0x%x,sess=0x%x)\n",
                pdu->errstat, (unsigned)pdu->reqid, (unsigned)pdu->transid,
		(unsigned)pdu->sessid));

    if (pdu->errstat != AGENTX_ERR_NOERROR) {
        /* [RFC 2471 - 7.2.5.2.]
         *
         *   1) For any received AgentX response PDU, if res.error is
         *      not `noError', the SNMP response PDU's error code is
         *      set to this value.  If res.error contains an AgentX
         *      specific value (e.g.  `parseError'), the SNMP response
         *      PDU's error code is set to a value of genErr instead.
         *      Also, the SNMP response PDU's error index is set to
         *      the index of the variable binding corresponding to the
         *      failed VarBind in the subagent's AgentX response PDU.
         *
         *      All other AgentX response PDUs received due to
         *      processing this SNMP request are ignored.  Processing
         *      is complete; the SNMP Response PDU is ready to be sent
         *      (see section 7.2.6, "Sending the SNMP Response-PDU").
         */
        int err;

        DEBUGMSGTL(("agentx/master",
                    "agentx_got_response() error branch\n"));

#ifndef NETSNMP_NO_WRITE_SUPPORT
        if (cache->reqinfo->mode == MODE_SET_UNDO)
            err = SNMP_ERR_UNDOFAILED;
        else if (cache->reqinfo->mode == MODE_SET_COMMIT)
            err = SNMP_ERR_COMMITFAILED;
        else
#endif
        if (pdu->errstat < 0 || pdu->errstat > MAX_SNMP_ERR)
            err = SNMP_ERR_GENERR;
        else
            err = pdu->errstat;

        ret = 0;
        i = 0;
        for (request = requests; request; request = request->next) {
            int sent = !(_agentx_is_inclusive_pass1(cache->reqinfo) &&
                         request->requestvb &&
                         request->requestvb->type == SNMP_NOSUCHOBJECT);

            if (sent && ++i == pdu->errindex) {
                /*
                 * Mark this varbind as the one generating the error.
                 * Note that the AgentX errindex may not match the
                 * position in the original SNMP PDU (request->index)
                 */
                netsnmp_set_request_error(cache->reqinfo, request,
                                          err);
                ret = 1;
            }
            if (!_agentx_is_inclusive_pass1(cache->reqinfo))
                request->inclusive = 0;
            request->delegated = REQUEST_IS_NOT_DELEGATED;
        }
        if (!ret) {
            netsnmp_request_info *first_sent =
                _agentx_next_sent_request(cache->reqinfo, requests);
            /*
             * ack, unknown, mark the first sent request
             */
            netsnmp_set_request_error(cache->reqinfo,
                                      first_sent ? first_sent : requests,
                                      err);
        }
        netsnmp_free_delegated_cache(cache);
        netsnmp_delete_delegated_box(cache_box);
        DEBUGMSGTL(("agentx/master", "end error branch\n"));
        return 1;
    } else if (cache->reqinfo->mode == MODE_GET ||
               cache->reqinfo->mode == MODE_GETNEXT ||
               cache->reqinfo->mode == MODE_GETBULK) {
        /*
         * Replace varbinds for data request types, but not SETs.  
         */
        DEBUGMSGTL(("agentx/master",
                    "agentx_got_response() beginning...\n"));
        for (var = pdu->variables,
             request = _agentx_next_sent_request(cache->reqinfo, requests);
             request && var;
             request = _agentx_next_sent_request(cache->reqinfo,
                                                 request->next),
             var = var->next_variable) {
            /*
             * Otherwise, process successful requests
             */
            DEBUGMSGTL(("agentx/master",
                        "  handle_agentx_response: processing: "));
            DEBUGMSGOID(("agentx/master", var->name, var->name_length));
            DEBUGMSG(("agentx/master", "\n"));
            if (netsnmp_ds_get_boolean(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_VERBOSE)) {
                DEBUGMSGTL(("agentx/master", "    >> "));
                DEBUGMSGVAR(("agentx/master", var));
                DEBUGMSG(("agentx/master", "\n"));
            }

            /*
             * Validate type, length, and OID before updating the request.
             */
            if (!_agentx_valid_response_varbind(cache->reqinfo->mode, var)) {
                DEBUGMSGTL(("agentx/master",
                            "invalid response varbind type 0x%02x (len=%d)\n",
                            var->type, (int)var->val_len));
                return _agentx_fail_response(cache, cache_box, requests);
            }
            if (cache->reqinfo->mode == MODE_GET &&
                (snmp_oid_compare(var->name, var->name_length,
                                  request->requestvb->name,
                                  request->requestvb->name_length) != 0 ||
                 (request->subtree && request->subtree->start_a &&
                  snmp_oid_compare(var->name, var->name_length,
                                   request->subtree->start_a,
                                   request->subtree->start_len) < 0))) {
                DEBUGMSGTL(("agentx/master",
                            "MODE_GET response OID mismatch\n"));
                return _agentx_fail_response(cache, cache_box, requests);
            }
            if ((cache->reqinfo->mode == MODE_GETNEXT ||
                 cache->reqinfo->mode == MODE_GETBULK) &&
                var->type != SNMP_ENDOFMIBVIEW) {
                int cmp = snmp_oid_compare(var->name, var->name_length,
                                           request->requestvb->name,
                                           request->requestvb->name_length);

                if (cmp < 0 || (cmp == 0 && !request->inclusive) ||
                    (request->subtree && request->subtree->start_a &&
                     snmp_oid_compare(var->name, var->name_length,
                                      request->subtree->start_a,
                                      request->subtree->start_len) < 0)) {
                    DEBUGMSGTL(("agentx/master",
                                "GETNEXT/GETBULK response OID invalid\n"));
                    return _agentx_fail_response(cache, cache_box, requests);
                }
            }
            if (var->type != SNMP_ENDOFMIBVIEW) {
                if (snmp_set_var_typed_value(request->requestvb, var->type,
                                             var->val.string,
                                             var->val_len) ||
                    (cache->reqinfo->mode != MODE_GET &&
                     snmp_set_var_objid(request->requestvb, var->name,
                                        var->name_length))) {
                    if (NULL == request->requestvb->name) {
                        request->requestvb->name = request->requestvb->name_loc;
                        request->requestvb->name_length = 0;
                    }
                    snmp_set_var_typed_value(request->requestvb, ASN_NULL,
                                             NULL, 0);
                    return _agentx_fail_response(cache, cache_box, requests);
                }
            }
            if (!_agentx_is_inclusive_pass1(cache->reqinfo))
                request->inclusive = 0;
            request->delegated = REQUEST_IS_NOT_DELEGATED;
        }

        if (request || var) {
            /*
             * ack, this is bad.  The # of varbinds don't match and
             * there is no way to fix the problem 
             */
            snmp_log(LOG_ERR,
                     "response to agentx request illegal.  bailing out.\n");
            _agentx_clear_inclusive(cache->reqinfo, requests);
            netsnmp_handler_mark_requests_as_delegated(
                requests, REQUEST_IS_NOT_DELEGATED);
            _agentx_set_sent_error_all(cache->reqinfo, requests,
                                       SNMP_ERR_GENERR);
        } else if (cache->reqinfo->mode == MODE_GETBULK) {
            netsnmp_bulk_to_next_fix_requests(requests);
        }
    } else {
        /*
         * mark set requests as handled 
         */
        for (request = requests; request; request = request->next) {
            request->delegated = REQUEST_IS_NOT_DELEGATED;
        }
    }
    DEBUGMSGTL(("agentx/master",
                "handle_agentx_response() finishing...\n"));
    netsnmp_free_delegated_cache(cache);
    netsnmp_delete_delegated_box(cache_box);
    return 1;
}


static int
_agentx_is_empty_set_pdu(int command)
{
    return command == AGENTX_MSG_COMMITSET ||
        command == AGENTX_MSG_UNDOSET ||
        command == AGENTX_MSG_CLEANUPSET;
}

static int
_agentx_abort_handler(netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests, netsnmp_pdu *pdu)
{
    if (pdu)
        snmp_free_pdu(pdu);
    _agentx_clear_inclusive(reqinfo, requests);
    netsnmp_handler_mark_requests_as_delegated(requests,
                                               REQUEST_IS_NOT_DELEGATED);
    _agentx_set_mode_error(reqinfo, requests, 1);
    return SNMP_ERR_NOERROR;
}

/*
 *
 * AgentX State diagram.  [mode] = internal mode it's mapped from:
 *
 * TESTSET -success-> COMMIT -success-> CLEANUP
 * [RESERVE1]         [ACTION]          [COMMIT]
 *    |                 |
 *    |                 \--failure-> UNDO
 *    |                              [UNDO]
 *    |
 *     --failure-> CLEANUP
 *                 [FREE]
 */
int
agentx_master_handler(netsnmp_mib_handler *handler,
                      netsnmp_handler_registration *reginfo,
                      netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests)
{
    netsnmp_session *ax_session = (netsnmp_session *) handler->myvoid;
    netsnmp_session *prev_send_session;
    netsnmp_request_info *request = requests;
    netsnmp_pdu    *pdu;
    void           *cb_data;
    netsnmp_refcnt_void *cb_data_box;
    snmp_callback   callback;
    int            result, sent_count = 0;

    DEBUGMSGTL(("agentx/master",
                "agentx master handler starting, mode = 0x%02x\n",
                reqinfo->mode));

    if (!ax_session) {
        _agentx_set_mode_error(reqinfo, requests, 0);
        return SNMP_ERR_NOERROR;
    }        

    /*
     * build a new pdu based on the pdu type coming in 
     */
    switch (reqinfo->mode) {
    case MODE_GET:
        pdu = snmp_pdu_create(AGENTX_MSG_GET);
        break;

    case MODE_GETNEXT:
        pdu = snmp_pdu_create(AGENTX_MSG_GETNEXT);
        break;

    case MODE_GETBULK:         /* WWWXXX */
        pdu = snmp_pdu_create(AGENTX_MSG_GETNEXT);
        break;

#ifndef NETSNMP_NO_WRITE_SUPPORT
    case MODE_SET_RESERVE1:
        pdu = snmp_pdu_create(AGENTX_MSG_TESTSET);
        break;

    case MODE_SET_RESERVE2:
        /*
         * don't do anything here for AgentX.  Assume all is fine
         * and go on since AgentX only has one test phase. 
         */
        return SNMP_ERR_NOERROR;

    case MODE_SET_ACTION:
        pdu = snmp_pdu_create(AGENTX_MSG_COMMITSET);
        break;

    case MODE_SET_UNDO:
        pdu = snmp_pdu_create(AGENTX_MSG_UNDOSET);
        break;

    case MODE_SET_COMMIT:
    case MODE_SET_FREE:
        pdu = snmp_pdu_create(AGENTX_MSG_CLEANUPSET);
        break;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    default:
        snmp_log(LOG_WARNING,
                 "unsupported mode for agentx/master called\n");
        return SNMP_ERR_NOERROR;
    }

    if (!pdu) {
        _agentx_set_mode_error(reqinfo, requests, 0);
        return SNMP_ERR_NOERROR;
    }

    pdu->version = AGENTX_VERSION_1;
    pdu->reqid = snmp_get_next_transid();
    pdu->transid = reqinfo->asp->pdu->transid;
    pdu->sessid = ax_session->subsession->sessid;
    if (!_agentx_is_empty_set_pdu(pdu->command) && reginfo->contextName) {
        pdu->community = (u_char *) strdup(reginfo->contextName);
        if (!pdu->community)
            return _agentx_abort_handler(reqinfo, requests, pdu);
        pdu->community_len = strlen(reginfo->contextName);
        pdu->flags |= AGENTX_MSG_FLAG_NON_DEFAULT_CONTEXT;
    }
    if (ax_session->subsession->flags & AGENTX_MSG_FLAG_NETWORK_BYTE_ORDER)
        pdu->flags |= AGENTX_MSG_FLAG_NETWORK_BYTE_ORDER;

    while (request) {

        size_t nlen = request->requestvb->name_length;
        oid   *nptr = request->requestvb->name;
        
        DEBUGMSGTL(("agentx/master","request for variable ("));
        DEBUGMSGOID(("agentx/master", nptr, nlen));
        DEBUGMSG(("agentx/master", ")\n"));
        
        /*
         * loop through all the requests and create agentx ones out of them 
         */

        if (_agentx_is_inclusive_pass1(reqinfo) &&
            request->subtree && request->subtree->start_a &&
            snmp_oid_compare(nptr, nlen, request->subtree->start_a,
                             request->subtree->start_len) < 0) {
            DEBUGMSGTL(("agentx/master",
                        "Pass-1 inclusive GET below registered range\n"));
            request->delegated = REQUEST_IS_NOT_DELEGATED;
            snmp_set_var_typed_value(request->requestvb, SNMP_NOSUCHOBJECT,
                                     NULL, 0);
            request = request->next;
            continue;
        }

        if (reqinfo->mode == MODE_GETNEXT || reqinfo->mode == MODE_GETBULK) {
            int is_inclusive = request->inclusive;

            if (request->subtree && request->subtree->start_a &&
                snmp_oid_compare(nptr, nlen, request->subtree->start_a,
                                 request->subtree->start_len) < 0) {
                DEBUGMSGTL(("agentx/master","inexact request preceding region ("));
                DEBUGMSGOID(("agentx/master", request->subtree->start_a,
                             request->subtree->start_len));
                DEBUGMSG(("agentx/master", ")\n"));
                nptr = request->subtree->start_a;
                nlen = request->subtree->start_len;
                is_inclusive = 1;
            }

            if (is_inclusive) {
                DEBUGMSGTL(("agentx/master", "INCLUSIVE varbind "));
                DEBUGMSGOID(("agentx/master", nptr, nlen));
                DEBUGMSG(("agentx/master", " scoped to "));
                DEBUGMSGOID(("agentx/master", request->range_end,
                             request->range_end_len));
                DEBUGMSG(("agentx/master", "\n"));
                if (!snmp_pdu_add_variable(pdu, nptr, nlen, ASN_PRIV_INCL_RANGE,
                                           (u_char *) request->range_end,
                                           request->range_end_len *
                                           sizeof(oid)))
                    return _agentx_abort_handler(reqinfo, requests, pdu);
            } else {
                DEBUGMSGTL(("agentx/master", "EXCLUSIVE varbind "));
                DEBUGMSGOID(("agentx/master", nptr, nlen));
                DEBUGMSG(("agentx/master", " scoped to "));
                DEBUGMSGOID(("agentx/master", request->range_end,
                             request->range_end_len));
                DEBUGMSG(("agentx/master", "\n"));
                if (!snmp_pdu_add_variable(pdu, nptr, nlen, ASN_PRIV_EXCL_RANGE,
                                           (u_char *) request->range_end,
                                           request->range_end_len *
                                           sizeof(oid)))
                    return _agentx_abort_handler(reqinfo, requests, pdu);
            }
        } else if (!_agentx_is_empty_set_pdu(pdu->command)) {
            if (!snmp_pdu_add_variable(pdu, request->requestvb->name,
                                       request->requestvb->name_length,
                                       request->requestvb->type,
                                       request->requestvb->val.string,
                                       request->requestvb->val_len))
                return _agentx_abort_handler(reqinfo, requests, pdu);
        }

        /*
         * mark the request as delayed 
         */
        if (pdu->command != AGENTX_MSG_CLEANUPSET)
            request->delegated = REQUEST_IS_DELEGATED;
        else
            request->delegated = REQUEST_IS_NOT_DELEGATED;

        sent_count++;

        /*
         * next... 
         */
        request = request->next;
    }

    if (sent_count == 0) {
        snmp_free_pdu(pdu);
        return SNMP_ERR_NOERROR;
    }

    /*
     * When the master sends a CleanupSet PDU, it will never get a response
     * back from the subagent. So we shouldn't allocate the
     * netsnmp_delegated_cache structure in this case, nor register a callback.
     */
    if (pdu->command != AGENTX_MSG_CLEANUPSET) {
        cb_data = netsnmp_create_delegated_cache(handler, reginfo,
                                                 reqinfo, requests,
                                                 (void *) ax_session);
        cb_data_box = netsnmp_create_delegated_box(cb_data);
        if (!cb_data || !cb_data_box) {
            netsnmp_free_delegated_cache(cb_data);
            netsnmp_release_delegated_box(cb_data_box);
            return _agentx_abort_handler(reqinfo, requests, pdu);
        }
        /* Hold one reference across snmp_async_send_cp() for send errors. */
        cb_data_box->refcnt++;
        callback = agentx_got_response;
    } else {
        cb_data = NULL;
        cb_data_box = NULL;
        callback = NULL;
    }

    /*
     * send the requests out.
     */
    DEBUGMSGTL(("agentx/master", "sending pdu (req=0x%x,trans=0x%x,sess=0x%x)\n",
                (unsigned)pdu->reqid, (unsigned)pdu->transid, (unsigned)pdu->sessid));
    prev_send_session = active_send_session;
    active_send_session = ax_session;
    ax_session->s_snmp_errno = 0;
    result = snmp_async_send_cp(ax_session, pdu, callback, cb_data_box,
                                cb_data_box ? 1 : 0);
    active_send_session = prev_send_session;
    if (result == 0) {
        int send_err = ax_session->s_snmp_errno;

        snmp_free_pdu(pdu);
        if (cb_data_box) {
            _agentx_clear_inclusive(reqinfo, requests);
            netsnmp_handler_mark_requests_as_delegated(
                requests, REQUEST_IS_NOT_DELEGATED);
            _agentx_set_mode_error(reqinfo, requests, 1);
            if (cb_data_box->val != NULL) {
                netsnmp_free_delegated_cache(cb_data);
                cb_data_box->val = NULL;
                netsnmp_release_delegated_box(cb_data_box);
            }
            netsnmp_release_delegated_box(cb_data_box);
        } else {
            _agentx_set_mode_error(reqinfo, requests, 1);
        }
        /*
         * Only close the AgentX master session when the transport or session
         * itself failed, not on per-PDU build failures (such as unsupported
         * ASN_BIT_STR/ASN_NSAP SET varbinds, SNMPERR_TOO_LONG, or local OOM).
         */
        if (send_err == SNMPERR_BAD_SENDTO ||
            send_err == SNMPERR_BAD_SESSION ||
            send_err == 0 ||
            snmp_sess_pointer(ax_session) == NULL)
            _agentx_schedule_close_master_session(ax_session);
    } else if (cb_data_box) {
        netsnmp_release_delegated_box(cb_data_box);
    }

    return SNMP_ERR_NOERROR;
}
