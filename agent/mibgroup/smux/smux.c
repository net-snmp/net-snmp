/*
 * Smux module authored by Rohit Dube.
 * Rewritten by Nick Amato <naamato@merit.net>.
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <sys/types.h>
#include <ctype.h>

#ifdef HAVE_IO_H
#include <io.h>
#endif
#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_ERR_H
#include <err.h>
#endif
#ifdef TIME_WITH_SYS_TIME
# include <sys/time.h>
# include <time.h>
#else
# ifdef HAVE_SYS_TIME_H
#  include <sys/time.h>
# else
#  include <time.h>
# endif
#endif
#include <errno.h>
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif

#include <sys/stat.h>
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_SYS_FILIO_H
#include <sys/filio.h>
#endif

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#ifdef HAVE_SYS_IOCTL_H
#include <sys/ioctl.h>
#endif

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/library/snmpIPv4BaseDomain.h>
#include <net-snmp/library/snmpSocketBaseDomain.h>
#include <net-snmp/library/tools.h>
#include <net-snmp/library/large_fd_set.h>

#include "smux.h"
#include "snmpd.h"

netsnmp_feature_require(snprint_objid);

long            smux_long;
u_long          smux_ulong;
struct sockaddr_in smux_sa;
struct counter64 smux_counter64;
oid             smux_objid[MAX_OID_LEN];
u_char          smux_str[SMUXMAXSTRLEN];
NETSNMP_SOCKET  smux_listen_sd = NETSNMP_INVALID_SOCKET;

#ifndef SHUT_RDWR
#ifdef SD_BOTH
#define SHUT_RDWR SD_BOTH
#else
#define SHUT_RDWR 2
#endif
#endif

#define SMUX_DEFAULT_RCV_TIMEOUT_MS 500
#define SMUX_MAX_RCV_TIMEOUT_MS     60000

static long   smux_rcv_timeout_ms = SMUX_DEFAULT_RCV_TIMEOUT_MS;
static long   smux_reqid;

static u_char  *smux_open_process(NETSNMP_SOCKET, u_char *, size_t *, int *);
static u_char  *smux_rreq_process(NETSNMP_SOCKET, u_char *, size_t *);
static u_char  *smux_close_process(NETSNMP_SOCKET, u_char *, size_t *);
static u_char  *smux_trap_process(u_char *, size_t *);
static u_char  *smux_parse(u_char *, size_t, oid *, size_t *, size_t *,
                           u_char *);
static u_char  *smux_parse_var(u_char *, size_t *, oid *, size_t *,
                               size_t *, u_char *);
static void     smux_send_close(NETSNMP_SOCKET, int);
static void     smux_list_detach(smux_reg **, smux_reg *);
static void     smux_replace_active(smux_reg *, smux_reg *);
static void     smux_peer_cleanup(NETSNMP_SOCKET);
static int      smux_peer_is_authenticated(NETSNMP_SOCKET);
static void     smux_auth_timeout_cb(unsigned int, void *);
static int      smux_auth_peer(oid *, size_t, char *, NETSNMP_SOCKET);
static int      smux_build(u_char, long, oid *,
                           size_t *, u_char, u_char *, size_t, u_char *,
                           size_t *);
static int      smux_list_add(smux_reg **, smux_reg *);
static int      _smux_deadline_remaining(const struct timeval *,
                                         struct timeval *);
static void     _smux_init_deadline(struct timeval *);
static void     _smux_mark_peer_down(NETSNMP_SOCKET);
static int      _smux_is_peer_down(NETSNMP_SOCKET);
static int      _smux_active_peer_is_down(const oid *, size_t);
static void     _smux_shutdown(NETSNMP_SOCKET);
static int      _smux_ber_frame_len(const u_char *, size_t, size_t, size_t *);
static int      _smux_last_sock_err(void);
static int      _smux_is_intr(int);
static int      _smux_is_wouldblock(int);

static int      _smux_wait_readable(NETSNMP_SOCKET, const struct timeval *);
static int      _smux_recv_packet(NETSNMP_SOCKET, u_char *, size_t, size_t *,
                                  const struct timeval *, const char *);
static int      smux_pdu_process(NETSNMP_SOCKET, u_char *, size_t);
static int      smux_send_rrsp(NETSNMP_SOCKET, int);
static smux_reg *smux_find_match(smux_reg *, NETSNMP_SOCKET, oid *, size_t,
                                 long);
static smux_reg *smux_find_replacement(oid *, size_t);
u_char         *var_smux_get(oid *, size_t, oid *, size_t *, int, size_t *,
                               u_char *);
int             var_smux_write(int, u_char *, u_char, size_t, oid *, size_t);

static smux_reg *ActiveRegs;    /* Active registrations                 */
static smux_reg *PassiveRegs;   /* Currently unused registrations       */

static smux_peer_auth *Auths[SMUX_MAX_PEERS];   /* Configured peers */
static int      nauths;



void
smux_parse_smux_socket(const char *token, char *cptr)
{
    DEBUGMSGTL(("smux", "port spec: %s\n", cptr));
    netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_SMUX_SOCKET, cptr);
}

void
smux_parse_peer_auth(const char *token, char *cptr)
{
    smux_peer_auth *aptr;
    char           *password_cptr;
    int             rv;

    if ((aptr = calloc(1, sizeof(smux_peer_auth))) == NULL) {
        snmp_log_perror("smux_parse_peer_auth: malloc");
        return;
    }
    if (nauths == SMUX_MAX_PEERS) {
	config_perror("Too many smuxpeers");
	free(aptr);
	return;
    }

    password_cptr = strchr(cptr, ' ');
    if (password_cptr)
        *(password_cptr++) = '\0';

    /*
     * oid 
     */
    aptr->sa_active_fd = NETSNMP_INVALID_SOCKET;
    aptr->sa_oid_len = MAX_OID_LEN;
    rv = read_objid( cptr, aptr->sa_oid, &aptr->sa_oid_len );
    DEBUGMSGTL(("smux_conf", "parsing registration for: %s\n", cptr));
    if (!rv)
        config_perror("Error parsing smux oid");

    if (password_cptr != NULL) {    /* Do we have a password or not? */
	    DEBUGMSGTL(("smux_conf", "password is: %s\n",
	                SNMP_STRORNULL(password_cptr)));

        /*
         * password 
         */
        if (*password_cptr)
            strlcpy(aptr->sa_passwd, password_cptr, sizeof(aptr->sa_passwd));
    } else {
        /*
         * null passwords OK 
         */
        DEBUGMSGTL(("smux_conf", "null password\n"));
    }

    Auths[nauths++] = aptr;
    return;
}

void
smux_free_peer_auth(void)
{
    int             i;

    for (i = 0; i < nauths; i++) {
        free(Auths[i]);
        Auths[i] = NULL;
    }
    nauths = 0;
}

static void
smux_parse_timeout(const char *token, char *cptr)
{
    char *end;
    long  timeout_ms;

    timeout_ms = strtol(cptr, &end, 10);
    if (end == cptr || skip_white_const(end) != NULL || timeout_ms < 1 ||
        timeout_ms > SMUX_MAX_RCV_TIMEOUT_MS) {
        netsnmp_config_error("%s must be between 1 and %d milliseconds", token,
                             SMUX_MAX_RCV_TIMEOUT_MS);
        return;
    }
    smux_rcv_timeout_ms = timeout_ms;
}

static void
smux_free_timeout(void)
{
    smux_rcv_timeout_ms = SMUX_DEFAULT_RCV_TIMEOUT_MS;
}

void
init_smux(void)
{
    snmpd_register_config_handler("smuxpeer", smux_parse_peer_auth,
                                  smux_free_peer_auth,
                                  "OID-IDENTITY PASSWORD");
    snmpd_register_config_handler("smuxsocket",
                                  smux_parse_smux_socket, NULL,
                                  "SMUX bind address");
    snmpd_register_config_handler("smuxtimeout", smux_parse_timeout,
                                  smux_free_timeout, "MILLISECONDS");
}

void
real_init_smux(void)
{
    struct sockaddr_in lo_socket;
    char           *smux_socket;
    int             one = 1;

    if (netsnmp_ds_get_boolean(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_ROLE) == SUB_AGENT) {
        smux_listen_sd = NETSNMP_INVALID_SOCKET;
        return;
    }

    /*
     * Reqid 
     */
    smux_reqid = 0;
    smux_listen_sd = NETSNMP_INVALID_SOCKET;

    /*
     * Get ready to listen on the SMUX port
     */
    memset(&lo_socket, (0), sizeof(lo_socket));
    lo_socket.sin_family = AF_INET;

    smux_socket = netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID, 
					NETSNMP_DS_SMUX_SOCKET);
#ifdef NETSNMP_ENABLE_LOCAL_SMUX
    if (!smux_socket)
        smux_socket = "127.0.0.1";   /* By default, listen on localhost only */
#endif
    netsnmp_sockaddr_in( &lo_socket, smux_socket, SMUXPORT );

    smux_listen_sd = socket(AF_INET, SOCK_STREAM, 0);
    if (!NETSNMP_IS_VALID_SOCKET(smux_listen_sd)) {
        snmp_log_perror("[init_smux] socket failed");
        return;
    }
#ifdef SO_REUSEADDR
    /*
     * At least on Linux, when the master agent terminates, any
     * TCP connections for SMUX peers are put in the TIME_WAIT
     * state for about 60 seconds. If the master agent is started
     * during this time, the bind for the listening socket will
     * fail because the SMUX port is in use.
     */
    if (setsockopt(smux_listen_sd, SOL_SOCKET, SO_REUSEADDR, (char *) &one,
                   sizeof(one)) < 0) {
        snmp_log_perror("[init_smux] setsockopt(SO_REUSEADDR) failed");
    }
#endif                          /* SO_REUSEADDR */

    if (bind(smux_listen_sd, (struct sockaddr *) &lo_socket,
             sizeof(lo_socket)) < 0) {
        snmp_log_perror("[init_smux] bind failed");
        goto close_listen_fd;
    }
#ifdef	SO_KEEPALIVE
    if (setsockopt(smux_listen_sd, SOL_SOCKET, SO_KEEPALIVE, (char *) &one,
                   sizeof(one)) < 0) {
        snmp_log_perror("[init_smux] setsockopt(SO_KEEPALIVE) failed");
        goto close_listen_fd;
    }
#endif                          /* SO_KEEPALIVE */

    if (listen(smux_listen_sd, SOMAXCONN) == -1) {
        snmp_log_perror("[init_smux] listen failed");
        goto close_listen_fd;
    }

    DEBUGMSGTL(("smux_init",
                "[smux_init] done; smux listen sd is %" NETSNMP_FMT_SKT ", smux port is %d\n",
                smux_listen_sd, ntohs(lo_socket.sin_port)));
    return;

close_listen_fd:
    close(smux_listen_sd);
    smux_listen_sd = NETSNMP_INVALID_SOCKET;
}

static int
smux_handler(netsnmp_mib_handler *handler,
                netsnmp_handler_registration *reginfo,
                netsnmp_agent_request_info *reqinfo,
                netsnmp_request_info *requests)
{
    u_char *access = NULL;
    size_t var_len;
    int exact = 1;
    int status = 0;
    u_char var_type;
    static long old_reqid = -1;
    static long old_sessid = -1;
    long new_reqid, new_sessid;

    /* Increment the reqid of outgoing SMUX messages only when processing
     * new incoming SNMP message, i.e. when reqid or session id chamges */
    new_reqid = reqinfo->asp->pdu->reqid;
    new_sessid = reqinfo->asp->session ? reqinfo->asp->session->sessid : -1;
    DEBUGMSGTL(("smux", "smux_handler: incoming reqid=%ld, sessid=%ld\n",
            new_reqid, new_sessid));
    if (old_reqid != new_reqid || old_sessid != new_sessid) {
        smux_reqid++;
        old_reqid = new_reqid;
	old_sessid = new_sessid;
    }

    switch (reqinfo->mode) {
    case MODE_GETNEXT:
    case MODE_GETBULK:
        exact = 0;
    }

    for (; requests; requests = requests->next) {
        switch(reqinfo->mode) {
        case MODE_GET:
        case MODE_GETNEXT:
        case MODE_SET_RESERVE1:
            access = var_smux_get(reginfo->rootoid,
                    reginfo->rootoid_len,
                    requests->requestvb->name,
                    &requests->requestvb->name_length,
                    exact,
                    &var_len,
                    &var_type);
            if (access)
                if (reqinfo->mode != MODE_SET_RESERVE1)
                    snmp_set_var_typed_value(requests->requestvb,
                            var_type, access, var_len);
            if (reqinfo->mode != MODE_SET_RESERVE1)
                break;
            if (!access && _smux_active_peer_is_down(reginfo->rootoid,
                                                     reginfo->rootoid_len)) {
                netsnmp_set_request_error(reqinfo, requests, SNMP_ERR_GENERR);
                break;
            }
            /* fall through if MODE_SET_RESERVE1 */
	    NETSNMP_FALLTHROUGH;

        default:
            /* SET processing */
            status = var_smux_write(reqinfo->mode,
                    requests->requestvb->val.string,
                    requests->requestvb->type,
                    requests->requestvb->val_len,
                    requests->requestvb->name,
                    requests->requestvb->name_length);
            if (status != SNMP_ERR_NOERROR) {
                netsnmp_set_request_error(reqinfo, requests, status);
            }
        }
    }
    return SNMP_ERR_NOERROR;
}

u_char         *
var_smux_get(oid *root, size_t root_len,
         oid * name, size_t * length,
         int exact, size_t * var_len, u_char *var_type)
{
    u_char         *valptr;
    smux_reg       *rptr;

    /*
     * search the active registration list 
     */
    for (rptr = ActiveRegs; rptr; rptr = rptr->sr_next) {
        if (0 >= snmp_oidtree_compare(root, root_len, rptr->sr_name,
                                      rptr->sr_name_len))
            break;
    }
    if (rptr == NULL)
        return NULL;
    else if (exact && (*length < rptr->sr_name_len))
        return NULL;

    valptr = smux_snmp_process(exact, name, length,
                               var_len, var_type, rptr->sr_fd);

    if (valptr == NULL)
        return NULL;

    if ((snmp_oidtree_compare(name, *length, rptr->sr_name,
                              rptr->sr_name_len)) != 0) {
        /*
         * the peer has returned a value outside
         * * of the registered tree
         */
        return NULL;
    } else {
        return valptr;
    }
}

#define NUM_SOCKETS 32

struct smux_peer_state {
    NETSNMP_SOCKET fd;
    int            in_use;
    int            closing;
    size_t         rxlen;
    u_char         rxbuf[SMUXMAXPKTSIZE];
};

static struct smux_peer_state peer_states[NUM_SOCKETS];

static struct smux_peer_state *
_smux_peer_state_get(NETSNMP_SOCKET sd, int create)
{
    int i, free_slot = -1;

    for (i = 0; i < NUM_SOCKETS; i++) {
        if (peer_states[i].in_use) {
            if (peer_states[i].fd == sd)
                return &peer_states[i];
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    if (!create || free_slot < 0)
        return NULL;

    peer_states[free_slot].in_use = 1;
    peer_states[free_slot].fd = sd;
    peer_states[free_slot].closing = 0;
    peer_states[free_slot].rxlen = 0;
    return &peer_states[free_slot];
}

static void
_smux_peer_state_clear(NETSNMP_SOCKET sd)
{
    int i;

    for (i = 0; i < NUM_SOCKETS; i++) {
        if (peer_states[i].in_use && peer_states[i].fd == sd) {
            peer_states[i].in_use = 0;
            peer_states[i].fd = NETSNMP_INVALID_SOCKET;
            peer_states[i].closing = 0;
            peer_states[i].rxlen = 0;
        }
    }
}

static void
_smux_mark_peer_down(NETSNMP_SOCKET sd)
{
    struct smux_peer_state *st = _smux_peer_state_get(sd, 1);

    if (st)
        st->closing = 1;
}

static int
_smux_is_peer_down(NETSNMP_SOCKET sd)
{
    struct smux_peer_state *st = _smux_peer_state_get(sd, 0);

    return st ? st->closing : 0;
}

static int
_smux_active_peer_is_down(const oid *root, size_t root_len)
{
    smux_reg *rptr;

    for (rptr = ActiveRegs; rptr; rptr = rptr->sr_next) {
        if (0 >= snmp_oidtree_compare(root, root_len, rptr->sr_name,
                                      rptr->sr_name_len))
            break;
    }
    return rptr ? _smux_is_peer_down(rptr->sr_fd) : 0;
}

static int
_smux_last_sock_err(void)
{
#if defined(WIN32) && !defined(cygwin)
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int
_smux_is_intr(int err)
{
#if defined(WIN32) && !defined(cygwin)
    return err == WSAEINTR;
#else
    return err == EINTR;
#endif
}

static int
_smux_is_wouldblock(int err)
{
#if defined(WIN32) && !defined(cygwin)
    return err == WSAEWOULDBLOCK;
#else
    return err == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        || err == EWOULDBLOCK
#endif
        ;
#endif
}

static void
_smux_shutdown(NETSNMP_SOCKET sd)
{
    _smux_mark_peer_down(sd);
#if defined(WIN32) && !defined(cygwin)
    shutdown(sd, SD_BOTH);
#else
    shutdown(sd, SHUT_RDWR);
#endif
}

static int
_smux_ber_frame_len(const u_char *buf, size_t avail, size_t max_buf,
                    size_t *frame_len)
{
    size_t hdr_len, len_octets;
    u_long data_len = 0;

    if (max_buf < 2)
        return -1;
    if (avail < 2)
        return 0;

    if (IS_EXTENSION_ID(buf[0]))
        return -1;

    if (buf[1] & ASN_LONG_LEN) {
        len_octets = (size_t) (buf[1] & ~ASN_LONG_LEN);
        if (len_octets == 0 || len_octets > sizeof(long) ||
            len_octets > max_buf - 2)
            return -1;
        if (avail < 2 + len_octets)
            return 0;
        hdr_len = 2 + len_octets;
        if (asn_parse_length(NETSNMP_REMOVE_CONST(u_char *, buf) + 1,
                             &data_len) == NULL)
            return -1;
    } else {
        hdr_len = 2;
        data_len = buf[1];
    }

    if ((size_t) data_len > max_buf - hdr_len)
        return -1;
    *frame_len = hdr_len + (size_t) data_len;
    return avail >= *frame_len ? 1 : 0;
}

static void
_smux_init_deadline(struct timeval *deadline)
{
    struct timeval now, timeout;

    timeout.tv_sec = smux_rcv_timeout_ms / 1000;
    timeout.tv_usec = (smux_rcv_timeout_ms % 1000) * 1000;
    netsnmp_get_monotonic_clock(&now);
    NETSNMP_TIMERADD(&now, &timeout, deadline);
}

static int
_smux_deadline_remaining(const struct timeval *deadline, struct timeval *rem)
{
    struct timeval now;

    netsnmp_get_monotonic_clock(&now);
    if (now.tv_sec > deadline->tv_sec ||
        (now.tv_sec == deadline->tv_sec &&
         now.tv_usec >= deadline->tv_usec)) {
        rem->tv_sec = 0;
        rem->tv_usec = 0;
        return 0;
    }
    NETSNMP_TIMERSUB(deadline, &now, rem);
    return 1;
}

static int
_smux_wait_readable(NETSNMP_SOCKET sd, const struct timeval *deadline)
{
    netsnmp_large_fd_set readfds;
    int                  rc;

    if (!NETSNMP_IS_VALID_SOCKET(sd))
        return -1;

    netsnmp_large_fd_set_init(&readfds, FD_SETSIZE);
    do {
        struct timeval rem;
#if defined(WIN32) && !defined(cygwin)
        int            nfds = 0;
#else
        int            nfds = (int) sd + 1;
#endif

        if (!_smux_deadline_remaining(deadline, &rem)) {
            rc = 0;
            break;
        }
        NETSNMP_LARGE_FD_ZERO(&readfds);
        NETSNMP_LARGE_FD_SET(sd, &readfds);
        rc = netsnmp_large_fd_set_select(nfds, &readfds, NULL, NULL, &rem);
    } while (rc < 0 && _smux_is_intr(_smux_last_sock_err()));
    netsnmp_large_fd_set_cleanup(&readfds);
    return rc;
}

/*
 * Receive exactly @len bytes. Data that smux_process() has already read from
 * @sd but that did not yet form a complete packet is consumed first.
 */
static int
_smux_recv_exact(NETSNMP_SOCKET sd, u_char *buf, size_t len,
                 const struct timeval *deadline, const char *caller)
{
    struct smux_peer_state *st = _smux_peer_state_get(sd, 0);
    size_t          got = 0;
    ssize_t         rcvlen;
    int             wait_rc;

    if (st && st->rxlen > 0) {
        got = SNMP_MIN(st->rxlen, len);
        memcpy(buf, st->rxbuf, got);
        st->rxlen -= got;
        memmove(st->rxbuf, st->rxbuf + got, st->rxlen);
    }

    while (got < len) {
        int err;

        wait_rc = _smux_wait_readable(sd, deadline);
        if (wait_rc == 0) {
            DEBUGMSGTL(("smux", "[%s] recv timed out\n", caller));
            /*
             * Shut down the unresponsive peer so select() wakes up and
             * smux_process() cleans it up outside smux_handler().
             */
            _smux_shutdown(sd);
            return -1;
        }
        if (wait_rc < 0) {
            snmp_log_perror(caller);
            _smux_shutdown(sd);
            return -1;
        }

        rcvlen = recvfrom(sd, (void *) (buf + got), len - got, 0, NULL, NULL);
        if (rcvlen > 0) {
            got += (size_t) rcvlen;
            continue;
        }
        if (rcvlen == 0) {
            DEBUGMSGTL(("smux", "[%s] peer closed connection\n", caller));
            _smux_mark_peer_down(sd);
            return -1;
        }
        err = _smux_last_sock_err();
        if (_smux_is_intr(err) || _smux_is_wouldblock(err))
            continue;
        snmp_log_perror(caller);
        _smux_shutdown(sd);
        return -1;
    }

    return 0;
}

static int
_smux_recv_packet(NETSNMP_SOCKET sd, u_char * buf, size_t buf_size,
                  size_t * pkt_len, const struct timeval *deadline,
                  const char *caller)
{
    size_t          packet_len = 0, len_octets;
    int             frc;

    if (buf_size < 2)
        return -1;

    if (_smux_recv_exact(sd, buf, 2, deadline, caller) < 0)
        return -1;

    frc = _smux_ber_frame_len(buf, 2, buf_size, &packet_len);
    if (frc == 0 && (buf[1] & ASN_LONG_LEN)) {
        len_octets = (size_t) (buf[1] & ~ASN_LONG_LEN);
        if (_smux_recv_exact(sd, buf + 2, len_octets, deadline, caller) < 0)
            return -1;
        frc = _smux_ber_frame_len(buf, 2 + len_octets, buf_size, &packet_len);
        if (frc >= 0 && packet_len > 2 + len_octets &&
            _smux_recv_exact(sd, buf + 2 + len_octets,
                             packet_len - (2 + len_octets),
                             deadline, caller) < 0)
            return -1;
    } else if (frc == 0) {
        if (packet_len <= 2)
            frc = -1;
        else if (_smux_recv_exact(sd, buf + 2, packet_len - 2,
                                  deadline, caller) < 0)
            return -1;
    }

    if (frc < 0) {
        DEBUGMSGTL(("smux", "[%s] invalid BER packet header\n", caller));
        _smux_shutdown(sd);
        return -1;
    }

    DEBUGMSGTL(("smux", "[%s] Received %" NETSNMP_PRIz "u bytes\n",
                caller, packet_len));
    DEBUGDUMPSETUP("smux", buf, packet_len);
    *pkt_len = packet_len;
    return 0;
}

int
var_smux_write(int action,
               u_char * var_val,
               u_char var_val_type,
               size_t var_val_len,
               oid * name, size_t name_len)
{
    smux_reg       *rptr;
    u_char          buf[SMUXMAXPKTSIZE], *ptr, sout[3], type;
    int             reterr;
    size_t          datalen, name_length;
    size_t          len;
    long            reqid, errsts, erridx;
    u_char          *dataptr;
    struct timeval  deadline;

    DEBUGMSGTL(("smux", "[var_smux_write] entering var_smux_write\n"));

    len = SMUXMAXPKTSIZE;
    reterr = SNMP_ERR_NOERROR;
    name_length = name_len;

    /*
     * XXX find the descriptor again 
     */
    for (rptr = ActiveRegs; rptr; rptr = rptr->sr_next) {
        if (!snmp_oidtree_compare(name, name_len, rptr->sr_name,
                                  rptr->sr_name_len))
            break;
    }

    if (!rptr) {
        DEBUGMSGTL(("smux", "[var_smux_write] unknown registration\n"));
        return SNMP_ERR_GENERR;
    }
    if (_smux_is_peer_down(rptr->sr_fd)) {
        DEBUGMSGTL(("smux", "[var_smux_write] peer is shutting down\n"));
        return SNMP_ERR_GENERR;
    }

    switch (action) {
    case RESERVE1:
        DEBUGMSGTL(("smux", "[var_smux_write] entering RESERVE1\n"));

        switch (var_val_type) {
        case ASN_INTEGER:
        case ASN_OCTET_STR:
        case ASN_COUNTER:
        case ASN_GAUGE:
        case ASN_TIMETICKS:
        case ASN_UINTEGER:
        case ASN_COUNTER64:
        case ASN_IPADDRESS:
        case ASN_OPAQUE:
        case ASN_NSAP:
        case ASN_OBJECT_ID:
        case ASN_BIT_STR:
            datalen = var_val_len;
            dataptr = var_val;
            break;
        case SNMP_NOSUCHOBJECT:
        case SNMP_NOSUCHINSTANCE:
        case SNMP_ENDOFMIBVIEW:
        case ASN_NULL:
        default:
            DEBUGMSGTL(("smux",
                        "[var_smux_write] variable not supported\n"));
            return SNMP_ERR_GENERR;
            break;
        }

        if ((smux_build((u_char) SMUX_SET, smux_reqid,
                        name, &name_length, var_val_type, dataptr,
                        datalen, buf, &len)) < 0) {
            DEBUGMSGTL(("smux", "[var_smux_write] smux build failed\n"));
            return SNMP_ERR_GENERR;
        }

        if (sendto(rptr->sr_fd, (void *) buf, len, 0, NULL, 0) < 0) {
            DEBUGMSGTL(("smux", "[var_smux_write] send failed\n"));
            _smux_shutdown(rptr->sr_fd);
            return SNMP_ERR_GENERR;
        }

        _smux_init_deadline(&deadline);
        while (1) {
            if (_smux_recv_packet(rptr->sr_fd, buf, SMUXMAXPKTSIZE, &len,
                                  &deadline, "var_smux_write") < 0) {
                return SNMP_ERR_GENERR;
            }

            if (buf[0] == SMUX_TRAP) {
                DEBUGMSGTL(("smux", "[var_smux_write] Received trap\n"));
                DEBUGMSGTL(("smux", "Got trap from peer on fd %" NETSNMP_FMT_SKT "\n",
                         rptr->sr_fd));
                ptr = asn_parse_header(buf, &len, &type);
                if (ptr == NULL) {
                    _smux_shutdown(rptr->sr_fd);
                    return SNMP_ERR_GENERR;
                }
                smux_trap_process(ptr, &len);


                /*
                 * go and peek at received data again 
                 */
                /*
                 * we could receive the reply or another trap 
                 */
            } else {
                ptr = buf;
                ptr = asn_parse_header(ptr, &len, &type);
                if ((ptr == NULL) || type != SNMP_MSG_RESPONSE) {
                    _smux_shutdown(rptr->sr_fd);
                    return SNMP_ERR_GENERR;
                }

                ptr =
                    asn_parse_int(ptr, &len, &type, &reqid, sizeof(reqid));
                if ((ptr == NULL) || type != ASN_INTEGER) {
                    _smux_shutdown(rptr->sr_fd);
                    return SNMP_ERR_GENERR;
                }

                ptr =
                    asn_parse_int(ptr, &len, &type, &errsts,
                                  sizeof(errsts));
                if ((ptr == NULL) || type != ASN_INTEGER) {
                    _smux_shutdown(rptr->sr_fd);
                    return SNMP_ERR_GENERR;
                }

                if (errsts) {
                    DEBUGMSGTL(("smux",
                                "[var_smux_write] errsts returned\n"));
                    return (errsts);
                }

                ptr =
                    asn_parse_int(ptr, &len, &type, &erridx,
                                  sizeof(erridx));
                if ((ptr == NULL) || type != ASN_INTEGER) {
                    _smux_shutdown(rptr->sr_fd);
                    return SNMP_ERR_GENERR;
                }

                reterr = SNMP_ERR_NOERROR;
                break;
            }
        }                       /* while (1) */
        break;                  /* case Action == RESERVE1 */

    case RESERVE2:
        DEBUGMSGTL(("smux", "[var_smux_write] entering RESERVE2\n"));
        reterr = SNMP_ERR_NOERROR;
        break;                  /* case Action == RESERVE2 */

    case FREE:
    case COMMIT:
        ptr = sout;
        *(ptr++) = (u_char) SMUX_SOUT;
        *(ptr++) = (u_char) 1;
        if (action == FREE) {
            *ptr = (u_char) 1;  /* rollback */
            DEBUGMSGTL(("smux",
                        "[var_smux_write] entering FREE - sending RollBack \n"));
        } else {
            *ptr = (u_char) 0;  /* commit */
            DEBUGMSGTL(("smux",
                        "[var_smux_write] entering FREE - sending Commit \n"));
        }

        if ((sendto(rptr->sr_fd, (void *) sout, 3, 0, NULL, 0)) < 0) {
            DEBUGMSGTL(("smux",
                        "[var_smux_write] send rollback/commit failed\n"));
            _smux_shutdown(rptr->sr_fd);
            return SNMP_ERR_GENERR;
        }

        reterr = SNMP_ERR_NOERROR;
        break;                  /* case Action == COMMIT */

    default:
        break;
    }
    return reterr;
}

static int
smux_peer_is_authenticated(NETSNMP_SOCKET sd)
{
    int i;

    for (i = 0; i < nauths; i++)
        if (Auths[i]->sa_active_fd == sd)
            return 1;

    return 0;
}

/*
 * The number of authenticated peers. A configuration reload forgets them
 * (smux_free_peer_auth()), so they are counted from Auths[] rather than
 * by a counter that a peer authenticated before a reload would never
 * decrement.
 */
static int
smux_count_peers(void)
{
    int i, n = 0;

    for (i = 0; i < nauths; i++)
        if (NETSNMP_IS_VALID_SOCKET(Auths[i]->sa_active_fd))
            n++;

    return n;
}

NETSNMP_IMPORT struct snmp_alarm *sa_find_specific(unsigned int clientreg);

struct smux_auth_alarm {
    NETSNMP_SOCKET fd;
    unsigned int   alarm_id;
};

static struct smux_auth_alarm auth_alarms[NUM_SOCKETS];

static void
smux_auth_alarm_cancel(NETSNMP_SOCKET fd)
{
    int i;

    for (i = 0; i < NUM_SOCKETS; i++) {
        if (auth_alarms[i].alarm_id && auth_alarms[i].fd == fd) {
            unsigned int alarm_id = auth_alarms[i].alarm_id;

            auth_alarms[i].alarm_id = 0;
            auth_alarms[i].fd = NETSNMP_INVALID_SOCKET;
            snmp_alarm_unregister(alarm_id);
        }
    }
}

static void
smux_auth_alarm_set(NETSNMP_SOCKET fd, unsigned int alarm_id)
{
    int i, slot = -1;

    smux_auth_alarm_cancel(fd);
    if (!alarm_id)
        return;

    for (i = 0; i < NUM_SOCKETS; i++) {
        if (!auth_alarms[i].alarm_id) {
            slot = i;
            break;
        }
        if (slot < 0 && !sa_find_specific(auth_alarms[i].alarm_id))
            slot = i;
    }
    if (slot >= 0) {
        auth_alarms[slot].fd = fd;
        auth_alarms[slot].alarm_id = alarm_id;
    } else {
        snmp_alarm_unregister(alarm_id);
    }
}

static void
smux_auth_timeout_cb(unsigned int clientreg, void *clientarg)
{
    NETSNMP_SOCKET fd = (NETSNMP_SOCKET)(uintptr_t)clientarg;
    int i, found = 0;

    for (i = 0; i < NUM_SOCKETS; i++) {
        if (auth_alarms[i].alarm_id == clientreg) {
            auth_alarms[i].alarm_id = 0;
            auth_alarms[i].fd = NETSNMP_INVALID_SOCKET;
            break;
        }
    }

    for (i = 0; i < smux_snmp_select_list_get_length(); i++) {
        if (smux_snmp_select_list_get_SD_from_List(i) == fd) {
            found = 1;
            break;
        }
    }
    if (found && !smux_peer_is_authenticated(fd)) {
        DEBUGMSGTL(("smux",
                    "[smux_auth_timeout] closing idle unauthenticated fd %"
                    NETSNMP_FMT_SKT "\n", fd));
        smux_peer_cleanup(fd);
        smux_snmp_select_list_del(fd);
    }
}

NETSNMP_SOCKET
smux_accept(NETSNMP_SOCKET sd)
{
    struct sockaddr_in in_socket;
    NETSNMP_SOCKET  fd;
    socklen_t       alen;

    alen = sizeof(struct sockaddr_in);

    /*
     * connection request 
     */
    DEBUGMSGTL(("smux", "[smux_accept] Calling accept()\n"));
    errno = 0;
    fd = accept(sd, (struct sockaddr *) &in_socket, &alen);
    if (!NETSNMP_IS_VALID_SOCKET(fd)) {
        int err = errno;

        snmp_log_perror("[smux_accept] accept failed");
        errno = err;
        return NETSNMP_INVALID_SOCKET;
    }

    netsnmp_set_tcp_nodelay(fd, 1);
    netsnmp_set_non_blocking_mode(fd, TRUE);
    DEBUGMSGTL(("smux", "[smux_accept] accepted fd %" NETSNMP_FMT_SKT " from %s:%d\n",
             fd, inet_ntoa(in_socket.sin_addr),
             ntohs(in_socket.sin_port)));
    if (smux_count_peers() + 1 >= SMUXMAXPEERS ||
        smux_snmp_select_list_get_length() >= NUM_SOCKETS) {
        snmp_log(LOG_ERR,
                 "[smux_accept] denied peer on fd %" NETSNMP_FMT_SKT ", limit %d reached",
                 fd, SMUXMAXPEERS);
        close(fd);
        return NETSNMP_INVALID_SOCKET;
    }

    {
        unsigned int alarm_id;

        alarm_id = snmp_alarm_register(5, 0, smux_auth_timeout_cb,
                                       (void *)(uintptr_t)fd);
        if (alarm_id == 0)
            snmp_log(LOG_ERR,
                     "[smux_accept] failed to register auth timeout alarm for "
                     "fd %" NETSNMP_FMT_SKT "\n",
                     fd);
        else
            smux_auth_alarm_set(fd, alarm_id);
    }

    return fd;
}

int
smux_process(NETSNMP_SOCKET sock)
{
    struct smux_peer_state *st;
    ssize_t                 length;
    u_char                  frame[SMUXMAXPKTSIZE];
    u_char                  type, *ptr;
    size_t                  frame_len, len;
    int                     fail;

    st = _smux_peer_state_get(sock, 1);
    if (!st || st->closing) {
        smux_peer_cleanup(sock);
        return -1;
    }

    if (st->rxlen < sizeof(st->rxbuf)) {
        int err;

        do {
            length = recvfrom(sock, (char *) (st->rxbuf + st->rxlen),
                              sizeof(st->rxbuf) - st->rxlen, 0, NULL, NULL);
            err = _smux_last_sock_err();
        } while (length < 0 && _smux_is_intr(err));

        if (length < 0) {
            if (!_smux_is_wouldblock(err)) {
                snmp_log_perror("[smux_process] recvfrom failed");
                smux_peer_cleanup(sock);
                return -1;
            }
            if (st->rxlen == 0)
                return 0;
        } else if (length == 0) {
            DEBUGMSGTL(("smux",
                        "[smux_process] peer on fd %" NETSNMP_FMT_SKT
                        " closed connection\n", sock));
            smux_peer_cleanup(sock);
            return -1;
        } else {
            st->rxlen += (size_t) length;
        }
    }

    while (st->rxlen > 0) {
        int frc = _smux_ber_frame_len(st->rxbuf, st->rxlen,
                                      sizeof(st->rxbuf), &frame_len);

        if (frc == 0)
            return 0;
        if (frc < 0) {
            if (!smux_peer_is_authenticated(sock))
                smux_send_close(sock, SMUXC_PACKETFORMAT);
            smux_peer_cleanup(sock);
            return -1;
        }

        memcpy(frame, st->rxbuf, frame_len);
        st->rxlen -= frame_len;
        if (st->rxlen > 0)
            memmove(st->rxbuf, st->rxbuf + frame_len, st->rxlen);

        if (!smux_peer_is_authenticated(sock)) {
            /*
             * Unauthenticated peer: parse OpenPDU.
             * A configuration reload forgets which peers are authenticated,
             * so on failure use smux_peer_cleanup() to also remove the
             * registrations of a peer that was authenticated before.
             */
            ptr = frame;
            len = frame_len;
            if ((ptr = asn_parse_header(ptr, &len, &type)) == NULL) {
                smux_send_close(sock, SMUXC_PACKETFORMAT);
                smux_peer_cleanup(sock);
                DEBUGMSGTL(("smux",
                            "[smux_process] peer on %" NETSNMP_FMT_SKT
                            " sent bad open\n", sock));
                return -1;
            } else if (type != (u_char) SMUX_OPEN) {
                smux_send_close(sock, SMUXC_PROTOCOLERROR);
                smux_peer_cleanup(sock);
                DEBUGMSGTL(("smux",
                            "[smux_process] peer on %" NETSNMP_FMT_SKT
                            " did not send open: (%d)\n", sock, type));
                return -1;
            }
            smux_open_process(sock, ptr, &len, &fail);
            if (fail) {
                smux_send_close(sock, SMUXC_AUTHENTICATIONFAILURE);
                smux_peer_cleanup(sock);
                DEBUGMSGTL(("smux",
                            "[smux_process] peer on %" NETSNMP_FMT_SKT
                            " failed authentication\n", sock));
                return -1;
            }

            smux_auth_alarm_cancel(sock);
            DEBUGMSGTL(("smux",
                        "[smux_process] authenticated peer on fd %"
                        NETSNMP_FMT_SKT "\n", sock));
        } else {
            if (smux_pdu_process(sock, frame, frame_len) < 0)
                return -1;
        }
    }

    return 0;
}

static int
smux_pdu_process(NETSNMP_SOCKET sock, u_char * data, size_t length)
{
    int             error;
    size_t          len;
    u_char         *ptr, type;

    DEBUGMSGTL(("smux", "[smux_pdu_process] Processing %" NETSNMP_PRIz
                "d bytes\n", length));

    error = 0;
    ptr = data;
    while (error == 0 && ptr != NULL && ptr < data + length) {
        len = length - (ptr - data);
        ptr = asn_parse_header(ptr, &len, &type);
        if (ptr == NULL) {
            DEBUGMSGTL(("smux", "[smux_pdu_process] cannot parse header\n"));
            break;
        }
        DEBUGMSGTL(("smux", "[smux_pdu_process] type is %d\n",
                    (int) type));
        switch (type) {
        case SMUX_OPEN:
            smux_send_close(sock, SMUXC_PROTOCOLERROR);
            DEBUGMSGTL(("smux",
                        "[smux_pdu_process] peer on fd %" NETSNMP_FMT_SKT " sent duplicate open?\n",
                        sock));
            smux_peer_cleanup(sock);
            error = -1;
            break;
        case SMUX_CLOSE:
            ptr = smux_close_process(sock, ptr, &len);
            smux_peer_cleanup(sock);
            error = -1;
            break;
        case SMUX_RREQ:
            ptr = smux_rreq_process(sock, ptr, &len);
            break;
        case SMUX_RRSP:
            error = -1;
            smux_send_close(sock, SMUXC_PROTOCOLERROR);
            smux_peer_cleanup(sock);
            DEBUGMSGTL(("smux",
                        "[smux_pdu_process] peer on fd %" NETSNMP_FMT_SKT " sent RRSP!\n",
                        sock));
            break;
        case SMUX_SOUT:
            error = -1;
            smux_send_close(sock, SMUXC_PROTOCOLERROR);
            smux_peer_cleanup(sock);
            DEBUGMSGTL(("smux", "This shouldn't have happened!\n"));
            break;
        case SMUX_TRAP:
            DEBUGMSGTL(("smux",
                        "Got trap from peer on fd %" NETSNMP_FMT_SKT "\n",
                        sock));
            if (ptr)
            {
               DEBUGMSGTL(("smux", "[smux_pdu_process] call smux_trap_process.\n"));
               ptr = smux_trap_process(ptr, &len);
            }
            else
            {
               DEBUGMSGTL(("smux", "[smux_pdu_process] smux_trap_process not called: ptr=NULL.\n"));
               DEBUGMSGTL(("smux", "[smux_pdu_process] Error: \n%s\n", snmp_api_errstring(0)));
            }
            /*
             * watch out for close on top of this...should return correct end 
             */
            break;
        default:
            smux_send_close(sock, SMUXC_PACKETFORMAT);
            smux_peer_cleanup(sock);
            DEBUGMSGTL(("smux", "[smux_pdu_process] Wrong type %d\n",
                        (int) type));
            error = -1;
            break;
        }
    }
    return error;
}

static u_char  *
smux_open_process(NETSNMP_SOCKET sock, u_char * ptr, size_t * len, int *fail)
{
    u_char          type;
    long            version;
    oid             oid_name[MAX_OID_LEN];
    char            passwd[SMUXMAXSTRLEN];
    char            descr[SMUXMAXSTRLEN];
    char            oid_print[SMUXMAXSTRLEN];
    int             i;
    size_t          oid_name_len, string_len;

    if (!(ptr = asn_parse_int(ptr, len, &type, &version, sizeof(version)))) {
        DEBUGMSGTL(("smux", "[smux_open_process] version parse failed\n"));
        *fail = TRUE;
        return NULL;
    }
    DEBUGMSGTL(("smux",
                "[smux_open_process] version %ld, len %" NETSNMP_PRIz
                "u, type %d\n", version, *len, (int) type));

    oid_name_len = MAX_OID_LEN;
    if ((ptr = asn_parse_objid(ptr, len, &type, oid_name,
                               &oid_name_len)) == NULL) {
        DEBUGMSGTL(("smux", "[smux_open_process] oid parse failed\n"));
        *fail = TRUE;
        return NULL;
    }
    snprint_objid(oid_print, sizeof(oid_print), oid_name, oid_name_len);

    if (snmp_get_do_debugging()) {
        DEBUGMSGTL(("smux", "[smux_open_process] smux peer: %s\n",
                    oid_print));
        DEBUGMSGTL(("smux", "[smux_open_process] len %" NETSNMP_PRIz
                    "u, type %d\n", *len, (int) type));
    }

    string_len = sizeof(descr) - 1;
    if ((ptr = asn_parse_string(ptr, len, &type, (u_char *) descr,
                                &string_len)) == NULL) {
        DEBUGMSGTL(("smux", "[smux_open_process] descr parse failed\n"));
        *fail = TRUE;
        return NULL;
    }

    if (snmp_get_do_debugging()) {
        DEBUGMSGTL(("smux", "[smux_open_process] smux peer descr: "));
        for (i = 0; i < (int) string_len; i++)
            DEBUGMSG(("smux", "%c", descr[i]));
        DEBUGMSG(("smux", "\n"));
        DEBUGMSGTL(("smux", "[smux_open_process] len %" NETSNMP_PRIz
                    "u, type %d\n", *len, (int) type));
    }
    descr[string_len] = 0;

    string_len = sizeof(passwd) - 1;
    if ((ptr = asn_parse_string(ptr, len, &type, (u_char *) passwd,
                                &string_len)) == NULL) {
        DEBUGMSGTL(("smux", "[smux_open_process] passwd parse failed\n"));
        *fail = TRUE;
        return NULL;
    }

    if (snmp_get_do_debugging()) {
        DEBUGMSGTL(("smux", "[smux_open_process] smux peer passwd: "));
        for (i = 0; i < (int) string_len; i++)
            DEBUGMSG(("smux", "%c", passwd[i]));
        DEBUGMSG(("smux", "\n"));
        DEBUGMSGTL(("smux", "[smux_open_process] len %" NETSNMP_PRIz
                    "u, type %d\n", *len, (int) type));
    }
    passwd[string_len] = '\0';
    if (!smux_auth_peer(oid_name, oid_name_len, passwd, sock)) {
        snmp_log(LOG_WARNING,
                 "refused smux peer: oid %s, descr %s\n",
                 oid_print, descr);
        *fail = TRUE;
        return ptr;
    }
    DEBUGMSGTL(("smux",
             "accepted smux peer: oid %s, descr %s\n",
             oid_print, descr));
    *fail = FALSE;
    return ptr;
}

static void
smux_send_close(NETSNMP_SOCKET sock, int reason)
{
    u_char          outpacket[3], *ptr;

    ptr = outpacket;

    *(ptr++) = (u_char) SMUX_CLOSE;
    *(ptr++) = (u_char) 1;
    *ptr = (u_char) (reason & 0xFF);

    if (snmp_get_do_debugging())
        DEBUGMSGTL(("smux",
                    "[smux_close] sending close to fd %" NETSNMP_FMT_SKT ", reason %d\n",
                    sock, reason));

    /*
     * send a response back 
     */
    if (sendto(sock, (char *) outpacket, 3, 0, NULL, 0) < 0) {
        snmp_log_perror("[smux_snmp_close] send failed");
    }
}


static int
smux_auth_peer(oid * name, size_t namelen, char *passwd, NETSNMP_SOCKET sock)
{
    int             i;
    char            oid_print[SMUXMAXSTRLEN];

    if (snmp_get_do_debugging()) {
        snprint_objid(oid_print, sizeof(oid_print), name, namelen);
        DEBUGMSGTL(("smux:auth", "[smux_auth_peer] Authorizing: %s, %s\n",
                    oid_print, passwd));
    }

    for (i = 0; i < nauths; i++) {
        if (snmp_get_do_debugging()) {
            snprint_objid(oid_print, sizeof(oid_print),
                          Auths[i]->sa_oid, Auths[i]->sa_oid_len);
            DEBUGMSGTL(("smux:auth", "[smux_auth_peer] Checking OID: %s (%d)\n",
                    oid_print, i));
        }
        if (snmp_oid_compare(Auths[i]->sa_oid, Auths[i]->sa_oid_len,
                             name, namelen) == 0) {
            if (snmp_get_do_debugging()) {
                DEBUGMSGTL(("smux:auth", "[smux_auth_peer] Checking P/W: %s (%" NETSNMP_FMT_SKT ")\n",
                        Auths[i]->sa_passwd, Auths[i]->sa_active_fd));
            }
            if (!(strcmp(Auths[i]->sa_passwd, passwd)) &&
                !NETSNMP_IS_VALID_SOCKET(Auths[i]->sa_active_fd)) {
                /*
                 * matched, mark the auth 
                 */
                Auths[i]->sa_active_fd = sock;
                return 1;
            }
        }
    }
    /*
     * did not match oid and passwd 
     */
    return 0;
}


/*
 * XXX - Bells and Whistles:
 * Need to catch signal when snmpd goes down and send close pdu to gated 
 */
static u_char  *
smux_close_process(NETSNMP_SOCKET sock, u_char * ptr, size_t * len)
{
    long            down = 0;
    int             length = *len;

    /*
     * This is the integer part of the close pdu 
     */
    while (length--) {
        down = (down << 8) | (long) *ptr;
        ptr++;
    }

    DEBUGMSGTL(("smux",
                "[smux_close_process] close from peer on fd %" NETSNMP_FMT_SKT " reason %ld\n",
                sock, down));
    smux_peer_cleanup(sock);

    return NULL;
}

static u_char  *
smux_rreq_process(NETSNMP_SOCKET sd, u_char * ptr, size_t * len)
{
    long            priority, rpriority;
    long            operation;
    oid             oid_name[MAX_OID_LEN];
    size_t          oid_name_len;
    int             i, result;
    u_char          type;
    smux_reg       *rptr, *nrptr;
    netsnmp_handler_registration *reg;

    oid_name_len = MAX_OID_LEN;
    ptr = asn_parse_objid(ptr, len, &type, oid_name, &oid_name_len);
    if (ptr == NULL) {
        DEBUGMSGTL(("smux", "[smux_rreq_process] oid parse failed\n"));
        smux_send_rrsp(sd, -1);
        return NULL;
    }

    DEBUGMSGTL(("smux", "[smux_rreq_process] smux subtree: "));
    DEBUGMSGOID(("smux", oid_name, oid_name_len));
    DEBUGMSG(("smux", "\n"));

    if ((ptr = asn_parse_int(ptr, len, &type, &priority,
                             sizeof(priority))) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_rreq_process] priority parse failed\n"));
        smux_send_rrsp(sd, -1);
        return NULL;
    }
    DEBUGMSGTL(("smux", "[smux_rreq_process] priority %ld\n", priority));

    if ((ptr = asn_parse_int(ptr, len, &type, &operation,
                             sizeof(operation))) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_rreq_process] operation parse failed\n"));
        smux_send_rrsp(sd, -1);
        return NULL;
    }
    DEBUGMSGTL(("smux", "[smux_rreq_process] operation %ld\n", operation));

    if (operation == SMUX_REGOP_DELETE) {
        /*
         * search the active list for this registration 
         */
        rptr =
            smux_find_match(ActiveRegs, sd, oid_name, oid_name_len,
                            priority);
        if (rptr) {
            rpriority = rptr->sr_priority;
            /*
             * unregister the mib 
             */
            unregister_mib(rptr->sr_name, rptr->sr_name_len);
            rptr->reginfo = NULL;
            /*
             * find a replacement 
             */
            nrptr =
                smux_find_replacement(rptr->sr_name, rptr->sr_name_len);
            if (nrptr) {
                /*
                 * found one 
                 */
                smux_replace_active(rptr, nrptr);
            } else {
                /*
                 * no replacement found 
                 */
                smux_list_detach(&ActiveRegs, rptr);
                free(rptr);
            }
            smux_send_rrsp(sd, rpriority);
            return ptr;
        }
        /*
         * search the passive list for this registration 
         */
        rptr =
            smux_find_match(PassiveRegs, sd, oid_name, oid_name_len,
                            priority);
        if (rptr) {
            rpriority = rptr->sr_priority;
            smux_list_detach(&PassiveRegs, rptr);
            free(rptr);
            smux_send_rrsp(sd, rpriority);
            return ptr;
        }
        /*
         * This peer cannot unregister the tree, it does not
         * * belong to him.  Send him an error.
         */
        smux_send_rrsp(sd, -1);
        return ptr;

    } else if ((operation == SMUX_REGOP_REGISTER_RO) ||
               (operation == SMUX_REGOP_REGISTER_RW)) {
        if (priority < -1) {
            DEBUGMSGTL(("smux",
                        "[smux_rreq_process] peer fd %" NETSNMP_FMT_SKT " invalid priority %ld",
                        sd, priority));
            smux_send_rrsp(sd, -1);
            return NULL;
        }
        if ((nrptr = malloc(sizeof(smux_reg))) == NULL) {
            snmp_log_perror("[smux_rreq_process] malloc");
            smux_send_rrsp(sd, -1);
            return NULL;
        }
        nrptr->sr_priority = priority;
        nrptr->sr_name_len = oid_name_len;
        nrptr->sr_fd = sd;
        for (i = 0; i < (int) oid_name_len; i++)
            nrptr->sr_name[i] = oid_name[i];

        /*
         * See if this tree matches or scopes any of the
         * * active trees.
         */
        for (rptr = ActiveRegs; rptr; rptr = rptr->sr_next) {
            result =
                snmp_oid_compare(oid_name, oid_name_len, rptr->sr_name,
                                 rptr->sr_name_len);
            if (result == 0) {
                if (oid_name_len == rptr->sr_name_len) {
                    if (nrptr->sr_priority == -1) {
                        nrptr->sr_priority = rptr->sr_priority;
                        do {
                            nrptr->sr_priority++;
                        } while (smux_list_add(&PassiveRegs, nrptr));
                        goto done;
                    } else if (nrptr->sr_priority < rptr->sr_priority) {
                        /*
                         * Better priority.  There are no better
                         * * priorities for this tree in the passive list,
                         * * so replace the current active tree.
                         */
                        smux_replace_active(rptr, nrptr);
                        goto done;
                    } else {
                        /*
                         * Equal or worse priority 
                         */
                        do {
                            nrptr->sr_priority++;
                        } while (smux_list_add(&PassiveRegs, nrptr) == -1);
                        goto done;
                    }
                } else if (oid_name_len < rptr->sr_name_len) {
                    /*
                     * This tree scopes a current active
                     * * tree.  Replace the current active tree.
                     */
                    smux_replace_active(rptr, nrptr);
                    goto done;
                } else {        /* oid_name_len > rptr->sr_name_len */
                    /*
                     * This tree is scoped by a current
                     * * active tree.  
                     */
                    do {
                        nrptr->sr_priority++;
                    } while (smux_list_add(&PassiveRegs, nrptr) == -1);
                    goto done;
                }
            }
        }
        /*
         * We didn't find it in the active list.  Add it at
         * * the requested priority.
         */
        if (nrptr->sr_priority == -1)
            nrptr->sr_priority = 0;

        reg = netsnmp_create_handler_registration("smux",
                smux_handler,
                nrptr->sr_name,
                nrptr->sr_name_len,
                HANDLER_CAN_RWRITE);
        if (reg == NULL) {
            snmp_log(LOG_ERR, "SMUX: cannot create new smux peer "
                    "registration\n");
            smux_send_rrsp(sd, -1);
            free(nrptr);
            return NULL;
        }
        if (netsnmp_register_handler(reg) != MIB_REGISTERED_OK) {
            snmp_log(LOG_ERR, "SMUX: cannot register new smux peer\n");
            smux_send_rrsp(sd, -1);
            free(nrptr);
            return NULL;
        }
        nrptr->reginfo = reg;
        smux_list_add(&ActiveRegs, nrptr);

      done:
        smux_send_rrsp(sd, nrptr->sr_priority);
        return ptr;
    } else {
        DEBUGMSGTL(("smux", "[smux_rreq_process] unknown operation\n"));
        smux_send_rrsp(sd, -1);
        return NULL;
    }
}

/*
 * Find the registration with a matching descriptor, OID and priority.  If
 * the priority is -1 then find a registration with a matching descriptor,
 * a matching OID, and the highest priority.
 */
static smux_reg *
smux_find_match(smux_reg * regs, NETSNMP_SOCKET sd, oid * oid_name,
                size_t oid_name_len, long priority)
{
    smux_reg       *rptr, *bestrptr;

    bestrptr = NULL;
    for (rptr = regs; rptr; rptr = rptr->sr_next) {
        if (rptr->sr_fd != sd)
            continue;
        if (snmp_oid_compare
            (rptr->sr_name, rptr->sr_name_len, oid_name, oid_name_len))
            continue;
        if (rptr->sr_priority == priority)
            return rptr;
        if (priority != -1)
            continue;
        if (bestrptr) {
            if (bestrptr->sr_priority > rptr->sr_priority)
                bestrptr = rptr;
        } else {
            bestrptr = rptr;
        }
    }
    return bestrptr;
}

static void
smux_replace_active(smux_reg * actptr, smux_reg * pasptr)
{
    netsnmp_handler_registration *reg;

    smux_list_detach(&ActiveRegs, actptr);
    if (actptr->reginfo) {
        netsnmp_unregister_handler(actptr->reginfo);
        actptr->reginfo = NULL;
    }

    smux_list_detach(&PassiveRegs, pasptr);

    (void) smux_list_add(&ActiveRegs, pasptr);
    free(actptr);

    reg = netsnmp_create_handler_registration("smux",
            smux_handler,
            pasptr->sr_name,
            pasptr->sr_name_len,
            HANDLER_CAN_RWRITE);
    if (reg == NULL) {
        snmp_log(LOG_ERR, "SMUX: cannot create new smux peer registration\n");
        pasptr->reginfo = NULL;
        return;
    }
    if (netsnmp_register_handler(reg) != MIB_REGISTERED_OK) {
        snmp_log(LOG_ERR, "SMUX: cannot register new smux peer\n");
        pasptr->reginfo = NULL;
        return;
    }
    pasptr->reginfo = reg;
}

static void
smux_list_detach(smux_reg ** head, smux_reg * m_remove)
{
    smux_reg       *rptr, *rptr2;

    if (*head == NULL) {
        DEBUGMSGTL(("smux", "[smux_list_detach] Ouch!"));
        return;
    }
    if (*head == m_remove) {
        *head = (*head)->sr_next;
        return;
    }
    for (rptr = *head, rptr2 = rptr->sr_next; rptr2;
         rptr2 = rptr2->sr_next, rptr = rptr->sr_next) {
        if (rptr2 == m_remove) {
            rptr->sr_next = rptr2->sr_next;
            return;
        }
    }
}

/*
 * Attempt to add a registration (in order) to a list.  If the
 * add fails (because of an existing registration with equal
 * priority) return -1.
 */
static int
smux_list_add(smux_reg ** head, smux_reg * add)
{
    smux_reg       *rptr, *prev;
    int             result;

    if (*head == NULL) {
        *head = add;
        (*head)->sr_next = NULL;
        return 0;
    }
    prev = NULL;
    for (rptr = *head; rptr; rptr = rptr->sr_next) {
        result = snmp_oid_compare(add->sr_name, add->sr_name_len,
                                  rptr->sr_name, rptr->sr_name_len);
        if (result == 0) {
            /*
             * Same tree...
             */
            if (add->sr_priority == rptr->sr_priority) {
                /*
                 * ... same pri : nope 
                 */
                return -1;
            } else if (add->sr_priority < rptr->sr_priority) {
                /*
                 * ... lower pri : insert and return
                 */
                add->sr_next = rptr;
                if ( prev ) { prev->sr_next = add; }
                else        {         *head = add; }
                return 0;
#ifdef XXX
            } else {
                /*
                 * ... higher pri : put after 
                 */
                add->sr_next  = rptr->sr_next;
                rptr->sr_next = add;
#endif
            }
        } else if (result < 0) {
            /*
             * Earlier tree : insert and return
             */
            add->sr_next = rptr;
            if ( prev ) { prev->sr_next = add; }
            else        {         *head = add; }
            return 0;
#ifdef XXX
        } else  {
            /*
             * Later tree : put after
             */
            add->sr_next = rptr->sr_next;
            rptr->sr_next = add;
            return 0;
#endif
        }
        prev = rptr;
    }
    /*
     * Otherwise, this entry must come last
     */
    if ( prev ) { prev->sr_next = add; }
    else        {         *head = add; }
    add->sr_next = NULL;
    return 0;
}

/*
 * Find a replacement for this registration.  In order
 * of preference:
 *
 *      - Least difference in subtree length
 *      - Best (lowest) priority
 *
 * For example, if we need to replace .1.3.6.1.69, 
 * we would pick .1.3.6.1.69.1 instead of .1.3.6.69.1.1
 *
 */
static smux_reg *
smux_find_replacement(oid * name, size_t name_len)
{
    smux_reg       *rptr, *bestptr;
    int             bestlen, difflen;

    bestlen = SMUX_MAX_PRIORITY;
    bestptr = NULL;

    for (rptr = PassiveRegs; rptr; rptr = rptr->sr_next) {
        if (!snmp_oidtree_compare(rptr->sr_name, rptr->sr_name_len,
                                  name, name_len)) {
            if ((difflen = rptr->sr_name_len - name_len)
                < bestlen || !bestptr) {
                bestlen = difflen;
                bestptr = rptr;
            } else if ((difflen == bestlen) &&
                       (rptr->sr_priority < bestptr->sr_priority))
                bestptr = rptr;
        }
    }
    return bestptr;
}

u_char         *
smux_snmp_process(int exact,
                  oid * objid,
                  size_t * len,
                  size_t * return_len, u_char * return_type, NETSNMP_SOCKET sd)
{
    u_char          packet[SMUXMAXPKTSIZE], *ptr, result[SMUXMAXPKTSIZE];
    ssize_t         length = SMUXMAXPKTSIZE;
    size_t          pkt_len;
    u_char          type;
    struct timeval  deadline;

    /*
     * Send the query to the peer
     */
    if (_smux_is_peer_down(sd))
        return NULL;

    if (exact)
        type = SMUX_GET;
    else
        type = SMUX_GETNEXT;

    if (smux_build(type, smux_reqid, objid, len, 0, NULL,
                   *len, packet, (size_t *) &length) < 0) {
        snmp_log(LOG_ERR, "[smux_snmp_process]: smux_build failed\n");
        return NULL;
    }
    DEBUGMSGTL(("smux", "[smux_snmp_process] oid from build: "));
    DEBUGMSGOID(("smux", objid, *len));
    DEBUGMSG(("smux", "\n"));

    if (sendto(sd, (char *) packet, length, 0, NULL, 0) < 0) {
        snmp_log_perror("[smux_snmp_process] send failed");
        _smux_shutdown(sd);
        return NULL;
    }

    DEBUGMSGTL(("smux",
                "[smux_snmp_process] Sent %d request to peer; %" NETSNMP_PRIz "d bytes\n",
                (int) type, length));

    _smux_init_deadline(&deadline);
    while (1) {
        if (_smux_recv_packet(sd, result, SMUXMAXPKTSIZE, &pkt_len,
                              &deadline, "smux_snmp_process") < 0) {
            return NULL;
        }

        if (result[0] == SMUX_TRAP) {
            DEBUGMSGTL(("smux", "[smux_snmp_process] Received trap\n"));
            DEBUGMSGTL(("smux",
                        "Got trap from peer on fd %" NETSNMP_FMT_SKT "\n",
                        sd));
            ptr = asn_parse_header(result, &pkt_len, &type);
            if (ptr == NULL) {
                _smux_shutdown(sd);
                return NULL;
            }
            smux_trap_process(ptr, &pkt_len);

            /*
             * go and peek at received data again 
             */
            /*
             * we could receive the reply or another trap 
             */
        } else {
            /*
             * Interpret reply 
             */
            ptr = smux_parse(result, pkt_len, objid, len, return_len,
                             return_type);
            /*
             * ptr will point to query result or NULL if error 
             */
            break;
        }
    }                           /* while (1) */

    return ptr;
}

static u_char  *
smux_parse(u_char * rsp, size_t length, oid * objid, size_t * oidlen,
           size_t * return_len, u_char * return_type)
{
    u_char         *ptr, type;
    long            reqid, errstat, errindex;

    ptr = rsp;

    /*
     * Return pointer to the snmp/smux return value.
     * return_len should contain the number of bytes in the value
     * returned above.
     * objid is the next object, with len for GETNEXT.
     * objid and len are not changed for GET
     */
    ptr = asn_parse_header(ptr, &length, &type);
    if (ptr == NULL || type != SNMP_MSG_RESPONSE)
        return NULL;

    if ((ptr = asn_parse_int(ptr, &length, &type, &reqid,
                             sizeof(reqid))) == NULL) {
        DEBUGMSGTL(("smux", "[smux_parse] parse of reqid failed\n"));
        return NULL;
    }
    if ((ptr = asn_parse_int(ptr, &length, &type, &errstat,
                             sizeof(errstat))) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_parse] parse of error status failed\n"));
        return NULL;
    }
    if ((ptr = asn_parse_int(ptr, &length, &type, &errindex,
                             sizeof(errindex))) == NULL) {
        DEBUGMSGTL(("smux", "[smux_parse] parse of error index failed\n"));
        return NULL;
    }

    /*
     * XXX How to send something intelligent back in case of an error 
     */
    DEBUGMSGTL(("smux",
                "[smux_parse] Message type %d, reqid %ld, errstat %ld, \n\terrindex %ld\n",
                (int) type, reqid, errstat, errindex));
    if (ptr == NULL || errstat != SNMP_ERR_NOERROR)
        return NULL;

    /*
     * stuff to return 
     */
    return (smux_parse_var
            (ptr, &length, objid, oidlen, return_len, return_type));
}


static u_char  *
smux_parse_var(u_char * varbind,
               size_t * varbindlength,
               oid * objid,
               size_t * oidlen, size_t * varlength, u_char * vartype)
{
    oid             var_name[MAX_OID_LEN];
    size_t          var_name_len;
    size_t          var_val_len;
    u_char         *var_val;
    size_t          str_len, objid_len;
    size_t          len;
    u_char         *ptr;
    u_char          type;

    ptr = varbind;
    len = *varbindlength;

    DEBUGMSGTL(("smux", "[smux_parse_var] before any processing: "));
    DEBUGMSGOID(("smux", objid, *oidlen));
    DEBUGMSG(("smux", "\n"));

    ptr = asn_parse_header(ptr, &len, &type);
    if (ptr == NULL || type != (ASN_SEQUENCE | ASN_CONSTRUCTOR)) {
        snmp_log(LOG_NOTICE, "[smux_parse_var] Panic: type %d\n",
                 (int) type);
        return NULL;
    }

    /*
     * get hold of the objid and the asn1 coded value 
     */
    var_name_len = MAX_OID_LEN;
    ptr = snmp_parse_var_op(ptr, var_name, &var_name_len, vartype,
                            &var_val_len, &var_val, &len);
    if (ptr == NULL)
        return NULL;

    *oidlen = var_name_len;
    memcpy(objid, var_name, var_name_len * sizeof(oid));

    DEBUGMSGTL(("smux", "[smux_parse_var] returning oid : "));
    DEBUGMSGOID(("smux", objid, *oidlen));
    DEBUGMSG(("smux", "\n"));
    /*
     * XXX 
     */
    len = (size_t)(ptr - var_val);
    DEBUGMSGTL(("smux",
                "[smux_parse_var] Asn coded len of var %" NETSNMP_PRIz
                "u, type %d\n", var_val_len, (int) *vartype));

    switch ((short) *vartype) {
    case ASN_INTEGER:
        *varlength = sizeof(long);
        if (asn_parse_int(var_val, &len, vartype,
                          (long *) &smux_long, *varlength) == NULL)
            return NULL;
        return (u_char *) & smux_long;
        break;
    case ASN_COUNTER:
    case ASN_GAUGE:
    case ASN_TIMETICKS:
    case ASN_UINTEGER:
        *varlength = sizeof(u_long);
        if (asn_parse_unsigned_int(var_val, &len, vartype,
                                   (u_long *) & smux_ulong, *varlength) == NULL)
            return NULL;
        return (u_char *) & smux_ulong;
        break;
    case ASN_COUNTER64:
        *varlength = sizeof(smux_counter64);
        if (asn_parse_unsigned_int64(var_val, &len, vartype,
                                     (struct counter64 *) &smux_counter64,
                                     *varlength) == NULL)
            return NULL;
        return (u_char *) & smux_counter64;
        break;
    case ASN_IPADDRESS:
        *varlength = 4;
        /*
         * consume the tag and length, but just copy here
         * because we know it is an ip address
         */
        if ((var_val = asn_parse_header(var_val, &len, &type)) == NULL)
            return NULL;
        if (type != ASN_IPADDRESS || len != 4)
            return NULL;
        memcpy((u_char *) & (smux_sa.sin_addr.s_addr), var_val,
               *varlength);
        return (u_char *) & (smux_sa.sin_addr.s_addr);
        break;
    case ASN_OCTET_STR:
        /*
         * XXX 
         */
        if (len == 0)
            return NULL;
        str_len = SMUXMAXSTRLEN;
        if (asn_parse_string(var_val, &len, vartype, smux_str, &str_len) == NULL)
            return NULL;
        *varlength = str_len;
        return smux_str;
        break;
    case ASN_OPAQUE:
    case ASN_NSAP:
    case ASN_OBJECT_ID:
        objid_len = MAX_OID_LEN;
        if (asn_parse_objid(var_val, &len, vartype, smux_objid, &objid_len) == NULL)
            return NULL;
        *varlength = objid_len * sizeof(oid);
        return (u_char *) smux_objid;
        break;
    case SNMP_NOSUCHOBJECT:
    case SNMP_NOSUCHINSTANCE:
    case SNMP_ENDOFMIBVIEW:
    case ASN_NULL:
        return NULL;
        break;
    case ASN_BIT_STR:
        /*
         * XXX 
         */
        if (len == 0)
            return NULL;
        str_len = SMUXMAXSTRLEN;
        if (asn_parse_bitstring(var_val, &len, vartype, smux_str, &str_len) == NULL)
            return NULL;
        *varlength = str_len;
        return (u_char *) smux_str;
        break;
    default:
        snmp_log(LOG_ERR, "bad type returned (%x)\n", *vartype);
        return NULL;
        break;
    }
}

/*
 * XXX This is a bad hack - do not want to muck with ucd code 
 */
static int
smux_build(u_char type,
           long reqid,
           oid * objid,
           size_t * oidlen,
           u_char val_type,
           u_char * val, size_t val_len, u_char * packet, size_t * length)
{
    u_char         *ptr, *save1, *save2;
    size_t          len;
    long            errstat = 0;
    long            errindex = 0;

    /*
     * leave space for Seq and length 
     */
    save1 = packet;
    ptr = packet + 4;
    len = *length - 4;

    /*
     * build reqid 
     */
    ptr = asn_build_int(ptr, &len,
                                 (u_char) (ASN_UNIVERSAL | ASN_PRIMITIVE |
                                           ASN_INTEGER), &reqid,
                                 sizeof(reqid));
    if (ptr == NULL) {
        return -1;
    }

    /*
     * build err stat 
     */
    ptr = asn_build_int(ptr, &len,
                        (u_char) (ASN_UNIVERSAL | ASN_PRIMITIVE |
                                  ASN_INTEGER), &errstat, sizeof(errstat));
    if (ptr == NULL) {
        return -1;
    }

    /*
     * build err index 
     */
    ptr = asn_build_int(ptr, &len,
                        (u_char) (ASN_UNIVERSAL | ASN_PRIMITIVE |
                                  ASN_INTEGER), &errindex,
                        sizeof(errindex));
    if (ptr == NULL) {
        return -1;
    }

    save2 = ptr;
    ptr += 4;
    len -= 4;

    if (type != SMUX_SET) {
        val_type = ASN_NULL;
        val_len = 0;
    }

    /*
     * build var list : snmp_build_var_op not liked by gated XXX 
     */
    ptr = snmp_build_var_op(ptr, objid, oidlen, val_type, val_len,
                            val, &len);
    if (ptr == NULL) {
        return -1;
    }

    len = ptr - save1;
    asn_build_sequence(save1, &len, type, (ptr - save1 - 4));

    len = ptr - save2;
    asn_build_sequence(save2, &len,
                       (ASN_SEQUENCE | ASN_CONSTRUCTOR),
                       (ptr - save2 - 4));

    *length = ptr - packet;

    return 0;
}

/*
 * Close a peer's socket and remove its registrations.  This unregisters
 * the peer's smux_handler() registrations, so it must not be called while
 * smux_handler() is running (smux_snmp_process(), var_smux_write()): a
 * peer that fails during a request is left in place, its socket stays
 * readable and smux_process() cleans it up from the main loop.
 */
static void
smux_peer_cleanup(NETSNMP_SOCKET sd)
{
    smux_reg       *nrptr, *rptr, *rptr2;
    int             i;
    netsnmp_handler_registration *reg;

    /*
     * cancel any pending authentication timeout, clear rx state, and close
     */
    smux_auth_alarm_cancel(sd);
    _smux_peer_state_clear(sd);
    close(sd);

    /*
     * delete all of the passive registrations that this peer owns 
     */
    for (rptr = PassiveRegs; rptr; rptr = nrptr) {
        nrptr = rptr->sr_next;
        if (rptr->sr_fd == sd) {
            smux_list_detach(&PassiveRegs, rptr);
            free(rptr);
        }
        rptr = nrptr;
    }
    /*
     * find replacements for all of the active registrations found 
     */
    for (rptr = ActiveRegs; rptr; rptr = rptr2) {
        rptr2 = rptr->sr_next;
        if (rptr->sr_fd == sd) {
            smux_list_detach(&ActiveRegs, rptr);
            if (rptr->reginfo) {
                netsnmp_unregister_handler(rptr->reginfo);
                rptr->reginfo = NULL;
            }
            if ((nrptr = smux_find_replacement(rptr->sr_name,
                                               rptr->sr_name_len)) !=
                                                       NULL) {
                smux_list_detach(&PassiveRegs, nrptr);
                reg = netsnmp_create_handler_registration("smux",
                        smux_handler,
                        nrptr->sr_name,
                        nrptr->sr_name_len,
                        HANDLER_CAN_RWRITE);
                if (reg == NULL) {
                    snmp_log(LOG_ERR, "SMUX: cannot create new smux peer "
                            "registration\n");
                    free(nrptr);
                    free(rptr);
                    continue;
                }
                if (netsnmp_register_handler(reg) != MIB_REGISTERED_OK) {
                    snmp_log(LOG_ERR, "SMUX: cannot register new smux peer\n");
                    free(nrptr);
                    free(rptr);
                    continue;
                }
                nrptr->reginfo = reg;
                smux_list_add(&ActiveRegs, nrptr);
            }
            free(rptr);
        }
    }

    /*
     * make his auth available again 
     */
    for (i = 0; i < nauths; i++) {
        if (Auths[i]->sa_active_fd == sd) {
            char            oid_name[128];
            Auths[i]->sa_active_fd = NETSNMP_INVALID_SOCKET;
            snprint_objid(oid_name, sizeof(oid_name), Auths[i]->sa_oid,
                          Auths[i]->sa_oid_len);
            DEBUGMSGTL(("smux", "peer disconnected: %s\n", oid_name));
        }
    }
}

int
smux_send_rrsp(NETSNMP_SOCKET sd, int pri)
{
    u_char          outdata[2 + sizeof(int)];
    u_char         *ptr = outdata;
    int             intsize = sizeof(int);
    u_int           mask = ((u_int) 0xFF) << (8 * (sizeof(int) - 1));
    /*
     * e.g. mask is 0xFF000000 on a 32-bit machine
     */
    u_int           upri = (u_int) pri;  /* shifting pri < 0 is undefined */
    int             sent;

    /*
     * This is kind of like calling asn_build_int(), but the
     * encoding will always be the size of an integer on this
     * machine, never shorter.
     */
    *ptr++ = (u_char) SMUX_RRSP;
    *ptr++ = (u_char) intsize;

    /*
     * Copy each byte, most significant first. 
     */
    while (intsize--) {
        *ptr++ = (u_char) ((upri & mask) >> (8 * (sizeof(int) - 1)));
        upri <<= 8;
    }

    sent = sendto(sd, (char *) outdata, sizeof outdata, 0, NULL, 0);
    if (sent < 0) {
        DEBUGMSGTL(("smux", "[smux_send_rrsp] send failed\n"));
    }
    return (sent);
}

static u_char  *
smux_trap_process(u_char * rsp, size_t * len)
{
    oid             sa_enterpriseoid[MAX_OID_LEN], var_name[MAX_OID_LEN];
    size_t          datalen, var_name_len, var_val_len, maxlen;
    size_t          sa_enterpriseoid_len;
    u_char          vartype, *ptr, *var_val;

    long            trap, specific;
    u_long          timestamp;

    netsnmp_variable_list *snmptrap_head, *snmptrap_ptr, *snmptrap_tmp;
    snmptrap_head = NULL;
    snmptrap_ptr = NULL;

    ptr = rsp;

    /*
     * parse the sub-agent enterprise oid 
     */
    sa_enterpriseoid_len = MAX_OID_LEN;
    if ((ptr = asn_parse_objid(ptr, len,
                               &vartype, (oid *) & sa_enterpriseoid,
                               &sa_enterpriseoid_len)) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_trap_process] asn_parse_objid failed\n"));
        return NULL;
    }

    /*
     * parse the agent-addr ipAddress 
     */
    datalen = SMUXMAXSTRLEN;
    if (((ptr = asn_parse_string(ptr, len,
                                 &vartype, smux_str,
                                 &datalen)) == NULL) ||
        (vartype != (u_char) ASN_IPADDRESS)) {
        DEBUGMSGTL(("smux",
                    "[smux_trap_process] asn_parse_string failed\n"));
        return NULL;
    }

    /*
     * parse the generic trap int 
     */
    datalen = sizeof(long);
    if ((ptr = asn_parse_int(ptr, len, &vartype, &trap, datalen)) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_trap_process] asn_parse_int generic failed\n"));
        return NULL;
    }

    /*
     * parse the specific trap int 
     */
    datalen = sizeof(long);
    if ((ptr = asn_parse_int(ptr, len,
                             &vartype, &specific, datalen)) == NULL) {
        DEBUGMSGTL(("smux",
                    "[smux_trap_process] asn_parse_int specific failed\n"));
        return NULL;
    }

    /*
     * parse the timeticks timestamp 
     */
    datalen = sizeof(u_long);
    if (((ptr = asn_parse_unsigned_int(ptr, len,
                                       &vartype, (u_long *) & timestamp,
                                       datalen)) == NULL) ||
        (vartype != (u_char) ASN_TIMETICKS)) {
        DEBUGMSGTL(("smux",
                    "[smux_trap_process] asn_parse_unsigned_int (timestamp) failed\n"));
        return NULL;
    }

    /*
     * parse out the overall sequence 
     */
    ptr = asn_parse_header(ptr, len, &vartype);
    if (ptr == NULL || vartype != (ASN_SEQUENCE | ASN_CONSTRUCTOR)) {
        return NULL;
    }

    /*
     * parse the variable bindings 
     */
    while (ptr && *len) {

        /*
         * get the objid and the asn1 coded value 
         */
        var_name_len = MAX_OID_LEN;
        ptr = snmp_parse_var_op(ptr, var_name, &var_name_len, &vartype,
                                &var_val_len, (u_char **) & var_val, len);

        if (ptr == NULL)
            goto err;

        maxlen = (size_t)(ptr - var_val);
        switch ((short) vartype) {
        case ASN_INTEGER:
            var_val_len = sizeof(long);
            if (asn_parse_int(var_val, &maxlen, &vartype,
                              (long *) &smux_long, var_val_len) == NULL)
                goto err;
            var_val = (u_char *) & smux_long;
            break;
        case ASN_COUNTER:
        case ASN_GAUGE:
        case ASN_TIMETICKS:
        case ASN_UINTEGER:
            var_val_len = sizeof(u_long);
            if (asn_parse_unsigned_int(var_val, &maxlen, &vartype,
                                       (u_long *) & smux_ulong, var_val_len) == NULL)
                goto err;
            var_val = (u_char *) & smux_ulong;
            break;
        case ASN_COUNTER64:
            var_val_len = sizeof(smux_counter64);
            if (asn_parse_unsigned_int64(var_val, &maxlen, &vartype,
                                         (struct counter64 *) &smux_counter64,
                                         var_val_len) == NULL)
                goto err;
            var_val = (u_char *) & smux_counter64;
            break;
        case ASN_IPADDRESS:
            var_val_len = 4;
            /*
             * consume the tag and length, but just copy here
             * because we know it is an ip address
             */
            if ((var_val =
                 asn_parse_header(var_val, &maxlen, &vartype)) == NULL)
                goto err;
            if (vartype != ASN_IPADDRESS || maxlen != 4)
                goto err;
            memcpy((u_char *) & (smux_sa.sin_addr.s_addr), var_val,
                   var_val_len);
            var_val = (u_char *) & (smux_sa.sin_addr.s_addr);
            break;
        case ASN_OPAQUE:
        case ASN_OCTET_STR:
            /*
             * XXX 
             */
            var_val_len = SMUXMAXSTRLEN;
            if (asn_parse_string(var_val, &maxlen, &vartype,
                                 smux_str, &var_val_len) == NULL)
                goto err;
            var_val = smux_str;
            break;
        case ASN_OBJECT_ID:
            var_val_len = MAX_OID_LEN;
            if (asn_parse_objid(var_val, &maxlen, &vartype,
                                smux_objid, &var_val_len) == NULL)
                goto err;
            var_val_len *= sizeof(oid);
            var_val = (u_char *) smux_objid;
            break;
        case SNMP_NOSUCHOBJECT:
        case SNMP_NOSUCHINSTANCE:
        case SNMP_ENDOFMIBVIEW:
        case ASN_NULL:
            var_val = NULL;
            var_val_len = 0;
            break;
        case ASN_BIT_STR:
            /*
             * XXX 
             */
            var_val_len = SMUXMAXSTRLEN;
            if (asn_parse_bitstring(var_val, &maxlen, &vartype,
                                    smux_str, &var_val_len) == NULL)
                goto err;
            var_val = (u_char *) smux_str;
            break;
        case ASN_NSAP:
        default:
            snmp_log(LOG_ERR, "bad type returned (%x)\n", vartype);
            var_val = NULL;
            var_val_len = 0;
            break;
        }

        snmptrap_tmp = calloc(1, sizeof(netsnmp_variable_list));
        if (snmptrap_tmp == NULL)
            goto err;
        if (snmptrap_head == NULL) {
            snmptrap_head = snmptrap_tmp;
            snmptrap_ptr = snmptrap_head;
        } else {
            snmptrap_ptr->next_variable = snmptrap_tmp;
            snmptrap_ptr = snmptrap_ptr->next_variable;
        }

        snmptrap_ptr->type = vartype;
        snmptrap_ptr->next_variable = NULL;
        snmp_set_var_objid(snmptrap_ptr, var_name, var_name_len);
        snmp_set_var_value(snmptrap_ptr, (char *) var_val, var_val_len);

    }

    /*
     * send the traps 
     */
    send_enterprise_trap_vars(trap, specific, (oid *) & sa_enterpriseoid,
                              sa_enterpriseoid_len, snmptrap_head);

    /*
     * free trap variables 
     */
    snmp_free_varbind(snmptrap_head);

    return ptr;

err:
    snmp_free_varbind(snmptrap_head);
    return NULL;
}

static NETSNMP_SOCKET sdlist[NUM_SOCKETS];
static int sdlen;

int smux_snmp_select_list_add(NETSNMP_SOCKET sd)
{
   if (sdlen < NUM_SOCKETS)
   {
      sdlist[sdlen++] = sd;
      return(1);
   }
   smux_auth_alarm_cancel(sd);
   return(0);
}

int smux_snmp_select_list_del(NETSNMP_SOCKET sd)
{
   int i, found=0;

   for (i = 0; i < (sdlen); i++) {
      if (sdlist[i] == sd)
      {
         sdlist[i] = NETSNMP_INVALID_SOCKET;
         found = 1;
      }
      if ((found) &&(i < (sdlen - 1)))
         sdlist[i] = sdlist[i + 1];
   }
   if (found)
   {
      smux_auth_alarm_cancel(sd);
      sdlen--;
      return(1);
   }
   return(0);
}

int smux_snmp_select_list_get_length(void)
{
   return(sdlen);
}

NETSNMP_SOCKET smux_snmp_select_list_get_SD_from_List(int pos)
{
   if (pos < NUM_SOCKETS)
   {
      return(sdlist[pos]);
   }
   return NETSNMP_INVALID_SOCKET;
}
