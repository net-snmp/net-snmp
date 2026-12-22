/* HEADER Testing SMUX protocol parsing and peer cleanup */

#if !defined(USING_SMUX_MODULE) || defined(WIN32) || !defined(AF_UNIX)
printf("1..0 # skip SMUX not enabled\n");
__did_plan = 1;
return 0;
#else
int test_main(void);
return test_main();
}

#include <errno.h>
#include <fcntl.h>
#include <net-snmp/library/large_fd_set.h>
#include <net-snmp/library/snmp_alarm.h>
#include "smux/smux.h"

extern void smux_parse_peer_auth(const char *token, char *cptr);
extern void smux_free_peer_auth(void);
extern int var_smux_write(int action, u_char *var_val, u_char var_val_type,
                          size_t var_val_len, oid *name, size_t name_len);
extern u_char *var_smux_get(oid *root, size_t root_len, oid *name,
                            size_t *length, int exact, size_t *var_len,
                            u_char *var_type);

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) &&                                  \
    !defined(NETSNMP_NO_LISTEN_SUPPORT)
static int
_t111_log_clobber_cb(int majorID, int minorID, void *serverarg,
                     void *clientarg)
{
    (void)majorID;
    (void)minorID;
    (void)serverarg;
    (void)clientarg;
    errno = ENOTTY;
    return 0;
}

static int
_t111_smux_wait_readable(NETSNMP_SOCKET fd, long timeout_usec)
{
    struct timeval       tmo, deadline, now, tv;
    netsnmp_large_fd_set fds;
    int                  sret = 0;

    if (!NETSNMP_IS_VALID_SOCKET(fd))
        return -1;

    if (timeout_usec < 0)
        timeout_usec = 0;
    tmo.tv_sec = timeout_usec / 1000000L;
    tmo.tv_usec = timeout_usec % 1000000L;
    netsnmp_get_monotonic_clock(&now);
    NETSNMP_TIMERADD(&now, &tmo, &deadline);
    netsnmp_large_fd_set_init(&fds, FD_SETSIZE);
    for (;;) {
        netsnmp_get_monotonic_clock(&now);
        if (!timercmp(&now, &deadline, <))
            timerclear(&tv);
        else
            NETSNMP_TIMERSUB(&deadline, &now, &tv);
        if (timercmp(&tv, &tmo, >))
            tv = tmo;

        NETSNMP_LARGE_FD_ZERO(&fds);
        NETSNMP_LARGE_FD_SET(fd, &fds);
        sret = netsnmp_large_fd_set_select(fd + 1, &fds, NULL, NULL, &tv);
        if (sret >= 0 || errno != EINTR)
            break;
        netsnmp_get_monotonic_clock(&now);
        if (!timercmp(&now, &deadline, <)) {
            sret = 0;
            break;
        }
    }
    netsnmp_large_fd_set_cleanup(&fds);
    return sret;
}

static NETSNMP_SOCKET
_t111_smux_accept_wait(NETSNMP_SOCKET lis, long timeout_usec)
{
    struct timeval tmo, deadline, now, tv;
    NETSNMP_SOCKET fd = NETSNMP_INVALID_SOCKET;

    if (!NETSNMP_IS_VALID_SOCKET(lis))
        return NETSNMP_INVALID_SOCKET;

    if (timeout_usec < 0)
        timeout_usec = 0;
    tmo.tv_sec = timeout_usec / 1000000L;
    tmo.tv_usec = timeout_usec % 1000000L;
    netsnmp_get_monotonic_clock(&now);
    NETSNMP_TIMERADD(&now, &tmo, &deadline);
    for (;;) {
        long rem_usec;
        int  sret;

        netsnmp_get_monotonic_clock(&now);
        if (!timercmp(&now, &deadline, <)) {
            rem_usec = 0;
        } else {
            NETSNMP_TIMERSUB(&deadline, &now, &tv);
            if (timercmp(&tv, &tmo, >))
                tv = tmo;
            rem_usec = (long)tv.tv_sec * 1000000L + (long)tv.tv_usec;
        }

        sret = _t111_smux_wait_readable(lis, rem_usec);
        if (sret > 0) {
            errno = 0;
            fd = smux_accept(lis);
            if (NETSNMP_IS_VALID_SOCKET(fd))
                break;
            if (errno != EINTR && errno != EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                && errno != EWOULDBLOCK
#endif
            )
                break;
        } else {
            break;
        }
        netsnmp_get_monotonic_clock(&now);
        if (!timercmp(&now, &deadline, <))
            break;
    }
    return fd;
}
#endif

int
test_main(void)
{
SOCK_STARTUP;

init_agent("snmpd");
init_snmp("snmpd");

{
    char auth_cfg[] = ".1.3.6.1.4.1.99999.111 secret";
    int  sv[2];
    int  rc;

    smux_parse_peer_auth("smuxpeer", auth_cfg);

    /*
     * 1. smux_open_process() tests with malformed/truncated ASN.1 inputs
     */
    {
        /* 1a. Truncated version integer in SMUX_OPEN */
        u_char trunc_ver[] = { SMUX_OPEN, 0x02, ASN_INTEGER, 0x05 };

        rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        OK(rc == 0, "socketpair for truncated version SMUX_OPEN");
        if (rc == 0) {
            (void) write(sv[1], trunc_ver, sizeof(trunc_ver));
            OK(smux_process(sv[0]) == -1,
               "smux_open_process rejects truncated version integer");
            /* smux_process closes sv[0] on auth failure */
            close(sv[1]);
        }
    }

    {
        /* 1b. Truncated OID in SMUX_OPEN */
        u_char trunc_oid[] = {
            SMUX_OPEN, 0x05,
            ASN_INTEGER, 0x01, 0x00,
            ASN_OBJECT_ID, 0x10
        };

        rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        OK(rc == 0, "socketpair for truncated OID SMUX_OPEN");
        if (rc == 0) {
            (void) write(sv[1], trunc_oid, sizeof(trunc_oid));
            OK(smux_process(sv[0]) == -1,
               "smux_open_process rejects truncated OID");
            close(sv[1]);
        }
    }

    {
        /* 1c. Oversized descr string (> SMUXMAXSTRLEN = 1024 bytes) in SMUX_OPEN */
        u_char big_descr[1400];
        u_char *p = big_descr;
        size_t rem = sizeof(big_descr);
        long ver = 0;
        oid peer_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111 };
        char long_descr[1100];

        memset(long_descr, 'D', sizeof(long_descr));
        /* Build inner payload after 4-byte SMUX_OPEN header */
        p = big_descr + 4;
        rem = sizeof(big_descr) - 4;
        p = asn_build_int(p, &rem, ASN_INTEGER, &ver, sizeof(ver));
        p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                            OID_LENGTH(peer_oid));
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) long_descr,
                             sizeof(long_descr));
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) "secret", 6);
        {
            size_t payload_len = (size_t) (p - (big_descr + 4));
            big_descr[0] = SMUX_OPEN;
            big_descr[1] = 0x82;
            big_descr[2] = (u_char) ((payload_len >> 8) & 0xff);
            big_descr[3] = (u_char) (payload_len & 0xff);

            rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
            OK(rc == 0, "socketpair for oversized descr SMUX_OPEN");
            if (rc == 0) {
                (void) write(sv[1], big_descr, payload_len + 4);
                OK(smux_process(sv[0]) == -1,
                   "smux_open_process rejects descr > sizeof(descr) - 1 without overflow");
                close(sv[1]);
            }
        }
    }

    {
        /* 1d. Truncated passwd in SMUX_OPEN */
        u_char trunc_pw[] = {
            SMUX_OPEN, 16,
            ASN_INTEGER, 1, 0,
            ASN_OBJECT_ID, 4, 0x2b, 0x06, 0x01, 0x04,
            ASN_OCTET_STR, 2, 'o', 'k',
            ASN_OCTET_STR, 10, 'x'
        };

        rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        OK(rc == 0, "socketpair for truncated passwd SMUX_OPEN");
        if (rc == 0) {
            (void) write(sv[1], trunc_pw, sizeof(trunc_pw));
            OK(smux_process(sv[0]) == -1,
               "smux_open_process rejects truncated passwd");
            close(sv[1]);
        }
    }

    /*
     * 2. Authenticate a valid peer and exercise smux_rreq_process(),
     *    var_smux_write(), smux_trap_process(), and smux_peer_cleanup()
     */
    rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    OK(rc == 0, "socketpair for authenticated SMUX peer session");
    if (rc == 0) {
        u_char pkt[256];
        u_char *p;
        size_t rem;
        long ver = 0;
        oid peer_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111 };
        oid subtree_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111, 1 };
        u_char rrsp_buf[16];
        ssize_t nread;

        /* 2a. Send valid SMUX_OPEN */
        p = pkt + 2;
        rem = sizeof(pkt) - 2;
        p = asn_build_int(p, &rem, ASN_INTEGER, &ver, sizeof(ver));
        p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                            OID_LENGTH(peer_oid));
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) "testpeer", 8);
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) "secret", 6);
        pkt[0] = SMUX_OPEN;
        pkt[1] = (u_char) (p - (pkt + 2));

        (void) write(sv[1], pkt, (size_t) (p - pkt));
        OK(smux_process(sv[0]) == 0, "valid SMUX_OPEN authenticated peer");

        /* 2b. Malformed SMUX_RREQ: truncated subtree OID */
        {
            u_char bad_rreq_oid[] = {
                SMUX_RREQ, 3,
                ASN_OBJECT_ID, 10, 0x2b
            };
            (void) write(sv[1], bad_rreq_oid, sizeof(bad_rreq_oid));
            OK(smux_process(sv[0]) == 0,
               "smux_rreq_process handles truncated subtree OID without crashing");
            nread = read(sv[1], rrsp_buf, sizeof(rrsp_buf));
            OK(nread >= 3 && rrsp_buf[0] == SMUX_RRSP && rrsp_buf[2] == 0xff,
               "smux_rreq_process sends RRSP(-1) on truncated OID");
            {
                int i, all_ff = nread == 2 + (ssize_t) sizeof(int) &&
                                rrsp_buf[1] == sizeof(int);

                for (i = 2; all_ff && i < nread; i++)
                    all_ff = rrsp_buf[i] == 0xff;
                OK(all_ff, "smux_send_rrsp encodes -1 in all sizeof(int) bytes");
            }
        }

        /* 2c. Malformed SMUX_RREQ: priority < -1 (e.g. -2) */
        {
            long bad_prio = -2;
            long op = SMUX_REGOP_REGISTER_RW;

            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, subtree_oid,
                                OID_LENGTH(subtree_oid));
            p = asn_build_int(p, &rem, ASN_INTEGER, &bad_prio, sizeof(bad_prio));
            p = asn_build_int(p, &rem, ASN_INTEGER, &op, sizeof(op));
            pkt[0] = SMUX_RREQ;
            pkt[1] = (u_char) (p - (pkt + 2));

            (void) write(sv[1], pkt, (size_t) (p - pkt));
            OK(smux_process(sv[0]) == 0,
               "smux_rreq_process handles out-of-range priority (-2)");
            nread = read(sv[1], rrsp_buf, sizeof(rrsp_buf));
            OK(nread >= 3 && rrsp_buf[0] == SMUX_RRSP && rrsp_buf[2] == 0xff,
               "smux_rreq_process sends RRSP(-1) on priority < -1");
        }

        /* 2d. Malformed SMUX_RREQ: invalid operation (99) */
        {
            long prio = 0;
            long bad_op = 99;

            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, subtree_oid,
                                OID_LENGTH(subtree_oid));
            p = asn_build_int(p, &rem, ASN_INTEGER, &prio, sizeof(prio));
            p = asn_build_int(p, &rem, ASN_INTEGER, &bad_op, sizeof(bad_op));
            pkt[0] = SMUX_RREQ;
            pkt[1] = (u_char) (p - (pkt + 2));

            (void) write(sv[1], pkt, (size_t) (p - pkt));
            OK(smux_process(sv[0]) == 0,
               "smux_rreq_process handles invalid operation (99)");
            nread = read(sv[1], rrsp_buf, sizeof(rrsp_buf));
            OK(nread >= 3 && rrsp_buf[0] == SMUX_RRSP && rrsp_buf[2] == 0xff,
               "smux_rreq_process sends RRSP(-1) on invalid operation");
        }

        /* 2e. Valid SMUX_RREQ: register subtree_oid RW at priority 0 */
        {
            long prio = 0;
            long op = SMUX_REGOP_REGISTER_RW;

            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, subtree_oid,
                                OID_LENGTH(subtree_oid));
            p = asn_build_int(p, &rem, ASN_INTEGER, &prio, sizeof(prio));
            p = asn_build_int(p, &rem, ASN_INTEGER, &op, sizeof(op));
            pkt[0] = SMUX_RREQ;
            pkt[1] = (u_char) (p - (pkt + 2));

            (void) write(sv[1], pkt, (size_t) (p - pkt));
            OK(smux_process(sv[0]) == 0,
               "smux_rreq_process registered valid subtree");
            nread = read(sv[1], rrsp_buf, sizeof(rrsp_buf));
            OK(nread >= 3 && rrsp_buf[0] == SMUX_RRSP && rrsp_buf[2] == 0x00,
               "smux_rreq_process sends RRSP(0) on valid registration");
        }

        /*
         * 3. var_smux_write() tests with ActiveRegs populated:
         *    Verify RESERVE1 with var_val == NULL / var_val_len == 0 or a
         *    1-byte buffer and invalid var_val_type does not read var_val[1].
         */
        {
            u_char *one_byte = malloc(1);

            OK(var_smux_write(RESERVE1, NULL, ASN_NULL, 0,
                              subtree_oid, OID_LENGTH(subtree_oid)) ==
               SNMP_ERR_GENERR,
               "var_smux_write(RESERVE1) with NULL var_val returns SNMP_ERR_GENERR without OOB read");

            if (one_byte) {
                one_byte[0] = 0x00;
                OK(var_smux_write(RESERVE1, one_byte, 0xff, 1,
                                  subtree_oid, OID_LENGTH(subtree_oid)) ==
                   SNMP_ERR_GENERR,
                   "var_smux_write(RESERVE1) with 1-byte buffer and invalid type does not read var_val[1]");
                free(one_byte);
            }
        }

        /*
         * 4. smux_trap_process() tests:
         *    4a. Truncated trap header
         *    4b. Trap varbind with ASN_IPADDRESS of length != 4 (length 2)
         *    4c. Trap varbind with inner ASN_OCTET_STR length exceeding varbind container
         */
        {
            u_char trunc_trap[] = {
                SMUX_TRAP, 2,
                ASN_OBJECT_ID, 10
            };
            (void) write(sv[1], trunc_trap, sizeof(trunc_trap));
            OK(smux_process(sv[0]) == 0,
               "smux_trap_process rejects truncated trap header cleanly");
        }

        {
            /* Trap with ASN_IPADDRESS varbind of length 2 (!= 4) */
            long generic = 6, specific = 1;
            u_long ticks = 100;
            u_char ip4[4] = { 127, 0, 0, 1 };
            u_char bad_ip_vb[] = {
                ASN_SEQUENCE | ASN_CONSTRUCTOR, 10,
                ASN_SEQUENCE | ASN_CONSTRUCTOR, 8,
                ASN_OBJECT_ID, 2, 0x2b, 0x06,
                ASN_IPADDRESS, 2, 127, 1
            };

            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                                OID_LENGTH(peer_oid));
            p = asn_build_string(p, &rem, ASN_IPADDRESS, ip4, sizeof(ip4));
            p = asn_build_int(p, &rem, ASN_INTEGER, &generic, sizeof(generic));
            p = asn_build_int(p, &rem, ASN_INTEGER, &specific, sizeof(specific));
            p = asn_build_unsigned_int(p, &rem, ASN_TIMETICKS, &ticks,
                                       sizeof(ticks));
            memcpy(p, bad_ip_vb, sizeof(bad_ip_vb));
            p += sizeof(bad_ip_vb);
            pkt[0] = SMUX_TRAP;
            pkt[1] = (u_char) (p - (pkt + 2));

            (void) write(sv[1], pkt, (size_t) (p - pkt));
            OK(smux_process(sv[0]) == 0,
               "smux_trap_process rejects ASN_IPADDRESS varbind with length != 4");
        }

        {
            /* Trap with varbind whose inner value claims length > container */
            long generic = 6, specific = 1;
            u_long ticks = 100;
            u_char ip4[4] = { 127, 0, 0, 1 };
            u_char bad_len_vb[] = {
                ASN_SEQUENCE | ASN_CONSTRUCTOR, 9,
                ASN_SEQUENCE | ASN_CONSTRUCTOR, 7,
                ASN_OBJECT_ID, 2, 0x2b, 0x06,
                ASN_OCTET_STR, 50, 'A'
            };

            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                                OID_LENGTH(peer_oid));
            p = asn_build_string(p, &rem, ASN_IPADDRESS, ip4, sizeof(ip4));
            p = asn_build_int(p, &rem, ASN_INTEGER, &generic, sizeof(generic));
            p = asn_build_int(p, &rem, ASN_INTEGER, &specific, sizeof(specific));
            p = asn_build_unsigned_int(p, &rem, ASN_TIMETICKS, &ticks,
                                       sizeof(ticks));
            memcpy(p, bad_len_vb, sizeof(bad_len_vb));
            p += sizeof(bad_len_vb);
            pkt[0] = SMUX_TRAP;
            pkt[1] = (u_char) (p - (pkt + 2));

            (void) write(sv[1], pkt, (size_t) (p - pkt));
            OK(smux_process(sv[0]) == 0,
               "smux_trap_process rejects varbind with inner length exceeding container");
        }

        /*
         * 5. With the peer gone, var_smux_write() and var_smux_get() fail
         *    but leave the registration in place: they run inside
         *    smux_handler(), which uses that registration.
         */
        {
            oid instance[MAX_OID_LEN];
            size_t instance_len = OID_LENGTH(subtree_oid) + 1;
            size_t var_len = 0;
            u_char var_type = 0;
            long value = 1;
            netsnmp_subtree *tp;

            memcpy(instance, subtree_oid, sizeof(subtree_oid));
            instance[OID_LENGTH(subtree_oid)] = 0;

            shutdown(sv[1], SHUT_WR);

            OK(var_smux_write(RESERVE1, (u_char *) &value, ASN_INTEGER,
                              sizeof(value), instance,
                              OID_LENGTH(subtree_oid) + 1) == SNMP_ERR_GENERR,
               "var_smux_write(RESERVE1) returns SNMP_ERR_GENERR when the peer has closed");
            tp = netsnmp_subtree_find(instance, OID_LENGTH(subtree_oid) + 1,
                                      NULL, "");
            OK(tp && tp->reginfo && tp->reginfo->handlerName &&
               strcmp(tp->reginfo->handlerName, "smux") == 0,
               "var_smux_write keeps the peer's registration");

            OK(var_smux_get(subtree_oid, OID_LENGTH(subtree_oid), instance,
                            &instance_len, 1, &var_len, &var_type) == NULL,
               "var_smux_get returns NULL when the peer has closed");
            tp = netsnmp_subtree_find(instance, OID_LENGTH(subtree_oid) + 1,
                                      NULL, "");
            OK(tp && tp->reginfo && tp->reginfo->handlerName &&
               strcmp(tp->reginfo->handlerName, "smux") == 0,
               "var_smux_get keeps the peer's registration");
        }

        /*
         * 6. smux_process(sv[0]) on the closed peer triggers
         *    smux_peer_cleanup(sv[0]), verifying ActiveRegs and MIB
         *    registration are cleaned up without leaks.
         */
        OK(smux_process(sv[0]) == -1,
           "smux_process on closed peer triggers smux_peer_cleanup and returns -1");
        {
            oid instance[MAX_OID_LEN];
            netsnmp_subtree *tp;

            memcpy(instance, subtree_oid, sizeof(subtree_oid));
            instance[OID_LENGTH(subtree_oid)] = 0;
            tp = netsnmp_subtree_find(instance, OID_LENGTH(subtree_oid) + 1,
                                      NULL, "");
            OK(!tp || !tp->reginfo || !tp->reginfo->handlerName ||
               strcmp(tp->reginfo->handlerName, "smux") != 0,
               "smux_peer_cleanup removes the peer's registration");
        }
        close(sv[1]);
        close(sv[0]);
    }

    /*
     * 7. A peer that closes after a configuration reload (which forgets
     *    the authenticated peers) still has its registration removed.
     */
    rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    OK(rc == 0, "socketpair for SMUX peer across a reload");
    if (rc == 0) {
        char reload_cfg[] = ".1.3.6.1.4.1.99999.111 secret";
        u_char pkt[256];
        u_char *p;
        size_t rem;
        long ver = 0, prio = 0, op = SMUX_REGOP_REGISTER_RW;
        oid peer_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111 };
        oid subtree_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111, 2 };
        oid instance[] = { 1, 3, 6, 1, 4, 1, 99999, 111, 2, 0 };
        u_char rrsp_buf[16];
        netsnmp_subtree *tp;

        p = pkt + 2;
        rem = sizeof(pkt) - 2;
        p = asn_build_int(p, &rem, ASN_INTEGER, &ver, sizeof(ver));
        p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                            OID_LENGTH(peer_oid));
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) "testpeer", 8);
        p = asn_build_string(p, &rem, ASN_OCTET_STR, (u_char *) "secret", 6);
        pkt[0] = SMUX_OPEN;
        pkt[1] = (u_char) (p - (pkt + 2));
        (void) write(sv[1], pkt, (size_t) (p - pkt));
        OK(smux_process(sv[0]) == 0, "second SMUX peer authenticated");

        p = pkt + 2;
        rem = sizeof(pkt) - 2;
        p = asn_build_objid(p, &rem, ASN_OBJECT_ID, subtree_oid,
                            OID_LENGTH(subtree_oid));
        p = asn_build_int(p, &rem, ASN_INTEGER, &prio, sizeof(prio));
        p = asn_build_int(p, &rem, ASN_INTEGER, &op, sizeof(op));
        pkt[0] = SMUX_RREQ;
        pkt[1] = (u_char) (p - (pkt + 2));
        (void) write(sv[1], pkt, (size_t) (p - pkt));
        OK(smux_process(sv[0]) == 0 &&
           read(sv[1], rrsp_buf, sizeof(rrsp_buf)) >= 3 &&
           rrsp_buf[0] == SMUX_RRSP && rrsp_buf[2] == 0x00,
           "second SMUX peer registered its subtree");

        smux_free_peer_auth();
        smux_parse_peer_auth("smuxpeer", reload_cfg);

        close(sv[1]);
        OK(smux_process(sv[0]) == -1,
           "smux_process on a peer closed after a reload returns -1");
        tp = netsnmp_subtree_find(instance, OID_LENGTH(instance), NULL, "");
        OK(!tp || !tp->reginfo || !tp->reginfo->handlerName ||
           strcmp(tp->reginfo->handlerName, "smux") != 0,
           "smux_process removes the registration of a peer closed after a reload");
    }

    /*
     * 8. Peers that close after a configuration reload do not use up the
     *    SMUXMAXPEERS peers that smux_accept() admits.
     */
    {
        u_char pkt[256];
        u_char *p;
        size_t rem;
        long ver = 0;
        oid peer_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111 };
        int i, cycled = 0;

        for (i = 0; i < SMUXMAXPEERS; i++) {
            char reload_cfg[] = ".1.3.6.1.4.1.99999.111 secret";

            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
                break;
            p = pkt + 2;
            rem = sizeof(pkt) - 2;
            p = asn_build_int(p, &rem, ASN_INTEGER, &ver, sizeof(ver));
            p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                                OID_LENGTH(peer_oid));
            p = asn_build_string(p, &rem, ASN_OCTET_STR,
                                 (u_char *) "testpeer", 8);
            p = asn_build_string(p, &rem, ASN_OCTET_STR,
                                 (u_char *) "secret", 6);
            pkt[0] = SMUX_OPEN;
            pkt[1] = (u_char) (p - (pkt + 2));
            (void) write(sv[1], pkt, (size_t) (p - pkt));
            rc = smux_process(sv[0]);

            smux_free_peer_auth();
            smux_parse_peer_auth("smuxpeer", reload_cfg);

            close(sv[1]);
            if (rc == 0 && smux_process(sv[0]) == -1)
                cycled++;
        }
        OK(cycled == SMUXMAXPEERS,
           "peers authenticated, then closed after a reload");

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && !defined(NETSNMP_NO_LISTEN_SUPPORT)
        {
            netsnmp_transport *listener, *client = NULL;
            struct sockaddr_in sin;
            socklen_t sinlen = sizeof(sin);
            char addr[64];
            NETSNMP_SOCKET fd = NETSNMP_INVALID_SOCKET;

            memset(&sin, 0, sizeof(sin));
            listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
            if (listener) {
                netsnmp_log_handler *logh;
                NETSNMP_SOCKET       no_peer;

                logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK,
                                                   LOG_ERR);
                if (logh) {
                    logh->token = strdup("t111-errno");
                    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                           SNMP_CALLBACK_LOGGING,
                                           _t111_log_clobber_cb, NULL);
                    errno = 0;
                    no_peer = smux_accept(listener->sock);
                    OK(!NETSNMP_IS_VALID_SOCKET(no_peer) &&
                           (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                            || errno == EWOULDBLOCK
#endif
                            ),
                       "smux_accept preserves errno when accept() fails");
                    if (NETSNMP_IS_VALID_SOCKET(no_peer))
                        close(no_peer);
                    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                             SNMP_CALLBACK_LOGGING,
                                             _t111_log_clobber_cb, NULL, 1);
                    netsnmp_disable_this_loghandler(logh);
                    netsnmp_remove_loghandler(logh);
                }
            }
            if (listener &&
                getsockname(listener->sock, (struct sockaddr *) &sin,
                            &sinlen) == 0) {
                snprintf(addr, sizeof(addr), "tcp:127.0.0.1:%d",
                         ntohs(sin.sin_port));
                client = netsnmp_tdomain_transport(addr, 0, "tcp");
            }
            if (client)
                fd = _t111_smux_accept_wait(listener->sock, 1000000);
            OK(NETSNMP_IS_VALID_SOCKET(fd),
               "smux_accept admits a peer after peers closed after reloads");
            if (NETSNMP_IS_VALID_SOCKET(fd))
                close(fd);
            if (client) {
                client->f_close(client);
                netsnmp_transport_free(client);
            }
            if (listener) {
                listener->f_close(listener);
                netsnmp_transport_free(listener);
            }
        }
#endif

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) &&                                  \
    !defined(NETSNMP_NO_LISTEN_SUPPORT)
        {
            /*
             * 4. smux_accept() authentication timeout alarm tracking
             */
            netsnmp_transport *listener = NULL;
            struct sockaddr_in sin;
            socklen_t          sinlen = sizeof(sin);
            char               addr[64];

            snmp_alarm_unregister_all();
            memset(&sin, 0, sizeof(sin));
            listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
            OK(listener != NULL &&
                   getsockname(listener->sock, (struct sockaddr *)&sin,
                               &sinlen) == 0,
               "SMUX auth alarm listener socket");
            if (listener && sin.sin_port != 0) {
                netsnmp_transport *c1, *c2, *c3, *c4;
                NETSNMP_SOCKET     fd1, fd2, fd3, fd4;
                struct snmp_alarm *a;
                unsigned int       id1 = 0, id2 = 0, id3 = 0, id4 = 0;

                snprintf(addr, sizeof(addr), "tcp:127.0.0.1:%d",
                         ntohs(sin.sin_port));

                /* 4a. Authentication cancels the pending auth alarm. */
                c1 = netsnmp_tdomain_transport(addr, 0, "tcp");
                fd1 = c1 ? _t111_smux_accept_wait(listener->sock, 1000000)
                         : NETSNMP_INVALID_SOCKET;
                a = sa_find_next();
                if (a)
                    id1 = a->clientreg;
                if (NETSNMP_IS_VALID_SOCKET(fd1) &&
                    smux_snmp_select_list_add(fd1)) {
                    u_char pkt[64], *p = pkt + 2;
                    size_t rem = sizeof(pkt) - 2;
                    long   ver = 0;
                    oid    peer_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 111 };
                    int    ready1, proc1;

                    p = asn_build_int(p, &rem, ASN_INTEGER, &ver, sizeof(ver));
                    p = asn_build_objid(p, &rem, ASN_OBJECT_ID, peer_oid,
                                        OID_LENGTH(peer_oid));
                    p = asn_build_string(p, &rem, ASN_OCTET_STR,
                                         (u_char *)"testpeer", 8);
                    p = asn_build_string(p, &rem, ASN_OCTET_STR,
                                         (u_char *)"secret", 6);
                    pkt[0] = SMUX_OPEN;
                    pkt[1] = (u_char)(p - (pkt + 2));
                    ready1 = write(c1->sock, pkt, (size_t)(p - pkt)) ==
                                 (ssize_t)(p - pkt) &&
                             _t111_smux_wait_readable(fd1, 1000000) > 0;
                    OK(ready1 && smux_process(fd1) == 0 && id1 != 0 &&
                           sa_find_next() == NULL,
                       "smux_process cancels auth timeout alarm after "
                       "authentication");
                    c1->f_close(c1);
                    netsnmp_transport_free(c1);
                    c1 = NULL;
                    proc1 = _t111_smux_wait_readable(fd1, 1000000) > 0
                                ? smux_process(fd1)
                                : 0;
                    if (proc1 != -1)
                        close(fd1);
                    smux_snmp_select_list_del(fd1);
                } else {
                    if (NETSNMP_IS_VALID_SOCKET(fd1))
                        close(fd1);
                    OK(0, "smux_process cancels auth timeout alarm after "
                          "authentication");
                }
                if (c1) {
                    c1->f_close(c1);
                    netsnmp_transport_free(c1);
                }

                /* 4b. Peer disconnect cancels the pending auth alarm. */
                c2 = netsnmp_tdomain_transport(addr, 0, "tcp");
                fd2 = c2 ? _t111_smux_accept_wait(listener->sock, 1000000)
                         : NETSNMP_INVALID_SOCKET;
                a = sa_find_next();
                if (a)
                    id2 = a->clientreg;
                if (c2) {
                    c2->f_close(c2);
                    netsnmp_transport_free(c2);
                }
                if (NETSNMP_IS_VALID_SOCKET(fd2) &&
                    smux_snmp_select_list_add(fd2)) {
                    int ready2 = _t111_smux_wait_readable(fd2, 1000000) > 0;
                    int proc2 = ready2 ? smux_process(fd2) : 0;
                    int no_alarm2 = (sa_find_next() == NULL);
                    int del2 = smux_snmp_select_list_del(fd2);

                    OK(ready2 && proc2 == -1 && id2 != 0 && no_alarm2 &&
                           del2 == 1,
                       "smux_peer_cleanup cancels auth timeout alarm on "
                       "disconnect");
                    if (proc2 != -1)
                        close(fd2);
                } else {
                    if (NETSNMP_IS_VALID_SOCKET(fd2))
                        close(fd2);
                    OK(0, "smux_peer_cleanup cancels auth timeout alarm on "
                          "disconnect");
                }

                /* 4c. Select-list removal cancels the auth alarm. */
                c4 = netsnmp_tdomain_transport(addr, 0, "tcp");
                fd4 = c4 ? _t111_smux_accept_wait(listener->sock, 1000000)
                         : NETSNMP_INVALID_SOCKET;
                a = sa_find_next();
                if (a)
                    id4 = a->clientreg;
                if (NETSNMP_IS_VALID_SOCKET(fd4) &&
                    smux_snmp_select_list_add(fd4)) {
                    OK(smux_snmp_select_list_del(fd4) == 1 && id4 != 0 &&
                           sa_find_next() == NULL,
                       "smux_snmp_select_list_del cancels auth timeout alarm");
                    close(fd4);
                } else {
                    if (NETSNMP_IS_VALID_SOCKET(fd4))
                        close(fd4);
                    OK(0,
                       "smux_snmp_select_list_del cancels auth timeout alarm");
                }
                if (c4) {
                    c4->f_close(c4);
                    netsnmp_transport_free(c4);
                }

                /* 4d. Firing timeout cleans up unauthenticated peer. */
                c3 = netsnmp_tdomain_transport(addr, 0, "tcp");
                fd3 = c3 ? _t111_smux_accept_wait(listener->sock, 1000000)
                         : NETSNMP_INVALID_SOCKET;
                a = sa_find_next();
                if (a)
                    id3 = a->clientreg;
                if (NETSNMP_IS_VALID_SOCKET(fd3) &&
                    smux_snmp_select_list_add(fd3)) {
                    if (a) {
                        a->t_nextM.tv_sec -= 10;
                        run_alarms();
                        errno = 0;
                        OK(id3 != 0 && sa_find_next() == NULL &&
                               smux_snmp_select_list_get_length() == 0 &&
                               fcntl(fd3, F_GETFD) == -1 && errno == EBADF,
                           "smux_auth_timeout_cb cleans up idle "
                           "unauthenticated peer");
                    } else {
                        smux_snmp_select_list_del(fd3);
                        close(fd3);
                        OK(0, "smux_auth_timeout_cb cleans up idle "
                              "unauthenticated peer");
                    }
                } else {
                    if (NETSNMP_IS_VALID_SOCKET(fd3))
                        close(fd3);
                    OK(0, "smux_auth_timeout_cb cleans up idle "
                          "unauthenticated peer");
                }
                if (c3) {
                    c3->f_close(c3);
                    netsnmp_transport_free(c3);
                }
            }
            if (listener) {
                listener->f_close(listener);
                netsnmp_transport_free(listener);
            }
        }
#endif
    }

    smux_free_peer_auth();
}

snmp_shutdown("snmpd");
shutdown_agent();

SOCK_CLEANUP;
#endif
