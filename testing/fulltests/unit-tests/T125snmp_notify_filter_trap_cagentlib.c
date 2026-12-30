/* HEADER Testing snmpNotifyTable notification filtering */

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE) || \
    !defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE) || \
    !defined(USING_SNMP_NOTIFICATION_MIB_SNMPNOTIFYFILTERTABLE_SNMPNOTIFYFILTERTABLE_DATA_STORAGE_MODULE) || \
    !defined(USING_TARGET_SNMPTARGETADDRENTRY_DATA_MODULE) || \
    !defined(USING_TARGET_SNMPTARGETPARAMSENTRY_DATA_MODULE) || \
    !defined(USING_TARGET_TARGET_MODULE) || \
    !defined(NETSNMP_TRANSPORT_UDP_DOMAIN) || \
    defined(NETSNMP_DISABLE_SNMPV2C)
printf("1..0 # skip snmpNotifyTable filter notification dependencies not compiled\n");
__did_plan = 1;
return 0;
#else
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_SYS_SELECT_H
#include <sys/select.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/library/vacm.h>
#include "notification/snmpNotifyTable_data.h"
#include "notification/snmpNotifyFilterProfileTable_data.h"
#include "snmp-notification-mib/snmpNotifyFilterTable/snmpNotifyFilterTable_data_storage.h"
#include "target/snmpTargetAddrEntry_data.h"
#include "target/snmpTargetParamsEntry_data.h"

extern int      send_notifications(int major, int minor,
                                   void *serverarg, void *clientarg);

#define DRAIN_CHECK_UDP(fd, expect_pkt, got_out) do {                   \
    struct timeval _tv;                                                 \
    fd_set         _rfds;                                               \
    u_char         _pkt[1024];                                          \
    (got_out) = 0;                                                      \
    for (;;) {                                                          \
        FD_ZERO(&_rfds);                                                \
        FD_SET((fd), &_rfds);                                           \
        _tv.tv_sec = 0;                                                 \
        _tv.tv_usec = ((expect_pkt) && !(got_out)) ? 50000 : 1000;      \
        if (select((fd) + 1, &_rfds, NULL, NULL, &_tv) <= 0)            \
            break;                                                      \
        if (recv((fd), (char *)_pkt, sizeof(_pkt), 0) <= 0)             \
            break;                                                      \
        (got_out)++;                                                    \
        if (!(expect_pkt))                                              \
            break;                                                      \
    }                                                                   \
} while (0)

{
    static const oid sys_uptime_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    static const oid snmp_trap_oid[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static const oid allowed_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 10 };
    static const oid denied_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 11 };
    static const oid v1_allowed_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 0, 10 };
#ifndef NETSNMP_DISABLE_SNMPV1
    static const oid sys_contact_oid[] = { 1, 3, 6, 1, 2, 1, 1, 4, 0 };
    static const oid v1_ent[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2 };
#endif

    int                                      fd, got;
    struct sockaddr_in                       sin;
    socklen_t                                slen = sizeof(sin);
    unsigned short                           port;
    u_char                                   taddr[6];
    u_long                                   uptime = 12345;
    struct targetAddrTable_struct           *addr;
    struct targetParamTable_struct          *param;
    struct snmpNotifyTable_data             *notify;
    struct snmpNotifyFilterProfileTable_data *profile;
    netsnmp_pdu                             *pdu;
    netsnmp_variable_list                   *vb;

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("snmpd");
    init_snmp("snmpd");
    init_snmpNotifyTable_data();
    init_snmpNotifyFilterProfileTable_data();
    init_snmpNotifyFilterTable_data_storage();
    init_snmpTargetAddrEntry_data();
    init_snmpTargetParamsEntry_data();

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    OK(fd >= 0, "created UDP receiver socket");
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    OK(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0,
       "bound UDP loopback receiver socket");
    OK(getsockname(fd, (struct sockaddr *)&sin, &slen) == 0,
       "queried ephemeral UDP port");
    port = ntohs(sin.sin_port);
    taddr[0] = 127;
    taddr[1] = 0;
    taddr[2] = 0;
    taddr[3] = 1;
    taddr[4] = (port >> 8) & 0xff;
    taddr[5] = port & 0xff;

    /* Shared notify filter profile allowing allowed_oid and v1_allowed_oid */
    OK(snmpNotifyFilter_storage_add((const u_char *)"prof1", 5,
                                    allowed_oid, OID_LENGTH(allowed_oid),
                                    NULL, 0,
                                    SNMPNOTIFYFILTERTYPE_INCLUDED) != NULL,
       "added v2c include filter");
    OK(snmpNotifyFilter_storage_add((const u_char *)"prof1", 5,
                                    v1_allowed_oid, OID_LENGTH(v1_allowed_oid),
                                    NULL, 0,
                                    SNMPNOTIFYFILTERTYPE_INCLUDED) != NULL,
       "added v1 include filter");

    notify = SNMP_MALLOC_STRUCT(snmpNotifyTable_data);
    notify->snmpNotifyName = strdup("n_all");
    notify->snmpNotifyNameLen = 5;
    notify->snmpNotifyTag = strdup("t_all");
    notify->snmpNotifyTagLen = 5;
    notify->snmpNotifyType = SNMPNOTIFYTYPE_TRAP;
    notify->snmpNotifyStorageType = ST_READONLY;
    notify->snmpNotifyRowStatus = RS_ACTIVE;
    OK(snmpNotifyTable_add(notify) == SNMPERR_SUCCESS, "added notify entry");

    /* SNMPv2c target + filter profile */
    param = snmpTargetParamTable_create();
    param->paramNameData = strdup("p2");
    param->paramNameLen = 2;
    param->mpModel = SNMP_VERSION_2c;
    param->secModel = SNMP_SEC_MODEL_SNMPv2c;
    param->secNameData = strdup("public");
    param->secNameLen = 6;
    param->secLevel = SNMP_SEC_LEVEL_NOAUTH;
    param->storageType = ST_READONLY;
    param->rowStatus = RS_ACTIVE;
    snmpTargetParamTable_add(param);

    addr = snmpTargetAddrTable_create();
    addr->nameData = strdup("a2");
    addr->nameLen = 2;
    memcpy(addr->tDomain, netsnmpUDPDomain,
           netsnmpUDPDomain_len * sizeof(oid));
    addr->tDomainLen = netsnmpUDPDomain_len;
    addr->tAddress = netsnmp_memdup(taddr, sizeof(taddr));
    addr->tAddressLen = sizeof(taddr);
    free(addr->tagListData);
    addr->tagListData = strdup("t_all");
    addr->tagListLen = 5;
    addr->paramsData = strdup("p2");
    addr->paramsLen = 2;
    addr->storageType = ST_READONLY;
    addr->rowStatus = RS_ACTIVE;
    snmpTargetAddrTable_add(addr);

    profile = snmpNotifyFilterProfileTable_create("p2", 2, "prof1", 5);
    profile->snmpNotifyFilterProfileStorType = ST_READONLY;
    profile->snmpNotifyFilterProfileRowStatus = RS_ACTIVE;
    OK(snmpNotifyFilterProfileTable_add(profile) == SNMPERR_SUCCESS,
       "added v2c filter profile");

#ifndef NETSNMP_DISABLE_SNMPV1
    /* SNMPv1 target + filter profile */
    param = snmpTargetParamTable_create();
    param->paramNameData = strdup("p1");
    param->paramNameLen = 2;
    param->mpModel = SNMP_VERSION_1;
    param->secModel = SNMP_SEC_MODEL_SNMPv1;
    param->secNameData = strdup("public");
    param->secNameLen = 6;
    param->secLevel = SNMP_SEC_LEVEL_NOAUTH;
    param->storageType = ST_READONLY;
    param->rowStatus = RS_ACTIVE;
    snmpTargetParamTable_add(param);

    addr = snmpTargetAddrTable_create();
    addr->nameData = strdup("a1");
    addr->nameLen = 2;
    memcpy(addr->tDomain, netsnmpUDPDomain,
           netsnmpUDPDomain_len * sizeof(oid));
    addr->tDomainLen = netsnmpUDPDomain_len;
    addr->tAddress = netsnmp_memdup(taddr, sizeof(taddr));
    addr->tAddressLen = sizeof(taddr);
    free(addr->tagListData);
    addr->tagListData = strdup("t_all");
    addr->tagListLen = 5;
    addr->paramsData = strdup("p1");
    addr->paramsLen = 2;
    addr->storageType = ST_READONLY;
    addr->rowStatus = RS_ACTIVE;
    snmpTargetAddrTable_add(addr);

    profile = snmpNotifyFilterProfileTable_create("p1", 2, "prof1", 5);
    profile->snmpNotifyFilterProfileStorType = ST_READONLY;
    profile->snmpNotifyFilterProfileRowStatus = RS_ACTIVE;
    OK(snmpNotifyFilterProfileTable_add(profile) == SNMPERR_SUCCESS,
       "added v1 filter profile");
#endif

    /* 1. Included v2c notification passes filter */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, allowed_oid, sizeof(allowed_oid));
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 1, got);
    OK(got == 1, "included v2c notification passes filter");
    snmp_free_pdu(pdu);

    /* 2. Excluded v2c notification is filtered */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, denied_oid, sizeof(denied_oid));
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 0, got);
    OK(got == 0, "excluded v2c notification is filtered");
    snmp_free_pdu(pdu);

    /* 3. Non-OID snmpTrapOID.0 is filtered safely */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                          ASN_TIMETICKS, &uptime, sizeof(uptime));
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OCTET_STR, "bad", 3);
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 0, got);
    OK(got == 0, "non-OID snmpTrapOID.0 is filtered without crash");
    snmp_free_pdu(pdu);

    /* 4. ASN_OBJECT_ID snmpTrapOID.0 with NULL val.objid is filtered safely */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
    vb = snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                               ASN_OBJECT_ID, NULL, 0);
    if (vb) {
        vb->val.objid = NULL;
        vb->val_len = sizeof(allowed_oid);
    }
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 0, got);
    OK(got == 0,
       "NULL val.objid snmpTrapOID.0 is filtered without NULL dereference");
    snmp_free_pdu(pdu);

#ifndef NETSNMP_DISABLE_SNMPV1
    /*
     * 5. SNMPv1 trap with allowed v1 trap OID and payload varbinds (including
     *    spoofed denied snmpTrapOID.0) uses v1 header trap OID and passes.
     */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP);
    pdu->enterprise = (oid *) netsnmp_memdup(v1_ent, sizeof(v1_ent));
    pdu->enterprise_length = OID_LENGTH(v1_ent);
    pdu->trap_type = SNMP_TRAP_ENTERPRISESPECIFIC;
    pdu->specific_type = 10;
    pdu->time = uptime;
    snmp_pdu_add_variable(pdu, sys_contact_oid, OID_LENGTH(sys_contact_oid),
                          ASN_OCTET_STR, "ok", 2);
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, denied_oid, sizeof(denied_oid));
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP1,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 1, got);
    OK(got == 1,
       "SNMPv1 trap with payload varbinds uses v1 trap OID and passes");
    snmp_free_pdu(pdu);

    /*
     * 6. SNMPv1 trap with disallowed v1 trap OID carrying spoofed allowed
     *    snmpTrapOID.0 varbind must still be filtered.
     */
    pdu = snmp_pdu_create(SNMP_MSG_TRAP);
    pdu->enterprise = (oid *) netsnmp_memdup(v1_ent, sizeof(v1_ent));
    pdu->enterprise_length = OID_LENGTH(v1_ent);
    pdu->trap_type = SNMP_TRAP_ENTERPRISESPECIFIC;
    pdu->specific_type = 11;
    pdu->time = uptime;
    snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                          ASN_OBJECT_ID, allowed_oid, sizeof(allowed_oid));
    send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP1,
                       pdu, NULL);
    DRAIN_CHECK_UDP(fd, 0, got);
    OK(got == 0,
       "SNMPv1 trap with spoofed allowed snmpTrapOID.0 varbind is filtered");
    snmp_free_pdu(pdu);
#endif

    /*
     * 7. Two active targets sharing tag "t_all" with distinct filter profiles
     *    ("prof1" allows allowed_oid, "prof_deny" allows denied_oid):
     *    send_notifications() must evaluate each target's own profile.
     */
    {
        int                fd2, got2;
        struct sockaddr_in sin2;
        socklen_t          slen2 = sizeof(sin2);
        unsigned short     port2;
        u_char             taddr2[6];

        fd2 = socket(AF_INET, SOCK_DGRAM, 0);
        OK(fd2 >= 0, "created second UDP receiver socket");
        memset(&sin2, 0, sizeof(sin2));
        sin2.sin_family = AF_INET;
        sin2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        OK(bind(fd2, (struct sockaddr *)&sin2, sizeof(sin2)) == 0,
           "bound second UDP loopback receiver socket");
        OK(getsockname(fd2, (struct sockaddr *)&sin2, &slen2) == 0,
           "queried second ephemeral UDP port");
        port2 = ntohs(sin2.sin_port);
        taddr2[0] = 127;
        taddr2[1] = 0;
        taddr2[2] = 0;
        taddr2[3] = 1;
        taddr2[4] = (port2 >> 8) & 0xff;
        taddr2[5] = port2 & 0xff;

        OK(snmpNotifyFilter_storage_add((const u_char *)"prof_deny", 9,
                                        denied_oid, OID_LENGTH(denied_oid),
                                        NULL, 0,
                                        SNMPNOTIFYFILTERTYPE_INCLUDED) != NULL,
           "added second target include filter");

        param = snmpTargetParamTable_create();
        param->paramNameData = strdup("p3");
        param->paramNameLen = 2;
        param->mpModel = SNMP_VERSION_2c;
        param->secModel = SNMP_SEC_MODEL_SNMPv2c;
        param->secNameData = strdup("public");
        param->secNameLen = 6;
        param->secLevel = SNMP_SEC_LEVEL_NOAUTH;
        param->storageType = ST_READONLY;
        param->rowStatus = RS_ACTIVE;
        snmpTargetParamTable_add(param);

        addr = snmpTargetAddrTable_create();
        addr->nameData = strdup("a3");
        addr->nameLen = 2;
        memcpy(addr->tDomain, netsnmpUDPDomain,
               netsnmpUDPDomain_len * sizeof(oid));
        addr->tDomainLen = netsnmpUDPDomain_len;
        addr->tAddress = netsnmp_memdup(taddr2, sizeof(taddr2));
        addr->tAddressLen = sizeof(taddr2);
        free(addr->tagListData);
        addr->tagListData = strdup("t_all");
        addr->tagListLen = 5;
        addr->paramsData = strdup("p3");
        addr->paramsLen = 2;
        addr->storageType = ST_READONLY;
        addr->rowStatus = RS_ACTIVE;
        snmpTargetAddrTable_add(addr);

        profile = snmpNotifyFilterProfileTable_create("p3", 2, "prof_deny", 9);
        profile->snmpNotifyFilterProfileStorType = ST_READONLY;
        profile->snmpNotifyFilterProfileRowStatus = RS_ACTIVE;
        OK(snmpNotifyFilterProfileTable_add(profile) == SNMPERR_SUCCESS,
           "added second target filter profile");

        pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
        snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                              ASN_TIMETICKS, &uptime, sizeof(uptime));
        snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                              ASN_OBJECT_ID, allowed_oid, sizeof(allowed_oid));
        send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                           pdu, NULL);
        DRAIN_CHECK_UDP(fd, 1, got);
        DRAIN_CHECK_UDP(fd2, 0, got2);
        OK(got == 1 && got2 == 0,
           "shared-tag allowed_oid reaches only matching filter profile");
        snmp_free_pdu(pdu);

        pdu = snmp_pdu_create(SNMP_MSG_TRAP2);
        snmp_pdu_add_variable(pdu, sys_uptime_oid, OID_LENGTH(sys_uptime_oid),
                              ASN_TIMETICKS, &uptime, sizeof(uptime));
        snmp_pdu_add_variable(pdu, snmp_trap_oid, OID_LENGTH(snmp_trap_oid),
                              ASN_OBJECT_ID, denied_oid, sizeof(denied_oid));
        send_notifications(SNMP_CALLBACK_APPLICATION, SNMPD_CALLBACK_SEND_TRAP2,
                           pdu, NULL);
        DRAIN_CHECK_UDP(fd, 0, got);
        DRAIN_CHECK_UDP(fd2, 1, got2);
        OK(got == 0 && got2 == 1,
           "shared-tag denied_oid reaches only complementary filter profile");
        snmp_free_pdu(pdu);
        close(fd2);
    }

#undef DRAIN_CHECK_UDP

    close(fd);
    shutdown_snmpNotifyTable_data();
    shutdown_snmpNotifyFilterProfileTable_data();
    shutdown_snmpNotifyFilterTable_data_storage();
    shutdown_snmpTargetAddrEntry_data();
    shutdown_snmpTargetParamsEntry_data();
    snmp_shutdown("snmpd");
    shutdown_agent();
    SOCK_CLEANUP;
}
#endif
