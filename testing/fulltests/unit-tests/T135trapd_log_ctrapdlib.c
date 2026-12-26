/* HEADER Testing snmptrapd_log formatting failure NUL-termination and bounds */

#include "snmptrapd_log.h"

{
    netsnmp_pdu *pdu;
    static const oid ent_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 10 };
    static const oid var_oid[] = { 1, 3, 6, 1, 2, 1, 1, 4, 0 };
    char         var_val[] = "hello_trapd_log";
    u_char       fixed_buf[16];
    u_char      *buf = fixed_buf;
    size_t       buf_len, out_len;
    u_char      *abuf = NULL;
    size_t       abuf_len = 0;
    int          rc;

    init_snmp("T135");

    pdu = snmp_pdu_create(SNMP_MSG_TRAP);
    OK(pdu != NULL, "created test SNMPv1 trap PDU");
    if (pdu) {
        pdu->enterprise = snmp_duplicate_objid(ent_oid, OID_LENGTH(ent_oid));
        pdu->enterprise_length = OID_LENGTH(ent_oid);
        pdu->trap_type = SNMP_TRAP_ENTERPRISESPECIFIC;
        pdu->specific_type = 42;
        pdu->time = 12345;
        pdu->agent_addr[0] = 127;
        pdu->agent_addr[1] = 0;
        pdu->agent_addr[2] = 0;
        pdu->agent_addr[3] = 1;
        snmp_pdu_add_variable(pdu, var_oid, OID_LENGTH(var_oid), ASN_OCTET_STR,
                              var_val, strlen(var_val));

        /* 1. NULL format_str fails cleanly and NUL-terminates at out_len */
        memset(fixed_buf, 'X', sizeof(fixed_buf));
        buf = fixed_buf;
        buf_len = sizeof(fixed_buf);
        out_len = 5;
        rc = realloc_format_trap(&buf, &buf_len, &out_len, 0, NULL, pdu, NULL);
        OK(rc == 0 && fixed_buf[5] == '\0',
           "realloc_format_trap with NULL format_str NUL-terminates at out_len");

        /* 2. allow_realloc == 0 overflow inside varbind NUL-terminates */
        memset(fixed_buf, 'X', sizeof(fixed_buf));
        buf = fixed_buf;
        buf_len = 8;
        out_len = 0;
        rc = realloc_format_trap(&buf, &buf_len, &out_len, 0, "%v\n", pdu,
                                 NULL);
        OK(rc == 0 && buf == fixed_buf &&
           memchr(fixed_buf, '\0', buf_len) != NULL,
           "realloc_format_trap truncates and NUL-terminates when allow_realloc=0");

        /* 3. allow_realloc == 0 overflow at trailing NUL still terminates */
        memset(fixed_buf, 'X', sizeof(fixed_buf));
        buf = fixed_buf;
        buf_len = 3;
        out_len = 0;
        rc = realloc_format_trap(&buf, &buf_len, &out_len, 0, "abc", pdu, NULL);
        OK(rc == 0 && buf == fixed_buf && fixed_buf[2] == '\0',
           "realloc_format_trap NUL-terminates on exact trailing NUL overflow");

        /* 4. realloc_format_plain_trap allow_realloc == 0 NUL-terminates */
        memset(fixed_buf, 'X', sizeof(fixed_buf));
        buf = fixed_buf;
        buf_len = 12;
        out_len = 0;
        rc = realloc_format_plain_trap(&buf, &buf_len, &out_len, 0, pdu, NULL);
        OK(rc == 0 && buf == fixed_buf &&
           memchr(fixed_buf, '\0', buf_len) != NULL,
           "realloc_format_plain_trap NUL-terminates when allow_realloc=0");

        /* 5. Empty pdu->enterprise_length handles enterprise-specific trap safely */
        free(pdu->enterprise);
        pdu->enterprise = NULL;
        pdu->enterprise_length = 0;
        out_len = 0;
        abuf = NULL;
        abuf_len = 0;
        rc = realloc_format_plain_trap(&abuf, &abuf_len, &out_len, 1, pdu, NULL);
        OK(rc == 1 && abuf != NULL && abuf[out_len] == '\0' &&
           strstr((char *)abuf, "Enterprise Specific Trap (") != NULL &&
           strstr((char *)abuf, "42)") != NULL &&
           strstr((char *)abuf, "hello_trapd_log") != NULL,
           "realloc_format_plain_trap handles empty enterprise OID safely");
        free(abuf);

        out_len = 0;
        abuf = NULL;
        abuf_len = 0;
        rc = realloc_format_trap(&abuf, &abuf_len, &out_len, 1, "%q\n", pdu,
                                 NULL);
        OK(rc == 1 && abuf != NULL && abuf[out_len] == '\0' &&
           strstr((char *)abuf, "42") != NULL,
           "realloc_format_trap %q handles empty enterprise OID safely");
        free(abuf);

        snmp_free_pdu(pdu);
    }

    snmp_shutdown("T135");
}
