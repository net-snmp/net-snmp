/* HEADER Testing that agentx_parse() accepts AgentX PDUs larger than 64 KB */

#ifndef USING_AGENTX_PROTOCOL_MODULE
printf("1..0 # skip AgentX not enabled\n");
__did_plan = 1;
return 0;
#elif defined(WIN32)
printf("1..0 # skip alarm() not available\n");
__did_plan = 1;
return 0;
#else
{
    /*
     * An AgentX GET PDU with (1) search ranges that consist of a long OID and
     * (2) as many minimal search ranges that parsing would take a very long
     * time if the time needed to add a varbind depended on the number of
     * varbinds.
     */
    enum { HDR_LEN = 20 };
    static const struct {
        unsigned int count;     /* number of search ranges */
        unsigned int subids;    /* number of sub-identifiers in each OID */
    } tests[] = { { 600, 34 }, { 400000, 1 } };
    unsigned int i, j, k;

    /* Terminate this test if parsing takes too long. */
    alarm(60);
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        const size_t range_len = 4 + 4 * tests[i].subids + 4;
        const size_t payload = tests[i].count * range_len;
        u_char *pkt = calloc(1, HDR_LEN + payload), *p = pkt + HDR_LEN;
        netsnmp_pdu *pdu = calloc(1, sizeof(*pdu));
        netsnmp_session session = { .version = AGENTX_VERSION_1 };
        netsnmp_variable_list *v;
        unsigned int parsed = 0, in_order = 0;

        if (pkt == NULL || pdu == NULL) {
            OK(0, "out of memory");
            free(pkt);
            free(pdu);
            break;
        }
        pkt[0] = 1;             /* AgentX version */
        pkt[1] = AGENTX_MSG_GET;
        pkt[2] = AGENTX_FLAGS_NETWORK_BYTE_ORDER;
        pkt[16] = payload >> 24;
        pkt[17] = payload >> 16;
        pkt[18] = payload >> 8;
        pkt[19] = payload;
        for (j = 0; j < tests[i].count; j++) {
            *p = tests[i].subids;
            p += 4;
            for (k = 0; k < tests[i].subids; k++, p += 4)
                p[3] = 1;
            /* Use the last sub-identifier to verify the varbind order. */
            p[-3] = j >> 16;
            p[-2] = j >> 8;
            p[-1] = j;
            p += 4;             /* null end OID */
        }

        OKF(agentx_parse(&session, pdu, pkt, HDR_LEN + payload) ==
            SNMP_ERR_NOERROR,
            ("parse a %lu byte PDU", (unsigned long)(HDR_LEN + payload)));
        for (v = pdu->variables; v; v = v->next_variable, parsed++)
            if (v->name_length == tests[i].subids &&
                v->name[v->name_length - 1] == parsed)
                in_order++;
        OKF(parsed == tests[i].count && in_order == parsed,
            ("%u out of %u search ranges parsed in order", in_order,
             tests[i].count));
        snmp_free_pdu(pdu);
        free(pkt);
    }
    alarm(0);
}
#endif
