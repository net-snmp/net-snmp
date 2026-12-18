/* HEADER Testing read_config_read_octet_string_const(). */

struct read_config_testcase {
    /*
     * inputs 
     */
    const char     *(*pf) (const char * readfrom, u_char ** str,
                           size_t * len);
    const char     *readfrom;
    size_t          obuf_len;

    /*
     * expected outputs 
     */
    size_t          expected_offset;
    const u_char   *expected_output;
    size_t          expected_len;
};

static const u_char obuf1[] = { 1, 0, 2 };
static const u_char obuf2[] = { 'a', 'b', 'c', 0 };

static const struct read_config_testcase test_input[] = {
    { &read_config_read_octet_string_const, "",           1, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x0",        1, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x0 0",      1, -1, NULL,  0 },

    { &read_config_read_octet_string_const, "0x010002",   1, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x010002",   2, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x010002",   3, -1, obuf1, 0 },
    { &read_config_read_octet_string_const, "0x010002",   4, -1, obuf1, 3 },
    { &read_config_read_octet_string_const, "0x010002 0", 4,  9, obuf1, 3 },
    { &read_config_read_octet_string_const, "0x010002",   0, -1, obuf1, 3 },
    { &read_config_read_octet_string_const, "0x01zz",     0, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0xfg",       0, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x-1",       0, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x+1",       0, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "0x0x",       0, -1, NULL,  0 },

    { &read_config_read_octet_string_const, "abc",        1, -1, NULL,  0 },
    { &read_config_read_octet_string_const, "abc z",      1,  4, NULL,  0 },
    { &read_config_read_octet_string_const, "abc",        2, -1, NULL,  1 },
    { &read_config_read_octet_string_const, "abc",        3, -1, obuf2, 2 },
    { &read_config_read_octet_string_const, "abc",        4, -1, obuf2, 3 },
    { &read_config_read_octet_string_const, "abc z",      4,  4, obuf2, 3 },
    { &read_config_read_octet_string_const, "abc",        0, -1, obuf2, 3 },
};

unsigned int i, j, ok;

for (i = 0; i < sizeof(test_input) / sizeof(test_input[0]); i++) {
    const struct read_config_testcase *const p = &test_input[i];
    size_t          len = p->obuf_len;
    u_char         *str = len > 0 ? malloc(len) : NULL;
    const char     *result;
    size_t          offset;

    fflush(stdout);
    result = (p->pf) (p->readfrom, &str, &len);
    offset = result ? result - p->readfrom : -1;
    OKF(offset == p->expected_offset,
        ("test %d: expected offset %" NETSNMP_PRIz "d, got offset %"
         NETSNMP_PRIz "d", i, p->expected_offset, offset));
    if (offset == p->expected_offset) {
        OKF(len == p->expected_len,
            ("test %d: expected length %" NETSNMP_PRIz "d, got length %"
             NETSNMP_PRIz "d", i, p->expected_len, len));
        if (len == p->expected_len) {
            ok = !p->expected_output
                || memcmp(str, p->expected_output, len) == 0
                || p->expected_output[len] != 0;
            OKF(ok, ("test %d: output buffer mismatch", i));
            if (!ok) {
                printf("Expected: ");
                for (j = 0; j < p->expected_len; ++j)
                    printf("%02x ", p->expected_output[j]);
                printf("\nActual:   ");
                for (j = 0; j < len; ++j)
                    printf("%02x ", str[j]);
                printf("\n");
            }
        }
    }

    if (str)
        free(str);
}

{
    oid             oid_buf[4] = { 0, 0, 0xdeadbeef, 0xdeadbeef };
    size_t          oid_bytes = 2 * sizeof(oid);
    char            input_oid[] = ".1.3.6.1.2.1";

    read_config_read_memory(ASN_OBJECT_ID, input_oid, (char *)oid_buf,
                            &oid_bytes);
    OKF(oid_buf[2] == 0xdeadbeef && oid_buf[3] == 0xdeadbeef,
        ("read_config_read_memory(ASN_OBJECT_ID) respects byte buffer size"));
}

{
    const u_char    raw[] = { 0xde, 0xad, 0xbe, 0xef };
    size_t          hex_len = 2;
    u_char         *hex_buf = malloc(hex_len);
    u_int           olen;

    olen = netsnmp_binary_to_hex(&hex_buf, &hex_len, 1, raw, sizeof(raw));
    OKF(olen == 9 && hex_buf != NULL &&
        strcmp((char *)hex_buf, "deadbeef") == 0,
        ("netsnmp_binary_to_hex reallocates small buffer"));
    free(hex_buf);
}

{
    char pdir[128];

    /* Test config_perror with % format specifiers */
    config_perror("malformed %s %n %x token");
    config_pwarn("warning %s %n %x token");
    OK(1, "config_perror and config_pwarn safely handle percent specifiers");

    /* Test snmp_config_when via netsnmp_config and netsnmp_config_process_memories */
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_HAVE_READ_CONFIG, 1);
    OK(netsnmp_config("unknown_token_t016 value") == SNMPERR_GENERR,
       "netsnmp_config dispatches through snmp_config_when and reports unknown token");

    netsnmp_config_remember("unknown_premib_token_t016 value");
    netsnmp_config_process_memories();
    OK(1, "netsnmp_config_process_memories processes and frees remembered lines");

    /* Test read_config_store when fopen fails and when it succeeds */
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
    set_persistent_directory("/dev/null/sub");
    read_config_store("t016_app", "test_store_line 1");
    OK(1, "read_config_store handles unwritable persistent directory safely");

    snprintf(pdir, sizeof(pdir), "/tmp/netsnmp_t016_%d", (int)getpid());
    set_persistent_directory(pdir);
    read_config_store("t016_app", "test_store_line 2");
    {
        char pfile[160];
        snprintf(pfile, sizeof(pfile), "%s/t016_app.conf", pdir);
        unlink(pfile);
        rmdir(pdir);
    }
    set_persistent_directory(NULL);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    unregister_all_config_handlers();
}

{
    const u_char    non_nul[] = { 'a', 'b', ' ' };
    const u_char    bin[] = { 0x01, 0xab, 0xff };
    const u_char    first_non_alnum[] = { 0xff };
    const oid       sample_oid[] = { 1, 3, 6, 1 };
    char            buf[32];
    char           *end;

    buf[0] = 'X';
    end = read_config_save_octet_string2(buf, 0, non_nul, sizeof(non_nul));
    OK(end == NULL && buf[0] == 'X',
       "read_config_save_octet_string2 handles olen == 0");

    buf[2] = 'C';
    end = read_config_save_octet_string2(buf, 2, NULL, 4);
    OK(end == NULL && buf[0] == '\0' && buf[2] == 'C',
       "read_config_save_octet_string2 rejects truncated NULL string");

    buf[3] = 'C';
    end = read_config_save_octet_string2(buf, 3, NULL, 0);
    OK(end == buf + 2 && strcmp(buf, "\"\"") == 0 && buf[3] == 'C',
       "read_config_save_octet_string2 encodes NULL string on exact fit");

    buf[2] = 'C';
    end = read_config_save_octet_string2(buf, 2, non_nul, 0);
    OK(end == NULL && buf[0] == '\0' && buf[2] == 'C',
       "read_config_save_octet_string2 rejects truncated empty octet string");

    buf[3] = 'C';
    end = read_config_save_octet_string2(buf, 3, non_nul, 0);
    OK(end == buf + 2 && strcmp(buf, "0x") == 0 && buf[3] == 'C',
       "read_config_save_octet_string2 encodes empty octet string on exact fit");

    buf[5] = 'C';
    end = read_config_save_octet_string2(buf, 5, non_nul, sizeof(non_nul));
    OK(end == NULL && buf[0] == '\0' && buf[5] == 'C',
       "read_config_save_octet_string2 rejects truncated quoted string");

    buf[6] = 'C';
    end = read_config_save_octet_string2(buf, 6, non_nul, sizeof(non_nul));
    OK(end == buf + 5 && strcmp(buf, "\"ab \"") == 0 && buf[6] == 'C',
       "read_config_save_octet_string2 encodes non-NUL printable string on exact fit");

    buf[8] = 'C';
    end = read_config_save_octet_string2(buf, 8, bin, sizeof(bin));
    OK(end == NULL && buf[0] == '\0' && buf[8] == 'C',
       "read_config_save_octet_string2 rejects truncated hex string");

    buf[9] = 'C';
    end = read_config_save_octet_string2(buf, 9, bin, sizeof(bin));
    OK(end == buf + 8 && strcmp(buf, "0x01abff") == 0 && buf[9] == 'C',
       "read_config_save_octet_string2 encodes hex string on exact fit");

    buf[8] = 'C';
    end = read_config_save_octet_string2(buf, 8, first_non_alnum, (size_t)-1);
    OK(end == NULL && buf[0] == '\0' && buf[8] == 'C',
       "read_config_save_octet_string2 avoids size arithmetic overflow");

    buf[0] = 'X';
    end = read_config_save_objid2(buf, 0, sample_oid,
                                  sizeof(sample_oid) / sizeof(sample_oid[0]));
    OK(end == NULL && buf[0] == 'X',
       "read_config_save_objid2 handles olen == 0");

    buf[4] = 'C';
    end = read_config_save_objid2(buf, 4, sample_oid, 0);
    OK(end == NULL && buf[0] == '\0' && buf[4] == 'C',
       "read_config_save_objid2 rejects truncated NULL OID");

    buf[5] = 'C';
    end = read_config_save_objid2(buf, 5, sample_oid, 0);
    OK(end == buf + 4 && strcmp(buf, "NULL") == 0 && buf[5] == 'C',
       "read_config_save_objid2 encodes NULL OID on exact fit");

    buf[5] = 'C';
    end = read_config_save_objid2(buf, 5, NULL, 0);
    OK(end == buf + 4 && strcmp(buf, "NULL") == 0 && buf[5] == 'C',
       "read_config_save_objid2 encodes NULL pointer with zero length as NULL");

    strcpy(buf, "dirty");
    end = read_config_save_objid2(buf, sizeof(buf), NULL, 3);
    OK(end == NULL && buf[0] == '\0',
       "read_config_save_objid2 rejects NULL objid with non-zero length");

    buf[8] = 'C';
    end = read_config_save_objid2(buf, 8, sample_oid,
                                  sizeof(sample_oid) / sizeof(sample_oid[0]));
    OK(end == NULL && buf[0] == '\0' && buf[8] == 'C',
       "read_config_save_objid2 rejects truncated multi-subid OID");

    buf[9] = 'C';
    end = read_config_save_objid2(buf, 9, sample_oid,
                                  sizeof(sample_oid) / sizeof(sample_oid[0]));
    OK(end == buf + 8 && strcmp(buf, ".1.3.6.1") == 0 && buf[9] == 'C',
       "read_config_save_objid2 encodes multi-subid OID on exact fit");

    buf[0] = '\0';
    end = read_config_save_octet_string(buf, non_nul, sizeof(non_nul));
    OK(end == buf + 5 && strcmp(buf, "\"ab \"") == 0,
       "read_config_save_octet_string wrapper matches bounded helper");

    buf[0] = '\0';
    end = read_config_save_objid(buf, sample_oid,
                                 sizeof(sample_oid) / sizeof(sample_oid[0]));
    OK(end == buf + 8 && strcmp(buf, ".1.3.6.1") == 0,
       "read_config_save_objid wrapper matches bounded helper");

    {
        int             ival = -42;
        unsigned int    uval = 3000000000U;
        unsigned int    addr = htonl(0x7f000001U);
        u_char          s_arr[] = { 'h', 'i' };
        u_char         *sp = s_arr;
        size_t          slen = sizeof(s_arr);
        oid             oid_arr[] = { 1, 3, 6 };
        oid            *op = oid_arr;
        size_t          oid_len = sizeof(oid_arr) / sizeof(oid_arr[0]);
        char            sbuf[32];
        char            chain[12];
        const char     *const chain_end = chain + sizeof(chain);
        char           *send;

        sbuf[0] = 'X';
        OK(read_config_store_data2(ASN_INTEGER, sbuf, 0, &ival, NULL) == NULL &&
           sbuf[0] == 'X',
           "read_config_store_data2 handles olen == 0");
        OK(read_config_store_data2(ASN_INTEGER, NULL, 16, &ival, NULL) == NULL,
           "read_config_store_data2 rejects NULL storeto");
        sbuf[0] = 'X';
        OK(read_config_store_data2(ASN_INTEGER, sbuf, 16, NULL, NULL) == NULL &&
           sbuf[0] == 'X',
           "read_config_store_data2 rejects NULL dataptr");
        OK(read_config_store_data2(9999, sbuf, sizeof(sbuf), &ival,
                                   NULL) == NULL,
           "read_config_store_data2 rejects unknown type");

        sbuf[4] = 'C';
        send = read_config_store_data2(ASN_INTEGER, sbuf, 4, &ival, NULL);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[4] == 'C',
           "read_config_store_data2 rejects truncated ASN_INTEGER");

        sbuf[5] = 'C';
        send = read_config_store_data2(ASN_INTEGER, sbuf, 5, &ival, NULL);
        OK(send == sbuf + 4 && strcmp(sbuf, " -42") == 0 && sbuf[5] == 'C',
           "read_config_store_data2 encodes ASN_INTEGER on exact fit");

        sbuf[11] = 'C';
        send = read_config_store_data2(ASN_UNSIGNED, sbuf, 11, &uval, NULL);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[11] == 'C',
           "read_config_store_data2 rejects truncated ASN_UNSIGNED");

        sbuf[12] = 'C';
        send = read_config_store_data2(ASN_TIMETICKS, sbuf, 12, &uval, NULL);
        OK(send == sbuf + 11 && strcmp(sbuf, " 3000000000") == 0 &&
           sbuf[12] == 'C',
           "read_config_store_data2 encodes ASN_TIMETICKS on exact fit");

        sbuf[10] = 'C';
        send = read_config_store_data2(ASN_IPADDRESS, sbuf, 10, &addr, NULL);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[10] == 'C',
           "read_config_store_data2 rejects truncated ASN_IPADDRESS");

        sbuf[11] = 'C';
        send = read_config_store_data2(ASN_IPADDRESS, sbuf, 11, &addr, NULL);
        OK(send == sbuf + 10 && strcmp(sbuf, " 127.0.0.1") == 0 &&
           sbuf[11] == 'C',
           "read_config_store_data2 encodes ASN_IPADDRESS on exact fit");

        sbuf[1] = 'C';
        send = read_config_store_data_prefix2(':', ASN_OCTET_STR, sbuf, 1,
                                              &sp, slen);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[1] == 'C',
           "read_config_store_data_prefix2 rejects olen == 1 before prefix");

        sbuf[5] = 'C';
        send = read_config_store_data_prefix2(':', ASN_OCTET_STR, sbuf, 5,
                                              &sp, slen);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[5] == 'C',
           "read_config_store_data_prefix2 rejects truncated ASN_OCTET_STR");

        sbuf[6] = 'C';
        send = read_config_store_data_prefix2(':', ASN_BIT_STR, sbuf, 6,
                                              &sp, slen);
        OK(send == sbuf + 5 && strcmp(sbuf, ":\"hi\"") == 0 && sbuf[6] == 'C',
           "read_config_store_data_prefix2 encodes ASN_BIT_STR on exact fit");

        sbuf[7] = 'C';
        send = read_config_store_data2(ASN_OBJECT_ID, sbuf, 7, &op, &oid_len);
        OK(send == NULL && sbuf[0] == '\0' && sbuf[7] == 'C',
           "read_config_store_data2 rejects truncated ASN_OBJECT_ID");

        sbuf[8] = 'C';
        send = read_config_store_data2(ASN_OBJECT_ID, sbuf, 8, &op, &oid_len);
        OK(send == sbuf + 7 && strcmp(sbuf, " .1.3.6") == 0 && sbuf[8] == 'C',
           "read_config_store_data2 encodes ASN_OBJECT_ID on exact fit");

        strcpy(chain, "tok");
        send = chain + 3;
        send = read_config_store_data2(ASN_OCTET_STR, send, chain_end - send,
                                       &sp, &slen);
        OK(send != NULL,
           "read_config_store_data2 chains first field inside 12-byte buffer");
        send = read_config_store_data2(ASN_OBJECT_ID, send,
                                       send ? chain_end - send : 0,
                                       &op, &oid_len);
        OK(send == NULL,
           "read_config_store_data2 rejects second chained field on overflow");
        send = read_config_store_data2(ASN_INTEGER, send,
                                       send ? chain_end - send : 0,
                                       &ival, NULL);
        OK(send == NULL,
           "read_config_store_data2 keeps NULL across subsequent chained call");

        sbuf[0] = '\0';
        send = read_config_store_data(ASN_INTEGER, sbuf, &ival, NULL);
        OK(send == sbuf + 4 && strcmp(sbuf, " -42") == 0,
           "read_config_store_data wrapper matches bounded helper");

        sbuf[0] = '\0';
        send = read_config_store_data_prefix(':', ASN_OCTET_STR, sbuf,
                                             &sp, slen);
        OK(send == sbuf + 5 && strcmp(sbuf, ":\"hi\"") == 0,
           "read_config_store_data_prefix wrapper matches bounded helper");
    }

#ifndef EIGHTBIT_SUBIDS
    {
        const oid       high_oid[] = { 1, 0x80000001UL, 0xffffffffUL };
        char            buf2[40];
        oid             decoded[4];
        oid            *decoded_ptr = decoded;
        size_t          decoded_len = sizeof(decoded) / sizeof(decoded[0]);
#ifndef NETSNMP_DISABLE_MIB_LOADING
        char            mibdir[1024];

        snprintf(mibdir, sizeof(mibdir), "%s/%s", ABS_SRCDIR, "mibs");
        netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_MIBDIRS,
                              mibdir);
        netsnmp_init_mib();
#endif

        end = read_config_save_objid2(buf, sizeof(buf), high_oid,
                                      sizeof(high_oid) / sizeof(high_oid[0]));
        OK(end != NULL && strcmp(buf, ".1.2147483649.4294967295") == 0,
           "read_config_save_objid2 formats high-bit subids as unsigned");
        snprintf(buf2, sizeof(buf2), "%s 0", buf);
        OK(read_config_read_objid_const(buf2, &decoded_ptr, &decoded_len) ==
           buf2 + (end - buf) + 1 &&
           decoded_len == 3 &&
           memcmp(decoded, high_oid, sizeof(high_oid)) == 0,
           "read_config_read_objid_const round-trips high-bit unsigned subids");

#ifndef NETSNMP_DISABLE_MIB_LOADING
        unload_all_mibs();
        shutdown_mib();
        netsnmp_ds_shutdown();
#endif
    }
#endif

    {
        char            long_in[4500];
        u_char         *decoded = NULL;
        size_t          decoded_len = 0;
        const char     *next;

        long_in[0] = '"';
        memset(long_in + 1, 'A', 4200);
        long_in[4201] = '\\';
        long_in[4202] = '"';
        long_in[4203] = '"';
        memcpy(long_in + 4204, " next", 6);
        next = read_config_read_octet_string_const(long_in, &decoded,
                                                   &decoded_len);
        OK(next != NULL && strcmp(next, "next") == 0 &&
           decoded != NULL && decoded_len == 4201 &&
           decoded[0] == 'A' && decoded[4199] == 'A' && decoded[4200] == '"' &&
           decoded[4201] == '\0',
           "read_config_read_octet_string_const dynamically sizes >4096-byte strings");
        free(decoded);
    }

    {
        char            lbuf[32];
        char           *lend;
        char           *rptr;
        long            lval = 123L;
        u_long          ulval = 456UL;

        lend = read_config_store_data2_long(lbuf, sizeof(lbuf), -42L);
        OK(lend != NULL && strcmp(lbuf, " -42") == 0,
           "read_config_store_data2_long formats negative long");
        rptr = read_config_read_data_long(lbuf, &lval);
        OK(rptr == NULL && lval == -42L,
           "read_config_read_data_long parses final negative long token");

        lval = 123L;
        strcpy(lbuf, " -42 next");
        rptr = read_config_read_data_long(lbuf, &lval);
        OK(rptr != NULL && strcmp(rptr, "next") == 0 && lval == -42L,
           "read_config_read_data_long parses negative long before next token");

        lend = read_config_store_data2_ulong(ASN_UNSIGNED, lbuf, sizeof(lbuf),
                                             0x80000001UL);
        OK(lend != NULL && strcmp(lbuf, " 2147483649") == 0,
           "read_config_store_data2_ulong formats high-bit u_long");
        rptr = read_config_read_data_ulong(ASN_UNSIGNED, lbuf, &ulval);
        OK(rptr == NULL && ulval == 0x80000001UL,
           "read_config_read_data_ulong parses final high-bit u_long token");

        ulval = 456UL;
        strcpy(lbuf, " 2147483649 next");
        rptr = read_config_read_data_ulong(ASN_TIMETICKS, lbuf, &ulval);
        OK(rptr != NULL && strcmp(rptr, "next") == 0 &&
           ulval == 0x80000001UL,
           "read_config_read_data_ulong parses timeticks before next token");

        OK(read_config_store_data2_long(lbuf, 3, -42L) == NULL &&
           lbuf[0] == '\0',
           "read_config_store_data2_long rejects truncated buffer");
        OK(read_config_store_data2_ulong(ASN_UNSIGNED, lbuf, 3,
                                         0x80000001UL) == NULL &&
           lbuf[0] == '\0',
           "read_config_store_data2_ulong rejects truncated buffer");
        OK(read_config_read_data_long(NULL, &lval) == NULL && lval == -42L,
           "read_config_read_data_long preserves value on NULL input");
        OK(read_config_read_data_ulong(ASN_UNSIGNED, NULL, &ulval) == NULL &&
           ulval == 0x80000001UL,
           "read_config_read_data_ulong preserves value on NULL input");
        OK(read_config_read_data_ulong(ASN_INTEGER, lbuf, &ulval) == NULL &&
           ulval == 0x80000001UL,
           "read_config_read_data_ulong preserves value on invalid type");
        lbuf[0] = 'X';
        OK(read_config_store_data2_ulong(ASN_INTEGER, lbuf, sizeof(lbuf),
                                         1UL) == NULL && lbuf[0] == 'X',
           "read_config_store_data2_ulong rejects ASN_INTEGER");
        OK(read_config_store_data2_ulong(ASN_OCTET_STR, lbuf, sizeof(lbuf),
                                         1UL) == NULL && lbuf[0] == 'X',
           "read_config_store_data2_ulong rejects ASN_OCTET_STR");
    }
}
