/* HEADER Testing USM OID parsing (usm_parse_oid, usm_parse_user) (issue 1039) */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>
#ifdef USING_SNMPV3_USMUSER_MODULE
#include <snmpv3/usmUser.h>
#endif

#if !defined(USING_SNMPV3_USMUSER_MODULE) && !defined(NETSNMP_SECMOD_USM)
printf("1..0 # skip USM and usmUser module disabled\n");
__did_plan = 1;
return 0;
#else
{
#ifdef USING_SNMPV3_USMUSER_MODULE
    unsigned char *engineID = NULL, *name = NULL;
    size_t engineIDLen = 0, nameLen = 0;
    struct usmUser *uptr = NULL;
    int res;

    /*
     * 1. Issue 1039: 0x80000000 (2147483648) or 0xFFFFFFFF in *oidIndex
     * with short oidLen. Must be rejected without buffer over-read or crash.
     */
    oid f1039_oid[] = { 2147483648UL, 0 };
    res = usm_parse_oid(f1039_oid, sizeof(f1039_oid) / sizeof(f1039_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with 0x80000000 in engineID length rejected");
    OK(engineID == NULL && name == NULL, "usm_parse_oid outputs remain NULL on error");

    oid fmax_oid[] = { 0xFFFFFFFFUL, 0xFFFFFFFFUL };
    res = usm_parse_oid(fmax_oid, sizeof(fmax_oid) / sizeof(fmax_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with 0xFFFFFFFF in engineID length rejected");

    /* Single element OID */
    oid single_oid[] = { 2147483648UL };
    res = usm_parse_oid(single_oid, sizeof(single_oid) / sizeof(single_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with single element OID rejected");

    /* Large engineID length exceeding oidLen */
    oid large_eid_oid[] = { 5, 1, 2, 3 };
    res = usm_parse_oid(large_eid_oid, sizeof(large_eid_oid) / sizeof(large_eid_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with engineID length > oidLen - 2 rejected");

    /* Large name length exceeding oidLen - engineIDL - 2 */
    oid large_name_oid[] = { 2, 1, 2, 10, 'a', 'b' };
    res = usm_parse_oid(large_name_oid, sizeof(large_name_oid) / sizeof(large_name_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with name length mismatch rejected");

    /* 0x80000000 in name length */
    oid large_name_signed_oid[] = { 2, 1, 2, 2147483648UL, 'a', 'b' };
    res = usm_parse_oid(large_name_signed_oid,
                        sizeof(large_name_signed_oid) / sizeof(large_name_signed_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with 0x80000000 in name length rejected");

    /* NULL / 0 length checks */
    res = usm_parse_oid(NULL, 10, &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with NULL oidIndex rejected");

    res = usm_parse_oid(f1039_oid, 0, &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with oidLen=0 rejected");

    res = usm_parse_oid(f1039_oid, 1, &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with oidLen=1 rejected");

    /* Character > 255 in engineID */
    oid oob_char_eid[] = { 2, 300, 2, 1, 'a' };
    res = usm_parse_oid(oob_char_eid, sizeof(oob_char_eid) / sizeof(oob_char_eid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with engineID sub-id > 255 rejected");

    /* Character > 255 in name */
    oid oob_char_name[] = { 2, 1, 2, 2, 'a', 300 };
    res = usm_parse_oid(oob_char_name, sizeof(oob_char_name) / sizeof(oob_char_name[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res != 0, "usm_parse_oid with name sub-id > 255 rejected");

    /* Valid USM OID index parsing */
    oid valid_usm_oid[] = { 5, 0x80, 0x00, 0x00, 0x01, 0x02, 5, 'u', 's', 'e', 'r', '1' };
    engineID = NULL;
    name = NULL;
    res = usm_parse_oid(valid_usm_oid, sizeof(valid_usm_oid) / sizeof(valid_usm_oid[0]),
                        &engineID, &engineIDLen, &name, &nameLen);
    OK(res == 0, "usm_parse_oid with valid OID succeeded");
    OK(engineID != NULL && engineIDLen == 5 &&
       engineID[0] == 0x80 && engineID[1] == 0x00 && engineID[2] == 0x00 &&
       engineID[3] == 0x01 && engineID[4] == 0x02,
       "usm_parse_oid parsed engineID correctly");
    OK(name != NULL && nameLen == 5 && strcmp((char *)name, "user1") == 0,
       "usm_parse_oid parsed name correctly");
    free(engineID);
    free(name);

    /* 2. Test usm_parse_user with short name_len (< USM_MIB_LENGTH) */
    oid short_user_oid[] = { 1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1 }; /* len = 11 < 12 */
    uptr = usm_parse_user(short_user_oid, sizeof(short_user_oid) / sizeof(short_user_oid[0]));
    OK(uptr == NULL, "usm_parse_user with name_len < USM_MIB_LENGTH returns NULL");

    /* usm_parse_user with crafted malformed index */
    oid malformed_user_oid[] = { 1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1, 13, 2147483648UL };
    uptr = usm_parse_user(malformed_user_oid,
                          sizeof(malformed_user_oid) / sizeof(malformed_user_oid[0]));
    OK(uptr == NULL, "usm_parse_user with crafted 0x80000000 OID index returns NULL");
#endif /* USING_SNMPV3_USMUSER_MODULE */

#ifdef NETSNMP_SECMOD_USM
    /*
     * 3. Issue 1242 / 1214: usm_generate_OID, var_usmUser, and USM config
     * parsers must enforce OID / SnmpEngineID / userName length bounds.
     */
    {
        static const oid prefix[] = { 1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1, 3 };
        struct usmUser u;
        u_char eid120[120];
        char u_name[] = "u";
        oid *gen_oid;
        size_t gen_len = 0;

        memset(&u, 0, sizeof(u));
        memset(eid120, 'A', sizeof(eid120));
        u.engineID = eid120;
        u.name = u_name;

        /* Exact MAX_OID_LEN boundary: 12 + 2 + 113 + 1 = 128 */
        u.engineIDLen = 113;
        gen_oid = usm_generate_OID(prefix, OID_LENGTH(prefix), &u, &gen_len);
        OK(gen_oid != NULL && gen_len == MAX_OID_LEN,
           "usm_generate_OID accepts exact MAX_OID_LEN index (128)");
        free(gen_oid);

        /* Overflow boundary: 12 + 2 + 114 + 1 = 129 > MAX_OID_LEN */
        u.engineIDLen = 114;
        gen_oid = usm_generate_OID(prefix, OID_LENGTH(prefix), &u, &gen_len);
        OK(gen_oid == NULL && gen_len == 0,
           "usm_generate_OID rejects index exceeding MAX_OID_LEN");
    }

    {
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        init_snmp("T037usm_parse_oid");

#if defined(USING_SNMPV3_USMUSER_MODULE) && !defined(NETSNMP_NO_WRITE_SUPPORT)
        {
            static const oid secname_col[12] = {
                1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1, 3
            };
            static const u_char ok_eid[5] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };
            u_char bad_eid114[114];
            struct variable vp;
            oid req_name[MAX_OID_LEN];
            size_t req_len, var_len = 0;
            WriteMethod *write_method = NULL;
            struct usmUser *u_over, *u_ok;
            u_char *ret;

            /* Inject oversized user directly and verify var_usmUser skips it */
            u_over = usm_create_user();
            OK(u_over != NULL, "usm_create_user for oversized test succeeds");
            if (u_over) {
                u_over->engineIDLen = sizeof(bad_eid114);
                u_over->engineID = malloc(sizeof(bad_eid114));
                memset(u_over->engineID, 'A', sizeof(bad_eid114));
                u_over->name = strdup("overuser1242");
                u_over->secName = strdup("overuser1242");
                u_over->userStatus = RS_ACTIVE;
                usm_add_user(u_over);
            }

            u_ok = usm_create_user();
            OK(u_ok != NULL,
               "usm_create_user for valid fallback user succeeds");
            if (u_ok) {
                u_ok->engineIDLen = sizeof(ok_eid);
                u_ok->engineID = netsnmp_memdup(ok_eid, sizeof(ok_eid));
                u_ok->name = strdup("okuser1242");
                u_ok->secName = strdup("okuser1242");
                u_ok->userStatus = RS_ACTIVE;
                usm_add_user(u_ok);
            }

            memset(&vp, 0, sizeof(vp));
            vp.magic = USMUSERSECURITYNAME;
            vp.type = ASN_OCTET_STR;
            vp.acl = NETSNMP_OLDAPI_RONLY;
            vp.findVar = var_usmUser;
            vp.namelen = OID_LENGTH(secname_col);
            memcpy(vp.name, secname_col, sizeof(secname_col));

            /* Step past u_ok into u_over so var_usmUser skips u_over */
            memcpy(req_name, secname_col, sizeof(secname_col));
            req_len = OID_LENGTH(secname_col);
            ret = var_usmUser(&vp, req_name, &req_len, 0, &var_len,
                              &write_method);
            OK(ret != NULL && var_len == strlen("okuser1242") &&
               memcmp(ret, "okuser1242", var_len) == 0 &&
               req_len <= MAX_OID_LEN,
               "var_usmUser returns valid okuser1242 first");
            ret = var_usmUser(&vp, req_name, &req_len, 0, &var_len,
                              &write_method);
            OK(ret == NULL,
               "var_usmUser skips oversized u_over after u_ok");

            if (u_over) {
                usm_remove_user(u_over);
                usm_free_user(u_over);
            }
            if (u_ok) {
                usm_remove_user(u_ok);
                usm_free_user(u_ok);
            }
        }
#endif

        {
            static const u_char ok_eid[5] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };
            u_char bad_eid114[114];
            u_char bad_eid33[33];
            static const u_char bad_eid4[4] = { 'A', 'B', 'C', 'D' };
            static const u_char hex_eid4[4] = { 0x01, 0x02, 0x03, 0x04 };
            struct usmUser *scan;
            char over_line[256];
            char long33_line[128];
            char short_line[128];
            char longname_line[128];
            char create_over[256];
            char create_short[128];
            char create_longname[128];
            char name33[34];
            char sec256[257];
            char longsec_line[384];
            int found_longname = 0;

            /* usm_parse_config_usmUser validates engineID & userName lengths */
            memset(bad_eid114, 'B', sizeof(bad_eid114));
            memset(over_line, 0, sizeof(over_line));
            strcpy(over_line, "1 3 \"");
            memset(over_line + strlen(over_line), 'B', sizeof(bad_eid114));
            strcat(over_line,
                   "\" \"u1242\" \"u1242\" 0.0 0.0 \"aa\" 0.0 \"aa\" \"p\"");
            usm_parse_config_usmUser("usmUser", over_line);
            OK(usm_get_user(bad_eid114, sizeof(bad_eid114), "u1242") == NULL,
               "usm_parse_config_usmUser rejects 114-byte engineID");

            memset(bad_eid33, 'C', sizeof(bad_eid33));
            memset(long33_line, 0, sizeof(long33_line));
            strcpy(long33_line, "1 3 \"");
            memset(long33_line + strlen(long33_line), 'C', sizeof(bad_eid33));
            strcat(long33_line,
                   "\" \"u33\" \"u33\" 0.0 0.0 \"aa\" 0.0 \"aa\" \"p\"");
            usm_parse_config_usmUser("usmUser", long33_line);
            OK(usm_get_user(bad_eid33, sizeof(bad_eid33), "u33") == NULL,
               "usm_parse_config_usmUser rejects 33-byte engineID");

            strcpy(short_line,
                   "1 3 \"ABCD\" \"u4\" \"u4\" 0.0 0.0 \"aa\" 0.0 \"aa\" \"p\"");
            usm_parse_config_usmUser("usmUser", short_line);
            OK(usm_get_user(bad_eid4, sizeof(bad_eid4), "u4") == NULL,
               "usm_parse_config_usmUser rejects 4-byte engineID");

            memset(name33, 'n', 33);
            name33[33] = '\0';
            snprintf(longname_line, sizeof(longname_line),
                     "1 3 0x80001f8801 \"%s\" \"%s\" 0.0 0.0 \"aa\" 0.0 \"aa\" \"p\"",
                     name33, name33);
            usm_parse_config_usmUser("usmUser", longname_line);
            OK(usm_get_user(ok_eid, sizeof(ok_eid), name33) == NULL,
               "usm_parse_config_usmUser rejects 33-byte userName");

            memset(sec256, 's', 256);
            sec256[256] = '\0';
            snprintf(longsec_line, sizeof(longsec_line),
                     "1 3 0x80001f8801 \"usec256\" \"%s\" 0.0 0.0 \"aa\" 0.0 \"aa\" \"p\"",
                     sec256);
            usm_parse_config_usmUser("usmUser", longsec_line);
            OK(usm_get_user(ok_eid, sizeof(ok_eid), "usec256") == NULL,
               "usm_parse_config_usmUser rejects 256-byte secName");

            /* usm_parse_create_usmUser validates -e engineID and userName */
            memset(bad_eid33, 0x44, sizeof(bad_eid33));
            strcpy(create_over, "-e 0x");
            memset(create_over + 5, '4', 66);
            strcpy(create_over + 5 + 66, " ubad33");
            usm_parse_create_usmUser("createUser", create_over);
            OK(usm_get_user(bad_eid33, sizeof(bad_eid33), "ubad33") == NULL,
               "usm_parse_create_usmUser rejects 33-byte -e engineID");

            strcpy(create_short, "-e 0x01020304 ubad4");
            usm_parse_create_usmUser("createUser", create_short);
            OK(usm_get_user(hex_eid4, sizeof(hex_eid4), "ubad4") == NULL,
               "usm_parse_create_usmUser rejects 4-byte -e engineID");

            snprintf(create_longname, sizeof(create_longname), "%s", name33);
            usm_parse_create_usmUser("createUser", create_longname);
            for (scan = usm_get_userList(); scan != NULL; scan = scan->next) {
                if (scan->name && strcmp(scan->name, name33) == 0)
                    found_longname = 1;
            }
            OK(!found_longname,
               "usm_parse_create_usmUser rejects 33-byte userName");

            {
                static const u_char no_user_eid[5] = {
                    0x80, 0x00, 0x1f, 0x88, 0x02
                };
                char missing_user_line[32];
                u_int eb = 0, et = 0;

                strcpy(missing_user_line, "-e 0x80001f8802");
                usm_parse_create_usmUser("createUser", missing_user_line);
                OK(usm_get_user(no_user_eid, sizeof(no_user_eid),
                                "0x80001f8802") == NULL,
                   "usm_parse_create_usmUser rejects -e engineID without userName");
                OK(get_enginetime(no_user_eid, sizeof(no_user_eid),
                                  &eb, &et, 0) != SNMPERR_SUCCESS,
                   "rejected -e createUser does not register engineID in etimelist");
            }
        }

        snmp_shutdown("T037usm_parse_oid");
    }
#else
    OK(1, "USM OID and config bounds tests # SKIP NETSNMP_SECMOD_USM not defined");
#endif
}
#endif
