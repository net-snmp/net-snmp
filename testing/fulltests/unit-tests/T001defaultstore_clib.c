/* HEADER Testing the default_store API */
int i, j;
char buf[1024];

/* first we load everything up */

for(i = 0; i < NETSNMP_DS_MAX_IDS; i++) {
    /* booleans */
    for(j = 0; j < NETSNMP_DS_MAX_SUBIDS; j++) {
        OKF(SNMPERR_SUCCESS == netsnmp_ds_set_boolean(i, j, (i*j)%2),
            ("default store boolean: setting %d/%d returned failure", i, j));
        OKF(SNMPERR_SUCCESS == netsnmp_ds_set_int(i, j, i*j),
            ("default store int: setting %d/%d returned failure", i, j));
        snprintf(buf, sizeof(buf), "%d/%d", i, j);
        OKF(SNMPERR_SUCCESS == netsnmp_ds_set_string(i, j, buf),
            ("default store string: setting %d/%d returned failure", i, j));
    }
}
    
/* then we check all the values */

for(i = 0; i < NETSNMP_DS_MAX_IDS; i++) {
    /* booleans */
    for(j = 0; j < NETSNMP_DS_MAX_SUBIDS; j++) {
        OKF(netsnmp_ds_get_boolean(i, j) == (i*j)%2,
            ("default store boolean %d/%d was the expected value", i, j));
        OKF(netsnmp_ds_get_int(i, j) == (i*j),
            ("default store int %d/%d was the expected value", i, j));
        snprintf(buf, sizeof(buf), "%d/%d", i, j);
        OKF(strcmp(netsnmp_ds_get_string(i, j), buf) == 0,
            ("default store string %d/%d was the expected value", i, j));
    }
}

/* #479: netsnmp_ds_dup_string and overlapping self-assignment safety */
{
    char *dup_val;
    const char *cur;

    OK(SNMPERR_SUCCESS == netsnmp_ds_set_string(0, 0, "alpha_beta"),
       "default store string set before dup");
    dup_val = netsnmp_ds_dup_string(0, 0);
    OK(dup_val != NULL && strcmp(dup_val, "alpha_beta") == 0,
       "netsnmp_ds_dup_string returns independent copy");
    cur = netsnmp_ds_get_string(0, 0);
    OK(cur != NULL && cur != dup_val,
       "netsnmp_ds_dup_string copy does not alias internal pointer");
    OK(SNMPERR_SUCCESS == netsnmp_ds_set_string(0, 0, cur),
       "self-pointer netsnmp_ds_set_string succeeds");
    OK(SNMPERR_SUCCESS == netsnmp_ds_set_string(0, 0, cur + 6),
       "overlapping substring netsnmp_ds_set_string avoids UAF");
    cur = netsnmp_ds_get_string(0, 0);
    OK(cur != NULL && strcmp(cur, "beta") == 0,
       "overlapping substring netsnmp_ds_set_string preserved substring");
    OK(dup_val != NULL && strcmp(dup_val, "alpha_beta") == 0,
       "duplicated string remains valid after store overwrite");
    free(dup_val);
}

/* netsnmp_ds_configs registration bounds and synchronized lookup */
{
    char line_int[] = "t001inttok 42";
    char line_str[] = "t001strtok \"quoted val\"";

    OK(SNMPERR_GENERR == netsnmp_ds_register_config(ASN_INTEGER, "T001app",
                                                    NULL, 0, 0),
       "netsnmp_ds_register_config rejects NULL token");
    OK(SNMPERR_GENERR == netsnmp_ds_register_premib(ASN_INTEGER, "T001app",
                                                    NULL, 0, 0),
       "netsnmp_ds_register_premib rejects NULL token");
    OK(SNMPERR_GENERR == netsnmp_ds_register_config(ASN_INTEGER, "T001app",
                                                    "bad_store", -1, 0),
       "netsnmp_ds_register_config rejects negative storeid");
    OK(SNMPERR_GENERR == netsnmp_ds_register_config(ASN_INTEGER, "T001app",
                                                    "bad_which", 0,
                                                    NETSNMP_DS_MAX_SUBIDS),
       "netsnmp_ds_register_config rejects out-of-range which");
    OK(SNMPERR_SUCCESS == netsnmp_ds_register_config(ASN_INTEGER, "snmp",
                                                     "t001inttok",
                                                     NETSNMP_DS_APPLICATION_ID,
                                                     0),
       "netsnmp_ds_register_config registers integer token");
    OK(SNMPERR_SUCCESS == netsnmp_ds_register_premib(ASN_OCTET_STR, "snmp",
                                                     "t001strtok",
                                                     NETSNMP_DS_APPLICATION_ID,
                                                     1),
       "netsnmp_ds_register_premib registers string token");
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_HAVE_READ_CONFIG, 1);
    OK(SNMPERR_SUCCESS == netsnmp_config(line_int),
       "netsnmp_config dispatches registered integer token");
    OK(netsnmp_ds_get_int(NETSNMP_DS_APPLICATION_ID, 0) == 42,
       "netsnmp_ds_handle_config updates registered integer value");
    netsnmp_config_remember(line_str);
    netsnmp_config_process_memories();
    OK(netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID, 1) != NULL &&
       strcmp(netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID, 1),
              "quoted val") == 0,
       "netsnmp_ds_handle_config updates registered quoted string value");
    unregister_all_config_handlers();
}

netsnmp_ds_shutdown();
