/* HEADER Testing persistent storage serialization and truncation handling */
    int run_t126(void);
    int rc = run_t126();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/mib_module_config.h>
#include <net-snmp/library/vacm.h>

static int
t126_save_data_cb(char *buf, size_t buf_len, void *data)
{
    int             n = snprintf(buf, buf_len, "%s", (const char *)data);

    return (n < 0 || (size_t)n >= buf_len) ? 1 : 0;
}

struct t126_fmt_ctx {
    const char     *tag;
    size_t          payload_len;
};

static char *
t126_fmt_cb(void *ctx, char *buf, size_t len)
{
    const struct t126_fmt_ctx *c = ctx;
    size_t                     tlen = strlen(c->tag);
    size_t                     need = tlen + 1 + c->payload_len + 1;

    if (len < need)
        return NULL;
    memcpy(buf, c->tag, tlen);
    buf[tlen] = ' ';
    memset(buf + tlen + 1, 'X', c->payload_len);
    buf[need - 1] = '\0';
    return buf + need - 1;
}

static char *
t126_read_file(const char *path)
{
    FILE           *fp;
    long            fsize;
    char           *content = NULL;

    fp = fopen(path, "r");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) == 0) {
        fsize = ftell(fp);
        rewind(fp);
        if (fsize >= 0) {
            content = malloc((size_t)fsize + 1);
            if (content) {
                size_t n = fread(content, 1, (size_t)fsize, fp);
                content[n] = '\0';
            }
        }
    }
    fclose(fp);
    return content;
}

int
run_t126(void)
{
    char            pfile[256];
    char            pdir[256];
    char           *content;

    SOCK_STARTUP;

    snprintf(pdir, sizeof(pdir), "/tmp/netsnmp_t126_%d", (int)getpid());
    snprintf(pfile, sizeof(pfile), "%s/t126.conf", pdir);
    unlink(pfile);
    set_persistent_directory(pdir);
    netsnmp_ds_set_string(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_APPTYPE,
                          "t126");
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);

    init_agent("t126");
    init_snmp("t126");

#ifndef NETSNMP_DISABLE_SNMPV3
    /*
     * 1. USM persistence: valid user saved, oversized key rejected cleanly.
     */
    {
        static const u_char eid[] = { 0x80, 0x00, 0x1f, 0x88, 0x01 };
        static const u_char k[] = { 0x01, 0x02, 0x03, 0x04 };
        struct usmUser *u_ok;
        struct usmUser *u_big;

        u_ok = usm_create_user();
        u_ok->engineID = netsnmp_memdup(eid, sizeof(eid));
        u_ok->engineIDLen = sizeof(eid);
        u_ok->name = strdup("t126_ok");
        u_ok->secName = strdup("t126_ok");
        u_ok->authKey = netsnmp_memdup(k, sizeof(k));
        u_ok->authKeyLen = sizeof(k);
        u_ok->privKey = netsnmp_memdup(k, sizeof(k));
        u_ok->privKeyLen = sizeof(k);
        u_ok->userPublicString = (u_char *)strdup("pub\nval");
        u_ok->userPublicStringLen = strlen("pub\nval");
        u_ok->userStorageType = ST_NONVOLATILE;
        u_ok->userStatus = RS_ACTIVE;
        usm_add_user(u_ok);

        u_big = usm_create_user();
        u_big->engineID = netsnmp_memdup(eid, sizeof(eid));
        u_big->engineIDLen = sizeof(eid);
        u_big->name = strdup("t126_over");
        u_big->secName = strdup("t126_over");
        u_big->authKeyLen = 2100;
        u_big->authKey = malloc(u_big->authKeyLen);
        memset(u_big->authKey, 0xab, u_big->authKeyLen);
        u_big->userStorageType = ST_NONVOLATILE;
        u_big->userStatus = RS_ACTIVE;
        usm_add_user(u_big);
    }
#endif

    /*
     * 2. VACM persistence: view, group, access, and auth access lines.
     */
    {
        oid             sub[] = { 1, 3, 6, 1 };
        struct vacm_viewEntry *v;
        struct vacm_viewEntry *v_ok;
        struct vacm_groupEntry *g;
        struct vacm_accessEntry *a;
        char            over_tok[4097];

        v = vacm_createViewEntry("v126", sub, OID_LENGTH(sub));
        v_ok = v;
        OK(v != NULL, "vacm_createViewEntry succeeds");
        if (v) {
            v->viewType = SNMP_VIEW_INCLUDED;
            v->viewStorageType = ST_NONVOLATILE;
            v->viewStatus = RS_ACTIVE;
        }
        v = vacm_createViewEntry("vzero", sub, 1);
        OK(v != NULL, "vacm_createViewEntry succeeds for zero-length subtree");
        if (v) {
            v->viewSubtreeLen = 0;
            v->viewType = SNMP_VIEW_INCLUDED;
            v->viewStorageType = ST_NONVOLATILE;
            v->viewStatus = RS_ACTIVE;
        }
        g = vacm_createGroupEntry(SNMP_SEC_MODEL_USM, "sec126");
        OK(g != NULL, "vacm_createGroupEntry succeeds");
        if (g) {
            strlcpy(g->groupName, "grp126", sizeof(g->groupName));
            g->storageType = ST_NONVOLATILE;
            g->status = RS_ACTIVE;
        }
        a = vacm_createAccessEntry("grp126", "ctx", SNMP_SEC_MODEL_USM,
                                   SNMP_SEC_LEVEL_AUTHPRIV);
        OK(a != NULL, "vacm_createAccessEntry succeeds");
        if (a) {
            strlcpy(a->views[VACM_VIEW_READ], "v126",
                    sizeof(a->views[VACM_VIEW_READ]));
            strlcpy(a->views[VACM_VIEW_LOG], "v126",
                    sizeof(a->views[VACM_VIEW_LOG]));
            a->storageType = ST_NONVOLATILE;
            a->status = RS_ACTIVE;
        }
        if (v_ok) {
            memcpy(over_tok, "vacm_over_", 10);
            memset(over_tok + 10, 'Q', sizeof(over_tok) - 11);
            over_tok[sizeof(over_tok) - 1] = '\0';
            vacm_save_view(v_ok, over_tok, "t126");
        }
    }

    snmp_call_callbacks(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA, NULL);
    vacm_save("vacm", "t126");

    {
        netsnmp_data_list *dl = NULL;
        char              *big_name = malloc(2101);

        if (big_name) {
            memset(big_name, '\x0a', 2100);
            big_name[2100] = '\0';
            netsnmp_data_list_add_data(&dl, "dl\nok", strdup("val1"), free);
            netsnmp_data_list_add_data(&dl, big_name, strdup("val2"), free);
            netsnmp_save_all_data(dl, "t126", "dl126", t126_save_data_cb);
            netsnmp_free_all_list_data(dl);
            free(big_name);
        }
    }

    {
        struct t126_fmt_ctx ok_ctx = { "fmt_big", 6000 };
        struct t126_fmt_ctx over_ctx = { "fmt_over", 300000 };

        OK(snmpd_store_config_formatted("t126", NULL, NULL) == SNMPERR_GENERR,
           "snmpd_store_config_formatted rejects NULL formatter");
        OK(snmpd_store_config_formatted("t126", t126_fmt_cb, &ok_ctx) ==
           SNMPERR_SUCCESS,
           "snmpd_store_config_formatted stores >4096-byte row via heap growth");
        OK(snmpd_store_config_formatted("t126", t126_fmt_cb, &over_ctx) ==
           SNMPERR_GENERR,
           "snmpd_store_config_formatted rejects row exceeding 262144-byte cap");
    }

    content = t126_read_file(pfile);
    OK(content != NULL, "read persistent file contents");
    if (content) {
#ifndef NETSNMP_DISABLE_SNMPV3
        OK(strstr(content, "0x743132365f6f6b") != NULL &&
           strstr(content, "0x7075620a76616c") != NULL,
           "usm_save_user persists valid user with newline escaped");
        OK(strstr(content, "t126_over") == NULL &&
           strstr(content, "0x743132365f6f766572") == NULL,
           "usm_save_user drops oversized user cleanly");
#endif
        OK(strstr(content, "vacmView ") != NULL &&
           strstr(content, "vacmGroup ") != NULL &&
           strstr(content, "vacmAccess ") != NULL &&
           strstr(content, "vacmAuthAccess ") != NULL,
           "vacm_save persists view, group, access, and authAccess lines");
        OK(strstr(content, "vacmView 1 3 1 \"vzero\" NULL ") != NULL,
           "vacm_save_view handles viewSubtreeLen == 0 without underflow");
        OK(strstr(content, "vacm_over_") == NULL,
           "vacm_save_view drops oversized token line cleanly");
        OK(strstr(content, "dl126 0x646c0a6f6b val1") != NULL,
           "netsnmp_save_all_data persists valid node");
        OK(strstr(content, "val2") == NULL,
           "netsnmp_save_all_data drops oversized node cleanly");
        OK(strstr(content, "fmt_big ") != NULL &&
           strstr(content, "fmt_over ") == NULL,
           "snmpd_store_config_formatted persists fmt_big and drops fmt_over");
        free(content);
    }

    vacm_destroyAllViewEntries();
    vacm_destroyAllGroupEntries();
    vacm_destroyAllAccessEntries();
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("t126");
    shutdown_agent();
    unlink(pfile);
    rmdir(pdir);
    SOCK_CLEANUP;
