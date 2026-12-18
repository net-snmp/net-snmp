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
                content[n] = "\0"[0];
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

    {
        oid             sub[] = { 1, 3, 6, 1 };
        struct vacm_viewEntry *v;

        v = vacm_createViewEntry("vzero", sub, 1);
        OK(v != NULL, "vacm_createViewEntry succeeds for zero-length subtree");
        if (v) {
            v->viewSubtreeLen = 0;
            v->viewType = SNMP_VIEW_INCLUDED;
            v->viewStorageType = ST_NONVOLATILE;
            v->viewStatus = RS_ACTIVE;
        }
    }

    vacm_save("vacm", "t126");

    content = t126_read_file(pfile);
    OK(content != NULL, "read persistent file contents");
    if (content) {
        OK(strstr(content, "vacmView 1 3 1 \"vzero\" NULL ") != NULL,
           "vacm_save_view handles viewSubtreeLen == 0 without underflow");
        free(content);
    }

    vacm_destroyAllViewEntries();
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("t126");
    shutdown_agent();
    unlink(pfile);
    rmdir(pdir);
    SOCK_CLEANUP;
