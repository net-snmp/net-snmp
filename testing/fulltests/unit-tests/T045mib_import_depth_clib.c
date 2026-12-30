/* HEADER Testing bounded MIB module load recursion depth */
    int             run_t045(void);
    int             rc = run_t045();

    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#ifndef NETSNMP_DISABLE_MIB_LOADING
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

enum t045_chain_kind {
    T045_CHAIN_IMPORTS,
    T045_CHAIN_COMPLIANCE_CAPABILITIES,
    T045_CHAIN_COMPLIANCE_ONLY
};

static int
t045_make_tmpdir(char *tmp_dir, size_t size)
{
    const char     *base = getenv("SNMP_TMPDIR");
    unsigned int    attempt;

    if (!base || !base[0])
        base = getenv("TMPDIR");
    if (!base || !base[0])
        base = getenv("TEMP");
    if (!base || !base[0])
        base = getenv("TMP");
    if (!base || !base[0])
        base = "/tmp";

    for (attempt = 0; attempt < 64; attempt++) {
        int             len = snprintf(tmp_dir, size, "%s/netsnmp_t045_%ld_%u",
                                       base, (long)getpid(), attempt);

        if (len <= 0 || (size_t)len + 64 >= size)
            return -1;
#ifdef WIN32
        if (CreateDirectory(tmp_dir, NULL) != 0)
            return 0;
        if (GetLastError() != ERROR_ALREADY_EXISTS)
            return -1;
#else
        if (mkdir(tmp_dir, 0700) == 0)
            return 0;
        if (errno != EEXIST)
            return -1;
#endif
    }
    return -1;
}

static int
t045_write_mib(const char *dir, const char *filename, const char *content)
{
    char            path[SNMP_MAXPATH];
    FILE           *fp;
    size_t          len = strlen(content);
    int             n, ok;

    n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    fp = fopen(path, "wb");
    if (!fp)
        return -1;
    ok = (fwrite(content, 1, len, fp) == len);
    if (fclose(fp) != 0)
        ok = 0;
    return ok ? 0 : -1;
}

static void
t045_unlink_file(const char *dir, const char *filename)
{
    char            path[SNMP_MAXPATH];
    int             n;

    n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    if (n < 0 || (size_t)n >= sizeof(path))
        return;
    unlink(path);
}

static void
t045_cleanup_mibs(const char *dir, const char *prefix, int start, int count)
{
    char            fname[64];
    int             i;

    for (i = start; i < start + count; i++) {
        snprintf(fname, sizeof(fname), "%s%d.txt", prefix, i);
        t045_unlink_file(dir, fname);
    }
}

static int
t045_create_prefixed_chain(const char *dir, const char *prefix,
                           const char *node_prefix, int count)
{
    char            fname[64];
    char            buf[1024];
    int             i;

    for (i = 1; i <= count; i++) {
        snprintf(fname, sizeof(fname), "%s%d.txt", prefix, i);
        if (i < count) {
            snprintf(buf, sizeof(buf),
                     "%s%d DEFINITIONS ::= BEGIN\n"
                     "IMPORTS %s%d FROM %s%d;\n"
                     "%s%d OBJECT IDENTIFIER ::= { iso %d }\n"
                     "END\n",
                     prefix, i, node_prefix, i + 1, prefix, i + 1,
                     node_prefix, i, 10000 + i);
        } else {
            snprintf(buf, sizeof(buf),
                     "%s%d DEFINITIONS ::= BEGIN\n"
                     "%s%d OBJECT IDENTIFIER ::= { iso %d }\n"
                     "END\n",
                     prefix, i, node_prefix, i, 10000 + i);
        }
        if (t045_write_mib(dir, fname, buf) != 0)
            return -1;
    }
    return 0;
}

static int
t045_create_chain(const char *dir, int count, enum t045_chain_kind kind)
{
    char            fname[64];
    char            buf[1024];
    int             i;

    if (kind == T045_CHAIN_IMPORTS)
        return t045_create_prefixed_chain(dir, "T045M", "node", count);

    for (i = 1; i <= count; i++) {
        int             use_compliance =
            (kind == T045_CHAIN_COMPLIANCE_ONLY) || ((i % 2) == 1);

        snprintf(fname, sizeof(fname), "T045M%d.txt", i);
        if (i < count && use_compliance) {
            snprintf(buf, sizeof(buf),
                     "T045M%d DEFINITIONS ::= BEGIN\n"
                     "node%d OBJECT IDENTIFIER ::= { iso %d }\n"
                     "grp%d OBJECT-GROUP OBJECTS { node%d } STATUS current DESCRIPTION \"g\" ::= { iso %d }\n"
                     "comp%d MODULE-COMPLIANCE STATUS current DESCRIPTION \"c\" MODULE T045M%d MANDATORY-GROUPS { grp%d } ::= { iso %d }\n"
                     "END\n",
                     i, i, 10000 + i,
                     i, i, 20000 + i,
                     i, i + 1, i + 1, 30000 + i);
        } else if (i < count) {
            snprintf(buf, sizeof(buf),
                     "T045M%d DEFINITIONS ::= BEGIN\n"
                     "node%d OBJECT IDENTIFIER ::= { iso %d }\n"
                     "grp%d OBJECT-GROUP OBJECTS { node%d } STATUS current DESCRIPTION \"g\" ::= { iso %d }\n"
                     "cap%d AGENT-CAPABILITIES PRODUCT-RELEASE \"1\" STATUS current DESCRIPTION \"a\" SUPPORTS T045M%d INCLUDES { grp%d } ::= { iso %d }\n"
                     "END\n",
                     i, i, 10000 + i,
                     i, i, 20000 + i,
                     i, i + 1, i + 1, 30000 + i);
        } else {
            snprintf(buf, sizeof(buf),
                     "T045M%d DEFINITIONS ::= BEGIN\n"
                     "node%d OBJECT IDENTIFIER ::= { iso %d }\n"
                     "grp%d OBJECT-GROUP OBJECTS { node%d } STATUS current DESCRIPTION \"g\" ::= { iso %d }\n"
                     "END\n",
                     i, i, 10000 + i,
                     i, i, 20000 + i);
        }
        if (t045_write_mib(dir, fname, buf) != 0)
            return -1;
    }
    return 0;
}

static void
t045_verify_depth_reset(const char *dir, const char *msg)
{
    OK(t045_create_prefixed_chain(dir, "T045RST", "rstNode", 64) == 0,
       "created 64-module depth-reset probe chain");
    OK(add_mibdir(dir) == 64,
       "add_mibdir registered 64-module depth-reset probe chain");
    netsnmp_read_module("T045RST1");
    OK(find_tree_node("rstNode64", which_module("T045RST64")) != NULL, msg);
    t045_cleanup_mibs(dir, "T045RST", 1, 64);
}

#endif /* NETSNMP_DISABLE_MIB_LOADING */

int
run_t045(void)
{
#ifndef NETSNMP_DISABLE_MIB_LOADING
    char            tmp_dir[SNMP_MAXPATH];
    int             rc;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);

    rc = t045_make_tmpdir(tmp_dir, sizeof(tmp_dir));
    OKF(rc == 0, ("t045_make_tmpdir(%s) succeeded", tmp_dir));
    if (rc != 0) {
        netsnmp_ds_shutdown();
        return 1;
    }

    /*
     * 1. Shallow IMPORTS chain within depth limit succeeds cleanly
     */
    {
        const int       n = 16;

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, n, T045_CHAIN_IMPORTS) == 0,
           "created 16-module IMPORTS chain");
        OK(add_mibdir(tmp_dir) == n, "add_mibdir registered 16 modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node1", which_module("T045M1")) != NULL &&
           find_tree_node("node16", which_module("T045M16")) != NULL,
           "16-module IMPORTS chain loads root and leaf modules");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "16-module IMPORTS chain reports zero parse errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, n);
        shutdown_mib();
    }

    /*
     * 2. Deep IMPORTS chain exceeding MAX_MODULE_LOAD_DEPTH stops cleanly
     */
    {
        const int       n = 100;

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, n, T045_CHAIN_IMPORTS) == 0,
           "created 100-module IMPORTS chain");
        OK(add_mibdir(tmp_dir) == n, "add_mibdir registered 100 modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node1", which_module("T045M1")) != NULL &&
           find_tree_node("node64", which_module("T045M64")) != NULL,
           "IMPORTS chain loads modules up to depth limit (64)");
        OK(find_tree_node("node65", which_module("T045M65")) == NULL &&
           find_tree_node("node100", which_module("T045M100")) == NULL,
           "IMPORTS chain stops before depth 65");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "deep IMPORTS chain records exactly one module load depth error");
#endif
        /*
         * Depth counter must unwind back to 0 so later loads succeed
         */
        netsnmp_read_module("T045M100");
        OK(find_tree_node("node100", which_module("T045M100")) != NULL,
           "depth counter resets after rejected IMPORTS chain");
        t045_cleanup_mibs(tmp_dir, "T045M", 1, n);
        t045_verify_depth_reset(tmp_dir,
                                "full depth-64 load succeeds without shutdown_mib after rejected IMPORTS");
        shutdown_mib();
    }

    /*
     * 3. Deep MODULE-COMPLIANCE and AGENT-CAPABILITIES chains stop cleanly
     */
    {
        const int       n = 100;

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, n, T045_CHAIN_COMPLIANCE_CAPABILITIES) == 0,
           "created 100-module MODULE-COMPLIANCE/AGENT-CAPABILITIES chain");
        OK(add_mibdir(tmp_dir) == n,
           "add_mibdir registered 100 compliance/capabilities modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node1", which_module("T045M1")) != NULL &&
           find_tree_node("node64", which_module("T045M64")) != NULL,
           "capabilities-at-64 chain loads modules up to depth limit (64)");
        OK(find_tree_node("node65", which_module("T045M65")) == NULL &&
           find_tree_node("node100", which_module("T045M100")) == NULL,
           "capabilities-at-64 chain stops before depth 65");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "AGENT-CAPABILITIES depth overflow records exactly one error");
#endif
        netsnmp_read_module("T045M100");
        OK(find_tree_node("node100", which_module("T045M100")) != NULL,
           "depth counter resets after rejected capabilities chain");
        t045_cleanup_mibs(tmp_dir, "T045M", 1, n);
        t045_verify_depth_reset(tmp_dir,
                                "full depth-64 load succeeds after rejected capabilities chain");
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 65, T045_CHAIN_COMPLIANCE_ONLY) == 0,
           "created 65-module MODULE-COMPLIANCE-only chain");
        OK(add_mibdir(tmp_dir) == 65,
           "add_mibdir registered 65 compliance modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node64", which_module("T045M64")) != NULL &&
           find_tree_node("node65", which_module("T045M65")) == NULL,
           "MODULE-COMPLIANCE rejects depth 65 after loading depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "MODULE-COMPLIANCE depth overflow records exactly one error");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 65);
        shutdown_mib();

        /*
         * Clean depth-64 acceptance and preloaded targets for compliance /
         * capabilities
         */
        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 64,
                             T045_CHAIN_COMPLIANCE_CAPABILITIES) == 0,
           "created clean 64-module compliance/capabilities chain");
        OK(add_mibdir(tmp_dir) == 64,
           "add_mibdir registered 64 compliance/capabilities modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node64", which_module("T045M64")) != NULL,
           "depth-64 compliance/capabilities chain loads leaf cleanly");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "depth-64 compliance/capabilities chain reports zero errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 63,
                             T045_CHAIN_COMPLIANCE_CAPABILITIES) == 0,
           "created 63-module compliance/capabilities prefix chain");
        OK(t045_write_mib(tmp_dir, "T045CBASE.txt",
                          "T045CBASE DEFINITIONS ::= BEGIN\n"
                          "cbaseNode OBJECT IDENTIFIER ::= { iso 10960 }\n"
                          "cbaseGrp OBJECT-GROUP OBJECTS { cbaseNode } STATUS current DESCRIPTION \"g\" ::= { iso 20960 }\n"
                          "END\n") == 0,
           "created preloaded compliance/capabilities target T045CBASE");
        OK(t045_write_mib(tmp_dir, "T045M63.txt",
                          "T045M63 DEFINITIONS ::= BEGIN\n"
                          "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                          "grp63 OBJECT-GROUP OBJECTS { node63 } STATUS current DESCRIPTION \"g\" ::= { iso 20063 }\n"
                          "cap63 AGENT-CAPABILITIES PRODUCT-RELEASE \"1\" STATUS current DESCRIPTION \"a\" SUPPORTS T045M64 INCLUDES { grp64 } ::= { iso 30063 }\n"
                          "END\n") == 0,
           "updated T045M63 to support T045M64");
        OK(t045_write_mib(tmp_dir, "T045M64.txt",
                          "T045M64 DEFINITIONS ::= BEGIN\n"
                          "node64 OBJECT IDENTIFIER ::= { iso 10064 }\n"
                          "grp64 OBJECT-GROUP OBJECTS { node64 } STATUS current DESCRIPTION \"g\" ::= { iso 20064 }\n"
                          "comp64 MODULE-COMPLIANCE STATUS current DESCRIPTION \"c\" MODULE T045CBASE MANDATORY-GROUPS { cbaseGrp } ::= { iso 30064 }\n"
                          "cap64 AGENT-CAPABILITIES PRODUCT-RELEASE \"1\" STATUS current DESCRIPTION \"a\" SUPPORTS T045CBASE INCLUDES { cbaseGrp } ::= { iso 30065 }\n"
                          "END\n") == 0,
           "created T045M64 referencing preloaded T045CBASE");
        OK(add_mibdir(tmp_dir) == 65,
           "add_mibdir registered 65 modules for preloaded compliance/capabilities");
        netsnmp_read_module("T045CBASE");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("comp64", which_module("T045M64")) != NULL &&
           find_tree_node("cap64", which_module("T045M64")) != NULL,
           "preloaded MODULE-COMPLIANCE and AGENT-CAPABILITIES succeed at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "preloaded MODULE-COMPLIANCE/AGENT-CAPABILITIES at depth 64 has zero errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
        t045_unlink_file(tmp_dir, "T045CBASE.txt");
        shutdown_mib();
    }

    /*
     * 4. Exact depth-64 chain and already-loaded module at depth 64
     */
    {
        const int       n = 64;
        char            buf[256];

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, n, T045_CHAIN_IMPORTS) == 0,
           "created standalone 64-module IMPORTS chain");
        OK(add_mibdir(tmp_dir) == n, "add_mibdir registered 64 modules");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node64", which_module("T045M64")) != NULL,
           "standalone 64-module IMPORTS chain loads leaf module");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "standalone 64-module IMPORTS chain reports zero parse errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, n);
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, n - 1, T045_CHAIN_IMPORTS) == 0,
           "created 63-module prefix chain");
        snprintf(buf, sizeof(buf),
                 "T045BASE DEFINITIONS ::= BEGIN\n"
                 "baseNode OBJECT IDENTIFIER ::= { iso 9998 }\n"
                 "END\n");
        OK(t045_write_mib(tmp_dir, "T045BASE.txt", buf) == 0,
           "created T045BASE module");
        snprintf(buf, sizeof(buf),
                 "T045M64 DEFINITIONS ::= BEGIN\n"
                 "IMPORTS baseNode FROM T045BASE;\n"
                 "node64 OBJECT IDENTIFIER ::= { baseNode 1 }\n"
                 "END\n");
        OK(t045_write_mib(tmp_dir, "T045M64.txt", buf) == 0,
           "created T045M64 importing T045BASE");
        OK(t045_write_mib(tmp_dir, "T045M63.txt",
                          "T045M63 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS node64 FROM T045M64;\n"
                          "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                          "END\n") == 0,
           "updated T045M63 to import T045M64");
        OK(add_mibdir(tmp_dir) == n + 1, "add_mibdir registered 65 modules");
        netsnmp_read_module("T045BASE");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node64", which_module("T045M64")) != NULL,
           "already-loaded module succeeds at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "depth-64 chain importing already-loaded module has zero errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, n);
        t045_unlink_file(tmp_dir, "T045BASE.txt");
        shutdown_mib();
    }

#ifndef NETSNMP_FEATURE_REMOVE_PARSE_ADD_MODULE_REPLACEMENT
    /*
     * 5. Module replacement boundaries, preloaded targets, cycles, and splits
     */
    {
        char            old_name[32], new_name[32];
        int             i;

        netsnmp_init_mib_internals();
        add_module_replacement("T045-CYC-A", "T045-CYC-B", NULL, 0);
        add_module_replacement("T045-CYC-B", "T045-CYC-A", NULL, 0);
        netsnmp_read_module("T045-CYC-A");
        OK(1, "netsnmp_read_module() terminates on replacement cycle");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "replacement cycle stopped before exceeding depth limit");
#endif
        shutdown_mib();

        /*
         * 63 replacement hops + 1 on-disk file load = exact depth 64
         */
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045-REP-63.txt",
                          "T045-REP-63 DEFINITIONS ::= BEGIN\n"
                          "repNode63 OBJECT IDENTIFIER ::= { iso 10963 }\n"
                          "END\n") == 0,
           "created on-disk replacement target at depth 64");
        OK(add_mibdir(tmp_dir) == 1,
           "add_mibdir registered T045-REP-63");
        for (i = 0; i < 63; i++) {
            snprintf(old_name, sizeof(old_name), "T045-REP-%d", i);
            snprintf(new_name, sizeof(new_name), "T045-REP-%d", i + 1);
            add_module_replacement(old_name, new_name, NULL, 0);
        }
        netsnmp_read_module("T045-REP-0");
        OK(find_tree_node("repNode63", which_module("T045-REP-63")) != NULL,
           "63 replacement hops load on-disk module at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "depth-64 replacement chain reports zero errors");
#endif
        t045_unlink_file(tmp_dir, "T045-REP-63.txt");
        shutdown_mib();

        /*
         * 100-step chain stops before loading T045-REP-64 (depth 65) on disk
         */
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045-REP-64.txt",
                          "T045-REP-64 DEFINITIONS ::= BEGIN\n"
                          "repNode64 OBJECT IDENTIFIER ::= { iso 10964 }\n"
                          "END\n") == 0,
           "created on-disk replacement target at depth 65");
        OK(t045_write_mib(tmp_dir, "T045-REP-100.txt",
                          "T045-REP-100 DEFINITIONS ::= BEGIN\n"
                          "repNode100 OBJECT IDENTIFIER ::= { iso 10990 }\n"
                          "END\n") == 0,
           "created on-disk replacement leaf at step 100");
        OK(add_mibdir(tmp_dir) == 2,
           "add_mibdir registered T045-REP-64 and T045-REP-100");
        for (i = 0; i < 100; i++) {
            snprintf(old_name, sizeof(old_name), "T045-REP-%d", i);
            snprintf(new_name, sizeof(new_name), "T045-REP-%d", i + 1);
            add_module_replacement(old_name, new_name, NULL, 0);
        }
        netsnmp_read_module("T045-REP-0");
        OK(find_tree_node("repNode64", which_module("T045-REP-64")) == NULL &&
           find_tree_node("repNode100", which_module("T045-REP-100")) == NULL,
           "100-step replacement chain halts before depth-65 file module");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "100-step replacement chain records exactly one depth error");
#endif
        netsnmp_read_module("T045-REP-64");
        OK(find_tree_node("repNode64", which_module("T045-REP-64")) != NULL,
           "depth counter resets after rejected replacement chain");
        t045_unlink_file(tmp_dir, "T045-REP-64.txt");
        t045_unlink_file(tmp_dir, "T045-REP-100.txt");
        t045_verify_depth_reset(tmp_dir,
                                "full depth-64 load succeeds after rejected replacement chain");
        shutdown_mib();

        /*
         * Preloaded replacement target & multi-symbol FROM overflow at depth 64
         */
        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 63, T045_CHAIN_IMPORTS) == 0,
           "created 63-module chain for depth-64 replacement tests");
        OK(t045_write_mib(tmp_dir, "T045RBASE.txt",
                          "T045RBASE DEFINITIONS ::= BEGIN\n"
                          "rbaseNode OBJECT IDENTIFIER ::= { iso 10965 }\n"
                          "END\n") == 0,
           "created preloaded replacement target T045RBASE");
        OK(t045_write_mib(tmp_dir, "T045M64.txt",
                          "T045M64 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS rbaseNode FROM T045-OLD-PRELOADED;\n"
                          "node64 OBJECT IDENTIFIER ::= { rbaseNode 1 }\n"
                          "END\n") == 0,
           "created T045M64 importing preloaded replacement target");
        OK(t045_write_mib(tmp_dir, "T045M63.txt",
                          "T045M63 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS node64 FROM T045M64;\n"
                          "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                          "END\n") == 0,
           "updated T045M63 to import T045M64");
        add_module_replacement("T045-OLD-PRELOADED", "T045RBASE", "rbaseNode", 0);
        OK(add_mibdir(tmp_dir) == 65,
           "add_mibdir registered 65 modules for preloaded replacement");
        netsnmp_read_module("T045RBASE");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("node64", which_module("T045M64")) != NULL,
           "already-loaded replacement target resolves at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "already-loaded replacement target at depth 64 has zero errors");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
        t045_unlink_file(tmp_dir, "T045RBASE.txt");
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 63, T045_CHAIN_IMPORTS) == 0,
           "created 63-module chain for multi-symbol replacement overflow");
        OK(t045_write_mib(tmp_dir, "T045M64.txt",
                          "T045M64 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS s1, s2, s3, s4 FROM T045-OLD-UNLOADED;\n"
                          "node64 OBJECT IDENTIFIER ::= { iso 10064 }\n"
                          "END\n") == 0,
           "created T045M64 importing 4 symbols from unloaded replacement");
        OK(t045_write_mib(tmp_dir, "T045M63.txt",
                          "T045M63 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS node64 FROM T045M64;\n"
                          "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                          "END\n") == 0,
           "updated T045M63 for multi-symbol replacement test");
        OK(t045_write_mib(tmp_dir, "T045NEWUNLOADED.txt",
                          "T045NEWUNLOADED DEFINITIONS ::= BEGIN\n"
                          "s1 OBJECT IDENTIFIER ::= { iso 10966 }\n"
                          "END\n") == 0,
           "created unloaded replacement target T045NEWUNLOADED");
        add_module_replacement("T045-OLD-UNLOADED", "T045NEWUNLOADED", "s1", 0);
        OK(add_mibdir(tmp_dir) == 65,
           "add_mibdir registered 65 modules for multi-symbol replacement");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("s1", which_module("T045NEWUNLOADED")) == NULL,
           "multi-symbol replacement stopped at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "multi-symbol FROM replacement at depth 64 records one error");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
        t045_unlink_file(tmp_dir, "T045NEWUNLOADED.txt");
        shutdown_mib();

        /*
         * Multi-symbol FROM at depth 63 overflowing inside read_from_file()
         * of an on-disk replacement target (depth 64)
         */
        netsnmp_init_mib_internals();
        OK(t045_create_chain(tmp_dir, 62, T045_CHAIN_IMPORTS) == 0,
           "created 62-module chain for depth-63 replacement overflow");
        OK(t045_write_mib(tmp_dir, "T045M62.txt",
                          "T045M62 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS node63 FROM T045M63;\n"
                          "node62 OBJECT IDENTIFIER ::= { iso 10062 }\n"
                          "END\n") == 0,
           "updated T045M62 for depth-63 replacement test");
        OK(t045_write_mib(tmp_dir, "T045M63.txt",
                          "T045M63 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS s1, s2, s3, s4 FROM T045-OLD-UNLOADED;\n"
                          "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                          "END\n") == 0,
           "created T045M63 importing 4 symbols from unloaded replacement");
        OK(t045_write_mib(tmp_dir, "T045NEWUNLOADED.txt",
                          "T045NEWUNLOADED DEFINITIONS ::= BEGIN\n"
                          "s1 OBJECT IDENTIFIER ::= { iso 10966 }\n"
                          "END\n") == 0,
           "created unloaded replacement target T045NEWUNLOADED");
        add_module_replacement("T045-OLD-UNLOADED", "T045NEWUNLOADED", "s1", 0);
        OK(add_mibdir(tmp_dir) == 64,
           "add_mibdir registered 64 modules for depth-63 replacement");
        netsnmp_read_module("T045M1");
        OK(find_tree_node("s1", which_module("T045NEWUNLOADED")) == NULL,
           "depth-63 on-disk replacement stopped at depth 64");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 1,
           "depth-63 multi-symbol FROM replacement records one error");
#endif
        t045_cleanup_mibs(tmp_dir, "T045M", 1, 63);
        t045_unlink_file(tmp_dir, "T045NEWUNLOADED.txt");
        shutdown_mib();

        /*
         * Multi-symbol FROM overflowing across a 64-hop replacement chain
         */
        {
            char            old_mod[32], new_mod[32];
            int             hop;

            netsnmp_init_mib_internals();
            OK(t045_write_mib(tmp_dir, "T045RTOP.txt",
                              "T045RTOP DEFINITIONS ::= BEGIN\n"
                              "IMPORTS s1, s2, s3, s4 FROM T045RC0;\n"
                              "rtopNode OBJECT IDENTIFIER ::= { iso 10967 }\n"
                              "END\n") == 0,
               "created T045RTOP importing 4 symbols from 64-hop chain");
            for (hop = 0; hop < 64; hop++) {
                snprintf(old_mod, sizeof(old_mod), "T045RC%d", hop);
                snprintf(new_mod, sizeof(new_mod), "T045RC%d", hop + 1);
                add_module_replacement(old_mod, new_mod, NULL, 0);
            }
            OK(add_mibdir(tmp_dir) == 1,
               "add_mibdir registered T045RTOP");
            netsnmp_read_module("T045RTOP");
            OK(find_tree_node("rtopNode", which_module("T045RTOP")) != NULL,
               "T045RTOP loaded after 64-hop replacement overflow");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
            OK(get_mib_parse_error_count() == 1,
               "64-hop replacement chain multi-symbol FROM records one error");
#endif
            t045_unlink_file(tmp_dir, "T045RTOP.txt");
            t045_verify_depth_reset(tmp_dir,
                                    "full depth-64 load succeeds after 64-hop replacement chain overflow");
            shutdown_mib();
        }

        /*
         * Overflowing replacement preserves modid scoping against colliding
         * preloaded symbols, and mixed split FROM clauses resolve preloaded
         * targets regardless of symbol order
         */
        {
            struct tree    *child_tp, *pre_tp;

            netsnmp_init_mib_internals();
            OK(t045_create_chain(tmp_dir, 62, T045_CHAIN_IMPORTS) == 0,
               "created 62-module chain for replacement collider test");
            OK(t045_write_mib(tmp_dir, "T045M62.txt",
                              "T045M62 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS node63 FROM T045M63;\n"
                              "node62 OBJECT IDENTIFIER ::= { iso 10062 }\n"
                              "END\n") == 0,
               "updated T045M62 for collider test");
            OK(t045_write_mib(tmp_dir, "T045M63.txt",
                              "T045M63 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS sharedSym FROM T045-OLD-COL;\n"
                              "child63 OBJECT IDENTIFIER ::= { sharedSym 1 }\n"
                              "END\n") == 0,
               "created T045M63 referencing overflowing replacement symbol");
            OK(t045_write_mib(tmp_dir, "T045UNLCOL.txt",
                              "T045UNLCOL DEFINITIONS ::= BEGIN\n"
                              "sharedSym OBJECT IDENTIFIER ::= { iso 10889 }\n"
                              "END\n") == 0,
               "created unloaded target T045UNLCOL");
            OK(t045_write_mib(tmp_dir, "T045COL.txt",
                              "T045COL DEFINITIONS ::= BEGIN\n"
                              "sharedSym OBJECT IDENTIFIER ::= { iso 10888 }\n"
                              "END\n") == 0,
               "created colliding module T045COL");
            add_module_replacement("T045-OLD-COL", "T045UNLCOL",
                                   "sharedSym", 0);
            OK(add_mibdir(tmp_dir) == 65,
               "add_mibdir registered collider test modules");
            netsnmp_read_module("T045COL");
            netsnmp_read_module("T045M1");
            OK(find_tree_node("child63", which_module("T045M63")) == NULL,
               "depth-63 overflowing replacement scopes modid and prevents wildcard collision");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
            OK(get_mib_parse_error_count() == 1,
               "depth-63 replacement collider test records one depth error");
#endif
            t045_cleanup_mibs(tmp_dir, "T045M", 1, 63);
            t045_unlink_file(tmp_dir, "T045UNLCOL.txt");
            t045_unlink_file(tmp_dir, "T045COL.txt");
            shutdown_mib();

            /* Unloaded then preloaded split symbols in same FROM clause */
            netsnmp_init_mib_internals();
            OK(t045_create_chain(tmp_dir, 63, T045_CHAIN_IMPORTS) == 0,
               "created 63-module chain for mixed split FROM test");
            OK(t045_write_mib(tmp_dir, "T045M63.txt",
                              "T045M63 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS childMix FROM T045M64;\n"
                              "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                              "END\n") == 0,
               "updated T045M63 for mixed split FROM test");
            OK(t045_write_mib(tmp_dir, "T045M64.txt",
                              "T045M64 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS unlSym, preSym FROM T045-MIX;\n"
                              "childMix OBJECT IDENTIFIER ::= { preSym 1 }\n"
                              "END\n") == 0,
               "created T045M64 with unloaded then preloaded split symbols");
            OK(t045_write_mib(tmp_dir, "T045UNLMIX.txt",
                              "T045UNLMIX DEFINITIONS ::= BEGIN\n"
                              "unlSym OBJECT IDENTIFIER ::= { iso 10778 }\n"
                              "END\n") == 0,
               "created T045UNLMIX");
            OK(t045_write_mib(tmp_dir, "T045PREMOD.txt",
                              "T045PREMOD DEFINITIONS ::= BEGIN\n"
                              "preSym OBJECT IDENTIFIER ::= { iso 10777 }\n"
                              "END\n") == 0,
               "created T045PREMOD");
            OK(t045_write_mib(tmp_dir, "T045PRECOL.txt",
                              "T045PRECOL DEFINITIONS ::= BEGIN\n"
                              "preSym OBJECT IDENTIFIER ::= { iso 10888 }\n"
                              "END\n") == 0,
               "created colliding T045PRECOL");
            add_module_replacement("T045-MIX", "T045UNLMIX", "unlSym", 0);
            add_module_replacement("T045-MIX", "T045PREMOD", "preSym", 0);
            OK(add_mibdir(tmp_dir) == 67,
               "add_mibdir registered mixed split FROM modules");
            netsnmp_read_module("T045PREMOD");
            netsnmp_read_module("T045PRECOL");
            netsnmp_read_module("T045M1");
            child_tp = find_tree_node("childMix", which_module("T045M64"));
            pre_tp = find_tree_node("preSym", which_module("T045PREMOD"));
            OK(child_tp != NULL && pre_tp != NULL &&
               child_tp->parent == pre_tp,
               "preloaded split symbol resolves against T045PREMOD after earlier overflow");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
            OK(get_mib_parse_error_count() == 1,
               "mixed split FROM (unloaded first) records one depth error");
#endif
            t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
            t045_unlink_file(tmp_dir, "T045UNLMIX.txt");
            t045_unlink_file(tmp_dir, "T045PREMOD.txt");
            t045_unlink_file(tmp_dir, "T045PRECOL.txt");
            shutdown_mib();

            /* Preloaded then unloaded split symbols (mid-list overflow) */
            netsnmp_init_mib_internals();
            OK(t045_create_chain(tmp_dir, 63, T045_CHAIN_IMPORTS) == 0,
               "created 63-module chain for mid-list split FROM test");
            OK(t045_write_mib(tmp_dir, "T045M63.txt",
                              "T045M63 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS childMix FROM T045M64;\n"
                              "node63 OBJECT IDENTIFIER ::= { iso 10063 }\n"
                              "END\n") == 0,
               "updated T045M63 for mid-list split FROM test");
            OK(t045_write_mib(tmp_dir, "T045M64.txt",
                              "T045M64 DEFINITIONS ::= BEGIN\n"
                              "IMPORTS preSym, unlSym FROM T045-MIX;\n"
                              "childMix OBJECT IDENTIFIER ::= { preSym 1 }\n"
                              "END\n") == 0,
               "created T045M64 with preloaded then unloaded split symbols");
            OK(t045_write_mib(tmp_dir, "T045UNLMIX.txt",
                              "T045UNLMIX DEFINITIONS ::= BEGIN\n"
                              "unlSym OBJECT IDENTIFIER ::= { iso 10778 }\n"
                              "END\n") == 0,
               "created T045UNLMIX for mid-list test");
            OK(t045_write_mib(tmp_dir, "T045PREMOD.txt",
                              "T045PREMOD DEFINITIONS ::= BEGIN\n"
                              "preSym OBJECT IDENTIFIER ::= { iso 10777 }\n"
                              "END\n") == 0,
               "created T045PREMOD for mid-list test");
            add_module_replacement("T045-MIX", "T045UNLMIX", "unlSym", 0);
            add_module_replacement("T045-MIX", "T045PREMOD", "preSym", 0);
            OK(add_mibdir(tmp_dir) == 66,
               "add_mibdir registered mid-list split FROM modules");
            netsnmp_read_module("T045PREMOD");
            netsnmp_read_module("T045M1");
            child_tp = find_tree_node("childMix", which_module("T045M64"));
            pre_tp = find_tree_node("preSym", which_module("T045PREMOD"));
            OK(child_tp != NULL && pre_tp != NULL &&
               child_tp->parent == pre_tp,
               "mid-list split overflow keeps earlier preloaded symbol binding");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
            OK(get_mib_parse_error_count() == 1,
               "mid-list split FROM records one depth error");
#endif
            t045_cleanup_mibs(tmp_dir, "T045M", 1, 64);
            t045_unlink_file(tmp_dir, "T045UNLMIX.txt");
            t045_unlink_file(tmp_dir, "T045PREMOD.txt");
            shutdown_mib();
        }

        /*
         * Active 2-hop virtual replacement-edge cycle inside
         * read_import_replacements() (hits module_load_repl_active() with
         * identifier != NULL) plus fallback and status error paths
         */
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045CYC2C.txt",
                          "T045CYC2C DEFINITIONS ::= BEGIN\n"
                          "IMPORTS foo FROM T045-CYC2-A;\n"
                          "cyc2Node OBJECT IDENTIFIER ::= { iso 10998 }\n"
                          "END\n") == 0,
           "created T045CYC2C for 2-hop active replacement cycle");
        add_module_replacement("T045-CYC2-A", "T045-CYC2-B", NULL, 0);
        add_module_replacement("T045-CYC2-B", "T045CYC2C", NULL, 0);
        OK(add_mibdir(tmp_dir) == 1,
           "add_mibdir registered T045CYC2C");
        netsnmp_read_module("T045-CYC2-A");
        OK(find_tree_node("cyc2Node", which_module("T045CYC2C")) != NULL,
           "read_import_replacements hits and breaks active 2-hop virtual replacement cycle");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "2-hop virtual replacement cycle reports zero errors");
#endif
        t045_unlink_file(tmp_dir, "T045CYC2C.txt");
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045FBTOP.txt",
                          "T045FBTOP DEFINITIONS ::= BEGIN\n"
                          "IMPORTS wantSym FROM T045-FB-OLD;\n"
                          "fbTop OBJECT IDENTIFIER ::= { wantSym 1 }\n"
                          "END\n") == 0,
           "created T045FBTOP for read_import_replacements fallback");
        OK(t045_write_mib(tmp_dir, "T045FBTGT.txt",
                          "T045FBTGT DEFINITIONS ::= BEGIN\n"
                          "wantSym OBJECT IDENTIFIER ::= { iso 10997 }\n"
                          "END\n") == 0,
           "created T045FBTGT");
        add_module_replacement("T045-FB-OLD", "T045FBTGT", "otherSym", 0);
        OK(add_mibdir(tmp_dir) == 2,
           "add_mibdir registered fallback replacement modules");
        netsnmp_read_module("T045FBTOP");
        OK(find_tree_node("fbTop", which_module("T045FBTOP")) != NULL,
           "read_import_replacements untagged fallback loads replacement target");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "read_import_replacements fallback reports zero errors");
#endif
        t045_unlink_file(tmp_dir, "T045FBTOP.txt");
        t045_unlink_file(tmp_dir, "T045FBTGT.txt");
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045SYNNEW.txt",
                          "T045SYNNEW DEFINITIONS ::= BEGIN\n"
                          "X DEFINITIONS ::= BEGIN\n") == 0,
           "created syntax-error replacement target T045SYNNEW");
        add_module_replacement("T045-SYN-OLD", "T045SYNNEW", NULL, 0);
        add_module_replacement("T045-MISS-OLD", "T045MISSNEW", NULL, 0);
        OK(add_mibdir(tmp_dir) == 1,
           "add_mibdir registered syntax-error replacement module");
        netsnmp_read_module("T045-SYN-OLD");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() > 0,
           "syntax-error replacement records parse error");
#endif
        netsnmp_read_module("T045-MISS-OLD");
        t045_unlink_file(tmp_dir, "T045SYNNEW.txt");
        t045_verify_depth_reset(tmp_dir,
                                "depth resets after syntax-error and missing replacement targets");
        shutdown_mib();

        /*
         * Active replacement-edge cycle inside read_import_replacements()
         */
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045IMPB.txt",
                          "T045IMPB DEFINITIONS ::= BEGIN\n"
                          "IMPORTS foo FROM T045-IMP-OLD;\n"
                          "impNode OBJECT IDENTIFIER ::= { iso 10999 }\n"
                          "END\n") == 0,
           "created replaced module re-importing active old_module");
        add_module_replacement("T045-IMP-OLD", "T045IMPB", "foo", 0);
        OK(add_mibdir(tmp_dir) == 1,
           "add_mibdir registered T045IMPB");
        netsnmp_read_module("T045-IMP-OLD");
        OK(find_tree_node("impNode", which_module("T045IMPB")) != NULL,
           "read_import_replacements breaks active replacement cycle cleanly");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "read_import_replacements cycle reports zero errors");
#endif
        t045_unlink_file(tmp_dir, "T045IMPB.txt");
        shutdown_mib();

        /*
         * 1-to-many split replacements must not falsely trigger cycle skip
         */
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045SPLITTOP.txt",
                          "T045SPLITTOP DEFINITIONS ::= BEGIN\n"
                          "IMPORTS symA FROM T045-SPLIT;\n"
                          "topNode OBJECT IDENTIFIER ::= { symA 1 }\n"
                          "END\n") == 0,
           "created T045SPLITTOP");
        OK(t045_write_mib(tmp_dir, "T045SPLITA.txt",
                          "T045SPLITA DEFINITIONS ::= BEGIN\n"
                          "IMPORTS symB FROM T045-SPLIT;\n"
                          "symA OBJECT IDENTIFIER ::= { symB 1 }\n"
                          "END\n") == 0,
           "created T045SPLITA");
        OK(t045_write_mib(tmp_dir, "T045SPLITB.txt",
                          "T045SPLITB DEFINITIONS ::= BEGIN\n"
                          "symB OBJECT IDENTIFIER ::= { iso 10991 }\n"
                          "END\n") == 0,
           "created T045SPLITB");
        add_module_replacement("T045-SPLIT", "T045SPLITA", "symA", 0);
        add_module_replacement("T045-SPLIT", "T045SPLITB", "symB", 0);
        OK(add_mibdir(tmp_dir) == 3,
           "add_mibdir registered split replacement modules");
        netsnmp_read_module("T045SPLITTOP");
        OK(find_tree_node("symB", which_module("T045SPLITB")) != NULL &&
           find_tree_node("symA", which_module("T045SPLITA")) != NULL &&
           find_tree_node("topNode", which_module("T045SPLITTOP")) != NULL,
           "split replacement loads both distinct target modules");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "split replacement reports zero parse errors");
#endif
        t045_unlink_file(tmp_dir, "T045SPLITTOP.txt");
        t045_unlink_file(tmp_dir, "T045SPLITA.txt");
        t045_unlink_file(tmp_dir, "T045SPLITB.txt");
        shutdown_mib();
    }
#endif /* NETSNMP_FEATURE_REMOVE_PARSE_ADD_MODULE_REPLACEMENT */

    /*
     * 6. fopen() failure unwind, file-based cycles, and multi-module files
     */
    {
        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045VANISH.txt",
                          "T045VANISH DEFINITIONS ::= BEGIN\n"
                          "vanishNode OBJECT IDENTIFIER ::= { iso 10992 }\n"
                          "END\n") == 0,
           "created removable MIB file");
        OK(t045_write_mib(tmp_dir, "T045AFTER.txt",
                          "T045AFTER DEFINITIONS ::= BEGIN\n"
                          "afterNode OBJECT IDENTIFIER ::= { iso 10993 }\n"
                          "END\n") == 0,
           "created follow-up MIB file");
        OK(add_mibdir(tmp_dir) == 2,
           "add_mibdir registered T045VANISH and T045AFTER");
        t045_unlink_file(tmp_dir, "T045VANISH.txt");
        netsnmp_read_module("T045VANISH");
        netsnmp_read_module("T045AFTER");
        OK(find_tree_node("vanishNode", which_module("T045VANISH")) == NULL &&
           find_tree_node("afterNode", which_module("T045AFTER")) != NULL,
           "fopen failure unwinds module_load_depth cleanly");
        t045_unlink_file(tmp_dir, "T045AFTER.txt");
        t045_verify_depth_reset(tmp_dir,
                                "full depth-64 load succeeds without shutdown_mib after fopen failure");
        shutdown_mib();

        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045CYCA.txt",
                          "T045CYCA DEFINITIONS ::= BEGIN\n"
                          "IMPORTS cycB FROM T045CYCB;\n"
                          "cycA OBJECT IDENTIFIER ::= { cycB 1 }\n"
                          "END\n") == 0,
           "created cyclic module T045CYCA");
        OK(t045_write_mib(tmp_dir, "T045CYCB.txt",
                          "T045CYCB DEFINITIONS ::= BEGIN\n"
                          "IMPORTS cycA FROM T045CYCA;\n"
                          "cycB OBJECT IDENTIFIER ::= { iso 10994 }\n"
                          "END\n") == 0,
           "created cyclic module T045CYCB");
        OK(t045_write_mib(tmp_dir, "T045MULTI.txt",
                          "T045MULTI1 DEFINITIONS ::= BEGIN\n"
                          "m1Node OBJECT IDENTIFIER ::= { iso 10995 }\n"
                          "END\n"
                          "T045MULTI2 DEFINITIONS ::= BEGIN\n"
                          "IMPORTS m1Node FROM T045MULTI1;\n"
                          "m2Node OBJECT IDENTIFIER ::= { m1Node 1 }\n"
                          "END\n") == 0,
           "created multi-module file T045MULTI.txt");
        OK(add_mibdir(tmp_dir) == 3,
           "add_mibdir registered cyclic and multi-module files");
        netsnmp_read_module("T045CYCA");
        netsnmp_read_module("T045MULTI1");
        OK(find_tree_node("cycA", which_module("T045CYCA")) != NULL &&
           find_tree_node("cycB", which_module("T045CYCB")) != NULL &&
           find_tree_node("m2Node", which_module("T045MULTI2")) != NULL,
           "file-based IMPORTS cycle and multi-module file load cleanly");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "file-based IMPORTS cycle and multi-module file report zero errors");
#endif
        t045_unlink_file(tmp_dir, "T045CYCA.txt");
        t045_unlink_file(tmp_dir, "T045CYCB.txt");
        t045_unlink_file(tmp_dir, "T045MULTI.txt");
        shutdown_mib();
    }

    /*
     * 7. Heap-allocated quoted_string_buffer preserves >256-byte
     * DESCRIPTION/REFERENCE text across SAVE_MIB_DESCRS paths
     */
    {
        int             saved_descr;
        char            long_desc[320], long_ref[320];
        char            mib_buf[4096];
        struct tree    *tp;
        int             long_mod;

        memset(long_desc, 'd', 280);
        long_desc[280] = '\0';
        memset(long_ref, 'r', 280);
        long_ref[280] = '\0';

        saved_descr = netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                             NETSNMP_DS_LIB_SAVE_MIB_DESCRS);
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_SAVE_MIB_DESCRS, 1);

        netsnmp_init_mib_internals();
        OK(t045_write_mib(tmp_dir, "T045LONGSUP.txt",
                          "T045LONGSUP DEFINITIONS ::= BEGIN\n"
                          "supObj OBJECT IDENTIFIER ::= { iso 10969 }\n"
                          "supGrp OBJECT-GROUP\n"
                          "  OBJECTS { supObj }\n"
                          "  STATUS current\n"
                          "  DESCRIPTION \"g\"\n"
                          "  ::= { iso 10968 }\n"
                          "END\n") == 0,
           "created T045LONGSUP support module for long-string test");
        snprintf(mib_buf, sizeof(mib_buf),
                 "T045LONG DEFINITIONS ::= BEGIN\n"
                 "longModId MODULE-IDENTITY\n"
                 "  LAST-UPDATED \"202601010000Z\"\n"
                 "  ORGANIZATION \"org\"\n"
                 "  CONTACT-INFO \"contact\"\n"
                 "  DESCRIPTION \"%s\"\n"
                 "  ::= { iso 10970 }\n"
                 "LongTC ::= TEXTUAL-CONVENTION\n"
                 "  DISPLAY-HINT \"d\"\n"
                 "  STATUS current\n"
                 "  DESCRIPTION \"%s\"\n"
                 "  SYNTAX INTEGER\n"
                 "longTcObj OBJECT-TYPE\n"
                 "  SYNTAX LongTC\n"
                 "  MAX-ACCESS read-only\n"
                 "  STATUS current\n"
                 "  DESCRIPTION \"o\"\n"
                 "  ::= { iso 10971 }\n"
                 "longComp MODULE-COMPLIANCE\n"
                 "  STATUS current\n"
                 "  DESCRIPTION \"%s\"\n"
                 "  REFERENCE \"%s\"\n"
                 "  MODULE T045LONGSUP\n"
                 "    MANDATORY-GROUPS { supGrp }\n"
                 "  ::= { iso 10973 }\n"
                 "longCap AGENT-CAPABILITIES\n"
                 "  PRODUCT-RELEASE \"1\"\n"
                 "  STATUS current\n"
                 "  DESCRIPTION \"%s\"\n"
                 "  REFERENCE \"%s\"\n"
                 "  SUPPORTS T045LONGSUP\n"
                 "    INCLUDES { supGrp }\n"
                 "    VARIATION supObj\n"
                 "    DESCRIPTION \"%s\"\n"
                 "  ::= { iso 10974 }\n"
                 "END\n",
                 long_desc, long_desc, long_desc, long_ref,
                 long_desc, long_ref, long_desc);
        OK(t045_write_mib(tmp_dir, "T045LONG.txt", mib_buf) == 0,
           "created T045LONG with >256-byte descriptions and references");
        OK(add_mibdir(tmp_dir) == 2,
           "add_mibdir registered T045LONGSUP and T045LONG");
        netsnmp_read_module("T045LONGSUP");
        netsnmp_read_module("T045LONG");
        long_mod = which_module("T045LONG");
        tp = find_tree_node("longModId", long_mod);
        OK(tp != NULL && tp->description != NULL &&
           strlen(tp->description) == 280,
           "MODULE-IDENTITY preserves 280-byte DESCRIPTION");
        tp = find_tree_node("longTcObj", long_mod);
        OK(tp != NULL, "TEXTUAL-CONVENTION longTcObj resolved");
#ifndef NETSNMP_FEATURE_REMOVE_GET_TC_DESCRIPTION
        OK(tp != NULL && get_tc_description(tp->tc_index) != NULL &&
           strlen(get_tc_description(tp->tc_index)) == 280,
           "TEXTUAL-CONVENTION preserves 280-byte DESCRIPTION");
#endif
        tp = find_tree_node("longComp", long_mod);
        OK(tp != NULL && tp->description != NULL &&
           strlen(tp->description) == 280 &&
           tp->reference != NULL && strlen(tp->reference) == 280,
           "MODULE-COMPLIANCE preserves 280-byte DESCRIPTION and REFERENCE");
        tp = find_tree_node("longCap", long_mod);
        OK(tp != NULL && tp->description != NULL &&
           strlen(tp->description) == 280 &&
           tp->reference != NULL && strlen(tp->reference) == 280,
           "AGENT-CAPABILITIES preserves 280-byte DESCRIPTION, REFERENCE, and VARIATION");
#ifndef NETSNMP_FEATURE_REMOVE_PARSE_GET_ERROR_COUNT
        OK(get_mib_parse_error_count() == 0,
           "T045LONG reports zero parse errors");
#endif
        t045_unlink_file(tmp_dir, "T045LONGSUP.txt");
        t045_unlink_file(tmp_dir, "T045LONG.txt");
        shutdown_mib();
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_SAVE_MIB_DESCRS, saved_descr);
    }

    rmdir(tmp_dir);
    netsnmp_ds_shutdown();
#else
    OK(1, "MIB loading disabled");
#endif /* NETSNMP_DISABLE_MIB_LOADING */
