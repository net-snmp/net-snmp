/* HEADER Testing that debug output does not include USM pass phrases and keys */
    int run_t144(void);
    int rc = run_t144();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/callback.h>

#if !defined(NETSNMP_NO_DEBUGGING) && \
    !defined(NETSNMP_ENABLE_TESTING_CODE) && \
    defined(NETSNMP_PERSISTENT_DIRECTORY) && \
    defined(NETSNMP_SECMOD_USM) && !defined(NETSNMP_DISABLE_SHA1) && \
    !defined(NETSNMP_FEATURE_REMOVE_USM_KEYTOOLS) && \
    (defined(NETSNMP_USE_OPENSSL) || defined(NETSNMP_USE_INTERNAL_CRYPTO) || \
     defined(NETSNMP_USE_PKCS11))
#define T144_SUPPORTED 1

/* Every dummy pass phrase and key below contains one of these strings. */
#define PASS "dummy-secret"
#define KEY  "5ec2e75ec2e7"

#define ENGINE_ID "0x8000000001020304"

static char     log_buf[256 * 1024];
static size_t   log_len;

static int
t144_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    const struct snmp_log_message *slm = serverarg;
    size_t          len = strlen(slm->msg);

    if (len < sizeof(log_buf) - log_len) {
        memcpy(log_buf + log_len, slm->msg, len + 1);
        log_len += len;
    }
    return 0;
}

/* Checks what has been logged since the previous call. */
static void
t144_check(const char *what, const char *expected)
{
    OKF(strstr(log_buf, PASS) == NULL && strstr(log_buf, KEY) == NULL,
        ("%s: no pass phrase or key", what));
    OKF(strstr(log_buf, expected) != NULL, ("%s: \"%s\"", what, expected));
    log_len = 0;
    log_buf[0] = '\0';
}

static void
t144_proc(int argc, char *const *argv, int opt)
{
}

static void
t144_config(const char *directive, const char *args, const char *expected)
{
    char            line[256];

    snprintf(line, sizeof(line), "%s%s", directive, args);
    netsnmp_config(line);
    t144_check(directive, expected);
}

static void
t144_parse_args(void)
{
    static const char *const args[] = {
        "test", "-v3", "-u", "visible-user", "-l", "authPriv",
        "-A", PASS "-A", "-X", PASS "-X", "-3k", "0x" KEY, "-3K0x" KEY,
        "-YdefAuthMasterKey 0x" KEY, "--defPrivPassphrase=" PASS "-long",
        "127.0.0.1"
    };
    char           *argv[sizeof(args) / sizeof(args[0]) + 1];
    int             argc = sizeof(args) / sizeof(args[0]);
    netsnmp_session session;
    int             i;

    for (i = 0; i < argc; i++)
        argv[i] = strdup(args[i]);
    argv[argc] = NULL;
    OK(netsnmp_parse_args(argc, argv, &session, "", t144_proc, 0) == argc,
       "netsnmp_parse_args()");
    OK(strstr(log_buf, "A (optarg <hidden>)") &&
       strstr(log_buf, "processing memory: defAuthMasterKey <hidden>") &&
       strstr(log_buf, "remembering line \"defPrivPassphrase <hidden>\""),
       "options: pass phrases and keys are marked as hidden");
    t144_check("options", "u (optarg visible-user)");
    netsnmp_cleanup_session(&session);
    for (i = 0; i < argc; i++)
        free(argv[i]);
}

static void
t144_invalid_option(void)
{
    char            name[] = "test", pass_opt[] = "-A", pass[] = PASS "-A";
    char            invalid[] = "-Q", host[] = "127.0.0.1";
    char           *argv[] = { name, pass_opt, pass, invalid, host, NULL };
    netsnmp_session session;

    opterr = 0;
    OK(netsnmp_parse_args(5, argv, &session, "", t144_proc,
                          NETSNMP_PARSE_ARGS_NOZERO) < 0,
       "an invalid option is refused");
    opterr = 1;
    t144_check("invalid option", "A (optarg <hidden>)");
    netsnmp_cleanup_session(&session);
}

static void
t144_files(void)
{
    char            name[] = "/tmp/T144XXXXXX";
    char            line[256] = "";
    FILE           *fp;
    int             fd = mkstemp(name);

    OK(fd >= 0, "mkstemp()");
    if (fd < 0)
        return;
    fp = fdopen(fd, "w");
    fprintf(fp, "# defPassphrase " PASS "\n"
            "defAuthPassphrase " PASS "\n"
            "[snmp] DEFPRIVPASSPHRASE \"" PASS "\"\n"
            "defSecurityName visible-name\n");
    fclose(fp);
    read_config_with_type(name, "snmp");
    OK(strstr(log_buf, ":1 examining: # defPassphrase <hidden>") &&
       strstr(log_buf, ":2 examining: defAuthPassphrase <hidden>") &&
       strstr(log_buf, ":3 examining: [snmp] DEFPRIVPASSPHRASE <hidden>"),
       "file: directive names are logged");
    t144_check("file", ":4 examining: defSecurityName visible-name");
    OK(strcmp(netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                    NETSNMP_DS_LIB_PRIVPASSPHRASE),
              PASS) == 0, "the pass phrase itself is not changed");

    setenv("SNMP_PERSISTENT_FILE", name, 1);
    read_config_store("t144", "usmUser 1 3 0x01 \"u\" \"u\" NULL .0 0x" KEY
                      " .0 0x" KEY " \"\"");
    t144_check("store", "storing: usmUser <hidden>");
    read_config_store("t144", "engineBoots 7");
    t144_check("store", "storing: engineBoots 7");
    fp = fopen(name, "r");
    while (fp && fgets(line, sizeof(line), fp) &&
           strncmp(line, "usmUser", 7) != 0)
        ;
    if (fp)
        fclose(fp);
    OK(strstr(line, "0x" KEY " .0 0x" KEY) != NULL,
       "the keys are still stored");
    unsetenv("SNMP_PERSISTENT_FILE");
    unlink(name);
}

#endif

int
run_t144(void)
{
#ifndef T144_SUPPORTED
    printf("1..0 # skip needs USM with SHA, debugging and no testing code\n");
    __did_plan = 1;
#else
    static u_char   engine_id[] = { 0x80, 0, 0, 0, 1, 2, 3, 4 };
    u_char          old_key[20], new_key[20], kc[40];
    size_t          kc_len = sizeof(kc);

    /* Do not read the configuration files of the user who runs the test. */
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_READ_CONFIGS, 1);
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_disable_log();
    snmp_enable_calllog();
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_LOGGING,
                           t144_log_cb, NULL);
    debug_register_tokens("ALL");
    snmp_set_do_debugging(1);

    t144_parse_args();
    t144_invalid_option();

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
    t144_files();
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);

    init_usm_conf("snmp");
    t144_config("createUser", " -e " ENGINE_ID " u SHA " PASS "-a AES " PASS,
                "remembering line \"createUser <hidden>\"");
    OK(usm_get_user(engine_id, sizeof(engine_id), "u") != NULL,
       "createUser created the user");
    t144_config("userSetAuthPass", " u " ENGINE_ID " " PASS "-new",
                "remembering line \"userSetAuthPass <hidden>\"");
    t144_config("userSetPrivPass", " u * " PASS "-new",
                "remembering line \"userSetPrivPass <hidden>\"");
    t144_config("userSetPrivLocalKey",
                " u " ENGINE_ID " 0x" KEY "00112233445566778899",
                "remembering line \"userSetPrivLocalKey <hidden>\"");
    t144_config("[snmp] defPassphrase", "=" PASS,
                "remembering line \"[snmp] defPassphrase <hidden>\"");
    t144_config("defPrivLocalizedKey", "\t0x" KEY,
                "Calling it: defPrivLocalizedKey / <hidden>");
    t144_config("trapsess", " -v3 -A " PASS " -X " PASS " 127.0.0.1",
                "remembering line \"trapsess <hidden>\"");
    t144_config("defContext", " visible-context",
                "Calling it: defContext / visible-context");

    memset(old_key, 1, sizeof(old_key));
    memset(new_key, 2, sizeof(new_key));
    encode_keychange(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                     old_key, sizeof(old_key), new_key, sizeof(new_key),
                     kc, &kc_len);
    OK(strstr(log_buf, "^ 0x2") == NULL,
       "encode_keychange: no bytes of the new key");
    t144_check("encode_keychange", "oldkey_len 20, newkey_len 20");

    snmp_set_do_debugging(0);
    snmp_shutdown("snmpapp");
#endif
