/* HEADER Test that Unix and STD transports honor TAddress octet-string length */
#if (!defined(NETSNMP_TRANSPORT_UNIX_DOMAIN) && \
     !defined(NETSNMP_TRANSPORT_STD_DOMAIN)) || \
    defined(NETSNMP_FEATURE_REMOVE_TDOMAIN_TRANSPORT_OID)
printf("1..0 # skip Unix and STD transports or tdomain transport oid not available\n");
__did_plan = 1;
return 0;
#else
    int run_t140(void);
    int rc = run_t140();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
#include <net-snmp/library/snmpUnixDomain.h>
#endif
#ifdef NETSNMP_TRANSPORT_STD_DOMAIN
#include <net-snmp/library/snmpSTDDomain.h>
#endif

int
run_t140(void)
{
    netsnmp_transport *t;
#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
    static const oid unix_domain[] = { TRANSPORT_DOMAIN_LOCAL };
    struct sockaddr_un sa;
    char            path[64];
    char           *unix_buf;
    size_t          path_len;
    int             i;
#endif
#ifdef NETSNMP_TRANSPORT_STD_DOMAIN
    static const oid std_domain[] = { TRANSPORT_DOMAIN_STD_IP };
    netsnmp_std_data *std_data;
    char           *std_buf;
#endif

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T140transport_ostring");

#ifdef NETSNMP_TRANSPORT_UNIX_DOMAIN
    /*
     * Allocate exactly the address length, with no trailing NUL. The
     * transport must use only the supplied length. The second round counts
     * a trailing NUL in the length, which must give the same path.
     */
    snprintf(path, sizeof(path), "/tmp/netsnmp-t140-%d", (int) getpid());
    path_len = strlen(path);
    for (i = 0; i < 2; i++) {
        unix_buf = malloc(path_len + i);
        OKF(unix_buf != NULL, ("allocate Unix TAddress buffer"));
        if (unix_buf == NULL)
            continue;
        memcpy(unix_buf, path, path_len + i);
        t = netsnmp_tdomain_transport_oid(unix_domain, OID_LENGTH(unix_domain),
                                          (const u_char *) unix_buf,
                                          path_len + i, 1);
        OKF(t != NULL, ("Unix transport created from TAddress %s",
                        i ? "with trailing NUL" : "without trailing NUL"));
        if (t != NULL) {
            OKF(t->local != NULL && strcmp((char *) t->local, path) == 0,
                ("Unix socket path is '%s'",
                 t->local ? (char *) t->local : "(null)"));
            if (t->f_close)
                t->f_close(t);
            netsnmp_transport_free(t);
        } else {
            OK(1, "Unix socket path # SKIP transport was not created");
        }
        free(unix_buf);
    }

    t = netsnmp_tdomain_transport_oid(unix_domain, OID_LENGTH(unix_domain),
                                      NULL, 5, 1);
    OKF(t == NULL, ("Unix transport refuses a NULL TAddress"));
    netsnmp_transport_free(t);

    t = netsnmp_tdomain_transport_oid(unix_domain, OID_LENGTH(unix_domain),
                                      (const u_char *) "\0foo", 4, 1);
    OKF(t == NULL, ("Unix transport refuses a TAddress with a leading NUL"));
    netsnmp_transport_free(t);

    unix_buf = malloc(sizeof(sa.sun_path));
    OKF(unix_buf != NULL, ("allocate long Unix TAddress buffer"));
    if (unix_buf != NULL) {
        memset(unix_buf, 'a', sizeof(sa.sun_path));
        t = netsnmp_tdomain_transport_oid(unix_domain, OID_LENGTH(unix_domain),
                                          (const u_char *) unix_buf,
                                          sizeof(sa.sun_path), 1);
        OKF(t == NULL, ("Unix transport refuses a path that does not fit"));
        netsnmp_transport_free(t);
        free(unix_buf);
    }
#endif

#ifdef NETSNMP_TRANSPORT_STD_DOMAIN
    std_buf = malloc(4);
    OKF(std_buf != NULL, ("allocate STD TAddress buffer"));
    if (std_buf != NULL) {
        memcpy(std_buf, "true", 4);
        t = netsnmp_tdomain_transport_oid(std_domain, OID_LENGTH(std_domain),
                                          (const u_char *) std_buf, 4, 0);
        OKF(t != NULL, ("STD transport created from unterminated TAddress"));
        if (t != NULL) {
            std_data = (netsnmp_std_data *) t->data;
            OKF(std_data != NULL && std_data->prog != NULL &&
                strcmp(std_data->prog, "true") == 0,
                ("STD program name is '%s'",
                 (std_data && std_data->prog) ? std_data->prog : "(null)"));
            if (t->f_close)
                t->f_close(t);
            netsnmp_transport_free(t);
        } else {
            OK(1, "STD program name # SKIP transport was not created");
        }
        free(std_buf);
    }

    t = netsnmp_tdomain_transport_oid(std_domain, OID_LENGTH(std_domain),
                                      NULL, 5, 0);
    OKF(t == NULL, ("STD transport refuses a NULL TAddress"));
    netsnmp_transport_free(t);

    t = netsnmp_tdomain_transport_oid(std_domain, OID_LENGTH(std_domain),
                                      (const u_char *) "\0foo", 4, 0);
    OKF(t == NULL, ("STD transport refuses a TAddress with a leading NUL"));
    netsnmp_transport_free(t);
#endif

    snmp_shutdown("T140transport_ostring");
    return 0;
#endif
