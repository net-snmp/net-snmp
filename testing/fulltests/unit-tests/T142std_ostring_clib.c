/* HEADER Test that STD transport honors TAddress octet-string length */
#if !defined(NETSNMP_TRANSPORT_STD_DOMAIN) || \
    defined(NETSNMP_FEATURE_REMOVE_TDOMAIN_TRANSPORT_OID)
printf("1..0 # skip STD transport or tdomain transport oid not available\n");
__did_plan = 1;
return 0;
#else
    int run_t142(void);
    int rc = run_t142();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#include <net-snmp/library/snmpSTDDomain.h>

int
run_t142(void)
{
    static const oid std_domain[] = { TRANSPORT_DOMAIN_STD_IP };
    netsnmp_transport *t;
    netsnmp_std_data *std_data;
    char           *std_buf;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_snmp("T142std_ostring");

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

    snmp_shutdown("T142std_ostring");
    return 0;
#endif
