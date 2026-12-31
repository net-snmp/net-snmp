/* HEADER Testing com2sec with a host name that has multiple IPv4 addresses */
#if !defined(NETSNMP_TRANSPORT_UDP_DOMAIN) || !defined(HAVE_GETADDRINFO) || \
    defined(WIN32) || defined(DNSSEC_LOCAL_VALIDATION) || \
    (defined(NETSNMP_DISABLE_SNMPV1) && defined(NETSNMP_DISABLE_SNMPV2C))
printf("1..0 # skip UDP, getaddrinfo() or community support not available\n");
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

#include <net-snmp/library/snmpUDPDomain.h>

static int t140_lookups;

/*
 * Replace the C library functions such that this test does not depend on a DNS
 * server or on /etc/hosts. multi.invalid has the addresses 192.0.2.1 ..
 * 192.0.2.3.
 */
void
freeaddrinfo(struct addrinfo *res)
{
    while (res) {
        struct addrinfo *next = res->ai_next;

        free(res);
        res = next;
    }
}

int
getaddrinfo(const char *node, const char *service,
            const struct addrinfo *hints, struct addrinfo **res)
{
    int i;

    (void)service;
    t140_lookups++;
    *res = NULL;
    if (!node || strcmp(node, "multi.invalid") != 0 || !hints ||
        hints->ai_family != AF_INET)
        return EAI_NONAME;
    for (i = 3; i > 0; i--) {
        struct {
            struct addrinfo    ai;
            struct sockaddr_in sin;
        } *e = calloc(1, sizeof(*e));

        if (!e) {
            freeaddrinfo(*res);
            *res = NULL;
            return EAI_MEMORY;
        }
        e->sin.sin_family = AF_INET;
        e->sin.sin_addr.s_addr = htonl(0xc0000200 + i);
        e->ai.ai_family = AF_INET;
        e->ai.ai_socktype = SOCK_DGRAM;
        e->ai.ai_addrlen = sizeof(e->sin);
        e->ai.ai_addr = (struct sockaddr *)&e->sin;
        e->ai.ai_next = *res;
        *res = &e->ai;
    }
    return 0;
}

#if defined(HAVE_GETNETGRENT) && defined(HAVE_ENDNETGRENT) && \
    defined(__GLIBC__)
#define T140_NETGROUP 1

/* The hosts of the netgroup "group". NULL is a wildcard. */
static const char *const t140_group[] = {
    "unresolvable.invalid", NULL, "192.0.2.2", "multi.invalid"
};
static int t140_group_idx, t140_group_calls;

int
setnetgrent(const char *netgroup)
{
    t140_group_calls++;
    t140_group_idx = 0;
    return strcmp(netgroup, "group") == 0;
}

int
getnetgrent(char **host, char **user, char **domain)
{
    if (t140_group_idx >= (int)(sizeof(t140_group) / sizeof(t140_group[0])))
        return 0;
    *host = NETSNMP_REMOVE_CONST(char *, t140_group[t140_group_idx++]);
    *user = NULL;
    *domain = NULL;
    return 1;
}

void
endnetgrent(void)
{
}
#endif

static void
t140_config(const char *line)
{
    char buf[128];

    snprintf(buf, sizeof(buf), "%s", line);
    netsnmp_udp_parse_security("com2sec", buf);
}

/* Return the security name for a request from 192.0.2.<host>. */
static const char *
t140_secname(const char *community, int host)
{
    netsnmp_indexed_addr_pair pair;
    const char *sec_name = NULL, *context = NULL;

    memset(&pair, 0, sizeof(pair));
    pair.remote_addr.sin.sin_family = AF_INET;
    pair.remote_addr.sin.sin_addr.s_addr = htonl(0xc0000200 + host);
    netsnmp_udp_getSecName(&pair, sizeof(pair), community, strlen(community),
                           &sec_name, &context);
    return sec_name ? sec_name : "(none)";
}

int
run_t140(void)
{
    int i, lookups;

    t140_config("sec !multi.invalid denied");
    if (t140_lookups == 0) {
        printf("1..0 # skip getaddrinfo() can't be replaced\n");
        __did_plan = 1;
        return 0;
    }
    t140_config("sec default denied");
    t140_config("sec multi.invalid permitted");
    /* 192.0.2.2/31 is valid but 192.0.2.1/31 and 192.0.2.3/31 are not. */
    t140_config("sec multi.invalid/31 mismatch");
    lookups = t140_lookups;
    t140_config("sec 192.0.2.2 literal");
    OKF(t140_lookups == lookups, ("no lookup for a dotted quad"));

    for (i = 1; i <= 4; i++) {
        const char *name = t140_secname("denied", i);

        OKF(strcmp(name, i <= 3 ? "(none)" : "sec") == 0,
            ("!multi.invalid + default: 192.0.2.%d -> %s", i, name));
    }
    for (i = 1; i <= 4; i++) {
        const char *name = t140_secname("permitted", i);

        OKF(strcmp(name, i <= 3 ? "sec" : "(none)") == 0,
            ("multi: 192.0.2.%d -> %s", i, name));
    }
    for (i = 1; i <= 4; i++) {
        const char *name = t140_secname("mismatch", i);

        OKF(strcmp(name, "(none)") == 0,
            ("multi/31: 192.0.2.%d -> %s", i, name));
    }
    for (i = 1; i <= 4; i++) {
        const char *name = t140_secname("literal", i);

        OKF(strcmp(name, i == 2 ? "sec" : "(none)") == 0,
            ("192.0.2.2: 192.0.2.%d -> %s", i, name));
    }
#ifdef T140_NETGROUP
    t140_config("sec !@group netgroup");
    t140_config("sec default netgroup");
    OKF(t140_group_calls == 1, ("netgroup functions have been replaced"));
    for (i = 1; i <= 4; i++) {
        const char *name = t140_secname("netgroup", i);

        OKF(strcmp(name, i <= 3 ? "(none)" : "sec") == 0,
            ("!@group + default: 192.0.2.%d -> %s", i, name));
    }
#endif
    return 0;
#endif
