/* HEADER Testing that request and message IDs are unique and not sequential */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>

#define N 0x7fff

{
    static char seen[N + 1];
    static long id[N];
    long (*const next_id[2])(void) = { snmp_get_next_reqid,
                                       snmp_get_next_msgid };
    static const char *const name[2] = { "request", "message" };
    netsnmp_session          session;
    int                      i, k, bits, in_range, sequential, duplicates;

    /* Initializes the request ID and message ID generators. */
    snmp_sess_init(&session);

    for (k = 0; k < 2; k++) {
        for (bits = 31; bits >= 15; bits -= 16) {
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_16BIT_IDS, bits == 15);
            in_range = 1;
            sequential = 0;
            for (i = 0; i < N; i++) {
                id[i] = next_id[k]();
                if (id[i] < 1 || id[i] > (bits == 15 ? 0x7fff : 0x7fffffff))
                    in_range = 0;
                if (i > 0 && id[i] - 1 == id[i - 1])
                    sequential++;
            }
            OKF(in_range, ("%d-bit %s IDs are in range", bits, name[k]));
            /*
             * A random order of N IDs has about one such pair, a counter has
             * N - 1.
             */
            OKF(sequential < 100, ("%d-bit %s IDs are not sequential (%d)",
                                   bits, name[k], sequential));
            if (bits != 15 || !in_range)
                continue;
            /* There are only N different IDs, so each one must occur once. */
            memset(seen, 0, sizeof(seen));
            duplicates = 0;
            for (i = 0; i < N; i++)
                duplicates += seen[id[i]]++;
            OKF(duplicates == 0, ("%d-bit %s IDs do not repeat (%d)", bits,
                                  name[k], duplicates));
        }
    }
}
