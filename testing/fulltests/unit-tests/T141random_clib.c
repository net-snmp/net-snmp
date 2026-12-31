/* HEADER Testing that netsnmp_random() does not depend on the seed */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#ifdef HAVE_SYS_RANDOM_H
#include <sys/random.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifndef HAVE_GETENTROPY
printf("1..0 # skip getentropy() is not available\n");
__did_plan = 1;
return 0;
#else
{
    long            first[4], second[4];
    int             i, in_range = 1;

    if (getentropy(first, sizeof(first)) != 0) {
        printf("1..0 # skip getentropy() does not work\n");
        __did_plan = 1;
        return 0;
    }

    netsnmp_srandom(1);
    for (i = 0; i < 4; i++)
        first[i] = netsnmp_random();
    netsnmp_srandom(1);
    for (i = 0; i < 4; i++)
        second[i] = netsnmp_random();

    for (i = 0; i < 4; i++)
        if (first[i] < 0 || first[i] > 0x7fffffff ||
            second[i] < 0 || second[i] > 0x7fffffff)
            in_range = 0;

    OK(in_range, "netsnmp_random() returns values of at most 31 bits");
    OK(memcmp(first, second, sizeof(first)) != 0,
       "the same seed does not produce the same values again");
}
#endif
