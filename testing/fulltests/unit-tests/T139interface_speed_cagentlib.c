/* HEADER Testing netsnmp_access_interface_set_speed() saturation and rounding */

    int run_t139(void);
    int rc = run_t139();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#ifdef USING_IF_MIB_DATA_ACCESS_INTERFACE_MODULE
#include <net-snmp/data_access/interface.h>
#include "if-mib/data_access/interface_private.h"
#endif

int
run_t139(void)
{
#ifndef USING_IF_MIB_DATA_ACCESS_INTERFACE_MODULE
    printf("1..0 # skip if-mib/data_access/interface not enabled\n");
    __did_plan = 1;
    return 0;
#else
    static const struct {
        uint64_t    baudrate;
        u_int       speed;
        u_int       speed_high;
        const char *label;
    } cases[] = {
        { 0ULL,                0U,          0U,          "0 bit/s" },
        { 499999ULL,           499999U,     0U,          "499,999 bit/s" },
        { 500000ULL,           500000U,     1U,          "500,000 bit/s" },
        { 1499999ULL,          1499999U,    1U,          "1,499,999 bit/s" },
        { 1500000ULL,          1500000U,    2U,          "1,500,000 bit/s" },
        { 1544000ULL,          1544000U,    2U,          "1.544 Mbit/s (T1)" },
        { 1000000000ULL,       1000000000U, 1000U,       "1 Gbit/s" },
        { 4294967295ULL,       UINT32_MAX,  4295U,       "2^32 - 1 bit/s" },
        { 4294967296ULL,       UINT32_MAX,  4295U,       "2^32 bit/s" },
        { 10000000000ULL,      UINT32_MAX,  10000U,      "10 Gbit/s (VLAN)" },
        { 20000000000ULL,      UINT32_MAX,  20000U,      "20 Gbit/s (2x10G lagg)" },
        { 400000000000ULL,     UINT32_MAX,  400000U,     "400 Gbit/s" },
        { 4294967295499999ULL, UINT32_MAX,  UINT32_MAX,  "max ifHighSpeed - 0.5M" },
        { 4294967295500000ULL, UINT32_MAX,  UINT32_MAX,  "ifHighSpeed saturation" },
        { UINT64_MAX,          UINT32_MAX,  UINT32_MAX,  "UINT64_MAX" },
    };
    netsnmp_interface_entry entry;
    size_t i;

    netsnmp_access_interface_set_speed(NULL, 10000000000ULL);
    OK(1, "NULL entry is ignored");

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&entry, 0, sizeof(entry));
        netsnmp_access_interface_set_speed(&entry, cases[i].baudrate);
        OKF(entry.speed == cases[i].speed &&
                entry.speed_high == cases[i].speed_high,
            ("%s: got speed=%u speed_high=%u, expected %u / %u",
             cases[i].label, entry.speed, entry.speed_high,
             cases[i].speed, cases[i].speed_high));
    }

    return 0;
#endif
