#ifndef NETSNMP_SWRUN_PRIVATE_H
#define NETSNMP_SWRUN_PRIVATE_H

#include <limits.h>

extern void netsnmp_arch_swrun_init(void);
extern int netsnmp_arch_swrun_container_load(netsnmp_container* container,
                                             u_int load_flags);

static NETSNMP_INLINE int32_t
netsnmp_swrun_pages_to_kb(long long pages, long pagesize)
{
    long long page_kb = pagesize / 1024;
    long long max_kb = 2147483647LL; /* KBytes maximum per HOST-RESOURCES-MIB */

    if (pages <= 0 || page_kb <= 0)
        return 0;
    if (pages > max_kb / page_kb)
        return (int32_t) max_kb;
    return (int32_t) (pages * page_kb);
}

#endif /* NETSNMP_SWRUN_PRIVATE_H */
