/* HEADER Testing netsnmp_access_route_entry_copy rt_policy byte length */

#if !defined(USING_IP_FORWARD_MIB_DATA_ACCESS_ROUTE_COMMON_MODULE) || \
    !defined(USING_IP_FORWARD_MIB_INETCIDRROUTETABLE_INETCIDRROUTETABLE_MODULE)
printf("1..0 # skip route_common or inetCidrRouteTable disabled\n");
__did_plan = 1;
return 0;
#else
int test_main(void);
return test_main();
}

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/data_access/route.h>
#include <net-snmp/agent/mfd.h>
#include "ip-forward-mib/inetCidrRouteTable/inetCidrRouteTable.h"

int
test_main(void)
{
    inetCidrRouteTable_rowreq_ctx rowreq_ctx;
    netsnmp_route_entry *lhs, *rhs, *prep_copy;
    oid policy[3] = { 0, 0, 42 };
    int rc;

    rhs = netsnmp_access_route_entry_create();
    lhs = netsnmp_access_route_entry_create();
    OK(rhs != NULL && lhs != NULL, "created route entries");

    rhs->rt_policy = netsnmp_memdup(policy, sizeof(policy));
    OK(rhs->rt_policy != NULL, "allocated rt_policy");
    rhs->rt_policy_len = sizeof(policy);

    rc = netsnmp_access_route_entry_copy(lhs, rhs);
    OK(rc == 0, "netsnmp_access_route_entry_copy succeeded");
    OK(lhs->rt_policy != NULL && lhs->rt_policy != rhs->rt_policy,
       "lhs->rt_policy cloned to separate buffer");
    OK(lhs->rt_policy_len == sizeof(policy),
       "lhs->rt_policy_len preserves byte length");
    OK(memcmp(lhs->rt_policy, policy, sizeof(policy)) == 0,
       "lhs->rt_policy contents match rhs->rt_policy");

    /* Overwrite existing lhs->rt_policy and verify DEEP_COPY clears STATIC */
    rhs->flags |= NETSNMP_ACCESS_ROUTE_POLICY_STATIC |
                  NETSNMP_ACCESS_ROUTE_POLICY_DEEP_COPY;
    rc = netsnmp_access_route_entry_copy(lhs, rhs);
    OK(rc == 0 &&
       lhs->rt_policy != NULL && lhs->rt_policy != rhs->rt_policy &&
       lhs->rt_policy_len == sizeof(policy) &&
       (lhs->flags & NETSNMP_ACCESS_ROUTE_POLICY_STATIC) == 0 &&
       (lhs->flags & NETSNMP_ACCESS_ROUTE_POLICY_DEEP_COPY) != 0,
       "DEEP_COPY | STATIC clones policy cleanly and clears STATIC on lhs");

    /* Copy with rt_policy_len == 0 clears lhs policy cleanly */
    rhs->flags = 0;
    rhs->rt_policy_len = 0;
    rc = netsnmp_access_route_entry_copy(lhs, rhs);
    OK(rc == 0 && lhs->rt_policy == NULL && lhs->rt_policy_len == 0,
       "copy with rt_policy_len == 0 leaves lhs->rt_policy NULL");

    netsnmp_access_route_entry_free(lhs);
    netsnmp_access_route_entry_free(rhs);

    memset(&rowreq_ctx, 0, sizeof(rowreq_ctx));
    rowreq_ctx.rowreq_flags = MFD_ROW_CREATED;
    rowreq_ctx.data = netsnmp_access_route_entry_create();
    prep_copy = netsnmp_access_route_entry_create();
    OK(rowreq_ctx.data != NULL && prep_copy != NULL,
       "created route entries for inetCidrRouteTable_row_prep test");
    if (rowreq_ctx.data && prep_copy) {
        rowreq_ctx.tbl_idx.inetCidrRouteDestType = 1;
        rowreq_ctx.tbl_idx.inetCidrRouteDest[0] = 10;
        rowreq_ctx.tbl_idx.inetCidrRouteDest_len = 4;
        rowreq_ctx.tbl_idx.inetCidrRoutePfxLen = 8;
        rowreq_ctx.tbl_idx.inetCidrRouteNextHopType = 1;
        rowreq_ctx.tbl_idx.inetCidrRouteNextHop[0] = 10;
        rowreq_ctx.tbl_idx.inetCidrRouteNextHop[3] = 1;
        rowreq_ctx.tbl_idx.inetCidrRouteNextHop_len = 4;
        memcpy(rowreq_ctx.tbl_idx.inetCidrRoutePolicy, policy, sizeof(policy));
        rowreq_ctx.tbl_idx.inetCidrRoutePolicy_len = OID_LENGTH(policy);

        rc = inetCidrRouteTable_row_prep(&rowreq_ctx);
        OK(rc == MFD_SUCCESS &&
           rowreq_ctx.data->rt_policy ==
           rowreq_ctx.tbl_idx.inetCidrRoutePolicy &&
           rowreq_ctx.data->rt_policy_len == sizeof(policy) &&
           (rowreq_ctx.data->flags & NETSNMP_ACCESS_ROUTE_POLICY_STATIC) != 0,
           "inetCidrRouteTable_row_prep converts rt_policy_len to bytes");

        rc = netsnmp_access_route_entry_copy(prep_copy, rowreq_ctx.data);
        OK(rc == 0 && prep_copy->rt_policy_len == sizeof(policy) &&
           (prep_copy->flags & NETSNMP_ACCESS_ROUTE_POLICY_STATIC) != 0 &&
           memcmp(prep_copy->rt_policy, policy, sizeof(policy)) == 0,
           "copied prepared route entry preserves static policy bytes");
    }
    if (rowreq_ctx.data)
        netsnmp_access_route_entry_free(rowreq_ctx.data);
    if (prep_copy)
        netsnmp_access_route_entry_free(prep_copy);
#endif
