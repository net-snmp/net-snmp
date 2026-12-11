/*
 *  Host Resources MIB - network device group interface - hr_network.h
 *
 */
#ifndef _MIBGROUP_HRNET_H
#define _MIBGROUP_HRNET_H

#if !defined(__linux__) || defined(HAVE_NETLINK_ROUTE_ADDR_H)
config_require(host/hr_device);

extern void     init_hr_network(void);
extern FindVarMethod var_hrnet;

config_require(host/hr_device mibII/ifTable);
#endif /* !linux ||  HAVE_NETLINK_ROUTE_ADDR_H */

#endif                          /* _MIBGROUP_HRNET_H */
