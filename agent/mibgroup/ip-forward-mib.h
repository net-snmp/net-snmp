/*
 * module to include the modules
 */

#if !defined(__linux__) || defined(HAVE_NETLINK_ROUTE_ADDR_H)
config_require(ip-forward-mib/ipCidrRouteTable);
config_require(ip-forward-mib/inetCidrRouteTable);
config_add_mib(IP-FORWARD-MIB);
#endif /* !linux ||  HAVE_NETLINK_ROUTE_ADDR_H */
