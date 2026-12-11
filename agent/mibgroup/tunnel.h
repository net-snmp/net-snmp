/*
 * tunnel.h: top level .h file to merely include the sub-module.
 */
#if !defined(__linux__) || defined(HAVE_NETLINK_ROUTE_ADDR_H)
config_require(tunnel/tunnel);
config_add_mib(TUNNEL-MIB);
config_add_mib(IPV6-FLOW-LABEL-MIB);
#endif /* !linux ||  HAVE_NETLINK_ROUTE_ADDR_H */
