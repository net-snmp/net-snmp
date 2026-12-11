/*
 * module to include the modules
 */

#if !defined(__linux__) || defined(HAVE_NETLINK_ROUTE_ADDR_H)
config_require(etherlike-mib/dot3StatsTable);
config_add_mib(EtherLike-MIB);
#endif /* !linux ||  HAVE_NETLINK_ROUTE_ADDR_H */

