/*
 * module to include the modules
 */

#if !defined(__linux__) || defined(HAVE_NETLINK_ROUTE_ADDR_H)
config_require(if-mib/ifTable);
config_require(if-mib/ifXTable);
config_add_mib(IF-MIB);
#endif /* !linux ||  HAVE_NETLINK_ROUTE_ADDR_H */
