/* HEADER Testing hardware/fsys mount container pruning and skip filtering */

#if !defined(USING_HARDWARE_FSYS_HW_FSYS_MODULE)
printf("1..0 # skip hardware/fsys/hw_fsys disabled\n");
__did_plan = 1;
return 0;
#else
int test_main(void);
return test_main();
}

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "hardware/fsys/fsys.h"
#include "hardware/fsys/hw_fsys.h"
#ifdef USING_UCD_SNMP_DISK_HW_MODULE
#include "ucd-snmp/disk_hw.h"
#endif

int
test_main(void)
{
    netsnmp_cache     *cache;
    netsnmp_fsys_info *ephem, *ucd;

    snmp_enable_stderrlog();
    init_agent("snmpd");
    init_snmp("snmpd");
    init_hw_fsys();

    cache = netsnmp_fsys_get_cache();
    OK(cache != NULL, "hw_fsys cache created");

    ephem = netsnmp_fsys_by_path("/nonexistent/t134/ephemeral",
                                 NETSNMP_FS_FIND_CREATE);
    ucd = netsnmp_fsys_by_path("/nonexistent/t134/ucd",
                               NETSNMP_FS_FIND_CREATE);
    OK(ephem != NULL && ucd != NULL, "created synthetic fsys entries");
    if (ucd)
        ucd->flags |= NETSNMP_FS_FLAG_UCD;

    if (cache) {
        cache->expired = 1;
        netsnmp_cache_check_and_reload(cache);
    }

    OK(netsnmp_fsys_by_path("/nonexistent/t134/ephemeral",
                            NETSNMP_FS_FIND_EXIST) == NULL,
       "stale non-UCD fsys entry is removed and freed on reload");
    OK(netsnmp_fsys_by_path("/nonexistent/t134/ucd",
                            NETSNMP_FS_FIND_EXIST) == ucd,
       "inactive UCD-owned fsys entry is preserved on reload");

    if (cache && cache->load_cache) {
        ephem = netsnmp_fsys_by_path("/nonexistent/t134/stale_active",
                                     NETSNMP_FS_FIND_CREATE);
        if (ephem)
            ephem->flags |= NETSNMP_FS_FLAG_ACTIVE;
        cache->load_cache(cache, NULL);
        OK(netsnmp_fsys_by_path("/nonexistent/t134/stale_active",
                                NETSNMP_FS_FIND_EXIST) == NULL,
           "stale active fsys entry is cleared and pruned on cache load");
    }

    if (ucd)
        ucd->flags &= ~NETSNMP_FS_FLAG_UCD;
    if (cache) {
        cache->expired = 1;
        netsnmp_cache_check_and_reload(cache);
    }
    OK(netsnmp_fsys_by_path("/nonexistent/t134/ucd",
                            NETSNMP_FS_FIND_EXIST) == NULL,
       "released UCD fsys entry is pruned on subsequent reload");

#if defined(linux) && defined(USING_HARDWARE_FSYS_FSYS_MNTENT_MODULE)
    OK(netsnmp_fsys_by_path("/proc", NETSNMP_FS_FIND_EXIST) == NULL,
       "skipped pseudo-filesystem (/proc) is not added to container");
#endif

    OK(netsnmp_config("ignoremount /nonexistent/t134/ignored") ==
       SNMPERR_SUCCESS &&
       netsnmp_fsys_ignore_mount_point("/nonexistent/t134/ignored") &&
       !netsnmp_fsys_ignore_mount_point("/nonexistent/t134/other"),
       "netsnmp_fsys_ignore_mount_point filters configured mount paths");

#if defined(HAVE_PCRE_H) || defined(HAVE_REGEX_H)
    {
        char re_cfg[] = "ignoremount -r ^/nonexistent/t134/re_[0-9][0-9]*$";

        OK(netsnmp_config(re_cfg) == SNMPERR_SUCCESS &&
           netsnmp_fsys_ignore_mount_point("/nonexistent/t134/re_42") &&
           !netsnmp_fsys_ignore_mount_point("/nonexistent/t134/re_abc"),
           "netsnmp_fsys_ignore_mount_point filters regex patterns");
    }
#endif

#if defined(USING_HARDWARE_FSYS_FSYS_MNTENT_MODULE) || \
    defined(USING_HARDWARE_FSYS_FSYS_GETFSSTATS_MODULE) || \
    defined(USING_HARDWARE_FSYS_FSYS_MNTCTL_MODULE)
    {
        netsnmp_fsys_info *first;
        char              *ignored_path = NULL;

        first = netsnmp_fsys_get_first();
        if (first && first->path[0] != '\0' && !strpbrk(first->path, " \t"))
            ignored_path = strdup(first->path);
        if (ignored_path) {
            char cfg[SNMP_MAXPATH + 32];

            snprintf(cfg, sizeof(cfg), "ignoremount %s", ignored_path);
            OK(netsnmp_config(cfg) == SNMPERR_SUCCESS,
               "configured ignoremount rule");
            if (cache) {
                cache->expired = 1;
                netsnmp_cache_check_and_reload(cache);
            }
            OK(netsnmp_fsys_by_path(ignored_path, NETSNMP_FS_FIND_EXIST) == NULL,
               "ignored mount point is absent from container after reload");
            free(ignored_path);
        }
    }
#endif

#ifdef USING_UCD_SNMP_DISK_HW_MODULE
    if (cache) {
        char             all_cfg[] = "includeAllDisks 10%";
        char             disk_cfg[] = "disk /nonexistent/t134/disk";
        char             auto_path[] = "/nonexistent/t134/auto";
        char             disk_path[] = "/nonexistent/t134/disk";
        struct variable  vp;
        oid              name[MAX_OID_LEN];
        size_t           name_len, var_len;
        WriteMethod     *write_method;
        netsnmp_fsys_info *sp;

        memset(&vp, 0, sizeof(vp));
        vp.magic = MIBINDEX;
        vp.type = ASN_INTEGER;
        vp.namelen = 1;
        vp.name[0] = 1;

        init_disk_hw();
        OK(netsnmp_config(all_cfg) == SNMPERR_SUCCESS &&
           netsnmp_config(disk_cfg) == SNMPERR_SUCCESS,
           "configured includeAllDisks and disk");
        netsnmp_cache_check_and_reload(cache);
        sp = netsnmp_fsys_by_path(auto_path, NETSNMP_FS_FIND_CREATE);
        if (sp)
            sp->flags |= NETSNMP_FS_FLAG_ACTIVE;
        name[0] = 1;
        name_len = 1;
        OK(var_extensible_disk(&vp, name, &name_len, 0, &var_len,
                               &write_method) != NULL &&
           sp && (sp->flags & NETSNMP_FS_FLAG_UCD),
           "includeAllDisks adds a mounted filesystem to dskTable");
        cache->expired = 1;
        netsnmp_cache_check_and_reload(cache);
        OK(netsnmp_fsys_by_path(auto_path, NETSNMP_FS_FIND_EXIST) == NULL,
           "unmounted filesystem added by includeAllDisks is removed");
        OK(netsnmp_fsys_by_path(disk_path, NETSNMP_FS_FIND_EXIST) != NULL,
           "unmounted filesystem configured with disk is preserved");
        /* With ASan, verifies that dskTable does not use freed entries. */
        name[0] = 1;
        name_len = 1;
        var_extensible_disk(&vp, name, &name_len, 0, &var_len, &write_method);
    }
#endif

    ucd = netsnmp_fsys_by_path("/nonexistent/t134/ucd_shutdown",
                               NETSNMP_FS_FIND_CREATE);
    OK(ucd != NULL, "created UCD fsys entry to test real shutdown order");
    if (ucd)
        ucd->flags |= NETSNMP_FS_FLAG_UCD;

    /* Match snmp_shutdown() order: shutdown_hw_fsys() runs before free_config() */
    shutdown_hw_fsys();
    OK(netsnmp_fsys_get_first() == NULL && netsnmp_fsys_get_cache() == NULL,
       "shutdown_hw_fsys frees UCD entries, container, and cache");
    free_config();
    snmp_shutdown("snmpd");
    shutdown_agent();
#endif
