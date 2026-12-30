/*
 * util_funcs.c
 */
/*
 * Portions of this file are copyrighted by:
 * Copyright Copyright 2003 Sun Microsystems, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */

#include <net-snmp/net-snmp-config.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/library/snmp_logging.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "restart.h"

#ifdef USING_UCD_SNMP_ERRORMIB_MODULE
#include "ucd-snmp/errormib.h"
#else
#define setPerrorstatus(x) snmp_log_perror(x)
#endif

char **argvrestartp, *argvrestartname, *argvrestart;

#ifdef HAVE_EXECV
static unsigned int restart_alarm_id;

static void
restart_doit(unsigned int clientreg, void *clientarg)
{
    char *name;

    (void)clientreg;
    (void)clientarg;
    restart_alarm_id = 0;

    if (!argvrestartname || !argvrestartp) {
        snmp_log(LOG_ERR, "restart requested without saved argv\n");
        return;
    }

    name = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                 NETSNMP_DS_LIB_APPTYPE);
    snmp_shutdown(name);

    /*
     * do the exec
     */
    execv(argvrestartname, argvrestartp);
    perror(argvrestartname);
    _exit(1);
}
#endif

int
restart_hook(int action,
             u_char * var_val,
             u_char var_val_type,
             size_t var_val_len,
             u_char * statP, oid * name, size_t name_len)
{

    long            tmp = 0;

    if (var_val_type != ASN_INTEGER) {
        snmp_log(LOG_NOTICE, "Wrong type != int\n");
        return SNMP_ERR_WRONGTYPE;
    }
    if (!var_val || var_val_len != sizeof(tmp))
        return SNMP_ERR_WRONGLENGTH;
    memcpy(&tmp, var_val, sizeof(tmp));
    if (tmp == 1 && action == COMMIT) {
#ifdef HAVE_EXECV
        if (!restart_alarm_id || snmp_alarm_reset(restart_alarm_id) != 0)
            restart_alarm_id = snmp_alarm_register(NETSNMP_RESTARTSLEEP, 0,
                                                   restart_doit, NULL);
#endif
    }
    return SNMP_ERR_NOERROR;
}
