/*
 * Portions of this file are subject to the following copyright(s).  See
 * the Net-SNMP's COPYING file for more details and other copyrights
 * that may apply:
 *
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */

#include <net-snmp/net-snmp-config.h>

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <net-snmp/agent/serialize.h>

/** @defgroup serialize serialize
 *  Calls sub handlers one request at a time.
 *  @ingroup utilities
 *  This functionally passes in one request at a time
 *  into lower handlers rather than a whole bunch of requests at once.
 *  This is useful for handlers that don't want to iterate through the
 *  request lists themselves.  Generally, this is probably less
 *  efficient so use with caution.  The serialize handler might be
 *  usable to dynamically fix handlers with broken looping code,
 *  however.
 *  @{
 */

/** returns a serialize handler that can be injected into a given
 *  handler chain.  
 */
netsnmp_mib_handler *
netsnmp_get_serialize_handler(void)
{
    return netsnmp_create_handler("serialize",
                                  netsnmp_serialize_helper_handler);
}

/** functionally the same as calling netsnmp_register_handler() but also
 * injects a serialize handler at the same time for you. */
int
netsnmp_register_serialize(netsnmp_handler_registration *reginfo)
{
    netsnmp_mib_handler *handler = netsnmp_get_serialize_handler();
    if (!handler ||
        (netsnmp_inject_handler(reginfo, handler) != SNMPERR_SUCCESS)) {
        snmp_log(LOG_ERR, "could not create serialize handler\n");
        netsnmp_handler_free(handler);
        netsnmp_handler_registration_free(reginfo);
        return MIB_REGISTRATION_FAILED;
    }

    return netsnmp_register_handler(reginfo);
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_serialize_mark_invalid_request(netsnmp_agent_request_info *reqinfo,
                                netsnmp_request_info *request,
                                int *first_err)
{
    int err = SNMP_ERR_NOERROR;

    if (reqinfo->mode == MODE_SET_COMMIT)
        err = SNMP_ERR_COMMITFAILED;
    else if (reqinfo->mode == MODE_SET_UNDO)
        err = SNMP_ERR_UNDOFAILED;
    else if (reqinfo->mode == MODE_SET_FREE &&
             request->status == SNMP_ERR_NOERROR)
        err = SNMP_ERR_GENERR;

    if (err != SNMP_ERR_NOERROR) {
        netsnmp_set_request_error(reqinfo, request, err);
        if (first_err &&
            (*first_err == SNMP_ERR_NOERROR ||
             err == SNMP_ERR_COMMITFAILED ||
             err == SNMP_ERR_UNDOFAILED))
            *first_err = err;
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/** Implements the serial handler */
int
netsnmp_serialize_helper_handler(netsnmp_mib_handler *handler,
                                 netsnmp_handler_registration *reginfo,
                                 netsnmp_agent_request_info *reqinfo,
                                 netsnmp_request_info *requests)
{

    netsnmp_request_info *request, *requesttmp;
    const int       had_subtree = (requests && requests->subtree != NULL);
#ifndef NETSNMP_NO_WRITE_SUPPORT
    int             first_err = SNMP_ERR_NOERROR;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    DEBUGMSGTL(("helper:serialize", "Got request\n"));
    /*
     * loop through requests 
     */
    for (request = requests; request; request = request->next) {
        int             ret;

        if (had_subtree && (!request->subtree || !request->subtree->reginfo)) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
            _serialize_mark_invalid_request(reqinfo, request, &first_err);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
            continue;
        }

        /*
         * store next pointer and delete it 
         */
        requesttmp = request->next;
        request->next = NULL;

        /*
         * call the next handler 
         */
        ret =
            netsnmp_call_next_handler(handler, reginfo, reqinfo, request);

        /*
         * restore original next pointer 
         */
        request->next = requesttmp;

        if (ret != SNMP_ERR_NOERROR) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
            if (had_subtree &&
                (reqinfo->mode == MODE_SET_COMMIT ||
                 reqinfo->mode == MODE_SET_UNDO ||
                 reqinfo->mode == MODE_SET_FREE)) {
                netsnmp_request_info *r;

                for (r = requesttmp; r; r = r->next) {
                    if (!r->subtree || !r->subtree->reginfo)
                        _serialize_mark_invalid_request(
                            reqinfo, r,
                            reqinfo->mode == MODE_SET_FREE ? NULL :
                                                             &first_err);
                }
            }
            if (first_err != SNMP_ERR_NOERROR)
                return first_err;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
            return ret;
        }
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    return first_err;
#else
    return SNMP_ERR_NOERROR;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
}

/** 
 *  initializes the serialize helper which then registers a serialize
 *  handler as a run-time injectable handler for configuration file
 *  use.
 */
void
netsnmp_init_serialize(void)
{
    netsnmp_mib_handler *handler = netsnmp_get_serialize_handler();
    if (!handler) {
        snmp_log(LOG_ERR, "could not create serialize handler\n");
        return;
    }
    netsnmp_register_handler_by_name("serialize", handler);
}
/**  @} */

