/*
 * usmUser.c
 *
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
#include <net-snmp/net-snmp-features.h>
#include <stdlib.h>

#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif

#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "util_funcs/header_generic.h"
#include "usmUser.h"

#ifndef NETSNMP_NO_WRITE_SUPPORT 
int usmStatusCheck(struct usmUser *uptr);
#endif  /* !NETSNMP_NO_WRITE_SUPPORT */

netsnmp_feature_child_of(usmuser_all, libnetsnmpmibs);
netsnmp_feature_child_of(init_register_usmuser_context, usmuser_all);

netsnmp_feature_require(scapi_get_proper_priv_length);

static const struct variable4 usmUser_variables[] = {
    {USMUSERSPINLOCK, ASN_INTEGER, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 1, {1}},
    {USMUSERSECURITYNAME, ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_usmUser, 3, {2, 1, 3}},
    {USMUSERCLONEFROM, ASN_OBJECT_ID, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 4}},
    {USMUSERAUTHPROTOCOL, ASN_OBJECT_ID, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 5}},
    {USMUSERAUTHKEYCHANGE, ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 6}},
    {USMUSEROWNAUTHKEYCHANGE, ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 7}},
    {USMUSERPRIVPROTOCOL, ASN_OBJECT_ID, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 8}},
    {USMUSERPRIVKEYCHANGE, ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 9}},
    {USMUSEROWNPRIVKEYCHANGE, ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 10}},
    {USMUSERPUBLIC, ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 11}},
    {USMUSERSTORAGETYPE, ASN_INTEGER, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 12}},
    {USMUSERSTATUS, ASN_INTEGER, NETSNMP_OLDAPI_RWRITE,
     var_usmUser, 3, {2, 1, 13}},

};

static const oid usmUser_variables_oid[] = { 1, 3, 6, 1, 6, 3, 15, 1, 2 };


/*
 * needed for the write_ functions to find the start of the index 
 */
#define USM_MIB_LENGTH 12

#ifndef NETSNMP_NO_WRITE_SUPPORT
static unsigned int usmUserSpinLock = 0;
#endif

void
init_usmUser(void)
{
    REGISTER_MIB("snmpv3/usmUser", usmUser_variables, variable4,
                 usmUser_variables_oid);
}

#ifndef NETSNMP_FEATURE_REMOVE_INIT_REGISTER_USMUSER_CONTEXT
void
init_register_usmUser_context(const char *contextName) {
    register_mib_context("snmpv3/usmUser",
                         (const struct variable *) usmUser_variables,
                         sizeof(struct variable4),
                         sizeof(usmUser_variables)/sizeof(struct variable4),
                         usmUser_variables_oid,
                         OID_LENGTH(usmUser_variables_oid),
                         DEFAULT_MIB_PRIORITY, 0, 0, NULL,
                         contextName, -1, 0);
}
#endif /* NETSNMP_FEATURE_REMOVE_INIT_REGISTER_USMUSER_CONTEXT */

/*
 * usm_parse_oid(): parses an index to the usmTable to break it down into
 * a engineID component and a name component.  The results are stored in:
 * 
 * **engineID:   a newly malloced string.
 * *engineIDLen: The length of the malloced engineID string above.
 * **name:       a newly malloced string.
 * *nameLen:     The length of the malloced name string above.
 * 
 * returns 1 if an error is encountered, or 0 if successful.
 */
int
usm_parse_oid(const oid * oidIndex, size_t oidLen,
              unsigned char **engineID, size_t * engineIDLen,
              unsigned char **name, size_t * nameLen)
{
    size_t          nameL;
    size_t          engineIDL;
    size_t          i;

    /*
     * first check the validity of the oid 
     */
    if (oidLen < 2 || !oidIndex) {
        DEBUGMSGTL(("usmUser",
                    "parse_oid: null oid or zero length oid passed in\n"));
        return 1;
    }
    engineIDL = *oidIndex;      /* initial engineID length */
    if (engineIDL > oidLen - 2) {
        DEBUGMSGTL(("usmUser",
                    "parse_oid: invalid oid length: less than the engineIDLen\n"));
        return 1;
    }
    nameL = oidIndex[engineIDL + 1];    /* the initial name length */
    if (nameL != oidLen - engineIDL - 2) {
        DEBUGMSGTL(("usmUser",
                    "parse_oid: invalid oid length: length is not exact\n"));
        return 1;
    }

    /*
     * its valid, malloc the space and store the results 
     */
    if (engineID == NULL || name == NULL || engineIDLen == NULL || nameLen == NULL) {
        DEBUGMSGTL(("usmUser",
                    "parse_oid: null storage pointer passed in.\n"));
        return 1;
    }

    *engineID = (unsigned char *) malloc(engineIDL + 1);
    if (*engineID == NULL) {
        DEBUGMSGTL(("usmUser",
                    "parse_oid: malloc of the engineID failed\n"));
        return 1;
    }
    *engineIDLen = engineIDL;

    *name = (unsigned char *) malloc(nameL + 1);
    if (*name == NULL) {
        DEBUGMSGTL(("usmUser", "parse_oid: malloc of the name failed\n"));
        free(*engineID);
        *engineID = NULL;
        return 1;
    }
    *nameLen = nameL;

    for (i = 0; i < engineIDL; i++) {
        if (oidIndex[i + 1] > 255) {
            goto UPO_parse_error;
        }
        engineID[0][i] = (unsigned char) oidIndex[i + 1];
    }

    for (i = 0; i < nameL; i++) {
        if (oidIndex[i + 2 + engineIDL] == 0 ||
            oidIndex[i + 2 + engineIDL] > 255) {
          UPO_parse_error:
            free(*engineID);
            free(*name);
            *engineID = NULL;
            *name = NULL;
            return 1;
        }
        name[0][i] = (unsigned char) oidIndex[i + 2 + engineIDL];
    }
    name[0][nameL] = 0;

    return 0;

}                               /* end usm_parse_oid() */

/*******************************************************************-o-******
 * usm_parse_user
 *
 * Parameters:
 *	*name		Complete OID indexing a given usmUser entry.
 *	 name_length
 *      
 * Returns:
 *	Pointer to a usmUser  -OR-
 *	NULL if name does not convert to a usmUser.
 * 
 * Convert an (full) OID and return a pointer to a matching user in the
 * user list if one exists.
 */
struct usmUser *
usm_parse_user(oid * name, size_t name_len)
{
    struct usmUser *uptr;

    u_char         *newName;
    u_char         *engineID;
    size_t          nameLen, engineIDLen;

    /*
     * get the name and engineID out of the incoming oid 
     */
    if (name_len < USM_MIB_LENGTH ||
        usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                      &engineID, &engineIDLen, &newName, &nameLen))
        return NULL;

    if (nameLen == 0 || memchr(newName, '\0', nameLen) != NULL) {
        free(engineID);
        free(newName);
        return NULL;
    }

    /*
     * Now see if a user exists with these index values 
     */
    uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);
    free(engineID);
    free(newName);

    return uptr;

}                               /* end usm_parse_user() */

/*******************************************************************-o-******
 * var_usmUser
 *
 * Parameters:
 *	  *vp	   (I)     Variable-binding associated with this action.
 *	  *name	   (I/O)   Input name requested, output name found.
 *	  *length  (I/O)   Length of input and output oid's.
 *	   exact   (I)     TRUE if an exact match was requested.
 *	  *var_len (O)     Length of variable or 0 if function returned.
 *	(**write_method)   Hook to name a write method (UNUSED).
 *      
 * Returns:
 *	Pointer to (char *) containing related data of length 'length'
 *	  (May be NULL.)
 *
 *
 * Call-back function passed to the agent in order to return information
 * for the USM MIB tree.
 *
 *
 * If this invocation is not for USMUSERSPINLOCK, lookup user name
 * in the usmUser list.
 *
 * If the name does not match any user and the request
 * is for an exact match, -or- if the usmUser list is empty, create a 
 * new list entry.
 *
 * Finally, service the given USMUSER* var-bind.  A NULL user generally
 * results in a NULL return value.
 */
u_char         *
var_usmUser(struct variable * vp,
            oid * name,
            size_t * length,
            int exact, size_t * var_len, WriteMethod ** write_method)
{
    struct usmUser *uptr = NULL, *nptr;
    int             i, rtest, result;
    oid            *indexOid;
    size_t          len;

    /*
     * variables we may use later 
     */
    static long     long_ret;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    static u_char   string[1];
    static oid      objid[2];   /* for .0.0 */
#endif

    if (!vp || !name || !length || !var_len)
        return NULL;

    /* assume it isn't writable for the time being */
    *write_method = (WriteMethod*)0;    

    /* assume an integer and change later if not */
    *var_len = sizeof(long_ret);

    if (vp->magic != USMUSERSPINLOCK) {
        oid             newname[MAX_OID_LEN];
        len = (*length < vp->namelen) ? *length : vp->namelen;
        rtest = snmp_oid_compare(name, len, vp->name, len);
        if (rtest > 0 ||
            /*
             * (rtest == 0 && !exact && (int) vp->namelen+1 < (int) *length) || 
             */
            (exact == 1 && rtest != 0)) {
            if (var_len)
                *var_len = 0;
            return NULL;
        }
        memset(newname, 0, sizeof(newname));
        if (((int) *length) <= (int) vp->namelen || rtest == -1) {
            /*
             * oid is not within our range yet 
             */
            /*
             * need to fail if not exact 
             */
            uptr = usm_get_userList();

        } else {
            for (nptr = usm_get_userList(), uptr = NULL;
                 nptr != NULL; nptr = nptr->next) {
                indexOid =
                    usm_generate_OID(vp->name, vp->namelen, nptr, &len);
                if (indexOid == NULL)
                    continue;
                result = snmp_oid_compare(name, *length, indexOid, len);
                DEBUGMSGTL(("9:usmUser", "Checking user: %s - ",
                            nptr->name));
                for (i = 0; i < (int) nptr->engineIDLen; i++) {
                    DEBUGMSG(("9:usmUser", " %x", nptr->engineID[i]));
                }
                DEBUGMSG(("9:usmUser", " - %d \n  -> OID: ", result));
                DEBUGMSGOID(("9:usmUser", indexOid, len));
                DEBUGMSG(("9:usmUser", "\n"));

                free(indexOid);

                if (exact) {
                    if (result == 0) {
                        uptr = nptr;
                    }
                } else {
                    if (result == 0) {
                        /*
                         * found an exact match.  Need the next one for !exact 
                         */
                        uptr = nptr->next;
                    } else if (result == -1) {
                        uptr = nptr;
                        break;
                    }
                }
            }
        }                       /* endif -- name <= vp->name */

        /*
         * if uptr is NULL and exact we need to continue for creates 
         */
        if (uptr == NULL && !exact)
            return (NULL);

        if (uptr) {
            indexOid = NULL;
            while (uptr) {
                indexOid = usm_generate_OID(vp->name, vp->namelen, uptr, &len);
                if (indexOid != NULL && len <= MAX_OID_LEN)
                    break;
                free(indexOid);
                indexOid = NULL;
                if (exact)
                    return NULL;
                uptr = uptr->next;
            }
            if (uptr == NULL)
                return NULL;
            *length = len;
            memmove(name, indexOid, len * sizeof(oid));

            DEBUGMSGTL(("usmUser", "Found user: %s - ", uptr->name));
            for (i = 0; i < (int) uptr->engineIDLen; i++) {
                DEBUGMSG(("usmUser", " %x", uptr->engineID[i]));
            }
            DEBUGMSG(("usmUser", "\n  -> OID: "));
            DEBUGMSGOID(("usmUser", indexOid, len));
            DEBUGMSG(("usmUser", "\n"));

            free(indexOid);
        }
    } else {
        if (header_generic(vp, name, length, exact, var_len, write_method))
            return NULL;
    }                           /* endif -- vp->magic != USMUSERSPINLOCK */

    switch (vp->magic) {
#ifndef NETSNMP_NO_WRITE_SUPPORT 
    case USMUSERSPINLOCK:
        *write_method = write_usmUserSpinLock;
        long_ret = usmUserSpinLock;
        return (unsigned char *) &long_ret;

    case USMUSERSECURITYNAME:
        if (uptr) {
            *var_len = strlen(uptr->secName);
            return (unsigned char *) uptr->secName;
        }
        return NULL;

    case USMUSERCLONEFROM:
        *write_method = write_usmUserCloneFrom;
        if (uptr) {
            objid[0] = 0;       /* "When this object is read, the ZeroDotZero OID */
            objid[1] = 0;       /*  is returned." */
            *var_len = sizeof(oid) * 2;
            return (unsigned char *) objid;
        }
        return NULL;

    case USMUSERAUTHPROTOCOL:
        *write_method = write_usmUserAuthProtocol;
        if (uptr) {
            *var_len = uptr->authProtocolLen * sizeof(oid);
            return (u_char *) uptr->authProtocol;
        }
        return NULL;

    case USMUSERAUTHKEYCHANGE:
    case USMUSEROWNAUTHKEYCHANGE:
        /*
         * we treat these the same, and let the calling module
         * distinguish between them 
         */
        *write_method = write_usmUserAuthKeyChange;
        if (uptr) {
            *string = 0;        /* always return a NULL string */
            *var_len = 0;
            return string;
        }
        return NULL;

    case USMUSERPRIVPROTOCOL:
        *write_method = write_usmUserPrivProtocol;
        if (uptr) {
            *var_len = uptr->privProtocolLen * sizeof(oid);
            return (u_char *) uptr->privProtocol;
        }
        return NULL;

    case USMUSERPRIVKEYCHANGE:
    case USMUSEROWNPRIVKEYCHANGE:
        /*
         * we treat these the same, and let the calling module
         * distinguish between them 
         */
        *write_method = write_usmUserPrivKeyChange;
        if (uptr) {
            *string = 0;        /* always return a NULL string */
            *var_len = 0;
            return string;
        }
        return NULL;

    case USMUSERPUBLIC:
        *write_method = write_usmUserPublic;
        if (uptr) {
            if (uptr->userPublicString) {
                *var_len = uptr->userPublicStringLen;
                return uptr->userPublicString;
            }
            *string = 0;
            *var_len = 0;       /* return an empty string if the public
                                 * string hasn't been defined yet */
            return string;
        }
        return NULL;

    case USMUSERSTORAGETYPE:
        *write_method = write_usmUserStorageType;
        if (uptr) {
            long_ret = uptr->userStorageType;
            return (unsigned char *) &long_ret;
        }
        return NULL;

    case USMUSERSTATUS:
        *write_method = write_usmUserStatus;
        if (uptr) {
            long_ret = uptr->userStatus;
            return (unsigned char *) &long_ret;
        }
        return NULL;
    default:
        DEBUGMSGTL(("snmpd", "unknown sub-id %d in var_usmUser\n",
                    vp->magic));
#else /* !NETSNMP_NO_WRITE_SUPPORT */ 
    default:
        DEBUGMSGTL(("snmpd", "no write support for var_usmUser\n"));
#endif /* !NETSNMP_NO_WRITE_SUPPORT */ 
    }
    return NULL;

}                               /* end var_usmUser() */


#ifndef NETSNMP_NO_WRITE_SUPPORT 

/*
 * write_usmUserSpinLock(): called when a set is performed on the
 * usmUserSpinLock object 
 */
int
write_usmUserSpinLock(int action,
                      u_char * var_val,
                      u_char var_val_type,
                      size_t var_val_len,
                      u_char * statP, oid * name, size_t name_len)
{
    /*
     * variables we may use later 
     */
    static long     long_ret;

    if (var_val_type != ASN_INTEGER) {
        DEBUGMSGTL(("usmUser",
                    "write to usmUserSpinLock not ASN_INTEGER\n"));
        return SNMP_ERR_WRONGTYPE;
    }
    if (var_val_len > sizeof(long_ret)) {
        DEBUGMSGTL(("usmUser", "write to usmUserSpinLock: bad length\n"));
        return SNMP_ERR_WRONGLENGTH;
    }
    long_ret = *((long *) var_val);
    if (long_ret != (long) usmUserSpinLock)
        return SNMP_ERR_INCONSISTENTVALUE;
    if (action == COMMIT) {
        if (usmUserSpinLock == 2147483647)
            usmUserSpinLock = 0;
        else
            usmUserSpinLock++;
    }
    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserSpinLock() */

/*******************************************************************-o-******
 * write_usmUserCloneFrom
 *
 * Parameters:
 *	 action
 *	*var_val
 *	 var_val_type
 *	 var_val_len
 *	*statP		(UNUSED)
 *	*name		OID of user to clone from.
 *	 name_len
 *      
 * Returns:
 *	SNMP_ERR_NOERROR		On success  -OR-  If user exists
 *					  and has already been cloned.
 *	SNMP_ERR_GENERR			Local function call failures.
 *	SNMP_ERR_INCONSISTENTNAME	'name' does not exist in user list
 *					  -OR-  user to clone from != RS_ACTIVE.
 *	SNMP_ERR_WRONGLENGTH		OID length > than local buffer size.
 *	SNMP_ERR_WRONGTYPE		ASN_OBJECT_ID is wrong.
 *
 *
 * XXX:  should handle action=UNDO's.
 */
int
write_usmUserCloneFrom(int action,
                       u_char * var_val,
                       u_char var_val_type,
                       size_t var_val_len,
                       u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr, *cloneFrom;

    if (action == RESERVE1) {
        if (var_val_type != ASN_OBJECT_ID) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserCloneFrom not ASN_OBJECT_ID\n"));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len > USM_LENGTH_OID_MAX * sizeof(oid) ||
            var_val_len % sizeof(oid) != 0) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserCloneFrom: bad length\n"));
            return SNMP_ERR_WRONGLENGTH;
        }
    } else if (action == RESERVE2) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            /*
             * We don't allow creations here.  
             */
            return SNMP_ERR_INCONSISTENTNAME;
        }

        /*
         * Has the user already been cloned?  If so, writes to this variable
         * are defined to have no effect and to produce no error.  
         */
        if (uptr->cloneFrom != NULL) {
            return SNMP_ERR_NOERROR;
        }

        cloneFrom =
            usm_parse_user((oid *) var_val, var_val_len / sizeof(oid));
        if (cloneFrom == NULL || cloneFrom->userStatus != SNMP_ROW_ACTIVE) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        uptr->cloneFrom = snmp_duplicate_objid((oid *) var_val,
                                               var_val_len / sizeof(oid));
        usm_cloneFrom_user(cloneFrom, uptr);

        if (usmStatusCheck(uptr) && uptr->userStatus == SNMP_ROW_NOTREADY) {
            uptr->userStatus = SNMP_ROW_NOTINSERVICE;
        }
    }

    return SNMP_ERR_NOERROR;
}

/*******************************************************************-o-******
 * write_usmUserAuthProtocol
 *
 * Parameters:
 *	 action
 *	*var_val	OID of auth transform to set.
 *	 var_val_type
 *	 var_val_len
 *	*statP
 *	*name		OID of user upon which to perform set operation.
 *	 name_len
 *      
 * Returns:
 *	SNMP_ERR_NOERROR		On success.
 *	SNMP_ERR_GENERR
 *	SNMP_ERR_INCONSISTENTVALUE
 *	SNMP_ERR_NOSUCHNAME
 *	SNMP_ERR_WRONGLENGTH
 *	SNMP_ERR_WRONGTYPE
 */
static int      usm_set_proto_oid(struct usmUser *uptr, const oid *name,
                                  size_t name_len, int priv,
                                  const oid *val, size_t val_len);
static void     usm_commit_key_change(oid *name, size_t name_len, int priv);
static void     usm_undo_proto_change(oid *name, size_t name_len, int priv);

int
write_usmUserAuthProtocol(int action,
                          u_char * var_val,
                          u_char var_val_type,
                          size_t var_val_len,
                          u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr;

    if (action == RESERVE1) {
        if (name_len < USM_MIB_LENGTH)
            return SNMP_ERR_INCONSISTENTNAME;
        if (var_val_type != ASN_OBJECT_ID) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserAuthProtocol not ASN_OBJECT_ID\n"));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len > USM_LENGTH_OID_MAX * sizeof(oid) ||
            var_val_len % sizeof(oid) != 0) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserAuthProtocol: bad length\n"));
            return SNMP_ERR_WRONGLENGTH;
        }
    } else if (action == RESERVE2) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }

        if (uptr->userStatus == RS_ACTIVE
            || uptr->userStatus == RS_NOTREADY
            || uptr->userStatus == RS_NOTINSERVICE) {
            /*
             * The authProtocol is already set.  It is only legal to CHANGE it
             * to usmNoAuthProtocol...  
             */
            if (snmp_oid_compare
                ((oid *) var_val, var_val_len / sizeof(oid),
                 usmNoAuthProtocol,
                 OID_LENGTH(usmNoAuthProtocol)) == 0) {
                /*
                 * ... and then only if the privProtocol is equal to
                 * usmNoPrivProtocol.  
                 */
                if (snmp_oid_compare
                    (uptr->privProtocol, uptr->privProtocolLen,
                     usmNoPrivProtocol,
                     OID_LENGTH(usmNoPrivProtocol)) != 0) {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
                if (usm_set_proto_oid(uptr, name, name_len, 2,
                                      (const oid *) var_val,
                                      var_val_len / sizeof(oid)) !=
                    SNMP_ERR_NOERROR)
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
            } else
                if (snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     uptr->authProtocol, uptr->authProtocolLen) == 0) {
                /*
                 * But it's also okay to set it to the same thing as it
                 * currently is.  
                 */
                return SNMP_ERR_NOERROR;
            } else {
                return SNMP_ERR_INCONSISTENTVALUE;
            }
        } else {
            /*
             * This row is under creation.  It's okay to set
             * usmUserAuthProtocol to any valid authProtocol but it will be
             * overwritten when usmUserCloneFrom is set (so don't write it if
             * that has already been set).  
             */

            if (snmp_oid_compare
                ((oid *) var_val, var_val_len / sizeof(oid),
                 usmNoAuthProtocol,
                 OID_LENGTH(usmNoAuthProtocol)) == 0
#ifndef NETSNMP_DISABLE_MD5
                || snmp_oid_compare((oid *) var_val,
                                    var_val_len / sizeof(oid),
                                    usmHMACMD5AuthProtocol,
                                    sizeof(usmHMACMD5AuthProtocol) /
                                    sizeof(oid)) == 0
#endif
                || snmp_oid_compare((oid *) var_val,
                                    var_val_len / sizeof(oid),
                                    usmHMACSHA1AuthProtocol,
                                    sizeof(usmHMACSHA1AuthProtocol) /
                                    sizeof(oid)) == 0) {
                if (uptr->cloneFrom != NULL) {
                    if (usm_set_proto_oid(uptr, name, name_len, 2,
                                          (const oid *) var_val,
                                          var_val_len / sizeof(oid)) !=
                        SNMP_ERR_NOERROR)
                        return SNMP_ERR_RESOURCEUNAVAILABLE;
                }
            } else {
                /*
                 * Unknown authentication protocol.  
                 */
                return SNMP_ERR_WRONGVALUE;
            }
        }
    } else if (action == COMMIT) {
        usm_commit_key_change(name, name_len, 2);
    } else if (action == FREE || action == UNDO) {
        usm_undo_proto_change(name, name_len, 2);
    }
    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserAuthProtocol() */

/*
 * Undo information for key changes. A single SET request may contain
 * multiple key change varbinds, possibly for the same user. Hence, the undo
 * information is stored per (user index, key type) pair in the agent request
 * information instead of in static variables. The first ACTION for a
 * (user index, key type) pair saves the original key. Subsequent ACTION
 * calls for the same pair free the intermediate key. COMMIT frees the
 * original key and UNDO restores the original key.
 */
struct usm_key_undo {
    struct usm_key_undo *next;
    oid            *index;      /* engineID and user name part of the OID. */
    size_t          index_len;
    int             priv;       /* 0: authKey, 1: privKey, 2: authProto,
                                 * 3: privProto, 4: userStatus,
                                 * 5: userStorageType. */
    int             done;       /* Whether COMMIT or UNDO has been processed. */
    u_char         *old_key;
    size_t          old_key_len;
    long            target_status;
    long            old_status;
    int             created;
};

struct usm_key_undo_list {
    struct usm_key_undo *head;
};

#define USM_KEY_UNDO_NAME "usmUser_key_undo"

static void
usm_free_key_undo_list(void *data)
{
    struct usm_key_undo_list *list = data;
    struct usm_key_undo *u, *next;

    if (!list)
        return;
    for (u = list->head; u; u = next) {
        next = u->next;
        /*
         * If neither COMMIT nor UNDO has been processed, the user no
         * longer refers to old_key.
         */
        SNMP_FREE(u->old_key);
        SNMP_FREE(u->index);
        free(u);
    }
    free(list);
}

static struct usm_key_undo_list *
usm_get_key_undo_list(int create)
{
    netsnmp_agent_session *asp = netsnmp_get_current_agent_session();
    struct usm_key_undo_list *list;
    netsnmp_data_list *node;

    if (!asp || !asp->reqinfo)
        return NULL;
    list = netsnmp_agent_get_list_data(asp->reqinfo, USM_KEY_UNDO_NAME);
    if (list || !create)
        return list;
    list = SNMP_MALLOC_TYPEDEF(struct usm_key_undo_list);
    if (!list)
        return NULL;
    node = netsnmp_create_data_list(USM_KEY_UNDO_NAME, list,
                                    usm_free_key_undo_list);
    if (!node) {
        free(list);
        return NULL;
    }
    netsnmp_agent_add_list_data(asp->reqinfo, node);
    return list;
}

/*
 * Look up the undo information for the user identified by the usmUserEntry
 * column instance OID @name. The callers guarantee that
 * @name_len >= USM_MIB_LENGTH.
 *
 * Note: this function relies on each user having exactly one index OID.
 * usm_parse_oid() rejects index OIDs that do not have the exact length and
 * index OIDs with sub-identifiers above 255 or NUL bytes in the user name.
 * usm_parse_user() rejects empty and NUL-containing user names instead of
 * returning noNameUser.
 */
static struct usm_key_undo *
usm_find_key_undo(const oid *name, size_t name_len, int priv)
{
    struct usm_key_undo_list *list = usm_get_key_undo_list(0);
    struct usm_key_undo *u;

    for (u = list ? list->head : NULL; u; u = u->next)
        if (u->priv == priv &&
            snmp_oid_compare(u->index, u->index_len,
                             name + USM_MIB_LENGTH,
                             name_len - USM_MIB_LENGTH) == 0)
            return u;
    return NULL;
}

/*
 * Called after a new key has been stored in the user identified by @name
 * and @old_key has been removed from that user. Takes ownership of
 * @old_key.
 */
static int
usm_save_old_key(const oid *name, size_t name_len, int priv,
                 u_char *old_key, size_t old_key_len)
{
    struct usm_key_undo_list *list;
    struct usm_key_undo *u = usm_find_key_undo(name, name_len, priv);

    if (u) {
        /*
         * @old_key has been allocated by an earlier ACTION for the same
         * user in the same request. Keep the original key.
         */
        SNMP_FREE(old_key);
        return SNMP_ERR_NOERROR;
    }
    list = usm_get_key_undo_list(1);
    u = list ? SNMP_MALLOC_TYPEDEF(struct usm_key_undo) : NULL;
    if (!u)
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    u->index_len = name_len - USM_MIB_LENGTH;
    u->index = snmp_duplicate_objid(name + USM_MIB_LENGTH, u->index_len);
    if (!u->index && u->index_len) {
        free(u);
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    }
    u->priv = priv;
    u->old_key = old_key;
    u->old_key_len = old_key_len;
    u->next = list->head;
    list->head = u;
    return SNMP_ERR_NOERROR;
}

static void
usm_commit_key_change(oid *name, size_t name_len, int priv)
{
    struct usm_key_undo *u = usm_find_key_undo(name, name_len, priv);

    if (!u || u->done)
        return;
    /* The user, if it still exists, no longer refers to old_key. */
    SNMP_FREE(u->old_key);
    u->done = 1;
}

static int
usm_set_proto_oid(struct usmUser *uptr, const oid *name, size_t name_len,
                  int priv, const oid *val, size_t val_len)
{
    oid            *new_oid;
    oid            *old_oid;
    size_t          old_len;

    if (name_len < USM_MIB_LENGTH)
        return SNMP_ERR_INCONSISTENTNAME;
    new_oid = snmp_duplicate_objid(val, val_len);
    if (!new_oid && val_len)
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    if (priv == 3) {
        old_oid = uptr->privProtocol;
        old_len = uptr->privProtocolLen;
    } else {
        old_oid = uptr->authProtocol;
        old_len = uptr->authProtocolLen;
    }
    if (usm_save_old_key(name, name_len, priv, (u_char *) old_oid,
                         old_len) != SNMP_ERR_NOERROR) {
        free(new_oid);
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    }
    if (priv == 3) {
        uptr->privProtocol = new_oid;
        uptr->privProtocolLen = val_len;
    } else {
        uptr->authProtocol = new_oid;
        uptr->authProtocolLen = val_len;
    }
    return SNMP_ERR_NOERROR;
}

static void
usm_undo_proto_change(oid *name, size_t name_len, int priv)
{
    struct usm_key_undo *u;
    struct usmUser *uptr;

    if (name_len < USM_MIB_LENGTH)
        return;
    u = usm_find_key_undo(name, name_len, priv);
    if (!u || u->done)
        return;
    uptr = usm_parse_user(name, name_len);
    if (!uptr)
        return;
    if (priv == 3) {
        SNMP_FREE(uptr->privProtocol);
        uptr->privProtocol = (oid *) u->old_key;
        uptr->privProtocolLen = u->old_key_len;
    } else {
        SNMP_FREE(uptr->authProtocol);
        uptr->authProtocol = (oid *) u->old_key;
        uptr->authProtocolLen = u->old_key_len;
    }
    u->old_key = NULL;
    u->old_key_len = 0;
    u->done = 1;
}

static void
usm_undo_key_change(oid *name, size_t name_len, int priv)
{
    struct usm_key_undo *u = usm_find_key_undo(name, name_len, priv);
    struct usmUser *uptr;

    if (!u || u->done)
        return;
    uptr = usm_parse_user(name, name_len);
    if (!uptr)
        return;
    if (priv) {
        SNMP_FREE(uptr->privKey);
        uptr->privKey = u->old_key;
        uptr->privKeyLen = u->old_key_len;
    } else {
        SNMP_FREE(uptr->authKey);
        uptr->authKey = u->old_key;
        uptr->authKeyLen = u->old_key_len;
    }
    u->old_key = NULL;
    u->old_key_len = 0;
    u->done = 1;
}

/*******************************************************************-o-******
 * write_usmUserAuthKeyChange
 *
 * Parameters:
 *	 action		
 *	*var_val	Octet string representing new KeyChange value.
 *	 var_val_type
 *	 var_val_len
 *	*statP		(UNUSED)
 *	*name		OID of user upon which to perform set operation.
 *	 name_len
 *      
 * Returns:
 *	SNMP_ERR_NOERR		Success.
 *	SNMP_ERR_WRONGTYPE	
 *	SNMP_ERR_WRONGLENGTH	
 *	SNMP_ERR_NOSUCHNAME	
 *	SNMP_ERR_GENERR
 *
 * Note: This function handles both the usmUserAuthKeyChange and
 *       usmUserOwnAuthKeyChange objects.  We are not passed the name
 *       of the user requesting the keychange, so we leave this to the
 *       calling module to verify when and if we should be called.  To
 *       change this would require a change in the mib module API to
 *       pass in the securityName requesting the change.
 */
int
write_usmUserAuthKeyChange(int action,
                           u_char * var_val,
                           u_char var_val_type,
                           size_t var_val_len,
                           u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr;
    unsigned char   buf[SNMP_MAXBUF_SMALL];
    size_t          buflen = SNMP_MAXBUF_SMALL;
    const char     *fname;
    u_char         *newkey, *oldkey;
    size_t          oldkeylen;
    int             res;

    if (name_len < USM_MIB_LENGTH)
        return SNMP_ERR_INCONSISTENTNAME;

    switch (name[USM_MIB_LENGTH - 1]) {
    case 6:
        fname = "write_usmUserAuthKeyChange";
        break;
    case 7:
        fname = "write_usmUserOwnAuthKeyChange";
        break;
    default:
        fname = "?";
        netsnmp_assert(FALSE);
        break;
    }

    if (action == RESERVE1) {
        if (var_val_type != ASN_OCTET_STR) {
            DEBUGMSGTL(("usmUser", "write to %s not ASN_OCTET_STR\n",
                        fname));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len == 0) {
            return SNMP_ERR_WRONGLENGTH;
        }
    } else if (action == RESERVE2) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        } else {
#ifndef NETSNMP_DISABLE_MD5
            if (snmp_oid_compare(uptr->authProtocol, uptr->authProtocolLen,
                                 usmHMACMD5AuthProtocol,
                                 sizeof(usmHMACMD5AuthProtocol) /
                                 sizeof(oid)) == 0) {
                if (var_val_len != 0 && var_val_len != 32) {
                    return SNMP_ERR_WRONGLENGTH;
                }
            } else
#endif
                if (snmp_oid_compare
                    (uptr->authProtocol, uptr->authProtocolLen,
                     usmHMACSHA1AuthProtocol,
                     OID_LENGTH(usmHMACSHA1AuthProtocol)) == 0) {
                if (var_val_len != 0 && var_val_len != 40) {
                    return SNMP_ERR_WRONGLENGTH;
                }
            }
        }
    } else if (action == ACTION) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        if (uptr->cloneFrom == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        if (snmp_oid_compare(uptr->authProtocol, uptr->authProtocolLen,
                             usmNoAuthProtocol,
                             OID_LENGTH(usmNoAuthProtocol)) ==
            0) {
            /*
             * "When the value of the corresponding usmUserAuthProtocol is
             * usmNoAuthProtocol, then a set is successful, but effectively
             * is a no-op."  
             */
            DEBUGMSGTL(("usmUser",
                        "%s: noAuthProtocol keyChange... success!\n",
                        fname));
            return SNMP_ERR_NOERROR;
        }

        /*
         * Change the key.  
         */
        DEBUGMSGTL(("usmUser", "%s: changing auth key for user %s\n",
                    fname, uptr->secName));

        if (decode_keychange(uptr->authProtocol, uptr->authProtocolLen,
                             uptr->authKey, uptr->authKeyLen,
                             var_val, var_val_len,
                             buf, &buflen) != SNMPERR_SUCCESS) {
            DEBUGMSGTL(("usmUser", "%s: ... failed\n", fname));
            return SNMP_ERR_GENERR;
        }
        DEBUGMSGTL(("usmUser", "%s: ... succeeded\n", fname));
        newkey = netsnmp_memdup(buf, buflen);
        if (newkey == NULL) {
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        }
        oldkey = uptr->authKey;
        oldkeylen = uptr->authKeyLen;
        uptr->authKey = newkey;
        uptr->authKeyLen = buflen;
        res = usm_save_old_key(name, name_len, 0, oldkey, oldkeylen);
        if (res != SNMP_ERR_NOERROR) {
            uptr->authKey = oldkey;
            uptr->authKeyLen = oldkeylen;
            SNMP_FREE(newkey);
            return res;
        }
    } else if (action == COMMIT) {
        usm_commit_key_change(name, name_len, 0);
    } else if (action == UNDO) {
        usm_undo_key_change(name, name_len, 0);
    }

    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserAuthKeyChange() */

int
write_usmUserPrivProtocol(int action,
                          u_char * var_val,
                          u_char var_val_type,
                          size_t var_val_len,
                          u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr;

    if (action == RESERVE1) {
        if (name_len < USM_MIB_LENGTH)
            return SNMP_ERR_INCONSISTENTNAME;
        if (var_val_type != ASN_OBJECT_ID) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserPrivProtocol not ASN_OBJECT_ID\n"));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len > USM_LENGTH_OID_MAX * sizeof(oid) ||
            var_val_len % sizeof(oid) != 0) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserPrivProtocol: bad length\n"));
            return SNMP_ERR_WRONGLENGTH;
        }
    } else if (action == RESERVE2) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            DEBUGMSGTL(("usmUser", "usm_parse_user() error\n"));
            return SNMP_ERR_INCONSISTENTNAME;
        }

        if (uptr->userStatus == RS_ACTIVE
            || uptr->userStatus == RS_NOTREADY
            || uptr->userStatus == RS_NOTINSERVICE) {
            /*
             * The privProtocol is already set.  It is only legal to CHANGE it
             * to usmNoPrivProtocol.  
             */
            if (snmp_oid_compare
                ((oid *) var_val, var_val_len / sizeof(oid),
                 usmNoPrivProtocol,
                 OID_LENGTH(usmNoPrivProtocol)) == 0) {
                if (usm_set_proto_oid(uptr, name, name_len, 3,
                                      (const oid *) var_val,
                                      var_val_len / sizeof(oid)) !=
                    SNMP_ERR_NOERROR) {
                    DEBUGMSGTL(("usmUser", "snmp_duplicate_objid() error\n"));
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
                }
            } else
                if (snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     uptr->privProtocol, uptr->privProtocolLen) == 0) {
                /*
                 * But it's also okay to set it to the same thing as it
                 * currently is.  
                 */
                return SNMP_ERR_NOERROR;
            } else {
                DEBUGMSGTL(("usmUser", "inconsistent value error\n"));
                return SNMP_ERR_INCONSISTENTVALUE;
            }
        } else {
            /*
             * This row is under creation.  It's okay to set
             * usmUserPrivProtocol to any valid privProtocol with the proviso
             * that if usmUserAuthProtocol is set to usmNoAuthProtocol, it may
             * only be set to usmNoPrivProtocol.  The value will be overwritten
             * when usmUserCloneFrom is set (so don't write it if that has
             * already been set).  
             */
            if (snmp_oid_compare(uptr->authProtocol, uptr->authProtocolLen,
                                 usmNoAuthProtocol,
                                 sizeof(usmNoAuthProtocol) /
                                 sizeof(oid)) == 0) {
                if (snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     usmNoPrivProtocol,
                     OID_LENGTH(usmNoPrivProtocol)) != 0) {
                    DEBUGMSGTL(("usmUser", "inconsistent value error\n"));
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            } else {
                if (snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     usmNoPrivProtocol,
                     OID_LENGTH(usmNoPrivProtocol)) != 0
#ifndef NETSNMP_DISABLE_DES
                 && snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     usmDESPrivProtocol,
                     OID_LENGTH(usmDESPrivProtocol)) != 0
#endif
                 && snmp_oid_compare
                    ((oid *) var_val, var_val_len / sizeof(oid),
                     usmAESPrivProtocol,
                     OID_LENGTH(usmAESPrivProtocol)) != 0) {
                    DEBUGMSGTL(("usmUser", "wrong value error\n"));
                    return SNMP_ERR_WRONGVALUE;
                }
            }
            if (usm_set_proto_oid(uptr, name, name_len, 3,
                                  (const oid *) var_val,
                                  var_val_len / sizeof(oid)) !=
                SNMP_ERR_NOERROR) {
                DEBUGMSGTL(("usmUser", "resource unavailable error\n"));
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
        }
    } else if (action == COMMIT) {
        usm_commit_key_change(name, name_len, 3);
    } else if (action == FREE || action == UNDO) {
        usm_undo_proto_change(name, name_len, 3);
    }

    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserPrivProtocol() */

/*
 * Note: This function handles both the usmUserPrivKeyChange and
 *       usmUserOwnPrivKeyChange objects.  We are not passed the name
 *       of the user requseting the keychange, so we leave this to the
 *       calling module to verify when and if we should be called.  To
 *       change this would require a change in the mib module API to
 *       pass in the securityName requesting the change.
 *
 */
int
write_usmUserPrivKeyChange(int action,
                           u_char * var_val,
                           u_char var_val_type,
                           size_t var_val_len,
                           u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr;
    const char     *fname;
    u_char         *curkey, *oldkey;
    size_t          oldkeylen;

    if (name_len < USM_MIB_LENGTH)
        return SNMP_ERR_INCONSISTENTNAME;

    switch (name[USM_MIB_LENGTH - 1]) {
    case 9:
        fname = "write_usmUserPrivKeyChange";
        break;
    case 10:
        fname = "write_usmUserOwnPrivKeyChange";
        break;
    default:
        fname = "?";
        netsnmp_assert(FALSE);
        break;
    }

    if (action == RESERVE1) {
        if (var_val_type != ASN_OCTET_STR) {
            DEBUGMSGTL(("usmUser", "write to %s not ASN_OCTET_STR\n",
                        fname));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len == 0) {
            return SNMP_ERR_WRONGLENGTH;
        }
    } else if (action == RESERVE2) {
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        } else {
            const netsnmp_priv_alg_info *pai =
                sc_get_priv_alg_byoid(uptr->privProtocol,
                                      uptr->privProtocolLen);
            int plen;

            if (NULL == pai) {
                DEBUGMSGTL(("usmUser", "%s: unknown privProtocol\n",
                            fname));
                return SNMP_ERR_GENERR;
            }
            plen = pai->proper_length;
            DEBUGMSGTL(("usmUser", "plen %d\n", plen));
            /*
             * ?? we store salt with key. See also the corresponding statement
             * in apps/snmpusm.c.
             */
            if (USM_CREATE_USER_PRIV_DES == pai->type)
                plen *= 2;
            if (var_val_len != 0 && var_val_len != (2 * plen)) {
                DEBUGMSGTL(("usmUser", "%s: bad len. %" NETSNMP_PRIz "d != %d\n",
                            fname, var_val_len, 2 * plen));
                return SNMP_ERR_WRONGLENGTH;
            }
        }
    } else if (action == ACTION) {
        int res, save_res;

        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        if (uptr->cloneFrom == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        if (snmp_oid_compare(uptr->privProtocol, uptr->privProtocolLen,
                             usmNoPrivProtocol,
                             OID_LENGTH(usmNoPrivProtocol)) ==
            0) {
            /*
             * "When the value of the corresponding usmUserPrivProtocol is
             * usmNoPrivProtocol, then a set is successful, but effectively
             * is a no-op."  
             */
            DEBUGMSGTL(("usmUser",
                        "%s: noPrivProtocol keyChange... success!\n",
                        fname));
            return SNMP_ERR_NOERROR;
        }

        curkey = uptr->privKey;
        oldkey = NULL;
        oldkeylen = 0;
        res = usm_set_priv_key(uptr, fname, &oldkey, &oldkeylen, var_val,
                               var_val_len);
        if (uptr->privKey == curkey) {
            /* The private key has not been modified. */
            return res;
        }
        save_res = usm_save_old_key(name, name_len, 1, oldkey,
                                    oldkeylen);
        if (save_res != SNMP_ERR_NOERROR) {
            SNMP_FREE(uptr->privKey);
            uptr->privKey = oldkey;
            uptr->privKeyLen = oldkeylen;
            return save_res;
        }
        return res;
    } else if (action == COMMIT) {
        usm_commit_key_change(name, name_len, 1);
    } else if (action == UNDO) {
        usm_undo_key_change(name, name_len, 1);
    }

    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserPrivKeyChange() */

int
write_usmUserPublic(int action,
                    u_char * var_val,
                    u_char var_val_type,
                    size_t var_val_len,
                    u_char * statP, oid * name, size_t name_len)
{
    struct usmUser *uptr = NULL;

    if (var_val_type != ASN_OCTET_STR) {
        DEBUGMSGTL(("usmUser",
                    "write to usmUserPublic not ASN_OCTET_STR\n"));
        return SNMP_ERR_WRONGTYPE;
    }
    if (var_val_len > 32) {
        DEBUGMSGTL(("usmUser", "write to usmUserPublic: bad length\n"));
        return SNMP_ERR_WRONGLENGTH;
    }
    if (action == COMMIT) {
        /*
         * don't allow creations here 
         */
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_NOSUCHNAME;
        }
        if (uptr->userPublicString)
            free(uptr->userPublicString);
        uptr->userPublicString = (u_char *) malloc(var_val_len);
        if (uptr->userPublicString == NULL) {
            return SNMP_ERR_GENERR;
        }
        memcpy(uptr->userPublicString, var_val, var_val_len);
        uptr->userPublicStringLen = var_val_len;
        DEBUGMSG(("usmUser", "setting public string: %d - ", (int)var_val_len));
        DEBUGMSGHEX(("usmUser", uptr->userPublicString, var_val_len));
        DEBUGMSG(("usmUser", "\n"));
    }
    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserPublic() */

static int
_usm_save_int_undo(const oid *name, size_t name_len, int priv,
                   long target_val, long old_val, int created)
{
    struct usm_key_undo_list *list;
    struct usm_key_undo *u;

    if (name_len < USM_MIB_LENGTH)
        return SNMP_ERR_INCONSISTENTNAME;
    u = usm_find_key_undo(name, name_len, priv);
    if (u) {
        u->target_status = target_val;
        if (created)
            u->created = 1;
        return SNMP_ERR_NOERROR;
    }
    list = usm_get_key_undo_list(1);
    u = list ? SNMP_MALLOC_TYPEDEF(struct usm_key_undo) : NULL;
    if (!u)
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    u->index_len = name_len - USM_MIB_LENGTH;
    u->index = snmp_duplicate_objid(name + USM_MIB_LENGTH, u->index_len);
    if (!u->index && u->index_len) {
        free(u);
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    }
    u->priv = priv;
    u->target_status = target_val;
    u->old_status = old_val;
    u->created = created;
    u->next = list->head;
    list->head = u;
    return SNMP_ERR_NOERROR;
}

int
write_usmUserStorageType(int action,
                         u_char * var_val,
                         u_char var_val_type,
                         size_t var_val_len,
                         u_char * statP, oid * name, size_t name_len)
{
    long            long_ret;
    struct usmUser *uptr;
    struct usm_key_undo *u;

    if (action == RESERVE1) {
        if (var_val_type != ASN_INTEGER) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserStorageType not ASN_INTEGER\n"));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val == NULL || var_val_len != sizeof(long_ret)) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserStorageType: bad length\n"));
            return SNMP_ERR_WRONGLENGTH;
        }
        long_ret = *((long *) var_val);
        if (long_ret < 1 || long_ret > 5) {
            return SNMP_ERR_WRONGVALUE;
        }
    } else if (action == RESERVE2) {
        if (var_val_type != ASN_INTEGER) {
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val == NULL || var_val_len != sizeof(long_ret)) {
            return SNMP_ERR_WRONGLENGTH;
        }
        long_ret = *((long *) var_val);
        if (long_ret < 1 || long_ret > 5) {
            return SNMP_ERR_WRONGVALUE;
        }
        if ((uptr = usm_parse_user(name, name_len)) == NULL) {
            return SNMP_ERR_INCONSISTENTNAME;
        }
        if ((long_ret == ST_VOLATILE || long_ret == ST_NONVOLATILE) &&
            (uptr->userStorageType == ST_VOLATILE ||
             uptr->userStorageType == ST_NONVOLATILE)) {
            int rc = _usm_save_int_undo(name, name_len, 5, long_ret,
                                        uptr->userStorageType, 0);
            if (rc != SNMP_ERR_NOERROR)
                return rc;
            uptr->userStorageType = long_ret;
        } else {
            /*
             * From RFC2574:
             * 
             * "Note that any user who employs authentication or privacy must
             * allow its secret(s) to be updated and thus cannot be 'readOnly'.
             * 
             * If an initial set operation tries to set the value to 'readOnly'
             * for a user who employs authentication or privacy, then an
             * 'inconsistentValue' error must be returned.  Note that if the
             * value has been previously set (implicit or explicit) to any
             * value, then the rules as defined in the StorageType Textual
             * Convention apply.  
             */
            DEBUGMSGTL(("usmUser",
                        "long_ret %ld uptr->st %d uptr->status %d\n",
                        long_ret, uptr->userStorageType,
                        uptr->userStatus));

            if (long_ret == ST_READONLY &&
                uptr->userStorageType != ST_READONLY &&
                (uptr->userStatus == RS_ACTIVE ||
                 uptr->userStatus == RS_NOTINSERVICE)) {
                return SNMP_ERR_WRONGVALUE;
            } else if (long_ret == ST_READONLY &&
                       (snmp_oid_compare
                        (uptr->privProtocol, uptr->privProtocolLen,
                         usmNoPrivProtocol,
                         OID_LENGTH(usmNoPrivProtocol)) != 0
                        || snmp_oid_compare(uptr->authProtocol,
                                            uptr->authProtocolLen,
                                            usmNoAuthProtocol,
                                            sizeof(usmNoAuthProtocol) /
                                            sizeof(oid)) != 0)) {
                return SNMP_ERR_INCONSISTENTVALUE;
            } else {
                return SNMP_ERR_WRONGVALUE;
            }
        }
    } else if (action == COMMIT) {
        if (name_len >= USM_MIB_LENGTH &&
            (u = usm_find_key_undo(name, name_len, 5)) != NULL)
            u->done = 1;
    } else if (action == UNDO || action == FREE) {
        if (name_len >= USM_MIB_LENGTH &&
            (u = usm_find_key_undo(name, name_len, 5)) != NULL &&
            !u->done) {
            if ((uptr = usm_parse_user(name, name_len)) != NULL)
                uptr->userStorageType = u->old_status;
            u->done = 1;
        }
    }
    return SNMP_ERR_NOERROR;
}                               /* end write_usmUserStorageType() */


/*
 * Return 1 if enough objects have been set up to transition rowStatus to
 * notInService(2) or active(1).  
 */

int
usmStatusCheck(struct usmUser *uptr)
{
    if (uptr == NULL) {
        return 0;
    } else {
        if (uptr->cloneFrom == NULL) {
            return 0;
        }
    }
    return 1;
}

/*******************************************************************-o-******
 * write_usmUserStatus
 *
 * Parameters:
 *	 action
 *	*var_val
 *	 var_val_type
 *	 var_val_len
 *	*statP
 *	*name
 *	 name_len
 *      
 * Returns:
 *	SNMP_ERR_NOERROR		On success.
 *	SNMP_ERR_GENERR	
 *	SNMP_ERR_INCONSISTENTNAME
 *	SNMP_ERR_INCONSISTENTVALUE
 *	SNMP_ERR_WRONGLENGTH
 *	SNMP_ERR_WRONGTYPE
 */
int
write_usmUserStatus(int action,
                    u_char * var_val,
                    u_char var_val_type,
                    size_t var_val_len,
                    u_char * statP, oid * name, size_t name_len)
{
    long            val;
    unsigned char  *engineID;
    size_t          engineIDLen;
    u_char         *newName;
    size_t          nameLen;
    struct usmUser *uptr = NULL;
    struct usm_key_undo *u;

    if (action == RESERVE1) {
        if (var_val_type != ASN_INTEGER) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserStatus not ASN_INTEGER\n"));
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len != sizeof(val)) {
            DEBUGMSGTL(("usmUser",
                        "write to usmUserStatus: bad length\n"));
            return SNMP_ERR_WRONGLENGTH;
        }
        val = *((long *) var_val);
        if (val == RS_NOTREADY || val < 1 || val > 6) {
            return SNMP_ERR_WRONGVALUE;
        }

        /*
         * See if we can parse the oid for engineID/name first.  
         */
        if (name_len < USM_MIB_LENGTH ||
            usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                          &engineID, &engineIDLen, &newName, &nameLen)) {
            DEBUGMSGTL(("usmUser",
                        "can't parse the OID for engineID or name\n"));
            return SNMP_ERR_INCONSISTENTNAME;
        }

        if (engineIDLen < 5 || engineIDLen > 32 || nameLen < 1
            || nameLen > 32) {
            SNMP_FREE(engineID);
            SNMP_FREE(newName);
            return SNMP_ERR_NOCREATION;
        }

        /*
         * Now see if a user already exists with these index values. 
         */
        uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);

        if (uptr != NULL) {
            int rc;

            SNMP_FREE(engineID);
            SNMP_FREE(newName);
            if (val == RS_CREATEANDGO || val == RS_CREATEANDWAIT) {
                return SNMP_ERR_INCONSISTENTVALUE;
            }
            rc = _usm_save_int_undo(name, name_len, 4, val, uptr->userStatus, 0);
            if (rc != SNMP_ERR_NOERROR)
                return rc;
        } else {
            if (val == RS_ACTIVE || val == RS_NOTINSERVICE) {
                SNMP_FREE(engineID);
                SNMP_FREE(newName);
                return SNMP_ERR_INCONSISTENTVALUE;
            }
            if (val == RS_CREATEANDGO || val == RS_CREATEANDWAIT) {
                if ((uptr = usm_create_user()) == NULL) {
                    SNMP_FREE(engineID);
                    SNMP_FREE(newName);
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
                }
                uptr->engineID = engineID;
                uptr->name = (char *)newName;
                uptr->secName = strdup(uptr->name);
                if (uptr->secName == NULL) {
                    usm_free_user(uptr);
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
                }
                uptr->engineIDLen = engineIDLen;

                /*
                 * Set status to createAndGo or createAndWait so we can tell
                 * that this row is under creation.  
                 */

                uptr->userStatus = val;

                if (_usm_save_int_undo(name, name_len, 4, val, 0, 1) !=
                    SNMP_ERR_NOERROR) {
                    usm_free_user(uptr);
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
                }

                /*
                 * Add to the list of users (we will take it off again
                 * later if something goes wrong).  
                 */

                usm_add_user(uptr);
            } else {
                SNMP_FREE(engineID);
                SNMP_FREE(newName);
                if (_usm_save_int_undo(name, name_len, 4, val, 0, 0) !=
                    SNMP_ERR_NOERROR)
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
        }
    } else if (action == ACTION) {
        if (name_len < USM_MIB_LENGTH ||
            usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                          &engineID, &engineIDLen, &newName, &nameLen))
            return SNMP_ERR_INCONSISTENTNAME;
        if (nameLen < 1) {
            SNMP_FREE(engineID);
            SNMP_FREE(newName);
            return SNMP_ERR_INCONSISTENTNAME;
        }
        uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);
        SNMP_FREE(engineID);
        SNMP_FREE(newName);

        u = usm_find_key_undo(name, name_len, 4);
        if (!u)
            return SNMP_ERR_GENERR;

        if (uptr != NULL) {
            if (u->target_status == RS_CREATEANDGO ||
                u->target_status == RS_ACTIVE) {
                if (usmStatusCheck(uptr)) {
                    uptr->userStatus = RS_ACTIVE;
                } else {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            } else if (u->target_status == RS_CREATEANDWAIT) {
                if (usmStatusCheck(uptr)) {
                    uptr->userStatus = RS_NOTINSERVICE;
                } else {
                    uptr->userStatus = RS_NOTREADY;
                }
            } else if (u->target_status == RS_NOTINSERVICE) {
                if (uptr->userStatus == RS_ACTIVE ||
                    uptr->userStatus == RS_NOTINSERVICE) {
                    uptr->userStatus = RS_NOTINSERVICE;
                } else {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            }
        }
    } else if (action == COMMIT) {
        if (name_len < USM_MIB_LENGTH ||
            usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                          &engineID, &engineIDLen, &newName, &nameLen))
            return SNMP_ERR_INCONSISTENTNAME;
        if (nameLen < 1) {
            SNMP_FREE(engineID);
            SNMP_FREE(newName);
            return SNMP_ERR_INCONSISTENTNAME;
        }
        uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);
        SNMP_FREE(engineID);
        SNMP_FREE(newName);

        u = usm_find_key_undo(name, name_len, 4);
        if (uptr != NULL && u && !u->done) {
            if (u->target_status == RS_DESTROY) {
                usm_remove_user(uptr);
                usm_free_user(uptr);
            }
            u->done = 1;
        }
    } else if (action == UNDO || action == FREE) {
        if (name_len < USM_MIB_LENGTH ||
            usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                          &engineID, &engineIDLen, &newName, &nameLen)) {
            /* Can't extract engine info from the OID - nothing to undo */
            return SNMP_ERR_NOERROR;
        }
        if (nameLen < 1) {
            SNMP_FREE(engineID);
            SNMP_FREE(newName);
            return SNMP_ERR_NOERROR;
        }
        uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);
        SNMP_FREE(engineID);
        SNMP_FREE(newName);

        u = usm_find_key_undo(name, name_len, 4);
        if (u && !u->done) {
            if (uptr != NULL) {
                if (u->created) {
                    usm_remove_user(uptr);
                    usm_free_user(uptr);
                } else if (action == UNDO) {
                    uptr->userStatus = u->old_status;
                }
            }
            u->done = 1;
        }
    }

    return SNMP_ERR_NOERROR;
}  /* write_usmUserStatus */

#endif /* !NETSNMP_NO_WRITE_SUPPORT */ 

#if 0

    /*
     * see if we can parse the oid for engineID/name first 
     */
if (usm_parse_oid(&name[USM_MIB_LENGTH], name_len - USM_MIB_LENGTH,
                  &engineID, &engineIDLen, &newName, &nameLen))
    return SNMP_ERR_INCONSISTENTNAME;

    /*
     * Now see if a user already exists with these index values 
     */
uptr = usm_get_user2(engineID, engineIDLen, newName, nameLen);


if (uptr) {                     /* If so, we set the appropriate value... */
    free(engineID);
    free(newName);
    if (long_ret == RS_CREATEANDGO || long_ret == RS_CREATEANDWAIT) {
        return SNMP_ERR_INCONSISTENTVALUE;
    }
    if (long_ret == RS_DESTROY) {
        usm_remove_user(uptr);
        usm_free_user(uptr);
    } else {
        uptr->userStatus = long_ret;
    }

} else {                        /* ...else we create a new user */
    /*
     * check for a valid status column set 
     */
    if (long_ret == RS_ACTIVE || long_ret == RS_NOTINSERVICE) {
        free(engineID);
        free(newName);
        return SNMP_ERR_INCONSISTENTVALUE;
    }
    if (long_ret == RS_DESTROY) {
        /*
         * destroying a non-existent row is actually legal 
         */
        free(engineID);
        free(newName);
        return SNMP_ERR_NOERROR;
    }

    /*
     * generate a new user 
     */
    if ((uptr = usm_create_user()) == NULL) {
        free(engineID);
        free(newName);
        return SNMP_ERR_GENERR;
    }

    /*
     * copy in the engineID 
     */
    uptr->engineID = (unsigned char *) malloc(engineIDLen);
    if (uptr->engineID == NULL) {
        free(engineID);
        free(newName);
        usm_free_user(uptr);
        return SNMP_ERR_GENERR;
    }
    uptr->engineIDLen = engineIDLen;
    memcpy(uptr->engineID, engineID, engineIDLen);
    free(engineID);

    /*
     * copy in the name and secname 
     */
    if ((uptr->name = strdup(newName)) == NULL) {
        free(newName);
        usm_free_user(uptr);
        return SNMP_ERR_GENERR;
    }
    free(newName);
    if ((uptr->secName = strdup(uptr->name)) == NULL) {
        usm_free_user(uptr);
        return SNMP_ERR_GENERR;
    }

    /*
     * set the status of the row based on the request 
     */
    if (long_ret == RS_CREATEANDGO)
        uptr->userStatus = RS_ACTIVE;
    else if (long_ret == RS_CREATEANDWAIT)
        uptr->userStatus = RS_NOTINSERVICE;

    /*
     * finally, add it to our list of users 
     */
    usm_add_user(uptr);

}                               /* endif -- uptr */
}                               /* endif -- action==COMMIT */

return SNMP_ERR_NOERROR;

}                               /* end write_usmUserStatus() */
#endif
