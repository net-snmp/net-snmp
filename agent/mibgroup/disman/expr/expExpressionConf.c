/*
 * DisMan Expression MIB:
 *    Implementation of the expression table configuration handling.
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <ctype.h>

#include "utilities/iquery.h"
#include "disman/expr/expExpression.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expExpressionConf.h"

netsnmp_feature_require(iquery);

static int _expExpression_reading_config;

static int
_expExpression_pre_read_config(int majorID, int minorID,
                               void *serverarg, void *clientarg)
{
    (void)majorID;
    (void)minorID;
    (void)serverarg;
    (void)clientarg;
    _expExpression_reading_config = 1;
    return SNMPERR_SUCCESS;
}

static int
_expExpression_post_read_config(int majorID, int minorID,
                                void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row, *next;

    (void)majorID;
    (void)minorID;
    (void)serverarg;
    (void)clientarg;
    _expExpression_reading_config = 0;
    for (row = expr_table_data ?
             netsnmp_tdata_row_first(expr_table_data) : NULL;
         row; row = next) {
        struct expExpression *entry =
            (struct expExpression *)netsnmp_tdata_row_entry(row);

        next = netsnmp_tdata_row_next(expr_table_data, row);
        if (!entry || !(entry->flags & EXP_FLAG_DEFER))
            continue;
        entry->flags &= ~EXP_FLAG_DEFER;
        expExpression_enable_deferred(entry);
    }
    return SNMPERR_SUCCESS;
}

/* Free fixed expressions configured via snmpd.conf before reload. */
static void
free_expression(void)
{
    netsnmp_tdata_row    *row, *next;
    struct expExpression *entry;
    struct expObject     *object;

    for (row = expr_table_data ? netsnmp_tdata_row_first(expr_table_data) : NULL;
         row; row = next) {
        next = netsnmp_tdata_row_next(expr_table_data, row);
        entry = (struct expExpression *)row->data;
        if (entry && (entry->flags & EXP_FLAG_FIXED))
            expExpression_removeEntry(row);
    }

    for (row = expObject_table_data ?
               netsnmp_tdata_row_first(expObject_table_data) : NULL;
         row; row = next) {
        next = netsnmp_tdata_row_next(expObject_table_data, row);
        object = (struct expObject *)row->data;
        if (object && (object->flags & EXP_OBJ_FLAG_FIXED))
            expObject_removeEntry(row);
    }
}

/* Initializes the expExpressionConf module */
void
init_expExpressionConf(void)
{
    init_expr_table_data();

    /*
     * Register config handler for user-level (fixed) expressions...
     *    XXX - TODO
     */
    snmpd_register_config_handler("expression", parse_expression,
                                  free_expression, NULL);

    /*
     * ... and persistent storage of dynamically configured entries.
     */
    snmpd_register_config_handler("_expETable", parse_expETable, NULL, NULL);

    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_expETable, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_PRE_READ_CONFIG,
                           _expExpression_pre_read_config, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           _expExpression_post_read_config, NULL);
}

void
shutdown_expExpressionConf(void)
{
    _expExpression_reading_config = 0;
    unregister_config_handler(NULL, "expression");
    unregister_config_handler(NULL, "_expETable");
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_expETable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_PRE_READ_CONFIG,
                             _expExpression_pre_read_config, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_POST_READ_CONFIG,
                             _expExpression_post_read_config, NULL, 1);
}



/* ================================================
 *
 *  Handlers for loading/storing persistent expression entries
 *
 * ================================================ */

char *
_parse_expECols( char *line, struct expExpression *entry )
{
    void  *vp;
    unsigned int tmp = 0;
    size_t len;

    len  = EXP_STR3_LEN; vp = entry->expExpression;
    line = read_config_read_data(ASN_OCTET_STR, line,  &vp, &len);

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        entry->expValueType = tmp;
    }

    len  = EXP_STR2_LEN; vp = entry->expComment;
    line = read_config_read_data(ASN_OCTET_STR, line,  &vp, &len);

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        entry->expDeltaInterval = tmp;
    }

    if (line) {
        vp   = entry->expPrefix;
        entry->expPrefix_len = MAX_OID_LEN;
        line = read_config_read_data(ASN_OBJECT_ID, line, &vp,
                                    &entry->expPrefix_len);
    }

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        entry->flags |= (tmp & EXP_FLAG_ACTIVE);
    }

    return line;
}


void
parse_expression(const char *token, char *line)
{
    char   buf[ SPRINT_MAX_LEN];
    char   ename[EXP_STR1_LEN+1];
    oid    name_buf[MAX_OID_LEN];
    size_t name_len;
    char *cp, *cp2, *end;
    netsnmp_tdata_row *row, *orow;
    netsnmp_tdata_row **orows = NULL;
    size_t num_orows = 0, max_orows = 0;
    struct expExpression *entry;
    struct expObject     *object;
    netsnmp_session *sess = NULL;
    int    type=EXPVALTYPE_COUNTER;
    int    i=1;
    int    n;

    DEBUGMSGTL(("disman:expr:conf", "Parsing expression config...  "));

    memset(buf,   0, sizeof(buf));
    memset(ename, 0, sizeof(ename));

    for (cp = copy_nword(line, buf, SPRINT_MAX_LEN);
         buf[0] == '-';
         buf[0] = '\0', cp = copy_nword(cp, buf, SPRINT_MAX_LEN)) {

        switch (buf[1]) {
        case 't':   /*  type */
            if (buf[3] != '\0') {
                config_perror("unknown expression type");
                goto err;
            }
            switch (buf[2]) {
            case 'c':   type = EXPVALTYPE_COUNTER;   break;
            case 'u':   type = EXPVALTYPE_UNSIGNED;  break;
            case 't':   type = EXPVALTYPE_TIMETICKS; break;
            case 'i':   type = EXPVALTYPE_INTEGER;   break;
            case 'a':   type = EXPVALTYPE_IPADDRESS; break;
            case 's':   type = EXPVALTYPE_STRING;    break;
            case 'o':   type = EXPVALTYPE_OID;       break;
            case 'C':   type = EXPVALTYPE_COUNTER64; break;
            default:
                config_perror("unknown expression type");
                goto err;
            }
            break;
        case 'u':   /*  user */
            if (buf[2] != '\0') {
                config_perror("unrecognised option");
                goto err;
            }
            if (!cp) {
                config_perror("missing user for expression");
                goto err;
            }
            buf[0] = '\0';
            cp = copy_nword(cp, buf, SPRINT_MAX_LEN);
            if (buf[0] == '\0') {
                config_perror("missing user for expression");
                goto err;
            }
            if (sess)
                snmp_close(sess);
            sess = netsnmp_iquery_user_session(buf);
            if (!sess) {
                config_perror("unknown user for expression");
                goto err;
            }
            break;
        default:
            config_perror("unrecognised option");
            goto err;
        }
    }

    if (buf[0] == '\0') {
        config_perror("missing expression name");
        goto err;
    }
    if (strlcpy(ename, buf, sizeof(ename)) >= sizeof(ename)) {
        config_perror("expression name too long");
        goto err;
    }
    if (!expr_table_data)
        init_expr_table_data();
    if (!expObject_table_data)
        init_expObject_table_data();
    if (!expr_table_data || !expObject_table_data)
        goto err;
    if (expExpression_getEntry("snmpd.conf", ename)) {
        config_perror("duplicate expression name");
        goto err;
    }
    row = expExpression_createRow("snmpd.conf", ename, 1);
    if (!row)
        goto err;
    entry = (struct expExpression *)row->data;

    cp2 = entry->expExpression;
    end = entry->expExpression + sizeof(entry->expExpression) - 1;
    while (cp && *cp) {
        /*
         * Copy everything that can't possibly be a MIB
         * object name into the expression field...
         */
        /*   XXX - TODO - Handle string literals */
        if (!isalpha(*cp & 0xFF)) {
            if (cp2 >= end) {
                config_perror("expression too long");
                goto fail;
            }
            *cp2++ = *cp++;
            continue;
        }
        /*
         * ... and copy the defined functions across as well
         *   XXX - TODO
         */

        /*
         * Anything else is presumably a MIB object (or instance).
         * Create an entry in the expObjectTable, and insert a
         *   corresponding parameter in the expression itself.
         */
        name_len = MAX_OID_LEN;
        cp = copy_nword(cp, buf, SPRINT_MAX_LEN);
        if (!snmp_parse_oid(buf, name_buf, &name_len)) {
            config_perror("unknown expression object");
            goto fail;
        }
        if (num_orows == max_orows) {
            size_t new_max = max_orows ? max_orows * 2 : 4;
            netsnmp_tdata_row **tmp =
                realloc(orows, new_max * sizeof(*orows));

            if (!tmp) {
                config_perror("out of memory parsing expression");
                goto fail;
            }
            orows = tmp;
            max_orows = new_max;
        }
        orow = expObject_createRow("snmpd.conf", ename, i, 1);
        if (!orow) {
            config_perror("failed to create expression object entry");
            goto fail;
        }
        orows[num_orows++] = orow;
        object = (struct expObject *)orow->data;
        memcpy(object->expObjectID, name_buf, name_len * sizeof(oid));
        object->expObjectID_len = name_len;
        object->flags |= EXP_OBJ_FLAG_VALID
                      |  EXP_OBJ_FLAG_ACTIVE
                      |  EXP_OBJ_FLAG_OWILD;
        /*
         * The first such object can also be used as the
         * expExpressionPrefix
         */
        if (i == 1) {
            memcpy(entry->expPrefix, name_buf, name_len * sizeof(oid));
            entry->expPrefix_len = name_len;
            object->flags |= EXP_OBJ_FLAG_PREFIX;
        }
        n = snprintf(cp2, (size_t)(end - cp2 + 1), "$%d", i++);
        if (n < 0 || (size_t)n > (size_t)(end - cp2)) {
            config_perror("expression too long");
            goto fail;
        }
        cp2 += n;
    }
    *cp2 = '\0';

    if (sess)
        entry->session      = sess;
    else
        entry->session      = netsnmp_query_get_default_session();
    entry->expDeltaInterval = 10;
    entry->expValueType     = type;
    entry->flags |= EXP_FLAG_VALID
                 |  EXP_FLAG_ACTIVE;
    free(orows);
    DEBUGMSG(("disman:expr:conf", "(%s, %s)\n", ename,
                                                entry->expExpression));
    if (_expExpression_reading_config)
        entry->flags |= EXP_FLAG_DEFER;
    else
        expExpression_enable(entry);
    return;

fail:
    while (num_orows > 0)
        expObject_removeEntry(orows[--num_orows]);
    free(orows);
    expExpression_removeEntry(row);
err:
    if (sess)
        snmp_close(sess);
}

void
parse_expETable(const char *token, char *line)
{
    char   owner[EXP_STR1_LEN+1];
    char   ename[EXP_STR1_LEN+1];
    void  *vp;
    size_t len;
    struct expExpression *entry;

    DEBUGMSGTL(("disman:expr:conf", "Parsing mteExpressionTable config...  "));

    /*
     * Read in the index information for this entry
     *  and create a (non-fixed) data structure for it.
     */
    memset( owner, 0, sizeof(owner));
    memset( ename, 0, sizeof(ename));
    len   = EXP_STR1_LEN; vp = owner;
    line  = read_config_read_data(ASN_OCTET_STR, line, &vp,  &len);
    len   = EXP_STR1_LEN; vp = ename;
    line  = read_config_read_data(ASN_OCTET_STR, line, &vp,  &len);
    entry = expExpression_createEntry( owner, ename, 0 );
    if (!entry)
        return;

    DEBUGMSG(("disman:expr:conf", "(%s, %s) ", owner, ename));
    
    /*
     * Read in the accessible column values.
     */
    line = _parse_expECols( line, entry );
    /*
     * XXX - Will need to read in the 'iquery' access information
     */
    entry->flags |= EXP_FLAG_VALID;

    DEBUGMSG(("disman:expr:conf", "\n"));
}


static char *
_format_expETable(void *ctx, char *buf, size_t len)
{
    struct expExpression *entry = ctx;
    const char           *const end = buf + len;
    char                 *cptr, *cp;
    void                 *vp;
    size_t                tint;
    int                   n;

    n = snprintf(buf, len, "_expETable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

    cp   = entry->expOwner;          tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp   = entry->expName;           tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->expExpression;     tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expValueType);
    cp   = entry->expComment;        tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expDeltaInterval);

    vp   = entry->expPrefix;
    tint = entry->expPrefix_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);

    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->flags);

    return cptr;
}

int
store_expETable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    struct expExpression *entry;


    DEBUGMSGTL(("disman:expr:conf", "Storing expExpressionTable config:\n"));

    for (row = netsnmp_tdata_row_first( expr_table_data );
         row;
         row = netsnmp_tdata_row_next( expr_table_data, row )) {

        /*
         * Skip entries that were set up via static config directives
         */
        entry = (struct expExpression *)netsnmp_tdata_row_entry( row );
        if ( entry->flags & EXP_FLAG_FIXED )
            continue;

        DEBUGMSGTL(("disman:expr:conf", "  Storing (%s %s)\n",
                         entry->expOwner, entry->expName));

        /*
         * Save the basic expExpression entry
         */
        /* XXX - Need to store the 'iquery' access information */
        snmpd_store_config_formatted("store_expETable",
                                     _format_expETable, entry);
    }

    DEBUGMSGTL(("disman:expr:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}
