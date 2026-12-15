/* HEADER Testing table_dataset */
#include <net-snmp/net-snmp-features.h>

/*
 * Note: the primary purpose of this unit test is to verify whether all memory
 * that is allocated for storing a table dataset is freed properly. Feel free
 * to extend this unit test such that it tests more of the table dataset code.
 */

enum { COL3 = 2, COL4 = 3, COL5 = 4, };

static const oid Oid[] = { 1, 3, 6, 1, 3, 277 };
netsnmp_table_data_set* tds;
netsnmp_handler_registration* th;
netsnmp_table_row* row;
int32_t ival;
int32_t i, j;
char defval[] = "defval";

SOCK_STARTUP;

init_agent("snmpd");
init_snmp("snmpd");

tds = netsnmp_create_table_data_set("table_dataset unit-test");
OK(tds, "table data set creation");

netsnmp_table_dataset_add_index(tds, ASN_INTEGER);
netsnmp_table_dataset_add_index(tds, ASN_INTEGER);
netsnmp_table_set_add_default_row(tds, COL3, ASN_INTEGER,   FALSE, NULL, 0);
netsnmp_table_set_add_default_row(tds, COL4, ASN_COUNTER,   FALSE, NULL, 0);
netsnmp_table_set_add_default_row(tds, COL5, ASN_OCTET_STR, FALSE,
                                  defval, sizeof(defval) - 1);

th = netsnmp_create_handler_registration("unit-test handler", NULL, Oid,
                                         OID_LENGTH(Oid), HANDLER_CAN_RWRITE);
OK(th, "table handler registration");

OK(netsnmp_register_table_data_set(th, tds, NULL) == SNMPERR_SUCCESS,
   "table data set registration");

for (i = 1; i <= 2; i++) {
    for (j = 1; j <= 2; j++) {
        row = netsnmp_create_table_data_row();
        netsnmp_table_row_add_index(row, ASN_INTEGER, &i, sizeof(i));
        netsnmp_table_row_add_index(row, ASN_INTEGER, &j, sizeof(j));
        netsnmp_table_dataset_add_row(tds, row);

        ival = 10 * i + j;
        OK(netsnmp_set_row_column(row, COL3, ASN_INTEGER, &ival, sizeof(ival))
           == SNMPERR_SUCCESS, "set INTEGER column");
        OK(netsnmp_set_row_column(row, COL5, ASN_OCTET_STR, "test",
                                  sizeof("test") - 1)
           == SNMPERR_SUCCESS, "set OCTET_STR column");
    }
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
{
    /*
     * Verify that netsnmp_table_data_set_helper_handler() rejects an invalid
     * ASN.1 type on a RowStatus column with SNMP_ERR_WRONGTYPE rather than
     * dereferencing val.integer as an integer pointer.
     */
    netsnmp_agent_request_info reqinfo;
    netsnmp_request_info       request;
    netsnmp_table_request_info tbl_req;
    netsnmp_variable_list      vb;
    oid                        req_oid[] = { 1, 3, 6, 1, 3, 277, 1, COL3, 99, 99 };

    tds->rowstatus_column = COL3;
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&tbl_req, 0, sizeof(tbl_req));
    memset(&vb, 0, sizeof(vb));

    reqinfo.mode = MODE_SET_RESERVE1;
    vb.name = req_oid;
    vb.name_length = OID_LENGTH(req_oid);
    vb.type = ASN_OCTET_STR;
    vb.val.string = (u_char *) "bad";
    vb.val_len = 3;
    request.requestvb = &vb;
    tbl_req.colnum = COL3;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));

    netsnmp_mib_handler *tds_h = netsnmp_get_table_data_set_handler(tds);
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    netsnmp_handler_free(tds_h);
    OKF(request.status == SNMP_ERR_WRONGTYPE,
        ("RowStatus SET with ASN_OCTET_STR status (%d == %d)",
         request.status, SNMP_ERR_WRONGTYPE));
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_agent_data_sets(&reqinfo);
}

{
    /*
     * Verify multi-varbind SET handling in netsnmp_table_data_set_helper_handler():
     * 1) suffix and suffix_len are computed per request->requestvb rather than
     *    requests->requestvb, and errors on request2 set request2.status rather
     *    than only request.status.
     * 2) a short OID (< rootoid_len + 2) on request2 is rejected with
     *    SNMP_ERR_NOCREATION on request2.
     */
    netsnmp_agent_request_info reqinfo;
    netsnmp_request_info       request, request2;
    netsnmp_table_request_info tbl_req1, tbl_req2;
    netsnmp_variable_list      vb1, vb2;
    oid                        oid1[] = { 1, 3, 6, 1, 3, 277, 1, COL5, 1, 1 };
    oid                        oid2[] = { 1, 3, 6, 1, 3, 277, 1, COL5, 1, 2 };
    oid                        short_oid[] = { 1, 3, 6, 1, 3, 277, 1 };
    oid                        suffix1[] = { 1, 1 };
    oid                        suffix2[] = { 1, 2 };
    netsnmp_table_row         *row1, *row2;
    netsnmp_oid_stash_node   **stashp;
    long                       bad_int = 123;
    netsnmp_mib_handler       *tds_h;

    row1 = netsnmp_table_data_get_from_oid(tds->table, suffix1,
                                           OID_LENGTH(suffix1));
    row2 = netsnmp_table_data_get_from_oid(tds->table, suffix2,
                                           OID_LENGTH(suffix2));
    OK(row1 != NULL && row2 != NULL, "existing rows (1,1) and (1,2) found");
    netsnmp_mark_row_column_writable(row1, COL5, 1);
    netsnmp_mark_row_column_writable(row2, COL5, 1);

    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&request2, 0, sizeof(request2));
    memset(&tbl_req1, 0, sizeof(tbl_req1));
    memset(&tbl_req2, 0, sizeof(tbl_req2));
    memset(&vb1, 0, sizeof(vb1));
    memset(&vb2, 0, sizeof(vb2));

    reqinfo.mode = MODE_SET_RESERVE1;
    request.next = &request2;

    vb1.name = oid1;
    vb1.name_length = OID_LENGTH(oid1);
    vb1.type = ASN_OCTET_STR;
    vb1.val.string = (u_char *) "ok";
    vb1.val_len = 2;
    request.requestvb = &vb1;
    tbl_req1.colnum = COL5;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req1, NULL));
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_DATA_NAME, row1, NULL));

    vb2.name = oid2;
    vb2.name_length = OID_LENGTH(oid2);
    vb2.type = ASN_INTEGER;
    vb2.val.integer = &bad_int;
    vb2.val_len = sizeof(bad_int);
    request2.requestvb = &vb2;
    tbl_req2.colnum = COL5;
    netsnmp_request_add_list_data(
        &request2, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req2, NULL));
    netsnmp_request_add_list_data(
        &request2, netsnmp_create_data_list(TABLE_DATA_NAME, row2, NULL));

    tds_h = netsnmp_get_table_data_set_handler(tds);
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    OKF(request.status == SNMP_ERR_NOERROR,
        ("first varbind status unchanged (%d == %d)",
         request.status, SNMP_ERR_NOERROR));
    OKF(request2.status == SNMP_ERR_WRONGTYPE,
        ("second varbind status set to SNMP_ERR_WRONGTYPE (%d == %d)",
         request2.status, SNMP_ERR_WRONGTYPE));

    stashp = netsnmp_table_dataset_get_or_create_stash(&reqinfo, tds, &tbl_req1);
    OK(stashp != NULL &&
       netsnmp_oid_stash_get_data(*stashp, suffix1, OID_LENGTH(suffix1)) != NULL &&
       netsnmp_oid_stash_get_data(*stashp, suffix2, OID_LENGTH(suffix2)) != NULL &&
       netsnmp_oid_stash_get_data(*stashp, suffix1, OID_LENGTH(suffix1)) !=
       netsnmp_oid_stash_get_data(*stashp, suffix2, OID_LENGTH(suffix2)),
       "per-varbind suffix stashes distinct row entries for request1 and request2");

    reqinfo.mode = MODE_SET_FREE;
    request.processed = 0;
    request2.processed = 0;
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_request_data_sets(&request2);
    netsnmp_free_agent_data_sets(&reqinfo);

    /* Test short OID on request2 in a multi-varbind SET */
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&request2, 0, sizeof(request2));
    reqinfo.mode = MODE_SET_RESERVE1;
    request.next = &request2;
    request.requestvb = &vb1;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req1, NULL));
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_DATA_NAME, row1, NULL));

    vb2.name = short_oid;
    vb2.name_length = OID_LENGTH(short_oid);
    vb2.type = ASN_OCTET_STR;
    vb2.val.string = (u_char *) "ok";
    vb2.val_len = 2;
    request2.requestvb = &vb2;
    netsnmp_request_add_list_data(
        &request2, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req2, NULL));

    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    OKF(request.status == SNMP_ERR_NOERROR &&
        request2.status == SNMP_ERR_NOCREATION,
        ("short OID on second varbind rejected with SNMP_ERR_NOCREATION (%d, %d)",
         request.status, request2.status));
    reqinfo.mode = MODE_SET_FREE;
    request.processed = 0;
    request2.processed = 0;
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    netsnmp_handler_free(tds_h);
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_request_data_sets(&request2);
    netsnmp_free_agent_data_sets(&reqinfo);
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifndef NETSNMP_FEATURE_REMOVE_TABLE_DATA_CLONE_ROW
{
    /*
     * Exercise netsnmp_table_data_clone_row() on a row with multiple index
     * varbinds and verify the cloned row and its indexes are properly
     * duplicated and freed via netsnmp_table_data_delete_row().
     */
    int32_t            idx1 = 2, idx2 = 1;
    netsnmp_table_row *orig_row, *cloned_row;

    orig_row = netsnmp_create_table_data_row();
    OK(orig_row != NULL, "created multi-index row (2,1) to clone");
    netsnmp_table_row_add_index(orig_row, ASN_INTEGER, &idx1, sizeof(idx1));
    netsnmp_table_row_add_index(orig_row, ASN_INTEGER, &idx2, sizeof(idx2));
    netsnmp_table_data_generate_index_oid(orig_row);

    cloned_row = netsnmp_table_data_clone_row(orig_row);
    OK(cloned_row != NULL && cloned_row != orig_row,
       "netsnmp_table_data_clone_row returns distinct row");
    OK(cloned_row->indexes != NULL &&
       cloned_row->indexes != orig_row->indexes &&
       cloned_row->indexes->next_variable != NULL &&
       cloned_row->indexes->next_variable != orig_row->indexes->next_variable &&
       *cloned_row->indexes->val.integer == 2 &&
       *cloned_row->indexes->next_variable->val.integer == 1,
       "cloned row duplicates full multi-varbind index chain");
    OK(cloned_row->index_oid != NULL &&
       cloned_row->index_oid != orig_row->index_oid &&
       cloned_row->index_oid_len == orig_row->index_oid_len &&
       snmp_oid_compare(cloned_row->index_oid, cloned_row->index_oid_len,
                        orig_row->index_oid, orig_row->index_oid_len) == 0,
       "cloned row duplicates index_oid");
    netsnmp_table_data_delete_row(cloned_row);
    netsnmp_table_data_delete_row(orig_row);
    OK(netsnmp_table_data_clone_row(NULL) == NULL,
       "netsnmp_table_data_clone_row(NULL) returns NULL");
}
#endif /* !NETSNMP_FEATURE_REMOVE_TABLE_DATA_CLONE_ROW */

{
    /*
     * Verify netsnmp_set_row_column() on equal-length updates (> remaining
     * struct bytes and <= sizeof(void *)), non-zero grow/shrink, pointer
     * aliasing, zero-length / NULL values, SNMP_NOSUCHINSTANCE transitions,
     * MODE_GET handling, and invalid inputs.
     */
    const oid                       oid_a[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 3 };
    const oid                       oid_b[] = { 1, 3, 6, 1, 4, 1, 8072, 3, 2, 4 };
    netsnmp_table_row              *test_row;
    netsnmp_table_data_set_storage *col;
    void                           *prev_ptr;
    long                            lval = 42;
    netsnmp_agent_request_info      reqinfo;
    netsnmp_request_info            request;
    netsnmp_table_request_info      tbl_req;
    netsnmp_variable_list           vb;
    netsnmp_mib_handler            *tds_h;
    oid                             get_oid[] = { 1, 3, 6, 1, 3, 277, 1, 11, 1, 1 };
    enum {
        COL_OID = 10, COL_STR = 11, COL_BAD = 12,
        COL_NULL0 = 13, COL_NSI = 14
    };

    OK(netsnmp_set_row_column(NULL, COL_OID, ASN_OBJECT_ID, oid_a,
                              sizeof(oid_a)) == SNMPERR_GENERR,
       "reject NULL row in netsnmp_set_row_column");

    test_row = netsnmp_create_table_data_row();
    OK(test_row != NULL, "created row for netsnmp_set_row_column tests");

    OK(netsnmp_set_row_column(test_row, COL_OID, ASN_OBJECT_ID, oid_a,
                              sizeof(oid_a)) == SNMPERR_SUCCESS,
       "set initial 10-subid OID column");
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_OID);
    OK(col != NULL && col->type == ASN_OBJECT_ID &&
       col->data_len == sizeof(oid_a) && col->data.objid != NULL &&
       memcmp(col->data.objid, oid_a, sizeof(oid_a)) == 0,
       "initial OID column stored correctly");
    prev_ptr = col ? col->data.voidp : NULL;

    OK(netsnmp_set_row_column(test_row, COL_OID, ASN_OBJECT_ID, oid_a,
                              sizeof(oid_a)) == SNMPERR_SUCCESS,
       "set identical equal-length OID column");
    OK(col != NULL && col->data_len == sizeof(oid_a) &&
       col->data.voidp == prev_ptr &&
       memcmp(col->data.objid, oid_a, sizeof(oid_a)) == 0,
       "identical equal-length OID column unchanged and buffer reused");

    OK(netsnmp_set_row_column(test_row, COL_OID, ASN_OBJECT_ID, oid_b,
                              sizeof(oid_b)) == SNMPERR_SUCCESS,
       "overwrite with different equal-length OID column");
    OK(col != NULL && col->data_len == sizeof(oid_b) &&
       col->data.voidp == prev_ptr &&
       memcmp(col->data.objid, oid_b, sizeof(oid_b)) == 0,
       "equal-length OID column updated in place to new value");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "", 0)
       == SNMPERR_SUCCESS, "set zero-length non-NULL OCTET_STR");
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_STR);
    OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
       "zero-length OCTET_STR has NULL buffer and length 0");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "", 0)
       == SNMPERR_SUCCESS, "re-set zero-length non-NULL OCTET_STR");
    OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
       "re-set zero-length non-NULL OCTET_STR keeps NULL buffer");
    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, NULL, 0)
       == SNMPERR_SUCCESS, "re-set zero-length NULL OCTET_STR");
    OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
       "re-set zero-length NULL OCTET_STR keeps NULL buffer");

    /* Stale 1-byte buffer with data_len == 0 must be freed on zero-length set */
    if (col != NULL) {
        col->data.string = (u_char *) strdup("");
        OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "", 0)
           == SNMPERR_SUCCESS && col->data_len == 0 && col->data.voidp == NULL,
           "zero-length set frees stale non-NULL buffer");
    }

    OK(netsnmp_set_row_column(test_row, COL_NULL0, ASN_OCTET_STR, NULL, 0)
       == SNMPERR_SUCCESS, "create new column via (NULL, 0)");
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_NULL0);
    OK(col != NULL && col->type == ASN_OCTET_STR && col->data_len == 0 &&
       col->data.voidp == NULL,
       "new (NULL, 0) column has NULL buffer and length 0");

    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_STR);
    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "ab", 2)
       == SNMPERR_SUCCESS, "set short 2-byte OCTET_STR");
    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "cd", 2)
       == SNMPERR_SUCCESS, "overwrite short 2-byte OCTET_STR");
    OK(col != NULL && col->data_len == 2 && col->data.string != NULL &&
       memcmp(col->data.string, "cd", 2) == 0,
       "short equal-length OCTET_STR updated properly");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "0123456789ab",
                              12) == SNMPERR_SUCCESS,
       "grow non-empty OCTET_STR from 2 to 12 bytes");
    OK(col != NULL && col->data_len == 12 && col->data.string != NULL &&
       memcmp(col->data.string, "0123456789ab", 12) == 0,
       "grown 12-byte OCTET_STR stored correctly");

    /* Interior subslice aliasing with length change */
    if (col != NULL && col->data.string != NULL) {
        OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR,
                                  col->data.string + 2, 5) == SNMPERR_SUCCESS,
           "shrink OCTET_STR using interior aliased subslice");
        OK(col->data_len == 5 && col->data.string != NULL &&
           memcmp(col->data.string, "23456", 5) == 0,
           "interior aliased subslice copied safely");

        OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR,
                                  col->data.string, 3) == SNMPERR_SUCCESS,
           "shrink OCTET_STR using prefix alias");
        OK(col->data_len == 3 && col->data.string != NULL &&
           memcmp(col->data.string, "234", 3) == 0,
           "prefix aliased shrink copied safely");
    }

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "", 0)
       == SNMPERR_SUCCESS, "shrink OCTET_STR to zero length via (\"\", 0)");
    OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
       "shrunk OCTET_STR frees buffer and sets length 0");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "hello", 5)
       == SNMPERR_SUCCESS, "grow zero-length OCTET_STR to 5 bytes");
    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, NULL, 0)
       == SNMPERR_SUCCESS, "shrink populated OCTET_STR via (NULL, 0)");
    OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
       "shrunk via (NULL, 0) frees buffer and sets length 0");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "world", 5)
       == SNMPERR_SUCCESS, "set OCTET_STR before SNMP_NOSUCHINSTANCE");
    OK(netsnmp_set_row_column(test_row, COL_STR, SNMP_NOSUCHINSTANCE,
                              "ignored", 7) == SNMPERR_SUCCESS,
       "transition column to SNMP_NOSUCHINSTANCE ignoring value/value_len");
    OK(col != NULL && col->type == SNMP_NOSUCHINSTANCE &&
       col->data_len == 0 && col->data.voidp == NULL,
       "SNMP_NOSUCHINSTANCE clears stored data and length");

    OK(netsnmp_set_row_column(test_row, COL_NSI, SNMP_NOSUCHINSTANCE,
                              "ignored", 7) == SNMPERR_SUCCESS,
       "create new column directly as SNMP_NOSUCHINSTANCE");
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_NSI);
    OK(col != NULL && col->type == SNMP_NOSUCHINSTANCE &&
       col->data_len == 0 && col->data.voidp == NULL,
       "new SNMP_NOSUCHINSTANCE column ignores value/value_len");

    /* Verify MODE_GET on zero-length (COL_NULL0) and SNMP_NOSUCHINSTANCE (COL_NSI) */
    tds_h = netsnmp_get_table_data_set_handler(tds);
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&tbl_req, 0, sizeof(tbl_req));
    memset(&vb, 0, sizeof(vb));
    reqinfo.mode = MODE_GET;
    vb.name = get_oid;
    vb.name_length = OID_LENGTH(get_oid);
    vb.type = ASN_NULL;
    request.requestvb = &vb;
    tbl_req.colnum = COL_NULL0;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_DATA_NAME, test_row, NULL));
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    OK(request.status == SNMP_ERR_NOERROR && vb.type == ASN_OCTET_STR &&
       vb.val_len == 0,
       "MODE_GET on zero-length (NULL buffer) column succeeds with len 0");
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_agent_data_sets(&reqinfo);

    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&tbl_req, 0, sizeof(tbl_req));
    memset(&vb, 0, sizeof(vb));
    reqinfo.mode = MODE_GET;
    vb.name = get_oid;
    vb.name_length = OID_LENGTH(get_oid);
    vb.type = ASN_NULL;
    request.requestvb = &vb;
    tbl_req.colnum = COL_NSI;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_DATA_NAME, test_row, NULL));
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    OK(vb.type == SNMP_NOSUCHINSTANCE,
       "MODE_GET on SNMP_NOSUCHINSTANCE column sets SNMP_NOSUCHINSTANCE");
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_agent_data_sets(&reqinfo);
    netsnmp_handler_free(tds_h);

    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) test_row->data, COL_STR);
    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, "again", 5)
       == SNMPERR_SUCCESS, "transition column from SNMP_NOSUCHINSTANCE");
    OK(col != NULL && col->type == ASN_OCTET_STR && col->data_len == 5 &&
       col->data.string != NULL &&
       memcmp(col->data.string, "again", 5) == 0,
       "column restored from SNMP_NOSUCHINSTANCE");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_INTEGER, &lval,
                              sizeof(lval)) == SNMPERR_GENERR,
       "reject mismatched type on existing column");
    OK(col != NULL && col->type == ASN_OCTET_STR && col->data_len == 5 &&
       col->data.string != NULL &&
       memcmp(col->data.string, "again", 5) == 0,
       "rejected type mismatch leaves existing value intact");

    OK(netsnmp_set_row_column(test_row, COL_STR, ASN_OCTET_STR, NULL, 5)
       == SNMPERR_GENERR, "reject NULL value with non-zero length");
    OK(col != NULL && col->data_len == 5 && col->data.string != NULL &&
       memcmp(col->data.string, "again", 5) == 0,
       "rejected (NULL, >0) call leaves existing value intact");

    OK(netsnmp_set_row_column(test_row, COL_BAD, ASN_OCTET_STR, NULL, 5)
       == SNMPERR_GENERR, "reject (NULL, >0) on nonexistent column");
    OK(netsnmp_table_data_set_find_column(
           (netsnmp_table_data_set_storage *) test_row->data, COL_BAD) == NULL,
       "rejected (NULL, >0) does not create column");

    netsnmp_table_dataset_delete_row(test_row);
}

{
    /*
     * Verify netsnmp_table_data_set_clone_row() deep-copies populated,
     * zero-length (NULL and non-NULL 1-byte), and SNMP_NOSUCHINSTANCE
     * columns cleanly without sharing storage pointers or calling malloc(0).
     */
    netsnmp_table_row              *orig, *cloned;
    netsnmp_table_data_set_storage *col, *ccol;
    int32_t                         idx = 7;

    orig = netsnmp_create_table_data_row();
    OK(orig != NULL, "created dataset row to clone");
    netsnmp_table_row_add_index(orig, ASN_INTEGER, &idx, sizeof(idx));
    netsnmp_set_row_column(orig, 1, ASN_OCTET_STR, "value", 5);
    netsnmp_set_row_column(orig, 2, ASN_OCTET_STR, NULL, 0);
    netsnmp_set_row_column(orig, 3, ASN_OCTET_STR, "", 0);
    netsnmp_set_row_column(orig, 4, SNMP_NOSUCHINSTANCE, NULL, 0);
    /* Simulate a 1-byte NUL buffer with data_len == 0 (from MODE_SET_RESERVE2) */
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) orig->data, 3);
    if (col != NULL)
        col->data.string = (u_char *) strdup("");

    cloned = netsnmp_table_data_set_clone_row(orig);
    OK(cloned != NULL && cloned != orig,
       "netsnmp_table_data_set_clone_row succeeded");
    if (cloned != NULL) {
        col = netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) orig->data, 1);
        ccol = netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned->data, 1);
        OK(col != NULL && ccol != NULL && ccol != col &&
           ccol->data.voidp != col->data.voidp && ccol->data_len == 5 &&
           memcmp(ccol->data.string, "value", 5) == 0,
           "cloned populated column has independent copy");

        ccol = netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned->data, 2);
        OK(ccol != NULL && ccol->data_len == 0 && ccol->data.voidp == NULL,
           "cloned zero-length NULL column keeps NULL buffer");

        ccol = netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned->data, 3);
        OK(ccol != NULL && ccol->data_len == 0 && ccol->data.voidp == NULL,
           "cloned zero-length non-NULL column does not share or malloc(0)");

        ccol = netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned->data, 4);
        OK(ccol != NULL && ccol->type == SNMP_NOSUCHINSTANCE &&
           ccol->data_len == 0 && ccol->data.voidp == NULL,
           "cloned SNMP_NOSUCHINSTANCE column preserved");

        netsnmp_table_dataset_delete_row(cloned);
    }
    netsnmp_table_dataset_delete_row(orig);
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
{
    /*
     * Verify calling netsnmp_mark_row_column_writable() before
     * netsnmp_set_row_column() initializes type to SNMP_NOSUCHINSTANCE so
     * MODE_GET returns SNMP_NOSUCHINSTANCE and a subsequent
     * netsnmp_set_row_column() succeeds while preserving writable == 1.
     */
    netsnmp_table_row              *wrow;
    netsnmp_table_data_set_storage *col;
    netsnmp_agent_request_info      reqinfo;
    netsnmp_request_info            request;
    netsnmp_table_request_info      tbl_req;
    netsnmp_variable_list           vb;
    netsnmp_mib_handler            *tds_h;
    oid                             get_oid[] = { 1, 3, 6, 1, 3, 277, 1, 20, 1, 1 };

    wrow = netsnmp_create_table_data_row();
    OK(wrow != NULL, "created row for mark_row_column_writable test");
    OK(netsnmp_mark_row_column_writable(wrow, 20, 1) == SNMPERR_SUCCESS,
       "mark new column writable before setting value");
    col = netsnmp_table_data_set_find_column(
        (netsnmp_table_data_set_storage *) wrow->data, 20);
    OK(col != NULL && col->type == SNMP_NOSUCHINSTANCE && col->writable == 1,
       "new writable column initialized with SNMP_NOSUCHINSTANCE");

    tds_h = netsnmp_get_table_data_set_handler(tds);
    memset(&reqinfo, 0, sizeof(reqinfo));
    memset(&request, 0, sizeof(request));
    memset(&tbl_req, 0, sizeof(tbl_req));
    memset(&vb, 0, sizeof(vb));
    reqinfo.mode = MODE_GET;
    vb.name = get_oid;
    vb.name_length = OID_LENGTH(get_oid);
    vb.type = ASN_NULL;
    request.requestvb = &vb;
    tbl_req.colnum = 20;
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));
    netsnmp_request_add_list_data(
        &request, netsnmp_create_data_list(TABLE_DATA_NAME, wrow, NULL));
    netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
    OK(vb.type == SNMP_NOSUCHINSTANCE,
       "MODE_GET on writable unset column returns SNMP_NOSUCHINSTANCE");
    netsnmp_free_request_data_sets(&request);
    netsnmp_free_agent_data_sets(&reqinfo);
    netsnmp_handler_free(tds_h);

    OK(netsnmp_set_row_column(wrow, 20, ASN_OCTET_STR, "ok", 2)
       == SNMPERR_SUCCESS,
       "netsnmp_set_row_column succeeds after netsnmp_mark_row_column_writable");
    OK(col != NULL && col->type == ASN_OCTET_STR && col->writable == 1 &&
       col->data_len == 2 && memcmp(col->data.string, "ok", 2) == 0,
       "column value stored and writable flag preserved");
    netsnmp_table_dataset_delete_row(wrow);
}

{
    /*
     * Verify MODE_SET_RESERVE2 preserves existing column data when
     * netsnmp_strdup_and_null() fails (e.g. NULL value with non-zero length)
     * and handles (NULL, 0) without memcpy(ret, NULL, 0) UB.
     */
    netsnmp_agent_request_info      reqinfo;
    netsnmp_request_info            request;
    netsnmp_table_request_info      tbl_req;
    netsnmp_variable_list           vb;
    netsnmp_table_row              *orig_row, *cloned_row;
    netsnmp_table_data_set_storage *col;
    netsnmp_mib_handler            *tds_h;
    oid                             req_oid[] = { 1, 3, 6, 1, 3, 277, 1, COL5, 1, 1 };
    oid                             suffix[] = { 1, 1 };

    orig_row = netsnmp_table_data_get_from_oid(tds->table, suffix,
                                               OID_LENGTH(suffix));
    OK(orig_row != NULL, "found row (1,1) for RESERVE2 tests");
    if (orig_row != NULL) {
        netsnmp_mark_row_column_writable(orig_row, COL5, 1);
        tds_h = netsnmp_get_table_data_set_handler(tds);

        memset(&reqinfo, 0, sizeof(reqinfo));
        memset(&request, 0, sizeof(request));
        memset(&tbl_req, 0, sizeof(tbl_req));
        memset(&vb, 0, sizeof(vb));
        reqinfo.mode = MODE_SET_RESERVE2;
        vb.name = req_oid;
        vb.name_length = OID_LENGTH(req_oid);
        vb.type = ASN_OCTET_STR;
        vb.val.string = NULL;
        vb.val_len = 5;
        request.requestvb = &vb;
        tbl_req.colnum = COL5;
        memcpy(tbl_req.index_oid, suffix, sizeof(suffix));
        tbl_req.index_oid_len = OID_LENGTH(suffix);
        netsnmp_request_add_list_data(
            &request,
            netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));
        netsnmp_request_add_list_data(
            &request,
            netsnmp_create_data_list(TABLE_DATA_NAME, orig_row, NULL));

        netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
        cloned_row = netsnmp_table_dataset_get_newrow(&request, &reqinfo,
                                                      th->rootoid_len, tds,
                                                      &tbl_req);
        col = cloned_row ? netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned_row->data, COL5) : NULL;
        OK(request.status == SNMP_ERR_RESOURCEUNAVAILABLE && col != NULL &&
           col->data.string != NULL && col->data_len == 4 &&
           memcmp(col->data.string, "test", 4) == 0,
           "RESERVE2 failure preserves existing column buffer and length");

        reqinfo.mode = MODE_SET_FREE;
        request.processed = 0;
        netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
        netsnmp_free_request_data_sets(&request);
        netsnmp_free_agent_data_sets(&reqinfo);

        /* Zero-length SET with NULL val.string */
        memset(&reqinfo, 0, sizeof(reqinfo));
        memset(&request, 0, sizeof(request));
        reqinfo.mode = MODE_SET_RESERVE2;
        vb.val.string = NULL;
        vb.val_len = 0;
        request.requestvb = &vb;
        netsnmp_request_add_list_data(
            &request,
            netsnmp_create_data_list(TABLE_HANDLER_NAME, &tbl_req, NULL));
        netsnmp_request_add_list_data(
            &request,
            netsnmp_create_data_list(TABLE_DATA_NAME, orig_row, NULL));
        netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
        cloned_row = netsnmp_table_dataset_get_newrow(&request, &reqinfo,
                                                      th->rootoid_len, tds,
                                                      &tbl_req);
        col = cloned_row ? netsnmp_table_data_set_find_column(
            (netsnmp_table_data_set_storage *) cloned_row->data, COL5) : NULL;
        OK(request.status == SNMP_ERR_NOERROR && col != NULL &&
           col->data.string != NULL && col->data_len == 0,
           "RESERVE2 handles (NULL, 0) SET without UB");

        reqinfo.mode = MODE_SET_FREE;
        request.processed = 0;
        netsnmp_table_data_set_helper_handler(tds_h, th, &reqinfo, &request);
        netsnmp_free_request_data_sets(&request);
        netsnmp_free_agent_data_sets(&reqinfo);
        netsnmp_handler_free(tds_h);
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

{
    /*
     * Verify netsnmp_table_set_add_default_row() rejects (NULL, >0) and
     * handles zero-length non-NULL default values without malloc(0).
     */
    netsnmp_table_data_set         *tmp_tds;
    netsnmp_table_data_set_storage *col;
    char                            empty_str[] = "";

    tmp_tds = netsnmp_create_table_data_set("default-row-test");
    OK(tmp_tds != NULL, "created temp table_data_set");
    if (tmp_tds != NULL) {
        OK(netsnmp_table_set_add_default_row(tmp_tds, 1, ASN_OCTET_STR, 0,
                                             NULL, 5) == SNMPERR_GENERR,
           "reject (NULL, >0) default row value");
        OK(netsnmp_table_data_set_find_column(tmp_tds->default_row, 1) == NULL,
           "rejected default row not linked");

        OK(netsnmp_table_set_add_default_row(tmp_tds, 2, ASN_OCTET_STR, 0,
                                             empty_str, 0) == SNMPERR_SUCCESS,
           "accept zero-length non-NULL default row value");
        col = netsnmp_table_data_set_find_column(tmp_tds->default_row, 2);
        OK(col != NULL && col->data_len == 0 && col->data.voidp == NULL,
           "zero-length default row avoids malloc(0) and stores NULL");

        OK(netsnmp_table_set_add_default_row(tmp_tds, 3, ASN_OCTET_STR, 0,
                                             "abc", 3) == SNMPERR_SUCCESS,
           "add non-empty default row column");
        OK(netsnmp_table_set_add_default_row(tmp_tds, 3, ASN_OCTET_STR, 0,
                                             "abc", 3) == SNMPERR_SUCCESS,
           "duplicate add_default_row with matching value succeeds");
        OK(netsnmp_table_set_add_default_row(tmp_tds, 3, ASN_OCTET_STR, 0,
                                             "abd", 3) == SNMPERR_GENERR,
           "duplicate add_default_row with different bytes fails");
        OK(netsnmp_table_set_add_default_row(tmp_tds, 3, ASN_OCTET_STR, 0,
                                             "ab", 2) == SNMPERR_GENERR,
           "duplicate add_default_row with different length fails");

        netsnmp_delete_table_data_set(tmp_tds);
    }
}

#if !defined(NETSNMP_FEATURE_REMOVE_TABLE_DATASET_UNREGISTER_AUTO_DATA_TABLE) \
    && !defined(NETSNMP_FEATURE_REMOVE_DELETE_TABLE_DATA_SET)
{
    /*
     * Verify netsnmp_config_parse_add_row() cleans up partial rows without
     * leaking indexes/columns and rejects failed read_config_read_memory()
     * parses (e.g. invalid ASN_IPADDRESS) instead of storing uninitialized
     * stack memory.
     */
    netsnmp_table_data_set *add_tds, *oid_tds;
    char                    line_miss_idx[] = "add_row_test 1";
    char                    line_miss_col[] = "add_row_test 1 2 10.0.0.1";
    char                    line_bad_ip[] = "add_row_test 1 2 not-an-ip hi";
    char                    line_odd_hex[] = "add_row_test 1 2 10.0.0.1 0x123";
    char                    line_bad_hex[] = "add_row_test 1 2 10.0.0.1 0xzz";
    char                    line_big_hex[32 + SNMP_MAXBUF_MEDIUM * 2 + 16];
    char                    line_mid_big_hex[32 + SNMP_MAXBUF_MEDIUM * 2 + 16];
    char                    line_bad_oid[] = "add_row_oid x 0x1234 not.an.oid";
    char                    line_idx_hex[] = "add_row_oid 0x123 0x .1.3.6.1";
    char                    line_empty_ok[] = "add_row_oid x 0x NULL";
    char                    line_ok[] = "add_row_test 1 2 10.0.0.1 hi";
    char                    line_dup[] = "add_row_test 1 2 10.0.0.1 hi";
    size_t                  prefix_len;

    add_tds = netsnmp_create_table_data_set("add_row_test");
    OK(add_tds != NULL, "created table_data_set for add_row tests");
    if (add_tds != NULL) {
        netsnmp_table_dataset_add_index(add_tds, ASN_INTEGER);
        netsnmp_table_dataset_add_index(add_tds, ASN_INTEGER);
        netsnmp_table_set_add_default_row(add_tds, 3, ASN_IPADDRESS, 0, NULL, 0);
        netsnmp_table_set_add_default_row(add_tds, 4, ASN_OCTET_STR, 0, NULL, 0);
        netsnmp_register_auto_data_table(add_tds, NULL);

        netsnmp_config_parse_add_row("add_row", line_miss_idx);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "missing index rejects row without leaking");

        netsnmp_config_parse_add_row("add_row", line_miss_col);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "missing column rejects row without leaking");

        netsnmp_config_parse_add_row("add_row", line_bad_ip);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "invalid ASN_IPADDRESS rejects row without storing stack garbage");

        netsnmp_config_parse_add_row("add_row", line_odd_hex);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "odd-length hex string rejects row");

        netsnmp_config_parse_add_row("add_row", line_bad_hex);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "invalid hex characters reject row");

        snprintf(line_big_hex, sizeof(line_big_hex),
                 "add_row_test 1 2 10.0.0.1 0x");
        prefix_len = strlen(line_big_hex);
        memset(line_big_hex + prefix_len, 'a', (SNMP_MAXBUF_MEDIUM + 1) * 2);
        line_big_hex[prefix_len + (SNMP_MAXBUF_MEDIUM + 1) * 2] = '\0';
        netsnmp_config_parse_add_row("add_row", line_big_hex);
        OK(netsnmp_table_set_num_rows(add_tds) == 0,
           "oversized hex string in last column rejects row");

        netsnmp_config_parse_add_row("add_row", line_ok);
        OK(netsnmp_table_set_num_rows(add_tds) == 1,
           "valid add_row adds one row");

        netsnmp_config_parse_add_row("add_row", line_dup);
        OK(netsnmp_table_set_num_rows(add_tds) == 1,
           "duplicate add_row rejected and freed without leaking");

        netsnmp_unregister_auto_data_table(add_tds, NULL);
        netsnmp_delete_table_data_set(add_tds);
    }

    oid_tds = netsnmp_create_table_data_set("add_row_oid");
    OK(oid_tds != NULL, "created table_data_set for OID/hex add_row tests");
    if (oid_tds != NULL) {
        netsnmp_table_dataset_add_index(oid_tds, ASN_OCTET_STR);
        netsnmp_table_set_add_default_row(oid_tds, 2, ASN_OCTET_STR, 0, NULL, 0);
        netsnmp_table_set_add_default_row(oid_tds, 3, ASN_OBJECT_ID, 0, NULL, 0);
        netsnmp_register_auto_data_table(oid_tds, NULL);

        netsnmp_config_parse_add_row("add_row", line_bad_oid);
        OK(netsnmp_table_set_num_rows(oid_tds) == 0,
           "invalid ASN_OBJECT_ID in last column rejects row");

        netsnmp_config_parse_add_row("add_row", line_idx_hex);
        OK(netsnmp_table_set_num_rows(oid_tds) == 0,
           "invalid hex index rejects row");

        snprintf(line_mid_big_hex, sizeof(line_mid_big_hex),
                 "add_row_oid x 0x");
        prefix_len = strlen(line_mid_big_hex);
        memset(line_mid_big_hex + prefix_len, 'b',
               (SNMP_MAXBUF_MEDIUM + 1) * 2);
        strcpy(line_mid_big_hex + prefix_len + (SNMP_MAXBUF_MEDIUM + 1) * 2,
               " NULL");
        netsnmp_config_parse_add_row("add_row", line_mid_big_hex);
        OK(netsnmp_table_set_num_rows(oid_tds) == 0,
           "oversized hex string in middle column rejects row");

        netsnmp_config_parse_add_row("add_row", line_empty_ok);
        OK(netsnmp_table_set_num_rows(oid_tds) == 1,
           "valid empty 0x hex string and NULL OID still accepted");

        netsnmp_unregister_auto_data_table(oid_tds, NULL);
        netsnmp_delete_table_data_set(oid_tds);
    }
}
#endif

netsnmp_delete_table_data_set(tds);

#ifndef NETSNMP_FEATURE_REMOVE_DELETE_TABLE_DATA_SET
{
    netsnmp_table_data_set *partial_tds;

    netsnmp_delete_table_data_set(NULL);
    OK(TRUE, "netsnmp_delete_table_data_set(NULL) does not crash");

    partial_tds = netsnmp_create_table_data_set("partial-delete-test");
    OK(partial_tds != NULL, "created partial table_data_set");
    if (partial_tds != NULL) {
        netsnmp_table_set_add_default_row(partial_tds, 1, ASN_OCTET_STR, 0,
                                          defval, sizeof(defval) - 1);
        netsnmp_table_data_delete_table(partial_tds->table);
        partial_tds->table = NULL;
        netsnmp_delete_table_data_set(partial_tds);
        OK(TRUE, "netsnmp_delete_table_data_set handles NULL table pointer");
    }
}
#endif /* !NETSNMP_FEATURE_REMOVE_DELETE_TABLE_DATA_SET */

snmp_shutdown("snmpd");
shutdown_agent();

SOCK_CLEANUP;

OK(TRUE, "done");
