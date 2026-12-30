/* HEADER Testing ASN.1 encoding and decoding */

int i;

#if 0
snmp_set_do_debugging(TRUE);
debug_register_tokens("dumpv_recv,dumpv_send,asn");
#endif

{
    static struct {
        unsigned char encoded[8];
        unsigned encoded_len;
        unsigned long decoded;
    } data[] = {
        { { ASN_INTEGER, 4, 0x80, 0x00, 0x00, 0x00 }, 6, -0x80000000L },
        { { ASN_INTEGER, 4, 0x80, 0x00, 0x00, 0x01 }, 6, -0x7fffffffL },
        { { ASN_INTEGER, 3, 0xff, 0x00, 0x01       }, 5, -0xffffL },
        { { ASN_INTEGER, 1, 0xfd                   }, 3, -3 },
        { { ASN_INTEGER, 1, 0xff                   }, 3, -1 },
        { { ASN_INTEGER, 1, 0x00                   }, 3, 0 },
        { { ASN_INTEGER, 1, 0x01                   }, 3, 1 },
        { { ASN_INTEGER, 1, 0x03                   }, 3, 3 },
        { { ASN_INTEGER, 3, 0x00, 0xff, 0xff,      }, 5, 0xffff },
        { { ASN_INTEGER, 4, 0x7f, 0xff, 0xff, 0xff }, 6, 0x7fffffff },
    };
    for (i = 0; i < sizeof(data)/sizeof(data[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	long decoded_value = 0;
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;
        const long input = data[i].decoded;

	encoded_length = sizeof(encoded);
	build_result = asn_build_int(encoded, &encoded_length, ASN_INTEGER,
				     &input, sizeof(input));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_int(%ld)", input));
        OKF(build_result - encoded == data[i].encoded_len,
            ("input %ld: encoded len %" NETSNMP_PRIz "d <> %d\n",
             input, build_result - encoded, data[i].encoded_len));
        OKF(memcmp(encoded, data[i].encoded, data[i].encoded_len) == 0,
            ("encoded data for input %ld\n", input));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_int(encoded, &decoded_length, &decoded_type,
				     &decoded_value, sizeof(decoded_value));
	OKF(parse_result == build_result && decoded_type == ASN_INTEGER
	    && decoded_value == input,
	    ("asn_parse_int(asn_build_int(%ld)) %s; decoded type %d <> %d;"
	     " decoded value %ld",
	     input, parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_INTEGER, decoded_value));

        OKF(asn_realloc_rbuild_int(&rbuild_result, &rbuild_len, &offset, 1,
                                   ASN_INTEGER, &input, sizeof(input)),
            ("asn_realloc_rbuild_int(%ld)", input));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_int(%ld) != asn_realloc_rbuild_int(%ld)",
             input, input));
        free(rbuild_result);
    }
}

{
    const unsigned long intval[] = {
	0, 1, 3, 0xffff, 0x7fffffff, 0x80000000U, 0xffffffffU
    };
    for (i = 0; i < sizeof(intval)/sizeof(intval[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	unsigned long decoded_value = 0;
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;

	encoded_length = sizeof(encoded);
	build_result = asn_build_unsigned_int(encoded, &encoded_length,
					      ASN_UINTEGER,
					      &intval[i], sizeof(intval[i]));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_unsigned_int(%lu)", intval[i]));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_unsigned_int(encoded, &decoded_length,
					      &decoded_type, &decoded_value,
					      sizeof(decoded_value));
	OKF(parse_result && decoded_type == ASN_UINTEGER
	    && decoded_value == intval[i],
	    ("asn_parse_unsigned_int(asn_build_unsigned_int(%lu)) %s;"
	     " decoded type %d <> %d; decoded value %lu",
	     intval[i], parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_UINTEGER, decoded_value));

        OKF(asn_realloc_rbuild_unsigned_int(&rbuild_result, &rbuild_len,
                                            &offset, 1, ASN_UINTEGER,
                                            &intval[i], sizeof(intval[i])),
            ("asn_realloc_rbuild_unsigned_int(%lud)", intval[i]));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_unsigned_int(%ld) != "
             "asn_realloc_rbuild_unsigned_int(%ld)",
             intval[i], intval[i]));
        free (rbuild_result);
    }
}

{
    static struct {
        unsigned char encoded[8];
        unsigned encoded_len;
        unsigned long decoded;
    } data[] = {
        { { ASN_UINTEGER, 1, 0x80			}, 3, 0x80 },
        { { ASN_UINTEGER, 2, 0x80, 0x00			}, 4, 0x8000 },
        { { ASN_UINTEGER, 3, 0x80, 0x00, 0x00		}, 5, 0x800000 },
        { { ASN_UINTEGER, 4, 0x80, 0x00, 0x00, 0x00	}, 6, 0x80000000 },
    };
    for (i = 0; i < sizeof(data)/sizeof(data[0]); i++) {
	size_t decoded_length;
	u_char decoded_type;
	unsigned long decoded_value = 0;
	u_char *parse_result;

	decoded_length = data[i].encoded_len;
	parse_result = asn_parse_unsigned_int(data[i].encoded,
                                              &decoded_length,
					      &decoded_type, &decoded_value,
					      sizeof(decoded_value));
	OKF(parse_result && decoded_type == ASN_UINTEGER
	    && decoded_value == data[i].decoded,
	    ("asn_parse_unsigned_int(%02x %02x %02x %02x %02x %02x %02x %02x, %d) %s;"
	     " decoded type %d <> %d; decoded length %d; decoded value %lu",
	     data[i].encoded[0], data[i].encoded[1], data[i].encoded[2],
             data[i].encoded[3], data[i].encoded[4], data[i].encoded[5],
             data[i].encoded[6], data[i].encoded[7], data[i].encoded_len,
             parse_result ? "succeeded" : "failed",
	     decoded_type, ASN_UINTEGER, (int)decoded_length, decoded_value));
    }
}

#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES

#define TOINT64(c) (int64_t)((uint64_t)(c).high << 32 | (c).low)

{
    const struct counter64 intval[] = {
	{ 0x80000000U,          0U },
	{ 0x80000000U, 0xffffffffU },
	{ 0xffffffffU,           0 },
	{ 0xffffffffU, 0xffff0000U },
	{ 0xffffffffU, 0xfffffffcU },
	{ 0xffffffffU, 0xffffffffU },
	{           0,           0 },
	{           0,           1 },
	{           0,           3 },
	{           0,      0xffff },
	{           0,  0x7fffffff },
	{           1,           0 },
	{           1,  0xffffffff },
	{  0x7fffffff,           0 },
	{  0x7fffffff,  0xdeadbeef },
	{  0x7fffffff,  0xffffffff },
    };
    for (i = 0; i < sizeof(intval)/sizeof(intval[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	struct counter64 decoded_value = { 0 };
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;

	encoded_length = sizeof(encoded);
	build_result = asn_build_signed_int64(encoded, &encoded_length,
					      ASN_OPAQUE_I64,
					      &intval[i], sizeof(intval[i]));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_signed_int64(%" PRIi64 ")", TOINT64(intval[i])));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_signed_int64(encoded, &decoded_length,
					      &decoded_type, &decoded_value,
					      sizeof(decoded_value));
	OKF(parse_result == build_result && decoded_type == ASN_OPAQUE_I64
	    && memcmp(&decoded_value, &intval[i], sizeof(decoded_value)) == 0,
	    ("asn_parse_signed_int64(asn_build_signed_int64(%" PRIi64 ")) %s;"
	     " decoded type %d <> %d; decoded value %" PRIi64,
	     TOINT64(intval[i]),
	     parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_OPAQUE_I64, TOINT64(decoded_value)));

        OKF(asn_realloc_rbuild_signed_int64(&rbuild_result, &rbuild_len,
                                            &offset, 1, ASN_OPAQUE_I64,
                                            &intval[i], sizeof(intval[i])),
            ("asn_realloc_rbuild_signed_int64(%" PRIi64 ")", TOINT64(intval[i])));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_signed_int64(%" PRIi64 ") != "
             "asn_realloc_rbuild_signed_int64(%" PRIi64 ")",
             TOINT64(intval[i]), TOINT64(intval[i])));
        free (rbuild_result);
    }
}

#endif

#define TOUINT64(c) ((uint64_t)(c).high << 32 | (c).low)

{
    const struct counter64 intval[] = {
	{          0,          0 },
	{          0,          1 },
	{          0,          3 },
	{          0,     0xffff },
	{          0, 0x7fffffff },
	{          0, 0x80000000 },
	{          0, 0xffffffff },
	{          1,          0 },
	{          1, 0xffffffff },
	{ 0x7fffffff,          0 },
	{ 0x7fffffff, 0xdeadbeef },
	{ 0x7fffffff, 0xffffffff },
	{ 0xffffffff,          0 },
	{ 0xffffffff, 0xdeadbeef },
	{ 0xffffffff, 0xffffffff },
    };
    for (i = 0; i < sizeof(intval)/sizeof(intval[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	struct counter64 decoded_value = { 0 };
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;

	encoded_length = sizeof(encoded);
	build_result = asn_build_unsigned_int64(encoded, &encoded_length,
						ASN_COUNTER64,
						&intval[i], sizeof(intval[i]));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_unsigned_int64(encoded, &decoded_length,
						&decoded_type, &decoded_value,
						sizeof(decoded_value));
	OKF(parse_result && decoded_type == ASN_COUNTER64
	    && memcmp(&decoded_value, &intval[i], sizeof(decoded_value)) == 0,
	    ("asn_parse_unsigned_int64(asn_build_unsigned_int64(%" PRIu64 ")) %s;"
	     " decoded type %d <> %d; decoded value %" PRIu64,
	     TOUINT64(intval[i]),
	     parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_COUNTER64, TOUINT64(decoded_value)));

        OKF(asn_realloc_rbuild_unsigned_int64(&rbuild_result, &rbuild_len,
                                              &offset, 1, ASN_COUNTER64,
                                              &intval[i], sizeof(intval[i])),
            ("asn_realloc_rbuild_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_unsigned_int64(%" PRIi64 ") != "
             "asn_realloc_rbuild_unsigned_int64(%" PRIi64 ")",
             TOUINT64(intval[i]), TOUINT64(intval[i])));
        free (rbuild_result);
    }

#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES

    for (i = 0; i < sizeof(intval)/sizeof(intval[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	struct counter64 decoded_value = { 0 };
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;

	encoded_length = sizeof(encoded);
	build_result = asn_build_unsigned_int64(encoded, &encoded_length,
						ASN_OPAQUE_COUNTER64,
						&intval[i], sizeof(intval[i]));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_unsigned_int64(encoded, &decoded_length,
						&decoded_type, &decoded_value,
						sizeof(decoded_value));
	OKF(parse_result && decoded_type == ASN_OPAQUE_COUNTER64
	    && memcmp(&decoded_value, &intval[i], sizeof(decoded_value)) == 0,
	    ("asn_parse_unsigned_int64(asn_build_unsigned_int64(%" PRIu64 ")) %s;"
	     " decoded type %d <> %d; decoded value %" PRIu64,
	     TOUINT64(intval[i]),
	     parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_OPAQUE_COUNTER64, TOUINT64(decoded_value)));

        OKF(asn_realloc_rbuild_unsigned_int64(&rbuild_result, &rbuild_len,
                                              &offset, 1, ASN_OPAQUE_COUNTER64,
                                              &intval[i], sizeof(intval[i])),
            ("asn_realloc_rbuild_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_unsigned_int64(%" PRIi64 ") != "
             "asn_realloc_rbuild_unsigned_int64(%" PRIi64 ")",
             TOUINT64(intval[i]), TOUINT64(intval[i])));
        free (rbuild_result);
    }

    for (i = 0; i < sizeof(intval)/sizeof(intval[0]); ++i) {
	u_char encoded[256];
	size_t encoded_length;
	u_char *build_result;
	size_t decoded_length;
	u_char decoded_type;
	struct counter64 decoded_value = { 0 };
	u_char *parse_result;
        u_char *rbuild_result = NULL;
        size_t rbuild_len = 0;
        size_t offset = 0;

	encoded_length = sizeof(encoded);
	build_result = asn_build_unsigned_int64(encoded, &encoded_length,
						ASN_OPAQUE_U64,
						&intval[i], sizeof(intval[i]));
	OKF(build_result + encoded_length == encoded + sizeof(encoded),
	    ("asn_build_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
	decoded_length = sizeof(encoded) - encoded_length;
	parse_result = asn_parse_unsigned_int64(encoded, &decoded_length,
						&decoded_type, &decoded_value,
						sizeof(decoded_value));
	OKF(parse_result && decoded_type == ASN_OPAQUE_U64
	    && memcmp(&decoded_value, &intval[i], sizeof(decoded_value)) == 0,
	    ("asn_parse_unsigned_int64(asn_build_unsigned_int64(%" PRIu64 ")) %s;"
	     " decoded type %d <> %d; decoded value %" PRIu64,
	     TOUINT64(intval[i]),
	     parse_result == build_result ? "succeeded" : "failed",
	     decoded_type, ASN_OPAQUE_U64, TOUINT64(decoded_value)));

        OKF(asn_realloc_rbuild_unsigned_int64(&rbuild_result, &rbuild_len,
                                              &offset, 1, ASN_OPAQUE_U64,
                                              &intval[i], sizeof(intval[i])),
            ("asn_realloc_rbuild_unsigned_int64(%" PRIu64 ")", TOUINT64(intval[i])));
        OKF(sizeof(encoded) - encoded_length == offset &&
            memcmp(encoded, rbuild_result + rbuild_len - offset,
                   offset) == 0,
            ("asn_build_unsigned_int64(%" PRIi64 ") != "
             "asn_realloc_rbuild_unsigned_int64(%" PRIi64 ")",
             TOUINT64(intval[i]), TOUINT64(intval[i])));
        free (rbuild_result);
    }

    {
        u_char buf[128], *p = buf;
        size_t rem = sizeof(buf), total_len;
        u_char type = 0;
        struct counter64 u64_in = { 0x12345678U, 0x9abcdef0U }, u64_out = { 0, 0 };
        struct counter64 i64_in = { 0xffffffffU, 0xffffff80U }, i64_out = { 0, 0 };
        float f_in = 1.5f, f_out = 0.0f;
        double d_in = -2.25, d_out = 0.0;
        u_char padded_u64[] = {
            ASN_OPAQUE, 5, ASN_OPAQUE_TAG1, ASN_OPAQUE_U64, 1, 0x2a, 0x00
        };
        size_t padded_u64_len = sizeof(padded_u64);
        u_char padded_i64[] = {
            ASN_OPAQUE, 5, ASN_OPAQUE_TAG1, ASN_OPAQUE_I64, 1, 0xff, 0x00
        };
        size_t padded_len = sizeof(padded_i64);
        u_char trunc_u64[] = {
            ASN_OPAQUE, 4, ASN_OPAQUE_TAG1, ASN_OPAQUE_U64, 5, 0x01
        };
        size_t trunc_u64_len = sizeof(trunc_u64);
        u_char trunc_i64[] = {
            ASN_OPAQUE, 4, ASN_OPAQUE_TAG1, ASN_OPAQUE_I64, 5, 0x01
        };
        size_t trunc_i64_len = sizeof(trunc_i64);
        u_char trunc_float[] = {
            ASN_OPAQUE, ASN_OPAQUE_FLOAT_BER_LEN - 2,
            ASN_OPAQUE_TAG1, ASN_OPAQUE_FLOAT, 6, 0, 0, 0, 0
        };
        size_t trunc_float_len = sizeof(trunc_float);
        u_char trunc_double[] = {
            ASN_OPAQUE, ASN_OPAQUE_DOUBLE_BER_LEN - 2,
            ASN_OPAQUE_TAG1, ASN_OPAQUE_DOUBLE, 10, 0, 0, 0, 0, 0, 0, 0, 0
        };
        size_t trunc_double_len = sizeof(trunc_double);

        p = asn_build_unsigned_int64(p, &rem, ASN_OPAQUE_U64, &u64_in,
                                     sizeof(u64_in));
        OK(p != NULL, "asn_build_unsigned_int64 sequential");
        p = asn_build_signed_int64(p, &rem, ASN_OPAQUE_I64, &i64_in,
                                   sizeof(i64_in));
        OK(p != NULL, "asn_build_signed_int64 sequential");
        p = asn_build_float(p, &rem, ASN_OPAQUE_FLOAT, &f_in, sizeof(f_in));
        OK(p != NULL, "asn_build_float sequential");
        p = asn_build_double(p, &rem, ASN_OPAQUE_DOUBLE, &d_in, sizeof(d_in));
        OK(p != NULL, "asn_build_double sequential");

        total_len = sizeof(buf) - rem;
        p = buf;
        p = asn_parse_unsigned_int64(p, &total_len, &type, &u64_out,
                                     sizeof(u64_out));
        OK(p != NULL && type == ASN_OPAQUE_U64 &&
           u64_out.high == u64_in.high && u64_out.low == u64_in.low,
           "asn_parse_unsigned_int64 sequential");
        p = asn_parse_signed_int64(p, &total_len, &type, &i64_out,
                                   sizeof(i64_out));
        OK(p != NULL && type == ASN_OPAQUE_I64 &&
           i64_out.high == i64_in.high && i64_out.low == i64_in.low,
           "asn_parse_signed_int64 sequential negative sign extension");
        p = asn_parse_float(p, &total_len, &type, &f_out, sizeof(f_out));
        OK(p != NULL && type == ASN_OPAQUE_FLOAT && f_out == f_in,
           "asn_parse_float sequential");
        p = asn_parse_double(p, &total_len, &type, &d_out, sizeof(d_out));
        OK(p != NULL && type == ASN_OPAQUE_DOUBLE && d_out == d_in &&
           total_len == 0,
           "asn_parse_double sequential and datalength == 0");

        p = asn_parse_unsigned_int64(padded_u64, &padded_u64_len, &type,
                                     &u64_out, sizeof(u64_out));
        OK(p == padded_u64 + sizeof(padded_u64) && padded_u64_len == 0 &&
           u64_out.high == 0 && u64_out.low == 0x2aU,
           "asn_parse_unsigned_int64 consumes outer opaque trailing bytes");

        p = asn_parse_signed_int64(padded_i64, &padded_len, &type, &i64_out,
                                   sizeof(i64_out));
        OK(p == padded_i64 + sizeof(padded_i64) && padded_len == 0 &&
           i64_out.high == 0xffffffffU && i64_out.low == 0xffffffffU,
           "asn_parse_signed_int64 consumes outer opaque trailing bytes");

        OK(asn_parse_unsigned_int64(trunc_u64, &trunc_u64_len, &type,
                                    &u64_out, sizeof(u64_out)) == NULL,
           "asn_parse_unsigned_int64 rejects inner length > outer length");
        OK(asn_parse_signed_int64(trunc_i64, &trunc_i64_len, &type,
                                  &i64_out, sizeof(i64_out)) == NULL,
           "asn_parse_signed_int64 rejects inner length > outer length");
        OK(asn_parse_float(trunc_float, &trunc_float_len, &type,
                           &f_out, sizeof(f_out)) == NULL,
           "asn_parse_float rejects inner length > outer length");
        OK(asn_parse_double(trunc_double, &trunc_double_len, &type,
                            &d_out, sizeof(d_out)) == NULL,
           "asn_parse_double rejects inner length > outer length");
    }

#endif
    {
        u_char huge_pkt[] = {
            ASN_SEQUENCE | ASN_CONSTRUCTOR, 0x84, 0x80, 0x00, 0x00, 0x00
        };
        OK(asn_check_packet(huge_pkt, sizeof(huge_pkt)) <= 0,
           "asn_check_packet rejects BER length >= 2^31");
    }

    {
        u_char *short_zero = malloc(2);
        u_char *long_zero = malloc(3);
        u_char *one_byte = malloc(1);
        u_char encoded[16], decoded[16], type = 0;
        u_char sample[2] = { 0x04, 0xa0 };
        size_t data_len, out_len;
        u_char *res;

        OK(short_zero && long_zero && one_byte,
           "allocate bitstring regression buffers");
        if (short_zero && long_zero && one_byte) {
            short_zero[0] = ASN_BIT_STR;
            short_zero[1] = 0x00;
            data_len = 2;
            out_len = sizeof(decoded);
            OK(asn_parse_bitstring(short_zero, &data_len, &type, decoded,
                                   &out_len) == NULL,
               "asn_parse_bitstring rejects short zero-length bitstring");

            long_zero[0] = ASN_BIT_STR;
            long_zero[1] = 0x81;
            long_zero[2] = 0x00;
            data_len = 3;
            out_len = sizeof(decoded);
            OK(asn_parse_bitstring(long_zero, &data_len, &type, decoded,
                                   &out_len) == NULL,
               "asn_parse_bitstring rejects long zero-length bitstring");

            data_len = sizeof(encoded);
            OK(asn_build_bitstring(encoded, &data_len, ASN_BIT_STR,
                                   one_byte + 1, 0) == NULL,
               "asn_build_bitstring rejects zero-length bitstring");

            data_len = sizeof(encoded);
            res = asn_build_bitstring(encoded, &data_len, ASN_BIT_STR,
                                      sample, sizeof(sample));
            OK(res != NULL, "asn_build_bitstring encodes non-empty bitstring");
            if (res) {
                data_len = sizeof(encoded) - data_len;
                out_len = sizeof(decoded);
                res = asn_parse_bitstring(encoded, &data_len, &type, decoded,
                                          &out_len);
                OK(res != NULL && type == ASN_BIT_STR &&
                   out_len == sizeof(sample) &&
                   memcmp(decoded, sample, sizeof(sample)) == 0,
                   "asn_parse_bitstring round-trips non-empty bitstring");
            }
        }
        free(short_zero);
        free(long_zero);
        free(one_byte);
    }
}
