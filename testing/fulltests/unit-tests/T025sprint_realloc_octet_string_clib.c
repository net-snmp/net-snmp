/* HEADER Test sprint_realloc_octet_string() display hint handling */

static const unsigned char data_single[] = {42};
static const unsigned char data_two[] = {10, 20};
static const unsigned char data_three[] = {0x0A, 0x14, 0x1E};
static const unsigned char data_hex_colon[] = {0xAA, 0xBB, 0xCC};
static const unsigned char data_decimal_dot[] = {192, 168, 1, 1};
static const unsigned char data_ascii[] = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
static const unsigned char data_dateandtime[] = {0x07, 0xE8, 0x01, 0x0F};
static const unsigned char data_octal[] = {8, 16, 32};
static const unsigned char data_ab[] = {0x41, 0x42};
static const unsigned char data_ipv6_addr[] = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x50
};
static const unsigned char data_repeat[] = {3, 0xAA, 0xBB, 0xCC};
static const unsigned char data_repeat_zero[] = {0, 42};
static const unsigned char data_repeat_exhaust[] = {5, 10, 20};
static const unsigned char data_ctrl_chars[] = {
    'x', 0x1b, '[', '3', '1', 'm', 'R', 'E', 'D', 0x1b, '[', '0', 'm',
    0x0d, 0x0a, 'F', 0x7f, 0x00, 0x9b, 'Y'
};
static const unsigned char data_utf8_ctrl[] = {
    0xc3, 0xa9, 0x1b, 0xe2, 0x82, 0xac, 0x0a, 0xf0, 0x9f, 0x98, 0x80, 0x00, '!'
};
static const unsigned char data_utf8_c1[] = {
    0xc2, 0x80, 0xc2, 0x9b, '[', '3', '1', 'm', 0xc2, 0x9f, 0xc2, 0xa0, 'Z'
};

static const struct {
    const char *name;
    const char *hint;
    const unsigned char *data;
    size_t data_len;
} malformed_tests[] = {
    {"zero-width hex only", "0x", data_three, 3},
    {"zero-width decimal only", "0d", data_three, 3},
    {"zero-width octal only", "0o", data_three, 3},
    {"zero-width ascii only", "0a", data_three, 3},
    {"empty data", "1d.1d.1d.1d", data_three, 0},
    {"invalid format character", "1z", data_three, 3}
};

static const struct {
    const char *name;
    const char *hint;
    const unsigned char *data;
    size_t data_len;
    const char *expected;
} tests[] = {
    {
        "hex with colon separator",
        "1x:",
        data_hex_colon,
        3,
        "aa:bb:cc"
    },
    {
        "decimal with dot separator",
        "1d.",
        data_decimal_dot,
        4,
        "192.168.1.1"
    },
    {
        "ascii string",
        "255a",
        data_ascii,
        5,
        "Hello"
    },
    {
        "multi-byte decimal (DateAndTime style)",
        "2d-1d-1d",
        data_dateandtime,
        4,
        "2024-1-15"
    },
    {
        "octal format",
        "1o:",
        data_octal,
        3,
        "10:20:40"
    },
    {
        "zero-width prefix bracket",
        "0a[1d",
        data_single,
        1,
        "[42"
    },
    {
        "zero-width literal between specs",
        "1d0a/1d",
        data_two,
        2,
        "10/20"
    },
    {
        "multiple consecutive zero-width",
        "0a<0a<1d",
        data_single,
        1,
        "<<42"
    },
    {
        "zero-width mid-hint with separator",
        "1d-0a.1d",
        data_two,
        2,
        "10-.20"
    },
    {
        "zero-width bracket suffix",
        "1a0a]1a",
        data_ab,
        2,
        "A]B"
    },
    {
        "RFC 3419 IPv6 transport address",
        "0a[2x:2x:2x:2x:2x:2x:2x:2x]0a:2d",
        data_ipv6_addr,
        18,
        "[2001:db8:0:0:0:0:0:1]:80"
    },
    {
        "repeat indicator basic",
        "*1x:",
        data_repeat,
        4,
        "aa:bb:cc"
    },
    {
        "data shorter than hint spec",
        "1d.1d.1d.1d",
        data_two,
        2,
        "10.20"
    },
    {
        "repeat indicator zero count",
        "*1d./1d",
        data_repeat_zero,
        2,
        "/42"
    },
    {
        "repeat indicator exhausted mid-data",
        "*1d.",
        data_repeat_exhaust,
        3,
        "10.20"
    },
    {
        "trailing separator suppressed (single byte)",
        "1d.",
        data_single,
        1,
        "42"
    },
    {
        "trailing separator suppressed (multi byte)",
        "1d.",
        data_two,
        2,
        "10.20"
    },
    {
        "trailing terminator suppressed",
        "*1x:;",
        data_repeat,
        4,
        "aa:bb:cc"
    },
    {
        "zero-width at end ignored when data exhausted",
        "1d0a]",
        data_single,
        1,
        "42"
    },
    {
        "zero-width suffix mid-data",
        "1d0a]1d",
        data_two,
        2,
        "10]20"
    },
    {
        "zero-width last spec drops remaining data",
        "1d0a]",
        data_two,
        2,
        "10"
    },
    {
        "data shorter than multi-byte numeric hint width (DateAndTime 2d with 1 byte)",
        "2d",
        data_single,
        1,
        "42"
    },
    {
        "data shorter than 4-byte numeric decimal hint width",
        "4d",
        data_two,
        2,
        "2580"
    },
    {
        "data shorter than multi-byte hex hint width (2x with 1 byte)",
        "2x",
        data_single,
        1,
        "2a"
    },
    {
        "data shorter than multi-byte octal hint width (2o with 1 byte)",
        "2o",
        data_single,
        1,
        "52"
    },
    {
        "multi-byte numeric hint with exact width followed by truncated field",
        "2d-2d",
        data_three,
        3,
        "2580-30"
    },
    {
        "malformed utf-8 hint without length uses one octet",
        "t",
        data_ascii,
        5,
        "Hello"
    },
    {
        "malformed ascii hint without length uses one octet",
        "a",
        data_ascii,
        5,
        "Hello"
    },
    {
        "malformed decimal hint without length uses one octet",
        "d.",
        data_two,
        2,
        "10.20"
    },
    {
        "ascii hint escapes C0, DEL, NUL, and C1 control characters",
        "255a",
        data_ctrl_chars,
        sizeof(data_ctrl_chars),
        "x.[31mRED.[0m\r\nF...Y"
    },
    {
        "utf-8 hint preserves valid UTF-8 and escapes control characters",
        "255t",
        data_utf8_ctrl,
        sizeof(data_utf8_ctrl),
        "\xc3\xa9.\xe2\x82\xac\n\xf0\x9f\x98\x80.!"
    },
    {
        "ascii hint escapes non-ASCII UTF-8 bytes",
        "255a",
        data_utf8_ctrl,
        sizeof(data_utf8_ctrl),
        "......\n.....!"
    },
    {
        "utf-8 hint escapes UTF-8 C1 controls and preserves U+00A0",
        "255t",
        data_utf8_c1,
        sizeof(data_utf8_c1),
        "....[31m..\xc2\xa0Z"
    },
    {
        "ascii hint escapes UTF-8 C1 controls and NBSP",
        "255a",
        data_utf8_c1,
        sizeof(data_utf8_c1),
        "....[31m....Z"
    }
};

char *buf;
size_t buf_len;
netsnmp_variable_list variable;
int i, ret;

netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_QUICK_PRINT, TRUE);

init_snmp("T025");

buf_len = 256;
buf = malloc(buf_len);
memset(&variable, 0, sizeof(variable));
variable.type = ASN_OCTET_STR;

for (i = 0; i < (int)(sizeof(tests) / sizeof(tests[0])); i++) {
    memset(buf, 0, buf_len);
    variable.val.string = (unsigned char *)tests[i].data;
    variable.val_len = tests[i].data_len;

    ret = snprint_octet_string(buf, buf_len, &variable, NULL,
                               tests[i].hint, NULL);

    OKF(ret > 0,
        ("[%d] %s: snprint_octet_string() returned %d, expected > 0",
         i, tests[i].name, ret));

    if (ret > 0) {
        OKF(strcmp(buf, tests[i].expected) == 0,
            ("[%d] %s: got \"%s\", expected \"%s\"",
             i, tests[i].name, buf, tests[i].expected));
    }
}

/* Whitespace handling, with and without display hint. */
{
    static const char text[] = "a\tb\r\nc\v\fd e";
    static const char *const hints[] = { "255a", "255t", NULL };
    static const char *const expected[2][2] = {
        { "a\tb\r\nc\v\fd e", "\"a\tb\r\nc\v\fd e\"" },
        { "a.b..c..d e", "\"a.b..c..d e\"" }
    };
    int escape;

    variable.val.string = (unsigned char *)NETSNMP_REMOVE_CONST(char *, text);
    variable.val_len = sizeof(text) - 1;
    for (escape = 0; escape < 2; escape++) {
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_ESCAPE_WHITESPACE, escape);
        for (i = 0; i < 3; i++) {
            ret = snprint_octet_string(buf, buf_len, &variable, NULL,
                                       hints[i], NULL);
            OKF(ret > 0 && strcmp(buf, expected[escape][!hints[i]]) == 0,
                ("whitespace with hint %s, escape %d",
                 hints[i] ? hints[i] : "(none)", escape));
        }
    }
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_ESCAPE_WHITESPACE, 0);
}

/* Edge cases: verify they complete without hanging or crashing. */
for (i = 0; i < (int)(sizeof(malformed_tests) / sizeof(malformed_tests[0])); i++) {
    memset(buf, 0, buf_len);
    variable.val.string = (unsigned char *)malformed_tests[i].data;
    variable.val_len = malformed_tests[i].data_len;

    ret = snprint_octet_string(buf, buf_len, &variable, NULL,
                               malformed_tests[i].hint, NULL);

    OKF(ret >= 0,
        ("[malformed %d] %s: returned %d, expected >= 0 (completed without hang)",
         i, malformed_tests[i].name, ret));
}

free(buf);
snmp_shutdown("T025");
