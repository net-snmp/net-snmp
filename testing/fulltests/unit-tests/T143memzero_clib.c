/* HEADER Testing netsnmp_memzero() and the USM key functions that use it */

{
    u_char buf[32], expected[32];
    size_t start, len;
    int failed = 0;

    netsnmp_memzero(NULL, 0);
    netsnmp_memzero(NULL, 16);
    for (start = 0; start < sizeof(buf); start++) {
        for (len = 0; len <= sizeof(buf) - start; len++) {
            memset(buf, 0xa5, sizeof(buf));
            memset(expected, 0xa5, sizeof(expected));
            memset(expected + start, 0, len);
            netsnmp_memzero(buf + start, len);
            if (memcmp(buf, expected, sizeof(buf)) != 0)
                failed++;
        }
    }
    OKF(failed == 0, ("only the specified bytes are erased (%d failures)",
                      failed));
}

#if defined(NETSNMP_SECMOD_USM) && !defined(NETSNMP_DISABLE_SHA1) && \
    !defined(NETSNMP_FEATURE_REMOVE_USM_KEYTOOLS) && \
    !defined(NETSNMP_FEATURE_REMOVE_USM_SCAPI) && \
    (defined(NETSNMP_USE_OPENSSL) || defined(NETSNMP_USE_INTERNAL_CRYPTO) || \
     defined(NETSNMP_USE_PKCS11))
{
    /* See also RFC 3414, sections A.3.2 and A.5.2. */
    static const u_char engine_id[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    };
    static const u_char old_ku[] = {
        0x9f, 0xb5, 0xcc, 0x03, 0x81, 0x49, 0x7b, 0x37, 0x93, 0x52,
        0x89, 0x39, 0xff, 0x78, 0x8d, 0x5d, 0x79, 0x14, 0x52, 0x11
    };
    static const u_char old_kul[] = {
        0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23,
        0x5f, 0xc7, 0x15, 0x1f, 0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f
    };
    static const u_char new_kul[] = {
        0x78, 0xe2, 0xdc, 0xce, 0x79, 0xd5, 0x94, 0x03, 0xb5, 0x8c,
        0x1b, 0xba, 0xa5, 0xbf, 0xf4, 0x63, 0x91, 0xf1, 0xcd, 0x25
    };
    static const u_char key_change[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x9c, 0x10, 0x17, 0xf4, 0xfd, 0x48, 0x3d, 0x2d, 0xe8, 0xd5,
        0xfa, 0xdb, 0xf8, 0x43, 0x92, 0xcb, 0x06, 0x45, 0x70, 0x51
    };
    static const char passphrase[] = "maplesyrup";
    u_char from[sizeof(old_kul)], to[sizeof(new_kul)];
    u_char key[USM_LENGTH_KU_HASHBLOCK], kc[2 * sizeof(new_kul)];
    size_t key_len, kc_len;

    key_len = sizeof(key);
    OK(generate_Ku(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                   (const u_char *)passphrase, strlen(passphrase), key,
                   &key_len) == SNMPERR_SUCCESS &&
       key_len == sizeof(old_ku) && memcmp(key, old_ku, key_len) == 0,
       "generate_Ku()");

    key_len = sizeof(key);
    OK(generate_kul(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                    engine_id, sizeof(engine_id), old_ku, sizeof(old_ku), key,
                    &key_len) == SNMPERR_SUCCESS &&
       key_len == sizeof(old_kul) && memcmp(key, old_kul, key_len) == 0,
       "generate_kul()");

    key_len = sizeof(key);
    OK(decode_keychange(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                        old_kul, sizeof(old_kul), key_change,
                        sizeof(key_change), key, &key_len) ==
       SNMPERR_SUCCESS &&
       key_len == sizeof(new_kul) && memcmp(key, new_kul, key_len) == 0,
       "decode_keychange()");

    memcpy(from, old_kul, sizeof(from));
    memcpy(to, new_kul, sizeof(to));
    kc_len = sizeof(kc);
    key_len = sizeof(key);
    OK(encode_keychange(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                        from, sizeof(from), to, sizeof(to), kc,
                        &kc_len) == SNMPERR_SUCCESS &&
       kc_len == sizeof(kc) &&
       decode_keychange(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                        old_kul, sizeof(old_kul), kc, kc_len, key,
                        &key_len) == SNMPERR_SUCCESS &&
       key_len == sizeof(new_kul) && memcmp(key, new_kul, key_len) == 0,
       "encode_keychange() and decode_keychange()");
}
#endif
