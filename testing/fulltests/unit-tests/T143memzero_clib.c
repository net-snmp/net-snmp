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
    static const u_char new_ku[] = {
        0x3a, 0x51, 0xa6, 0xd7, 0x36, 0xaa, 0x34, 0x7b, 0x83, 0xdc,
        0x4a, 0x87, 0xe3, 0xe5, 0x5e, 0xe4, 0xd6, 0x98, 0xac, 0x71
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
    static const char token[] = "userSetAuthPass";
    char old_pass[] = "maplesyrup", new_pass[] = "newsyrup", short_pass[] = "x";
    struct usmUser *user;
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

    /* Set, replace and refuse a pass phrase. */
    user = usm_create_user();
    OK(user != NULL, "usm_create_user()");
    if (user) {
        free(user->engineID);
        user->engineID = netsnmp_memdup(engine_id, sizeof(engine_id));
        user->engineIDLen = sizeof(engine_id);
        free(user->authProtocol);
        user->authProtocol = snmp_duplicate_objid(usmHMACSHA1AuthProtocol,
                                                  USM_AUTH_PROTO_SHA_LEN);
        user->authProtocolLen = USM_AUTH_PROTO_SHA_LEN;
        user->flags |= USMUSER_FLAG_KEEP_MASTER_KEY;

        usm_set_user_password(user, token, old_pass);
        OK(user->authKey && user->authKeyLen == sizeof(old_kul) &&
           memcmp(user->authKey, old_kul, sizeof(old_kul)) == 0 &&
           user->authKeyKu && user->authKeyKuLen == sizeof(old_ku) &&
           memcmp(user->authKeyKu, old_ku, sizeof(old_ku)) == 0,
           "set the pass phrase");
        usm_set_user_password(user, token, new_pass);
        OK(user->authKey && user->authKeyLen == sizeof(new_kul) &&
           memcmp(user->authKey, new_kul, sizeof(new_kul)) == 0 &&
           user->authKeyKu && user->authKeyKuLen == sizeof(new_ku) &&
           memcmp(user->authKeyKu, new_ku, sizeof(new_ku)) == 0,
           "change the pass phrase");
        usm_set_user_password(user, token, short_pass);
        OK(user->authKey == NULL && user->authKeyLen == 0,
           "a pass phrase that is too short is refused");
        usm_free_user(user);
    }
}
#endif
