/* HEADER Testing netsnmp_ct_memcmp() and sc_check_keyed_hash() */

static const u_char zero[32];
u_char buf[32];
int i, failed;

memset(buf, 0xff, sizeof(buf));
OK(netsnmp_ct_memcmp(zero, buf, 0) == 0, "zero length");
memset(buf, 0, sizeof(buf));
OK(netsnmp_ct_memcmp(zero, buf, sizeof(buf)) == 0, "identical");

for (i = 0, failed = 0; i < 8 * (int)sizeof(buf); i++) {
    buf[i / 8] ^= 1 << (i % 8);
    if (netsnmp_ct_memcmp(zero, buf, sizeof(buf)) == 0 ||
        netsnmp_ct_memcmp(buf, zero, sizeof(buf)) == 0)
        failed++;
    /* Bytes past the specified length must be ignored. */
    if (netsnmp_ct_memcmp(zero, buf, i / 8) != 0)
        failed++;
    buf[i / 8] ^= 1 << (i % 8);
}
OKF(failed == 0, ("each bit is compared (%d failures)", failed));

#if defined(NETSNMP_SECMOD_USM) && !defined(NETSNMP_DISABLE_SHA1) && \
    !defined(NETSNMP_FEATURE_REMOVE_USM_SCAPI) && \
    (defined(NETSNMP_USE_OPENSSL) || defined(NETSNMP_USE_INTERNAL_CRYPTO) || \
     defined(NETSNMP_USE_PKCS11))
{
    static const u_char key[20] = { 1, 2, 3 };
    static const u_char msg[64] = { 4, 5, 6 };
    u_char mac[12];
    size_t mac_len = sizeof(mac);

    OK(sc_generate_keyed_hash(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                              key, sizeof(key), msg, sizeof(msg), mac,
                              &mac_len) == SNMPERR_SUCCESS &&
       mac_len == sizeof(mac), "compute the message authentication code");
    OK(sc_check_keyed_hash(usmHMACSHA1AuthProtocol, USM_AUTH_PROTO_SHA_LEN,
                           key, sizeof(key), msg, sizeof(msg), mac,
                           sizeof(mac)) == SNMPERR_SUCCESS,
       "the correct code is accepted");
    for (i = 0, failed = 0; i < 8 * (int)sizeof(mac); i++) {
        mac[i / 8] ^= 1 << (i % 8);
        if (sc_check_keyed_hash(usmHMACSHA1AuthProtocol,
                                USM_AUTH_PROTO_SHA_LEN, key, sizeof(key), msg,
                                sizeof(msg), mac,
                                sizeof(mac)) == SNMPERR_SUCCESS)
            failed++;
        mac[i / 8] ^= 1 << (i % 8);
    }
    OKF(failed == 0, ("each modified code is rejected (%d failures)",
                      failed));
}
#endif
