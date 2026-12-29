/* HEADER Certificate names must not add entries to the certificate index */

    int run_t138(void);
    int rc = run_t138();
    if (__did_plan == 0) {
        PLAN(__test_counter);
    }
    return rc;
}

#if defined(NETSNMP_USE_OPENSSL) && defined(HAVE_LIBSSL) && defined(NETSNMP_TRANSPORT_TLSBASE_DOMAIN)
#include <dirent.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <net-snmp/library/cert_util.h>

/* The fingerprint of a certificate that is not installed. */
#define OTHER_FP "0123456789abcdef0123456789abcdef01234567"

/* Write a self-signed certificate with common name cn. */
static int
write_cert(const char *path, const char *cn)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *key = NULL;
    X509 *x = X509_new();
    X509_NAME *name = X509_NAME_new();
    X509_NAME_ENTRY *ne = X509_NAME_ENTRY_new();
    FILE *fp;
    int ok;

    ok = kctx && EVP_PKEY_keygen_init(kctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) > 0 &&
        EVP_PKEY_keygen(kctx, &key) > 0;
    /* Unlike X509_NAME_add_entry_by_txt(), this accepts any CN. */
    ok = ok && X509_NAME_ENTRY_set_object(ne, OBJ_nid2obj(NID_commonName)) &&
        X509_NAME_ENTRY_set_data(ne, V_ASN1_UTF8STRING, (const u_char *)cn,
                                 strlen(cn)) &&
        X509_NAME_add_entry(name, ne, -1, 0) &&
        X509_set_version(x, 2) &&
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1) &&
        X509_gmtime_adj(X509_getm_notBefore(x), 0) &&
        X509_gmtime_adj(X509_getm_notAfter(x), 86400) &&
        X509_set_subject_name(x, name) && X509_set_issuer_name(x, name) &&
        X509_set_pubkey(x, key) && X509_sign(x, key, EVP_sha256());
    fp = ok ? fopen(path, "w") : NULL;
    ok = fp && PEM_write_X509(fp, x);
    if (fp)
        fclose(fp);
    X509_NAME_ENTRY_free(ne);
    X509_NAME_free(name);
    X509_free(x);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(kctx);
    return ok;
}

static netsnmp_cert *
find_cert(int where, const char *key)
{
    return netsnmp_cert_find(NS_CERT_REMOTE_PEER, where,
                             NETSNMP_REMOVE_CONST(char *, key));
}
#endif

int
run_t138(void)
{
#if defined(NETSNMP_USE_OPENSSL) && defined(HAVE_LIBSSL) && defined(NETSNMP_TRANSPORT_TLSBASE_DOMAIN)
    static const char cn[] =
        "x' 'y'\nc:peer.crt 1 0 2 1 " OTHER_FP " a b\nz";
    char pdir[64], certs_dir[96], tls_dir[96], idx_dir[96], path[160];
    char *fp = NULL;
    DIR *d;
    struct dirent *de;
    netsnmp_cert *cert;
    int pass, tampered = 0;

    snprintf(pdir, sizeof(pdir), "/tmp/netsnmp_t138_%d", (int)getpid());
    snprintf(tls_dir, sizeof(tls_dir), "%s/tls", pdir);
    snprintf(certs_dir, sizeof(certs_dir), "%s/tls/certs", pdir);
    snprintf(idx_dir, sizeof(idx_dir), "%s/cert_indexes", pdir);
    snprintf(path, sizeof(path), "%s/peer.crt", certs_dir);
    mkdir(pdir, 0700);
    mkdir(tls_dir, 0700);
    mkdir(certs_dir, 0700);
    OK(write_cert(path, cn), "write a certificate with a newline in its CN");

    /* The index is only used if it is newer than the certificate files. */
    sleep(2);

    netsnmp_setenv("SNMPCONFPATH", pdir, 1);

    /* The first pass reads the certificate, the second one the index. */
    for (pass = 1; pass <= 2; pass++) {
        /* snmp_shutdown() resets the persistent directory. */
        set_persistent_directory(pdir);
        init_snmp("T138cert_index");
        netsnmp_certs_load();
        cert = find_cert(NS_CERTKEY_FILE, "peer");
        OKF(cert != NULL, ("pass %d: certificate found by file name", pass));
        if (cert && !fp)
            fp = strdup(cert->fingerprint);
        cert = fp ? find_cert(NS_CERTKEY_FINGERPRINT, fp) : NULL;
        OKF(cert != NULL, ("pass %d: certificate found by its fingerprint",
                           pass));
        cert = find_cert(NS_CERTKEY_FINGERPRINT, OTHER_FP);
        OKF(cert == NULL,
            ("pass %d: certificate not found by another fingerprint", pass));
        snmp_shutdown("T138cert_index");
    }

    /* Pass 3: tamper the index file directly to verify fingerprint check. */
    d = opendir(idx_dir);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            FILE *ifp;
            char line[1024], ipath[SNMP_MAXPATH];
            int ver = 0;

            if (de->d_name[0] == '.')
                continue;
            snprintf(ipath, sizeof(ipath), "%s/%s", idx_dir, de->d_name);
            ifp = fopen(ipath, "r");
            if (ifp && fgets(line, sizeof(line), ifp)) {
                char *sp = strrchr(line, ' ');

                if (sp)
                    ver = atoi(sp + 1);
            }
            if (ifp)
                fclose(ifp);
            if (ver > 0) {
                ifp = fopen(ipath, "w");
                if (ifp) {
                    fprintf(ifp, "DIR %s %d\n", certs_dir, ver);
                    fprintf(ifp, "c:peer.crt 1 0 2 1 %s 'a' 'b'\n", OTHER_FP);
                    fclose(ifp);
                    tampered++;
                }
            }
        }
        closedir(d);
    }
    OK(tampered == 1, "pass 3: tampered the certificate index file");
    set_persistent_directory(pdir);
    init_snmp("T138cert_index");
    netsnmp_certs_load();
    cert = find_cert(NS_CERTKEY_FINGERPRINT, OTHER_FP);
    OK(cert == NULL,
       "pass 3: tampered index entry with mismatched fingerprint is rejected");
    snmp_shutdown("T138cert_index");

    free(fp);
    d = opendir(idx_dir);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            char ipath[SNMP_MAXPATH];

            if (de->d_name[0] == '.')
                continue;
            snprintf(ipath, sizeof(ipath), "%s/%s", idx_dir, de->d_name);
            unlink(ipath);
        }
        closedir(d);
    }
    unlink(path);
    rmdir(idx_dir);
    rmdir(certs_dir);
    rmdir(tls_dir);
    rmdir(pdir);
#else
    OK(1, "TLS support not compiled in; skipping");
#endif
    return 0;
