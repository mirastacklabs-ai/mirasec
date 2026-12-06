#include <gcrypt.h>
#include <sodium.h>
#include <mbedtls/rsa.h>

void others(gcry_sexp_t spec, gcry_sexp_t *key, unsigned char *pk, unsigned char *sk, mbedtls_rsa_context *rsa)
{
    gcry_pk_genkey(key, spec); // mirasec:expect PRIVATE-KEY
    mbedtls_rsa_pkcs1_sign(rsa, NULL, NULL, 0, 0, NULL, NULL); // mirasec:expect RSA
    crypto_sign_keypair(pk, sk); // mirasec:expect Ed25519
    crypto_box_keypair(pk, sk); // mirasec:expect X25519
    mbedtls_rsa_free(rsa);
}

int is_rsa_kty(const char *kty)
{
    return strcmp(kty, "RSA") == 0; /* R23: kty vocabulary is not a site */
}

#define CKM_RSA_PKCS 0x00000001UL
enum { CKM_ECDSA_X = 0x1041 };

void review_round(gcry_sexp_t *spec, CK_MECHANISM *mech, BIO *bio, SSL_CTX *c, void *area, unsigned char *buf)
{
    gcry_sexp_build(spec, NULL, "(genkey (rsa (nbits 4:2048)))"); // mirasec:expect RSA
    const char *pub = "(public-key (ecc (curve NIST_P-256)))"; // mirasec:expect EC
    mech->mechanism = CKM_RSA_PKCS; // mirasec:expect RSA
    PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL); // mirasec:expect X.509
    SSL_CTX_set1_groups_list(c, "X25519:" EXTRA_GROUPS); // mirasec:expect TLS-KEX-CONFIGURABLE
    SSL_CTX_set1_groups_list(c,
        "P-384:P-521"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(c, "secp384r1:ffdhe2048"); // mirasec:expect TLS-KEX-CLASSICAL
    const char *sigs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256";
    int a = rsa_sign(buf, 32); // mirasec:expect RSA heuristic
    int b = ecdsa_verify(buf, 32); // mirasec:expect ECDSA heuristic
    int d = elgamal_encrypt(buf, 32); // mirasec:expect ElGamal heuristic
    int e = ecdh_compute(buf, 32); // mirasec:expect ECDH heuristic
    int f = RsaSign(buf, 32); // mirasec:expect RSA heuristic
    dsa_create(area, 4);
    pgstat_dsa_init_size();
    dsa_free(area);
    (void)pub; (void)sigs; (void)a; (void)b; (void)d; (void)e; (void)f;
}
