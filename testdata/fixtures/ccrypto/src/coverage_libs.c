#include <gcrypt.h>
#include <mbedtls/pk.h>
#include <gnutls/gnutls.h>

void libs_coverage(gcry_sexp_t *spec, unsigned char *buf, mbedtls_pk_context *pk, mbedtls_ecdsa_context *ecdsa, mbedtls_ecdh_context *ecdh, mbedtls_dhm_context *dhm, mbedtls_ecp_group *grp, gnutls_dh_params_t dh, gnutls_privkey_t pkey, gnutls_pubkey_t pub, CK_MECHANISM *mech)
{
    gcry_pk_verify(sig, data, pkey); // mirasec:expect PUBLIC-KEY
    gcry_sexp_build(spec, NULL, "(public-key (elg (p %m)))"); // mirasec:expect ElGamal
    gcry_sexp_build(spec, NULL, "(genkey (dsa (nbits 4:2048)))"); // mirasec:expect DSA
    gcry_sexp_build(spec, NULL, "(genkey (eddsa (curve Ed25519)))"); // mirasec:expect EdDSA
    mbedtls_ecdsa_genkey(ecdsa, MBEDTLS_ECP_DP_SECP256R1, f_rng, NULL); // mirasec:expect ECDSA
    mbedtls_ecdh_compute_shared(grp, &z, &Q, &d, f_rng, NULL); // mirasec:expect ECDH
    mbedtls_dhm_make_params(dhm, 256, buf, &olen, f_rng, NULL); // mirasec:expect DH
    mbedtls_ecp_gen_keypair(grp, &d, &Q, f_rng, NULL); // mirasec:expect EC
    mbedtls_pk_sign(pk, MBEDTLS_MD_SHA256, buf, 32, buf, 64, &olen, f_rng, NULL); // mirasec:expect PRIVATE-KEY
    mbedtls_pk_verify(pk, MBEDTLS_MD_SHA256, buf, 32, buf, 64); // mirasec:expect PUBLIC-KEY
    gnutls_dh_params_generate2(dh, 2048); // mirasec:expect DH
    gnutls_privkey_sign_data(pkey, GNUTLS_DIG_SHA256, 0, &data, &sig); // mirasec:expect PRIVATE-KEY
    gnutls_pubkey_verify_hash2(pub, GNUTLS_SIGN_RSA_SHA256, 0, &hash, &sig); // mirasec:expect PUBLIC-KEY
    SECKEY_CreateECPrivateKey(&params, &pubk, NULL); // mirasec:expect EC
    mech->mechanism = CKM_ECDSA_SHA256; // mirasec:expect ECDSA
    mech->mechanism = CKM_ECDH1_DERIVE; // mirasec:expect ECDH
    SECKEY_CreateDHPrivateKey(&dhp, &pubk, NULL); // mirasec:expect DH
    mech->mechanism = CKM_DSA_SHA1; // mirasec:expect DSA
    PK11_GenerateKeyPair(slot, CKM_EC_KEY_PAIR_GEN, &params, &pubk, 1, 1, NULL); // mirasec:expect PRIVATE-KEY,EC
}

static const struct { unsigned long mech; const char *name; } nss_table[] = {
    {CKM_RSA_PKCS_KEY_PAIR_GEN, "rsa"}, // mirasec:expect RSA
    {CKM_DSA_KEY_PAIR_GEN, "dsa"}, // mirasec:expect DSA
};

/* NSS: a CKM_ name that starts a continuation line of a multi-line list is a site */
static const unsigned long nss_list[] = { CKM_AES_CBC,
    CKM_ECDSA, // mirasec:expect ECDSA
    CKM_DH_PKCS_DERIVE, // mirasec:expect DH
    CKM_RSA_PKCS_OAEP }; // mirasec:expect RSA

/* round 2: the last list element, a call argument and a column-0 row are sites too */
static const unsigned long nss_last[] = {
    CKM_SHA_1,
    CKM_RSA_PKCS // mirasec:expect RSA
};
void nss_args(void)
{
    PK11_Sign(key,
        CKM_ECDSA); // mirasec:expect ECDSA
}
static const unsigned long nss_col0[] = {
CKM_DSA_SHA1, // mirasec:expect DSA
CKM_SHA_256
};

/* round 3: a name followed by | or == is a use; a single = (an enum value) is not */
unsigned long nss_flags = CKM_AES_CBC |
    CKM_ECDH1_DERIVE | extra_flags; // mirasec:expect ECDH
int nss_cmp(unsigned long m)
{
    return (m ==
        CKM_DH_PKCS_DERIVE == m); // mirasec:expect DH
}

/* enum declarations are code points, not sites */
enum { CKM_RSA_A, CKM_RSA_B };
enum { CKM_ECDSA_Y = 0x1042, CKM_DSA_Z = 0x1043 };
enum nss_mech {
    CKM_ECDH1_W = 0x1044,
    CKM_DH_V = 0x1045
};

/* libsodium size getters are not sites */
size_t sodium_sizes(void)
{
    return crypto_sign_bytes() + crypto_sign_publickeybytes() + crypto_box_primitive() + crypto_box_publickeybytes();
}
