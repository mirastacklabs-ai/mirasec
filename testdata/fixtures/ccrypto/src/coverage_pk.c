#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

/* One marked line per OpenSSL public-key pattern: a broken regex fails here. */
void openssl_pk_coverage(RSA *rsa, EVP_PKEY *pkey, EVP_PKEY_CTX *ctx, BIO *bio, DH *dh, DSA *dsa, EC_KEY *eck, X509 *x509, unsigned char *buf, int n)
{
    RSA_public_encrypt(n, buf, buf, rsa, RSA_PKCS1_PADDING); // mirasec:expect RSA
    RSA_sign(NID_sha256, buf, 32, buf, NULL, rsa); // mirasec:expect RSA
    EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); // mirasec:expect RSA
    EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // mirasec:expect EC
    EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL); // mirasec:expect DH
    EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL); // mirasec:expect DSA
    EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL); // mirasec:expect Ed448
    EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); // mirasec:expect X25519
    EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL); // mirasec:expect X448
    EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL); // mirasec:expect RSA
    EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL); // mirasec:expect EC
    EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL); // mirasec:expect Ed25519
    EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL); // mirasec:expect X25519,TLS-KEX-CLASSICAL
    EVP_PKEY_set1_RSA(pkey, rsa); // mirasec:expect RSA
    EVP_PKEY_set1_EC_KEY(pkey, eck); // mirasec:expect EC
    EVP_PKEY_keygen(ctx, &pkey); // mirasec:expect PRIVATE-KEY
    EVP_PKEY_derive_init(ctx); // mirasec:expect PRIVATE-KEY
    EVP_PKEY_sign_init(ctx); // mirasec:expect PRIVATE-KEY
    EVP_PKEY_verify_init(ctx); // mirasec:expect PUBLIC-KEY
    EC_GROUP_new_by_curve_name(NID_secp384r1); // mirasec:expect EC,secp384r1
    int c1 = NID_secp521r1; // mirasec:expect secp521r1
    int c2 = NID_secp256k1; // mirasec:expect secp256k1
    int c3 = NID_X25519; // mirasec:expect X25519
    int c4 = NID_ED25519; // mirasec:expect Ed25519
    ECDH_compute_key(buf, 32, NULL, eck, NULL); // mirasec:expect ECDH
    DH_generate_key(dh); // mirasec:expect DH
    DSA_sign(0, buf, 32, buf, NULL, dsa); // mirasec:expect DSA
    PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL); // mirasec:expect RSA
    PEM_read_bio_DHparams(bio, NULL, NULL, NULL); // mirasec:expect DH
    PEM_read_bio_DSAPrivateKey(bio, NULL, NULL, NULL); // mirasec:expect DSA
    PEM_read_bio_ECPrivateKey(bio, NULL, NULL, NULL); // mirasec:expect EC
    PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL); // mirasec:expect PUBLIC-KEY
    X509_sign(x509, pkey, EVP_sha256()); // mirasec:expect X.509
    X25519_keypair(buf, buf); // mirasec:expect X25519
    ED25519_sign(buf, buf, 32, buf); // mirasec:expect Ed25519
    /* OpenSSL 3.x forms */
    EVP_PKEY_generate(ctx, &pkey); // mirasec:expect PRIVATE-KEY
    EVP_PKEY_derive_init_ex(ctx, NULL); // mirasec:expect PRIVATE-KEY
    PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, NULL, NULL); // mirasec:expect PRIVATE-KEY
    PEM_read_bio_PUBKEY_ex(bio, NULL, NULL, NULL, NULL, NULL); // mirasec:expect PUBLIC-KEY
    d2i_PrivateKey_ex(EVP_PKEY_NONE, NULL, NULL, 0, NULL, NULL); // mirasec:expect PRIVATE-KEY
    d2i_PUBKEY_ex(NULL, NULL, 0, NULL, NULL); // mirasec:expect PUBLIC-KEY
    PEM_write_bio_PrivateKey_traditional(bio, pkey, NULL, NULL, 0, NULL, NULL); // mirasec:expect PRIVATE-KEY
    EVP_RSA_gen(3072); // mirasec:expect RSA
    EVP_EC_gen("P-256"); // mirasec:expect EC,TLS-KEX-CLASSICAL
    // RSA_generate_key_ex(rsa, 2048, NULL, NULL);
    /* PEM_read_bio_X509(bio, NULL, NULL, NULL); */
    RSA_free(rsa);
}
