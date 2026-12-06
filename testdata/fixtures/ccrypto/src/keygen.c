#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/ec.h>

/* RSA_generate_key_ex is only mentioned in this comment */
static EVP_PKEY *type_only_helper(EVP_PKEY *key) { return key; }

int make_keys(DH *dh, const unsigned char *msg, size_t len)
{
    RSA *rsa = RSA_new(); // mirasec:expect RSA
    BIGNUM *e = BN_new();
    int bits = RSA_size(rsa);
    RSA_generate_key_ex(rsa, 2048, e, NULL); // mirasec:expect RSA
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // mirasec:expect EC,prime256v1
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); // mirasec:expect Ed25519
    int n1 = NID_X448; // mirasec:expect X448
    int n2 = NID_ED448; // mirasec:expect Ed448
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "DH", NULL); // mirasec:expect DH
    EVP_PKEY_CTX *k2 = EVP_PKEY_CTX_new_from_name(NULL, "DSA", NULL); // mirasec:expect DSA
    EVP_PKEY_CTX *k3 = EVP_PKEY_CTX_new_from_name(NULL, "ED448", NULL); // mirasec:expect Ed448
    EVP_PKEY_CTX *k4 = EVP_PKEY_CTX_new_from_name(NULL, "X448", NULL); // mirasec:expect X448,TLS-KEX-CLASSICAL (known limit: the bare group-name literal rule also fires)
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, NULL); // mirasec:expect PRIVATE-KEY
    fprintf(stderr, "EVP_DigestSignInit failed\n");
    DH_free(dh);
    RSA_free(rsa);
    return bits;
}
