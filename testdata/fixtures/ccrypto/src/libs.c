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
    return strcmp(kty, "RSA") == 0; // mirasec:expect RSA
}
