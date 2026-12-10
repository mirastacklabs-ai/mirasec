#include <openssl/evp.h>
#include <openssl/sm2.h>

/* SM2 (Chinese national ECC standard): OpenSSL, GmSSL and Tongsuo spellings. */
void sm2_coverage(EVP_PKEY *pkey, EVP_PKEY_CTX *ctx, unsigned char *buf, int n)
{
    EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, NULL); // mirasec:expect SM2
    EVP_PKEY_set_alias_type(pkey, EVP_PKEY_SM2); // mirasec:expect SM2
    int nid = NID_sm2; // mirasec:expect SM2
    EVP_PKEY_CTX_new_from_name(NULL, "SM2", NULL); // mirasec:expect SM2
    SM2_sign(buf, n, buf, NULL, NULL); // mirasec:expect SM2
    SM2_verify(buf, n, buf, n, NULL); // mirasec:expect SM2
    SM2_encrypt(NULL, buf, n, buf, NULL); // mirasec:expect SM2
    SM2_decrypt(NULL, buf, n, buf, NULL); // mirasec:expect SM2
    sm2_sign(NULL, buf, buf, NULL); // mirasec:expect SM2
    sm2_verify(NULL, buf, buf, n, NULL); // mirasec:expect SM2
    sm2_key_generate(NULL); // mirasec:expect SM2
    sm2_encrypt(NULL, buf, n, buf, NULL); // mirasec:expect SM2
    SM2_KEY gmkey; // mirasec:expect SM2 heuristic
    int ok = SM2_compute_message_digest(NULL, NULL, buf, n, NULL, NULL); // mirasec:expect SM2
    /* negatives: lifecycle and sizes are not sites */
    EVP_PKEY_free(pkey);
    int sz = SM2_ciphertext_size(NULL, NULL, n);
    int m = SM3_DIGEST_LENGTH;
}
