#include <openssl/rsa.h>

void test_keys(RSA *rsa, BIGNUM *e)
{
    RSA_generate_key_ex(rsa, 2048, e, NULL); // mirasec:expect RSA scope=test
}
