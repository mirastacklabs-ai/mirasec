#include <openssl/x509.h>

X509 *vend_load(const unsigned char **p, long n)
{
    return d2i_X509(NULL, p, n); // mirasec:expect X.509 scope=vendored
}
