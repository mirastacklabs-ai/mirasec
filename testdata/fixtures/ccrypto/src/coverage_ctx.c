#include <openssl/ssl.h>

SSL_CTX *make_ctx_ex(SSL_CTX *ctx, X509 *x, EVP_PKEY *k)
{
    SSL_CTX *c = SSL_CTX_new_ex(NULL, NULL, TLS_method()); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
    SSL_CTX_use_cert_and_key(ctx, x, k, NULL, 1); // mirasec:expect PRIVATE-KEY
    return c;
}
