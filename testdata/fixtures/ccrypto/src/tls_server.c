#include <openssl/ssl.h>

/* Context-only file: no group list is configured here. */
SSL_CTX *make_ctx(const char *cert, const char *key, DH *dh)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method()); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
    SSL_CTX_use_certificate_chain_file(ctx, cert); // mirasec:expect X.509
    SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM); // mirasec:expect PRIVATE-KEY
    SSL_CTX_set_tmp_dh(ctx, dh); // mirasec:expect DH
#if defined(SSL_CTX_set_ecdh_auto)
    SSL_CTX_set_ecdh_auto(ctx, 1); // mirasec:expect ECDH
#endif
    return ctx;
}
