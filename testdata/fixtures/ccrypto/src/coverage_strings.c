#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <stdio.h>

/* A crypto API name inside a string literal is text, not a call (skipInStrings). */
void string_literal_guard(RSA **rsa, EVP_PKEY *pkey, EC_KEY *eck)
{
    fprintf(stderr, "RSA_new() failed\n");
    puts("EVP_PKEY_set1_EC_KEY() returned 0");
    *rsa = RSA_new(); // mirasec:expect RSA
    if (!*rsa) { fputs("RSA_generate_key_ex() error: '", stderr); }
    const char q = '"'; EVP_PKEY_set1_EC_KEY(pkey, eck); // mirasec:expect EC
    /* a block comment with a quote " that
       spans lines ends here */ *rsa = RSA_new(); fputs("x", stderr); // mirasec:expect RSA
    fputs("continued \
text", stderr); *rsa = RSA_new(); fprintf(stderr, "%s", "y"); // mirasec:expect RSA
    fputs("continued \
RSA_new() text", stderr);
}
