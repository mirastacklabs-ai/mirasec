#include <openssl/rsa.h>
#include <stdio.h>

static inline void string_literal_guard_h(RSA **rsa)
{
    puts("RSA_new() returned NULL");
    *rsa = RSA_new(); // mirasec:expect RSA
    /* it's a "note
       end */ *rsa = RSA_new(); puts("x"); // mirasec:expect RSA
    const char c = '\''; *rsa = RSA_new(); puts("y"); // mirasec:expect RSA
}
