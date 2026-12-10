#include <openssl/rsa.h>
#include <iostream>

// skipInStrings in C++: text is not a call, a call after a closing quote is.
void string_literal_guard_cpp(RSA **rsa)
{
    std::cerr << "RSA_new() failed" << std::endl;
    int n = 1'000'000; *rsa = RSA_new(); // mirasec:expect RSA
    const char *t = R"(
multi-line raw string
)"; *rsa = RSA_new(); // mirasec:expect RSA
    const char *u = R"x(
*rsa = RSA_new(); inside a raw string
)" still raw
)x"; *rsa = RSA_new(); std::cerr << "y"; // mirasec:expect RSA
    const char *v = u8R"d(RSA_new())d"; std::cerr << u8"RSA_new()" << v << u;
}
