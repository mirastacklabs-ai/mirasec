#include "pgp.h"

int my_rsa_encrypt(const unsigned char *in, int len) // mirasec:expect RSA heuristic
{
    return len;
}

int pick(int algo)
{
    switch (algo) {
    case MY_PUB_RSA_SIGN: // mirasec:expect RSA heuristic
        return 1;
    default:
        return 0;
    }
}
