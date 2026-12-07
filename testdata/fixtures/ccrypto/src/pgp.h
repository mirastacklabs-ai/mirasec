#ifndef PGP_H
#define PGP_H
enum my_pub_algo { MY_PUB_RSA_SIGN = 3, MY_PUB_RSA_ENCRYPT = 2 };
int my_rsa_encrypt(const unsigned char *in, int len); // mirasec:expect RSA heuristic
#endif
