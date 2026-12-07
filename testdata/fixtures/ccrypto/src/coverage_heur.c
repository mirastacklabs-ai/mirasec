#include "pgp.h"

void heuristic_coverage(unsigned char *buf, void *k, int e)
{
    pgp_elgamal_encrypt(buf, 32); // mirasec:expect ElGamal heuristic
    pgp_dsa_sign(buf, 32); // mirasec:expect DSA heuristic
    dsa_sign(buf, 32); // mirasec:expect DSA heuristic
    my_ecdsa_sign(buf, 32); // mirasec:expect ECDSA heuristic
    my_ecdh_derive(buf, 32); // mirasec:expect ECDH heuristic
    EcdsaVerify(buf, 32); // mirasec:expect ECDSA heuristic
    EcdhDerive(buf, 32); // mirasec:expect ECDH heuristic
    ElGamalEncrypt(buf, 32); // mirasec:expect ElGamal heuristic
    /* lifecycle and size getters are not sites */
    my_rsa_key_free(k);
    my_rsa_key_size(k);
    RsaKeyInit(k);
    my_ecdsa_key_clear(k);
    ElGamalKeyDestroy(k);
    switch (e) {
    case PGP_PUB_ELG_ENCRYPT: // mirasec:expect ElGamal heuristic
        break;
    case PGP_PUB_DSA: // mirasec:expect DSA heuristic
        break;
    case TLS_SIG_ECDSA_SHA256: // mirasec:expect ECDSA heuristic
        break;
    case TLS_SIG_ED25519: // mirasec:expect Ed25519 heuristic
        break;
    case TLS_SIG_EDDSA: // mirasec:expect EdDSA heuristic
        break;
    /* reason codes are not algorithm constants */
    case PEM_R_RSA_NOT_SUPPORTED:
        break;
    case ERR_R_RSA_FAILED:
        break;
    }
    if (e == PGP_RSA_ERR) return;
}
