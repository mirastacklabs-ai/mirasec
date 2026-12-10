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
    /* lifecycle word first, and allocation/length tails, are not sites */
    free_rsa_key(k);
    FreeRsaKey(k);
    InitRsaKey(k);
    destroy_ec_key(k);
    destroy_ecdsa_key(k);
    DestroyEcdsaKey(k);
    wc_FreeRsaKey(k);
    rsa_key_new(k);
    rsa_key_length(k);
    rsa_key_alloc(k);
    my_rsa_key_new(k);
    my_rsa_key_length(k);
    my_ecdsa_key_alloc(k);
    RsaKeyNew(k);
    RsaKeyLength(k);
    RsaKeyAlloc(k);
    /* a lifecycle word that is only a prefix of another word stays a site */
    initial_rsa_sign(buf, 32); // mirasec:expect RSA heuristic
    freedom_ecdsa_verify(buf, 32); // mirasec:expect ECDSA heuristic
    InitialRsaSign(buf, 32); // mirasec:expect RSA heuristic
    FreedomEcdsaVerify(buf, 32); // mirasec:expect ECDSA heuristic
    /* error-library codes are not algorithm selections */
    if (ERR_GET_LIB(e) == ERR_LIB_RSA) return;
    if (ERR_GET_LIB(e) != ERR_LIB_EC) return;
    if (ERR_GET_LIB(e) == ERR_LIB_DSA) return;
    if (ERR_GET_LIB(e) == ERR_LIB_DH) return;
    if (ERR_GET_LIB(e) == ERR_LIB_ECDSA) return;
    if (e == PGP_PUB_RSA_SIGN) return; // mirasec:expect RSA heuristic
    /* round 2: a lifecycle word first is not a site only when a lifecycle noun is all that follows the algorithm */
    destroy_ecdsa_params(k);
    free_ecdsa_params(k);
    DestroyEcdsaParams(k);
    rsa_params_new(k);
    init_rsa_sign(buf, 32); // mirasec:expect RSA heuristic
    reset_rsa_keygen(buf, 32); // mirasec:expect RSA heuristic
    clear_rsa_verify_ctx(buf, 32); // mirasec:expect RSA heuristic
    InitRsaSign(buf, 32); // mirasec:expect RSA heuristic
    DestroyEcdsaVerify(buf, 32); // mirasec:expect ECDSA heuristic
    /* new, alloc and length are rejected only right after a noun, never after a verb */
    rsa_keygen_new(buf, 32); // mirasec:expect RSA heuristic
    ecdsa_sign_new(buf, 32); // mirasec:expect ECDSA heuristic
    rsa_generate_new(buf, 32); // mirasec:expect RSA heuristic
    rsa_sign_length(buf, 32); // mirasec:expect RSA heuristic
    my_ecdsa_verify_alloc(buf, 32); // mirasec:expect ECDSA heuristic
    RsaSignNew(buf, 32); // mirasec:expect RSA heuristic
    EcdsaVerifyLength(buf, 32); // mirasec:expect ECDSA heuristic
    /* round 3: the rejection is anchored directly after the noun, not suffix-based */
    my_rsa_key_generate_new(buf, 32); // mirasec:expect RSA heuristic
    x_rsa_key_sign_alloc(buf, 32); // mirasec:expect RSA heuristic
    rsa_params_gen_new(buf, 32); // mirasec:expect RSA heuristic
    RsaKeyGenNew(buf, 32); // mirasec:expect RSA heuristic
    rsa_keys_new(k);
    rsa_param_new(k);
    my_rsa_keys_alloc(k);
    my_rsa_params_length(k);
    RsaParamsNew(k);
}
