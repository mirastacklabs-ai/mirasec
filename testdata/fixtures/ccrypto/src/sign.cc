#include <memory>
#include <openssl/pem.h>
#include <openssl/ecdsa.h>

// PEM_read_bio_X509 appears in this comment only
struct Del { void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); } };

bool verify_and_sign(BIO *bio, EC_KEY *ec, const unsigned char *dgst, int n)
{
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr); // mirasec:expect X.509
    std::unique_ptr<EVP_PKEY, Del> key(PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr)); // mirasec:expect PRIVATE-KEY
    ECDSA_SIG *sig = ECDSA_do_sign(dgst, n, ec); // mirasec:expect ECDSA
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    return EVP_DigestVerifyInit(md, nullptr, EVP_sha256(), nullptr, key.get()) == 1; // mirasec:expect PUBLIC-KEY
}
