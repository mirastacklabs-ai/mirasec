#include <cryptopp/rsa.h>
#include <botan/rsa.h>

void cpp_params(const CryptoPP::RSA::PublicKey &pub, Botan::RSA_PrivateKey &priv, const CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PublicKey *ec);

CryptoPP::RSA::PrivateKey load_key(const std::string &path);
Botan::RSA_PrivateKey load_botan(const std::string &path) const;

void cpp_libs(Botan::RandomNumberGenerator &rng)
{
    /* declarations without construction arguments are not sites */
    CryptoPP::RSA::PrivateKey declOnly;
    CryptoPP::DH declDh;
    Botan::RSA_PrivateKey *declPtr = nullptr;
    CryptoPP::InvertibleRSAFunction params; // mirasec:expect RSA
    params.GenerateRandomWithKeySize(prng, 3072);
    CryptoPP::RSA::PrivateKey rsaKey(params); // mirasec:expect RSA
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer(key); // mirasec:expect ECDSA
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdhDomain(curve); // mirasec:expect ECDH
    CryptoPP::DH dh(p, q, g); // mirasec:expect DH
    CryptoPP::ed25519Signer edSigner(privKey); // mirasec:expect Ed25519
    CryptoPP::x25519 xKex(prng); // mirasec:expect X25519
    CryptoPP::RSA::PrivateKey rsaGen; // mirasec:expect RSA
    rsaGen.GenerateRandomWithKeySize(prng, 3072);
    auto botanMake = std::make_unique<Botan::ECDSA_PrivateKey>(rng, group); // mirasec:expect ECDSA
    Botan::RSA_PrivateKey botanRsa(rng, 2048); // mirasec:expect RSA
    Botan::ECDSA_PrivateKey botanEc(rng, group); // mirasec:expect ECDSA
    Botan::ECDH_PrivateKey botanEcdh(rng, group); // mirasec:expect ECDH
    Botan::DH_PrivateKey botanDh(rng, grp); // mirasec:expect DH
    Botan::Ed25519_PrivateKey botanEd(rng); // mirasec:expect Ed25519
    Botan::X25519_PrivateKey botanX(rng); // mirasec:expect X25519
}
