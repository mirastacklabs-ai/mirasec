#include <cryptopp/rsa.h>
#include <botan/rsa.h>

void cpp_libs(Botan::RandomNumberGenerator &rng)
{
    CryptoPP::RSA::PrivateKey rsaKey; // mirasec:expect RSA
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer; // mirasec:expect ECDSA
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdhDomain; // mirasec:expect ECDH
    CryptoPP::DH dh; // mirasec:expect DH
    Botan::RSA_PrivateKey botanRsa(rng, 2048); // mirasec:expect RSA
    Botan::ECDSA_PrivateKey botanEc(rng, group); // mirasec:expect ECDSA
    Botan::DH_PrivateKey botanDh(rng, grp); // mirasec:expect DH
    Botan::Ed25519_PrivateKey botanEd(rng); // mirasec:expect Ed25519
}
