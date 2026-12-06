use ring::signature::{self, Ed25519KeyPair, RsaKeyPair};
use ring::{agreement, rand};

/// Loads keys. The docs mention &signature::RSA_PKCS1_SHA256 but this is a comment.
pub fn load(der: &[u8], rng: &rand::SystemRandom) {
    let rsa = RsaKeyPair::from_pkcs8(der).unwrap(); // mirasec:expect RsaKeyPair
    let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING; // mirasec:expect ECDSA_P256_SHA256_ASN1_SIGNING
    let ed = Ed25519KeyPair::from_pkcs8(der).unwrap(); // mirasec:expect Ed25519KeyPair
    let verify = &signature::RSA_PKCS1_2048_8192_SHA256; // mirasec:expect RSA_PKCS1_2048_8192_SHA256
    let ours = agreement::EphemeralPrivateKey::generate(&agreement::X25519, rng).unwrap(); // mirasec:expect X25519
    // a PQC hybrid group named like X25519 must not be reported as X25519
    let hybrid = agreement::EphemeralPrivateKey::generate(&agreement::X25519MLKEM768, rng);
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519MLKEM768, der);
    let _ = (rsa, alg, ed, verify, ours, hybrid, peer);
}

// type-only references are not sites
pub fn takes(_key: &RsaKeyPair, _alg: &'static agreement::Algorithm) {}
