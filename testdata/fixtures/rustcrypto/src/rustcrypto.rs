use p256::ecdsa::SigningKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};

pub fn keys(rng: &mut impl rand_core::CryptoRngCore) {
    let key = RsaPrivateKey::new(rng, 2048).unwrap(); // mirasec:expect RsaPrivateKey
    let scheme = Pkcs1v15Sign::new::<sha2::Sha256>(); // mirasec:expect Pkcs1v15Sign
    let sk = p256::ecdsa::SigningKey::random(rng); // mirasec:expect ECDSA
    let eph = p256::ecdh::EphemeralSecret::random(rng); // mirasec:expect ECDH
    let xs = x25519_dalek::EphemeralSecret::random_from_rng(rng); // mirasec:expect X25519
    let ed = ed25519_dalek::SigningKey::generate(rng); // mirasec:expect Ed25519
    let _ = (key, scheme, sk, eph, xs, ed);
}

pub fn takes(_k: &SigningKey) {}
