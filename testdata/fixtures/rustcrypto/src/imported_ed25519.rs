use ed25519_dalek::{SigningKey, VerifyingKey};

pub fn keys(rng: &mut impl rand_core::CryptoRngCore, bytes: &[u8; 32]) {
    let sk = SigningKey::generate(rng); // mirasec:expect Ed25519
    let vk = VerifyingKey::from_bytes(bytes).unwrap(); // mirasec:expect Ed25519
    let _ = (sk, vk);
}
