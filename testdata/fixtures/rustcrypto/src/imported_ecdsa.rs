use p256::ecdsa::{SigningKey, VerifyingKey};

pub fn keys(rng: &mut impl rand_core::CryptoRngCore, bytes: &[u8]) {
    let sk = SigningKey::random(rng); // mirasec:expect ECDSA
    let vk = VerifyingKey::from_sec1_bytes(bytes).unwrap(); // mirasec:expect ECDSA
    let _ = (sk, vk);
}
