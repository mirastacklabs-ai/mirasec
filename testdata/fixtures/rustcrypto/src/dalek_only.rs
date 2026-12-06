use ed25519_dalek::SigningKey;

// Mentions of other curves in text must not select the ECDSA pack: secp256r1, p256, k256.
const NOTE: &str = "not secp256k1 and not p256";

pub fn key(rng: &mut impl rand_core::CryptoRngCore) -> SigningKey {
    SigningKey::generate(rng) // mirasec:expect Ed25519
}
