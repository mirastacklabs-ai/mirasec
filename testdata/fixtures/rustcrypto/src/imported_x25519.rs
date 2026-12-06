use x25519_dalek::EphemeralSecret;

pub fn exchange(rng: impl rand_core::CryptoRng + rand_core::RngCore) {
    let secret = EphemeralSecret::random_from_rng(rng); // mirasec:expect X25519
    let _ = secret;
}
