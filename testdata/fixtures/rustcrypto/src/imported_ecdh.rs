use p256::ecdh::EphemeralSecret;

pub fn exchange(rng: &mut impl rand_core::CryptoRngCore) {
    let secret = EphemeralSecret::random(rng); // mirasec:expect ECDH
    let _ = secret;
}
