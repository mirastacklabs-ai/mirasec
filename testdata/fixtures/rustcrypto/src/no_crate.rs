// A custom type that happens to be called SigningKey, with no RustCrypto crate in the file.
pub struct SigningKey;

impl SigningKey {
    pub fn random() -> Self {
        SigningKey
    }
}

pub fn make() -> SigningKey {
    SigningKey::random()
}
