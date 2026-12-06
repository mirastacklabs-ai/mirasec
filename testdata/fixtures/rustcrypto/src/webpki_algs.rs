use rustls::crypto::CryptoProvider;

pub static ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::RSA_PKCS1_2048_8192_SHA256, // mirasec:expect RSA_PKCS1_2048_8192_SHA256
    webpki::aws_lc_rs::ECDSA_P256_SHA256, // mirasec:expect ECDSA_P256_SHA256
    webpki::ring::ED25519, // mirasec:expect ED25519
];

// webpki::ring::RSA_PKCS1_2048_8192_SHA256 in a comment

pub fn dynamic(base: CryptoProvider, groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    CryptoProvider {
        kx_groups: pick_groups(groups), // mirasec:expect TLS-KEX-CONFIGURABLE
        ..base
    }
}

pub struct Holder {
    pub kx_groups: Vec<&'static dyn SupportedKxGroup>,
}

pub fn named(base: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        kx_groups: Cow::Borrowed(DEFAULT_KX_GROUPS),
        ..base
    }
}
