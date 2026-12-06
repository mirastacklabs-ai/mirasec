use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, SignatureScheme};

pub fn hybrid(base: CryptoProvider) -> ClientConfig {
    let provider = CryptoProvider {
        kx_groups: vec![X25519MLKEM768, X25519].into(), // mirasec:safe TLS-KEX-HYBRID-MLKEM
        ..base
    };
    ClientConfig::builder(Arc::new(provider))
}

pub fn classical(base: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![SECP256R1, X25519].into(), // mirasec:expect TLS-KEX-CLASSICAL
        ..base
    }
}

pub fn schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::RSA_PSS_SHA256, // mirasec:expect RSA_PSS_SHA256
        SignatureScheme::ML_DSA_65, // mirasec:safe ML_DSA_65
    ]
}

pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid { // mirasec:safe X25519MLKEM768
    name: NamedGroup::X25519MLKEM768,
};

pub static SECP256R1: &dyn SupportedKxGroup = &KxGroup { // mirasec:expect SECP256R1
    name: NamedGroup::secp256r1,
};

// type-only references are not sites
pub fn takes(_s: &dyn SigningKey, _g: &dyn SupportedKxGroup) {}
