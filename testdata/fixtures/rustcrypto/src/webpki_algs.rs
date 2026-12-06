use rustls::crypto::CryptoProvider;
use webpki::ring::RSA_PKCS1_2048_8192_SHA384;
use webpki::aws_lc_rs::ECDSA_P384_SHA384;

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

pub fn forms(base: CryptoProvider) -> Vec<CryptoProvider> {
    vec![
        CryptoProvider { kx_groups: DEFAULT_KX_GROUPS.to_vec(), ..base },
        CryptoProvider { kx_groups: &ALL_KX_GROUPS, ..base },
        CryptoProvider { kx_groups: Cow::Borrowed(crate::DEFAULT_KX_GROUPS), ..base },
        CryptoProvider {
            kx_groups: MY_GROUPS, // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: Cow::Borrowed(MY_GROUPS), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: &self.groups[..], // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: provider.kx_groups.iter().cloned().collect(), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
    ]
}

pub struct Partial {
    kx_groups: usize,
}

pub fn pattern(p: CryptoProvider) {
    let CryptoProvider { kx_groups: _, .. } = p;
}
