use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::DEFAULT_KX_GROUPS;
use rustls_aws_lc_rs::{
    ALL_KX_GROUPS,
};

// Lists imported from a library are reported nowhere in this repo: the
// references are the sites (there is no builder call in this file).
pub fn imported(base: CryptoProvider) -> Vec<CryptoProvider> {
    vec![
        CryptoProvider {
            kx_groups: DEFAULT_KX_GROUPS.to_vec(), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: Cow::Borrowed(ALL_KX_GROUPS), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
    ]
}
