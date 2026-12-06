use rustls::crypto::CryptoProvider;
use crate::rustls_kx_refs::DEFAULT_KX_GROUPS;

pub(crate) mod kx;
pub use kx::ALL_KX_GROUPS;

// Lists defined in this repo are reported at their definition: these references
// (through crate:: and through a module declared in this file) are not sites.
pub fn local(base: CryptoProvider) -> Vec<CryptoProvider> {
    vec![
        CryptoProvider { kx_groups: DEFAULT_KX_GROUPS.to_vec(), ..base },
        CryptoProvider { kx_groups: Cow::Borrowed(ALL_KX_GROUPS), ..base },
    ]
}
