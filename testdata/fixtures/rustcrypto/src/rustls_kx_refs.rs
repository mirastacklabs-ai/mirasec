use std::borrow::Cow;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};

// An in-repo list definition is the site; references to it by a bare name or a
// crate::/self::/super:: path are not a second one.
pub static ALL_KX_GROUPS: [&dyn SupportedKxGroup; 2] = [X25519, SECP256R1]; // mirasec:expect TLS-KEX-CLASSICAL
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[X25519MLKEM768, X25519]; // mirasec:safe TLS-KEX-HYBRID-MLKEM

pub fn in_repo(base: CryptoProvider) -> Vec<CryptoProvider> {
    vec![
        CryptoProvider { kx_groups: ALL_KX_GROUPS.to_vec().into(), ..base },
        CryptoProvider { kx_groups: Cow::Borrowed(self::DEFAULT_KX_GROUPS), ..base },
        CryptoProvider { kx_groups: Cow::Borrowed(super::kx::DEFAULT_KX_GROUPS), ..base },
        CryptoProvider {
            tls12_cipher_suites: base.tls12_cipher_suites.clone(),
            kx_groups: Cow::Borrowed(DEFAULT_KX_GROUPS)
        },
    ]
}

// A list owned by another crate is not reported anywhere in this repo: the
// reference is the only site.
pub fn external(base: CryptoProvider) -> Vec<CryptoProvider> {
    vec![
        CryptoProvider {
            kx_groups: rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: Cow::Borrowed(rustls_aws_lc_rs::ALL_KX_GROUPS), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
        CryptoProvider {
            kx_groups: Cow::Borrowed(provider::DEFAULT_KX_GROUPS), // mirasec:expect TLS-KEX-CONFIGURABLE
            ..base
        },
    ]
}

// A trailing comment never decides the outcome.
pub fn commented(base: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: base.tls12_cipher_suites.clone(),
        kx_groups: pick_groups(&base) // X25519MLKEM768 first  mirasec:expect TLS-KEX-CONFIGURABLE
    }
}

pub fn commented_list(base: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![ // mirasec:expect TLS-KEX-CLASSICAL
            X25519, // MLKEM768 later
            SECP256R1,
        ],
        ..base
    }
}

// Shorthand field init and assignment are sites; a destructuring pattern is not.
pub fn shorthand(base: CryptoProvider, kx_groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    CryptoProvider { kx_groups, ..base } // mirasec:expect TLS-KEX-CONFIGURABLE
}

pub fn shorthand_last(base: CryptoProvider, kx_groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    let tls12_cipher_suites = base.tls12_cipher_suites.clone();
    CryptoProvider {
        tls12_cipher_suites,
        kx_groups // mirasec:expect TLS-KEX-CONFIGURABLE
    }
}

pub fn assign(mut provider: CryptoProvider, groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    provider.kx_groups = groups.into(); // mirasec:expect TLS-KEX-CONFIGURABLE
    provider.kx_groups = vec![X25519MLKEM768].into(); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    if provider.kx_groups == other.kx_groups {}
    provider
}

pub fn destructure(p: &CryptoProvider) -> usize {
    let CryptoProvider {
        tls12_cipher_suites,
        kx_groups,
        ..
    } = p;
    match p {
        CryptoProvider { kx_groups, .. } => kx_groups.len(),
    }
}

// Field declarations are types, not group lists.
pub struct Declared {
    kx_groups: GroupList,
}

pub struct Borrowed {
    pub kx_groups: &'static [&'static dyn SupportedKxGroup],
}

// Destructuring in if-let / for, use lists and field type declarations are not sites.
use rustls::crypto::{CryptoProvider, kx_groups};

pub fn destructure_more(x: Option<CryptoProvider>, it: Vec<CryptoProvider>, p: CryptoProvider) {
    if let Some(CryptoProvider { kx_groups, .. }) = x {}
    for CryptoProvider { kx_groups, .. } in it {}
    let CryptoProvider { kx_groups, .. } = p;
}

pub struct TypeDecls {
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    kx_groups: T,
    kx_groups: alloc::vec::Vec<G>,
}

pub fn constructions(base: CryptoProvider, kx_groups: Vec<G>) {
    let a = CryptoProvider { kx_groups, ..base }; // mirasec:expect TLS-KEX-CONFIGURABLE
    let b = CryptoProvider { kx_groups: vec![X25519], ..base }; // mirasec:expect TLS-KEX-CLASSICAL
    let c = CryptoProvider { kx_groups: my_groups(), ..base }; // mirasec:expect TLS-KEX-CONFIGURABLE
}

// Round 2: turbofish values, deeper nesting, several fields on a line, more patterns.
pub fn round2(base: CryptoProvider, g: Vec<G>, tls12_cipher_suites: Vec<S>, kx_groups: Vec<G>, x: u8) {
    let a = CryptoProvider { kx_groups: g.into_iter().collect::<Vec<_>>(), ..base }; // mirasec:expect TLS-KEX-CONFIGURABLE
    let b = CryptoProvider { kx_groups: Vec::<_>::new(), ..base }; // mirasec:expect TLS-KEX-CONFIGURABLE
    let c = CryptoProvider { kx_groups: Vec::from(&[X25519MLKEM768, X25519]), ..base }; // mirasec:safe TLS-KEX-HYBRID-MLKEM
    let d = CryptoProvider {
        kx_groups, // mirasec:expect TLS-KEX-CONFIGURABLE
        cipher: f(g(x)),
        ..base
    };
    let e = CryptoProvider {
        kx_groups, // mirasec:expect TLS-KEX-CONFIGURABLE
        hook: Arc::new(|x| { if x { f(x) } else { 0 } }),
        ..base
    };
    let f = CryptoProvider {
        tls12_cipher_suites, kx_groups, // mirasec:expect TLS-KEX-CONFIGURABLE
        ..base
    };
    let _ = match p { CryptoProvider { kx_groups, .. } if kx_groups.is_empty() => 0, _ => 1 };
    let _ = matches!(p, CryptoProvider { kx_groups, .. });
    let (m, CryptoProvider { kx_groups, .. }) = pair;
    let w = Outer { inner: CryptoProvider { kx_groups, .. }, x };
    if let Some(CryptoProvider { kx_groups, .. }) = opt {}
}

// Known residuals (not matched by design, not markers): fn new(kx_groups: &[&dyn SupportedKxGroup]),
// kx_groups: crate::groups::GroupList, kx_groups: usize and kx_groups: K read like values.

// Round 3: a trailing comment ending in a period before the closing brace.
pub fn round3(base: CryptoProvider, kx_groups: Vec<G>) {
    let a = CryptoProvider {
        kx_groups, // mirasec:expect TLS-KEX-CONFIGURABLE hybrid first.
    };
    let b = CryptoProvider { kx_groups, ..base // mirasec:expect TLS-KEX-CONFIGURABLE inherit the rest.
    };
    let c = CryptoProvider { kx_groups, ..base /* mirasec:expect TLS-KEX-CONFIGURABLE inherit. */
    };
}
