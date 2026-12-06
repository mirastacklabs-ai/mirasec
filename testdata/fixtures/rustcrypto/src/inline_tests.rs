use rustls::SignatureScheme;

pub fn shipped() -> usize {
    SignatureScheme::ED25519.to_array_len() // mirasec:expect ED25519
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_in_test_module() {
        let _s = SignatureScheme::ECDSA_NISTP256_SHA256; // mirasec:expect ECDSA_NISTP256_SHA256 scope=test
    }
}
