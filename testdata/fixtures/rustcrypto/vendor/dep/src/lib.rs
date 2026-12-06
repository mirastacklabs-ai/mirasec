pub fn vendored(der: &[u8]) {
    let _ = ring::signature::RsaKeyPair::from_pkcs8(der); // mirasec:expect RsaKeyPair scope=vendored
}
