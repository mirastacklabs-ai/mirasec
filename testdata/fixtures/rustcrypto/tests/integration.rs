use ring::signature::RsaKeyPair;

#[test]
fn loads_rsa() {
    let _ = RsaKeyPair::from_der(&[0u8; 4]); // mirasec:expect RsaKeyPair scope=test
}
