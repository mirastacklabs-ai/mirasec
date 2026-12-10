import CryptoKit

func vendoredKey() -> Curve25519.Signing.PublicKey? {
    let key = Curve25519.Signing.PrivateKey() // mirasec:expect Ed25519 scope=vendored
    return key.publicKey
}
