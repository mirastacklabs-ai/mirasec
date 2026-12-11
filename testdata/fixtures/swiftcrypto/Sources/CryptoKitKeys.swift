import CryptoKit
import Crypto
import _CryptoExtras

// Constructors of public-key types from CryptoKit and swift-crypto are sites.
func classicalKeys(raw: Data, n: Data, e: Data) throws {
    let signing = P256.Signing.PrivateKey() // mirasec:expect ECDSA
    let verifying = try P384.Signing.PublicKey(rawRepresentation: raw) // mirasec:expect ECDSA
    let agreement = P521.KeyAgreement.PrivateKey() // mirasec:expect ECDH
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: raw) // mirasec:expect ECDH
    let edKey = Curve25519.Signing.PrivateKey() // mirasec:expect Ed25519
    let edPub = try Curve25519.Signing.PublicKey(rawRepresentation: raw) // mirasec:expect Ed25519
    let xKey = Curve25519.KeyAgreement.PrivateKey() // mirasec:expect X25519
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: raw) // mirasec:expect ECDSA
    let enclave = try SecureEnclave.P256.Signing.PrivateKey() // mirasec:expect ECDSA
    let rsa = try _RSA.Signing.PrivateKey(keySize: .bits2048) // mirasec:expect RSA
    let rsaPub = try _RSA.Signing.PublicKey(n: n, e: e) // mirasec:expect RSA
    let rsaNum = try _RSA.Signing.PrivateKey._createFromNumbers(n: n, e: e, d: n) // mirasec:expect RSA
    let rsaEnc = try _RSA.Encryption.PrivateKey(keySize: .bits3072) // mirasec:expect RSA
    _ = (signing, verifying, agreement, peer, edKey, edPub, xKey, signature, enclave, rsa, rsaPub, rsaNum, rsaEnc)
}

// Negatives: type-only references, conformances, aliases and comments are not sites.
typealias SigningKey = P256.Signing.PrivateKey
extension P256.Signing.PublicKey: Hashable {}
extension Curve25519.Signing.PrivateKey: Sendable {}

struct Holder {
    let backing: Curve25519.Signing.PublicKey
    var priv: P384.Signing.PrivateKey?
    var rsa: _RSA.Signing.PublicKey?
}

func accept(_ key: P256.Signing.PublicKey, other: _RSA.Signing.PrivateKey) -> P521.Signing.PublicKey? {
    // P256.Signing.PrivateKey() in a comment is not a site
    /// Curve25519.Signing.PrivateKey() in a doc comment is not a site
    return nil
}
