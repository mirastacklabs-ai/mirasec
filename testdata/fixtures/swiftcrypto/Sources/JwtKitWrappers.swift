import JWTKit
import X509

// Wrappers named after the algorithm (vapor/jwt-kit style) are heuristic sites.
func wrappers(pem: String, certPEM: String, der: [UInt8], roots: [Certificate]) async throws {
    let keys = JWTKeyCollection()
    let rsa = try Insecure.RSA.PrivateKey(pem: pem) // mirasec:expect RSA heuristic
    let rsaPub = try Insecure.RSA.PublicKey(pem: pem) // mirasec:expect RSA heuristic
    let signer = RSASigner(key: rsaPub, algorithm: .sha256, name: "x", padding: .PSS) // mirasec:expect RSA heuristic
    let ec = try ES256PublicKey(pem: pem) // mirasec:expect ECDSA heuristic
    let ecPriv = ES384PrivateKey() // mirasec:expect ECDSA heuristic
    let ecSigner = ECDSASigner(key: ec) // mirasec:expect ECDSA heuristic
    let both = try ECDSASigner(key: ES256PublicKey(pem: pem)) // mirasec:expect ECDSA heuristic
    let ed = try EdDSA.PrivateKey() // mirasec:expect EdDSA heuristic
    let edSigner = EdDSASigner(key: ed) // mirasec:expect EdDSA heuristic
    await keys.add(ecdsa: ec) // mirasec:expect ECDSA heuristic
    await keys.add(eddsa: ed) // mirasec:expect EdDSA heuristic
    await keys.add(rsa: rsa, digestAlgorithm: .sha256) // mirasec:expect RSA heuristic
    await keys.add(pss: rsa, digestAlgorithm: .sha512) // mirasec:expect RSA-PSS heuristic
    await keys.add(hmac: "secret", digestAlgorithm: .sha256)
    _ = (signer, ecPriv, ecSigner, edSigner)

    // X.509 certificate and trust-store loads.
    let leaf = try Certificate(pemEncoded: certPEM) // mirasec:expect X.509
    let other = try X509.Certificate(derEncoded: der) // mirasec:expect X.509
    let store = X509.CertificateStore(roots) // mirasec:expect X.509
    _ = (leaf, other, store)
}

// Negatives: declarations, stored properties, casts, labels and type-only references.
struct RSASigner: JWTAlgorithm {
    let publicKey: Insecure.RSA.PublicKey
    let privateKey: Insecure.RSA.PrivateKey?
    private let trustedStore: X509.CertificateStore
}

struct ECDSASigner<Key: ECDSAKey>: JWTAlgorithm {}

extension JWTKeyCollection {
    func add(rsa key: some RSAKey, digestAlgorithm: DigestAlgorithm) -> Self { self }
    func choose(_ key: any EdDSAKey) {
        switch key {
        case let key as EdDSA.PrivateKey: _ = key
        case let key as EdDSA.PublicKey: _ = key
        default: break
        }
    }
    init?(_ key: X509.Certificate.PublicKey) { return nil }
}

typealias ES512PublicKey = ECDSA.PublicKey<P521>
