import Foundation

// JOSE algorithm and curve literals select an algorithm (string literals are sites).
enum Alg: String {
    case rs256 = "RS256" // mirasec:expect RS256
    case ps512 = "PS512" // mirasec:expect PS512
    case es384 = "ES384" // mirasec:expect ES384
    case eddsa = "EdDSA" // mirasec:expect EdDSA
    case oaep = "RSA-OAEP" // mirasec:expect RSA-OAEP
    case hs256 = "HS256"
}

enum Curve: String {
    case p256 = "P-256" // mirasec:expect P-256
    case p521 = "P-521" // mirasec:expect P-521
    case ed25519 = "Ed25519" // mirasec:expect Ed25519
}

func headers() -> [[String: Any]] {
    let list = ["RS256", "RS384"] // mirasec:expect RS256,RS384
    let koblitz = "ES256K" // mirasec:expect ES256K
    let header: [String: Any] = [
        "alg": "ES256", // mirasec:expect ES256
        "typ": "JWT",
    ]
    let jwks = #"{"keys":[{"kty":"EC","crv":"P-384","alg":"ES512"}]}"# // mirasec:expect P-384,ES512
    let jwk = #"{"kty": "RSA", "alg": "HS256"}"#
    _ = (list, koblitz, jwks, jwk)
    return [header]
}

// Negatives: other families, case variants, near misses and vocabulary-only kty values.
let hmac = "HS512"
let lower = "es256"
let near = "RS2560"
let kty = ["RSA", "EC", "OKP", "oct"]
// "RS256" in a comment is not a site
