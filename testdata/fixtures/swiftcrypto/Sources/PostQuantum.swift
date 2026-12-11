import CryptoKit

// CryptoKit post-quantum types are PQC-ready, never vulnerable.
@available(macOS 26, iOS 26, *)
func postQuantum(seed: Data, raw: Data) throws {
    let kem = try MLKEM768.PrivateKey() // mirasec:safe MLKEM768
    let kemLarge = try MLKEM1024.PrivateKey() // mirasec:safe MLKEM1024
    let hybrid = try XWingMLKEM768X25519.PrivateKey() // mirasec:safe X25519MLKEM768
    let sig = try MLDSA65.PrivateKey() // mirasec:safe ML-DSA-65
    let sigPub = try MLDSA87.PublicKey(rawRepresentation: raw) // mirasec:safe ML-DSA-87
    let small = try MLDSA44.PrivateKey(seedRepresentation: seed) // mirasec:safe ML-DSA-44
    let wrapped = try MLDSA87PrivateKey(seedRepresentation: seed) // mirasec:safe ML-DSA-87
    let name = "ML-DSA-65" // mirasec:safe ML-DSA-65
    let kemName = "ML-KEM-768" // mirasec:safe ML-KEM-768
    _ = (kem, kemLarge, hybrid, sig, sigPub, small, wrapped, name, kemName)
}

// Negatives: type-only references to PQ types.
typealias PQKey = MLDSA65.PublicKey
extension MLDSA87.PrivateKey: Sendable {}
