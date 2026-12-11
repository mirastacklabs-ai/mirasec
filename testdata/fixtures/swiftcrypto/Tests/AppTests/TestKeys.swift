import CryptoKit

func testKeys() {
    let key = P256.Signing.PrivateKey() // mirasec:expect ECDSA scope=test
    let alg = "RS256" // mirasec:expect RS256 scope=test
    _ = (key, alg)
}
