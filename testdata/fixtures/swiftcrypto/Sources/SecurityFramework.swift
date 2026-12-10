import Foundation
import Security

// Security framework: the key-type constants and algorithm selectors are sites.
func securityKeys(data: Data, der: Data, pub: SecKey) {
    let rsaAttrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // mirasec:expect RSA
        kSecAttrKeySizeInBits as String: 2048,
    ]
    let ecAttrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom] // mirasec:expect EC
    var error: Unmanaged<CFError>?
    let priv = SecKeyCreateRandomKey(rsaAttrs as CFDictionary, &error) // the key-type constant above is the site, the call alone is not
    _ = SecKeyCreateSignature(priv!, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, &error) // mirasec:expect RSA
    _ = SecKeyCreateSignature(priv!, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) // mirasec:expect ECDSA
    _ = SecKeyVerifySignature(pub, .rsaSignatureDigestPSSSHA384, data as CFData, data as CFData, &error) // mirasec:expect RSA
    _ = SecKeyCreateEncryptedData(pub, .rsaEncryptionOAEPSHA256, data as CFData, &error) // mirasec:expect RSA
    _ = SecKeyCopyKeyExchangeResult(priv!, .ecdhKeyExchangeStandard, pub, [:] as CFDictionary, &error) // mirasec:expect ECDH
    _ = SecCertificateCreateWithData(nil, der as CFData) // mirasec:expect X.509
    _ = (ecAttrs)
}

// Negatives: a size attribute, a plain comment and a lowercase name that is not the constant.
func securityNegatives() {
    // kSecAttrKeyTypeRSA in a comment is not a site
    let size = kSecAttrKeySizeInBits
    let note = "rsaSignature selection is documented elsewhere"
    _ = (size, note)
}
