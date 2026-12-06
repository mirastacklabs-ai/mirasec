package cbom

import (
	"fmt"
	"regexp"
	"strings"
)

// cryptoFunctions values used here are all members of the CycloneDX 1.6
// cryptoFunctions enum (generate, keygen, encrypt, decrypt, digest, tag,
// keyderive, sign, verify, encapsulate, decapsulate, other, unknown).
var (
	fnsSymmetric = []string{"encrypt", "decrypt"}
	fnsSignature = []string{"keygen", "sign", "verify"}
	fnsKeyAgree  = []string{"keygen", "keyderive"}
	fnsKEM       = []string{"keygen", "encapsulate", "decapsulate"}
)

var (
	reAESBits = regexp.MustCompile(`(128|192|256)`)
	reSHABits = regexp.MustCompile(`(224|256|384|512)`)
	oidSHA2   = map[string]string{"224": "2.16.840.1.101.3.4.2.4", "256": "2.16.840.1.101.3.4.2.1", "384": "2.16.840.1.101.3.4.2.2", "512": "2.16.840.1.101.3.4.2.3"}
	oidSHA3   = map[string]string{"224": "2.16.840.1.101.3.4.2.7", "256": "2.16.840.1.101.3.4.2.8", "384": "2.16.840.1.101.3.4.2.9", "512": "2.16.840.1.101.3.4.2.10"}
	// signature-with-hash OIDs by lowercased, separator-free name
	oidSigWith = map[string]string{
		"sha1withrsa": "1.2.840.113549.1.1.5", "sha224withrsa": "1.2.840.113549.1.1.14", "sha256withrsa": "1.2.840.113549.1.1.11",
		"sha384withrsa": "1.2.840.113549.1.1.12", "sha512withrsa": "1.2.840.113549.1.1.13",
		"sha1withecdsa": "1.2.840.10045.4.1", "sha224withecdsa": "1.2.840.10045.4.3.1", "sha256withecdsa": "1.2.840.10045.4.3.2",
		"sha384withecdsa": "1.2.840.10045.4.3.3", "sha512withecdsa": "1.2.840.10045.4.3.4",
	}
	reJOSE     = regexp.MustCompile(`^(rs|ps|es)(256|384|512)k?$`)
	fnsDRBG    = []string{"generate"}
	oidHMACSHA = map[string]string{"1": "1.2.840.113549.2.7", "224": "1.2.840.113549.2.8", "256": "1.2.840.113549.2.9", "384": "1.2.840.113549.2.10", "512": "1.2.840.113549.2.11"}
	// AES OIDs by mode then key size
	oidAES = map[string]map[string]string{
		"ecb": {"128": "2.16.840.1.101.3.4.1.1", "192": "2.16.840.1.101.3.4.1.21", "256": "2.16.840.1.101.3.4.1.41"},
		"cbc": {"128": "2.16.840.1.101.3.4.1.2", "192": "2.16.840.1.101.3.4.1.22", "256": "2.16.840.1.101.3.4.1.42"},
		"gcm": {"128": "2.16.840.1.101.3.4.1.6", "192": "2.16.840.1.101.3.4.1.26", "256": "2.16.840.1.101.3.4.1.46"},
	}
)

func hasAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func hasPrefixAny(s string, prefixes ...string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

func keyLengthString(keyLength any) string {
	switch v := keyLength.(type) {
	case nil:
		return ""
	case int, int32, int64:
		return fmt.Sprintf("%d", v)
	case float64:
		return fmt.Sprintf("%d", int(v))
	case string:
		return v
	default:
		return ""
	}
}

// canonicalizeAlgorithm is the single algorithm -> cryptoProperties mapping,
// shared by the source and endpoint paths. It returns an "algorithm"
// cryptoProperties map (assetType, algorithmProperties, optional oid) using
// only values from the CycloneDX 1.6 enums.
func canonicalizeAlgorithm(name string, keyLength any) map[string]any {
	l := strings.ToLower(name)
	for _, r := range []string{"_", "-", " ", "/"} {
		l = strings.ReplaceAll(l, r, "")
	}
	param := keyLengthString(keyLength)
	if param == "0" {
		param = ""
	}
	var primitive, oid string
	var fns []string

	switch {
	case hasAny(l, "mlkem", "kyber"):
		primitive, fns = "kem", fnsKEM
	case hasAny(l, "mldsa", "dilithium", "slhdsa", "sphincs", "falcon", "fndsa"):
		primitive, fns = "signature", fnsSignature
	case hasAny(l, "prng", "drbg") || strings.HasPrefix(l, "securerandom"):
		primitive, fns = "drbg", fnsDRBG
	case reJOSE.MatchString(l):
		// JOSE/JWT algorithm names (RS256, PS384, ES512, ...)
		primitive, fns = "signature", fnsSignature
	case strings.Contains(l, "with") && hasAny(l, "withrsa", "withecdsa", "withdsa"):
		// JCA signature names: <hash>with<key algorithm>[format]
		primitive, fns = "signature", fnsSignature
		oid = oidSigWith[l]
	case hasAny(l, "chacha") && hasAny(l, "poly1305"):
		primitive, fns = "ae", fnsSymmetric
	case hasPrefixAny(l, "chacha", "salsa"):
		primitive, fns = "stream-cipher", fnsSymmetric
	case hasPrefixAny(l, "aes", "rijndael"):
		primitive, fns = "block-cipher", fnsSymmetric
		mode := ""
		for _, m := range []string{"gcm", "ccm", "cbc", "ecb"} {
			if strings.Contains(l, m) {
				mode = m
				break
			}
		}
		if mode == "gcm" || mode == "ccm" {
			primitive = "ae"
		}
		if param == "" {
			param = reAESBits.FindString(l)
		}
		oid = oidAES[mode][param]
	case hasPrefixAny(l, "3des", "tripledes", "desede", "des", "blowfish", "twofish", "camellia", "idea", "rc2", "rc5"):
		primitive, fns = "block-cipher", fnsSymmetric
	case hasPrefixAny(l, "rc4", "arcfour"):
		primitive, fns = "stream-cipher", fnsSymmetric
	case hasAny(l, "hkdf", "pbkdf", "scrypt", "argon2", "bcrypt", "kdf"):
		primitive, fns = "kdf", []string{"keyderive"}
	case strings.HasPrefix(l, "hmac"):
		primitive, fns = "mac", []string{"tag"}
		if hasAny(l, "sha1") && !reSHABits.MatchString(l) {
			oid = oidHMACSHA["1"]
		} else if b := reSHABits.FindString(l); b != "" {
			oid = oidHMACSHA[b]
		}
	case strings.HasPrefix(l, "shake"):
		primitive, fns = "xof", []string{"digest"}
		switch {
		case strings.Contains(l, "128"):
			oid = "2.16.840.1.101.3.4.2.11"
		case strings.Contains(l, "256"):
			oid = "2.16.840.1.101.3.4.2.12"
		}
	case hasPrefixAny(l, "sha3"):
		primitive, fns = "hash", []string{"digest"}
		b := reSHABits.FindString(l)
		param, oid = b, oidSHA3[b]
	case hasPrefixAny(l, "sha1"):
		primitive, fns = "hash", []string{"digest"}
		param, oid = "160", "1.3.14.3.2.26"
	case hasPrefixAny(l, "sha2", "sha"):
		primitive, fns = "hash", []string{"digest"}
		if b := reSHABits.FindString(l); b != "" {
			param, oid = b, oidSHA2[b]
		}
	case hasPrefixAny(l, "md2", "md4", "md5", "ripemd", "whirlpool", "blake"):
		primitive, fns = "hash", []string{"digest"}
		switch {
		case strings.HasPrefix(l, "md5"):
			oid = "1.2.840.113549.2.5"
		case strings.HasPrefix(l, "md4"):
			oid = "1.2.840.113549.2.4"
		}
	case strings.HasPrefix(l, "elgamal"):
		primitive, fns = "pke", []string{"keygen", "encrypt", "decrypt"}
	case strings.HasPrefix(l, "ffdhe"):
		// RFC 7919 finite-field groups
		primitive, fns = "key-agree", fnsKeyAgree
	case hasPrefixAny(l, "ecdh", "x25519", "x448", "dh", "diffiehellman"):
		primitive, fns = "key-agree", fnsKeyAgree
	case hasPrefixAny(l, "ed25519", "ed448", "eddsa"):
		primitive, fns = "signature", fnsSignature
		switch {
		case strings.HasPrefix(l, "ed25519"):
			oid = "1.3.101.112"
		case strings.HasPrefix(l, "ed448"):
			oid = "1.3.101.113"
		}
	case hasPrefixAny(l, "rsa"):
		oid = "1.2.840.113549.1.1.1"
		switch {
		case strings.Contains(l, "oaep"):
			primitive, fns = "pke", []string{"keygen", "encrypt", "decrypt"}
		case strings.Contains(l, "pss"):
			primitive, fns = "signature", fnsSignature
			oid = "1.2.840.113549.1.1.10"
		case strings.Contains(l, "pkcs1") && hasAny(l, "sha", "md5", "md2"), hasAny(l, "sign", "sig"):
			primitive, fns = "signature", fnsSignature
		default:
			// plain RSA keys can encrypt and sign
			primitive, fns = "pke", []string{"keygen", "encrypt", "decrypt", "sign", "verify"}
		}
	case strings.HasPrefix(l, "dsa"):
		primitive, fns = "signature", fnsSignature
		oid = "1.2.840.10040.4.1"
	case hasPrefixAny(l, "ecdsa", "ecc", "secp", "prime256v1", "p256", "p384", "p521", "brainpool") || l == "ec":
		primitive, fns = "signature", fnsSignature
		switch {
		case hasAny(l, "brainpoolp256"):
			oid = "1.3.36.3.3.2.8.1.1.7"
		case hasAny(l, "brainpoolp384"):
			oid = "1.3.36.3.3.2.8.1.1.11"
		case hasAny(l, "brainpoolp512"):
			oid = "1.3.36.3.3.2.8.1.1.13"
		case hasAny(l, "p256", "secp256r1", "prime256v1"):
			oid = "1.2.840.10045.3.1.7"
		case hasAny(l, "p384", "secp384r1"):
			oid = "1.3.132.0.34"
		case hasAny(l, "p521", "secp521r1"):
			oid = "1.3.132.0.35"
		}
	default:
		primitive = "other"
	}

	ap := map[string]any{"primitive": primitive}
	if len(fns) > 0 {
		ap["cryptoFunctions"] = append([]string(nil), fns...)
	}
	if param != "" {
		ap["parameterSetIdentifier"] = param
	}
	cp := map[string]any{"assetType": "algorithm", "algorithmProperties": ap}
	if oid != "" {
		cp["oid"] = oid
	}
	return cp
}

// signatureAlgorithmProps maps a certificate signatureAlgorithm name (for
// example "SHA256-RSA" or "ECDSA-SHA256") to cryptoProperties: always a
// signature primitive, whatever the hash in the name.
func signatureAlgorithmProps(name string) map[string]any {
	cp := canonicalizeAlgorithm(name, nil)
	if ap, ok := cp["algorithmProperties"].(map[string]any); ok {
		ap["primitive"] = "signature"
		ap["cryptoFunctions"] = []string{"sign", "verify"}
		delete(ap, "parameterSetIdentifier")
	}
	delete(cp, "oid")
	return cp
}

// endpointAlgorithmProps builds cryptoProperties for an algorithm component
// seen on a TLS endpoint (key exchange or certificate public key); it uses
// the same mapping as the source path.
func endpointAlgorithmProps(name string, keySize any) map[string]any {
	return canonicalizeAlgorithm(name, keySize)
}

// otherCryptoProperties is the schema-valid cryptoProperties of a non-algorithm
// asset: certificate, protocol or key. ok is false for other asset types.
func otherCryptoProperties(assetType, name string) (map[string]any, bool) {
	switch assetType {
	case "certificate":
		return map[string]any{"assetType": "certificate"}, true
	case "protocol":
		typ := "other"
		if u := strings.ToUpper(name); strings.Contains(u, "TLS") || strings.Contains(u, "SSL") {
			typ = "tls"
		}
		return map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{"type": typ}}, true
	case "key":
		typ := "key"
		switch u := strings.ToUpper(name); {
		case strings.Contains(u, "PRIVATE"):
			typ = "private-key"
		case strings.Contains(u, "PUBLIC"):
			typ = "public-key"
		}
		return map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": map[string]any{"type": typ}}, true
	}
	return nil, false
}
