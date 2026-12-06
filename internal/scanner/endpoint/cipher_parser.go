package endpoint

import (
	"strings"
)

// quantumSignatureCache will be populated at startup by the signatures package
var quantumSignatureCache map[string][]QuantumSignaturePattern

// QuantumSignaturePattern holds a quantum signature pattern (exported for main.go)
type QuantumSignaturePattern struct {
	SignatureID string
	Value       string
	Match       string
	Metadata    map[string]any
}

// SetQuantumSignatures is called by the signatures loader to populate the cache
func SetQuantumSignatures(cache map[string][]QuantumSignaturePattern) {
	quantumSignatureCache = cache
}

// classifyQuantumSafetyFromCache checks if a component is quantum-safe using loaded signatures
func classifyQuantumSafetyFromCache(component, componentType string) (safe bool, reason string, found bool) {
	if quantumSignatureCache == nil {
		return false, "", false
	}

	// Normalize component for matching
	normalizedComponent := strings.ToUpper(component)

	// Search through all quantum signatures
	for sigID, patterns := range quantumSignatureCache {
		// Determine if this signature is for safety or vulnerability
		isSafe := strings.Contains(sigID, "safe") && !strings.Contains(sigID, "vulnerable")

		// Check if signature is for the right component type (encryption, hash, key-exchange, authentication)
		if !strings.Contains(sigID, componentType) {
			continue
		}

		for _, pattern := range patterns {
			matched := false
			normalizedValue := strings.ToUpper(pattern.Value)

			switch pattern.Match {
			case "equals":
				matched = normalizedComponent == normalizedValue
			case "contains":
				matched = strings.Contains(normalizedComponent, normalizedValue)
			case "regex":
				// Not implemented for now, use contains as fallback
				matched = strings.Contains(normalizedComponent, normalizedValue)
			default:
				// Default to equals
				matched = normalizedComponent == normalizedValue
			}

			if matched {
				// Found a match - extract classification from metadata
				reasonStr := ""
				if r, ok := pattern.Metadata["reason"].(string); ok {
					reasonStr = r
				}
				return isSafe, reasonStr, true
			}
		}
	}

	return false, "", false
}

// CipherComponents represents the decomposed parts of a TLS cipher suite
type CipherComponents struct {
	FullName       string
	KeyExchange    string // e.g., "ECDHE", "RSA", "DHE"
	Authentication string // e.g., "RSA", "ECDSA", "PSK"
	Encryption     string // e.g., "AES_128_GCM", "AES_256_CBC", "CHACHA20_POLY1305"
	Hash           string // e.g., "SHA256", "SHA384", "SHA1"
	IsAEAD         bool   // Authenticated Encryption with Associated Data
}

// ParseCipherSuite decomposes a TLS cipher suite name into its cryptographic components
// Following naming convention: TLS_<KeyExchange>_<Auth>_WITH_<Encryption>_<Hash>
func ParseCipherSuite(name string) CipherComponents {
	comp := CipherComponents{
		FullName: name,
	}

	upper := strings.ToUpper(name)

	// Remove TLS_ or SSL_ prefix
	upper = strings.TrimPrefix(upper, "TLS_")
	upper = strings.TrimPrefix(upper, "SSL_")

	// Split on _WITH_ to separate key exchange/auth from encryption/hash
	parts := strings.SplitN(upper, "_WITH_", 2)
	if len(parts) != 2 {
		// Handle non-standard formats or TLS 1.3 ciphers
		// TLS 1.3 format: TLS_AES_128_GCM_SHA256 (no key exchange in name)
		if strings.Contains(upper, "AES") || strings.Contains(upper, "CHACHA20") {
			comp.KeyExchange = "TLS13" // TLS 1.3 uses ephemeral key exchange by default
			comp.Authentication = "TLS13"
			parseEncryptionHash(upper, &comp)
			return comp
		}
		return comp
	}

	// Parse key exchange and authentication from first part
	keyAuthPart := parts[0]
	parseKeyExchangeAuth(keyAuthPart, &comp)

	// Parse encryption and hash from second part
	encHashPart := parts[1]
	parseEncryptionHash(encHashPart, &comp)

	return comp
}

func parseKeyExchangeAuth(part string, comp *CipherComponents) {
	// Common patterns:
	// ECDHE_RSA -> KeyExchange=ECDHE, Auth=RSA
	// ECDHE_ECDSA -> KeyExchange=ECDHE, Auth=ECDSA
	// RSA -> KeyExchange=RSA, Auth=RSA
	// DHE_RSA -> KeyExchange=DHE, Auth=RSA
	// DH_anon -> KeyExchange=DH, Auth=anonymous
	// PSK -> KeyExchange=PSK, Auth=PSK

	if strings.HasPrefix(part, "ECDHE_") {
		comp.KeyExchange = "ECDHE"
		comp.Authentication = strings.TrimPrefix(part, "ECDHE_")
	} else if strings.HasPrefix(part, "DHE_") {
		comp.KeyExchange = "DHE"
		comp.Authentication = strings.TrimPrefix(part, "DHE_")
	} else if strings.HasPrefix(part, "ECDH_") {
		comp.KeyExchange = "ECDH"
		comp.Authentication = strings.TrimPrefix(part, "ECDH_")
	} else if strings.HasPrefix(part, "DH_") {
		comp.KeyExchange = "DH"
		comp.Authentication = strings.TrimPrefix(part, "DH_")
	} else if strings.HasPrefix(part, "PSK") {
		comp.KeyExchange = "PSK"
		comp.Authentication = "PSK"
	} else if part == "RSA" || strings.HasPrefix(part, "RSA_") {
		comp.KeyExchange = "RSA"
		comp.Authentication = "RSA"
	} else {
		// Default: treat the whole part as key exchange
		comp.KeyExchange = part
		comp.Authentication = part
	}
}

func parseEncryptionHash(part string, comp *CipherComponents) {
	// Common patterns for encryption:
	// AES_128_GCM, AES_256_CBC, 3DES_EDE_CBC, CHACHA20_POLY1305, RC4_128, NULL

	// AEAD ciphers (no separate hash, authentication built-in)
	if strings.Contains(part, "GCM") {
		comp.IsAEAD = true
		if strings.Contains(part, "AES_256_GCM") {
			comp.Encryption = "AES_256_GCM"
			extractHashAfter(part, "AES_256_GCM", comp)
		} else if strings.Contains(part, "AES_128_GCM") {
			comp.Encryption = "AES_128_GCM"
			extractHashAfter(part, "AES_128_GCM", comp)
		}
	} else if strings.Contains(part, "CHACHA20_POLY1305") {
		comp.IsAEAD = true
		comp.Encryption = "CHACHA20_POLY1305"
		extractHashAfter(part, "CHACHA20_POLY1305", comp)
	} else if strings.Contains(part, "CCM") {
		comp.IsAEAD = true
		if strings.Contains(part, "AES_256_CCM") {
			comp.Encryption = "AES_256_CCM"
			extractHashAfter(part, "AES_256_CCM", comp)
		} else if strings.Contains(part, "AES_128_CCM") {
			comp.Encryption = "AES_128_CCM"
			extractHashAfter(part, "AES_128_CCM", comp)
		}
	} else if strings.Contains(part, "AES_256_CBC") {
		comp.Encryption = "AES_256_CBC"
		extractHashAfter(part, "AES_256_CBC", comp)
	} else if strings.Contains(part, "AES_128_CBC") {
		comp.Encryption = "AES_128_CBC"
		extractHashAfter(part, "AES_128_CBC", comp)
	} else if strings.Contains(part, "3DES_EDE_CBC") || strings.Contains(part, "DES_CBC3") {
		comp.Encryption = "3DES_EDE_CBC"
		extractHashAfter(part, "3DES_EDE_CBC", comp)
		if comp.Hash == "" {
			extractHashAfter(part, "DES_CBC3", comp)
		}
	} else if strings.Contains(part, "RC4_128") {
		comp.Encryption = "RC4_128"
		extractHashAfter(part, "RC4_128", comp)
	} else if strings.Contains(part, "NULL") {
		comp.Encryption = "NULL"
		extractHashAfter(part, "NULL", comp)
	} else {
		// Fallback: treat the whole part as encryption
		comp.Encryption = part
	}

	// If hash not found yet, try common hash patterns
	if comp.Hash == "" {
		if strings.Contains(part, "SHA384") {
			comp.Hash = "SHA384"
		} else if strings.Contains(part, "SHA256") {
			comp.Hash = "SHA256"
		} else if strings.Contains(part, "SHA") && !strings.Contains(part, "SHA256") && !strings.Contains(part, "SHA384") {
			comp.Hash = "SHA1" // default SHA is SHA1
		} else if strings.Contains(part, "MD5") {
			comp.Hash = "MD5"
		}
	}
}

func extractHashAfter(part string, marker string, comp *CipherComponents) {
	idx := strings.Index(part, marker)
	if idx == -1 {
		return
	}
	remainder := part[idx+len(marker):]
	remainder = strings.TrimPrefix(remainder, "_")

	if strings.HasPrefix(remainder, "SHA384") {
		comp.Hash = "SHA384"
	} else if strings.HasPrefix(remainder, "SHA256") {
		comp.Hash = "SHA256"
	} else if strings.HasPrefix(remainder, "SHA") {
		comp.Hash = "SHA1"
	} else if strings.HasPrefix(remainder, "MD5") {
		comp.Hash = "MD5"
	}
}

// IsQuantumSafeEncryption checks if the encryption algorithm is quantum-safe per NIST guidelines
// First tries to classify using signature database, falls back to hardcoded logic
func IsQuantumSafeEncryption(algorithm string) (bool, string) {
	// Try signature-based classification first
	if safe, reason, found := classifyQuantumSafetyFromCache(algorithm, "encryption"); found {
		return safe, reason
	}

	// Fallback to hardcoded NIST guidelines for backwards compatibility
	alg := strings.ToUpper(algorithm)

	// Quantum-safe symmetric encryption (NIST guidelines)
	if strings.Contains(alg, "AES_256") {
		return true, "AES-256 is quantum-safe (128-bit post-quantum security)"
	}
	if strings.Contains(alg, "AES_192") {
		return true, "AES-192 is quantum-safe (96-bit post-quantum security)"
	}
	if strings.Contains(alg, "AES_128") {
		return true, "AES-128 provides 64-bit post-quantum security (acceptable for most uses)"
	}
	if strings.Contains(alg, "CHACHA20") {
		return true, "ChaCha20 with 256-bit key is quantum-safe"
	}

	// Quantum-vulnerable symmetric encryption
	if strings.Contains(alg, "3DES") || strings.Contains(alg, "DES") {
		return false, "3DES has 56-bit effective security, vulnerable even classically"
	}
	if strings.Contains(alg, "RC4") {
		return false, "RC4 is cryptographically broken"
	}
	if strings.Contains(alg, "NULL") {
		return false, "NULL encryption provides no security"
	}

	// Unknown/unclassified
	return false, "Unknown encryption algorithm, requires manual review"
}

// IsQuantumSafeHash checks if the hash algorithm is quantum-safe per NIST guidelines
// First tries to classify using signature database, falls back to hardcoded logic
func IsQuantumSafeHash(algorithm string) (bool, string) {
	// Try signature-based classification first
	if safe, reason, found := classifyQuantumSafetyFromCache(algorithm, "hash"); found {
		return safe, reason
	}

	// Fallback to hardcoded NIST guidelines
	alg := strings.ToUpper(algorithm)

	// Quantum-safe hashes (NIST guidelines)
	if strings.Contains(alg, "SHA384") {
		return true, "SHA-384 provides 192-bit post-quantum security"
	}
	if strings.Contains(alg, "SHA512") {
		return true, "SHA-512 provides 256-bit post-quantum security"
	}
	if strings.Contains(alg, "SHA256") {
		return true, "SHA-256 provides 128-bit post-quantum security (acceptable)"
	}

	// Quantum-vulnerable hashes
	if strings.Contains(alg, "SHA1") || alg == "SHA" {
		return false, "SHA-1 provides only 80-bit classical security (40-bit post-quantum)"
	}
	if strings.Contains(alg, "MD5") {
		return false, "MD5 is cryptographically broken"
	}

	// AEAD ciphers use integrated authentication (hash not separate)
	if alg == "" {
		return true, "AEAD cipher (authentication integrated)"
	}

	// Unknown
	return false, "Unknown hash algorithm, requires manual review"
}

// IsQuantumSafeKeyExchange checks if the key exchange is quantum-safe per NIST guidelines
// First tries to classify using signature database, falls back to hardcoded logic
func IsQuantumSafeKeyExchange(algorithm string) (bool, string) {
	// Try signature-based classification first
	if safe, reason, found := classifyQuantumSafetyFromCache(algorithm, "key-exchange"); found {
		return safe, reason
	}

	// Fallback to hardcoded NIST guidelines
	alg := strings.ToUpper(algorithm)

	// TLS 1.3 with post-quantum key exchange (future)
	if strings.Contains(alg, "KYBER") {
		return true, "CRYSTALS-Kyber is NIST-approved post-quantum key exchange"
	}
	if strings.Contains(alg, "NTRU") {
		return true, "NTRU is a post-quantum key exchange candidate"
	}

	// TLS 1.3 uses ephemeral key exchange (better than RSA, but still quantum-vulnerable)
	if alg == "TLS13" {
		return false, "TLS 1.3 uses ephemeral ECDHE (quantum-vulnerable, but provides PFS)"
	}

	// Classical key exchange (all vulnerable to Shor's algorithm)
	if strings.Contains(alg, "ECDHE") || strings.Contains(alg, "ECDH") {
		return false, "ECDH/ECDHE vulnerable to Shor's algorithm (lacks PQC)"
	}
	if strings.Contains(alg, "DHE") || strings.Contains(alg, "DH") {
		return false, "DH/DHE vulnerable to Shor's algorithm (lacks PQC)"
	}
	if strings.Contains(alg, "RSA") {
		return false, "RSA key exchange vulnerable to Shor's algorithm (also lacks PFS)"
	}
	if strings.Contains(alg, "PSK") {
		return true, "Pre-shared key (quantum-safe if key is sufficiently long)"
	}

	return false, "Unknown key exchange, requires manual review"
}

// IsQuantumSafeAuthentication checks if the authentication algorithm is quantum-safe
// First tries to classify using signature database, falls back to hardcoded logic
func IsQuantumSafeAuthentication(algorithm string) (bool, string) {
	// Try signature-based classification first
	if safe, reason, found := classifyQuantumSafetyFromCache(algorithm, "authentication"); found {
		return safe, reason
	}

	// Fallback to hardcoded NIST guidelines
	alg := strings.ToUpper(algorithm)

	// Post-quantum signatures (future)
	if strings.Contains(alg, "DILITHIUM") {
		return true, "CRYSTALS-Dilithium is NIST-approved post-quantum signature"
	}
	if strings.Contains(alg, "FALCON") {
		return true, "FALCON is NIST-approved post-quantum signature"
	}
	if strings.Contains(alg, "SPHINCS") {
		return true, "SPHINCS+ is NIST-approved post-quantum signature"
	}

	// TLS 1.3 (still uses classical signatures)
	if alg == "TLS13" {
		return false, "TLS 1.3 uses ECDSA/RSA (quantum-vulnerable)"
	}

	// Classical signatures (all vulnerable to Shor's algorithm)
	if strings.Contains(alg, "RSA") {
		return false, "RSA signatures vulnerable to Shor's algorithm"
	}
	if strings.Contains(alg, "ECDSA") || strings.Contains(alg, "ECDH") {
		return false, "ECDSA vulnerable to Shor's algorithm"
	}
	if strings.Contains(alg, "DSA") || strings.Contains(alg, "DSS") {
		return false, "DSA vulnerable to Shor's algorithm"
	}
	if strings.Contains(alg, "PSK") {
		return true, "Pre-shared key authentication (quantum-safe)"
	}

	return false, "Unknown authentication algorithm, requires manual review"
}
