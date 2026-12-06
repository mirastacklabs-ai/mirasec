package endpoint

import (
	"testing"
)

func TestParseCipherSuite(t *testing.T) {
	tests := []struct {
		name            string
		cipherSuite     string
		wantKeyExchange string
		wantAuth        string
		wantEncryption  string
		wantHash        string
		wantAEAD        bool
	}{
		{
			name:            "TLS 1.2 ECDHE RSA AES GCM",
			cipherSuite:     "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			wantKeyExchange: "ECDHE",
			wantAuth:        "RSA",
			wantEncryption:  "AES_128_GCM",
			wantHash:        "SHA256",
			wantAEAD:        true,
		},
		{
			name:            "TLS 1.2 ECDHE ECDSA AES GCM",
			cipherSuite:     "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
			wantKeyExchange: "ECDHE",
			wantAuth:        "ECDSA",
			wantEncryption:  "AES_256_GCM",
			wantHash:        "SHA384",
			wantAEAD:        true,
		},
		{
			name:            "TLS 1.3 AES GCM",
			cipherSuite:     "TLS_AES_128_GCM_SHA256",
			wantKeyExchange: "TLS13",
			wantAuth:        "TLS13",
			wantEncryption:  "AES_128_GCM",
			wantHash:        "SHA256",
			wantAEAD:        true,
		},
		{
			name:            "TLS 1.3 ChaCha20",
			cipherSuite:     "TLS_CHACHA20_POLY1305_SHA256",
			wantKeyExchange: "TLS13",
			wantAuth:        "TLS13",
			wantEncryption:  "CHACHA20_POLY1305",
			wantHash:        "SHA256",
			wantAEAD:        true,
		},
		{
			name:            "RSA with AES CBC",
			cipherSuite:     "TLS_RSA_WITH_AES_256_CBC_SHA256",
			wantKeyExchange: "RSA",
			wantAuth:        "RSA",
			wantEncryption:  "AES_256_CBC",
			wantHash:        "SHA256",
			wantAEAD:        false,
		},
		{
			name:            "3DES cipher",
			cipherSuite:     "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
			wantKeyExchange: "ECDHE",
			wantAuth:        "RSA",
			wantEncryption:  "3DES_EDE_CBC",
			wantHash:        "SHA1",
			wantAEAD:        false,
		},
		{
			name:            "DHE with AES CBC",
			cipherSuite:     "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
			wantKeyExchange: "DHE",
			wantAuth:        "RSA",
			wantEncryption:  "AES_128_CBC",
			wantHash:        "SHA1",
			wantAEAD:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comp := ParseCipherSuite(tt.cipherSuite)

			if comp.KeyExchange != tt.wantKeyExchange {
				t.Errorf("KeyExchange = %v, want %v", comp.KeyExchange, tt.wantKeyExchange)
			}
			if comp.Authentication != tt.wantAuth {
				t.Errorf("Authentication = %v, want %v", comp.Authentication, tt.wantAuth)
			}
			if comp.Encryption != tt.wantEncryption {
				t.Errorf("Encryption = %v, want %v", comp.Encryption, tt.wantEncryption)
			}
			if comp.Hash != tt.wantHash {
				t.Errorf("Hash = %v, want %v", comp.Hash, tt.wantHash)
			}
			if comp.IsAEAD != tt.wantAEAD {
				t.Errorf("IsAEAD = %v, want %v", comp.IsAEAD, tt.wantAEAD)
			}
		})
	}
}

func TestIsQuantumSafeEncryption(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		wantSafe  bool
	}{
		{"AES-256", "AES_256_GCM", true},
		{"AES-192", "AES_192_CBC", true},
		{"AES-128", "AES_128_GCM", true},
		{"ChaCha20", "CHACHA20_POLY1305", true},
		{"3DES", "3DES_EDE_CBC", false},
		{"RC4", "RC4_128", false},
		{"NULL", "NULL", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := IsQuantumSafeEncryption(tt.algorithm)
			if got != tt.wantSafe {
				t.Errorf("IsQuantumSafeEncryption(%v) = %v, want %v", tt.algorithm, got, tt.wantSafe)
			}
		})
	}
}

func TestIsQuantumSafeHash(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		wantSafe  bool
	}{
		{"SHA-384", "SHA384", true},
		{"SHA-512", "SHA512", true},
		{"SHA-256", "SHA256", true},
		{"SHA-1", "SHA1", false},
		{"SHA (defaults to SHA-1)", "SHA", false},
		{"MD5", "MD5", false},
		{"AEAD (no hash)", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := IsQuantumSafeHash(tt.algorithm)
			if got != tt.wantSafe {
				t.Errorf("IsQuantumSafeHash(%v) = %v, want %v", tt.algorithm, got, tt.wantSafe)
			}
		})
	}
}

func TestIsQuantumSafeKeyExchange(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		wantSafe  bool
	}{
		{"ECDHE", "ECDHE", false},
		{"DHE", "DHE", false},
		{"RSA", "RSA", false},
		{"TLS 1.3", "TLS13", false},
		{"PSK", "PSK", true},
		{"Kyber (future PQC)", "KYBER", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := IsQuantumSafeKeyExchange(tt.algorithm)
			if got != tt.wantSafe {
				t.Errorf("IsQuantumSafeKeyExchange(%v) = %v, want %v", tt.algorithm, got, tt.wantSafe)
			}
		})
	}
}

func TestIsQuantumSafeAuthentication(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		wantSafe  bool
	}{
		{"RSA", "RSA", false},
		{"ECDSA", "ECDSA", false},
		{"DSA", "DSA", false},
		{"TLS 1.3", "TLS13", false},
		{"PSK", "PSK", true},
		{"Dilithium (future PQC)", "DILITHIUM", true},
		{"Falcon (future PQC)", "FALCON", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := IsQuantumSafeAuthentication(tt.algorithm)
			if got != tt.wantSafe {
				t.Errorf("IsQuantumSafeAuthentication(%v) = %v, want %v", tt.algorithm, got, tt.wantSafe)
			}
		})
	}
}
