package endpoint

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"
)

// CipherSuiteMeta describes a TLS cipher suite and metadata useful for classification.
type CipherSuiteMeta struct {
	ID          uint16
	Name        string
	KeyExchange string
	Encryption  string
	Mac         string
	Deprecated  bool
	PFS         bool
	MinVersion  uint16
	MaxVersion  uint16
	Metadata    map[string]any
}

// CipherSuites is a curated registry of common cipher suites used for testing and classification.
var CipherSuites = map[uint16]CipherSuiteMeta{
	// TLS 1.2 and earlier
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: {ID: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Encryption: "AES_128_GCM", Mac: "AEAD", Deprecated: false, PFS: true, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	tls.TLS_RSA_WITH_AES_128_CBC_SHA:          {ID: tls.TLS_RSA_WITH_AES_128_CBC_SHA, Name: "TLS_RSA_WITH_AES_128_CBC_SHA", KeyExchange: "RSA", Encryption: "AES_128_CBC", Mac: "SHA1", Deprecated: true, PFS: false, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12},
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:         {ID: tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "RSA", Encryption: "3DES_EDE_CBC", Mac: "SHA1", Deprecated: true, PFS: false, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12},
	// TLS 1.3 cipher suites (note: Go handles TLS1.3 cipher negotiation differently)
	tls.TLS_AES_128_GCM_SHA256: {ID: tls.TLS_AES_128_GCM_SHA256, Name: "TLS_AES_128_GCM_SHA256", KeyExchange: "(TLS1.3)", Encryption: "AES_128_GCM", Mac: "AEAD", Deprecated: false, PFS: true, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13},
}

// ListCipherSuites returns all registered cipher suite metadata.
func ListCipherSuites() []CipherSuiteMeta {
	out := make([]CipherSuiteMeta, 0, len(CipherSuites))
	for _, v := range CipherSuites {
		out = append(out, v)
	}
	return out
}

// GetCipherSuiteMeta returns metadata for a cipher suite id if known.
func GetCipherSuiteMeta(id uint16) (CipherSuiteMeta, bool) {
	m, ok := CipherSuites[id]
	return m, ok
}

// TestCipher attempts a TLS handshake with the specified protocol and cipher suite.
// Returns (supported, detail). If supported is true, detail is empty.
func TestCipher(endpoint string, protocol uint16, cipher uint16, timeout time.Duration, serverName string) (bool, string) {
	cfg := ModernTLSConfig(serverName, nil, nil, nil)
	cfg.MinVersion = protocol
	cfg.MaxVersion = protocol
	cfg.CipherSuites = []uint16{cipher}
	cfg.InsecureSkipVerify = true
	res, err := PerformTLSHandshake(context.Background(), endpoint, cfg, timeout)
	if err != nil {
		return false, err.Error()
	}
	if res.Conn != nil {
		defer func() { _ = res.Conn.Close() }()
	}
	if res.Conn != nil && res.Conn.ConnectionState().CipherSuite != cipher {
		return false, fmt.Sprintf("negotiated cipher 0x%x does not match requested 0x%x", res.Conn.ConnectionState().CipherSuite, cipher)
	}
	return true, ""
}

// TestCipherFunc is a variable indirection that defaults to TestCipher but can be
// overridden in tests to simulate different server behaviors without starting
// real TLS servers.
var TestCipherFunc = func(endpoint string, protocol uint16, cipher uint16, timeout time.Duration, serverName string) (bool, string) {
	return TestCipher(endpoint, protocol, cipher, timeout, serverName)
}

// DetectServerPreferredCipher attempts a handshake offering the provided ciphers in order
// and returns the negotiated cipher id and any error encountered.
func DetectServerPreferredCipher(endpoint string, protocol uint16, candidateCiphers []uint16, timeout time.Duration, serverName string) (uint16, string, error) {
	cfg := ModernTLSConfig(serverName, nil, nil, nil)
	cfg.MinVersion = protocol
	cfg.MaxVersion = protocol
	cfg.CipherSuites = candidateCiphers
	cfg.InsecureSkipVerify = true
	res, err := PerformTLSHandshake(context.Background(), endpoint, cfg, timeout)
	if err != nil {
		return 0, "", err
	}
	if res.Conn != nil {
		defer func() { _ = res.Conn.Close() }()
		return res.Conn.ConnectionState().CipherSuite, "", nil
	}
	return 0, "no connection", nil
}

// DeterminePFSPreference returns whether the server's negotiated cipher provides PFS.
func DeterminePFSPreference(endpoint string, protocol uint16, candidateCiphers []uint16, timeout time.Duration, serverName string) (uint16, bool, error) {
	neg, _, err := DetectServerPreferredCipher(endpoint, protocol, candidateCiphers, timeout, serverName)
	if err != nil {
		return 0, false, err
	}
	meta, ok := GetCipherSuiteMeta(neg)
	if !ok {
		// Unknown cipher: treat as not PFS
		return neg, false, nil
	}
	return neg, meta.PFS, nil
}
