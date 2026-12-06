package endpoint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// HandshakeResult captures details of a completed TLS handshake.
type HandshakeResult struct {
	Conn               *tls.Conn
	NegotiatedProtocol string
	CipherSuite        string
	ALPNProtocol       string
	PeerCertificates   []*x509.Certificate
	VerifiedChains     [][]*x509.Certificate
	HandshakeError     error
	HandshakeLog       string
}

var defaultConnPool *TLSConnPool

// SetDefaultConnPool sets the package-wide default TLS connection pool used by DialTLS
func SetDefaultConnPool(p *TLSConnPool) { defaultConnPool = p }

// DialTLS establishes a TLS connection to the endpoint with the given protocol and cipher suite
// It will use the default connection pool if configured; otherwise it dials directly.
func DialTLS(endpoint string, config *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	if defaultConnPool != nil {
		return defaultConnPool.Acquire(context.TODO(), endpoint, config, timeout)
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", endpoint, config)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ModernTLSConfig returns a tls.Config enforcing latest standards (TLS 1.3, AEAD, ALPN, session resumption).

func ModernTLSConfig(serverName string, alpnProtocols []string, rootCAs *x509.CertPool, verifyFunc func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CipherSuites:           []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
		ServerName:             serverName,
		RootCAs:                rootCAs,
		NextProtos:             alpnProtocols,
		SessionTicketsDisabled: false,
		VerifyPeerCertificate:  verifyFunc,
	}
}

// PerformTLSHandshake establishes a TLS connection and returns handshake details.
func PerformTLSHandshake(ctx context.Context, endpoint string, config *tls.Config, timeout time.Duration) (*HandshakeResult, error) {
	conn, err := DialTLS(endpoint, config, timeout)
	result := &HandshakeResult{Conn: conn}
	if err != nil {
		result.HandshakeError = err
		result.HandshakeLog = err.Error()
		return result, err
	}
	state := conn.ConnectionState()
	result.NegotiatedProtocol = tlsVersionString(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	result.ALPNProtocol = state.NegotiatedProtocol
	result.PeerCertificates = state.PeerCertificates
	result.VerifiedChains = state.VerifiedChains
	return result, nil
}

// tlsVersionString returns a string for a TLS version constant.
func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return "Unknown"
	}
}
