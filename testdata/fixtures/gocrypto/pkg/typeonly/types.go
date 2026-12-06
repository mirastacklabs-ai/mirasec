package typeonly

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
)

// Type switches, assertions and declarations are not sites.
func Kind(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "rsa"
	case *ecdsa.PublicKey:
		return "ecdsa"
	case ed25519.PublicKey:
		_ = k
		return "ed25519"
	}
	return ""
}

type holder struct {
	key *rsa.PrivateKey
	cfg *tls.Config
}

func newConfig() *tls.Config {
	return nil
}

func publicKeys() *rsa.PublicKey {
	return nil
}

var many = []*rsa.PublicKey{}
var cfgs = []*tls.Config{}
var byName = map[string]*tls.Config{}

func empty(c tls.Config) bool {
	return c == tls.Config{}
}
