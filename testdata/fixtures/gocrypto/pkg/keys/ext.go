package keys

import (
	"crypto/tls"
	"github.com/golang-jwt/jwt/v5"
	"go.step.sm/crypto/mldsa"
	"go.step.sm/crypto/pemutil"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"crypto/ed25519"
	"golang.org/x/crypto/ssh"
	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/keyutil"
)

func Ext(k any) {
	_, _ = ssh.NewSignerFromKey(k) // mirasec:expect PRIVATE-KEY
	_, _ = ssh.NewPublicKey(k) // mirasec:expect PUBLIC-KEY
	_ = ssh.KeyAlgoED25519 // mirasec:expect Ed25519
	_ = ssh.KeyAlgoRSA // mirasec:expect RSA
	_ = jose.RS256 // mirasec:expect RS256
	_ = jose.ES384 // mirasec:expect ES384
	_ = jose.EdDSA // mirasec:expect EdDSA
	_, _ = jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0) // mirasec:expect EC
	_, _ = keyutil.GenerateDefaultKey() // mirasec:expect P-256
	_, _ = keyutil.GenerateKey("RSA", "", 2048) // mirasec:expect RSA
	_ = jwt.SigningMethodRS256 // mirasec:expect RS256
	_, _, _ = box.GenerateKey(nil) // mirasec:expect X25519
	_ = jwt.SigningMethodEdDSA // mirasec:expect EdDSA
	_, _ = curve25519.X25519(nil, nil) // mirasec:expect X25519
	_ = kmsapi.SHA256WithRSA // mirasec:expect SHA256WithRSA
	_, _ = pemutil.Read("key.pem") // mirasec:expect PRIVATE-KEY
	_, _ = jose.ParseKey(nil) // mirasec:expect PRIVATE-KEY
	_, _ = tls.X509KeyPair(nil, nil) // mirasec:expect X.509
	_ = &tls.Certificate{ // mirasec:expect PRIVATE-KEY
		PrivateKey: k,
	}
	_ = ed25519.PublicKey(nil) // mirasec:expect Ed25519
	_ = aws.WithRSA2048Signature() // mirasec:expect RSA
	_ = mldsa.Verify(nil, nil, nil, nil) // mirasec:safe ML-DSA
	switch curveName {
	case "P-256", "P-384": // mirasec:expect P-256,P-384
	case "P-521": // mirasec:expect P-521
	}
}
