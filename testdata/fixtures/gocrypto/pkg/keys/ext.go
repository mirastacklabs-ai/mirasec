package keys

import (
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
}
