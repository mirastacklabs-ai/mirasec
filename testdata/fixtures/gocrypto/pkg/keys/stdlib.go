package keys

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

func Generate(curve elliptic.Curve) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048) // mirasec:expect RSA
	_ = k
	_, _ = ecdsa.GenerateKey(curve, rand.Reader) // mirasec:expect ECDSA
	_ = elliptic.P384()                          // mirasec:expect EC
	_, _ = ecdh.X25519().GenerateKey(rand.Reader) // mirasec:expect ECDH
	_, _, _ = ed25519.GenerateKey(rand.Reader)   // mirasec:expect Ed25519
	// rsa.GenerateKey(rand.Reader, 2048) is only mentioned in this comment
	_ = &rsa.PublicKey{N: nil, E: 65537} // mirasec:expect RSA
	_ = dsa.GenerateKey // not a call: unmarked
	_ = dsa.Sign(nil, nil, nil, nil) // mirasec:expect DSA
}

func Sign(k *rsa.PrivateKey, pub *rsa.PublicKey, h, d, sig []byte) {
	_, _ = rsa.SignPKCS1v15(rand.Reader, k, 0, h) // mirasec:expect RSASSA-PKCS1-v1_5
	_, _ = rsa.SignPSS(rand.Reader, k, 0, h, nil) // mirasec:expect RSA-PSS
	_, _ = rsa.EncryptOAEP(nil, rand.Reader, pub, d, nil) // mirasec:expect RSA-OAEP
	_ = ecdsa.VerifyASN1(nil, h, sig) // mirasec:expect ECDSA
}

func Certs() {
	_ = x509.SHA256WithRSA // mirasec:expect SHA256WithRSA
	_ = x509.ECDSAWithSHA384 // mirasec:expect ECDSAWithSHA384
	_ = x509.SHA256WithRSAPSS // mirasec:expect SHA256WithRSAPSS
	_ = x509.PureEd25519 // mirasec:expect Ed25519
	_, _ = x509.CreateCertificate(rand.Reader, nil, nil, nil, nil) // mirasec:expect X.509
	_, _ = x509.MarshalPKIXPublicKey(nil) // mirasec:expect PUBLIC-KEY
	_, _ = x509.MarshalPKCS8PrivateKey(nil) // mirasec:expect PRIVATE-KEY
	_, _ = x509.ParsePKCS1PrivateKey(nil) // mirasec:expect RSA
}
