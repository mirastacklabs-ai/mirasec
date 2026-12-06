package dep

import (
	"crypto/rand"
	"crypto/rsa"
)

func Vendored() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048) // mirasec:expect RSA scope=vendored
}
