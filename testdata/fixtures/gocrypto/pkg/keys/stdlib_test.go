package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestKey(t *testing.T) {
	_, _ = rsa.GenerateKey(rand.Reader, 2048) // mirasec:expect RSA scope=test
}
