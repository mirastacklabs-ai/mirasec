package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"fmt"
)

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048) // mirasec:expect RSA
	fmt.Println(key.N.BitLen())

	sum := sha1.Sum([]byte("hello"))
	fmt.Printf("%x\n", sum)

	block, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(block)
	fmt.Println(gcm.NonceSize())

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // mirasec:expect ECDSA,EC
	fmt.Println(ec.Curve.Params().Name)
}
