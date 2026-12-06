package tlsdemo

import "crypto/tls"

func Classical() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}, // mirasec:expect TLS-KEX-CLASSICAL
	}
}
