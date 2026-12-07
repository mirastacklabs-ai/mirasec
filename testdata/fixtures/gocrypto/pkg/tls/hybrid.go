package tlsdemo

import "crypto/tls"

func Hybrid() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // mirasec:safe TLS-KEX-HYBRID-MLKEM
	}
}
