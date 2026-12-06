package tlsdemo

import "crypto/tls"

func Default() *tls.Config {
	return &tls.Config{ // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
		MinVersion: tls.VersionTLS12,
	}
}
