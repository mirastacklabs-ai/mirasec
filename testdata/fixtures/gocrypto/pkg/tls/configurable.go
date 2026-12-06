package tlsdemo

import "crypto/tls"

func Configurable(prefs []tls.CurveID) *tls.Config {
	return &tls.Config{
		CurvePreferences: prefs, // mirasec:expect TLS-KEX-CONFIGURABLE
	}
}
