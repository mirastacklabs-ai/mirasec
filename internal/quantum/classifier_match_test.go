package quantum

import (
	"context"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestClassify_TokenBoundaryMatching(t *testing.T) {
	policies := map[string]Policy{
		"default": LoadDefaultPolicy(),
		"yaml":    LoadPolicyFromPaths([]string{"../../signatures/standards/quantum-policy.yaml"}),
	}
	vulnerable := []string{"RSA", "RSA-2048", "ECDSA", "ECDH", "EC-P256", "rsa-generatekey", "ECDSA-P256", "SHA256withRSA"}
	safe := []string{"SecureRandom", "OS-URANDOM-SECRETS", "IMPORT-JAVA-SECURITY", "SECRET", "ARSAT"}
	for pn, pol := range policies {
		c := NewClassifier(pol)
		for _, n := range vulnerable {
			if f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n}); !f.Vulnerable {
				t.Errorf("%s: %q should be vulnerable", pn, n)
			}
		}
		for _, n := range safe {
			if f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n}); f.Vulnerable {
				t.Errorf("%s: %q must not be vulnerable", pn, n)
			}
		}
	}
}
