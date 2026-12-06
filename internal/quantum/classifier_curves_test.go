package quantum

import (
	"context"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// Curve names captured from source (rust-openssl EcGroup::from_curve_name)
// must classify as vulnerable under every policy: an unmatched name would be
// reported not vulnerable.
func TestClassify_CapturedCurveNames(t *testing.T) {
	names := []string{
		"SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1", "SECP224R1",
		"SECT163K1", "SECT233R1", "SECT283K1", "SECT409R1", "SECT571K1",
		"X9_62_PRIME256V1", "X9_62_PRIME192V1", "X9_62_PRIME239V3",
		"BRAINPOOL_P256R1", "BRAINPOOLP384R1", "X25519", "X448", "EC",
	}
	for pn, pol := range testPolicies(t) {
		c := NewClassifier(pol)
		for _, n := range names {
			f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n})
			if !f.Vulnerable {
				t.Errorf("%s: %q should be vulnerable (reason %q)", pn, n, f.Reason)
			}
		}
	}
}
