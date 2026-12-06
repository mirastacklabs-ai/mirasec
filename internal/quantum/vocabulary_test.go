package quantum

import (
	"context"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// The TLS-KEX names, FFDHE and brainpool classify the same under the embedded
// YAML and the built-in fallback policy.
func TestVocabulary_FallbackMatchesYAML(t *testing.T) {
	ps := testPolicies(t)
	cases := []struct{ at, name string }{
		{"protocol", "TLS-KEX-CLASSICAL"}, {"protocol", "TLS-KEX-CONFIGURABLE"}, {"protocol", "TLS-KEX-LIBRARY-DEFAULT"},
		{"protocol", "TLS-KEX-HYBRID-MLKEM"}, {"algorithm", "FFDHE2048"}, {"algorithm", "BRAINPOOLP256R1"}, {"protocol", "TLS 1.3"},
	}
	for _, c := range cases {
		a := models.CryptoAsset{AssetType: c.at, Name: c.name}
		want := NewClassifier(ps["yaml"]).Classify(context.Background(), a)
		got := NewClassifier(ps["fallback"]).Classify(context.Background(), a)
		if got.Vulnerable != want.Vulnerable || got.Priority != want.Priority || got.Reason != want.Reason || (strings.HasPrefix(c.name, "TLS-KEX") && got.Notes != want.Notes) {
			t.Errorf("%s: fallback %+v != yaml %+v", c.name, got, want)
		}
		if want.Reason == "no_policy_match" {
			t.Errorf("%s: no policy row", c.name)
		}
	}
}
