package quantum

import (
	"context"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestClassifier_JOSEAndJCASignatureNames(t *testing.T) {
	c := NewClassifier(LoadDefaultPolicy())
	rows := []struct {
		name     string
		vuln     bool
		priority string
	}{
		{"RS256", true, "P1"}, {"RS512", true, "P1"}, {"ES256", true, "P1"}, {"ES256K", true, "P1"},
		{"PS256", true, "P1"}, {"PS384", true, "P1"},
		// direct JCA names stay P0
		{"EDDSA", true, "P0"}, {"ED25519", true, "P0"},
		{"SHA256WITHECDSAINP1363FORMAT", true, "P0"}, {"SHA256WITHRSA", true, "P0"},
		{"SECURERANDOM", false, "P3"},
	}
	for _, r := range rows {
		f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: r.name})
		if f.Vulnerable != r.vuln || f.Priority != r.priority {
			t.Errorf("%s: vulnerable=%v priority=%s, want %v %s", r.name, f.Vulnerable, f.Priority, r.vuln, r.priority)
		}
	}
}
