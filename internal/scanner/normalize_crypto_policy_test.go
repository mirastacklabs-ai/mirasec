package scanner

import (
	"testing"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestProducePolicy_EmbeddedWhenNoPath(t *testing.T) {
	t.Chdir(t.TempDir()) // no signatures/ or dev/ on disk
	det := models.Detection{
		ID:            uuid.Must(uuid.NewV4()),
		Language:      "go",
		DetectorName:  "codescan",
		ComponentName: "RSA-2048",
		Evidence:      []models.Evidence{{File: "main.go", LineStart: 1, LineEnd: 1}},
		Confidence:    0.9,
	}
	assets, findings := ProduceCryptoAssetsAndFindings(uuid.Nil, []models.Detection{det}, "")
	if len(assets) != 1 || len(findings) != 1 {
		t.Fatalf("assets=%d findings=%d", len(assets), len(findings))
	}
	if !findings[0].Vulnerable {
		t.Fatalf("expected RSA finding to be vulnerable: %+v", findings[0])
	}
}
