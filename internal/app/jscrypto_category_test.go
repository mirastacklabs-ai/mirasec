package app

import (
	"context"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// A key-agreement algorithm captured from generateKeyPairSync is a
// key-establishment finding, not a signature.
func TestApp_ScanSource_JSKeyAgreementCategory(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	id, err := a.ScanSource(ctx, SourceScanRequest{Path: "../../testdata/fixtures/jscrypto"})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.Wait(ctx, id, 120*time.Second, nil)
	if err != nil || job.Status != models.ScanStatusCompleted {
		t.Fatalf("scan: %v %+v", err, job)
	}
	assets, err := a.Assets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, as := range assets {
		for _, ev := range as.Evidence {
			if ev.File != "keys.js" || ev.LineStart != 11 {
				continue
			}
			seen++
			if c := profile.Category(profile.Subject{Asset: as.Name, Usage: as.Usage}); c != profile.KeyEstablishment {
				t.Errorf("%s at keys.js:11: category %q, want %q", as.Name, c, profile.KeyEstablishment)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no finding at keys.js:11 (generateKeyPairSync('x25519'))")
	}
}
