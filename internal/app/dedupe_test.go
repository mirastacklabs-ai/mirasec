package app

import (
	"context"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// The cryptoapp fixture has exactly 3 distinct crypto sites; several signatures
// matching one line must not multiply findings.
func TestApp_ScanSource_OneFindingPerAlgorithmSite(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	id, err := a.ScanSource(ctx, SourceScanRequest{Path: fixture})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.Wait(ctx, id, 60*time.Second, nil)
	if err != nil || job.Status != models.ScanStatusCompleted {
		t.Fatalf("scan: %v %+v", err, job)
	}
	s, err := a.Summary(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if s.Vulnerable != 3 {
		t.Fatalf("Vulnerable = %d, want 3 distinct sites: %+v", s.Vulnerable, s.Top)
	}
	seen := map[string]bool{}
	for _, f := range s.Top {
		k := f.Asset + "@" + f.Location
		if seen[k] {
			t.Fatalf("duplicate finding %s", k)
		}
		seen[k] = true
	}
}
