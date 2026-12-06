package app

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// Every crypto site of the cryptoapp fixture is one finding, reported once:
// several signatures matching one line must not multiply findings, and no site
// may be lost to another match in the same file.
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
	want := []string{
		"RSA@Crypto.java:7", "EC@Crypto.java:11", "RSA@KeyGen.java:5", "RSA/ECB/PKCS1PADDING@Wrap.java:5",
		"RSA@crypto_util.py:4", "EC@crypto_util.py:4", "RSA@crypto_util.py:8", "EC@crypto_util.py:9",
		"RSA@main.go:15", "ECDSA@main.go:25",
	}
	if s.Vulnerable != len(want) {
		t.Fatalf("Vulnerable = %d, want %d: %+v", s.Vulnerable, len(want), s.Top)
	}
	var got []string
	seen := map[string]bool{}
	for _, f := range s.Top {
		k := f.Asset + "@" + f.Location
		if seen[k] {
			t.Fatalf("duplicate finding %s", k)
		}
		seen[k] = true
		got = append(got, k)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sites differ.\n got: %v\nwant: %v", got, want)
	}
}
