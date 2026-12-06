package app

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/fixturemarks"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const jvmFixture = "../../testdata/fixtures/jvmcrypto"

func keySet(items []string) string {
	sort.Strings(items)
	return strings.Join(items, "\n")
}

// Every marked site of the JVM fixture is reported once as a vulnerable
// finding, and nothing else is: no misses, no extras.
func TestApp_ScanSource_JVMCryptoEverySite(t *testing.T) {
	marks, err := fixturemarks.Load(jvmFixture)
	if err != nil || len(marks) == 0 {
		t.Fatalf("markers: %d, %v", len(marks), err)
	}
	var want []string
	for _, m := range fixturemarks.Vulnerable(marks) {
		want = append(want, fmt.Sprintf("%s %s:%d", strings.ToUpper(m.Name), m.Path, m.Line))
	}

	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	id, err := a.ScanSource(ctx, SourceScanRequest{Path: jvmFixture})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.Wait(ctx, id, 60*time.Second, nil)
	if err != nil || job.Status != models.ScanStatusCompleted {
		t.Fatalf("scan: %v %+v", err, job)
	}
	findings, err := a.QuantumFindings(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	assets, err := a.Assets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		if !f.Vulnerable {
			continue
		}
		as := assets[f.AssetID]
		name := as.Name
		if dn, _ := as.Metadata["detectedName"].(string); dn != "" {
			name = dn
		}
		for _, ev := range as.Evidence {
			got = append(got, fmt.Sprintf("%s %s:%d", strings.ToUpper(name), ev.File, ev.LineStart))
		}
	}
	if g, w := keySet(got), keySet(want); g != w {
		t.Fatalf("vulnerable sites differ.\n got:\n%s\nwant:\n%s", g, w)
	}
}
