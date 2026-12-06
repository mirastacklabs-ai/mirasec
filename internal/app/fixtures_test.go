package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/fixturemarks"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const fixturesRoot = "../../testdata/fixtures"

// fixtureSite is one reported (name, path:line) with the flags the markers can assert.
type fixtureSite struct {
	vulnerable bool
	scope      string
	heuristic  bool
}

// scanFixtureSites scans dir and returns every reported site keyed "NAME path:line".
// Duplicate sites fail the test: one site is one finding.
func scanFixtureSites(t *testing.T, dir string) map[string]fixtureSite {
	t.Helper()
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	id, err := a.ScanSource(ctx, SourceScanRequest{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.Wait(ctx, id, 120*time.Second, nil)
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
	sites := map[string]fixtureSite{}
	for _, f := range findings {
		as := assets[f.AssetID]
		name := as.Name
		if dn, _ := as.Metadata["detectedName"].(string); dn != "" {
			name = dn
		}
		scope, _ := as.Metadata["scope"].(string)
		heur, _ := as.Metadata["heuristic"].(bool)
		for _, ev := range as.Evidence {
			k := fmt.Sprintf("%s %s:%d", strings.ToUpper(name), ev.File, ev.LineStart)
			if _, dup := sites[k]; dup {
				t.Errorf("duplicate finding %s", k)
			}
			sites[k] = fixtureSite{vulnerable: f.Vulnerable, scope: scope, heuristic: heur}
		}
	}
	return sites
}

// checkFixtureMarks asserts the scan result against the markers of dir: the
// vulnerable sites equal the expect markers exactly; safe markers are reported
// non-vulnerable; scope and heuristic are asserted when the marker sets them.
func checkFixtureMarks(t *testing.T, dir string) {
	t.Helper()
	marks, err := fixturemarks.Load(dir)
	if err != nil || len(marks) == 0 {
		t.Fatalf("markers in %s: %d, %v", dir, len(marks), err)
	}
	sites := scanFixtureSites(t, dir)
	var want, got []string
	for _, m := range marks {
		k := fmt.Sprintf("%s %s:%d", strings.ToUpper(m.Name), m.Path, m.Line)
		if !m.Safe {
			want = append(want, k)
		}
		s, ok := sites[k]
		if !ok {
			if m.Safe {
				t.Errorf("safe site not reported: %s", k)
			}
			continue
		}
		if m.Safe && s.vulnerable {
			t.Errorf("%s must be reported non-vulnerable", k)
		}
		if m.Scope != "" && s.scope != m.Scope {
			t.Errorf("%s: scope %q, want %q", k, s.scope, m.Scope)
		}
		if m.Heuristic && !s.heuristic {
			t.Errorf("%s: want heuristic", k)
		}
	}
	for k, s := range sites {
		if s.vulnerable {
			got = append(got, k)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("vulnerable sites differ.\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Every language fixture (testdata/fixtures/*crypto, minus jvmcrypto which has
// its own test) plus cryptoapp: reported sites equal the markers.
func TestApp_ScanSource_LanguageFixtures(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join(fixturesRoot, "*crypto"))
	if err != nil {
		t.Fatal(err)
	}
	dirs = append(dirs, filepath.Join(fixturesRoot, "cryptoapp"))
	for _, dir := range dirs {
		if filepath.Base(dir) == "jvmcrypto" {
			continue
		}
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			t.Logf("skipping %s: not present", dir)
			continue
		}
		t.Run(filepath.Base(dir), func(t *testing.T) { checkFixtureMarks(t, dir) })
	}
}
