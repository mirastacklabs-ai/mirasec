package app

import (
	"context"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestSummary_OrdersByPriority(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	scanID := uuid.Must(uuid.NewV4())
	now := time.Now().UTC()
	if err := a.Store.CreateScanJob(ctx, models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusCompleted, CreatedAt: now,
		Metadata: map[string]any{"scanType": "sourcecode"}}); err != nil {
		t.Fatal(err)
	}
	add := func(name, prio string, vulnerable bool, file string, line int) {
		asset := models.CryptoAsset{ID: uuid.Must(uuid.NewV4()), ScanID: scanID, AssetType: "algorithm", Name: name, Usage: "signature",
			Evidence: []models.Evidence{{File: file, LineStart: line}}, DiscoveredAt: now}
		if err := a.Store.CreateCryptoAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		f := models.QuantumFinding{ID: uuid.Must(uuid.NewV4()), ScanID: scanID, AssetID: asset.ID, Vulnerable: vulnerable, Reason: "r-" + name,
			Priority: prio, RecommendedTarget: "ML-DSA"}
		if err := a.Store.CreateQuantumFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	add("a-low", "low", true, "x.go", 1)
	add("b-critical", "critical", true, "y.go", 22)
	add("c-high", "high", true, "z.go", 3)
	add("d-safe", "critical", false, "w.go", 4)

	s, err := a.Summary(ctx, scanID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Vulnerable != 3 || s.ByPriority["critical"] != 1 || s.ByPriority["high"] != 1 || s.ByPriority["low"] != 1 {
		t.Fatalf("counts: %+v", s)
	}
	var got []string
	for _, f := range s.Top {
		got = append(got, f.Priority)
	}
	if len(got) != 3 || got[0] != "critical" || got[1] != "high" || got[2] != "low" {
		t.Fatalf("order = %v", got)
	}
	if s.Top[0].Asset != "b-critical" || s.Top[0].Location != "y.go:22" || s.Top[0].RecommendedTarget != "ML-DSA" {
		t.Fatalf("top[0] = %+v", s.Top[0])
	}
	if s.ScanType != "sourcecode" || s.Status != models.ScanStatusCompleted {
		t.Fatalf("summary header: %+v", s)
	}
}

func TestSummary_CapsTopAtTen(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	scanID := uuid.Must(uuid.NewV4())
	if err := a.Store.CreateScanJob(ctx, models.ScanJob{ID: scanID, Status: models.ScanStatusCompleted, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ {
		id := uuid.Must(uuid.NewV4())
		_ = a.Store.CreateCryptoAsset(ctx, models.CryptoAsset{ID: id, ScanID: scanID, Name: "n", DiscoveredAt: time.Now().UTC()})
		_ = a.Store.CreateQuantumFinding(ctx, models.QuantumFinding{ID: uuid.Must(uuid.NewV4()), ScanID: scanID, AssetID: id, Vulnerable: true, Priority: "P1"})
	}
	s, err := a.Summary(ctx, scanID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Vulnerable != 15 || len(s.Top) != 10 {
		t.Fatalf("vulnerable=%d top=%d", s.Vulnerable, len(s.Top))
	}
}

func TestStatus_UnknownScanIsError(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	if _, err := a.Status(context.Background(), uuid.Must(uuid.NewV4())); err == nil {
		t.Fatal("expected not-found error")
	}
}

func summaryScan(t *testing.T, a *App, md map[string]any) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV4())
	if err := a.Store.CreateScanJob(context.Background(), models.ScanJob{ID: id, Status: models.ScanStatusCompleted, CreatedAt: time.Now().UTC(), Metadata: md}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSummary_ResultValues(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	incomplete := map[string]any{"coverage": map[string]any{"overall": "incomplete", "reasons": []any{"ruby: 3 crypto-relevant files, no public-key rules"}, "languages": []any{}}}
	complete := map[string]any{"coverage": map[string]any{"overall": "complete", "languages": []any{}}}

	for name, tc := range map[string]struct {
		md   map[string]any
		vuln bool
		want string
	}{
		"endpoint without coverage": {map[string]any{"scanType": scan.ScanTypeEndpoint}, false, "no-vulnerable-findings"},
		"complete":                  {complete, false, "no-vulnerable-findings"},
		"incomplete":                {incomplete, false, "incomplete"},
		"vulnerable beats coverage": {incomplete, true, "vulnerable"},
	} {
		id := summaryScan(t, a, tc.md)
		if tc.vuln {
			as := models.CryptoAsset{ID: uuid.Must(uuid.NewV4()), ScanID: id, Name: "RSA", Usage: "signature", Confidence: 0.6,
				Metadata:     map[string]any{"scope": "test", "heuristic": true},
				DiscoveredAt: time.Now().UTC()}
			_ = a.Store.CreateCryptoAsset(ctx, as)
			_ = a.Store.CreateQuantumFinding(ctx, models.QuantumFinding{ID: uuid.Must(uuid.NewV4()), ScanID: id, AssetID: as.ID, Vulnerable: true, Priority: "P1"})
		}
		s, err := a.Summary(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Result != tc.want {
			t.Errorf("%s: result = %q, want %q", name, s.Result, tc.want)
		}
		if tc.md["coverage"] != nil && (s.Coverage == nil || s.Coverage.Overall != tc.md["coverage"].(map[string]any)["overall"]) {
			t.Errorf("%s: coverage = %+v", name, s.Coverage)
		}
		if tc.vuln {
			if s.ByScope["test"] != 1 || len(s.Top) != 1 || s.Top[0].Scope != "test" || !s.Top[0].Heuristic || s.Top[0].Confidence != 0.6 {
				t.Errorf("%s: scope/heuristic: %+v %+v", name, s.ByScope, s.Top)
			}
		}
	}
}

func TestSummary_ResultOnlyWhenCompleted(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	for _, st := range []string{models.ScanStatusRunning, models.ScanStatusFailed} {
		id := uuid.Must(uuid.NewV4())
		if err := a.Store.CreateScanJob(context.Background(), models.ScanJob{ID: id, Status: st, CreatedAt: time.Now().UTC(), Metadata: map[string]any{"scanType": "sourcecode"}}); err != nil {
			t.Fatal(err)
		}
		s, err := a.Summary(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Result != "" {
			t.Errorf("%s: result = %q, want none", st, s.Result)
		}
	}
}

func TestSummary_SourceScanWithoutCoverageIsIncomplete(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	for name, tc := range map[string]struct {
		md   map[string]any
		want string
	}{
		"source, none recorded": {map[string]any{"scanType": "sourcecode"}, "incomplete"},
		"source, empty":         {map[string]any{"scanType": "sourcecode", "coverage": map[string]any{}}, "incomplete"},
		"source, bogus overall": {map[string]any{"scanType": "sourcecode", "coverage": map[string]any{"overall": "bogus"}}, "incomplete"},
		"endpoint, none":        {map[string]any{"scanType": scan.ScanTypeEndpoint}, "no-vulnerable-findings"},
		"no scanType, none":     {map[string]any{}, "incomplete"},
		"unknown type, none":    {map[string]any{"scanType": "legacy"}, "incomplete"},
		"network discovery":     {map[string]any{"scanType": models.ScanTypeNetworkDiscovery}, "no-vulnerable-findings"},
	} {
		id := summaryScan(t, a, tc.md)
		s, err := a.Summary(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Result != tc.want {
			t.Errorf("%s: result = %q, want %q", name, s.Result, tc.want)
		}
	}
	s, _ := a.Summary(ctx, summaryScan(t, a, map[string]any{"scanType": "sourcecode"}))
	if s.Coverage == nil || s.Coverage.Reasons[0] != "coverage not recorded" {
		t.Errorf("coverage = %+v", s.Coverage)
	}
}

func TestTruncationOf(t *testing.T) {
	md := map[string]any{"walkStats": map[string]any{"droppedMatches": 9.0, "truncatedPatterns": 3.0, "truncatedFiles": 2.0}}
	if p, f := truncationOf(md); p != 3 || f != 2 {
		t.Fatalf("got %d %d", p, f)
	}
	if p, f := truncationOf(map[string]any{}); p != 0 || f != 0 {
		t.Fatalf("empty: %d %d", p, f)
	}
}

func TestExclusionStatsOf(t *testing.T) {
	md := map[string]any{"walkStats": map[string]any{"skippedExcluded": 7.0, "excludeUnmatched": []any{"dir x"}}}
	n, un := exclusionStatsOf(md)
	if n != 7 || len(un) != 1 || un[0] != "dir x" {
		t.Fatalf("got %d %v", n, un)
	}
}
