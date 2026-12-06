package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

var covIDs = [2]uuid.UUID{uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())}

// covBackend serves an incomplete scan with a heuristic test-scope RSA finding
// and a TLS key-establishment finding.
type covBackend struct{ fakeBackend }

func (*covBackend) Summary(_ context.Context, id uuid.UUID) (*app.ScanSummary, error) {
	return &app.ScanSummary{ScanID: id, Status: models.ScanStatusCompleted, Vulnerable: 2, Result: "vulnerable",
		ByPriority: map[string]int{"P0": 2}, ByScope: map[string]int{"main": 1, "test": 1},
		Coverage: &scanner.Coverage{Overall: "incomplete", Reasons: []string{"ruby: 4 crypto-relevant files, no public-key rules"},
			Languages: []scanner.LanguageCoverage{{Language: "ruby", Files: 9, CryptoRelevantFiles: 4, Status: "not-covered"}}},
		Top: []app.FindingRef{{Asset: "RSA", Location: "a.rb:3", Priority: "P0", Scope: "test", Heuristic: true}}}, nil
}

func (*covBackend) QuantumFindings(context.Context, uuid.UUID) ([]models.QuantumFinding, error) {
	return []models.QuantumFinding{
		{AssetID: covIDs[0], Vulnerable: true, Priority: "P0", Reason: "public_key_shor"},
		{AssetID: covIDs[1], Vulnerable: true, Priority: "P0", Reason: "public_key_shor"},
	}, nil
}

func (*covBackend) Assets(context.Context, uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	return map[uuid.UUID]models.CryptoAsset{
		covIDs[0]: {ID: covIDs[0], Name: "RSA", Usage: "signature", Confidence: 0.6,
			Evidence: []models.Evidence{{File: "lib/a.rb", LineStart: 3}}, Metadata: map[string]any{"scope": "test", "heuristic": true}},
		covIDs[1]: {ID: covIDs[1], Name: "TLS-KEX-CLASSICAL", Usage: "key_exchange", Confidence: 0.8,
			Evidence: []models.Evidence{{File: "srv.go", LineStart: 10}}, Metadata: map[string]any{"scope": "main"}},
	}, nil
}

func TestScanSummaryCarriesResultCoverageScope(t *testing.T) {
	c := newClient(t, &covBackend{})
	res := c.call("get_scan_status", map[string]any{"scanId": fakeID.String()})
	var v struct {
		Result   string
		ByScope  map[string]int
		Coverage struct {
			Overall   string
			Reasons   []string
			Languages []struct{ Language, Status string }
		}
		Top []struct {
			Scope     string
			Heuristic bool
		}
	}
	if err := json.Unmarshal([]byte(text(t, res)), &v); err != nil {
		t.Fatal(err)
	}
	if v.Result != "vulnerable" || v.ByScope["test"] != 1 || v.Coverage.Overall != "incomplete" ||
		len(v.Coverage.Languages) != 1 || v.Coverage.Languages[0].Status != "not-covered" ||
		len(v.Top) != 1 || v.Top[0].Scope != "test" || !v.Top[0].Heuristic {
		t.Fatalf("summary = %s", text(t, res))
	}
}

func TestGetQuantumRowsAndResult(t *testing.T) {
	c := newClient(t, &covBackend{})
	res := c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String(), "profile": "us-eo14412"})
	var r struct {
		Result   string
		Coverage struct{ Overall string }
		Findings []struct {
			Asset, Location, Scope, Deadline string
			Heuristic                        bool
			Confidence                       float64
		}
	}
	if err := json.Unmarshal([]byte(text(t, res)), &r); err != nil {
		t.Fatal(err)
	}
	if r.Result != "vulnerable" || r.Coverage.Overall != "incomplete" || len(r.Findings) != 2 {
		t.Fatalf("readiness = %s", text(t, res))
	}
	rsa, tls := r.Findings[0], r.Findings[1]
	if rsa.Asset != "RSA" || rsa.Location != "lib/a.rb:3" || rsa.Scope != "test" || !rsa.Heuristic || rsa.Confidence != 0.6 {
		t.Errorf("rsa row = %+v", rsa)
	}
	// TLS key establishment carries the key-establishment deadline (2030, not the signature date)
	if tls.Asset != "TLS-KEX-CLASSICAL" || tls.Scope != "main" || tls.Heuristic || tls.Deadline != "2030-12-31" {
		t.Errorf("tls row = %+v", tls)
	}
}

func TestToolDescriptionsMentionCoverage(t *testing.T) {
	got := map[string]string{}
	for _, d := range toolDefs() {
		got[d.Name] = d.Description
	}
	for _, n := range []string{"scan_source", "get_scan_status", "get_quantum_readiness"} {
		if !strings.Contains(got[n], "coverage") {
			t.Errorf("%s description must mention coverage: %q", n, got[n])
		}
	}
}

// runningBackend reports a scan that has not finished.
type runningBackend struct{ covBackend }

func (*runningBackend) Summary(_ context.Context, id uuid.UUID) (*app.ScanSummary, error) {
	return &app.ScanSummary{ScanID: id, Status: models.ScanStatusRunning}, nil
}

func TestUnfinishedScanHasNoResult(t *testing.T) {
	c := newClient(t, &runningBackend{})
	st := text(t, c.call("get_scan_status", map[string]any{"scanId": fakeID.String()}))
	if strings.Contains(st, `"result"`) {
		t.Fatalf("status of a running scan must omit result: %s", st)
	}
	q := text(t, c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String()}))
	if strings.Contains(q, `"result"`) || !strings.Contains(q, "not finished") {
		t.Fatalf("readiness of a running scan: %s", q)
	}
}

func TestReadinessOmitsNilCoverageAndScope(t *testing.T) {
	c := newClient(t, &profileBackend{})
	q := text(t, c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String()}))
	if strings.Contains(q, `"coverage"`) || strings.Contains(q, `"byScope"`) {
		t.Fatalf("nil keys must be omitted: %s", q)
	}
}
