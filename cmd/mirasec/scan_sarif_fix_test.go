package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestSarifPrefix(t *testing.T) {
	base := t.TempDir() // absolute and valid on every OS
	cwd := filepath.Join(base, "repo")
	cases := []struct{ root, want string }{
		{cwd, ""},
		{filepath.Join(cwd, "svc", "api"), "svc/api"},
		{filepath.Join(base, "elsewhere", "x"), ""},
		{filepath.Join(cwd, "..", "other"), ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := sarifPrefix(cwd, c.root); got != c.want {
			t.Errorf("sarifPrefix(%q)=%q want %q", c.root, got, c.want)
		}
	}
}

func TestSarifFindingsExpandCapAndOmit(t *testing.T) {
	multi, noloc, capped := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	var many []models.Evidence
	for i := 0; i < sarifMaxPerAsset+7; i++ {
		many = append(many, models.Evidence{File: fmt.Sprintf("f%03d.go", i), LineStart: 1, Snippet: "x"})
	}
	assets := map[uuid.UUID]models.CryptoAsset{
		multi:  {ID: multi, Name: "RSA", Evidence: []models.Evidence{{File: "a.go", LineStart: 3}, {File: "b.go", LineStart: 4}}},
		noloc:  {ID: noloc, Name: "AES"},
		capped: {ID: capped, Name: "DES", Evidence: many},
	}
	qf := func(id uuid.UUID) models.QuantumFinding {
		return models.QuantumFinding{AssetID: id, Vulnerable: true, Reason: "r", Priority: "P1"}
	}
	var stderr bytes.Buffer
	got := sarifFindings([]models.QuantumFinding{qf(multi), qf(noloc), qf(capped), {AssetID: multi}}, assets, "svc", &stderr)
	if want := 2 + sarifMaxPerAsset; len(got) != want {
		t.Fatalf("got %d findings want %d", len(got), want)
	}
	if got[0].File != "svc/a.go" || got[1].File != "svc/b.go" {
		t.Errorf("prefix/expansion wrong: %q %q", got[0].File, got[1].File)
	}
	msg := stderr.String()
	if !strings.Contains(msg, "1 findings without a source location omitted from SARIF") {
		t.Errorf("missing omit warning: %q", msg)
	}
	if strings.Count(msg, "without a source location") != 1 {
		t.Errorf("warning must appear once: %q", msg)
	}
	if !strings.Contains(msg, "truncated") {
		t.Errorf("missing truncation note: %q", msg)
	}
}

func TestCLI_ScanSource_SarifURIsRelativeToCwd(t *testing.T) {
	t.Chdir("../..")
	code, out, errs := runArgs("scan", "source", "testdata/fixtures/cryptoapp", "--format", "sarif", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	validateSARIF(t, out)
	var log struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					P struct {
						A struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil || len(log.Runs[0].Results) == 0 {
		t.Fatalf("bad sarif: %v", err)
	}
	for _, r := range log.Runs[0].Results {
		if u := r.Locations[0].P.A.URI; !strings.HasPrefix(u, "testdata/fixtures/cryptoapp/") {
			t.Errorf("uri not cwd-relative: %q", u)
		}
	}
}
