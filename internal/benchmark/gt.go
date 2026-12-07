// Package benchmark scores mirasec scans of pinned real repositories against
// committed ground truth (plan sections B and C).
package benchmark

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
)

// GroundTruth is one testdata/benchmark/<name>.yaml file (plan B.1).
type GroundTruth struct {
	Name           string          `yaml:"name"`
	Repo           string          `yaml:"repo"`
	Commit         string          `yaml:"commit"`
	License        string          `yaml:"license"`
	Extensions     []string        `yaml:"extensions"`
	Expect         Expect          `yaml:"expect"`
	Baseline       string          `yaml:"baseline"`
	Dirs           Dirs            `yaml:"dirs"`
	Method         Method          `yaml:"method"`
	Decisions      []Decision      `yaml:"decisions"`
	Sites          []Site          `yaml:"sites"`
	Rejected       []Rejected      `yaml:"rejected"`
	FalsePositives []FalsePositive `yaml:"falsePositives"`
}

// Expect holds optional run expectations.
type Expect struct {
	Coverage string `yaml:"coverage"`
	ExitCode *int   `yaml:"exitCode"`
}

// Dirs is informational.
type Dirs struct {
	Main      []string `yaml:"main"`
	Test      []string `yaml:"test"`
	Vendored  []string `yaml:"vendored"`
	Generated []string `yaml:"generated"`
}

// Method records how the ground truth was produced.
type Method struct {
	APIList    string   `yaml:"apiList"`
	Greps      []string `yaml:"greps"`
	Candidates int      `yaml:"candidates"`
}

// Decision is a group decision over candidate lines.
type Decision struct {
	ID      string `yaml:"id"`
	Match   string `yaml:"match"`
	Verdict string `yaml:"verdict"`
	Why     string `yaml:"why"`
}

// Site is one ground-truth crypto site (plan B.3).
type Site struct {
	Path              string `yaml:"path"`
	Line              int    `yaml:"line"`
	Asset             string `yaml:"asset"`
	Class             string `yaml:"class"`
	QuantumVulnerable bool   `yaml:"quantumVulnerable"`
	PQCReady          bool   `yaml:"pqcReady"`
	Scope             string `yaml:"scope"`
	Heuristic         bool   `yaml:"heuristic"`
	Decision          string `yaml:"decision"`
	Note              string `yaml:"note"`
}

// Rejected is an individually judged candidate that is not a site.
type Rejected struct {
	Path string `yaml:"path"`
	Line int    `yaml:"line"`
	Why  string `yaml:"why"`
}

// FalsePositive labels a finding judged wrong.
type FalsePositive struct {
	Path   string `yaml:"path"`
	Line   int    `yaml:"line"`
	Asset  string `yaml:"asset"`
	Reason string `yaml:"reason"`
}

// Load reads and strictly parses a GT file. The name field must equal the file name.
func Load(file string) (GroundTruth, error) {
	var gt GroundTruth
	b, err := os.ReadFile(file) //nolint:gosec // path chosen by the caller
	if err != nil {
		return gt, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&gt); err != nil && !errors.Is(err, io.EOF) {
		return gt, fmt.Errorf("parse %s: %w", file, err)
	}
	if want := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file)); gt.Name != want {
		return gt, fmt.Errorf("%s: name %q must equal the file name %q", file, gt.Name, want)
	}
	return gt, nil
}

var (
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	classes  = map[string]bool{"key-establishment": true, "signature": true, "pke": true, "kem": true, "symmetric": true, "hash": true, "config": true}
	scopes   = map[string]bool{scanner.ScopeMain: true, scanner.ScopeTest: true, scanner.ScopeVendored: true}
)

// Validate checks the schema and the invariants of plan C.2 "GT valid".
func (g GroundTruth) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if g.Name == "" {
		add("name is empty")
	}
	if g.Repo == "" {
		add("repo is empty")
	}
	if !commitRe.MatchString(g.Commit) {
		add("commit %q is not 40 lowercase hex", g.Commit)
	}
	if len(g.Extensions) == 0 {
		add("extensions is empty")
	}
	exts := map[string]bool{}
	for _, e := range g.Extensions {
		if !strings.HasPrefix(e, ".") || len(e) < 2 || e != strings.ToLower(e) {
			add("extension %q must be lowercase with a leading dot", e)
		}
		exts[e] = true
	}
	switch g.Expect.Coverage {
	case "", "complete", "incomplete":
	default:
		add("expect.coverage %q must be complete or incomplete", g.Expect.Coverage)
	}
	decisions := map[string]bool{}
	for _, d := range g.Decisions {
		if d.ID == "" || decisions[d.ID] {
			add("decision id %q is empty or duplicated", d.ID)
		}
		decisions[d.ID] = true
		if d.Verdict != "site" && d.Verdict != "not-a-site" {
			add("decision %s: verdict %q must be site or not-a-site", d.ID, d.Verdict)
		}
		if _, err := regexp.Compile(d.Match); err != nil {
			add("decision %s: bad match regex: %v", d.ID, err)
		}
	}
	seen := map[string]bool{}
	gated := 0
	for _, s := range g.Sites {
		if s.QuantumVulnerable && s.Scope == scanner.ScopeMain {
			gated++
		}
		id := fmt.Sprintf("%s:%d", s.Path, s.Line)
		if s.Path == "" || strings.Contains(s.Path, `\`) || strings.HasPrefix(s.Path, "/") {
			add("site %s: path must be repo-relative with forward slashes", id)
			continue
		}
		if s.Line < 1 {
			add("site %s: line must be >= 1", id)
		}
		if seen[id] {
			add("site %s: duplicate (path, line)", id)
		}
		seen[id] = true
		if s.Asset == "" {
			add("site %s: asset is empty", id)
		}
		if !classes[s.Class] {
			add("site %s: class %q is not valid", id, s.Class)
		}
		if s.PQCReady && s.QuantumVulnerable {
			add("site %s: pqcReady and quantumVulnerable are mutually exclusive", id)
		}
		if s.Decision != "" && !decisions[s.Decision] {
			add("site %s: unknown decision %q", id, s.Decision)
		}
		if !exts[strings.ToLower(path.Ext(s.Path))] {
			add("site %s: extension not in extensions", id)
		}
		switch {
		case !scopes[s.Scope]:
			add("site %s: scope %q is not valid", id, s.Scope)
		case s.Scope != scanner.Scope(s.Path):
			// B.4 exception: inline #[cfg(test)] modules in .rs files.
			if !strings.EqualFold(path.Ext(s.Path), ".rs") || s.Scope != scanner.ScopeTest || scanner.Scope(s.Path) != scanner.ScopeMain {
				add("site %s: scope %q != scanner.Scope %q", id, s.Scope, scanner.Scope(s.Path))
			}
		}
	}
	if gated == 0 {
		add("no main-scope quantumVulnerable site: an empty or truncated ground truth would pass every gate")
	}
	return errors.Join(errs...)
}
