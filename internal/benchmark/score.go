package benchmark

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
)

// MaxScanSeconds is the per-repo wall-time gate (15 min).
const MaxScanSeconds = 900

// Result is the scoring of one repo.
type Result struct {
	Name     string `json:"name"`
	ExitCode int    `json:"exitCode"`
	Secs     int    `json:"secs"`
	GTError  string `json:"gtError,omitempty"`

	GateSites int     `json:"gateSites"` // GT sites with quantumVulnerable && scope == main
	Matched   int     `json:"matched"`   // of those, matched by a vulnerable finding-site
	Recall    float64 `json:"recall"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	Precision float64 `json:"precision"`

	Misses         []Site          `json:"misses,omitempty"`
	UnlabelledFPs  []FindingSite   `json:"unlabelledFPs,omitempty"`
	LabelledFPs    []FindingSite   `json:"labelledFPs,omitempty"`
	NameMismatches []NameMismatch  `json:"nameMismatches,omitempty"`
	PQCTotal       int             `json:"pqcTotal"`
	PQCHits        int             `json:"pqcHits"`
	PQCVulnerable  []Site          `json:"pqcReportedVulnerable,omitempty"`
	GTHasVulnSite  bool            `json:"gtHasVulnerableSite"`
	VulnFindings   int             `json:"vulnerableFindings"`
	BaselineLost   []BaselineEntry `json:"baselineLost,omitempty"`

	Coverage     Coverage `json:"coverage"`
	HaveCoverage bool     `json:"haveCoverage"`
	HaveBaseline bool     `json:"haveBaseline"`
	ExpectCov    string   `json:"expectCoverage,omitempty"`
	ExpectExit   *int     `json:"expectExitCode,omitempty"`
}

// NameMismatch is informational: a matched pair whose names differ.
type NameMismatch struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	GT     string `json:"gt"`
	Finder string `json:"finding"`
}

// GateResult is one gate verdict.
type GateResult struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// Option adjusts Score.
type Option func(*Result, *scoreCtx)

type scoreCtx struct{ baseline []BaselineEntry }

// WithCoverage supplies the CBOM coverage property.
func WithCoverage(c Coverage) Option {
	return func(r *Result, _ *scoreCtx) { r.Coverage, r.HaveCoverage = c, true }
}

// WithBaseline supplies the v0.1.1 baseline (kafka).
func WithBaseline(b []BaselineEntry) Option {
	return func(r *Result, c *scoreCtx) { c.baseline, r.HaveBaseline = b, true }
}

func inExt(p string, exts map[string]bool) bool { return exts[strings.ToLower(path.Ext(p))] }

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

// Score applies plan C.1 matching and computes the numbers behind the C.2 gates.
func Score(gt GroundTruth, findings []FindingSite, exitCode, secs int, opts ...Option) Result {
	r := Result{Name: gt.Name, ExitCode: exitCode, Secs: secs, ExpectCov: gt.Expect.Coverage, ExpectExit: gt.Expect.ExitCode}
	ctx := &scoreCtx{}
	for _, o := range opts {
		o(&r, ctx)
	}
	if err := gt.Validate(); err != nil {
		r.GTError = err.Error()
	}
	exts := map[string]bool{}
	for _, e := range gt.Extensions {
		exts[e] = true
	}

	var fs []FindingSite
	for _, f := range findings {
		if inExt(f.Path, exts) {
			if f.Scope == "" {
				f.Scope = scanner.Scope(f.Path)
			}
			fs = append(fs, f)
		}
	}
	// vulnerable finding-sites claim GT sites first
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Vulnerable != fs[j].Vulnerable {
			return fs[i].Vulnerable
		}
		if fs[i].Path != fs[j].Path {
			return fs[i].Path < fs[j].Path
		}
		return fs[i].Line < fs[j].Line
	})
	var sites []Site
	for _, s := range gt.Sites {
		if inExt(s.Path, exts) {
			sites = append(sites, s)
		}
	}
	byPath := map[string][]int{}
	for i, s := range sites {
		byPath[s.Path] = append(byPath[s.Path], i)
	}
	siteOf := make([]int, len(fs)) // finding -> site index or -1
	findOf := make([]int, len(sites))
	for i := range siteOf {
		siteOf[i] = -1
	}
	for i := range findOf {
		findOf[i] = -1
	}
	// two phases: vulnerable finding-sites (exact, then +-1), then the rest
	for _, vulnPhase := range []bool{true, false} {
		for d := 0; d <= 1; d++ {
			for fi, f := range fs {
				if siteOf[fi] >= 0 || f.Vulnerable != vulnPhase {
					continue
				}
				best := -1
				for _, si := range byPath[f.Path] {
					if findOf[si] >= 0 || abs(sites[si].Line-f.Line) != d {
						continue
					}
					if best < 0 || sites[si].Line < sites[best].Line {
						best = si
					}
				}
				if best >= 0 {
					siteOf[fi], findOf[best] = best, fi
				}
			}
		}
	}

	// recall, PQC, misses
	for si, s := range sites {
		if s.QuantumVulnerable {
			r.GTHasVulnSite = true
		}
		if s.QuantumVulnerable && s.Scope == "main" {
			r.GateSites++
			if fi := findOf[si]; fi >= 0 && fs[fi].Vulnerable {
				r.Matched++
			} else {
				r.Misses = append(r.Misses, s)
			}
		}
		if s.PQCReady && s.Scope == "main" {
			r.PQCTotal++
			if fi := findOf[si]; fi >= 0 && fs[fi].PQC && !fs[fi].Vulnerable {
				r.PQCHits++
			}
			for _, f := range fs {
				if f.Vulnerable && f.Path == s.Path && abs(f.Line-s.Line) <= 1 {
					r.PQCVulnerable = append(r.PQCVulnerable, s)
					break
				}
			}
		}
		if fi := findOf[si]; fi >= 0 && fs[fi].Name != "" && !nameMatches(s.Asset, fs[fi].Name) {
			r.NameMismatches = append(r.NameMismatches, NameMismatch{Path: s.Path, Line: s.Line, GT: s.Asset, Finder: fs[fi].Name})
		}
	}
	sort.Slice(r.Misses, func(i, j int) bool { return siteLess(r.Misses[i], r.Misses[j]) })

	labelled := func(f FindingSite) bool {
		for _, fp := range gt.FalsePositives {
			if fp.Path == f.Path && abs(fp.Line-f.Line) <= 1 {
				return true
			}
		}
		return false
	}
	for fi, f := range fs {
		if f.Vulnerable {
			r.VulnFindings++
		}
		if !f.Vulnerable || f.Scope != "main" {
			continue
		}
		if si := siteOf[fi]; si >= 0 && sites[si].QuantumVulnerable {
			r.TP++
			continue
		}
		r.FP++
		if labelled(f) {
			r.LabelledFPs = append(r.LabelledFPs, f)
		} else {
			r.UnlabelledFPs = append(r.UnlabelledFPs, f)
		}
	}
	r.Recall, r.Precision = 1, 1
	if r.GateSites > 0 {
		r.Recall = float64(r.Matched) / float64(r.GateSites)
	}
	if r.TP+r.FP > 0 {
		r.Precision = float64(r.TP) / float64(r.TP+r.FP)
	}

	// baseline: every v0.1.1 vulnerable finding stays vulnerable at <= its priority
	for _, b := range ctx.baseline {
		if !inExt(b.Path, exts) {
			continue
		}
		ok, bestDist := false, 99
		for _, f := range fs {
			if !f.Vulnerable || f.Path != b.Path || abs(f.Line-b.Line) > 1 {
				continue
			}
			if d := abs(f.Line - b.Line); d < bestDist {
				bestDist = d
			}
			if prioRank(f.Priority) >= 0 && prioRank(f.Priority) <= prioRank(b.Priority) {
				ok = true
			}
		}
		if !ok && !labelled(FindingSite{Path: b.Path, Line: b.Line}) {
			r.BaselineLost = append(r.BaselineLost, b)
		}
	}
	return r
}

func siteLess(a, b Site) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	return a.Line < b.Line
}

func nameMatches(gtAsset, name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, a := range strings.Split(gtAsset, ",") {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == n || strings.Contains(a, n) || strings.Contains(n, a) {
			return true
		}
	}
	return false
}

// Gates returns the plan C.2 verdicts.
func (r Result) Gates() []GateResult {
	var g []GateResult
	add := func(name string, pass bool, f string, a ...any) {
		g = append(g, GateResult{Name: name, Pass: pass, Detail: fmt.Sprintf(f, a...)})
	}
	add("exit", r.ExitCode == 0 || r.ExitCode == 1 || r.ExitCode == 3, "exit %d (valid: 0, 1, 3)", r.ExitCode)
	add("gt-valid", r.GTError == "", "%s", orStr(r.GTError, "ok"))
	add("recall", r.Matched*100 >= 95*r.GateSites, "%d/%d = %.3f (need >= 0.95)", r.Matched, r.GateSites, r.Recall)
	add("precision", r.TP*100 >= 90*(r.TP+r.FP) && len(r.UnlabelledFPs) == 0,
		"%d TP, %d FP (%d unlabelled) = %.3f (need >= 0.90 and 0 unlabelled)", r.TP, r.FP, len(r.UnlabelledFPs), r.Precision)
	clean := !r.GTHasVulnSite || (r.VulnFindings >= 1 && r.ExitCode == 1)
	add("no-false-clean", clean, "vulnerable findings %d, exit %d, GT has vulnerable site: %v", r.VulnFindings, r.ExitCode, r.GTHasVulnSite)
	add("pqc-ready", r.PQCTotal == 0 || (r.PQCHits*100 >= 95*r.PQCTotal && len(r.PQCVulnerable) == 0),
		"%d/%d hits, %d reported vulnerable", r.PQCHits, r.PQCTotal, len(r.PQCVulnerable))
	add("baseline", len(r.BaselineLost) == 0, "%d lost", len(r.BaselineLost))
	expectOK, detail := true, "none"
	if r.ExpectCov != "" {
		detail = "coverage " + r.ExpectCov
		if !r.HaveCoverage || r.Coverage.Overall != r.ExpectCov {
			expectOK, detail = false, fmt.Sprintf("coverage %q, want %q", r.Coverage.Overall, r.ExpectCov)
		}
	}
	if r.ExpectExit != nil && *r.ExpectExit != r.ExitCode {
		expectOK, detail = false, fmt.Sprintf("exit %d, want %d", r.ExitCode, *r.ExpectExit)
	}
	add("expect", expectOK, "%s", detail)
	add("time", r.Secs <= MaxScanSeconds, "%ds (max %d)", r.Secs, MaxScanSeconds)
	return g
}

// Pass reports whether every gate passes.
func (r Result) Pass() bool {
	for _, g := range r.Gates() {
		if !g.Pass {
			return false
		}
	}
	return true
}

// AllPass reports whether every result passes.
func AllPass(rs []Result) bool {
	for _, r := range rs {
		if !r.Pass() {
			return false
		}
	}
	return len(rs) > 0
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func verdict(r Result) string {
	if r.Pass() {
		return "PASS"
	}
	return "FAIL"
}

// Table renders a fixed-width summary.
func Table(rs []Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-24s %6s %8s %9s %6s %9s %6s  %s\n", "repo", "sites", "recall", "precision", "unlFP", "pqc", "secs", "result")
	for _, r := range rs {
		pqc := "-"
		if r.PQCTotal > 0 {
			pqc = fmt.Sprintf("%d/%d", r.PQCHits, r.PQCTotal)
		}
		fmt.Fprintf(&b, "%-24s %6d %8.3f %9.3f %6d %9s %6d  %s\n", r.Name, r.GateSites, r.Recall, r.Precision, len(r.UnlabelledFPs), pqc, r.Secs, verdict(r))
	}
	return b.String()
}

// Markdown renders the report with misses and unlabelled FPs per repo.
func Markdown(rs []Result) string {
	var b strings.Builder
	b.WriteString("# mirasec benchmark report\n\n```\n" + Table(rs) + "```\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "\n## %s: %s\n\n| gate | result | detail |\n|---|---|---|\n", r.Name, verdict(r))
		for _, g := range r.Gates() {
			res := "pass"
			if !g.Pass {
				res = "FAIL"
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", g.Name, res, g.Detail)
		}
		list := func(title string, n int, f func(i int) string) {
			if n == 0 {
				return
			}
			fmt.Fprintf(&b, "\n%s (%d):\n\n", title, n)
			for i := 0; i < n; i++ {
				b.WriteString("- " + f(i) + "\n")
			}
		}
		list("Missed main-scope GT sites", len(r.Misses), func(i int) string {
			return fmt.Sprintf("%s:%d %s", r.Misses[i].Path, r.Misses[i].Line, r.Misses[i].Asset)
		})
		list("Unlabelled false positives", len(r.UnlabelledFPs), func(i int) string {
			f := r.UnlabelledFPs[i]
			return fmt.Sprintf("%s:%d %s %s", f.Path, f.Line, f.Name, f.Priority)
		})
		list("PQC-ready sites reported vulnerable", len(r.PQCVulnerable), func(i int) string {
			return fmt.Sprintf("%s:%d", r.PQCVulnerable[i].Path, r.PQCVulnerable[i].Line)
		})
		list("Baseline findings lost", len(r.BaselineLost), func(i int) string {
			e := r.BaselineLost[i]
			return fmt.Sprintf("%s:%d %s %s", e.Path, e.Line, e.Asset, e.Priority)
		})
		list("Name-family mismatches (information)", len(r.NameMismatches), func(i int) string {
			m := r.NameMismatches[i]
			return fmt.Sprintf("%s:%d gt=%s finding=%s", m.Path, m.Line, m.GT, m.Finder)
		})
	}
	return b.String()
}
