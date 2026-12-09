// Package report renders scan results in formats other than the CBOM.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Finding is one vulnerable quantum finding with its source location.
// File is relative to the scanned root; empty File means "no location".
type Finding struct {
	Asset             string
	Usage             string
	Reason            string
	Priority          string
	RecommendedTarget string
	TransitionMode    string
	Notes             string
	File              string
	Line              int
	EndLine           int
	Snippet           string

	// Scope is main | test | vendored; Heuristic marks custom public-key code
	// matched by name; Confidence is the detection confidence (0 when unknown).
	Scope      string
	Heuristic  bool
	Confidence float64

	// Set only with a deadline profile (--profile): the profile id, and the
	// deadline and instrument when the profile sets one for this finding.
	Profile            string
	Deadline           string
	DeadlineInstrument string
	DeadlineScope      string // the profile's scope caveat
	DeadlineSource     string // source URL of the deadline milestone
}

// Options carries run-level metadata. Profile fields are set with --profile.
type Options struct {
	Profile      string
	ProfileScope string
	// Result (vulnerable | incomplete | no-vulnerable-findings) and Coverage are
	// run properties; Coverage is any JSON-encodable coverage report.
	Result   string
	Coverage any
	// Truncation, when it records dropped matches, becomes run.properties.truncation.
	Truncation *Truncation
	// Exclusions, when it lists a user directory or extension, becomes
	// run.properties.exclusions.
	Exclusions *Exclusions
}

// Exclusions records the user's own ignore lists and how many files they
// skipped. The scan stays complete: the exclusion is deliberate, but visible.
type Exclusions struct {
	Dirs         []string `json:"dirs"`
	Exts         []string `json:"exts"`
	SkippedFiles int      `json:"skippedFiles"`
}

// Truncation summarises matches a source scan dropped at the per-file cap or
// the per-scan cap: (pattern, file) pairs capped, distinct files, matches lost.
type Truncation struct {
	Patterns       int `json:"patterns"`
	Files          int `json:"files"`
	DroppedMatches int `json:"droppedMatches"`
}

const (
	sarifSchemaURL  = "https://json.schemastore.org/sarif-2.1.0.json"
	informationURI  = "https://github.com/mirastacklabs-ai/mirasec"
	fingerprintKey  = "mirasec/v1"
	rootArtifactURI = "."

	defaultToolVersion = "0.0.0-dev"
	maxRuleKeyLen      = 60
)

type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool       sarifTool      `json:"tool"`
		Results    []sarifResult  `json:"results"`
		Properties map[string]any `json:"properties,omitempty"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifText      `json:"shortDescription"`
		FullDescription  sarifText      `json:"fullDescription"`
		Help             sarifText      `json:"help"`
		HelpURI          string         `json:"helpUri"`
		Properties       map[string]any `json:"properties"`
	}
	sarifResult struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             sarifText         `json:"message"`
		Locations           []sarifLocation   `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties"`
	}
	sarifLocation struct {
		Physical sarifPhysical `json:"physicalLocation"`
	}
	sarifPhysical struct {
		Artifact sarifArtifact `json:"artifactLocation"`
		Region   *sarifRegion  `json:"region,omitempty"`
	}
	sarifArtifact struct {
		URI string `json:"uri"`
	}
	sarifRegion struct {
		StartLine int           `json:"startLine"`
		EndLine   int           `json:"endLine,omitempty"`
		Snippet   *sarifSnippet `json:"snippet,omitempty"`
	}
	sarifSnippet struct {
		Text string `json:"text"`
	}
)

// SARIF renders findings as a SARIF 2.1.0 log (one run, one rule per
// reason+asset pair). Output is deterministic for the same input.
func SARIF(findings []Finding, toolVersion string) ([]byte, error) {
	return SARIFWithOptions(findings, toolVersion, Options{})
}

// SARIFWithOptions is SARIF plus run-level properties (the deadline profile).
func SARIFWithOptions(findings []Finding, toolVersion string, opts Options) ([]byte, error) {
	if v := strings.TrimSpace(toolVersion); v == "" || v == "dev" {
		toolVersion = defaultToolVersion
	}
	drv := sarifDriver{Name: "mirasec", Version: toolVersion, InformationURI: informationURI, Rules: []sarifRule{}}
	results := []sarifResult{}
	ruleIdx := map[string]int{}
	ruleSev := map[int]float64{}
	seen := map[string]int{}
	for _, f := range findings {
		id := ruleID(f)
		idx, ok := ruleIdx[id]
		if !ok {
			idx = len(drv.Rules)
			ruleIdx[id] = idx
			drv.Rules = append(drv.Rules, buildRule(id, f))
		}
		if sv := severityScore(f.Priority); sv > ruleSev[idx] {
			ruleSev[idx] = sv
		}
		uri := artifactURI(f.File)
		// The line number is deliberately not part of the fingerprint: it
		// moves whenever lines are inserted above the finding.
		base := strings.Join([]string{id, uri, strings.Join(strings.Fields(f.Snippet), " ")}, "|")
		n := seen[base]
		seen[base] = n + 1
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", base, n)))
		loc := sarifPhysical{Artifact: sarifArtifact{URI: uri}}
		if uri != rootArtifactURI && f.Line > 0 {
			r := &sarifRegion{StartLine: f.Line}
			if f.EndLine > f.Line {
				r.EndLine = f.EndLine
			}
			if s := strings.TrimSpace(f.Snippet); s != "" {
				r.Snippet = &sarifSnippet{Text: s}
			}
			loc.Region = r
		}
		props := map[string]any{"priority": f.Priority, "heuristic": f.Heuristic}
		if f.Scope != "" {
			props["scope"] = f.Scope
		}
		if f.Confidence > 0 {
			props["confidence"] = f.Confidence
		}
		if f.Profile != "" {
			props["profile"] = f.Profile
		}
		if f.Deadline != "" {
			props["deadline"] = f.Deadline
			props["deadlineInstrument"] = f.DeadlineInstrument
			props["deadlineScope"] = f.DeadlineScope
			props["deadlineSource"] = f.DeadlineSource
		}
		results = append(results, sarifResult{
			RuleID: id, RuleIndex: idx, Level: level(f.Priority),
			Message:             sarifText{Text: message(f)},
			Locations:           []sarifLocation{{Physical: loc}},
			PartialFingerprints: map[string]string{fingerprintKey: hex.EncodeToString(sum[:16])},
			Properties:          props,
		})
	}
	for i := range drv.Rules {
		drv.Rules[i].Properties["security-severity"] = fmt.Sprintf("%.1f", ruleSev[i])
	}
	run := sarifRun{Tool: sarifTool{Driver: drv}, Results: results}
	run.Properties = map[string]any{}
	if opts.Profile != "" {
		run.Properties["profile"], run.Properties["profileScope"] = opts.Profile, opts.ProfileScope
	}
	if opts.Result != "" {
		run.Properties["result"] = opts.Result
	}
	if opts.Coverage != nil {
		run.Properties["coverage"] = opts.Coverage
	}
	if t := opts.Truncation; t != nil && t.DroppedMatches > 0 {
		run.Properties["truncation"] = t
	}
	if x := opts.Exclusions; x != nil && (len(x.Dirs) > 0 || len(x.Exts) > 0) {
		out := *x
		if out.Dirs == nil {
			out.Dirs = []string{}
		}
		if out.Exts == nil {
			out.Exts = []string{}
		}
		run.Properties["exclusions"] = out
	}
	if len(run.Properties) == 0 {
		run.Properties = nil
	}
	log := sarifLog{Schema: sarifSchemaURL, Version: "2.1.0", Runs: []sarifRun{run}}
	out, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode sarif: %w", err)
	}
	return append(out, '\n'), nil
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// ruleID builds a stable id from the quantum reason code and the asset. A key
// longer than maxRuleKeyLen is cut and a short hash of the full key appended,
// so truncated keys cannot collide.
func ruleID(f Finding) string {
	reason, asset := slug(f.Reason), slug(f.Asset)
	if len(reason) > maxRuleKeyLen {
		sum := sha256.Sum256([]byte(reason))
		reason = strings.TrimRight(reason[:maxRuleKeyLen], "-") + "-" + hex.EncodeToString(sum[:4])
	}
	switch {
	case reason == "" && asset == "":
		return "mirasec/quantum-vulnerable"
	case asset == "":
		return "mirasec/" + reason
	case reason == "":
		return "mirasec/" + asset
	}
	return "mirasec/" + reason + "/" + asset
}

func level(priority string) string {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "p0", "p1", "critical", "high":
		return "error"
	case "p2", "medium":
		return "warning"
	default:
		return "note"
	}
}

func severityScore(priority string) float64 {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "p0", "critical":
		return 9.5
	case "p1", "high":
		return 8.0
	case "p2", "medium":
		return 5.5
	default:
		return 3.0
	}
}

func buildRule(id string, f Finding) sarifRule {
	title := strings.TrimSpace(f.Asset)
	if title == "" {
		title = "cryptographic asset"
	}
	short := "Quantum-vulnerable " + title
	full := f.Reason
	if strings.TrimSpace(full) == "" {
		full = short
	}
	help := full
	if f.RecommendedTarget != "" {
		help += "\n\nRecommended target: " + f.RecommendedTarget + "."
	}
	if f.TransitionMode != "" {
		help += "\nTransition mode: " + f.TransitionMode + "."
	}
	if f.Notes != "" {
		help += "\n" + f.Notes
	}
	props := map[string]any{
		"tags":              []string{"security", "quantum", "cryptography"},
		"security-severity": fmt.Sprintf("%.1f", severityScore(f.Priority)),
	}
	if f.RecommendedTarget != "" {
		props["recommendedTarget"] = f.RecommendedTarget
	}
	return sarifRule{
		ID: id, Name: slug(title),
		ShortDescription: sarifText{Text: short},
		FullDescription:  sarifText{Text: full},
		Help:             sarifText{Text: help},
		HelpURI:          informationURI,
		Properties:       props,
	}
}

func message(f Finding) string {
	m := strings.TrimSpace(f.Asset)
	if m == "" {
		m = "Cryptographic asset"
	}
	if f.Usage != "" {
		m += " (" + f.Usage + ")"
	}
	if f.Reason != "" {
		m += ": " + f.Reason
	}
	if f.RecommendedTarget != "" {
		m += ". Migrate to " + f.RecommendedTarget + "."
	}
	return m
}

// artifactURI turns a scan-relative path into a SARIF relative URI reference.
func artifactURI(file string) string {
	file = strings.TrimSpace(strings.ReplaceAll(file, `\`, "/"))
	if file == "" {
		return rootArtifactURI
	}
	file = path.Clean(file)
	file = strings.TrimPrefix(file, "/")
	if file == "" || file == "." || strings.HasPrefix(file, "../") {
		return rootArtifactURI
	}
	esc := (&url.URL{Path: file}).EscapedPath()
	// A first segment containing ':' would parse as a URI scheme.
	if first, _, _ := strings.Cut(esc, "/"); strings.Contains(first, ":") {
		esc = "./" + esc
	}
	return esc
}
