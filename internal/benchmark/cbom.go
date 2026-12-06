package benchmark

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
)

// FindingSite is one (path, line) reported by the scanner, deduplicated (plan C.1).
type FindingSite struct {
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Vulnerable bool   `json:"vulnerable"`
	PQC        bool   `json:"pqc"`
	Reason     string `json:"reason,omitempty"`
	Priority   string `json:"priority,omitempty"`
	Scope      string `json:"scope"`
	Heuristic  bool   `json:"heuristic,omitempty"`
	Name       string `json:"name,omitempty"`
}

// Coverage is the parsed `mirasec:coverage` property.
type Coverage struct {
	Overall string `json:"overall"`
}

type cbomDoc struct {
	Metadata struct {
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
}

type cbomAsset struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Metadata struct {
		DetectedName string `json:"detectedName"`
		Scope        string `json:"scope"`
		Heuristic    bool   `json:"heuristic"`
	} `json:"metadata"`
	Evidence []struct {
		File      string `json:"file"`
		LineStart int    `json:"lineStart"`
	} `json:"evidence"`
}

type cbomReadiness struct {
	Findings []struct {
		AssetID    string `json:"assetId"`
		Vulnerable bool   `json:"vulnerable"`
		Reason     string `json:"reason"`
		Priority   string `json:"priority"`
	} `json:"findings"`
}

// LoadFindings reads the CBOM contract of plan D.6.
func LoadFindings(cbomPath string) ([]FindingSite, Coverage, error) {
	return LoadFindingsRoot(cbomPath, "")
}

// LoadFindingsRoot is LoadFindings with evidence paths made repo-relative by
// stripping root (the directory that was scanned) when they carry it.
func LoadFindingsRoot(cbomPath, root string) ([]FindingSite, Coverage, error) {
	var cov Coverage
	b, err := os.ReadFile(cbomPath) //nolint:gosec // path chosen by the caller
	if err != nil {
		return nil, cov, err
	}
	var doc cbomDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, cov, fmt.Errorf("parse %s: %w", cbomPath, err)
	}
	var assets []cbomAsset
	var qr cbomReadiness
	for _, p := range doc.Metadata.Properties {
		var err error
		switch p.Name {
		case "mirasec:cryptographic-assets":
			err = json.Unmarshal([]byte(p.Value), &assets)
		case "mirasec:quantum-readiness":
			err = json.Unmarshal([]byte(p.Value), &qr)
		case "mirasec:coverage":
			err = json.Unmarshal([]byte(p.Value), &cov)
		}
		if err != nil {
			return nil, cov, fmt.Errorf("%s: property %s: %w", cbomPath, p.Name, err)
		}
	}
	type fnd struct {
		vuln, pqc    bool
		reason, prio string
	}
	byAsset := map[string]fnd{}
	for _, f := range qr.Findings {
		cur := byAsset[f.AssetID]
		cur.vuln = cur.vuln || f.Vulnerable
		if f.Reason == "post_quantum" {
			cur.pqc = true
		}
		if f.Vulnerable && (cur.prio == "" || prioRank(f.Priority) < prioRank(cur.prio)) {
			cur.prio = f.Priority
		}
		if cur.reason == "" || f.Vulnerable {
			cur.reason = f.Reason
		}
		byAsset[f.AssetID] = cur
	}
	sites := map[string]*FindingSite{}
	var order []string
	for _, a := range assets {
		f := byAsset[a.ID]
		name := a.Metadata.DetectedName
		if name == "" {
			name = a.Name
		}
		for _, ev := range a.Evidence {
			if ev.File == "" || ev.LineStart < 1 {
				continue
			}
			p := relPath(ev.File, root)
			key := fmt.Sprintf("%s:%d", p, ev.LineStart)
			s := sites[key]
			if s == nil {
				s = &FindingSite{Path: p, Line: ev.LineStart}
				sites[key] = s
				order = append(order, key)
			}
			if a.Metadata.Scope != "" && (s.Scope == "" || f.vuln) {
				s.Scope = a.Metadata.Scope
			}
			s.Heuristic = s.Heuristic || (f.vuln && a.Metadata.Heuristic)
			s.PQC = s.PQC || f.pqc
			if f.vuln {
				// a vulnerable finding defines the line's name, reason and priority
				if !s.Vulnerable || prioRank(f.prio) < prioRank(s.Priority) {
					s.Priority = f.prio
				}
				if !s.Vulnerable {
					s.Name, s.Reason = name, f.reason
				}
				s.Vulnerable = true
			} else if !s.Vulnerable && s.Name == "" {
				s.Name, s.Reason = name, f.reason
			}
		}
	}
	sort.Strings(order)
	for _, s := range sites {
		if s.Scope == "" {
			s.Scope = scanner.Scope(s.Path)
		}
	}
	out := make([]FindingSite, 0, len(order))
	for _, k := range order {
		out = append(out, *sites[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Line < out[j].Line
	})
	return out, cov, nil
}

func relPath(p, root string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	root = strings.TrimRight(strings.ReplaceAll(root, "\\", "/"), "/")
	if root != "" {
		p = strings.TrimPrefix(p, root+"/")
	}
	return strings.TrimPrefix(p, "./")
}
