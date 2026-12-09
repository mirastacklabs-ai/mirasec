package app

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// maxTop bounds ScanSummary.Top.
const maxTop = 10

// FindingRef is one vulnerable finding in a summary.
type FindingRef struct {
	Asset             string
	Usage             string
	Reason            string
	Priority          string
	RecommendedTarget string
	Location          string // "file:line" or "host:port"
	Scope             string // main | test | vendored (source scans)
	Heuristic         bool   // custom public-key code matched by name
	Confidence        float64
}

// ScanSummary is the compact result of a scan.
type ScanSummary struct {
	ScanID     uuid.UUID
	CBOMID     uuid.UUID
	ScanType   string
	Status     string
	Vulnerable int
	ByPriority map[string]int
	Top        []FindingRef // at most 10, highest priority first
	Error      string
	// DroppedMatches is the number of source matches left out at the scan caps.
	DroppedMatches int
	// TruncatedPatterns and TruncatedFiles count the (pattern, file) pairs and
	// the files that hit the per-file match cap.
	TruncatedPatterns, TruncatedFiles int
	// ExcludedFiles is how many files the user's exclusions skipped;
	// ExcludeDirs and ExcludeExts are the effective user lists, and
	// UnmatchedExcludes the entries that matched nothing ("dir x", "ext .y").
	ExcludedFiles            int
	ExcludeDirs, ExcludeExts []string
	UnmatchedExcludes        []string
	// Result is vulnerable | incomplete | no-vulnerable-findings.
	Result string
	// ByScope counts vulnerable findings per scope (source scans).
	ByScope map[string]int
	// Coverage is nil for endpoint scans (treated as complete).
	Coverage *scanner.Coverage
}

// priorityRank orders priorities: P0/critical first, unknown last.
func priorityRank(p string) int {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "p0", "critical":
		return 0
	case "p1", "high":
		return 1
	case "p2", "medium":
		return 2
	case "p3", "low":
		return 3
	default:
		return 4
	}
}

// Summary condenses a scan's quantum findings into counts and the top findings.
func (a *App) Summary(ctx context.Context, scanID uuid.UUID) (*ScanSummary, error) {
	job, err := a.Status(ctx, scanID)
	if err != nil {
		return nil, err
	}
	s := &ScanSummary{ScanID: scanID, Status: job.Status, ByPriority: map[string]int{}}
	s.ScanType, _ = job.Metadata["scanType"].(string)
	s.Error, _ = job.Metadata["error"].(string)
	s.DroppedMatches = droppedMatches(job.Metadata)
	s.TruncatedPatterns, s.TruncatedFiles = truncationOf(job.Metadata)
	s.ExcludedFiles, s.UnmatchedExcludes = exclusionStatsOf(job.Metadata)
	s.ExcludeDirs, s.ExcludeExts = a.Config.Scan.ExcludeDirs, a.Config.Scan.ExcludeExts
	s.Coverage = coverageOf(job.Metadata)
	// only endpoint and network-discovery scans legitimately carry no coverage;
	// anything else (an empty scan type runs as a source scan) is never complete
	if s.Coverage == nil && s.ScanType != scan.ScanTypeEndpoint && s.ScanType != models.ScanTypeNetworkDiscovery {
		nr := scanner.NotRecorded()
		s.Coverage = &nr
	}
	if env, err := a.Store.GetCBOM(ctx, scanID); err == nil && env != nil {
		s.CBOMID = env.ID
	} else if v, _ := job.Metadata["cbomId"].(string); v != "" {
		if id, perr := uuid.FromString(v); perr == nil {
			s.CBOMID = id
		}
	}

	findings, err := a.QuantumFindings(ctx, scanID)
	if err != nil {
		return nil, err
	}
	var vuln []models.QuantumFinding
	for _, f := range findings {
		if f.Vulnerable {
			vuln = append(vuln, f)
			s.ByPriority[f.Priority]++
		}
	}
	s.Vulnerable = len(vuln)
	// only a finished scan has a result
	if job.Status == models.ScanStatusCompleted {
		s.Result = scanner.Result(s.Vulnerable, s.Coverage)
	}
	sort.SliceStable(vuln, func(i, j int) bool { return priorityRank(vuln[i].Priority) < priorityRank(vuln[j].Priority) })
	if len(vuln) == 0 {
		return s, nil
	}
	assets, err := a.assetsByID(ctx, scanID)
	if err != nil {
		return nil, err
	}
	for _, f := range vuln {
		if sc, _ := assets[f.AssetID].Metadata["scope"].(string); sc != "" {
			if s.ByScope == nil {
				s.ByScope = map[string]int{}
			}
			s.ByScope[sc]++
		}
	}
	if len(vuln) > maxTop {
		vuln = vuln[:maxTop]
	}
	fallback, _ := job.Metadata["endpoint"].(string)
	for _, f := range vuln {
		ref := FindingRef{Reason: f.Reason, Priority: f.Priority, RecommendedTarget: f.RecommendedTarget}
		if as, ok := assets[f.AssetID]; ok {
			ref.Asset, ref.Usage = as.Name, as.Usage
			ref.Scope, _ = as.Metadata["scope"].(string)
			ref.Heuristic, _ = as.Metadata["heuristic"].(bool)
			ref.Confidence = as.Confidence
			ref.Location = location(as, fallback)
		} else {
			ref.Location = fallback
		}
		s.Top = append(s.Top, ref)
	}
	return s, nil
}

func (a *App) assetsByID(ctx context.Context, scanID uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	out := map[uuid.UUID]models.CryptoAsset{}
	for off := 0; ; off += pageSize {
		page, err := a.Store.ListCryptoAssets(ctx, scanID, pageSize, off)
		if err != nil {
			return nil, fmt.Errorf("list crypto assets: %w", err)
		}
		for _, as := range page {
			out[as.ID] = as
		}
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// location renders "file:line" from the first evidence, or the fallback
// (the endpoint "host:port") when the asset has no source evidence.
func location(as models.CryptoAsset, fallback string) string {
	if len(as.Evidence) > 0 && as.Evidence[0].File != "" {
		ev := as.Evidence[0]
		if ev.LineStart > 0 {
			return fmt.Sprintf("%s:%d", ev.File, ev.LineStart)
		}
		return ev.File
	}
	return fallback
}

// droppedMatches reads walkStats.droppedMatches from the job metadata, whether
// it is still a struct (in memory) or a decoded JSON object (from the store).
func droppedMatches(md map[string]any) int {
	raw, ok := md["walkStats"]
	if !ok {
		return 0
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return 0
	}
	var ws struct {
		Dropped int `json:"droppedMatches"`
	}
	_ = json.Unmarshal(b, &ws)
	return ws.Dropped
}

// truncationOf reads walkStats.truncatedPatterns and truncatedFiles from the
// job metadata, like droppedMatches.
func truncationOf(md map[string]any) (patterns, files int) {
	raw, ok := md["walkStats"]
	if !ok {
		return 0, 0
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return 0, 0
	}
	var ws struct {
		Patterns int `json:"truncatedPatterns"`
		Files    int `json:"truncatedFiles"`
	}
	_ = json.Unmarshal(b, &ws)
	return ws.Patterns, ws.Files
}

// exclusionStatsOf reads walkStats.skippedExcluded and excludeUnmatched.
func exclusionStatsOf(md map[string]any) (skipped int, unmatched []string) {
	raw, ok := md["walkStats"]
	if !ok {
		return 0, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return 0, nil
	}
	var ws struct {
		Skipped   int      `json:"skippedExcluded"`
		Unmatched []string `json:"excludeUnmatched"`
	}
	_ = json.Unmarshal(b, &ws)
	return ws.Skipped, ws.Unmatched
}

// coverageOf reads the scan's coverage from the job metadata, whether it is
// still a struct (in memory) or a decoded JSON object (from the store). It is
// nil when the scan recorded none (endpoint scans).
func coverageOf(md map[string]any) *scanner.Coverage {
	raw, ok := md["coverage"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var c scanner.Coverage
	if json.Unmarshal(b, &c) != nil {
		return nil
	}
	if c.Overall == "" { // present but empty: unknown, not complete
		nr := scanner.NotRecorded()
		return &nr
	}
	return &c
}
