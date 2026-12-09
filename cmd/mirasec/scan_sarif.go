package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/internal/report"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const (
	sarifAssetPage = 500
	// sarifMaxPerAsset caps the results emitted for one asset's evidence.
	sarifMaxPerAsset = 50
)

// sarifPrefix returns the path of the scan root relative to the working
// directory when the root lies inside it, so SARIF URIs are repository
// relative even when a subdirectory is scanned. Otherwise it returns "" and
// URIs stay relative to the scan root.
func sarifPrefix(cwd, root string) string {
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	// Absolutise cwd too: on Windows Abs adds a drive letter, and Rel fails
	// when only one side has it.
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(filepath.Clean(absCwd), filepath.Clean(abs))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// sarifRoot is the local scan root for a target ("" for git URLs).
func sarifRoot(target string) string {
	if isGitURL(target) {
		return ""
	}
	return target
}

// sarifFindings expands vulnerable findings into one report.Finding per
// evidence entry (at most sarifMaxPerAsset per asset). Findings without a
// source location are left out, with one warning on stderr.
func sarifFindings(findings []models.QuantumFinding, assets map[uuid.UUID]models.CryptoAsset, prefix string, stderr io.Writer) []report.Finding {
	var in []report.Finding
	omitted, truncated := 0, 0
	for _, f := range findings {
		if !f.Vulnerable {
			continue
		}
		as := assets[f.AssetID]
		var evs []models.Evidence
		for _, ev := range as.Evidence {
			if strings.TrimSpace(ev.File) != "" {
				evs = append(evs, ev)
			}
		}
		if len(evs) == 0 {
			omitted++
			continue
		}
		if len(evs) > sarifMaxPerAsset {
			truncated += len(evs) - sarifMaxPerAsset
			evs = evs[:sarifMaxPerAsset]
		}
		for _, ev := range evs {
			file := ev.File
			if prefix != "" {
				file = path.Join(prefix, filepath.ToSlash(file))
			}
			in = append(in, report.Finding{Reason: f.Reason, Priority: f.Priority, RecommendedTarget: f.RecommendedTarget,
				TransitionMode: f.TransitionMode, Notes: f.Notes, Asset: as.Name, Usage: as.Usage,
				File: file, Line: ev.LineStart, EndLine: ev.LineEnd, Snippet: ev.Snippet,
				Scope: scopeOf(as), Heuristic: heuristicOf(as), Confidence: as.Confidence})
		}
	}
	if omitted > 0 {
		_, _ = fmt.Fprintf(stderr, "mirasec: %d findings without a source location omitted from SARIF\n", omitted)
	}
	if truncated > 0 {
		_, _ = fmt.Fprintf(stderr, "mirasec: %d evidence entries truncated from SARIF (limit %d per asset)\n", truncated, sarifMaxPerAsset)
	}
	return in
}

// sarifDocument renders every vulnerable finding of a scan as SARIF 2.1.0,
// highest priority first (stable within a priority). root is the local scan
// root ("" when not a local directory); URIs are made relative to the
// working directory when it contains the root.
func sarifDocument(ctx context.Context, a *app.App, scanID uuid.UUID, root string, stderr io.Writer, prof *profile.Profile, sum *app.ScanSummary) ([]byte, error) {
	findings, err := a.QuantumFindings(ctx, scanID)
	if err != nil {
		return nil, err
	}
	assets := map[uuid.UUID]models.CryptoAsset{}
	for off := 0; ; off += sarifAssetPage {
		page, err := a.Store.ListCryptoAssets(ctx, scanID, sarifAssetPage, off)
		if err != nil {
			return nil, fmt.Errorf("list crypto assets: %w", err)
		}
		for _, as := range page {
			assets[as.ID] = as
		}
		if len(page) < sarifAssetPage {
			break
		}
	}
	prefix := ""
	if cwd, err := os.Getwd(); err == nil {
		prefix = sarifPrefix(cwd, root)
	}
	in := sarifFindings(findings, assets, prefix, stderr)
	applyProfile(in, prof)
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Priority != in[j].Priority {
			return in[i].Priority < in[j].Priority // "P0" < "P1" < ...
		}
		if in[i].File != in[j].File {
			return in[i].File < in[j].File
		}
		return in[i].Line < in[j].Line
	})
	opts := report.Options{}
	if sum != nil {
		opts.Result = sum.Result
		if sum.Coverage != nil {
			opts.Coverage = sum.Coverage
		}
		if len(sum.ExcludeDirs) > 0 || len(sum.ExcludeExts) > 0 {
			opts.Exclusions = &report.Exclusions{Dirs: sum.ExcludeDirs, Exts: sum.ExcludeExts, SkippedFiles: sum.ExcludedFiles}
		}
		if sum.DroppedMatches > 0 {
			opts.Truncation = &report.Truncation{Patterns: sum.TruncatedPatterns, Files: sum.TruncatedFiles, DroppedMatches: sum.DroppedMatches}
		}
	}
	if prof != nil {
		opts.Profile, opts.ProfileScope = prof.ID, prof.Scope
	}
	return report.SARIFWithOptions(in, version, opts)
}

// applyProfile sets each finding's deadline fields from the profile.
func applyProfile(in []report.Finding, prof *profile.Profile) {
	if prof == nil {
		return
	}
	for i := range in {
		f := &in[i]
		f.Profile = prof.ID
		if m, ok := prof.DeadlineMilestone(profile.Subject{Asset: f.Asset, Usage: f.Usage, Reason: f.Reason}); ok {
			f.Deadline, f.DeadlineInstrument, f.DeadlineScope, f.DeadlineSource = m.Date, prof.Instrument, prof.Scope, m.Source
		}
	}
}

func scopeOf(as models.CryptoAsset) string {
	s, _ := as.Metadata["scope"].(string)
	return s
}

func heuristicOf(as models.CryptoAsset) bool {
	h, _ := as.Metadata["heuristic"].(bool)
	return h
}
