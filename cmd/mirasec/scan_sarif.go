package main

import (
	"context"
	"fmt"
	"sort"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/internal/report"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const sarifAssetPage = 500

// sarifDocument renders every vulnerable finding of a scan as SARIF 2.1.0,
// highest priority first (stable within a priority).
func sarifDocument(ctx context.Context, a *app.App, scanID uuid.UUID, prof *profile.Profile) ([]byte, error) {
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
	var in []report.Finding
	for _, f := range findings {
		if !f.Vulnerable {
			continue
		}
		rf := report.Finding{Reason: f.Reason, Priority: f.Priority, RecommendedTarget: f.RecommendedTarget,
			TransitionMode: f.TransitionMode, Notes: f.Notes}
		if as, ok := assets[f.AssetID]; ok {
			rf.Asset, rf.Usage = as.Name, as.Usage
			if len(as.Evidence) > 0 {
				ev := as.Evidence[0]
				rf.File, rf.Line, rf.EndLine, rf.Snippet = ev.File, ev.LineStart, ev.LineEnd, ev.Snippet
			}
		}
		if prof != nil {
			rf.Profile = prof.ID
			rf.Deadline, rf.DeadlineInstrument, _ = prof.DeadlineFor(profile.Subject{Asset: rf.Asset, Usage: rf.Usage, Reason: rf.Reason})
		}
		in = append(in, rf)
	}
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Priority != in[j].Priority {
			return in[i].Priority < in[j].Priority // "P0" < "P1" < ...
		}
		if in[i].File != in[j].File {
			return in[i].File < in[j].File
		}
		return in[i].Line < in[j].Line
	})
	return report.SARIF(in, version)
}
