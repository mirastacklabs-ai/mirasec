package scanner

import (
	"context"
	"fmt"
)

// Detector is the base interface for component detectors.
type Detector interface {
	Name() string
	Detect(ctx context.Context, workspace string) ([]Component, error)
}

// Manager orchestrates detectors and deduplicates their results.
type Manager struct {
	detectors []Detector
}

// NewManager returns a scanner manager wired with the provided detectors.
func NewManager(detectors ...Detector) *Manager {
	return &Manager{detectors: detectors}
}

// Detect runs every registered detector against the workspace and returns unique components.
func (m *Manager) Detect(ctx context.Context, workspace string) ([]Component, error) {
	var result []Component
	seen := make(map[string]struct{})
	for _, det := range m.detectors {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		components, err := det.Detect(ctx, workspace)
		if err != nil {
			return nil, fmt.Errorf("detector %s: %w", det.Name(), err)
		}
		for _, comp := range components {
			key := fmt.Sprintf("%s|%s|%s|%s", comp.Language, comp.Name, comp.Version, comp.PURL)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			result = append(result, comp)
		}
	}
	return result, nil
}
