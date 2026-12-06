package engine

import "context"

// Engine is the minimal interface that pluggable engines (CBOMEngine, SBOMEngine, etc.)
// must implement. Engines are responsible for processing scan inputs and producing
// domain artifacts (e.g., CBOMs).
type Engine interface {
	// Name returns the engine's canonical name (e.g., "CBOMEngine").
	Name() string

	// Start performs any initialization necessary for the engine.
	Start(ctx context.Context) error

	// Stop cleanly shuts down the engine, releasing any resources.
	Stop(ctx context.Context) error

	// ProcessScan processes a scan request (repo/purl) and returns an ID or error.
	// Implementations should be idempotent and respect context cancellation.
	ProcessScan(ctx context.Context, input any) (string, error)
}
