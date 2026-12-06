package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"sync"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/mcp"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func init() {
	register("mcp", command{
		Summary: "run the MCP server over stdio (for AI coding tools)",
		Run:     runMCP,
	})
}

func runMCP(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cf commonFlags
	cf.bind(fs)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	// stdout carries only JSON-RPC; everything else goes to stderr.
	log.SetOutput(stderr)

	lb := newLazyBackend(func() (*app.App, error) { return cf.newApp(ctx, scan.DispatchInline) })
	defer lb.Close()
	if err := mcp.NewServer(lb, version).Serve(ctx, os.Stdin, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec mcp: %v\n", err)
		return 1
	}
	return 0
}

// lazyBackend opens the App in the background so the MCP handshake answers
// immediately (clients such as Codex give servers about 10 s to start); the
// first tool call waits for it.
type lazyBackend struct {
	once  sync.Once
	ready chan struct{}
	a     *app.App
	start time.Time
	err   error
}

func newLazyBackend(open func() (*app.App, error)) *lazyBackend {
	l := &lazyBackend{ready: make(chan struct{})}
	l.start = time.Now()
	go func() {
		defer close(l.ready)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("mirasec mcp: panic during startup: %v\n%s", r, debug.Stack())
				l.err = fmt.Errorf("panic: %v", r)
			}
		}()
		l.a, l.err = open()
	}()
	return l
}

// initTimeout bounds how long a tool call waits for the App to open.
var initTimeout = 20 * time.Second

// result returns the opened App, or the startup error. Call only once l.ready is closed.
func (l *lazyBackend) result() (*app.App, error) {
	if l.err != nil {
		return nil, fmt.Errorf("mirasec failed to start: %w", l.err)
	}
	return l.a, nil
}

func (l *lazyBackend) app(ctx context.Context) (*app.App, error) {
	// A ready backend always wins: with several ready cases select picks at random,
	// so an expired timer must never be able to shadow a closed ready channel.
	select {
	case <-l.ready:
		return l.result()
	default:
	}
	left := initTimeout - time.Since(l.start)
	if left < 0 {
		left = 0
	}
	t := time.NewTimer(left)
	defer t.Stop()
	select {
	case <-l.ready:
		return l.result()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		select {
		case <-l.ready:
			return l.result()
		default:
		}
		return nil, fmt.Errorf("mirasec failed to start: timeout")
	}
}

// Close waits for startup to finish, then closes the App.
func (l *lazyBackend) Close() {
	l.once.Do(func() {
		<-l.ready
		if l.a != nil {
			_ = l.a.Close()
		}
	})
}

func (l *lazyBackend) ScanSource(ctx context.Context, r app.SourceScanRequest) (uuid.UUID, error) {
	a, err := l.app(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	return a.ScanSource(ctx, r)
}

func (l *lazyBackend) ScanEndpoint(ctx context.Context, target, sni string) (uuid.UUID, error) {
	a, err := l.app(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	return a.ScanEndpoint(ctx, target, sni)
}

func (l *lazyBackend) Wait(ctx context.Context, id uuid.UUID, d time.Duration, on func(models.ProgressEvent)) (*models.ScanJob, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.Wait(ctx, id, d, on)
}

func (l *lazyBackend) Cancel(id uuid.UUID) bool {
	a, err := l.app(context.Background())
	return err == nil && a.Cancel(id)
}

func (l *lazyBackend) Status(ctx context.Context, id uuid.UUID) (*models.ScanJob, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.Status(ctx, id)
}

func (l *lazyBackend) Summary(ctx context.Context, id uuid.UUID) (*app.ScanSummary, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.Summary(ctx, id)
}

func (l *lazyBackend) CBOMForScan(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.CBOMForScan(ctx, id)
}

func (l *lazyBackend) CBOMByID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.CBOMByID(ctx, id)
}

func (l *lazyBackend) QuantumFindings(ctx context.Context, id uuid.UUID) ([]models.QuantumFinding, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.QuantumFindings(ctx, id)
}

func (l *lazyBackend) ListScans(ctx context.Context, limit int, t string) ([]models.ScanJob, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.ListScans(ctx, limit, t)
}

func (l *lazyBackend) ListSignatures(ctx context.Context, lang string) ([]store.Signature, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.ListSignatures(ctx, lang)
}

func (l *lazyBackend) Assets(ctx context.Context, id uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	a, err := l.app(ctx)
	if err != nil {
		return nil, err
	}
	return a.Assets(ctx, id)
}
