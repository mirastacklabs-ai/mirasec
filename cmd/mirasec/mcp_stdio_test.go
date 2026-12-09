package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

func buildBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mirasec-bin")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, testBinaryName("mirasec"))
		out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput()
		if err != nil {
			buildErr = &buildFailure{string(out), err}
		}
	})
	if buildErr != nil {
		t.Fatalf("build: %v", buildErr)
	}
	return binPath
}

type buildFailure struct {
	out string
	err error
}

func (b *buildFailure) Error() string { return b.err.Error() + ": " + b.out }

// noClaimPollMS is a queue poll interval (1 h) under which serve-mode Apps in
// these tests never claim a job, so nothing they queue is cloned or dialled.
const noClaimPollMS = "3600000"

func TestMain(m *testing.M) {
	// Default for every test here; a test that needs workers sets its own.
	if os.Getenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS") == "" {
		_ = os.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", noClaimPollMS)
	}
	code := m.Run()
	if binPath != "" {
		_ = os.RemoveAll(filepath.Dir(binPath))
	}
	os.Exit(code)
}

type stdioClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     *json.Encoder
	lines  *bufio.Scanner
	stderr *bytes.Buffer
	id     int
	raw    int
}

func startMCP(t *testing.T) *stdioClient {
	t.Helper()
	cmd := exec.Command(buildBinary(t), "mcp", "--data-dir", t.TempDir())
	cmd.Dir = t.TempDir() // must not create files in the project dir
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	c := &stdioClient{t: t, cmd: cmd, in: json.NewEncoder(stdin), lines: sc, stderr: &stderr}
	t.Cleanup(func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	return c
}

// rpc sends a request and returns its response, checking every stdout line.
func (c *stdioClient) rpc(method string, params any) map[string]any {
	c.t.Helper()
	c.id++
	_ = c.in.Encode(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	for c.lines.Scan() {
		line := c.lines.Bytes()
		c.raw++
		if !json.Valid(line) {
			c.t.Fatalf("non-JSON on stdout: %.200q", line)
		}
		var m map[string]any
		_ = json.Unmarshal(line, &m)
		if m["jsonrpc"] != "2.0" {
			c.t.Fatalf("stdout line without jsonrpc 2.0: %.200q", line)
		}
		if m["method"] == nil && m["id"] != nil && int(m["id"].(float64)) == c.id {
			return m
		}
	}
	c.t.Fatalf("stdout closed waiting for %s; stderr: %s", method, c.stderr.String())
	return nil
}

func (c *stdioClient) call(tool string, args map[string]any) (string, map[string]any) {
	c.t.Helper()
	m := c.rpc("tools/call", map[string]any{"name": tool, "arguments": args})
	if m["error"] != nil {
		c.t.Fatalf("%s: %v", tool, m["error"])
	}
	res := m["result"].(map[string]any)
	if res["isError"] == true {
		c.t.Fatalf("%s returned isError: %v", tool, res["content"])
	}
	first := res["content"].([]any)[0].(map[string]any)
	if first["type"] != "text" {
		c.t.Fatalf("%s: content[0] is %v", tool, first["type"])
	}
	return first["text"].(string), res
}

func fixtureDir(t *testing.T) string {
	p, err := filepath.Abs("../../testdata/fixtures/cryptoapp")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMCPBinary_StdoutOnlyJSONRPC(t *testing.T) {
	c := startMCP(t)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	_ = c.in.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	c.rpc("tools/list", nil)
	c.call("scan_source", map[string]any{"path": fixtureDir(t), "wait_seconds": 50})
	if c.raw < 3 {
		t.Errorf("only %d stdout lines", c.raw)
	}
}

func TestMCPBinary_InitializeIsFast(t *testing.T) {
	c := startMCP(t)
	start := time.Now()
	m := c.rpc("initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	if d := time.Since(start); d > time.Second {
		t.Errorf("initialize took %v (> 1s)", d)
	}
	if m["result"] == nil {
		t.Errorf("no result: %v", m)
	}
}

func TestMCPBinary_E2EPerProtocolVersion(t *testing.T) {
	for _, ver := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"} {
		t.Run(ver, func(t *testing.T) {
			c := startMCP(t)
			m := c.rpc("initialize", map[string]any{"protocolVersion": ver, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
			if got := m["result"].(map[string]any)["protocolVersion"]; got != ver {
				t.Fatalf("negotiated %v, want %v", got, ver)
			}
			_ = c.in.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
			tl := c.rpc("tools/list", nil)["result"].(map[string]any)["tools"].([]any)
			if len(tl) != 7 {
				t.Fatalf("%d tools, want 7", len(tl))
			}
			txt, _ := c.call("scan_source", map[string]any{"path": fixtureDir(t), "wait_seconds": 50})
			var sum struct {
				ScanID     string `json:"scanId"`
				Status     string `json:"status"`
				Vulnerable int    `json:"vulnerable"`
			}
			if err := json.Unmarshal([]byte(txt), &sum); err != nil || sum.ScanID == "" {
				t.Fatalf("summary: %v: %s", err, txt)
			}
			if sum.Status != "completed" || sum.Vulnerable < 1 {
				t.Fatalf("scan result %+v", sum)
			}
			st, _ := c.call("get_scan_status", map[string]any{"scanId": sum.ScanID})
			if !strings.Contains(st, `"completed"`) {
				t.Errorf("status: %s", st)
			}
			_, res := c.call("get_cbom", map[string]any{"scanId": sum.ScanID})
			hasRes := false
			for _, x := range res["content"].([]any) {
				if x.(map[string]any)["type"] == "resource" {
					hasRes = true
				}
			}
			if !hasRes {
				t.Error("get_cbom: no embedded resource")
			}
			q, _ := c.call("get_quantum_readiness", map[string]any{"scanId": sum.ScanID})
			if !strings.Contains(q, "findings") {
				t.Errorf("quantum: %.200s", q)
			}
		})
	}
}

func TestLazyBackend_StartupTimeoutAndCancel(t *testing.T) {
	old := initTimeout
	initTimeout = 200 * time.Millisecond
	defer func() { initTimeout = old }()
	block := make(chan struct{})
	defer close(block)
	lb := newLazyBackend(func() (*app.App, error) { <-block; return nil, errors.New("never") })
	_, err := lb.Status(context.Background(), uuid.Nil)
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("want startup timeout, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lb.Status(ctx, uuid.Nil); err == nil {
		t.Error("cancelled ctx must return an error")
	}
}

func TestLazyBackend_ReadyAfterDeadlineNeverTimesOut(t *testing.T) {
	lb := newLazyBackend(func() (*app.App, error) { return nil, nil })
	<-lb.ready
	lb.start = time.Now().Add(-time.Hour)
	for i := 0; i < 1000; i++ {
		if _, err := lb.app(context.Background()); err != nil {
			t.Fatalf("call %d: ready backend must not time out: %v", i, err)
		}
	}
}

func TestLazyBackend_OpenPanicBecomesError(t *testing.T) {
	lb := newLazyBackend(func() (*app.App, error) { panic("kaboom") })
	_, err := lb.Status(context.Background(), uuid.Nil)
	if err == nil || !strings.Contains(err.Error(), "failed to start") {
		t.Errorf("got %v", err)
	}
}

// testBinaryName appends .exe on Windows, where exec needs the suffix.
func testBinaryName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}
