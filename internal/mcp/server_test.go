package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fakeBackend records calls and returns canned data.
type fakeBackend struct {
	mu         sync.Mutex
	srcReq     app.SourceScanRequest
	srcErr     error
	timeout    time.Duration
	cancelled  []uuid.UUID
	status     string
	events     []models.ProgressEvent
	blockWait  bool
	cbom       *models.CBOMEnvelope
	waitErr    error
	listType   string
	listLimit  int
	panicOn    bool
	startDelay time.Duration
}

var fakeID = uuid.Must(uuid.NewV4())

func (f *fakeBackend) ScanSource(_ context.Context, r app.SourceScanRequest) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panicOn {
		panic("boom")
	}
	time.Sleep(f.startDelay)
	f.srcReq = r
	return fakeID, f.srcErr
}
func (f *fakeBackend) ScanEndpoint(_ context.Context, target, _ string) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.srcReq = app.SourceScanRequest{Path: "endpoint:" + target}
	return fakeID, nil
}
func (f *fakeBackend) Wait(ctx context.Context, id uuid.UUID, d time.Duration, on func(models.ProgressEvent)) (*models.ScanJob, error) {
	f.mu.Lock()
	f.timeout = d
	f.mu.Unlock()
	for _, e := range f.events {
		on(e)
	}
	if f.blockWait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.waitErr != nil {
		return nil, f.waitErr
	}
	return f.Status(ctx, id)
}
func (f *fakeBackend) Cancel(id uuid.UUID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelled = append(f.cancelled, id)
	return true
}
func (f *fakeBackend) Status(_ context.Context, id uuid.UUID) (*models.ScanJob, error) {
	st := f.status
	if st == "" {
		st = models.ScanStatusCompleted
	}
	return &models.ScanJob{ID: id, Status: st, Metadata: map[string]any{"scanType": "sourcecode"}}, nil
}
func (f *fakeBackend) Summary(_ context.Context, id uuid.UUID) (*app.ScanSummary, error) {
	st := f.status
	if st == "" {
		st = models.ScanStatusCompleted
	}
	return &app.ScanSummary{ScanID: id, Status: st, Vulnerable: 2, ByPriority: map[string]int{"P0": 2}}, nil
}
func (f *fakeBackend) CBOMForScan(context.Context, uuid.UUID) (*models.CBOMEnvelope, error) {
	return f.cbom, nil
}
func (f *fakeBackend) CBOMByID(context.Context, uuid.UUID) (*models.CBOMEnvelope, error) {
	return f.cbom, nil
}
func (f *fakeBackend) QuantumFindings(context.Context, uuid.UUID) ([]models.QuantumFinding, error) {
	return []models.QuantumFinding{{Vulnerable: true, Priority: "P0", Reason: "RSA-2048"}}, nil
}
func (f *fakeBackend) ListScans(_ context.Context, limit int, typ string) ([]models.ScanJob, error) {
	f.listLimit, f.listType = limit, typ
	return []models.ScanJob{{ID: fakeID, Status: "COMPLETED", Metadata: map[string]any{"scanType": "sourcecode"}}}, nil
}
func (f *fakeBackend) ListSignatures(context.Context, string) ([]store.Signature, error) {
	return []store.Signature{{ID: "s1", Language: "go"}}, nil
}

// client drives a Server over pipes like a real MCP client.
type client struct {
	t     *testing.T
	in    io.WriteCloser
	out   *bufio.Reader
	id    int
	notes chan map[string]any
	resp  chan map[string]any
	done  chan struct{}
}

func newClient(t *testing.T, b Backend) *client {
	t.Helper()
	cr, sw := io.Pipe() // server -> client
	sr, cw := io.Pipe() // client -> server
	srv := NewServer(b, "test")
	ctx, cancel := context.WithCancel(context.Background())
	c := &client{t: t, in: cw, out: bufio.NewReader(cr), notes: make(chan map[string]any, 100), resp: make(chan map[string]any, 100), done: make(chan struct{})}
	go func() {
		_ = srv.Serve(ctx, sr, sw)
		_ = sw.Close()
	}()
	go func() {
		defer close(c.done)
		for {
			line, err := c.out.ReadBytes('\n')
			if err != nil {
				return
			}
			if !json.Valid(line) {
				t.Errorf("non-JSON on stdout: %q", line)
				continue
			}
			var m map[string]any
			_ = json.Unmarshal(line, &m)
			if m["jsonrpc"] != "2.0" {
				t.Errorf("missing jsonrpc 2.0: %s", line)
			}
			if _, isResp := m["id"]; isResp && m["method"] == nil {
				c.resp <- m
			} else {
				c.notes <- m
			}
		}
	}()
	t.Cleanup(func() { cancel(); _ = cw.Close(); _ = cr.Close() })
	return c
}

func (c *client) send(v any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *client) request(method string, params any) map[string]any {
	c.t.Helper()
	c.id++
	c.send(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	select {
	case m := <-c.resp:
		return m
	case <-time.After(10 * time.Second):
		c.t.Fatalf("timeout waiting for %s", method)
		return nil
	}
}

func (c *client) call(tool string, args map[string]any) map[string]any {
	c.t.Helper()
	m := c.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if m["error"] != nil {
		c.t.Fatalf("%s: JSON-RPC error %v", tool, m["error"])
	}
	return m["result"].(map[string]any)
}

func text(t *testing.T, res map[string]any) string {
	t.Helper()
	content := res["content"].([]any)
	first := content[0].(map[string]any)
	if first["type"] != "text" {
		t.Fatalf("content[0].type = %v, want text", first["type"])
	}
	return first["text"].(string)
}

func TestInitialize_VersionNegotiation(t *testing.T) {
	cases := map[string]string{
		"2024-11-05": "2024-11-05", "2025-03-26": "2025-03-26", "2025-06-18": "2025-06-18",
		"2025-11-25": "2025-11-25", "2031-01-01": "2025-11-25", "2026-07-28": "2025-11-25", "": "2025-11-25",
	}
	for want, expect := range cases {
		c := newClient(t, &fakeBackend{})
		m := c.request("initialize", map[string]any{"protocolVersion": want, "capabilities": map[string]any{"sampling": map[string]any{}, "roots": map[string]any{}}, "clientInfo": map[string]any{"name": "x", "version": "1"}})
		res := m["result"].(map[string]any)
		if res["protocolVersion"] != expect {
			t.Errorf("requested %q: got %v want %v", want, res["protocolVersion"], expect)
		}
		caps := res["capabilities"].(map[string]any)
		for k := range caps {
			if k != "tools" {
				t.Errorf("unexpected capability %q", k)
			}
		}
		if _, ok := caps["tools"]; !ok {
			t.Error("tools capability missing")
		}
		if res["serverInfo"].(map[string]any)["name"] != "mirasec" {
			t.Error("serverInfo.name")
		}
	}
}

func TestProtocolFaults(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	if m := c.request("ping", nil); m["error"] != nil {
		t.Errorf("ping: %v", m["error"])
	}
	if m := c.request("nope/method", nil); m["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", m)
	}
	if m := c.request("tools/call", map[string]any{"name": "scan_network", "arguments": map[string]any{}}); m["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("unknown tool: %v", m)
	}
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}) // no reply expected
	if _, err := c.in.Write([]byte("{not json\n")); err != nil {
		t.Fatal(err)
	}
	m := <-c.resp
	if m["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Errorf("parse error: %v", m)
	}
	if m := c.request("ping", nil); m["error"] != nil { // still alive
		t.Errorf("ping after garbage: %v", m)
	}
}

func listTools(t *testing.T, c *client) []map[string]any {
	t.Helper()
	m := c.request("tools/list", nil)
	var out []map[string]any
	for _, x := range m["result"].(map[string]any)["tools"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func TestServer_ListsExactlySevenTools(t *testing.T) {
	tl := listTools(t, newClient(t, &fakeBackend{}))
	var names []string
	nameRe := regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	for _, tool := range tl {
		n := tool["name"].(string)
		names = append(names, n)
		if !nameRe.MatchString(n) {
			t.Errorf("bad tool name %q", n)
		}
		d := tool["description"].(string)
		if d == "" || strings.Contains(strings.ToLower(d), "claude") {
			t.Errorf("%s: description empty or model-specific: %q", n, d)
		}
		if strings.Count(d, ". ") > 2 {
			t.Errorf("%s: description longer than 3 sentences: %q", n, d)
		}
	}
	sort.Strings(names)
	want := []string{"get_cbom", "get_quantum_readiness", "get_scan_status", "list_scans", "list_signatures", "scan_endpoint", "scan_source"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("tools = %v, want %v", names, want)
	}
}

// allowed schema keywords (harness-compat.md).
var (
	rootKeys = map[string]bool{"type": true, "properties": true, "required": true}
	propKeys = map[string]bool{"type": true, "description": true, "enum": true, "minimum": true, "maximum": true, "items": true}
	types    = map[string]bool{"string": true, "integer": true, "number": true, "boolean": true, "array": true}
)

func checkProp(t *testing.T, path string, p map[string]any, top bool) {
	t.Helper()
	for k, v := range p {
		if !propKeys[k] {
			t.Errorf("%s: keyword %q not in the allowlist", path, k)
		}
		if k == "type" {
			s, ok := v.(string)
			if !ok || !types[s] {
				t.Errorf("%s: bad type %v", path, v)
			}
		}
		if k == "items" {
			checkProp(t, path+".items", v.(map[string]any), false)
		}
	}
	if top {
		if d, _ := p["description"].(string); d == "" {
			t.Errorf("%s: property without description", path)
		}
	}
	if p["type"] == "array" && p["items"] == nil {
		t.Errorf("%s: array without items", path)
	}
}

func TestToolSchemas_KeywordAllowlist(t *testing.T) {
	for _, tool := range listTools(t, newClient(t, &fakeBackend{})) {
		name := tool["name"].(string)
		sch := tool["inputSchema"].(map[string]any)
		for k := range sch {
			if !rootKeys[k] {
				t.Errorf("%s: root keyword %q not in the allowlist", name, k)
			}
		}
		if sch["type"] != "object" {
			t.Errorf("%s: root type", name)
		}
		props, _ := sch["properties"].(map[string]any)
		if props == nil {
			t.Errorf("%s: no properties object", name)
		}
		for pn, pv := range props {
			checkProp(t, name+"."+pn, pv.(map[string]any), true)
		}
		for _, r := range asStrings(sch["required"]) {
			if _, ok := props[r]; !ok {
				t.Errorf("%s: required %q not a property", name, r)
			}
		}
	}
}

func asStrings(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, x := range a {
			out = append(out, x.(string))
		}
	}
	return out
}

func TestScanSource_DefaultsToCwd(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	res := c.call("scan_source", map[string]any{})
	if res["isError"] == true {
		t.Fatalf("error: %v", text(t, res))
	}
	wd, _ := os.Getwd()
	if f.srcReq.Path != wd {
		t.Errorf("Path = %q, want %q", f.srcReq.Path, wd)
	}
}

func TestScanSource_RelativeAndTilde(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	wd, _ := os.Getwd()
	c.call("scan_source", map[string]any{"path": "."})
	if f.srcReq.Path != wd {
		t.Errorf("relative: %q want %q", f.srcReq.Path, wd)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	res := c.call("scan_source", map[string]any{"path": "~"})
	if res["isError"] == true || f.srcReq.Path != home {
		t.Errorf("tilde: %q (%v)", f.srcReq.Path, text(t, res))
	}
}

func TestScanSource_BadInputs(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	for name, args := range map[string]map[string]any{
		"both":      {"path": ".", "gitUrl": "https://example.com/x.git"},
		"missing":   {"path": "/definitely/not/here"},
		"file":      {"path": "server_test.go"},
		"badbranch": {"gitUrl": "https://example.com/x.git", "wait_seconds": "abc"},
	} {
		res := c.call("scan_source", args)
		if res["isError"] != true {
			t.Errorf("%s: want isError, got %v", name, text(t, res))
		}
		_ = text(t, res)
	}
}

func TestScanSource_ReturnsSummary(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	res := c.call("scan_source", map[string]any{})
	var v struct {
		ScanID     string
		Status     string
		Vulnerable int
	}
	if err := json.Unmarshal([]byte(text(t, res)), &v); err != nil || v.ScanID != fakeID.String() || v.Vulnerable != 2 {
		t.Errorf("summary: %+v err=%v", v, err)
	}
}

func TestScanSource_RunningAfterWait(t *testing.T) {
	c := newClient(t, &fakeBackend{status: models.ScanStatusRunning})
	res := c.call("scan_source", map[string]any{"wait_seconds": 1})
	if res["isError"] == true {
		t.Fatal("running must not be an error")
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(text(t, res)), &v); err != nil {
		t.Fatal(err)
	}
	if v["status"] != "running" || v["scanId"] != fakeID.String() || !strings.Contains(v["next"].(string), "get_scan_status") {
		t.Errorf("running result: %v", v)
	}
}

func TestWaitSeconds_DefaultAndClamp(t *testing.T) {
	for _, tc := range []struct {
		args map[string]any
		want time.Duration
	}{
		{map[string]any{}, 25 * time.Second},
		{map[string]any{"wait_seconds": 0}, 25 * time.Second},
		{map[string]any{"wait_seconds": 5000}, 50 * time.Second},
		{map[string]any{"wait_seconds": -3}, time.Second},
		{map[string]any{"wait_seconds": 7}, 7 * time.Second},
		{map[string]any{"wait_seconds": "9"}, 9 * time.Second},
		{map[string]any{"waitSeconds": 11}, 11 * time.Second},
	} {
		f := &fakeBackend{}
		newClient(t, f).call("scan_source", tc.args)
		if f.timeout != tc.want {
			t.Errorf("%v: timeout %v want %v", tc.args, f.timeout, tc.want)
		}
	}
}

func TestScanSource_SendsProgress(t *testing.T) {
	f := &fakeBackend{events: []models.ProgressEvent{{Type: "scan.progress"}, {Type: "scan.progress"}}}
	c := newClient(t, f)
	m := c.request("tools/call", map[string]any{"name": "scan_source", "arguments": map[string]any{}, "_meta": map[string]any{"progressToken": "tok1"}})
	if m["error"] != nil {
		t.Fatal(m["error"])
	}
	got := 0
	for len(c.notes) > 0 {
		n := <-c.notes
		if n["method"] == "notifications/progress" && n["params"].(map[string]any)["progressToken"] == "tok1" {
			got++
		}
	}
	if got != 2 {
		t.Errorf("progress notifications = %d, want 2", got)
	}
}

func TestScanSource_NoProgressWithoutToken(t *testing.T) {
	f := &fakeBackend{events: []models.ProgressEvent{{Type: "scan.progress"}}}
	c := newClient(t, f)
	c.call("scan_source", map[string]any{})
	if len(c.notes) != 0 {
		t.Errorf("got %d unsolicited notifications", len(c.notes))
	}
}

func TestScanSource_CancelOnClientCancel(t *testing.T) {
	f := &fakeBackend{blockWait: true}
	c := newClient(t, f)
	c.id++
	id := c.id
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": "scan_source", "arguments": map[string]any{}}})
	time.Sleep(200 * time.Millisecond)
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": id}})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.cancelled)
		f.mu.Unlock()
		if n == 1 && f.cancelled[0] == fakeID {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Cancel was not called with the scan ID")
}

func TestScanSource_CancelOnStdinClose(t *testing.T) {
	f := &fakeBackend{blockWait: true}
	c := newClient(t, f)
	c.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "scan_source", "arguments": map[string]any{}}})
	time.Sleep(200 * time.Millisecond)
	_ = c.in.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not exit on stdin EOF")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cancelled) != 1 {
		t.Errorf("cancelled = %v", f.cancelled)
	}
}

func TestBackendError_IsToolError(t *testing.T) {
	c := newClient(t, &fakeBackend{srcErr: errors.New("boom")})
	res := c.call("scan_source", map[string]any{})
	if res["isError"] != true || !strings.Contains(text(t, res), "boom") {
		t.Errorf("got %v", res)
	}
}

func TestScanEndpoint(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	if res := c.call("scan_endpoint", map[string]any{}); res["isError"] != true {
		t.Error("missing target must be a tool error")
	}
	res := c.call("scan_endpoint", map[string]any{"target": "example.com:443"})
	if res["isError"] == true || f.srcReq.Path != "endpoint:example.com:443" {
		t.Errorf("%v %v", res, f.srcReq)
	}
}

func TestGetScanStatus(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	if res := c.call("get_scan_status", map[string]any{"scanId": "nope"}); res["isError"] != true {
		t.Error("bad uuid must be a tool error")
	}
	res := c.call("get_scan_status", map[string]any{"scanId": fakeID.String()})
	if res["isError"] == true || !strings.Contains(text(t, res), fakeID.String()) {
		t.Errorf("%v", res)
	}
}

func sampleCBOM() *models.CBOMEnvelope {
	comps := []any{}
	for i := 0; i < 5000; i++ {
		comps = append(comps, map[string]any{"type": "cryptographic-asset", "name": "RSA-2048-" + strings.Repeat("x", 20)})
	}
	return &models.CBOMEnvelope{ID: uuid.Must(uuid.NewV4()), ScanID: fakeID, CycloneDX: map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}}
}

func TestGetCBOM_EmbeddedResource(t *testing.T) {
	env := sampleCBOM()
	c := newClient(t, &fakeBackend{cbom: env})
	res := c.call("get_cbom", map[string]any{"scanId": fakeID.String()})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	if n := len(text(t, res)); n > 32*1024+512 {
		t.Errorf("summary text %d bytes, cap is 32 KiB", n)
	}
	var found bool
	for _, x := range res["content"].([]any) {
		m := x.(map[string]any)
		if m["type"] != "resource" {
			continue
		}
		r := m["resource"].(map[string]any)
		if r["uri"] != "mirasec://cbom/"+env.ID.String() || r["mimeType"] != "application/vnd.cyclonedx+json" {
			t.Errorf("resource: %v %v", r["uri"], r["mimeType"])
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(r["text"].(string)), &got); err != nil || len(got["components"].([]any)) != 5000 {
			t.Errorf("resource JSON mismatch: %v", err)
		}
		found = true
	}
	if !found {
		t.Error("no embedded resource")
	}
}

func TestGetCBOM_OutputPath(t *testing.T) {
	env := sampleCBOM()
	c := newClient(t, &fakeBackend{cbom: env})
	dir := t.TempDir()
	out := filepath.Join(dir, "cbom.json")
	res := c.call("get_cbom", map[string]any{"scanId": fakeID.String(), "outputPath": out})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	var v struct {
		Path  string
		Bytes int
	}
	_ = json.Unmarshal([]byte(text(t, res)), &v)
	st, err := os.Stat(out)
	if err != nil || v.Path != out || int64(v.Bytes) != st.Size() {
		t.Errorf("result %+v stat %v %v", v, st, err)
	}
	for _, x := range res["content"].([]any) {
		if x.(map[string]any)["type"] == "resource" {
			t.Error("resource must not be embedded when written to a file")
		}
	}
	if res := c.call("get_cbom", map[string]any{"scanId": fakeID.String(), "outputPath": out}); res["isError"] != true || !strings.Contains(text(t, res), "overwrite") {
		t.Errorf("second write must fail mentioning overwrite: %v", res)
	}
	if res := c.call("get_cbom", map[string]any{"scanId": fakeID.String(), "outputPath": dir}); res["isError"] != true {
		t.Error("directory path must fail")
	}
	if res := c.call("get_cbom", map[string]any{"scanId": fakeID.String(), "outputPath": out, "overwrite": true}); res["isError"] == true {
		t.Error(text(t, res))
	}
	if res := c.call("get_cbom", map[string]any{}); res["isError"] != true {
		t.Error("needs scanId or cbomId")
	}
}

func TestWriteCBOMFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	got, err := WriteCBOMFile(p, false, []byte(cdxOne))
	if err != nil || got != p {
		t.Fatalf("new file: %q %v", got, err)
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 { // Windows has no unix mode bits
		t.Errorf("mode %v", fi.Mode())
	}
	if _, err := WriteCBOMFile(p, false, []byte("two")); err == nil || !strings.Contains(err.Error(), "file exists: "+p+" (pass overwrite: true to replace it)") {
		t.Errorf("exists error: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != cdxOne {
		t.Errorf("file changed: %s", b)
	}
	if _, err := WriteCBOMFile(p, true, []byte("three")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "three" {
		t.Errorf("not replaced: %s", b)
	}
	missing := filepath.Join(dir, "nodir", "b.json")
	if _, err := WriteCBOMFile(missing, false, nil); err == nil || !strings.Contains(err.Error(), "parent directory does not exist: "+filepath.Join(dir, "nodir")) {
		t.Errorf("parent error: %v", err)
	}
	if _, err := WriteCBOMFile(dir, true, nil); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory: %v", err)
	}
	t.Chdir(dir)
	if got, err := WriteCBOMFile("rel.json", false, []byte("x")); err != nil || !filepath.IsAbs(got) {
		t.Errorf("relative: %q %v", got, err)
	}
}

func TestOtherTools(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	res := c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String()})
	if res["isError"] == true || !strings.Contains(text(t, res), "RSA-2048") {
		t.Errorf("quantum: %v", text(t, res))
	}
	res = c.call("list_scans", map[string]any{"type": "sourcecode"})
	if res["isError"] == true || f.listLimit != 20 || f.listType != "sourcecode" {
		t.Errorf("list_scans: limit=%d type=%q", f.listLimit, f.listType)
	}
	res = c.call("list_signatures", map[string]any{"language": "go"})
	if res["isError"] == true || !strings.Contains(text(t, res), "s1") {
		t.Errorf("signatures: %v", text(t, res))
	}
}

// Real App end to end through the in-process server.
func TestScanSource_RealAppFixture(t *testing.T) {
	a, err := app.New(context.Background(), app.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	c := newClient(t, a)
	fix, _ := filepath.Abs("../../testdata/fixtures/cryptoapp")
	res := c.call("scan_source", map[string]any{"path": fix, "wait_seconds": 50})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	var v struct {
		Status     string
		Vulnerable int
		CBOMID     string
	}
	if err := json.Unmarshal([]byte(text(t, res)), &v); err != nil || v.Vulnerable < 1 || !strings.EqualFold(v.Status, models.ScanStatusCompleted) {
		t.Fatalf("summary %+v err %v: %s", v, err, text(t, res))
	}
}

func TestPanicInTool_ServerKeepsServing(t *testing.T) {
	f := &fakeBackend{panicOn: true}
	c := newClient(t, f)
	res := c.call("scan_source", map[string]any{})
	if res["isError"] != true || !strings.Contains(text(t, res), "internal error") {
		t.Fatalf("panic must become an isError result: %v", res)
	}
	if m := c.request("ping", nil); m["error"] != nil {
		t.Errorf("server dead after panic: %v", m)
	}
}

func TestGetCBOM_ScanAndCBOMBothGiven(t *testing.T) {
	c := newClient(t, &fakeBackend{cbom: sampleCBOM()})
	res := c.call("get_cbom", map[string]any{"scanId": fakeID.String(), "cbomId": fakeID.String()})
	if res["isError"] != true || !strings.Contains(text(t, res), "either scanId or cbomId") {
		t.Errorf("%v", res)
	}
	res = c.call("get_cbom", map[string]any{"scanId": "", "cbomId": fakeID.String()})
	if res["isError"] == true {
		t.Errorf("empty scanId must be ignored: %v", text(t, res))
	}
}

func TestWriteCBOMFile_SymlinkSuffixAtomic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	_ = os.WriteFile(target, []byte(cdxOne), 0o644)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err == nil {
		if _, err := WriteCBOMFile(link, true, []byte("x")); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("symlink overwrite must be refused: %v", err)
		}
		if b, _ := os.ReadFile(target); string(b) != cdxOne {
			t.Error("symlink target changed")
		}
	}
	if _, err := WriteCBOMFile(filepath.Join(dir, "x.txt"), false, nil); err == nil || !strings.Contains(err.Error(), ".json") {
		t.Errorf("suffix: %v", err)
	}
	if _, err := WriteCBOMFile(filepath.Join(dir, "x.cdx.json"), false, []byte("{}")); err != nil {
		t.Errorf("cdx.json: %v", err)
	}
	// atomic: a successful overwrite leaves no temp files behind
	if _, err := WriteCBOMFile(target, true, []byte("new")); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file left: %s", e.Name())
		}
	}
	// failed overwrite (read-only dir) keeps the old file
	if os.Getuid() != 0 && os.PathSeparator == '/' {
		ro := t.TempDir()
		p := filepath.Join(ro, "a.json")
		_ = os.WriteFile(p, []byte(cdxOne), 0o644)
		_ = os.Chmod(ro, 0o555)
		defer func() { _ = os.Chmod(ro, 0o755) }()
		if _, err := WriteCBOMFile(p, true, []byte("new")); err == nil {
			t.Error("expected failure in read-only dir")
		}
		if b, _ := os.ReadFile(p); string(b) != cdxOne {
			t.Errorf("old file lost: %s", b)
		}
	}
}

func TestRequestValidation(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	code := func(m map[string]any) float64 { return m["error"].(map[string]any)["code"].(float64) }
	for name, line := range map[string]string{
		"array":      `[1,2]`,
		"number":     `42`,
		"badversion": `{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		"nullid":     `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		"objid":      `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`,
		"arrid":      `{"jsonrpc":"2.0","id":[1],"method":"ping"}`,
	} {
		_, _ = c.in.Write([]byte(line + "\n"))
		if m := <-c.resp; code(m) != -32600 {
			t.Errorf("%s: %v", name, m)
		}
	}
	if m := c.request("ping", nil); m["error"] != nil {
		t.Error("server must keep serving")
	}
}

func TestOversizedLine(t *testing.T) {
	c := newClient(t, &fakeBackend{})
	big := make([]byte, 17<<20)
	for i := range big {
		big[i] = 'a'
	}
	go func() { _, _ = c.in.Write(append(big, '\n')) }()
	m := <-c.resp
	if m["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("%v", m)
	}
	if m := c.request("ping", nil); m["error"] != nil {
		t.Error("server must keep serving after an oversized line")
	}
}

func TestDuplicateInFlightID(t *testing.T) {
	f := &fakeBackend{blockWait: true}
	c := newClient(t, f)
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scan_source","arguments":{}}}` + "\n"
	_, _ = c.in.Write([]byte(call))
	time.Sleep(200 * time.Millisecond)
	_, _ = c.in.Write([]byte(call))
	m := <-c.resp
	if m["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("%v", m)
	}
}

func TestInputValidation(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	bad := []struct {
		tool string
		args map[string]any
	}{
		{"scan_source", map[string]any{"gitUrl": "file:///etc"}},
		{"scan_source", map[string]any{"gitUrl": "-oProxyCommand=x"}},
		{"scan_source", map[string]any{"gitUrl": "https://example.com/a.git", "branch": "--upload-pack=x"}},
		{"scan_source", map[string]any{"gitUrl": "https://example.com/a.git", "branch": "a b"}},
		{"scan_source", map[string]any{"gitUrl": "https://example.com/a.git", "branch": "../../x"}},
		{"scan_source", map[string]any{"gitUrl": "https://example.com/a.git", "branch": "a..b"}},
		{"scan_source", map[string]any{"gitUrl": "https://example.com/a.git", "branch": "x.lock"}},
		{"scan_endpoint", map[string]any{"target": "exa mple.com:443"}},
		{"scan_endpoint", map[string]any{"target": "example.com:99999"}},
		{"scan_endpoint", map[string]any{"target": "example.com:443", "sni": "a\nb"}},
		{"scan_endpoint", map[string]any{"target": strings.Repeat("a", 260) + ":443"}},
	}
	for _, b := range bad {
		if res := c.call(b.tool, b.args); res["isError"] != true {
			t.Errorf("%v must be rejected", b)
		}
	}
	for _, u := range []string{"https://example.com/a.git", "ssh://git@example.com/a.git", "git@example.com:a/b.git"} {
		if res := c.call("scan_source", map[string]any{"gitUrl": u}); res["isError"] == true {
			t.Errorf("%s rejected: %s", u, text(t, res))
		}
	}
	c.call("scan_endpoint", map[string]any{"target": "example.com"})
	if f.srcReq.Path != "endpoint:example.com:443" {
		t.Errorf("default port: %q", f.srcReq.Path)
	}
}

func TestWaitSeconds_HugeFloat(t *testing.T) {
	f := &fakeBackend{}
	c := newClient(t, f)
	c.send(map[string]any{"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": map[string]any{"name": "scan_source", "arguments": map[string]any{"wait_seconds": 1e300}}})
	<-c.resp
	if f.timeout != 50*time.Second {
		t.Errorf("timeout %v", f.timeout)
	}
}

func (f *fakeBackend) Assets(context.Context, uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	return map[uuid.UUID]models.CryptoAsset{}, nil
}

const cdxOne = `{"bomFormat":"CycloneDX","specVersion":"1.6"}`

func TestWriteCBOMFile_OverwriteOnlyCycloneDX(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"package.json":   `{"name":"x","dependencies":{}}`,
		"notjson.json":   `hello`,
		"other-bom.json": `{"bomFormat":"SPDX"}`,
		"empty.json":     ``,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteCBOMFile(p, true, []byte(cdxOne)); err == nil || !strings.Contains(err.Error(), "CycloneDX") {
			t.Errorf("%s: overwrite must be refused (CycloneDX): %v", name, err)
		}
		if b, _ := os.ReadFile(p); string(b) != content {
			t.Errorf("%s was modified", name)
		}
	}
	// a real CycloneDX file may be replaced
	p := filepath.Join(dir, "ok.cdx.json")
	_ = os.WriteFile(p, []byte(cdxOne), 0o644)
	if _, err := WriteCBOMFile(p, true, []byte(`{"bomFormat":"CycloneDX","n":2}`)); err != nil {
		t.Errorf("cdx overwrite: %v", err)
	}
}

func TestGetCBOM_InlineCap(t *testing.T) {
	env := sampleCBOM()
	comps := env.CycloneDX["components"].([]any)
	for len(comps) < 40000 {
		comps = append(comps, comps[0])
	}
	env.CycloneDX["components"] = comps
	c := newClient(t, &fakeBackend{cbom: env})
	res := c.call("get_cbom", map[string]any{"scanId": fakeID.String()})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	total := 0
	for _, x := range res["content"].([]any) {
		m := x.(map[string]any)
		if m["type"] == "resource" {
			t.Error("oversized CBOM must not be embedded inline")
		}
		b, _ := json.Marshal(m)
		total += len(b)
	}
	if total > 100*1024 {
		t.Errorf("result %d bytes, want small summary", total)
	}
	if !strings.Contains(text(t, res), "outputPath") {
		t.Error("message must tell the caller to use outputPath")
	}
}

func TestScanSource_RejectsGitURLUserinfo(t *testing.T) {
	for _, u := range []string{"https://user:token@github.com/x/y.git", "https://token@github.com/x/y.git", "ssh://user:pw@host/x.git"} {
		f := &fakeBackend{}
		res := newClient(t, f).call("scan_source", map[string]any{"gitUrl": u})
		if res["isError"] != true || !strings.Contains(text(t, res), "credentials") {
			t.Errorf("%s must be rejected: %v", u, res)
		}
		if f.srcReq.GitURL != "" {
			t.Errorf("%s reached the backend", u)
		}
	}
	for _, u := range []string{"git@github.com:x/y.git", "https://github.com/x/y.git", "ssh://git@github.com/x/y.git"} {
		f := &fakeBackend{}
		res := newClient(t, f).call("scan_source", map[string]any{"gitUrl": u})
		if res["isError"] == true {
			t.Errorf("%s must be accepted: %s", u, text(t, res))
		}
	}
}

func TestScanSource_WaitBudgetIncludesInit(t *testing.T) {
	old := totalBudget
	totalBudget = 2 * time.Second
	defer func() { totalBudget = old }()
	f := &fakeBackend{startDelay: 800 * time.Millisecond}
	newClient(t, f).call("scan_source", map[string]any{"wait_seconds": 50})
	if f.timeout > 1300*time.Millisecond || f.timeout < time.Second {
		t.Errorf("wait budget %v: want about 1.2s (2s total minus 0.8s init)", f.timeout)
	}
}
