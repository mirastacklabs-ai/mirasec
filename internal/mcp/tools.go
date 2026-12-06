package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/mirastacklabs-ai/mirasec/internal/gitref"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// Backend is the subset of *app.App the tools use (fakes in tests).
type Backend interface {
	ScanSource(context.Context, app.SourceScanRequest) (uuid.UUID, error)
	ScanEndpoint(ctx context.Context, target, sni string) (uuid.UUID, error)
	Wait(ctx context.Context, id uuid.UUID, timeout time.Duration, onEvent func(models.ProgressEvent)) (*models.ScanJob, error)
	Cancel(id uuid.UUID) bool
	Status(context.Context, uuid.UUID) (*models.ScanJob, error)
	Summary(context.Context, uuid.UUID) (*app.ScanSummary, error)
	CBOMForScan(context.Context, uuid.UUID) (*models.CBOMEnvelope, error)
	CBOMByID(context.Context, uuid.UUID) (*models.CBOMEnvelope, error)
	QuantumFindings(context.Context, uuid.UUID) ([]models.QuantumFinding, error)
	ListScans(ctx context.Context, limit int, scanType string) ([]models.ScanJob, error)
	ListSignatures(ctx context.Context, language string) ([]store.Signature, error)
	Assets(context.Context, uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error)
}

const (
	defaultWait  = 25 // seconds; many clients cut tool calls near 60 s
	maxWait      = 50
	maxTextBytes = 32 * 1024 // cap of the get_cbom text summary
	maxInline    = 1 << 20   // above this the CBOM is not embedded; use outputPath
	maxRows      = 200       // cap of list-style outputs
	cbomMIME     = "application/vnd.cyclonedx+json"
)

// Schema helpers. Only the keywords below are ever emitted (harness-compat):
// type, properties, required, description, enum, minimum, maximum, items.
type prop = map[string]any

func str(desc string) prop  { return prop{"type": "string", "description": desc} }
func flag(desc string) prop { return prop{"type": "boolean", "description": desc} }
func integer(desc string, min, max int) prop {
	return prop{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}

func schema(required []string, props map[string]prop) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var waitProp = integer("Seconds to wait for the scan to finish (default 25, max 50). If it is still running the call returns its scanId with status running; then poll get_scan_status.", 1, maxWait)

// totalBudget caps one scan call end to end (lazy init + start + wait); clients cut tool calls near 60 s.
var totalBudget = maxWait * time.Second

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func toolDefs() []toolDef {
	return []toolDef{
		{"scan_source", "Scan a local folder or git repository for quantum-vulnerable cryptography. Use it to inventory crypto in source code; it returns the scanId, the result (vulnerable, incomplete or no-vulnerable-findings), the top findings, and per-language coverage. " +
			"Relative paths resolve against the server's working directory, ~ is expanded, and the default is the current project.",
			schema(nil, map[string]prop{
				"path":         str("Absolute or relative folder to scan. Defaults to the server's working directory (the current project). Do not combine with gitUrl."),
				"gitUrl":       str("Git repository URL to clone and scan instead of a local path."),
				"branch":       str("Branch to scan when gitUrl is given. Defaults to the repository default."),
				"projectName":  str("Label for this project in scan listings. Optional."),
				"wait_seconds": waitProp,
			})},
		{"scan_endpoint", "Scan a TLS endpoint (host:port) for weak or quantum-vulnerable cryptography. It returns the same summary as scan_source (a scan still running stops if the client disconnects). Only scan hosts you own or are authorized to test.",
			schema([]string{"target"}, map[string]prop{
				"target":       str("Endpoint as host:port, for example example.com:443."),
				"sni":          str("Server name to send in the TLS handshake when it differs from the host. Optional."),
				"wait_seconds": waitProp,
			})},
		{"get_scan_status", "Get the status and summary of a scan by scanId. Use it to poll a scan that scan_source or scan_endpoint reported as running. It returns the status, result, coverage, counts, and top findings.",
			schema([]string{"scanId"}, map[string]prop{"scanId": str("Scan ID (UUID) returned by a scan tool.")})},
		{"get_cbom", "Get the cryptographic bill of materials (CycloneDX JSON) of a finished scan. Without outputPath it returns a text summary plus the document as an embedded resource (over 1 MiB, use outputPath); with outputPath it writes the file and returns its path and size. " +
			"An existing file is replaced only with overwrite true, and only if it is already a CycloneDX BOM.",
			schema(nil, map[string]prop{
				"scanId":     str("Scan ID (UUID). Give scanId or cbomId."),
				"cbomId":     str("CBOM ID (UUID) from a scan summary. Give scanId or cbomId."),
				"outputPath": str("File path to write the full CBOM JSON to (absolute, or relative to the server's working directory). The parent folder must exist and the path must not be a directory."),
				"overwrite":  flag("Replace outputPath if it already exists. Default false."),
			})},
		{"get_quantum_readiness", "Get the quantum-readiness findings of a scan, most urgent first: each quantum-vulnerable asset with location, scope, priority, reason, and post-quantum target, plus the result and coverage. An incomplete result means some languages have no public-key rules, so it is not a clean bill of health. Pass profile to add each finding's migration deadline.",
			schema([]string{"scanId"}, map[string]prop{
				"scanId":  str("Scan ID (UUID) returned by a scan tool."),
				"profile": prop{"type": "string", "description": "Jurisdiction deadline profile; adds the migration deadline each finding has under that instrument. Default: none (no deadlines).", "enum": profile.IDs()},
			})},
		{"list_scans", "List recent scans, newest first, with their id, type, and status. Use it to find a scanId from an earlier run.",
			schema(nil, map[string]prop{
				"limit": integer("Maximum scans to return (default 20, max 100).", 1, 100),
				"type":  prop{"type": "string", "description": "Only scans of this type.", "enum": []string{"sourcecode", "endpoint"}},
			})},
		{"list_signatures", "List the detection signatures that identify cryptographic API usage in source code. Use it to see which languages and libraries are covered.",
			schema(nil, map[string]prop{"language": str("Only signatures for this language, for example go, java, python. Optional.")})},
	}
}

// args wraps tool arguments with lenient, model-friendly accessors: numbers
// and booleans are accepted as JSON strings too (several models send those).
type args map[string]json.RawMessage

func (a args) str(keys ...string) (string, error) {
	for _, k := range keys {
		raw, ok := a[k]
		if !ok || string(raw) == "null" {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			var n json.Number
			if json.Unmarshal(raw, &n) != nil {
				return "", fmt.Errorf("%s must be a string", k)
			}
			return n.String(), nil
		}
		return strings.TrimSpace(s), nil
	}
	return "", nil
}

func (a args) integer(keys ...string) (int, bool, error) {
	for _, k := range keys {
		raw, ok := a[k]
		if !ok || string(raw) == "null" {
			continue
		}
		var f float64
		if err := json.Unmarshal(raw, &f); err != nil {
			var s string
			if json.Unmarshal(raw, &s) != nil {
				return 0, false, fmt.Errorf("%s must be an integer", k)
			}
			if f, err = strconv.ParseFloat(strings.TrimSpace(s), 64); err != nil {
				return 0, false, fmt.Errorf("%s must be an integer", k)
			}
		}
		if f > 1e9 {
			f = 1e9
		} else if f < -1e9 {
			f = -1e9
		}
		return int(f), true, nil
	}
	return 0, false, nil
}

func (a args) boolean(k string) (bool, error) {
	raw, ok := a[k]
	if !ok || string(raw) == "null" {
		return false, nil
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if v, err := strconv.ParseBool(strings.TrimSpace(s)); err == nil {
			return v, nil
		}
	}
	return false, fmt.Errorf("%s must be true or false", k)
}

func (a args) uuid(k string) (uuid.UUID, error) {
	s, err := a.str(k)
	if err != nil {
		return uuid.Nil, err
	}
	if s == "" {
		return uuid.Nil, fmt.Errorf("%s is required", k)
	}
	id, err := uuid.FromString(s)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%s is not a valid UUID: %q", k, s)
	}
	return id, nil
}

// waitDuration applies the default and the [1, 50] s clamp.
func (a args) waitDuration() (time.Duration, error) {
	n, ok, err := a.integer("wait_seconds", "waitSeconds")
	if err != nil {
		return 0, err
	}
	switch {
	case !ok || n == 0:
		n = defaultWait
	case n < 1:
		n = 1
	case n > maxWait:
		n = maxWait
	}
	return time.Duration(n) * time.Second, nil
}

// --- results ---------------------------------------------------------------

type textItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type result struct {
	Content []any `json:"content"`
	IsError bool  `json:"isError,omitempty"`
}

func toolError(format string, a ...any) *result {
	return &result{Content: []any{textItem{"text", fmt.Sprintf(format, a...)}}, IsError: true}
}

func jsonResult(v any) *result {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError("encode result: %v", err)
	}
	return &result{Content: []any{textItem{"text", string(b)}}}
}

// --- dispatch --------------------------------------------------------------

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	started := time.Now()
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{codeInvalidParams, "invalid params: " + err.Error()}
	}
	var a args
	if len(p.Arguments) > 0 && string(p.Arguments) != "null" {
		if err := json.Unmarshal(p.Arguments, &a); err != nil {
			return toolError("arguments must be a JSON object: %v", err), nil
		}
	}
	progress := func(models.ProgressEvent) {}
	if tok := p.Meta.ProgressToken; len(tok) > 0 && string(tok) != "null" {
		n := 0.0
		progress = func(ev models.ProgressEvent) {
			n++
			s.notify("notifications/progress", map[string]any{"progressToken": tok, "progress": n, "message": eventMessage(ev)})
		}
	}
	var res *result
	switch p.Name {
	case "scan_source":
		res = s.scanSource(ctx, a, progress, started)
	case "scan_endpoint":
		res = s.scanEndpoint(ctx, a, progress, started)
	case "get_scan_status":
		res = s.getScanStatus(ctx, a)
	case "get_cbom":
		res = s.getCBOM(ctx, a)
	case "get_quantum_readiness":
		res = s.getQuantum(ctx, a)
	case "list_scans":
		res = s.listScans(ctx, a)
	case "list_signatures":
		res = s.listSignatures(ctx, a)
	default:
		return nil, &rpcError{codeInvalidParams, "unknown tool: " + p.Name}
	}
	return res, nil
}

func eventMessage(ev models.ProgressEvent) string {
	msg := ev.Type
	for _, k := range []string{"message", "stage", "status", "file"} {
		if v, ok := ev.Payload[k].(string); ok && v != "" {
			msg += ": " + v
			break
		}
	}
	return msg
}

// --- scan tools ------------------------------------------------------------

func (s *Server) scanSource(ctx context.Context, a args, progress func(models.ProgressEvent), started time.Time) *result {
	path, err := a.str("path")
	if err != nil {
		return toolError("%v", err)
	}
	gitURL, err := a.str("gitUrl")
	if err != nil {
		return toolError("%v", err)
	}
	branch, _ := a.str("branch")
	project, _ := a.str("projectName")
	wait, err := a.waitDuration()
	if err != nil {
		return toolError("%v", err)
	}
	if path != "" && gitURL != "" {
		return toolError("give either path or gitUrl, not both")
	}
	if gitURL != "" {
		if err := validateGitURL(gitURL); err != nil {
			return toolError("%v", err)
		}
	}
	if err := validateBranch(branch); err != nil {
		return toolError("%v", err)
	}
	req := app.SourceScanRequest{GitURL: gitURL, Branch: branch, ProjectName: project}
	if gitURL == "" {
		if path == "" {
			if path, err = os.Getwd(); err != nil {
				return toolError("cannot determine the working directory: %v", err)
			}
		}
		abs, err := expandPath(path)
		if err != nil {
			return toolError("invalid path %q: %v", path, err)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			return toolError("path does not exist: %s", abs)
		}
		if !fi.IsDir() {
			return toolError("path is not a directory: %s", abs)
		}
		req.Path = abs
	}
	id, err := s.b.ScanSource(ctx, req)
	if err != nil {
		return toolError("start scan: %v", err)
	}
	return s.awaitScan(ctx, id, wait, progress, started)
}

func (s *Server) scanEndpoint(ctx context.Context, a args, progress func(models.ProgressEvent), started time.Time) *result {
	target, err := a.str("target")
	if err != nil {
		return toolError("%v", err)
	}
	if target == "" {
		return toolError("target is required (host:port, for example example.com:443)")
	}
	sni, _ := a.str("sni")
	wait, err := a.waitDuration()
	if err != nil {
		return toolError("%v", err)
	}
	if target, err = normalizeTarget(target); err != nil {
		return toolError("%v", err)
	}
	if sni != "" {
		if err := validateHost("sni", sni); err != nil {
			return toolError("%v", err)
		}
	}
	id, err := s.b.ScanEndpoint(ctx, target, sni)
	if err != nil {
		return toolError("start scan: %v", err)
	}
	return s.awaitScan(ctx, id, wait, progress, started)
}

// awaitScan waits up to wait for the scan, then returns its summary or, if it
// is still going, a running marker the model can poll with get_scan_status.
func (s *Server) awaitScan(ctx context.Context, id uuid.UUID, wait time.Duration, progress func(models.ProgressEvent), started time.Time) *result {
	// Time spent so far (lazy backend init, scan start) counts against the call budget.
	if left := totalBudget - time.Since(started).Truncate(50*time.Millisecond); wait > left {
		if wait = left; wait < time.Second {
			wait = time.Second
		}
	}
	job, err := s.b.Wait(ctx, id, wait, progress)
	if ctx.Err() != nil { // client cancelled or shutting down
		s.b.Cancel(id)
		return toolError("cancelled")
	}
	if err != nil {
		return toolError("wait for scan %s: %v", id, err)
	}
	if job != nil && !terminal(job.Status) {
		return jsonResult(map[string]any{
			"scanId": id.String(), "status": "running",
			"next": "Scan still running: call get_scan_status with this scanId, then get_cbom or get_quantum_readiness.",
		})
	}
	return s.summaryResult(ctx, id)
}

// badChars reports whitespace or control characters.
func badChars(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// validateGitURL allows https://, ssh:// and scp-style git@host:path. Local
// repositories go through `path`.
func validateGitURL(u string) error {
	if badChars(u) {
		return fmt.Errorf("gitUrl must not contain whitespace or control characters")
	}
	if err := rejectURLCredentials(u); err != nil {
		return err
	}
	if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "ssh://") ||
		(strings.HasPrefix(u, "git@") && strings.Contains(u, ":")) {
		return nil
	}
	return fmt.Errorf("gitUrl must start with https://, ssh:// or git@host:path (use path for local folders)")
}

// rejectURLCredentials refuses https:// URLs with any userinfo and ssh://
// URLs with a password: tokens would be logged, stored and listed. The plain
// ssh user (ssh://git@host/..) and scp-style git@host:path stay allowed.
func rejectURLCredentials(raw string) error {
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "ssh://") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("gitUrl is not a valid URL")
	}
	if u.User == nil {
		return nil
	}
	if _, hasPW := u.User.Password(); hasPW || u.Scheme == "https" {
		return fmt.Errorf("gitUrl must not contain credentials (user:token@); use an SSH agent or a credential helper")
	}
	return nil
}

func validateBranch(b string) error {
	if b == "" {
		return nil
	}
	return gitref.ValidBranch(b)
}

func validateHost(what, h string) error {
	if h == "" || len(h) > 253 || badChars(h) {
		return fmt.Errorf("invalid %s: must be 1-253 characters without whitespace or control characters", what)
	}
	return nil
}

// normalizeTarget returns host:port, defaulting the port to 443.
func normalizeTarget(t string) (string, error) {
	if badChars(t) || len(t) > 300 {
		return "", fmt.Errorf("invalid target: must be host:port without whitespace or control characters")
	}
	host, port, err := net.SplitHostPort(t)
	if err != nil {
		host, port = strings.Trim(t, "[]"), "443"
	}
	if err := validateHost("target host", host); err != nil {
		return "", err
	}
	if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid target port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

func terminal(st string) bool {
	return st == models.ScanStatusCompleted || st == models.ScanStatusFailed
}

type findingView struct {
	Asset             string `json:"asset,omitempty"`
	Usage             string `json:"usage,omitempty"`
	Location          string `json:"location,omitempty"`
	Priority          string `json:"priority,omitempty"`
	Reason            string `json:"reason,omitempty"`
	RecommendedTarget string `json:"recommendedTarget,omitempty"`
	Scope             string `json:"scope,omitempty"`
	Heuristic         bool   `json:"heuristic,omitempty"`
}

type summaryView struct {
	ScanID     string            `json:"scanId"`
	CBOMID     string            `json:"cbomId,omitempty"`
	ScanType   string            `json:"scanType,omitempty"`
	Status     string            `json:"status"`
	Vulnerable int               `json:"vulnerable"`
	Result     string            `json:"result,omitempty"`
	ByPriority map[string]int    `json:"byPriority,omitempty"`
	ByScope    map[string]int    `json:"byScope,omitempty"`
	Coverage   *scanner.Coverage `json:"coverage,omitempty"`
	Top        []findingView     `json:"top,omitempty"`
	Error      string            `json:"error,omitempty"`
	Next       string            `json:"next,omitempty"`
}

func (s *Server) summaryResult(ctx context.Context, id uuid.UUID) *result {
	sum, err := s.b.Summary(ctx, id)
	if err != nil {
		return toolError("%v", err)
	}
	v := summaryView{ScanID: sum.ScanID.String(), ScanType: sum.ScanType, Status: strings.ToLower(sum.Status),
		Vulnerable: sum.Vulnerable, Result: sum.Result, ByPriority: sum.ByPriority, ByScope: sum.ByScope, Coverage: sum.Coverage, Error: sum.Error}
	if sum.CBOMID != uuid.Nil {
		v.CBOMID = sum.CBOMID.String()
	}
	for _, f := range sum.Top {
		v.Top = append(v.Top, findingView{f.Asset, f.Usage, f.Location, f.Priority, f.Reason, f.RecommendedTarget, f.Scope, f.Heuristic})
	}
	failed := sum.Status == models.ScanStatusFailed
	switch {
	case failed:
		v.Next = "The scan failed; see error. Fix the cause and scan again."
	case !terminal(sum.Status):
		v.Status = "running"
		v.Next = "Scan still running: call get_scan_status again shortly."
	default:
		v.Next = "Call get_cbom for the full CBOM or get_quantum_readiness for every finding."
	}
	r := jsonResult(v)
	r.IsError = failed
	return r
}

func (s *Server) getScanStatus(ctx context.Context, a args) *result {
	id, err := a.uuid("scanId")
	if err != nil {
		return toolError("%v", err)
	}
	return s.summaryResult(ctx, id)
}

// --- get_cbom --------------------------------------------------------------

func (s *Server) getCBOM(ctx context.Context, a args) *result {
	scanID, cbomID := uuid.Nil, uuid.Nil
	sRaw, err := a.str("scanId")
	if err != nil {
		return toolError("%v", err)
	}
	cRaw, err := a.str("cbomId")
	if err != nil {
		return toolError("%v", err)
	}
	switch {
	case sRaw != "" && cRaw != "":
		return toolError("give either scanId or cbomId, not both")
	case cRaw != "":
		if cbomID, err = a.uuid("cbomId"); err != nil {
			return toolError("%v", err)
		}
	case sRaw != "":
		if scanID, err = a.uuid("scanId"); err != nil {
			return toolError("%v", err)
		}
	default:
		return toolError("give scanId or cbomId")
	}
	out, err := a.str("outputPath")
	if err != nil {
		return toolError("%v", err)
	}
	overwrite, err := a.boolean("overwrite")
	if err != nil {
		return toolError("%v", err)
	}
	var env *models.CBOMEnvelope
	if cbomID != uuid.Nil {
		env, err = s.b.CBOMByID(ctx, cbomID)
	} else {
		env, err = s.b.CBOMForScan(ctx, scanID)
	}
	if err != nil {
		return toolError("%v", err)
	}
	if env == nil {
		return toolError("CBOM not found")
	}
	data, err := json.MarshalIndent(env.CycloneDX, "", "  ")
	if err != nil {
		return toolError("encode CBOM: %v", err)
	}
	if out != "" {
		path, err := WriteCBOMFile(out, overwrite, data)
		if err != nil {
			return toolError("%v", err)
		}
		return jsonResult(map[string]any{"path": path, "bytes": len(data), "cbomId": env.ID.String()})
	}
	if len(data) > maxInline {
		note := fmt.Sprintf("The full CBOM is %d bytes, too large to return inline (limit %d). Call get_cbom again with outputPath to write it to a file.", len(data), maxInline)
		return &result{Content: []any{textItem{"text", cbomSummary(env) + "\n" + note}}}
	}
	r := &result{Content: []any{
		textItem{"text", cbomSummary(env)},
		map[string]any{"type": "resource", "resource": map[string]any{
			"uri": "mirasec://cbom/" + env.ID.String(), "mimeType": cbomMIME, "text": string(data)}},
	}}
	return r
}

// cbomSummary renders metadata, component counts and the first components,
// shrinking the component list until the JSON fits maxTextBytes.
func cbomSummary(env *models.CBOMEnvelope) string {
	comps, _ := env.CycloneDX["components"].([]any)
	byType := map[string]int{}
	var brief []map[string]any
	for _, c := range comps {
		m, _ := c.(map[string]any)
		t, _ := m["type"].(string)
		byType[t]++
		b := map[string]any{}
		for _, k := range []string{"type", "name", "version", "bom-ref"} {
			if v, ok := m[k]; ok {
				b[k] = v
			}
		}
		brief = append(brief, b)
	}
	n := len(brief)
	if n > 100 {
		n = 100
	}
	for {
		doc := map[string]any{
			"cbomId": env.ID.String(), "scanId": env.ScanID.String(), "projectIdentifier": env.ProjectIdentifier,
			"bomHash": env.BomHash, "generatedAt": env.GeneratedAt, "bomFormat": env.CycloneDX["bomFormat"],
			"specVersion": env.CycloneDX["specVersion"], "componentCount": len(comps), "componentsByType": byType,
			"components": brief[:n], "truncated": n < len(brief),
			"note": "The full CBOM is attached as a resource; pass outputPath to save it to a file instead.",
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		if len(b) <= maxTextBytes || n == 0 {
			return string(b)
		}
		n /= 2
	}
}

// --- list / quantum --------------------------------------------------------

func (s *Server) getQuantum(ctx context.Context, a args) *result {
	id, err := a.uuid("scanId")
	if err != nil {
		return toolError("%v", err)
	}
	profID, err := a.str("profile")
	if err != nil {
		return toolError("%v", err)
	}
	var prof *profile.Profile
	if profID != "" {
		p, err := profile.Get(profID)
		if err != nil {
			return toolError("%v", err)
		}
		prof = &p
	}
	sum, err := s.b.Summary(ctx, id)
	if err != nil {
		return toolError("%v", err)
	}
	if sum.Status != models.ScanStatusCompleted {
		return jsonResult(map[string]any{"scanId": id.String(), "status": strings.ToLower(sum.Status),
			"next": "The scan is not finished, so there is no result yet: call get_scan_status until it is completed, then call this again."})
	}
	fs, err := s.b.QuantumFindings(ctx, id)
	if err != nil {
		return toolError("%v", err)
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Vulnerable != fs[j].Vulnerable {
			return fs[i].Vulnerable
		}
		return strings.ToLower(fs[i].Priority) < strings.ToLower(fs[j].Priority)
	})
	type fv struct {
		Asset              string   `json:"asset,omitempty"`
		Location           string   `json:"location,omitempty"`
		Scope              string   `json:"scope,omitempty"`
		Heuristic          bool     `json:"heuristic,omitempty"`
		Confidence         float64  `json:"confidence,omitempty"`
		Vulnerable         bool     `json:"vulnerable"`
		Priority           string   `json:"priority,omitempty"`
		Reason             string   `json:"reason,omitempty"`
		RecommendedTarget  string   `json:"recommendedTarget,omitempty"`
		TransitionMode     string   `json:"transitionMode,omitempty"`
		Notes              string   `json:"notes,omitempty"`
		PolicyRefs         []string `json:"policyRefs,omitempty"`
		Deadline           string   `json:"deadline,omitempty"`
		DeadlineInstrument string   `json:"deadlineInstrument,omitempty"`
		DeadlineNote       string   `json:"deadlineNote,omitempty"`
	}
	assets, err := s.b.Assets(ctx, id)
	if err != nil {
		return toolError("%v", err)
	}
	out := []fv{}
	for _, f := range fs {
		if len(out) == maxRows {
			break
		}
		row := fv{Vulnerable: f.Vulnerable, Priority: f.Priority, Reason: f.Reason, RecommendedTarget: f.RecommendedTarget,
			TransitionMode: f.TransitionMode, Notes: f.Notes, PolicyRefs: f.PolicyRefs}
		as := assets[f.AssetID]
		row.Asset, row.Location, row.Confidence = as.Name, assetLocation(as), as.Confidence
		row.Scope, _ = as.Metadata["scope"].(string)
		row.Heuristic, _ = as.Metadata["heuristic"].(bool)
		if prof != nil {
			if d, inst, ok := prof.DeadlineFor(profile.Subject{Asset: as.Name, Usage: as.Usage, Reason: f.Reason}); ok {
				row.Deadline, row.DeadlineInstrument = d, inst
			} else {
				row.DeadlineNote = "no deadline in " + prof.ID
			}
		}
		out = append(out, row)
	}
	res := map[string]any{
		"scanId": id.String(), "status": strings.ToLower(sum.Status), "vulnerable": sum.Vulnerable,

		"byPriority": sum.ByPriority, "totalFindings": len(fs), "truncated": len(fs) > len(out), "findings": out,
	}
	res["result"] = sum.Result
	if len(sum.ByScope) > 0 {
		res["byScope"] = sum.ByScope
	}
	if sum.Coverage != nil {
		res["coverage"] = sum.Coverage
	}
	if prof != nil {
		res["profile"], res["profileInstrument"], res["profileScope"] = prof.ID, prof.Instrument, prof.Scope
	}
	return jsonResult(res)
}

func (s *Server) listScans(ctx context.Context, a args) *result {
	limit, ok, err := a.integer("limit")
	if err != nil {
		return toolError("%v", err)
	}
	if !ok || limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	typ, err := a.str("type")
	if err != nil {
		return toolError("%v", err)
	}
	jobs, err := s.b.ListScans(ctx, limit, typ)
	if err != nil {
		return toolError("%v", err)
	}
	type row struct {
		ScanID     string     `json:"scanId"`
		Type       string     `json:"type,omitempty"`
		Status     string     `json:"status"`
		Project    string     `json:"project,omitempty"`
		GitURL     string     `json:"gitUrl,omitempty"`
		CreatedAt  time.Time  `json:"createdAt"`
		FinishedAt *time.Time `json:"finishedAt,omitempty"`
	}
	rows := []row{}
	for _, j := range jobs {
		t, _ := j.Metadata["scanType"].(string)
		rows = append(rows, row{j.ID.String(), t, strings.ToLower(j.Status), j.ProjectIdentifier, j.GitURL, j.CreatedAt, j.FinishedAt})
	}
	return jsonResult(map[string]any{"count": len(rows), "scans": rows})
}

func (s *Server) listSignatures(ctx context.Context, a args) *result {
	lang, err := a.str("language")
	if err != nil {
		return toolError("%v", err)
	}
	sigs, err := s.b.ListSignatures(ctx, lang)
	if err != nil {
		return toolError("%v", err)
	}
	type row struct {
		ID          string   `json:"id"`
		Language    string   `json:"language,omitempty"`
		Description string   `json:"description,omitempty"`
		Tags        []string `json:"tags,omitempty"`
	}
	rows := []row{}
	for _, g := range sigs {
		if len(rows) == maxRows {
			break
		}
		rows = append(rows, row{g.ID, g.Language, g.Description, g.Tags})
	}
	return jsonResult(map[string]any{"total": len(sigs), "truncated": len(sigs) > len(rows), "signatures": rows})
}

// assetLocation renders "file:line" from the asset's first evidence.
func assetLocation(as models.CryptoAsset) string {
	if len(as.Evidence) == 0 || as.Evidence[0].File == "" {
		return ""
	}
	if ev := as.Evidence[0]; ev.LineStart > 0 {
		return fmt.Sprintf("%s:%d", ev.File, ev.LineStart)
	}
	return as.Evidence[0].File
}
