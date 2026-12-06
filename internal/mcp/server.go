// Package mcp is mirasec's in-process Model Context Protocol server. It speaks
// newline-delimited JSON-RPC 2.0 over a reader/writer pair (stdio in
// production) and serves seven tools backed by the app core.
//
// It is deliberately a small hand-written loop rather than an SDK: the wire
// subset is tiny, and owning it lets us negotiate every protocol revision
// that real clients send and emit exactly the restricted JSON Schema subset
// the widest range of MCP clients and models accept (see tools.go).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"runtime/debug"
	"sync"
)

// supportedVersions lists the protocol revisions we answer for, oldest first.
// The server echoes the client's version when it is in the list, otherwise it
// answers with the newest.
var supportedVersions = []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

const instructions = "mirasec finds quantum-vulnerable cryptography in source code and TLS endpoints.\n" +
	"Workflow: 1) scan_source (a path or git URL) or scan_endpoint (host:port). " +
	"2) If the status is running, poll get_scan_status with the scanId until it finishes. " +
	"3) get_quantum_readiness for the prioritised summary (optional profile for a jurisdiction's deadlines). " +
	"4) get_cbom with outputPath to save the cryptographic bill of materials to a file.\n" +
	"Use these tools for every scan. Never fall back to running the mirasec CLI or shell commands.\n" +
	"Always report the coverage section of the result: languages without public-key rules and files that were not scanned are gaps. " +
	"A result of incomplete is not clean: say which languages are uncovered. " +
	"No findings is not proof of safety; runtime-configured algorithms and compiled code are not detected."

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// maxLine caps one incoming JSON-RPC line (16 MiB).
const maxLine = 16 << 20

// Server serves MCP requests for a Backend.
type Server struct {
	b       Backend
	version string

	wmu sync.Mutex // serializes writes to w
	w   io.Writer

	mu       sync.Mutex
	inflight map[string]context.CancelFunc // request id -> cancel
}

// NewServer builds a Server. version is reported in serverInfo.
func NewServer(b Backend, version string) *Server {
	return &Server{b: b, version: version, inflight: map[string]context.CancelFunc{}}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve reads requests from r and writes responses to w until r is exhausted
// or ctx ends. Only protocol messages are written to w. On return every
// in-flight scan call has been cancelled and finished.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	s.w = w
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()

	br := bufio.NewReaderSize(r, 1<<16)
	for {
		line, tooLong, err := readLine(br)
		if tooLong {
			s.reply(json.RawMessage("null"), nil, &rpcError{codeInvalidRequest, "request line exceeds 16 MiB"})
		} else if t := bytes.TrimSpace(line); len(t) > 0 {
			s.dispatch(ctx, &wg, t)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// readLine reads one line, discarding (and flagging) lines over maxLine.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, prefix, e := br.ReadLine()
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if e != nil {
			return line, tooLong, e
		}
		if !prefix {
			return line, tooLong, nil
		}
	}
}

// validID reports whether raw is a JSON string or number.
func validID(raw json.RawMessage) bool {
	return len(raw) > 0 && (raw[0] == '"' || raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'))
}

func (s *Server) dispatch(ctx context.Context, wg *sync.WaitGroup, line []byte) {
	null := json.RawMessage("null")
	if !json.Valid(line) {
		s.reply(null, nil, &rpcError{codeParse, "parse error: invalid JSON"})
		return
	}
	var req rpcRequest
	if line[0] != '{' || json.Unmarshal(line, &req) != nil {
		s.reply(null, nil, &rpcError{codeInvalidRequest, "invalid request: expected a JSON object"})
		return
	}
	isNote := len(req.ID) == 0
	if req.JSONRPC != "2.0" || (!isNote && !validID(req.ID)) {
		id := req.ID
		if !validID(id) {
			id = null
		}
		s.reply(id, nil, &rpcError{codeInvalidRequest, `invalid request: need "jsonrpc":"2.0" and a string or number id`})
		return
	}
	if req.Method == "" {
		return // a response to a request we never sent; ignore
	}
	defer func() { // a panic in an inline handler must not kill the server
		if r := recover(); r != nil {
			log.Printf("mirasec mcp: panic in %s: %v\n%s", req.Method, r, debug.Stack())
			if !isNote {
				s.reply(req.ID, nil, &rpcError{codeInternal, "internal error"})
			}
		}
	}()
	if isNote {
		if req.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(req.Params, &p) == nil {
				s.cancelRequest(string(p.RequestID))
			}
		}
		return // all other notifications (initialized, ...) need no action
	}
	switch req.Method {
	case "initialize":
		s.reply(req.ID, s.initialize(req.Params), nil)
	case "ping":
		s.reply(req.ID, map[string]any{}, nil)
	case "tools/list":
		s.reply(req.ID, map[string]any{"tools": toolDefs()}, nil)
	case "tools/call":
		key := string(req.ID)
		cctx, cancel := context.WithCancel(ctx)
		s.mu.Lock()
		if _, dup := s.inflight[key]; dup {
			s.mu.Unlock()
			cancel()
			s.reply(req.ID, nil, &rpcError{codeInvalidRequest, "duplicate in-flight request id"})
			return
		}
		s.inflight[key] = cancel
		s.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.inflight, key)
				s.mu.Unlock()
				cancel()
			}()
			var result any
			var rerr *rpcError
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("mirasec mcp: panic in tool call: %v\n%s", r, debug.Stack())
						result, rerr = toolError("internal error"), nil
					}
				}()
				result, rerr = s.callTool(cctx, req.Params)
			}()
			if cctx.Err() != nil {
				return // cancelled by the client or shutting down: no response
			}
			s.reply(req.ID, result, rerr)
		}()
	default:
		s.reply(req.ID, nil, &rpcError{codeMethodNotFound, "method not found: " + req.Method})
	}
}

func (s *Server) cancelRequest(key string) {
	s.mu.Lock()
	cancel := s.inflight[key]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	ver := supportedVersions[len(supportedVersions)-1]
	for _, v := range supportedVersions {
		if v == p.ProtocolVersion {
			ver = v
		}
	}
	return map[string]any{
		"protocolVersion": ver,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "mirasec", "version": s.version},
		"instructions":    instructions,
	}
}

func (s *Server) reply(id json.RawMessage, result any, e *rpcError) {
	if e == nil && result == nil {
		result = map[string]any{}
	}
	s.write(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: e})
}

func (s *Server) notify(method string, params any) {
	s.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (s *Server) write(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, _ = s.w.Write(append(b, '\n')) // a closed pipe means the client is gone
}
