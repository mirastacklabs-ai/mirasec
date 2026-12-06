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
	"sync"
)

// supportedVersions lists the protocol revisions we answer for, oldest first.
// The server echoes the client's version when it is in the list, otherwise it
// answers with the newest.
var supportedVersions = []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

const instructions = "mirasec finds quantum-vulnerable cryptography. Call scan_source or scan_endpoint, " +
	"then get_cbom (cryptographic bill of materials) or get_quantum_readiness for findings. " +
	"If a scan reports status running, poll get_scan_status with its scanId."

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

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
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			s.dispatch(ctx, &wg, bytes.TrimSpace(line))
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func (s *Server) dispatch(ctx context.Context, wg *sync.WaitGroup, line []byte) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.reply(json.RawMessage("null"), nil, &rpcError{codeParse, "parse error: " + err.Error()})
		return
	}
	isNote := len(req.ID) == 0
	if req.Method == "" {
		if !isNote { // a response to a request we never sent; ignore
			return
		}
		return
	}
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
			result, rerr := s.callTool(cctx, req.Params)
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
