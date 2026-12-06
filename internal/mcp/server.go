package mcp

import (
	"context"
	"fmt"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/mcp/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Server wraps the MCP server and HTTP client for mirasec API.
type Server struct {
	httpClient tools.Client
	mcpServer  *mcp.Server
}

// NewServer creates a new MCP server instance.
func NewServer(apiURL string, clientTimeout time.Duration, pollCfg tools.PollConfig) (*Server, error) {
	httpClient, err := NewClient(apiURL, clientTimeout)
	if err != nil {
		return nil, fmt.Errorf("create mcp client: %w", err)
	}
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "mirasec-mcp",
		Version: "1.0.0",
	}, nil)

	s := &Server{
		httpClient: httpClient,
		mcpServer:  server,
	}
	s.registerTools(pollCfg)
	return s, nil
}

// SetAPIKey sets the API key for authenticated requests.
func (s *Server) SetAPIKey(key string) {
	s.httpClient.SetAPIKey(key)
}

// registerTools registers all MCP tools with the server.
func (s *Server) registerTools(pollCfg tools.PollConfig) {
	tools.RegisterScanRepo(s.mcpServer, s.httpClient, pollCfg)
	tools.RegisterGetScanStatus(s.mcpServer, s.httpClient)
	tools.RegisterGetQuantumReadiness(s.mcpServer, s.httpClient)
	tools.RegisterListScans(s.mcpServer, s.httpClient)
	tools.RegisterListSignatures(s.mcpServer, s.httpClient)
	tools.RegisterGetCBOM(s.mcpServer, s.httpClient)
}

// Run starts the MCP server on the given transport.
func (s *Server) Run(ctx context.Context, transport mcp.Transport) error {
	return s.mcpServer.Run(ctx, transport)
}
