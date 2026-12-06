package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterGetQuantumReadiness registers the get_quantum_readiness tool.
func RegisterGetQuantumReadiness(s *mcp.Server, c Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_quantum_readiness",
		Description: "Get aggregated quantum readiness findings and crypto inventory for a scan.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		ScanID string `json:"scanId" jsonschema:"Scan ID to get quantum readiness for"`
	}) (*mcp.CallToolResult, any, error) {
		if err := requireNonEmpty(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		if _, err := validateUUID(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		cryptoAssets, err := c.ListCryptoAssets(ctx, args.ScanID)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to list crypto assets: %v", err)}},
				IsError: true,
			}, nil, nil
		}
		quantumFindings, err := c.ListQuantumFindings(ctx, args.ScanID)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to list quantum findings: %v", err)}},
				IsError: true,
			}, nil, nil
		}
		counts := map[string]int64{
			"cryptoAssets":    int64(len(cryptoAssets)),
			"quantumFindings": int64(len(quantumFindings)),
		}
		result := map[string]any{
			"scanId":          args.ScanID,
			"cryptoAssets":    cryptoAssets,
			"quantumFindings": quantumFindings,
			"counts":          counts,
		}
		b, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return nil, nil, fmt.Errorf("marshal result: %w", err)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
		}, nil, nil
	})
}
