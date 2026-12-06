package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterGetCBOM registers the get_cbom tool.
func RegisterGetCBOM(s *mcp.Server, c Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_cbom",
		Description: "Get the CBOM (CycloneDX Bill of Materials) for a scan by its ID.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		ScanID string `json:"scanId" jsonschema:"Scan ID to get CBOM for"`
	}) (*mcp.CallToolResult, any, error) {
		if err := requireNonEmpty(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		if _, err := validateUUID(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		result, err := c.GetCBOMByScanID(ctx, args.ScanID)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to get CBOM: %v", err)}},
				IsError: true,
			}, nil, nil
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
