package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterGetScanStatus registers the get_scan_status tool.
func RegisterGetScanStatus(s *mcp.Server, c Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_scan_status",
		Description: "Get the current status of a scan by its ID.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		ScanID string `json:"scanId" jsonschema:"Scan ID to check"`
	}) (*mcp.CallToolResult, any, error) {
		if err := requireNonEmpty(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		if _, err := validateUUID(args.ScanID, "scanId"); err != nil {
			return nil, nil, err
		}
		result, err := c.GetScanStatus(ctx, args.ScanID)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to get scan status: %v", err)}},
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
