package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterListScans registers the list_scans tool.
func RegisterListScans(s *mcp.Server, c Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_scans",
		Description: "List recent scans, optionally filtered by project identifier.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		ProjectIdentifier string `json:"projectIdentifier,omitempty" jsonschema:"Optional project identifier filter"`
	}) (*mcp.CallToolResult, any, error) {
		result, err := c.ListScans(ctx, args.ProjectIdentifier)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to list scans: %v", err)}},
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
