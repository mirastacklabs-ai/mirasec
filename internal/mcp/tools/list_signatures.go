package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterListSignatures registers the list_signatures tool.
func RegisterListSignatures(s *mcp.Server, c Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_signatures",
		Description: "List available detection signatures, optionally filtered by language and tag.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		Language string `json:"language,omitempty" jsonschema:"Optional language filter"`
		Tag      string `json:"tag,omitempty" jsonschema:"Optional tag filter"`
	}) (*mcp.CallToolResult, any, error) {
		result, err := c.ListSignatures(ctx, args.Language, args.Tag)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to list signatures: %v", err)}},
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
