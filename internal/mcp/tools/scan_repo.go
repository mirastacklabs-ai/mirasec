package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterScanRepo registers the scan_repo tool.
func RegisterScanRepo(s *mcp.Server, c Client, pollCfg PollConfig) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "scan_repo",
		Description: "Submit a repository scan and wait for completion. Returns scan ID, status, and quantum readiness summary.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
		GitURL            string `json:"gitUrl" jsonschema:"Git repository URL to scan"`
		ProjectIdentifier string `json:"projectIdentifier" jsonschema:"Project identifier for the scan"`
		Branch            string `json:"branch,omitempty" jsonschema:"Branch to scan (defaults to main)"`
	}) (*mcp.CallToolResult, any, error) {
		if err := requireNonEmpty(args.GitURL, "gitUrl"); err != nil {
			return nil, nil, err
		}
		if err := requireNonEmpty(args.ProjectIdentifier, "projectIdentifier"); err != nil {
			return nil, nil, err
		}
		result, err := c.PostScan(ctx, args.GitURL, args.ProjectIdentifier, args.Branch)
		if err != nil {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Failed to submit scan: %v", err)}},
				IsError: true,
			}, nil, nil
		}
		scanID, _ := result["scanId"].(string)
		if scanID == "" {
			b, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return nil, nil, fmt.Errorf("marshal result: %w", err)
			}
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
			}, nil, nil
		}
		deadline := time.Now().Add(pollCfg.Budget)
		backoff := pollCfg.InitialBackoff
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			default:
			}
			status, err := c.GetScanStatus(ctx, scanID)
			if err != nil {
				time.Sleep(backoff)
				backoff *= 2
				if backoff > pollCfg.MaxBackoff {
					backoff = pollCfg.MaxBackoff
				}
				continue
			}
			if st, ok := status["status"].(string); ok {
				if strings.EqualFold(st, models.ScanStatusCompleted) || strings.EqualFold(st, models.ScanStatusFailed) || strings.EqualFold(st, "succeeded") {
					output := map[string]any{
						"scanId":  scanID,
						"status":  st,
						"details": status,
					}
					b, err := json.MarshalIndent(output, "", "  ")
					if err != nil {
						return nil, nil, fmt.Errorf("marshal output: %w", err)
					}
					return &mcp.CallToolResult{
						Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
					}, nil, nil
				}
			}
			time.Sleep(backoff)
			backoff *= 2
			if backoff > pollCfg.MaxBackoff {
				backoff = pollCfg.MaxBackoff
			}
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf(`{"scanId": "%s", "status": "pending", "message": "Scan still in progress. Use get_scan_status to check progress."}`, scanID),
			}},
		}, nil, nil
	})
}
