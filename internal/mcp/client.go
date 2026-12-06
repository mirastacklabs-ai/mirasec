package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
)

// Client is a thin HTTP client wrapper for the mirasec API.
type Client struct {
	baseURL    string
	httpClient *http.Client
	apiKey     string
}

// NewClient creates a new MCP client targeting the given mirasec API URL.
func NewClient(baseURL string, timeout time.Duration) (*Client, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("base URL is required")
	}
	_, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %w", err)
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("timeout must be positive")
	}
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}, nil
}

// SetAPIKey sets the API key for authenticated requests.
func (c *Client) SetAPIKey(key string) {
	c.apiKey = key
}

// doRequest performs an HTTP request and returns the response body or an error.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) ([]byte, int, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, 0, fmt.Errorf("parse base URL: %w", err)
	}
	if strings.Contains(path, "?") {
		parts := strings.SplitN(path, "?", 2)
		u.Path = parts[0]
		q, _ := url.ParseQuery(parts[1])
		u.RawQuery = q.Encode()
	} else {
		u.Path = path
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, 0, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logging.Logger.Warnw("response body close failed", "error", err)
		}
	}()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return respBody, resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, string(respBody))
	}
	return respBody, resp.StatusCode, nil
}

// PostScan submits a scan request to the mirasec API.
func (c *Client) PostScan(ctx context.Context, gitURL, projectIdentifier, branch string) (map[string]any, error) {
	reqBody := map[string]any{
		"gitUrl":            gitURL,
		"projectIdentifier": projectIdentifier,
	}
	if branch != "" {
		reqBody["branch"] = branch
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	respBody, _, err := c.doRequest(ctx, http.MethodPost, "/api/v1/scan", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// GetScanStatus retrieves the current status of a scan.
func (c *Client) GetScanStatus(ctx context.Context, scanID string) (map[string]any, error) {
	respBody, _, err := c.doRequest(ctx, http.MethodGet, "/api/v1/scan/"+scanID, nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// ListScans lists recent scans, optionally filtered by project identifier.
func (c *Client) ListScans(ctx context.Context, projectIdentifier string) (map[string]any, error) {
	vals := url.Values{}
	if projectIdentifier != "" {
		vals.Set("projectIdentifier", projectIdentifier)
	}
	path := "/api/v1/scan/list"
	if vals.Encode() != "" {
		path = path + "?" + vals.Encode()
	}
	respBody, _, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// ListCryptoAssets lists crypto assets for a scan.
func (c *Client) ListCryptoAssets(ctx context.Context, scanID string) (map[string]any, error) {
	respBody, _, err := c.doRequest(ctx, http.MethodGet, "/api/v1/scans/"+scanID+"/crypto-assets", nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// ListQuantumFindings lists quantum findings for a scan.
func (c *Client) ListQuantumFindings(ctx context.Context, scanID string) (map[string]any, error) {
	respBody, _, err := c.doRequest(ctx, http.MethodGet, "/api/v1/scans/"+scanID+"/quantum-findings", nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// ListSignatures lists available detection signatures.
func (c *Client) ListSignatures(ctx context.Context, language, tag string) (map[string]any, error) {
	path := "/api/v1/signatures/codescan/list"
	if tag != "" {
		path = "/api/v1/signatures/codescan/search"
	}
	vals := url.Values{}
	if language != "" {
		vals.Set("language", language)
	}
	if tag != "" {
		vals.Set("tag", tag)
	}
	if vals.Encode() != "" {
		path = path + "?" + vals.Encode()
	}
	respBody, _, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}

// GetCBOMByScanID retrieves the CBOM for a scan by its scan ID.
func (c *Client) GetCBOMByScanID(ctx context.Context, scanID string) (map[string]any, error) {
	respBody, _, err := c.doRequest(ctx, http.MethodGet, "/api/v1/sourcecode-cbom/scan/"+scanID, nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return result, nil
}
