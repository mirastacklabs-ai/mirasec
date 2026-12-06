package endpoint

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// NormalizeEndpoint canonicalizes endpoint strings into host:port form.
// If no port is present, default port 443 is used. Host is lowercased.
// Handles full URLs (https://example.com) by extracting host and port.
func NormalizeEndpoint(endpoint string) (string, error) {
	if endpoint == "" {
		return "", fmt.Errorf("empty endpoint")
	}

	// Try parsing as URL first (handles https://example.com/, http://example.com:8080, etc.)
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return "", fmt.Errorf("invalid URL: %w", err)
		}
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			// Default port based on scheme
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		return fmt.Sprintf("%s:%s", strings.ToLower(strings.TrimSpace(host)), port), nil
	}

	// If it already contains a port, use SplitHostPort
	if strings.Contains(endpoint, ":") {
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			// Try to be forgiving: if it fails, return as-is lowercased
			return strings.ToLower(strings.TrimSpace(endpoint)), nil
		}
		return fmt.Sprintf("%s:%s", strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(port)), nil
	}
	// No port — default to 443
	host := strings.ToLower(strings.TrimSpace(endpoint))
	return fmt.Sprintf("%s:443", host), nil
}

// ParseHostPort splits a normalized host:port string into host and port integer.
// Returns an error if the port is not a valid integer.
func ParseHostPort(endpoint string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", 0, fmt.Errorf("invalid endpoint format: %w", err)
	}
	var port int
	_, err = fmt.Sscanf(portStr, "%d", &port)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port number: %w", err)
	}
	return host, port, nil
}
