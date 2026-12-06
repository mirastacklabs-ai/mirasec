package endpoint

import "testing"

func TestNormalizeEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{"https URL", "https://www.example.com/", "www.example.com:443", false},
		{"https URL with port", "https://www.example.com:8443/", "www.example.com:8443", false},
		{"http URL", "http://www.example.com/", "www.example.com:80", false},
		{"http URL with port", "http://www.example.com:8080/", "www.example.com:8080", false},
		{"host:port", "example.com:443", "example.com:443", false},
		{"hostname only", "example.com", "example.com:443", false},
		{"empty", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeEndpoint(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("NormalizeEndpoint() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.expected {
				t.Errorf("NormalizeEndpoint() = %v, want %v", got, tt.expected)
			}
		})
	}
}
