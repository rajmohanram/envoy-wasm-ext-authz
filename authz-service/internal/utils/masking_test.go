package utils

import (
	"testing"
)

// TestIsSensitiveHeader verifies sensitive header detection
func TestIsSensitiveHeader(t *testing.T) {
	tests := []struct {
		header   string
		expected bool
	}{
		{"authorization", true},
		{"cookie", true},
		{"set-cookie", true},
		{"x-api-key", true},
		{"x-auth-token", true},
		{"proxy-authorization", true},
		{"content-type", false},
		{"user-agent", false},
		{"x-request-id", false},
		{"accept", false},
	}

	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			result := IsSensitiveHeader(tt.header)
			if result != tt.expected {
				t.Errorf("Header %s: expected %v, got %v", tt.header, tt.expected, result)
			}
		})
	}
}
