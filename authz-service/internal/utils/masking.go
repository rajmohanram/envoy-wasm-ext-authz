// Package utils provides small helpers for secure logging.
package utils

// IsSensitiveHeader checks if an HTTP header name contains sensitive information
// that should be masked in logs.
//
// The check is case-sensitive and expects lowercase header names.
// Callers should use strings.ToLower() before calling this function.
//
// Example:
//
//	if IsSensitiveHeader(strings.ToLower("Authorization")) {
//	    // mask this header value
//	}
func IsSensitiveHeader(name string) bool {
	sensitiveHeaders := []string{
		"authorization",
		"cookie",
		"set-cookie",
		"x-api-key",
		"x-auth-token",
		"proxy-authorization",
	}

	for _, sensitive := range sensitiveHeaders {
		if name == sensitive {
			return true
		}
	}
	return false
}
