// Package utils provides utility functions for the authorization service.
// It includes environment variable parsing, JSON value masking for secure logging,
// and header sanitization to prevent sensitive data exposure.
package utils

import (
	"fmt"
	"os"
	"strconv"
)

// GetString reads a string environment variable with a default fallback value.
// Returns the environment variable value if set and non-empty, otherwise returns the default.
//
// Example:
//
//	logLevel := utils.GetString("LOG_LEVEL", "info")  // Returns "info" if LOG_LEVEL not set
func GetString(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// GetInt reads an integer environment variable with a default fallback value.
// An unset (empty) variable returns the default with no error; a variable that is
// SET but unparseable returns an error so the misconfiguration fails startup
// rather than being silently ignored.
//
// Example:
//
//	timeout, err := utils.GetInt("TIMEOUT", 30)  // 30 if unset; error if set to junk
func GetInt(key string, defaultVal int) (int, error) {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal, nil
	}
	i, err := strconv.Atoi(val)
	if err != nil {
		return defaultVal, fmt.Errorf("invalid %s=%q: want an integer", key, val)
	}
	return i, nil
}

// GetUint32 reads a uint32 environment variable with a default fallback value.
// An unset variable returns the default with no error; a variable that is SET but
// invalid (negative, overflow, non-numeric) returns an error so the
// misconfiguration fails startup. Parsing into uint32 directly avoids an
// unchecked int->uint32 narrowing conversion at the call site.
func GetUint32(key string, defaultVal uint32) (uint32, error) {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal, nil
	}
	i, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return defaultVal, fmt.Errorf("invalid %s=%q: want a non-negative integer (uint32)", key, val)
	}
	return uint32(i), nil
}

// GetBool reads a boolean environment variable with a default fallback value.
// An unset variable returns the default with no error; a variable that is SET but
// not a valid boolean ("1", "t", "true", "0", "f", "false", … per strconv.ParseBool)
// returns an error so the misconfiguration fails startup.
//
// Example:
//
//	debug, err := utils.GetBool("DEBUG", false)  // false if unset; error if set to junk
func GetBool(key string, defaultVal bool) (bool, error) {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal, nil
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return defaultVal, fmt.Errorf("invalid %s=%q: want a boolean (true/false/1/0)", key, val)
	}
	return b, nil
}
