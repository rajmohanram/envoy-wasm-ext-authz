// Package descriptors provides thread-safe storage and retrieval of protocol buffer
// descriptors for the authorization service.
//
// Protocol buffer descriptors are binary files that describe the structure of protobuf
// messages and services. This package allows the authorization service to serve these
// descriptors to clients that need to dynamically understand the API schema.
//
// All operations are thread-safe using read-write locks, optimizing for the common case
// of many concurrent reads with infrequent writes.
package descriptors

import (
	"errors"
	"fmt"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"os"
	"sync"
)

// Store manages protocol buffer descriptors in memory with thread-safe access.
// Descriptors are identified by name and stored as raw binary data alongside a
// parsed Info view built once at load time.
type Store struct {
	descriptors map[string][]byte // Maps descriptor name to binary content
	infos       map[string]*Info  // Parsed/validated view, built at load time
	mu          sync.RWMutex      // Protects concurrent access to both maps
	logger      *logger.Logger    // Logger for operational messages
}

// NewStore creates a new empty descriptor store.
func NewStore(log *logger.Logger) *Store {
	return &Store{
		descriptors: make(map[string][]byte),
		infos:       make(map[string]*Info),
		logger:      log,
	}
}

// LoadFromFile loads a protocol buffer descriptor from a file, validates it,
// and stores it under the given name. The raw bytes are kept exactly as read —
// the WASM plugin must receive a byte-identical descriptor — while a parsed
// Info view is built alongside for the JSON introspection endpoint.
//
// Parameters:
//   - name: The identifier for this descriptor (typically the filename)
//   - filePath: Absolute or relative path to the descriptor file
//
// Returns an error if the file cannot be read, is not a valid
// FileDescriptorSet, or cannot be fully resolved (e.g. built without
// --include_imports). The operation takes a write lock, so it should be called
// during initialization rather than during request handling.
func (s *Store) LoadFromFile(name, filePath string) error {
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: descriptor path is operator-supplied (DESCRIPTOR_FILE), not user input
	if err != nil {
		return err
	}
	return s.LoadFromBytes(name, data)
}

// LoadFromBytes validates already-read descriptor bytes and, only if valid, swaps
// them into the store under the write lock. On a validation error the store is
// left UNCHANGED — the previously-loaded descriptor keeps serving, so a bad
// hot-reload never disrupts running traffic. Validation (BuildInfo) runs outside
// the lock to keep the critical section short. Used by LoadFromFile (startup) and
// by the descriptor hot-reload watcher, which passes the exact bytes it detected
// (avoiding a re-read TOCTOU).
func (s *Store) LoadFromBytes(name string, data []byte) error {
	info, err := BuildInfo(name, data)
	if err != nil {
		return fmt.Errorf("descriptor %s failed validation: %w", name, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.descriptors[name] = data
	s.infos[name] = info
	s.logger.Info("Loaded descriptor '%s' (%d bytes)", name, len(data))
	s.logSummary(info)
	return nil
}

// logSummary reports what the validated descriptor contains and warns about
// methods that would be denied by the WASM plugin in fail-closed mode.
func (s *Store) logSummary(info *Info) {
	methodCount := 0
	for _, svc := range info.Services {
		methodCount += len(svc.Methods)
		s.logger.Info("  service %s (%d methods)", svc.Name, len(svc.Methods))
	}
	s.logger.Info("Descriptor '%s' validated: %d file(s), %d service(s), %d method(s)",
		info.Name, len(info.Files), len(info.Services), methodCount)

	if !info.Validation.Valid {
		for _, m := range info.Validation.MethodsMissingHTTPAnnotation {
			s.logger.Warn("Method %s has no google.api.http annotation - the WASM plugin will DENY it in fail-closed mode", m)
		}
	}
}

// Info retrieves the parsed view of a descriptor by name.
// Returns an error if the descriptor doesn't exist.
//
// This operation uses a read lock, allowing many concurrent calls. The
// returned Info is immutable and must not be modified.
func (s *Store) Info(name string) (*Info, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	info, ok := s.infos[name]
	if !ok {
		return nil, errors.New("descriptor not found")
	}

	return info, nil
}

// Get retrieves a descriptor by name.
// Returns the raw binary descriptor data and nil error if found,
// or nil data and an error if the descriptor doesn't exist.
//
// This operation uses a read lock, allowing many concurrent Get calls.
func (s *Store) Get(name string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	data, ok := s.descriptors[name]
	if !ok {
		return nil, errors.New("descriptor not found")
	}

	return data, nil
}

// List returns the names of all stored descriptors.
// The returned slice is a new allocation and can be safely modified by the caller.
//
// This operation uses a read lock, allowing concurrent access.
func (s *Store) List() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.descriptors))
	for name := range s.descriptors {
		names = append(names, name)
	}
	return names
}

// Count returns the number of stored descriptors.
// This operation uses a read lock, allowing concurrent access.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.descriptors)
}
