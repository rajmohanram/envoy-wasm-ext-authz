package main

import (
	"context"
	"crypto/sha256"
	"os"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/descriptors"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
)

// watchDescriptor polls the descriptor file and hot-reloads it into the store when
// the file content changes — so a new .pb is picked up WITHOUT restarting
// authz-service (and the WASM filter then pulls it on its next periodic re-fetch).
//
// Polling (not fsnotify) matches the config watcher: robust across Docker bind
// mounts and Kubernetes ConfigMap symlink swaps. Efficiency: a content-hash gate
// means an unchanged file does no work. Resiliency: the store validates the new
// descriptor and only swaps it in if valid (LoadFromBytes); an invalid .pb is
// rejected and the currently-loaded descriptor keeps serving.
func watchDescriptor(
	ctx context.Context,
	path, name string,
	store *descriptors.Store,
	log *logger.Logger,
	interval time.Duration,
) {
	last := hashFileOrZero(path)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			data, err := os.ReadFile(path) //nolint:gosec // G304: operator-set DESCRIPTOR_FILE
			if err != nil {
				// Transient (e.g. file mid-swap during a ConfigMap update); keep the
				// current descriptor and retry next tick.
				continue
			}
			h := sha256.Sum256(data)
			if h == last {
				continue // unchanged — nothing to do
			}
			log.Info("Descriptor: new .pb DETECTED at %s (%d bytes) — inspecting", path, len(data))
			if err := store.LoadFromBytes(name, data); err != nil {
				// Invalid: the store kept the previous descriptor.
				log.Error("Descriptor reload REJECTED (invalid), keeping current: %v", err)
				last = h // don't re-inspect the same bad bytes every tick
				continue
			}
			last = h
			log.Info("Descriptor: new .pb INSPECTED and LOADED (hot-swapped) — name=%s", name)
		}
	}
}

// hashFileOrZero returns the SHA-256 of the file, or the zero hash if it can't be
// read (so the first successful read registers as a change only if it differs).
func hashFileOrZero(path string) [32]byte {
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator-set DESCRIPTOR_FILE
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(data)
}
