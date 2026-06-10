.PHONY: build build-rust clean format format-check lint check dev deploy

# Default to Rust build
build: build-rust

# Build gRPC Authorization Filter WASM plugin
build-rust:
	cargo build --target wasm32-wasip1 --release
	@mkdir -p bin
	cp target/wasm32-wasip1/release/grpc_authz_filter.wasm bin/grpc_authz_filter.wasm
	@# Further size-optimize with binaryen's wasm-opt if available (-Oz).
	@# Enable ONLY the features rustc emits (bulk-memory etc.; `strip = true`
	@# removes the target_features section, so they must be listed explicitly).
	@# NEVER use `-all`: with --enable-gc, binaryen emits the isorecursive
	@# type-section encoding, which SEGFAULTS Envoy's V8 at module load
	@# (reproduced on Envoy 1.37/1.38 — wasm-plugin-v0.3.0 release artifact).
	@# If rustc starts emitting a new feature, wasm-opt fails validation loudly
	@# here — add that one flag, never -all.
	@if command -v wasm-opt >/dev/null 2>&1; then \
		echo "→ wasm-opt -Oz (explicit rustc feature set)"; \
		wasm-opt -Oz --enable-bulk-memory --enable-sign-ext \
			--enable-mutable-globals --enable-nontrapping-float-to-int \
			bin/grpc_authz_filter.wasm -o bin/grpc_authz_filter.wasm; \
	else \
		echo "⚠ wasm-opt not found (install binaryen) — skipping extra size optimization"; \
	fi
	@echo "✓ Built and copied grpc_authz_filter.wasm"
	@ls -lh bin/grpc_authz_filter.wasm

# Clean build artifacts
clean:
	rm -rf bin grpc_authz_filter.wasm grpc-logger.wasm
	cargo clean 2>/dev/null || true

# Format code using rustfmt
format:
	@echo "→ Formatting Rust code..."
	cargo fmt
	@echo "✓ Code formatted"

# Check formatting without making changes
format-check:
	@echo "→ Checking Rust code formatting..."
	cargo fmt -- --check
	@echo "✓ Format check passed"

# Run linter (clippy) for WASM target
lint:
	@echo "→ Running clippy linter..."
	cargo clippy --target wasm32-wasip1 --all-targets -- -D warnings
	@echo "✓ Lint passed"

# Run both format check and lint
check: format-check lint
	@echo "✓ All checks passed"

# Full development cycle: format, lint, build
dev: format lint build
	@echo "✓ Development build complete"

# Deploy: Build and restart envoy-frontend to load new WASM plugin
deploy: dev
	@echo "→ Restarting envoy-frontend to load new WASM plugin..."
	cd .. && docker-compose stop envoy-frontend
	cd .. && docker-compose rm -f envoy-frontend
	cd .. && docker-compose up -d envoy-frontend
	@echo "✓ Envoy frontend restarted with new WASM plugin"
	@sleep 2
	@echo "→ Checking envoy-frontend status..."
	cd .. && docker-compose ps envoy-frontend
