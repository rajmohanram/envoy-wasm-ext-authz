//! Constants for the gRPC Authorization Filter
//!
//! This module centralizes all magic numbers and configuration constants
//! used throughout the plugin for better maintainability.

// ============================================================================
// Security: Buffer Size Limits (DOS Protection)
// ============================================================================

/// Maximum request/response body size to prevent DOS attacks (16MB)
/// Enforced at context.rs for all incoming request/response bodies
pub const MAX_BODY_SIZE: usize = 16_777_216;

/// Maximum authorization request size to prevent DOS (256KB).
/// Basis for the WebSocket reassembly cap. The gRPC/REST per-message authz cap is
/// now runtime-configurable (`max_authz_request_bytes`); see
/// `DEFAULT_MAX_AUTHZ_REQUEST_SIZE` for its default.
pub const MAX_AUTHZ_REQUEST_SIZE: usize = 262_144;

/// Default per-message authz inspection cap for gRPC/REST traffic (1 MiB), used
/// when `max_authz_request_bytes` is unset or 0. Covers the vast majority of real
/// streaming messages while staying well under `MAX_BODY_SIZE`. A configured value
/// is hard-capped at `MAX_BODY_SIZE` — a body too large to forward cannot be
/// inspected, so it is denied (inspect-every-message requirement).
pub const DEFAULT_MAX_AUTHZ_REQUEST_SIZE: usize = 1_048_576;

/// Maximum authorization response size to prevent DOS (64KB)
/// Enforced at authz.rs when receiving authorization decisions
pub const MAX_AUTHZ_RESPONSE_SIZE: usize = 65_536;

/// Maximum bytes field size in protobuf messages for base64 encoding (64KB)
/// Used in utils.rs to prevent excessive memory allocation for byte fields
pub const MAX_BYTES_FIELD_SIZE: usize = 65_536;

/// Maximum array items in repeated fields to prevent DOS (1000 items)
/// Used in utils.rs when converting protobuf lists to JSON
pub const MAX_ARRAY_ITEMS: usize = 1_000;

// ============================================================================
// Security: String Length Limits
// ============================================================================

/// Maximum gRPC path length to prevent buffer overflow (512 bytes)
/// Used in utils.rs for path validation
pub const MAX_PATH_LENGTH: usize = 512;

/// Maximum service/method name length to prevent overflow (256 bytes)
/// Used in utils.rs for component validation
pub const MAX_NAME_LENGTH: usize = 256;

/// Maximum base64 input size for descriptor configuration (1MB)
/// Used in utils.rs to prevent excessive memory allocation
pub const MAX_BASE64_INPUT: usize = 1_048_576;

// ============================================================================
// Security: Recursion and Depth Limits
// ============================================================================

/// Maximum recursion depth for protobuf message to JSON conversion
/// Prevents stack overflow from deeply nested messages
pub const MAX_RECURSION_DEPTH: usize = 32;

// ============================================================================
// Network: Timeout and Retry Configuration
// ============================================================================

/// Default per-message authorization HTTP call timeout, in milliseconds.
/// Used for every authz dispatch (gRPC/REST/WebSocket) unless overridden by the
/// `authz_timeout_ms` plugin config key. 5000ms preserves the historical 5s
/// default; production deployments typically want it much lower (e.g. 250–1000ms)
/// so a single slow WAF verdict does not stall a stream — see `authz_timeout_ms`.
pub const DEFAULT_AUTHZ_TIMEOUT_MS: u64 = 5000;

/// Default maximum retries for descriptor fetch
/// Used in config.rs for descriptor loading with exponential backoff
pub const DEFAULT_MAX_RETRIES: u32 = 8;

/// Initial delay for descriptor fetch in seconds
/// Used in config.rs for the first fetch attempt
pub const DESCRIPTOR_FETCH_INITIAL_DELAY_SECS: u64 = 3;

// ============================================================================
// Protobuf: Google API Extension Numbers
// ============================================================================

/// Google API HTTP annotation extension field number
/// Used in utils.rs to extract HTTP method and path from protobuf options
/// Reference: google/api/annotations.proto
pub const GOOGLE_API_HTTP_EXTENSION: u32 = 72295728;

// ============================================================================
// Buffer Capacity Hints (Performance Optimization)
// ============================================================================

// (H4) The JSON / authz-request scratch buffers are allocated lazily on first
// use instead of pre-sized per context, so their initial-capacity constants were
// removed — idle pre-allocation × concurrent streams dominated the footprint.

// ============================================================================
// gRPC Protocol Constants
// ============================================================================

/// gRPC frame header size in bytes: 1 byte flag + 4 bytes length
/// Format: [1 byte compression flag][4 bytes BE length][N bytes payload]
/// Used throughout context.rs for frame parsing
pub const GRPC_FRAME_HEADER_SIZE: usize = 5;

/// Minimum valid gRPC frame size (header only, no payload)
/// Used in context.rs to validate frame completeness
pub const GRPC_MIN_FRAME_SIZE: usize = GRPC_FRAME_HEADER_SIZE;

// ============================================================================
// Logging
// ============================================================================

/// Sampling rate for degraded-path logs (`warn_sampled!` / `error_sampled!`).
/// During an authz outage every message produces a log line; at ~1000 RPS that
/// floods the container console for the whole outage. Logging the 1st
/// occurrence then every Nth keeps the operator signal (with an occurrence
/// counter in the message) while capping volume; metrics still count every event.
pub const LOG_SAMPLE_EVERY: u64 = 100;

// ============================================================================
// Parallel Authorization Configuration
// ============================================================================

/// Maximum parallel authorization requests over HTTP/2
/// Leverages HTTP/2 stream multiplexing (envoy.yaml configures 500 max_concurrent_streams)
/// Conservative limit to avoid overwhelming authorization service
/// Tuning: Start with 10, increase to 20-50 based on authz service capacity
pub const MAX_PARALLEL_AUTHZ: usize = 50;

/// Default per-worker (per WASM VM) cap on TOTAL in-flight authz calls across
/// all streams (configurable via `max_global_inflight_authz`). Bounds the
/// multiplicative worst case (streams × MAX_PARALLEL_AUTHZ) that would overrun
/// the authz cluster's circuit breakers and turn overload into fail-closed
/// denials of genuine traffic. Soft cap: each stream always gets a batch of at
/// least 1 per callback so it keeps making progress (see `budget`).
/// Tuning: cap × Envoy worker count should stay within the authz cluster's
/// circuit breaker (max_pending_requests / max_requests).
pub const MAX_GLOBAL_INFLIGHT_AUTHZ: usize = 128;
