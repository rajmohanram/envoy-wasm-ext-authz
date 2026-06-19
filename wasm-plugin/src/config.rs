//! Configuration module for the gRPC Authorization Filter
//!
//! This module handles:
//! - Plugin configuration parsing from JSON
//! - Descriptor pool loading from HTTP endpoints
//! - Root context lifecycle management
//! - HTTP context creation for each request
//!
//! # Configuration Flow
//!
//! 1. `on_configure()` - Parse plugin configuration JSON
//! 2. `on_tick()` - Lazy load descriptor pool from HTTP with retries
//! 3. `on_http_call_response()` - Handle descriptor fetch response
//! 4. `create_http_context()` - Create filter context for each HTTP request
//!
//! # Descriptor Loading
//!
//! The descriptor is fetched over HTTP from the authz endpoint, then kept fresh:
//! - Initial fetch after a short delay (`DESCRIPTOR_FETCH_INITIAL_DELAY_SECS`).
//! - **Indefinite** retry on failure with exponential backoff capped at
//!   `DESCRIPTOR_FETCH_MAX_BACKOFF_SECS` — Envoy self-heals when authz returns
//!   (it never gives up and gets stuck denying).
//! - **Mandatory periodic re-fetch** every `descriptor_refresh_secs`. A valid,
//!   *changed* descriptor (hash differs) is hot-swapped into the shared
//!   `Arc<DescriptorPool>`; an *unchanged* one is ignored (no rebuild); a failed
//!   re-fetch keeps the cached descriptor so running traffic is never disrupted.

use crate::constants::{
    DESCRIPTOR_FETCH_INITIAL_DELAY_SECS, DESCRIPTOR_FETCH_MAX_BACKOFF_SECS,
    DESCRIPTOR_REFRESH_DEFAULT_SECS, DESCRIPTOR_REFRESH_MIN_SECS, MAX_PARALLEL_AUTHZ,
};
use crate::types::GrpcAuthzFilter;
use crate::utils::base64_decode;
use log::{debug, error, info, warn};
use prost_reflect::DescriptorPool;
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

// Configuration structure for the plugin
#[derive(Deserialize, Default)]
pub struct PluginConfig {
    pub descriptor_path: Option<String>, // Path to fetch descriptor from (e.g., "/descriptors/file.pb?format=base64")
    // Config keys carry an `authz_` group prefix for consistency; the old names
    // are accepted as serde aliases (backward compatible) and may be removed in a
    // future release. The Rust field names are left unchanged (implementation
    // detail) — only the on-the-wire JSON keys are renamed.
    #[serde(rename = "authz_cluster_name", alias = "ext_authz_cluster")]
    pub ext_authz_cluster: Option<String>, // authz_cluster_name: Envoy cluster name for the authz service (default: "authz_cluster")
    #[serde(rename = "authz_cluster_authority", alias = "authz_service_authority")]
    pub authz_service_authority: Option<String>, // authz_cluster_authority: :authority/TLS-SNI for the authz cluster (default: "authz-service")
    pub request_message_type: Option<String>,
    pub response_message_type: Option<String>,
    pub authz_enabled: Option<bool>,
    pub fail_open: Option<bool>, // If false, deny requests when descriptor load fails or authz service is unavailable
    pub deny_on_uninspectable: Option<bool>, // If true (default), deny messages that can't be inspected (decode failure, missing descriptor, compressed); if false, allow them through
    #[serde(rename = "authz_max_inflight_per_stream", alias = "max_parallel_authz")]
    pub max_parallel_authz: Option<usize>, // authz_max_inflight_per_stream: max in-flight authz calls per stream / messages per body callback (default: MAX_PARALLEL_AUTHZ). Tune to the deployed authz-service/WAF capacity.
    #[serde(
        rename = "authz_max_inflight_per_worker",
        alias = "max_global_inflight_authz"
    )]
    pub max_global_inflight_authz: Option<usize>, // authz_max_inflight_per_worker: per-worker (per WASM VM) cap on TOTAL in-flight authz calls across all streams (default: MAX_GLOBAL_INFLIGHT_AUTHZ). Soft cap — see budget module. Tune so cap × worker count fits the authz cluster's circuit breakers.
    pub authz_timeout_ms: Option<u64>, // Per-message authz HTTP call timeout in ms (default: DEFAULT_AUTHZ_TIMEOUT_MS = 5000). Lower (e.g. 250–1000) in production so a slow WAF verdict doesn't stall a stream.
    #[serde(rename = "authz_max_request_bytes", alias = "max_authz_request_bytes")]
    pub max_authz_request_bytes: Option<usize>, // authz_max_request_bytes: per-message authz inspection cap in bytes (default: DEFAULT_MAX_AUTHZ_REQUEST_SIZE = 1 MiB; 0 = default). Hard-capped at MAX_BODY_SIZE. Messages larger than this are denied (fail-closed) — too large to inspect, never forwarded blind.
    pub authz_direction: Option<String>, // Which direction(s) to inspect: "request" (default — inspect/forward only the client→server direction to the authz service) or "both" (also inspect server→client responses). "both" must be set explicitly.
    pub descriptor_refresh_secs: Option<u64>, // Interval for the mandatory periodic descriptor re-fetch (default DESCRIPTOR_REFRESH_DEFAULT_SECS; floored at DESCRIPTOR_REFRESH_MIN_SECS; cannot be disabled).
    pub log_level: Option<String>,
}

#[derive(Default)]
pub struct GrpcAuthzRoot {
    /// Descriptor pool wrapped in Arc to enable efficient sharing across HTTP contexts
    /// Avoids cloning the entire pool on every request
    pub descriptor_pool: Option<Arc<DescriptorPool>>,
    /// Precomputed route table (P1), built once when the pool loads and shared
    /// read-only with every HTTP context (Arc clone).
    pub routes: Option<crate::types::RouteTable>,
    pub request_message_type: Option<String>,
    pub response_message_type: Option<String>,
    pub authz_enabled: bool,
    pub fail_open: bool,                 // Default true for safety
    pub deny_on_uninspectable: bool,     // Default true: deny messages that can't be inspected
    pub inspect_responses: bool, // authz_direction: false = "request" (default, client→server only); true = "both"
    pub max_parallel_authz: usize, // Max in-flight authz calls per stream (0 = use MAX_PARALLEL_AUTHZ default)
    pub authz_timeout_ms: u64, // Per-message authz call timeout in ms (0 = use DEFAULT_AUTHZ_TIMEOUT_MS)
    pub max_authz_request_size: usize, // Per-message authz inspection cap in bytes (0 = use DEFAULT_MAX_AUTHZ_REQUEST_SIZE; hard-capped at MAX_BODY_SIZE)
    pub ext_authz_cluster: String,     // Envoy cluster name for authz service
    pub authz_service_authority: String, // :authority header for authz service (matches TLS cert CN)
    // For async descriptor loading
    pub descriptor_path: Option<String>, // Path component only (e.g., "/descriptors/file.pb")
    pub descriptor_http_call_id: Option<u32>,
    pub descriptor_loading: bool,
    pub descriptor_fetch_attempted: bool,
    pub descriptor_load_failed: bool, // Track descriptor load failure - starts true, set false on success
    pub descriptor_fetch_retries: u32, // Consecutive-failure counter, for exponential backoff (retries are indefinite)
    pub descriptor_refresh_secs: u64,  // Interval for the mandatory periodic re-fetch
    pub descriptor_hash: Option<u64>, // Hash of the cached descriptor bytes, to skip re-decode/swap when a re-fetch is byte-identical
}

impl GrpcAuthzRoot {
    // Helper: Log critical descriptor failure if fail_open is disabled
    fn log_descriptor_failure(&self) {
        if !self.fail_open {
            error!("CRITICAL: Descriptor load failed in fail-closed mode");
            error!("All requests will be DENIED until descriptor is successfully loaded");
            error!("Consider setting fail_open=true for pass-through mode or fix descriptor URL");
        } else {
            warn!("Descriptor load failed in fail-open mode - continuing in pass-through mode");
        }
    }

    /// Schedule the next descriptor fetch with **indefinite** exponential backoff
    /// (2,4,8,16,… seconds, capped at `DESCRIPTOR_FETCH_MAX_BACKOFF_SECS`). We
    /// never give up: when the authz endpoint (the descriptor source) returns,
    /// Envoy self-heals — instead of permanently denying all gRPC until a restart.
    fn schedule_descriptor_retry(&mut self) {
        let backoff = 2u64
            .saturating_pow(self.descriptor_fetch_retries)
            .min(DESCRIPTOR_FETCH_MAX_BACKOFF_SECS);
        if self.descriptor_pool.is_some() {
            // A periodic re-fetch failed; the cached descriptor is kept (running
            // traffic is unaffected), we just keep trying to refresh it.
            warn!(
                "Descriptor re-fetch failed; keeping the cached descriptor, retrying in {}s",
                backoff
            );
        } else {
            self.log_descriptor_failure();
            info!("Retrying descriptor fetch in {}s", backoff);
        }
        self.descriptor_fetch_attempted = false; // allow on_tick to re-dispatch
        self.set_tick_period(std::time::Duration::from_secs(backoff));
    }

    /// Record a successful descriptor load/refresh: reset the failure backoff and
    /// arm the next MANDATORY periodic re-fetch.
    fn on_descriptor_load_ok(&mut self) {
        self.descriptor_fetch_retries = 0;
        self.descriptor_fetch_attempted = false; // allow the next periodic tick to re-fetch
        self.set_tick_period(std::time::Duration::from_secs(self.descriptor_refresh_secs));
    }

    /// Handle a failed descriptor (re-)fetch. A failed fetch only flips the filter
    /// to fail-closed-deny when there is NO cached descriptor; if one is already
    /// loaded it is kept and served. Then schedule an indefinite retry.
    fn handle_descriptor_failure(&mut self) {
        if self.descriptor_pool.is_none() {
            self.descriptor_load_failed = true;
        }
        self.schedule_descriptor_retry();
    }
}

/// Stable hash of the raw descriptor bytes, to detect whether a periodic re-fetch
/// actually changed anything (skip the decode + route-table rebuild + Arc swap
/// when it is byte-identical — the common case).
fn descriptor_bytes_hash(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

impl Context for GrpcAuthzRoot {
    fn on_http_call_response(
        &mut self,
        _token_id: u32,
        num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        // Handle descriptor HTTP fetch response
        if self.descriptor_loading {
            self.descriptor_loading = false;

            // Failure context for every error below: where the descriptor was
            // fetched from and what the upstream answered. Without these the
            // logs are unactionable (e.g. an Envoy "no healthy upstream" local
            // reply surfaced as a bare "expected value at line 1 column 1").
            let source = format!(
                "{} (cluster: {})",
                self.descriptor_path.as_deref().unwrap_or("<unset>"),
                self.ext_authz_cluster
            );
            let status = self
                .get_http_call_response_header(":status")
                .unwrap_or_else(|| "<none>".to_string());

            debug!(
                "Descriptor FETCHED: HTTP {}, {} bytes ({} headers)",
                status, body_size, num_headers
            );

            if body_size == 0 {
                warn!(
                    "Descriptor fetch from {} returned an empty body (HTTP status {}) — is the authz service up and serving the descriptor?",
                    source, status
                );
                self.handle_descriptor_failure();
                return;
            }

            if let Some(body) = self.get_http_call_response_body(0, body_size) {
                debug!(
                    "Response body size: {} bytes, first 100 chars: {:?}",
                    body.len(),
                    String::from_utf8_lossy(&body[..body.len().min(100)])
                );

                // Parse JSON response to extract base64 data
                match serde_json::from_slice::<serde_json::Value>(&body) {
                    Ok(json) => {
                        if let Some(data_str) = json.get("data").and_then(|v| v.as_str()) {
                            // Decode base64
                            match base64_decode(data_str) {
                                Ok(bytes) => {
                                    // Efficiency: skip the decode + route-table rebuild + Arc
                                    // swap when a periodic re-fetch returns a byte-identical
                                    // descriptor (the common case). Only a genuine change
                                    // updates the cache.
                                    let new_hash = descriptor_bytes_hash(&bytes);
                                    if self.descriptor_hash == Some(new_hash) {
                                        debug!(
                                            "Descriptor VALID, UNCHANGED ({} bytes) — cache kept",
                                            bytes.len()
                                        );
                                        self.on_descriptor_load_ok();
                                    } else {
                                        match DescriptorPool::decode(bytes.as_slice()) {
                                            Ok(pool) => {
                                                let file_count = pool.files().count();
                                                // P1: precompute the route table once, before
                                                // sharing the pool — turns per-request descriptor
                                                // scans into a single hash lookup.
                                                let routes = crate::utils::build_route_table(&pool);
                                                let method_count = routes.len();
                                                let is_update = self.descriptor_hash.is_some();
                                                // Atomically swap in the new descriptor + routes.
                                                self.routes = Some(Arc::new(routes));
                                                self.descriptor_pool = Some(Arc::new(pool));
                                                self.descriptor_hash = Some(new_hash);
                                                self.descriptor_load_failed = false;
                                                info!(
                                                    "Descriptor VALID, {} — cache UPDATED ({} files, {} methods, {} bytes)",
                                                    if is_update { "CHANGED" } else { "INITIAL LOAD" },
                                                    file_count,
                                                    method_count,
                                                    bytes.len()
                                                );
                                                self.on_descriptor_load_ok();
                                            }
                                            Err(e) => {
                                                error!(
                                                    "Descriptor fetch from {}: base64 decoded ({} bytes) but is not a valid protobuf descriptor set: {}",
                                                    source,
                                                    bytes.len(),
                                                    e
                                                );
                                                self.handle_descriptor_failure();
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    error!(
                                        "Descriptor fetch from {}: 'data' field is not valid base64: {}",
                                        source, e
                                    );
                                    self.handle_descriptor_failure();
                                }
                            }
                        } else {
                            error!(
                                "Descriptor fetch from {}: JSON response has no 'data' field (HTTP status {}) — expected {{\"data\":\"<base64>\"}}; check the descriptor path includes ?format=base64",
                                source, status
                            );
                            self.handle_descriptor_failure();
                        }
                    }
                    Err(e) => {
                        error!(
                            "Descriptor fetch from {} failed: response is not JSON (HTTP status {}, body starts with {:?}): {} — a non-2xx status or an Envoy local reply (e.g. \"no healthy upstream\") usually means the authz cluster is down or misconfigured",
                            source,
                            status,
                            String::from_utf8_lossy(&body[..body.len().min(100)]),
                            e
                        );
                        self.handle_descriptor_failure();
                    }
                }
            } else {
                error!(
                    "Descriptor fetch from {}: host reported {} body bytes but returned no body (HTTP status {})",
                    source, body_size, status
                );
                self.handle_descriptor_failure();
            }
        }
    }
}

impl RootContext for GrpcAuthzRoot {
    fn on_vm_start(&mut self, _: usize) -> bool {
        info!("gRPC Authorization Filter started - lazy loading descriptor from HTTP");
        true
    }

    fn on_configure(&mut self, _config_size: usize) -> bool {
        if let Some(config_bytes) = self.get_plugin_configuration() {
            match serde_json::from_slice::<PluginConfig>(&config_bytes) {
                Ok(config) => {
                    info!("Configuration loaded");

                    // Configure log level
                    if let Some(log_level) = config.log_level {
                        let level = match log_level.to_lowercase().as_str() {
                            "trace" => LogLevel::Trace,
                            "debug" => LogLevel::Debug,
                            "info" => LogLevel::Info,
                            "warn" | "warning" => LogLevel::Warn,
                            "error" => LogLevel::Error,
                            "critical" => LogLevel::Critical,
                            _ => {
                                warn!("Invalid log level '{}', using Info", log_level);
                                LogLevel::Info
                            }
                        };
                        proxy_wasm::set_log_level(level);
                        info!("Log level set to: {}", log_level);
                    }

                    // Get configuration values for validation
                    self.request_message_type = config.request_message_type;
                    self.response_message_type = config.response_message_type;
                    let fail_open = config.fail_open.unwrap_or(true);
                    // Publish the operating mode as a gauge (per worker VM) so the
                    // fail-open/fail-closed posture is visible in Envoy stats.
                    crate::metrics::mode(fail_open);
                    let authz_enabled = config.authz_enabled.unwrap_or(false);
                    // Default to deny when a message cannot be inspected.
                    self.deny_on_uninspectable = config.deny_on_uninspectable.unwrap_or(true);
                    // Direction-aware inspection. Default "request": only the
                    // client→server direction is decoded/parsed and forwarded to the
                    // authz service; server→client responses pass through untouched.
                    // "both" must be set explicitly to also inspect responses. An
                    // unrecognized value falls back to the safe default with a warning.
                    self.inspect_responses = match config
                        .authz_direction
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        None | Some("request") => false,
                        Some("both") => true,
                        Some(other) => {
                            warn!(
                                "invalid authz_direction '{}' (want 'request' or 'both'); defaulting to 'request'",
                                other
                            );
                            false
                        }
                    };
                    info!(
                        "authz_direction: {} (response inspection {})",
                        if self.inspect_responses {
                            "both"
                        } else {
                            "request"
                        },
                        if self.inspect_responses { "ON" } else { "OFF" }
                    );
                    // In-flight authz cap per stream; a configured 0 falls back to the default.
                    self.max_parallel_authz = config
                        .max_parallel_authz
                        .filter(|&n| n > 0)
                        .unwrap_or(MAX_PARALLEL_AUTHZ);
                    // VM-wide (per worker) in-flight authz cap; 0 falls back to the
                    // default. Stored in the budget module's thread_local — the root
                    // context and all HTTP contexts of a VM share one worker thread.
                    crate::budget::set_cap(
                        config
                            .max_global_inflight_authz
                            .filter(|&n| n > 0)
                            .unwrap_or(crate::constants::MAX_GLOBAL_INFLIGHT_AUTHZ),
                    );
                    // Per-message authz timeout; a configured 0 falls back to the default.
                    self.authz_timeout_ms = config
                        .authz_timeout_ms
                        .filter(|&n| n > 0)
                        .unwrap_or(crate::constants::DEFAULT_AUTHZ_TIMEOUT_MS);
                    // Per-message authz inspection cap; a configured 0 falls back to
                    // the default, and any value is hard-capped at MAX_BODY_SIZE (a
                    // body too large to forward cannot be inspected).
                    self.max_authz_request_size = config
                        .max_authz_request_bytes
                        .filter(|&n| n > 0)
                        .map(|n| n.min(crate::constants::MAX_BODY_SIZE))
                        .unwrap_or(crate::constants::DEFAULT_MAX_AUTHZ_REQUEST_SIZE);
                    let descriptor_path = config.descriptor_path;
                    let ext_authz_cluster = config
                        .ext_authz_cluster
                        .unwrap_or_else(|| "authz_cluster".to_string());
                    let authz_service_authority = config
                        .authz_service_authority
                        .unwrap_or_else(|| "authz-service".to_string());

                    // Store cluster configuration
                    self.ext_authz_cluster = ext_authz_cluster.clone();
                    self.authz_service_authority = authz_service_authority.clone();

                    info!(
                        "Using Envoy cluster: {} with authority: {} (routing via Envoy's cluster config)",
                        ext_authz_cluster, authz_service_authority
                    );

                    // ========================================================================
                    // CONFIGURATION VALIDATION: fail_open and authz_enabled relationship
                    // ========================================================================
                    //
                    // Rule 1: If fail_open = true, authz_enabled MUST be false
                    //         (No authorization - requests pass through directly to gRPC server)
                    //
                    // Rule 2: If fail_open = false, then:
                    //         - authz_enabled MUST be true
                    //         - authz_service_url MUST be set
                    //         - descriptor_url MUST be set
                    //         (Strict authorization mode - all requests must be authorized)
                    //
                    // If validation fails, return false to signal Envoy to stop and exit

                    if fail_open {
                        // Rule 1: fail_open = true requires authz_enabled = false
                        if authz_enabled {
                            error!("FATAL: Configuration error - fail_open=true requires authz_enabled=false");
                            error!("When fail_open is true, authorization must be disabled (requests pass through without authz)");
                            return false; // Signal Envoy to stop
                        }

                        info!(
                            "Fail-open mode: ENABLED - Authorization DISABLED (pass-through mode)"
                        );
                        info!("Requests will pass through directly to gRPC server without authorization");

                        self.fail_open = true;
                        self.authz_enabled = false;
                        self.descriptor_load_failed = false; // Not applicable in pass-through mode

                        // Do NOT load descriptor in pass-through mode (fail_open=true)
                        if descriptor_path.is_some() {
                            warn!("descriptor_path provided but ignored in pass-through mode (fail_open=true)");
                            warn!("Descriptor loading skipped - not needed for pass-through");
                        }

                        info!("Pass-through mode active - no descriptor loading, no authorization");
                    } else {
                        // Rule 2: fail_open = false requires strict authorization setup

                        // Check authz_enabled
                        if !authz_enabled {
                            error!("FATAL: Configuration error - fail_open=false requires authz_enabled=true");
                            error!("When fail_open is false, authorization MUST be enabled");
                            return false; // Signal Envoy to stop
                        }

                        // Check descriptor_path
                        if descriptor_path.is_none() {
                            error!("FATAL: Configuration error - fail_open=false requires descriptor_path to be set");
                            error!("Descriptor path is required in fail-closed mode");
                            return false; // Signal Envoy to stop
                        }

                        info!("Fail-closed mode: ENABLED - Authorization REQUIRED (strict mode)");
                        info!(
                            "External authorization service: cluster={}",
                            ext_authz_cluster
                        );

                        self.fail_open = false;
                        self.authz_enabled = true;
                        // authz_service_url is derived from cluster configuration (not configured explicitly)

                        // Handle descriptor path (REQUIRED in fail-closed mode)
                        if let Some(path) = descriptor_path {
                            debug!("Descriptor path configured: {}", path);
                            self.descriptor_path = Some(path);
                            self.descriptor_load_failed = true; // Mark as failed until successfully loaded
                            self.descriptor_fetch_retries = 0;
                            // Mandatory periodic re-fetch interval (cannot be disabled;
                            // floored so it can't hammer the authz endpoint).
                            self.descriptor_refresh_secs = config
                                .descriptor_refresh_secs
                                .filter(|&n| n > 0)
                                .map(|n| n.max(DESCRIPTOR_REFRESH_MIN_SECS))
                                .unwrap_or(DESCRIPTOR_REFRESH_DEFAULT_SECS);
                            // Set up a timer to fetch descriptor after infrastructure is ready
                            self.set_tick_period(std::time::Duration::from_secs(
                                DESCRIPTOR_FETCH_INITIAL_DELAY_SECS,
                            ));
                            info!(
                                "Descriptor: initial fetch in {}s, then mandatory re-fetch every {}s (indefinite retry with capped backoff)",
                                DESCRIPTOR_FETCH_INITIAL_DELAY_SECS, self.descriptor_refresh_secs
                            );
                        }
                    }

                    // Message type information logging
                    if self.request_message_type.is_some() {
                        info!("Request message type configured");
                    } else {
                        info!("Request message type: will auto-detect from gRPC path");
                    }
                }
                Err(e) => {
                    error!("FATAL: Failed to parse configuration: {}", e);
                    return false; // Signal Envoy to stop on configuration parse error
                }
            }
        } else {
            error!("FATAL: No plugin configuration provided");
            return false; // Signal Envoy to stop if no configuration
        }

        true
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(GrpcAuthzFilter {
            request_body: Vec::new(),
            request_body_offset: 0,
            request_stream_consumed: 0,
            response_buffer: Vec::new(),
            response_stream_consumed: 0,
            message_count: 0,
            // Clone Arc (cheap reference counting) instead of cloning entire DescriptorPool
            descriptor_pool: self.descriptor_pool.clone(),
            // P1: share the precomputed route table (cheap Arc clone)
            routes: self.routes.clone(),
            request_message_type: self.request_message_type.clone(),
            response_message_type: self.response_message_type.clone(),
            grpc_method_type: None,
            grpc_service_path: None,
            grpc_forward_uninspected: false,
            authz_enabled: self.authz_enabled,
            // Unified authorization tracking for all types
            pending_authz: HashMap::new(),
            request_verdicts: crate::types::BatchVerdicts::default(),
            response_verdicts: crate::types::BatchVerdicts::default(),
            fail_open: self.fail_open,
            deny_on_uninspectable: self.deny_on_uninspectable,
            inspect_responses: self.inspect_responses,
            // Guard against an unconfigured root (Default = 0): always hand the
            // filter a sane in-flight cap.
            max_parallel_authz: if self.max_parallel_authz == 0 {
                MAX_PARALLEL_AUTHZ
            } else {
                self.max_parallel_authz
            },
            // Guard against an unconfigured root (Default = 0): hand the filter a
            // sane per-message authz timeout.
            authz_timeout_ms: if self.authz_timeout_ms == 0 {
                crate::constants::DEFAULT_AUTHZ_TIMEOUT_MS
            } else {
                self.authz_timeout_ms
            },
            // Guard against an unconfigured root (Default = 0): hand the filter a
            // sane per-message authz inspection cap.
            max_authz_request_size: if self.max_authz_request_size == 0 {
                crate::constants::DEFAULT_MAX_AUTHZ_REQUEST_SIZE
            } else {
                self.max_authz_request_size
            },
            descriptor_load_failed: self.descriptor_load_failed,
            // No terminal local response sent yet for this stream.
            responded: false,
            // Response headers not yet forwarded downstream.
            response_started: false,
            // Envoy cluster configuration
            ext_authz_cluster: self.ext_authz_cluster.clone(),
            // Performance optimization caches
            cached_request_descriptor: None,
            cached_response_descriptor: None,
            cached_service_method: None,
            cached_http_method: None,
            cached_http_path: None,
            // H4: allocate the reusable scratch buffers lazily (on first message)
            // rather than pre-allocating per context — under high concurrency the
            // idle pre-allocation (× thousands of in-flight streams) dominates. They
            // grow once on the first message and are then reused for the stream.
            json_buffer: String::new(),
            // Header forwarding
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            // Header storage (to avoid Box::leak memory leaks)
            authz_header_storage: Vec::new(),
            // P3: per-stream gRPC authz header template (built lazily per direction)
            authz_headers_request: None,
            authz_headers_response: None,
            ws_authz_headers_request: None,
            ws_authz_headers_response: None,
            // WebSocket tracking
            websocket_frame_count: 0,
            is_websocket_connection: false,
            ws_req_reassembly: crate::types::WsReassembly::default(),
            ws_resp_reassembly: crate::types::WsReassembly::default(),
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    fn on_tick(&mut self) {
        // Lazy load descriptor via HTTP call (deferred from on_configure)
        if let Some(descriptor_path) = &self.descriptor_path {
            if self.descriptor_fetch_attempted {
                return;
            }

            self.descriptor_fetch_attempted = true;
            self.descriptor_fetch_retries += 1;

            let cluster_name = &self.ext_authz_cluster;

            // Routine lifecycle (start/fetch/unchanged) is debug-level to avoid
            // info-log spam every refresh interval × worker; INFO is reserved for
            // meaningful events (initial load, a CHANGED descriptor, failures).
            let kind = if self.descriptor_pool.is_some() {
                "periodic re-fetch"
            } else {
                "initial fetch"
            };
            debug!(
                "Descriptor {} STARTED (cluster={}, path={})",
                kind, cluster_name, descriptor_path
            );

            // IMPORTANT: Explicit :authority header is REQUIRED for dispatch_http_call
            // Envoy's HTTP call API requires explicit :authority header - it does NOT automatically
            // derive it from the cluster configuration. Without this, the call may fail or route incorrectly.
            //
            // CRITICAL: Must use the actual DNS hostname (e.g., "authz-service"), NOT the cluster name
            // The :authority header is used for:
            // 1. TLS SNI (Server Name Indication) - must match certificate CN
            // 2. HTTP Host header validation by the service
            // 3. TLS hostname verification (when trust_chain_verification is properly configured)
            //
            // Using cluster name would cause TLS/hostname mismatch with the certificate.
            // This is configured via authz_service_authority in plugin config (default: "authz-service")
            let descriptor_authority = &self.authz_service_authority;

            debug!(
                "Dispatching HTTP call: GET https://{}{} (cluster: {})",
                descriptor_authority, descriptor_path, cluster_name
            );

            match self.dispatch_http_call(
                cluster_name,
                vec![
                    (":method", "GET"),
                    (":path", descriptor_path),
                    (":authority", descriptor_authority), // REQUIRED: Uses configured authority, not cluster name
                ],
                None,
                vec![],
                std::time::Duration::from_secs(5),
            ) {
                Ok(call_id) => {
                    self.descriptor_http_call_id = Some(call_id);
                    self.descriptor_loading = true;
                    debug!(
                        "HTTP call dispatched successfully: call_id={}, URL=https://{}{}",
                        call_id, self.authz_service_authority, descriptor_path
                    );
                    debug!("Descriptor fetch dispatched (call_id {})", call_id);
                    // Stop the timer once we've initiated the fetch (will be re-enabled if fetch fails)
                    self.set_tick_period(std::time::Duration::from_secs(0));
                }
                Err(e) => {
                    error!(
                        "Failed to dispatch descriptor fetch for {} via cluster {}: {:?} — InternalFailure here usually means the cluster has no healthy endpoints or is missing from the Envoy config",
                        descriptor_path, self.ext_authz_cluster, e
                    );
                    // Keep any cached descriptor; retry indefinitely with backoff.
                    self.handle_descriptor_failure();
                }
            }
        }
    }
}

#[cfg(test)]
mod config_naming_tests {
    use super::PluginConfig;

    // The authz config keys were renamed to a consistent `authz_` group; the old
    // names must keep working via serde aliases (backward compatibility).
    #[test]
    fn new_authz_keys_parse() {
        let json = r#"{
            "authz_cluster_name": "authz_cluster",
            "authz_cluster_authority": "authz-service",
            "authz_max_request_bytes": 8388608,
            "authz_max_inflight_per_stream": 16,
            "authz_max_inflight_per_worker": 500
        }"#;
        let c: PluginConfig = serde_json::from_str(json).unwrap();
        assert_eq!(c.ext_authz_cluster.as_deref(), Some("authz_cluster"));
        assert_eq!(c.authz_service_authority.as_deref(), Some("authz-service"));
        assert_eq!(c.max_authz_request_bytes, Some(8388608));
        assert_eq!(c.max_parallel_authz, Some(16));
        assert_eq!(c.max_global_inflight_authz, Some(500));
    }

    #[test]
    fn old_authz_keys_still_parse_via_alias() {
        let json = r#"{
            "ext_authz_cluster": "authz_cluster",
            "authz_service_authority": "authz-service",
            "max_authz_request_bytes": 8388608,
            "max_parallel_authz": 16,
            "max_global_inflight_authz": 500
        }"#;
        let c: PluginConfig = serde_json::from_str(json).unwrap();
        assert_eq!(c.ext_authz_cluster.as_deref(), Some("authz_cluster"));
        assert_eq!(c.authz_service_authority.as_deref(), Some("authz-service"));
        assert_eq!(c.max_authz_request_bytes, Some(8388608));
        assert_eq!(c.max_parallel_authz, Some(16));
        assert_eq!(c.max_global_inflight_authz, Some(500));
    }
}
