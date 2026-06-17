//! Common utilities for authorization
//!
//! This module contains shared code used by both request and response authorization:
//! - Header building and FFI lifetime management
//! - Internal authorization dispatcher
//! - JSON validation
//! - Size validation

use crate::constants::LOG_SAMPLE_EVERY;
use crate::metrics::Proto;
use crate::types::{AuthzContext, GrpcAuthzFilter, GrpcMethodType};
use crate::{error_sampled, warn_sampled};
use log::{debug, error, warn};
use proxy_wasm::traits::{Context, HttpContext};
use proxy_wasm::types::*;

/// Typed failure from [`GrpcAuthzFilter::dispatch_authz_core`].
///
/// The core builds and dispatches the authz subrequest identically for the
/// synchronous and parallel paths; each path maps these variants to its own
/// outcome (an Envoy `Action` with fail-open/closed handling for the single-call
/// path, or a `proxy_wasm::types::Status` for the parallel batch path).
pub(crate) enum AuthzDispatchError {
    /// Authorization is disabled (`authz_enabled == false`).
    Disabled,
    /// The body exceeds the per-message authz cap `max_authz_request_size` (DoS guard).
    TooLarge,
    /// `dispatch_http_call` to the WAF cluster failed.
    Dispatch(Status),
}

/// Why a gRPC message could not be inspected. Drives both the operator-facing
/// metric breakdown (`metrics::UninspectableReason`) and the actionable
/// client-facing grpc-message — it carries the specific detail (the offending
/// codec, the decompression error) so a denied client learns *what* to change,
/// not just "could not inspect".
#[derive(Debug)]
pub(crate) enum DenyReason {
    /// The declared frame length exceeds the bytes received (truncated/malformed).
    FrameIncomplete,
    /// Protobuf decode against the descriptor failed (typically proto drift).
    DecodeFailed,
    /// No resolved message type / descriptor for this method.
    DescriptorUnavailable,
    /// `grpc-encoding` named a codec the filter does not support (only identity,
    /// gzip, deflate). Carries the offending value for the log/message.
    UnknownCodec(String),
    /// A supported codec's payload could not be inflated (corrupt, or over the
    /// inspection size limit). Carries the underlying reason.
    DecompressFailed(&'static str),
    /// The method resolved in the descriptor but has no `google.api.http`
    /// annotation, so there is no REST mapping to present to the WAF. Raised at
    /// the request header phase (see `context.rs`), not during body decode.
    AnnotationMissing,
    /// A WebSocket frame could not be parsed / failed RFC 6455 validation
    /// (malformed frame, masking violation, orphan continuation) so its payload
    /// could not be inspected.
    WebSocketFrameInvalid,
}

impl DenyReason {
    /// Human-readable detail for the log line and the client grpc-message.
    pub(crate) fn label(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            DenyReason::FrameIncomplete => Cow::Borrowed("frame incomplete"),
            DenyReason::DecodeFailed => Cow::Borrowed("decode failed"),
            DenyReason::DescriptorUnavailable => {
                Cow::Borrowed("message type/descriptor unavailable")
            }
            DenyReason::UnknownCodec(enc) => {
                Cow::Owned(format!("unsupported grpc-encoding '{enc}'"))
            }
            DenyReason::DecompressFailed(why) => Cow::Owned(format!("decompression failed: {why}")),
            DenyReason::AnnotationMissing => Cow::Borrowed("HTTP annotation missing"),
            DenyReason::WebSocketFrameInvalid => Cow::Borrowed("websocket frame invalid"),
        }
    }

    /// The metric bucket for this reason.
    pub(crate) fn metric(&self) -> crate::metrics::UninspectableReason {
        use crate::metrics::UninspectableReason as R;
        match self {
            DenyReason::FrameIncomplete => R::FrameIncomplete,
            DenyReason::DecodeFailed => R::DecodeFailed,
            DenyReason::DescriptorUnavailable => R::DescriptorUnavailable,
            DenyReason::UnknownCodec(_) => R::UnknownCodec,
            DenyReason::DecompressFailed(_) => R::DecompressFailed,
            DenyReason::AnnotationMissing => R::AnnotationMissing,
            DenyReason::WebSocketFrameInvalid => R::WebSocketFrameInvalid,
        }
    }
}

/// Direction tag for the `AUTHZ_DENY(...)` / `AUTHZ_BYPASS(...)` log prefix, so a
/// single grep shows whether a denial/bypass was on the request or response leg.
pub(crate) fn dir_tag(is_response: bool) -> &'static str {
    if is_response {
        "Response"
    } else {
        "Request"
    }
}

impl GrpcAuthzFilter {
    /// Track a dispatched authz call: acquire one unit of the VM-wide in-flight
    /// budget and record the pending context. The budget unit is released in
    /// `on_http_call_response` (callback) or `on_done` (context torn down with
    /// the call still pending). Every `pending_authz` insert MUST go through
    /// here so the budget accounting stays balanced.
    pub(crate) fn track_authz_call(&mut self, call_id: u32, ctx: AuthzContext) {
        crate::budget::acquire(1);
        self.pending_authz.insert(call_id, ctx);
    }

    /// Build authorization headers from stored headers
    ///
    /// This function constructs HTTP/2 pseudo-headers and regular headers for
    /// the authorization service request. It performs several transformations:
    ///
    /// # Header Transformations
    ///
    /// 1. **Pseudo-headers** (must come first in HTTP/2):
    ///    - `:method` - Uses override, captured value, or defaults to "POST"
    ///    - `:path` - Uses override, captured value, or gRPC path
    ///    - `:authority` - Uses captured value or defaults to authz service
    ///    - `:scheme` - Preserves captured scheme if present
    ///
    /// 2. **Content-Type Override**:
    ///    - Always sets to "application/json" (authz service expects JSON)
    ///
    /// 3. **Custom gRPC Headers**:
    ///    - `x-grpc-direction`: "request" or "response"
    ///    - `x-grpc-type`: Method type (unary, server-streaming, etc.)
    ///    - `x-grpc-path`: Full gRPC service/method path
    ///    - `grpc-status`: Mapped from `:status` header if present (responses only)
    ///
    /// 4. **Filtered Headers**:
    ///    Removes problematic headers that shouldn't be forwarded:
    ///    - All pseudo-headers (already handled separately)
    ///    - content-type (overridden to application/json)
    ///    - transfer-encoding, connection, keep-alive, upgrade (hop-by-hop)
    ///
    /// # Safety: Lifetime Extension Pattern
    ///
    /// This function uses a standard FFI pattern with lifetime extension:
    ///
    /// - We store owned headers in `self.authz_header_storage` (no memory leaks)
    /// - `dispatch_http_call` needs `Vec<(&'static str, &'static str)>` for FFI boundary
    /// - Rust's borrow checker won't allow returning borrowed &str AND calling &mut self methods
    ///
    /// Why this is safe:
    /// - proxy-wasm's `dispatch_http_call` IMMEDIATELY serializes headers into ABI buffer
    ///   (see proxy-wasm SDK hostcalls.rs: utils::serialize_map is called first thing)
    /// - After serialization, the &'static str pointers are never dereferenced again
    /// - Our owned storage persists in self.authz_header_storage until the next call
    ///
    /// This is a well-established pattern for Rust FFI when the C/WASM side copies
    /// data immediately. Similar patterns are used in other proxy-wasm plugins.
    pub fn build_authz_headers(
        &mut self,
        stored_headers: &[(String, String)],
        override_method: Option<&str>,
        override_path: Option<&str>,
        direction: &str,
        grpc_type: Option<&str>,
        grpc_path: Option<&str>,
    ) -> Vec<(&'static str, &'static str)> {
        // Clear previous storage to avoid accumulation
        self.authz_header_storage.clear();

        // First, extract core pseudo-headers from stored headers
        let mut found_method: Option<&str> = None;
        let mut found_path: Option<&str> = None;
        let mut found_authority: Option<&str> = None;
        let mut found_scheme: Option<&str> = None;
        let mut found_status: Option<&str> = None;

        for (name, value) in stored_headers {
            // Match pseudo-headers without allocating a lowercased copy per header.
            if name.eq_ignore_ascii_case(":method") {
                found_method = Some(value);
            } else if name.eq_ignore_ascii_case(":path") {
                found_path = Some(value);
            } else if name.eq_ignore_ascii_case(":authority") {
                found_authority = Some(value);
            } else if name.eq_ignore_ascii_case(":scheme") {
                found_scheme = Some(value);
            } else if name.eq_ignore_ascii_case(":status") {
                found_status = Some(value);
            }
        }

        // Build owned header pairs and store them
        // Add pseudo-headers in the correct order (must come first)
        // Use overrides if provided, otherwise use captured values or defaults
        if let Some(method) = override_method {
            self.authz_header_storage
                .push((":method".to_string(), method.to_string()));
        } else if let Some(method) = found_method {
            self.authz_header_storage
                .push((":method".to_string(), method.to_string()));
        } else {
            // Default to POST if no method found
            self.authz_header_storage
                .push((":method".to_string(), "POST".to_string()));
        }

        if let Some(path) = override_path {
            self.authz_header_storage
                .push((":path".to_string(), path.to_string()));
        } else if let Some(path) = found_path {
            self.authz_header_storage
                .push((":path".to_string(), path.to_string()));
        } else if let Some(grpc_path) = grpc_path {
            // Use gRPC path as fallback
            self.authz_header_storage
                .push((":path".to_string(), grpc_path.to_string()));
        }

        // Use the original client's :authority header (default reverse proxy behavior)
        // Authority is now always present in stored_headers (injected for response direction)
        if let Some(authority) = found_authority {
            self.authz_header_storage
                .push((":authority".to_string(), authority.to_string()));
        } else {
            // This should rarely happen as we inject authority for responses
            error!("[grpc_authz_filter] CRITICAL: No :authority header found");
            // Use cluster name as fallback (should never reach here)
            self.authz_header_storage
                .push((":authority".to_string(), self.ext_authz_cluster.clone()));
        }

        if let Some(scheme) = found_scheme {
            self.authz_header_storage
                .push((":scheme".to_string(), scheme.to_string()));
        }

        // Add content-type as application/json
        self.authz_header_storage
            .push(("content-type".to_string(), "application/json".to_string()));

        // Add custom gRPC identification headers
        self.authz_header_storage
            .push(("x-grpc-direction".to_string(), direction.to_string()));

        if let Some(grpc_type) = grpc_type {
            self.authz_header_storage
                .push(("x-grpc-type".to_string(), grpc_type.to_string()));
        }

        if let Some(grpc_path) = grpc_path {
            self.authz_header_storage
                .push(("x-grpc-path".to_string(), grpc_path.to_string()));
        }

        // Add WAF inspection indicator header for debugging/monitoring
        self.authz_header_storage
            .push(("x-waf-inspection".to_string(), "true".to_string()));

        // If :status was found (from response headers), add it as grpc-status
        if let Some(status) = found_status {
            self.authz_header_storage
                .push(("grpc-status".to_string(), status.to_string()));
        }

        // Add other regular headers, filtering out problematic ones
        // (no per-header lowercase allocation — header names are ASCII).
        for (name, value) in stored_headers {
            if name.starts_with(':')
                || name.eq_ignore_ascii_case("content-type")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("keep-alive")
                || name.eq_ignore_ascii_case("upgrade")
            {
                continue;
            }

            self.authz_header_storage
                .push((name.clone(), value.clone()));
        }

        // Extend lifetimes to &'static str for the FFI boundary (single site).
        self.authz_header_refs()
    }

    /// Convert the owned headers currently in `authz_header_storage` into the
    /// `(&'static str, &'static str)` pairs that `dispatch_http_call` requires.
    ///
    /// Centralizes the one `unsafe` lifetime-extension used by every authz header
    /// builder (gRPC / REST / WebSocket), so the safety reasoning lives in exactly
    /// one place (was duplicated across builders — review item A8).
    ///
    /// # Safety
    /// proxy-wasm's `dispatch_http_call` serializes the header map into the ABI
    /// buffer immediately and never dereferences these pointers afterward, and
    /// `authz_header_storage` outlives the call (it is cleared only on the next
    /// dispatch). Extending the borrow to `'static` purely for the FFI boundary is
    /// therefore sound — the standard proxy-wasm FFI pattern.
    pub(crate) fn authz_header_refs(&self) -> Vec<(&'static str, &'static str)> {
        Self::static_refs(&self.authz_header_storage)
    }

    /// Lifetime-extend owned header pairs to the `&'static` refs
    /// `dispatch_http_call` requires at the FFI boundary.
    ///
    /// # Safety
    /// Same argument as [`authz_header_refs`]: proxy-wasm serializes the header
    /// map into the ABI buffer immediately and never dereferences these pointers
    /// afterward, and the backing storage (`authz_header_storage` or a
    /// per-direction `authz_headers_*` cache) outlives the call. Callers must not
    /// mutate or drop that backing storage between this call and the dispatch.
    pub(crate) fn static_refs(pairs: &[(String, String)]) -> Vec<(&'static str, &'static str)> {
        pairs
            .iter()
            .map(|(name, value)| unsafe {
                (
                    std::mem::transmute::<&str, &'static str>(name.as_str()),
                    std::mem::transmute::<&str, &'static str>(value.as_str()),
                )
            })
            .collect()
    }

    /// Parse a successfully-read authz response body into `(allowed, reason)`.
    ///
    /// `Ok` on valid JSON; `Err` (carrying the parse error for logging) otherwise
    /// — the caller applies its own fail-open/closed handling to the `Err` and to
    /// the separate no-body case. A valid JSON body missing the `allowed` field is
    /// treated as DENY (`false`), the gRPC/REST policy shared by the single-call
    /// and parallel handlers.
    ///
    /// NOTE: the WebSocket handler intentionally differs — a missing `allowed`
    /// field there resolves to fail-open, not deny — so it does NOT use this
    /// helper (see `handle_websocket_authz_response`).
    pub(crate) fn parse_authz_verdict(body: &[u8]) -> Result<(bool, String), serde_json::Error> {
        let v: serde_json::Value = serde_json::from_slice(body)?;
        let allowed = v["allowed"].as_bool().unwrap_or(false);
        let reason = v["reason"].as_str().unwrap_or("Forbidden").to_string();
        Ok((allowed, reason))
    }

    /// Cached gRPC authz header template for `is_response`, if already built (P3).
    fn grpc_authz_headers(&self, is_response: bool) -> Option<&Vec<(String, String)>> {
        if is_response {
            self.authz_headers_response.as_ref()
        } else {
            self.authz_headers_request.as_ref()
        }
    }

    /// Build the gRPC authz header set for `direction` once and stash it in the
    /// per-direction cache (P3). Mirrors the original per-message construction
    /// exactly (clone direction headers, inject request `:authority` for
    /// responses, run `build_authz_headers`), so the bytes sent to the WAF are
    /// unchanged — only the redundant per-message rebuild is removed.
    fn build_grpc_authz_headers_into_cache(&mut self, direction: &str, is_response: bool) {
        // `as_str()` returns `&'static str`, so this does not borrow self.
        let grpc_type_str = self.grpc_method_type.as_ref().map(|t| t.as_str());
        let http_method = self.cached_http_method.clone();
        let http_path = self.cached_http_path.clone();
        let grpc_service_path = self.grpc_service_path.clone();

        if http_method.is_some() && http_path.is_some() {
            debug!("[grpc_authz_filter] Building gRPC authz header template ({direction})");
        }

        // For response authz, forward response headers but inject the request's
        // :authority (responses carry no :authority pseudo-header).
        let mut headers = if is_response {
            self.response_headers.clone()
        } else {
            self.request_headers.clone()
        };
        if is_response {
            if let Some((_, authority_value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(":authority"))
            {
                headers.push((":authority".to_string(), authority_value.clone()));
            }
        }

        // build_authz_headers fills authz_header_storage; move it into the cache.
        self.build_authz_headers(
            &headers,
            http_method.as_deref(),
            http_path.as_deref(),
            direction,
            grpc_type_str,
            grpc_service_path.as_deref(),
        );
        let built = std::mem::take(&mut self.authz_header_storage);
        if is_response {
            self.authz_headers_response = Some(built);
        } else {
            self.authz_headers_request = Some(built);
        }
    }

    /// Internal helper to dispatch authorization HTTP call
    ///
    /// This function consolidates the common dispatch logic used by all authorization
    /// functions (request with message, request header-only, response message).
    ///
    /// It handles:
    /// - Request size validation (DOS protection)
    /// - HTTP annotation caching and header building
    /// - Authorization HTTP call dispatch
    /// - Error handling with appropriate gRPC status codes
    ///
    /// # Parameters
    ///
    /// - `body_bytes`: The authorization request body (JSON message or empty object)
    /// - `direction`: "request" or "response" for proper header building
    /// - `is_response_authz`: true for response authorization (affects error responses)
    /// - `validate_size`: true to check body size against `max_authz_request_size`
    ///
    /// # Returns
    ///
    /// - `Action::Pause` if authorization is pending or denied
    /// - `Action::Continue` if authorization passes or fails open
    pub(super) fn dispatch_authz_call(
        &mut self,
        body_bytes: &[u8],
        direction: &str,
        is_response_authz: bool,
        validate_size: bool,
    ) -> Action {
        // Synchronous (single-call) wrapper over the shared dispatch core. The core
        // builds the exact same HTTP/1.1 authz subrequest as the parallel path; only
        // the success/failure handling differs (Action here vs Result there).
        match self.dispatch_authz_core(body_bytes, direction, validate_size) {
            Ok(call_id) => {
                // Track single-call authorization with unified context
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: is_response_authz,
                };
                self.track_authz_call(call_id, ctx);
                Action::Pause
            }
            Err(AuthzDispatchError::Disabled) => Action::Continue,
            Err(AuthzDispatchError::TooLarge) => {
                self.handle_request_too_large(direction, is_response_authz)
            }
            Err(AuthzDispatchError::Dispatch(e)) => {
                self.handle_dispatch_error(e, direction, is_response_authz)
            }
        }
    }

    /// Shared core for dispatching an authorization HTTP call to the WAF cluster.
    ///
    /// Builds the HTTP/1.1 authz subrequest (request buffer, headers, cluster,
    /// timeout) identically for both the synchronous single-call path
    /// ([`dispatch_authz_call`]) and the parallel streaming path
    /// (`dispatch_authz_call_parallel`), returning the dispatched `call_id` or a
    /// typed failure. Keeping a single builder guarantees both paths send the WAF a
    /// byte-identical subrequest. The caller decides how a failure maps to an
    /// Envoy action (fail-open/closed Action vs Result for batch tracking).
    pub(crate) fn dispatch_authz_core(
        &mut self,
        body_bytes: &[u8],
        direction: &str,
        validate_size: bool,
    ) -> Result<u32, AuthzDispatchError> {
        if !self.authz_enabled {
            return Err(AuthzDispatchError::Disabled);
        }

        // The body reaching this core is always produced by our own protobuf→JSON
        // serializer (or is the literal "{}"), so it cannot be malformed JSON. The
        // previous full `serde_json::from_slice` re-parse per message was pure
        // hot-path overhead (a complete Value-tree allocation per message); keep
        // the guarantee as a debug-build assertion instead. The bytes sent to the
        // WAF are unchanged.
        debug_assert!(
            serde_json::from_slice::<serde_json::Value>(body_bytes).is_ok(),
            "authz body must be valid JSON (serializer invariant)"
        );

        // Security: Validate request size to prevent DOS
        if validate_size && body_bytes.len() > self.max_authz_request_size {
            return Err(AuthzDispatchError::TooLarge);
        }

        // P3: the WAF header set is identical for every message of this stream in
        // this direction (only the body changes), so build it once and reuse it.
        // On a cache miss, build via `build_authz_headers` (byte-identical output,
        // locked by the snapshot tests) and stash the owned pairs; on a hit, skip
        // the per-message header clone + rebuild entirely.
        let is_response = direction == "response";
        if self.grpc_authz_headers(is_response).is_none() {
            self.build_grpc_authz_headers_into_cache(direction, is_response);
        }
        // Lifetime-extend the cached owned pairs to &'static for the FFI boundary
        // (same safety argument as `authz_header_refs`: the cache outlives the
        // dispatch_http_call, which serializes the map immediately).
        let authz_headers = Self::static_refs(self.grpc_authz_headers(is_response).unwrap());

        // Use configured Envoy cluster for authz calls
        let cluster_name = &self.ext_authz_cluster;
        debug!(
            "[grpc_authz_filter] Using Envoy cluster: {} for authz call",
            cluster_name
        );

        // Dispatch HTTP call. P5: send the caller's JSON bytes directly — no
        // staging copy into an intermediate buffer (the host serializes the body
        // into the ABI immediately, and `body_bytes` outlives this call).
        self.dispatch_http_call(
            cluster_name,
            authz_headers,
            Some(body_bytes),
            vec![],
            std::time::Duration::from_millis(self.authz_timeout_ms),
        )
        .map_err(AuthzDispatchError::Dispatch)
    }

    /// Generic error handler for authorization failures
    ///
    /// Handles fail-open/fail-closed logic consistently across all error types.
    /// In fail-open mode: logs and allows the request to continue.
    /// In fail-closed mode: logs error, sends appropriate HTTP response, and pauses.
    ///
    /// # Parameters
    /// - `error_type`: Type of error (e.g., "Invalid JSON", "Request too large")
    /// - `direction`: Request direction ("request" or "response")
    /// - `is_response_authz`: true for response authorization, false for request
    /// - `grpc_status`: gRPC status code ("7" for permission denied, "14" for unavailable)
    /// - `http_status`: HTTP status code for request errors (403, 503, etc.)
    /// - `grpc_message`: gRPC error message
    fn handle_authz_error(
        &mut self,
        error_type: &str,
        direction: &str,
        is_response_authz: bool,
        grpc_status: &str,
        http_status: u32,
        grpc_message: &str,
    ) -> Action {
        if self.fail_open {
            // Fail-open: log warning and allow
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] {} in {} message. Allowing (fail-open)",
                error_type,
                direction
            );
            Action::Continue
        } else {
            // Fail-closed: log error, send response, and pause
            error_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] {} in {} message. Denying (fail-closed)",
                error_type,
                direction
            );

            // gRPC trailers-only failure in both directions (request and response):
            // HTTP 200 + grpc-status. `http_status` is retained in the signature for
            // the callers but is intentionally unused — a gRPC stream must not carry
            // a non-200 HTTP status with a text body. (handle_authz_error is only
            // reached on gRPC paths.)
            let _ = (is_response_authz, http_status);
            self.send_grpc_status(grpc_status, grpc_message);
            Action::Pause
        }
    }

    /// Handle request too large errors
    fn handle_request_too_large(&mut self, direction: &str, is_response_authz: bool) -> Action {
        self.handle_authz_error(
            "Authz request too large",
            direction,
            is_response_authz,
            "7",
            403,
            "Permission denied: request too large",
        )
    }

    /// Send a gRPC **trailers-only failure**: HTTP `200` + `grpc-status` /
    /// `grpc-message`, no body. This is the standards-compliant way a gRPC call
    /// reports a non-OK outcome — the HTTP status stays `200` and the result
    /// travels in `grpc-status` (per the gRPC-over-HTTP/2 spec). It is valid in
    /// both the request phase and the response phase (where `:status` is already
    /// `200`). Every gRPC terminal denial/error goes through here so the filter
    /// never emits a non-gRPC reply (a `403`/`503` with a JSON or text body) on a
    /// gRPC stream.
    pub(crate) fn send_grpc_status(&mut self, grpc_status: &str, grpc_message: &str) {
        self.respond_once(
            200,
            vec![
                ("content-type", "application/grpc"),
                ("grpc-status", grpc_status),
                ("grpc-message", grpc_message),
            ],
            None,
        );
    }

    /// Send a terminal local response, but at most once per stream. Every gRPC
    /// (`send_grpc_status`) and REST denial routes through here, so a streaming
    /// batch with several denied messages — each callback trying to reply — emits
    /// exactly one local response; the rest are suppressed (proxy-wasm permits
    /// only one, and a second `send_http_response` on a replied stream is
    /// undefined). The first denial wins.
    fn respond_once(&mut self, status: u32, headers: Vec<(&str, &str)>, body: Option<&[u8]>) {
        if !self.begin_response() {
            return;
        }
        // Once the response headers (`:status`) are committed downstream, a fresh
        // local reply is no longer valid. Terminating the denied response with a
        // trailers-only `200` (or `403`) there would either be dropped — leaving
        // the paused stream to hang — or reset by the host non-deterministically.
        // Reset the stream ourselves instead: the client sees a clean stream
        // error and the denied message is never forwarded. (Request-phase denials
        // run before any response headers, so they still emit the proper
        // grpc-status / 403 local reply below.)
        if self.response_started {
            self.reset_http_response();
            return;
        }
        self.send_http_response(status, headers, body);
    }

    /// Deny in the shape appropriate for the traffic class: a gRPC
    /// `PERMISSION_DENIED` (grpc-status 7) trailers-only response for gRPC, or a
    /// `403` JSON for REST / other. Used by both the single-call and parallel
    /// verdict handlers so gRPC denials are always spec-compliant.
    pub(crate) fn send_authz_deny(&mut self, grpc_message: &str) {
        if self.grpc_method_type.is_some() {
            self.send_grpc_status("7", grpc_message);
        } else {
            self.respond_once(
                403,
                vec![("content-type", "application/json")],
                Some(b"{\"error\":\"Forbidden\"}"),
            );
        }
    }

    /// Fail-closed "service unavailable" (no / unparseable WAF response): a gRPC
    /// `UNAVAILABLE` (grpc-status 14) trailers-only response for gRPC, or a `503`
    /// for REST / other.
    pub(crate) fn send_authz_unavailable(&mut self, message: &str) {
        if self.grpc_method_type.is_some() {
            self.send_grpc_status("14", message);
        } else {
            self.respond_once(
                503,
                vec![("content-type", "text/plain")],
                Some(message.as_bytes()),
            );
        }
    }

    /// Fully-qualified `pkg.Service.Method` identity for logs, derived from the
    /// stored gRPC path (`/pkg.Service/Method`). A package-less service renders as
    /// `Service.Method`; an unparseable path falls back to the raw path.
    pub(crate) fn grpc_identity(&self) -> String {
        let path = self.grpc_service_path.as_deref().unwrap_or("unknown");
        match crate::utils::parse_grpc_path(path) {
            Some(("", service, method)) => format!("{service}.{method}"),
            Some((pkg, service, method)) => format!("{pkg}.{service}.{method}"),
            None => path.to_string(),
        }
    }

    /// Forward an uninspectable gRPC message to the upstream WITHOUT authz
    /// inspection — a deliberate WAF bypass under `deny_on_uninspectable=false`.
    /// Logs every occurrence (unsampled, for audit) with the `pkg.Service.Method`
    /// identity + the reason, and counts it in the per-reason `uninspectable_allowed`
    /// metric. The caller is responsible for ensuring the rest of the stream is
    /// also forwarded uninspected.
    pub(crate) fn forward_uninspected(&self, reason: &DenyReason, is_response: bool) -> Action {
        warn!(
            "[grpc_authz_filter] AUTHZ_BYPASS({}): forwarding uninspectable gRPC message without authz inspection ({}) reason={}",
            dir_tag(is_response),
            self.grpc_identity(),
            reason.label().to_uppercase()
        );
        crate::metrics::uninspectable_allowed(reason.metric());
        Action::Continue
    }

    /// Deny an uninspectable gRPC message fail-closed — the symmetric counterpart
    /// to [`Self::forward_uninspected`]. Logs every occurrence (unsampled) in the
    /// same `(pkg.Service.Method) reason=<REASON>` shape, counts it in the
    /// per-reason `uninspectable_denied` metric, and sends a gRPC trailers-only
    /// status. `grpc_status`/`grpc_message` let callers pick the client-facing code
    /// — `7` (PERMISSION_DENIED) for body-phase inspection failures, `12`
    /// (UNIMPLEMENTED) for header-phase descriptor/annotation misses.
    pub(crate) fn deny_uninspected(
        &mut self,
        reason: &DenyReason,
        grpc_status: &str,
        grpc_message: &str,
        is_response: bool,
    ) -> Action {
        error!(
            "[grpc_authz_filter] AUTHZ_DENY({}): denying uninspectable gRPC message fail-closed ({}) reason={}",
            dir_tag(is_response),
            self.grpc_identity(),
            reason.label().to_uppercase()
        );
        crate::metrics::uninspectable_denied(reason.metric());
        self.send_grpc_status(grpc_status, grpc_message);
        Action::Pause
    }

    /// Decision for a message whose body cannot be inspected — a truncated frame,
    /// a protobuf decode failure, an unresolved message type/descriptor, an
    /// unsupported `grpc-encoding`, or a payload that could not be decompressed.
    ///
    /// Behaviour depends on two config flags:
    ///
    /// * `fail_open=true` — global escape hatch: every reason is allowed through
    ///   (sampled warning), unchanged from prior behaviour.
    /// * `fail_open=false`, `deny_on_uninspectable=false` — EVERY reason is
    ///   forwarded UNINSPECTED to the backend (a deliberate WAF bypass), logged at
    ///   warn level **unsampled** via [`Self::forward_uninspected`]
    ///   (pkg.Service.Method + reason) and counted in the per-reason
    ///   `uninspectable_allowed` metric.
    /// * `fail_open=false`, `deny_on_uninspectable=true` (default) — every reason
    ///   is denied fail-closed.
    ///
    /// The `reason` drives the per-reason metric breakdown and an actionable
    /// client-facing grpc-message on the deny path.
    pub(crate) fn deny_uninspectable(&mut self, reason: DenyReason, is_response: bool) -> Action {
        // Global fail-open: allow everything through (sampled), as before.
        if self.fail_open {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] Allowing uninspectable {} message ({}) — deny_on_uninspectable={}, fail_open={}",
                dir_tag(is_response), reason.label(), self.deny_on_uninspectable, self.fail_open
            );
            return Action::Continue;
        }
        // deny_on_uninspectable=false: forward EVERY uninspectable reason to the
        // upstream uninspected (a deliberate WAF bypass) rather than drop traffic.
        if !self.deny_on_uninspectable {
            return self.forward_uninspected(&reason, is_response);
        }
        // Actionable deny: name the specific reason (codec/decode/descriptor/…) so
        // the client learns what to change. gRPC-compliant trailers-only status (7).
        let message = format!(
            "Permission denied: message could not be inspected ({})",
            reason.label()
        );
        self.deny_uninspected(&reason, "7", &message, is_response)
    }

    /// Enforce the authz request-size limit on a raw (non-JSON) body before it is
    /// forwarded to the authz service. Used by the non-gRPC (REST) **request**
    /// path and the WebSocket frame path, which dispatch raw bodies that the gRPC
    /// `validate_size` check does not cover. A body too large to forward cannot
    /// be inspected, so it is denied (consistent with the gRPC path and the
    /// inspect-every-message requirement). REST **responses** are exempt by
    /// policy: they are never denied on size and always go through the authz
    /// chain in full (see `authorize_non_grpc_response`).
    ///
    /// Returns `Some(Action::Pause)` after sending a 403 when the body exceeds the
    /// limit, or `None` when it is within bounds and dispatch should proceed.
    pub(crate) fn enforce_authz_body_size(&mut self, len: usize) -> Option<Action> {
        if len <= self.max_authz_request_size {
            return None;
        }
        error!(
            "[grpc_authz_filter] Authz body too large ({} > {} bytes); denying (cannot inspect)",
            len, self.max_authz_request_size
        );
        self.send_http_response(
            403,
            vec![
                ("content-type", "text/plain"),
                ("x-authz-error", "body-too-large"),
            ],
            Some(b"Permission denied: request too large\n"),
        );
        Some(Action::Pause)
    }

    /// A concise human label identifying the request being authorized, for
    /// failure/audit logs. For gRPC it is the `Service/Method`; for non-gRPC
    /// (REST/WebSocket) traffic — which has no gRPC service-method — it falls back
    /// to the original `METHOD /path` so a denied request is always identifiable
    /// (instead of logging "unknown").
    pub(crate) fn authz_subject(&self) -> String {
        if let Some(method) = self.cached_service_method.as_deref() {
            return method.to_string();
        }
        let header = |name: &str| {
            self.request_headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        format!(
            "{} {}",
            header(":method").unwrap_or("-"),
            header(":path").unwrap_or("-")
        )
    }

    /// Classify the message being authorized into its metrics [`Proto`] bucket.
    ///
    /// Single source of truth for the `wasm_authz_(allowed|denied)_<proto>_total`
    /// label. Cheap on the gRPC hot path — the streaming sub-type is already
    /// resolved into `grpc_method_type` (a cached enum match, no scan, and
    /// direction-independent). WebSocket short-circuits on the connection flag /
    /// upgrade header. Only the low-volume non-gRPC single-call path pays a
    /// content-type scan, and it inspects the body's own direction:
    /// `content-type` containing "json" → `rest_json`, else `others`.
    pub(crate) fn message_proto(&self, is_response: bool) -> Proto {
        if let Some(mt) = self.grpc_method_type {
            return match mt {
                GrpcMethodType::Unary => Proto::GrpcUnary,
                GrpcMethodType::ClientStreaming => Proto::GrpcClientStream,
                GrpcMethodType::ServerStreaming => Proto::GrpcServerStream,
                GrpcMethodType::BidirectionalStreaming => Proto::GrpcBidiStream,
            };
        }
        // Post-upgrade frames and the 101 response carry `is_websocket_connection`;
        // the upgrade *request* is caught by its `Upgrade: websocket` header so the
        // whole WebSocket lifecycle buckets consistently.
        if self.is_websocket_connection || self.has_websocket_upgrade() {
            return Proto::Websocket;
        }
        let headers = if is_response {
            &self.response_headers
        } else {
            &self.request_headers
        };
        let is_json = headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("json")
        });
        if is_json {
            Proto::RestJson
        } else {
            Proto::Others
        }
    }

    /// Whether the captured request carries a WebSocket `Upgrade` header. Mirrors
    /// the detection in `on_http_request_headers` so the handshake request, the
    /// 101 response, and the post-upgrade frames all classify as `websocket`.
    fn has_websocket_upgrade(&self) -> bool {
        self.request_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket")
        })
    }

    /// Handle dispatch HTTP call errors
    fn handle_dispatch_error(
        &mut self,
        e: Status,
        direction: &str,
        is_response_authz: bool,
    ) -> Action {
        // Count the WAF/authz-unreachable event regardless of fail-open/closed.
        crate::metrics::dispatch_failed();
        // Log the actual error for debugging
        if self.fail_open {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] {} authz call failed: {:?}. Allowing (fail-open)",
                direction,
                e
            );
        } else {
            error_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] {} authz service unavailable: {:?}. Denying (fail-closed)",
                direction,
                e
            );
        }

        self.handle_authz_error(
            "Authz service unavailable",
            direction,
            is_response_authz,
            "14",
            503,
            "Service unavailable: authz service unreachable",
        )
    }
}

#[cfg(test)]
mod authz_subrequest_tests {
    //! WAF-faithfulness snapshot tests for the gRPC authz subrequest.
    //!
    //! These lock the exact HTTP/1.1 header set the plugin presents to the WAF so
    //! a refactor cannot silently change what the WAF inspects (which could cause
    //! genuine traffic to be mis-scored / false-dropped). See the WAF inspection
    //! contract: standard inputs preserved, content-type rewritten to the body we
    //! actually send (JSON), hop-by-hop headers stripped.

    use crate::types::GrpcAuthzFilter;

    fn owned(headers: Vec<(&str, &str)>) -> Vec<(String, String)> {
        headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn grpc_request_subrequest_is_faithful_http1() {
        let mut f = GrpcAuthzFilter::test_default();
        f.ext_authz_cluster = "waf_cluster".to_string();

        // Representative captured headers for a gRPC-over-HTTP/2 request.
        let stored = owned(vec![
            (":method", "POST"),
            (":path", "/echo.EchoService/Echo"),
            (":authority", "api.example.com"),
            (":scheme", "https"),
            ("content-type", "application/grpc"), // must be rewritten to json
            ("user-agent", "grpc-go/1.62"),       // WAF rules on this
            ("x-forwarded-for", "203.0.113.7"),   // WAF IP reputation/geo
            ("cookie", "session=abc123"),         // WAF rules on this
            ("te", "trailers"),
            ("connection", "keep-alive"), // hop-by-hop, must be stripped
        ]);

        let produced: Vec<(String, String)> = f
            .build_authz_headers(
                &stored,
                None,
                None,
                "request",
                Some("unary"),
                Some("/echo.EchoService/Echo"),
            )
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let expected = owned(vec![
            // Pseudo-headers first (Envoy serializes these to the HTTP/1.1 request
            // line + Host for the HTTP/1.1 WAF cluster).
            (":method", "POST"),
            (":path", "/echo.EchoService/Echo"),
            (":authority", "api.example.com"),
            (":scheme", "https"),
            // Body is sent as JSON, so the WAF must parse it as JSON.
            ("content-type", "application/json"),
            // Inspection metadata.
            ("x-grpc-direction", "request"),
            ("x-grpc-type", "unary"),
            ("x-grpc-path", "/echo.EchoService/Echo"),
            ("x-waf-inspection", "true"),
            // Forwarded client headers the WAF rules on — original content-type and
            // the hop-by-hop "connection" are intentionally NOT here.
            ("user-agent", "grpc-go/1.62"),
            ("x-forwarded-for", "203.0.113.7"),
            ("cookie", "session=abc123"),
            ("te", "trailers"),
        ]);

        assert_eq!(produced, expected);
    }

    #[test]
    fn grpc_response_subrequest_maps_status_and_strips_hop_by_hop() {
        let mut f = GrpcAuthzFilter::test_default();
        f.ext_authz_cluster = "waf_cluster".to_string();

        // Response headers + injected request :authority (as dispatch_authz_core does).
        let stored = owned(vec![
            (":status", "200"),
            ("content-type", "application/grpc"),
            ("transfer-encoding", "chunked"), // hop-by-hop, stripped
            ("server", "envoy"),
            (":authority", "api.example.com"), // injected for response direction
        ]);

        let produced: Vec<(String, String)> = f
            .build_authz_headers(
                &stored,
                None,
                None,
                "response",
                Some("server_streaming"),
                Some("/echo.EchoService/Echo"),
            )
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let expected = owned(vec![
            (":method", "POST"),                 // no :method in a response → default POST
            (":path", "/echo.EchoService/Echo"), // no :path → gRPC path fallback
            (":authority", "api.example.com"),
            ("content-type", "application/json"),
            ("x-grpc-direction", "response"),
            ("x-grpc-type", "server_streaming"),
            ("x-grpc-path", "/echo.EchoService/Echo"),
            ("x-waf-inspection", "true"),
            ("grpc-status", "200"), // :status mapped to grpc-status
            ("server", "envoy"),    // forwarded; transfer-encoding stripped
        ]);

        assert_eq!(produced, expected);
    }

    // The configurable per-message authz cap (`max_authz_request_size`) is validated
    // end-to-end in the harness (a body under the cap is inspected; one over it is
    // denied fail-closed). It can't be unit-tested here: `dispatch_authz_core`
    // transitively references the `proxy_http_call` host import, which is undefined
    // on the host test target, so any test that calls it fails to link.
}

#[cfg(test)]
mod uninspectable_policy_tests {
    //! Locks the `DenyReason` → `UninspectableReason` metric-bucket mapping. The
    //! per-reason metric arrays are indexed by `UninspectableReason as usize`, so a
    //! mismatch here would silently mis-count. Under `deny_on_uninspectable=false`
    //! every reason is forwarded uninspected (policy lives in `deny_uninspectable`,
    //! which can't run on the host target — it references host imports).
    use super::DenyReason;
    use crate::metrics::UninspectableReason as R;

    fn bucket(r: &DenyReason) -> R {
        r.metric()
    }

    #[test]
    fn each_reason_maps_to_its_metric_bucket() {
        assert!(matches!(
            bucket(&DenyReason::FrameIncomplete),
            R::FrameIncomplete
        ));
        assert!(matches!(bucket(&DenyReason::DecodeFailed), R::DecodeFailed));
        assert!(matches!(
            bucket(&DenyReason::DescriptorUnavailable),
            R::DescriptorUnavailable
        ));
        assert!(matches!(
            bucket(&DenyReason::UnknownCodec("snappy".to_string())),
            R::UnknownCodec
        ));
        assert!(matches!(
            bucket(&DenyReason::DecompressFailed("over cap")),
            R::DecompressFailed
        ));
        assert!(matches!(
            bucket(&DenyReason::AnnotationMissing),
            R::AnnotationMissing
        ));
        assert!(matches!(
            bucket(&DenyReason::WebSocketFrameInvalid),
            R::WebSocketFrameInvalid
        ));
    }
}
