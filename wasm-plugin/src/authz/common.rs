//! Common utilities for authorization
//!
//! This module contains shared code used by both request and response authorization:
//! - Header building and FFI lifetime management
//! - Internal authorization dispatcher
//! - JSON validation
//! - Size validation

use crate::constants::{AUTHZ_TIMEOUT_SECS, MAX_AUTHZ_REQUEST_SIZE};
use crate::types::GrpcAuthzFilter;
use log::{debug, error, info, warn};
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
    /// The body is not valid JSON (would risk tripping the WAF body parser).
    InvalidJson,
    /// The body exceeds `MAX_AUTHZ_REQUEST_SIZE` (DoS guard).
    TooLarge,
    /// `dispatch_http_call` to the WAF cluster failed.
    Dispatch(Status),
}

impl GrpcAuthzFilter {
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
        self.authz_header_storage
            .iter()
            .map(|(name, value)| unsafe {
                (
                    std::mem::transmute::<&str, &'static str>(name.as_str()),
                    std::mem::transmute::<&str, &'static str>(value.as_str()),
                )
            })
            .collect()
    }

    /// Internal helper to dispatch authorization HTTP call
    ///
    /// This function consolidates the common dispatch logic used by all authorization
    /// functions (request with message, request header-only, response message).
    ///
    /// It handles:
    /// - JSON validation with fail-open/fail-closed handling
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
    /// - `validate_size`: true to check body size against MAX_AUTHZ_REQUEST_SIZE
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
                use crate::types::AuthzContext;
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: is_response_authz,
                };
                self.pending_authz.insert(call_id, ctx);
                Action::Pause
            }
            Err(AuthzDispatchError::Disabled) => Action::Continue,
            Err(AuthzDispatchError::InvalidJson) => {
                self.handle_invalid_json(direction, is_response_authz)
            }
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

        // Prepare request buffer
        self.authz_request_buffer.clear();
        self.authz_request_buffer.extend_from_slice(body_bytes);

        // Validate JSON is valid (unless it's empty object). This guards against
        // sending a malformed body to the WAF, which could trip its body parser and
        // get genuine traffic dropped — keep it even though our serializer is trusted.
        if body_bytes != b"{}" {
            if serde_json::from_slice::<serde_json::Value>(&self.authz_request_buffer).is_err() {
                return Err(AuthzDispatchError::InvalidJson);
            }

            // Security: Validate request size to prevent DOS
            if validate_size && self.authz_request_buffer.len() > MAX_AUTHZ_REQUEST_SIZE {
                return Err(AuthzDispatchError::TooLarge);
            }
        }

        // Use HTTP annotation if available, otherwise use headers as-is
        let http_method = self.cached_http_method.as_deref().map(|s| s.to_string());
        let http_path = self.cached_http_path.as_deref().map(|s| s.to_string());
        let grpc_service_path = self.grpc_service_path.clone();

        if let (Some(method), Some(path)) = (&http_method, &http_path) {
            debug!(
                "[grpc_authz_filter] Using cached HTTP annotation: {} {}",
                method, path
            );
        } else {
            debug!("[grpc_authz_filter] No HTTP annotation cached, using headers as-is");
        }

        // Get gRPC type as string
        let grpc_type_str = self.grpc_method_type.as_ref().map(|t| t.as_str());

        // Clone headers to avoid borrow conflicts
        // For response authorization, use response headers BUT inject request's :authority
        // because responses don't have :authority pseudo-header (it's request-only)
        let mut headers = if direction == "response" {
            self.response_headers.clone()
        } else {
            self.request_headers.clone()
        };

        // Always inject request :authority for response direction
        if direction == "response" {
            if let Some((_, authority_value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(":authority"))
            {
                headers.push((":authority".to_string(), authority_value.clone()));
            }
        }

        // Build authorization headers
        let authz_headers = self.build_authz_headers(
            &headers,
            http_method.as_deref(),
            http_path.as_deref(),
            direction,
            grpc_type_str,
            grpc_service_path.as_deref(),
        );

        // Use configured Envoy cluster for authz calls
        let cluster_name = &self.ext_authz_cluster;
        debug!(
            "[grpc_authz_filter] Using Envoy cluster: {} for authz call",
            cluster_name
        );

        // Dispatch HTTP call
        self.dispatch_http_call(
            cluster_name,
            authz_headers,
            Some(&self.authz_request_buffer),
            vec![],
            std::time::Duration::from_secs(AUTHZ_TIMEOUT_SECS),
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
            warn!(
                "[grpc_authz_filter] {} in {} message. Allowing (fail-open)",
                error_type, direction
            );
            Action::Continue
        } else {
            // Fail-closed: log error, send response, and pause
            error!(
                "[grpc_authz_filter] {} in {} message. Denying (fail-closed)",
                error_type, direction
            );

            if is_response_authz {
                // Response authorization errors use 200 OK with grpc-status trailer
                self.send_http_response(
                    200,
                    vec![
                        ("content-type", "application/grpc"),
                        ("grpc-status", grpc_status),
                        ("grpc-message", grpc_message),
                    ],
                    None,
                );
            } else {
                // Request authorization errors use HTTP status codes
                self.send_http_response(
                    http_status,
                    vec![("grpc-status", grpc_status), ("grpc-message", grpc_message)],
                    Some(format!("{}\n", grpc_message).as_bytes()),
                );
            }
            Action::Pause
        }
    }

    /// Handle invalid JSON validation errors
    fn handle_invalid_json(&mut self, direction: &str, is_response_authz: bool) -> Action {
        self.handle_authz_error(
            "Invalid JSON",
            direction,
            is_response_authz,
            "7",
            403,
            "Permission denied: invalid message format",
        )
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

    /// Decision for a message whose body cannot be inspected — decode failure,
    /// an unresolved message type/descriptor, or a compressed frame (compression
    /// is not used in this deployment, so compressed bytes fail to decode here).
    ///
    /// Denies only when `deny_on_uninspectable` is set (the default) and the
    /// filter is in fail-closed mode; otherwise the message is allowed through
    /// with a warning. `deny_on_uninspectable=false` lets operators opt into
    /// pass-through for un-inspectable messages.
    pub(crate) fn deny_uninspectable(&mut self, reason: &str) -> Action {
        if !self.deny_on_uninspectable || self.fail_open {
            warn!(
                "[grpc_authz_filter] Allowing uninspectable message ({}) — deny_on_uninspectable={}, fail_open={}",
                reason, self.deny_on_uninspectable, self.fail_open
            );
            return Action::Continue;
        }
        error!(
            "[grpc_authz_filter] Denying uninspectable message ({}) — fail-closed",
            reason
        );
        crate::metrics::uninspectable_denied();
        self.send_http_response(
            403,
            vec![
                ("grpc-status", "7"),
                (
                    "grpc-message",
                    "Permission denied: message could not be inspected",
                ),
            ],
            Some(b"Permission denied: message could not be inspected\n"),
        );
        Action::Pause
    }

    /// Enforce the authz request-size limit on a raw (non-JSON) body before it is
    /// forwarded to the authz service. Used by the non-gRPC (REST) and WebSocket
    /// paths, which dispatch raw bodies that the gRPC `validate_size` check does
    /// not cover. A body too large to forward cannot be inspected, so it is denied
    /// (consistent with the gRPC path and the inspect-every-message requirement).
    ///
    /// Returns `Some(Action::Pause)` after sending a 403 when the body exceeds the
    /// limit, or `None` when it is within bounds and dispatch should proceed.
    pub(crate) fn enforce_authz_body_size(&mut self, len: usize) -> Option<Action> {
        if len <= MAX_AUTHZ_REQUEST_SIZE {
            return None;
        }
        error!(
            "[grpc_authz_filter] Authz body too large ({} > {} bytes); denying (cannot inspect)",
            len, MAX_AUTHZ_REQUEST_SIZE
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
            info!(
                "[grpc_authz_filter] {} authz call failed: {:?}. Allowing (fail-open)",
                direction, e
            );
        } else {
            error!(
                "[grpc_authz_filter] {} authz service unavailable: {:?}. Denying (fail-closed)",
                direction, e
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
}
