//! Non-gRPC traffic authorization
//!
//! This module handles authorization for non-gRPC traffic (REST APIs, static assets, etc.)
//! by forwarding the RAW request/response body to the authorization service.
//!
//! # Design Philosophy
//!
//! Unlike gRPC authorization which parses protobuf messages, non-gRPC authorization
//! forwards the ORIGINAL body bytes without any encoding. This allows the authorization
//! service and WAF to inspect the actual traffic format:
//! - JSON for XSS, SQL injection
//! - HTML for malicious scripts
//! - Binary data for malware
//! - Form data for CSRF attacks
//!
//! # Metadata Encoding
//!
//! Request/response metadata is sent via HTTP headers instead of JSON:
//! - X-Original-Method: The HTTP method (GET, POST, etc.)
//! - X-Original-Path: The request path
//! - X-Original-Authority: The :authority header
//! - X-Authz-Direction: "request" or "response"
//! - X-Authz-Traffic-Type: "non_grpc"
//! - Content-Type: Preserved from original request/response
//!
//! # Body Forwarding
//!
//! The request/response body is sent AS-IS (raw bytes) with original Content-Type,
//! allowing WAF to inspect without decoding overhead.

use crate::constants::AUTHZ_TIMEOUT_SECS;
use crate::types::GrpcAuthzFilter;
use log::{debug, error, warn};
use proxy_wasm::traits::{Context, HttpContext};
use proxy_wasm::types::*;

impl GrpcAuthzFilter {
    /// Authorize non-gRPC request by forwarding RAW body to authz service
    ///
    /// This function sends the ORIGINAL request body without encoding,
    /// allowing the authz service/WAF to inspect the actual content.
    ///
    /// # Performance
    ///
    /// - No base64 encoding overhead (saves CPU cycles in WASM)
    /// - No JSON wrapping (smaller payload size)
    /// - Direct forwarding (minimal latency)
    ///
    /// # Returns
    ///
    /// - Action::Pause if authorization check is pending
    /// - Action::Continue if authorization is disabled
    pub fn authorize_non_grpc_request(&mut self) -> Action {
        if !self.authz_enabled {
            debug!("[grpc_authz_filter] Authorization disabled for non-gRPC traffic");
            return Action::Continue;
        }

        // Extract original request metadata from cached headers (avoid hostcalls during body phase)
        let original_method = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":method")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "GET".to_string());

        let original_path = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":path")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "/".to_string());

        let original_authority = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":authority")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let content_type = self
            .request_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        // Capture original Accept header for metadata
        let original_accept = self
            .request_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("accept"))
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "*/*".to_string());

        // Detect WebSocket upgrade for special handling
        let is_websocket = self.request_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket")
        });

        debug!(
            "[grpc_authz_filter] Authorizing non-gRPC request: {} {}, content-type: {}, body_size: {}, websocket: {}",
            original_method, original_path, content_type, self.request_body.len(), is_websocket
        );

        // Security: cap the body forwarded to the authz service (DoS protection).
        if let Some(action) = self.enforce_authz_body_size(self.request_body.len()) {
            return action;
        }

        // Clear header storage for this request
        self.authz_header_storage.clear();

        // Build authz request headers with metadata
        // Note: We use X-Original-* headers to pass metadata instead of JSON wrapping
        let mut authz_headers = vec![
            (":method", "POST"),
            (":path", original_path.as_str()), // Use ORIGINAL path for WAF inspection
            (":authority", original_authority.as_str()), // Use client's original :authority (not cluster name)
            ("content-type", content_type.as_str()),
            ("accept", "*/*"), // Set fixed Accept header for authz service
            // Metadata headers for authz service
            ("x-original-method", original_method.as_str()),
            ("x-original-path", original_path.as_str()),
            ("x-original-authority", original_authority.as_str()),
            ("x-original-accept", original_accept.as_str()), // Preserve original Accept
            ("x-authz-direction", "request"),
            ("x-authz-traffic-type", "non_grpc"),
            // CRITICAL: Mark as authz traffic to prevent infinite loop
            ("x-waf-inspection", "true"),
        ];

        // Add WebSocket-specific metadata with X-Original-Header- prefix
        if is_websocket {
            debug!("[grpc_authz_filter] WebSocket upgrade detected - adding metadata headers");

            // Add Upgrade header as metadata
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
            {
                self.authz_header_storage
                    .push(("x-original-header-upgrade".to_string(), value.clone()));
            }

            // Add Origin header as metadata (for CSRF protection)
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
            {
                self.authz_header_storage
                    .push(("x-original-header-origin".to_string(), value.clone()));
            }

            // Add Sec-WebSocket-Protocol if present
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-protocol"))
            {
                self.authz_header_storage.push((
                    "x-original-header-sec-websocket-protocol".to_string(),
                    value.clone(),
                ));
            }

            // Add Sec-WebSocket-Extensions if present
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-extensions"))
            {
                self.authz_header_storage.push((
                    "x-original-header-sec-websocket-extensions".to_string(),
                    value.clone(),
                ));
            }

            // Add Sec-WebSocket-Key if present
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
            {
                self.authz_header_storage.push((
                    "x-original-header-sec-websocket-key".to_string(),
                    value.clone(),
                ));
            }

            // Add Sec-WebSocket-Version if present
            if let Some((_, value)) = self
                .request_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-version"))
            {
                self.authz_header_storage.push((
                    "x-original-header-sec-websocket-version".to_string(),
                    value.clone(),
                ));
            }
        }

        // Forward original headers AS-IS (without prefix) for proper WAF inspection
        // WAF needs to see actual Cookie, User-Agent, Authorization, etc. headers
        // Store in header storage to extend lifetime
        for (name, value) in &self.request_headers {
            // Skip pseudo-headers, content-type (already set), accept (we set our own),
            // and WebSocket-specific headers (already captured as X-Original-Header-* metadata).
            // Names are matched case-insensitively without allocating a lowercased copy.
            let is_sec_websocket = name
                .get(..14)
                .is_some_and(|p| p.eq_ignore_ascii_case("sec-websocket-"));
            if !name.starts_with(':')
                && !name.eq_ignore_ascii_case("content-type")
                && !name.eq_ignore_ascii_case("accept")
                && !name.eq_ignore_ascii_case("upgrade")
                && !name.eq_ignore_ascii_case("connection")
                && !is_sec_websocket
            {
                // Forward headers with their ORIGINAL names (no X-Original-Header- prefix)
                // so the WAF can inspect cookies, user-agent, authorization, etc.
                self.authz_header_storage
                    .push((name.clone(), value.clone()));
            }
        }

        // Add stored headers with 'static lifetime via transmute (safe for FFI)
        for (name, value) in &self.authz_header_storage {
            // SAFETY: This transmute is safe because:
            // 1. Strings are stored in self.authz_header_storage, not temporary/stack memory
            // 2. Header storage is cleared after HTTP call completes, preventing use-after-free
            // 3. The 'static lifetime extension is only for the FFI call boundary
            // 4. The underlying memory remains valid during the entire authorization call
            authz_headers.push(unsafe {
                (
                    std::mem::transmute::<&str, &'static str>(name.as_str()),
                    std::mem::transmute::<&str, &'static str>(value.as_str()),
                )
            });
        }

        // Dispatch HTTP call with RAW body (no base64 encoding!)
        // The body is sent AS-IS so WAF can inspect the actual format
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&self.request_body), // ← RAW bytes, not encoded!
            vec![],
            std::time::Duration::from_secs(AUTHZ_TIMEOUT_SECS),
        ) {
            Ok(call_id) => {
                // Track non-gRPC request authorization with unified context
                use crate::types::AuthzContext;
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: false,
                };
                self.pending_authz.insert(call_id, ctx);
                debug!(
                    "[grpc_authz_filter] Non-gRPC request authz dispatched: {} {} (call_id: {})",
                    original_method, original_path, call_id
                );
                Action::Pause
            }
            Err(e) => {
                if self.fail_open {
                    warn!(
                        "[grpc_authz_filter] Failed to dispatch non-gRPC request authz: {:?}. Allowing (fail-open)",
                        e
                    );
                    Action::Continue
                } else {
                    error!(
                        "[grpc_authz_filter] Failed to dispatch non-gRPC request authz: {:?}. Denying (fail-closed)",
                        e
                    );
                    self.send_http_response(
                        503,
                        vec![
                            ("content-type", "text/plain"),
                            ("x-authz-error", "dispatch-failed"),
                        ],
                        Some(b"Service unavailable: authorization service unreachable\n"),
                    );
                    Action::Pause
                }
            }
        }
    }

    /// Authorize non-gRPC response by forwarding RAW body to authz service
    ///
    /// This function sends the ORIGINAL response body without encoding,
    /// allowing the authz service/WAF to inspect data leakage, sensitive content, etc.
    ///
    /// # Use Cases
    ///
    /// - Data loss prevention (DLP): Detect PII, credit cards, SSNs in responses
    /// - Content filtering: Block inappropriate content
    /// - Compliance: Ensure responses meet regulatory requirements
    ///
    /// # Returns
    ///
    /// - Action::Pause if authorization check is pending
    /// - Action::Continue if authorization is disabled
    pub fn authorize_non_grpc_response(&mut self) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }

        // Security: cap the body forwarded to the authz service (DoS protection).
        if let Some(action) = self.enforce_authz_body_size(self.response_buffer.len()) {
            return action;
        }

        // Extract headers from cached response_headers (avoid hostcalls during body phase)
        let status = self
            .response_headers
            .iter()
            .find(|(name, _)| name == ":status")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "200".to_string());

        let content_type = self
            .response_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        // Get request context from cached request_headers
        let original_method = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":method")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "GET".to_string());

        let original_path = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":path")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "/".to_string());

        let original_authority = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":authority")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "unknown".to_string());

        debug!(
            "[grpc_authz_filter] Authorizing non-gRPC response: {} {}, status={}, content-type: {}, body_size: {}",
            original_method, original_path, status, content_type, self.response_buffer.len()
        );

        // Clear header storage
        self.authz_header_storage.clear();

        // Build authz response headers
        let authz_headers = vec![
            (":method", "POST"),
            (":path", original_path.as_str()), // Use ORIGINAL path for WAF inspection
            (":authority", original_authority.as_str()), // Use client's original :authority (not cluster name)
            ("content-type", content_type.as_str()),
            ("accept", "*/*"), // Set fixed Accept header for authz service
            // Metadata headers
            ("x-response-status", status.as_str()),
            ("x-original-method", original_method.as_str()),
            ("x-original-path", original_path.as_str()),
            ("x-authz-direction", "response"),
            ("x-authz-traffic-type", "non_grpc"),
            // CRITICAL: Mark as authz traffic to prevent infinite loop
            ("x-waf-inspection", "true"),
        ];

        // Dispatch with RAW response body (no encoding!)
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&self.response_buffer), // ← RAW bytes!
            vec![],
            std::time::Duration::from_secs(AUTHZ_TIMEOUT_SECS),
        ) {
            Ok(call_id) => {
                // Track non-gRPC response authorization with unified context
                use crate::types::AuthzContext;
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: true,
                };
                self.pending_authz.insert(call_id, ctx);
                debug!(
                    "[grpc_authz_filter] Non-gRPC response authz dispatched: {} {}, status={} (call_id: {})",
                    original_method, original_path, status, call_id
                );
                Action::Pause
            }
            Err(e) => {
                if self.fail_open {
                    warn!(
                        "[grpc_authz_filter] Failed to dispatch non-gRPC response authz: {:?}. Allowing (fail-open)",
                        e
                    );
                    Action::Continue
                } else {
                    error!(
                        "[grpc_authz_filter] Failed to dispatch non-gRPC response authz: {:?}. Denying (fail-closed)",
                        e
                    );
                    self.send_http_response(
                        502,
                        vec![
                            ("content-type", "text/plain"),
                            ("x-authz-error", "dispatch-failed"),
                        ],
                        Some(b"Bad Gateway: authorization service error\n"),
                    );
                    Action::Pause
                }
            }
        }
    }
}
