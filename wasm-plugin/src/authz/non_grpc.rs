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

use crate::constants::LOG_SAMPLE_EVERY;
use crate::types::GrpcAuthzFilter;
use crate::{error_sampled, warn_sampled};
use log::debug;
use proxy_wasm::traits::{Context, HttpContext};
use proxy_wasm::types::*;

impl GrpcAuthzFilter {
    /// Build the REST (non-gRPC) **request** authz subrequest headers into
    /// `authz_header_storage`, in the exact order sent to the WAF, and return the
    /// FFI-ready `&'static` refs.
    ///
    /// Order: pseudo-headers + fixed metadata, then (for a WebSocket upgrade) the
    /// `x-original-header-*` metadata, then the original client headers forwarded
    /// verbatim (so the WAF inspects real Cookie / User-Agent / Authorization /
    /// etc.) with pseudo-headers, the rewritten content-type/accept, hop-by-hop,
    /// and already-captured `sec-websocket-*` headers excluded.
    ///
    /// Extracted verbatim from `authorize_non_grpc_request` so the WAF-facing
    /// header set is unit-testable and built in one place (no behavior change).
    fn build_non_grpc_request_authz_headers(
        &mut self,
        original_method: &str,
        original_path: &str,
        original_authority: &str,
        content_type: &str,
        original_accept: &str,
        is_websocket: bool,
    ) -> Vec<(&'static str, &'static str)> {
        self.authz_header_storage.clear();

        // Pseudo-headers + fixed metadata (owned, in dispatch order).
        let fixed: [(&str, &str); 12] = [
            (":method", "POST"),
            (":path", original_path), // ORIGINAL path for WAF inspection
            (":authority", original_authority), // client's original authority (not cluster)
            ("content-type", content_type),
            ("accept", "*/*"),
            ("x-original-method", original_method),
            ("x-original-path", original_path),
            ("x-original-authority", original_authority),
            ("x-original-accept", original_accept),
            ("x-authz-direction", "request"),
            ("x-authz-traffic-type", "non_grpc"),
            ("x-waf-inspection", "true"), // marks authz traffic to prevent loops
        ];
        for (name, value) in fixed {
            self.authz_header_storage
                .push((name.to_string(), value.to_string()));
        }

        // WebSocket upgrade: capture handshake headers as x-original-header-* metadata.
        if is_websocket {
            debug!("[grpc_authz_filter] WebSocket upgrade detected - adding metadata headers");
            for (orig, meta) in [
                ("upgrade", "x-original-header-upgrade"),
                ("origin", "x-original-header-origin"),
                (
                    "sec-websocket-protocol",
                    "x-original-header-sec-websocket-protocol",
                ),
                (
                    "sec-websocket-extensions",
                    "x-original-header-sec-websocket-extensions",
                ),
                ("sec-websocket-key", "x-original-header-sec-websocket-key"),
                (
                    "sec-websocket-version",
                    "x-original-header-sec-websocket-version",
                ),
            ] {
                if let Some((_, value)) = self
                    .request_headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(orig))
                {
                    self.authz_header_storage
                        .push((meta.to_string(), value.clone()));
                }
            }
        }

        // Forward original client headers AS-IS for proper WAF inspection (Cookie,
        // User-Agent, Authorization, etc.), excluding pseudo-headers, the already
        // set content-type/accept, hop-by-hop, and sec-websocket-* (captured above).
        for (name, value) in &self.request_headers {
            let is_sec_websocket = name
                .get(..14)
                .is_some_and(|p| p.eq_ignore_ascii_case("sec-websocket-"));
            if !name.starts_with(':')
                && !name.eq_ignore_ascii_case("content-type")
                && !name.eq_ignore_ascii_case("accept")
                && !name.eq_ignore_ascii_case("upgrade")
                && !name.eq_ignore_ascii_case("connection")
                // Hop-by-hop: stripped to match the gRPC path. Forwarding
                // transfer-encoding alongside the content-length body we actually
                // send to the WAF would be a conflicting/smuggling-shaped subrequest
                // that a strict WAF rejects or mis-parses.
                && !name.eq_ignore_ascii_case("transfer-encoding")
                && !name.eq_ignore_ascii_case("keep-alive")
                && !is_sec_websocket
            {
                self.authz_header_storage
                    .push((name.clone(), value.clone()));
            }
        }

        self.authz_header_refs()
    }

    /// Build the REST (non-gRPC) **response** authz subrequest headers into
    /// `authz_header_storage`, in dispatch order, and return the FFI-ready refs.
    ///
    /// Unlike the request path, the response path forwards NO upstream response
    /// headers verbatim — only the request context + response status as metadata
    /// (the raw response body is what the WAF inspects). Extracted verbatim from
    /// `authorize_non_grpc_response` (no behavior change).
    fn build_non_grpc_response_authz_headers(
        &mut self,
        status: &str,
        original_method: &str,
        original_path: &str,
        original_authority: &str,
        content_type: &str,
    ) -> Vec<(&'static str, &'static str)> {
        self.authz_header_storage.clear();

        let fixed: [(&str, &str); 11] = [
            (":method", "POST"),
            (":path", original_path), // ORIGINAL path for WAF inspection
            (":authority", original_authority), // client's original authority (not cluster)
            ("content-type", content_type),
            ("accept", "*/*"),
            ("x-response-status", status),
            ("x-original-method", original_method),
            ("x-original-path", original_path),
            ("x-authz-direction", "response"),
            ("x-authz-traffic-type", "non_grpc"),
            ("x-waf-inspection", "true"), // marks authz traffic to prevent loops
        ];
        for (name, value) in fixed {
            self.authz_header_storage
                .push((name.to_string(), value.to_string()));
        }

        self.authz_header_refs()
    }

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

        // Build the REST authz subrequest headers (into authz_header_storage) and
        // get the FFI-ready refs. Extracted so the exact WAF-facing header set is
        // unit-testable and built in one place.
        let authz_headers = self.build_non_grpc_request_authz_headers(
            &original_method,
            &original_path,
            &original_authority,
            &content_type,
            &original_accept,
            is_websocket,
        );

        // Dispatch HTTP call with RAW body (no base64 encoding!)
        // The body is sent AS-IS so WAF can inspect the actual format
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&self.request_body), // ← RAW bytes, not encoded!
            vec![],
            std::time::Duration::from_millis(self.authz_timeout_ms),
        ) {
            Ok(call_id) => {
                // Track non-gRPC request authorization with unified context
                use crate::types::AuthzContext;
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: false,
                };
                self.track_authz_call(call_id, ctx);
                debug!(
                    "[grpc_authz_filter] Non-gRPC request authz dispatched: {} {} (call_id: {})",
                    original_method, original_path, call_id
                );
                Action::Pause
            }
            Err(e) => {
                crate::metrics::dispatch_failed();
                if self.fail_open {
                    warn_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch non-gRPC request authz: {:?}. Allowing (fail-open)",
                        e
                    );
                    Action::Continue
                } else {
                    error_sampled!(
                        LOG_SAMPLE_EVERY,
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

        // Deliberately NO size cap here: a REST response is never denied (or
        // bypassed) based on payload size — every response goes through the
        // regular authz chain with its full raw body. Upstream limits (Envoy
        // buffer limits, authz-service/WAF body limits) govern oversized bodies.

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

        // Build the REST response authz subrequest headers (into authz_header_storage)
        // and get the FFI-ready refs. Extracted so the WAF-facing header set is
        // unit-testable and built in one place.
        let authz_headers = self.build_non_grpc_response_authz_headers(
            &status,
            &original_method,
            &original_path,
            &original_authority,
            &content_type,
        );

        // Dispatch with RAW response body (no encoding!)
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&self.response_buffer), // ← RAW bytes!
            vec![],
            std::time::Duration::from_millis(self.authz_timeout_ms),
        ) {
            Ok(call_id) => {
                // Track non-gRPC response authorization with unified context
                use crate::types::AuthzContext;
                let ctx = AuthzContext::SingleCall {
                    dispatch_time_ms: self.get_current_time_millis(),
                    is_response: true,
                };
                self.track_authz_call(call_id, ctx);
                debug!(
                    "[grpc_authz_filter] Non-gRPC response authz dispatched: {} {}, status={} (call_id: {})",
                    original_method, original_path, status, call_id
                );
                Action::Pause
            }
            Err(e) => {
                crate::metrics::dispatch_failed();
                if self.fail_open {
                    warn_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch non-gRPC response authz: {:?}. Allowing (fail-open)",
                        e
                    );
                    Action::Continue
                } else {
                    error_sampled!(
                        LOG_SAMPLE_EVERY,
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

#[cfg(test)]
mod non_grpc_subrequest_tests {
    //! WAF-faithfulness snapshot tests for the REST (non-gRPC) authz subrequest.
    //!
    //! Locks the exact HTTP/1.1 header set sent to the WAF. REST forwards the RAW
    //! body and PRESERVES the original content-type (unlike gRPC, which rewrites to
    //! JSON), and forwards original client headers verbatim so the WAF can inspect
    //! real Cookie / User-Agent / X-Forwarded-For etc.

    use crate::types::GrpcAuthzFilter;

    fn owned(headers: Vec<(&str, &str)>) -> Vec<(String, String)> {
        headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn rest_request_subrequest_forwards_client_headers_verbatim() {
        let mut f = GrpcAuthzFilter::test_default();
        f.request_headers = owned(vec![
            (":method", "POST"),
            (":path", "/api/login"),
            (":authority", "api.example.com"),
            (":scheme", "https"),
            ("content-type", "application/json"),
            ("accept", "text/html"),
            ("user-agent", "curl/8.0"),
            ("x-forwarded-for", "198.51.100.5"),
            ("cookie", "session=xyz"),
            ("connection", "keep-alive"), // hop-by-hop, stripped
        ]);

        f.build_non_grpc_request_authz_headers(
            "POST",
            "/api/login",
            "api.example.com",
            "application/json",
            "text/html",
            false,
        );

        let expected = owned(vec![
            (":method", "POST"),
            (":path", "/api/login"),
            (":authority", "api.example.com"),
            ("content-type", "application/json"), // PRESERVED (raw body), not rewritten
            ("accept", "*/*"),
            ("x-original-method", "POST"),
            ("x-original-path", "/api/login"),
            ("x-original-authority", "api.example.com"),
            ("x-original-accept", "text/html"),
            ("x-authz-direction", "request"),
            ("x-authz-traffic-type", "non_grpc"),
            ("x-waf-inspection", "true"),
            // Forwarded verbatim (pseudo/content-type/accept/connection excluded):
            ("user-agent", "curl/8.0"),
            ("x-forwarded-for", "198.51.100.5"),
            ("cookie", "session=xyz"),
        ]);

        assert_eq!(f.authz_header_storage, expected);
    }

    #[test]
    fn rest_response_subrequest_is_metadata_only() {
        let mut f = GrpcAuthzFilter::test_default();
        // Request context (for x-original-*) comes from request_headers.
        f.request_headers = owned(vec![
            (":method", "POST"),
            (":path", "/api/login"),
            (":authority", "api.example.com"),
        ]);

        f.build_non_grpc_response_authz_headers(
            "200",
            "POST",
            "/api/login",
            "api.example.com",
            "application/json",
        );

        let expected = owned(vec![
            (":method", "POST"),
            (":path", "/api/login"),
            (":authority", "api.example.com"),
            ("content-type", "application/json"), // response content-type, preserved
            ("accept", "*/*"),
            ("x-response-status", "200"),
            ("x-original-method", "POST"),
            ("x-original-path", "/api/login"),
            ("x-authz-direction", "response"),
            ("x-authz-traffic-type", "non_grpc"),
            ("x-waf-inspection", "true"),
            // No upstream response headers forwarded — metadata-only by design.
        ]);

        assert_eq!(f.authz_header_storage, expected);
    }

    #[test]
    fn rest_websocket_upgrade_captures_handshake_metadata() {
        let mut f = GrpcAuthzFilter::test_default();
        f.request_headers = owned(vec![
            (":method", "GET"),
            (":path", "/ws"),
            (":authority", "ws.example.com"),
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("origin", "https://app.example.com"),
            ("sec-websocket-key", "dGhlIHNhbXBsZQ=="),
            ("sec-websocket-version", "13"),
            ("user-agent", "Mozilla/5.0"),
        ]);

        f.build_non_grpc_request_authz_headers(
            "GET",
            "/ws",
            "ws.example.com",
            "application/octet-stream",
            "*/*",
            true,
        );

        let expected = owned(vec![
            (":method", "POST"),
            (":path", "/ws"),
            (":authority", "ws.example.com"),
            ("content-type", "application/octet-stream"),
            ("accept", "*/*"),
            ("x-original-method", "GET"),
            ("x-original-path", "/ws"),
            ("x-original-authority", "ws.example.com"),
            ("x-original-accept", "*/*"),
            ("x-authz-direction", "request"),
            ("x-authz-traffic-type", "non_grpc"),
            ("x-waf-inspection", "true"),
            // Handshake headers captured as metadata (upgrade, origin, key, version):
            ("x-original-header-upgrade", "websocket"),
            ("x-original-header-origin", "https://app.example.com"),
            ("x-original-header-sec-websocket-key", "dGhlIHNhbXBsZQ=="),
            ("x-original-header-sec-websocket-version", "13"),
            // Then forwarded verbatim; only pseudo/content-type/accept/upgrade/
            // connection/sec-websocket-* are excluded, so `origin` ALSO appears here
            // (in addition to its x-original-header-origin metadata copy above).
            ("origin", "https://app.example.com"),
            ("user-agent", "Mozilla/5.0"),
        ]);

        assert_eq!(f.authz_header_storage, expected);
    }
}
