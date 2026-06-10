//! Response authorization functions and callback handling
//!
//! This module handles:
//! - Authorization response callback handling for single-message requests
//!
//! Note: Response message authorization now uses parallel mode exclusively.
//! This module only handles callbacks for single-message request authorization.

use crate::constants::{LOG_SAMPLE_EVERY, MAX_AUTHZ_RESPONSE_SIZE};
use crate::types::GrpcAuthzFilter;
use crate::{error_sampled, warn_sampled};
use log::{debug, warn};
use proxy_wasm::traits::{Context, HttpContext};

impl GrpcAuthzFilter {
    /// Handle authorization response callback for single-message requests
    ///
    /// This function handles HTTP call responses from the authorization service
    /// for single-message requests (Unary, Server-Streaming request).
    ///
    /// Multi-message scenarios use parallel authorization with HashMap tracking.
    ///
    /// # Authorization Decision Flow
    ///
    /// - **Allowed**: Resume HTTP request processing
    /// - **Denied**: Send 403 Forbidden with error message
    ///
    /// # Error Handling
    ///
    /// The function handles several error scenarios with fail-open/fail-closed modes:
    ///
    /// 1. **Response too large** (> MAX_AUTHZ_RESPONSE_SIZE = 64KB)
    ///    - Fail-open: Allow request
    ///    - Fail-closed: Deny with appropriate error code
    ///
    /// 2. **Invalid JSON response**
    ///    - Fail-open: Allow request
    ///    - Fail-closed: Deny with "authz service error"
    ///
    /// 3. **No response body**
    ///    - Fail-open: Allow request
    ///    - Fail-closed: Deny with "Service unavailable"
    ///
    /// # Parameters
    ///
    /// - `body_size`: Size of the authorization response body
    ///
    /// # Security
    ///
    /// - DOS protection: Validates response size before processing
    /// - Always clears header storage after callback to prevent memory leaks
    ///
    /// # Parameters
    /// - `body_size`: Size of the authorization response body
    /// - `is_response`: true if this is response authorization, false for request
    pub fn handle_authz_response(&mut self, body_size: usize, is_response: bool) {
        debug!(
            "[grpc_authz_filter] handle_authz_response called: body_size={}",
            body_size
        );

        // Traffic class for metrics — the original request's class, independent of
        // whether the authz *response* is well-formed. Resolved once and used on
        // every branch so a too-large / malformed / missing authz response still
        // counts a verdict, matching `handle_authz_response_parallel`. Without this
        // the unary/REST path recorded latency but no allow/deny on these edges.
        let proto = self.message_proto(is_response);

        // Security: Validate response size to prevent DOS
        if body_size > MAX_AUTHZ_RESPONSE_SIZE {
            if self.fail_open {
                warn_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] Authz response too large. Allowing (fail-open)"
                );
                crate::metrics::allowed(proto);
                // Resume the correct context based on is_response parameter
                if is_response {
                    self.resume_http_response();
                } else {
                    self.resume_http_request();
                }
                return;
            } else {
                error_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] Authz response too large. Denying (fail-closed)"
                );
                crate::metrics::denied(proto);
                self.send_http_response(
                    403,
                    vec![
                        ("grpc-status", "7"),
                        (
                            "grpc-message",
                            "Permission denied: authz response too large",
                        ),
                    ],
                    Some(b"Permission denied: authz response too large\n"),
                );
                return;
            }
        }

        if let Some(body) = self.get_http_call_response_body(0, body_size) {
            debug!(
                "[grpc_authz_filter] Authz response body received: {} bytes, first 100: {:?}",
                body.len(),
                String::from_utf8_lossy(&body[..body.len().min(100)])
            );
            match Self::parse_authz_verdict(&body) {
                Ok((allowed, reason)) => {
                    if allowed {
                        crate::metrics::allowed(proto);
                        if log::log_enabled!(log::Level::Debug) {
                            debug!("[grpc_authz_filter] AUTHZ ALLOW: {}", self.authz_subject());
                        }
                        // Resume the correct context based on is_response parameter
                        if is_response {
                            self.resume_http_response();
                        } else {
                            self.resume_http_request();
                        }
                    } else {
                        crate::metrics::denied(proto);
                        // Identify the denied request even for non-gRPC traffic (where
                        // there is no service-method) — failure logs must be actionable.
                        let direction = if is_response { "response" } else { "request" };
                        warn!(
                            "[grpc_authz_filter] AUTHZ DENY [{}] {} - {}",
                            direction,
                            self.authz_subject(),
                            reason
                        );
                        // Send deny response (no need to clear authz_pending, already removed from HashMap)
                        self.send_http_response(
                            403,
                            vec![("content-type", "application/json")],
                            Some(b"{\"error\":\"Forbidden\"}"),
                        );
                    }
                }
                Err(e) => {
                    if self.fail_open {
                        warn_sampled!(
                            LOG_SAMPLE_EVERY,
                            "[grpc_authz_filter] Failed to parse authz response: {}. Allowing (fail-open)",
                            e
                        );
                        crate::metrics::allowed(proto);
                        // Resume the correct context based on is_response parameter
                        if is_response {
                            self.resume_http_response();
                        } else {
                            self.resume_http_request();
                        }
                    } else {
                        error_sampled!(
                            LOG_SAMPLE_EVERY,
                            "[grpc_authz_filter] Failed to parse authz response: {}. Denying (fail-closed)",
                            e
                        );
                        crate::metrics::denied(proto);
                        self.send_http_response(
                            403,
                            vec![
                                ("grpc-status", "7"),
                                ("grpc-message", "Permission denied: authz service error"),
                            ],
                            Some(b"Permission denied: authz service error\n"),
                        );
                    }
                }
            }
        } else {
            // No response body from authz service
            if self.fail_open {
                warn_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] No response from authz service. Allowing (fail-open)"
                );
                crate::metrics::allowed(proto);
                // Resume the correct context based on is_response parameter
                if is_response {
                    self.resume_http_response();
                } else {
                    self.resume_http_request();
                }
            } else {
                error_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] No response from authz service. Denying (fail-closed)"
                );
                crate::metrics::denied(proto);
                self.send_http_response(
                    503,
                    vec![
                        ("grpc-status", "14"),
                        ("grpc-message", "Service unavailable: no authz response"),
                    ],
                    Some(b"Service unavailable: no authz response\n"),
                );
            }
        }

        // Clean up header storage after callback completes
        self.authz_header_storage.clear();
    }
}
