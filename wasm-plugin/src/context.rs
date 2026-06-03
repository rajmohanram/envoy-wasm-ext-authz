//! HTTP context module for gRPC request/response processing
//!
//! This module implements the core proxy-wasm HTTP context trait for intercepting
//! and processing gRPC requests and responses.
//!
//! # gRPC Frame Format
//!
//! All gRPC messages use the following frame format:
//! ```text
//! [1 byte compression flag][4 bytes BE length][N bytes payload]
//! ```
//!
//! The compression flag indicates if the payload is compressed:
//! - 0x00: Uncompressed
//! - 0x01: Compressed (implementation-specific)
//!
//! The length field is a 32-bit big-endian integer specifying payload size.
//!
//! # Envoy Buffer Behavior
//!
//! **CRITICAL DIFFERENCE between request and response buffers:**
//!
//! ## Request Bodies (Unary/Server-Streaming)
//! - `body_size` is **CUMULATIVE** across multiple `on_http_request_body()` calls
//! - We track `request_body_offset` to only read new bytes
//! - We accumulate bytes in `request_body` buffer
//!
//! ## Request Bodies (Client/Bidirectional Streaming)
//! - `body_size` is **NON-CUMULATIVE** (like response bodies)
//! - Envoy gives us its current buffer state (may include incomplete frames)
//! - We **replace** the entire buffer on each call (not accumulate)
//! - We must parse frames and drain processed bytes to avoid reprocessing
//!
//! ## Response Bodies (All Types)
//! - `body_size` is **NON-CUMULATIVE** - each call gives new chunk
//! - We **replace** the entire buffer on each call
//! - We parse frames, process messages, and drain processed bytes
//!
//! This difference is critical for correct frame parsing and prevents
//! message duplication or corruption.
//!
//! # Processing Flow
//!
//! ## Request Flow
//! 1. `on_http_request_headers()` - Capture headers, detect gRPC method type
//! 2. `on_http_request_body()` - Accumulate/parse frames, call authorization
//! 3. Authorization service responds
//! 4. Resume or deny request
//!
//! ## Response Flow
//! 1. `on_http_response_headers()` - Capture response headers
//! 2. `on_http_response_body()` - Parse frames, authorize each message
//! 3. `on_http_response_trailers()` - Log gRPC status

use crate::constants::{
    GRPC_FRAME_HEADER_SIZE, GRPC_MIN_FRAME_SIZE, MAX_BODY_SIZE, MAX_PARALLEL_AUTHZ,
};
use crate::types::{AuthzContext, GrpcAuthzFilter, GrpcMethodType};
use crate::utils::{
    auto_detect_message_types, detect_grpc_method_type, extract_http_annotation_from_path,
    extract_service_method, is_grpc_traffic,
};
use log::{debug, error, info, warn};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;

impl Context for GrpcAuthzFilter {
    fn on_http_call_response(
        &mut self,
        token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        // ========================================================================
        // Unified Authorization Callback Router (KISS Principle)
        // ========================================================================
        //
        // **Single HashMap lookup with type-safe enum dispatch**
        //
        // This replaces the previous complex system with 3 separate tracking mechanisms:
        // 1. WebSocket Frame Authorization (2 HashMaps)
        // 2. Parallel gRPC Message Authorization (2 HashMaps)
        // 3. Legacy Single-Message Authorization (3 boolean flags)
        //
        // **Benefits of Unified System:**
        // - ✅ One lookup instead of 4 sequential HashMap checks
        // - ✅ Type-safe dispatch via enum pattern matching
        // - ✅ Compiler enforces handling all authorization types
        // - ✅ Easy to add new authorization types (just add enum variant)
        // - ✅ Reduced memory overhead (1 HashMap vs 4 HashMaps + 3 booleans)
        //
        // **Authorization Flow:**
        // 1. Lookup token_id in unified pending_authz HashMap
        // 2. Match on AuthzContext enum variant
        // 3. Handle authorization response based on type
        // 4. Check if all pending authorizations of same type completed
        // 5. Resume stream if all completed and no denials
        //
        // **Batch Completion Detection:**
        // Each authorization type checks if other pending calls of the same type remain.
        // This allows independent resumption of different authorization streams
        // (e.g., WebSocket requests can complete while gRPC responses are still pending).

        if let Some(ctx) = self.pending_authz.remove(&token_id) {
            let latency_ms = self.get_current_time_millis() - ctx.dispatch_time_ms();

            match ctx {
                AuthzContext::WebSocketResponse { frame_index, .. } => {
                    debug!(
                        "[grpc_authz_filter] [WebSocket] Response frame #{} authz callback (latency: {}ms, call_id: {})",
                        frame_index, latency_ms, token_id
                    );

                    // Handle WebSocket authorization response
                    self.handle_websocket_authz_response(body_size, token_id, true, frame_index);

                    // Check if all WebSocket response authz completed
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| matches!(c, AuthzContext::WebSocketResponse { .. }));

                    if !has_pending {
                        debug!(
                            "[grpc_authz_filter] [WebSocket] All response authz completed ({} allowed, {} denied)",
                            self.authz_allowed_count, self.authz_denied_count
                        );
                        if self.authz_denied_count == 0 {
                            self.resume_http_response();
                        }
                        self.authz_allowed_count = 0;
                        self.authz_denied_count = 0;
                    }
                }

                AuthzContext::WebSocketRequest { frame_index, .. } => {
                    debug!(
                        "[grpc_authz_filter] [WebSocket] Request frame #{} authz callback (latency: {}ms, call_id: {})",
                        frame_index, latency_ms, token_id
                    );

                    // Handle WebSocket authorization response
                    self.handle_websocket_authz_response(body_size, token_id, false, frame_index);

                    // Check if all WebSocket request authz completed
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| matches!(c, AuthzContext::WebSocketRequest { .. }));

                    if !has_pending {
                        debug!(
                            "[grpc_authz_filter] [WebSocket] All request authz completed ({} allowed, {} denied)",
                            self.authz_allowed_count, self.authz_denied_count
                        );
                        if self.authz_denied_count == 0 {
                            self.resume_http_request();
                        }
                        self.authz_allowed_count = 0;
                        self.authz_denied_count = 0;
                    }
                }

                AuthzContext::GrpcResponse { message_index, .. } => {
                    debug!(
                        "[grpc_authz_filter] Response msg #{} authz callback received (latency: {}ms, call_id: {})",
                        message_index, latency_ms, token_id
                    );

                    // Handle parallel gRPC response authorization
                    self.handle_authz_response_parallel(body_size, token_id, true, message_index);

                    // Check if all gRPC response authz completed
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| matches!(c, AuthzContext::GrpcResponse { .. }));

                    if !has_pending {
                        debug!(
                            "[grpc_authz_filter] All parallel response authz completed ({} allowed, {} denied)",
                            self.authz_allowed_count, self.authz_denied_count
                        );
                        if self.authz_denied_count == 0 {
                            self.resume_http_response();
                        }
                        self.authz_allowed_count = 0;
                        self.authz_denied_count = 0;
                    }
                }

                AuthzContext::GrpcRequest { message_index, .. } => {
                    debug!(
                        "[grpc_authz_filter] Request msg #{} authz callback received (latency: {}ms, call_id: {})",
                        message_index, latency_ms, token_id
                    );

                    // Handle parallel gRPC request authorization
                    self.handle_authz_response_parallel(body_size, token_id, false, message_index);

                    // Check if all gRPC request authz completed
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| matches!(c, AuthzContext::GrpcRequest { .. }));

                    if !has_pending {
                        debug!(
                            "[grpc_authz_filter] All parallel request authz completed ({} allowed, {} denied)",
                            self.authz_allowed_count, self.authz_denied_count
                        );
                        if self.authz_denied_count == 0 {
                            self.resume_http_request();
                        }
                        self.authz_allowed_count = 0;
                        self.authz_denied_count = 0;
                    }
                }

                AuthzContext::SingleCall { is_response, .. } => {
                    debug!(
                        "[grpc_authz_filter] Single-message {} authz callback (call_id: {})",
                        if is_response { "response" } else { "request" },
                        token_id
                    );

                    // Handle single-call authorization (Unary, non-gRPC)
                    self.handle_authz_response(body_size, is_response);
                }
            }
            return;
        }

        // If we reach here, the token_id wasn't found in pending_authz
        // This shouldn't happen in normal operation
        debug!(
            "[grpc_authz_filter] Received authz callback for unknown token_id: {}",
            token_id
        );
    }
}

impl HttpContext for GrpcAuthzFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        // Reset request state for new HTTP request
        self.request_body.clear();
        self.request_body_offset = 0;
        self.skip_authz_for_current_request = false; // Reset flag

        // Capture all request headers for forwarding to authz service
        self.request_headers.clear();
        for (name, value) in self.get_http_request_headers() {
            self.request_headers.push((name, value));
        }

        // EARLY EXCLUSION CHECK: Skip ALL authorization for authz service's own traffic
        // Check for x-waf-inspection header to prevent infinite loops
        if let Some((_, value)) = self
            .request_headers
            .iter()
            .find(|(name, _)| name.to_lowercase() == "x-waf-inspection")
        {
            if value == "true" {
                self.skip_authz_for_current_request = true;
                debug!(
                    "[grpc_authz_filter] x-waf-inspection:true detected - skipping ALL authorization for this request/response"
                );
                return Action::Continue;
            }
        }

        let path = self
            .get_http_request_header(":path")
            .unwrap_or_else(|| "unknown".to_string());
        debug!(
            "[grpc_authz_filter] on_http_request_headers: path={}, eos={}",
            path, _end_of_stream
        );

        // Early classification: Check content-type to determine if this is gRPC traffic
        // This must happen BEFORE descriptor checks to allow non-gRPC traffic through
        let content_type = self
            .get_http_request_header("content-type")
            .unwrap_or_else(|| "unknown".to_string());

        // Non-gRPC traffic - authorize with RAW body forwarding
        if !is_grpc_traffic(&content_type) {
            debug!(
                "[grpc_authz_filter] NON-GRPC TRAFFIC DETECTED: path={}, content_type={}, eos={}",
                path, content_type, _end_of_stream
            );

            // WebSocket detection: Check for Upgrade header
            let is_websocket = self.request_headers.iter().any(|(name, value)| {
                name.to_lowercase() == "upgrade" && value.to_lowercase() == "websocket"
            });

            // WebSocket upgrade requests must be authorized immediately
            // After upgrade, WebSocket frames never reach eos=true (connection stays open)
            if is_websocket {
                debug!(
                    "[grpc_authz_filter] WEBSOCKET UPGRADE DETECTED: path={} - authorizing immediately",
                    path
                );
                return self.authorize_non_grpc_request();
            }

            // If end_of_stream=true, there's no body, so authorize immediately (GET, HEAD, etc.)
            // Otherwise, wait for on_http_request_body to accumulate and authorize
            if _end_of_stream {
                debug!(
                    "[grpc_authz_filter] Non-gRPC request with no body (eos=true) - authorizing immediately"
                );
                return self.authorize_non_grpc_request();
            }

            // Has body, wait for on_http_request_body
            return Action::Continue;
        }

        // From this point on, we're handling gRPC traffic only

        // Fail-closed: Deny gRPC requests if descriptor load failed and fail_open=false
        if self.descriptor_load_failed && !self.fail_open {
            error!("[grpc_authz_filter] DENY: Descriptor load failed and fail_open=false - rejecting gRPC request");
            self.send_http_response(
                503,
                vec![
                    ("grpc-status", "14"),
                    (
                        "grpc-message",
                        "Service unavailable: descriptor load failed",
                    ),
                ],
                Some(b"Service unavailable: descriptor load failed\n"),
            );
            return Action::Pause;
        }

        if let Some(_method) = self.get_http_request_header(":method") {
            if let Some(path) = self.get_http_request_header(":path") {
                if let Some(_authority) = self.get_http_request_header(":authority") {
                    // Already classified as gRPC traffic above
                    // Handle gRPC traffic with authorization
                    self.grpc_service_path = Some(path.clone());
                    let service_method = extract_service_method(&path);
                    // Cache service_method for reuse (Phase 1 optimization)
                    self.cached_service_method = Some(service_method.clone());

                    if let Some(pool) = &self.descriptor_pool {
                        // STEP 1: Check if service/method exists in descriptor
                        // This validates package.service/method or service/method format
                        let service_method_exists = if self.request_message_type.is_none()
                            || self.response_message_type.is_none()
                        {
                            if let Some((req_type, resp_type, method_type)) =
                                auto_detect_message_types(pool, &path)
                            {
                                self.request_message_type = Some(req_type);
                                self.response_message_type = Some(resp_type);
                                self.grpc_method_type = Some(method_type);
                                self.auto_detected_types = true;
                                debug!(
                                    "[grpc_authz_filter] {} detected: {}",
                                    method_type.as_str(),
                                    service_method
                                );
                                true
                            } else {
                                false
                            }
                        } else if let Some(method_type) = detect_grpc_method_type(pool, &path) {
                            self.grpc_method_type = Some(method_type);
                            debug!(
                                "[grpc_authz_filter] {} detected: {}",
                                method_type.as_str(),
                                service_method
                            );
                            true
                        } else {
                            false
                        };

                        // Fail-closed mode: Reject if service/method not found in descriptor
                        if !self.fail_open && !service_method_exists {
                            error!("[grpc_authz_filter] DENY: Service/method not found in descriptor - service={}, path={} (fail-closed mode)", service_method, path);
                            self.send_http_response(
                                    501,
                                    vec![
                                        ("grpc-status", "12"),
                                        ("grpc-message", "Not implemented: Service or method not found in descriptor")
                                    ],
                                    Some(b"Not implemented: Service or method not found in descriptor\n"),
                                );
                            return Action::Pause;
                        }

                        // STEP 2: Check if HTTP annotation exists in descriptor (only after service/method validation passes)
                        debug!("[grpc_authz_filter] Attempting HTTP annotation extraction for path: {}", path);
                        let http_annotation_found = if let Some((http_method, http_path)) =
                            extract_http_annotation_from_path(pool, &path)
                        {
                            info!(
                                "[grpc_authz_filter] HTTP annotation for {}: {} {}",
                                service_method, http_method, http_path
                            );
                            self.cached_http_method = Some(http_method);
                            self.cached_http_path = Some(http_path);
                            true
                        } else {
                            debug!(
                                "[grpc_authz_filter] No HTTP annotation found for {}",
                                service_method
                            );
                            false
                        };

                        // Fail-closed mode: Reject if HTTP annotation is missing
                        if !self.fail_open && !http_annotation_found {
                            error!("[grpc_authz_filter] DENY: HTTP annotation missing in descriptor - service={}, path={} (fail-closed mode)", service_method, path);
                            self.send_http_response(
                                501,
                                vec![
                                    ("grpc-status", "12"),
                                    (
                                        "grpc-message",
                                        "Not implemented: HTTP annotation missing in descriptor",
                                    ),
                                ],
                                Some(b"Not implemented: HTTP annotation missing in descriptor\n"),
                            );
                            return Action::Pause;
                        }

                        debug!(
                            "[grpc_authz_filter] {} START: {}",
                            self.grpc_method_type
                                .as_ref()
                                .map(|t| t.as_str())
                                .unwrap_or("gRPC"),
                            service_method
                        );
                    } else {
                        debug!("[grpc_authz_filter] gRPC START: {}", service_method);
                    }
                }
            }
        }

        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        // Handle WebSocket frames after upgrade (frame-level authorization)
        if self.is_websocket_connection {
            if body_size > 0 {
                // Replace buffer with Envoy's current state (non-cumulative like streaming)
                if let Some(body_bytes) = self.get_http_request_body(0, body_size) {
                    self.request_body.clear();
                    self.request_body.extend_from_slice(&body_bytes);
                }
            }

            return self.authorize_websocket_request_frames();
        }

        // Handle non-gRPC traffic (HTML, CSS, JSON REST, etc.)
        if self.grpc_method_type.is_none() {
            // Accumulate body bytes for non-gRPC traffic
            if body_size > self.request_body.len() {
                let new_bytes_start = self.request_body.len();
                let new_bytes_size = body_size - self.request_body.len();

                if let Some(body_bytes) =
                    self.get_http_request_body(new_bytes_start, new_bytes_size)
                {
                    self.request_body.extend_from_slice(&body_bytes);
                    debug!(
                        "[grpc_authz_filter] Non-gRPC request body accumulated: {} bytes total",
                        self.request_body.len()
                    );
                }
            }

            // Wait until end_of_stream to authorize complete request
            if end_of_stream {
                // Skip authorization if already excluded
                if self.skip_authz_for_current_request {
                    return Action::Continue;
                }

                return self.authorize_non_grpc_request();
            }

            return Action::Continue;
        }

        // For client streaming and bidirectional streaming, body_size is NOT cumulative (same as response body)
        // Envoy gives us its current buffer which includes incomplete + new data
        if matches!(
            self.grpc_method_type,
            Some(GrpcMethodType::ClientStreaming) | Some(GrpcMethodType::BidirectionalStreaming)
        ) {
            let stream_type =
                if matches!(self.grpc_method_type, Some(GrpcMethodType::ClientStreaming)) {
                    "Client streaming"
                } else {
                    "Bidirectional streaming"
                };

            let path = self
                .grpc_service_path
                .as_deref()
                .unwrap_or("unknown")
                .to_string();

            debug!(
                "[grpc_authz_filter] {}: path={}, body_size={}, eos={}",
                stream_type, path, body_size, end_of_stream
            );

            // Security: Validate buffer size to prevent DOS
            if let Some(action) = self.validate_body_size(body_size, true) {
                return action;
            }

            // Read Envoy's current buffer (includes any incomplete data + new data)
            if body_size > 0 {
                if let Some(body_bytes) = self.get_http_request_body(0, body_size) {
                    debug!(
                        "[grpc_authz_filter] Read {} bytes from Envoy, first 20: {:?}",
                        body_bytes.len(),
                        &body_bytes[..body_bytes.len().min(20)]
                    );

                    // For streaming, replace buffer with Envoy's current data (like response body)
                    self.request_body.clear();
                    self.request_body.extend_from_slice(&body_bytes);
                }
            }

            return self.process_streaming_request_messages(end_of_stream);
        }

        // For non-streaming requests, body_size IS cumulative - only read new bytes
        if body_size > self.request_body_offset {
            // Security: Validate buffer size to prevent DOS
            if let Some(action) = self.validate_body_size(body_size, true) {
                return action;
            }

            let new_bytes_start = self.request_body_offset;
            let new_bytes_size = body_size - self.request_body_offset;

            debug!("[grpc_authz_filter] on_http_request_body: body_size={}, offset={}, new_bytes={}, eos={}, buffer_len={}",
                   body_size, self.request_body_offset, new_bytes_size, end_of_stream, self.request_body.len());

            if let Some(body_bytes) = self.get_http_request_body(new_bytes_start, new_bytes_size) {
                self.request_body.extend_from_slice(&body_bytes);
                self.request_body_offset = body_size;
                debug!(
                    "[grpc_authz_filter] Added {} bytes to buffer, total buffer: {}",
                    body_bytes.len(),
                    self.request_body.len()
                );
            }
        } else {
            debug!(
                "[grpc_authz_filter] on_http_request_body: No new bytes (body_size={}, offset={})",
                body_size, self.request_body_offset
            );
        }

        // Get path for remaining debug logs (after all mutable borrows complete)
        let path = self.grpc_service_path.as_deref().unwrap_or("unknown");

        debug!("[grpc_authz_filter] on_http_request_body: path={}, size={}, eos={}, total={}, offset={}, type={:?}",
               path, body_size, end_of_stream, self.request_body.len(), self.request_body_offset, self.grpc_method_type);

        if end_of_stream {
            // Handle request authorization based on body size
            if self.request_body.is_empty() || self.request_body.len() < GRPC_MIN_FRAME_SIZE {
                // Empty or malformed body - still authorize but with no message
                if self.authz_enabled && self.grpc_method_type.is_some() {
                    debug!("[grpc_authz_filter] Empty or incomplete body ({}), calling authz with no message", self.request_body.len());
                    return self.call_authz_no_message();
                }
                return Action::Continue;
            }

            // Body has at least 5 bytes (gRPC frame header + message)
            // Safe copy to satisfy borrow checker (handlers need mutable self)
            let message_bytes: Vec<u8> = self.request_body[GRPC_FRAME_HEADER_SIZE..].to_vec();

            // Dispatch to appropriate handler based on method type
            return match &self.grpc_method_type {
                Some(GrpcMethodType::Unary) => self.decode_and_authorize_request(&message_bytes),
                Some(GrpcMethodType::ClientStreaming) => {
                    self.decode_and_authorize_request(&message_bytes)
                }
                Some(GrpcMethodType::ServerStreaming) => {
                    self.decode_and_authorize_request(&message_bytes)
                }
                Some(GrpcMethodType::BidirectionalStreaming) => {
                    self.decode_and_authorize_request(&message_bytes)
                }
                None => {
                    // Unknown method type - use default authorization
                    if let (Some(pool), Some(msg_type)) =
                        (&self.descriptor_pool, &self.request_message_type)
                    {
                        if let Some(message_descriptor) = pool.get_message_by_name(msg_type) {
                            if let Ok(dynamic_msg) = prost_reflect::DynamicMessage::decode(
                                message_descriptor,
                                message_bytes.as_slice(),
                            ) {
                                if self.authz_enabled {
                                    return self.call_authz(&dynamic_msg);
                                }
                            }
                        }
                    }
                    Action::Continue
                }
            };
        }

        Action::Continue
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        // Reset response state for new HTTP response
        self.response_buffer.clear();
        self.message_count = 0;

        // Capture all response headers for forwarding to authz service
        self.response_headers.clear();
        for (name, value) in self.get_http_response_headers() {
            self.response_headers.push((name, value));
        }

        // WebSocket 101 Switching Protocols response authorization
        // These responses have no body, so authorize immediately for audit trail
        if !self.skip_authz_for_current_request {
            let status = self
                .response_headers
                .iter()
                .find(|(name, _)| name == ":status")
                .map(|(_, value)| value.as_str())
                .unwrap_or("200");

            if status == "101" {
                debug!(
                    "[grpc_authz_filter] WebSocket 101 response detected - authorizing immediately"
                );
                self.is_websocket_connection = true; // Mark connection as WebSocket
                return self.authorize_non_grpc_response();
            }
        }

        Action::Continue
    }

    fn on_http_response_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        debug!(
            "[grpc_authz_filter] on_http_response_body: body_size={}, eos={}",
            body_size, end_of_stream
        );

        // Handle WebSocket frames after upgrade (frame-level authorization)
        if self.is_websocket_connection {
            if body_size > 0 {
                // Replace buffer with Envoy's current state (non-cumulative)
                if let Some(body_bytes) = self.get_http_response_body(0, body_size) {
                    self.response_buffer.clear();
                    self.response_buffer.extend_from_slice(&body_bytes);
                }
            }

            return self.authorize_websocket_response_frames();
        }

        // Handle non-gRPC traffic (HTML, CSS, JSON REST, etc.)
        if self.grpc_method_type.is_none() {
            // Accumulate response body bytes for non-gRPC traffic
            // Note: Response bodies are non-cumulative - Envoy gives us each chunk separately
            if body_size > 0 {
                if let Some(body_bytes) = self.get_http_response_body(0, body_size) {
                    self.response_buffer.extend_from_slice(&body_bytes);
                    debug!(
                        "[grpc_authz_filter] Non-gRPC response chunk received: {} bytes, total accumulated: {} bytes",
                        body_bytes.len(),
                        self.response_buffer.len()
                    );
                }
            }

            // Wait until end_of_stream to authorize complete response
            if end_of_stream {
                // Skip authorization if already excluded
                if self.skip_authz_for_current_request {
                    return Action::Continue;
                }

                return self.authorize_non_grpc_response();
            }

            return Action::Continue;
        }

        // Security: Validate buffer size to prevent DOS
        if let Some(action) = self.validate_body_size(body_size, false) {
            return action;
        }

        // For streaming responses, Envoy gives us each chunk separately (body_size is NOT cumulative)
        // Read the current buffer contents
        if let Some(body_bytes) = self.get_http_response_body(0, body_size) {
            debug!(
                "[grpc_authz_filter] Read {} bytes from Envoy, first 20: {:?}",
                body_bytes.len(),
                &body_bytes[..body_bytes.len().min(20)]
            );
            // For streaming, replace the buffer with new data (don't accumulate)
            self.response_buffer.clear();
            self.response_buffer.extend_from_slice(&body_bytes);
        } else {
            debug!("[grpc_authz_filter] Failed to read response body bytes");
        }

        let mut offset = 0;

        // NEW: Parallel authorization - dispatch multiple authz calls before pausing
        let mut messages_to_authorize: Vec<(Vec<u8>, usize)> = Vec::new();

        // gRPC Frame Format: [1 byte compression flag][4 bytes BE length][N bytes payload]
        // Phase 1: Parse all complete frames and collect messages to authorize
        while offset + GRPC_FRAME_HEADER_SIZE <= self.response_buffer.len() {
            let _flags = self.response_buffer[offset];
            let length = u32::from_be_bytes([
                self.response_buffer[offset + 1],
                self.response_buffer[offset + 2],
                self.response_buffer[offset + 3],
                self.response_buffer[offset + 4],
            ]) as usize;

            if offset + GRPC_FRAME_HEADER_SIZE + length > self.response_buffer.len() {
                break;
            }

            // Safe copy to satisfy borrow checker (handlers need mutable self)
            let message_bytes: Vec<u8> = self.response_buffer
                [offset + GRPC_FRAME_HEADER_SIZE..offset + GRPC_FRAME_HEADER_SIZE + length]
                .to_vec();
            self.message_count += 1;

            // Collect message for parallel authorization
            messages_to_authorize.push((message_bytes, offset));

            offset += GRPC_FRAME_HEADER_SIZE + length;

            // Limit batch size to MAX_PARALLEL_AUTHZ to avoid overwhelming authz service
            if messages_to_authorize.len() >= MAX_PARALLEL_AUTHZ {
                debug!(
                    "[grpc_authz_filter] Reached max parallel authz limit ({}), will process in batches",
                    MAX_PARALLEL_AUTHZ
                );
                break;
            }
        }

        // Phase 2: Dispatch authorization for all collected messages in parallel
        let mut any_paused = false;
        for (message_bytes, buffer_offset) in messages_to_authorize {
            // Dispatch to appropriate handler based on method type
            let action = match &self.grpc_method_type {
                Some(GrpcMethodType::ServerStreaming) => {
                    self.decode_and_authorize_response_parallel(&message_bytes, buffer_offset)
                }
                Some(GrpcMethodType::BidirectionalStreaming) => {
                    self.decode_and_authorize_response_parallel(&message_bytes, buffer_offset)
                }
                Some(GrpcMethodType::Unary) => {
                    self.decode_and_authorize_response_parallel(&message_bytes, buffer_offset)
                }
                Some(GrpcMethodType::ClientStreaming) => {
                    self.decode_and_authorize_response_parallel(&message_bytes, buffer_offset)
                }
                None => Action::Continue,
            };

            if matches!(action, Action::Pause) {
                any_paused = true;
            }
        }

        // Phase 3: If any authz was dispatched, pause and wait for all responses
        // Check if we have pending response authorizations
        let has_pending_responses = self
            .pending_authz
            .values()
            .any(|c| matches!(c, AuthzContext::GrpcResponse { .. }));
        if any_paused && has_pending_responses {
            let pending_count = self
                .pending_authz
                .values()
                .filter(|c| matches!(c, AuthzContext::GrpcResponse { .. }))
                .count();
            debug!(
                "[grpc_authz_filter] Pausing response stream, waiting for {} parallel authz responses",
                pending_count
            );
            return Action::Pause;
        }

        debug!(
            "[grpc_authz_filter] Response buffer: {} bytes, offset processed: {}",
            self.response_buffer.len(),
            offset
        );

        if offset > 0 {
            self.response_buffer.drain(0..offset);
            debug!(
                "[grpc_authz_filter] Drained {} bytes, buffer now: {} bytes",
                offset,
                self.response_buffer.len()
            );
        }

        if end_of_stream && self.message_count > 0 {
            let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

            if let Some(method_type) = &self.grpc_method_type {
                debug!(
                    "[grpc_authz_filter] {} END: {} ({} messages)",
                    method_type.as_str(),
                    service_method,
                    self.message_count
                );
            } else {
                debug!(
                    "[grpc_authz_filter] gRPC END: {} ({} messages)",
                    service_method, self.message_count
                );
            }
        }

        Action::Continue
    }

    fn on_http_response_trailers(&mut self, _num_trailers: usize) -> Action {
        // Skip processing for non-gRPC traffic (grpc_method_type is only set for gRPC requests)
        if self.grpc_method_type.is_none() {
            debug!("[grpc_authz_filter] Non-gRPC response trailers - skipping");
            return Action::Continue;
        }

        if let Some(grpc_status) = self.get_http_response_trailer("grpc-status") {
            if grpc_status != "0" {
                let grpc_message = self
                    .get_http_response_trailer("grpc-message")
                    .unwrap_or_default();

                let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

                if !grpc_message.is_empty() {
                    info!(
                        "[grpc_authz_filter] gRPC ERROR: {} - status={}, message={}",
                        service_method, grpc_status, grpc_message
                    );
                } else {
                    info!(
                        "[grpc_authz_filter] gRPC ERROR: {} - status={}",
                        service_method, grpc_status
                    );
                }
            }
        }

        Action::Continue
    }
}

// Helper methods for GrpcAuthzFilter
impl GrpcAuthzFilter {
    /// Validate body size to prevent DOS attacks
    /// Returns Some(Action::Pause) if size exceeds limit, None if valid
    ///
    /// # Parameters
    /// - `body_size`: Size of the body to validate
    /// - `is_request`: true for request bodies, false for response bodies
    ///
    /// This helper eliminates duplicate DOS protection code across
    /// on_http_request_body and on_http_response_body handlers
    fn validate_body_size(&mut self, body_size: usize, is_request: bool) -> Option<Action> {
        if body_size > MAX_BODY_SIZE {
            if is_request {
                error!(
                    "[grpc_authz_filter] Request body too large: {} bytes (max {})",
                    body_size, MAX_BODY_SIZE
                );
                self.send_http_response(
                    413,
                    vec![
                        ("grpc-status", "8"),
                        ("grpc-message", "Request entity too large"),
                    ],
                    Some(b"Request entity too large\n"),
                );
            } else {
                error!(
                    "[grpc_authz_filter] Response body too large: {} bytes (max {})",
                    body_size, MAX_BODY_SIZE
                );
                self.send_http_response(
                    200,
                    vec![
                        ("content-type", "application/grpc"),
                        ("grpc-status", "8"),
                        ("grpc-message", "Resource exhausted: response too large"),
                    ],
                    None,
                );
            }
            return Some(Action::Pause);
        }
        None
    }

    // Process streaming request messages (client streaming and bidirectional streaming)
    // Authorize each message as it arrives with PARALLEL authorization
    //
    // gRPC Frame Format: [1 byte compression flag][4 bytes BE length][N bytes payload]
    // This function parses the gRPC frame format and extracts complete messages.
    //
    // IMPORTANT: Envoy buffer behavior for streaming requests:
    // - For client/bidirectional streaming, body_size is NOT cumulative
    // - Envoy gives us its current buffer which may include incomplete frames + new data
    // - We must track offsets and drain processed frames to avoid reprocessing
    //
    // NEW: Parallel authorization - dispatches multiple authz calls before pausing
    fn process_streaming_request_messages(&mut self, end_of_stream: bool) -> Action {
        let mut offset = 0;

        let stream_type = match &self.grpc_method_type {
            Some(GrpcMethodType::ClientStreaming) => "Client streaming",
            Some(GrpcMethodType::BidirectionalStreaming) => "Bidirectional streaming",
            _ => "Streaming",
        };

        // NEW: Parallel authorization - collect messages to authorize in batch
        let mut messages_to_authorize: Vec<(Vec<u8>, usize)> = Vec::new();

        // Phase 1: Parse all complete gRPC frames and collect messages
        while offset + GRPC_FRAME_HEADER_SIZE <= self.request_body.len() {
            // Read gRPC frame header (1 byte compression + 4 bytes length)
            let length = u32::from_be_bytes([
                self.request_body[offset + 1],
                self.request_body[offset + 2],
                self.request_body[offset + 3],
                self.request_body[offset + 4],
            ]) as usize;

            if offset + GRPC_FRAME_HEADER_SIZE + length > self.request_body.len() {
                // Incomplete message, wait for more data
                break;
            }

            // Extract message bytes
            let message_bytes: Vec<u8> = self.request_body
                [offset + GRPC_FRAME_HEADER_SIZE..offset + GRPC_FRAME_HEADER_SIZE + length]
                .to_vec();
            self.message_count += 1;

            debug!(
                "[grpc_authz_filter] {} msg #{}: {} bytes",
                stream_type,
                self.message_count,
                message_bytes.len()
            );

            // Collect message for parallel authorization
            messages_to_authorize.push((message_bytes, offset));

            offset += GRPC_FRAME_HEADER_SIZE + length;

            // Limit batch size to MAX_PARALLEL_AUTHZ to avoid overwhelming authz service
            if messages_to_authorize.len() >= MAX_PARALLEL_AUTHZ {
                debug!(
                    "[grpc_authz_filter] Reached max parallel authz limit ({}) for requests, will process in batches",
                    MAX_PARALLEL_AUTHZ
                );
                break;
            }
        }

        // Phase 2: Dispatch authorization for all collected messages in parallel
        let mut any_paused = false;
        for (message_bytes, buffer_offset) in messages_to_authorize {
            // Authorize this message based on stream type
            let action = match &self.grpc_method_type {
                Some(GrpcMethodType::ClientStreaming) => {
                    self.decode_and_authorize_request_parallel(&message_bytes, buffer_offset)
                }
                Some(GrpcMethodType::BidirectionalStreaming) => {
                    self.decode_and_authorize_request_parallel(&message_bytes, buffer_offset)
                }
                _ => Action::Continue,
            };

            if matches!(action, Action::Pause) {
                any_paused = true;
            }
        }

        // Remove processed messages from buffer (ALWAYS drain what we processed)
        if offset > 0 {
            self.request_body.drain(0..offset);
            debug!(
                "[grpc_authz_filter] Drained {} bytes from request buffer, remaining: {}",
                offset,
                self.request_body.len()
            );
        }

        // If stream ended and buffer has remaining incomplete data, handle it
        if end_of_stream && !self.request_body.is_empty() {
            debug!(
                "[grpc_authz_filter] {} ended with {} bytes remaining",
                stream_type,
                self.request_body.len()
            );
        }

        // Phase 3: If any authz was dispatched, pause and wait for all responses
        // Check if we have pending request authorizations
        let has_pending_requests = self
            .pending_authz
            .values()
            .any(|c| matches!(c, AuthzContext::GrpcRequest { .. }));
        if any_paused && has_pending_requests {
            let pending_count = self
                .pending_authz
                .values()
                .filter(|c| matches!(c, AuthzContext::GrpcRequest { .. }))
                .count();
            debug!(
                "[grpc_authz_filter] Pausing request stream, waiting for {} parallel authz responses",
                pending_count
            );
            Action::Pause
        } else {
            Action::Continue
        }
    }

    // ========================================================================
    // NEW: Parallel Authorization Helper Methods
    // ========================================================================

    /// Get current time in milliseconds for latency tracking
    /// Uses proxy-wasm host function to get accurate timestamps
    pub fn get_current_time_millis(&self) -> u64 {
        let time = self.get_current_time();
        time.duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    /// Handle parallel authorization response callback
    ///
    /// This is called for each authorization response when using parallel mode.
    /// Unlike the legacy single-call handler, this tracks multiple pending calls
    /// and accumulates allow/deny counts for batch processing.
    ///
    /// # Parameters
    /// - `body_size`: Authorization response body size
    /// - `call_id`: HTTP call token ID for correlation
    /// - `is_response_authz`: true for response authz, false for request authz
    /// - `message_index`: Message number for logging
    fn handle_authz_response_parallel(
        &mut self,
        body_size: usize,
        call_id: u32,
        is_response_authz: bool,
        message_index: usize,
    ) {
        use crate::constants::MAX_AUTHZ_RESPONSE_SIZE;

        // Security: Validate response size to prevent DOS
        if body_size > MAX_AUTHZ_RESPONSE_SIZE {
            if self.fail_open {
                warn!(
                    "[grpc_authz_filter] Authz response too large for msg #{}. Allowing (fail-open)",
                    message_index
                );
                self.authz_allowed_count += 1;
            } else {
                error!(
                    "[grpc_authz_filter] Authz response too large for msg #{}. Denying (fail-closed)",
                    message_index
                );
                self.authz_denied_count += 1;

                // Send denial response
                if is_response_authz {
                    self.send_http_response(
                        200,
                        vec![
                            ("content-type", "application/grpc"),
                            ("grpc-status", "7"),
                            (
                                "grpc-message",
                                "Permission denied: authz response too large",
                            ),
                        ],
                        None,
                    );
                } else {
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
                }
            }
            return;
        }

        if let Some(body) = self.get_http_call_response_body(0, body_size) {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(response) => {
                    let allowed = response["allowed"].as_bool().unwrap_or(false);
                    let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

                    if allowed {
                        debug!(
                            "[grpc_authz_filter] Msg #{} AUTHZ ALLOW: {} (call_id: {})",
                            message_index, service_method, call_id
                        );
                        self.authz_allowed_count += 1;
                    } else {
                        let reason = response["reason"].as_str().unwrap_or("Forbidden");
                        warn!(
                            "[grpc_authz_filter] Msg #{} AUTHZ DENY: {} - {} (call_id: {})",
                            message_index, service_method, reason, call_id
                        );
                        self.authz_denied_count += 1;

                        // Send denial response immediately
                        if is_response_authz {
                            self.send_http_response(
                                200,
                                vec![
                                    ("content-type", "application/grpc"),
                                    ("grpc-status", "7"),
                                    ("grpc-message", reason),
                                ],
                                None,
                            );
                        } else {
                            self.send_http_response(
                                403,
                                vec![("content-type", "application/json")],
                                Some(b"{\"error\":\"Forbidden\"}"),
                            );
                        }
                    }
                }
                Err(e) => {
                    if self.fail_open {
                        info!(
                            "[grpc_authz_filter] Failed to parse authz response for msg #{}: {}. Allowing (fail-open)",
                            message_index, e
                        );
                        self.authz_allowed_count += 1;
                    } else {
                        error!(
                            "[grpc_authz_filter] Failed to parse authz response for msg #{}: {}. Denying (fail-closed)",
                            message_index, e
                        );
                        self.authz_denied_count += 1;

                        if is_response_authz {
                            self.send_http_response(
                                200,
                                vec![
                                    ("content-type", "application/grpc"),
                                    ("grpc-status", "7"),
                                    ("grpc-message", "Permission denied: authz service error"),
                                ],
                                None,
                            );
                        } else {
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
            }
        } else {
            // No response body from authz service
            if self.fail_open {
                info!(
                    "[grpc_authz_filter] No response from authz service for msg #{}. Allowing (fail-open)",
                    message_index
                );
                self.authz_allowed_count += 1;
            } else {
                error!(
                    "[grpc_authz_filter] No response from authz service for msg #{}. Denying (fail-closed)",
                    message_index
                );
                self.authz_denied_count += 1;

                if is_response_authz {
                    self.send_http_response(
                        200,
                        vec![
                            ("content-type", "application/grpc"),
                            ("grpc-status", "14"),
                            ("grpc-message", "Service unavailable: no authz response"),
                        ],
                        None,
                    );
                } else {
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
        }

        // Clean up header storage after callback completes
        self.authz_header_storage.clear();
    }
}
