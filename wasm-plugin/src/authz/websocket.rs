//! WebSocket frame-level authorization
//!
//! This module implements RFC 6455 compliant WebSocket frame parsing and per-frame authorization.
//!
//! # Authorization Flow
//!
//! ```text
//! WebSocket Frame → Parse → Filter → Authorize → Allow/Deny
//!                     ↓        ↓         ↓
//!                  RFC 6455  Skip     Parallel
//!                  Validate  Control  Dispatch
//!                           Frames
//! ```
//!
//! ## Frame Processing
//!
//! 1. **Parse frames** from buffer using RFC 6455 parser
//! 2. **Filter data frames** - Skip control frames (ping/pong/close)
//! 3. **Authorize in parallel** - Dispatch all frames to authz service simultaneously
//! 4. **Drain buffer** - Remove processed bytes to prevent reprocessing
//! 5. **Resume stream** - Once all authorizations complete
//!
//! ## Request vs Response
//!
//! - **Request frames** (client → server): Must be masked per RFC 6455
//! - **Response frames** (server → client): Must NOT be masked per RFC 6455
//!
//! ## Fail-Open vs Fail-Closed
//!
//! - **Fail-open**: Parse/dispatch errors allow traffic (degraded security)
//! - **Fail-closed**: Parse/dispatch errors deny traffic (fail-safe)

use crate::types::{AuthzContext, GrpcAuthzFilter};
use crate::websocket::{
    parse_websocket_frames_with_config, ParserConfig, WebSocketFrame, WebSocketOpCode,
};
use log::{debug, error, warn};
use proxy_wasm::traits::{Context, HttpContext};
use proxy_wasm::types::Action;

impl GrpcAuthzFilter {
    /// Authorize WebSocket request frames (client → server)
    ///
    /// Parses WebSocket frames from the request buffer and authorizes data frames.
    /// Control frames (ping/pong/close) are skipped as they are protocol-level.
    ///
    /// # RFC 6455 Compliance
    ///
    /// Client→server frames MUST be masked. The parser validates this requirement.
    ///
    /// # Returns
    ///
    /// - `Action::Pause` - Authorization dispatched, stream paused
    /// - `Action::Continue` - No frames to authorize or not a WebSocket connection
    pub fn authorize_websocket_request_frames(&mut self) -> Action {
        if !self.is_websocket_connection || !self.authz_enabled {
            return Action::Continue;
        }

        debug!(
            "[grpc_authz_filter] [WebSocket] Parsing request frames from {} bytes",
            self.request_body.len()
        );

        // Client → Server frames MUST be masked (RFC 6455)
        let config = ParserConfig::client_to_server();
        self.authorize_websocket_frames(&self.request_body.clone(), true, &config)
    }

    /// Authorize WebSocket response frames (server → client)
    ///
    /// Parses WebSocket frames from the response buffer and authorizes data frames.
    /// Control frames (ping/pong/close) are skipped.
    ///
    /// # RFC 6455 Compliance
    ///
    /// Server→client frames MUST NOT be masked. The parser validates this requirement.
    ///
    /// # Returns
    ///
    /// - `Action::Pause` - Authorization dispatched, stream paused
    /// - `Action::Continue` - No frames to authorize or not a WebSocket connection
    pub fn authorize_websocket_response_frames(&mut self) -> Action {
        if !self.is_websocket_connection || !self.authz_enabled {
            return Action::Continue;
        }

        debug!(
            "[grpc_authz_filter] [WebSocket] Parsing response frames from {} bytes",
            self.response_buffer.len()
        );

        // Server → Client frames MUST NOT be masked (RFC 6455)
        let config = ParserConfig::server_to_client();
        self.authorize_websocket_frames(&self.response_buffer.clone(), false, &config)
    }

    /// Core WebSocket frame authorization logic (shared by request/response)
    ///
    /// # Process Flow
    ///
    /// 1. Check if connection is closing (Close frame received)
    /// 2. Parse frames from buffer (RFC 6455 validation)
    /// 3. Filter data frames (skip control frames, detect Close)
    /// 4. Dispatch parallel authorization
    /// 5. Drain processed bytes
    /// 6. Check if stream should pause for pending authorizations
    ///
    /// # Arguments
    ///
    /// * `buffer` - Raw bytes containing WebSocket frames
    /// * `is_request` - True for client→server, false for server→client
    /// * `config` - Parser configuration (masking, validation)
    ///
    /// # Returns
    ///
    /// - `Action::Pause` - Authorization dispatched, wait for callbacks
    /// - `Action::Continue` - No authorization needed or parse error (fail-open)
    fn authorize_websocket_frames(
        &mut self,
        buffer: &[u8],
        is_request: bool,
        config: &ParserConfig,
    ) -> Action {
        // RFC 6455 §7.1.2: Stop processing data frames after Close received
        if self.is_websocket_closing {
            debug!("[grpc_authz_filter] [WebSocket] Connection closing, skipping frame processing");
            // Clean up buffer even when closing to prevent memory accumulation
            let buffer_len = buffer.len();
            if buffer_len > 0 {
                self.drain_processed_bytes(buffer_len, is_request);
            }
            return Action::Continue;
        }

        // Parse all complete frames from buffer with RFC 6455 validation
        let (frames, bytes_consumed) = match parse_websocket_frames_with_config(buffer, config) {
            Ok(result) => result,
            Err(e) => {
                error!("[grpc_authz_filter] [WebSocket] Frame parse error: {:?}", e);
                return self.handle_authz_failure("Parse error", 400, b"Invalid WebSocket frame\n");
            }
        };

        if frames.is_empty() {
            debug!(
                "[grpc_authz_filter] [WebSocket] No complete frames yet - waiting for more data"
            );
            return Action::Continue;
        }

        debug!(
            "[grpc_authz_filter] [WebSocket] Parsed {} frames ({} bytes consumed)",
            frames.len(),
            bytes_consumed
        );

        // Update frame counter for all parsed frames
        self.increment_frame_counter(frames.len());

        // Check for Close frames and update state (RFC 6455 close handshake)
        self.check_for_close_frames(&frames);

        // Filter to data frames only (skip control frames and fragments)
        let frames_to_authorize = Self::filter_data_frames(&frames);

        // Dispatch authorization for all data frames in parallel
        let any_paused = self.dispatch_frame_authorizations(&frames_to_authorize, is_request);

        // Drain processed bytes from buffer
        self.drain_processed_bytes(bytes_consumed, is_request);

        // Check if we should pause for pending authorizations
        self.check_pending_authorizations(any_paused, is_request)
    }

    /// Increment WebSocket frame counter
    ///
    /// Tracks total number of frames seen (including control frames).
    fn increment_frame_counter(&mut self, count: usize) {
        self.websocket_frame_count += count;
    }

    /// Check for Close frames and update connection state
    ///
    /// RFC 6455 §7.1.2: After receiving a Close frame, the endpoint must not
    /// send any more data frames. The connection is in closing state.
    ///
    /// # Arguments
    /// * `frames` - All parsed frames from buffer
    ///
    /// # Implementation Note
    /// This sets `is_websocket_closing` flag which prevents further data frame processing.
    /// The actual Close frame response is handled by Envoy's WebSocket proxy.
    fn check_for_close_frames(&mut self, frames: &[WebSocketFrame]) {
        for frame in frames {
            if frame.opcode == WebSocketOpCode::Close {
                debug!(
                    "[grpc_authz_filter] [WebSocket] Close frame received, marking connection as closing"
                );
                self.is_websocket_closing = true;
                break; // Once closing, no need to check remaining frames
            }
        }
    }

    /// Filter frames to only include data frames that need authorization
    ///
    /// # Filtering Rules
    ///
    /// - **Skip control frames**: ping/pong/close are protocol-level, no authorization needed
    ///   - Close frames are detected earlier in `check_for_close_frames()` to set connection state
    ///   - Ping/Pong frames are allowed to pass through for connection keep-alive
    /// - **Skip fragmented frames**: fragmentation not yet implemented (YAGNI)
    ///
    /// # Arguments
    ///
    /// * `frames` - All parsed frames from buffer
    ///
    /// # Returns
    ///
    /// Vector of data frames (Text/Binary) that require authorization
    fn filter_data_frames(frames: &[WebSocketFrame]) -> Vec<WebSocketFrame> {
        frames
            .iter()
            .filter(|frame| {
                // Skip control frames (protocol-level, no authorization needed)
                if frame.is_control_frame() {
                    debug!(
                        "[grpc_authz_filter] [WebSocket] Skipping control frame: {}",
                        frame.opcode.as_str()
                    );
                    return false;
                }

                // Skip fragmented messages (not yet supported)
                if frame.opcode == WebSocketOpCode::Continuation || !frame.fin {
                    debug!(
                        "[grpc_authz_filter] [WebSocket] Skipping fragmented message (not yet implemented)"
                    );
                    return false;
                }

                true
            })
            .cloned()
            .collect()
    }

    /// Dispatch authorization for multiple frames in parallel
    ///
    /// # Parallel Authorization
    ///
    /// All frames are dispatched simultaneously to maximize throughput.
    /// The stream is paused until all authorizations complete.
    ///
    /// # Returns
    ///
    /// `true` if any authorization was dispatched (pause needed), `false` otherwise
    fn dispatch_frame_authorizations(
        &mut self,
        frames: &[WebSocketFrame],
        is_request: bool,
    ) -> bool {
        frames
            .iter()
            .map(|frame| self.dispatch_single_frame_authz(frame, is_request))
            .any(|action| action == Action::Pause)
    }

    /// Dispatch authorization for a single WebSocket frame
    ///
    /// # Authorization Request
    ///
    /// Builds HTTP POST request with:
    /// - **Body**: Frame payload (unmasked)
    /// - **Headers**: Metadata (opcode, direction, content-type)
    ///
    /// # Returns
    ///
    /// - `Action::Pause` - Authorization dispatched successfully
    /// - `Action::Continue` - Dispatch failed (fail-open) or denied (fail-closed)
    fn dispatch_single_frame_authz(&mut self, frame: &WebSocketFrame, is_request: bool) -> Action {
        self.websocket_message_count += 1;

        // Security: cap the frame payload forwarded to the authz service (DoS protection).
        if let Some(action) = self.enforce_authz_body_size(frame.payload.len()) {
            return action;
        }

        let direction = direction_str(is_request);
        let content_type = content_type_for_opcode(frame.opcode);
        let path = self
            .cached_http_path
            .clone()
            .unwrap_or_else(|| "/ws/".to_string());

        // Build authorization headers
        self.build_websocket_authz_headers(&path, content_type, direction, frame.opcode.as_str());

        // Convert to &str references for dispatch_http_call
        let authz_headers: Vec<(&str, &str)> = self
            .authz_header_storage
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // Dispatch HTTP call to authorization service
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&frame.payload),
            vec![],
            std::time::Duration::from_secs(crate::constants::AUTHZ_TIMEOUT_SECS),
        ) {
            Ok(call_id) => {
                self.track_pending_frame_authz(call_id, frame, is_request);
                debug!(
                    "[grpc_authz_filter] [WebSocket] {} frame #{} authz dispatched (call_id: {})",
                    direction, self.websocket_frame_count, call_id
                );
                Action::Pause
            }
            Err(e) => {
                warn!(
                    "[grpc_authz_filter] [WebSocket] Failed to dispatch {} authz: {:?}",
                    direction, e
                );
                self.handle_authz_failure(
                    "Dispatch failed",
                    403,
                    b"WebSocket message authorization failed\n",
                )
            }
        }
    }

    /// Build authorization request headers for WebSocket frame
    ///
    /// # Headers Built
    ///
    /// - `:method`, `:path`, `:authority` - HTTP/2 pseudo-headers
    /// - `content-type` - Based on opcode (text vs binary)
    /// - `accept` - `*/*` to accept any response format
    /// - `x-authz-direction` - "request" or "response"
    /// - `x-authz-traffic-type` - "websocket"
    /// - `x-websocket-opcode` - Frame type ("text", "binary", etc.)
    /// - `x-waf-inspection` - "true" to enable WAF inspection
    fn build_websocket_authz_headers(
        &mut self,
        path: &str,
        content_type: &str,
        direction: &str,
        opcode_str: &str,
    ) {
        self.authz_header_storage.clear();

        // Extract original client's :authority header
        let original_authority = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":authority")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "unknown".to_string());

        // HTTP/2 pseudo-headers
        self.authz_header_storage
            .push((":method".to_string(), "POST".to_string()));
        self.authz_header_storage
            .push((":path".to_string(), path.to_string()));
        self.authz_header_storage
            .push((":authority".to_string(), original_authority)); // Use client's original :authority (not cluster name)

        // Standard headers
        self.authz_header_storage
            .push(("content-type".to_string(), content_type.to_string()));
        self.authz_header_storage
            .push(("accept".to_string(), "*/*".to_string()));

        // Authorization metadata
        self.authz_header_storage
            .push(("x-authz-direction".to_string(), direction.to_string()));
        self.authz_header_storage
            .push(("x-authz-traffic-type".to_string(), "websocket".to_string()));
        self.authz_header_storage
            .push(("x-websocket-opcode".to_string(), opcode_str.to_string()));
        self.authz_header_storage
            .push(("x-waf-inspection".to_string(), "true".to_string()));
    }

    /// Track pending frame authorization in the appropriate HashMap
    ///
    /// # HashMap Selection
    ///
    /// - **Request**: `pending_websocket_request_authz`
    /// - **Response**: `pending_websocket_response_authz`
    ///
    /// Separate tracking allows independent stream resumption.
    fn track_pending_frame_authz(
        &mut self,
        call_id: u32,
        _frame: &WebSocketFrame,
        is_request: bool,
    ) {
        use crate::types::AuthzContext;

        let ctx = if is_request {
            AuthzContext::WebSocketRequest {
                frame_index: self.websocket_frame_count,
                dispatch_time_ms: self.get_current_time_millis(),
            }
        } else {
            AuthzContext::WebSocketResponse {
                frame_index: self.websocket_frame_count,
                dispatch_time_ms: self.get_current_time_millis(),
            }
        };

        self.pending_authz.insert(call_id, ctx);
    }

    /// Handle authorization failure (parse error or dispatch error)
    ///
    /// # Fail-Open vs Fail-Closed
    ///
    /// - **Fail-open** (`self.fail_open = true`): Allow traffic on error (degraded security)
    /// - **Fail-closed** (`self.fail_open = false`): Deny traffic on error (fail-safe)
    ///
    /// # Arguments
    ///
    /// * `error_msg` - Error description for logging
    /// * `http_code` - HTTP status code for denial response (400, 403, etc.)
    /// * `body` - Response body for denial
    ///
    /// # Returns
    ///
    /// - `Action::Continue` - Fail-open: allow traffic
    /// - `Action::Pause` - Fail-closed: deny traffic with HTTP response
    fn handle_authz_failure(&mut self, error_msg: &str, http_code: u32, body: &[u8]) -> Action {
        if self.fail_open {
            warn!(
                "[grpc_authz_filter] [WebSocket] {}. Allowing (fail-open)",
                error_msg
            );
            Action::Continue
        } else {
            error!(
                "[grpc_authz_filter] [WebSocket] {}. Denying (fail-closed)",
                error_msg
            );
            self.send_http_response(http_code, vec![("content-type", "text/plain")], Some(body));
            Action::Pause
        }
    }

    /// Drain processed bytes from request or response buffer
    ///
    /// # Buffer Management
    ///
    /// Removes parsed bytes to prevent reprocessing. The buffer contains only
    /// incomplete frames after draining.
    ///
    /// # Arguments
    ///
    /// * `bytes_consumed` - Number of bytes parsed successfully
    /// * `is_request` - True for request buffer, false for response buffer
    fn drain_processed_bytes(&mut self, bytes_consumed: usize, is_request: bool) {
        if bytes_consumed == 0 {
            return;
        }

        let (buffer, direction) = if is_request {
            (&mut self.request_body, "request")
        } else {
            (&mut self.response_buffer, "response")
        };

        buffer.drain(0..bytes_consumed);
        debug!(
            "[grpc_authz_filter] [WebSocket] Drained {} bytes from {} buffer, now: {} bytes",
            bytes_consumed,
            direction,
            buffer.len()
        );
    }

    /// Check if stream should be paused for pending authorizations
    ///
    /// # Pause Strategy
    ///
    /// Stream is paused if:
    /// 1. Any authorization was dispatched (`any_paused = true`)
    /// 2. Pending authorizations exist in HashMap
    ///
    /// Stream resumes when all pending authorizations complete (HashMap empty).
    fn check_pending_authorizations(&self, any_paused: bool, is_request: bool) -> Action {
        if !any_paused {
            return Action::Continue;
        }

        // Count pending WebSocket authorizations of the appropriate type
        let pending_count = if is_request {
            self.pending_authz
                .values()
                .filter(|c| matches!(c, AuthzContext::WebSocketRequest { .. }))
                .count()
        } else {
            self.pending_authz
                .values()
                .filter(|c| matches!(c, AuthzContext::WebSocketResponse { .. }))
                .count()
        };

        if pending_count > 0 {
            debug!(
                "[grpc_authz_filter] [WebSocket] Pausing {} for {} authorizations",
                direction_str(is_request),
                pending_count
            );
            Action::Pause
        } else {
            Action::Continue
        }
    }

    /// Handle WebSocket authorization callback response
    ///
    /// Called from `on_http_call_response` when a WebSocket frame authorization completes.
    ///
    /// # Authorization Decision
    ///
    /// Parses JSON response: `{"allowed": true/false, "reason": "..."}`
    ///
    /// - **Allowed**: Increment `authz_allowed_count`, log debug
    /// - **Denied**: Increment `authz_denied_count`, send 403 response
    ///
    /// # Arguments
    ///
    /// * `body_size` - Size of authorization response body
    /// * `token_id` - Call ID from dispatch
    /// * `body_size` - Size of authorization response body
    /// * `token_id` - HTTP call token for logging
    /// * `is_response` - True if authorizing response frame, false for request
    /// * `frame_index` - Frame index for logging
    pub fn handle_websocket_authz_response(
        &mut self,
        body_size: usize,
        token_id: u32,
        is_response: bool,
        frame_index: usize,
    ) {
        let direction = direction_str(!is_response);

        // Get authorization decision from response body (JSON format)
        let authz_body = if body_size > 0 {
            self.get_http_call_response_body(0, body_size)
        } else {
            None
        };

        // Parse JSON response: {"allowed": true/false, "reason": "..."}
        let is_allowed = authz_body
            .as_ref()
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(body).ok())
            .and_then(|response| response["allowed"].as_bool())
            .unwrap_or(self.fail_open);

        if is_allowed {
            self.authz_allowed_count += 1;
            debug!(
                "[grpc_authz_filter] [WebSocket] {} frame #{} authorized (call_id: {})",
                direction, frame_index, token_id
            );
        } else {
            self.authz_denied_count += 1;
            error!(
                "[grpc_authz_filter] [WebSocket] {} frame #{} DENIED (call_id: {})",
                direction, frame_index, token_id
            );
            // Send denial response
            self.send_http_response(
                403,
                vec![("content-type", "text/plain")],
                Some(b"WebSocket message denied by authorization service\n"),
            );
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Get direction string for logging and headers
///
/// # Arguments
///
/// * `is_request` - True for client→server, false for server→client
///
/// # Returns
///
/// - "request" for client→server
/// - "response" for server→client
#[inline]
fn direction_str(is_request: bool) -> &'static str {
    if is_request {
        "request"
    } else {
        "response"
    }
}

/// Get content-type header value based on WebSocket opcode
///
/// # Arguments
///
/// * `opcode` - WebSocket frame opcode
///
/// # Returns
///
/// - "text/plain; charset=utf-8" for text frames
/// - "application/octet-stream" for binary frames
#[inline]
fn content_type_for_opcode(opcode: WebSocketOpCode) -> &'static str {
    match opcode {
        WebSocketOpCode::Text => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
