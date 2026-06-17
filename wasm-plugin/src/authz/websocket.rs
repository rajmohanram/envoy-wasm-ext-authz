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

use crate::authz::DenyReason;
use crate::constants::LOG_SAMPLE_EVERY;
use crate::types::{AuthzContext, GrpcAuthzFilter, WsReassembly};
use crate::websocket::{
    parse_websocket_frames_with_config, ParserConfig, WebSocketFrame, WebSocketOpCode,
};
use crate::{error_sampled, warn_sampled};
use log::{debug, error, warn};
use proxy_wasm::traits::{Context, HttpContext};
use proxy_wasm::types::Action;

/// Append payload to the reassembly buffer, bounded by `cap` (one byte over the
/// per-message authz size limit). This bounds memory per direction while still
/// letting an oversized reassembled message fail the dispatch-time size guard
/// (`enforce_authz_body_size`), which denies it. `cap` tracks the configurable
/// `max_authz_request_size` so WS matches the gRPC/REST inspection limit.
fn ws_append_capped(state: &mut WsReassembly, payload: &[u8], cap: usize) {
    if state.buf.len() >= cap {
        return;
    }
    let room = cap - state.buf.len();
    let take = room.min(payload.len());
    state.buf.extend_from_slice(&payload[..take]);
}

/// Reassemble fragmented WebSocket messages into complete messages to authorize.
///
/// - Control frames (ping/pong/close) pass through without authorization and do
///   not interrupt an in-progress fragmented message (RFC 6455 §5.4).
/// - Unfragmented data frames (FIN=1, Text/Binary) pass straight through.
/// - Fragments (a Text/Binary with FIN=0, then Continuation frames) accumulate
///   until the final fragment, then emit as one message with the original opcode.
///
/// A reassembled message is only emitted once complete, so a fragmented payload
/// cannot bypass inspection. An orphan Continuation (no message in progress) is an
/// RFC 6455 violation and returns `Err` so the caller denies it (fail-closed)
/// rather than forwarding its payload uninspected.
fn reassemble_messages(
    state: &mut WsReassembly,
    frames: &[WebSocketFrame],
    cap: usize,
) -> Result<Vec<WebSocketFrame>, &'static str> {
    let mut complete = Vec::new();
    for frame in frames {
        if frame.is_control_frame() {
            continue;
        }
        match frame.opcode {
            WebSocketOpCode::Text | WebSocketOpCode::Binary => {
                if frame.fin {
                    complete.push(frame.clone());
                } else {
                    // Start of a new fragmented message.
                    state.buf.clear();
                    state.opcode = frame.opcode as u8;
                    ws_append_capped(state, &frame.payload, cap);
                }
            }
            WebSocketOpCode::Continuation => {
                if state.opcode == 0 {
                    // Continuation with no message in progress — its bytes would
                    // otherwise be forwarded without ever being authorized.
                    return Err("orphan continuation frame (RFC 6455 violation)");
                }
                ws_append_capped(state, &frame.payload, cap);
                if frame.fin {
                    let opcode =
                        WebSocketOpCode::from_u8(state.opcode).unwrap_or(WebSocketOpCode::Binary);
                    complete.push(WebSocketFrame {
                        fin: true,
                        opcode,
                        payload: std::mem::take(&mut state.buf),
                    });
                    state.opcode = 0;
                }
            }
            _ => {}
        }
    }
    Ok(complete)
}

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
        // Cap the frames parsed per callback to the remaining VM-wide in-flight
        // budget (≥1, so the stream keeps progressing); unparsed bytes stay in
        // the buffer for the next callback.
        let mut config = ParserConfig::client_to_server();
        config.max_frames = crate::budget::effective_batch(self.max_parallel_authz);
        self.authorize_websocket_frames(true, &config)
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
        // Cap the frames parsed per callback to the remaining VM-wide in-flight
        // budget (≥1); unparsed bytes stay in the buffer for the next callback.
        let mut config = ParserConfig::server_to_client();
        config.max_frames = crate::budget::effective_batch(self.max_parallel_authz);
        self.authorize_websocket_frames(false, &config)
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
    /// * `is_request` - True for client→server, false for server→client
    /// * `config` - Parser configuration (masking, validation)
    ///
    /// # Returns
    ///
    /// - `Action::Pause` - Authorization dispatched, wait for callbacks
    /// - `Action::Continue` - No authorization needed or parse error (fail-open)
    fn authorize_websocket_frames(&mut self, is_request: bool, config: &ParserConfig) -> Action {
        // RFC 6455 §7.1.2: Stop processing data frames after Close received
        if self.is_websocket_closing {
            debug!("[grpc_authz_filter] [WebSocket] Connection closing, skipping frame processing");
            // Clean up buffer even when closing to prevent memory accumulation
            let buffer_len = self.ws_buffer(is_request).len();
            if buffer_len > 0 {
                self.drain_processed_bytes(buffer_len, is_request);
            }
            return Action::Continue;
        }

        // Parse all complete frames from the direction's buffer with RFC 6455
        // validation. The borrow is scoped to just the parse call: the parser
        // returns fully-owned frames (payloads are copied/unmasked into Vecs),
        // so no whole-buffer clone is needed to satisfy the borrow checker.
        let frame_decode_start_us = self.get_current_time_micros();
        let parse_result = {
            let buffer = self.ws_buffer(is_request);
            parse_websocket_frames_with_config(buffer, config)
        };
        // WASM-introduced WebSocket frame-decode latency: parse + unmask +
        // reassembly. Recorded below only once we have complete frames to inspect.
        let frame_decode_us = self.get_current_time_micros() - frame_decode_start_us;
        let (frames, bytes_consumed) = match parse_result {
            Ok(result) => result,
            Err(e) => {
                error_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] [WebSocket] Frame parse error: {:?}",
                    e
                );
                return self.deny_or_forward_ws_uninspectable(
                    is_request,
                    DenyReason::WebSocketFrameInvalid,
                    b"Invalid WebSocket frame\n",
                );
            }
        };

        if frames.is_empty() {
            debug!(
                "[grpc_authz_filter] [WebSocket] No complete frames yet - waiting for more data"
            );
            return Action::Continue;
        }
        crate::metrics::frame_decode_websocket_us(frame_decode_us);

        debug!(
            "[grpc_authz_filter] [WebSocket] Parsed {} frames ({} bytes consumed)",
            frames.len(),
            bytes_consumed
        );

        if frames.len() >= config.max_frames && config.max_frames < self.max_parallel_authz {
            // The global budget (not the per-stream cap) bounded this batch.
            crate::metrics::throttled();
        }

        // Update frame counter for all parsed frames
        self.increment_frame_counter(frames.len());

        // Check for Close frames and update state (RFC 6455 close handshake)
        self.check_for_close_frames(&frames);

        // Reassemble fragmented messages and collect complete data frames to
        // authorize (control frames pass through; fragments are held until final).
        // The cap tracks the configurable per-message authz size limit (+1 so an
        // oversized message trips the dispatch-time size guard → deny).
        let cap = self.max_authz_request_size.saturating_add(1);
        let frames_to_authorize =
            match reassemble_messages(self.ws_reassembly_mut(is_request), &frames, cap) {
                Ok(f) => f,
                Err(reason) => {
                    error_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] [WebSocket] {}",
                        reason
                    );
                    return self.deny_or_forward_ws_uninspectable(
                        is_request,
                        DenyReason::WebSocketFrameInvalid,
                        b"Invalid WebSocket frame\n",
                    );
                }
            };

        // Dispatch authorization for all complete data messages in parallel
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

    /// Per-direction raw frame buffer accessor (client→server vs server→client).
    fn ws_buffer(&self, is_request: bool) -> &[u8] {
        if is_request {
            &self.request_body
        } else {
            &self.response_buffer
        }
    }

    /// Per-direction reassembly state accessor (client→server vs server→client).
    fn ws_reassembly_mut(&mut self, is_request: bool) -> &mut WsReassembly {
        if is_request {
            &mut self.ws_req_reassembly
        } else {
            &mut self.ws_resp_reassembly
        }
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
        // Dispatch EVERY frame — must not short-circuit. `.map().any()` would stop
        // at the first `Action::Pause`, so when several frames arrive in one body
        // callback (a batch, common under load) only the first would be sent to the
        // WAF and the rest forwarded uninspected. Fold so each frame is authorized.
        let mut any_paused = false;
        for frame in frames {
            if self.dispatch_single_frame_authz(frame, is_request) == Action::Pause {
                any_paused = true;
            }
        }
        any_paused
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
        // Security: cap the frame payload forwarded to the authz service (DoS protection).
        if let Some(action) = self.enforce_authz_body_size(frame.payload.len()) {
            return action;
        }

        let direction = direction_str(is_request);
        let content_type = content_type_for_opcode(frame.opcode);

        // W2: build the per-direction template once, patch only the two
        // opcode-derived slots this frame, then borrow it for dispatch.
        self.patch_ws_frame_headers(is_request, content_type, frame.opcode.as_str());
        let template = if is_request {
            self.ws_authz_headers_request.as_ref()
        } else {
            self.ws_authz_headers_response.as_ref()
        }
        .expect("ws authz template built by patch_ws_frame_headers");
        let authz_headers: Vec<(&str, &str)> = template
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // Dispatch HTTP call to authorization service
        match self.dispatch_http_call(
            &self.ext_authz_cluster,
            authz_headers,
            Some(&frame.payload),
            vec![],
            std::time::Duration::from_millis(self.authz_timeout_ms),
        ) {
            Ok(call_id) => {
                self.track_pending_frame_authz(call_id, is_request);
                debug!(
                    "[grpc_authz_filter] [WebSocket] {} frame #{} authz dispatched (call_id: {})",
                    direction, self.websocket_frame_count, call_id
                );
                Action::Pause
            }
            Err(e) => {
                warn_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] [WebSocket] Failed to dispatch {} authz: {:?}",
                    direction,
                    e
                );
                self.handle_authz_failure(
                    "Dispatch failed",
                    403,
                    b"WebSocket message authorization failed\n",
                )
            }
        }
    }

    /// Build the per-direction WebSocket authz header template once per connection
    /// (W2). Every header is connection-constant except content-type and
    /// x-websocket-opcode (left empty here, filled per frame by
    /// `patch_ws_frame_headers`). Uses the shared `websocket_authz_header_set` so
    /// the bytes sent to the WAF stay byte-identical to the old per-frame build.
    fn ensure_websocket_authz_template(&mut self, is_request: bool) {
        let exists = if is_request {
            self.ws_authz_headers_request.is_some()
        } else {
            self.ws_authz_headers_response.is_some()
        };
        if exists {
            return;
        }

        let direction = direction_str(is_request);
        let path = self
            .cached_http_path
            .clone()
            .unwrap_or_else(|| "/ws/".to_string());
        // Original client's :authority (not the cluster name).
        let authority = self
            .request_headers
            .iter()
            .find(|(name, _)| name == ":authority")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "unknown".to_string());

        // content-type / x-websocket-opcode start empty; patched per frame.
        let template = websocket_authz_header_set(&authority, &path, "", direction, "");
        if is_request {
            self.ws_authz_headers_request = Some(template);
        } else {
            self.ws_authz_headers_response = Some(template);
        }
    }

    /// Per-frame work (W2): ensure the template exists, then overwrite only the
    /// two opcode-derived slots in place (reusing their String allocations).
    fn patch_ws_frame_headers(&mut self, is_request: bool, content_type: &str, opcode_str: &str) {
        self.ensure_websocket_authz_template(is_request);
        let template = if is_request {
            self.ws_authz_headers_request.as_mut()
        } else {
            self.ws_authz_headers_response.as_mut()
        }
        .expect("ws authz template ensured above");
        for (key, value) in template.iter_mut() {
            if key == "content-type" {
                value.clear();
                value.push_str(content_type);
            } else if key == "x-websocket-opcode" {
                value.clear();
                value.push_str(opcode_str);
            }
        }
    }

    /// Track pending frame authorization in the appropriate HashMap
    ///
    /// # HashMap Selection
    ///
    /// - **Request**: `pending_websocket_request_authz`
    /// - **Response**: `pending_websocket_response_authz`
    ///
    /// Separate tracking allows independent stream resumption.
    fn track_pending_frame_authz(&mut self, call_id: u32, is_request: bool) {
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

        self.track_authz_call(call_id, ctx);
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
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] [WebSocket] {}. Allowing (fail-open)",
                error_msg
            );
            Action::Continue
        } else {
            error_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] [WebSocket] {}. Denying (fail-closed)",
                error_msg
            );
            self.send_http_response(http_code, vec![("content-type", "text/plain")], Some(body));
            Action::Pause
        }
    }

    /// A WebSocket frame that couldn't be parsed / validated — the uninspectable
    /// path, brought in line with the gRPC `deny_on_uninspectable` policy. Mirrors
    /// `deny_uninspectable`'s three-way logic, but with WebSocket wording, the
    /// WebSocket identity (path + direction), and the WebSocket deny mechanism
    /// (HTTP close — a WS connection carries no gRPC status):
    /// * `fail_open` → allow the frame through (sampled warn), as before.
    /// * `deny_on_uninspectable=false` → forward the frame uninspected (AUTHZ_BYPASS) + metric.
    /// * `deny_on_uninspectable=true`  → close the connection fail-closed (AUTHZ_DENY) + metric.
    fn deny_or_forward_ws_uninspectable(
        &mut self,
        is_request: bool,
        reason: DenyReason,
        deny_body: &[u8],
    ) -> Action {
        let dir = crate::authz::dir_tag(!is_request);
        let path = self
            .cached_http_path
            .clone()
            .unwrap_or_else(|| "/ws/".to_string());
        let label = reason.label().to_uppercase();

        if self.fail_open {
            warn_sampled!(
                LOG_SAMPLE_EVERY,
                "[grpc_authz_filter] Allowing uninspectable WebSocket {} message ({}) — deny_on_uninspectable={}, fail_open={}",
                dir, path, self.deny_on_uninspectable, self.fail_open
            );
            return Action::Continue;
        }
        if !self.deny_on_uninspectable {
            warn!(
                "[grpc_authz_filter] AUTHZ_BYPASS({}): forwarding uninspectable WebSocket message without authz inspection ({}) reason={}",
                dir, path, label
            );
            crate::metrics::uninspectable_allowed(reason.metric());
            return Action::Continue;
        }
        error!(
            "[grpc_authz_filter] AUTHZ_DENY({}): denying uninspectable WebSocket message fail-closed ({}) reason={}",
            dir, path, label
        );
        crate::metrics::uninspectable_denied(reason.metric());
        self.send_http_response(403, vec![("content-type", "text/plain")], Some(deny_body));
        Action::Pause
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
    /// - **Allowed**: Increment the direction's `BatchVerdicts.allowed`, log debug
    /// - **Denied**: Increment the direction's `BatchVerdicts.denied`, send 403 response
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

        // Parse the verdict the same way as gRPC/REST (allowed + reason), so the
        // logs and reason text are consistent across transports.
        let (is_allowed, reason) = match authz_body.as_ref() {
            Some(body) => Self::parse_authz_verdict(body)
                .unwrap_or((self.fail_open, "authz parse error".to_string())),
            None => (self.fail_open, "no authz response".to_string()),
        };

        let proto = self.message_proto(is_response);
        if is_allowed {
            self.verdicts_mut(is_response).allowed += 1;
            crate::metrics::allowed(proto);
            debug!(
                "[grpc_authz_filter] [WebSocket] {} frame #{} authorized (call_id: {})",
                direction, frame_index, token_id
            );
        } else {
            self.verdicts_mut(is_response).denied += 1;
            crate::metrics::denied(proto);
            let path = self
                .cached_http_path
                .clone()
                .unwrap_or_else(|| "/ws/".to_string());
            error!(
                "[grpc_authz_filter] AUTHZ_DENY({}): denying WebSocket message ({}) reason={}",
                crate::authz::dir_tag(is_response),
                path,
                reason
            );
            // Send denial response (closes the WebSocket connection).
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

/// The fixed WebSocket authz header set, in the exact order the WAF has always
/// received it (locked by `websocket_frame_subrequest_is_metadata_only`). Shared
/// by the template builder so every frame's subrequest is byte-identical to the
/// old per-frame construction.
fn websocket_authz_header_set(
    authority: &str,
    path: &str,
    content_type: &str,
    direction: &str,
    opcode_str: &str,
) -> Vec<(String, String)> {
    vec![
        (":method".to_string(), "POST".to_string()),
        (":path".to_string(), path.to_string()),
        (":authority".to_string(), authority.to_string()),
        ("content-type".to_string(), content_type.to_string()),
        ("accept".to_string(), "*/*".to_string()),
        ("x-authz-direction".to_string(), direction.to_string()),
        ("x-authz-traffic-type".to_string(), "websocket".to_string()),
        ("x-websocket-opcode".to_string(), opcode_str.to_string()),
        ("x-waf-inspection".to_string(), "true".to_string()),
    ]
}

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

#[cfg(test)]
mod reassembly_tests {
    use super::*;
    use crate::websocket::WebSocketOpCode::{Binary, Close, Continuation, Ping, Text};

    fn frame(op: WebSocketOpCode, fin: bool, payload: &[u8]) -> WebSocketFrame {
        WebSocketFrame {
            fin,
            opcode: op,
            payload: payload.to_vec(),
        }
    }

    // Generous cap for the non-size tests (matches the 1 MiB default + 1).
    const CAP: usize = (1 << 20) + 1;

    #[test]
    fn unfragmented_message_passes_through() {
        let mut st = WsReassembly::default();
        let out = reassemble_messages(&mut st, &[frame(Text, true, b"hi")], CAP).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, b"hi");
        assert_eq!(out[0].opcode, Text);
    }

    #[test]
    fn control_frames_are_not_authorized() {
        let mut st = WsReassembly::default();
        let out = reassemble_messages(
            &mut st,
            &[frame(Ping, true, b"p"), frame(Close, true, b"")],
            CAP,
        )
        .unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn two_fragment_message_reassembles() {
        let mut st = WsReassembly::default();
        let frames = [
            frame(Text, false, b"Hello, "),
            frame(Continuation, true, b"World"),
        ];
        let out = reassemble_messages(&mut st, &frames, CAP).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].opcode, Text);
        assert_eq!(out[0].payload, b"Hello, World");
        assert_eq!(st.opcode, 0, "state reset after completion");
        assert!(st.buf.is_empty());
    }

    #[test]
    fn three_fragment_message_reassembles() {
        let mut st = WsReassembly::default();
        let frames = [
            frame(Binary, false, b"AA"),
            frame(Continuation, false, b"BB"),
            frame(Continuation, true, b"CC"),
        ];
        let out = reassemble_messages(&mut st, &frames, CAP).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, b"AABBCC");
        assert_eq!(out[0].opcode, Binary);
    }

    #[test]
    fn interleaved_control_frame_does_not_break_reassembly() {
        let mut st = WsReassembly::default();
        let frames = [
            frame(Binary, false, b"AB"),
            frame(Ping, true, b"ping"), // control between fragments (RFC 6455 §5.4)
            frame(Continuation, true, b"CD"),
        ];
        let out = reassemble_messages(&mut st, &frames, CAP).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, b"ABCD");
    }

    #[test]
    fn orphan_continuation_is_rejected() {
        // An orphan Continuation (no message in progress) is an RFC 6455 violation
        // and must be denied, not silently dropped + forwarded uninspected.
        let mut st = WsReassembly::default();
        let out = reassemble_messages(&mut st, &[frame(Continuation, true, b"orphan")], CAP);
        assert!(out.is_err());
    }

    #[test]
    fn oversized_reassembly_is_capped_to_trigger_deny() {
        // With a small cap, a reassembled message that exceeds it is truncated to
        // exactly the cap (one byte over the authz limit), so the dispatch-time
        // size guard denies it and memory stays bounded.
        let cap = 8usize;
        let mut st = WsReassembly::default();
        let big = vec![b'x'; 16];
        let frames = [frame(Binary, false, &big), frame(Continuation, true, &big)];
        let out = reassemble_messages(&mut st, &frames, cap).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.len(), cap);
    }
}

#[cfg(test)]
mod ws_subrequest_tests {
    //! WAF-faithfulness snapshot test for the WebSocket authz subrequest.
    //!
    //! Locks the HTTP/1.1 header set sent to the WAF for each WS frame. NOTE: the
    //! WS path deliberately forwards NO original client headers — only the frame
    //! payload + metadata. This is a known WAF blind spot for post-upgrade frames
    //! (see the WAF inspection contract); this test exists so that property is
    //! explicit and cannot change silently.

    use crate::types::GrpcAuthzFilter;

    #[test]
    fn websocket_frame_subrequest_is_metadata_only() {
        let mut f = GrpcAuthzFilter::test_default();
        // Only :authority is read from the original client headers.
        f.request_headers = vec![
            (":authority".to_string(), "ws.example.com".to_string()),
            ("user-agent".to_string(), "Mozilla/5.0".to_string()),
            ("cookie".to_string(), "session=abc".to_string()),
        ];

        f.cached_http_path = Some("/ws/chat".to_string());
        // W2 path: build the per-direction template once, then patch the two
        // opcode-derived slots for a text frame — exactly what dispatch does.
        f.patch_ws_frame_headers(true, "text/plain; charset=utf-8", "text");

        let produced: Vec<(String, String)> = f.ws_authz_headers_request.clone().unwrap();
        let expected: Vec<(String, String)> = vec![
            (":method", "POST"),
            (":path", "/ws/chat"),
            (":authority", "ws.example.com"), // client's original authority
            ("content-type", "text/plain; charset=utf-8"), // from opcode
            ("accept", "*/*"),
            ("x-authz-direction", "request"),
            ("x-authz-traffic-type", "websocket"),
            ("x-websocket-opcode", "text"),
            ("x-waf-inspection", "true"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

        // No user-agent / cookie forwarded — metadata-only by design.
        assert_eq!(produced, expected);
    }
}
