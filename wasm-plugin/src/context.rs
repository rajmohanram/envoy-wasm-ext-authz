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

use crate::constants::{GRPC_MIN_FRAME_SIZE, LOG_SAMPLE_EVERY, MAX_BODY_SIZE};
use crate::types::{AuthzContext, GrpcAuthzFilter, GrpcMethodType};
use crate::utils::{
    auto_detect_message_types, extract_http_annotation_from_path, extract_service_method,
    is_grpc_traffic,
};
use crate::{error_sampled, warn_sampled};
use log::{debug, error, warn};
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
            // Every tracked call holds one unit of the VM-wide in-flight budget.
            crate::budget::release(1);
            let latency_ms = self.get_current_time_millis() - ctx.dispatch_time_ms();
            // Every authz callback (gRPC/REST/WS, request/response) flows through
            // here, so this records the per-message authz round-trip latency once.
            crate::metrics::latency_ms(latency_ms);

            match ctx.batch_kind() {
                // Batch authz (gRPC streaming message OR WebSocket frame, either
                // direction). One code path replaces the four near-identical arms:
                // dispatch to the transport's handler, then resume the direction's
                // stream once that direction's batch has fully drained.
                Some(kind) => {
                    let index = ctx.batch_index();
                    let ws = if kind.websocket { "[WebSocket] " } else { "" };
                    let dir = if kind.is_response {
                        "response"
                    } else {
                        "request"
                    };
                    debug!(
                        "[grpc_authz_filter] {}{} #{} authz callback (latency: {}ms, call_id: {})",
                        ws, dir, index, latency_ms, token_id
                    );

                    if kind.websocket {
                        self.handle_websocket_authz_response(
                            body_size,
                            token_id,
                            kind.is_response,
                            index,
                        );
                    } else {
                        self.handle_authz_response_parallel(
                            body_size,
                            token_id,
                            kind.is_response,
                            index,
                        );
                    }

                    // Resume this direction only once every in-flight call of the
                    // same batch kind has completed (independent of the other
                    // direction's still-pending batch on a bidi stream).
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| c.batch_kind() == Some(kind));
                    if !has_pending {
                        let verdicts = *self.verdicts_mut(kind.is_response);
                        debug!(
                            "[grpc_authz_filter] {}all {} authz completed ({} allowed, {} denied)",
                            ws, dir, verdicts.allowed, verdicts.denied
                        );
                        if verdicts.denied == 0 {
                            // Resuming drains the retained buffer, so the next body
                            // callback starts a fresh epoch at offset 0 (see the
                            // streaming paths' `*_stream_consumed` tracking).
                            if kind.is_response {
                                self.response_stream_consumed = 0;
                                self.resume_http_response();
                            } else {
                                self.request_stream_consumed = 0;
                                self.resume_http_request();
                            }
                        }
                        *self.verdicts_mut(kind.is_response) = Default::default();
                    }
                }

                // Single-call authz (Unary gRPC, REST request/response).
                None => {
                    let AuthzContext::SingleCall { is_response, .. } = ctx else {
                        unreachable!("batch_kind() is None only for SingleCall")
                    };
                    debug!(
                        "[grpc_authz_filter] Single-message {} authz callback (call_id: {})",
                        if is_response { "response" } else { "request" },
                        token_id
                    );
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

    fn on_done(&mut self) -> bool {
        // Release in-flight budget held by callbacks that will never arrive:
        // when the HTTP context is torn down (client disconnect, stream reset)
        // its pending HTTP-call callbacks are dropped by the host, which would
        // otherwise leak the VM-wide budget permanently.
        if !self.pending_authz.is_empty() {
            crate::budget::release(self.pending_authz.len());
            self.pending_authz.clear();
        }
        true
    }
}

impl HttpContext for GrpcAuthzFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        // Reset request state for new HTTP request
        self.request_body.clear();
        self.request_body_offset = 0;
        self.request_stream_consumed = 0;
        // P3: invalidate the cached request-direction authz header template.
        self.authz_headers_request = None;
        // W2: invalidate the per-connection WebSocket authz header templates.
        self.ws_authz_headers_request = None;
        self.ws_authz_headers_response = None;

        // Capture all request headers for forwarding to authz service
        self.request_headers.clear();
        for (name, value) in self.get_http_request_headers() {
            self.request_headers.push((name, value));
        }

        // NOTE: authz-loop prevention is handled in Envoy routing, not here.
        // The deployment's route config exact-matches `x-waf-inspection: true`
        // and serves an immediate response, so authz subrequest traffic never
        // reaches this filter. An in-filter skip on that header would be a
        // client-spoofable authorization bypass — do not reintroduce it.

        // P8: read from the captured request_headers (no host call).
        let path = self
            .request_header(":path")
            .unwrap_or("unknown")
            .to_string();
        debug!(
            "[grpc_authz_filter] on_http_request_headers: path={}, eos={}",
            path, _end_of_stream
        );

        // Early classification: Check content-type to determine if this is gRPC traffic
        // This must happen BEFORE descriptor checks to allow non-gRPC traffic through
        let content_type = self
            .request_header("content-type")
            .unwrap_or("unknown")
            .to_string();

        // Non-gRPC traffic - authorize with RAW body forwarding
        if !is_grpc_traffic(&content_type) {
            debug!(
                "[grpc_authz_filter] NON-GRPC TRAFFIC DETECTED: path={}, content_type={}, eos={}",
                path, content_type, _end_of_stream
            );

            // WebSocket detection: Check for Upgrade header
            let is_websocket = self.request_headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket")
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
            self.send_grpc_status("14", "Service unavailable: descriptor load failed");
            return Action::Pause;
        }

        // gRPC requires :method, :path, :authority. P8: read them from the
        // already-captured request_headers instead of issuing fresh host calls.
        // (Owned/bool up front so no header borrow is held across the &mut self
        // body below.)
        let method_present = self.request_header(":method").is_some();
        let authority_present = self.request_header(":authority").is_some();
        let path = self.request_header(":path").map(|s| s.to_string());
        // Kept as nested ifs (not collapsed) to leave the large body's indentation
        // unchanged from the original — purely structural, no behavior difference.
        #[allow(clippy::collapsible_if)]
        if method_present {
            if authority_present {
                if let Some(path) = path {
                    // Already classified as gRPC traffic above
                    // Handle gRPC traffic with authorization
                    self.grpc_service_path = Some(path.clone());
                    let service_method = extract_service_method(&path);
                    // Cache service_method for reuse (Phase 1 optimization)
                    self.cached_service_method = Some(service_method.clone());

                    // P1: resolve message types / method type / HTTP annotation via
                    // the precomputed route table (single hash lookup), falling back
                    // to a direct pool scan on a miss. Replaces the two per-request
                    // O(services × methods) descriptor scans.
                    let resolved = self.resolve_grpc_route(&path);

                    // STEP 1: service/method must exist in the descriptor.
                    let service_method_exists = if let Some(r) = &resolved {
                        // Preserve configured-type override: only adopt the
                        // descriptor's types when they were not pinned in config.
                        if self.request_message_type.is_none()
                            || self.response_message_type.is_none()
                        {
                            self.request_message_type = Some(r.request_type.clone());
                            self.response_message_type = Some(r.response_type.clone());
                        }
                        self.grpc_method_type = Some(r.method_type);
                        true
                    } else {
                        false
                    };

                    // Service/method not in descriptor. In fail-closed mode the
                    // policy depends on deny_on_uninspectable: forward the stream
                    // UNINSPECTED (descriptor doesn't cover this method — let the
                    // backend decide) when false, else deny Unimplemented(12).
                    if !self.fail_open && !service_method_exists {
                        if !self.deny_on_uninspectable {
                            // Bypass the whole stream: with no resolved method the
                            // body/response handlers would otherwise treat it as
                            // non-gRPC REST and dispatch a (mis-)inspection.
                            self.grpc_forward_uninspected = true;
                            return self.forward_uninspected(
                                &crate::authz::DenyReason::DescriptorUnavailable,
                                false,
                            );
                        }
                        return self.deny_uninspected(
                            &crate::authz::DenyReason::DescriptorUnavailable,
                            "12",
                            "Not implemented: Service or method not found in descriptor",
                            false,
                        );
                    }

                    // STEP 2: HTTP annotation must exist (checked only after
                    // service/method validation passes).
                    let http_annotation_found =
                        match resolved.as_ref().and_then(|r| r.http_annotation.as_ref()) {
                            Some((http_method, http_path)) => {
                                debug!(
                                    "[grpc_authz_filter] HTTP annotation for {}: {} {}",
                                    service_method, http_method, http_path
                                );
                                self.cached_http_method = Some(http_method.clone());
                                self.cached_http_path = Some(http_path.clone());
                                true
                            }
                            None => false,
                        };

                    // Method resolved but has no google.api.http annotation (no REST
                    // mapping for the WAF). Same policy as the descriptor miss above:
                    // forward the stream uninspected under deny_on_uninspectable=false,
                    // else deny Unimplemented(12).
                    if !self.fail_open && !http_annotation_found {
                        if !self.deny_on_uninspectable {
                            // Bypass the whole stream. Unlike the descriptor miss,
                            // grpc_method_type IS set here, so the body/trailer
                            // handlers would otherwise inspect it — the
                            // grpc_forward_uninspected guards short-circuit them.
                            self.grpc_forward_uninspected = true;
                            return self.forward_uninspected(
                                &crate::authz::DenyReason::AnnotationMissing,
                                false,
                            );
                        }
                        return self.deny_uninspected(
                            &crate::authz::DenyReason::AnnotationMissing,
                            "12",
                            "Not implemented: HTTP annotation missing in descriptor",
                            false,
                        );
                    }

                    debug!(
                        "[grpc_authz_filter] {} START: {}",
                        self.grpc_method_type
                            .as_ref()
                            .map(|t| t.as_str())
                            .unwrap_or("gRPC"),
                        service_method
                    );
                }
            }
        }

        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        // Stream forwarded uninspected at the header phase (descriptor miss under
        // deny_on_uninspectable=false): never inspect its body.
        if self.grpc_forward_uninspected {
            return Action::Continue;
        }
        // Handle WebSocket frames after upgrade (frame-level authorization)
        if self.is_websocket_connection {
            // Read only genuinely-new bytes and append to the frame buffer. While
            // paused for authz, Envoy retains its buffer and re-presents it on the
            // next callback; reading from offset 0 (the old clear()+refill) would
            // re-parse and re-authorize already-inspected frames whenever a frame
            // arrives before the prior verdict lands (high-throughput WS).
            // `request_stream_consumed` is the Envoy-buffer high-water mark — reused
            // from the gRPC streaming path (a connection is either gRPC or WebSocket,
            // never both). The frame processor drains consumed bytes and keeps any
            // trailing partial frame across callbacks.
            let already = self.request_stream_consumed;
            if body_size > already {
                if let Some(new_bytes) = self.get_http_request_body(already, body_size - already) {
                    self.request_body.extend_from_slice(&new_bytes);
                }
            }
            let action = self.authorize_websocket_request_frames();
            // Paused → buffer retained, remember the high-water mark. Continue →
            // buffer drains, next epoch starts at 0. A resume after authz completes
            // also resets it to 0 (in on_http_call_response).
            self.request_stream_consumed = if matches!(action, Action::Pause) {
                body_size
            } else {
                0
            };
            return action;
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

            // Read only this callback's *genuinely new* bytes. While paused for
            // authz, Envoy retains the buffer and re-presents it (with the same
            // `[0, body_size)` content) on the next callback — typically the EOS
            // half-close — so reading from 0 would re-extract and re-authorize a
            // message we already handled. `request_stream_consumed` is the high-water
            // mark into the current buffer epoch; we read past it and update it below.
            let already = self.request_stream_consumed;
            let new_chunk = if body_size > already {
                self.get_http_request_body(already, body_size - already)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let action = self.process_streaming_request_messages(&new_chunk, end_of_stream);
            // Paused → buffer is retained, so remember how far we've consumed.
            // Continue → buffer drains and the next epoch starts at 0. (A resume
            // after authz completes also drains; that reset lives in on_http_call_response.)
            self.request_stream_consumed = if matches!(action, Action::Pause) {
                body_size
            } else {
                0
            };
            return action;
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

            // Body has at least 5 bytes (gRPC frame header + message). P5: move the
            // accumulated body out of self so the message slice can coexist with the
            // `&mut self` handler calls without a per-request copy. P6: the emptied
            // buffer is returned to `self` below so its heap allocation is reused on
            // the next request instead of being dropped.
            let mut body = std::mem::take(&mut self.request_body);

            // Honor the gRPC frame length: inspect exactly the first frame's
            // declared payload (not `body[GRPC_FRAME_HEADER_SIZE..]`), so the bytes
            // the filter inspects are the bytes the backend will decode. A frame
            // whose declared length exceeds the bytes received is truncated/malformed
            // and cannot be faithfully inspected — fail-safe (deny_uninspectable).
            let action = match crate::utils::grpc_frame_payload_range(&body, 0) {
                None => self.deny_uninspectable(crate::authz::DenyReason::FrameIncomplete, false),
                Some((payload_start, frame_end)) => {
                    let message_bytes = &body[payload_start..frame_end];
                    // Frame header byte 0 is the gRPC compression flag.
                    let compressed = body[0] != 0;
                    match &self.grpc_method_type {
                        // All known method types take the buffered single-message path.
                        Some(_) => self.decode_and_authorize_request(message_bytes, compressed),
                        // Unknown method type — defensive fallback (a resolved gRPC
                        // request always has a method type).
                        None => self.authorize_unknown_method_request(message_bytes, compressed),
                    }
                }
            };

            // Reuse the buffer allocation on the next request.
            body.clear();
            self.request_body = body;
            return action;
        }

        // Non-streaming gRPC, not yet end-of-stream: BUFFER the body
        // (StopIterationAndBuffer) so the COMPLETE message is available to inspect
        // at EOS. Returning Continue here would forward each chunk and drain Envoy's
        // buffer, so `body_size` would no longer be cumulative and a multi-chunk
        // message (e.g. a large unary request) would arrive at EOS truncated —
        // wrongly flagged FrameIncomplete. Buffering also keeps the body from
        // reaching the backend before the WAF verdict. When authz is disabled there
        // is nothing to inspect, so forward without buffering.
        if self.authz_enabled {
            Action::Pause
        } else {
            Action::Continue
        }
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        // Stream forwarded uninspected at the header phase: do not inspect the
        // response either.
        if self.grpc_forward_uninspected {
            return Action::Continue;
        }
        // Reset response state for new HTTP response
        self.response_buffer.clear();
        self.response_stream_consumed = 0;
        self.message_count = 0;
        // P3: invalidate the cached response-direction authz header template.
        self.authz_headers_response = None;

        // Capture all response headers for forwarding to authz service
        self.response_headers.clear();
        for (name, value) in self.get_http_response_headers() {
            self.response_headers.push((name, value));
        }

        // WebSocket 101 Switching Protocols response authorization
        // These responses have no body, so authorize immediately for audit trail
        let status = self
            .response_headers
            .iter()
            .find(|(name, _)| name == ":status")
            .map(|(_, value)| value.as_str())
            .unwrap_or("200");

        if status == "101" {
            debug!("[grpc_authz_filter] WebSocket 101 response detected");
            // Mark the connection as WebSocket even in request-only mode: the flag
            // is what makes on_http_request_body parse the client→server frames.
            self.is_websocket_connection = true;
            // The 101 audit authz call is a response-direction inspection; skip it
            // unless authz_direction=both.
            if self.inspect_responses {
                return self.authorize_non_grpc_response();
            }
            return Action::Continue;
        }

        // Returning Continue forwards these response headers (`:status`)
        // downstream, committing the response. From here a denial cannot emit a
        // local reply — it must reset the stream (see respond_once).
        self.response_started = true;
        Action::Continue
    }

    fn on_http_response_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        // Stream forwarded uninspected at the header phase: never inspect its
        // response body either.
        if self.grpc_forward_uninspected {
            return Action::Continue;
        }
        // Direction-aware inspection (authz_direction=request, the default): the
        // server→client direction is not decoded/parsed or forwarded to the authz
        // service — pass the response body straight through. Only authz_direction=both
        // inspects responses.
        if !self.inspect_responses {
            return Action::Continue;
        }
        debug!(
            "[grpc_authz_filter] on_http_response_body: body_size={}, eos={}",
            body_size, end_of_stream
        );

        // Handle WebSocket frames after upgrade (frame-level authorization). Reads
        // only genuinely-new bytes via `response_stream_consumed` (the Envoy-buffer
        // high-water mark) and appends to the frame buffer — see the request-side
        // note in on_http_request_body. Reading from offset 0 would re-authorize
        // already-inspected frames once the stream pauses for authz.
        if self.is_websocket_connection {
            let already = self.response_stream_consumed;
            if body_size > already {
                if let Some(new_bytes) = self.get_http_response_body(already, body_size - already) {
                    self.response_buffer.extend_from_slice(&new_bytes);
                }
            }
            let action = self.authorize_websocket_response_frames();
            self.response_stream_consumed = if matches!(action, Action::Pause) {
                body_size
            } else {
                0
            };
            return action;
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
                return self.authorize_non_grpc_response();
            }

            return Action::Continue;
        }

        // Security: Validate buffer size to prevent DOS
        if let Some(action) = self.validate_body_size(body_size, false) {
            return action;
        }

        // Unary-shaped responses (Unary AND ClientStreaming — both return exactly one
        // response message): fully BUFFER the single message body
        // (StopIterationAndBuffer) and inspect it as soon as the COMPLETE frame is
        // available — so NO response message bytes reach the client before the WAF
        // verdict (closes the multi-chunk partial-forward gap the per-frame path below
        // has). We key on frame completeness, NOT body end_of_stream: for gRPC the
        // stream ends with TRAILERS, so the response body callbacks never carry
        // end_of_stream — waiting for it would forward the message uninspected.
        // proxy-wasm can't hold the `:status` headers and still receive the body (they
        // were committed in on_http_response_headers), so a DENY here resets the stream
        // (response_started=true → respond_once). Bounded by the ~1 MiB L7 ceiling.
        // Streaming responses (server/bidi) are unbounded and keep the per-frame path.
        if matches!(
            self.grpc_method_type,
            Some(GrpcMethodType::Unary) | Some(GrpcMethodType::ClientStreaming)
        ) {
            // With StopIterationAndBuffer the whole body so far is buffered at [0, size).
            let body = self
                .get_http_response_body(0, body_size)
                .unwrap_or_default();
            return match crate::utils::grpc_frame_payload_range(&body, 0) {
                // Complete frame available → inspect now. The dispatch helper's own
                // return is advisory (it's built for the per-frame loop); the body
                // must stay BUFFERED until the verdict, so gate the action on whether a
                // response authz is in flight — Pause holds the buffer (no forward),
                // and the verdict callback resumes (allow) or resets (deny).
                Some((payload_start, frame_end)) => {
                    let frame = crate::utils::GrpcFrame {
                        compressed: body[0] != 0, // header byte 0 = compression flag
                        payload: body[payload_start..frame_end].to_vec(),
                    };
                    self.decode_and_authorize_response_parallel(frame);
                    let has_pending = self
                        .pending_authz
                        .values()
                        .any(|c| matches!(c, AuthzContext::GrpcResponse { .. }));
                    if has_pending {
                        Action::Pause
                    } else {
                        Action::Continue
                    }
                }
                // Frame not complete yet. At end_of_stream it's empty/truncated;
                // otherwise keep buffering (never forward partial bytes).
                None if end_of_stream => {
                    if body.len() < GRPC_MIN_FRAME_SIZE {
                        Action::Continue // no message (empty / trailers-only)
                    } else {
                        self.deny_uninspectable(crate::authz::DenyReason::FrameIncomplete, true)
                    }
                }
                None => Action::Pause, // keep buffering until the frame completes
            };
        }

        // Streaming responses: read only this callback's *genuinely new* bytes.
        // Like the request path, while paused for authz Envoy retains the buffer and
        // re-presents it on the next callback; reading from 0 would re-extract and
        // re-authorize an already-handled message. `response_stream_consumed` is the
        // high-water mark into the current buffer epoch. The processor appends the
        // new chunk to any retained partial frame and extracts complete frames; the
        // consumed prefix is drained inside the helper and a trailing partial frame
        // is kept so it is reassembled and inspected next chunk — never forwarded
        // uninspected. gRPC frame: [1B compression flag][4B BE length][N payload].
        let already = self.response_stream_consumed;
        let new_chunk = if body_size > already {
            self.get_http_response_body(already, body_size - already)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let max_parallel = crate::budget::effective_batch(self.max_parallel_authz);
        let frames = crate::utils::append_and_drain_frames(
            &mut self.response_buffer,
            &new_chunk,
            max_parallel,
        );
        self.message_count += frames.len();
        if frames.len() >= max_parallel && max_parallel < self.max_parallel_authz {
            // The global budget (not the per-stream cap) bounded this batch.
            crate::metrics::throttled();
        }

        // Dispatch authorization for each complete message in parallel. All known
        // method types authorize responses the same way; an unresolved method type
        // never reaches the streaming response path.
        for frame in frames {
            if self.grpc_method_type.is_some() {
                self.decode_and_authorize_response_parallel(frame);
            }
        }

        // Pause while any response authz is in flight — including authz dispatched on
        // an earlier callback (a re-presented buffer can carry no new frames yet a
        // prior verdict is still pending). Gate on the pending set, not on whether
        // this callback dispatched anything; otherwise the message forwards unverified.
        let has_pending_responses = self
            .pending_authz
            .values()
            .any(|c| matches!(c, AuthzContext::GrpcResponse { .. }));
        if has_pending_responses {
            // Paused → buffer retained, remember the high-water mark (reset to 0 when
            // the buffer drains on resume, in on_http_call_response).
            self.response_stream_consumed = body_size;
            // Inlined as a `debug!` arg so the O(n) scan is skipped when debug is off.
            debug!(
                "[grpc_authz_filter] Pausing response stream, waiting for {} parallel authz responses",
                self.pending_authz
                    .values()
                    .filter(|c| matches!(c, AuthzContext::GrpcResponse { .. }))
                    .count()
            );
            return Action::Pause;
        }

        // Not pausing → Envoy drains this buffer; the next epoch starts at 0.
        self.response_stream_consumed = 0;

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
        // Stream forwarded uninspected at the header phase: never inspect trailers.
        // (For the annotation-missing case grpc_method_type IS set, so the
        // is_none() skip below would not catch it.)
        if self.grpc_forward_uninspected {
            return Action::Continue;
        }
        // A response message is still awaiting its WAF verdict (the unary buffered
        // path, and the per-frame path, hold the body via Pause). gRPC trailers
        // arrive right after the message — returning Continue here would resume and
        // forward the held body BEFORE the verdict. Pause until the verdict callback
        // resumes (allow) or resets (deny) the stream.
        if self
            .pending_authz
            .values()
            .any(|c| matches!(c, AuthzContext::GrpcResponse { .. }))
        {
            return Action::Pause;
        }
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
                    debug!(
                        "[grpc_authz_filter] gRPC ERROR: {} - status={}, message={}",
                        service_method, grpc_status, grpc_message
                    );
                } else {
                    debug!(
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
    /// Look up a request header by name (case-insensitive) from the already-
    /// captured `request_headers` (P8). All request headers are captured up front
    /// in `on_http_request_headers`, so this avoids per-header host calls (each a
    /// VM-boundary crossing plus an allocation) for `:path` / `:method` /
    /// `:authority` / `content-type`.
    fn request_header(&self, name: &str) -> Option<&str> {
        self.request_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Resolve per-request gRPC routing data (message types, method type, HTTP
    /// annotation) for `path`.
    ///
    /// Fast path: the precomputed route table (P1) — a single hash lookup keyed
    /// by the canonical `/{service}/{method}` path. Fallback: a direct pool scan
    /// (`auto_detect_message_types` + `extract_http_annotation_from_path`), which
    /// handles the no-package path form and the window before the table is built,
    /// preserving the original resolution behavior exactly.
    fn resolve_grpc_route(&self, path: &str) -> Option<crate::types::RouteEntry> {
        if let Some(routes) = &self.routes {
            if let Some(entry) = routes.get(path) {
                return Some(entry.clone());
            }
        }
        let pool = self.descriptor_pool.as_ref()?;
        let (request_type, response_type, method_type) = auto_detect_message_types(pool, path)?;
        Some(crate::types::RouteEntry {
            request_type,
            response_type,
            method_type,
            http_annotation: extract_http_annotation_from_path(pool, path),
        })
    }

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
                self.send_grpc_status("8", "Request entity too large");
            } else {
                error!(
                    "[grpc_authz_filter] Response body too large: {} bytes (max {})",
                    body_size, MAX_BODY_SIZE
                );
                self.send_grpc_status("8", "Resource exhausted: response too large");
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
    fn process_streaming_request_messages(
        &mut self,
        new_chunk: &[u8],
        end_of_stream: bool,
    ) -> Action {
        let stream_type = match &self.grpc_method_type {
            Some(GrpcMethodType::ClientStreaming) => "Client streaming",
            Some(GrpcMethodType::BidirectionalStreaming) => "Bidirectional streaming",
            _ => "Streaming",
        };

        // Append the new chunk to any retained partial frame and extract complete
        // frames (capped at the per-stream limit, shrunk to the VM-wide in-flight
        // budget). The consumed prefix is drained inside the helper; a trailing
        // partial frame (a message split across callbacks) is kept so it is
        // reassembled and inspected next chunk — never forwarded uninspected.
        let max_parallel = crate::budget::effective_batch(self.max_parallel_authz);
        let frames =
            crate::utils::append_and_drain_frames(&mut self.request_body, new_chunk, max_parallel);
        self.message_count += frames.len();
        if frames.len() >= max_parallel && max_parallel < self.max_parallel_authz {
            // The global budget (not the per-stream cap) bounded this batch.
            crate::metrics::throttled();
        }

        // Dispatch authorization for each complete message in parallel.
        for frame in frames {
            if matches!(
                self.grpc_method_type,
                Some(GrpcMethodType::ClientStreaming | GrpcMethodType::BidirectionalStreaming)
            ) {
                self.decode_and_authorize_request_parallel(frame);
            }
        }

        // If stream ended and buffer has remaining incomplete data, handle it
        if end_of_stream && !self.request_body.is_empty() {
            debug!(
                "[grpc_authz_filter] {} ended with {} bytes remaining",
                stream_type,
                self.request_body.len()
            );
        }

        // Phase 3: pause while any request authz is in flight — including authz
        // dispatched on an *earlier* callback. A re-presented buffer (paused) can
        // arrive carrying no new frames yet the prior message's verdict is still
        // pending; returning Continue there would forward it unverified. Gate on the
        // pending set, not on whether *this* callback dispatched anything.
        let has_pending_requests = self
            .pending_authz
            .values()
            .any(|c| matches!(c, AuthzContext::GrpcRequest { .. }));
        if has_pending_requests {
            // Inlined as a `debug!` arg so the O(n) scan is skipped when debug is off.
            debug!(
                "[grpc_authz_filter] Pausing request stream, waiting for {} parallel authz responses",
                self.pending_authz
                    .values()
                    .filter(|c| matches!(c, AuthzContext::GrpcRequest { .. }))
                    .count()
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

    /// Get current time in microseconds. Used to measure the sub-millisecond
    /// WASM-introduced work (gRPC transcode, WebSocket frame decode) — a
    /// millisecond clock would round most of those to 0.
    pub fn get_current_time_micros(&self) -> u64 {
        let time = self.get_current_time();
        time.duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64
    }

    /// One wall-clock reading as (micros, millis) since epoch — a single
    /// `get_current_time` hostcall for the paths that need both the transcode
    /// metric (µs) and the dispatch timestamp (ms), instead of two (W3).
    pub fn get_current_time_us_ms(&self) -> (u64, u64) {
        let d = self
            .get_current_time()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        (d.as_micros() as u64, d.as_millis() as u64)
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

        // This path only runs for gRPC streaming messages, so the class is one of
        // the grpc_* sub-types and is stable for the whole callback — resolve once.
        let proto = self.message_proto(is_response_authz);

        // Security: Validate response size to prevent DOS
        if body_size > MAX_AUTHZ_RESPONSE_SIZE {
            if self.fail_open {
                warn_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] Authz response too large for msg #{}. Allowing (fail-open)",
                    message_index
                );
                self.verdicts_mut(is_response_authz).allowed += 1;
                crate::metrics::allowed(proto);
            } else {
                error_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] Authz response too large for msg #{}. Denying (fail-closed)",
                    message_index
                );
                self.verdicts_mut(is_response_authz).denied += 1;
                crate::metrics::denied(proto);

                // Send denial response (gRPC trailers-only, both directions).
                self.send_authz_deny("Permission denied: authz response too large");
            }
            return;
        }

        if let Some(body) = self.get_http_call_response_body(0, body_size) {
            match Self::parse_authz_verdict(&body) {
                Ok((allowed, reason)) => {
                    let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

                    if allowed {
                        debug!(
                            "[grpc_authz_filter] Msg #{} AUTHZ ALLOW: {} (call_id: {})",
                            message_index, service_method, call_id
                        );
                        self.verdicts_mut(is_response_authz).allowed += 1;
                        crate::metrics::allowed(proto);
                    } else {
                        // Same AUTHZ_DENY shape as the uninspectable path: identity +
                        // reason. `reason` here is the WAF verdict (e.g. "WAF decision: 403").
                        let id = self.grpc_identity();
                        warn!(
                            "[grpc_authz_filter] AUTHZ_DENY({}): denying gRPC message ({}) reason={}",
                            crate::authz::dir_tag(is_response_authz),
                            id,
                            reason
                        );
                        self.verdicts_mut(is_response_authz).denied += 1;
                        crate::metrics::denied(proto);

                        // Send denial response immediately (gRPC trailers-only).
                        self.send_authz_deny(&reason);
                    }
                }
                Err(e) => {
                    if self.fail_open {
                        warn_sampled!(
                            LOG_SAMPLE_EVERY,
                            "[grpc_authz_filter] Failed to parse authz response for msg #{}: {}. Allowing (fail-open)",
                            message_index, e
                        );
                        self.verdicts_mut(is_response_authz).allowed += 1;
                        crate::metrics::allowed(proto);
                    } else {
                        error_sampled!(
                            LOG_SAMPLE_EVERY,
                            "[grpc_authz_filter] Failed to parse authz response for msg #{}: {}. Denying (fail-closed)",
                            message_index, e
                        );
                        self.verdicts_mut(is_response_authz).denied += 1;
                        crate::metrics::denied(proto);
                        self.send_authz_deny("Permission denied: authz service error");
                    }
                }
            }
        } else {
            // No response body from authz service
            if self.fail_open {
                warn_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] No response from authz service for msg #{}. Allowing (fail-open)",
                    message_index
                );
                self.verdicts_mut(is_response_authz).allowed += 1;
                crate::metrics::allowed(proto);
            } else {
                error_sampled!(
                    LOG_SAMPLE_EVERY,
                    "[grpc_authz_filter] No response from authz service for msg #{}. Denying (fail-closed)",
                    message_index
                );
                self.verdicts_mut(is_response_authz).denied += 1;
                crate::metrics::denied(proto);
                self.send_authz_unavailable("Service unavailable: no authz response");
            }
        }

        // Clean up header storage after callback completes
        self.authz_header_storage.clear();
    }
}
