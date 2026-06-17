//! Common authorization handlers for gRPC messages
//!
//! This module provides the core authorization logic used by all gRPC method types.
//! The authorization flow is identical regardless of streaming type:
//!
//! # Authorization Flow
//!
//! ## Request Authorization
//! 1. Get or cache message descriptor from protobuf pool
//! 2. Decode protobuf bytes into DynamicMessage
//! 3. Call authorization service (single or parallel mode)
//! 4. Wait for authorization response
//! 5. Resume or deny request based on decision
//!
//! ## Response Authorization (Parallel Mode)
//! 1. Get or cache message descriptor
//! 2. Decode protobuf bytes
//! 3. Dispatch authorization call in parallel (leverages HTTP/2 multiplexing)
//! 4. Track pending authorization with ResponseAuthzContext
//! 5. Resume stream when all authorizations complete
//!
//! # Method Types
//!
//! All method types use these common handlers:
//! - **Unary**: Single request/response
//! - **Server Streaming**: Single request, multiple responses
//! - **Client Streaming**: Multiple requests, single response
//! - **Bidirectional Streaming**: Multiple requests, multiple responses
//!
//! Method type dispatch happens in context.rs based on detected GrpcMethodType.
//!
//! # Performance
//!
//! - **Descriptor caching**: MessageDescriptors wrapped in Arc to avoid cloning
//! - **Parallel authorization**: Up to MAX_PARALLEL_AUTHZ (50) concurrent authz calls
//! - **Buffer reuse**: json_buffer reused across messages (the JSON is dispatched
//!   directly to the WAF; P5 removed the separate authz_request_buffer copy)
//!
//! # Error Handling
//!
//! All errors respect fail-open/fail-closed configuration:
//! - **Fail-open**: Logs warning and allows traffic (resilience priority)
//! - **Fail-closed**: Logs error and denies traffic (security priority)

use crate::authz::DenyReason;
use crate::constants::LOG_SAMPLE_EVERY;
use crate::types::GrpcAuthzFilter;
use crate::{error_sampled, warn_sampled};
use log::debug;
use prost_reflect::{DynamicMessage, MessageDescriptor};
use proxy_wasm::types::*;
use std::sync::Arc;

impl GrpcAuthzFilter {
    // Common utility: Get or cache request message descriptor
    // Returns Arc to avoid cloning MessageDescriptor on cache hits
    pub fn get_or_cache_request_descriptor(
        &mut self,
        msg_type: &str,
    ) -> Option<Arc<MessageDescriptor>> {
        if let Some(cached) = &self.cached_request_descriptor {
            return Some(cached.clone());
        }

        if let Some(pool) = &self.descriptor_pool {
            if let Some(desc) = pool.get_message_by_name(msg_type) {
                let arc_desc = Arc::new(desc);
                self.cached_request_descriptor = Some(arc_desc.clone());
                return Some(arc_desc);
            }
        }

        None
    }

    // Common utility: Get or cache response message descriptor
    // Returns Arc to avoid cloning MessageDescriptor on cache hits
    pub fn get_or_cache_response_descriptor(
        &mut self,
        msg_type: &str,
    ) -> Option<Arc<MessageDescriptor>> {
        if let Some(cached) = &self.cached_response_descriptor {
            return Some(cached.clone());
        }

        if let Some(pool) = &self.descriptor_pool {
            if let Some(desc) = pool.get_message_by_name(msg_type) {
                let arc_desc = Arc::new(desc);
                self.cached_response_descriptor = Some(arc_desc.clone());
                return Some(arc_desc);
            }
        }

        None
    }

    /// The negotiated per-message compression codec for this direction, from the
    /// `grpc-encoding` header (`gzip` / `deflate` / `identity`), or `None`.
    fn grpc_encoding(&self, is_response: bool) -> Option<&str> {
        let headers = if is_response {
            &self.response_headers
        } else {
            &self.request_headers
        };
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("grpc-encoding"))
            .map(|(_, v)| v.as_str())
    }

    /// The bytes the backend will actually decode for a frame: the raw payload,
    /// or — when the frame's compression flag is set — the decompressed payload
    /// (per the direction's `grpc-encoding`). The original, possibly-compressed
    /// bytes are forwarded to the backend untouched; this is inspection-only.
    /// `Err(reason)` means the frame could not be made inspectable (unknown
    /// codec, corrupt, or over the size cap) and the caller must deny it — a WAF
    /// neither forwards a message it could not read nor lets one DoS it. The
    /// `DenyReason` distinguishes an unsupported codec (surfaces real demand) from
    /// a decompression failure, for the metric breakdown and client message.
    fn inspectable_bytes<'a>(
        &self,
        payload: &'a [u8],
        compressed: bool,
        is_response: bool,
    ) -> Result<std::borrow::Cow<'a, [u8]>, DenyReason> {
        if !compressed {
            return Ok(std::borrow::Cow::Borrowed(payload));
        }
        let encoding = self.grpc_encoding(is_response);
        let out = crate::utils::decompress(payload, encoding, crate::constants::MAX_BODY_SIZE);
        match &out {
            Ok(plain) => debug!(
                "[grpc_authz_filter] decompressed {} frame: {} -> {} bytes (encoding={:?})",
                if is_response { "response" } else { "request" },
                payload.len(),
                plain.len(),
                encoding,
            ),
            Err(reason) => debug!(
                "[grpc_authz_filter] decompress failed ({}): {} bytes, encoding={:?}",
                reason,
                payload.len(),
                encoding,
            ),
        }
        match out {
            Ok(plain) => Ok(std::borrow::Cow::Owned(plain)),
            // Unsupported codec vs a real decompression failure — different metric
            // buckets and different client messages.
            Err(why) if why == crate::utils::ERR_UNSUPPORTED_ENCODING => {
                Err(DenyReason::UnknownCodec(encoding.unwrap_or("").to_string()))
            }
            Err(why) => Err(DenyReason::DecompressFailed(why)),
        }
    }

    // Common utility: Decode and authorize request message (unary single-call).
    // `compressed` is the frame's gRPC compression flag.
    pub fn decode_and_authorize_request(&mut self, payload: &[u8], compressed: bool) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }
        let transcode_start_us = self.get_current_time_micros();
        let bytes = match self.inspectable_bytes(payload, compressed, false) {
            Ok(b) => b,
            Err(reason) => return self.deny_uninspectable(reason, false),
        };
        if let Some(msg_type) = &self.request_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_request_descriptor(msg_type) {
                match DynamicMessage::decode(message_descriptor.as_ref().clone(), bytes.as_ref()) {
                    Ok(dynamic_msg) => return self.call_authz(&dynamic_msg, transcode_start_us),
                    Err(e) => {
                        debug!("[grpc_authz_filter] Failed to decode request: {}", e);
                        return self.deny_uninspectable(DenyReason::DecodeFailed, false);
                    }
                }
            }
        }
        // No resolvable request message type/descriptor → body cannot be inspected.
        self.deny_uninspectable(DenyReason::DescriptorUnavailable, false)
    }

    /// Fallback request authorization used when the gRPC method type did not
    /// resolve from the descriptor (no route match). Decodes with the configured
    /// request message type if one is available, otherwise passes through. This is
    /// defensive: a normally-resolved gRPC request always has a method type, so
    /// this path is rarely taken.
    pub fn authorize_unknown_method_request(&mut self, payload: &[u8], compressed: bool) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }
        let transcode_start_us = self.get_current_time_micros();
        let bytes = match self.inspectable_bytes(payload, compressed, false) {
            Ok(b) => b,
            // Defensive pass-through path (no resolved method); mirror its
            // existing "decode failed → Continue" behavior.
            Err(_) => return Action::Continue,
        };
        if let (Some(pool), Some(msg_type)) = (&self.descriptor_pool, &self.request_message_type) {
            if let Some(descriptor) = pool.get_message_by_name(msg_type) {
                if let Ok(dynamic_msg) = DynamicMessage::decode(descriptor, bytes.as_ref()) {
                    return self.call_authz(&dynamic_msg, transcode_start_us);
                }
            }
        }
        Action::Continue
    }
}

// ========================================================================
// NEW: Parallel Authorization Handlers
// ========================================================================

impl GrpcAuthzFilter {
    /// Decode and authorize request message in parallel mode
    ///
    /// Unlike the legacy single-call handler, this dispatches authorization
    /// without immediately pausing, allowing multiple authz calls to be sent
    /// over HTTP/2 multiplexed streams before waiting for responses.
    ///
    /// # Parameters
    /// - `message_bytes`: The protobuf message bytes to authorize
    /// - `buffer_offset`: Position in request buffer (for debugging)
    ///
    /// # Returns
    /// - `Action::Pause` if authorization was dispatched
    /// - `Action::Continue` if authorization is disabled or failed to dispatch
    pub fn decode_and_authorize_request_parallel(
        &mut self,
        frame: crate::utils::GrpcFrame,
    ) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }
        let transcode_start_us = self.get_current_time_micros();
        let bytes = match self.inspectable_bytes(&frame.payload, frame.compressed, false) {
            Ok(b) => b,
            Err(reason) => return self.deny_uninspectable(reason, false),
        };
        if let Some(msg_type) = &self.request_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_request_descriptor(msg_type) {
                match prost_reflect::DynamicMessage::decode(
                    message_descriptor.as_ref().clone(),
                    bytes.as_ref(),
                ) {
                    Ok(dynamic_msg) => {
                        debug!(
                            "[grpc_authz_filter] Decoded request msg #{}, dispatching parallel authz",
                            self.message_count
                        );
                        return self
                            .authorize_request_message_parallel(&dynamic_msg, transcode_start_us);
                    }
                    Err(e) => {
                        debug!(
                            "[grpc_authz_filter] Failed to decode request msg #{}: {}",
                            self.message_count, e
                        );
                        return self.deny_uninspectable(DenyReason::DecodeFailed, false);
                    }
                }
            }
        }
        // No resolvable request message type/descriptor → body cannot be inspected.
        self.deny_uninspectable(DenyReason::DescriptorUnavailable, false)
    }

    /// Authorize streaming request message in parallel mode
    ///
    /// This dispatches authorization to the external service over HTTP/2 without
    /// immediately pausing, enabling multiple messages to be authorized concurrently.
    ///
    /// # Flow
    /// 1. Convert protobuf message to JSON
    /// 2. Dispatch HTTP/2 call to authorization service
    /// 3. Track call_id in pending_request_authz HashMap
    /// 4. Return Action::Pause to indicate authz is pending
    /// 5. When callback arrives, handle_authz_response_parallel processes it
    ///
    /// # Parameters
    /// - `message`: The decoded protobuf request message
    ///
    /// # Returns
    /// - `Action::Pause` if authorization was dispatched
    /// - `Action::Continue` if authorization is disabled or dispatch failed
    fn authorize_request_message_parallel(
        &mut self,
        message: &prost_reflect::DynamicMessage,
        transcode_start_us: u64,
    ) -> Action {
        use crate::types::AuthzContext;
        use crate::utils::dynamic_message_to_json_string;

        // Phase 2 optimization: Reuse json_buffer for message conversion
        dynamic_message_to_json_string(message, &mut self.json_buffer);
        // WASM-introduced transcode latency (decompress+decode+serialize), timed
        // from before decode in the caller to here — before the authz dispatch.
        let (now_us, now_ms) = self.get_current_time_us_ms();
        crate::metrics::transcode_grpc_us(now_us - transcode_start_us);

        let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

        debug!(
            "[grpc_authz_filter] Dispatching parallel authz for request msg #{}: {}",
            self.message_count, service_method
        );

        let current_message_index = self.message_count;

        // Move the JSON out to satisfy the borrow checker, then restore it (see
        // call_authz). dispatch copies the body, so no per-message heap copy.
        let json = std::mem::take(&mut self.json_buffer);
        let dispatch_result = self.dispatch_authz_call_parallel(json.as_bytes(), "request", true);
        self.json_buffer = json;

        // Dispatch authorization call
        match dispatch_result {
            Ok(call_id) => {
                // Track this pending authorization with unified context (KISS)
                // Single HashMap insert replaces complex multi-field tracking
                let ctx = AuthzContext::GrpcRequest {
                    message_index: current_message_index,
                    dispatch_time_ms: now_ms,
                };

                self.track_authz_call(call_id, ctx);

                // `pending` is an O(n) scan; inlining it as a `debug!` arg keeps it lazy —
                // the log macro skips arg evaluation entirely when debug is disabled.
                debug!(
                    "[grpc_authz_filter] Parallel authz dispatched for request msg #{} (call_id: {}, pending: {})",
                    current_message_index,
                    call_id,
                    self.pending_authz
                        .values()
                        .filter(|c| matches!(c, AuthzContext::GrpcRequest { .. }))
                        .count()
                );

                Action::Pause
            }
            Err(e) => {
                crate::metrics::dispatch_failed();
                // Fallback based on fail_open
                if self.fail_open {
                    warn_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch parallel authz for request msg #{}: {:?}. Allowing (fail-open)",
                        current_message_index, e
                    );
                    Action::Continue
                } else {
                    error_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch parallel authz for request msg #{}: {:?}. Denying (fail-closed)",
                        current_message_index, e
                    );
                    self.send_authz_unavailable("Service unavailable: authz dispatch failed");
                    Action::Pause
                }
            }
        }
    }

    /// Decode and authorize response message in parallel mode
    ///
    /// Unlike the legacy single-call handler, this dispatches authorization
    /// without immediately pausing, allowing multiple authz calls to be sent
    /// over HTTP/2 multiplexed streams before waiting for responses.
    ///
    /// # Parameters
    /// - `message_bytes`: The protobuf message bytes to authorize
    /// - `buffer_offset`: Position in response buffer (for debugging)
    ///
    /// # Returns
    /// - `Action::Pause` if authorization was dispatched
    /// - `Action::Continue` if authorization is disabled or failed to dispatch
    pub fn decode_and_authorize_response_parallel(
        &mut self,
        frame: crate::utils::GrpcFrame,
    ) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }

        debug!(
            "[grpc_authz_filter] decode_and_authorize_response_parallel: msg #{}, bytes len={}",
            self.message_count,
            frame.payload.len()
        );

        let transcode_start_us = self.get_current_time_micros();
        let bytes = match self.inspectable_bytes(&frame.payload, frame.compressed, true) {
            Ok(b) => b,
            Err(reason) => return self.deny_uninspectable(reason, true),
        };
        if let Some(msg_type) = &self.response_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_response_descriptor(msg_type) {
                match prost_reflect::DynamicMessage::decode(
                    message_descriptor.as_ref().clone(),
                    bytes.as_ref(),
                ) {
                    Ok(dynamic_msg) => {
                        debug!(
                            "[grpc_authz_filter] Decoded response msg #{}, dispatching parallel authz",
                            self.message_count
                        );
                        // Dispatch parallel authorization
                        return self
                            .authorize_response_message_parallel(&dynamic_msg, transcode_start_us);
                    }
                    Err(e) => {
                        debug!(
                            "[grpc_authz_filter] Failed to decode response msg #{}: {}",
                            self.message_count, e
                        );
                        return self.deny_uninspectable(DenyReason::DecodeFailed, true);
                    }
                }
            }
        }
        // No resolvable response message type/descriptor → body cannot be inspected.
        self.deny_uninspectable(DenyReason::DescriptorUnavailable, true)
    }

    /// Authorize streaming response message in parallel mode
    ///
    /// This dispatches authorization to the external service over HTTP/2 without
    /// immediately pausing, enabling multiple messages to be authorized concurrently.
    ///
    /// # Flow
    /// 1. Convert protobuf message to JSON
    /// 2. Dispatch HTTP/2 call to authorization service
    /// 3. Track call_id in pending_response_authz HashMap
    /// 4. Return Action::Pause to indicate authz is pending
    /// 5. When callback arrives, handle_authz_response_parallel processes it
    ///
    /// # Parameters
    /// - `message`: The decoded protobuf response message
    ///
    /// # Returns
    /// - `Action::Pause` if authorization was dispatched
    /// - `Action::Continue` if authorization is disabled or dispatch failed
    fn authorize_response_message_parallel(
        &mut self,
        message: &prost_reflect::DynamicMessage,
        transcode_start_us: u64,
    ) -> Action {
        use crate::types::AuthzContext;
        use crate::utils::{dynamic_message_to_json_string, mask_json_for_logging};

        // Phase 2 optimization: Reuse json_buffer for message conversion
        dynamic_message_to_json_string(message, &mut self.json_buffer);
        // WASM-introduced transcode latency (decompress+decode+serialize), timed
        // from before decode in the caller to here — before the authz dispatch.
        let (now_us, now_ms) = self.get_current_time_us_ms();
        crate::metrics::transcode_grpc_us(now_us - transcode_start_us);

        // PII Protection: Mask sensitive data in debug logs
        debug!(
            "[grpc_authz_filter] Response msg #{} JSON (masked): {}",
            self.message_count,
            mask_json_for_logging(&self.json_buffer)
        );

        let service_method = self.cached_service_method.as_deref().unwrap_or("unknown");

        debug!(
            "[grpc_authz_filter] Dispatching parallel authz for response msg #{}: {}",
            self.message_count, service_method
        );

        let current_message_index = self.message_count;

        // Move the JSON out to satisfy the borrow checker, then restore it (see
        // call_authz). dispatch copies the body, so no per-message heap copy.
        let json = std::mem::take(&mut self.json_buffer);
        // Dispatch authorization call (validate_size=true so response messages are
        // size-capped like requests — a message too large to authorize is denied,
        // not silently forwarded).
        let dispatch_result = self.dispatch_authz_call_parallel(json.as_bytes(), "response", true);
        self.json_buffer = json;

        match dispatch_result {
            Ok(call_id) => {
                // Track this pending authorization with unified context
                let ctx = AuthzContext::GrpcResponse {
                    message_index: current_message_index,
                    dispatch_time_ms: now_ms,
                };

                self.track_authz_call(call_id, ctx);

                // `pending` is an O(n) scan; inlining it as a `debug!` arg keeps it lazy —
                // the log macro skips arg evaluation entirely when debug is disabled.
                debug!(
                    "[grpc_authz_filter] Parallel authz dispatched for msg #{} (call_id: {}, pending: {})",
                    current_message_index,
                    call_id,
                    self.pending_authz
                        .values()
                        .filter(|c| matches!(c, AuthzContext::GrpcResponse { .. }))
                        .count()
                );

                Action::Pause
            }
            Err(e) => {
                crate::metrics::dispatch_failed();
                // Fallback based on fail_open
                if self.fail_open {
                    warn_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch parallel authz for msg #{}: {:?}. Allowing (fail-open)",
                        current_message_index, e
                    );
                    Action::Continue
                } else {
                    error_sampled!(
                        LOG_SAMPLE_EVERY,
                        "[grpc_authz_filter] Failed to dispatch parallel authz for msg #{}: {:?}. Denying (fail-closed)",
                        current_message_index, e
                    );
                    self.send_authz_unavailable("Service unavailable: authz dispatch failed");
                    Action::Pause
                }
            }
        }
    }

    /// Internal helper to dispatch authorization HTTP call in parallel mode.
    ///
    /// Thin wrapper over the shared `dispatch_authz_core` (which builds the exact
    /// same HTTP/1.1 authz subrequest as the synchronous path). Returns
    /// `Result<u32, Status>` with the call_id so the caller can track multiple
    /// pending calls; the typed core failure is mapped back to the same `Status`
    /// values the parallel callers already handle.
    ///
    /// # Returns
    /// - `Ok(call_id)` if dispatch succeeded
    /// - `Err(status)` if dispatch failed
    fn dispatch_authz_call_parallel(
        &mut self,
        body_bytes: &[u8],
        direction: &str,
        validate_size: bool,
    ) -> Result<u32, proxy_wasm::types::Status> {
        use crate::authz::AuthzDispatchError;
        use proxy_wasm::types::Status;

        self.dispatch_authz_core(body_bytes, direction, validate_size)
            .map_err(|e| match e {
                AuthzDispatchError::Disabled => Status::InternalFailure,
                AuthzDispatchError::TooLarge => Status::BadArgument,
                AuthzDispatchError::Dispatch(s) => s,
            })
    }
}

#[cfg(test)]
mod inspectable_tests {
    //! `inspectable_bytes` is host-free (reads stored headers + pure decompress),
    //! so it locks the gzip-inspection wiring and the `DenyReason` classification
    //! that the metric breakdown and actionable client message depend on. The
    //! end-to-end "inspected exactly once" guarantee is covered in the harness
    //! (the streaming paths need the Envoy buffer host calls, which the host test
    //! target cannot link).
    use crate::authz::DenyReason;
    use crate::types::GrpcAuthzFilter;

    fn gzip(data: &[u8]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn with_request_encoding(enc: Option<&str>) -> GrpcAuthzFilter {
        let mut f = GrpcAuthzFilter::test_default();
        if let Some(e) = enc {
            f.request_headers
                .push(("grpc-encoding".to_string(), e.to_string()));
        }
        f
    }

    #[test]
    fn uncompressed_frame_borrows_payload_unchanged() {
        let f = GrpcAuthzFilter::test_default();
        let payload = b"raw protobuf bytes";
        let got = f
            .inspectable_bytes(payload, false, false)
            .expect("identity");
        assert_eq!(got.as_ref(), payload);
        assert!(matches!(got, std::borrow::Cow::Borrowed(_)), "no copy");
    }

    #[test]
    fn gzip_frame_is_inflated_for_inspection() {
        let original = b"the quick brown protobuf jumps over the lazy WAF".repeat(32);
        let compressed = gzip(&original);
        let f = with_request_encoding(Some("gzip"));
        let got = f
            .inspectable_bytes(&compressed, true, false)
            .expect("gzip inflates");
        assert_eq!(got.as_ref(), original.as_slice());
    }

    #[test]
    fn unknown_codec_classifies_with_the_offending_value() {
        // A client using an unsupported codec must produce UnknownCodec carrying
        // the encoding (drives the metric bucket + actionable client message).
        let f = with_request_encoding(Some("snappy"));
        let err = f.inspectable_bytes(b"\x00\x01\x02\x03", true, false).err();
        assert!(
            matches!(&err, Some(DenyReason::UnknownCodec(enc)) if enc == "snappy"),
            "got {err:?}"
        );
    }

    #[test]
    fn corrupt_gzip_classifies_as_decompress_failed() {
        let f = with_request_encoding(Some("gzip"));
        assert!(matches!(
            f.inspectable_bytes(b"not a gzip stream", true, false),
            Err(DenyReason::DecompressFailed(_))
        ));
    }
}
