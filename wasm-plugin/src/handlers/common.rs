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

use crate::types::GrpcAuthzFilter;
use log::{debug, error, warn};
use prost_reflect::{DynamicMessage, MessageDescriptor};
use proxy_wasm::traits::HttpContext;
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

    // Common utility: Decode and authorize request message
    // Used by all gRPC method types for request authorization
    pub fn decode_and_authorize_request(&mut self, message_bytes: &[u8]) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }
        if let Some(msg_type) = &self.request_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_request_descriptor(msg_type) {
                match DynamicMessage::decode(message_descriptor.as_ref().clone(), message_bytes) {
                    Ok(dynamic_msg) => return self.call_authz(&dynamic_msg),
                    Err(e) => {
                        debug!("[grpc_authz_filter] Failed to decode request: {}", e);
                        return self.deny_uninspectable("request decode failed");
                    }
                }
            }
        }
        // No resolvable request message type/descriptor → body cannot be inspected.
        self.deny_uninspectable("request message type/descriptor unavailable")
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
        message_bytes: &[u8],
        buffer_offset: usize,
    ) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }
        if let Some(msg_type) = &self.request_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_request_descriptor(msg_type) {
                match prost_reflect::DynamicMessage::decode(
                    message_descriptor.as_ref().clone(),
                    message_bytes,
                ) {
                    Ok(dynamic_msg) => {
                        debug!(
                            "[grpc_authz_filter] Decoded request msg #{}, dispatching parallel authz (buffer_offset: {})",
                            self.message_count, buffer_offset
                        );
                        return self.authorize_request_message_parallel(&dynamic_msg);
                    }
                    Err(e) => {
                        debug!(
                            "[grpc_authz_filter] Failed to decode request msg #{}: {}",
                            self.message_count, e
                        );
                        return self.deny_uninspectable("request decode failed");
                    }
                }
            }
        }
        // No resolvable request message type/descriptor → body cannot be inspected.
        self.deny_uninspectable("request message type/descriptor unavailable")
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
    ) -> Action {
        use crate::types::AuthzContext;
        use crate::utils::dynamic_message_to_json_string;

        // Phase 2 optimization: Reuse json_buffer for message conversion
        dynamic_message_to_json_string(message, &mut self.json_buffer);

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
                    dispatch_time_ms: self.get_current_time_millis(),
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
                error!(
                    "[grpc_authz_filter] Failed to dispatch parallel authz for request msg #{}: {:?}",
                    current_message_index, e
                );

                // Fallback based on fail_open
                if self.fail_open {
                    warn!(
                        "[grpc_authz_filter] Allowing request msg #{} due to dispatch failure (fail-open)",
                        current_message_index
                    );
                    Action::Continue
                } else {
                    error!(
                        "[grpc_authz_filter] Denying request msg #{} due to dispatch failure (fail-closed)",
                        current_message_index
                    );
                    self.send_http_response(
                        403,
                        vec![
                            ("grpc-status", "14"),
                            ("grpc-message", "Service unavailable: authz dispatch failed"),
                        ],
                        Some(b"Service unavailable: authz dispatch failed\n"),
                    );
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
        message_bytes: &[u8],
        buffer_offset: usize,
    ) -> Action {
        if !self.authz_enabled {
            return Action::Continue;
        }

        debug!(
            "[grpc_authz_filter] decode_and_authorize_response_parallel: msg #{}, bytes len={}, buffer_offset={}",
            self.message_count, message_bytes.len(), buffer_offset
        );

        if let Some(msg_type) = &self.response_message_type.clone() {
            if let Some(message_descriptor) = self.get_or_cache_response_descriptor(msg_type) {
                match prost_reflect::DynamicMessage::decode(
                    message_descriptor.as_ref().clone(),
                    message_bytes,
                ) {
                    Ok(dynamic_msg) => {
                        debug!(
                            "[grpc_authz_filter] Decoded response msg #{}, dispatching parallel authz",
                            self.message_count
                        );
                        // Dispatch parallel authorization
                        return self.authorize_response_message_parallel(&dynamic_msg);
                    }
                    Err(e) => {
                        debug!(
                            "[grpc_authz_filter] Failed to decode response msg #{}: {}",
                            self.message_count, e
                        );
                        return self.deny_uninspectable("response decode failed");
                    }
                }
            }
        }
        // No resolvable response message type/descriptor → body cannot be inspected.
        self.deny_uninspectable("response message type/descriptor unavailable")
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
    ) -> Action {
        use crate::types::AuthzContext;
        use crate::utils::{dynamic_message_to_json_string, mask_json_for_logging};

        // Phase 2 optimization: Reuse json_buffer for message conversion
        dynamic_message_to_json_string(message, &mut self.json_buffer);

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
                    dispatch_time_ms: self.get_current_time_millis(),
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
                error!(
                    "[grpc_authz_filter] Failed to dispatch parallel authz for msg #{}: {:?}",
                    current_message_index, e
                );

                // Fallback based on fail_open
                if self.fail_open {
                    warn!(
                        "[grpc_authz_filter] Allowing msg #{} due to dispatch failure (fail-open)",
                        current_message_index
                    );
                    Action::Continue
                } else {
                    error!(
                        "[grpc_authz_filter] Denying msg #{} due to dispatch failure (fail-closed)",
                        current_message_index
                    );
                    self.send_http_response(
                        200,
                        vec![
                            ("content-type", "application/grpc"),
                            ("grpc-status", "14"),
                            ("grpc-message", "Service unavailable: authz dispatch failed"),
                        ],
                        None,
                    );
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
