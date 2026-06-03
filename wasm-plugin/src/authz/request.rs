//! Request authorization functions
//!
//! This module handles authorization for incoming gRPC requests:
//! - Authorization with message body (call_authz)
//! - Authorization with headers only (call_authz_no_message)
//!
//! Both functions are non-blocking and use fail-open/fail-closed modes.

use crate::types::GrpcAuthzFilter;
use crate::utils::dynamic_message_to_json_string;
use prost_reflect::DynamicMessage;
use proxy_wasm::types::*;

impl GrpcAuthzFilter {
    /// Call authorization service with message body (for requests)
    ///
    /// This function authorizes incoming gRPC requests that have a message body.
    /// It converts the protobuf message to JSON and sends it to the authorization
    /// service along with request headers.
    ///
    /// # Flow
    ///
    /// 1. Convert protobuf message to JSON
    /// 2. Validate JSON format
    /// 3. Check request size (DOS protection)
    /// 4. Build authorization headers (with HTTP annotation if available)
    /// 5. Dispatch HTTP call to authorization service
    /// 6. Pause request until authorization decision received
    ///
    /// # Parameters
    ///
    /// - `message`: The decoded protobuf request message
    ///
    /// # Returns
    ///
    /// - `Action::Pause` if authorization check is pending
    /// - `Action::Continue` if authorization is disabled or fails open
    ///
    /// # Phase 2 Optimization
    ///
    /// Uses buffer reuse (`json_buffer`, `authz_request_buffer`) to minimize allocations
    pub fn call_authz(&mut self, message: &DynamicMessage) -> Action {
        // Phase 2 optimization: Reuse json_buffer for message conversion
        dynamic_message_to_json_string(message, &mut self.json_buffer);

        // Copy to avoid borrow checker issues (json_buffer may be reused in dispatch_authz_call)
        let json_bytes = self.json_buffer.as_bytes().to_vec();

        // Use the internal helper: validate size, request direction, not response authz
        self.dispatch_authz_call(&json_bytes, "request", false, true)
    }

    /// Call authorization service with headers only (no message body)
    ///
    /// This function authorizes incoming gRPC requests that don't have a message body
    /// yet (or where the body is not needed for authorization). It sends only the
    /// request headers to the authorization service.
    ///
    /// # Use Cases
    ///
    /// - Empty request bodies (malformed or incomplete)
    /// - Header-based authorization policies
    /// - Streaming requests where we need to authorize before reading messages
    ///
    /// # Flow
    ///
    /// 1. Prepare empty JSON object as body
    /// 2. Build authorization headers (with HTTP annotation if available)
    /// 3. Dispatch HTTP call to authorization service
    /// 4. Pause request until authorization decision received
    ///
    /// # Returns
    ///
    /// - `Action::Pause` if authorization check is pending
    /// - `Action::Continue` if authorization is disabled or fails open
    ///
    /// # Phase 2 Optimization
    ///
    /// Uses buffer reuse (`authz_request_buffer`) to minimize allocations
    pub fn call_authz_no_message(&mut self) -> Action {
        // Use the internal helper: no size validation, request direction, not response authz
        // Empty JSON object for header-only authorization
        self.dispatch_authz_call(b"{}", "request", false, false)
    }
}
