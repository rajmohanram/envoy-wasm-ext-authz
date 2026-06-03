//! Authorization module for gRPC request/response authorization
//!
//! This module implements external authorization for gRPC requests and responses:
//! - Builds authorization requests with HTTP headers and message payloads
//! - Calls external authorization service via HTTP
//! - Handles authorization responses with fail-open/fail-closed modes
//! - Supports both request and response message authorization
//!
//! # Module Structure
//!
//! - `common` - Shared utilities (header building, validation, internal helpers)
//! - `request` - Request authorization (call_authz, call_authz_no_message)
//! - `response` - Response authorization (authorize_response_message, handle_authz_response)
//!
//! # Authorization Flow
//!
//! ## Request Authorization (Non-blocking)
//! 1. `call_authz()` - Authorize request with message body
//! 2. `call_authz_no_message()` - Authorize request with headers only
//! 3. Authorization service returns decision
//! 4. `handle_authz_response()` - Resume or deny request
//!
//! ## Response Authorization (Blocking)
//! 1. `authorize_response_message()` - Authorize each response message
//! 2. Pauses response until authorization decision received
//! 3. `handle_authz_response()` - Resume or terminate stream
//!
//! # Security Features
//!
//! - DOS protection: Request/response size limits
//! - Timeout protection: 5 second timeout on authz calls
//! - Fail-open/fail-closed modes for resilience
//! - Header filtering to prevent sensitive data leakage
//! - PII masking in debug logs

mod common;
mod non_grpc;
mod request;
mod response;
mod websocket;

// Re-export is not needed since functions are directly on GrpcAuthzFilter
// The module structure is for organization only
