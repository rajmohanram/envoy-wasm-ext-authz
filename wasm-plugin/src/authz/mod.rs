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
//! - `common`    - Shared utilities (header building, dispatch, validation, error handling)
//! - `request`   - gRPC request authorization (`call_authz`, `call_authz_no_message`)
//! - `response`  - gRPC response authorization
//! - `non_grpc`  - REST/JSON request & response authorization
//! - `websocket` - WebSocket frame authorization (RFC 6455 framing, reassembly)
//!
//! Parallel per-message dispatch for streaming gRPC lives in `crate::handlers`,
//! and the authorization-response callback router lives in `crate::context`.
//!
//! # Authorization Flow
//!
//! Every request and response message is synchronously inspected and authorized
//! in-line: the stream is paused until that message's verdict arrives, the
//! message is forwarded only if allowed, and a denial terminates the stream.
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

pub(crate) use common::{dir_tag, AuthzDispatchError, DenyReason};

// Re-export is not needed since functions are directly on GrpcAuthzFilter
// The module structure is for organization only
