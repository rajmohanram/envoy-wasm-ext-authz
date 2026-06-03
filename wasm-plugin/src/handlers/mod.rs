//! gRPC method type handlers
//!
//! This module contains common authorization logic shared across
//! all gRPC method types (Unary, Server Streaming, Client Streaming, Bidirectional Streaming).
//!
//! The authorization logic is identical regardless of streaming type:
//! - Request authorization: decode protobuf → authorize
//! - Response authorization: decode protobuf → authorize (with parallel support)
//!
//! Method type dispatch is handled in context.rs based on the detected GrpcMethodType.

pub mod common;
