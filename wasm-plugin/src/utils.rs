//! Utility functions for gRPC message processing and protobuf operations
//!
//! This module provides core utilities for:
//! - gRPC path parsing and service/method extraction
//! - Protobuf message type detection and descriptor lookup
//! - Dynamic message to JSON conversion with security limits
//! - Base64 encoding/decoding for descriptor configuration
//! - HTTP annotation extraction from protobuf method options
//! - PII filtering for debug logs
//!
//! # Security Features
//!
//! All functions implement comprehensive input validation:
//! - Path length limits (MAX_PATH_LENGTH = 512 bytes)
//! - Name length limits (MAX_NAME_LENGTH = 256 bytes)
//! - Base64 input size limits (MAX_BASE64_INPUT = 1MB)
//!
//! Message→JSON serialization is bounded by `max_authz_request_size` (whole
//! message) and prost's decode-time nested-message recursion limit.
//!
//! # gRPC Method Type Detection
//!
//! The module automatically detects gRPC method types from descriptors:
//! - Unary: Single request → single response
//! - Server streaming: Single request → stream of responses
//! - Client streaming: Stream of requests → single response
//! - Bidirectional streaming: Stream of requests → stream of responses

use crate::constants::{
    GOOGLE_API_HTTP_EXTENSION, GRPC_FRAME_HEADER_SIZE, MAX_BASE64_INPUT, MAX_NAME_LENGTH,
    MAX_PATH_LENGTH,
};
use crate::types::{GrpcMethodType, RouteEntry};
use base64::Engine;
use log::debug;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor, ReflectMessage};
use std::collections::HashMap;

/// Whether the `n`-th occurrence of a sampled log is emitted at full severity:
/// the 1st always, then every `every`-th. Extracted from the sampling macros so
/// the policy is unit-testable.
pub fn log_sample_hit(n: u64, every: u64) -> bool {
    n == 1 || n.is_multiple_of(every)
}

/// Per-call-site sampled `warn!` for degraded-path logs that fire once per
/// message/frame and would otherwise flood the console during an outage
/// (~1000 lines/sec at production RPS). Each expansion owns its own occurrence
/// counter — proxy-wasm VMs are single-threaded per worker, so a
/// `thread_local` `Cell` is safe and lock-free. The 1st occurrence and every
/// `$every`-th are emitted at warn with an occurrence suffix; the suppressed
/// ones are still emitted at debug, so debug-level runs see every event.
#[macro_export]
macro_rules! warn_sampled {
    ($every:expr, $fmt:literal $(, $arg:expr)* $(,)?) => {{
        ::std::thread_local! {
            static COUNT: ::core::cell::Cell<u64> = const { ::core::cell::Cell::new(0) };
        }
        let n = COUNT.with(|c| {
            let v = c.get().wrapping_add(1);
            c.set(v);
            v
        });
        if $crate::utils::log_sample_hit(n, $every) {
            ::log::warn!(
                concat!($fmt, " (occurrence #{}, sampled 1/{})")
                $(, $arg)*, n, $every
            );
        } else {
            ::log::debug!($fmt $(, $arg)*);
        }
    }};
}

/// Sampled `error!` — same policy as [`warn_sampled!`], for per-message
/// fail-closed paths that storm during an authz outage.
#[macro_export]
macro_rules! error_sampled {
    ($every:expr, $fmt:literal $(, $arg:expr)* $(,)?) => {{
        ::std::thread_local! {
            static COUNT: ::core::cell::Cell<u64> = const { ::core::cell::Cell::new(0) };
        }
        let n = COUNT.with(|c| {
            let v = c.get().wrapping_add(1);
            c.set(v);
            v
        });
        if $crate::utils::log_sample_hit(n, $every) {
            ::log::error!(
                concat!($fmt, " (occurrence #{}, sampled 1/{})")
                $(, $arg)*, n, $every
            );
        } else {
            ::log::debug!($fmt $(, $arg)*);
        }
    }};
}

/// Build the precomputed route table (P1) from a loaded descriptor pool.
///
/// Walks every service/method once and keys each by its canonical gRPC path
/// `/{service.full_name()}/{method.name()}` — exactly the `:path` a gRPC client
/// sends. This front-loads, at descriptor-load time, the work the request path
/// used to repeat on every request: message-type resolution, method-type
/// classification, and `google.api.http` annotation extraction.
///
/// The no-package path form (`/{Service}/{Method}`) is intentionally NOT keyed
/// here; such requests miss the table and fall back to the pool-based resolver
/// (`auto_detect_message_types`), preserving the original behavior exactly.
pub fn build_route_table(pool: &DescriptorPool) -> HashMap<String, RouteEntry> {
    let mut routes = HashMap::new();
    for service in pool.services() {
        for method in service.methods() {
            let path = format!("/{}/{}", service.full_name(), method.name());
            let entry = RouteEntry {
                request_type: method.input().full_name().to_string(),
                response_type: method.output().full_name().to_string(),
                method_type: GrpcMethodType::from_method_descriptor(&method),
                http_annotation: extract_http_annotation(&method),
            };
            routes.insert(path, entry);
        }
    }
    routes
}

// Extract service and method from gRPC path
// Supports both formats:
// - /package.ServiceName/MethodName -> "ServiceName/MethodName"
// - /ServiceName/MethodName -> "ServiceName/MethodName"
// Security: Validates input length and format
pub fn extract_service_method(path: &str) -> String {
    // Reuse the single canonical gRPC path parser (C8 de-duplication). It applies
    // the same length/format validation and drops the package, leaving the
    // service name — exactly what this "service/method" form wants.
    match parse_grpc_path(path) {
        Some((_package, service_name, method_name)) => {
            format!("{}/{}", service_name, method_name)
        }
        None => "unknown".to_string(),
    }
}

// Auto-detect message types from gRPC path
pub fn auto_detect_message_types(
    pool: &DescriptorPool,
    path: &str,
) -> Option<(String, String, GrpcMethodType)> {
    let method_descriptor = find_grpc_method(pool, path)?;

    let request_type = method_descriptor.input().full_name().to_string();
    let response_type = method_descriptor.output().full_name().to_string();
    let method_type = GrpcMethodType::from_method_descriptor(&method_descriptor);

    Some((request_type, response_type, method_type))
}

// Helper: Parse gRPC path into components (package, service, method)
// Supports both formats:
// - /packageName.ServiceName/MethodName (with package)
// - /ServiceName/MethodName (without package, returns empty string for package)
// Security: Validates and sanitizes path components
pub(crate) fn parse_grpc_path(path: &str) -> Option<(&str, &str, &str)> {
    // Security: Validate path length
    if path.is_empty() || path.len() > MAX_PATH_LENGTH {
        return None;
    }

    let path = path.trim_start_matches('/');
    let parts: Vec<&str> = path.split('/').collect();

    if parts.len() != 2 {
        return None;
    }

    let method_name = parts[1];
    let service_part = parts[0];

    // Check if service_part contains package (has a dot)
    let (package_name, service_name) = if service_part.contains('.') {
        // Format: package.ServiceName
        let service_method_parts: Vec<&str> = service_part.rsplitn(2, '.').collect();
        if service_method_parts.len() != 2 {
            return None;
        }
        (service_method_parts[1], service_method_parts[0])
    } else {
        // Format: ServiceName (no package)
        ("", service_part)
    };

    // Security: Validate component lengths
    if method_name.len() > MAX_NAME_LENGTH
        || service_name.len() > MAX_NAME_LENGTH
        || package_name.len() > MAX_NAME_LENGTH
    {
        return None;
    }

    Some((package_name, service_name, method_name))
}

// Find method descriptor from gRPC path
// Supports both formats:
// - /packageName.ServiceName/MethodName (looks for "packageName.ServiceName")
// - /ServiceName/MethodName (looks for any service ending with "ServiceName")
pub fn find_grpc_method(pool: &DescriptorPool, path: &str) -> Option<MethodDescriptor> {
    let (package_name, service_name, method_name) = parse_grpc_path(path)?;

    // Search through all services to find matching service and method
    if package_name.is_empty() {
        // No package specified - try to find service by simple name
        for service in pool.services() {
            // Check if service full name ends with the service_name or matches exactly
            if service.full_name() == service_name || service.name() == service_name {
                // Found matching service, now look for method
                if let Some(method) = service.methods().find(|m| m.name() == method_name) {
                    return Some(method);
                }
            }
        }
        None
    } else {
        // Package specified - construct full service name and search
        let full_service_name = format!("{}.{}", package_name, service_name);
        pool.services()
            .find(|service| service.full_name() == full_service_name)?
            .methods()
            .find(|method| method.name() == method_name)
    }
}

// Base64 decoder for descriptor configuration
// Security: Validates input and limits size to prevent DOS
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("Empty base64 input".to_string());
    }

    if input.len() > MAX_BASE64_INPUT {
        return Err("Base64 input too large".to_string());
    }

    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|_| "Invalid base64 encoding".to_string()) // Security: Don't leak detailed error
}

/// Serialize a decoded gRPC message to a compact, **canonical proto3 JSON** string
/// in the reusable `buffer`, matching Envoy's `grpc_json_transcoder` output so the
/// WAF inspects the same shape it saw in the legacy transcoding model: camelCase
/// field names, default/empty fields omitted, 64-bit integers as quoted strings,
/// enums as their value names, `bytes` as base64, maps as JSON objects, and
/// well-known types in their JSON form.
///
/// Uses prost-reflect's proto3 JSON serializer (the canonical mapping) with default
/// `SerializeOptions`, which is exactly the mapping `grpc_json_transcoder` applies.
///
/// Bounds: the message was produced by `DynamicMessage::decode`, which enforces
/// prost's nested-message recursion limit, so serialization cannot recurse
/// unboundedly; total size is bounded upstream by `max_authz_request_size`.
pub fn dynamic_message_to_json_string(msg: &DynamicMessage, buffer: &mut String) {
    // Reuse the buffer's existing heap allocation: take its bytes, clear, write the
    // serialized output, then put the (always-UTF-8) bytes back.
    let mut bytes = std::mem::take(buffer).into_bytes();
    bytes.clear();
    let mut ser = serde_json::Serializer::new(&mut bytes);
    // Default options == canonical proto3 JSON (camelCase, skip defaults, stringify
    // 64-bit ints) — the same projection grpc_json_transcoder produces.
    let opts = prost_reflect::SerializeOptions::new();
    if msg.serialize_with_options(&mut ser, &opts).is_err() {
        // Serializing to a Vec is infallible in practice; on the impossible error,
        // emit an empty object rather than partial bytes.
        bytes.clear();
        bytes.extend_from_slice(b"{}");
    }
    *buffer = String::from_utf8(bytes).unwrap_or_default();
}

impl GrpcMethodType {
    pub fn from_method_descriptor(method: &MethodDescriptor) -> Self {
        let is_client_streaming = method.is_client_streaming();
        let is_server_streaming = method.is_server_streaming();

        match (is_client_streaming, is_server_streaming) {
            (false, false) => GrpcMethodType::Unary,
            (false, true) => GrpcMethodType::ServerStreaming,
            (true, false) => GrpcMethodType::ClientStreaming,
            (true, true) => GrpcMethodType::BidirectionalStreaming,
        }
    }
}

// Extract HTTP method and path from google.api.http annotations
//
// This function reads HTTP annotations from protobuf method options to enable
// RESTful HTTP mapping for gRPC methods. The annotation is defined in
// google/api/annotations.proto and embedded in the compiled descriptors.
//
// # Protocol Buffer Extension Structure
//
// The google.api.http annotation uses protobuf extension field 72295728
// and contains a oneof pattern with these fields:
//
// ```proto
// message HttpRule {
//   oneof pattern {
//     string get = 2;     // HTTP GET with path
//     string put = 3;     // HTTP PUT with path
//     string post = 4;    // HTTP POST with path
//     string delete = 5;  // HTTP DELETE with path
//     string patch = 6;   // HTTP PATCH with path
//   }
//   // ... additional fields omitted for clarity
// }
// ```
//
// # Example Annotation
//
// ```proto
// service LogService {
//   rpc StreamLogs(StreamLogsRequest) returns (stream LogEntry) {
//     option (google.api.http) = {
//       post: "/v1/logs/stream"
//       body: "*"
//     };
//   }
// }
// ```
//
// This function would extract: ("POST", "/v1/logs/stream")
//
// # Returns
//
// - Some((http_method, http_path)) if annotation exists and is valid
// - None if no annotation found or parsing fails
//
// The extracted method and path can be used to override the default
// gRPC path when calling authorization services, enabling REST-style
// authorization policies.
pub fn extract_http_annotation(method: &MethodDescriptor) -> Option<(String, String)> {
    // Get the method options as a DynamicMessage
    let options = method.options();

    debug!(
        "[grpc_authz_filter] Extracting HTTP annotation from method: {}",
        method.name()
    );

    // Get the extension descriptor for google.api.http
    let http_extension = options
        .descriptor()
        .get_extension(GOOGLE_API_HTTP_EXTENSION)?;

    debug!("[grpc_authz_filter] Found HTTP annotation extension");

    // Get the value of the extension using get_extension on the message
    let http_rule_value = options.get_extension(&http_extension);

    // The http_rule_value should be a Message representing google.api.HttpRule
    if let prost_reflect::Value::Message(http_rule) = http_rule_value.as_ref() {
        debug!("[grpc_authz_filter] HTTP rule is a message, checking fields...");
        // HttpRule has a oneof pattern with fields: get(2), put(3), post(4), delete(5), patch(6)
        // Iterate through all fields and check for HTTP method patterns
        for field in http_rule.descriptor().fields() {
            let field_num = field.number();
            let value = http_rule.get_field(&field);

            debug!(
                "[grpc_authz_filter] Checking field {}: {:?}",
                field_num,
                field.name()
            );

            if let prost_reflect::Value::String(path) = value.as_ref() {
                if !path.is_empty() {
                    let method_name = match field_num {
                        2 => "GET",
                        3 => "PUT",
                        4 => "POST",
                        5 => "DELETE",
                        6 => "PATCH",
                        _ => continue,
                    };

                    debug!(
                        "[grpc_authz_filter] HTTP annotation: {} {}",
                        method_name, path
                    );
                    return Some((method_name.to_string(), path.to_string()));
                }
            }
        }
        debug!("[grpc_authz_filter] No HTTP method field found in HTTP rule");
    } else {
        debug!(
            "[grpc_authz_filter] HTTP rule value is not a message: {:?}",
            http_rule_value
        );
    }

    None
}

// Extract HTTP annotation from gRPC path by looking up method descriptor
pub fn extract_http_annotation_from_path(
    pool: &DescriptorPool,
    path: &str,
) -> Option<(String, String)> {
    let method_descriptor = find_grpc_method(pool, path)?;
    extract_http_annotation(&method_descriptor)
}

/// Mask sensitive JSON values for debug logging (PII protection)
/// Replaces all field values with "***" while preserving structure
/// This prevents accidental logging of PII in debug logs
///
/// Example:
/// Input:  {"name": "John", "email": "john@example.com", "age": 30}
/// Output: {"name": "***", "email": "***", "age": "***"}
pub fn mask_json_for_logging(json_str: &str) -> String {
    // Fast path: if JSON parsing fails, return masked placeholder
    let json_value: serde_json::Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(_) => return "***INVALID_JSON***".to_string(),
    };

    let masked = mask_json_value(&json_value);
    serde_json::to_string(&masked).unwrap_or_else(|_| "***ERROR***".to_string())
}

/// Recursively mask JSON values while preserving structure
fn mask_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut masked_map = serde_json::Map::new();
            for (key, val) in map {
                masked_map.insert(key.clone(), mask_json_value(val));
            }
            serde_json::Value::Object(masked_map)
        }
        serde_json::Value::Array(arr) => {
            let masked_arr: Vec<serde_json::Value> = arr.iter().map(mask_json_value).collect();
            serde_json::Value::Array(masked_arr)
        }
        // Mask all primitive values
        serde_json::Value::String(_) => serde_json::Value::String("***".to_string()),
        serde_json::Value::Number(_) => serde_json::Value::String("***".to_string()),
        serde_json::Value::Bool(_) => serde_json::Value::String("***".to_string()),
        serde_json::Value::Null => serde_json::Value::String("***".to_string()),
    }
}

/// Classify traffic as gRPC or non-gRPC based on content-type header
///
/// This function identifies gRPC traffic by checking for the standard
/// gRPC content-type header pattern. Valid gRPC content-types include:
/// - application/grpc
/// - application/grpc+proto
/// - application/grpc+json
/// - application/grpc+<any-format>
///
/// # Returns
/// - true if traffic is gRPC (content-type contains "application/grpc")
/// - false if traffic is non-gRPC (regular HTTP/REST traffic)
pub fn is_grpc_traffic(content_type: &str) -> bool {
    content_type.contains("application/grpc")
}

/// Compute the payload byte range of the next complete gRPC frame at `offset`.
///
/// gRPC framing: `[1-byte compression flag][4-byte big-endian length][payload]`.
/// Returns `Some((payload_start, frame_end))` when a complete frame is available
/// (payload is `buf[payload_start..frame_end]`, and the next frame starts at
/// `frame_end`), or `None` when the frame is incomplete.
///
/// # Panic safety
///
/// All arithmetic is checked, so an attacker-controlled 4-byte length near
/// `u32::MAX` cannot overflow `usize` (which is 32-bit on `wasm32`) and bypass
/// the bounds check — the previous `offset + 5 + length` form could wrap and
/// then panic on the slice. This function never panics for any `buf`/`offset`.
pub fn grpc_frame_payload_range(buf: &[u8], offset: usize) -> Option<(usize, usize)> {
    let payload_start = offset.checked_add(GRPC_FRAME_HEADER_SIZE)?;
    if payload_start > buf.len() {
        return None; // header not fully present yet
    }
    let length = u32::from_be_bytes([
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
    ]) as usize;
    let frame_end = payload_start.checked_add(length)?;
    if frame_end > buf.len() {
        return None; // payload not fully present yet (or length overflowed)
    }
    Some((payload_start, frame_end))
}

/// Parse all complete gRPC frames from `buf`, starting at offset 0.
///
/// Returns the collected `(payload_bytes, frame_start_offset)` pairs plus the
/// total number of bytes consumed — the offset past the last complete frame,
/// used to drain the processed prefix from the streaming buffer. Parsing stops
/// at the first incomplete frame or once `max` frames are collected (the
/// per-callback batch cap).
///
/// Uses [`grpc_frame_payload_range`] (checked arithmetic), so a crafted or
/// oversized frame length cannot overflow `usize` and panic on wasm32 (32-bit).
pub fn parse_grpc_frames(buf: &[u8], max: usize) -> (Vec<(Vec<u8>, usize)>, usize) {
    let mut offset = 0;
    let mut messages = Vec::new();
    while let Some((payload_start, frame_end)) = grpc_frame_payload_range(buf, offset) {
        messages.push((buf[payload_start..frame_end].to_vec(), offset));
        offset = frame_end;
        if messages.len() >= max {
            break;
        }
    }
    (messages, offset)
}

/// One complete gRPC frame extracted from a streaming buffer: the message
/// payload (the bytes after the 5-byte header) and whether the frame's
/// compression flag (header byte 0) is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcFrame {
    pub payload: Vec<u8>,
    pub compressed: bool,
}

/// Append `new_bytes` to the persistent streaming buffer `buf`, extract up to
/// `max` complete gRPC frames, and **retain any trailing partial frame** in
/// `buf` for the next body callback.
///
/// This is the streaming counterpart to [`parse_grpc_frames`]; its defining
/// property is partial-frame retention. A gRPC message whose bytes span two
/// Envoy body callbacks must stay intact: re-reading each callback from offset 0
/// (clear-and-replace) desyncs the framing on a split message, after which the
/// remainder of the stream is mis-parsed and forwarded **uninspected** — an
/// authorization bypass. Here the consumed prefix is drained and the trailing
/// partial frame is kept, so the next chunk is appended and the split message is
/// reassembled before it is authorized.
pub fn append_and_drain_frames(buf: &mut Vec<u8>, new_bytes: &[u8], max: usize) -> Vec<GrpcFrame> {
    buf.extend_from_slice(new_bytes);
    let (raw, consumed) = parse_grpc_frames(buf, max);
    let frames = raw
        .into_iter()
        .map(|(payload, frame_start)| GrpcFrame {
            // Header byte 0 is the gRPC compression flag (1 = compressed).
            compressed: buf[frame_start] != 0,
            payload,
        })
        .collect();
    buf.drain(0..consumed);
    frames
}

/// Decompress a gRPC message payload whose per-message compression flag is set,
/// using `encoding` (the `grpc-encoding` header). `gzip` is the gRPC-mandated
/// codec and the only one in wide use; `deflate` (zlib-wrapped) is also
/// accepted; `identity`/absent passes through.
///
/// Output is capped at `max_out` bytes to defuse a decompression bomb — a tiny
/// compressed frame that expands to gigabytes would otherwise exhaust the
/// worker. A payload that cannot be decompressed within the cap returns `Err`,
/// so the caller denies it: a WAF must never forward a message it could not
/// read, but it also must not be DoS-able by one.
/// Sentinel `decompress` error: `grpc-encoding` named a codec we don't support.
/// Callers match on this (vs a decompression failure) to classify the denial —
/// see `inspectable_bytes` / `DenyReason::UnknownCodec`.
pub const ERR_UNSUPPORTED_ENCODING: &str = "unsupported grpc-encoding";

pub fn decompress(
    payload: &[u8],
    encoding: Option<&str>,
    max_out: usize,
) -> Result<Vec<u8>, &'static str> {
    use flate2::read::{GzDecoder, ZlibDecoder};
    use std::io::Read;

    let reader: Box<dyn Read> = match encoding {
        Some("gzip") | None => Box::new(GzDecoder::new(payload)),
        Some("deflate") => Box::new(ZlibDecoder::new(payload)),
        Some("identity") => return Ok(payload.to_vec()),
        Some(_) => return Err(ERR_UNSUPPORTED_ENCODING),
    };

    // Read one byte past the cap so an over-limit payload is detected rather than
    // silently truncated (which would let an attacker hide content past the cap).
    let mut out = Vec::new();
    reader
        .take((max_out as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| "decompress failed (corrupt or wrong codec)")?;
    if out.len() > max_out {
        return Err("decompressed payload exceeds inspection limit");
    }
    Ok(out)
}

#[cfg(test)]
mod proto3_json_tests {
    //! The WAF-facing body is **canonical proto3 JSON**, matching Envoy's
    //! `grpc_json_transcoder`: camelCase field names, default fields omitted,
    //! 64-bit ints as strings, enums as names, `bytes` as base64, maps as objects.

    use super::*;
    use prost_reflect::prost::Message as _;
    use prost_reflect::prost_types::{
        field_descriptor_proto::{Label, Type},
        DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
        FileDescriptorProto, FileDescriptorSet, MessageOptions,
    };
    use prost_reflect::{DescriptorPool, DynamicMessage, MapKey, Value};
    use std::collections::HashMap;

    fn f(
        name: &str,
        num: i32,
        ty: Type,
        label: Label,
        type_name: Option<&str>,
    ) -> FieldDescriptorProto {
        FieldDescriptorProto {
            name: Some(name.to_string()),
            number: Some(num),
            label: Some(label as i32),
            r#type: Some(ty as i32),
            type_name: type_name.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    /// Pool with message T (every value type + a snake_case field), self-referential
    /// N (nesting), enum E, and a string->string map entry.
    fn test_pool() -> DescriptorPool {
        let n = DescriptorProto {
            name: Some("N".to_string()),
            field: vec![
                f("name", 1, Type::String, Label::Optional, None),
                f("child", 2, Type::Message, Label::Optional, Some(".t.N")),
            ],
            ..Default::default()
        };
        let mentry = DescriptorProto {
            name: Some("MEntry".to_string()),
            field: vec![
                f("key", 1, Type::String, Label::Optional, None),
                f("value", 2, Type::String, Label::Optional, None),
            ],
            options: Some(MessageOptions {
                map_entry: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t = DescriptorProto {
            name: Some("T".to_string()),
            field: vec![
                f("b", 1, Type::Bool, Label::Optional, None),
                f("i32f", 2, Type::Int32, Label::Optional, None),
                f("i64f", 3, Type::Int64, Label::Optional, None),
                f("u64f", 5, Type::Uint64, Label::Optional, None),
                f("s", 8, Type::String, Label::Optional, None),
                f("by", 9, Type::Bytes, Label::Optional, None),
                f("e", 10, Type::Enum, Label::Optional, Some(".t.E")),
                f("nested", 11, Type::Message, Label::Optional, Some(".t.N")),
                f("m", 14, Type::Message, Label::Repeated, Some(".t.T.MEntry")),
                f("user_id", 16, Type::String, Label::Optional, None),
            ],
            nested_type: vec![mentry],
            ..Default::default()
        };
        let e = EnumDescriptorProto {
            name: Some("E".to_string()),
            value: vec![
                EnumValueDescriptorProto {
                    name: Some("UNKNOWN".to_string()),
                    number: Some(0),
                    ..Default::default()
                },
                EnumValueDescriptorProto {
                    name: Some("OK".to_string()),
                    number: Some(1),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let file = FileDescriptorProto {
            name: Some("test.proto".to_string()),
            package: Some("t".to_string()),
            message_type: vec![t, n],
            enum_type: vec![e],
            syntax: Some("proto3".to_string()),
            ..Default::default()
        };
        let set = FileDescriptorSet { file: vec![file] };
        DescriptorPool::decode(set.encode_to_vec().as_slice()).expect("decode pool")
    }

    fn to_json(dm: &DynamicMessage) -> serde_json::Value {
        let mut buf = String::new();
        dynamic_message_to_json_string(dm, &mut buf);
        serde_json::from_str(&buf).unwrap_or_else(|e| panic!("invalid JSON {buf}: {e}"))
    }

    #[test]
    fn canonical_proto3_shape() {
        let pool = test_pool();
        let t = pool.get_message_by_name("t.T").unwrap();
        let n_desc = pool.get_message_by_name("t.N").unwrap();

        let mut nested = DynamicMessage::new(n_desc);
        nested.set_field_by_name("name", Value::String("inner".to_string()));

        let mut dm = DynamicMessage::new(t);
        dm.set_field_by_name("i64f", Value::I64(-9_000_000_000));
        dm.set_field_by_name("u64f", Value::U64(9_000_000_000));
        dm.set_field_by_name("by", Value::Bytes(vec![1, 2, 3, 255].into()));
        dm.set_field_by_name("e", Value::EnumNumber(1));
        dm.set_field_by_name("nested", Value::Message(nested));
        dm.set_field_by_name("user_id", Value::String("u-1".to_string()));
        let mut map = HashMap::new();
        map.insert(
            MapKey::String("k".to_string()),
            Value::String("v".to_string()),
        );
        dm.set_field_by_name("m", Value::Map(map));

        let v = to_json(&dm);
        // 64-bit ints -> quoted strings (proto3 JSON)
        assert_eq!(v["i64f"], serde_json::json!("-9000000000"));
        assert_eq!(v["u64f"], serde_json::json!("9000000000"));
        // enum -> value name
        assert_eq!(v["e"], serde_json::json!("OK"));
        // bytes -> base64
        let b64 = base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3, 255]);
        assert_eq!(v["by"], serde_json::Value::String(b64));
        // map -> JSON object
        assert_eq!(v["m"], serde_json::json!({"k": "v"}));
        // nested message -> object
        assert_eq!(v["nested"]["name"], serde_json::json!("inner"));
        // camelCase field naming
        assert_eq!(v["userId"], serde_json::json!("u-1"));
        assert!(
            v.get("user_id").is_none(),
            "field should be camelCased: {v}"
        );
        // default/unset fields omitted
        assert!(v.get("b").is_none(), "default bool omitted: {v}");
        assert!(v.get("s").is_none(), "unset string omitted: {v}");
        assert!(v.get("i32f").is_none(), "unset int omitted: {v}");
    }

    #[test]
    fn empty_message_is_empty_object() {
        let pool = test_pool();
        let dm = DynamicMessage::new(pool.get_message_by_name("t.N").unwrap());
        let mut buf = String::new();
        dynamic_message_to_json_string(&dm, &mut buf);
        assert_eq!(buf, "{}");
    }
}

#[cfg(test)]
mod grpc_frame_tests {
    use super::*;

    fn frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![flag];
        v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn parses_a_complete_frame() {
        let buf = frame(0, b"hello");
        let (start, end) = grpc_frame_payload_range(&buf, 0).expect("complete frame");
        assert_eq!(&buf[start..end], b"hello");
        assert_eq!(end, buf.len());
    }

    #[test]
    fn parses_back_to_back_frames() {
        let mut buf = frame(0, b"aa");
        buf.extend(frame(0, b"bbbb"));
        let (s1, e1) = grpc_frame_payload_range(&buf, 0).unwrap();
        assert_eq!(&buf[s1..e1], b"aa");
        let (s2, e2) = grpc_frame_payload_range(&buf, e1).unwrap();
        assert_eq!(&buf[s2..e2], b"bbbb");
        assert_eq!(e2, buf.len());
        assert_eq!(grpc_frame_payload_range(&buf, e2), None); // nothing left
    }

    #[test]
    fn incomplete_header_returns_none() {
        assert_eq!(grpc_frame_payload_range(&[], 0), None);
        assert_eq!(grpc_frame_payload_range(&[0, 0, 0], 0), None); // < 5 header bytes
    }

    #[test]
    fn incomplete_payload_returns_none() {
        let mut buf = frame(0, b"hello");
        buf.truncate(7); // header + 2 of 5 payload bytes
        assert_eq!(grpc_frame_payload_range(&buf, 0), None);
    }

    #[test]
    fn adversarial_length_does_not_panic_or_overflow() {
        // Declared length = u32::MAX. On wasm32 `offset + 5 + length` would wrap
        // and the old code would then slice-panic. Must safely report incomplete.
        let mut buf = vec![0u8];
        buf.extend_from_slice(&u32::MAX.to_be_bytes());
        buf.extend_from_slice(b"only a few payload bytes");
        assert_eq!(grpc_frame_payload_range(&buf, 0), None);
    }

    #[test]
    fn offset_at_or_past_end_returns_none() {
        let buf = frame(0, b"x");
        assert_eq!(grpc_frame_payload_range(&buf, buf.len()), None);
        assert_eq!(grpc_frame_payload_range(&buf, usize::MAX), None);
    }

    #[test]
    fn parse_grpc_frames_collects_all_complete_frames() {
        let mut buf = frame(0, b"aa");
        buf.extend(frame(0, b"bbbb"));
        let total = buf.len();
        let (msgs, consumed) = parse_grpc_frames(&buf, 50);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].0, b"aa");
        assert_eq!(msgs[0].1, 0); // first frame starts at offset 0
        assert_eq!(msgs[1].0, b"bbbb");
        assert_eq!(consumed, total); // everything drained
    }

    #[test]
    fn parse_grpc_frames_stops_at_incomplete_trailing_frame() {
        let mut buf = frame(0, b"aa");
        let complete = buf.len();
        buf.extend(frame(0, b"bbbb"));
        buf.truncate(complete + 4); // header + partial payload of 2nd frame
        let (msgs, consumed) = parse_grpc_frames(&buf, 50);
        assert_eq!(msgs.len(), 1); // only the first complete frame
        assert_eq!(consumed, complete); // partial frame left in buffer
    }

    #[test]
    fn parse_grpc_frames_honors_batch_cap() {
        let mut buf = Vec::new();
        for _ in 0..5 {
            buf.extend(frame(0, b"x"));
        }
        let (msgs, consumed) = parse_grpc_frames(&buf, 3);
        assert_eq!(msgs.len(), 3); // capped
        assert_eq!(consumed, 3 * frame(0, b"x").len()); // only 3 frames consumed
    }

    // ---- append_and_drain_frames: partial-frame retention (the #1 fix) ----

    #[test]
    fn append_and_drain_reassembles_a_frame_split_across_callbacks() {
        // The bug this guards: a single message split across two body callbacks
        // must NOT desync the parser (which would forward the rest uninspected).
        let mut buf = Vec::new();
        let payload = b"a-protobuf-message-larger-than-one-chunk".as_slice();
        let whole = frame(0, payload);
        let split = whole.len() / 2;

        let got = append_and_drain_frames(&mut buf, &whole[..split], 16);
        assert!(got.is_empty(), "incomplete frame yields no message yet");
        assert!(
            !buf.is_empty(),
            "the partial frame is retained for the next chunk"
        );

        let got = append_and_drain_frames(&mut buf, &whole[split..], 16);
        assert_eq!(got.len(), 1, "frame reassembled once the tail arrives");
        assert_eq!(got[0].payload, payload);
        assert!(!got[0].compressed);
        assert!(buf.is_empty(), "fully consumed, nothing retained");
    }

    #[test]
    fn append_and_drain_extracts_complete_frames_and_keeps_a_trailing_partial() {
        let mut buf = Vec::new();
        let f1 = frame(0, b"one");
        let f2 = frame(0, b"two");
        let f3 = frame(1, b"third-compressed"); // compression flag set

        let mut chunk = Vec::new();
        chunk.extend_from_slice(&f1);
        chunk.extend_from_slice(&f2);
        chunk.extend_from_slice(&f3[..3]); // f3 only partially present

        let got = append_and_drain_frames(&mut buf, &chunk, 16);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].payload, b"one");
        assert_eq!(got[1].payload, b"two");

        // f3 completes on the next chunk; its compression flag surfaces.
        let got = append_and_drain_frames(&mut buf, &f3[3..], 16);
        assert_eq!(got.len(), 1);
        assert!(got[0].compressed, "compression flag carried through");
        assert_eq!(got[0].payload, b"third-compressed");
        assert!(buf.is_empty());
    }

    #[test]
    fn append_and_drain_honors_the_batch_cap_and_buffers_the_remainder() {
        let mut buf = Vec::new();
        let mut chunk = Vec::new();
        for p in [b"a".as_slice(), b"b", b"c"] {
            chunk.extend_from_slice(&frame(0, p));
        }
        let got = append_and_drain_frames(&mut buf, &chunk, 2);
        assert_eq!(got.len(), 2, "capped at max per callback");

        let got = append_and_drain_frames(&mut buf, &[], 2);
        assert_eq!(
            got.len(),
            1,
            "the third frame comes out on the next callback"
        );
        assert_eq!(got[0].payload, b"c");
    }

    // ---- decompress: gzip support + bomb cap (the #4 feature) ----

    fn gzip(data: &[u8]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn decompress_roundtrips_gzip() {
        let original = b"the quick brown protobuf jumps over the lazy WAF".repeat(64);
        let out = decompress(&gzip(&original), Some("gzip"), 1 << 20).expect("gzip roundtrip");
        assert_eq!(out, original);
    }

    #[test]
    fn decompress_assumes_gzip_when_encoding_header_is_absent() {
        let original = b"compressed but no grpc-encoding header";
        let out = decompress(&gzip(original), None, 1 << 20).expect("defaults to gzip");
        assert_eq!(out, original);
    }

    #[test]
    fn decompress_rejects_a_bomb_over_the_cap() {
        // 100 KB of zeros compresses tiny but expands well past a 1 KB cap.
        let bomb = gzip(&vec![0u8; 100_000]);
        assert!(
            decompress(&bomb, Some("gzip"), 1024).is_err(),
            "over-cap output must be denied, not truncated"
        );
    }

    #[test]
    fn decompress_rejects_unknown_encoding_and_passes_identity_through() {
        assert!(decompress(b"x", Some("snappy"), 1 << 20).is_err());
        assert_eq!(
            decompress(b"raw", Some("identity"), 1 << 20).unwrap(),
            b"raw"
        );
    }

    #[test]
    fn decompress_rejects_corrupt_gzip() {
        assert!(decompress(b"not actually gzip", Some("gzip"), 1 << 20).is_err());
    }
}

#[cfg(test)]
mod log_sampling_tests {
    use super::log_sample_hit;

    #[test]
    fn first_occurrence_always_logs() {
        assert!(log_sample_hit(1, 100));
    }

    #[test]
    fn intermediate_occurrences_suppressed() {
        for n in 2..100 {
            assert!(
                !log_sample_hit(n, 100),
                "occurrence {n} should be suppressed"
            );
        }
        assert!(!log_sample_hit(101, 100));
    }

    #[test]
    fn every_nth_occurrence_logs() {
        assert!(log_sample_hit(100, 100));
        assert!(log_sample_hit(200, 100));
        assert!(log_sample_hit(10_000, 100));
    }
}
