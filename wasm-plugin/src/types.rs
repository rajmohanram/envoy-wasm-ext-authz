use prost_reflect::{DescriptorPool, MessageDescriptor};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy)]
pub enum GrpcMethodType {
    Unary,
    ServerStreaming,
    ClientStreaming,
    BidirectionalStreaming,
}

impl GrpcMethodType {
    pub fn as_str(&self) -> &'static str {
        match self {
            GrpcMethodType::Unary => "unary",
            GrpcMethodType::ServerStreaming => "server-streaming",
            GrpcMethodType::ClientStreaming => "client-streaming",
            GrpcMethodType::BidirectionalStreaming => "bidirectional-streaming",
        }
    }
}

/// Unified authorization context for all authorization types
///
/// # Design Rationale (KISS Principle)
///
/// Previously, the system used 7 separate tracking fields:
/// - 3 legacy fields: `authz_call_id`, `authz_pending`, `authz_pending_is_response`
/// - 4 HashMaps: `pending_request_authz`, `pending_response_authz`,
///   `pending_websocket_request_authz`, `pending_websocket_response_authz`
///
/// This created complexity:
/// - Multiple callback handlers checking different HashMaps
/// - Duplicate logic for tracking each type
/// - Hard to add new authorization types
///
/// **Unified Solution**: Single `HashMap<u32, AuthzContext>` with type-safe enum
///
/// # Benefits
///
/// - ✅ **KISS**: One tracking system instead of three separate systems
/// - ✅ **DRY**: No duplicate insert/remove logic across authorization types
/// - ✅ **Type Safety**: Compiler enforces handling all authorization types
/// - ✅ **Maintainability**: Adding new types = add enum variant
/// - ✅ **Memory**: Single HashMap reduces per-request overhead
///
/// # Variants
///
/// Each variant stores only the data needed for that authorization type:
/// - Message/frame index for logging and correlation
/// - Dispatch timestamp for latency metrics
/// - Direction flag only where needed (SingleCall)
#[derive(Debug, Clone)]
pub enum AuthzContext {
    /// gRPC request message authorization (client/bidirectional streaming)
    ///
    /// Used for authorizing streaming gRPC request messages in parallel.
    /// Multiple requests can be pending simultaneously via HTTP/2 multiplexing.
    GrpcRequest {
        /// Message sequence number for ordering and logging
        message_index: usize,
        /// Timestamp when authorization was dispatched (for latency tracking)
        dispatch_time_ms: u64,
    },

    /// gRPC response message authorization (server/bidirectional streaming)
    ///
    /// Used for authorizing streaming gRPC response messages in parallel.
    /// Leverages HTTP/2's max_concurrent_streams (configured to 500 in envoy.yaml).
    GrpcResponse {
        /// Message sequence number in response stream
        message_index: usize,
        /// Timestamp when authorization was dispatched (for latency tracking)
        dispatch_time_ms: u64,
    },

    /// WebSocket request frame authorization (client → server)
    ///
    /// Used for per-frame authorization after WebSocket upgrade (101 response).
    /// Each data frame is authorized independently before forwarding.
    WebSocketRequest {
        /// Frame sequence number (incremented per frame)
        frame_index: usize,
        /// Timestamp when authorization was dispatched (for latency tracking)
        dispatch_time_ms: u64,
    },

    /// WebSocket response frame authorization (server → client)
    ///
    /// Used for per-frame authorization of server responses.
    /// Authorizes data frames; control frames (ping/pong/close) skip authorization.
    WebSocketResponse {
        /// Frame sequence number (incremented per frame)
        frame_index: usize,
        /// Timestamp when authorization was dispatched (for latency tracking)
        dispatch_time_ms: u64,
    },

    /// Single-call authorization (Unary gRPC, non-gRPC HTTP)
    ///
    /// Used for simple request/response authorization where only one
    /// authorization call is made per request or response.
    /// Covers: Unary gRPC requests, REST API calls, HTML/CSS/JS responses.
    SingleCall {
        /// Timestamp when authorization was dispatched (for latency tracking)
        dispatch_time_ms: u64,
        /// true if authorizing response, false if authorizing request
        is_response: bool,
    },
}

impl AuthzContext {
    /// Get dispatch timestamp for latency tracking
    ///
    /// This helper method extracts the dispatch timestamp from any AuthzContext variant,
    /// allowing generic latency calculations without needing to match on each variant.
    ///
    /// # Returns
    /// Milliseconds since Unix epoch when this authorization was dispatched
    ///
    /// # Example
    /// ```ignore
    /// let latency_ms = current_time_ms - ctx.dispatch_time_ms();
    /// ```
    pub fn dispatch_time_ms(&self) -> u64 {
        match self {
            AuthzContext::GrpcRequest {
                dispatch_time_ms, ..
            } => *dispatch_time_ms,
            AuthzContext::GrpcResponse {
                dispatch_time_ms, ..
            } => *dispatch_time_ms,
            AuthzContext::WebSocketRequest {
                dispatch_time_ms, ..
            } => *dispatch_time_ms,
            AuthzContext::WebSocketResponse {
                dispatch_time_ms, ..
            } => *dispatch_time_ms,
            AuthzContext::SingleCall {
                dispatch_time_ms, ..
            } => *dispatch_time_ms,
        }
    }
}

pub struct GrpcAuthzFilter {
    pub request_body: Vec<u8>,
    pub request_body_offset: usize, // Track bytes already read from Envoy (requests only)
    pub response_buffer: Vec<u8>,
    pub message_count: usize,
    /// Descriptor pool wrapped in Arc to avoid cloning on every HTTP context creation
    /// This significantly reduces memory allocation overhead per request
    pub descriptor_pool: Option<Arc<DescriptorPool>>,
    pub request_message_type: Option<String>,
    pub response_message_type: Option<String>,
    pub grpc_method_type: Option<GrpcMethodType>,
    pub grpc_service_path: Option<String>,
    pub auto_detected_types: bool,

    // ===== AUTHORIZATION TRACKING (UNIFIED SYSTEM) =====
    pub authz_enabled: bool,

    /// Unified authorization tracking for all types (gRPC, WebSocket, non-gRPC)
    /// Maps call_id → AuthzContext for type-safe tracking
    /// Replaces legacy separate HashMaps and boolean flags
    pub pending_authz: HashMap<u32, AuthzContext>,

    /// Counter for authorization messages that were allowed
    /// Used for batch authorization tracking (parallel gRPC, WebSocket)
    pub authz_allowed_count: usize,

    /// Counter for authorization messages that were denied
    /// Used for batch authorization tracking (parallel gRPC, WebSocket)
    pub authz_denied_count: usize,

    /// Max in-flight authz calls per stream (messages collected+dispatched per
    /// body callback). Configurable via `max_parallel_authz` (default
    /// `MAX_PARALLEL_AUTHZ`); the batch cap that bounds per-stream concurrency.
    pub max_parallel_authz: usize,

    // Failure mode handling
    pub fail_open: bool,
    /// When true (default), deny messages that cannot be inspected (decode
    /// failure, unresolved descriptor, compressed); when false, allow them.
    pub deny_on_uninspectable: bool,
    pub descriptor_load_failed: bool,

    // Envoy cluster configuration
    pub ext_authz_cluster: String,

    // Exclusion flag to skip ALL authorization for this request/response cycle
    pub skip_authz_for_current_request: bool,

    // ===== PERFORMANCE OPTIMIZATIONS =====
    // Phase 1: Caching - Use Arc to avoid cloning MessageDescriptor
    /// Cached request message descriptor wrapped in Arc for efficient reuse
    pub cached_request_descriptor: Option<Arc<MessageDescriptor>>,
    /// Cached response message descriptor wrapped in Arc for efficient reuse
    pub cached_response_descriptor: Option<Arc<MessageDescriptor>>,
    pub cached_service_method: Option<String>,
    // HTTP annotation caching (for dynamic authz endpoint)
    pub cached_http_method: Option<String>,
    pub cached_http_path: Option<String>,

    // Phase 2: Buffer reuse
    pub json_buffer: String,
    pub authz_request_buffer: Vec<u8>,

    // Header forwarding (for authz requests)
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,

    // Phase 3: Header storage (to avoid Box::leak memory leaks)
    // Stores owned strings for authz headers to avoid permanent memory leaks
    pub authz_header_storage: Vec<(String, String)>,

    // ===== WEBSOCKET TRACKING =====
    /// Counter for total WebSocket frames processed
    pub websocket_frame_count: usize,

    /// Flag indicating WebSocket connection is established (after 101 upgrade)
    pub is_websocket_connection: bool,

    /// Flag indicating WebSocket is in closing state (Close frame received)
    /// RFC 6455 §7.1.2: After receiving Close, no more data frames should be processed
    pub is_websocket_closing: bool,

    /// Reassembly state for fragmented client→server WebSocket messages.
    pub ws_req_reassembly: WsReassembly,
    /// Reassembly state for fragmented server→client WebSocket messages.
    pub ws_resp_reassembly: WsReassembly,
}

/// In-progress reassembly of a fragmented WebSocket message (RFC 6455 §5.4),
/// tracked independently per direction. A message is authorized only once it is
/// fully reassembled, so fragmentation cannot bypass inspection.
#[derive(Default)]
pub struct WsReassembly {
    /// Accumulated payload of the in-progress fragmented message.
    pub buf: Vec<u8>,
    /// Raw opcode of the first fragment (0 = no message currently in progress).
    pub opcode: u8,
}

#[cfg(test)]
impl GrpcAuthzFilter {
    /// Minimal filter instance for unit tests — all fields default/empty with
    /// authz enabled and fail-closed. Tests set only the fields they exercise
    /// (e.g. `request_headers`, `ext_authz_cluster`) and assert the WAF subrequest
    /// the builders produce. No host functions are involved.
    pub(crate) fn test_default() -> Self {
        GrpcAuthzFilter {
            request_body: Vec::new(),
            request_body_offset: 0,
            response_buffer: Vec::new(),
            message_count: 0,
            descriptor_pool: None,
            request_message_type: None,
            response_message_type: None,
            grpc_method_type: None,
            grpc_service_path: None,
            auto_detected_types: false,
            authz_enabled: true,
            pending_authz: HashMap::new(),
            authz_allowed_count: 0,
            authz_denied_count: 0,
            max_parallel_authz: crate::constants::MAX_PARALLEL_AUTHZ,
            fail_open: false,
            deny_on_uninspectable: true,
            descriptor_load_failed: false,
            ext_authz_cluster: String::new(),
            skip_authz_for_current_request: false,
            cached_request_descriptor: None,
            cached_response_descriptor: None,
            cached_service_method: None,
            cached_http_method: None,
            cached_http_path: None,
            json_buffer: String::new(),
            authz_request_buffer: Vec::new(),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            authz_header_storage: Vec::new(),
            websocket_frame_count: 0,
            is_websocket_connection: false,
            is_websocket_closing: false,
            ws_req_reassembly: WsReassembly::default(),
            ws_resp_reassembly: WsReassembly::default(),
        }
    }
}
