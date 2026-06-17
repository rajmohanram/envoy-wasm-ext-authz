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

/// Precomputed per-method routing data (P1 optimization).
///
/// Built once when the descriptor pool loads (`utils::build_route_table`) and
/// shared read-only across all HTTP contexts via `Arc`. Replaces the two
/// per-request linear descriptor scans (`auto_detect_message_types` +
/// `extract_http_annotation_from_path`, each O(services × methods)) with a
/// single hash lookup keyed by the canonical gRPC path `/{service}/{method}`.
#[derive(Debug, Clone)]
pub struct RouteEntry {
    /// Fully-qualified request message type (`method.input()`).
    pub request_type: String,
    /// Fully-qualified response message type (`method.output()`).
    pub response_type: String,
    /// Unary / server / client / bidirectional.
    pub method_type: GrpcMethodType,
    /// `google.api.http` annotation as `(http_method, http_path)`, if present.
    pub http_annotation: Option<(String, String)>,
}

/// Shared, immutable route table: canonical gRPC path → [`RouteEntry`].
pub type RouteTable = Arc<HashMap<String, RouteEntry>>;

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

/// Classifies a batch (parallel/WebSocket) authorization by transport and
/// direction, so the callback router can handle all four batch variants
/// (gRPC/WS × request/response) with one code path instead of four near-identical
/// arms. `SingleCall` is not a batch and has no `BatchKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchKind {
    /// true for WebSocket frame authz, false for gRPC streaming-message authz.
    pub websocket: bool,
    /// true for the response direction, false for the request direction.
    pub is_response: bool,
}

impl AuthzContext {
    /// Batch classification for the four parallel variants; `None` for `SingleCall`.
    pub fn batch_kind(&self) -> Option<BatchKind> {
        match self {
            AuthzContext::GrpcRequest { .. } => Some(BatchKind {
                websocket: false,
                is_response: false,
            }),
            AuthzContext::GrpcResponse { .. } => Some(BatchKind {
                websocket: false,
                is_response: true,
            }),
            AuthzContext::WebSocketRequest { .. } => Some(BatchKind {
                websocket: true,
                is_response: false,
            }),
            AuthzContext::WebSocketResponse { .. } => Some(BatchKind {
                websocket: true,
                is_response: true,
            }),
            AuthzContext::SingleCall { .. } => None,
        }
    }

    /// Sequence index for logging: message index (gRPC) or frame index (WebSocket).
    pub fn batch_index(&self) -> usize {
        match self {
            AuthzContext::GrpcRequest { message_index, .. }
            | AuthzContext::GrpcResponse { message_index, .. } => *message_index,
            AuthzContext::WebSocketRequest { frame_index, .. }
            | AuthzContext::WebSocketResponse { frame_index, .. } => *frame_index,
            AuthzContext::SingleCall { .. } => 0,
        }
    }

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
    /// Bytes of the *current* Envoy request-buffer epoch already fed to the frame
    /// extractor on the streaming path. While the filter is paused for authz
    /// (StopIterationAndBuffer), Envoy retains the buffer and re-presents it on the
    /// next callback (e.g. the EOS half-close); reading from offset 0 would
    /// re-extract and re-authorize the same message. We read only `[consumed,
    /// body_size)`, set this to `body_size` while paused, and reset to 0 once the
    /// buffer drains (a Continue, or a resume after authz completes).
    pub request_stream_consumed: usize,
    pub response_buffer: Vec<u8>,
    /// Response-direction analogue of `request_stream_consumed` (streaming responses).
    pub response_stream_consumed: usize,
    pub message_count: usize,
    /// Descriptor pool wrapped in Arc to avoid cloning on every HTTP context creation
    /// This significantly reduces memory allocation overhead per request
    pub descriptor_pool: Option<Arc<DescriptorPool>>,
    /// Precomputed route table (P1), shared read-only from the root context.
    /// `None` until the descriptor pool has loaded.
    pub routes: Option<RouteTable>,
    pub request_message_type: Option<String>,
    pub response_message_type: Option<String>,
    pub grpc_method_type: Option<GrpcMethodType>,
    pub grpc_service_path: Option<String>,
    /// Set once at the request header phase when a gRPC stream is forwarded
    /// UNINSPECTED (header-phase descriptor miss under `deny_on_uninspectable=false`).
    /// Short-circuits the request/response body and trailer handlers to
    /// `Action::Continue` so the bypassed stream is never re-routed into the
    /// REST authz path (its `grpc_method_type` is `None`, which those handlers
    /// otherwise treat as non-gRPC traffic).
    pub grpc_forward_uninspected: bool,

    // ===== AUTHORIZATION TRACKING (UNIFIED SYSTEM) =====
    pub authz_enabled: bool,

    /// Unified authorization tracking for all types (gRPC, WebSocket, non-gRPC)
    /// Maps call_id → AuthzContext for type-safe tracking
    /// Replaces legacy separate HashMaps and boolean flags
    pub pending_authz: HashMap<u32, AuthzContext>,

    /// Verdict tallies for the request-direction batch (gRPC streaming request
    /// messages, WebSocket client→server frames).
    pub request_verdicts: BatchVerdicts,

    /// Verdict tallies for the response-direction batch (gRPC streaming response
    /// messages, WebSocket server→client frames).
    pub response_verdicts: BatchVerdicts,

    /// Max in-flight authz calls per stream (messages collected+dispatched per
    /// body callback). Configurable via `max_parallel_authz` (default
    /// `MAX_PARALLEL_AUTHZ`); the batch cap that bounds per-stream concurrency.
    pub max_parallel_authz: usize,

    /// Per-message authz HTTP call timeout, in milliseconds. Configurable via
    /// `authz_timeout_ms` (default `DEFAULT_AUTHZ_TIMEOUT_MS`). Bounds how long a
    /// single message's stream is stalled waiting on the WAF verdict.
    pub authz_timeout_ms: u64,

    /// Per-message authz inspection cap, in bytes. A message whose authz body
    /// exceeds this is denied (fail-closed) / allowed-uninspected (fail-open) —
    /// a body too large to inspect is not forwarded blind. Configurable via
    /// `max_authz_request_bytes` (default `DEFAULT_MAX_AUTHZ_REQUEST_SIZE`,
    /// hard-capped at `MAX_BODY_SIZE`).
    pub max_authz_request_size: usize,

    // Failure mode handling
    pub fail_open: bool,
    /// When true (default), deny messages that cannot be inspected (decode
    /// failure, unresolved descriptor, compressed); when false, allow them.
    pub deny_on_uninspectable: bool,
    /// `authz_direction`: when false (default, "request") only the client→server
    /// direction is inspected and forwarded to the authz service; when true
    /// ("both") server→client responses are inspected too.
    pub inspect_responses: bool,
    pub descriptor_load_failed: bool,

    /// True once this stream has emitted a terminal local response (deny /
    /// status). proxy-wasm permits a single local reply per stream; in a
    /// streaming batch several denied-message callbacks can each try to respond,
    /// so the first wins and the rest are suppressed. Per-stream; never reset.
    pub responded: bool,

    /// True once the upstream response headers have been forwarded downstream
    /// (we returned `Continue` from `on_http_response_headers`). After that a
    /// fresh local reply is invalid — the `:status` is already committed — so a
    /// denial must instead **reset** the stream. Covers any denial in the
    /// response phase, including a bidi request-message denial that lands after
    /// the server has begun responding.
    pub response_started: bool,

    // Envoy cluster configuration
    pub ext_authz_cluster: String,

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

    // Phase 2: Buffer reuse — reusable scratch for protobuf→JSON serialization.
    // (P5 removed the separate authz_request_buffer staging copy; the JSON in
    // json_buffer is dispatched directly to the WAF.)
    pub json_buffer: String,

    // Header forwarding (for authz requests)
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,

    // Phase 3: Header storage (to avoid Box::leak memory leaks)
    // Stores owned strings for authz headers to avoid permanent memory leaks
    pub authz_header_storage: Vec<(String, String)>,

    // P3: per-stream gRPC authz header template. The WAF header set is identical
    // for every message of a stream in a given direction (only the JSON body
    // changes), so it is built once and reused — avoiding a full header-set
    // clone + rebuild per message in a streaming batch. Reset when new
    // request/response headers arrive. Only the gRPC path uses these; the
    // REST (single-call) and WebSocket (per-frame opcode varies) paths do not.
    pub authz_headers_request: Option<Vec<(String, String)>>,
    pub authz_headers_response: Option<Vec<(String, String)>>,
    /// W2: per-direction WebSocket authz header templates. Connection-constant
    /// headers are built once; only content-type + x-websocket-opcode are patched
    /// per frame, replacing the ~9 String allocs/frame the old path did.
    pub ws_authz_headers_request: Option<Vec<(String, String)>>,
    pub ws_authz_headers_response: Option<Vec<(String, String)>>,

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

/// Allow/deny tallies for one direction's in-flight authorization batch.
///
/// Request- and response-direction batches can be pending at the same time on a
/// bidirectional stream (gRPC bidi, WebSocket after upgrade). Each direction
/// must keep its own tallies: with a single shared pair, a denial in one
/// direction could block the other direction's resume, and the shared reset on
/// the first batch's completion could erase a real denial before the second
/// batch's completion check ran.
#[derive(Debug, Default, Clone, Copy)]
pub struct BatchVerdicts {
    /// Messages in this direction's batch allowed by the authz service.
    pub allowed: usize,
    /// Messages in this direction's batch denied by the authz service.
    pub denied: usize,
}

impl GrpcAuthzFilter {
    /// Batch verdict tallies for one direction (`is_response`: response vs
    /// request). Used by the parallel gRPC and WebSocket callback handlers.
    pub(crate) fn verdicts_mut(&mut self, is_response: bool) -> &mut BatchVerdicts {
        if is_response {
            &mut self.response_verdicts
        } else {
            &mut self.request_verdicts
        }
    }

    /// Claim the single permitted terminal local response for this stream.
    /// Returns `true` exactly once (the first caller); every later caller gets
    /// `false` so it can suppress a duplicate `send_http_response`.
    pub(crate) fn begin_response(&mut self) -> bool {
        if self.responded {
            return false;
        }
        self.responded = true;
        true
    }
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
            request_stream_consumed: 0,
            response_buffer: Vec::new(),
            response_stream_consumed: 0,
            message_count: 0,
            descriptor_pool: None,
            routes: None,
            request_message_type: None,
            response_message_type: None,
            grpc_method_type: None,
            grpc_service_path: None,
            grpc_forward_uninspected: false,
            authz_enabled: true,
            pending_authz: HashMap::new(),
            request_verdicts: BatchVerdicts::default(),
            response_verdicts: BatchVerdicts::default(),
            max_parallel_authz: crate::constants::MAX_PARALLEL_AUTHZ,
            authz_timeout_ms: crate::constants::DEFAULT_AUTHZ_TIMEOUT_MS,
            max_authz_request_size: crate::constants::DEFAULT_MAX_AUTHZ_REQUEST_SIZE,
            fail_open: false,
            deny_on_uninspectable: true,
            // Tests exercise both directions by default; production default is
            // "request" (set in on_configure).
            inspect_responses: true,
            descriptor_load_failed: false,
            responded: false,
            response_started: false,
            ext_authz_cluster: String::new(),
            cached_request_descriptor: None,
            cached_response_descriptor: None,
            cached_service_method: None,
            cached_http_method: None,
            cached_http_path: None,
            json_buffer: String::new(),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            authz_header_storage: Vec::new(),
            authz_headers_request: None,
            authz_headers_response: None,
            ws_authz_headers_request: None,
            ws_authz_headers_response: None,
            websocket_frame_count: 0,
            is_websocket_connection: false,
            is_websocket_closing: false,
            ws_req_reassembly: WsReassembly::default(),
            ws_resp_reassembly: WsReassembly::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::GrpcAuthzFilter;

    #[test]
    fn begin_response_grants_the_terminal_reply_exactly_once() {
        let mut f = GrpcAuthzFilter::test_default();
        assert!(!f.responded);
        assert!(f.begin_response(), "first terminal response is permitted");
        assert!(f.responded);
        assert!(
            !f.begin_response(),
            "a second response in the same stream is suppressed"
        );
        assert!(
            !f.begin_response(),
            "and stays suppressed for every later denied-message callback"
        );
    }
}
