//! Envoy custom stats emitted by the filter via the proxy-wasm metric API.
//!
//! These surface in Envoy's stats sink (e.g. `GET /stats/prometheus`) and are the
//! production visibility layer now that the filter's own logging is minimized to
//! warnings/errors. They use a `wasm_authz_` prefix, distinct from the
//! authz-service's `authz_*` series.
//!
//! proxy-wasm metrics are flat (no labels), so the protocol dimension on the
//! allow/deny counters is encoded as separate named series — gRPC split by
//! streaming sub-type, REST split by JSON-vs-other, plus websocket; the "any
//! protocol" or "all gRPC" totals are their PromQL sums.
//!
//! Series:
//!   wasm_authz_allowed_{grpc_unary,grpc_client_stream,grpc_server_stream,
//!                       grpc_bidi_stream,websocket,rest_json,others}_total
//!                                                    messages allowed + forwarded
//!   wasm_authz_denied_{…same 7…}_total               messages denied by the WAF
//!   wasm_authz_allowed_total                         all allowed (sum over protocols)
//!   wasm_authz_denied_total                          all denied (sum over protocols)
//!   wasm_authz_dispatch_failed_total                 WAF/authz unreachable
//!   wasm_authz_uninspectable_denied_total            denied (could not inspect) by policy
//!   wasm_authz_uninspectable_{frame_incomplete,decode_failed,descriptor_unavailable,
//!                             unknown_codec,decompress_failed,annotation_missing,
//!                             websocket_frame_invalid}_total
//!                                                    why a message was uninspectable
//!   wasm_authz_uninspectable_allowed_total           forwarded uninspected (deny_on_uninspectable=false)
//!   wasm_authz_uninspectable_allowed_{frame_incomplete,decode_failed,descriptor_unavailable,
//!                             unknown_codec,decompress_failed,annotation_missing,
//!                             websocket_frame_invalid}_total
//!                                                    which reason was forwarded uninspected (WAF bypass)
//!   wasm_authz_latency_ms (histogram)                per-message authz round-trip (Authz+WAF+network)
//!   wasm_authz_transcode_grpc_us (histogram)         gRPC decompress+decode+JSON, WASM-introduced
//!   wasm_authz_frame_decode_websocket_us (histogram) WS frame parse+unmask+reassemble, WASM-introduced
//!   wasm_authz_inflight (gauge)                      in-flight authz calls (per worker)
//!   wasm_authz_throttled_total                       batches shrunk by the global in-flight budget
//!   wasm_authz_mode_fail_close (gauge)              1 when operating fail-closed, else 0
//!   wasm_authz_mode_fail_open (gauge)              1 when operating fail-open, else 0
//!
//! Metric IDs are defined once per VM (lazily, idempotent — Envoy dedups by name)
//! and cached. The WASM VM is single-threaded per Envoy worker, so a `thread_local`
//! `Cell` is a lock-free VM-global.

use proxy_wasm::hostcalls;
use proxy_wasm::types::MetricType;
use std::cell::Cell;

/// Traffic class of the inspected message, used to pick the per-protocol series.
/// gRPC is split by streaming sub-type; non-gRPC is split into JSON vs everything
/// else, with WebSocket frames kept as their own class. The classification is
/// computed by `GrpcAuthzFilter::message_proto`.
#[derive(Clone, Copy)]
pub enum Proto {
    GrpcUnary = 0,
    GrpcClientStream = 1,
    GrpcServerStream = 2,
    GrpcBidiStream = 3,
    Websocket = 4,
    RestJson = 5,
    Others = 6,
}

/// Why a message could not be inspected, breaking down the `uninspectable_denied`
/// umbrella so a dashboard can tell a stale descriptor (operator action) apart
/// from an unsupported codec (a client using e.g. snappy — surfaces real demand
/// we'd otherwise be blind to) or a decode failure (proto drift). Order matches
/// the `uninspectable_reason` counter array.
#[derive(Clone, Copy)]
pub enum UninspectableReason {
    FrameIncomplete = 0,
    DecodeFailed = 1,
    DescriptorUnavailable = 2,
    UnknownCodec = 3,
    DecompressFailed = 4,
    /// Method resolved in the descriptor but carries no `google.api.http`
    /// annotation, so there is no REST mapping to present to the WAF.
    AnnotationMissing = 5,
    /// A WebSocket frame could not be parsed / failed RFC 6455 validation
    /// (malformed frame, masking violation, orphan continuation), so its payload
    /// could not be inspected.
    WebSocketFrameInvalid = 6,
}

#[derive(Clone, Copy)]
struct Ids {
    allowed: [u32; 7],
    denied: [u32; 7],
    // Protocol-agnostic grand totals, incremented alongside the per-protocol
    // series on every verdict so a dashboard/alert can use them directly without
    // a PromQL sum over the per-protocol names.
    allowed_total: u32,
    denied_total: u32,
    dispatch_failed: u32,
    uninspectable_denied: u32,
    // Per-reason breakdown of `uninspectable_denied`; order = `UninspectableReason`.
    uninspectable_reason: [u32; 7],
    // Messages forwarded UNINSPECTED under deny_on_uninspectable=false (a deliberate
    // WAF bypass). Total + per-reason breakdown; order = `UninspectableReason`. Every
    // uninspectable reason is forwardable under the flag, so any slot may increment.
    uninspectable_allowed: u32,
    uninspectable_allowed_reason: [u32; 7],
    latency_ms: u32,
    // WASM-introduced latency, isolated from the authz round-trip (latency_ms):
    // gRPC proto→JSON transcode (decompress+decode+serialize) and WebSocket frame
    // decode (parse+unmask+reassemble). REST/Others forward the body raw, so they
    // have no transcode step and no series here.
    transcode_grpc_us: u32,
    frame_decode_websocket_us: u32,
    // Only read via `inflight()`, which host-side unit tests compile out.
    #[cfg_attr(test, allow(dead_code))]
    inflight: u32,
    throttled: u32,
    // Operating-mode gauges (mutually exclusive 0/1), set once at config time.
    // Only set via `mode()`, which host-side unit tests compile out.
    #[cfg_attr(test, allow(dead_code))]
    mode_fail_close: u32,
    #[cfg_attr(test, allow(dead_code))]
    mode_fail_open: u32,
}

thread_local! {
    static IDS: Cell<Option<Ids>> = const { Cell::new(None) };
}

/// Sentinel for a metric that failed to define — calls on it are skipped.
const UNSET: u32 = u32::MAX;

fn ids() -> Ids {
    IDS.with(|cell| {
        if let Some(ids) = cell.get() {
            return ids;
        }
        let counter = |name| hostcalls::define_metric(MetricType::Counter, name).unwrap_or(UNSET);
        let histogram =
            |name| hostcalls::define_metric(MetricType::Histogram, name).unwrap_or(UNSET);
        let gauge = |name| hostcalls::define_metric(MetricType::Gauge, name).unwrap_or(UNSET);
        // Order matches `Proto as usize`: [grpc_unary, grpc_client_stream,
        // grpc_server_stream, grpc_bidi_stream, websocket, rest_json, others].
        let ids = Ids {
            allowed: [
                counter("wasm_authz_allowed_grpc_unary_total"),
                counter("wasm_authz_allowed_grpc_client_stream_total"),
                counter("wasm_authz_allowed_grpc_server_stream_total"),
                counter("wasm_authz_allowed_grpc_bidi_stream_total"),
                counter("wasm_authz_allowed_websocket_total"),
                counter("wasm_authz_allowed_rest_json_total"),
                counter("wasm_authz_allowed_others_total"),
            ],
            denied: [
                counter("wasm_authz_denied_grpc_unary_total"),
                counter("wasm_authz_denied_grpc_client_stream_total"),
                counter("wasm_authz_denied_grpc_server_stream_total"),
                counter("wasm_authz_denied_grpc_bidi_stream_total"),
                counter("wasm_authz_denied_websocket_total"),
                counter("wasm_authz_denied_rest_json_total"),
                counter("wasm_authz_denied_others_total"),
            ],
            allowed_total: counter("wasm_authz_allowed_total"),
            denied_total: counter("wasm_authz_denied_total"),
            dispatch_failed: counter("wasm_authz_dispatch_failed_total"),
            uninspectable_denied: counter("wasm_authz_uninspectable_denied_total"),
            // Order matches `UninspectableReason as usize`.
            uninspectable_reason: [
                counter("wasm_authz_uninspectable_frame_incomplete_total"),
                counter("wasm_authz_uninspectable_decode_failed_total"),
                counter("wasm_authz_uninspectable_descriptor_unavailable_total"),
                counter("wasm_authz_uninspectable_unknown_codec_total"),
                counter("wasm_authz_uninspectable_decompress_failed_total"),
                counter("wasm_authz_uninspectable_annotation_missing_total"),
                counter("wasm_authz_uninspectable_websocket_frame_invalid_total"),
            ],
            uninspectable_allowed: counter("wasm_authz_uninspectable_allowed_total"),
            // Order matches `UninspectableReason as usize`.
            uninspectable_allowed_reason: [
                counter("wasm_authz_uninspectable_allowed_frame_incomplete_total"),
                counter("wasm_authz_uninspectable_allowed_decode_failed_total"),
                counter("wasm_authz_uninspectable_allowed_descriptor_unavailable_total"),
                counter("wasm_authz_uninspectable_allowed_unknown_codec_total"),
                counter("wasm_authz_uninspectable_allowed_decompress_failed_total"),
                counter("wasm_authz_uninspectable_allowed_annotation_missing_total"),
                counter("wasm_authz_uninspectable_allowed_websocket_frame_invalid_total"),
            ],
            latency_ms: histogram("wasm_authz_latency_ms"),
            transcode_grpc_us: histogram("wasm_authz_transcode_grpc_us"),
            frame_decode_websocket_us: histogram("wasm_authz_frame_decode_websocket_us"),
            inflight: gauge("wasm_authz_inflight"),
            throttled: counter("wasm_authz_throttled_total"),
            mode_fail_close: gauge("wasm_authz_mode_fail_close"),
            mode_fail_open: gauge("wasm_authz_mode_fail_open"),
        };
        cell.set(Some(ids));
        ids
    })
}

#[inline]
fn inc(id: u32) {
    if id != UNSET {
        let _ = hostcalls::increment_metric(id, 1);
    }
}

/// A message was authorized (allowed) and forwarded to the backend.
#[inline]
pub fn allowed(proto: Proto) {
    let ids = ids();
    inc(ids.allowed[proto as usize]);
    inc(ids.allowed_total);
}

/// A message was denied by the WAF — the stream is terminated / message blocked.
#[inline]
pub fn denied(proto: Proto) {
    let ids = ids();
    inc(ids.denied[proto as usize]);
    inc(ids.denied_total);
}

/// An authz dispatch to the WAF cluster failed (WAF/authz unreachable).
#[inline]
pub fn dispatch_failed() {
    inc(ids().dispatch_failed);
}

/// A message could not be inspected and was denied under the deny-on-uninspectable
/// policy. Increments the umbrella counter plus the per-reason series so dashboards
/// can see *why* (stale descriptor vs unsupported codec vs decode failure, …).
#[inline]
pub fn uninspectable_denied(reason: UninspectableReason) {
    let ids = ids();
    inc(ids.uninspectable_denied);
    inc(ids.uninspectable_reason[reason as usize]);
}

/// A message could not be inspected but was forwarded UNINSPECTED to the backend
/// under `deny_on_uninspectable=false` — a deliberate WAF bypass. Increments the
/// umbrella counter plus the per-reason series so dashboards/alerts can track
/// bypass volume by reason without parsing logs.
#[inline]
pub fn uninspectable_allowed(reason: UninspectableReason) {
    let ids = ids();
    inc(ids.uninspectable_allowed);
    inc(ids.uninspectable_allowed_reason[reason as usize]);
}

/// Record one message's authz round-trip latency (dispatch → verdict), in ms.
#[inline]
pub fn latency_ms(ms: u64) {
    let id = ids().latency_ms;
    if id != UNSET {
        let _ = hostcalls::record_metric(id, ms);
    }
}

/// Record the WASM gRPC transcode latency for one message, in microseconds:
/// decompress (if gzip) + protobuf decode + JSON serialize. This is the WASM-
/// introduced cost *before* the authz call is dispatched, so it isolates the
/// plugin's own work from `latency_ms` (the Authz+WAF+network round-trip).
#[inline]
pub fn transcode_grpc_us(us: u64) {
    let id = ids().transcode_grpc_us;
    if id != UNSET {
        let _ = hostcalls::record_metric(id, us);
    }
}

/// Record the WASM WebSocket frame-decode latency for one inspected batch, in
/// microseconds: RFC 6455 frame parse + unmask + reassembly. The WS analogue of
/// `transcode_grpc_us` (WS forwards a raw payload, so there is no transcode).
#[inline]
pub fn frame_decode_websocket_us(us: u64) {
    let id = ids().frame_decode_websocket_us;
    if id != UNSET {
        let _ = hostcalls::record_metric(id, us);
    }
}

/// Publish the current number of in-flight authz calls in this worker's VM.
/// (Unused under `cfg(test)`: the budget module's gauge publication is compiled
/// out for host-side unit tests, which have no proxy-wasm host functions.)
#[cfg_attr(test, allow(dead_code))]
#[inline]
pub fn inflight(now: u64) {
    let id = ids().inflight;
    if id != UNSET {
        let _ = hostcalls::record_metric(id, now);
    }
}

/// A per-callback batch was shrunk by the global in-flight budget — the WAF/
/// authz path is saturated and the filter is applying backpressure.
#[inline]
pub fn throttled() {
    inc(ids().throttled);
}

/// Publish the filter's operating mode as two mutually-exclusive 0/1 gauges
/// (`wasm_authz_mode_fail_close` / `wasm_authz_mode_fail_open`). Set once per
/// worker VM from `on_configure` so the fail-open vs fail-closed posture is
/// visible in Envoy stats. (Compiled out for host-side unit tests, which have no
/// proxy-wasm host functions.)
#[cfg_attr(test, allow(dead_code))]
#[inline]
pub fn mode(fail_open: bool) {
    let ids = ids();
    let (close_val, open_val) = if fail_open { (0, 1) } else { (1, 0) };
    if ids.mode_fail_close != UNSET {
        let _ = hostcalls::record_metric(ids.mode_fail_close, close_val);
    }
    if ids.mode_fail_open != UNSET {
        let _ = hostcalls::record_metric(ids.mode_fail_open, open_val);
    }
}
