//! Envoy custom stats emitted by the filter via the proxy-wasm metric API.
//!
//! These surface in Envoy's stats sink (e.g. `GET /stats/prometheus`) and are the
//! production visibility layer now that the filter's own logging is minimized to
//! warnings/errors. They use a `wasm_authz_` prefix, distinct from the
//! authz-service's `authz_*` series.
//!
//! proxy-wasm metrics are flat (no labels), so the protocol dimension on the
//! allow/deny counters is encoded as separate named series (grpc/rest/websocket);
//! the "any protocol" total is their PromQL sum.
//!
//! Series:
//!   wasm_authz_allowed_{grpc,rest,websocket}_total   messages allowed + forwarded
//!   wasm_authz_denied_{grpc,rest,websocket}_total    messages denied by the WAF
//!   wasm_authz_dispatch_failed_total                 WAF/authz unreachable
//!   wasm_authz_uninspectable_denied_total            denied (could not inspect) by policy
//!   wasm_authz_latency_ms (histogram)                per-message authz round-trip
//!   wasm_authz_inflight (gauge)                      in-flight authz calls (per worker)
//!   wasm_authz_throttled_total                       batches shrunk by the global in-flight budget
//!
//! Metric IDs are defined once per VM (lazily, idempotent — Envoy dedups by name)
//! and cached. The WASM VM is single-threaded per Envoy worker, so a `thread_local`
//! `Cell` is a lock-free VM-global.

use proxy_wasm::hostcalls;
use proxy_wasm::types::MetricType;
use std::cell::Cell;

/// Origin protocol of the inspected message, used to pick the per-protocol series.
#[derive(Clone, Copy)]
pub enum Proto {
    Grpc = 0,
    Rest = 1,
    Websocket = 2,
}

#[derive(Clone, Copy)]
struct Ids {
    allowed: [u32; 3],
    denied: [u32; 3],
    dispatch_failed: u32,
    uninspectable_denied: u32,
    latency_ms: u32,
    // Only read via `inflight()`, which host-side unit tests compile out.
    #[cfg_attr(test, allow(dead_code))]
    inflight: u32,
    throttled: u32,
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
        // Order matches `Proto as usize`: [grpc, rest, websocket].
        let ids = Ids {
            allowed: [
                counter("wasm_authz_allowed_grpc_total"),
                counter("wasm_authz_allowed_rest_total"),
                counter("wasm_authz_allowed_websocket_total"),
            ],
            denied: [
                counter("wasm_authz_denied_grpc_total"),
                counter("wasm_authz_denied_rest_total"),
                counter("wasm_authz_denied_websocket_total"),
            ],
            dispatch_failed: counter("wasm_authz_dispatch_failed_total"),
            uninspectable_denied: counter("wasm_authz_uninspectable_denied_total"),
            latency_ms: histogram("wasm_authz_latency_ms"),
            inflight: gauge("wasm_authz_inflight"),
            throttled: counter("wasm_authz_throttled_total"),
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
    inc(ids().allowed[proto as usize]);
}

/// A message was denied by the WAF — the stream is terminated / message blocked.
#[inline]
pub fn denied(proto: Proto) {
    inc(ids().denied[proto as usize]);
}

/// An authz dispatch to the WAF cluster failed (WAF/authz unreachable).
#[inline]
pub fn dispatch_failed() {
    inc(ids().dispatch_failed);
}

/// A message could not be inspected (decode failure / unresolved descriptor /
/// oversized) and was denied under the deny-on-uninspectable policy.
#[inline]
pub fn uninspectable_denied() {
    inc(ids().uninspectable_denied);
}

/// Record one message's authz round-trip latency (dispatch → verdict), in ms.
#[inline]
pub fn latency_ms(ms: u64) {
    let id = ids().latency_ms;
    if id != UNSET {
        let _ = hostcalls::record_metric(id, ms);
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
