//! VM-wide (per Envoy worker) in-flight authorization budget.
//!
//! `max_parallel_authz` caps in-flight authz calls **per stream**; without a
//! global cap the worst case is streams × per-stream cap concurrent subrequests
//! to the authz cluster, which overruns its circuit breakers and turns overload
//! into dispatch failures — in fail-closed mode that denies genuine traffic
//! (exactly the false-drop scenario the WAF inspection contract forbids).
//!
//! This module tracks in-flight authz calls across ALL HTTP contexts in this VM.
//! Each Envoy worker thread runs its own single-threaded WASM VM, so a
//! `thread_local` `Cell` is a lock-free VM-global (same pattern as `metrics`).
//!
//! The cap is **soft**: every stream is always granted a batch of at least 1 per
//! body callback so paused streams keep making progress (no deadlock), and the
//! number of streams is itself bounded by Envoy's connection/stream limits. At
//! saturation, per-callback batches shrink toward 1 — backpressure instead of a
//! multiplicative blast at the WAF.
//!
//! Accounting invariant: `acquire(1)` on every tracked `pending_authz` insert
//! (see `GrpcAuthzFilter::track_authz_call`), `release(1)` when the callback
//! removes the entry, and `release(n)` for entries still pending when a context
//! is torn down (`on_done`) — those callbacks never arrive.

use std::cell::Cell;

thread_local! {
    static IN_FLIGHT: Cell<usize> = const { Cell::new(0) };
    static CAP: Cell<usize> = const { Cell::new(crate::constants::MAX_GLOBAL_INFLIGHT_AUTHZ) };
}

/// Set the per-worker in-flight cap from plugin configuration (minimum 1).
pub fn set_cap(cap: usize) {
    CAP.with(|c| c.set(cap.max(1)));
}

/// Current number of in-flight authz calls in this VM.
pub fn in_flight() -> usize {
    IN_FLIGHT.with(|c| c.get())
}

/// Publish the gauge to Envoy stats. No-op under `cfg(test)`: host-side unit
/// tests have no proxy-wasm host functions to call.
fn publish_gauge(now: usize) {
    #[cfg(not(test))]
    crate::metrics::inflight(now as u64);
    #[cfg(test)]
    let _ = now;
}

/// Record `n` newly dispatched authz call(s).
pub fn acquire(n: usize) {
    let now = IN_FLIGHT.with(|c| {
        c.set(c.get() + n);
        c.get()
    });
    publish_gauge(now);
}

/// Record completion of `n` call(s) — verdict callback received, or the owning
/// context was destroyed with the call still pending.
pub fn release(n: usize) {
    let now = IN_FLIGHT.with(|c| {
        let v = c.get().saturating_sub(n);
        c.set(v);
        v
    });
    publish_gauge(now);
}

/// Per-callback batch size for one stream: the configured per-stream cap,
/// shrunk to the remaining global budget, but never below 1 (progress
/// guarantee — see module docs on why the cap is soft).
pub fn effective_batch(per_stream: usize) -> usize {
    let remaining = CAP.with(|c| c.get()).saturating_sub(in_flight());
    per_stream.min(remaining.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tests share the thread_local; each test restores a clean state.
    fn reset() {
        release(in_flight());
        set_cap(crate::constants::MAX_GLOBAL_INFLIGHT_AUTHZ);
    }

    #[test]
    fn effective_batch_is_per_stream_cap_when_budget_free() {
        reset();
        set_cap(100);
        assert_eq!(effective_batch(50), 50);
    }

    #[test]
    fn effective_batch_shrinks_to_remaining_budget() {
        reset();
        set_cap(100);
        acquire(80);
        assert_eq!(effective_batch(50), 20);
        release(80);
    }

    #[test]
    fn effective_batch_never_below_one() {
        reset();
        set_cap(10);
        acquire(10);
        assert_eq!(effective_batch(50), 1, "progress guarantee at saturation");
        acquire(5); // soft cap: over-budget from the ≥1 guarantee
        assert_eq!(effective_batch(50), 1);
        release(15);
    }

    #[test]
    fn release_saturates_at_zero() {
        reset();
        release(100);
        assert_eq!(in_flight(), 0);
    }
}
