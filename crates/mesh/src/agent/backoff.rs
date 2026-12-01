//! Server-declared retry spacing for the agent's control-plane reporters.
//!
//! A 429 from the hub's identity-keyed request gate carries the honest
//! `Retry-After` (the quota's refill interval). Retrying on the next tick
//! cadence anyway turned denials into a per-tick spray for as long as the
//! bucket stayed empty — five months of clustered WARN lines
//! The gate holds each reporter's pause and logs the pause/resume edges
//! once, per the distinct-reason discipline.

use interflow_core::error::InterflowError;
use std::time::Duration;

/// Parses the hub-declared retry interval out of a rejected-report error
/// (`"… (Retry-After: 20s)"`); the fallback when the rejection came
/// without one (an old hub's fixed 60, or a non-429 shape that happens
/// to match nothing — the caller decides when to consult this).
pub(crate) fn retry_after_from_error(e: &InterflowError, fallback_secs: u64) -> Duration {
    let text = e.to_string();
    if let Some(idx) = text.find("(Retry-After: ") {
        let rest = &text[idx + "(Retry-After: ".len()..];
        if let Some(end) = rest.find('s')
            && let Ok(secs) = rest[..end].trim().parse::<u64>()
        {
            return Duration::from_secs(secs.max(1));
        }
    }
    Duration::from_secs(fallback_secs.max(1))
}

/// Whether an error is a control-plane rate rejection (the reporters only
/// space THESE — every other failure keeps its tick cadence, connection
/// errors most of all: their remedy is the reconnect path, not waiting).
pub(crate) fn is_rate_rejection(e: &InterflowError) -> bool {
    let text = e.to_string();
    text.contains("429") || text.contains("Too Many Requests")
}

/// One reporter's pause state. Cheap to hold per loop; nothing shared —
/// each control-plane path spaces itself against its own denials.
#[derive(Default)]
pub(crate) struct RetryGate {
    paused_until: Option<tokio::time::Instant>,
}

impl RetryGate {
    /// Whether the reporter should skip this tick (still listening to
    /// shutdown/state channels — the pause only spaces the REQUESTS).
    pub(crate) fn paused(&self, now: tokio::time::Instant) -> bool {
        self.paused_until.is_some_and(|until| now < until)
    }

    /// A rejection arrived: if it is a rate rejection, pause for the
    /// hub-declared interval (announcing the pause once per pause).
    pub(crate) fn note_rejection(
        &mut self,
        e: &InterflowError,
        now: tokio::time::Instant,
        node: &str,
        what: &str,
    ) {
        if !is_rate_rejection(e) {
            return;
        }
        let backoff = retry_after_from_error(e, 60);
        let was_paused = self.paused_until.is_some();
        self.paused_until = Some(now + backoff);
        if !was_paused {
            tracing::warn!(
                node,
                what,
                backoff_secs = backoff.as_secs(),
                "control-plane report rate limited — spacing retries by the hub's Retry-After"
            );
        }
    }

    /// A success clears any standing pause (announcing the resume once).
    pub(crate) fn note_success(&mut self, node: &str, what: &str) {
        if self.paused_until.take().is_some() {
            tracing::info!(
                node,
                what,
                "control-plane report resumed after rate-limit pause"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(suffix: &str) -> InterflowError {
        InterflowError::connection(format!(
            "node-status report rejected: 429 Too Many Requests — Too Many Requests{suffix}"
        ))
    }

    /// The suffix parses, the fallback applies without one, and
    /// non-rate errors are never treated as rate rejections.
    #[test]
    fn retry_after_parsing_and_classification() {
        assert_eq!(
            retry_after_from_error(&rejected(" (Retry-After: 20s)"), 60),
            Duration::from_secs(20)
        );
        assert_eq!(
            retry_after_from_error(&rejected(""), 60),
            Duration::from_secs(60)
        );
        assert!(is_rate_rejection(&rejected("")));
        assert!(!is_rate_rejection(&InterflowError::connection(
            "node-status report timed out"
        )));

        let mut gate = RetryGate::default();
        let now = tokio::time::Instant::now();
        assert!(!gate.paused(now));
        gate.note_rejection(&rejected(" (Retry-After: 30s)"), now, "n", "node-status");
        assert!(gate.paused(now + Duration::from_secs(29)));
        assert!(!gate.paused(now + Duration::from_secs(31)));
        // A non-rate rejection does not pause.
        gate.note_success("n", "node-status");
        gate.note_rejection(
            &InterflowError::connection("stream-intent exchange timed out"),
            now,
            "n",
            "stream-intent",
        );
        assert!(!gate.paused(now));
    }
}
