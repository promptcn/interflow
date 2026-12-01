//! Interflow error types.

use thiserror::Error;

/// Carrier for the root-cause chain of semantic errors.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The Interflow error type.
///
/// Two kinds of variants:
/// - **Typed source**: underlying errors converted via `#[from]`, with the
///   `source()` chain fully preserved;
/// - **Semantic variants** ([`InterflowError::Config`] etc.): carry a
///   human-readable `message` and an optional `#[source]` root cause. The
///   semantic category decides caller behavior — the supervisor treats only
///   [`InterflowError::Config`] as unrecoverable (see
///   [`InterflowError::is_fatal`]); everything else goes into backoff retry.
///
/// Build semantic variants with the same-named lowercase constructors
/// ([`InterflowError::config`] etc.); when wrapping an underlying error use
/// `.with_source(e)` to preserve the root-cause chain instead of flattening
/// `{e}` into the message.
#[derive(Error, Debug)]
pub enum InterflowError {
    /// IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Hyper runtime error (h2 handshake / request dispatch).
    #[error("Hyper error: {0}")]
    Hyper(#[from] hyper::Error),

    /// TOML parse error.
    #[error("TOML parse error: {0}")]
    Serialization(#[from] toml::de::Error),

    /// JSON serialization / deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Background task join error.
    #[error("task join error: {0}")]
    JoinError(#[from] tokio::task::JoinError),

    /// Optimistic-concurrency conflict: the target changed between the
    /// caller's read and this write, so the caller's freshness token is
    /// stale. Re-read and reconcile — retrying the same write can never
    /// succeed (the editor changed-on-disk guard; the same answer k8s
    /// `resourceVersion` converges on).
    #[error("conflict: {message}")]
    Conflict {
        /// Human-readable description naming what changed underneath.
        message: String,
    },

    /// Configuration error (load / validate / assembly failure). Unrecoverable.
    #[error("configuration error: {message}")]
    Config {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// Connection error (failure to establish / maintain the connection to the hub). Retryable.
    #[error("connection error: {message}")]
    Connection {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// Protocol error (peer behavior violating protocol rules).
    #[error("protocol error: {message}")]
    Protocol {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// Stream error (single-stream operation failure; does not escalate to a connection-level failure).
    #[error("stream error: {message}")]
    Stream {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// Registration error (the hub rejected the agent's registration).
    #[error("registration error: {message}")]
    Registration {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// mTLS trust failure: this machine's anchor/credential and the peer's
    /// certificates did not establish trust (either direction — the local
    /// anchor rejected the peer, or the peer rejected the local credential).
    /// Waiting cannot heal it: only a material change (re-importing the
    /// pack, rotating, re-publishing) can. Faces classify on this variant
    /// to say "trust mismatch" instead of the lying "unreachable"
    /// (2026-11-13 hub-observation dead-trust-anchor backlog).
    #[error("trust mismatch: {message}")]
    TrustMismatch {
        /// Human-readable description.
        message: String,
        /// Root cause, if any.
        #[source]
        source: Option<BoxError>,
    },

    /// A resource the operation must move or rename is held open by
    /// another process (Windows: `ERROR_ACCESS_DENIED` / sharing
    /// violation; unix: `EBUSY`) and a bounded retry did not clear it —
    /// commonly an antivirus/sync scan or an in-flight observation cycle
    /// with files open inside the tree. Waiting CAN heal it, so faces
    /// classify on this variant to offer retry (and name the manual
    /// escape hatch) instead of the lying bare "IO error"
    /// (2026-11-14 deployment-forget Windows rename race).
    #[error("held by another process: {message}")]
    Held {
        /// Human-readable description (carries its prescription).
        message: String,
        /// The refusal itself, if any.
        #[source]
        source: Option<BoxError>,
    },
}

impl InterflowError {
    /// Builds a configuration error.
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a connection error.
    pub fn connection(message: impl Into<String>) -> Self {
        Self::Connection {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a protocol error.
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a stream error.
    pub fn stream(message: impl Into<String>) -> Self {
        Self::Stream {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a registration error.
    pub fn registration(message: impl Into<String>) -> Self {
        Self::Registration {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a trust-mismatch error (mTLS trust failure; see
    /// [`InterflowError::TrustMismatch`]).
    pub fn trust_mismatch(message: impl Into<String>) -> Self {
        Self::TrustMismatch {
            message: message.into(),
            source: None,
        }
    }

    /// Builds a held-by-another-process error (see
    /// [`InterflowError::Held`]).
    pub fn held(message: impl Into<String>) -> Self {
        Self::Held {
            message: message.into(),
            source: None,
        }
    }

    /// Attaches a root cause: preserves the `source()` chain so logs can expand the full causality.
    ///
    /// Only semantic variants accept a root cause; typed-source variants
    /// already carry one and are returned as-is.
    #[must_use]
    pub fn with_source(self, source: impl Into<BoxError>) -> Self {
        let source = Some(source.into());
        match self {
            Self::Config { message, .. } => Self::Config { message, source },
            Self::Connection { message, .. } => Self::Connection { message, source },
            Self::Protocol { message, .. } => Self::Protocol { message, source },
            Self::Stream { message, .. } => Self::Stream { message, source },
            Self::Registration { message, .. } => Self::Registration { message, source },
            Self::TrustMismatch { message, .. } => Self::TrustMismatch { message, source },
            Self::Held { message, .. } => Self::Held { message, source },
            other => other,
        }
    }

    /// Whether this is an unrecoverable error (the supervisor decides not to retry and exits directly based on this).
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Config { .. })
    }
}

/// The common Interflow Result alias.
pub type Result<T> = std::result::Result<T, InterflowError>;
