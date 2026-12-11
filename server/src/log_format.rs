//! The format of the server's log output.
//!
//! `ATTICUS_LOG_FORMAT` selects how the `tracing` log lines are written:
//! `text` (the default) or `json`, one JSON object per line for log
//! collectors. It changes neither which lines are written (`RUST_LOG`) nor
//! the plain-text `eprintln!` messages.

use std::env;

use displaydoc::Display;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::registry::LookupSpan;

#[cfg(test)]
mod tests;

/// The variable that selects the log format.
const LOG_FORMAT_VAR: &str = "ATTICUS_LOG_FORMAT";

/// How log lines are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable lines, the default.
    Text,

    /// One JSON object per line, with the event's fields at the top level,
    /// the current span under `span`, and every span it is in, from the
    /// outermost, under `spans`.
    Json,
}

/// An unsupported `ATTICUS_LOG_FORMAT`.
#[derive(Debug, Display)]
pub enum LogFormatError {
    /// ATTICUS_LOG_FORMAT is "{0}", but only "text" and "json" are supported
    Unsupported(String),
}

impl std::error::Error for LogFormatError {}

impl LogFormat {
    /// Reads the format from `ATTICUS_LOG_FORMAT`.
    pub fn from_env() -> Result<Self, LogFormatError> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    /// Reads the format through `var`, which returns the value of an
    /// environment variable.
    ///
    /// An unset or empty variable means [`LogFormat::Text`]. Values are
    /// matched without regard to ASCII case.
    fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self, LogFormatError> {
        match var(LOG_FORMAT_VAR) {
            None => Ok(Self::Text),
            Some(value) if value.is_empty() || value.eq_ignore_ascii_case("text") => Ok(Self::Text),
            Some(value) if value.eq_ignore_ascii_case("json") => Ok(Self::Json),
            Some(value) => Err(LogFormatError::Unsupported(value)),
        }
    }

    /// Returns a layer that writes log lines in this format to `writer`.
    pub fn fmt_layer<S, W>(self, writer: W) -> Box<dyn Layer<S> + Send + Sync>
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
        W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
    {
        match self {
            Self::Text => tracing_subscriber::fmt::layer().with_writer(writer).boxed(),
            Self::Json => tracing_subscriber::fmt::layer()
                .json()
                .flatten_event(true)
                .with_current_span(true)
                .with_span_list(true)
                .with_writer(writer)
                .boxed(),
        }
    }
}
