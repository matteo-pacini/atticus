//! Retrying failed pushes: the settings, the waits, which errors are worth
//! another try, and when a push stops trying.

use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU32;
use std::time::Duration;

use anyhow::{Error, Result, ensure};
use clap::Args;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::api::ApiError;

#[cfg(test)]
mod tests;

/// The number of tries when neither a flag nor the configuration sets it.
const DEFAULT_TRIES: u32 = 5;

/// The wait before the second try when neither a flag nor the configuration
/// sets it.
const DEFAULT_RETRY_WAIT: Duration = Duration::from_secs(10);

/// The shortest wait before the second try that can be configured.
const MIN_RETRY_WAIT: Duration = Duration::from_secs(1);

/// The longest wait between two tries, unless the first wait is longer.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// How failed uploads are retried: the flags of `push` and `watch-store`, and
/// the `[push]` table of the configuration file.
#[derive(Debug, Clone, Default, Args, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct RetrySettings {
    /// How many times to try each upload, the first try included (default: 5).
    ///
    /// 1 turns retrying off. `tries` in the `[push]` table of the
    /// configuration file changes the default.
    #[clap(long, value_name = "N")]
    #[serde(skip_serializing_if = "Option::is_none")]
    tries: Option<NonZeroU32>,

    /// How long to wait before the second try, e.g. `20s` (default: 10s).
    ///
    /// The wait doubles after each further failure, up to 60 seconds. It must
    /// be at least 1 second. `retry-wait` in the `[push]` table of the
    /// configuration file changes the default.
    #[clap(long, value_name = "TIME", value_parser = parse_retry_wait)]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_retry_wait",
        deserialize_with = "deserialize_retry_wait"
    )]
    retry_wait: Option<Duration>,
}

impl RetrySettings {
    /// Returns the policy these flags select, taking what they leave out from
    /// `config`, then from the defaults.
    pub fn policy(&self, config: Option<&Self>) -> RetryPolicy {
        RetryPolicy {
            tries: self
                .tries
                .or(config.and_then(|c| c.tries))
                .map_or(DEFAULT_TRIES, NonZeroU32::get),
            first_wait: self
                .retry_wait
                .or(config.and_then(|c| c.retry_wait))
                .unwrap_or(DEFAULT_RETRY_WAIT),
        }
    }
}

fn parse_retry_wait(s: &str) -> Result<Duration> {
    let wait = humantime::parse_duration(s)?;
    ensure!(wait >= MIN_RETRY_WAIT, "the wait must be at least 1 second");
    Ok(wait)
}

fn serialize_retry_wait<S: Serializer>(
    wait: &Option<Duration>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    wait.map(|wait| humantime::format_duration(wait).to_string())
        .serialize(serializer)
}

fn deserialize_retry_wait<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    let s = String::deserialize(deserializer)?;
    parse_retry_wait(&s).map(Some).map_err(de::Error::custom)
}

/// How often to try, and how long to wait in between.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    /// The number of tries, the first one included.
    pub tries: u32,

    /// The wait before the second try, without its random part.
    pub first_wait: Duration,
}

impl RetryPolicy {
    /// Returns how long to wait after `failed` tries (at least 1) failed.
    ///
    /// The wait doubles each time, up to a minute or the first wait if that is
    /// longer. Up to a quarter is added at random, so that clients that failed
    /// together don't all return at once.
    pub fn wait_after(self, failed: u32) -> Duration {
        let wait = self
            .first_wait
            .saturating_mul(2u32.saturating_pow(failed - 1))
            .min(self.first_wait.max(MAX_WAIT));

        // Each `RandomState` has its own keys, so hashing nothing gives a
        // random number.
        let random = RandomState::new().hash_one(()) as f64 / u64::MAX as f64;
        wait.saturating_add((wait / 4).mul_f64(random))
    }
}

/// Returns whether a request that failed with `error` may succeed later.
///
/// This holds for a server that has already answered this client's question
/// about missing paths. Such a server has accepted the token, so a 401 or 403
/// is temporary too: ours rejects valid tokens for a while after its database
/// was down.
///
/// An upload that failed because the local path couldn't be read also looks
/// temporary here; the caller has to rule that out.
pub fn is_temporary(error: &Error) -> bool {
    if let Some(error) = error.downcast_ref::<ApiError>() {
        return matches!(
            error.status().as_u16(),
            401 | 403 | 408 | 429 | 499 | 500..=599
        );
    }

    let Some(http) = error.downcast_ref::<reqwest::Error>() else {
        return false;
    };
    let permanent = http.is_builder()
        || http.is_redirect()
        // A complete reply that made no sense, unlike one that was cut off.
        || error
            .chain()
            .filter_map(|cause| cause.downcast_ref::<serde_json::Error>())
            .any(|e| !e.is_eof());
    !permanent
}

/// Returns whether `error` is the server rejecting the token.
pub fn is_rejection(error: &Error) -> bool {
    error
        .downcast_ref::<ApiError>()
        .is_some_and(|e| matches!(e.status().as_u16(), 401 | 403))
}

/// Describes the cause of a temporary error in a few plain words.
pub fn describe(error: &Error) -> String {
    if let Some(error) = error.downcast_ref::<ApiError>() {
        return match error {
            ApiError::Structured(..) => error.to_string(),
            // The body may be a proxy's whole HTML page.
            ApiError::Unstructured(status, _) => match status.canonical_reason() {
                Some(reason) => format!("HTTP {} {reason}", status.as_u16()),
                None => format!("HTTP {}", status.as_u16()),
            },
        };
    }

    if error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|e| e.is_connect() && e.is_timeout())
    {
        return "connection timed out".to_string();
    }

    let mut cause = error.root_cause().to_string();
    // "Connection refused (os error 111)"
    if let Some(end) = cause.find(" (os error ") {
        cause.truncate(end);
        if let Some(first) = cause.get_mut(..1) {
            first.make_ascii_lowercase();
        }
    }
    cause
}

/// The step at which a try failed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    /// Asking the server which paths are missing.
    Question,

    /// Uploading a path.
    Upload,
}

/// The error of a request that failed on every try.
#[derive(Clone, Debug)]
pub struct GaveUp {
    /// Why the last try failed.
    pub cause: String,

    /// The number of tries.
    pub tries: u32,

    /// The step at which the last try failed.
    pub step: Step,

    /// [`StopRules::new_uploads`] when the first try failed.
    pub new_uploads: usize,
}

impl std::error::Error for GaveUp {}

impl fmt::Display for GaveUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = if self.tries == 1 { "try" } else { "tries" };
        write!(f, "{} (gave up after {} {s})", self.cause, self.tries)
    }
}

/// Decides how much effort the paths not yet started still get, so that a
/// long queue doesn't spend hours on a server that keeps failing.
///
/// When a request has failed on all its tries and nothing new was uploaded
/// since its first failure:
///
/// - if the server didn't answer the question about missing paths, the push
///   stops for good;
/// - if it did, but the upload failed, each path gets a single try until an
///   upload succeeds.
///
/// So one bad path changes nothing as long as another upload finishes
/// meanwhile. Neither does a request that had only one try, which says little
/// about the server.
#[derive(Debug, Default)]
pub struct StopRules {
    new_uploads: usize,
    mode: Mode,
}

#[derive(Debug, Default)]
enum Mode {
    #[default]
    AllTries,
    OneTry,
    Stopped(GaveUp),
}

impl StopRules {
    /// Returns the number of uploads that sent the server something new.
    pub fn new_uploads(&self) -> usize {
        self.new_uploads
    }

    /// Records an upload that sent the server something new. A path that the
    /// server already had doesn't count: it can succeed with full storage.
    pub fn uploaded(&mut self) {
        self.new_uploads += 1;
        if matches!(self.mode, Mode::OneTry) {
            self.mode = Mode::AllTries;
        }
    }

    /// Records a request that failed on all its tries. `one_try` allows the
    /// single-try rule. Returns whether this changed what later paths get.
    pub fn gave_up(&mut self, error: &GaveUp, one_try: bool) -> bool {
        if error.tries == 1 || error.new_uploads != self.new_uploads {
            return false;
        }
        match (error.step, &self.mode) {
            (_, Mode::Stopped(_)) | (Step::Upload, Mode::OneTry) => return false,
            (Step::Upload, _) if !one_try => return false,
            (Step::Upload, _) => self.mode = Mode::OneTry,
            (Step::Question, _) => self.mode = Mode::Stopped(error.clone()),
        }
        true
    }

    /// Returns whether a path that starts now gets a single try.
    pub fn one_try(&self) -> bool {
        matches!(self.mode, Mode::OneTry)
    }

    /// Returns the error that stopped the push, if any.
    pub fn stopped(&self) -> Option<&GaveUp> {
        match &self.mode {
            Mode::Stopped(error) => Some(error),
            _ => None,
        }
    }
}
