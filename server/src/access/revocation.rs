//! Enforcement of token revocations.
//!
//! Requests check tokens against an in-memory copy of the revocation list,
//! never the database. A background task refreshes the copy every
//! [`REFRESH_INTERVAL`]. A copy that is missing, or that has not been
//! confirmed current for longer than [`MAX_STALENESS`], verifies no token.

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use sea_orm::DatabaseConnection;

use crate::access::Token;
use crate::database::revocation::{self, IndexedSnapshot};
use crate::error::ServerResult;

/// How often the revocation list is checked for changes.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How long after its last successful refresh the revocation list still
/// verifies tokens.
pub const MAX_STALENESS: Duration = Duration::from_secs(120);

/// How often the revocation list is reloaded even if its version is unchanged.
///
/// This picks up edits to the database that did not change the version.
pub const FORCED_RELOAD: Duration = Duration::from_secs(600);

/// The outcome of checking a token against the revocation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {
    /// The token is not revoked.
    Valid,

    /// The token is revoked.
    Revoked,

    /// The revocation list is not loaded or is stale, so the token cannot be
    /// verified.
    Unverified,
}

/// The cached revocation list of a server.
#[derive(Debug, Default)]
pub struct Revocations {
    /// The last revocation list that was loaded.
    cache: RwLock<Option<CachedSnapshot>>,

    /// Whether the cache has been reported as stale since it was last current.
    stale_reported: AtomicBool,
}

/// A loaded revocation list.
#[derive(Debug)]
struct CachedSnapshot {
    /// The revocation list.
    snapshot: Arc<IndexedSnapshot>,

    /// When the revocation list was loaded in full.
    loaded_at: Instant,

    /// When the revocation list was last confirmed to be current.
    verified_at: Instant,
}

impl Revocations {
    /// Checks a token against the cached revocation list at `now`.
    pub fn check(&self, token: &Token, now: Instant) -> TokenStatus {
        let snapshot = {
            let cache = self.cache.read().unwrap();
            match &*cache {
                Some(cached)
                    if now.saturating_duration_since(cached.verified_at) <= MAX_STALENESS =>
                {
                    cached.snapshot.clone()
                }
                _ => {
                    if !self.stale_reported.swap(true, Ordering::Relaxed) {
                        tracing::error!(
                            "The token revocation list is not loaded or is out of date; treating every token as anonymous"
                        );
                    }
                    return TokenStatus::Unverified;
                }
            }
        };

        // A time past `i64::MAX` is dropped. The other time is then the
        // earlier one, and a token left with neither is revoked by any cutoff
        // that applies to it.
        let iat = token.issued_at().and_then(|t| i64::try_from(t).ok());
        let nbf = token.not_before().and_then(|t| i64::try_from(t).ok());

        if snapshot.is_revoked(token.sub(), token.jwt_id(), iat, nbf) {
            TokenStatus::Revoked
        } else {
            TokenStatus::Valid
        }
    }

    /// Brings the cached revocation list up to date at `now`.
    ///
    /// The list is reloaded if its version changed, or if it was last loaded
    /// [`FORCED_RELOAD`] or more ago. On error, the cached list is kept but is
    /// not confirmed current.
    pub async fn refresh(&self, db: &DatabaseConnection, now: Instant) -> ServerResult<()> {
        let cached = self
            .cache
            .read()
            .unwrap()
            .as_ref()
            .filter(|cached| now.saturating_duration_since(cached.loaded_at) < FORCED_RELOAD)
            .map(|cached| cached.snapshot.version());

        if let Some(cached_version) = cached
            && revocation::load_version(db).await? == cached_version
        {
            if let Some(cached) = self.cache.write().unwrap().as_mut() {
                cached.verified_at = now;
            }
        } else {
            let snapshot = revocation::load_snapshot(db).await?;
            tracing::debug!(
                version = snapshot.version,
                revocations = snapshot.revocations.len(),
                "Loaded the token revocation list"
            );
            let snapshot = IndexedSnapshot::new(snapshot, Utc::now().timestamp());
            *self.cache.write().unwrap() = Some(CachedSnapshot {
                snapshot: Arc::new(snapshot),
                loaded_at: now,
                verified_at: now,
            });
        }

        if self.stale_reported.swap(false, Ordering::Relaxed) {
            tracing::error!("The token revocation list is current again; tokens are verified");
        }

        Ok(())
    }
}
