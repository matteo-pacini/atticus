//! Misc utilities.

use std::future::Future;

use tokio::task;

#[cfg(test)]
mod tests;

/// Runs a future when dropped.
///
/// This is used to clean up external resources that are
/// difficult to correctly model using ownerships.
pub struct Finally<F: Future + Send + 'static>
where
    F::Output: Send + 'static,
{
    f: Option<F>,
}

impl<F: Future + Send + 'static> Finally<F>
where
    F::Output: Send + 'static,
{
    #[must_use]
    pub fn new(f: F) -> Self {
        Self { f: Some(f) }
    }

    /// Drops the cleanup future without running it.
    pub fn cancel(mut self) {
        self.f = None;
    }
}

impl<F: Future + Send + 'static> Drop for Finally<F>
where
    F::Output: Send + 'static,
{
    fn drop(&mut self) {
        if let Some(f) = self.f.take() {
            task::spawn(f);
        }
    }
}
