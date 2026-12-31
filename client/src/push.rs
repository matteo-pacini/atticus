//! Store path uploader.
//!
//! There are two APIs: `Pusher` and `PushSession`.
//!
//! A `Pusher` simply dispatches `ValidPathInfo`s for workers to push. Use this
//! when you know all store paths to push beforehand. The push plan (closure, missing
//! paths, all path metadata) should be computed prior to pushing.
//!
//! A `PushSession`, on the other hand, accepts a stream of `StorePath`s and
//! takes care of retrieving the closure and path metadata. It automatically
//! batches expensive operations (closure computation, querying missing paths).
//! Use this when the list of store paths is streamed from some external
//! source (e.g., FS watcher, Unix Domain Socket) and a push plan cannot be
//! created statically.
//!
//! TODO: Refactor out progress reporting and support a simple output style without progress bars

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use async_channel as channel;
use bytes::Bytes;
use futures::future::join_all;
use futures::stream::{Stream, TryStreamExt};
use indicatif::{HumanBytes, MultiProgress, ProgressBar, ProgressState, ProgressStyle};
use reqwest::StatusCode;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{JoinHandle, spawn};
use tokio::time;

use crate::api::{ApiClient, ApiError};
use crate::retry::{self, GaveUp, RetryPolicy, Step, StopRules};
use attic::api::v1::cache_config::CacheConfig;
use attic::api::v1::get_missing_paths;
use attic::api::v1::upload_path::{UploadPathNarInfo, UploadPathResult, UploadPathResultKind};
use attic::cache::CacheName;
use attic::error::AtticResult;
use attic::hash::Hash;
use attic::nix_store::{NixStore, StorePath, StorePathHash, ValidPathInfo};

#[cfg(test)]
mod tests;

type JobSender = channel::Sender<ValidPathInfo>;
type JobReceiver = channel::Receiver<ValidPathInfo>;

/// The number of known paths above which a push session forgets them.
///
/// About 8 MiB of path hashes.
const MAX_KNOWN_PATHS: usize = 100_000;

/// Configuration for pushing store paths.
#[derive(Clone, Copy, Debug)]
pub struct PushConfig {
    /// The number of workers to spawn.
    pub num_workers: usize,

    /// Whether to always include the upload info in the PUT payload.
    pub force_preamble: bool,

    /// How often to try each upload.
    pub retry: RetryPolicy,

    /// Whether to wait for a server that stops answering, however long that
    /// takes, and to give every path all its tries.
    ///
    /// Otherwise the push stops when the server doesn't answer, and paths not
    /// yet started get a single try while uploads keep failing, so that a long
    /// queue fails in reasonable time.
    pub wait_for_server: bool,
}

/// Configuration for a push session.
#[derive(Clone, Copy, Debug)]
pub struct PushSessionConfig {
    /// Push the specified paths only and do not compute closures.
    pub no_closure: bool,

    /// Push the outputs of included derivations.
    pub include_outputs: bool,

    /// Push the derivers of every path in the closure.
    pub include_derivers: bool,

    /// Ignore the upstream cache filter.
    pub ignore_upstream_cache_filter: bool,

    /// Skip queued roots that are not valid store paths instead of ending
    /// the session.
    ///
    /// This suits long-lived sessions fed by a watcher, where a queued path
    /// may never have become valid or may have been deleted since. Any other
    /// failure to plan still ends the session.
    pub keep_going: bool,
}

/// The outcome of the uploads of a `Pusher` or a `PushSession`.
///
/// Only failures are kept, so its size is bounded by the number of distinct
/// paths that failed, not by the number pushed.
#[derive(Debug, Default)]
pub struct PushResults {
    /// The number of successful uploads, including those the server
    /// deduplicated or already had.
    pub uploaded: usize,

    /// The paths that failed on their last try.
    pub failed: HashMap<StorePath, FailedUpload>,

    /// The number of paths never tried because the push had stopped.
    pub not_tried: usize,
}

/// Why and when a path failed.
#[derive(Debug)]
pub struct FailedUpload {
    /// The full store path.
    pub path: PathBuf,

    /// When its last try ended.
    pub at: Instant,

    /// The error of its last try.
    pub error: anyhow::Error,
}

/// The local copy of a store path doesn't have the hash that the Nix database
/// records for it.
///
/// Displays as a single line, without the [details](Self::details).
#[derive(Debug)]
struct LocalCopyChanged {
    /// The full store path.
    path: PathBuf,

    /// The recorded hash.
    expected_hash: Hash,

    /// The recorded size of the NAR, or 0 if unknown.
    expected_size: u64,

    /// The hash of the local copy.
    found_hash: Hash,

    /// The size of the NAR of the local copy.
    found_size: u64,
}

/// The final error of a push, for a path that failed.
///
/// Displays as the path and the error on one line; its causes are those of the
/// error.
#[derive(Debug)]
struct PathNotPushed(FailedUpload);

/// A handle to push store paths to a cache.
///
/// The caller is responsible for computing closures and
/// checking for paths that already exist on the remote
/// cache.
pub struct Pusher {
    uploader: Uploader,
    cache_config: CacheConfig,
    workers: Vec<JoinHandle<()>>,
    sender: JobSender,
}

/// Talks to the server for a `Pusher` and its workers, retrying requests that
/// fail for a temporary reason.
#[derive(Clone)]
struct Uploader {
    api: ApiClient,
    store: Arc<NixStore>,
    cache: CacheName,
    mp: MultiProgress,
    config: PushConfig,

    /// Shared by all workers, so that a later success clears an earlier
    /// failure of the same path whichever worker handled each.
    state: Arc<Mutex<PusherState>>,

    /// Turns true when everything gets one last try, without waiting.
    finishing: watch::Sender<bool>,
}

/// The state that the workers of a `Pusher` share.
#[derive(Default)]
struct PusherState {
    /// The results so far.
    results: PushResults,

    /// Paths queued and not yet done uploading.
    in_flight: HashSet<StorePathHash>,

    /// Whether the server has answered a question about missing paths.
    contacted: bool,

    /// How many tries the paths not yet started get.
    rules: StopRules,
}

/// A failed try.
struct FailedTry {
    step: Step,
    temporary: bool,
    error: anyhow::Error,
}

/// A wrapper over a `Pusher` that accepts a stream of `StorePath`s.
///
/// Unlike a `Pusher`, a `PushSession` takes a stream of `StorePath`s
/// instead of `ValidPathInfo`s, taking care of retrieving the closure
/// and path metadata.
///
/// This is useful when the list of store paths is streamed from some
/// external source (e.g., FS watcher, Unix Domain Socket) and a push
/// plan cannot be computed statically.
///
/// ## Batching
///
/// Many store paths can be built in a short period of time, with each
/// having a big closure. It can be very inefficient if we were to compute
/// closure and query for missing paths for each individual path. This is
/// especially true if we have a lot of remote builders (e.g., `atticus watch-store`
/// running alongside a beefy Hydra instance).
///
/// `PushSession` batches operations in order to minimize the number of
/// closure computations and API calls. It also remembers which paths already
/// exist on the remote cache. By default, it submits a batch if it's been 2
/// seconds since the last path is queued or it's been 10 seconds in total.
pub struct PushSession {
    /// Sender to the batching future.
    sender: channel::Sender<SessionQueueCommand>,

    /// Receiver of results.
    result_receiver: mpsc::Receiver<Result<PushResults>>,

    /// Receiver of background worker failures.
    failure_receiver: watch::Receiver<Option<String>>,

    /// The `finishing` signal of the pusher.
    finishing: watch::Sender<bool>,
}

enum SessionQueueCommand {
    Paths(Vec<StorePath>),
    Flush,
    Terminate,
}

enum SessionQueuePoll {
    Paths(Vec<StorePath>),
    Flush,
    Terminate,
    Closed,
    TimedOut,
}

#[derive(Debug)]
pub struct PushPlan {
    /// Store paths to push.
    pub store_path_map: HashMap<StorePathHash, ValidPathInfo>,

    /// The number of paths in the original full closure.
    pub num_all_paths: usize,

    /// Number of paths that have been filtered out because they are already cached.
    pub num_already_cached: usize,

    /// Number of paths that have been filtered out because they are signed by an upstream cache.
    pub num_upstream: usize,
}

/// Wrapper to update a progress bar as a NAR is streamed.
struct NarStreamProgress<S> {
    stream: S,
    bar: ProgressBar,

    /// Set when the NAR can't be read. The HTTP client reports that like a
    /// network error, over HTTP/2 without any trace of the cause.
    failed: Arc<AtomicBool>,
}

impl Pusher {
    pub fn new(
        store: Arc<NixStore>,
        api: ApiClient,
        cache: CacheName,
        cache_config: CacheConfig,
        mp: MultiProgress,
        config: PushConfig,
    ) -> Self {
        let (sender, receiver) = channel::unbounded();
        let uploader = Uploader {
            api,
            store,
            cache,
            mp,
            config,
            state: Arc::new(Mutex::new(PusherState::default())),
            finishing: watch::Sender::new(false),
        };
        let mut workers = Vec::new();

        for _ in 0..config.num_workers {
            workers.push(spawn(Self::worker(receiver.clone(), uploader.clone())));
        }

        Self {
            uploader,
            cache_config,
            workers,
            sender,
        }
    }

    /// Asks the server about no paths at all, which it answers only if the
    /// token may push to the cache.
    ///
    /// The first question is never retried, so a wrong address or token fails
    /// at once. Requests after it are.
    pub async fn check_access(&self) -> Result<()> {
        self.uploader.missing_paths(Vec::new()).await?;
        Ok(())
    }

    /// Queues a store path to be pushed.
    pub async fn queue(&self, path_info: ValidPathInfo) -> Result<()> {
        let path_hash = path_info.path.to_hash();
        let state = &self.uploader.state;
        state.lock().await.in_flight.insert(path_hash.clone());
        if let Err(e) = self.sender.send(path_info).await {
            state.lock().await.in_flight.remove(&path_hash);
            return Err(anyhow!(e));
        }
        Ok(())
    }

    /// Waits for all workers to terminate, returning the number of uploads
    /// and the paths whose last upload failed.
    pub async fn wait(self) -> PushResults {
        drop(self.sender);

        for joinresult in join_all(self.workers).await {
            joinresult.unwrap();
        }

        std::mem::take(&mut self.uploader.state.lock().await.results)
    }

    /// Creates a push plan.
    pub async fn plan(
        &self,
        roots: Vec<StorePath>,
        no_closure: bool,
        include_outputs: bool,
        include_derivers: bool,
        ignore_upstream_filter: bool,
    ) -> Result<PushPlan> {
        PushPlan::plan(
            &self.uploader,
            &self.cache_config,
            roots,
            no_closure,
            include_outputs,
            include_derivers,
            ignore_upstream_filter,
        )
        .await
    }

    /// Converts the pusher into a `PushSession`.
    ///
    /// This is useful when the list of store paths is streamed from some
    /// external source (e.g., FS watcher, Unix Domain Socket) and a push
    /// plan cannot be computed statically.
    pub fn into_push_session(self, config: PushSessionConfig) -> PushSession {
        PushSession::with_pusher(self, config)
    }

    async fn worker(receiver: JobReceiver, uploader: Uploader) {
        loop {
            let path_info = match receiver.recv().await {
                Ok(path_info) => path_info,
                Err(_) => {
                    // channel is closed - we are done
                    break;
                }
            };

            let store_path = path_info.path.clone();

            let tries = {
                let mut state = uploader.state.lock().await;
                if state.rules.stopped().is_some() {
                    state.in_flight.remove(&store_path.to_hash());
                    // A path that had failed before is already counted.
                    if !state.results.failed.contains_key(&store_path) {
                        state.results.not_tried += 1;
                    }
                    continue;
                }
                if state.rules.one_try() {
                    1
                } else {
                    uploader.config.retry.tries
                }
            };

            let r = uploader.upload_path(path_info, tries).await;

            let mut state = uploader.state.lock().await;
            state.in_flight.remove(&store_path.to_hash());
            match r {
                Ok(new) => {
                    if new {
                        state.rules.uploaded();
                    }
                    state.results.uploaded += 1;
                    state.results.failed.remove(&store_path);
                }
                Err(error) => {
                    if let Some(gave_up) = error.downcast_ref() {
                        uploader.apply_stop_rules(&mut state, gave_up, receiver.len());
                    }
                    let failure = FailedUpload {
                        path: uploader.store.get_full_path(&store_path),
                        at: Instant::now(),
                        error,
                    };
                    state.results.failed.insert(store_path, failure);
                }
            }
        }
    }
}

impl PushSession {
    pub fn with_pusher(pusher: Pusher, config: PushSessionConfig) -> Self {
        let (sender, receiver) = channel::unbounded();
        let (result_sender, result_receiver) = mpsc::channel(1);
        let (failure_sender, failure_receiver) = watch::channel(None);
        let finishing = pusher.uploader.finishing.clone();

        let known_paths_mutex = Arc::new(Mutex::new(HashSet::new()));

        spawn(async move {
            if let Err(e) = Self::worker(
                pusher,
                config,
                known_paths_mutex.clone(),
                receiver.clone(),
                result_sender.clone(),
            )
            .await
            {
                let _ = failure_sender.send(Some(format!("{e:#}")));
                let _ = result_sender.send(Err(e)).await;
            }
        });

        Self {
            sender,
            result_receiver,
            failure_receiver,
            finishing,
        }
    }

    async fn worker(
        pusher: Pusher,
        config: PushSessionConfig,
        known_paths_mutex: Arc<Mutex<HashSet<StorePathHash>>>,
        receiver: channel::Receiver<SessionQueueCommand>,
        result_sender: mpsc::Sender<Result<PushResults>>,
    ) -> Result<()> {
        let mut roots = HashSet::new();

        loop {
            // Get outstanding paths in queue
            let done = tokio::select! {
                // 2 seconds since last queued path
                done = async {
                    loop {
                        let poll = tokio::select! {
                            r = receiver.recv() => match r {
                                Ok(SessionQueueCommand::Paths(paths)) => SessionQueuePoll::Paths(paths),
                                Ok(SessionQueueCommand::Flush) => SessionQueuePoll::Flush,
                                Ok(SessionQueueCommand::Terminate) => SessionQueuePoll::Terminate,
                                _ => SessionQueuePoll::Closed,
                            },
                            _ = time::sleep(Duration::from_secs(2)) => SessionQueuePoll::TimedOut,
                        };

                        match poll {
                            SessionQueuePoll::Paths(store_paths) => {
                                roots.extend(store_paths.into_iter());
                            }
                            SessionQueuePoll::Closed | SessionQueuePoll::Terminate => {
                                break true;
                            }
                            SessionQueuePoll::Flush | SessionQueuePoll::TimedOut => {
                                break false;
                            }
                        }
                    }
                } => done,

                // 10 seconds
                _ = time::sleep(Duration::from_secs(10)) => {
                    false
                },
            };

            let stopped = pusher.uploader.state.lock().await.rules.stopped().cloned();
            if let Some(gave_up) = stopped {
                // Uploads that are running or waiting still finish their tries.
                pusher.wait().await;
                return Err(gave_up.into());
            }

            // Compute push plan
            let roots_vec: Vec<StorePath> = {
                let mut known_paths = known_paths_mutex.lock().await;
                forget_failed_paths(&mut known_paths, &*pusher.uploader.state.lock().await);
                roots
                    .drain()
                    .filter(|root| !known_paths.contains(&root.to_hash()))
                    .collect()
            };

            let plan = async {
                let roots_vec = if config.keep_going {
                    Self::retain_valid_roots(&pusher.uploader.store, roots_vec).await?
                } else {
                    roots_vec
                };

                pusher
                    .plan(
                        roots_vec,
                        config.no_closure,
                        config.include_outputs,
                        config.include_derivers,
                        config.ignore_upstream_cache_filter,
                    )
                    .await
                    .context("failed to create push plan")
            }
            .await;
            let mut plan = match plan {
                Ok(plan) => plan,
                Err(e) => {
                    let gave_up = e.downcast_ref();
                    if let Some(gave_up) = gave_up {
                        let mut state = pusher.uploader.state.lock().await;
                        let queued = pusher.sender.len();
                        pusher
                            .uploader
                            .apply_stop_rules(&mut state, gave_up, queued);
                    }
                    if gave_up.is_some() || pusher.uploader.is_finishing() {
                        pusher.wait().await;
                    }
                    return Err(e);
                }
            };

            let mut known_paths = known_paths_mutex.lock().await;
            plan.store_path_map
                .retain(|sph, _| !known_paths.contains(sph));

            // Push everything
            for (store_path_hash, path_info) in plan.store_path_map.into_iter() {
                pusher
                    .queue(path_info)
                    .await
                    .with_context(|| format!("failed to queue upload job for {store_path_hash}"))?;
                known_paths.insert(store_path_hash);
            }

            // Forgetting a path costs only a larger missing-paths query
            // later, since the server filters what it already has.
            forget_known_paths(
                &mut known_paths,
                &pusher.uploader.state.lock().await.in_flight,
                MAX_KNOWN_PATHS,
            );
            drop(known_paths);

            if done {
                let result = pusher.wait().await;
                result_sender.send(Ok(result)).await?;
                return Ok(());
            }
        }
    }

    /// Returns the roots that are valid store paths.
    async fn retain_valid_roots(store: &NixStore, roots: Vec<StorePath>) -> Result<Vec<StorePath>> {
        let mut valid = Vec::with_capacity(roots.len());

        for root in roots {
            if store.is_valid_path(root.clone()).await? {
                valid.push(root);
            } else {
                tracing::debug!(
                    "Skipping {}: not a valid store path",
                    root.as_os_str().to_string_lossy()
                );
            }
        }

        Ok(valid)
    }

    /// Waits for all workers to terminate, returning the number of uploads
    /// and the paths whose last upload failed.
    pub async fn wait(mut self) -> Result<PushResults> {
        // The worker might have died, in which case these sends fail and its
        // error is waiting in the result channel.
        let _ = self.flush();
        let _ = self.sender.send(SessionQueueCommand::Terminate).await;

        self.result_receiver
            .recv()
            .await
            .expect("Nothing in result channel")
    }

    /// Like [`Self::wait`], but without waiting for a server that fails:
    /// uploads that are running, waiting or queued, and paths still to be
    /// planned, get one last try each.
    ///
    /// With retrying turned off, this is the same as `wait`.
    pub async fn finish(self) -> Result<PushResults> {
        self.finishing.send_replace(true);
        self.wait().await
    }

    /// Subscribes to background worker failures.
    ///
    /// Long-running commands can use this to notice failures immediately
    /// without consuming the normal completion result used by `wait`.
    pub fn failure_receiver(&self) -> watch::Receiver<Option<String>> {
        self.failure_receiver.clone()
    }

    /// Queues multiple store paths to be pushed.
    ///
    /// Fails with the worker's error if the session has failed.
    pub fn queue_many(&self, store_paths: Vec<StorePath>) -> Result<()> {
        self.send(SessionQueueCommand::Paths(store_paths))
    }

    /// Flushes the worker queue.
    ///
    /// Fails with the worker's error if the session has failed.
    pub fn flush(&self) -> Result<()> {
        self.send(SessionQueueCommand::Flush)
    }

    fn send(&self, command: SessionQueueCommand) -> Result<()> {
        if self.sender.send_blocking(command).is_ok() {
            return Ok(());
        }

        // The queue stays open until the worker's task has published its
        // failure, so a closed queue with no failure means the worker panicked.
        match self.failure_receiver.borrow().as_ref() {
            Some(failure) => Err(anyhow!("push session failed: {failure}")),
            None => Err(anyhow!("push session worker stopped unexpectedly")),
        }
    }
}

impl PushResults {
    /// Returns an error if any path was not pushed: how many, caused by the
    /// earliest failure, which names its path.
    pub fn into_result(self) -> Result<()> {
        let not_pushed = self.failed.len() + self.not_tried;
        if not_pushed == 0 {
            return Ok(());
        }

        let summary = format!(
            "{not_pushed} of {} paths were not pushed",
            self.uploaded + not_pushed
        );
        Err(match self.failed.into_values().min_by_key(|f| f.at) {
            Some(earliest) => anyhow::Error::new(PathNotPushed(earliest)).context(summary),
            None => anyhow!(summary),
        })
    }
}

impl std::error::Error for LocalCopyChanged {}

impl fmt::Display for LocalCopyChanged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the local copy doesn't match the hash in the Nix database")
    }
}

impl LocalCopyChanged {
    /// Returns both hashes and how to repair the path, on indented lines.
    fn details(&self) -> String {
        let expected_size = match self.expected_size {
            0 => String::new(),
            size => format!(" ({size} bytes)"),
        };
        format!(
            "     expected {}{expected_size}, found {} ({} bytes)\n     \
             Repair it, then push again: sudo nix-store --repair-path {}",
            self.expected_hash.to_typed_base32(),
            self.found_hash.to_typed_base32(),
            self.found_size,
            self.path.display(),
        )
    }
}

impl std::error::Error for PathNotPushed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.error.source()
    }
}

impl fmt::Display for PathNotPushed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.path.display(), self.0.error)
    }
}

impl PushPlan {
    /// Creates a plan.
    async fn plan(
        uploader: &Uploader,
        cache_config: &CacheConfig,
        roots: Vec<StorePath>,
        no_closure: bool,
        include_outputs: bool,
        include_derivers: bool,
        ignore_upstream_filter: bool,
    ) -> Result<Self> {
        let store = &uploader.store;

        // Compute closure
        let closure = if no_closure {
            roots
        } else {
            let num_roots = roots.len();
            store
                .compute_fs_closure_multi(roots, false, include_outputs, include_derivers)
                .await
                .with_context(|| format!("failed to compute closure for {num_roots} roots"))?
        };

        let mut store_path_map: HashMap<StorePathHash, ValidPathInfo> = {
            let futures = closure
                .iter()
                .map(|path| {
                    let store = store.clone();
                    let path = path.clone();
                    let path_hash = path.to_hash();

                    async move {
                        let path_name = path.as_os_str().to_string_lossy().into_owned();
                        let path_info = store.query_path_info(path).await.with_context(|| {
                            format!("failed to query path info for {path_name}")
                        })?;
                        Ok((path_hash, path_info))
                    }
                })
                .collect::<Vec<_>>();

            join_all(futures)
                .await
                .into_iter()
                .collect::<Result<_>>()
                .context("failed to query path info for push plan")?
        };

        let num_all_paths = store_path_map.len();
        if store_path_map.is_empty() {
            return Ok(Self {
                store_path_map,
                num_all_paths,
                num_already_cached: 0,
                num_upstream: 0,
            });
        }

        if !ignore_upstream_filter {
            // Filter out paths signed by upstream caches
            let upstream_cache_key_names = cache_config
                .upstream_cache_key_names
                .as_ref()
                .map_or([].as_slice(), |v| v.as_slice());
            store_path_map
                .retain(|_, pi| !is_signed_by_upstream(&pi.sigs, upstream_cache_key_names));
        }

        let num_filtered_paths = store_path_map.len();
        if store_path_map.is_empty() {
            return Ok(Self {
                store_path_map,
                num_all_paths,
                num_already_cached: 0,
                num_upstream: num_all_paths - num_filtered_paths,
            });
        }

        // Query missing paths
        let mut missing_path_hashes: HashSet<StorePathHash> = HashSet::new();
        let store_path_hashes: Vec<StorePathHash> = store_path_map.keys().cloned().collect();
        for batch in store_path_hashes.chunks(get_missing_paths::MAX_STORE_PATH_HASHES) {
            missing_path_hashes.extend(uploader.missing_paths(batch.to_vec()).await?);
        }
        store_path_map.retain(|sph, _| missing_path_hashes.contains(sph));
        let num_missing_paths = store_path_map.len();

        Ok(Self {
            store_path_map,
            num_all_paths,
            num_already_cached: num_filtered_paths - num_missing_paths,
            num_upstream: num_all_paths - num_filtered_paths,
        })
    }
}

impl Uploader {
    /// Returns whether everything gets one last try now. Always false with
    /// retrying turned off.
    fn is_finishing(&self) -> bool {
        self.config.retry.tries > 1 && *self.finishing.borrow()
    }

    /// Returns which of `hashes` the cache doesn't have.
    ///
    /// The first call is not retried, and neither are later ones until one has
    /// succeeded.
    async fn missing_paths(&self, hashes: Vec<StorePathHash>) -> Result<Vec<StorePathHash>> {
        let contacted = self.state.lock().await.contacted;
        let missing = if contacted {
            self.retry(
                "Asking which paths are missing",
                self.config.retry.tries,
                |_| self.ask(hashes.clone()),
            )
            .await
        } else {
            self.ask(hashes).await.map_err(|e| e.error)
        }
        .with_context(|| {
            format!(
                "failed to query missing paths for cache {}",
                self.cache.as_str()
            )
        })?;

        self.state.lock().await.contacted = true;
        Ok(missing)
    }

    /// Asks once which of `hashes` the cache doesn't have.
    async fn ask(&self, hashes: Vec<StorePathHash>) -> Result<Vec<StorePathHash>, FailedTry> {
        match self.api.get_missing_paths(&self.cache, hashes).await {
            Ok(res) => Ok(res.missing_paths),
            Err(error) => Err(FailedTry {
                step: Step::Question,
                temporary: retry::is_temporary(&error),
                error,
            }),
        }
    }

    /// Calls `attempt` until it succeeds, fails for good, or has failed `tries`
    /// times, which is a [`GaveUp`] error. `attempt` is told whether it is a
    /// retry. `what` names the request in the messages.
    ///
    /// When waiting for the server, a failed question doesn't count as a try,
    /// unless the server rejects the token `tries` times in a row. Once the
    /// pusher is finishing, there are no more waits, and only a request that
    /// was not uploading yet gets another try.
    ///
    /// With retrying turned off in the configuration, errors are returned as
    /// they are.
    async fn retry<T, F: Future<Output = Result<T, FailedTry>>>(
        &self,
        what: &str,
        tries: u32,
        mut attempt: impl FnMut(bool) -> F,
    ) -> Result<T> {
        let mut failed = 0;
        // Failed questions since the last counted try, and how many of them,
        // up to the latest, were rejections in a row.
        let mut unanswered = 0;
        let mut rejected = 0;
        let mut told_waiting = false;
        let mut new_uploads = 0;

        loop {
            let last = self.is_finishing();
            let FailedTry {
                step,
                temporary,
                error,
            } = match attempt(failed > 0).await {
                Ok(r) => return Ok(r),
                Err(e) => e,
            };
            if !temporary || self.config.retry.tries == 1 {
                return Err(error);
            }

            let waiting = self.config.wait_for_server && step == Step::Question;
            if waiting {
                unanswered += 1;
                rejected = if retry::is_rejection(&error) {
                    rejected + 1
                } else {
                    0
                };
            } else {
                failed += 1;
                unanswered = 0;
                rejected = 0;
                told_waiting = false;
            }
            // While waiting, an upload that finishes between two rejections
            // may have been accepted long before, so it proves nothing.
            if failed == 1 || waiting {
                new_uploads = self.state.lock().await.rules.new_uploads();
            }

            let cause = retry::describe(&error);
            let finishing = self.is_finishing();
            if failed == tries || rejected == tries || last || (finishing && step == Step::Upload) {
                return Err(GaveUp {
                    cause,
                    tries: failed + unanswered,
                    step,
                    new_uploads,
                }
                .into());
            }

            if finishing {
                continue;
            }

            let wait = self.config.retry.wait_after(failed + unanswered);
            if !waiting || rejected > 0 {
                let failed = if waiting { rejected } else { failed };
                self.mp.suspend(|| {
                    eprintln!(
                        "⏳ {what}: {cause}; trying again in {:.0} s (try {failed} of {tries} failed)",
                        wait.as_secs_f64()
                    );
                });
            } else if !told_waiting {
                told_waiting = true;
                self.mp.suspend(|| {
                    eprintln!("⏳ {what}: {cause}; waiting until the server answers");
                });
            }

            let mut finishing = self.finishing.subscribe();
            tokio::select! {
                _ = time::sleep(wait) => {}
                _ = finishing.wait_for(|finishing| *finishing) => {}
            }
        }
    }

    /// Applies the stop rules after a request has failed on all its tries,
    /// while `queued` paths were waiting to be started.
    fn apply_stop_rules(&self, state: &mut PusherState, gave_up: &GaveUp, queued: usize) {
        // Every queued path still gets its last try.
        if self.is_finishing() {
            return;
        }
        // Without a queue there is nothing to keep short.
        let one_try = !self.config.wait_for_server && queued > 0;
        let changed = state.rules.gave_up(gave_up, one_try);
        if self.config.wait_for_server && state.rules.stopped().is_some() {
            // Nothing may keep a session that has to end waiting.
            self.finishing.send_replace(true);
        }
        if changed && queued > 0 {
            self.mp.suspend(|| match gave_up.step {
                Step::Question => {
                    eprintln!("⚠️ Every try failed. Stopping; {queued} paths were not tried.");
                }
                Step::Upload => {
                    eprintln!("⚠️ Uploads keep failing. The remaining paths get one try each.");
                }
            });
        }
    }

    /// Uploads a single path, with up to `tries` tries, and prints the result.
    ///
    /// Returns whether the server got something new, rather than a path or NAR
    /// it already had.
    async fn upload_path(&self, path_info: ValidPathInfo, tries: u32) -> Result<bool> {
        let path = &path_info.path;
        let upload_info = {
            let full_path = self
                .store
                .get_full_path(path)
                .to_str()
                .ok_or_else(|| anyhow!("Path contains non-UTF-8"))?
                .to_string();

            let references = path_info
                .references
                .into_iter()
                .map(|pb| {
                    pb.to_str()
                        .ok_or_else(|| anyhow!("Reference contains non-UTF-8"))
                        .map(|s| s.to_owned())
                })
                .collect::<Result<Vec<String>, anyhow::Error>>()?;

            UploadPathNarInfo {
                cache: self.cache.to_owned(),
                store_path_hash: path.to_hash(),
                store_path: full_path,
                references,
                system: None,  // TODO
                deriver: None, // TODO
                sigs: path_info.sigs,
                ca: path_info.ca,
                nar_hash: path_info.nar_hash.to_owned(),
                nar_size: path_info.nar_size as usize,
            }
        };

        let template = format!(
            "{{spinner}} {: <20.20} {{bar:40.green/blue}} {{human_bytes:10}} ({{average_speed}})",
            path.name(),
        );
        let style = ProgressStyle::with_template(&template)
            .unwrap()
            .tick_chars("🕛🕐🕑🕒🕓🕔🕕🕖🕗🕘🕙🕚✅")
            .progress_chars("██ ")
            .with_key("human_bytes", |state: &ProgressState, w: &mut dyn Write| {
                write!(w, "{}", HumanBytes(state.pos())).unwrap();
            })
            // Adapted from
            // <https://github.com/console-rs/indicatif/issues/394#issuecomment-1309971049>
            .with_key(
                "average_speed",
                |state: &ProgressState, w: &mut dyn Write| match (state.pos(), state.elapsed()) {
                    (pos, elapsed) if elapsed > Duration::ZERO => {
                        write!(w, "{}", average_speed(pos, elapsed)).unwrap();
                    }
                    _ => write!(w, "-").unwrap(),
                },
            );

        let path_name = path.as_os_str().to_string_lossy();
        let result = self
            .retry(&path_name, tries, |retrying| {
                let (hash, upload_info, style) = (path.to_hash(), &upload_info, style.clone());
                async move {
                    if retrying && !self.ask(vec![hash.clone()]).await?.contains(&hash) {
                        return Ok(None);
                    }
                    self.send_nar(path, upload_info, style).await.map(Some)
                }
            })
            .await;

        match result {
            Ok(Some((r, elapsed))) => {
                let info_string: String = match r.kind {
                    UploadPathResultKind::Deduplicated => "deduplicated".to_string(),
                    _ => {
                        let seconds = elapsed.as_secs_f64();
                        let speed = (path_info.nar_size as f64 / seconds) as u64;

                        let mut s = format!("{}/s", HumanBytes(speed));

                        if let Some(frac_deduplicated) = r.frac_deduplicated
                            && frac_deduplicated > 0.01f64
                        {
                            s += &format!(", {:.1}% deduplicated", frac_deduplicated * 100.0);
                        }

                        s
                    }
                };

                self.mp
                    .suspend(|| eprintln!("✅ {path_name} ({info_string})"));
                Ok(!matches!(r.kind, UploadPathResultKind::Deduplicated))
            }
            Ok(None) => {
                self.mp
                    .suspend(|| eprintln!("✅ {path_name} (already on the server)"));
                Ok(false)
            }
            Err(e) => {
                self.mp.suspend(|| {
                    eprintln!("❌ {path_name}: {e}");
                    if let Some(changed) = e.downcast_ref::<LocalCopyChanged>() {
                        eprintln!("{}", changed.details());
                    }
                });
                Err(e)
            }
        }
    }

    /// Sends the NAR of `path` once, behind a progress bar of its own.
    ///
    /// Returns the server's result and how long the upload took. If the upload
    /// failed because the local copy has changed, the error is a permanent
    /// [`LocalCopyChanged`].
    async fn send_nar(
        &self,
        path: &StorePath,
        upload_info: &UploadPathNarInfo,
        style: ProgressStyle,
    ) -> Result<(UploadPathResult, Duration), FailedTry> {
        let bar = self.mp.add(ProgressBar::new(upload_info.nar_size as u64));
        bar.set_style(style);
        let nar_stream =
            NarStreamProgress::new(self.store.nar_from_path(path.to_owned()), bar.clone());
        let nar_failed = nar_stream.failed.clone();

        let start = Instant::now();
        let result = self
            .api
            .upload_path(
                upload_info,
                nar_stream.map_ok(Bytes::from),
                self.config.force_preamble,
            )
            .await;
        let elapsed = start.elapsed();
        // Finishing the bar moves it to the declared size.
        let bytes_read = bar.position();
        bar.finish_and_clear();
        self.mp.remove(&bar);

        match result {
            Ok(r) => Ok((
                r.unwrap_or(UploadPathResult {
                    kind: UploadPathResultKind::Uploaded,
                    file_size: None,
                    frac_deduplicated: None,
                }),
                elapsed,
            )),
            Err(error) => {
                let bad_request = error
                    .downcast_ref::<ApiError>()
                    .is_some_and(|e| e.status() == StatusCode::BAD_REQUEST);
                // A server may answer an oversized NAR before it has read all
                // of it. That can reach the client as a broken connection or a
                // proxy's error instead of the server's answer.
                let oversized = bytes_read > upload_info.nar_size as u64;
                if (bad_request || oversized)
                    && let Some(changed) = self.local_copy_changed(path).await
                {
                    return Err(FailedTry {
                        step: Step::Upload,
                        temporary: false,
                        error: changed.into(),
                    });
                }

                Err(FailedTry {
                    step: Step::Upload,
                    temporary: !nar_failed.load(Ordering::Relaxed) && retry::is_temporary(&error),
                    error,
                })
            }
        }
    }

    /// Reads `path` from the store and compares its hash with the one that the
    /// Nix database records now.
    ///
    /// Returns `None` if they are the same, or if the path is no longer valid
    /// or can't be read.
    async fn local_copy_changed(&self, path: &StorePath) -> Option<LocalCopyChanged> {
        // The path may have been deleted and built again since the push was
        // planned.
        self.store.clear_path_info_cache();
        let recorded = self.store.query_path_info(path.to_owned()).await.ok()?;
        let nar = self.store.nar_from_path(path.to_owned());
        let (found_hash, found_size) = Hash::sha256_from_stream(nar).await.ok()?;
        (found_hash != recorded.nar_hash).then(|| LocalCopyChanged {
            path: self.store.get_full_path(path),
            expected_hash: recorded.nar_hash,
            expected_size: recorded.nar_size,
            found_hash,
            found_size,
        })
    }
}

impl<S: Stream<Item = AtticResult<Vec<u8>>>> NarStreamProgress<S> {
    fn new(stream: S, bar: ProgressBar) -> Self {
        Self {
            stream,
            bar,
            failed: Arc::default(),
        }
    }
}

impl<S: Stream<Item = AtticResult<Vec<u8>>> + Unpin> Stream for NarStreamProgress<S> {
    type Item = AtticResult<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.stream).as_mut().poll_next(cx) {
            Poll::Ready(Some(data)) => {
                match &data {
                    Ok(data) => self.bar.inc(data.len() as u64),
                    Err(_) => self.failed.store(true, Ordering::Relaxed),
                }

                Poll::Ready(Some(data))
            }
            other => other,
        }
    }
}

/// Removes the paths that failed on all their tries from `known_paths`, so that
/// a later batch can queue them again, except those that already are queued or
/// uploading again. Paths that failed for good stay known.
fn forget_failed_paths(known_paths: &mut HashSet<StorePathHash>, state: &PusherState) {
    for (path, failure) in &state.results.failed {
        let hash = path.to_hash();
        if failure.error.is::<GaveUp>() && !state.in_flight.contains(&hash) {
            known_paths.remove(&hash);
        }
    }
}

/// Clears `known_paths` once it holds more than `max` paths, except those in
/// `in_flight`: a path still queued or uploading must stay known, or a later
/// batch could queue it again and upload it twice.
fn forget_known_paths(
    known_paths: &mut HashSet<StorePathHash>,
    in_flight: &HashSet<StorePathHash>,
    max: usize,
) {
    if known_paths.len() > max {
        known_paths.retain(|sph| in_flight.contains(sph));
    }
}

/// Returns whether any of `sigs` (in `name:signature` form) was made by a key
/// named in `upstream_cache_key_names`.
fn is_signed_by_upstream(sigs: &[String], upstream_cache_key_names: &[String]) -> bool {
    sigs.iter().any(|sig| {
        sig.split_once(':')
            .is_some_and(|(name, _)| upstream_cache_key_names.iter().any(|u| name == u))
    })
}

// Just the average, no fancy sliding windows that cause wild fluctuations
// <https://github.com/console-rs/indicatif/issues/394>
fn average_speed(bytes: u64, duration: Duration) -> String {
    let speed = bytes as f64 / duration.as_secs_f64();
    format!("{}/s", HumanBytes(speed as u64))
}
