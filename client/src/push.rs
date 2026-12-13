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
use std::fmt::Write;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use async_channel as channel;
use bytes::Bytes;
use futures::future::join_all;
use futures::stream::{Stream, TryStreamExt};
use indicatif::{HumanBytes, MultiProgress, ProgressBar, ProgressState, ProgressStyle};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{JoinHandle, spawn};
use tokio::time;

use crate::api::ApiClient;
use attic::api::v1::cache_config::CacheConfig;
use attic::api::v1::get_missing_paths;
use attic::api::v1::upload_path::{UploadPathNarInfo, UploadPathResult, UploadPathResultKind};
use attic::cache::CacheName;
use attic::error::AtticResult;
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
    /// error, such as a failure to plan or to reach the server, still ends
    /// the session.
    pub keep_going: bool,
}

/// The outcome of the uploads of a `Pusher` or a `PushSession`.
///
/// Only failures are kept, so its size is bounded by the number of distinct
/// paths that failed, not by the number pushed.
#[derive(Debug, Default)]
pub struct PushResults {
    /// The number of successful uploads, including those the server
    /// deduplicated.
    pub uploaded: usize,

    /// The paths whose last upload attempt failed, with the error.
    pub failed: HashMap<StorePath, anyhow::Error>,
}

/// A handle to push store paths to a cache.
///
/// The caller is responsible for computing closures and
/// checking for paths that already exist on the remote
/// cache.
pub struct Pusher {
    api: ApiClient,
    store: Arc<NixStore>,
    cache: CacheName,
    cache_config: CacheConfig,
    workers: Vec<JoinHandle<()>>,
    sender: JobSender,

    /// Shared by all workers, so that a later success clears an earlier
    /// failure of the same path whichever worker handled each.
    state: Arc<Mutex<PusherState>>,
}

/// The state that the workers of a `Pusher` share.
#[derive(Default)]
struct PusherState {
    /// The results so far.
    results: PushResults,

    /// Paths queued and not yet done uploading.
    in_flight: HashSet<StorePathHash>,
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
        let state = Arc::new(Mutex::new(PusherState::default()));
        let mut workers = Vec::new();

        for _ in 0..config.num_workers {
            workers.push(spawn(Self::worker(
                receiver.clone(),
                store.clone(),
                api.clone(),
                cache.clone(),
                mp.clone(),
                config,
                state.clone(),
            )));
        }

        Self {
            api,
            store,
            cache,
            cache_config,
            workers,
            sender,
            state,
        }
    }

    /// Queues a store path to be pushed.
    pub async fn queue(&self, path_info: ValidPathInfo) -> Result<()> {
        let path_hash = path_info.path.to_hash();
        self.state.lock().await.in_flight.insert(path_hash.clone());
        if let Err(e) = self.sender.send(path_info).await {
            self.state.lock().await.in_flight.remove(&path_hash);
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

        std::mem::take(&mut self.state.lock().await.results)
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
            self.store.clone(),
            &self.api,
            &self.cache,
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

    async fn worker(
        receiver: JobReceiver,
        store: Arc<NixStore>,
        api: ApiClient,
        cache: CacheName,
        mp: MultiProgress,
        config: PushConfig,
        state: Arc<Mutex<PusherState>>,
    ) {
        loop {
            let path_info = match receiver.recv().await {
                Ok(path_info) => path_info,
                Err(_) => {
                    // channel is closed - we are done
                    break;
                }
            };

            let store_path = path_info.path.clone();

            let r = upload_path(
                path_info,
                store.clone(),
                api.clone(),
                &cache,
                mp.clone(),
                config.force_preamble,
            )
            .await;

            let mut state = state.lock().await;
            state.in_flight.remove(&store_path.to_hash());
            match r {
                Ok(()) => {
                    state.results.uploaded += 1;
                    state.results.failed.remove(&store_path);
                }
                Err(e) => {
                    state.results.failed.insert(store_path, e);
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

            // Compute push plan
            let roots_vec: Vec<StorePath> = {
                let known_paths = known_paths_mutex.lock().await;
                roots
                    .drain()
                    .filter(|root| !known_paths.contains(&root.to_hash()))
                    .collect()
            };

            let roots_vec = if config.keep_going {
                Self::retain_valid_roots(&pusher.store, roots_vec).await?
            } else {
                roots_vec
            };

            let mut plan = pusher
                .plan(
                    roots_vec,
                    config.no_closure,
                    config.include_outputs,
                    config.include_derivers,
                    config.ignore_upstream_cache_filter,
                )
                .await
                .context("failed to create push plan")?;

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
                &pusher.state.lock().await.in_flight,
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
    /// Returns an error if any path failed to upload.
    pub fn into_result(self) -> Result<()> {
        match self.failed.into_values().next() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl PushPlan {
    /// Creates a plan.
    #[allow(clippy::too_many_arguments)]
    async fn plan(
        store: Arc<NixStore>,
        api: &ApiClient,
        cache: &CacheName,
        cache_config: &CacheConfig,
        roots: Vec<StorePath>,
        no_closure: bool,
        include_outputs: bool,
        include_derivers: bool,
        ignore_upstream_filter: bool,
    ) -> Result<Self> {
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
            let res = api
                .get_missing_paths(cache, batch.to_vec())
                .await
                .with_context(|| {
                    format!("failed to query missing paths for cache {}", cache.as_str())
                })?;
            missing_path_hashes.extend(res.missing_paths);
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

/// Uploads a single path to a cache.
pub async fn upload_path(
    path_info: ValidPathInfo,
    store: Arc<NixStore>,
    api: ApiClient,
    cache: &CacheName,
    mp: MultiProgress,
    force_preamble: bool,
) -> Result<()> {
    let path = &path_info.path;
    let upload_info = {
        let full_path = store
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
            cache: cache.to_owned(),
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
    let bar = mp.add(ProgressBar::new(path_info.nar_size));
    bar.set_style(style);
    let nar_stream = NarStreamProgress::new(store.nar_from_path(path.to_owned()), bar.clone())
        .map_ok(Bytes::from);

    let start = Instant::now();
    match api
        .upload_path(upload_info, nar_stream, force_preamble)
        .await
    {
        Ok(r) => {
            let r = r.unwrap_or(UploadPathResult {
                kind: UploadPathResultKind::Uploaded,
                file_size: None,
                frac_deduplicated: None,
            });

            let info_string: String = match r.kind {
                UploadPathResultKind::Deduplicated => "deduplicated".to_string(),
                _ => {
                    let elapsed = start.elapsed();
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

            mp.suspend(|| {
                eprintln!(
                    "✅ {} ({})",
                    path.as_os_str().to_string_lossy(),
                    info_string
                );
            });
            bar.finish_and_clear();
            mp.remove(&bar);

            Ok(())
        }
        Err(e) => {
            mp.suspend(|| {
                eprintln!("❌ {}: {}", path.as_os_str().to_string_lossy(), e);
            });
            bar.finish_and_clear();
            mp.remove(&bar);
            Err(e)
        }
    }
}

impl<S: Stream<Item = AtticResult<Vec<u8>>>> NarStreamProgress<S> {
    fn new(stream: S, bar: ProgressBar) -> Self {
        Self { stream, bar }
    }
}

impl<S: Stream<Item = AtticResult<Vec<u8>>> + Unpin> Stream for NarStreamProgress<S> {
    type Item = AtticResult<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.stream).as_mut().poll_next(cx) {
            Poll::Ready(Some(data)) => {
                if let Ok(data) = &data {
                    self.bar.inc(data.len() as u64);
                }

                Poll::Ready(Some(data))
            }
            other => other,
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
