//!
//! Keeps a vehicle's contents up to date in the background.
//!
//! Background tasks own `Arc<Fetcher<V>>`; the watcher callback keeps only a weak reference
//! to avoid a cycle with the watcher stored in the fetcher, and schedules onto its captured runtime.
//!
//! The `BundleFile` factory's return type has exactly three methods and no crate equivalent, so
//! [`BundleFileHandle`] below covers it entirely: a read-position-carrying read, the `mod_time`
//! field the initial read consumes, and `close` (an explicit call rather than an implicit `Drop`,
//! so an implementor can release the archive the entry is served from).
//!
//! The `Vehicle` trait (from an earlier wave) returns `Vec<u8>` rather than a nullable byte
//! slice, so the explicit "no data" sentinel the HTTP vehicle and the local-file and bundle-file
//! reads use on a read failure or a body-less 304 response cannot be distinguished from a
//! genuinely empty successful read; both collapse to an empty buffer.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use notify::Watcher as _;
use parking_lot::{Mutex as SyncMutex, RwLock};
use tokio_util::sync::CancellationToken;

use murmur_common::time::{TimeDuration, duration_from_nanos, duration_to_nanos, zero_time};
use murmur_common::utils::hash::{HashType, make_hash};
use murmur_component::slowdown::backoff::Backoff;
use murmur_constant::provider::interface::{Vehicle, VehicleType};
use murmur_log::{debugln, errorln, infoln, warnln};

pub type Parser<V> = Arc<dyn Fn(&[u8]) -> Result<V> + Send + Sync>;

pub trait BundleFileHandle: Read + Send {
    /// Narrowed to the one metadata field the initial read needs.
    fn mod_time(&self) -> Result<DateTime<Utc>>;
    fn close(&mut self) -> Result<()>;
}

pub type BundleFile = Arc<dyn Fn() -> Result<Box<dyn BundleFileHandle>> + Send + Sync>;

fn since_ns(t: DateTime<Utc>) -> TimeDuration {
    (Utc::now() - t).num_nanoseconds().unwrap_or(TimeDuration::MAX)
}

pub struct Fetcher<V> {
    ctx: CancellationToken,
    name: String,
    vehicle: Arc<dyn Vehicle>,
    bundle_file: Option<BundleFile>,
    updated_at: RwLock<Option<DateTime<Utc>>>,
    hash: RwLock<HashType>,
    parser: Parser<V>,
    interval: Duration,
    on_update: Option<Arc<dyn Fn(V) + Send + Sync>>,
    watcher: RwLock<Option<notify::RecommendedWatcher>>,
    /// Serializes a vehicle read with the snapshot it publishes. Held across the read await, so it
    /// is a `tokio` mutex; without it, a watcher callback that read an older file can publish it
    /// after a newer callback has already published, and the provider regresses to stale content.
    update_lock: tokio::sync::Mutex<()>,
    load_buf_mutex: SyncMutex<()>,
    backoff: Backoff,
}

impl<V> core::fmt::Debug for Fetcher<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fetcher")
            .field("name", &self.name)
            .field("vehicle", &self.vehicle.type_())
            .field("interval", &self.interval)
            .field("updated_at", &self.updated_at.read())
            .field("hash", &self.hash.read())
            .field("backoff_attempt", &self.backoff.attempt())
            .finish_non_exhaustive()
    }
}

impl<V: Clone + Default + Send + Sync + 'static> Fetcher<V> {
    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub fn vehicle(&self) -> Arc<dyn Vehicle> {
        Arc::clone(&self.vehicle)
    }

    pub fn vehicle_type(&self) -> VehicleType {
        self.vehicle.type_()
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at.read().unwrap_or_else(zero_time)
    }

    pub async fn initial(self: &Arc<Self>) -> Result<V> {
        // The snapshot read below and its publish must stay together: a `PUT /providers/{name}`
        // update (which does not take `CONFIG_OPERATION`) can run while this provider is already in
        // the live map, and a publish of this older snapshot after that update would regress the
        // provider until its next file write or refresh. The fallback `update()` at the end takes
        // the lock itself, so it stays outside this scope.
        {
            let _in_flight = self.update_lock.lock().await;
            let vehicle_path = self.vehicle.path();
            if let Ok(metadata) = tokio::fs::metadata(&vehicle_path).await {
                let mod_time: DateTime<Utc> = metadata.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH).into();
                let buf = tokio::fs::read(&vehicle_path).await.unwrap_or_default();
                let result = self.load_buf(&buf, make_hash(&buf), false);
                *self.updated_at.write() = Some(mod_time);

                if let Ok((contents, _)) = result {
                    self.start_pull_loop(since_ns(mod_time) > duration_to_nanos(self.interval))?;
                    return Ok(contents);
                }
            }

            if let Some(bundle_file) = self.bundle_file.clone() {
                match bundle_file() {
                    Ok(mut file) => {
                        let mut buf = Vec::new();
                        let _ = file.read_to_end(&mut buf);
                        let mod_time = file.mod_time().ok();
                        let _ = file.close();
                        let result = self.load_buf(&buf, make_hash(&buf), true);
                        *self.updated_at.write() = mod_time;

                        match result {
                            Ok((contents, _)) => {
                                infoln!("[Provider] {} extract successful from bundle file", self.name());
                                let force_update =
                                    mod_time.is_none_or(|t| since_ns(t) > duration_to_nanos(self.interval));
                                self.start_pull_loop(force_update)?;
                                return Ok(contents);
                            }
                            Err(err) => {
                                warnln!("[Provider] {} read bundle file error: {err}", self.name());
                            }
                        }
                    }
                    Err(err) => {
                        warnln!("[Provider] {} read bundle file error: {err}", self.name());
                    }
                }
            }
        }

        let update_outcome = self.update().await;
        self.start_pull_loop(false)?;
        let (contents, _) = update_outcome?;
        Ok(contents)
    }

    pub async fn update(&self) -> Result<(V, bool)> {
        let _in_flight = self.update_lock.lock().await;
        let old_hash = *self.hash.read();
        let (buf, hash) = self.vehicle.read(&self.ctx, old_hash).await.inspect_err(|_| self.backoff.add_attempt())?;
        self.load_buf(&buf, hash, self.vehicle.type_() != VehicleType::FILE)
    }

    pub fn side_update(&self, buf: &[u8]) -> Result<(V, bool)> {
        self.load_buf(buf, make_hash(buf), true)
    }

    fn load_buf(&self, buf: &[u8], hash: HashType, update_file: bool) -> Result<(V, bool)> {
        let _guard = self.load_buf_mutex.lock();

        let now = Utc::now();
        if self.hash.read().equal(hash) {
            if update_file {
                touch_now(&self.vehicle.path());
            }
            *self.updated_at.write() = Some(now);
            self.backoff.reset();
            return Ok((V::default(), true));
        }

        if buf.is_empty() {
            return Ok((V::default(), true));
        }

        let contents = (self.parser)(buf).inspect_err(|_| self.backoff.add_attempt())?;
        self.backoff.reset();

        if update_file {
            self.vehicle.write(buf)?;
        }
        *self.updated_at.write() = Some(now);
        *self.hash.write() = hash;

        if let Some(on_update) = self.on_update.as_ref() {
            on_update(contents.clone());
        }

        Ok((contents, false))
    }

    pub fn close(&self) -> Result<()> {
        self.ctx.cancel();
        self.watcher.write().take();
        Ok(())
    }

    async fn pull_loop(self: Arc<Self>, force_update: bool) {
        let interval_ns = duration_to_nanos(self.interval);
        let mut current_interval_ns = interval_ns - since_ns(self.updated_at());
        if current_interval_ns > interval_ns {
            current_interval_ns = interval_ns;
        }

        if force_update {
            warnln!("[Provider] {} not updated for a long time, force refresh", self.name());
            self.update_with_log().await;
        }
        let attempt = self.backoff.attempt();
        if attempt > 0.0 {
            let duration_ns = duration_to_nanos(self.backoff.for_attempt(attempt));
            if duration_ns < current_interval_ns {
                current_interval_ns = duration_ns;
            }
        }

        loop {
            tokio::select! {
                () = tokio::time::sleep(duration_from_nanos(current_interval_ns)) => {
                    self.update_with_log().await;
                    current_interval_ns = interval_ns;
                    let attempt = self.backoff.attempt();
                    if attempt > 0.0 {
                        let duration_ns = duration_to_nanos(self.backoff.for_attempt(attempt));
                        if duration_ns < current_interval_ns {
                            current_interval_ns = duration_ns;
                        }
                    }
                }
                () = self.ctx.cancelled() => {
                    return;
                }
            }
        }
    }

    fn start_pull_loop(self: &Arc<Self>, force_update: bool) -> Result<()> {
        if self.vehicle.type_() == VehicleType::FILE {
            let (parent, target) = watch_paths(&std::path::absolute(self.vehicle.path())?)?;
            // notify invokes this callback on its own thread, outside the Tokio context.
            let runtime = tokio::runtime::Handle::current();
            let handler_self = Arc::downgrade(self);
            let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                if !file_event_needs_update(&event, &target) {
                    return;
                }
                let Some(task_self) = handler_self.upgrade() else {
                    return;
                };
                let path = task_self.vehicle.path();
                runtime.spawn(async move {
                    task_self.update_callback(&path).await;
                });
            })?;
            // Editors and rule updaters replace the inode; its parent watch survives those renames.
            watcher.watch(&parent, notify::RecursiveMode::NonRecursive)?;
            *self.watcher.write() = Some(watcher);
        } else if self.interval > Duration::ZERO {
            tokio::spawn(Arc::clone(self).pull_loop(force_update));
        }
        Ok(())
    }

    async fn update_callback(&self, _path: &str) {
        self.update_with_log().await;
    }

    async fn update_with_log(&self) {
        match self.update().await {
            Err(err) => {
                errorln!("[Provider] {} pull error: {err}", self.name());
            }
            Ok((_, same)) => {
                if same {
                    debugln!("[Provider] {}'s content doesn't change", self.name());
                } else {
                    infoln!("[Provider] {}'s content update", self.name());
                }
            }
        }
    }
}

/// The directory to watch and the path an event must name, both canonical.
///
/// notify's macOS FSEvents backend reports canonical event paths — `/private/var/...` for a watch
/// registered under the `/var` symlink, which is the shape of the default `std::env::temp_dir()` —
/// so a target spelled through the symlink would never match an event.
fn watch_paths(path: &std::path::Path) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("file provider path has no parent: {}", path.display()))?
        .canonicalize()?;
    let target = match path.file_name() {
        Some(name) => parent.join(name),
        None => path.to_path_buf(),
    };
    Ok((parent, target))
}

fn file_event_needs_update(event: &notify::Result<notify::Event>, target: &std::path::Path) -> bool {
    use notify::event::{AccessKind, AccessMode};

    // Do not let our own reads trigger more reads; retain write-close notifications.
    match event {
        Ok(event) => {
            (event.paths.is_empty() || event.paths.iter().any(|path| path == target))
                && (!event.kind.is_access()
                    || matches!(event.kind, notify::EventKind::Access(AccessKind::Close(AccessMode::Write))))
        }
        Err(_) => true,
    }
}

fn touch_now(path: &str) {
    let Ok(file) = std::fs::File::options().write(true).open(path) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let times = std::fs::FileTimes::new().set_accessed(now).set_modified(now);
    let _ = file.set_times(times);
}

pub fn new_fetcher<V: Clone + Default + Send + Sync + 'static>(
    name: &str,
    interval: Duration,
    vehicle: Arc<dyn Vehicle>,
    bundle_file: Option<BundleFile>,
    parser: Parser<V>,
    on_update: Option<Arc<dyn Fn(V) + Send + Sync>>,
) -> Arc<Fetcher<V>> {
    let min_backoff = Duration::from_secs(10).min(interval);
    Arc::new(Fetcher {
        ctx: CancellationToken::new(),
        name: name.to_owned(),
        bundle_file,
        vehicle,
        parser,
        on_update,
        interval,
        updated_at: RwLock::new(None),
        hash: RwLock::new(HashType::default()),
        watcher: RwLock::new(None),
        update_lock: tokio::sync::Mutex::new(()),
        load_buf_mutex: SyncMutex::new(()),
        backoff: Backoff { factor: 2.0, jitter: false, min: min_backoff, max: interval, ..Backoff::default() },
    })
}

#[cfg(test)]
mod tests {
    use portable_atomic::AtomicU64;

    use super::*;
    use crate::vehicle::FileVehicle;

    struct TestFile(std::path::PathBuf);

    impl TestFile {
        fn new() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_nanos();
            let dir = std::env::temp_dir().join(format!("murmur-file-watcher-{}-{stamp}-{id}", std::process::id()));
            std::fs::create_dir(&dir).expect("create isolated provider directory");
            Self(dir.join("provider.txt"))
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().expect("provider directory"));
        }
    }

    #[test]
    fn file_watcher_ignores_reads_but_refreshes_after_writes() {
        use notify::event::{AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RemoveKind};
        use notify::{Event, EventKind};
        let target = std::path::Path::new("provider.txt");

        for kind in [
            EventKind::Access(AccessKind::Read),
            EventKind::Access(AccessKind::Open(AccessMode::Any)),
            EventKind::Access(AccessKind::Open(AccessMode::Read)),
            EventKind::Access(AccessKind::Close(AccessMode::Read)),
        ] {
            assert!(
                !file_event_needs_update(&Ok(Event::new(kind).add_path(target.to_path_buf())), target),
                "ignore {kind:?}",
            );
        }
        for kind in [
            EventKind::Access(AccessKind::Close(AccessMode::Write)),
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            EventKind::Create(CreateKind::File),
            EventKind::Remove(RemoveKind::File),
            EventKind::Any,
            EventKind::Other,
        ] {
            assert!(
                file_event_needs_update(&Ok(Event::new(kind).add_path(target.to_path_buf())), target),
                "refresh on {kind:?}",
            );
            assert!(
                !file_event_needs_update(&Ok(Event::new(kind).add_path("sibling.txt".into())), target),
                "ignore sibling {kind:?}",
            );
        }
        assert!(file_event_needs_update(&Err(notify::Error::generic("watch error")), target));
        assert!(file_event_needs_update(&Ok(Event::new(EventKind::Other)), target));
    }

    #[tokio::test]
    async fn file_watcher_publishes_parsed_changes_from_notify_thread() {
        let file = TestFile::new();
        std::fs::write(&file.0, b"17").expect("write initial provider");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let fetcher = new_fetcher(
            "file-watcher-regression",
            Duration::ZERO,
            Arc::new(FileVehicle::new(file.0.to_str().expect("UTF-8 temporary path"))),
            None,
            Arc::new(|buf| Ok(std::str::from_utf8(buf)?.parse::<u32>()?)),
            Some(Arc::new(move |value| {
                let _ = tx.send(value);
            })),
        );

        assert_eq!(fetcher.initial().await.expect("load and watch provider"), 17);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("initial parsed content published"),
            Some(17),
        );

        std::fs::write(&file.0, b"42").expect("rewrite watched provider");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("notify publishes changed content"),
            Some(42),
        );

        fetcher.close().expect("close live watcher");
        fetcher.close().expect("close is idempotent");
        let weak = Arc::downgrade(&fetcher);
        drop(fetcher);
        tokio::time::timeout(Duration::from_secs(5), async {
            while weak.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("in-flight updates release the closed fetcher");
    }

    #[tokio::test]
    async fn file_watcher_survives_successive_atomic_replacements() {
        let file = TestFile::new();
        std::fs::write(&file.0, b"17").expect("write initial provider");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let fetcher = new_fetcher(
            "file-watcher-replacement",
            Duration::ZERO,
            Arc::new(FileVehicle::new(file.0.to_str().expect("UTF-8 temporary path"))),
            None,
            Arc::new(|buf| Ok(std::str::from_utf8(buf)?.parse::<u32>()?)),
            Some(Arc::new(move |value| {
                let _ = tx.send(value);
            })),
        );
        assert_eq!(fetcher.initial().await.expect("load and watch provider"), 17);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("initial parsed content published"),
            Some(17),
        );

        let replacement = file.0.with_extension("replacement");
        for (bytes, expected) in [(b"42", 42), (b"99", 99), (b"17", 17)] {
            std::fs::write(&replacement, bytes).expect("write replacement provider");
            std::fs::rename(&replacement, &file.0).expect("atomically replace watched provider");
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .expect("notify publishes replacement content"),
                Some(expected),
            );
        }
        fetcher.close().expect("close replacement watcher");
    }

    /// notify's macOS FSEvents backend reports canonical event paths, so the watcher target has to
    /// be canonical too: the default `std::env::temp_dir()` lives under the `/var` symlink
    /// (`/private/var`), and a target that kept that spelling never matched an event.
    #[cfg(unix)]
    #[test]
    fn a_watcher_target_under_a_symlinked_parent_matches_canonical_notify_paths() {
        use std::os::unix::fs::symlink;

        let file = TestFile::new();
        std::fs::write(&file.0, b"17").expect("write initial provider");
        let parent = file.0.parent().expect("provider directory");
        let link = parent.with_extension("link");
        symlink(parent, &link).expect("link the provider directory");

        let (watch_dir, target) = watch_paths(&link.join("provider.txt")).expect("the provider's watch paths");
        let canonical = file.0.canonicalize().expect("canonical provider path");
        assert_eq!(watch_dir, canonical.parent().expect("canonical provider directory"));
        assert_eq!(target, canonical, "the watcher target must match notify's canonical event path");

        let event = notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Data(
            notify::event::DataChange::Any,
        )))
        .add_path(canonical);
        assert!(file_event_needs_update(&Ok(event.clone()), &target), "a canonical event reaches the update");
        assert!(
            !file_event_needs_update(&Ok(event), &link.join("provider.txt")),
            "the unresolved spelling is what the macOS watcher does not report"
        );
        std::fs::remove_file(link).expect("remove the provider directory link");
    }

    #[tokio::test]
    async fn dropping_file_fetcher_releases_its_watcher_without_close() {
        let file = TestFile::new();
        std::fs::write(&file.0, b"17").expect("write initial provider");
        let fetcher = new_fetcher(
            "file-watcher-drop",
            Duration::ZERO,
            Arc::new(FileVehicle::new(file.0.to_str().expect("UTF-8 temporary path"))),
            None,
            Arc::new(|buf| Ok(std::str::from_utf8(buf)?.parse::<u32>()?)),
            None,
        );
        assert_eq!(fetcher.initial().await.expect("load and watch provider"), 17);

        let weak = Arc::downgrade(&fetcher);
        drop(fetcher);
        assert!(weak.upgrade().is_none(), "watcher callback must not own the fetcher that owns it");
    }

    /// A vehicle whose first read captures the old snapshot and then stalls, the way a watcher
    /// callback can be preempted between reading the file and publishing it.
    struct StalledReadVehicle {
        reads: std::sync::atomic::AtomicUsize,
        first_read_started: Arc<tokio::sync::Notify>,
        release_first_read: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl Vehicle for StalledReadVehicle {
        async fn read(&self, _ctx: &CancellationToken, _old_hash: HashType) -> Result<(Vec<u8>, HashType)> {
            if self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                self.first_read_started.notify_one();
                self.release_first_read.notified().await;
                Ok((b"42".to_vec(), make_hash(b"42")))
            } else {
                Ok((b"99".to_vec(), make_hash(b"99")))
            }
        }

        fn write(&self, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn path(&self) -> String {
            "stalled-read-provider".to_owned()
        }

        fn url(&self) -> String {
            String::new()
        }

        fn proxy(&self) -> String {
            String::new()
        }

        fn type_(&self) -> VehicleType {
            VehicleType::FILE
        }
    }

    #[tokio::test]
    async fn a_stale_update_snapshot_is_never_published_after_a_newer_one() {
        let first_read_started = Arc::new(tokio::sync::Notify::new());
        let release_first_read = Arc::new(tokio::sync::Notify::new());
        let published = Arc::new(SyncMutex::new(Vec::new()));
        let published_for_update = Arc::clone(&published);
        let fetcher = new_fetcher(
            "update-order",
            Duration::ZERO,
            Arc::new(StalledReadVehicle {
                reads: std::sync::atomic::AtomicUsize::new(0),
                first_read_started: Arc::clone(&first_read_started),
                release_first_read: Arc::clone(&release_first_read),
            }),
            None,
            Arc::new(|buf| Ok(std::str::from_utf8(buf)?.parse::<u32>()?)),
            Some(Arc::new(move |value| published_for_update.lock().push(value))),
        );

        let first = tokio::spawn({
            let fetcher = Arc::clone(&fetcher);
            async move { fetcher.update().await }
        });
        first_read_started.notified().await;

        let second = tokio::spawn({
            let fetcher = Arc::clone(&fetcher);
            async move { fetcher.update().await }
        });
        let second_published_before_first_finished = tokio::time::timeout(Duration::from_millis(100), async {
            while published.lock().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .is_ok();

        release_first_read.notify_one();
        first.await.expect("first update task").expect("first update");
        second.await.expect("second update task").expect("second update");
        assert!(
            !second_published_before_first_finished,
            "a newer update must wait for the read already in flight instead of publishing over it"
        );
        assert_eq!(*published.lock(), vec![42, 99], "an older snapshot must never be published after a newer one");
    }

    /// A bundle handle whose first read parks until the test releases it, modelling the window
    /// between `initial`'s snapshot read and its publish.
    struct GatedBundleRead {
        started: Arc<std::sync::atomic::AtomicBool>,
        released: Arc<std::sync::atomic::AtomicBool>,
        delivered: bool,
    }

    impl Read for GatedBundleRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            use std::sync::atomic::Ordering;

            if self.delivered {
                return Ok(0);
            }
            self.started.store(true, Ordering::SeqCst);
            while !self.released.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.delivered = true;
            let payload = b"42";
            let len = payload.len().min(buf.len());
            buf[..len].copy_from_slice(&payload[..len]);
            Ok(len)
        }
    }

    impl BundleFileHandle for GatedBundleRead {
        fn mod_time(&self) -> Result<DateTime<Utc>> {
            Ok(Utc::now())
        }

        fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// The vehicle a concurrent `update` reads; it always has the fresher snapshot.
    struct FreshSnapshotVehicle;

    #[async_trait::async_trait]
    impl Vehicle for FreshSnapshotVehicle {
        async fn read(&self, _ctx: &CancellationToken, _old_hash: HashType) -> Result<(Vec<u8>, HashType)> {
            Ok((b"99".to_vec(), make_hash(b"99")))
        }

        fn write(&self, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn path(&self) -> String {
            "no-such-bundle-provider.txt".to_owned()
        }

        fn url(&self) -> String {
            String::new()
        }

        fn proxy(&self) -> String {
            String::new()
        }

        fn type_(&self) -> VehicleType {
            VehicleType::HTTP
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_initial_snapshot_cannot_overwrite_a_concurrent_update() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let started = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        let started_for_bundle = Arc::clone(&started);
        let released_for_bundle = Arc::clone(&released);
        let bundle_file: BundleFile = Arc::new(move || {
            Ok(Box::new(GatedBundleRead {
                started: Arc::clone(&started_for_bundle),
                released: Arc::clone(&released_for_bundle),
                delivered: false,
            }))
        });

        let published = Arc::new(SyncMutex::new(Vec::new()));
        let published_for_update = Arc::clone(&published);
        let fetcher = new_fetcher(
            "initial-order",
            Duration::ZERO,
            Arc::new(FreshSnapshotVehicle),
            Some(bundle_file),
            Arc::new(|buf| Ok(std::str::from_utf8(buf)?.parse::<u32>()?)),
            Some(Arc::new(move |value| published_for_update.lock().push(value))),
        );

        let initial = tokio::spawn({
            let fetcher = Arc::clone(&fetcher);
            async move { fetcher.initial().await }
        });
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let update = tokio::spawn({
            let fetcher = Arc::clone(&fetcher);
            async move { fetcher.update().await }
        });
        let update_published_first = tokio::time::timeout(Duration::from_millis(50), async {
            while published.lock().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .is_ok();
        released.store(true, Ordering::SeqCst);

        assert_eq!(initial.await.expect("initial task").expect("initial provider"), 42);
        update.await.expect("update task").expect("provider update");
        assert!(!update_published_first, "an update must wait for the initial read already in flight");
        assert_eq!(
            *published.lock(),
            vec![42, 99],
            "the initial snapshot must be published before the fresher update, never after it"
        );
    }
}
