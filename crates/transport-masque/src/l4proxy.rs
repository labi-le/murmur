use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use anyhow::anyhow;
use async_trait::async_trait;
use futures::future::{BoxFuture, join_all};
use http::HeaderMap;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::masque::{context_canceled, h3};
use murmur_common::contextutils::after_func;
use murmur_component::dialer::options::NetDialer;
use murmur_std_compat::net::{Addr, Conn, PacketConn, UdpAddr};

pub const L4_CONNECT_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";

/// H3 error code for a request stream cancelled by the client (RFC 9114 §8.1).
const H3_REQUEST_CANCELLED: u32 = 0x10c;

/// Upper sanity bound for the configurable L4 pool; the default is deliberately conservative.
pub const MAX_L4_CONNECTIONS: usize = 1024;
/// Pool size used when `l4-connections` is omitted or zero.
pub const DEFAULT_L4_CONNECTIONS: usize = 8;

pub type MigrateQuicFn =
    Box<dyn FnOnce(CancellationToken) -> BoxFuture<'static, anyhow::Result<SocketAddr>> + Send + 'static>;

pub type DialQuicFn = Arc<
    dyn Fn(
            CancellationToken,
        )
            -> BoxFuture<'static, anyhow::Result<(Box<dyn PacketConn>, quinn::Connection, Option<MigrateQuicFn>)>>
        + Send
        + Sync,
>;

#[derive(Debug, thiserror::Error)]
#[error("QUIC migration failed: {0}")]
pub struct MigrationFailed(#[source] pub anyhow::Error);

struct MigrationState {
    hook: Option<MigrateQuicFn>,
}

struct PoolEntry {
    id: u64,
    client_conn: Arc<h3::ClientConn>,
    local_addr: Mutex<Option<SocketAddr>>,
    migration: tokio::sync::Mutex<MigrationState>,
    active_streams: AtomicUsize,
    failed: AtomicBool,
}

impl PoolEntry {
    fn is_dead(&self) -> bool {
        self.failed.load(Ordering::Acquire) || self.client_conn.quic_conn().close_reason().is_some()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        *self.local_addr.lock()
    }
}

struct LoadGuard {
    entry: Arc<PoolEntry>,
}

impl Drop for LoadGuard {
    fn drop(&mut self) {
        self.entry.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

struct PoolState {
    entries: Vec<Arc<PoolEntry>>,
    dialing: usize,
    cursor: usize,
    next_id: u64,
    epoch: u64,
    close_epoch: u64,
}

enum PoolAction {
    Use(Arc<PoolEntry>),
    Dial(u64),
    Wait,
    Closed,
}

enum DialConnAction {
    Use(Arc<h3::ClientConn>),
    Dial(u64),
    Wait,
    Closed,
}

enum PreconnectAction {
    Ready,
    Reserve(usize, u64),
    Wait,
    Closed,
}

/// Releases the dial reservation and wakes pool waiters if the dial future is dropped.
struct DialSlot<'a> {
    client: &'a L4Client,
    close_epoch: u64,
    armed: bool,
}

impl Drop for DialSlot<'_> {
    fn drop(&mut self) {
        if self.armed {
            {
                let mut state = self.client.state.lock();
                state.dialing = state.dialing.saturating_sub(1);
            }
            self.client.bump_changed();
        }
    }
}

/// Releases the `after_func` watcher and cancels the dial token if a dial future is dropped.
struct DialCancelGuard {
    dial_ctx: CancellationToken,
    stop: Option<Box<dyn Fn() -> bool + Send + Sync + 'static>>,
}

impl Drop for DialCancelGuard {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop();
        }
        self.dial_ctx.cancel();
    }
}

pub struct L4Client {
    dial_fn: DialQuicFn,
    run_ctx: CancellationToken,
    pool_size: usize,
    state: Mutex<PoolState>,
    pool_changed: watch::Sender<u64>,
    closed: AtomicBool,
}

impl std::fmt::Debug for L4Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        let ids: Vec<u64> = state.entries.iter().map(|entry| entry.id).collect();
        f.debug_struct("L4Client")
            .field("pool_size", &self.pool_size)
            .field("live", &state.entries.len())
            .field("ids", &ids)
            .field("epoch", &state.epoch)
            .finish_non_exhaustive()
    }
}

impl Drop for L4Client {
    fn drop(&mut self) {
        let entries = {
            let mut state = self.state.lock();
            std::mem::take(&mut state.entries)
        };
        for entry in &entries {
            Self::retire_entry(entry);
        }
    }
}

impl L4Client {
    /// Resolves once either the caller's dial context or the client's run context is cancelled.
    async fn dial_cancelled(ctx: &CancellationToken, run_ctx: &CancellationToken) {
        tokio::select! {
            () = ctx.cancelled() => {}
            () = run_ctx.cancelled() => {}
        }
    }

    /// Resets both directions of a request stream abandoned by a cancelled dial.
    fn cancel_request_stream(stream: &mut h3::RequestStream) {
        stream.cancel_write(H3_REQUEST_CANCELLED);
        stream.cancel_read(H3_REQUEST_CANCELLED);
    }

    fn bump_changed(&self) {
        self.pool_changed.send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    fn closed_error(&self) -> anyhow::Error {
        if self.run_ctx.is_cancelled() { context_canceled() } else { anyhow!("l4 client is closed") }
    }

    fn prune_dead_locked(state: &mut PoolState) -> Vec<Arc<PoolEntry>> {
        let mut removed = Vec::new();
        state.entries.retain(|entry| {
            if entry.is_dead() {
                removed.push(Arc::clone(entry));
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            state.epoch = state.epoch.wrapping_add(1);
        }
        removed
    }

    fn pick_least_loaded_locked(state: &mut PoolState) -> Option<(Arc<PoolEntry>, usize)> {
        let mut min_load = usize::MAX;
        for entry in &state.entries {
            min_load = min_load.min(entry.active_streams.load(Ordering::Relaxed));
        }
        if min_load == usize::MAX {
            return None;
        }
        let candidate_count =
            state.entries.iter().filter(|entry| entry.active_streams.load(Ordering::Relaxed) == min_load).count();
        if candidate_count == 0 {
            return None;
        }
        let pick = state.cursor % candidate_count;
        state.cursor = state.cursor.wrapping_add(1);
        let entry =
            state.entries.iter().filter(|entry| entry.active_streams.load(Ordering::Relaxed) == min_load).nth(pick)?;
        Some((Arc::clone(entry), min_load))
    }

    fn retire_entry(entry: &Arc<PoolEntry>) {
        entry.failed.store(true, Ordering::Release);
        let hook = match entry.migration.try_lock() {
            Ok(mut state) => state.hook.take(),
            Err(_) => None,
        };
        drop(hook);
        entry.client_conn.close_with_error(0, "client closed");
    }

    fn close_removed(&self, removed: &[Arc<PoolEntry>]) {
        if removed.is_empty() {
            return;
        }
        for entry in removed {
            Self::retire_entry(entry);
        }
        self.bump_changed();
    }

    pub fn new(run_ctx: CancellationToken, dial_fn: DialQuicFn, pool_size: usize) -> Self {
        let pool_size = pool_size.clamp(1, MAX_L4_CONNECTIONS);
        let (pool_changed, _) = watch::channel(0u64);
        Self {
            dial_fn,
            run_ctx,
            pool_size,
            state: Mutex::new(PoolState {
                entries: Vec::new(),
                dialing: 0,
                cursor: 0,
                next_id: 1,
                epoch: 0,
                close_epoch: 0,
            }),
            pool_changed,
            closed: AtomicBool::new(false),
        }
    }

    pub const fn pool_size(&self) -> usize {
        self.pool_size
    }

    pub fn epoch(&self) -> u64 {
        self.state.lock().epoch
    }

    pub fn has_live_conn(&self) -> bool {
        let state = self.state.lock();
        state.entries.iter().any(|entry| !entry.is_dead())
    }

    pub fn has_live_conn_at_epoch(&self, epoch: u64) -> bool {
        let state = self.state.lock();
        state.epoch == epoch && state.entries.iter().any(|entry| !entry.is_dead())
    }

    pub fn live_epoch(&self) -> Option<u64> {
        let state = self.state.lock();
        state.entries.iter().any(|entry| !entry.is_dead()).then_some(state.epoch)
    }

    pub fn conns(&self) -> Vec<Arc<h3::ClientConn>> {
        let state = self.state.lock();
        state.entries.iter().filter(|entry| !entry.is_dead()).map(|entry| Arc::clone(&entry.client_conn)).collect()
    }

    ///
    /// The caller should cancel `run_ctx` before calling it.
    pub fn close(&self) -> anyhow::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.close_conn(None)
    }

    pub fn close_conn(&self, client_conn: Option<&Arc<h3::ClientConn>>) -> anyhow::Result<()> {
        let (entries, target_unmatched) = if let Some(target) = client_conn {
            let removed = {
                let mut state = self.state.lock();
                let removed =
                    state.entries.iter().position(|entry| Arc::ptr_eq(&entry.client_conn, target)).map(|index| {
                        let entry = state.entries.remove(index);
                        state.epoch = state.epoch.wrapping_add(1);
                        entry
                    });
                drop(state);
                removed
            };
            match removed {
                Some(entry) => (vec![entry], None),
                None => (Vec::new(), Some(Arc::clone(target))),
            }
        } else {
            let mut state = self.state.lock();
            state.close_epoch = state.close_epoch.wrapping_add(1);
            state.epoch = state.epoch.wrapping_add(1);
            let entries = std::mem::take(&mut state.entries);
            drop(state);
            (entries, None)
        };
        let changed = !entries.is_empty() || client_conn.is_none();
        if let Some(target) = target_unmatched {
            target.close_with_error(0, "client closed");
        }
        for entry in &entries {
            Self::retire_entry(entry);
        }
        if changed {
            self.bump_changed();
        }
        Ok(())
    }

    fn evict_entry(&self, entry: &Arc<PoolEntry>) {
        let removed = {
            let mut state = self.state.lock();
            let before = state.entries.len();
            state.entries.retain(|candidate| !Arc::ptr_eq(candidate, entry));
            let removed = state.entries.len() != before;
            if removed {
                state.epoch = state.epoch.wrapping_add(1);
            }
            removed
        };
        if removed {
            Self::retire_entry(entry);
            self.bump_changed();
        }
    }

    async fn ensure_migrated(&self, ctx: &CancellationToken, entry: &Arc<PoolEntry>) -> anyhow::Result<()> {
        // cancel-safe: dropping the wait leaves the migration lock and hook untouched.
        let mut state = tokio::select! {
            guard = entry.migration.lock() => guard,
            () = ctx.cancelled() => return Err(context_canceled()),
        };
        if ctx.is_cancelled() {
            return Err(context_canceled());
        }
        if entry.failed.load(Ordering::Acquire) {
            return Err(anyhow::Error::new(MigrationFailed(anyhow!("migration failed"))));
        }
        let Some(hook) = state.hook.take() else {
            return Ok(());
        };
        match hook(ctx.clone()).await {
            Ok(addr) => {
                *entry.local_addr.lock() = Some(addr);
                Ok(())
            }
            Err(err) => {
                if ctx.is_cancelled() {
                    return Err(context_canceled());
                }
                entry.failed.store(true, Ordering::Release);
                drop(state);
                self.evict_entry(entry);
                Err(anyhow::Error::new(MigrationFailed(err)))
            }
        }
    }

    // cancel-safe: the reservation is owned by a drop guard and the child dial token is cancelled
    // on drop, so dropping this future releases the pool slot and stops the helper dial.
    async fn dial_entry(
        &self,
        ctx: &CancellationToken,
        mut slot: DialSlot<'_>,
        initial_load: usize,
    ) -> anyhow::Result<Arc<PoolEntry>> {
        if ctx.is_cancelled() || self.run_ctx.is_cancelled() {
            return Err(context_canceled());
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(self.closed_error());
        }

        let dial_ctx = ctx.child_token();
        let stop = after_func(&self.run_ctx, {
            let dial_ctx = dial_ctx.clone();
            move || dial_ctx.cancel()
        });
        let guard = DialCancelGuard { dial_ctx: dial_ctx.clone(), stop: Some(Box::new(stop)) };
        let dialed = (*self.dial_fn)(dial_ctx).await;
        drop(guard);

        let (packet_conn, quic_conn, migration) = dialed?;
        let local_addr = if let Ok(addr) = packet_conn.local_addr()
            && let Some(murmur_std_compat::net::SockAddr::Udp(addr)) =
                murmur_std_compat::net::sock_addr_of(addr.as_ref())
        {
            Some(SocketAddr::new(addr.ip, addr.port))
        } else {
            None
        };

        let transport = h3::Transport::new(false, Vec::new());
        let client_conn = transport.new_client_conn(quic_conn).await?;
        drop(packet_conn);

        let mut state = self.state.lock();
        let discard = self.closed.load(Ordering::Acquire)
            || self.run_ctx.is_cancelled()
            || ctx.is_cancelled()
            || state.close_epoch != slot.close_epoch;
        if discard {
            state.dialing = state.dialing.saturating_sub(1);
            slot.armed = false;
            drop(state);
            self.bump_changed();
            client_conn.close_with_error(0, "discarded");
            if ctx.is_cancelled() || self.run_ctx.is_cancelled() {
                return Err(context_canceled());
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(self.closed_error());
            }
            return Err(anyhow!("l4 client closed while dialing"));
        }

        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let entry = Arc::new(PoolEntry {
            id,
            client_conn: Arc::clone(&client_conn),
            local_addr: Mutex::new(local_addr),
            migration: tokio::sync::Mutex::new(MigrationState { hook: migration }),
            active_streams: AtomicUsize::new(initial_load),
            failed: AtomicBool::new(false),
        });
        state.entries.push(Arc::clone(&entry));
        state.epoch = state.epoch.wrapping_add(1);
        state.dialing = state.dialing.saturating_sub(1);
        slot.armed = false;
        drop(state);
        self.bump_changed();
        Ok(entry)
    }

    // cancel-safe: waiting on the pool only borrows a watch receiver, and the dial path owns its
    // slot and child token in drop guards.
    async fn acquire_stream_entry(&self, ctx: &CancellationToken) -> anyhow::Result<(Arc<PoolEntry>, LoadGuard)> {
        if ctx.is_cancelled() {
            return Err(context_canceled());
        }
        loop {
            let mut rx = self.pool_changed.subscribe();
            let (action, removed) = {
                let mut state = self.state.lock();
                let removed = Self::prune_dead_locked(&mut state);
                let action = if self.closed.load(Ordering::Acquire) || self.run_ctx.is_cancelled() {
                    PoolAction::Closed
                } else {
                    let mut min_load = usize::MAX;
                    for entry in &state.entries {
                        min_load = min_load.min(entry.active_streams.load(Ordering::Relaxed));
                    }
                    if min_load == usize::MAX {
                        if state.entries.len() + state.dialing < self.pool_size {
                            state.dialing += 1;
                            PoolAction::Dial(state.close_epoch)
                        } else {
                            PoolAction::Wait
                        }
                    } else if min_load > 0 && state.entries.len() + state.dialing < self.pool_size {
                        state.dialing += 1;
                        PoolAction::Dial(state.close_epoch)
                    } else if let Some((entry, _)) = Self::pick_least_loaded_locked(&mut state) {
                        entry.active_streams.fetch_add(1, Ordering::Relaxed);
                        PoolAction::Use(entry)
                    } else {
                        PoolAction::Wait
                    }
                };
                (action, removed)
            };
            self.close_removed(&removed);
            match action {
                PoolAction::Use(entry) => {
                    let guard = LoadGuard { entry: Arc::clone(&entry) };
                    return Ok((entry, guard));
                }
                PoolAction::Dial(close_epoch) => {
                    let slot = DialSlot { client: self, close_epoch, armed: true };
                    let entry = self.dial_entry(ctx, slot, 1).await?;
                    let guard = LoadGuard { entry: Arc::clone(&entry) };
                    return Ok((entry, guard));
                }
                PoolAction::Wait => {
                    if ctx.is_cancelled() {
                        return Err(context_canceled());
                    }
                    tokio::select! {
                        result = rx.changed() => {
                            let _ = result;
                        }
                        () = ctx.cancelled() => return Err(context_canceled()),
                        () = self.run_ctx.cancelled() => return Err(context_canceled()),
                    }
                }
                PoolAction::Closed => return Err(self.closed_error()),
            }
        }
    }

    /// Returns a live pooled connection, dialing a new one when the pool is empty.
    // cancel-safe: waiting on the pool only borrows a watch receiver, and the dial path owns its
    // slot and child token in drop guards.
    pub async fn dial_conn(&self, ctx: CancellationToken) -> anyhow::Result<Arc<h3::ClientConn>> {
        if ctx.is_cancelled() {
            return Err(context_canceled());
        }
        loop {
            let mut rx = self.pool_changed.subscribe();
            let (action, removed) = {
                let mut state = self.state.lock();
                let removed = Self::prune_dead_locked(&mut state);
                let action = if self.closed.load(Ordering::Acquire) || self.run_ctx.is_cancelled() {
                    DialConnAction::Closed
                } else if let Some((entry, _)) = Self::pick_least_loaded_locked(&mut state) {
                    DialConnAction::Use(Arc::clone(&entry.client_conn))
                } else if state.entries.len() + state.dialing < self.pool_size {
                    state.dialing += 1;
                    DialConnAction::Dial(state.close_epoch)
                } else {
                    DialConnAction::Wait
                };
                (action, removed)
            };
            self.close_removed(&removed);
            match action {
                DialConnAction::Use(client_conn) => return Ok(client_conn),
                DialConnAction::Dial(close_epoch) => {
                    let slot = DialSlot { client: self, close_epoch, armed: true };
                    let entry = self.dial_entry(&ctx, slot, 0).await?;
                    return Ok(Arc::clone(&entry.client_conn));
                }
                DialConnAction::Wait => {
                    tokio::select! {
                        result = rx.changed() => {
                            let _ = result;
                        }
                        () = ctx.cancelled() => return Err(context_canceled()),
                        () = self.run_ctx.cancelled() => return Err(context_canceled()),
                    }
                }
                DialConnAction::Closed => return Err(self.closed_error()),
            }
        }
    }

    /// Fills the pool up to `target` connections, dialing missing entries concurrently.
    // cancel-safe: every reserved dial owns its pool slot and child token in drop guards, so a
    // dropped preconnect cancels and releases all of them.
    pub async fn preconnect(&self, ctx: &CancellationToken, target: usize) -> anyhow::Result<()> {
        self.preconnect_epoch(ctx, target).await.map(|_| ())
    }

    /// Returns the epoch of a pool whose state stayed stable except for this call's own dials and
    /// dead-entry pruning, so an exit verification can be tied to exactly that pool state.
    pub async fn preconnect_epoch(&self, ctx: &CancellationToken, target: usize) -> anyhow::Result<u64> {
        let target = target.min(self.pool_size);
        if target == 0 {
            return Ok(self.epoch());
        }
        if ctx.is_cancelled() || self.run_ctx.is_cancelled() {
            return Err(context_canceled());
        }
        let start_epoch = self.epoch();
        let mut own_bumps = 0u64;
        let mut slots = Vec::new();
        loop {
            let mut rx = self.pool_changed.subscribe();
            let (action, removed) = {
                let mut state = self.state.lock();
                let removed = Self::prune_dead_locked(&mut state);
                let action = if self.closed.load(Ordering::Acquire) || self.run_ctx.is_cancelled() {
                    PreconnectAction::Closed
                } else if state.entries.len() >= target {
                    PreconnectAction::Ready
                } else {
                    let in_flight = state.entries.len() + state.dialing;
                    let room = self.pool_size.saturating_sub(in_flight);
                    let needed = target.saturating_sub(in_flight).min(room);
                    if needed > 0 {
                        state.dialing += needed;
                        PreconnectAction::Reserve(needed, state.close_epoch)
                    } else {
                        PreconnectAction::Wait
                    }
                };
                (action, removed)
            };
            if !removed.is_empty() {
                own_bumps = own_bumps.wrapping_add(1);
            }
            self.close_removed(&removed);
            match action {
                PreconnectAction::Closed => return Err(self.closed_error()),
                PreconnectAction::Ready => break,
                PreconnectAction::Reserve(count, close_epoch) => {
                    for _ in 0..count {
                        slots.push(DialSlot { client: self, close_epoch, armed: true });
                    }
                    break;
                }
                PreconnectAction::Wait => {
                    if ctx.is_cancelled() {
                        return Err(context_canceled());
                    }
                    tokio::select! {
                        result = rx.changed() => {
                            let _ = result;
                        }
                        () = ctx.cancelled() => return Err(context_canceled()),
                        () = self.run_ctx.cancelled() => return Err(context_canceled()),
                    }
                }
            }
        }

        let mut created = Vec::new();
        if !slots.is_empty() {
            let results = join_all(slots.into_iter().map(|slot| self.dial_entry(ctx, slot, 0))).await;
            let mut first_error = None;
            for result in results {
                match result {
                    Ok(entry) => {
                        own_bumps = own_bumps.wrapping_add(1);
                        created.push(entry);
                    }
                    Err(err) if first_error.is_none() => first_error = Some(err),
                    Err(_) => {}
                }
            }
            if let Some(err) = first_error {
                return Err(err);
            }
        }
        let state = self.state.lock();
        let expected_epoch = start_epoch.wrapping_add(own_bumps);
        let stable = state.epoch == expected_epoch
            && !state.entries.is_empty()
            && state.entries.iter().all(|entry| !entry.is_dead())
            && created.iter().all(|created| state.entries.iter().any(|entry| Arc::ptr_eq(entry, created)));
        if !stable {
            return Err(anyhow!("l4 pool changed during preconnect"));
        }
        Ok(state.epoch)
    }

    pub async fn dial_context(
        &self,
        ctx: CancellationToken,
        network: &str,
        address: &str,
    ) -> anyhow::Result<Box<dyn Conn>> {
        let mut migration_failures = 0usize;
        loop {
            match self.dial_context_once(ctx.clone(), network, address).await {
                Ok(conn) => return Ok(conn),
                Err(err) if err.downcast_ref::<MigrationFailed>().is_some() && migration_failures < 2 => {
                    migration_failures += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    // cancel-safe: the stream request and response selects cancel the request stream on
    // cancellation, and each acquisition drops its load guard.
    async fn dial_context_once(
        &self,
        ctx: CancellationToken,
        _network: &str,
        address: &str,
    ) -> anyhow::Result<Box<dyn Conn>> {
        let max_attempts = self.pool_size + 1;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let (entry, load) = self.acquire_stream_entry(&ctx).await?;
            let mut stream = match entry.client_conn.open_request_stream(Some(&ctx)).await {
                Ok(stream) => stream,
                Err(err) => {
                    if ctx.is_cancelled() {
                        return Err(err);
                    }
                    self.evict_entry(&entry);
                    drop(load);
                    if attempt < max_attempts {
                        continue;
                    }
                    return Err(err);
                }
            };

            let head = h3::RequestHead {
                method: http::Method::CONNECT,
                proto: String::new(),
                host: address.to_owned(),
                header: HeaderMap::new(),
                url: http::Uri::try_from(format!("https://{address}")).map_err(|err| anyhow!("{err}"))?,
            };
            let send_result = tokio::select! {
                biased;
                () = Self::dial_cancelled(&ctx, &self.run_ctx) => None,
                result = stream.send_request_header(&head) => Some(result),
            };
            let Some(send_result) = send_result else {
                Self::cancel_request_stream(&mut stream);
                return Err(context_canceled());
            };
            send_result?;
            let response_result = tokio::select! {
                biased;
                () = Self::dial_cancelled(&ctx, &self.run_ctx) => None,
                result = stream.read_response() => Some(result),
            };
            let Some(response_result) = response_result else {
                Self::cancel_request_stream(&mut stream);
                return Err(context_canceled());
            };
            let response = response_result?;
            if response.status_code < 200 || response.status_code > 299 {
                return Err(anyhow!("CONNECT rejected with status {}", response.status_code));
            }
            self.ensure_migrated(&ctx, &entry).await?;

            let (send, recv, _datagrams) = stream.split();
            let local_addr = entry.local_addr();
            return Ok(Box::new(L4StreamConn {
                send: Mutex::new(send),
                recv: Mutex::new(recv),
                entry,
                local_addr,
                _load: load,
            }));
        }
    }
}

/// [`L4Client`] as the net dialer for the proxied connections.
#[async_trait]
impl NetDialer for L4Client {
    async fn dial_context(
        &self,
        ctx: &CancellationToken,
        network: &str,
        address: &str,
    ) -> anyhow::Result<Box<dyn murmur_common_net::io::Stream>> {
        let conn = Self::dial_context(self, ctx.clone(), network, address).await?;
        Ok(Box::new(murmur_common_net::io::OldConnAsStream(conn)))
    }
}

pub(crate) struct L4StreamConn {
    send: Mutex<h3::StreamSend>,
    recv: Mutex<h3::StreamRecv>,
    entry: Arc<PoolEntry>,
    local_addr: Option<SocketAddr>,
    _load: LoadGuard,
}

impl L4StreamConn {
    /// The QUIC connection, stored explicitly instead of being read
    /// out of the first field of an HTTP/3 client connection.
    pub(crate) fn quic_conn(&self) -> &quinn::Connection {
        self.entry.client_conn.quic_conn()
    }

    pub(crate) fn close_conn(&self) -> io::Result<()> {
        self.recv.lock().stop(0);
        self.send.lock().finish().map_err(io::Error::other)
    }

    fn read_local_addr(&self) -> io::Result<Box<dyn Addr>> {
        match self.local_addr {
            Some(addr) => Ok(Box::new(UdpAddr::new(addr.ip(), addr.port()))),
            None => match self.quic_conn().local_ip() {
                Some(ip) => Ok(Box::new(UdpAddr::new(ip, 0))),
                None => Err(io::Error::other("no local address")),
            },
        }
    }
}

impl Conn for L4StreamConn {
    fn local_addr(&self) -> io::Result<Box<dyn Addr>> {
        self.read_local_addr()
    }

    fn remote_addr(&self) -> io::Result<Box<dyn Addr>> {
        let addr = self.quic_conn().remote_address();
        Ok(Box::new(UdpAddr::new(addr.ip(), addr.port())))
    }

    fn close(&self) -> io::Result<()> {
        self.close_conn()
    }
}

fn poll_read_from<F>(mut read: F, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>
where
    F: FnMut(&mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
{
    let unfilled = buf.initialize_unfilled();
    if unfilled.is_empty() {
        return Poll::Ready(Ok(()));
    }
    match read(cx, unfilled) {
        Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
        Poll::Ready(Ok(n)) => {
            if n > buf.remaining() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "read exceeds buffer")));
            }
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Pending => Poll::Pending,
    }
}

impl AsyncRead for L4StreamConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let Self { recv, .. } = self.get_mut();
        let mut recv = recv.lock();
        poll_read_from(|cx, unfilled| recv.poll_read(cx, unfilled), cx, buf)
    }
}

impl AsyncWrite for L4StreamConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().send.lock().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().send.lock().finish().map_err(io::Error::other)?;
        Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for L4StreamConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L4StreamConn").field("stream_id", &self.send.lock().stream_id()).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use murmur_component_ca::keypair::{
        OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_bit_string, der_oid, der_sequence,
    };
    use quinn::Endpoint;
    use tokio::io::AsyncReadExt;
    use tokio::sync::Notify;

    use super::*;
    use crate::masque::{EcdsaPrivateKey, EcdsaPublicKey, NEXT_PROTO_H3, generate_cert, prepare_tls_config};

    fn private_key() -> EcdsaPrivateKey {
        loop {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
            if let Ok(secret) = p256::SecretKey::from_bytes(&seed.into()) {
                let der = secret.to_sec1_der().expect("encode sec1 der");
                return EcdsaPrivateKey::parse_ec_private_key(&der).expect("parse generated key");
            }
        }
    }

    fn public_key(private: &EcdsaPrivateKey) -> EcdsaPublicKey {
        let secret = p256::SecretKey::from_sec1_der(private.der()).expect("sec1 private key");
        let signing = p256::ecdsa::SigningKey::from(&secret);
        let point = signing.verifying_key().to_sec1_point(false);
        let spki = der_sequence(&concat(&[
            der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)])),
            der_bit_string(point.as_ref()),
        ]));
        EcdsaPublicKey::parse_pkix_public_key(&spki).expect("parse generated public key")
    }

    fn push_varint(out: &mut Vec<u8>, value: u64) {
        if value < 64 {
            out.push(value as u8);
        } else if value < 16_384 {
            out.push(0x40 | ((value >> 8) as u8));
            out.push(value as u8);
        } else if value < (1 << 30) {
            out.push(0x80 | ((value >> 24) as u8));
            out.push((value >> 16) as u8);
            out.push((value >> 8) as u8);
            out.push(value as u8);
        } else {
            out.push(0xc0 | ((value >> 56) as u8));
            out.push((value >> 48) as u8);
            out.push((value >> 40) as u8);
            out.push((value >> 32) as u8);
            out.push((value >> 24) as u8);
            out.push((value >> 16) as u8);
            out.push((value >> 8) as u8);
            out.push(value as u8);
        }
    }

    async fn serve_h3_connection(conn: quinn::Connection, payload: Option<Arc<[u8]>>) {
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
            });
            let mut response = Vec::new();
            push_varint(&mut response, 1);
            push_varint(&mut response, 8);
            response.extend_from_slice(&[0, 0, 0x5f, 0x09, 0x03, b'2', b'0', b'0']);
            if let Some(payload) = payload.as_ref() {
                push_varint(&mut response, 0);
                push_varint(&mut response, payload.len() as u64);
                response.extend_from_slice(payload);
            }
            if send.write_all(&response).await.is_err() {
                break;
            }
            let _ = send.finish();
        }
    }

    struct TestServer {
        endpoint: Endpoint,
        accepted: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl TestServer {
        async fn start(payload: Option<Vec<u8>>) -> (Self, DialKit) {
            murmur_testsupport_probe::ensure_test_crypto_provider();

            let server_key = private_key();
            let server_certs: Vec<rustls::pki_types::CertificateDer<'static>> = generate_cert(&server_key)
                .expect("server cert")
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
            let server_private = rustls::pki_types::PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(
                server_key.der().to_vec(),
            ));
            let mut server_tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(server_certs, server_private)
                .expect("server tls config");
            server_tls.alpn_protocols = vec![NEXT_PROTO_H3.to_vec()];
            let server_crypto =
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("server quic config");
            let endpoint = Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(server_crypto)),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .expect("bind test server");
            let addr = endpoint.local_addr().expect("server local addr");

            let client_key = private_key();
            let tls = prepare_tls_config(&client_key, &public_key(&server_key), "example.com", false)
                .expect("prepare client tls");
            let client_crypto =
                quinn::crypto::rustls::QuicClientConfig::try_from(tls.config).expect("client quic config");
            let client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
            let server_name = tls.server_name.to_str().into_owned();

            let accepted = Arc::new(AtomicUsize::new(0));
            let payload = payload.map(Arc::<[u8]>::from);
            let accept_endpoint = endpoint.clone();
            let accept_accepted = Arc::clone(&accepted);
            let task = tokio::spawn(async move {
                let mut conns = Vec::new();
                while let Some(incoming) = accept_endpoint.accept().await {
                    let conn = match incoming.await {
                        Ok(conn) => conn,
                        Err(_) => continue,
                    };
                    accept_accepted.fetch_add(1, Ordering::SeqCst);
                    conns.push(conn.clone());
                    if let Some(payload) = payload.as_ref() {
                        let payload = Arc::clone(payload);
                        tokio::spawn(serve_h3_connection(conn, Some(payload)));
                    }
                }
                drop(conns);
            });

            let kit = DialKit { server_addr: addr, client_config, server_name };
            (Self { endpoint, accepted, task }, kit)
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.endpoint.close(0u32.into(), b"test done");
            self.task.abort();
        }
    }

    #[derive(Clone)]
    struct DialKit {
        server_addr: SocketAddr,
        client_config: quinn::ClientConfig,
        server_name: String,
    }

    impl DialKit {
        async fn connect(&self, ctx: &CancellationToken) -> anyhow::Result<(Box<dyn PacketConn>, quinn::Connection)> {
            if ctx.is_cancelled() {
                return Err(context_canceled());
            }
            let endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .map_err(|err| anyhow!("test client endpoint: {err}"))?;
            let local_addr = endpoint.local_addr().map_err(|err| anyhow!("test client local addr: {err}"))?;
            let connecting = endpoint
                .connect_with(self.client_config.clone(), self.server_addr, &self.server_name)
                .map_err(|err| anyhow!("test quic connect: {err}"))?;
            let quic_conn = tokio::select! {
                result = connecting => result.map_err(|err| anyhow!("test quic handshake: {err}"))?,
                () = ctx.cancelled() => return Err(context_canceled()),
            };
            let packet_conn: Box<dyn PacketConn> = Box::new(TestPacketConn { local_addr, endpoint });
            Ok((packet_conn, quic_conn))
        }
    }

    struct TestPacketConn {
        local_addr: SocketAddr,
        endpoint: Endpoint,
    }

    #[async_trait::async_trait]
    impl PacketConn for TestPacketConn {
        async fn read_from(&self, _buf: &mut [u8]) -> io::Result<(usize, Box<dyn Addr>)> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "test packet conn"))
        }

        async fn write_to(&self, _buf: &[u8], _addr: &dyn Addr) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "test packet conn"))
        }

        fn local_addr(&self) -> io::Result<Box<dyn Addr>> {
            Ok(Box::new(UdpAddr::new(self.local_addr.ip(), self.local_addr.port())))
        }

        fn close(&self) -> io::Result<()> {
            self.endpoint.close(0u32.into(), b"");
            Ok(())
        }
    }

    fn counting_dial_fn(
        kit: DialKit,
        dials: Arc<AtomicUsize>,
        hooks: Arc<AtomicUsize>,
        fail_hook_on_dial: Option<usize>,
    ) -> DialQuicFn {
        Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let dials = Arc::clone(&dials);
            let hooks = Arc::clone(&hooks);
            Box::pin(async move {
                let dial_number = dials.fetch_add(1, Ordering::SeqCst) + 1;
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                let hooks = Arc::clone(&hooks);
                let should_fail = fail_hook_on_dial == Some(dial_number);
                let hook: MigrateQuicFn = Box::new(move |_ctx: CancellationToken| {
                    let hooks = Arc::clone(&hooks);
                    Box::pin(async move {
                        let call = hooks.fetch_add(1, Ordering::SeqCst) + 1;
                        if should_fail {
                            return Err(anyhow!("test migration failed"));
                        }
                        let port = u16::try_from(40_000 + call).map_err(|err| anyhow!("test port: {err}"))?;
                        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
                    })
                });
                Ok((packet_conn, quic_conn, Some(hook)))
            })
        })
    }

    fn expect_err<T>(result: anyhow::Result<T>, message: &str) -> anyhow::Error {
        match result {
            Ok(_) => panic!("{message}"),
            Err(err) => err,
        }
    }

    fn entry_count(client: &L4Client) -> usize {
        client.state.lock().entries.len()
    }

    async fn wait_until_closed(conn: &quinn::Connection) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while conn.close_reason().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("connection did not close");
    }

    async fn wait_for_accepted(server: &TestServer, expected: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.accepted() < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server did not accept the expected connections");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_client_closes_live_connections() {
        let (_server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 2);
        let ctx = CancellationToken::new();
        let (entry, guard) = client.acquire_stream_entry(&ctx).await.expect("connection");
        let conn = entry.client_conn.quic_conn().clone();
        drop(guard);
        drop(entry);
        drop(client);
        wait_until_closed(&conn).await;
        assert!(conn.close_reason().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_size_one_reuses_the_single_connection() {
        let (server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 1);
        let ctx = CancellationToken::new();
        let first = client.dial_conn(ctx.clone()).await.expect("first dial");
        let second = client.dial_conn(ctx.clone()).await.expect("second dial");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(entry_count(&client), 1);
        wait_for_accepted(&server, 1).await;
        assert_eq!(server.accepted(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_expands_lazily_and_balances_by_stream_load() {
        let (server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 3);
        let ctx = CancellationToken::new();

        let (e1, g1) = client.acquire_stream_entry(&ctx).await.expect("stream 1");
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(entry_count(&client), 1);
        assert_eq!(e1.active_streams.load(Ordering::Relaxed), 1);

        let (e2, g2) = client.acquire_stream_entry(&ctx).await.expect("stream 2");
        let (e3, g3) = client.acquire_stream_entry(&ctx).await.expect("stream 3");
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        assert_eq!(entry_count(&client), 3);
        let mut ids = vec![e1.id, e2.id, e3.id];
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 3, "three streams must use three outer connections");

        let (_e4, g4) = client.acquire_stream_entry(&ctx).await.expect("stream 4");
        let (_e5, g5) = client.acquire_stream_entry(&ctx).await.expect("stream 5");
        let (_e6, g6) = client.acquire_stream_entry(&ctx).await.expect("stream 6");
        assert_eq!(dials.load(Ordering::SeqCst), 3, "pool must not expand past its size");
        let loads: Vec<usize> = {
            let state = client.state.lock();
            state.entries.iter().map(|entry| entry.active_streams.load(Ordering::Relaxed)).collect()
        };
        assert_eq!(loads, vec![2, 2, 2], "six streams spread evenly across three connections");

        drop((g1, g2, g3, g4, g5, g6));
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (entry, guard) = client.acquire_stream_entry(&ctx).await.expect("idle reuse");
            seen.push(entry.id);
            drop(guard);
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 3, "idle streams round-robin across all connections");
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        drop((e1, e2, e3));
        drop(server);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn preconnect_fills_the_pool_up_to_its_size() {
        let (server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 3);
        let ctx = CancellationToken::new();
        client.preconnect(&ctx, 3).await.expect("preconnect");
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        assert_eq!(entry_count(&client), 3);
        client.preconnect(&ctx, 3).await.expect("preconnect again");
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        wait_for_accepted(&server, 3).await;
        assert_eq!(server.accepted(), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dead_connection_is_pruned_and_replaced() {
        let (server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 1);
        let ctx = CancellationToken::new();
        let (first, guard) = client.acquire_stream_entry(&ctx).await.expect("first stream");
        first.client_conn.quic_conn().close(quinn::VarInt::from_u32(0), b"test closed");
        wait_until_closed(first.client_conn.quic_conn()).await;
        drop(guard);

        let (replacement, guard) = client.acquire_stream_entry(&ctx).await.expect("replacement stream");
        assert!(!Arc::ptr_eq(&first, &replacement));
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        assert_eq!(entry_count(&client), 1);
        drop(guard);
        wait_for_accepted(&server, 2).await;
        assert!(server.accepted() >= 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn migration_runs_once_per_connection_and_updates_local_addresses() {
        let (_server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(
            CancellationToken::new(),
            counting_dial_fn(kit, Arc::clone(&dials), Arc::clone(&hooks), None),
            2,
        );
        let ctx = CancellationToken::new();

        let (e1, g1) = client.acquire_stream_entry(&ctx).await.expect("connection 1");
        let (e2, g2) = client.acquire_stream_entry(&ctx).await.expect("connection 2");
        assert_ne!(e1.id, e2.id);
        let (e3, g3) = client.acquire_stream_entry(&ctx).await.expect("second stream on a connection");
        assert!(Arc::ptr_eq(&e1, &e3));

        client.ensure_migrated(&ctx, &e1).await.expect("migrate connection 1");
        assert_eq!(hooks.load(Ordering::SeqCst), 1);
        let addr1 = e1.local_addr().expect("connection 1 local address");
        client.ensure_migrated(&ctx, &e1).await.expect("connection 1 already migrated");
        client.ensure_migrated(&ctx, &e3).await.expect("same connection migration");
        assert_eq!(hooks.load(Ordering::SeqCst), 1, "hook must run once per connection");
        assert_eq!(e3.local_addr(), Some(addr1));

        client.ensure_migrated(&ctx, &e2).await.expect("migrate connection 2");
        assert_eq!(hooks.load(Ordering::SeqCst), 2);
        let addr2 = e2.local_addr().expect("connection 2 local address");
        assert_ne!(addr1, addr2);
        assert_ne!(e1.id, e2.id);
        drop((g1, g2, g3));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn migration_failure_evicts_only_that_connection() {
        let (_server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let dial_fn = counting_dial_fn(kit, Arc::clone(&dials), Arc::clone(&hooks), Some(1));
        let client = L4Client::new(CancellationToken::new(), dial_fn, 2);
        let ctx = CancellationToken::new();

        let (e1, g1) = client.acquire_stream_entry(&ctx).await.expect("connection 1");
        let (e2, g2) = client.acquire_stream_entry(&ctx).await.expect("connection 2");
        let err = expect_err(client.ensure_migrated(&ctx, &e1).await, "migration must fail");
        assert!(err.downcast_ref::<MigrationFailed>().is_some(), "{err}");
        assert!(e1.failed.load(Ordering::Acquire));
        assert!(e1.client_conn.quic_conn().close_reason().is_some());
        assert_eq!(entry_count(&client), 1);
        assert!(e2.client_conn.quic_conn().close_reason().is_none());

        client.ensure_migrated(&ctx, &e2).await.expect("second connection migration succeeds");
        assert!(e2.local_addr().is_some());
        drop((g1, g2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_conn_evicts_only_the_requested_connection() {
        let (_server, kit) = TestServer::start(None).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 2);
        let ctx = CancellationToken::new();

        let (e1, g1) = client.acquire_stream_entry(&ctx).await.expect("connection 1");
        let (e2, g2) = client.acquire_stream_entry(&ctx).await.expect("connection 2");
        drop((g1, g2));
        client.close_conn(Some(&e1.client_conn)).expect("close connection 1");
        assert_eq!(entry_count(&client), 1);
        assert!(e1.client_conn.quic_conn().close_reason().is_some());
        assert!(e2.client_conn.quic_conn().close_reason().is_none());
        let live = client.conns();
        assert_eq!(live.len(), 1);
        assert!(Arc::ptr_eq(&live[0], &e2.client_conn));

        let (reused, guard) = client.acquire_stream_entry(&ctx).await.expect("surviving connection usable");
        assert_eq!(reused.id, e2.id);
        drop(guard);

        client.close_conn(None).expect("close all connections");
        assert_eq!(entry_count(&client), 0);
        assert!(e2.client_conn.quic_conn().close_reason().is_some());

        let (redialed, guard) = client.acquire_stream_entry(&ctx).await.expect("redial after close_conn(None)");
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        drop(guard);
        client.close().expect("close client");
        let err = expect_err(client.acquire_stream_entry(&ctx).await, "closed client must reject new streams");
        assert!(err.to_string().contains("closed"), "{err}");
        assert_eq!(redialed.id, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_conn_none_discards_an_inflight_dial() {
        let (_server, kit) = TestServer::start(None).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let returned = Arc::new(Mutex::new(Vec::<quinn::Connection>::new()));
        let dials = Arc::new(AtomicUsize::new(0));
        let dial_started = Arc::clone(&started);
        let dial_release = Arc::clone(&release);
        let dial_returned = Arc::clone(&returned);
        let dial_dials = Arc::clone(&dials);
        let dial_fn: DialQuicFn = Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let started = Arc::clone(&dial_started);
            let release = Arc::clone(&dial_release);
            let returned = Arc::clone(&dial_returned);
            let dials = Arc::clone(&dial_dials);
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                tokio::select! {
                    () = release.notified() => {}
                    () = ctx.cancelled() => return Err(context_canceled()),
                }
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                returned.lock().push(quic_conn.clone());
                Ok((packet_conn, quic_conn, None))
            })
        });
        let client = Arc::new(L4Client::new(CancellationToken::new(), dial_fn, 1));
        let ctx = CancellationToken::new();
        let wait_started = started.notified();
        let task = {
            let client = Arc::clone(&client);
            let ctx = ctx.clone();
            tokio::spawn(async move { client.acquire_stream_entry(&ctx).await })
        };
        tokio::time::timeout(Duration::from_secs(5), wait_started).await.expect("dial did not start");
        client.close_conn(None).expect("close while dialing");
        release.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("dial task timed out")
            .expect("dial task panicked");
        let err = expect_err(result, "in-flight dial must be discarded after close");
        assert!(err.to_string().contains("closed"), "{err}");
        assert_eq!(entry_count(&client), 0);
        let conn = {
            let returned = returned.lock();
            returned.first().cloned().expect("dial returned a connection")
        };
        wait_until_closed(&conn).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_dial_releases_the_pool_slot_and_does_not_insert() {
        let (_server, kit) = TestServer::start(None).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let child_cancelled = Arc::new(AtomicBool::new(false));
        let dials = Arc::new(AtomicUsize::new(0));
        let dial_started = Arc::clone(&started);
        let dial_release = Arc::clone(&release);
        let dial_child_cancelled = Arc::clone(&child_cancelled);
        let dial_dials = Arc::clone(&dials);
        let dial_fn: DialQuicFn = Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let started = Arc::clone(&dial_started);
            let release = Arc::clone(&dial_release);
            let child_cancelled = Arc::clone(&dial_child_cancelled);
            let dials = Arc::clone(&dial_dials);
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                tokio::select! {
                    () = release.notified() => {}
                    () = ctx.cancelled() => {
                        child_cancelled.store(true, Ordering::SeqCst);
                        return Err(context_canceled());
                    }
                }
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                Ok((packet_conn, quic_conn, None))
            })
        });
        let client = Arc::new(L4Client::new(CancellationToken::new(), dial_fn, 1));
        let ctx = CancellationToken::new();
        let wait_started = started.notified();
        let task = {
            let client = Arc::clone(&client);
            let ctx = ctx.clone();
            tokio::spawn(async move { client.acquire_stream_entry(&ctx).await })
        };
        tokio::time::timeout(Duration::from_secs(5), wait_started).await.expect("dial did not start");
        ctx.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("dial task timed out")
            .expect("dial task panicked");
        let err = expect_err(result, "cancelled dial must fail");
        assert!(err.to_string().contains("context canceled"), "{err}");
        assert!(child_cancelled.load(Ordering::SeqCst), "child dial token must be cancelled");
        assert_eq!(entry_count(&client), 0);
        assert_eq!(client.state.lock().dialing, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_migration_waiter_leaves_the_hook_and_connection_usable() {
        let (_server, kit) = TestServer::start(None).await;
        let hook_started = Arc::new(Notify::new());
        let hook_release = Arc::new(Notify::new());
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let dial_hook_started = Arc::clone(&hook_started);
        let dial_hook_release = Arc::clone(&hook_release);
        let dial_hook_calls = Arc::clone(&hook_calls);
        let dial_fn: DialQuicFn = Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let hook_started = Arc::clone(&dial_hook_started);
            let hook_release = Arc::clone(&dial_hook_release);
            let hook_calls = Arc::clone(&dial_hook_calls);
            Box::pin(async move {
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                let hook: MigrateQuicFn = Box::new(move |_ctx: CancellationToken| {
                    let hook_started = Arc::clone(&hook_started);
                    let hook_release = Arc::clone(&hook_release);
                    let hook_calls = Arc::clone(&hook_calls);
                    Box::pin(async move {
                        hook_calls.fetch_add(1, Ordering::SeqCst);
                        hook_started.notify_one();
                        hook_release.notified().await;
                        Ok::<SocketAddr, anyhow::Error>(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000))
                    })
                });
                Ok((packet_conn, quic_conn, Some(hook)))
            })
        });
        let client = Arc::new(L4Client::new(CancellationToken::new(), dial_fn, 1));
        let ctx = CancellationToken::new();
        let (entry, guard) = client.acquire_stream_entry(&ctx).await.expect("connection");

        let wait_started = hook_started.notified();
        let first = {
            let client = Arc::clone(&client);
            let entry = Arc::clone(&entry);
            let ctx = ctx.clone();
            tokio::spawn(async move { client.ensure_migrated(&ctx, &entry).await })
        };
        tokio::time::timeout(Duration::from_secs(5), wait_started).await.expect("hook did not start");

        let waiter_ctx = CancellationToken::new();
        let second = {
            let client = Arc::clone(&client);
            let entry = Arc::clone(&entry);
            let ctx = waiter_ctx.clone();
            tokio::spawn(async move { client.ensure_migrated(&ctx, &entry).await })
        };
        tokio::task::yield_now().await;
        waiter_ctx.cancel();
        let err = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .expect("waiter timed out")
            .expect("waiter panicked");
        let err = expect_err(err, "cancelled migration waiter must fail");
        assert!(err.to_string().contains("context canceled"), "{err}");
        assert!(entry.client_conn.quic_conn().close_reason().is_none());

        hook_release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .expect("migration timed out")
            .expect("migration panicked")
            .expect("migration succeeds");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert!(entry.local_addr().is_some());
        drop(guard);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_migration_does_not_poison_the_connection() {
        let (_server, kit) = TestServer::start(None).await;
        let hook_started = Arc::new(Notify::new());
        let hook_release = Arc::new(Notify::new());
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let dial_hook_started = Arc::clone(&hook_started);
        let dial_hook_release = Arc::clone(&hook_release);
        let dial_hook_calls = Arc::clone(&hook_calls);
        let dial_fn: DialQuicFn = Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let hook_started = Arc::clone(&dial_hook_started);
            let hook_release = Arc::clone(&dial_hook_release);
            let hook_calls = Arc::clone(&dial_hook_calls);
            Box::pin(async move {
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                let hook: MigrateQuicFn = Box::new(move |ctx: CancellationToken| {
                    let hook_started = Arc::clone(&hook_started);
                    let hook_release = Arc::clone(&hook_release);
                    let hook_calls = Arc::clone(&hook_calls);
                    Box::pin(async move {
                        hook_calls.fetch_add(1, Ordering::SeqCst);
                        hook_started.notify_one();
                        hook_release.notified().await;
                        if ctx.is_cancelled() {
                            return Err(context_canceled());
                        }
                        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000))
                    })
                });
                Ok((packet_conn, quic_conn, Some(hook)))
            })
        });
        let client = Arc::new(L4Client::new(CancellationToken::new(), dial_fn, 1));
        let ctx = CancellationToken::new();
        let (entry, guard) = client.acquire_stream_entry(&ctx).await.expect("connection");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = expect_err(client.ensure_migrated(&cancelled, &entry).await, "cancelled migration must fail");
        assert!(err.to_string().contains("context canceled"), "{err}");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        assert!(!entry.failed.load(Ordering::Acquire));

        let wait_started = hook_started.notified();
        let task = {
            let client = Arc::clone(&client);
            let entry = Arc::clone(&entry);
            let ctx = ctx.clone();
            tokio::spawn(async move { client.ensure_migrated(&ctx, &entry).await })
        };
        tokio::time::timeout(Duration::from_secs(5), wait_started).await.expect("hook did not start");
        ctx.cancel();
        hook_release.notify_one();
        let err = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("migration timed out")
            .expect("migration panicked");
        let err = expect_err(err, "cancelled migration error must fail");
        assert!(err.to_string().contains("context canceled"), "{err}");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert!(!entry.failed.load(Ordering::Acquire));
        assert!(entry.client_conn.quic_conn().close_reason().is_none());
        assert_eq!(entry_count(&client), 1);

        let fresh = CancellationToken::new();
        let (reused, second_guard) = client.acquire_stream_entry(&fresh).await.expect("surviving connection usable");
        assert!(Arc::ptr_eq(&entry, &reused));
        assert!(client.has_live_conn_at_epoch(client.live_epoch().expect("live epoch")));
        drop(second_guard);
        drop(guard);
    }

    #[test]
    fn poll_read_hands_the_whole_caller_buffer_to_the_stream() {
        let payload: Vec<u8> = (0..32 * 1024).map(|index| (index % 251) as u8).collect();
        let mut storage = vec![0u8; payload.len()];
        let mut buf = ReadBuf::new(&mut storage);
        let mut seen = 0usize;
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let result = poll_read_from(
            |_cx, out| {
                seen = out.len();
                let take = payload.len().min(out.len());
                out[..take].copy_from_slice(&payload[..take]);
                Poll::Ready(Ok(take))
            },
            &mut cx,
            &mut buf,
        );
        assert!(matches!(result, Poll::Ready(Ok(()))), "read must complete");
        assert_eq!(seen, payload.len(), "stream received {seen} bytes of buffer instead of the caller buffer");
        assert_eq!(buf.filled(), payload.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_read_delivers_the_full_response_payload() {
        let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
        let (_server, kit) = TestServer::start(Some(payload.clone())).await;
        let dials = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(AtomicUsize::new(0));
        let client = L4Client::new(CancellationToken::new(), counting_dial_fn(kit, Arc::clone(&dials), hooks, None), 1);
        let ctx = CancellationToken::new();
        let mut conn = client.dial_context(ctx.clone(), "tcp", "example.com:443").await.expect("CONNECT stream");

        let mut buf = vec![0u8; payload.len()];
        let mut total = 0usize;
        tokio::time::timeout(Duration::from_secs(5), async {
            while total < payload.len() {
                let read = conn.read(&mut buf[total..]).await.expect("read failed");
                assert!(read > 0, "unexpected EOF after {total} bytes");
                total += read;
            }
        })
        .await
        .expect("read timed out");
        assert_eq!(buf, payload);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn preconnect_epoch_rejects_concurrent_pool_mutation() {
        let (_server, kit) = TestServer::start(None).await;
        let hook_started = Arc::new(Notify::new());
        let hook_release = Arc::new(Notify::new());
        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_hook_started = Arc::clone(&hook_started);
        let dial_hook_release = Arc::clone(&hook_release);
        let dial_dial_count = Arc::clone(&dial_count);
        let dial_fn: DialQuicFn = Arc::new(move |ctx: CancellationToken| {
            let kit = kit.clone();
            let hook_started = Arc::clone(&dial_hook_started);
            let hook_release = Arc::clone(&dial_hook_release);
            let dial_count = Arc::clone(&dial_dial_count);
            Box::pin(async move {
                let dial_number = dial_count.fetch_add(1, Ordering::SeqCst) + 1;
                if dial_number == 2 {
                    hook_started.notify_one();
                    tokio::select! {
                        () = hook_release.notified() => {}
                        () = ctx.cancelled() => return Err(context_canceled()),
                    }
                }
                let (packet_conn, quic_conn) = kit.connect(&ctx).await?;
                Ok((packet_conn, quic_conn, None))
            })
        });
        let client = Arc::new(L4Client::new(CancellationToken::new(), dial_fn, 2));
        let ctx = CancellationToken::new();
        let (victim, victim_guard) = client.acquire_stream_entry(&ctx).await.expect("seed connection");
        drop(victim_guard);

        let wait_started = hook_started.notified();
        let preconnect = {
            let client = Arc::clone(&client);
            let ctx = ctx.clone();
            tokio::spawn(async move { client.preconnect_epoch(&ctx, 2).await })
        };
        tokio::time::timeout(Duration::from_secs(5), wait_started).await.expect("preconnect dial did not start");

        client.close_conn(Some(&victim.client_conn)).expect("remove seed connection during preconnect");
        hook_release.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(5), preconnect)
            .await
            .expect("preconnect timed out")
            .expect("preconnect panicked");
        let err = expect_err(result, "pool mutation during preconnect must fail epoch validation");
        assert!(err.to_string().contains("pool changed during preconnect"), "{err}");
        assert!(victim.client_conn.quic_conn().close_reason().is_some());
        assert_eq!(entry_count(&client), 1);

        let epoch = client.preconnect_epoch(&ctx, 2).await.expect("stable preconnect");
        assert!(client.has_live_conn_at_epoch(epoch));
        let (first, first_guard) = client.acquire_stream_entry(&ctx).await.expect("first stream");
        let (second, second_guard) = client.acquire_stream_entry(&ctx).await.expect("second stream");
        assert!(!Arc::ptr_eq(&first, &second));
        drop((first_guard, second_guard));
    }
}
