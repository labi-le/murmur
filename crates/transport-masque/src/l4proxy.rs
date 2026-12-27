use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::anyhow;
use async_trait::async_trait;
use futures::future::BoxFuture;
use http::HeaderMap;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::masque::{context_canceled, h3};
use murmur_common::contextutils::after_func;
use murmur_component::dialer::options::NetDialer;
use murmur_std_compat::net::{Addr, Conn, PacketConn, UdpAddr};

pub const L4_CONNECT_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";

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

#[derive(Default)]
struct MigrationState {
    conn: Option<Arc<h3::ClientConn>>,
    hook: Option<MigrateQuicFn>,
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
    run_lock: Semaphore,
    run_ctx: CancellationToken,
    client_conn: Mutex<Option<Arc<h3::ClientConn>>>,
    migration_state: Mutex<MigrationState>,
    migration_mutex: tokio::sync::Mutex<()>,
    /// The QUIC connection does not expose the local port here, so the local address is
    /// snapshotted from the dialed packet conn instead.
    local_addr: Mutex<Option<SocketAddr>>,
}

impl std::fmt::Debug for L4Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L4Client").field("local_addr", &*self.local_addr.lock()).finish_non_exhaustive()
    }
}

impl L4Client {
    pub fn new(run_ctx: CancellationToken, dial_fn: DialQuicFn) -> Self {
        Self {
            dial_fn,
            run_lock: Semaphore::new(1),
            run_ctx,
            client_conn: Mutex::new(None),
            migration_state: Mutex::new(MigrationState::default()),
            migration_mutex: tokio::sync::Mutex::new(()),
            local_addr: Mutex::new(None),
        }
    }

    ///
    /// The caller should cancel `run_ctx` before calling it.
    pub async fn close(&self) -> anyhow::Result<()> {
        self.close_conn(None).await
    }

    pub async fn close_conn(&self, client_conn: Option<&Arc<h3::ClientConn>>) -> anyhow::Result<()> {
        // The background context never returns an error.
        let permit = self.run_lock.acquire().await?;
        let client_conn = {
            let mut current = self.client_conn.lock();
            let client_conn = match client_conn {
                Some(client_conn) => Some(Arc::clone(client_conn)),
                None => current.clone(),
            };
            let same_conn = match (current.as_ref(), client_conn.as_ref()) {
                (Some(current), Some(target)) => Arc::ptr_eq(current, target),
                _ => false,
            };
            if same_conn {
                *current = None;
                drop(current);
                let mut migration = self.migration_state.lock();
                if migration
                    .conn
                    .as_ref()
                    .is_some_and(|current| client_conn.as_ref().is_some_and(|target| Arc::ptr_eq(current, target)))
                {
                    *migration = MigrationState::default();
                }
            }
            client_conn
        };
        drop(permit);

        if let Some(client_conn) = client_conn {
            client_conn.close_with_error(0, "client closed");
        }
        Ok(())
    }

    async fn ensure_migrated(&self, ctx: &CancellationToken, client_conn: &Arc<h3::ClientConn>) -> anyhow::Result<()> {
        let permit = tokio::select! {
            permit = self.migration_mutex.lock() => permit,
            () = ctx.cancelled() => return Err(context_canceled()),
        };
        let hook = {
            let mut state = self.migration_state.lock();
            if state.conn.as_ref().is_some_and(|current| Arc::ptr_eq(current, client_conn)) {
                state.hook.take()
            } else {
                None
            }
        };
        let result = match hook {
            Some(hook) => hook(ctx.clone()).await.map(Some),
            None => Ok(None),
        };
        match result {
            Ok(addr) => {
                if let Some(addr) = addr {
                    *self.local_addr.lock() = Some(addr);
                }
                drop(permit);
                Ok(())
            }
            Err(err) => {
                drop(permit);
                let _ = self.close_conn(Some(client_conn)).await;
                Err(anyhow::Error::new(MigrationFailed(err)))
            }
        }
    }

    /// The connection currently cached for this client, if any.
    pub fn current_conn(&self) -> Option<Arc<h3::ClientConn>> {
        self.client_conn.lock().clone()
    }

    // cancel-safe: the child dial token and its `after_func` watcher are owned by a drop guard, so
    // dropping this future cancels the in-flight helper dial and stops the watcher.
    pub async fn dial_conn(&self, ctx: CancellationToken) -> anyhow::Result<Arc<h3::ClientConn>> {
        let _permit = tokio::select! {
            permit = self.run_lock.acquire() => permit?,
            () = ctx.cancelled() => return Err(context_canceled()),
        };
        let cached = self.client_conn.lock().clone();
        if let Some(client_conn) = cached {
            if client_conn.quic_conn().close_reason().is_none() {
                return Ok(client_conn);
            }
            let mut current = self.client_conn.lock();
            if current.as_ref().is_some_and(|current| Arc::ptr_eq(current, &client_conn)) {
                *current = None;
            }
        }

        if self.run_ctx.is_cancelled() {
            return Err(context_canceled());
        }

        // `dial_ctx` must be cancelled when either `ctx` or `run_ctx` is done.
        let dial_ctx = ctx.child_token();
        let stop = after_func(&self.run_ctx, {
            let dial_ctx = dial_ctx.clone();
            move || dial_ctx.cancel()
        });
        let guard = DialCancelGuard { dial_ctx: dial_ctx.clone(), stop: Some(Box::new(stop)) };
        let dialed = (*self.dial_fn)(dial_ctx).await;
        drop(guard);

        // The packet conn is needed only for its local address; it is not retained.
        let (packet_conn, quic_conn, migration) = dialed?;
        if let Ok(addr) = packet_conn.local_addr()
            && let Some(murmur_std_compat::net::SockAddr::Udp(addr)) =
                murmur_std_compat::net::sock_addr_of(addr.as_ref())
        {
            *self.local_addr.lock() = Some(SocketAddr::new(addr.ip, addr.port));
        }

        let transport = h3::Transport::new(false, Vec::new());
        let client_conn = transport.new_client_conn(quic_conn).await?;
        {
            let mut state = self.migration_state.lock();
            *state = MigrationState { conn: Some(Arc::clone(&client_conn)), hook: migration };
        }
        *self.client_conn.lock() = Some(Arc::clone(&client_conn));
        Ok(client_conn)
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

    async fn dial_context_once(
        &self,
        ctx: CancellationToken,
        _network: &str,
        address: &str,
    ) -> anyhow::Result<Box<dyn Conn>> {
        let client_conn = self.dial_conn(ctx.clone()).await?;
        let mut stream = match client_conn.open_request_stream(Some(&ctx)).await {
            Ok(stream) => stream,
            Err(err) => {
                // Close the underlay connection if we failed to open a stream.
                let _ = self.close_conn(Some(&client_conn)).await;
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
        stream.send_request_header(&head).await?;
        let response = stream.read_response().await?;
        if response.status_code < 200 || response.status_code > 299 {
            return Err(anyhow!("CONNECT rejected with status {}", response.status_code));
        }
        self.ensure_migrated(&ctx, &client_conn).await?;

        let (send, recv, _datagrams) = stream.split();
        Ok(Box::new(L4StreamConn {
            send: Mutex::new(send),
            recv: Mutex::new(recv),
            client_conn,
            local_addr: *self.local_addr.lock(),
        }))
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
    client_conn: Arc<h3::ClientConn>,
    local_addr: Option<SocketAddr>,
}

impl L4StreamConn {
    /// The QUIC connection, stored explicitly instead of being read
    /// out of the first field of an HTTP/3 client connection.
    pub(crate) fn quic_conn(&self) -> &quinn::Connection {
        self.client_conn.quic_conn()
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

impl AsyncRead for L4StreamConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The framed read takes a plain slice, so one staging buffer copy is unavoidable here.
        let mut scratch = [0u8; 16 * 1024];
        let len = buf.remaining().min(scratch.len());
        if len == 0 {
            return Poll::Ready(Ok(()));
        }
        let (stage, _rest) = scratch.split_at_mut(len);
        let read = this.recv.lock().poll_read(cx, stage);
        match read {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(n)) => {
                let (filled, _rest) = scratch.split_at(n);
                buf.put_slice(filled);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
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
