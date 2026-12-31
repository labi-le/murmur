//! The OpenVPN client: the control-channel handshake, key negotiation and the data-channel
//! pump.

use portable_atomic::{AtomicI64, AtomicU64};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::anyhow;
use arc_swap::ArcSwapOption;
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use murmur_common::errors::error_is;
use murmur_common::time::{TimeDuration, duration_from_nanos};

use super::config::{COMP_LZO_YES, ClientConfig, PROTO_UDP, cipher_key_length, normalize_cipher};
use super::control::{CancelContext, Cause, ContextError, ControlChannel, ControlConn};
use super::data::{self, DataChannel};
use super::keymethod::{
    KeyMethod2Record, derive_client_key_material, install_script_options_string, install_script_peer_info,
    new_client_key_method2_record, parse_server_key_method2_record_consumed, record_complete,
};
use super::lzo::{lzo1x_compress_safe, lzo1x_decompress_safe};
use super::mux::{ErrControlRetransmitStopped, PacketMux};
use super::packet::{ControlCryptor, ControlPacket, KEY_ID_MASK, new_session_id, parse_opcode_key_id};
use super::packetio::{PacketIO, is_packet_dropped};
use super::push::{PUSH_REQUEST, PushReply, new_push_reply, parse_push_reply_inner};

pub const CONTROL_RETRANSMIT_DELAY: Duration = Duration::from_secs(1);

pub(crate) const RENEGOTIATE_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const TRANSITION_WINDOW: Duration = Duration::from_secs(3600);

pub(crate) const AUTH_DEFERRED_EXPIRE: Duration = Duration::from_secs(60);

pub(crate) const AUTH_PENDING_MAX_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub(crate) const TOKEN_PUSH_READ_TIMEOUT: Duration = Duration::from_millis(300);

pub(crate) const MAX_TLS_CONTROL_BUFFER: usize = 1 << 20;

static START: LazyLock<Instant> =
    LazyLock::new(|| Instant::now().checked_sub(Duration::from_secs(3600)).unwrap_or_else(Instant::now));

fn start() -> Instant {
    *START
}

/// Elapsed nanoseconds since `START`, which is anchored an hour before process start.
fn elapsed_nanos() -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "elapsed nanoseconds since the start anchor stay far below i64::MAX"
    )]
    let nanos = start().elapsed().as_nanos() as i64;
    nanos
}

/// Wraps a cause: anyhow renders only the outermost message, so the cause is
/// folded into the text while staying reachable through `source()`.
#[derive(Debug)]
pub(crate) struct ContextErrorWithCause {
    message: String,
    source: anyhow::Error,
}

impl fmt::Display for ContextErrorWithCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ContextErrorWithCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let source: &(dyn std::error::Error + 'static) = self.source.as_ref();
        Some(source)
    }
}

pub(crate) fn wrap_error(context: &str, err: anyhow::Error) -> anyhow::Error {
    let message = format!("{context}: {err}");
    anyhow::Error::new(ContextErrorWithCause { message, source: err })
}

pub(crate) fn err_net_closed() -> io::Error {
    super::control::closed_error()
}

#[must_use]
pub fn is_err_net_closed(err: &anyhow::Error) -> bool {
    error_is::<super::control::ErrClosed>(err)
        || err.chain().any(|cause| match cause.downcast_ref::<io::Error>() {
            Some(err) => err.kind() == io::ErrorKind::NotConnected,
            None => false,
        })
}

pub(crate) fn is_context_deadline_exceeded(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(cause.downcast_ref::<ContextError>(), Some(ContextError::DeadlineExceeded))
            || cause.downcast_ref::<io::Error>().is_some_and(|err| err.kind() == io::ErrorKind::TimedOut)
            || cause.to_string() == "context deadline exceeded"
    })
}

fn cause_from_error(err: anyhow::Error) -> Cause {
    let boxed: Box<dyn std::error::Error + Send + Sync> = err.into();
    Cause::from_arc(Arc::from(boxed))
}

fn operation_context_error(ctx: &CancelContext, fallback: anyhow::Error) -> anyhow::Error {
    ctx.cause().map_or(fallback, anyhow::Error::new)
}

pub struct Client {
    config: Arc<ClientConfig>,
    mux: PacketMux,

    control: Arc<ControlChannel>,
    control_conn: SharedControlConn,
    /// The active TLS session, swapped on each rekey and read by the control path.
    tls_conn: ArcSwapOption<TlsConn>,
    /// Written and read only by the handshake/control task.
    state: Mutex<ControlState>,
    rekey_handshake_timeout: AtomicU64,
    data: RwLock<DataState>,

    run_ctx: CancelContext,

    write_sem: Arc<Semaphore>,

    last_send_nano: AtomicI64,
    last_receive_nano: AtomicI64,
    /// Written by the control task, read by the packet reader.
    rekey_error: ArcSwapOption<Cause>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

struct ControlState {
    control_established_at: Option<Instant>,
    leftover_tls: Vec<u8>,
    push_pending: Option<PushReply>,
    push_continuation_pending: bool,
    push: Option<PushReply>,
    auth_user: String,
    auth_pass: String,
    negotiated_cipher: String,
}

struct DataState {
    data: Option<Arc<DataChannel>>,
    outbound_key: Option<Arc<DataChannel>>,
    /// The zero instant starts in the past, so `None` means "expired".
    outbound_start: Option<Instant>,
    deferred_until: Option<Instant>,
    pending_deferred_until: Option<Instant>,
    pending_deferred_key_id: u8,
    pending_deferred_set: bool,
    retiring: Option<Arc<DataChannel>>,
    retiring_expiry: Option<Instant>,
    pending_retiring_expiry: Option<Instant>,
    pending_outbound_start: Option<Instant>,
    data_by_key: HashMap<u8, Arc<DataChannel>>,
    data_changed: watch::Sender<u64>,
}

impl DataState {
    fn new() -> Self {
        let (data_changed, _receiver) = watch::channel(0u64);
        Self {
            data: None,
            outbound_key: None,
            outbound_start: None,
            deferred_until: None,
            pending_deferred_until: None,
            pending_deferred_key_id: 0,
            pending_deferred_set: false,
            retiring: None,
            retiring_expiry: None,
            pending_retiring_expiry: None,
            pending_outbound_start: None,
            data_by_key: HashMap::new(),
            data_changed,
        }
    }
}

/// the locked epoch selection in `write_data_packet`, resolved before any await.
enum EpochSelection {
    /// Ordinary data writes pause until `install_data_channel` publishes a usable epoch.
    Pause(watch::Receiver<u64>),
    Write {
        outbound: Arc<DataChannel>,
        need_promote: bool,
    },
}

/// the locked revalidation and encryption in `write_data_packet`, resolved before any await.
enum EpochEncryption {
    /// The selected epoch was retired between selection and encryption.
    Reselect,
    /// Pauses ordinary data writes until `install_data_channel` publishes a usable epoch.
    Pause(watch::Receiver<u64>),
    /// The packet encrypted while the epoch lock was held.
    Packet(Vec<u8>),
}

impl Client {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the public constructor gives the client its own config handle, and callers pass a fresh Arc"
    )]
    pub fn new(config: Arc<ClientConfig>, io: Arc<dyn PacketIO>) -> anyhow::Result<Arc<Self>> {
        let crypt: Option<Arc<dyn ControlCryptor>> =
            if !config.tls_crypt_v2_key.is_empty() || !config.tls_crypt_v2_wrapped_key.is_empty() {
                Some(Arc::new(super::tlscrypt_v2::new_tls_crypt_v2(
                    &config.tls_crypt_v2_key,
                    &config.tls_crypt_v2_wrapped_key,
                )?))
            } else if !config.tls_crypt_key.is_empty() {
                Some(Arc::new(super::tlscrypt::new_tls_crypt(&config.tls_crypt_key, true)?))
            } else if !config.tls_auth_key.is_empty() {
                Some(Arc::new(super::tlsauth::new_tls_auth(&config.tls_auth_key, &config.key_direction, &config.auth)?))
            } else {
                None
            };
        let local = new_session_id()?;
        let run_ctx = CancelContext::background();
        let mux = PacketMux::new(io);
        tokio::spawn({
            let mux = mux.clone();
            async move { mux.run().await }
        });
        let control = Arc::new(ControlChannel::new(Arc::new(mux.clone()), crypt, local));
        let control_conn = SharedControlConn::new(ControlConn::new(Arc::clone(&control)));
        let client = Arc::new(Self {
            config: Arc::clone(&config),
            mux,
            control,
            control_conn,
            tls_conn: ArcSwapOption::default(),
            state: Mutex::new(ControlState {
                control_established_at: None,
                leftover_tls: Vec::new(),
                push_pending: None,
                push_continuation_pending: false,
                push: None,
                auth_user: config.username.trim().to_owned(),
                auth_pass: config.password.clone(),
                negotiated_cipher: String::new(),
            }),
            #[expect(
                clippy::cast_possible_truncation,
                reason = "RENEGOTIATE_TIMEOUT is 30s, so its nanosecond count fits in u64"
            )]
            rekey_handshake_timeout: AtomicU64::new(RENEGOTIATE_TIMEOUT.as_nanos() as u64),
            data: RwLock::new(DataState::new()),
            run_ctx,
            write_sem: Arc::new(Semaphore::new(1)),
            last_send_nano: AtomicI64::new(0),
            last_receive_nano: AtomicI64::new(0),
            rekey_error: ArcSwapOption::default(),
        });
        client.mark_send();
        client.mark_receive();
        tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.flush_control_acks().await }
        });
        Ok(client)
    }

    // cancel-safe: the loop only waits on the ACK wake and the run context, so a dropped wait re-arms on
    // the next ACK.
    async fn flush_control_acks(self: &Arc<Self>) {
        loop {
            tokio::select! {
                () = self.control.wait_ack_wake() => {
                    while self.control.pending_acks() > 0 {
                        if let Err(err) = self.control.send_ack(&self.run_ctx).await {
                            if !self.run_ctx.is_done() {
                                self.fail_control(wrap_error("send openvpn control ACK", err));
                            }
                            return;
                        }
                    }
                }
                () = self.run_ctx.done() => return,
            }
        }
    }

    pub async fn handshake(self: &Arc<Self>, ctx: &CancellationToken) -> anyhow::Result<PushReply> {
        let caller_ctx = CancelContext::from_token(ctx.clone());
        self.control.send_reset(&caller_ctx).await.map_err(|err| wrap_error("send hard reset", err))?;
        self.wait_server_reset(&caller_ctx).await?;
        let handshake_ctx = caller_ctx.with_cancel_cause();
        let mut interrupt: Option<InterruptGuard> = None;
        let mut retransmit = if self.config.proto == PROTO_UDP {
            Some(self.retransmit_control(&handshake_ctx, Some(handshake_ctx.clone())))
        } else {
            None
        };
        let outcome = async {
            interrupt = Some(
                self.start_tls_epoch(&handshake_ctx)
                    .await
                    .map_err(|err| operation_context_error(&handshake_ctx, err))?,
            );
            let push = self
                .do_key_exchange(&handshake_ctx)
                .await
                .map_err(|err| operation_context_error(&handshake_ctx, err))?;
            if let Some(stop) = retransmit.as_mut() {
                stop.stop();
            }
            retransmit = None;
            if let Some(guard) = interrupt.as_mut() {
                guard.interrupt().await;
            }
            interrupt = None;
            self.control_operation_error(&handshake_ctx)?;
            let _ = self.control_conn.set_deadline(None);
            let client = Arc::clone(self);
            tokio::spawn(async move { client.watch_control().await });
            Ok(push)
        }
        .await;
        if let Some(stop) = retransmit.as_mut() {
            stop.stop();
        }
        if let Some(guard) = interrupt.as_mut() {
            guard.interrupt().await;
        }
        handshake_ctx.cancel(None);
        outcome
    }

    fn tls_config(&self) -> anyhow::Result<Arc<rustls::ClientConfig>> {
        tls_config(&self.config)
    }

    async fn start_tls_epoch(&self, ctx: &CancelContext) -> anyhow::Result<InterruptGuard> {
        let tls_config = self.tls_config()?;
        if self.tls_conn.load_full().is_some() {
            // Drop the old epoch without writing close_notify, which would go out on the new
            // control epoch.
            self.tls_conn.store(None);
        }
        self.control_conn.reset();
        {
            let mut state = self.state.lock();
            state.control_established_at = None;
            state.leftover_tls = Vec::new();
        }
        let mut interrupt = interrupt_control_conn_on_done(ctx, self.control_conn.clone());
        let conn = match TlsConn::connect(self.control_conn.clone(), tls_config).await {
            Ok(conn) => conn,
            Err(err) => {
                interrupt.interrupt().await;
                return Err(wrap_error("openvpn tls handshake", err.into()));
            }
        };
        self.tls_conn.store(Some(Arc::new(conn)));
        // Control packets that arrived on the new epoch while the handshake was reading must stay
        // reachable through the active TLS session.
        self.consume_queued_control();
        Ok(interrupt)
    }

    fn consume_queued_control(&self) {
        for pkt in self.control.read_all() {
            if pkt.opcode != super::packet::P_CONTROL_V1 || pkt.payload.is_empty() {
                continue;
            }
            self.control_conn.unsafe_feed(&pkt.payload);
        }
    }

    async fn do_key_exchange(self: &Arc<Self>, ctx: &CancelContext) -> anyhow::Result<PushReply> {
        let primary_cipher = self
            .config
            .data_ciphers
            .first()
            .map_or_else(|| self.config.cipher.clone(), |cipher| normalize_cipher(cipher));
        let (auth_user, auth_pass) = {
            let state = self.state.lock();
            (state.auth_user.clone(), state.auth_pass.clone())
        };
        let client_record = new_client_key_method2_record(
            &install_script_options_string(
                &self.config.proto,
                &primary_cipher,
                &self.config.auth,
                &self.config.comp_lzo,
            ),
            &install_script_peer_info(
                &primary_cipher,
                &self.config.data_ciphers,
                &self.config.comp_lzo,
                &self.config.peer_info,
            ),
            &auth_user,
            &auth_pass,
        )?;
        let client_bytes = client_record.marshal_client()?;
        self.tls_write(&client_bytes).await.map_err(|err| wrap_error("write key method 2 client record", err))?;
        let server_record = self.read_server_key_method(ctx).await?;

        // Keys are derived at the maximum cipher key length and sliced once the push reply
        // settles the cipher.
        let mut sources = client_record.sources;
        sources.server = server_record.sources.server;
        let mut keys =
            derive_client_key_material(sources, self.control.local_session_id(), self.control.remote_session_id(), 32)
                .map_err(|err| wrap_error("derive data channel keys", err))?;
        self.state.lock().control_established_at = Some(Instant::now());

        if self.state.lock().push.is_some() {
            self.consume_rekey_push().await.map_err(|err| wrap_error("consume rekey push", err))?;
            let push = self.state.lock().push.clone().unwrap_or_default();
            let negotiated_cipher = self
                .config
                .negotiate_cipher(&push.data_ciphers, &push.cipher)
                .map_err(|err| wrap_error("negotiate data cipher", err))?;
            self.state.lock().negotiated_cipher.clone_from(&negotiated_cipher);
            let key_len = cipher_key_length(&negotiated_cipher);
            keys.send_cipher_key.truncate(key_len);
            keys.recv_cipher_key.truncate(key_len);
            let key_id = self.control.key_id();
            let new_data = DataChannel::new(&keys, &negotiated_cipher, &self.config.auth, push.peer_id, key_id)?;
            self.install_data_channel(Arc::new(new_data));
            self.mark_send();
            self.mark_receive();
            return Ok(push);
        }

        self.tls_write(format!("{PUSH_REQUEST}\x00").as_bytes())
            .await
            .map_err(|err| wrap_error("write push request", err))?;
        let reply = self.read_push_reply(ctx).await?;
        let push = merge_push_reply(self.state.lock().push.clone(), Some(reply)).unwrap_or_default();
        if push.prefixes.is_empty() {
            return Err(anyhow!("openvpn push reply missing ifconfig address"));
        }
        self.state.lock().push = Some(push.clone());

        let negotiated_cipher = self
            .config
            .negotiate_cipher(&push.data_ciphers, &push.cipher)
            .map_err(|err| wrap_error("negotiate data cipher", err))?;
        self.state.lock().negotiated_cipher.clone_from(&negotiated_cipher);

        let key_len = cipher_key_length(&negotiated_cipher);
        keys.send_cipher_key.truncate(key_len);
        keys.recv_cipher_key.truncate(key_len);

        let key_id = self.control.key_id();
        let new_data = DataChannel::new(&keys, &negotiated_cipher, &self.config.auth, push.peer_id, key_id)?;
        self.install_data_channel(Arc::new(new_data));
        self.capture_auth_token(&push);
        self.mark_send();
        self.mark_receive();
        Ok(push)
    }

    async fn tls_write(&self, data: &[u8]) -> anyhow::Result<()> {
        let conn = self.tls_conn.load_full().ok_or_else(|| anyhow!("openvpn tls connection is not established"))?;
        conn.write_all(data).await?;
        Ok(())
    }

    async fn consume_rekey_push(&self) -> anyhow::Result<()> {
        let conn = self.tls_conn.load_full();
        let conn: Option<&dyn PushReadConn> = match &conn {
            Some(conn) => Some(&**conn),
            None => None,
        };
        self.consume_rekey_push_from(conn, &ReadTokenPushReply).await
    }

    async fn consume_rekey_push_from(
        &self,
        conn: Option<&dyn PushReadConn>,
        read_final: &dyn TokenPushReader,
    ) -> anyhow::Result<()> {
        let outcome = self.consume_rekey_push_inner(conn, read_final).await;
        let _ = self.control_conn.set_deadline(None);
        outcome
    }

    // cancel-safe: every shared field it touches is read or written under a short-lived lock, and the
    // timeouts only bound the reads they wrap.
    async fn consume_rekey_push_inner(
        &self,
        conn: Option<&dyn PushReadConn>,
        read_final: &dyn TokenPushReader,
    ) -> anyhow::Result<()> {
        let base =
            self.state.lock().push.clone().ok_or_else(|| anyhow!("openvpn rekey push without a cached push reply"))?;
        let rekey = new_push_reply(String::new(), base.peer_id, false);
        let mut push = merge_push_reply(Some(base), Some(rekey)).unwrap_or_default();
        let mut complete = false;
        let mut attempted_final_read = false;

        // Terminal control messages have priority over coalesced push data.
        {
            let state = self.state.lock();
            control_message_error(&state.leftover_tls)?;
        }

        let (reply, ok) = {
            let mut state = self.state.lock();
            let (reply, rest, ok) = take_push_reply(&state.leftover_tls);
            state.leftover_tls = rest;
            drop(state);
            (reply, ok)
        };
        if let Some(reply) = reply {
            let pending = self.state.lock().push_pending.take();
            let mut merged = merge_push_reply(pending, Some(reply)).unwrap_or_default();
            self.apply_auth_pending_timeout(&mut merged);
            if merged.push_continuation == 2 {
                self.state.lock().push_continuation_pending = true;
            }
            self.state.lock().push_pending = Some(merged);
        }
        if ok {
            complete = true;
            self.state.lock().push_continuation_pending = false;
        }
        {
            let state = self.state.lock();
            control_message_error(&state.leftover_tls)?;
        }

        if !complete && conn.is_some() {
            attempted_final_read = true;
            let continuation_limit = self.rekey_wait_deadline(Instant::now());
            let deadline = if self.state.lock().push_continuation_pending { Some(continuation_limit) } else { None };
            let leftover = self.state.lock().leftover_tls.clone();
            let established = self.state.lock().control_established_at;
            let extended = [deadline, established, Some(continuation_limit)];
            let (more, new_rest) = read_final.read_final(read_conn(conn)?, &leftover, &extended).await?;
            self.state.lock().leftover_tls = new_rest;
            if let Some(more) = more {
                let pending = self.state.lock().push_pending.take();
                let mut merged = merge_push_reply(pending, Some(more)).unwrap_or_default();
                self.apply_auth_pending_timeout(&mut merged);
                complete = merged.has_push_reply && merged.push_continuation != 2;
                if merged.has_push_reply {
                    self.state.lock().push_continuation_pending = merged.push_continuation == 2;
                }
                self.state.lock().push_pending = Some(merged);
            }
        }

        if attempted_final_read && self.state.lock().push_continuation_pending {
            return Err(anyhow!("openvpn continued push reply incomplete"));
        }
        {
            let mut state = self.state.lock();
            // A standalone AUTH_PENDING is metadata, not the first half of a push, so an
            // unfinished accumulator is discarded while the cached push is kept.
            if !complete && state.push_pending.as_ref().is_some_and(|pending| !pending.has_push_reply) {
                state.push_pending = None;
            }
        }
        if complete {
            let pending = self.state.lock().push_pending.take();
            if pending.is_some() {
                push = merge_push_reply(Some(push), pending).unwrap_or_default();
            }
        }
        self.state.lock().push = Some(push.clone());
        self.capture_auth_token(&push);
        Ok(())
    }

    async fn consume_parked_rekey_push(&self) -> anyhow::Result<()> {
        self.consume_queued_control();
        if self.state.lock().push.is_some() {
            return self.consume_rekey_push().await;
        }
        let _ = self.control_conn.set_deadline(None);
        Ok(())
    }

    fn apply_auth_pending_timeout(&self, reply: &mut PushReply) {
        if !push_has_auth_pending(Some(reply)) {
            return;
        }
        let established = self.state.lock().control_established_at;
        anchor_auth_pending_deadline(reply, established);
        let deadline = reply.auth_pending_until;
        let key_id = self.control.key_id();
        {
            let mut state = self.data.write();
            // AUTH_PENDING replaces the timeout of this authentication session, shorter deadlines
            // included.
            if state.data.as_ref().is_some_and(|data| data.key_id == key_id) {
                state.deferred_until = deadline;
            } else {
                state.pending_deferred_key_id = key_id;
                state.pending_deferred_until = deadline;
                state.pending_deferred_set = true;
            }
        }
        let _ = self.control_conn.set_deadline(deadline);
    }

    fn auth_pending_deadline(&self) -> Option<Instant> {
        let key_id = self.control.key_id();
        let state = self.data.read();
        let deferred = state.deferred_until;
        let data_matches = state.data.as_ref().is_some_and(|data| data.key_id == key_id);
        let pending = state.pending_deferred_until;
        let pending_matches = state.pending_deferred_set && state.pending_deferred_key_id == key_id;
        drop(state);
        if pending_matches {
            return pending;
        }
        if data_matches && deferred.is_some() {
            return deferred;
        }
        None
    }

    fn transition_window(&self) -> Duration {
        if self.config.transition_window_set || self.config.transition_window > 0 {
            duration_from_nanos(self.config.transition_window)
        } else {
            TRANSITION_WINDOW
        }
    }

    fn retiring_window_deadline(&self, reset: Option<&ControlPacket>) -> Instant {
        let accepted_at = reset.and_then(|reset| reset.received_at).unwrap_or_else(Instant::now);
        accepted_at + self.transition_window()
    }

    fn stage_retiring_window(&self, deadline: Option<Instant>) {
        let Some(deadline) = deadline else {
            return;
        };
        let mut state = self.data.write();
        state.pending_retiring_expiry = Some(deadline);
        state.pending_outbound_start = Some(retiring_outbound_start(deadline, self.transition_window()));
    }

    fn signal_data_changed_locked(state: &DataState) {
        state.data_changed.send_modify(|version| *version = version.wrapping_add(1));
    }

    /// The outbound key deliberately stays on the previous epoch until the peer proves it has
    /// activated the new one, mirroring `OpenVPN`'s deferred auth key selection.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the write guard is held for every field swap and the change signal, so no earlier drop exists"
    )]
    fn install_data_channel(&self, new_data: Arc<DataChannel>) {
        let mut state = self.data.write();
        let new_key_id = new_data.key_id;
        let old = state.data.take();
        state.retiring.clone_from(&old);
        state.data = Some(Arc::clone(&new_data));
        state.outbound_key = Some(match &old {
            Some(old) => Arc::clone(old),
            None => Arc::clone(&new_data),
        });
        state.outbound_start = Some(Instant::now());
        if old.is_some()
            && let Some(pending) = state.pending_outbound_start.take()
        {
            state.outbound_start = Some(pending);
        }
        state.pending_outbound_start = None;
        state.deferred_until = None;
        if state.pending_deferred_set && state.pending_deferred_key_id == new_key_id {
            state.deferred_until = state.pending_deferred_until;
        }
        state.pending_deferred_until = None;
        state.pending_deferred_key_id = 0;
        state.pending_deferred_set = false;
        if let Some(old) = &old
            && old.key_id != new_key_id
        {
            state.data_by_key.insert(old.key_id, Arc::clone(old));
        }
        state.data_by_key.insert(new_key_id, new_data);
        if let Some(_old) = &old {
            match state.pending_retiring_expiry.take() {
                Some(pending) => state.retiring_expiry = Some(pending),
                None => state.retiring_expiry = Some(Instant::now() + self.transition_window()),
            }
        } else {
            state.retiring_expiry = None;
        }
        state.pending_retiring_expiry = None;
        let old_key_id = old.as_ref().map(|old| old.key_id);
        state.data_by_key.retain(|id, _| *id == new_key_id || Some(*id) == old_key_id);
        Self::signal_data_changed_locked(&state);
    }

    fn capture_auth_token(&self, push: &PushReply) {
        let Some((user, pass)) = push.auth_token() else {
            return;
        };
        let mut state = self.state.lock();
        if !user.is_empty() {
            state.auth_user = user;
        }
        state.auth_pass = pass;
    }

    pub async fn write_ip_packet(&self, ctx: &CancellationToken, packet: &[u8]) -> anyhow::Result<()> {
        self.write_data_packet(ctx, packet, true).await
    }

    pub async fn write_ping(&self, ctx: &CancellationToken) -> anyhow::Result<()> {
        self.write_data_packet(ctx, &data::OPEN_VPN_PING_PACKET, false).await
    }

    /// the pause select, lifted out of `write_data_packet` so no guard is held across its await.
    // cancel-safe: it holds no guard across the select, which is why it is lifted out of the write path.
    async fn wait_epoch_change(
        &self,
        ctx: &CancellationToken,
        changed: &mut watch::Receiver<u64>,
    ) -> anyhow::Result<()> {
        tokio::select! {
            _ = changed.changed() => Ok(()),
            () = ctx.cancelled() => Err(ContextError::Canceled.into()),
            () = self.run_ctx.done() => Err(err_net_closed().into()),
        }
    }

    // cancel-safe: the semaphore permit is taken only by the arm that resolves, and a dropped write
    // releases it with the future.
    async fn write_data_packet(&self, ctx: &CancellationToken, packet: &[u8], compress: bool) -> anyhow::Result<()> {
        let data_ctx = CancelContext::from_token(ctx.clone());
        let _permit = tokio::select! {
            permit = self.write_sem.acquire() => permit.map_err(|_| anyhow!("openvpn write semaphore is closed"))?,
            () = ctx.cancelled() => return Err(ContextError::Canceled.into()),
        };
        let compressed;
        let packet: &[u8] = if compress && self.config.comp_lzo == COMP_LZO_YES {
            compressed = lzo1x_compress_safe(packet)?;
            &compressed
        } else {
            packet
        };

        loop {
            // Select under the state lock, upgrading only when promotion is due.
            let selection = {
                let state = self.data.read();
                let Some(data) = state.data.clone() else {
                    return Err(anyhow!("openvpn data channel is not ready"));
                };
                if state.pending_retiring_expiry.is_some_and(|deadline| Instant::now() > deadline) {
                    EpochSelection::Pause(state.data_changed.subscribe())
                } else {
                    let outbound = state.outbound_key.clone().unwrap_or_else(|| Arc::clone(&data));
                    let need_promote = !Arc::ptr_eq(&outbound, &data)
                        && (data.peer_active() || selection_expired(&state) || retiring_expired(&state));
                    drop(state);
                    EpochSelection::Write { outbound, need_promote }
                }
            };
            let (outbound, need_promote) = match selection {
                EpochSelection::Pause(mut changed) => {
                    // Fail closed without tearing down the tunnel: ordinary data writes pause until
                    // install_data_channel publishes the new usable epoch.
                    self.wait_epoch_change(ctx, &mut changed).await?;
                    continue;
                }
                EpochSelection::Write { outbound, need_promote } => (outbound, need_promote),
            };
            if need_promote {
                let mut state = self.data.write();
                let current = state.data.clone().ok_or_else(|| anyhow!("openvpn data channel is not ready"))?;
                if !state.outbound_key.as_ref().is_some_and(|key| Arc::ptr_eq(key, &current))
                    && state.outbound_key.is_some()
                    && (current.peer_active() || selection_expired(&state) || retiring_expired(&state))
                {
                    state.outbound_key = Some(current);
                    state.outbound_start = Some(Instant::now());
                }
                drop(state);
                continue;
            }

            // Revalidate the selection, then keep the lock through encryption so
            // install_data_channel cannot retire this epoch while crypto is in flight.
            let encryption = {
                let state = self.data.read();
                let encryption = if state.pending_retiring_expiry.is_some_and(|deadline| Instant::now() > deadline) {
                    EpochEncryption::Pause(state.data_changed.subscribe())
                } else {
                    let data_now = state.data.as_ref().ok_or_else(|| anyhow!("openvpn data channel is not ready"))?;
                    let valid =
                        state.data_by_key.get(&outbound.key_id).is_some_and(|entry| Arc::ptr_eq(entry, &outbound))
                            && (Arc::ptr_eq(&outbound, data_now)
                                || opt_ptr_eq(Some(&outbound), state.retiring.as_ref())
                                || opt_ptr_eq(Some(&outbound), state.outbound_key.as_ref()));
                    #[expect(
                        clippy::if_same_then_else,
                        reason = "both arms reselect the epoch, mirroring the two separate continue checks in writeDataPacket"
                    )]
                    if !valid {
                        EpochEncryption::Reselect
                    } else if !Arc::ptr_eq(&outbound, data_now)
                        && (data_now.peer_active() || selection_expired(&state) || retiring_expired(&state))
                    {
                        EpochEncryption::Reselect
                    } else {
                        EpochEncryption::Packet(outbound.encrypt(packet)?)
                    }
                };
                drop(state);
                encryption
            };
            let encrypted = match encryption {
                EpochEncryption::Reselect => continue,
                EpochEncryption::Pause(mut changed) => {
                    self.wait_epoch_change(ctx, &mut changed).await?;
                    continue;
                }
                EpochEncryption::Packet(encrypted) => encrypted,
            };
            // The packet is an in-flight datagram now: release state before transport I/O so a
            // blocked socket cannot stall a concurrent rekey install.
            match self.mux.write_data_packet(&data_ctx, &encrypted).await {
                Ok(()) => {
                    self.mark_send();
                    return Ok(());
                }
                Err(err) => {
                    if is_packet_dropped(&err) {
                        return Ok(());
                    }
                    return Err(err);
                }
            }
        }
    }

    pub fn last_rekey_error(&self) -> Option<anyhow::Error> {
        self.rekey_error.load_full().map(|cause| anyhow::Error::new((*cause).clone()))
    }

    pub async fn read_ip_packet(&self, ctx: &CancellationToken) -> anyhow::Result<Vec<u8>> {
        let data_ctx = CancelContext::from_token(ctx.clone());
        loop {
            let packet = match self.mux.read_data_packet(&data_ctx).await {
                Ok(packet) => packet,
                Err(err) => {
                    // Only surface the rekey failure while the transport is being torn down.
                    if is_err_net_closed(&err)
                        && let Some(rekey_err) = self.last_rekey_error()
                    {
                        return Err(anyhow!("{err}: {rekey_err}"));
                    }
                    return Err(err);
                }
            };
            let Ok(plain) = self.decrypt_data_packet(&packet) else {
                continue;
            };
            self.mark_receive();
            if data::is_ping_packet(&plain) {
                continue;
            }
            if self.config.comp_lzo == COMP_LZO_YES && !plain.is_empty() {
                return lzo1x_decompress_safe(&plain);
            }
            return Ok(plain);
        }
    }

    fn decrypt_data_packet(&self, packet: &[u8]) -> anyhow::Result<Vec<u8>> {
        let Some(&first) = packet.first() else {
            return Err(anyhow!("empty openvpn data packet"));
        };
        let (_, key_id) = parse_opcode_key_id(first);
        let state = self.data.read();
        if state.pending_retiring_expiry.is_some_and(|deadline| Instant::now() > deadline) {
            return Err(anyhow!("openvpn data packet after retiring deadline while rekey is in progress"));
        }
        // The retiring epoch is rejected once the transition window elapsed even though it still
        // has a data_by_key entry.
        if state.retiring.as_ref().is_some_and(|retiring| retiring.key_id == key_id)
            && state.retiring_expiry.is_some_and(|deadline| Instant::now() > deadline)
        {
            return Err(anyhow!("openvpn data packet from expired retiring epoch"));
        }
        // Route strictly by key ID: the CBC HMAC excludes the opcode/key-ID header, so decrypting
        // with the wrong key would still authenticate.
        let Some(entry) = state.data_by_key.get(&key_id).cloned() else {
            return Err(anyhow!("openvpn data packet with unknown key id"));
        };
        let is_newest = state.data.as_ref().is_some_and(|data| Arc::ptr_eq(data, &entry));
        let plain = entry.decrypt(packet);
        drop(state);
        let plain = plain?;
        if is_newest {
            entry.mark_peer_active();
        }
        Ok(plain)
    }

    pub fn since_send(&self) -> TimeDuration {
        elapsed_nanos() - self.last_send_nano.load(Ordering::SeqCst)
    }

    pub fn since_receive(&self) -> TimeDuration {
        elapsed_nanos() - self.last_receive_nano.load(Ordering::SeqCst)
    }

    fn mark_send(&self) {
        self.last_send_nano.store(elapsed_nanos(), Ordering::SeqCst);
    }

    fn mark_receive(&self) {
        self.last_receive_nano.store(elapsed_nanos(), Ordering::SeqCst);
    }
}

/// The retiring window start: `deadline - window`, or the deadline itself when that would
/// underflow, which is the only comparison made against this bound.
fn retiring_outbound_start(deadline: Instant, window: Duration) -> Instant {
    deadline.checked_sub(window).unwrap_or(deadline)
}

fn opt_ptr_eq(a: Option<&Arc<DataChannel>>, b: Option<&Arc<DataChannel>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

fn selection_expired(state: &DataState) -> bool {
    state.outbound_start.is_none_or(|start| Instant::now() > start + AUTH_DEFERRED_EXPIRE)
}

fn retiring_expired(state: &DataState) -> bool {
    state.retiring.is_some()
        && opt_ptr_eq(state.outbound_key.as_ref(), state.retiring.as_ref())
        && state.retiring_expiry.is_some_and(|deadline| Instant::now() > deadline)
}

impl Client {
    async fn watch_control(self: &Arc<Self>) {
        loop {
            let packet = match self.control.wait_for_soft_reset(&self.run_ctx).await {
                Ok(packet) => packet,
                Err(err) => {
                    if self.run_ctx.is_done() {
                        return;
                    }
                    if super::control::is_parked_tls(&err) {
                        // A same-epoch payload was parked: consume it now so a deferred
                        // authentication failure surfaces instead of waiting for a soft reset that
                        // may never come.
                        if let Err(consume_err) = self.consume_parked_rekey_push().await {
                            if !self.run_ctx.is_done() {
                                self.fail_control(wrap_error("consume parked rekey push", consume_err));
                            }
                            return;
                        }
                        continue;
                    }
                    self.fail_control(wrap_error("wait for soft reset", err));
                    return;
                }
            };
            // The retiring key lifetime starts when the soft reset is accepted, before the token
            // probe may consume its timeout.
            let retiring_expiry = self.retiring_window_deadline(Some(&packet));
            self.stage_retiring_window(Some(retiring_expiry));
            self.consume_queued_control();
            if self.state.lock().push.is_some()
                && let Err(err) = self.consume_rekey_push().await
            {
                if !self.run_ctx.is_done() {
                    self.fail_control(wrap_error("consume queued rekey push", err));
                }
                return;
            }
            if let Err(err) = self.renegotiate(Some(&packet), Some(retiring_expiry)).await {
                if !self.run_ctx.is_done() {
                    // A soft reset already advanced the reliable control epoch, so rolling back is
                    // not safe: keep carrying data on the retiring key until the advertised
                    // deadlines, then fail closed.
                    self.fail_control(wrap_error("renegotiate", err));
                }
                return;
            }
        }
    }

    fn fail_control(&self, err: anyhow::Error) {
        self.rekey_error.compare_and_swap(&None::<Arc<Cause>>, Some(Arc::new(cause_from_error(err))));
        self.run_ctx.cancel(None);
        let _ = self.mux.close();
    }

    async fn renegotiate(
        self: &Arc<Self>,
        server_reset: Option<&ControlPacket>,
        retiring_expiry: Option<Instant>,
    ) -> anyhow::Result<()> {
        let reneg_ctx = self.run_ctx.with_cancel_cause();
        let mut interrupt: Option<InterruptGuard> = None;
        let mut retransmit: Option<RetransmitStop> = None;
        let _ = self.control_conn.set_deadline(Some(Instant::now() + self.rekey_timeout()));

        if let Some(retiring_expiry) = retiring_expiry {
            let mut state = self.data.write();
            state.pending_retiring_expiry = Some(retiring_expiry);
            state.pending_outbound_start = Some(retiring_outbound_start(retiring_expiry, self.transition_window()));
        }

        let key_id = if let Some(reset) = server_reset {
            reset.key_id & KEY_ID_MASK
        } else {
            super::control::next_key_id(self.control.key_id())
        };
        // Adopt before sending so the ACK lands on the new epoch; adopt_key_id clears the ACKs.
        self.control.adopt_key_id(key_id);
        if let Some(reset) = server_reset {
            self.control.mark_received(reset.message_id);
            self.control.queue_ack(reset.message_id);
        }

        let outcome = async {
            self.control.send_soft_reset(&reneg_ctx).await.map_err(|err| wrap_error("send soft reset", err))?;
            if self.config.proto == PROTO_UDP {
                retransmit = Some(self.retransmit_control(&reneg_ctx, Some(reneg_ctx.clone())));
            }
            interrupt = Some(
                self.start_tls_epoch(&reneg_ctx)
                    .await
                    .map_err(|err| operation_context_error(&reneg_ctx, wrap_error("tls epoch handshake", err)))?,
            );
            self.do_key_exchange(&reneg_ctx)
                .await
                .map_err(|err| operation_context_error(&reneg_ctx, wrap_error("rekey exchange", err)))?;
            if let Some(stop) = retransmit.as_mut() {
                stop.stop();
            }
            retransmit = None;
            if let Some(guard) = interrupt.as_mut() {
                guard.interrupt().await;
            }
            interrupt = None;
            self.control_operation_error(&reneg_ctx)
        }
        .await;
        if let Some(stop) = retransmit.as_mut() {
            stop.stop();
        }
        if let Some(guard) = interrupt.as_mut() {
            guard.interrupt().await;
        }
        let _ = self.control_conn.set_deadline(None);
        reneg_ctx.cancel(None);
        outcome
    }

    fn control_operation_error(&self, ctx: &CancelContext) -> anyhow::Result<()> {
        if let Some(cause) = ctx.cause() {
            return Err(anyhow::Error::new(cause));
        }
        if let Some(err) = self.mux.current_error() {
            return Err(wrap_error("openvpn transport terminated", err));
        }
        Ok(())
    }

    fn retransmit_control(self: &Arc<Self>, ctx: &CancelContext, fail: Option<CancelContext>) -> RetransmitStop {
        let loop_ctx = ctx.with_cancel_cause();
        let stop_ctx = loop_ctx.clone();
        let client = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval_at(Instant::now() + CONTROL_RETRANSMIT_DELAY, CONTROL_RETRANSMIT_DELAY);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(err) = client.control.retransmit_pending(&loop_ctx).await {
                            if loop_ctx.is_done() {
                                if loop_ctx
                                    .cause()
                                    .is_some_and(|cause| cause.is::<ErrControlRetransmitStopped>())
                                    && let Some(transport_err) = client.mux.current_error()
                                        && let Some(fail) = &fail {
                                            fail.cancel(Some(cause_from_error(wrap_error(
                                                "retransmit openvpn control packet",
                                                transport_err,
                                            ))));
                                        }
                                return;
                            }
                            if let Some(fail) = &fail {
                                fail.cancel(Some(cause_from_error(
                                    wrap_error("retransmit openvpn control packet", err),
                                )));
                            }
                            return;
                        }
                    }
                    () = loop_ctx.done() => return,
                }
            }
        });
        RetransmitStop::new(move || stop_ctx.cancel(Some(Cause::from_error(ErrControlRetransmitStopped))))
    }

    fn rekey_timeout(&self) -> Duration {
        let nanos = self.rekey_handshake_timeout.load(Ordering::Relaxed);
        if nanos != 0 { Duration::from_nanos(nanos) } else { RENEGOTIATE_TIMEOUT }
    }

    #[cfg(test)]
    pub(crate) fn set_rekey_handshake_timeout_for_test(&self, d: Duration) {
        self.rekey_handshake_timeout.store(d.as_nanos() as u64, Ordering::Relaxed);
    }

    fn rekey_wait_deadline(&self, now: Instant) -> Instant {
        let mut deadline = now + self.rekey_timeout();
        let retiring_expiry = self.data.read().pending_retiring_expiry;
        if let Some(retiring_expiry) = retiring_expiry
            && retiring_expiry > deadline
        {
            deadline = retiring_expiry;
        }
        deadline
    }

    #[expect(clippy::unused_async, reason = "callers await every client lifecycle method, so close stays async")]
    pub async fn close(&self) -> anyhow::Result<()> {
        self.run_ctx.cancel(None);
        self.mux.close()
    }

    async fn wait_server_reset(&self, ctx: &CancelContext) -> anyhow::Result<()> {
        let mut retransmits = 0u32;
        loop {
            let read_ctx = if self.config.proto == PROTO_UDP {
                ctx.with_deadline(Instant::now() + CONTROL_RETRANSMIT_DELAY)
            } else {
                ctx.clone()
            };
            let result = self.control.read(&read_ctx).await;
            if self.config.proto == PROTO_UDP {
                read_ctx.cancel(None);
            }
            let packet = match result {
                Ok(packet) => packet,
                Err(err) => {
                    if self.config.proto == PROTO_UDP && is_context_deadline_exceeded(&err) && !ctx.is_done() {
                        self.control
                            .retransmit_pending(ctx)
                            .await
                            .map_err(|err| wrap_error("retransmit hard reset", err))?;
                        retransmits += 1;
                        continue;
                    }
                    return Err(anyhow!("read hard reset response after {retransmits} retransmits: {err}"));
                }
            };
            match packet.opcode {
                super::packet::P_CONTROL_HARD_RESET_SERVER_V2 => return Ok(()),
                super::packet::P_CONTROL_HARD_RESET_SERVER_V1 => {
                    return Err(anyhow!("openvpn server replied with unsupported key method 1 reset"));
                }
                _ => {}
            }
        }
    }

    async fn read_server_key_method(&self, ctx: &CancelContext) -> anyhow::Result<KeyMethod2Record> {
        let conn = self.tls_conn.load_full();
        let conn: Option<&dyn PushReadConn> = match &conn {
            Some(conn) => Some(&**conn),
            None => None,
        };
        self.read_server_key_method_from(ctx, conn).await
    }

    async fn read_server_key_method_from(
        &self,
        ctx: &CancelContext,
        conn: Option<&dyn PushReadConn>,
    ) -> anyhow::Result<KeyMethod2Record> {
        let mut buf = {
            let mut state = self.state.lock();
            std::mem::take(&mut state.leftover_tls)
        };
        if buf.len() > MAX_TLS_CONTROL_BUFFER {
            return Err(anyhow!("openvpn TLS control buffer exceeds {MAX_TLS_CONTROL_BUFFER} bytes"));
        }
        let mut tmp = [0u8; 4096];
        let mut read_err: Option<io::Error> = None;
        loop {
            // A record counts as complete only with all four strings present, so a fragment split
            // across TLS reads cannot be accepted early.
            if record_complete(&buf).0 {
                let (record, consumed) = parse_server_key_method2_record_consumed(&buf)?;
                self.state.lock().leftover_tls = buf.get(consumed..).unwrap_or_default().to_vec();
                return Ok(record);
            }
            // A shortened 2.6 record may end right after the options when the following
            // PUSH_REPLY/AUTH_FAILED is already visible; only truncation means "read more".
            match parse_server_key_method2_record_consumed(&buf) {
                Ok((record, consumed)) => {
                    self.state.lock().leftover_tls = buf.get(consumed..).unwrap_or_default().to_vec();
                    return Ok(record);
                }
                Err(parse_err) => {
                    if !is_key_method_packet_too_short(&parse_err) && !is_io_string_eof(&parse_err) {
                        return Err(parse_err);
                    }
                }
            }
            if let Some(err) = read_err.take() {
                return Err(wrap_error("read key method 2 server record", anyhow::Error::new(err)));
            }
            if let Some(err) = ctx.err() {
                return Err(err);
            }
            let conn = read_conn(conn)?;
            let (n, err) = read_once(conn, &mut tmp).await;
            if n > 0 {
                buf = append_tls_control(&buf, tmp.get(..n).unwrap_or_default())?;
            }
            read_err = err;
        }
    }

    async fn read_push_reply(&self, ctx: &CancelContext) -> anyhow::Result<PushReply> {
        let conn = self.tls_conn.load_full();
        let conn: Option<&dyn PushReadConn> = match &conn {
            Some(conn) => Some(&**conn),
            None => None,
        };
        self.read_push_reply_from(ctx, conn).await
    }

    async fn read_push_reply_from(
        &self,
        ctx: &CancelContext,
        conn: Option<&dyn PushReadConn>,
    ) -> anyhow::Result<PushReply> {
        let mut buf = {
            let mut state = self.state.lock();
            std::mem::take(&mut state.leftover_tls)
        };
        if buf.len() > MAX_TLS_CONTROL_BUFFER {
            return Err(anyhow!("openvpn TLS control buffer exceeds {MAX_TLS_CONTROL_BUFFER} bytes"));
        }
        let mut tmp = [0u8; 4096];
        let mut read_err: Option<io::Error> = None;
        let mut continuation_deadline: Option<Instant> = None;
        loop {
            control_message_error(&buf)?;
            let (reply, rest, ok) = take_push_reply(&buf);
            if ok {
                self.state.lock().leftover_tls = rest;
                let pending = self.state.lock().push_pending.take();
                let mut reply = match pending {
                    Some(pending) => merge_push_reply(Some(pending), reply).unwrap_or_default(),
                    None => reply.unwrap_or_default(),
                };
                self.apply_auth_pending_timeout(&mut reply);
                return Ok(reply);
            }
            if let Some(reply) = reply {
                // Intermediate continuation segments and AUTH_PENDING accumulate until the final
                // PUSH_REPLY segment arrives.
                buf = rest;
                let pending = self.state.lock().push_pending.take();
                let mut merged = merge_push_reply(pending, Some(reply)).unwrap_or_default();
                self.apply_auth_pending_timeout(&mut merged);
                if merged.push_continuation == 2 && continuation_deadline.is_none() {
                    continuation_deadline = Some(self.rekey_wait_deadline(Instant::now()));
                }
                self.state.lock().push_pending = Some(merged);
            }
            if let Some(err) = read_err.take() {
                return Err(wrap_error("read push reply", anyhow::Error::new(err)));
            }
            let mut deadline = self.auth_pending_deadline();
            if let Some(continuation) = continuation_deadline
                && deadline.is_none_or(|deadline| continuation < deadline)
            {
                deadline = Some(continuation);
            }
            if let Some(deadline) = deadline
                && let Some(conn) = conn
            {
                let _ = conn.set_deadline(Some(deadline));
            }
            if let Some(err) = ctx.err() {
                return Err(err);
            }
            let conn = read_conn(conn)?;
            let (n, err) = read_once(conn, &mut tmp).await;
            if n > 0 {
                buf = append_tls_control(&buf, tmp.get(..n).unwrap_or_default())?;
            }
            read_err = err;
        }
    }
}

fn read_conn(conn: Option<&dyn PushReadConn>) -> anyhow::Result<&dyn PushReadConn> {
    conn.ok_or_else(|| anyhow!("openvpn tls connection is not established"))
}

/// A reader may report bytes and a terminal error together; `Ok(0)` is that EOF.
async fn read_once(conn: &dyn PushReadConn, buf: &mut [u8]) -> (usize, Option<io::Error>) {
    match conn.read(buf).await {
        Ok(0) => (0, Some(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"))),
        Ok(n) => (n, None),
        Err(err) => (0, Some(err)),
    }
}

fn append_tls_control(buf: &[u8], data: &[u8]) -> anyhow::Result<Vec<u8>> {
    if data.len() > MAX_TLS_CONTROL_BUFFER - buf.len() {
        return Err(anyhow!("openvpn TLS control buffer exceeds {MAX_TLS_CONTROL_BUFFER} bytes"));
    }
    let mut out = Vec::with_capacity(buf.len() + data.len());
    out.extend_from_slice(buf);
    out.extend_from_slice(data);
    Ok(out)
}

fn interrupt_control_conn_on_done(ctx: &CancelContext, conn: SharedControlConn) -> InterruptGuard {
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let stop = murmur_common::contextutils::after_func(ctx.token(), move || {
        let _ = conn.close();
        let _ = done_tx.send(());
    });
    InterruptGuard { stop: Some(Box::new(stop)), done: Some(done_rx) }
}

pub(crate) struct InterruptGuard {
    stop: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    done: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl InterruptGuard {
    /// Mirrors the stop function: it also waits for a callback that already started, which makes
    /// this the boundary after which cancellation can no longer close a later epoch.
    pub(crate) async fn interrupt(&mut self) {
        if let Some(stop) = self.stop.take()
            && !stop()
            && let Some(done) = self.done.take()
        {
            let _ = done.await;
        }
    }
}

pub(crate) struct RetransmitStop {
    cancel: Option<Box<dyn FnOnce() + Send>>,
}

impl RetransmitStop {
    fn new<F: FnOnce() + Send + 'static>(cancel: F) -> Self {
        Self { cancel: Some(Box::new(cancel)) }
    }

    pub(crate) fn stop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel();
        }
    }
}

impl Drop for RetransmitStop {
    fn drop(&mut self) {
        self.stop();
    }
}

#[async_trait::async_trait]
pub(crate) trait PushReadConn: Send + Sync {
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
}

#[async_trait::async_trait]
pub(crate) trait TokenPushReader: Send + Sync {
    async fn read_final(
        &self,
        conn: &dyn PushReadConn,
        leftover: &[u8],
        extended: &[Option<Instant>],
    ) -> anyhow::Result<(Option<PushReply>, Vec<u8>)>;
}

pub(crate) struct ReadTokenPushReply;

#[async_trait::async_trait]
impl TokenPushReader for ReadTokenPushReply {
    async fn read_final(
        &self,
        conn: &dyn PushReadConn,
        leftover: &[u8],
        extended: &[Option<Instant>],
    ) -> anyhow::Result<(Option<PushReply>, Vec<u8>)> {
        read_token_push_reply(conn, leftover, extended).await
    }
}

pub(crate) async fn read_token_push_reply(
    conn: &dyn PushReadConn,
    leftover: &[u8],
    extended: &[Option<Instant>],
) -> anyhow::Result<(Option<PushReply>, Vec<u8>)> {
    let mut buf = leftover.to_vec();
    if buf.len() > MAX_TLS_CONTROL_BUFFER {
        return Err(anyhow!("openvpn TLS control buffer exceeds {MAX_TLS_CONTROL_BUFFER} bytes"));
    }
    let mut tmp = [0u8; 4096];
    let mut acc: Option<PushReply> = None;
    let mut wait_until = extended.first().copied().flatten();
    let mut continuation_until = extended.first().copied().flatten();
    let established_at = extended.get(1).copied().flatten();
    let continuation_limit = extended.get(2).copied().flatten();
    let mut auth_pending_until: Option<Instant> = None;

    // The buffered bytes are parsed first: the reply may be complete already.
    control_message_error(&buf)?;
    let (reply, rest, ok) = take_push_reply(&buf);
    if ok {
        return Ok((merge_push_reply(acc, reply), rest));
    }
    if let Some(reply) = reply {
        let mut merged = merge_push_reply(acc, Some(reply)).unwrap_or_default();
        promote_token_wait_policy(
            conn,
            &mut merged,
            established_at,
            &mut wait_until,
            &mut continuation_until,
            &mut auth_pending_until,
            continuation_limit,
        );
        acc = Some(merged);
        buf = rest;
    }
    control_message_error(&buf)?;

    let outcome = probe_token_push(
        conn,
        buf,
        &mut tmp,
        acc,
        wait_until,
        continuation_until,
        auth_pending_until,
        established_at,
        continuation_limit,
    )
    .await;
    let _ = conn.set_read_deadline(None);
    outcome
}

fn promote_token_wait_policy(
    conn: &dyn PushReadConn,
    reply: &mut PushReply,
    established_at: Option<Instant>,
    wait_until: &mut Option<Instant>,
    continuation_until: &mut Option<Instant>,
    auth_pending_until: &mut Option<Instant>,
    continuation_limit: Option<Instant>,
) {
    let now = Instant::now();
    if push_has_auth_pending(Some(reply)) {
        anchor_auth_pending_deadline(reply, established_at);
        let deadline = reply.auth_pending_until;
        *auth_pending_until = deadline;
        if continuation_until.is_some() {
            *wait_until = *continuation_until;
            if auth_pending_until.is_some_and(|pending| wait_until.is_some_and(|wait| pending < wait)) {
                *wait_until = *auth_pending_until;
            }
        }
        let _ = conn.set_deadline(deadline);
    }
    if reply.push_continuation == 2 && continuation_until.is_none() {
        *continuation_until = continuation_limit;
        if continuation_until.is_none() {
            *continuation_until = Some(now + RENEGOTIATE_TIMEOUT);
        }
        *wait_until = *continuation_until;
        if auth_pending_until.is_some_and(|pending| wait_until.is_some_and(|wait| pending < wait)) {
            *wait_until = *auth_pending_until;
        }
        let _ = conn.set_deadline(*wait_until);
    }
}

async fn probe_token_push(
    conn: &dyn PushReadConn,
    mut buf: Vec<u8>,
    tmp: &mut [u8],
    mut acc: Option<PushReply>,
    wait_until: Option<Instant>,
    continuation_until: Option<Instant>,
    auth_pending_until: Option<Instant>,
    established_at: Option<Instant>,
    continuation_limit: Option<Instant>,
) -> anyhow::Result<(Option<PushReply>, Vec<u8>)> {
    let mut wait_until = wait_until;
    let mut continuation_until = continuation_until;
    let mut auth_pending_until = auth_pending_until;
    let mut attempt = 0usize;
    loop {
        let mut read_deadline = Instant::now() + TOKEN_PUSH_READ_TIMEOUT;
        if let Some(wait) = wait_until
            && wait < read_deadline
        {
            read_deadline = wait;
        }
        let _ = conn.set_read_deadline(Some(read_deadline));
        let (n, err) = read_once(conn, tmp).await;
        if n > 0 {
            buf = append_tls_control(&buf, tmp.get(..n).unwrap_or_default())?;
        }
        control_message_error(&buf)?;
        let (reply, rest, ok) = take_push_reply(&buf);
        if ok {
            if let Some(reply) = reply {
                let mut merged = merge_push_reply(acc, Some(reply)).unwrap_or_default();
                promote_token_wait_policy(
                    conn,
                    &mut merged,
                    established_at,
                    &mut wait_until,
                    &mut continuation_until,
                    &mut auth_pending_until,
                    continuation_limit,
                );
                acc = Some(merged);
            }
            return Ok((acc, rest));
        }
        if let Some(reply) = reply {
            let mut merged = merge_push_reply(acc, Some(reply)).unwrap_or_default();
            promote_token_wait_policy(
                conn,
                &mut merged,
                established_at,
                &mut wait_until,
                &mut continuation_until,
                &mut auth_pending_until,
                continuation_limit,
            );
            acc = Some(merged);
            buf = rest;
        }
        if let Some(err) = err {
            let err: anyhow::Error = err.into();
            if is_timeout(&err) {
                if continuation_until.is_some() && wait_until.is_some_and(|wait| Instant::now() < wait) {
                    continue;
                }
                return Ok((acc, buf));
            }
            return Err(err);
        }
        // A token refresh, standalone AUTH_PENDING included, is a short probe; only an unfinished
        // continuation waits for the extended deadline.
        if continuation_until.is_none() && attempt + 1 >= 2 {
            return Ok((acc, buf));
        }
        if continuation_until.is_some() && wait_until.is_none_or(|wait| Instant::now() >= wait) {
            return Ok((acc, buf));
        }
        attempt += 1;
    }
}

fn is_timeout(err: &anyhow::Error) -> bool {
    is_context_deadline_exceeded(err)
        || err
            .downcast_ref::<io::Error>()
            .is_some_and(|err| matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
}

/// The auth-failed and control-terminated errors, kept as matchable types behind the
/// message-carrying error so `error_is::<T>` still finds them.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("openvpn authentication failed")]
pub(crate) struct ErrAuthFailed;

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("openvpn server terminated the control session")]
pub(crate) struct ErrControlTerminated;

#[derive(Debug, thiserror::Error)]
#[error("{}: {}", .sentinel, .message)]
pub(crate) struct AuthFailedMessage {
    #[source]
    sentinel: ErrAuthFailed,
    message: String,
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {}", .sentinel, .message)]
pub(crate) struct ControlTerminatedMessage {
    #[source]
    sentinel: ErrControlTerminated,
    message: String,
}

pub(crate) fn err_auth_failed() -> anyhow::Error {
    anyhow::Error::new(ErrAuthFailed)
}

fn auth_failed_message(message: String) -> anyhow::Error {
    anyhow::Error::new(AuthFailedMessage { sentinel: ErrAuthFailed, message })
}

fn control_terminated_message(message: String) -> anyhow::Error {
    anyhow::Error::new(ControlTerminatedMessage { sentinel: ErrControlTerminated, message })
}

pub(crate) fn auth_failed_msg(buf: &[u8]) -> bool {
    let (msgs, _) = split_control_messages(buf);
    msgs.iter().any(|msg| msg.starts_with(b"AUTH_FAILED"))
}

pub(crate) fn auth_failed_error(buf: &[u8]) -> anyhow::Error {
    let (msgs, _) = split_control_messages(buf);
    for msg in msgs {
        if msg.starts_with(b"AUTH_FAILED") {
            return auth_failed_message(String::from_utf8_lossy(msg).trim().to_owned());
        }
    }
    err_auth_failed()
}

pub(crate) fn control_message_error(buf: &[u8]) -> anyhow::Result<()> {
    if auth_failed_msg(buf) {
        return Err(auth_failed_error(buf));
    }
    let (msgs, _) = split_control_messages(buf);
    for msg in msgs {
        for prefix in ["RESTART", "HALT", "EXIT"] {
            if msg.starts_with(prefix.as_bytes()) {
                return Err(control_terminated_message(String::from_utf8_lossy(msg).trim().to_owned()));
            }
        }
        if msg.starts_with(b"PUSH_REPLY")
            && let Err(err) = parse_push_reply_inner(&String::from_utf8_lossy(msg))
        {
            return Err(wrap_error("invalid openvpn push reply", err));
        }
    }
    Ok(())
}

pub(crate) fn push_has_auth_pending(reply: Option<&PushReply>) -> bool {
    reply.is_some_and(|reply| reply.has_auth_pending || !reply.auth_pending_timeout.is_zero())
}

pub(crate) fn anchor_auth_pending_deadline(reply: &mut PushReply, established_at: Option<Instant>) {
    if !push_has_auth_pending(Some(reply)) || reply.auth_pending_until.is_some() {
        return;
    }
    let established_at = established_at.unwrap_or_else(Instant::now);
    reply.auth_pending_until = Some(established_at + reply.auth_pending_timeout);
}

pub(crate) fn take_push_reply(buf: &[u8]) -> (Option<PushReply>, Vec<u8>, bool) {
    // One caller handles the happy path (PUSH_REPLY), the failure path (AUTH_FAILED) and the
    // deferred-auth signal (AUTH_PENDING,timeout N), so complete NUL-delimited messages are walked
    // in order rather than assuming PUSH_REPLY comes first.
    let (msgs, rest) = split_control_messages(buf);
    if msgs.is_empty() {
        return (None, rest.to_vec(), false);
    }
    let mut auth_failed: Option<&[u8]> = None;
    let mut reply: Option<PushReply> = None;
    let mut parsed = false;
    let mut continuation_pending = false;
    for msg in msgs {
        if msg.starts_with(b"AUTH_FAILED") {
            auth_failed = Some(msg);
            continue;
        }
        if msg.starts_with(b"AUTH_PENDING") {
            // AUTH_PENDING alone is not a complete push reply.
            if let Ok(pending) = parse_auth_pending_timeout(&String::from_utf8_lossy(msg)) {
                reply = merge_push_reply(reply, Some(pending));
            }
        }
        if msg.starts_with(b"PUSH_REPLY")
            && let Ok(parsed_reply) = parse_push_reply_inner(&String::from_utf8_lossy(msg))
        {
            continuation_pending = parsed_reply.push_continuation == 2;
            reply = merge_push_reply(reply, Some(parsed_reply));
            parsed = true;
        }
        // Other complete control messages are deliberately consumed.
    }
    if auth_failed.is_some() {
        return (None, rest.to_vec(), false);
    }
    if !parsed || continuation_pending {
        return (reply, rest.to_vec(), false);
    }
    (reply, rest.to_vec(), true)
}

pub(crate) fn parse_auth_pending_timeout(msg: &str) -> anyhow::Result<PushReply> {
    let PushReply {
        raw,
        prefixes,
        routes,
        dns,
        redirect,
        block_ipv6,
        data_ciphers,
        cipher,
        auth_token_user,
        auth_token_pass,
        push_continuation,
        has_push_reply,
        auth_pending_until,
        ..
    } = PushReply::default();
    let mut reply = PushReply {
        raw,
        prefixes,
        routes,
        dns,
        peer_id: data::PEER_ID_UNSET,
        redirect,
        block_ipv6,
        data_ciphers,
        cipher,
        auth_token_user,
        auth_token_pass,
        push_continuation,
        has_push_reply,
        auth_pending_timeout: AUTH_DEFERRED_EXPIRE,
        auth_pending_until,
        has_auth_pending: true,
    };
    if !msg.starts_with("AUTH_PENDING") {
        return Err(anyhow!("not an auth pending message"));
    }
    let rest = msg.strip_prefix("AUTH_PENDING").unwrap_or(msg);
    let rest = rest.strip_prefix(',').unwrap_or(rest);
    for part in rest.split(',') {
        let fields: Vec<&str> = part.split_whitespace().collect();
        let Ok([key, value]) = <[&str; 2]>::try_from(fields.as_slice()) else {
            continue;
        };
        if key != "timeout" {
            continue;
        }
        let max_seconds = AUTH_PENDING_MAX_TIMEOUT.as_secs();
        match value.parse::<u64>() {
            Ok(seconds) => {
                reply.auth_pending_timeout = Duration::from_secs(seconds.min(max_seconds));
            }
            Err(err) if *err.kind() == std::num::IntErrorKind::PosOverflow => {
                reply.auth_pending_timeout = AUTH_PENDING_MAX_TIMEOUT;
            }
            Err(_) => {}
        }
    }
    Ok(reply)
}

pub(crate) fn split_control_messages(buf: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    if buf.is_empty() {
        return (Vec::new(), buf);
    }
    let mut msgs = Vec::new();
    let mut rest = buf;
    while let Some(idx) = rest.iter().position(|&b| b == 0) {
        let (msg, tail) = rest.split_at(idx);
        msgs.push(msg);
        rest = tail.get(1..).unwrap_or_default();
    }
    (msgs, rest)
}

pub(crate) fn merge_push_reply(prev: Option<PushReply>, next: Option<PushReply>) -> Option<PushReply> {
    let Some(mut next) = next else {
        return prev;
    };
    let Some(prev) = prev else {
        return Some(next);
    };
    next.prefixes = append_unique_prefixes(&prev.prefixes, next.prefixes);
    next.routes = append_unique_prefixes(&prev.routes, next.routes);
    next.dns = append_unique_addrs(&prev.dns, next.dns);
    let next_has_push_reply = next.has_push_reply;
    next.data_ciphers = append_unique_strings(&prev.data_ciphers, next.data_ciphers);
    if next.peer_id == data::PEER_ID_UNSET {
        next.peer_id = prev.peer_id;
    }
    if next.cipher.is_empty() {
        next.cipher = prev.cipher;
    }
    if !next.redirect {
        next.redirect = prev.redirect;
    }
    if !next.block_ipv6 {
        next.block_ipv6 = prev.block_ipv6;
    }
    if next.auth_token_pass.is_empty() {
        next.auth_token_pass = prev.auth_token_pass;
    }
    if next.auth_token_user.is_empty() {
        next.auth_token_user = prev.auth_token_user;
    }
    // A deferred-auth timeout survives merging into a later non-pending PUSH_REPLY, carrying its
    // observation-anchored deadline.
    if !push_has_auth_pending(Some(&next)) {
        next.auth_pending_timeout = prev.auth_pending_timeout;
        next.auth_pending_until = prev.auth_pending_until;
        next.has_auth_pending = prev.has_auth_pending;
    }
    if !next_has_push_reply {
        next.push_continuation = prev.push_continuation;
    }
    next.has_push_reply = next.has_push_reply || prev.has_push_reply;
    Some(next)
}

pub(crate) fn append_unique_prefixes(prev: &[ipnet::IpNet], next: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    if prev.is_empty() {
        return next;
    }
    let mut out = prev.to_vec();
    for prefix in next {
        if !contains_prefix(&out, &prefix) {
            out.push(prefix);
        }
    }
    out
}

pub(crate) fn contains_prefix(list: &[ipnet::IpNet], prefix: &ipnet::IpNet) -> bool {
    list.iter().any(|candidate| candidate == prefix)
}

pub(crate) fn append_unique_addrs(prev: &[std::net::IpAddr], next: Vec<std::net::IpAddr>) -> Vec<std::net::IpAddr> {
    if prev.is_empty() {
        return next;
    }
    let mut out = prev.to_vec();
    for addr in next {
        if !contains_addr(&out, &addr) {
            out.push(addr);
        }
    }
    out
}

pub(crate) fn contains_addr(list: &[std::net::IpAddr], addr: &std::net::IpAddr) -> bool {
    list.iter().any(|candidate| candidate == addr)
}

pub(crate) fn append_unique_strings(prev: &[String], next: Vec<String>) -> Vec<String> {
    if prev.is_empty() {
        return next;
    }
    let mut out = prev.to_vec();
    for item in next {
        if !contains_string(&out, &item) {
            out.push(item);
        }
    }
    out
}

pub(crate) fn contains_string(list: &[String], item: &str) -> bool {
    list.iter().any(|candidate| candidate == item)
}

fn is_key_method_packet_too_short(err: &anyhow::Error) -> bool {
    err.chain().any(<dyn std::error::Error + 'static>::is::<super::keymethod::ErrKeyMethodPacketTooShort>)
}

fn is_io_string_eof(err: &anyhow::Error) -> bool {
    err.chain().any(<dyn std::error::Error + 'static>::is::<super::keymethod::IoStringEOF>)
}

fn trim_ascii_space(data: &[u8]) -> &[u8] {
    let start = data.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |idx| idx + 1);
    data.get(start..end).unwrap_or_default()
}

/// `rustls-pemfile` is not a pinned dependency, so PEM sections are decoded with the pinned
/// base64 engine instead.
fn pem_sections(input: &[u8]) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;

    let text = String::from_utf8_lossy(input);
    let mut sections = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(rest) = rest.strip_suffix("-----")
        {
            label = Some(rest.to_owned());
            body.clear();
            continue;
        }
        if line.starts_with("-----END ") {
            if let Some(label) = label.take()
                && let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes())
            {
                sections.push((label, der));
            }
            body.clear();
            continue;
        }
        if label.is_some() {
            body.push_str(line);
        }
    }
    sections
}

fn pem_certificates(pem: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    pem_sections(pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| rustls::pki_types::CertificateDer::from(der))
        .collect()
}

fn pem_private_key(pem: &[u8]) -> Option<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

    for (label, der) in pem_sections(pem) {
        match label.as_str() {
            "PRIVATE KEY" => return Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => return Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => {}
        }
    }
    None
}

fn tls_config(config: &ClientConfig) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let ca = pem_certificates(&config.ca);
    if ca.is_empty() {
        return Err(anyhow!("parse openvpn ca certificate"));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(ca);
    let verifier = verify::OpenVpnServerCertVerifier::new(Arc::new(roots))?;
    let builder =
        rustls::ClientConfig::builder_with_provider(Arc::new(murmur_component_tls::tls12_sequence_nonce_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|err| wrap_error("rustls default protocol versions", anyhow::Error::new(err)))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
    let cert_pem = trim_ascii_space(&config.cert);
    let key_pem = trim_ascii_space(&config.key);
    let client_config = if !cert_pem.is_empty() && !key_pem.is_empty() {
        let cert_chain = pem_certificates(&config.cert);
        let private_key = pem_private_key(&config.key)
            .ok_or_else(|| wrap_error("parse client certificate/key", anyhow!("no private key found")))?;
        builder
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|err| wrap_error("parse client certificate/key", anyhow::Error::new(err)))?
    } else {
        builder.with_no_client_auth()
    };
    // rustls has no renegotiation; every rekey here starts a fresh TLS session anyway.
    Ok(Arc::new(client_config))
}

mod verify {
    use std::sync::Arc;

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    /// the `VerifyConnection` closure verifies the chain against the configured CA and ignores
    /// the server name, which webpki reports as `NotValidForName`.
    #[derive(Debug)]
    pub(super) struct OpenVpnServerCertVerifier {
        inner: Arc<WebPkiServerVerifier>,
    }

    impl OpenVpnServerCertVerifier {
        pub(super) fn new(roots: Arc<rustls::RootCertStore>) -> anyhow::Result<Self> {
            let inner = WebPkiServerVerifier::builder(roots)
                .build()
                .map_err(|err| super::wrap_error("parse openvpn ca certificate", anyhow::Error::new(err)))?;
            Ok(Self { inner })
        }
    }

    impl ServerCertVerifier for OpenVpnServerCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            match self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. },
                )) => Ok(ServerCertVerified::assertion()),
                other => other,
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }
}

/// The TLS session drives the control channel through this shared handle, which also keeps the
/// deadline operations and the cancellation close reachable.
#[derive(Clone)]
pub(crate) struct SharedControlConn(ControlConn);

impl SharedControlConn {
    pub(crate) const fn new(conn: ControlConn) -> Self {
        Self(conn)
    }

    pub(crate) fn reset(&self) {
        self.0.reset();
    }

    pub(crate) fn unsafe_feed(&self, payload: &[u8]) {
        self.0.unsafe_feed(payload);
    }

    pub(crate) fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.0.set_deadline(deadline)
    }

    pub(crate) fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.0.set_read_deadline(deadline)
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        self.0.close()
    }

    #[allow(dead_code, reason = "exercised only by #[cfg(test)] tests that read the readBuf field directly")]
    pub(crate) fn read_buf(&self) -> Vec<u8> {
        self.0.read_buf()
    }
}

impl AsyncRead for SharedControlConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.0.poll_read_shared(cx, buf)
    }
}

impl AsyncWrite for SharedControlConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_write_shared(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

pub(crate) struct TlsConn {
    stream: tokio::sync::Mutex<tokio_rustls::client::TlsStream<SharedControlConn>>,
    conn: SharedControlConn,
}

impl TlsConn {
    async fn connect(conn: SharedControlConn, config: Arc<rustls::ClientConfig>) -> io::Result<Self> {
        // No ServerName is set, so the handshake sends no SNI; an IP server name keeps that.
        let server_name =
            rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).into());
        let stream = tokio_rustls::TlsConnector::from(config).connect(server_name, conn.clone()).await?;
        Ok(Self { stream: tokio::sync::Mutex::new(stream), conn })
    }

    async fn write_all(&self, data: &[u8]) -> io::Result<()> {
        let mut stream = self.stream.lock().await;
        stream.write_all(data).await
    }
}

#[async_trait::async_trait]
impl PushReadConn for TlsConn {
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut stream = self.stream.lock().await;
        stream.read(buf).await
    }

    fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.conn.set_deadline(deadline)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.conn.set_read_deadline(deadline)
    }
}

#[cfg(test)]
#[path = "client_test.rs"]
mod tests;
