//! `Masque::dial_quic` dials `quinn` directly rather than bridging the tuic QUIC mirror.
//!
//! `transport/tuic/common::dial_quic` returns a local structural mirror of a QUIC connection, not
//! a real `quinn::Connection`; `transport/masque::l4proxy::L4Client` and
//! `transport/masque::masque::ConnectTunnel` both require a real `quinn::Connection`. No bridge
//! between the two exists anywhere in the tree (checked `transport/tuic/*` and
//! `transport/hysteria/*`), so `Masque::dial_quic` dials directly against `quinn`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures::future::BoxFuture;
use ipnet::IpNet;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit as UdpTransmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};
use url::Url;

use crate::base::{Base, BaseOption, BasicOption, ProxyAdapter, new_conn, new_packet_conn};
use crate::util::ip_stack::{IpStack, IpStackNetDialer, IpStackOption, new_ip_stack};
use crate::util::{resolve_ip_with_resolver, resolve_udp_addr};
use murmur_common::contextutils::after_func;
use murmur_common_net::io::{Datagram, OldConnAsStream, StreamAsOldConn};
use murmur_common_pool as pool;
use murmur_component::dialer::bind::join_host_port;
use murmur_component::dialer::control::{bind_quic_client_socket, bind_quic_client_socket_with_buffers};
use murmur_component::dialer::dialer::{Dialer, new_dialer};
use murmur_component::dialer::options::{NetDialer, Option as DialerOption, with_net_dialer, with_resolver};
use murmur_component::resolver::resolver::{SharedResolver, default_resolver};
use murmur_constant::adapters::AdapterType;
use murmur_constant::adapters::{
    Conn as CConn, Dialer as CDialer, PacketConn as CPacketConn, Proxy, ProxyAdapter as CProxyAdapter, ProxyInfo,
};
use murmur_constant::metadata::Metadata;
use murmur_dns::resolver::{Config as DnsResolverConfig, PARSE_NAME_SERVER, Resolvers};
use murmur_log::{debugln, errorln, infoln, warnln};
use murmur_std_compat::net::{Addr, Conn, PacketConn, UdpAddr};
use murmur_transport::socks5::socks5 as socks5t;
use murmur_transport_masque::client_h2::{self, DialTlsFn, H2Transport, Http2Config};
use murmur_transport_masque::l4proxy::{
    DEFAULT_L4_CONNECTIONS, DialQuicFn, L4_CONNECT_SNI, L4Client, MAX_L4_CONNECTIONS, MigrateQuicFn,
};
use murmur_transport_masque::masque::{
    self as masque_transport, CONNECT_SNI, CONNECT_URI, EcdsaPrivateKey, EcdsaPublicKey, IpConn, TlsConfig,
    context_canceled, h3, max_ip_packet_size, prepare_quic_tls_config, prepare_tls_config,
};

/// The congestion senders take a connection type this file no longer dials, and quinn only accepts
/// a congestion controller factory at `TransportConfig` build time (no post-handshake swap). The
/// closest behaviour-preserving equivalent is quinn's own built-in controllers, selected before
/// dialing instead of after and pinned to the same initial-window byte counts the senders compute;
/// `bbr_profile` has no quinn equivalent and is unused.
///
/// The initial packet size for masque, which the TUIC congestion modules both read back verbatim
/// as their datagram-size input for `cubic`/`new_reno`/`bbr`/`bbr_meta_v2` and for the untouched
/// default sender (fed the same field when the client connection is built).
const MASQUE_INITIAL_PACKET_SIZE: u64 = 1242;

/// The fixed multiplier the `bbr_meta_v1` sender construction uses instead of the connection's
/// actual initial packet size.
const BBR_V1_INITIAL_PACKET_SIZE: u64 = 1280;

const HELPER_SETUP_TIMEOUT: Duration = Duration::from_secs(4);
const HELPER_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(2200);
const HELPER_MAX_CONCURRENT_HANDSHAKES: usize = 8;
const HELPER_WARMUP_TIMEOUT: Duration = Duration::from_millis(800);
const MIGRATE_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const HELPER_MAX_ATTEMPTS: usize = 4;
const HELPER_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// Runtime helper/migration/MTU timings. All fields have the tuned built-in defaults; config
/// fields ending in `-ms` use `0` to select that default.
#[derive(Clone, Copy, Debug)]
struct MasqueTimeouts {
    helper_setup: Duration,
    helper_handshake: Duration,
    helper_max_attempts: usize,
    helper_retry_backoff: Duration,
    migrate: Duration,
    mtu_settle: Duration,
    mtu_monitor_interval: Duration,
}

impl Default for MasqueTimeouts {
    fn default() -> Self {
        Self {
            helper_setup: HELPER_SETUP_TIMEOUT,
            helper_handshake: HELPER_HANDSHAKE_TIMEOUT,
            helper_max_attempts: HELPER_MAX_ATTEMPTS,
            helper_retry_backoff: HELPER_RETRY_BACKOFF,
            migrate: MIGRATE_TIMEOUT,
            mtu_settle: MTU_SETTLE_TIMEOUT,
            mtu_monitor_interval: MTU_MONITOR_INTERVAL,
        }
    }
}

fn option_duration_ms(value: i32, field: &str, default: Duration) -> Result<Duration> {
    match value {
        0 => Ok(default),
        value if value < 0 => Err(anyhow!("masque {field} must not be negative")),
        value => Ok(Duration::from_millis(u64::try_from(value).map_err(|_| anyhow!("masque {field} is too large"))?)),
    }
}

impl MasqueTimeouts {
    fn from_option(option: &MasqueOption) -> Result<Self> {
        let defaults = Self::default();
        let helper_max_attempts = match option.helper_max_attempts {
            0 => defaults.helper_max_attempts,
            value if value < 0 => return Err(anyhow!("masque helper-max-attempts must not be negative")),
            value => usize::try_from(value).map_err(|_| anyhow!("masque helper-max-attempts is too large"))?,
        };
        Ok(Self {
            helper_setup: option_duration_ms(
                option.helper_setup_timeout_ms,
                "helper-setup-timeout-ms",
                defaults.helper_setup,
            )?,
            helper_handshake: option_duration_ms(
                option.helper_handshake_timeout_ms,
                "helper-handshake-timeout-ms",
                defaults.helper_handshake,
            )?,
            helper_max_attempts,
            helper_retry_backoff: option_duration_ms(
                option.helper_retry_backoff_ms,
                "helper-retry-backoff-ms",
                defaults.helper_retry_backoff,
            )?,
            migrate: option_duration_ms(option.migrate_timeout_ms, "migrate-timeout-ms", defaults.migrate)?,
            mtu_settle: option_duration_ms(option.mtu_settle_timeout_ms, "mtu-settle-timeout-ms", defaults.mtu_settle)?,
            mtu_monitor_interval: option_duration_ms(
                option.mtu_monitor_interval_ms,
                "mtu-monitor-interval-ms",
                defaults.mtu_monitor_interval,
            )?,
        })
    }
}
const EXIT_CHECK_ATTEMPTS: usize = 3;
const EXIT_MISMATCH_BACKOFF: Duration = Duration::from_millis(750);
const MAX_HTTP_CONNECT_HEAD: usize = 16 * 1024;
const MASQUE_CID_LEN: usize = 20;
const TUN_READ_BATCH: usize = 16;
const MASQUE_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;
const L4_SOCKET_RECV_BUFFER: usize = 2 * 1024 * 1024;
const L4_SOCKET_SEND_BUFFER: usize = 2 * 1024 * 1024;
/// Quinn's default stream receive window is tuned for 100 Mbps at a 100 ms RTT (1.25 MB).
/// L4 MASQUE streams carry whole TCP flows, so that default caps a single stream near 200 Mbps
/// on this path. Raise the per-stream and per-connection windows enough for 400+ Mbps at WARP
/// latency while bounding aggregate buffered data per connection to 16 MiB.
const MASQUE_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const MASQUE_CONNECTION_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
const MASQUE_SEND_WINDOW: u64 = 16 * 1024 * 1024;
const MASQUE_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MASQUE_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(10);
/// The absolute lowest inner MTU CONNECT-IP will run with (the smoltcp IPv4 floor); IPv6
/// requires `IPV6_MIN_CONNECT_IP_MTU`. A 20-byte CID plus QUIC overhead leaves an initial
/// 1242-byte path budget just below the IPv6 minimum, so this must stay at the IPv4 floor.
const MIN_CONNECT_IP_MTU: u32 = 576;
const IPV6_MIN_CONNECT_IP_MTU: u32 = 1280;
/// Quinn's default DPLPMTUD upper bound. Once `current_mtu` reaches it, there is nothing left to
/// probe and the inner MTU can be resolved immediately.
const QUIC_MTU_DISCOVERY_UPPER: u16 = 1452;
/// Bound the wait for quinn's first DPLPMTUD probes so a path that never acks them cannot stall
/// tunnel setup indefinitely.
const MTU_SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
const MTU_SETTLE_POLL: Duration = Duration::from_millis(20);
const MTU_MONITOR_INTERVAL: Duration = Duration::from_secs(2);

/// Resolve the inner CONNECT-IP MTU from the peer's QUIC datagram budget. `mtu == 0` selects
/// the whole budget; an explicit value acts as an upper bound and must fit inside it.
fn resolve_connect_ip_mtu(configured_mtu: i32, has_ipv6: bool, datagram_limit: u32) -> Result<u32> {
    let mtu = if configured_mtu > 0 {
        let configured = configured_mtu.cast_unsigned();
        if configured > datagram_limit {
            return Err(anyhow!(
                "masque mtu {configured} exceeds the CONNECT-IP datagram budget of {datagram_limit} bytes"
            ));
        }
        configured
    } else {
        datagram_limit
    };
    if has_ipv6 && mtu < IPV6_MIN_CONNECT_IP_MTU {
        return Err(anyhow!("CONNECT-IP inner MTU {mtu} is below the {IPV6_MIN_CONNECT_IP_MTU}-byte IPv6 minimum"));
    }
    if mtu < MIN_CONNECT_IP_MTU {
        return Err(anyhow!("CONNECT-IP inner MTU {mtu} is below the {MIN_CONNECT_IP_MTU}-byte minimum"));
    }
    Ok(mtu)
}

#[derive(Debug, Default)]
struct MasqueCidGenerator;

impl quinn::ConnectionIdGenerator for MasqueCidGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut bytes = [0u8; MASQUE_CID_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
        quinn::ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        MASQUE_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn masque_endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    config.cid_generator(|| Box::new(MasqueCidGenerator));
    config
}

/// Closes the shared connection if the migration future is dropped before it finishes. A dropped
/// migration hook must not leave the cached connection silently stuck on the helper path or on a
/// half-shut-down helper socket.
struct MigrationAbortGuard {
    connection: quinn::Connection,
    armed: bool,
}

impl Drop for MigrationAbortGuard {
    fn drop(&mut self) {
        if self.armed {
            self.connection.close(quinn::VarInt::from_u32(0), b"migration aborted");
        }
    }
}
const H2_DATAGRAM_QUEUE: usize = 256;
const TRACE_HOST: &str = "www.cloudflare.com";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const TRACE_MAX_BODY: usize = 8 * 1024;
const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
static IPV4_PACKET_ID: AtomicU16 = AtomicU16::new(1);

/// The `if cwnd == 0 { cwnd = 32 }` default; also the initial congestion window both the default
/// sender and its `cubic`/`new_reno` arms start from, which is why they land on the same initial
/// window as `bbr` with `cwnd` omitted.
const DEFAULT_CWND_PACKETS: u64 = 32;

/// The congestion-controller match, parsed once instead of re-matched per dial. `Unset` is the
/// missing default arm (empty/unrecognized `congestion-controller`), where the default sender is
/// left untouched. `BbrMetaV1` is split from `Bbr` because `cwnd` is multiplied by a different
/// constant for each (`BBR_V1_INITIAL_PACKET_SIZE` vs `MASQUE_INITIAL_PACKET_SIZE`). The YAML
/// spelling of `congestion-controller` is unaffected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CongestionController {
    #[default]
    Unset,
    Cubic,
    NewReno,
    Bbr,
    BbrMetaV1,
}

impl CongestionController {
    fn parse(value: &str) -> Self {
        match value {
            "cubic" => Self::Cubic,
            "new_reno" => Self::NewReno,
            "bbr_meta_v1" => Self::BbrMetaV1,
            "bbr_meta_v2" | "bbr" => Self::Bbr,
            _ => Self::Unset,
        }
    }
}

/// The congestion-controller selection. `Unset`, `Cubic` and `NewReno` all ignore `cwnd` and land
/// on `DEFAULT_CWND_PACKETS * MASQUE_INITIAL_PACKET_SIZE`: `cubic`/`new_reno` because the cubic
/// sender takes no `cwnd` argument at all, and the untouched default for the same reason. `Unset`
/// builds the Reno variant of that sender: the untouched default sender is the same sender with
/// Reno enabled. `Bbr` and `BbrMetaV1` use `cwnd`, defaulting to `DEFAULT_CWND_PACKETS` when it is
/// 0, each times its own packet-size constant. A negative `cwnd`, which the documented behaviour
/// passes through as a negative window, is also treated as 0 here.
fn congestion_controller_factory(
    cc: CongestionController,
    cwnd: i32,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    let cwnd_packets = if cwnd > 0 { u64::from(cwnd.cast_unsigned()) } else { DEFAULT_CWND_PACKETS };
    match cc {
        CongestionController::Cubic => {
            let mut cfg = quinn::congestion::CubicConfig::default();
            cfg.initial_window(DEFAULT_CWND_PACKETS * MASQUE_INITIAL_PACKET_SIZE);
            Arc::new(cfg)
        }
        CongestionController::Unset | CongestionController::NewReno => {
            let mut cfg = quinn::congestion::NewRenoConfig::default();
            cfg.initial_window(DEFAULT_CWND_PACKETS * MASQUE_INITIAL_PACKET_SIZE);
            Arc::new(cfg)
        }
        CongestionController::Bbr => {
            let mut cfg = quinn::congestion::BbrConfig::default();
            cfg.initial_window(cwnd_packets * MASQUE_INITIAL_PACKET_SIZE);
            Arc::new(cfg)
        }
        CongestionController::BbrMetaV1 => {
            let mut cfg = quinn::congestion::BbrConfig::default();
            cfg.initial_window(cwnd_packets * BBR_V1_INITIAL_PACKET_SIZE);
            Arc::new(cfg)
        }
    }
}

fn is_closed_conn_error(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause.downcast_ref::<masque_transport::connectip::CloseError>().is_some()
            || cause.downcast_ref::<quinn::ConnectionError>().is_some()
            || cause.downcast_ref::<io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted
                )
            })
    }) {
        return true;
    }
    matches!(err.to_string().as_str(), "http3: datagram stream closed" | "io: read/write on closed pipe")
}

/// A sync closer restricted to the two concrete tunnel-establishment transports the start path
/// produces (the QUIC transport and the H2 client conn), since Rust has no interface value for an
/// arbitrary sync closer.
enum TunnelCloser {
    Quic(h3::Transport),
    H2(client_h2::H2ClientConn),
}

impl TunnelCloser {
    fn close(&self) -> Result<()> {
        match self {
            Self::Quic(t) => t.close(),
            Self::H2(c) => c.close(),
        }
    }
}

/// The packet conn the QUIC dial would return: quinn's `Endpoint` owns the underlying socket
/// directly and does not hand it back, so this reports only what the client dial and its
/// early-failure cleanup actually use it for (local address, close).
struct EndpointPacketConn(quinn::Endpoint);

#[async_trait]
impl PacketConn for EndpointPacketConn {
    async fn read_from(&self, _buf: &mut [u8]) -> io::Result<(usize, Box<dyn Addr>)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "masque: quic endpoint packet conn has no direct I/O"))
    }

    async fn write_to(&self, _buf: &[u8], _addr: &dyn Addr) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "masque: quic endpoint packet conn has no direct I/O"))
    }

    fn local_addr(&self) -> io::Result<Box<dyn Addr>> {
        self.0.local_addr().map(|addr| -> Box<dyn Addr> { Box::new(UdpAddr::from(addr)) })
    }

    fn close(&self) -> io::Result<()> {
        self.0.close(0u32.into(), b"");
        Ok(())
    }
}

/// The TLS stream handed to the HTTP/2 transport: an async `Conn` delegating `local_addr`,
/// `remote_addr` and `close` to the wrapped conn.
struct H2TlsStream {
    inner: Mutex<tokio_rustls::client::TlsStream<Box<dyn Conn>>>,
}

impl AsyncRead for H2TlsStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner.get_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2TlsStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner.get_mut()).poll_shutdown(cx)
    }
}

impl Conn for H2TlsStream {
    fn local_addr(&self) -> io::Result<Box<dyn Addr>> {
        self.inner.lock().get_ref().0.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Box<dyn Addr>> {
        self.inner.lock().get_ref().0.remote_addr()
    }

    /// Drains any buffered ciphertext (and sends `close_notify`) through the TLS layer before
    /// closing the raw conn beneath it; reaching straight into `get_ref().0` and closing that
    /// directly, as this used to, drops whatever the TLS layer still held (same class of bug as
    /// `component::tls::utls::Conn::close`). The TLS layer's own `poll_shutdown` already treats
    /// a `NotConnected` inner shutdown as success (the peer may finish tearing the connection
    /// down as soon as our half-close reaches it); the final raw close below can race the same
    /// way once that happens, so it gets the same tolerance rather than surfacing a spurious
    /// error for a connection that is, by construction, already gone.
    fn close(&self) -> io::Result<()> {
        let mut guard = self.inner.lock();
        let shutdown_result = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(std::future::poll_fn(|cx| Pin::new(&mut *guard).poll_shutdown(cx)))
        });
        shutdown_result.and_then(|()| match guard.get_mut().0.close() {
            Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
            result => result,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelperKind {
    Socks5,
    Http,
}

impl HelperKind {
    fn label(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }
}

#[derive(Clone)]
struct HelperProxy {
    kind: HelperKind,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl core::fmt::Debug for HelperProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelperProxy")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl HelperProxy {
    fn parse(raw: &str) -> Result<Self> {
        let url = Url::parse(raw.trim()).map_err(|err| anyhow!("invalid handshake-via URL: {err}"))?;
        let kind = match url.scheme().to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => HelperKind::Socks5,
            "http" => HelperKind::Http,
            other => return Err(anyhow!("handshake-via: unsupported scheme {other:?}; expected socks5:// or http://")),
        };
        let host = match url.host() {
            Some(url::Host::Domain(host)) if !host.is_empty() => host.to_owned(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            _ => return Err(anyhow!("handshake-via URL has no host")),
        };
        let port = url.port().ok_or_else(|| anyhow!("handshake-via URL must include a port"))?;
        let username = if url.username().is_empty() && url.password().is_none() {
            None
        } else {
            Some(percent_decode(url.username()))
        };
        let password = url.password().map(percent_decode);
        Ok(Self { kind, host, port, username, password })
    }

    fn addr(&self) -> String {
        join_host_port(&self.host, self.port)
    }

    fn describe(&self) -> String {
        format!("{}://{}", self.kind.label(), self.addr())
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%'
            && let (Some(high), Some(low)) =
                (bytes.get(index + 1).copied().and_then(hex_value), bytes.get(index + 2).copied().and_then(hex_value))
        {
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExitPolicy {
    allow: Vec<String>,
    deny: Vec<String>,
}

impl ExitPolicy {
    fn parse(raw: &str) -> Result<Option<Self>> {
        let spec = raw.trim();
        if spec.is_empty() || spec.eq_ignore_ascii_case("any") || spec.eq_ignore_ascii_case("off") {
            return Ok(None);
        }
        let negated = spec.starts_with('!');
        let body = spec.strip_prefix('!').unwrap_or(spec);
        let mut codes = Vec::new();
        for part in body.split(',') {
            let code = part.trim().to_ascii_uppercase();
            if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err(anyhow!("exit-loc: invalid country code {part:?}"));
            }
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        if codes.is_empty() {
            return Err(anyhow!("exit-loc requires at least one country code"));
        }
        if negated {
            Ok(Some(Self { allow: Vec::new(), deny: codes }))
        } else {
            Ok(Some(Self { allow: codes, deny: Vec::new() }))
        }
    }

    fn accepts(&self, country: &str) -> bool {
        let code = country.trim().to_ascii_uppercase();
        if self.deny.contains(&code) {
            return false;
        }
        self.allow.is_empty() || self.allow.contains(&code)
    }

    fn describe(&self) -> String {
        if self.deny.is_empty() {
            format!("exit must be in {}", self.allow.join(","))
        } else {
            format!("exit must not be in {}", self.deny.join(","))
        }
    }
}

fn parse_trace_loc(body: &str) -> Option<String> {
    body.lines().find_map(|line| {
        let value = line.trim().strip_prefix("loc=")?.trim().to_ascii_uppercase();
        (value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphabetic())).then_some(value)
    })
}

async fn socks5_connect<RW>(stream: &mut RW, helper: &HelperProxy, host: &str, port: u16) -> Result<()>
where
    RW: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let user = helper.username.as_ref().map(|username| socks5t::User {
        username: username.clone(),
        password: helper.password.clone().unwrap_or_default(),
    });
    let target = join_host_port(host, port);
    let addr = socks5t::parse_addr(&target).ok_or_else(|| anyhow!("masque: invalid SOCKS5 connect target {target}"))?;
    socks5t::client_handshake(stream, &addr, socks5t::CMD_CONNECT, user.as_ref())
        .await
        .map_err(|err| anyhow!("masque: SOCKS5 helper CONNECT failed: {err}"))?;
    Ok(())
}

async fn http_connect<RW>(stream: &mut RW, helper: &HelperProxy, host: &str, port: u16) -> Result<()>
where
    RW: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let target = join_host_port(host, port);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n");
    if let Some(username) = &helper.username {
        let password = helper.password.as_deref().unwrap_or_default();
        let credentials = BASE64_STANDARD.encode(format!("{username}:{password}"));
        let _ = write!(request, "Proxy-Authorization: Basic {credentials}\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        let [value] = byte;
        head.push(value);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_HTTP_CONNECT_HEAD {
            return Err(anyhow!("masque: helper HTTP CONNECT response header too large"));
        }
    }
    let status_line = String::from_utf8_lossy(&head).lines().next().unwrap_or_default().to_owned();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") || code != "200" {
        return Err(anyhow!("masque: helper HTTP CONNECT answered {status_line:?}"));
    }
    Ok(())
}

fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut pending = None;
    for part in parts {
        for &byte in *part {
            if let Some(high) = pending.take() {
                sum += u32::from(u16::from_be_bytes([high, byte]));
            } else {
                pending = Some(byte);
            }
        }
    }
    if let Some(high) = pending {
        sum += u32::from(high) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum & 0xffff).unwrap_or(u16::MAX)
}

fn put_u16(slice: &mut [u8], offset: usize, value: u16) -> Result<()> {
    let end = offset.checked_add(2).ok_or_else(|| anyhow!("packet offset overflow"))?;
    let target = slice.get_mut(offset..end).ok_or_else(|| anyhow!("short packet buffer"))?;
    target.copy_from_slice(&value.to_be_bytes());
    Ok(())
}

fn build_ipv4_udp(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let udp_len = payload
        .len()
        .checked_add(UDP_HEADER_LEN)
        .and_then(|len| u16::try_from(len).ok())
        .ok_or_else(|| anyhow!("UDP payload too large"))?;
    let total_len =
        usize::from(udp_len).checked_add(IPV4_HEADER_LEN).ok_or_else(|| anyhow!("IPv4 packet too large"))?;
    let total_len_16 = u16::try_from(total_len).map_err(|_| anyhow!("IPv4 packet too large"))?;
    let mut packet = vec![0u8; total_len];
    {
        let header = packet.get_mut(..IPV4_HEADER_LEN).ok_or_else(|| anyhow!("short IPv4 header"))?;
        let first = header.first_mut().ok_or_else(|| anyhow!("short IPv4 header"))?;
        *first = 0x45;
        let ttl = header.get_mut(8).ok_or_else(|| anyhow!("short IPv4 header"))?;
        *ttl = 64;
        let proto = header.get_mut(9).ok_or_else(|| anyhow!("short IPv4 header"))?;
        *proto = 17;
    }
    put_u16(&mut packet, 2, total_len_16)?;
    put_u16(&mut packet, 4, IPV4_PACKET_ID.fetch_add(1, Ordering::Relaxed))?;
    put_u16(&mut packet, 6, 0x4000)?;
    put_u16(&mut packet, 10, 0)?;
    let src_octets = src.octets();
    let dst_octets = dst.octets();
    let src_slot = packet.get_mut(12..16).ok_or_else(|| anyhow!("short IPv4 header"))?;
    src_slot.copy_from_slice(&src_octets);
    let dst_slot = packet.get_mut(16..20).ok_or_else(|| anyhow!("short IPv4 header"))?;
    dst_slot.copy_from_slice(&dst_octets);
    let csum = ipv4_checksum(packet.get(..IPV4_HEADER_LEN).ok_or_else(|| anyhow!("short IPv4 header"))?);
    put_u16(&mut packet, 10, csum)?;

    put_u16(&mut packet, IPV4_HEADER_LEN, src_port)?;
    put_u16(&mut packet, IPV4_HEADER_LEN + 2, dst_port)?;
    put_u16(&mut packet, IPV4_HEADER_LEN + 4, udp_len)?;
    put_u16(&mut packet, IPV4_HEADER_LEN + 6, 0)?;
    let payload_slot = packet.get_mut(IPV4_HEADER_LEN + UDP_HEADER_LEN..).ok_or_else(|| anyhow!("short packet"))?;
    payload_slot.copy_from_slice(payload);

    let [l0, l1] = udp_len.to_be_bytes();
    let pseudo = [
        src_octets[0],
        src_octets[1],
        src_octets[2],
        src_octets[3],
        dst_octets[0],
        dst_octets[1],
        dst_octets[2],
        dst_octets[3],
        0,
        17,
        l0,
        l1,
    ];
    let udp = packet.get(IPV4_HEADER_LEN..).ok_or_else(|| anyhow!("short packet"))?;
    let udp_csum = checksum_parts(&[&pseudo, udp]);
    let udp_csum = if udp_csum == 0 { 0xffff } else { udp_csum };
    put_u16(&mut packet, IPV4_HEADER_LEN + 6, udp_csum)?;
    Ok(packet)
}

fn ipv4_checksum(data: &[u8]) -> u16 {
    checksum_parts(&[data])
}

fn parse_ipv4_udp(packet: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f).checked_mul(4)?;
    if ihl < IPV4_HEADER_LEN || *packet.get(9)? != 17 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
    if total_len < ihl.checked_add(UDP_HEADER_LEN)? || total_len > packet.len() {
        return None;
    }
    let src = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?);
    let dst = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?);
    let udp_start = ihl;
    let src_port = u16::from_be_bytes([*packet.get(udp_start)?, *packet.get(udp_start + 1)?]);
    let dst_port = u16::from_be_bytes([*packet.get(udp_start + 2)?, *packet.get(udp_start + 3)?]);
    let udp_len = usize::from(u16::from_be_bytes([*packet.get(udp_start + 4)?, *packet.get(udp_start + 5)?]));
    if udp_len < UDP_HEADER_LEN {
        return None;
    }
    let udp_end = udp_start.checked_add(udp_len)?;
    if udp_end > total_len {
        return None;
    }
    let payload = packet.get(udp_start + UDP_HEADER_LEN..udp_end)?;
    Some((src, src_port, dst, dst_port, payload))
}

async fn send_grease_stream_probe(connection: &quinn::Connection) -> Result<()> {
    let mut stream =
        connection.open_uni().await.map_err(|err| anyhow!("masque: failed to open migration probe stream: {err}"))?;
    stream.write_all(&[0x21, 0x00]).await.map_err(|err| anyhow!("masque: failed to write migration probe: {err}"))?;
    let _ = stream.finish();
    Ok(())
}

struct DisableWarmupSocket(Arc<AtomicBool>);

impl Drop for DisableWarmupSocket {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Makes a short-lived ordinary QUIC/TLS handshake on the exact UDP socket (and therefore the same
/// local port) that the main connection will use after the move. Stateful networks that drop a
/// QUIC flow whose beginning they have not seen allow the migrated short-header flow once a
/// normal ClientHello has opened the path. Nothing is sent after the handshake confirmation; the
/// temporary endpoint is gated off so it cannot touch the shared socket afterwards. Failure is
/// reported by the caller and never blocks the migration itself.
async fn warm_up_direct_path(
    runtime: Arc<dyn quinn::Runtime>,
    client_config: quinn::ClientConfig,
    remote: SocketAddr,
    server_name: &str,
    warmup_socket: std::net::UdpSocket,
    ctx: &CancellationToken,
) -> Result<()> {
    let enabled = Arc::new(AtomicBool::new(true));
    let inner = match runtime.wrap_udp_socket(warmup_socket) {
        Ok(inner) => inner,
        Err(err) => {
            enabled.store(false, Ordering::Release);
            return Err(anyhow!("masque: failed to wrap warm-up socket: {err}"));
        }
    };
    let socket: Arc<dyn AsyncUdpSocket> = Arc::new(GuardedUdpSocket { inner, enabled: Arc::clone(&enabled) });
    let mut endpoint =
        match quinn::Endpoint::new_with_abstract_socket(masque_endpoint_config(), None, socket, Arc::clone(&runtime)) {
            Ok(endpoint) => endpoint,
            Err(err) => {
                enabled.store(false, Ordering::Release);
                return Err(anyhow!("masque: failed to create warm-up endpoint: {err}"));
            }
        };
    endpoint.set_default_client_config(client_config);
    let connecting = match endpoint.connect(remote, server_name) {
        Ok(connecting) => connecting,
        Err(err) => {
            enabled.store(false, Ordering::Release);
            return Err(anyhow!("masque: warm-up connect failed: {err}"));
        }
    };
    let connection = tokio::select! {
        result = tokio::time::timeout(HELPER_WARMUP_TIMEOUT, connecting) => match result {
            Ok(Ok(connection)) => connection,
            Ok(Err(err)) => {
                enabled.store(false, Ordering::Release);
                return Err(anyhow!("masque: warm-up handshake failed: {err}"));
            }
            Err(_) => {
                enabled.store(false, Ordering::Release);
                return Err(anyhow!(
                    "masque: warm-up handshake timed out after {}ms",
                    HELPER_WARMUP_TIMEOUT.as_millis()
                ));
            }
        },
        () = ctx.cancelled() => {
            enabled.store(false, Ordering::Release);
            return Err(context_canceled());
        }
    };
    // Declared after the connection and endpoint so the gate closes before either is dropped;
    // quinn must not send a close or a late retransmit on the socket the main connection takes over.
    let _disable = DisableWarmupSocket(Arc::clone(&enabled));
    let confirmed = tokio::select! {
        result = tokio::time::timeout(HELPER_WARMUP_TIMEOUT, async {
            loop {
                if connection.stats().frame_rx.handshake_done > 0 {
                    return Ok(());
                }
                if let Some(reason) = connection.close_reason() {
                    return Err(anyhow!("masque: warm-up connection closed before confirmation: {reason}"));
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                    () = ctx.cancelled() => return Err(context_canceled()),
                }
            }
        }) => match result {
            Ok(inner) => inner,
            Err(_) => Err(anyhow!(
                "masque: warm-up handshake was not confirmed within {}ms",
                HELPER_WARMUP_TIMEOUT.as_millis()
            )),
        },
        () = ctx.cancelled() => Err(context_canceled()),
    };
    confirmed
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelperStrategy {
    Socks5Udp,
    Socks5ConnectH2,
    HttpConnectH2,
}

enum HelperSocket {
    Socks5(Arc<Socks5UdpSocket>),
    H2(Arc<H2BridgeUdpSocket>),
}

impl HelperSocket {
    fn as_async_udp(&self) -> Arc<dyn AsyncUdpSocket> {
        match self {
            Self::Socks5(socket) => {
                let socket: Arc<Socks5UdpSocket> = Arc::clone(socket);
                let socket: Arc<dyn AsyncUdpSocket> = socket;
                socket
            }
            Self::H2(socket) => {
                let socket: Arc<H2BridgeUdpSocket> = Arc::clone(socket);
                let socket: Arc<dyn AsyncUdpSocket> = socket;
                socket
            }
        }
    }

    fn shutdown(&self) {
        match self {
            Self::Socks5(socket) => socket.shutdown(),
            Self::H2(socket) => socket.shutdown(),
        }
    }
}

/// A socket the quinn endpoint keeps using while its underlying path changes from the helper to
/// the direct line. The QUIC connection is not told about the swap: Cloudflare WARP forbids active
/// migration (`disable_active_migration`), so no CID rotation or local-address notification is
/// sent. The server observes a path change like a NAT rebinding and validates it with
/// PATH_CHALLENGE; quinn answers from the direct path.
struct MovableUdpSocket {
    state: Mutex<MovableUdpState>,
    /// quinn sizes its receive buffers once, from the endpoint's initial socket. Include the
    /// direct socket's GRO capacity before the switch, or Linux UDP_GRO truncates every coalesced
    /// batch to the helper socket's single-datagram iovec.
    recv_segments: usize,
}

struct MovableUdpState {
    send: Arc<dyn AsyncUdpSocket>,
    direct: Option<Arc<dyn AsyncUdpSocket>>,
    old: Option<Arc<dyn AsyncUdpSocket>>,
    send_poller: Option<(Arc<dyn AsyncUdpSocket>, Pin<Box<dyn UdpPoller>>)>,
    recv_waker: Option<Waker>,
    send_waker: Option<Waker>,
}

impl MovableUdpSocket {
    fn new(initial: Arc<dyn AsyncUdpSocket>, direct: &Arc<dyn AsyncUdpSocket>) -> Self {
        let recv_segments = initial.max_receive_segments().max(direct.max_receive_segments());
        Self {
            recv_segments,
            state: Mutex::new(MovableUdpState {
                send: Arc::clone(&initial),
                direct: None,
                old: Some(initial),
                send_poller: None,
                recv_waker: None,
                send_waker: None,
            }),
        }
    }

    fn switch_to_direct(&self, direct: Arc<dyn AsyncUdpSocket>) {
        let (recv_waker, send_waker) = {
            let mut state = self.state.lock();
            let old = std::mem::replace(&mut state.send, Arc::clone(&direct));
            state.direct = Some(direct);
            state.old = Some(old);
            state.send_poller = None;
            (state.recv_waker.take(), state.send_waker.take())
        };
        // Wake both quinn drivers: they may be parked on the helper socket's readiness, and the
        // next poll must register on the direct socket instead.
        if let Some(waker) = recv_waker {
            waker.wake();
        }
        if let Some(waker) = send_waker {
            waker.wake();
        }
    }

    fn clear_old(&self) {
        self.state.lock().old = None;
    }

    fn send_target(&self) -> Arc<dyn AsyncUdpSocket> {
        Arc::clone(&self.state.lock().send)
    }
}

impl core::fmt::Debug for MovableUdpSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("MovableUdpSocket")
            .field("local", &state.send.local_addr().ok())
            .field("switched", &state.direct.is_some())
            .finish_non_exhaustive()
    }
}

struct MovableUdpPoller(Arc<MovableUdpSocket>);

impl core::fmt::Debug for MovableUdpPoller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MovableUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for MovableUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.state.lock();
        let current = Arc::clone(&state.send);
        let needs_new = match state.send_poller.as_ref() {
            Some((owner, _)) => !Arc::ptr_eq(owner, &current),
            None => true,
        };
        if needs_new {
            let poller = Arc::clone(&current).create_io_poller();
            state.send_poller = Some((current, poller));
        }
        state.send_waker = Some(cx.waker().clone());
        let result = match state.send_poller.as_mut() {
            Some((_, poller)) => poller.as_mut().poll_writable(cx),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "masque: movable socket has no send target",
            ))),
        };
        drop(state);
        result
    }
}

impl AsyncUdpSocket for MovableUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MovableUdpPoller(self))
    }

    fn try_send(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        self.send_target().try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (direct, old) = {
            let state = self.state.lock();
            (state.direct.clone(), state.old.clone())
        };
        if let Some(direct) = direct {
            match direct.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.clear_old();
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Ok(_)) | Poll::Pending => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        let Some(old) = old else {
            return if self.state.lock().direct.is_some() {
                Poll::Pending
            } else {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "masque: movable socket closed")))
            };
        };
        match old.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => {
                let mut state = self.state.lock();
                state.old = None;
                if state.direct.is_some() { Poll::Pending } else { Poll::Ready(Err(err)) }
            }
            Poll::Pending => {
                self.state.lock().recv_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.send_target().local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.send_target().max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.recv_segments
    }

    fn may_fragment(&self) -> bool {
        self.send_target().may_fragment()
    }
}

/// Wraps a socket used by the one-shot direct-path warm-up handshake. Once the handshake ends the
/// gate is closed so the abandoned endpoint cannot read or write the socket that the main
/// connection now owns.
struct GuardedUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    enabled: Arc<AtomicBool>,
}

impl core::fmt::Debug for GuardedUdpSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardedUdpSocket")
            .field("enabled", &self.enabled.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

struct GuardedUdpPoller {
    socket: Arc<GuardedUdpSocket>,
    poller: Option<Pin<Box<dyn UdpPoller>>>,
}

impl core::fmt::Debug for GuardedUdpPoller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardedUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for GuardedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.socket.enabled.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        let this = self.get_mut();
        let inner = Arc::clone(&this.socket.inner);
        if this.poller.is_none() {
            this.poller = Some(inner.create_io_poller());
        }
        match this.poller.as_mut() {
            Some(poller) => poller.as_mut().poll_writable(cx),
            None => Poll::Pending,
        }
    }
}

impl AsyncUdpSocket for GuardedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(GuardedUdpPoller { socket: self, poller: None })
    }

    fn try_send(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "masque: warm-up socket closed"));
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if !self.enabled.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

struct Socks5UdpSocket {
    udp: tokio::net::UdpSocket,
    relay: SocketAddr,
    remote: SocketAddr,
    dest: socks5t::Addr,
    cancel: CancellationToken,
    watcher: Mutex<Option<tokio::task::JoinHandle<()>>>,
    failed: Arc<AtomicBool>,
    waker: Arc<Mutex<Option<Waker>>>,
    send_buf: Mutex<Vec<u8>>,
    recv_buf: Mutex<Vec<u8>>,
}

impl Socks5UdpSocket {
    fn shutdown(&self) {
        self.cancel.cancel();
        let watcher = self.watcher.lock().take();
        if let Some(watcher) = watcher {
            watcher.abort();
        }
    }
}

impl Drop for Socks5UdpSocket {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl core::fmt::Debug for Socks5UdpSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Socks5UdpSocket")
            .field("local", &self.udp.local_addr().ok())
            .field("relay", &self.relay)
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

struct Socks5UdpPoller {
    socket: Arc<Socks5UdpSocket>,
}

impl core::fmt::Debug for Socks5UdpPoller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Socks5UdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for Socks5UdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.socket.udp.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Socks5UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Socks5UdpPoller { socket: self })
    }

    fn try_send(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "masque: socks5 helper association closed"));
        }
        let mut buffer = self.send_buf.lock();
        buffer.clear();
        buffer.extend_from_slice(&[0, 0, 0]);
        buffer.extend_from_slice(&self.dest.0);
        buffer.extend_from_slice(transmit.contents);
        let result = self.udp.try_send_to(&buffer, self.relay);
        drop(buffer);
        result.map(|_| ())
    }

    #[expect(
        clippy::significant_drop_tightening,
        reason = "the SOCKS5 receive buffer stays locked across retries that reuse it"
    )]
    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.failed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "masque: socks5 helper association closed",
            )));
        }
        *self.waker.lock() = Some(cx.waker().clone());
        if self.failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "masque: socks5 helper association closed",
            )));
        }
        let mut scratch = self.recv_buf.lock();
        loop {
            let mut read_buf = ReadBuf::new(scratch.as_mut_slice());
            match self.udp.poll_recv_from(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(_)) => {
                    let Ok((addr, payload)) = socks5t::decode_udp_packet(read_buf.filled()) else {
                        continue;
                    };
                    let Some(udp) = addr.udp_addr() else { continue };
                    let from = SocketAddr::new(udp.ip, udp.port);
                    if from != self.remote {
                        continue;
                    }
                    let Some(out) = bufs.first_mut().and_then(|buf| buf.get_mut(..payload.len())) else {
                        continue;
                    };
                    out.copy_from_slice(payload);
                    let Some(meta_slot) = meta.first_mut() else {
                        return Poll::Ready(Err(io::Error::other("masque: no receive metadata slot")));
                    };
                    *meta_slot = RecvMeta {
                        addr: self.remote,
                        len: payload.len(),
                        stride: payload.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

/// A `quinn::AsyncUdpSocket` over the dialer's UDP `Datagram`, so a MASQUE h3
/// handshake can travel through `dialer-proxy` (for example a DE VLESS node)
/// instead of binding a direct socket on the router.
struct ProxyDatagramSocket {
    local_addr: SocketAddr,
    send: Mutex<PollSender<(Vec<u8>, SocketAddr)>>,
    recv: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    datagram: Arc<dyn Datagram>,
    cancel: CancellationToken,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl core::fmt::Debug for ProxyDatagramSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyDatagramSocket").field("local_addr", &self.local_addr).finish_non_exhaustive()
    }
}

impl ProxyDatagramSocket {
    fn new(datagram: Box<dyn Datagram>, local_addr: SocketAddr) -> Arc<Self> {
        let datagram: Arc<dyn Datagram> = Arc::from(datagram);
        let cancel = CancellationToken::new();
        let (recv_tx, recv_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(1024);
        let (send_tx, mut send_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(1024);

        let recv_conn = Arc::clone(&datagram);
        let recv_cancel = cancel.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    () = recv_cancel.cancelled() => break,
                    result = recv_conn.recv_from(&mut buf) => match result {
                        Ok((n, addr)) => {
                            let Some(payload) = buf.get(..n) else { continue };
                            if recv_tx.send((payload.to_vec(), addr)).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            debugln!("masque: dialer-proxy udp receive failed: {err}");
                            break;
                        }
                    }
                }
            }
        });

        let send_conn = Arc::clone(&datagram);
        let send_cancel = cancel.clone();
        let send_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = send_cancel.cancelled() => break,
                    item = send_rx.recv() => {
                        let Some((data, addr)) = item else { break };
                        if let Err(err) = send_conn.send_to(&data, addr).await {
                            debugln!("masque: dialer-proxy udp send failed: {err}");
                            break;
                        }
                    }
                }
            }
        });

        Arc::new(Self {
            local_addr,
            send: Mutex::new(PollSender::new(send_tx)),
            recv: Mutex::new(recv_rx),
            datagram,
            cancel,
            tasks: Mutex::new(vec![recv_task, send_task]),
        })
    }

    fn shutdown(&self) {
        self.cancel.cancel();
        let _ = self.datagram.close();
    }
}

impl Drop for ProxyDatagramSocket {
    fn drop(&mut self) {
        self.shutdown();
        let tasks = {
            let mut tasks = self.tasks.lock();
            tasks.drain(..).collect::<Vec<_>>()
        };
        for task in tasks {
            task.abort();
        }
    }
}

impl AsyncUdpSocket for ProxyDatagramSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ProxyDatagramPoller(self))
    }

    fn try_send(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "packet conn closed"));
        }
        let mut guard = self.send.lock();
        let waker = futures::task::noop_waker();
        let mut cx = TaskContext::from_waker(&waker);
        match guard.poll_reserve(&mut cx) {
            Poll::Ready(Ok(())) => guard
                .send_item((transmit.contents.to_vec(), transmit.destination))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "packet conn closed")),
            Poll::Ready(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "packet conn closed")),
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "send buffer full")),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "packet conn closed")));
        }
        let mut rx = self.recv.lock();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((data, addr))) => {
                let (Some(buf), Some(meta_slot)) = (bufs.first_mut(), meta.first_mut()) else {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "no receive buffer")));
                };
                let len = data.len().min(buf.len());
                let (Some(src), Some(dst)) = (data.get(..len), buf.get_mut(..len)) else {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "datagram is too short")));
                };
                dst.copy_from_slice(src);
                *meta_slot = RecvMeta { addr, len, stride: len, ecn: None, dst_ip: None };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "packet conn closed"))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

struct ProxyDatagramPoller(Arc<ProxyDatagramSocket>);

impl core::fmt::Debug for ProxyDatagramPoller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyDatagramPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for ProxyDatagramPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.0.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "packet conn closed")));
        }
        let mut guard = self.0.send.lock();
        guard.poll_reserve(cx).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "packet conn closed"))
    }
}

struct H2BridgeUdpSocket {
    local_addr: SocketAddr,
    remote: SocketAddr,
    remote_ipv4: Ipv4Addr,
    local_ipv4: Ipv4Addr,
    local_port: u16,
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
    outbound: Mutex<PollSender<Vec<u8>>>,
    failed: Arc<AtomicBool>,
    cancel: CancellationToken,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    h2_conn: client_h2::H2ClientConn,
}

impl H2BridgeUdpSocket {
    fn new(
        local_addr: SocketAddr,
        remote: SocketAddr,
        remote_ipv4: Ipv4Addr,
        local_ipv4: Ipv4Addr,
        local_port: u16,
        ip_conn: Arc<dyn IpConn>,
        h2_conn: client_h2::H2ClientConn,
    ) -> Self {
        let (in_tx, in_rx) = mpsc::channel(H2_DATAGRAM_QUEUE);
        let (out_tx, out_rx) = mpsc::channel(H2_DATAGRAM_QUEUE);
        let cancel = CancellationToken::new();
        let failed = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn(h2_reader_task(
            Arc::clone(&ip_conn),
            in_tx,
            local_port,
            remote_ipv4,
            remote.port(),
            Arc::clone(&failed),
            cancel.clone(),
        ));
        let writer = tokio::spawn(h2_writer_task(ip_conn, out_rx, Arc::clone(&failed), cancel.clone()));
        Self {
            local_addr,
            remote,
            remote_ipv4,
            local_ipv4,
            local_port,
            inbound: Mutex::new(in_rx),
            outbound: Mutex::new(PollSender::new(out_tx)),
            failed,
            cancel,
            tasks: Mutex::new(vec![reader, writer]),
            h2_conn,
        }
    }

    fn shutdown(&self) {
        self.cancel.cancel();
        let _ = self.h2_conn.close();
        let tasks = {
            let mut tasks = self.tasks.lock();
            tasks.drain(..).collect::<Vec<_>>()
        };
        for task in tasks {
            task.abort();
        }
    }
}

impl Drop for H2BridgeUdpSocket {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl core::fmt::Debug for H2BridgeUdpSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("H2BridgeUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("remote", &self.remote)
            .field("failed", &self.failed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

async fn h2_reader_task(
    ip_conn: Arc<dyn IpConn>,
    tx: mpsc::Sender<Vec<u8>>,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    failed: Arc<AtomicBool>,
    cancel: CancellationToken,
) {
    loop {
        // NOT cancel-safe: cancellation only happens while the whole H2 tunnel is torn down.
        let packet = tokio::select! {
            () = cancel.cancelled() => return,
            result = ip_conn.read_packet() => match result {
                Ok(packet) => packet,
                Err(err) => {
                    debugln!("masque: http helper tunnel read failed: {err}");
                    failed.store(true, Ordering::Release);
                    return;
                }
            },
        };
        let Some((src, src_port, _dst, dst_port, payload)) = parse_ipv4_udp(&packet) else {
            continue;
        };
        if src != remote_ip || src_port != remote_port || dst_port != local_port {
            continue;
        }
        let payload = payload.to_vec();
        tokio::select! {
            () = cancel.cancelled() => return,
            result = tx.send(payload) => if result.is_err() { return; }
        }
    }
}

async fn h2_writer_task(
    ip_conn: Arc<dyn IpConn>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    failed: Arc<AtomicBool>,
    cancel: CancellationToken,
) {
    loop {
        let packet = tokio::select! {
            () = cancel.cancelled() => return,
            packet = rx.recv() => packet,
        };
        let Some(mut packet) = packet else {
            return;
        };
        if let Err(err) = ip_conn.write_packet(&mut packet).await {
            debugln!("masque: http helper tunnel write failed: {err}");
            failed.store(true, Ordering::Release);
            return;
        }
    }
}

struct H2BridgePoller(Arc<H2BridgeUdpSocket>);

impl core::fmt::Debug for H2BridgePoller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("H2BridgePoller").finish_non_exhaustive()
    }
}

impl UdpPoller for H2BridgePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.0.failed.load(Ordering::Acquire) || self.0.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed")));
        }
        let mut guard = self.0.outbound.lock();
        match guard.poll_reserve(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => {
                self.0.failed.store(true, Ordering::Release);
                Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncUdpSocket for H2BridgeUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(H2BridgePoller(self))
    }

    fn try_send(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed"));
        }
        let packet =
            build_ipv4_udp(self.local_ipv4, self.local_port, self.remote_ipv4, self.remote.port(), transmit.contents)
                .map_err(io::Error::other)?;
        let mut guard = self.outbound.lock();
        let waker = futures::task::noop_waker();
        let mut cx = TaskContext::from_waker(&waker);
        match guard.poll_reserve(&mut cx) {
            Poll::Ready(Ok(())) => {
                if matches!(guard.send_item(packet), Ok(())) {
                    Ok(())
                } else {
                    self.failed.store(true, Ordering::Release);
                    Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed"))
                }
            }
            Poll::Ready(Err(_)) => {
                self.failed.store(true, Ordering::Release);
                Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed"))
            }
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "masque: http helper send queue full")),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.failed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "masque: http helper tunnel closed")));
        }
        let mut receiver = self.inbound.lock();
        loop {
            match Pin::new(&mut *receiver).poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "masque: http helper tunnel closed",
                    )));
                }
                Poll::Ready(Some(packet)) => {
                    let Some(out) = bufs.first_mut().and_then(|buf| buf.get_mut(..packet.len())) else {
                        continue;
                    };
                    out.copy_from_slice(&packet);
                    let Some(meta_slot) = meta.first_mut() else {
                        return Poll::Ready(Err(io::Error::other("masque: no receive metadata slot")));
                    };
                    *meta_slot = RecvMeta {
                        addr: self.remote,
                        len: packet.len(),
                        stride: packet.len(),
                        ecn: None,
                        dst_ip: Some(IpAddr::V4(self.local_ipv4)),
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

/// The QUIC config field subset this file sets.
#[derive(Clone, Debug)]
struct MasqueQuicConfig {
    enable_datagrams: bool,
    initial_packet_size: u16,
    keep_alive_period: Duration,
}

struct TunRead {
    lock: tokio::sync::Semaphore,
    pending: Mutex<VecDeque<Vec<u8>>>,
}

impl TunRead {
    fn new() -> Self {
        Self { lock: tokio::sync::Semaphore::new(1), pending: Mutex::new(VecDeque::new()) }
    }
}

enum TunBatch<'a> {
    Buffered(Vec<&'a mut [u8]>),
    Pending(Vec<Vec<u8>>),
}

/// Configuration a MASQUE tunnel generation builds its userspace IP stack from.
struct TunSpec {
    ip_stack: IpStackOption,
    prefixes: Vec<IpNet>,
    fallback_mtu: u32,
}

impl TunSpec {
    fn build(&self, mtu: u32) -> Result<Arc<dyn IpStack>> {
        new_ip_stack(self.ip_stack.clone(), self.prefixes.clone(), mtu).map_err(|e| anyhow!("create device: {e}"))
    }

    fn has_ipv6(&self) -> bool {
        self.prefixes.iter().any(|prefix| matches!(prefix.addr(), IpAddr::V6(_)))
    }
}

/// One IP stack slot, with the cancellation token of the tunnel generation that owns it.
/// `run_ctx` is `None` while the stack is waiting for its first handshake.
struct TunDeviceSlot {
    device: Arc<dyn IpStack>,
    run_ctx: Option<CancellationToken>,
}

pub struct Masque {
    self_weak: Weak<Self>,
    base: Base,
    tls_config: TlsConfig,
    quic_tls_config: Option<TlsConfig>,
    quic_config: MasqueQuicConfig,
    /// The IP stack slot; `None` between generations and after teardown retired the previous
    /// stack.
    tun_device: Mutex<Option<TunDeviceSlot>>,
    tun_spec: Option<TunSpec>,
    resolver: std::sync::OnceLock<SharedResolver>,
    uri: String,
    h2_transport: Option<H2Transport>,
    l4_client: Option<Arc<L4Client>>,
    /// Dedicated client for exit-country lookups so a probe connection never shares streams with
    /// proxied traffic.
    exit_l4_client: Option<Arc<L4Client>>,
    helper: Option<HelperProxy>,
    helper_dialer: Arc<Dialer>,
    helper_handshake_limit: Arc<tokio::sync::Semaphore>,
    timeouts: MasqueTimeouts,
    exit_policy: Option<ExitPolicy>,
    exit_verified_epoch: Mutex<Option<u64>>,
    exit_check_lock: tokio::sync::Mutex<()>,
    exit_monitor_started: AtomicBool,

    run_ctx: CancellationToken,
    run_lock: Arc<tokio::sync::Semaphore>,
    tun_read: Arc<TunRead>,

    congestion_controller: CongestionController,

    option: MasqueOption,
}

impl core::fmt::Debug for Masque {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `base` and `tls_config` have no `Debug`; the pinned key and the TLS config stay unprinted.
        f.debug_struct("Masque")
            .field("name", &self.base.name)
            .field("addr", &self.base.addr)
            .field("uri", &self.uri)
            .field("congestion_controller", &self.congestion_controller)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct MasqueOption {
    #[serde(flatten)]
    pub basic: BasicOption,
    #[serde(rename = "name", default)]
    pub name: String,
    #[serde(rename = "server", default)]
    pub server: String,
    #[serde(rename = "port", default)]
    pub port: i32,
    #[serde(rename = "private-key", default)]
    pub private_key: String,
    #[serde(rename = "public-key", default)]
    pub public_key: String,
    #[serde(rename = "ip", default)]
    pub ip: String,
    #[serde(rename = "ipv6", default)]
    pub ipv6: String,
    #[serde(rename = "uri", default)]
    pub uri: String,
    #[serde(rename = "sni", default)]
    pub sni: String,
    #[serde(rename = "mtu", default)]
    pub mtu: i32,
    #[serde(rename = "initial-mtu", default)]
    pub initial_mtu: i32,
    #[serde(rename = "udp", default)]
    pub udp: bool,
    #[serde(rename = "handshake-timeout", default)]
    pub handshake_timeout: i32,
    #[serde(rename = "skip-cert-verify", default)]
    pub skip_cert_verify: bool,
    /// Placeholder: MASQUE does not verify certificate names.
    #[serde(rename = "name-cert-verify", default)]
    pub name_cert_verify: String,
    #[serde(rename = "network", default)]
    pub network: String,
    #[serde(rename = "congestion-controller", default)]
    pub congestion_controller: String,
    #[serde(rename = "cwnd", default)]
    pub cwnd: i32,
    #[serde(rename = "bbr-profile", default)]
    pub bbr_profile: String,
    #[serde(rename = "ip-stack", default)]
    pub ip_stack: IpStackOption,
    #[serde(rename = "remote-dns-resolve", default)]
    pub remote_dns_resolve: bool,
    #[serde(rename = "dns", default)]
    pub dns: Vec<String>,
    #[serde(rename = "handshake-via", default)]
    pub handshake_via: String,
    #[serde(rename = "exit-loc", default)]
    pub exit_loc: String,
    #[serde(rename = "l4-connections", default)]
    pub l4_connections: i32,
    /// Milliseconds for establishing the helper connection; 0 uses the built-in default (4s).
    #[serde(rename = "helper-setup-timeout-ms", default)]
    pub helper_setup_timeout_ms: i32,
    /// Milliseconds for the QUIC handshake through the helper; 0 uses the built-in default (2200ms).
    #[serde(rename = "helper-handshake-timeout-ms", default)]
    pub helper_handshake_timeout_ms: i32,
    /// Helper attempts before giving up; 0 uses the built-in default (4).
    #[serde(rename = "helper-max-attempts", default)]
    pub helper_max_attempts: i32,
    /// Milliseconds between helper retry attempts; 0 uses the built-in default (250ms).
    #[serde(rename = "helper-retry-backoff-ms", default)]
    pub helper_retry_backoff_ms: i32,
    /// Milliseconds allowed for helper-to-direct QUIC migration; 0 uses the built-in default (10s).
    #[serde(rename = "migrate-timeout-ms", default)]
    pub migrate_timeout_ms: i32,
    /// Milliseconds to wait for QUIC path MTU settling; 0 uses the built-in default (2s).
    #[serde(rename = "mtu-settle-timeout-ms", default)]
    pub mtu_settle_timeout_ms: i32,
    /// Milliseconds between QUIC path MTU monitor checks; 0 uses the built-in default (2s).
    #[serde(rename = "mtu-monitor-interval-ms", default)]
    pub mtu_monitor_interval_ms: i32,
}

impl core::fmt::Debug for MasqueOption {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `basic` has no `Debug`; the two keys are never printed.
        f.debug_struct("MasqueOption")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("ip", &self.ip)
            .field("ipv6", &self.ipv6)
            .field("uri", &self.uri)
            .field("sni", &self.sni)
            .field("mtu", &self.mtu)
            .field("initial_mtu", &self.initial_mtu)
            .field("udp", &self.udp)
            .field("network", &self.network)
            .field("congestion_controller", &self.congestion_controller)
            .field("cwnd", &self.cwnd)
            .field("handshake_via", &!self.handshake_via.trim().is_empty())
            .field("exit_loc", &self.exit_loc)
            .field("l4_connections", &self.l4_connections)
            .finish_non_exhaustive()
    }
}

impl MasqueOption {
    pub fn prefixes(&self) -> Result<Vec<IpNet>> {
        let mut local_prefixes = Vec::with_capacity(2);
        if !self.ip.is_empty() {
            let ip_str = if self.ip.contains('/') { self.ip.clone() } else { format!("{}/32", self.ip) };
            let prefix = ip_str.parse::<IpNet>().map_err(|e| anyhow!("ip address parse error: {e}"))?;
            local_prefixes.push(prefix);
        }
        if !self.ipv6.is_empty() {
            let ip_str = if self.ipv6.contains('/') { self.ipv6.clone() } else { format!("{}/128", self.ipv6) };
            let prefix = ip_str.parse::<IpNet>().map_err(|e| anyhow!("ipv6 address parse error: {e}"))?;
            local_prefixes.push(prefix);
        }
        if local_prefixes.is_empty() {
            return Err(anyhow!("missing local address"));
        }
        Ok(local_prefixes)
    }
}

/// The TLS dial for `network: h2`: the plain conn comes from `dialer`, TLS runs over it, and the
/// result is the TLS conn the H2 client expects. `None` for other networks.
fn build_h2_transport(
    option: &MasqueOption,
    tls_config: &mut TlsConfig,
    dialer: &Arc<dyn CDialer>,
    addr: &str,
) -> Option<H2Transport> {
    if option.network != "h2" {
        return None;
    }
    tls_config.config.alpn_protocols = vec![b"h2".to_vec()];
    let dial_tls: DialTlsFn = {
        let dialer = Arc::clone(dialer);
        let addr = addr.to_owned();
        let tls_client_config = Arc::new(tls_config.config.clone());
        let server_name = tls_config.server_name.clone();
        Arc::new(
            move |ctx: CancellationToken,
                  _network: &'static str,
                  _addr: String|
                  -> BoxFuture<'static, Result<Box<dyn Conn>>> {
                let dialer = Arc::clone(&dialer);
                let addr = addr.clone();
                let tls_client_config = Arc::clone(&tls_client_config);
                let server_name = server_name.clone();
                Box::pin(async move {
                    let conn = dialer.dial_context(&ctx, "tcp", &addr).await?;
                    // S11: remove with std-compat (murmur_transport_masque::client_h2::DialTlsFn still returns old murmur_std_compat::net::Conn)
                    let conn: Box<dyn Conn> = Box::new(StreamAsOldConn::new(conn));
                    let connector = tokio_rustls::TlsConnector::from(tls_client_config);
                    let tls_stream = connector.connect(server_name, conn).await.map_err(|e| anyhow!("{e}"))?;
                    let conn: Box<dyn Conn> = Box::new(H2TlsStream { inner: Mutex::new(tls_stream) });
                    Ok(conn)
                })
            },
        )
    };
    let Http2Config { ping_timeout, .. } = Http2Config::default();
    let http2 = Http2Config { send_ping_timeout: Some(Duration::from_secs(30)), ping_timeout };
    Some(H2Transport::new(dial_tls, http2))
}

/// The TUN device `Masque` runs on, plus whether any local prefix is IPv6. L4 proxy mode uses the
/// L4 client for TCP; when UDP is enabled and a local prefix is configured, it keeps a CONNECT-IP
/// TUN stack for UDP so the fast L4 TCP path and UDP can coexist.
fn build_tun_spec(
    option: &MasqueOption,
    ip_stack_option: IpStackOption,
    l4proxy: bool,
    fallback_mtu: u32,
    base: &mut Base,
) -> Result<(Option<TunSpec>, bool)> {
    if l4proxy {
        if !option.udp {
            return Ok((None, true));
        }
        let prefixes = match option.prefixes() {
            Ok(prefixes) if !prefixes.is_empty() => prefixes,
            _ => {
                warnln!("[Masque]({}) L4 proxy UDP fallback requires ip/ipv6 prefixes; UDP stays disabled", base.name);
                base.udp = false;
                return Ok((None, true));
            }
        };
        let has6 = prefixes.iter().any(|address| !matches!(address.addr(), IpAddr::V4(_)));
        return Ok((Some(TunSpec { ip_stack: ip_stack_option, prefixes, fallback_mtu }), has6));
    }
    let prefixes = option.prefixes()?;
    if prefixes.is_empty() {
        return Err(anyhow!("missing local address"));
    }
    let has6 = prefixes.iter().any(|address| !matches!(address.addr(), IpAddr::V4(_)));
    Ok((Some(TunSpec { ip_stack: ip_stack_option, prefixes, fallback_mtu }), has6))
}

impl Masque {
    #[expect(
        clippy::too_many_lines,
        reason = "configuration validation and adapter wiring share one construction path"
    )]
    pub fn new(option: MasqueOption) -> Result<Arc<Self>> {
        if option.handshake_timeout < 0 {
            return Err(anyhow!("masque handshake timeout must be non-negative"));
        }
        let timeouts = MasqueTimeouts::from_option(&option)?;
        let l4_connections = match option.l4_connections {
            value if value < 0 => return Err(anyhow!("masque l4-connections must not be negative")),
            0 => DEFAULT_L4_CONNECTIONS,
            value => usize::try_from(value)
                .ok()
                .filter(|&value| value <= MAX_L4_CONNECTIONS)
                .ok_or_else(|| anyhow!("masque l4-connections must not exceed {MAX_L4_CONNECTIONS}"))?,
        };
        let mut ip_stack_option = option.ip_stack.clone();
        ip_stack_option.normalize();
        ip_stack_option.validate()?;

        let mut base = Base::new(BaseOption {
            name: option.name.clone(),
            addr: join_host_port(&option.server, option.port),
            type_: AdapterType::MASQUE,
            provider_name: option.basic.provider_name.clone(),
            udp: option.udp,
            interface: option.basic.interface.clone(),
            routing_mark: option.basic.routing_mark,
            prefer: option.basic.ip_version,
            xudp: false,
            tfo: false,
            mptcp: false,
        });
        let dialer = option.basic.new_dialer(base.dial_options());
        base.dialer = Some(Arc::clone(&dialer));

        let run_ctx = CancellationToken::new();

        let priv_key_der =
            BASE64_STANDARD.decode(&option.private_key).map_err(|e| anyhow!("failed to decode private key: {e}"))?;
        let priv_key = EcdsaPrivateKey::parse_ec_private_key(&priv_key_der)
            .map_err(|e| anyhow!("failed to parse private key: {e}"))?;

        let pub_key_der =
            BASE64_STANDARD.decode(&option.public_key).map_err(|e| anyhow!("failed to decode public key: {e}"))?;
        // A type assertion after the parse has no counterpart: `EcdsaPublicKey::parse_pkix_public_key`
        // already only succeeds for EC keys, so that assertion has no separate failure mode left to
        // preserve here (see DEVIATIONS).
        let ec_pub_key = EcdsaPublicKey::parse_pkix_public_key(&pub_key_der)
            .map_err(|e| anyhow!("failed to parse public key: {e}"))?;

        let l4proxy = option.network == "h3-l4proxy";
        if l4proxy && option.l4_connections == 0 {
            warnln!(
                "[Masque]({}) l4-connections is not set; using safe default {DEFAULT_L4_CONNECTIONS}; increase it in config (up to {MAX_L4_CONNECTIONS}) if you expect a throughput gain",
                option.name
            );
        }

        let helper = if option.handshake_via.trim().is_empty() {
            None
        } else {
            if option.network == "h2" {
                return Err(anyhow!("masque handshake-via requires HTTP/3 and cannot be used with network h2"));
            }
            Some(HelperProxy::parse(&option.handshake_via)?)
        };
        let exit_policy = if option.exit_loc.trim().is_empty() {
            None
        } else {
            if !l4proxy {
                return Err(anyhow!("masque exit-loc requires network h3-l4proxy"));
            }
            ExitPolicy::parse(&option.exit_loc)?
        };

        let uri = if option.uri.is_empty() { CONNECT_URI.to_owned() } else { option.uri.clone() };

        let sni = if !option.sni.is_empty() {
            option.sni.clone()
        } else if l4proxy {
            L4_CONNECT_SNI.to_owned()
        } else {
            CONNECT_SNI.to_owned()
        };

        let mut tls_config = prepare_tls_config(&priv_key, &ec_pub_key, &sni, option.skip_cert_verify)
            .map_err(|e| anyhow!("failed to prepare TLS config: {e}\n"))?;
        let quic_tls_config = if option.network == "h2" {
            None
        } else {
            Some(
                prepare_quic_tls_config(&priv_key, &ec_pub_key, &sni, option.skip_cert_verify)
                    .map_err(|e| anyhow!("failed to prepare QUIC TLS config: {e}\n"))?,
            )
        };

        let h2_transport = build_h2_transport(&option, &mut tls_config, &dialer, &base.addr);
        let helper_dialer = Arc::new(new_dialer(base.dial_options()));

        let initial_packet_size: u16 = match option.initial_mtu {
            0 => 1242,
            value if (1200..=1452).contains(&value) => {
                u16::try_from(value).map_err(|_| anyhow!("masque initial-mtu must be 0 or between 1200 and 1452"))?
            }
            _ => return Err(anyhow!("masque initial-mtu must be 0 or between 1200 and 1452")),
        };
        let quic_config = MasqueQuicConfig {
            enable_datagrams: true,
            initial_packet_size,
            keep_alive_period: MASQUE_KEEP_ALIVE_PERIOD,
        };

        let fallback_mtu = match option.mtu {
            0 => 1280,
            value if (68..=i32::from(u16::MAX)).contains(&value) => value.cast_unsigned(),
            _ => return Err(anyhow!("masque mtu must be 0 or between 68 and 65535")),
        };

        let (tun_spec, has6) = build_tun_spec(&option, ip_stack_option, l4proxy, fallback_mtu, &mut base)?;
        let has_exit_policy = exit_policy.is_some();

        let outbound = Arc::new_cyclic(|self_weak: &Weak<Self>| {
            let (l4_client, exit_l4_client) = if l4proxy {
                let dial_fn: DialQuicFn = {
                    let self_weak = Weak::clone(self_weak);
                    Arc::new(
                        move |ctx: CancellationToken| -> BoxFuture<
                            'static,
                            Result<(Box<dyn PacketConn>, quinn::Connection, Option<MigrateQuicFn>)>,
                        > {
                            let self_weak = Weak::clone(&self_weak);
                            Box::pin(async move {
                                let masque = self_weak
                                    .upgrade()
                                    .ok_or_else(|| anyhow!("Masque: adapter dropped while in use"))?;
                                masque.dial_quic(&ctx).await
                            })
                        },
                    )
                };
                let traffic = Some(Arc::new(L4Client::new(run_ctx.clone(), Arc::clone(&dial_fn), l4_connections)));
                let exit = has_exit_policy.then(|| Arc::new(L4Client::new(run_ctx.clone(), dial_fn, 1)));
                (traffic, exit)
            } else {
                (None, None)
            };

            Self {
                self_weak: Weak::clone(self_weak),
                base,
                tls_config,
                quic_tls_config,
                quic_config,
                tun_device: Mutex::new(None),
                tun_spec,
                resolver: std::sync::OnceLock::new(),
                uri,
                h2_transport,
                l4_client,
                exit_l4_client,
                helper,
                helper_dialer,
                helper_handshake_limit: Arc::new(tokio::sync::Semaphore::new(HELPER_MAX_CONCURRENT_HANDSHAKES)),
                timeouts,
                exit_policy,
                exit_verified_epoch: Mutex::new(None),
                exit_check_lock: tokio::sync::Mutex::new(()),
                exit_monitor_started: AtomicBool::new(false),
                run_ctx,
                run_lock: Arc::new(tokio::sync::Semaphore::new(1)),
                tun_read: Arc::new(TunRead::new()),
                congestion_controller: CongestionController::parse(&option.congestion_controller),
                option,
            }
        });

        outbound.install_resolvers(has6)?;

        Ok(outbound)
    }

    /// built only for `remote-dns-resolve` with a configured name server
    /// list, and every name server dials back through this adapter.
    fn install_resolvers(self: &Arc<Self>, has6: bool) -> Result<()> {
        if !self.option.remote_dns_resolve || self.option.dns.is_empty() {
            return Ok(());
        }
        let parse_name_server =
            PARSE_NAME_SERVER.get().ok_or_else(|| anyhow!("masque: dns.ParseNameServer is not configured"))?;
        let mut nss = parse_name_server(&self.option.dns)?;
        for ns in &mut nss {
            let adapter = Arc::clone(self);
            let adapter: Arc<dyn CProxyAdapter> = adapter;
            ns.proxy_adapter = Some(adapter);
        }
        let resolvers = Resolvers::new(DnsResolverConfig {
            main: nss,
            ipv6: has6,
            fallback: Vec::new(),
            default: Vec::new(),
            proxy_server: Vec::new(),
            direct_server: Vec::new(),
            direct_follow_policy: false,
            ipv6_timeout: 0,
            fallback_ip_filter: Vec::new(),
            fallback_domain_filter: Vec::new(),
            fallback_lazy_query: false,
            policy: Vec::new(),
            proxy_server_policy: Vec::new(),
            cache_algorithm: String::new(),
            cache_max_size: 0,
        });
        let _ = self.resolver.set(Arc::new(resolvers.resolver));
        Ok(())
    }

    fn self_arc(&self) -> Result<Arc<Self>> {
        self.self_weak.upgrade().ok_or_else(|| anyhow!("Masque: adapter dropped while in use"))
    }

    fn resolver_snapshot(&self) -> Option<SharedResolver> {
        self.resolver.get().cloned()
    }

    fn build_quic_client_config(&self) -> Result<quinn::ClientConfig> {
        let tls_config =
            self.quic_tls_config.as_ref().ok_or_else(|| anyhow!("masque: network h2 has no QUIC TLS config"))?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config.config.clone())
            .map_err(|e| anyhow!("masque: invalid TLS config for quic: {e}"))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let transport =
            Self::build_masque_transport_config(&self.quic_config, self.congestion_controller, self.option.cwnd);
        client_config.transport_config(Arc::new(transport));
        Ok(client_config)
    }

    /// The QUIC transport settings shared by direct and helper dials. Quinn's defaults bound one
    /// stream to 1.25 MB, which caps a single L4 MASQUE stream near 200 Mbps on a 50 ms path; the
    /// windows below keep memory bounded per connection while allowing 400+ Mbps per stream and
    /// across parallel streams.
    fn build_masque_transport_config(
        quic_config: &MasqueQuicConfig,
        congestion_controller: CongestionController,
        cwnd: i32,
    ) -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        if quic_config.keep_alive_period > Duration::ZERO {
            transport.keep_alive_interval(Some(quic_config.keep_alive_period));
        }
        if let Ok(idle_timeout) = MASQUE_MAX_IDLE_TIMEOUT.try_into() {
            transport.max_idle_timeout(Some(idle_timeout));
        }
        if quic_config.initial_packet_size >= 1200 {
            let _ = transport.initial_mtu(quic_config.initial_packet_size);
        }
        if quic_config.enable_datagrams {
            transport.datagram_receive_buffer_size(Some(MASQUE_DATAGRAM_BUFFER_SIZE));
            transport.datagram_send_buffer_size(MASQUE_DATAGRAM_BUFFER_SIZE);
        }
        transport.stream_receive_window(quinn::VarInt::from_u32(MASQUE_STREAM_RECEIVE_WINDOW));
        transport.receive_window(quinn::VarInt::from_u32(MASQUE_CONNECTION_RECEIVE_WINDOW));
        transport.send_window(MASQUE_SEND_WINDOW);
        transport.congestion_controller_factory(congestion_controller_factory(congestion_controller, cwnd));
        transport
    }

    /// See the module doc: dials `quinn` directly instead of bridging through
    /// `transport/tuic/common::dial_quic`'s structural QUIC mirror.
    async fn dial_quic(
        &self,
        ctx: &CancellationToken,
    ) -> Result<(Box<dyn PacketConn>, quinn::Connection, Option<MigrateQuicFn>)> {
        // cancel-safe: the endpoint and the in-flight quinn connect are owned here, so a drop
        // cancels the handshake with them.
        let udp_addr = resolve_udp_addr(ctx, "udp", &self.base.addr, self.base.prefer).await?;
        let remote = SocketAddr::try_from(&udp_addr).map_err(|e| anyhow!("{e}"))?;
        let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("masque: no async runtime found"))?;
        let client_config = self.build_quic_client_config()?;
        if let Some(helper) = self.helper.as_ref() {
            let _permit = tokio::select! {
                permit = self.helper_handshake_limit.acquire() => {
                    permit.map_err(|_| anyhow!("masque: helper handshake limiter closed"))?
                }
                () = ctx.cancelled() => return Err(context_canceled()),
            };
            return self.dial_quic_via_helper(ctx, remote, runtime, client_config, helper).await;
        }

        let bind_addr = match remote.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint = if self.option.basic.dialer_proxy.is_empty() {
            let socket = if self.option.network == "h3-l4proxy" {
                bind_quic_client_socket_with_buffers(bind_addr, L4_SOCKET_RECV_BUFFER, L4_SOCKET_SEND_BUFFER)
            } else {
                bind_quic_client_socket(bind_addr)
            }
            .map_err(|e| anyhow!("masque: failed to bind quic endpoint socket: {e}"))?;
            quinn::Endpoint::new(masque_endpoint_config(), None, socket, runtime)
                .map_err(|e| anyhow!("masque: failed to create quic endpoint: {e}"))?
        } else {
            let dialer = self.base.dialer.as_ref().ok_or_else(|| anyhow!("masque: dialer-proxy dialer is missing"))?;
            let datagram = dialer
                .listen_packet(ctx, "udp", "", Some(remote))
                .await
                .map_err(|e| anyhow!("masque: dialer-proxy udp bind failed: {e}"))?;
            let local_addr = datagram.local_addr().ok().filter(|addr| !addr.ip().is_unspecified()).unwrap_or(bind_addr);
            let socket = ProxyDatagramSocket::new(datagram, local_addr);
            quinn::Endpoint::new_with_abstract_socket(masque_endpoint_config(), None, socket, runtime)
                .map_err(|e| anyhow!("masque: failed to create quic endpoint: {e}"))?
        };
        endpoint.set_default_client_config(client_config);

        let server_name = self.tls_config.server_name.to_str().into_owned();
        let connecting =
            endpoint.connect(remote, &server_name).map_err(|e| anyhow!("masque: quic connect failed: {e}"))?;
        let connection = tokio::select! {
            result = connecting => result.map_err(|e| anyhow!("masque: quic handshake failed: {e}"))?,
            () = ctx.cancelled() => return Err(context_canceled()),
        };

        let pc: Box<dyn PacketConn> = Box::new(EndpointPacketConn(endpoint));
        Ok((pc, connection, None))
    }

    async fn dial_quic_via_helper(
        &self,
        ctx: &CancellationToken,
        remote: SocketAddr,
        runtime: Arc<dyn quinn::Runtime>,
        client_config: quinn::ClientConfig,
        helper: &HelperProxy,
    ) -> Result<(Box<dyn PacketConn>, quinn::Connection, Option<MigrateQuicFn>)> {
        let mut last_err = anyhow!("masque handshake-via: no attempt ran");
        let max_attempts = self.timeouts.helper_max_attempts;
        for attempt in 0..max_attempts {
            if ctx.is_cancelled() {
                return Err(context_canceled());
            }
            let strategy = match helper.kind {
                HelperKind::Socks5 => {
                    if attempt == 0 {
                        HelperStrategy::Socks5Udp
                    } else {
                        HelperStrategy::Socks5ConnectH2
                    }
                }
                HelperKind::Http => HelperStrategy::HttpConnectH2,
            };
            match self
                .try_dial_via_helper(ctx, remote, Arc::clone(&runtime), client_config.clone(), helper, strategy)
                .await
            {
                Ok(outcome) => {
                    if matches!(helper.kind, HelperKind::Socks5)
                        && strategy == HelperStrategy::Socks5ConnectH2
                        && attempt > 0
                    {
                        warnln!(
                            "[Masque]({}) handshake-via {} UDP ASSOCIATE unavailable; fell back to TCP CONNECT/H2 for the QUIC handshake (payload path stays direct)",
                            self.base.name,
                            helper.describe()
                        );
                    }
                    return Ok(outcome);
                }
                Err(err) => {
                    warnln!(
                        "[Masque]({}) handshake-via {} attempt {} failed: {err}",
                        self.base.name,
                        helper.describe(),
                        attempt + 1
                    );
                    last_err = err;
                    let switches_to_h2_bridge = matches!(helper.kind, HelperKind::Socks5) && attempt == 0;
                    if attempt + 1 < max_attempts && !switches_to_h2_bridge {
                        tokio::select! {
                            () = tokio::time::sleep(self.timeouts.helper_retry_backoff) => {}
                            () = ctx.cancelled() => return Err(context_canceled()),
                        }
                    }
                }
            }
        }
        Err(last_err)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "helper connection cleanup is repeated on every failure branch of the handshake"
    )]
    async fn try_dial_via_helper(
        &self,
        ctx: &CancellationToken,
        remote: SocketAddr,
        runtime: Arc<dyn quinn::Runtime>,
        client_config: quinn::ClientConfig,
        helper: &HelperProxy,
        strategy: HelperStrategy,
    ) -> Result<(Box<dyn PacketConn>, quinn::Connection, Option<MigrateQuicFn>)> {
        let helper_setup = self.timeouts.helper_setup;
        let helper_handshake = self.timeouts.helper_handshake;
        let migrate_timeout = self.timeouts.migrate;
        let helper_socket = tokio::select! {
            result = tokio::time::timeout(
                helper_setup,
                self.build_helper_socket(ctx, helper, strategy, remote),
            ) => result
                .map_err(|_| anyhow!("masque handshake-via setup timed out after {}ms", helper_setup.as_millis()))??,
            () = ctx.cancelled() => return Err(context_canceled()),
        };

        let bind_addr = match remote.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let adapter_name = self.base.name.clone();
        let direct_std =
            match bind_quic_client_socket_with_buffers(bind_addr, L4_SOCKET_RECV_BUFFER, L4_SOCKET_SEND_BUFFER) {
                Ok(socket) => socket,
                Err(err) => {
                    helper_socket.shutdown();
                    return Err(anyhow!("masque: failed to bind direct quic socket: {err}"));
                }
            };
        let direct_addr = match direct_std.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                helper_socket.shutdown();
                return Err(anyhow!("masque: direct quic socket has no local address: {err}"));
            }
        };
        let warmup_socket = match direct_std.try_clone() {
            Ok(socket) => Some(socket),
            Err(err) => {
                warnln!("[Masque]({adapter_name}) handshake-via warm-up socket clone failed: {err}");
                None
            }
        };
        let direct_socket = match runtime.wrap_udp_socket(direct_std) {
            Ok(socket) => socket,
            Err(err) => {
                helper_socket.shutdown();
                return Err(anyhow!("masque: failed to wrap direct quic socket: {err}"));
            }
        };
        let warmup_config = client_config.clone();
        let movable = Arc::new(MovableUdpSocket::new(helper_socket.as_async_udp(), &direct_socket));
        let movable_handle: Arc<MovableUdpSocket> = Arc::clone(&movable);
        let endpoint_socket: Arc<dyn AsyncUdpSocket> = movable_handle;
        let mut endpoint = match quinn::Endpoint::new_with_abstract_socket(
            masque_endpoint_config(),
            None,
            endpoint_socket,
            Arc::clone(&runtime),
        ) {
            Ok(endpoint) => endpoint,
            Err(err) => {
                helper_socket.shutdown();
                return Err(anyhow!("masque: failed to create helper quic endpoint: {err}"));
            }
        };
        endpoint.set_default_client_config(client_config);

        let server_name = self.tls_config.server_name.to_str().into_owned();
        let connecting = match endpoint.connect(remote, &server_name) {
            Ok(connecting) => connecting,
            Err(err) => {
                helper_socket.shutdown();
                return Err(anyhow!("masque: quic connect via helper failed: {err}"));
            }
        };
        let connection = tokio::select! {
            result = tokio::time::timeout(helper_handshake, connecting) => match result {
                Ok(Ok(connection)) => connection,
                Ok(Err(err)) => {
                    helper_socket.shutdown();
                    endpoint.close(quinn::VarInt::from_u32(0), b"helper handshake failed");
                    return Err(anyhow!("masque: quic handshake via helper failed: {err}"));
                }
                Err(_) => {
                    helper_socket.shutdown();
                    endpoint.close(quinn::VarInt::from_u32(0), b"helper handshake timed out");
                    return Err(anyhow!(
                        "masque: quic handshake via helper timed out after {}ms",
                        helper_handshake.as_millis()
                    ));
                }
            },
            () = ctx.cancelled() => {
                helper_socket.shutdown();
                endpoint.close(quinn::VarInt::from_u32(0), b"helper handshake cancelled");
                return Err(context_canceled());
            }
        };

        let confirmed = tokio::time::timeout(helper_handshake, async {
            loop {
                if connection.stats().frame_rx.handshake_done > 0 {
                    return Ok(());
                }
                if let Some(reason) = connection.close_reason() {
                    return Err(anyhow!(
                        "masque: quic connection closed before helper handshake confirmation: {reason}"
                    ));
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                    () = ctx.cancelled() => return Err(context_canceled()),
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!("masque: helper handshake was not confirmed within {}ms", helper_handshake.as_millis()))
        });
        if let Err(err) = confirmed {
            connection.close(quinn::VarInt::from_u32(0), b"helper handshake unconfirmed");
            helper_socket.shutdown();
            endpoint.close(quinn::VarInt::from_u32(0), b"helper handshake unconfirmed");
            return Err(err);
        }

        let helper_label = helper.describe();
        let migration_endpoint = endpoint.clone();
        let migration_connection = connection.clone();
        let migration_runtime = runtime;
        let migrate: MigrateQuicFn = Box::new(move |migration_ctx: CancellationToken| {
            Box::pin(async move {
                let mut abort_guard = MigrationAbortGuard { connection: migration_connection.clone(), armed: true };
                if let Some(warmup_socket) = warmup_socket {
                    match warm_up_direct_path(
                        Arc::clone(&migration_runtime),
                        warmup_config,
                        remote,
                        &server_name,
                        warmup_socket,
                        &migration_ctx,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(_err) if migration_ctx.is_cancelled() => {
                            abort_guard.armed = false;
                            migration_connection.close(quinn::VarInt::from_u32(0), b"migration cancelled");
                            movable.clear_old();
                            helper_socket.shutdown();
                            migration_endpoint.close(quinn::VarInt::from_u32(0), b"migration cancelled");
                            return Err(context_canceled());
                        }
                        Err(err) => {
                            warnln!("[Masque]({adapter_name}) handshake-via warm-up on direct line failed: {err}");
                        }
                    }
                }
                let before = migration_connection.stats().frame_rx.path_challenge;
                let before_response = migration_connection.stats().frame_tx.path_response;
                movable.switch_to_direct(direct_socket);
                if let Err(err) = send_grease_stream_probe(&migration_connection).await {
                    migration_connection.close(quinn::VarInt::from_u32(0), b"migration probe failed");
                    movable.clear_old();
                    helper_socket.shutdown();
                    migration_endpoint.close(quinn::VarInt::from_u32(0), b"migration probe failed");
                    return Err(err);
                }

                let migrated: Result<()> = tokio::select! {
                    result = tokio::time::timeout(migrate_timeout, async {
                        loop {
                            let stats = migration_connection.stats();
                            if stats.frame_rx.path_challenge > before && stats.frame_tx.path_response > before_response {
                                return Ok(());
                            }
                            if let Some(reason) = migration_connection.close_reason() {
                                return Err(anyhow!(
                                    "masque: quic connection closed during migration: {reason}"
                                ));
                            }
                            tokio::select! {
                                () = tokio::time::sleep(Duration::from_millis(2)) => {}
                                () = migration_ctx.cancelled() => return Err(context_canceled()),
                            }
                        }
                    }) => match result {
                        Ok(inner) => inner,
                        Err(_) => Err(anyhow!(
                            "masque: quic migration via {helper_label} timed out after {}ms",
                            migrate_timeout.as_millis()
                        )),
                    },
                    () = migration_ctx.cancelled() => Err(context_canceled()),
                };
                if let Err(err) = migrated {
                    migration_connection.close(quinn::VarInt::from_u32(0), b"migration failed");
                    movable.clear_old();
                    helper_socket.shutdown();
                    migration_endpoint.close(quinn::VarInt::from_u32(0), b"migration failed");
                    return Err(err);
                }
                helper_socket.shutdown();
                abort_guard.armed = false;
                Ok(direct_addr)
            })
        });
        Ok((Box::new(EndpointPacketConn(endpoint)), connection, Some(migrate)))
    }

    async fn build_helper_socket(
        &self,
        ctx: &CancellationToken,
        helper: &HelperProxy,
        strategy: HelperStrategy,
        remote: SocketAddr,
    ) -> Result<HelperSocket> {
        match (strategy, helper.kind) {
            (HelperStrategy::Socks5Udp, HelperKind::Socks5) => {
                let socket = self.open_socks5_udp_helper(ctx, helper, remote).await?;
                Ok(HelperSocket::Socks5(Arc::new(socket)))
            }
            (HelperStrategy::Socks5ConnectH2, HelperKind::Socks5)
            | (HelperStrategy::HttpConnectH2, HelperKind::Http) => {
                self.open_h2_bridge(ctx, helper, remote, strategy).await
            }
            (HelperStrategy::Socks5Udp | HelperStrategy::Socks5ConnectH2, HelperKind::Http)
            | (HelperStrategy::HttpConnectH2, HelperKind::Socks5) => {
                Err(anyhow!("masque handshake-via strategy does not match helper scheme"))
            }
        }
    }

    async fn open_socks5_udp_helper(
        &self,
        ctx: &CancellationToken,
        helper: &HelperProxy,
        remote: SocketAddr,
    ) -> Result<Socks5UdpSocket> {
        let helper_addr = helper.addr();
        let stream = self
            .helper_dialer
            .dial_context(ctx, "tcp", &helper_addr)
            .await
            .map_err(|err| anyhow!("connect to handshake-via helper {helper_addr}: {err}"))?;
        let mut stream = StreamAsOldConn::new(stream);
        let user = helper.username.as_ref().map(|username| socks5t::User {
            username: username.clone(),
            password: helper.password.clone().unwrap_or_default(),
        });
        let associate = socks5t::addr_from_std_addr_port(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let bind_addr = tokio::select! {
            result = socks5t::client_handshake(&mut stream, &associate, socks5t::CMD_UDP_ASSOCIATE, user.as_ref()) => {
                result.map_err(|err| anyhow!("socks5 helper UDP ASSOCIATE failed: {err}"))?
            }
            () = ctx.cancelled() => return Err(context_canceled()),
        };
        let mut bind =
            bind_addr.udp_addr().ok_or_else(|| anyhow!("socks5 helper returned an invalid UDP relay address"))?;
        if bind.ip.is_unspecified() {
            let resolved = resolve_udp_addr(ctx, "udp", &helper_addr, self.base.prefer).await?;
            bind.ip = resolved.ip;
        }
        let relay = SocketAddr::new(bind.ip, bind.port);
        let socket_bind = match relay {
            SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        };
        let udp = bind_quic_client_socket(socket_bind)
            .map_err(|err| anyhow!("masque: bind socks5 helper UDP socket: {err}"))?;
        udp.set_nonblocking(true).map_err(|err| anyhow!("masque: set helper UDP socket nonblocking: {err}"))?;
        let udp =
            tokio::net::UdpSocket::from_std(udp).map_err(|err| anyhow!("masque: adopt helper UDP socket: {err}"))?;
        let dest = socks5t::addr_from_std_addr_port(remote);
        let cancel = CancellationToken::new();
        let failed = Arc::new(AtomicBool::new(false));
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let watcher = {
            let cancel = cancel.clone();
            let failed = Arc::clone(&failed);
            let waker = Arc::clone(&waker);
            tokio::spawn(async move {
                let mut probe = [0u8; 1];
                tokio::select! {
                    () = cancel.cancelled() => return,
                    _ = stream.read(&mut probe) => {}
                }
                if cancel.is_cancelled() {
                    return;
                }
                failed.store(true, Ordering::Release);
                let waker = waker.lock().take();
                if let Some(waker) = waker {
                    waker.wake();
                }
            })
        };
        Ok(Socks5UdpSocket {
            udp,
            relay,
            remote,
            dest,
            cancel,
            watcher: Mutex::new(Some(watcher)),
            failed,
            waker,
            send_buf: Mutex::new(Vec::with_capacity(2048)),
            recv_buf: Mutex::new(vec![0u8; 65535 + socks5t::MAX_ADDR_LEN]),
        })
    }

    fn registration_ipv4(&self) -> Result<Ipv4Addr> {
        let prefixes = self
            .option
            .prefixes()
            .map_err(|err| anyhow!("masque handshake-via over HTTP requires a registered IPv4 address: {err}"))?;
        prefixes
            .into_iter()
            .find_map(|prefix| match prefix {
                IpNet::V4(net) => Some(net.addr()),
                IpNet::V6(_) => None,
            })
            .ok_or_else(|| anyhow!("masque handshake-via over HTTP requires an IPv4 address in `ip`"))
    }

    async fn open_h2_bridge(
        &self,
        ctx: &CancellationToken,
        helper: &HelperProxy,
        remote: SocketAddr,
        strategy: HelperStrategy,
    ) -> Result<HelperSocket> {
        let remote_ipv4 = match remote.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => {
                return Err(anyhow!(
                    "masque handshake-via over a {} helper requires an IPv4 gateway",
                    helper.kind.label()
                ));
            }
        };
        let local_ipv4 = self.registration_ipv4()?;
        let local_port = 40_000u16.saturating_add(rand::random::<u16>() % 20_000);
        let local_addr = SocketAddr::V4(SocketAddrV4::new(local_ipv4, local_port));
        let mut h2_tls = self.tls_config.config.clone();
        h2_tls.alpn_protocols = vec![b"h2".to_vec()];
        let tls = Arc::new(h2_tls);
        let server_name = rustls::pki_types::ServerName::try_from(CONNECT_SNI.to_owned())
            .map_err(|err| anyhow!("masque: invalid CONNECT SNI: {err}"))?;
        let helper = helper.clone();
        let dialer = Arc::clone(&self.helper_dialer);
        let dial_tls: DialTlsFn = Arc::new(
            move |ctx: CancellationToken,
                  _network: &'static str,
                  _addr: String|
                  -> BoxFuture<'static, Result<Box<dyn Conn>>> {
                let helper = helper.clone();
                let dialer = Arc::clone(&dialer);
                let tls = Arc::clone(&tls);
                let server_name = server_name.clone();
                Box::pin(async move {
                    let stream = dialer
                        .dial_context(&ctx, "tcp", &helper.addr())
                        .await
                        .map_err(|err| anyhow!("connect to handshake-via helper {}: {err}", helper.describe()))?;
                    let mut stream = StreamAsOldConn::new(stream);
                    match strategy {
                        HelperStrategy::Socks5ConnectH2 => {
                            socks5_connect(&mut stream, &helper, CONNECT_SNI, 443).await?;
                        }
                        HelperStrategy::HttpConnectH2 => {
                            http_connect(&mut stream, &helper, CONNECT_SNI, 443).await?;
                        }
                        HelperStrategy::Socks5Udp => {
                            return Err(anyhow!("masque: socks5 UDP helper cannot open a TCP tunnel"));
                        }
                    }
                    let stream: Box<dyn Conn> = Box::new(stream);
                    let connector = tokio_rustls::TlsConnector::from(tls);
                    let tls_stream = connector
                        .connect(server_name, stream)
                        .await
                        .map_err(|err| anyhow!("masque: helper tunnel TLS handshake failed: {err}"))?;
                    let conn: Box<dyn Conn> = Box::new(H2TlsStream { inner: Mutex::new(tls_stream) });
                    Ok(conn)
                })
            },
        );
        let http2 = Http2Config {
            send_ping_timeout: Some(Duration::from_secs(30)),
            ping_timeout: Http2Config::default().ping_timeout,
        };
        let transport = H2Transport::new(dial_tls, http2);
        let (h2_conn, ip_conn) = client_h2::connect_tunnel_h2(ctx.clone(), &transport, &self.uri)
            .await
            .map_err(|err| anyhow!("masque: HTTP helper bootstrap failed: {err}"))?;
        let ip_conn: Arc<dyn IpConn> = Arc::new(ip_conn);
        Ok(HelperSocket::H2(Arc::new(H2BridgeUdpSocket::new(
            local_addr,
            remote,
            remote_ipv4,
            local_ipv4,
            local_port,
            ip_conn,
            h2_conn,
        ))))
    }

    async fn lookup_exit_country(&self, ctx: &CancellationToken) -> Result<String> {
        let exit_client = self
            .exit_l4_client
            .as_ref()
            .or(self.l4_client.as_ref())
            .ok_or_else(|| anyhow!("masque exit lookup requires l4_client"))?;
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(murmur_component_ca::config::get_cert_pool())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Arc::new(tls);
        let server_name = rustls::pki_types::ServerName::try_from(TRACE_HOST.to_owned())
            .map_err(|err| anyhow!("invalid exit lookup server name: {err}"))?;
        let trace = async {
            let resolver = self.resolver_snapshot().or_else(default_resolver);
            let ip = resolve_ip_with_resolver(ctx, TRACE_HOST, self.base.prefer, resolver.as_deref())
                .await
                .map_err(|err| anyhow!("exit lookup resolve failed: {err}"))?;
            let target = SocketAddr::new(ip, 443).to_string();
            let conn = exit_client
                .dial_context(ctx.clone(), "tcp", &target)
                .await
                .map_err(|err| anyhow!("exit lookup CONNECT failed: {err}"))?;
            let connector = tokio_rustls::TlsConnector::from(tls);
            let mut stream = connector
                .connect(server_name, OldConnAsStream(conn))
                .await
                .map_err(|err| anyhow!("exit lookup TLS handshake failed: {err}"))?;
            let request = format!(
                "GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nConnection: close\r\nUser-Agent: murmur\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let mut body = Vec::with_capacity(1024);
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).await?;
                if read == 0 {
                    break;
                }
                let remaining = TRACE_MAX_BODY.saturating_sub(body.len());
                if remaining == 0 {
                    break;
                }
                let take = read.min(remaining);
                if let Some(bytes) = chunk.get(..take) {
                    body.extend_from_slice(bytes);
                }
                if let Some(loc) = parse_trace_loc(&String::from_utf8_lossy(&body)) {
                    return Ok(loc);
                }
            }
            parse_trace_loc(&String::from_utf8_lossy(&body))
                .ok_or_else(|| anyhow!("exit lookup response carried no location"))
        };
        let result = tokio::select! {
            result = tokio::time::timeout(EXIT_LOOKUP_TIMEOUT, trace) => match result {
                Ok(inner) => inner,
                Err(_) => Err(anyhow!("exit lookup timed out after {}s", EXIT_LOOKUP_TIMEOUT.as_secs())),
            },
            () = ctx.cancelled() => Err(context_canceled()),
        };
        if self.exit_l4_client.is_some() {
            let _ = exit_client.close_conn(None);
        }
        result
    }

    async fn ensure_exit_location(&self, ctx: &CancellationToken) -> Result<()> {
        let Some(policy) = self.exit_policy.as_ref() else {
            return Ok(());
        };
        let l4_client = self.l4_client.as_ref().ok_or_else(|| anyhow!("masque exit-loc requires l4_client"))?;
        if let Some(checked) = *self.exit_verified_epoch.lock()
            && l4_client.has_live_conn_at_epoch(checked)
        {
            return Ok(());
        }
        let _guard = tokio::select! {
            guard = self.exit_check_lock.lock() => guard,
            () = ctx.cancelled() => return Err(context_canceled()),
        };
        if let Some(checked) = *self.exit_verified_epoch.lock()
            && l4_client.has_live_conn_at_epoch(checked)
        {
            return Ok(());
        }
        let mut last_err = anyhow!("masque exit-loc: no connection attempt ran");
        for attempt in 0..EXIT_CHECK_ATTEMPTS {
            if ctx.is_cancelled() {
                return Err(context_canceled());
            }
            let lookup = self.lookup_exit_country(ctx);
            tokio::pin!(lookup);
            let mut preconnect = Box::pin(l4_client.preconnect_epoch(ctx, l4_client.pool_size()));
            let mut preconnect_result = None;
            let lookup_result = loop {
                tokio::select! {
                    // cancel-safe: dropping `preconnect` drops every in-flight dial future, whose
                    // drop guards cancel the helper dial and release the pool slots.
                    result = preconnect.as_mut(), if preconnect_result.is_none() => {
                        preconnect_result = Some(result);
                    }
                    // cancel-safe: this arm borrows the pinned lookup future instead of
                    // consuming it; a completed lookup closes its dedicated probe connection.
                    result = &mut lookup => break result,
                }
            };
            match lookup_result {
                Ok(country) if policy.accepts(&country) => {
                    let preconnect_result = match preconnect_result {
                        Some(result) => result,
                        None => preconnect.as_mut().await,
                    };
                    drop(preconnect);
                    match preconnect_result {
                        Ok(epoch) if l4_client.has_live_conn_at_epoch(epoch) => {
                            *self.exit_verified_epoch.lock() = Some(epoch);
                            return Ok(());
                        }
                        Ok(_) => {
                            self.exit_verified_epoch.lock().take();
                            let _ = l4_client.close_conn(None);
                            last_err = anyhow!("masque exit location pool changed during verification");
                        }
                        Err(err) => {
                            self.exit_verified_epoch.lock().take();
                            let _ = l4_client.close_conn(None);
                            return Err(if ctx.is_cancelled() { context_canceled() } else { err });
                        }
                    }
                }
                Ok(country) => {
                    drop(preconnect);
                    warnln!(
                        "[Masque]({}) exit location {country} rejected ({}); reconnecting",
                        self.base.name,
                        policy.describe()
                    );
                    self.exit_verified_epoch.lock().take();
                    let _ = l4_client.close_conn(None);
                    let rejected = anyhow!("masque exit location {country} does not satisfy {}", policy.describe());
                    tokio::select! {
                        () = tokio::time::sleep(EXIT_MISMATCH_BACKOFF) => {}
                        () = ctx.cancelled() => return Err(context_canceled()),
                    }
                    return Err(rejected);
                }
                Err(err) => {
                    drop(preconnect);
                    warnln!("[Masque]({}) exit location lookup failed: {err}; reconnecting", self.base.name);
                    self.exit_verified_epoch.lock().take();
                    let _ = l4_client.close_conn(None);
                    last_err = anyhow!("masque exit location could not be checked: {err}");
                }
            }
            if attempt + 1 < EXIT_CHECK_ATTEMPTS {
                tokio::select! {
                    () = tokio::time::sleep(HELPER_RETRY_BACKOFF) => {}
                    () = ctx.cancelled() => return Err(context_canceled()),
                }
            }
        }
        Err(last_err)
    }

    fn start_exit_monitor(self: &Arc<Self>) {
        if self.exit_policy.is_none() || self.l4_client.is_none() {
            return;
        }
        if self.exit_monitor_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let run_ctx = self.run_ctx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = run_ctx.cancelled() => return,
                    () = tokio::time::sleep(EXIT_CHECK_INTERVAL) => {}
                }
                let Some(masque) = weak.upgrade() else {
                    return;
                };
                let Some(policy) = masque.exit_policy.as_ref() else {
                    continue;
                };
                let Some(l4_client) = masque.l4_client.as_ref() else {
                    continue;
                };
                let Some(epoch_before) = l4_client.live_epoch() else {
                    continue;
                };
                let _guard = tokio::select! {
                    guard = masque.exit_check_lock.lock() => guard,
                    () = run_ctx.cancelled() => return,
                };
                if !l4_client.has_live_conn_at_epoch(epoch_before) {
                    continue;
                }
                match masque.lookup_exit_country(&run_ctx).await {
                    Ok(country) if policy.accepts(&country) => {
                        if l4_client.has_live_conn_at_epoch(epoch_before) {
                            *masque.exit_verified_epoch.lock() = Some(epoch_before);
                        } else {
                            masque.exit_verified_epoch.lock().take();
                        }
                    }
                    Ok(country) => {
                        warnln!(
                            "[Masque]({}) exit location changed to {country} ({}); reconnecting",
                            masque.base.name,
                            policy.describe()
                        );
                        masque.exit_verified_epoch.lock().take();
                        let _ = l4_client.close_conn(None);
                    }
                    Err(err) => {
                        debugln!("[Masque]({}) periodic exit location check failed: {err}", masque.base.name);
                    }
                }
            }
        });
    }

    pub async fn run(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        // NOT cancel-safe: once the permit passes to the start task, a drop leaves that task
        // running and `run_ctx` uncancelled.
        if self.active_tun_device().is_some() {
            return Ok(());
        }
        let run_ctx = ctx.child_token();
        let stop = after_func(&self.run_ctx, {
            let run_ctx = run_ctx.clone();
            move || run_ctx.cancel()
        });

        let result: Result<()> = async {
            let permit = tokio::select! {
                permit = Arc::clone(&self.run_lock).acquire_owned() => permit.map_err(|e| anyhow!("{e}"))?,
                () = run_ctx.cancelled() => return Err(context_canceled()),
            };

            if self.active_tun_device().is_some() {
                return Ok(());
            }
            if self.run_ctx.is_cancelled() {
                return Err(context_canceled());
            }

            if self.option.handshake_timeout > 0 {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let self_arc = Arc::clone(self);
                let handshake_timeout = Duration::from_secs(u64::from(self.option.handshake_timeout.cast_unsigned()));
                let parent_run_ctx = self.run_ctx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let handshake_ctx = parent_run_ctx.child_token();
                    let sleeper = {
                        let handshake_ctx = handshake_ctx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(handshake_timeout).await;
                            handshake_ctx.cancel();
                        })
                    };
                    let result = Self::start_locked(&self_arc, &handshake_ctx).await;
                    if let Err(err) = &result {
                        warnln!("[Masque]({}) handshake failed: {err}", self_arc.base.name);
                    }
                    sleeper.abort();
                    let _ = tx.send(result);
                });

                tokio::select! {
                    result = rx => result.map_err(|_| anyhow!("masque: run task ended unexpectedly"))?,
                    () = run_ctx.cancelled() => Err(context_canceled()),
                }
            } else {
                let result = Self::start_locked(self, &run_ctx).await;
                drop(permit);
                result
            }
        }
        .await;

        let _ = stop();
        run_ctx.cancel();
        result
    }

    /// The stack of an active tunnel generation, or `None` once its token is cancelled even
    /// before the asynchronous teardown task has cleared the slot.
    fn active_tun_device(&self) -> Option<Arc<dyn IpStack>> {
        let slot = self.tun_device.lock();
        let device = match slot.as_ref() {
            Some(entry) => match entry.run_ctx.as_ref() {
                Some(run_ctx) if !run_ctx.is_cancelled() => Some(Arc::clone(&entry.device)),
                _ => None,
            },
            None => None,
        };
        drop(slot);
        device
    }

    /// The stack of the active tunnel generation; a cancelled or retired generation fails
    /// closed instead of letting a dial use a stack with no tunnel behind it.
    fn current_tun_device(&self) -> Result<Arc<dyn IpStack>> {
        self.active_tun_device().ok_or_else(|| anyhow!("masque tunnel generation is not running"))
    }

    /// The IP stack for a starting tunnel generation, building a fresh one at the resolved
    /// CONNECT-IP MTU after the previous generation was cancelled or retired.
    fn ensure_tun_device(&self, mtu: u32) -> Result<Arc<dyn IpStack>> {
        let mut slot = self.tun_device.lock();
        if let Some(entry) = slot.as_ref() {
            match entry.run_ctx.as_ref() {
                None => return Ok(Arc::clone(&entry.device)),
                Some(run_ctx) if !run_ctx.is_cancelled() => {
                    return Err(anyhow!("masque tunnel generation is already running"));
                }
                Some(_) => {}
            }
        }
        let stale = slot.take();
        let spec =
            self.tun_spec.as_ref().ok_or_else(|| anyhow!("start_locked requires tun_device when not l4proxy"))?;
        let device = spec.build(mtu)?;
        *slot = Some(TunDeviceSlot { device: Arc::clone(&device), run_ctx: None });
        drop(slot);
        if let Some(stale) = stale {
            let _ = stale.device.close();
        }
        Ok(device)
    }

    async fn close_unstarted_generation(
        ip_conn: &Arc<dyn IpConn>,
        closer: &TunnelCloser,
        pc: Option<Box<dyn PacketConn>>,
    ) {
        let _ = ip_conn.close().await;
        let _ = closer.close();
        if let Some(pc) = pc {
            let _ = pc.close();
        }
    }

    /// Wait for the first DPLPMTUD probes to settle so the inner TUN stack is sized to the actual
    /// path MTU instead of quinn's pre-discovery initial MTU. Bounded by `MTU_SETTLE_TIMEOUT` so a
    /// path whose probes never return cannot stall setup.
    async fn wait_for_path_mtu(
        quic_conn: &quinn::Connection,
        ctx: &CancellationToken,
        settle_timeout: Duration,
    ) -> Result<()> {
        let started = tokio::time::Instant::now();
        let mut last_mtu = 0u16;
        let mut last_probes = 0u64;
        let mut stable_since = started;
        loop {
            if ctx.is_cancelled() {
                return Err(context_canceled());
            }
            let stats = quic_conn.stats();
            let current_mtu = stats.path.current_mtu;
            let probes = stats.path.sent_plpmtud_probes;
            if current_mtu != last_mtu || probes != last_probes {
                last_mtu = current_mtu;
                last_probes = probes;
                stable_since = tokio::time::Instant::now();
            }
            let quiet = Duration::from_millis(150).max(stats.path.rtt.saturating_mul(3)).min(Duration::from_secs(1));
            if current_mtu >= QUIC_MTU_DISCOVERY_UPPER
                || (stable_since.elapsed() >= quiet && (probes > 0 || started.elapsed() >= quiet))
                || started.elapsed() >= settle_timeout
            {
                return Ok(());
            }
            tokio::select! {
                () = tokio::time::sleep(MTU_SETTLE_POLL) => {}
                () = ctx.cancelled() => return Err(context_canceled()),
            }
        }
    }

    /// Restart the tunnel if the direct path's QUIC datagram budget drops below the inner MTU the
    /// running stack was built with, so packets are never silently truncated after a path change.
    fn spawn_path_mtu_monitor(
        quic_conn: quinn::Connection,
        stream_id: u64,
        inner_mtu: u32,
        run_ctx: CancellationToken,
        name: String,
        monitor_interval: Duration,
    ) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(monitor_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    () = run_ctx.cancelled() => break,
                    _ = interval.tick() => {}
                }
                if run_ctx.is_cancelled() {
                    break;
                }
                let Some(limit) = max_ip_packet_size(&quic_conn, stream_id) else {
                    warnln!("[Masque]({name}) QUIC connection lost datagram support; restarting tunnel");
                    run_ctx.cancel();
                    break;
                };
                let Ok(limit) = u32::try_from(limit) else {
                    continue;
                };
                if limit < inner_mtu {
                    warnln!(
                        "[Masque]({name}) QUIC path MTU dropped to {limit} bytes, below inner MTU {inner_mtu}; restarting tunnel"
                    );
                    run_ctx.cancel();
                    break;
                }
            }
        });
    }

    // NOT cancel-safe: a drop while the tunnel handshake is in flight abandons a request that
    // has already written on the connection, and the dialed tunnel is only closed by the
    // cleanup installed after the handshake completes.
    async fn start_locked(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        let mut pc: Option<Box<dyn PacketConn>> = None;
        let closer: TunnelCloser;
        let ip_conn: Arc<dyn IpConn>;
        let mut quic_path: Option<(quinn::Connection, u64)> = None;

        if let Some(h2_transport) = &self.h2_transport {
            let (h2_conn, conn) = client_h2::connect_tunnel_h2(ctx.clone(), h2_transport, &self.uri).await?;
            closer = TunnelCloser::H2(h2_conn);
            ip_conn = Arc::new(conn);
        } else {
            let (dialed_pc, quic_conn, migration) = self.dial_quic(ctx).await?;
            let (transport, conn) = masque_transport::connect_tunnel(ctx.clone(), quic_conn.clone(), &self.uri)
                .await
                .inspect_err(|_| {
                let _ = dialed_pc.close();
            })?;
            if let Some(migration) = migration
                && let Err(err) = migration(ctx.clone()).await
            {
                let _ = dialed_pc.close();
                return Err(err);
            }
            let stream_id = conn.stream_id();
            closer = TunnelCloser::Quic(transport);
            ip_conn = Arc::new(conn);
            if let Err(err) = Self::wait_for_path_mtu(&quic_conn, ctx, self.timeouts.mtu_settle).await {
                Self::close_unstarted_generation(&ip_conn, &closer, Some(dialed_pc)).await;
                return Err(err);
            }
            pc = Some(dialed_pc);
            quic_path = Some((quic_conn, stream_id));
        }

        let Some(tun_spec) = self.tun_spec.as_ref() else {
            Self::close_unstarted_generation(&ip_conn, &closer, pc.take()).await;
            return Err(anyhow!("start_locked requires tun_device when not l4proxy"));
        };
        let tun_mtu = match quic_path.as_ref() {
            Some((quic_conn, stream_id)) => {
                let derived = match max_ip_packet_size(quic_conn, *stream_id) {
                    Some(limit) => u32::try_from(limit)
                        .map_err(|_| anyhow!("CONNECT-IP datagram budget {limit} does not fit in 32 bits")),
                    None => Err(anyhow!("masque: QUIC peer did not negotiate datagram support")),
                };
                match derived {
                    Ok(limit) => match resolve_connect_ip_mtu(self.option.mtu, tun_spec.has_ipv6(), limit) {
                        Ok(mtu) => {
                            infoln!(
                                "[Masque]({}) CONNECT-IP inner MTU {mtu} bytes (QUIC datagram budget {limit} bytes)",
                                self.base.name
                            );
                            mtu
                        }
                        Err(err) => {
                            Self::close_unstarted_generation(&ip_conn, &closer, pc.take()).await;
                            return Err(err);
                        }
                    },
                    Err(err) => {
                        Self::close_unstarted_generation(&ip_conn, &closer, pc.take()).await;
                        return Err(err);
                    }
                }
            }
            None => tun_spec.fallback_mtu,
        };
        let tun_device = match self.ensure_tun_device(tun_mtu) {
            Ok(device) => device,
            Err(err) => {
                Self::close_unstarted_generation(&ip_conn, &closer, pc.take()).await;
                return Err(err);
            }
        };
        if let Err(err) = tun_device.start().await {
            let _ = tun_device.close();
            Self::close_unstarted_generation(&ip_conn, &closer, pc.take()).await;
            return Err(err);
        }

        let cleanup_ip_conn = Arc::clone(&ip_conn);
        let cleanup = async move {
            let _ = cleanup_ip_conn.close().await;
            let _ = closer.close();
            if let Some(pc) = pc {
                let _ = pc.close();
            }
        };
        let generation_ctx = self.spawn_generation_tasks(&tun_device, &ip_conn, cleanup);
        if let Some((quic_conn, stream_id)) = quic_path {
            Self::spawn_path_mtu_monitor(
                quic_conn,
                stream_id,
                tun_mtu,
                generation_ctx,
                self.base.name.clone(),
                self.timeouts.mtu_monitor_interval,
            );
        }
        Ok(())
    }

    /// Wires a connected tunnel generation to `tun_device` and installs the teardown that
    /// retires the generation's IP stack and tunnel resources when the generation ends, so
    /// stale sockets cannot keep transmitting into an unread packet queue. Returns the
    /// generation's cancellation token.
    fn spawn_generation_tasks<F>(
        self: &Arc<Self>,
        tun_device: &Arc<dyn IpStack>,
        ip_conn: &Arc<dyn IpConn>,
        cleanup: F,
    ) -> CancellationToken
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let tun_device = Arc::clone(tun_device);
        let ip_conn = Arc::clone(ip_conn);

        let run_ctx = self.run_ctx.child_token();
        {
            let mut slot = self.tun_device.lock();
            if let Some(entry) = slot.as_mut()
                && Arc::ptr_eq(&entry.device, &tun_device)
                && entry.run_ctx.is_none()
            {
                entry.run_ctx = Some(run_ctx.clone());
            } else {
                *slot = Some(TunDeviceSlot { device: Arc::clone(&tun_device), run_ctx: Some(run_ctx.clone()) });
            }
        }

        {
            let self_arc = Arc::clone(self);
            let tun_device = Arc::clone(&tun_device);
            let _ = after_func(&run_ctx, move || {
                {
                    let mut slot = self_arc.tun_device.lock();
                    if slot.as_ref().is_some_and(|current| Arc::ptr_eq(&current.device, &tun_device)) {
                        slot.take();
                    }
                }
                let _ = tun_device.close();
                tokio::spawn(cleanup);
            });
        }

        Self::spawn_tun_to_ip_task(
            Arc::clone(&tun_device),
            Arc::clone(&ip_conn),
            run_ctx.clone(),
            Arc::clone(&self.tun_read),
            self.base.name.clone(),
        );

        {
            let tun_device = Arc::clone(&tun_device);
            let ip_conn = Arc::clone(&ip_conn);
            let run_ctx = run_ctx.clone();
            let name = self.base.name.clone();
            tokio::spawn(async move {
                while !run_ctx.is_cancelled() {
                    let read_result = ip_conn.read_packet().await;
                    let buf = match read_result {
                        Ok(buf) => buf,
                        Err(e) => {
                            if is_closed_conn_error(&e) {
                                errorln!("[Masque]({name}) connection closed while writing to IP connection: {e}");
                                break;
                            }
                            warnln!("[Masque]({name}) error reading from IP connection: {e}, continuing...");
                            continue;
                        }
                    };
                    if let Err(e) = tun_device.write(&[buf], 0) {
                        errorln!("[Masque]({name}) error writing to TUN device: {e}");
                        break;
                    }
                }
                run_ctx.cancel();
            });
        }

        run_ctx
    }

    /// Pumps datagrams from the TUN device into the tunnel, writing any ICMP the tunnel hands
    /// back out through the device. Ends (and cancels `run_ctx`) as soon as either side closes.
    fn spawn_tun_to_ip_task(
        tun_device: Arc<dyn IpStack>,
        ip_conn: Arc<dyn IpConn>,
        run_ctx: CancellationToken,
        tun_read: Arc<TunRead>,
        name: String,
    ) {
        tokio::spawn(async move {
            let batch = tun_device.batch_size().clamp(1, TUN_READ_BATCH);
            let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| pool::get(pool::UDP_BUFFER_SIZE)).collect();
            let mut sizes = vec![0usize; batch];
            while !run_ctx.is_cancelled() {
                let (batch, permit) =
                    match Self::read_tun_batch(&tun_read, tun_device.as_ref(), &mut bufs, &mut sizes, &run_ctx).await {
                        Ok(Some(batch)) => batch,
                        Ok(None) => break,
                        Err(e) => {
                            if !run_ctx.is_cancelled() {
                                errorln!("[Masque]({name}) error reading from TUN device: {e}");
                            }
                            break;
                        }
                    };
                let mut owned_packets: Vec<Vec<u8>>;
                let mut slices: Vec<&mut [u8]> = match batch {
                    TunBatch::Buffered(slices) => slices,
                    TunBatch::Pending(packets) => {
                        owned_packets = packets;
                        owned_packets.iter_mut().map(Vec::as_mut_slice).collect()
                    }
                };
                if run_ctx.is_cancelled() {
                    let mut pending = tun_read.pending.lock();
                    for packet in slices.iter().rev() {
                        pending.push_front((*packet).to_vec());
                    }
                    drop(pending);
                    drop(permit);
                    break;
                }
                drop(permit);
                match ip_conn.write_packets(&mut slices).await {
                    Ok(icmps) => {
                        let icmps: Vec<Vec<u8>> = icmps.into_iter().filter(|icmp| !icmp.is_empty()).collect();
                        if !icmps.is_empty()
                            && let Err(e) = tun_device.write(&icmps, 0)
                        {
                            warnln!("[Masque]({name}) error writing ICMP to TUN device: {e}, continuing...");
                        }
                    }
                    Err(e) => {
                        if is_closed_conn_error(&e) {
                            errorln!("[Masque]({name}) connection closed while writing to IP connection: {e}");
                            break;
                        }
                        warnln!("[Masque]({name}) error writing to IP connection: {e}, continuing...");
                    }
                }
            }
            for buf in bufs {
                let _ = pool::put(buf);
            }
            run_ctx.cancel();
        });
    }

    async fn read_tun_batch<'a, 'b>(
        tun_read: &'b TunRead,
        tun_device: &dyn IpStack,
        bufs: &'a mut [Vec<u8>],
        sizes: &mut [usize],
        run_ctx: &CancellationToken,
    ) -> Result<Option<(TunBatch<'a>, tokio::sync::SemaphorePermit<'b>)>> {
        let permit = tokio::select! {
            permit = tun_read.lock.acquire() => permit.map_err(|_e| anyhow!("TUN read lock closed"))?,
            () = run_ctx.cancelled() => return Ok(None),
        };
        let capacity = bufs.len().min(sizes.len());
        if capacity == 0 {
            return Err(anyhow!("TUN device has no receive buffer"));
        }
        {
            let mut pending = tun_read.pending.lock();
            if !pending.is_empty() {
                if run_ctx.is_cancelled() {
                    return Ok(None);
                }
                let count = pending.len().min(capacity);
                let packets: Vec<Vec<u8>> = pending.drain(..count).collect();
                if run_ctx.is_cancelled() {
                    for packet in packets.into_iter().rev() {
                        pending.push_front(packet);
                    }
                    return Ok(None);
                }
                drop(pending);
                return Ok(Some((TunBatch::Pending(packets), permit)));
            }
        }
        if run_ctx.is_cancelled() {
            return Ok(None);
        }
        let count = tun_device.read(bufs, sizes, 0)?;
        if count == 0 {
            return Err(anyhow!("TUN device read returned no packets"));
        }
        if count > capacity {
            return Err(anyhow!("TUN device read returned {count} packets for {capacity} buffers"));
        }
        for index in 0..count {
            let size = *sizes.get(index).ok_or_else(|| anyhow!("TUN device read returned no packet size"))?;
            let buffer = bufs.get(index).ok_or_else(|| anyhow!("TUN device read returned no receive buffer"))?;
            if size > buffer.len() {
                return Err(anyhow!("TUN device reported {size} bytes, more than the receive buffer holds"));
            }
        }
        if run_ctx.is_cancelled() {
            let mut pending = tun_read.pending.lock();
            for index in (0..count).rev() {
                let size = *sizes.get(index).ok_or_else(|| anyhow!("TUN device read returned no packet size"))?;
                let buffer = bufs.get(index).ok_or_else(|| anyhow!("TUN device read returned no receive buffer"))?;
                let payload = buffer
                    .get(..size)
                    .ok_or_else(|| anyhow!("TUN device reported {size} bytes, more than the receive buffer holds"))?;
                pending.push_front(payload.to_vec());
            }
            drop(pending);
            return Ok(None);
        }
        let mut slices = Vec::with_capacity(count);
        for (buffer, &size) in bufs.iter_mut().zip(sizes.iter()).take(count) {
            let payload = buffer
                .get_mut(..size)
                .ok_or_else(|| anyhow!("TUN device reported {size} bytes, more than the receive buffer holds"))?;
            slices.push(payload);
        }
        Ok(Some((TunBatch::Buffered(slices), permit)))
    }

    async fn dial_context_l4(&self, ctx: &CancellationToken, metadata: &Metadata) -> Result<Box<dyn CConn>> {
        let l4_client = self.l4_client.as_ref().ok_or_else(|| anyhow!("dial_context_l4 requires l4_client"))?;
        if self.exit_policy.is_some() {
            if let Some(this) = self.self_weak.upgrade() {
                this.start_exit_monitor();
            }
            self.ensure_exit_location(ctx).await?;
        }
        let conn: Box<dyn Conn> = if !metadata.resolved() || self.resolver_snapshot().is_some() {
            let r = self.resolver_snapshot().or_else(default_resolver);
            let mut options: Vec<DialerOption> = self.base.dial_options();
            options.push(with_resolver(r));
            let dialer = Arc::clone(l4_client);
            let dialer: Arc<dyn NetDialer> = dialer;
            options.push(with_net_dialer(dialer));
            // S11: remove with std-compat (unifies with the L4Client::dial_context branch below, which still returns old murmur_std_compat::net::Conn)
            Box::new(StreamAsOldConn::new(
                new_dialer(options).dial_context(ctx, "tcp", &metadata.remote_address()).await?,
            ))
        } else {
            let addr = metadata
                .addr_port()
                .ok_or_else(|| anyhow!("metadata.resolved() implies addr_port is Some"))?
                .to_string();
            l4_client.dial_context(ctx.clone(), "tcp", &addr).await?
        };
        // S11: remove with std-compat (murmur_transport_masque::l4proxy::L4Client::dial_context still returns old murmur_std_compat::net::Conn)
        Ok(new_conn(Box::new(OldConnAsStream(conn)), self))
    }
}

impl Drop for Masque {
    fn drop(&mut self) {
        self.run_ctx.cancel();
    }
}

#[async_trait]
impl CProxyAdapter for Masque {
    fn name(&self) -> String {
        self.base.name()
    }

    fn type_(&self) -> AdapterType {
        self.base.type_()
    }

    fn addr(&self) -> String {
        self.base.addr()
    }

    fn support_udp(&self) -> bool {
        self.base.support_udp()
    }

    fn proxy_info(&self) -> ProxyInfo {
        let mut info = self.base.proxy_info();
        info.dialer_proxy.clone_from(&self.option.basic.dialer_proxy);
        info
    }

    fn marshal_json(&self) -> Result<Vec<u8>> {
        self.base.marshal_json()
    }

    async fn dial_context(&self, ctx: &CancellationToken, metadata: &mut Metadata) -> Result<Box<dyn CConn>> {
        if self.l4_client.is_some() {
            return self.dial_context_l4(ctx, metadata).await;
        }
        let self_arc = self.self_arc()?;
        Self::run(&self_arc, ctx).await?;
        let tun_device = self.current_tun_device()?;
        let conn: Box<dyn Conn> = if !metadata.resolved() || self.resolver_snapshot().is_some() {
            let r = self.resolver_snapshot().or_else(default_resolver);
            let mut options: Vec<DialerOption> = self.base.dial_options();
            options.push(with_resolver(r));
            options.push(with_net_dialer(Arc::new(IpStackNetDialer { stack: Arc::clone(&tun_device) })));
            // S11: remove with std-compat (unifies with the tun_device.dial_tcp branch below; util::ip_stack::IpStack still murmur_std_compat::net::Conn based)
            Box::new(StreamAsOldConn::new(
                new_dialer(options).dial_context(ctx, "tcp", &metadata.remote_address()).await?,
            ))
        } else {
            let source = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            let destination =
                metadata.addr_port().ok_or_else(|| anyhow!("metadata.resolved() implies addr_port is Some"))?;
            tun_device.dial_tcp(ctx, "tcp", source, destination).await?
        };
        // S11: remove with std-compat (util::ip_stack::IpStack still murmur_std_compat::net::Conn based)
        Ok(new_conn(Box::new(OldConnAsStream(conn)), self))
    }

    async fn listen_packet_context(
        &self,
        ctx: &CancellationToken,
        metadata: &mut Metadata,
    ) -> Result<Arc<dyn CPacketConn>> {
        if self.l4_client.is_some() && self.tun_spec.is_none() {
            return Err(anyhow!("masque L4 proxy mode is not supported for UDP without a CONNECT-IP stack"));
        }
        let self_arc = self.self_arc()?;
        Self::run(&self_arc, ctx).await?;
        ProxyAdapter::resolve_udp(self, ctx, metadata).await?;
        let tun_device = self.current_tun_device()?;
        let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let pc = tun_device.listen_udp(ctx, "udp", local).await?;
        // S11: remove with std-compat (util::ip_stack::IpStack still murmur_std_compat::net::PacketConn based)
        Ok(new_packet_conn(Arc::new(murmur_common_net::io::OldPacketConnAsDatagram(pc)), self_arc))
    }

    fn support_uot(&self) -> bool {
        self.base.support_uot()
    }

    fn is_l3_protocol(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn unwrap(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        self.base.unwrap(metadata, touch)
    }

    fn close(&self) -> Result<()> {
        self.run_ctx.cancel();
        let tun_device = self.tun_device.lock().take().map(|slot| slot.device);
        if let Some(tun_device) = tun_device {
            let _ = tun_device.close();
        }
        if let Some(l4_client) = &self.l4_client {
            let _ = l4_client.close();
        }
        if let Some(exit_l4_client) = &self.exit_l4_client {
            let _ = exit_l4_client.close();
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyAdapter for Masque {
    fn dial_options(&self) -> Vec<DialerOption> {
        self.base.dial_options()
    }

    async fn resolve_udp(&self, ctx: &CancellationToken, metadata: &mut Metadata) -> Result<()> {
        if (!metadata.resolved() || self.resolver_snapshot().is_some()) && !metadata.host.is_empty() {
            let r = self.resolver_snapshot().or_else(default_resolver);
            let ip = resolve_ip_with_resolver(ctx, &metadata.host, self.base.prefer, r.as_deref())
                .await
                .map_err(|e| anyhow!("can't resolve ip: {e}"))?;
            metadata.dst_ip = Some(ip);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use murmur_component_ca::keypair::{KeyPairType, new_random_tls_key_pair};
    use murmur_testsupport_probe::ensure_test_crypto_provider;

    #[test]
    fn closed_conn_error_recognizes_connectip_and_quinn_close_errors() {
        use murmur_transport_masque::masque::connectip::CloseError;

        assert!(is_closed_conn_error(&anyhow::Error::from(CloseError { remote: true })));
        assert!(is_closed_conn_error(&anyhow::Error::from(CloseError { remote: false })));
        assert!(is_closed_conn_error(&anyhow::Error::from(quinn::ConnectionError::LocallyClosed)));
        assert!(is_closed_conn_error(&anyhow::Error::new(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))));
        assert!(!is_closed_conn_error(&anyhow!("transient error")));
    }

    /// The controller is left untouched for an empty/unrecognized `congestion-controller`, which
    /// must stay a distinct variant from an explicit `"cubic"` rather than collapse into it.
    #[test]
    fn congestion_controller_parse_distinguishes_unset_from_explicit_cubic() {
        assert_eq!(CongestionController::parse(""), CongestionController::Unset);
        assert_eq!(CongestionController::parse("not-a-real-controller"), CongestionController::Unset);
        assert_eq!(CongestionController::parse("cubic"), CongestionController::Cubic);
        assert_ne!(CongestionController::parse("cubic"), CongestionController::Unset);
        assert_eq!(CongestionController::parse("new_reno"), CongestionController::NewReno);
        assert_eq!(CongestionController::parse("bbr"), CongestionController::Bbr);
        assert_eq!(CongestionController::parse("bbr_meta_v2"), CongestionController::Bbr);
        assert_eq!(CongestionController::parse("bbr_meta_v1"), CongestionController::BbrMetaV1);
        assert_ne!(CongestionController::parse("bbr_meta_v1"), CongestionController::Bbr);
    }

    /// Pins every arm's initial window to the value computed for masque's initial packet size of
    /// `1242`. `unset`/`cubic`/`new_reno` ignore `cwnd` and land on `32 * 1242 = 39744`: the
    /// untouched default sender (fed `1242` when the client connection is built) and the cubic
    /// sender both hard-code the multiplier `32` and take no `cwnd` argument. `bbr`/`bbr_meta_v2`
    /// multiply `cwnd` (defaulted to `32` when 0) by the same `1242`. `bbr_meta_v1` multiplies the
    /// same defaulted `cwnd` by the fixed `1280` instead.
    #[test]
    fn congestion_controller_factory_matches_the_initial_windows() {
        fn window(cc: CongestionController, cwnd: i32) -> u64 {
            congestion_controller_factory(cc, cwnd).build(std::time::Instant::now(), 1280).initial_window()
        }

        for cwnd in [0, 16] {
            assert_eq!(window(CongestionController::Unset, cwnd), 32 * 1242, "cwnd={cwnd}");
            assert_eq!(window(CongestionController::Cubic, cwnd), 32 * 1242, "cwnd={cwnd}");
            assert_eq!(window(CongestionController::NewReno, cwnd), 32 * 1242, "cwnd={cwnd}");
        }

        assert_eq!(window(CongestionController::Bbr, 0), 32 * 1242);
        assert_eq!(window(CongestionController::Bbr, 16), 16 * 1242);
        assert_eq!(window(CongestionController::BbrMetaV1, 0), 32 * 1280);
        assert_eq!(window(CongestionController::BbrMetaV1, 16), 16 * 1280);
    }

    /// The L4 MASQUE transport must advertise flow-control windows above quinn's 1.25 MB default,
    /// while still bounding the aggregate receive window per connection.
    #[test]
    fn masque_transport_config_raises_quic_flow_control_windows() {
        let config = MasqueQuicConfig {
            enable_datagrams: true,
            initial_packet_size: 1242,
            keep_alive_period: MASQUE_KEEP_ALIVE_PERIOD,
        };
        let transport = Masque::build_masque_transport_config(&config, CongestionController::NewReno, 0);
        let debug = format!("{transport:?}");
        assert!(
            debug.contains(&format!("stream_receive_window: {MASQUE_STREAM_RECEIVE_WINDOW}")),
            "missing raised stream window: {debug}"
        );
        assert!(
            debug.contains(&format!("receive_window: {MASQUE_CONNECTION_RECEIVE_WINDOW}")),
            "missing raised connection window: {debug}"
        );
        assert!(debug.contains(&format!("send_window: {MASQUE_SEND_WINDOW}")), "missing raised send window: {debug}");
        assert!(debug.contains("keep_alive_interval: Some(10s)"), "keepalive must stay configured: {debug}");
    }

    /// The untouched default sender runs in Reno mode, so `Unset` must build the same controller as
    /// explicit `new_reno`, and explicit `cubic` a different one.
    #[test]
    fn unset_congestion_controller_builds_the_new_reno_default() {
        fn controller(cc: CongestionController) -> Box<dyn std::any::Any> {
            congestion_controller_factory(cc, 0).build(std::time::Instant::now(), 1280).into_any()
        }

        assert!(controller(CongestionController::Unset).is::<quinn::congestion::NewReno>());
        assert!(controller(CongestionController::NewReno).is::<quinn::congestion::NewReno>());
        assert!(controller(CongestionController::Cubic).is::<quinn::congestion::Cubic>());
    }

    fn generate_test_server_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        use murmur_component_ca::config::pem_sections;

        let (cert_pem, key_pem, _fingerprint) =
            new_random_tls_key_pair(KeyPairType::P256).expect("generate test tls server certificate");
        let cert_der = pem_sections(cert_pem.as_bytes())
            .into_iter()
            .find(|(label, _, _)| label == "CERTIFICATE")
            .map(|(_, der, _)| CertificateDer::from(der))
            .expect("parse test tls server certificate");
        let key_der = pem_sections(key_pem.as_bytes())
            .into_iter()
            .find_map(|(label, der, _)| match label.as_str() {
                "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(der.into())),
                "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(der.into())),
                "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(der.into())),
                _ => None,
            })
            .expect("parse test tls server certificate key");
        (cert_der, key_der)
    }

    #[derive(Debug)]
    struct NoVerify;

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::CryptoProvider::get_default()
                .expect("crypto provider installed")
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Regression test for the sibling of the flush defect: `H2TlsStream::close` used to reach
    /// into `self.inner.get_ref().0` and close the raw conn directly, bypassing
    /// `tokio_rustls::TlsStream::poll_shutdown` entirely (never flushing, never sending
    /// `close_notify`) — the same bug class as `component::tls::utls::Conn::close`. `rustls`
    /// caps its outgoing plaintext/ciphertext buffers at 64KiB (`DEFAULT_BUFFER_LIMIT`), so a
    /// single `write_all` call for a body under that cap is accepted and reported as fully
    /// written in one shot regardless of how much of it actually reached the socket; shrinking
    /// the client's send buffer and the server's receive buffer to a couple KiB, with nobody
    /// reading yet, guarantees most of that body is still sitting in the TLS layer, unsent, the
    /// instant `close()` is called.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn h2_tls_stream_close_delivers_full_write() {
        ensure_test_crypto_provider();

        fn shrink_send_buffer(stream: &TcpStream) {
            socket2::SockRef::from(stream).set_send_buffer_size(2 * 1024).expect("set send buffer size");
        }

        fn shrink_recv_buffer(stream: &TcpStream) {
            socket2::SockRef::from(stream).set_recv_buffer_size(2 * 1024).expect("set recv buffer size");
        }

        let (cert_der, key_der) = generate_test_server_cert();
        let mut server_tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("build test tls server config");
        // Unread tickets left in the kernel receive buffer make Linux send RST on close,
        // dropping the client's unacked write.
        server_tls_config.send_tls13_tickets = 0;
        let server_tls_config = Arc::new(server_tls_config);
        let client_tls_config = Arc::new(
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_no_client_auth(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener local addr");

        let client_raw = TcpStream::connect(addr).await.expect("client connect");
        shrink_send_buffer(&client_raw);
        let (server_raw, _) = listener.accept().await.expect("accept");
        shrink_recv_buffer(&server_raw);

        let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        let client_io: Box<dyn Conn> = Box::new(client_raw);
        let (client_result, server_result) = tokio::join!(
            tokio_rustls::TlsConnector::from(client_tls_config).connect(server_name, client_io),
            tokio_rustls::TlsAcceptor::from(server_tls_config).accept(server_raw),
        );
        let client_tls = client_result.expect("client handshake");
        let mut server_tls = server_result.expect("server handshake");

        // Comfortably under rustls's 64KiB `DEFAULT_BUFFER_LIMIT`, so the whole body is accepted
        // by a single `poll_write` call and `write_all` returns success without needing any read
        // on the peer side at all.
        let body = "x".repeat(50_000);

        let read_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match server_tls.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
            buf
        });

        let client_conn: Box<dyn Conn> = Box::new(H2TlsStream { inner: Mutex::new(client_tls) });
        {
            let mut client_conn = client_conn;
            client_conn.write_all(body.as_bytes()).await.expect("write body");
            client_conn.close().expect("close");
        }

        let received = tokio::time::timeout(Duration::from_secs(30), read_task)
            .await
            .expect("read timed out")
            .expect("read task panicked");
        assert_eq!(received.len(), body.len(), "write truncated by close");
        assert_eq!(received, body.as_bytes(), "write corrupted");
    }

    /// `generate_cert` used to fail every construction with a "NEEDED CRATE" error; this proves the
    /// construction path (key parsing, TLS config) completes end to end for the `h3-l4proxy` network
    /// mode. The default h3/h2 connect-ip modes build their TUN device later, on the first dial, so
    /// they are not covered here.
    #[test]
    fn masque_new_constructs_with_a_valid_config() {
        use murmur_component_ca::keypair::{
            OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_bit_string, der_oid, der_sequence,
        };

        let mut seed = [0u8; 32];
        let secret_key = loop {
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
            if let Ok(secret_key) = p256::SecretKey::from_bytes(&seed.into()) {
                break secret_key;
            }
        };
        let private_key_der = secret_key.to_sec1_der().expect("encode sec1 der").to_vec();
        let signing_key = p256::ecdsa::SigningKey::from(&secret_key);
        let public_key_bytes = signing_key.verifying_key().to_sec1_point(false).as_ref().to_vec();
        let public_key_der = der_sequence(&concat(&[
            der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)])),
            der_bit_string(&public_key_bytes),
        ]));

        let option = MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: BASE64_STANDARD.encode(&private_key_der),
            public_key: BASE64_STANDARD.encode(&public_key_der),
            network: "h3-l4proxy".to_owned(),
            ..Default::default()
        };

        Masque::new(option).expect("Masque::new must construct with a valid config now that generate_cert works");
    }

    use murmur_std_compat::net::{Conn as NetConn, PacketConn as NetPacketConn};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeTunState {
        packets: VecDeque<Vec<u8>>,
        stopped: bool,
    }

    struct BlockingTun {
        state: std::sync::Mutex<FakeTunState>,
        wake: std::sync::Condvar,
        active_reads: AtomicUsize,
        max_active_reads: AtomicUsize,
        read_calls: AtomicUsize,
        entered: tokio::sync::Notify,
    }

    impl BlockingTun {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: std::sync::Mutex::new(FakeTunState { packets: VecDeque::new(), stopped: false }),
                wake: std::sync::Condvar::new(),
                active_reads: AtomicUsize::new(0),
                max_active_reads: AtomicUsize::new(0),
                read_calls: AtomicUsize::new(0),
                entered: tokio::sync::Notify::new(),
            })
        }

        fn send(&self, packet: &[u8]) {
            let mut state = self.state.lock().unwrap();
            state.packets.push_back(packet.to_vec());
            self.wake.notify_all();
        }

        fn stop(&self) {
            let mut state = self.state.lock().unwrap();
            state.stopped = true;
            self.wake.notify_all();
        }

        fn max_active_reads(&self) -> usize {
            self.max_active_reads.load(Ordering::SeqCst)
        }

        async fn wait_read_calls(&self, expected: usize) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let entered = self.entered.notified();
                    if self.read_calls.load(Ordering::SeqCst) >= expected {
                        break;
                    }
                    entered.await;
                }
            })
            .await
            .expect("timed out waiting for a TUN read");
        }
    }

    #[async_trait::async_trait]
    impl IpStack for BlockingTun {
        async fn start(&self) -> Result<()> {
            Ok(())
        }

        async fn dial_tcp(
            &self,
            _ctx: &CancellationToken,
            _network: &str,
            _source: SocketAddr,
            _destination: SocketAddr,
        ) -> Result<Box<dyn NetConn>> {
            Err(anyhow!("fake TUN does not dial TCP"))
        }

        async fn dial_udp(
            &self,
            _ctx: &CancellationToken,
            _network: &str,
            _source: SocketAddr,
            _destination: SocketAddr,
        ) -> Result<Box<dyn NetConn>> {
            Err(anyhow!("fake TUN does not dial UDP"))
        }

        async fn listen_udp(
            &self,
            _ctx: &CancellationToken,
            _network: &str,
            _local: SocketAddr,
        ) -> Result<Box<dyn NetPacketConn>> {
            Err(anyhow!("fake TUN does not listen UDP"))
        }

        fn read(&self, buffers: &mut [Vec<u8>], sizes: &mut [usize], offset: usize) -> Result<usize> {
            let active = self.active_reads.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_reads.fetch_max(active, Ordering::SeqCst);
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            let packet = {
                let mut state = self.state.lock().unwrap();
                loop {
                    if let Some(packet) = state.packets.pop_front() {
                        break packet;
                    }
                    if state.stopped {
                        self.active_reads.fetch_sub(1, Ordering::SeqCst);
                        return Err(anyhow!("fake TUN stopped"));
                    }
                    state = self.wake.wait(state).unwrap();
                }
            };
            self.active_reads.fetch_sub(1, Ordering::SeqCst);
            let buffer = buffers.first_mut().ok_or_else(|| anyhow!("fake TUN read has no buffer"))?;
            let payload = buffer.get_mut(offset..).ok_or_else(|| anyhow!("fake TUN read offset out of range"))?;
            let len = packet.len().min(payload.len());
            payload[..len].copy_from_slice(&packet[..len]);
            sizes[0] = len;
            Ok(1)
        }

        fn write(&self, buffers: &[Vec<u8>], _offset: usize) -> Result<usize> {
            Ok(buffers.len())
        }

        fn mtu(&self) -> Result<u32> {
            Ok(1500)
        }

        fn name(&self) -> Result<String> {
            Ok("fake-tun".to_owned())
        }

        fn batch_size(&self) -> usize {
            1
        }

        fn close(&self) -> Result<()> {
            self.stop();
            Ok(())
        }
    }

    struct StopFakeTunOnDrop(Arc<BlockingTun>);

    impl Drop for StopFakeTunOnDrop {
        fn drop(&mut self) {
            self.0.stop();
        }
    }

    struct BlockingIpConn {
        unblock: CancellationToken,
        closed: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl IpConn for BlockingIpConn {
        async fn read_packet(&self) -> Result<Vec<u8>> {
            self.unblock.cancelled().await;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "tunnel closed").into())
        }

        async fn write_packet(&self, _b: &mut [u8]) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn close(&self) -> Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            self.unblock.cancel();
            Ok(())
        }
    }

    struct RecordingIpConn {
        written: mpsc::UnboundedSender<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl IpConn for RecordingIpConn {
        async fn read_packet(&self) -> Result<Vec<u8>> {
            Err(anyhow!("unused"))
        }

        async fn write_packet(&self, b: &mut [u8]) -> Result<Option<Vec<u8>>> {
            let _ = self.written.send(b.to_vec());
            Ok(None)
        }

        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    /// Captures `BlockingTun::read_calls` at the moment the packet is delivered, so the
    /// pending-before-read assertion cannot race with the reader looping into its next TUN read.
    struct RecordingIpConnWithReadProbe {
        written: mpsc::UnboundedSender<(Vec<u8>, usize)>,
        tun: Arc<BlockingTun>,
    }

    #[async_trait::async_trait]
    impl IpConn for RecordingIpConnWithReadProbe {
        async fn read_packet(&self) -> Result<Vec<u8>> {
            Err(anyhow!("unused"))
        }

        async fn write_packet(&self, b: &mut [u8]) -> Result<Option<Vec<u8>>> {
            let read_calls = self.tun.read_calls.load(Ordering::SeqCst);
            let _ = self.written.send((b.to_vec(), read_calls));
            Ok(None)
        }

        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_ended_tunnel_generation_retires_its_mips_stack() {
        let (private_key, public_key) = test_key_material();
        let masque = Masque::new(MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key,
            public_key,
            network: "h2".to_owned(),
            ip: "10.0.0.2/32".to_owned(),
            ..Default::default()
        })
        .expect("construct masque");

        let tun = BlockingTun::new();
        let _stop = StopFakeTunOnDrop(Arc::clone(&tun));
        let tun_arc = Arc::clone(&tun);
        let tun_device: Arc<dyn IpStack> = tun_arc;
        if let Some(previous) =
            masque.tun_device.lock().replace(TunDeviceSlot { device: Arc::clone(&tun_device), run_ctx: None })
        {
            previous.device.close().expect("close initial stack");
        }

        let state =
            Arc::new(BlockingIpConn { unblock: CancellationToken::new(), closed: Arc::new(AtomicBool::new(false)) });
        let ip_conn_arc = Arc::clone(&state);
        let ip_conn: Arc<dyn IpConn> = ip_conn_arc;
        let cleanup_conn = Arc::clone(&ip_conn);
        let (cleanup_tx, cleanup_rx) = tokio::sync::oneshot::channel();
        let run_ctx = masque.spawn_generation_tasks(&tun_device, &ip_conn, async move {
            let _ = cleanup_conn.close().await;
            let _ = cleanup_tx.send(());
        });
        tokio::time::timeout(Duration::from_secs(5), tun.wait_read_calls(1))
            .await
            .expect("TUN reader must start for the generation");

        run_ctx.cancel();
        assert!(
            masque.active_tun_device().is_none(),
            "a cancelled generation must not be active before async teardown runs"
        );
        tokio::time::timeout(Duration::from_secs(5), cleanup_rx)
            .await
            .expect("generation teardown timed out")
            .expect("teardown notification dropped");

        assert!(state.closed.load(Ordering::SeqCst), "the tunnel connection must be closed");
        assert!(masque.tun_device.lock().is_none(), "the retired generation must clear the stack slot");
        let error = masque.current_tun_device().err().expect("the retired generation must fail closed");
        assert!(error.to_string().contains("masque tunnel generation is not running"), "{error}");
        assert!(tun.state.lock().unwrap().stopped, "the retired generation must close its IP stack");

        let next = masque.ensure_tun_device(1280).expect("next generation stack");
        assert!(!Arc::ptr_eq(&next, &tun_device), "the next generation must build a fresh stack");
        next.close().expect("close next stack");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_generation_slot_is_not_active_and_is_replaced() {
        let (private_key, public_key) = test_key_material();
        let masque = Masque::new(MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key,
            public_key,
            network: "h2".to_owned(),
            ip: "10.0.0.2/32".to_owned(),
            ..Default::default()
        })
        .expect("construct masque");

        let tun = BlockingTun::new();
        let _stop = StopFakeTunOnDrop(Arc::clone(&tun));
        let tun_arc = Arc::clone(&tun);
        let tun_device: Arc<dyn IpStack> = tun_arc;
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        if let Some(previous) = masque
            .tun_device
            .lock()
            .replace(TunDeviceSlot { device: Arc::clone(&tun_device), run_ctx: Some(cancelled) })
        {
            previous.device.close().expect("close initial stack");
        }

        assert!(masque.active_tun_device().is_none(), "a cancelled generation must not be active");
        let error = masque.current_tun_device().err().expect("a cancelled generation must fail closed");
        assert!(error.to_string().contains("masque tunnel generation is not running"), "{error}");
        let next = masque.ensure_tun_device(1280).expect("fresh stack for the next generation");
        assert!(!Arc::ptr_eq(&next, &tun_device), "a cancelled generation's stack must not be reused");
        assert!(tun.state.lock().unwrap().stopped, "replacing a cancelled generation must close its stack");
        let slot = masque.tun_device.lock();
        assert!(slot.as_ref().is_some_and(|slot| Arc::ptr_eq(&slot.device, &next) && slot.run_ctx.is_none()));
        drop(slot);
        next.close().expect("close next stack");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reconnects_keep_one_tun_reader_and_hand_off_its_packet() {
        let tun = BlockingTun::new();
        let _stop = StopFakeTunOnDrop(Arc::clone(&tun));
        let device: Arc<dyn IpStack> = Arc::<BlockingTun>::clone(&tun);

        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        let conn1: Arc<dyn IpConn> = Arc::new(RecordingIpConn { written: tx1 });
        let conn2: Arc<dyn IpConn> = Arc::new(RecordingIpConn { written: tx2 });
        let conn3: Arc<dyn IpConn> = Arc::new(RecordingIpConn { written: tx3 });

        let tun_read = Arc::new(TunRead::new());
        let ctx1 = CancellationToken::new();
        Masque::spawn_tun_to_ip_task(
            Arc::clone(&device),
            Arc::clone(&conn1),
            ctx1.clone(),
            Arc::clone(&tun_read),
            "test".to_owned(),
        );
        tun.wait_read_calls(1).await;

        ctx1.cancel();
        let ctx2 = CancellationToken::new();
        Masque::spawn_tun_to_ip_task(
            Arc::clone(&device),
            Arc::clone(&conn2),
            ctx2.clone(),
            Arc::clone(&tun_read),
            "test".to_owned(),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(tun.max_active_reads(), 1, "a second TUN reader started after the first reconnect");

        ctx2.cancel();
        let ctx3 = CancellationToken::new();
        Masque::spawn_tun_to_ip_task(
            Arc::clone(&device),
            Arc::clone(&conn3),
            ctx3.clone(),
            Arc::clone(&tun_read),
            "test".to_owned(),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(tun.max_active_reads(), 1, "a second TUN reader started after the second reconnect");

        tun.send(&[1, 2, 3, 4]);
        let delivered = tokio::time::timeout(Duration::from_secs(5), rx3.recv())
            .await
            .expect("new tunnel did not receive the packet")
            .expect("new tunnel channel closed");
        assert_eq!(delivered, vec![1, 2, 3, 4]);
        assert!(rx1.try_recv().is_err(), "canceled tunnel received the packet");
        assert!(rx2.try_recv().is_err(), "canceled tunnel received the packet");
        assert_eq!(tun.max_active_reads(), 1);
        ctx3.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn canceled_tun_batch_is_handed_off_before_reader_permit_is_released() {
        let tun = BlockingTun::new();
        let _stop = StopFakeTunOnDrop(Arc::clone(&tun));
        let device: Arc<dyn IpStack> = Arc::<BlockingTun>::clone(&tun);
        let tun_read = Arc::new(TunRead::new());
        let ctx1 = CancellationToken::new();
        tun.send(&[9, 8, 7, 6]);

        let mut bufs: Vec<Vec<u8>> = vec![vec![0u8; 64]];
        let mut sizes = vec![0usize];
        let (batch, permit) = Masque::read_tun_batch(&tun_read, device.as_ref(), &mut bufs, &mut sizes, &ctx1)
            .await
            .expect("read TUN batch")
            .expect("TUN batch available");
        assert_eq!(tun_read.lock.available_permits(), 0, "TUN reader permit was released before handoff");

        ctx1.cancel();
        let packet = match batch {
            TunBatch::Buffered(slices) => slices[0].to_vec(),
            TunBatch::Pending(_) => panic!("expected buffered batch"),
        };
        {
            let mut pending = tun_read.pending.lock();
            pending.push_front(packet.clone());
        }
        drop(permit);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let conn: Arc<dyn IpConn> = Arc::new(RecordingIpConnWithReadProbe { written: tx, tun: Arc::clone(&tun) });
        let ctx2 = CancellationToken::new();
        Masque::spawn_tun_to_ip_task(Arc::clone(&device), conn, ctx2.clone(), Arc::clone(&tun_read), "test".to_owned());
        let (delivered, read_calls_at_delivery) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("next TUN reader did not receive the pending packet")
            .expect("next tunnel channel closed");
        assert_eq!(delivered, packet);
        assert_eq!(read_calls_at_delivery, 1, "next reader entered TUN read instead of taking pending");
        ctx2.cancel();
    }

    fn test_key_material() -> (String, String) {
        use murmur_component_ca::keypair::{
            OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_bit_string, der_oid, der_sequence,
        };

        let mut seed = [0u8; 32];
        let secret_key = loop {
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
            if let Ok(secret_key) = p256::SecretKey::from_bytes(&seed.into()) {
                break secret_key;
            }
        };
        let private_key_der = secret_key.to_sec1_der().expect("encode sec1 der").to_vec();
        let signing_key = p256::ecdsa::SigningKey::from(&secret_key);
        let public_key_bytes = signing_key.verifying_key().to_sec1_point(false).as_ref().to_vec();
        let public_key_der = der_sequence(&concat(&[
            der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)])),
            der_bit_string(&public_key_bytes),
        ]));
        (BASE64_STANDARD.encode(&private_key_der), BASE64_STANDARD.encode(&public_key_der))
    }

    #[derive(Debug)]
    struct FixedReceiveSegmentsSocket {
        segments: usize,
    }

    #[derive(Debug)]
    struct NeverWritablePoller;

    impl UdpPoller for NeverWritablePoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncUdpSocket for FixedReceiveSegmentsSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(NeverWritablePoller)
        }

        fn try_send(&self, _transmit: &UdpTransmit<'_>) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }

        fn poll_recv(
            &self,
            _cx: &mut TaskContext<'_>,
            _bufs: &mut [io::IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9))
        }

        fn max_receive_segments(&self) -> usize {
            self.segments
        }
    }

    #[test]
    fn movable_udp_socket_advertises_direct_receive_capacity_before_switch() {
        let helper: Arc<dyn AsyncUdpSocket> = Arc::new(FixedReceiveSegmentsSocket { segments: 1 });
        let direct: Arc<dyn AsyncUdpSocket> = Arc::new(FixedReceiveSegmentsSocket { segments: 64 });
        let movable = MovableUdpSocket::new(helper, &direct);
        assert_eq!(movable.max_receive_segments(), 64);
        movable.switch_to_direct(direct);
        assert_eq!(movable.max_receive_segments(), 64);
    }

    #[test]
    fn helper_proxy_parses_supported_schemes_and_rejects_others() {
        let socks = HelperProxy::parse("socks5://127.0.0.1:1080").expect("socks5 URL");
        assert_eq!(socks.kind, HelperKind::Socks5);
        assert_eq!(socks.host, "127.0.0.1");
        assert_eq!(socks.port, 1080);

        let auth = HelperProxy::parse("socks5h://user%40example:p%40ss@proxy.example:1081").expect("auth URL");
        assert_eq!(auth.kind, HelperKind::Socks5);
        assert_eq!(auth.username.as_deref(), Some("user@example"));
        assert_eq!(auth.password.as_deref(), Some("p@ss"));
        assert!(!format!("{auth:?}").contains("p@ss"));

        let http = HelperProxy::parse("http://192.0.2.10:8080").expect("http URL");
        assert_eq!(http.kind, HelperKind::Http);
        assert_eq!(http.port, 8080);

        let v6 = HelperProxy::parse("socks5://[::1]:1080").expect("IPv6 URL");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.addr(), "[::1]:1080");

        assert!(HelperProxy::parse("https://192.0.2.10:443").is_err());
        assert!(HelperProxy::parse("socks5://127.0.0.1").is_err());
        assert!(HelperProxy::parse("not a url").is_err());
    }

    #[test]
    fn exit_policy_handles_allow_deny_and_invalid_specs() {
        assert!(ExitPolicy::parse("").expect("empty").is_none());
        assert!(ExitPolicy::parse("off").expect("off").is_none());
        let allow = ExitPolicy::parse("de, nl").expect("allow list").expect("policy");
        assert!(allow.accepts("DE"));
        assert!(allow.accepts("nl"));
        assert!(!allow.accepts("IR"));
        let deny = ExitPolicy::parse("!IR,AZ").expect("deny list").expect("policy");
        assert!(!deny.accepts("ir"));
        assert!(!deny.accepts("AZ"));
        assert!(deny.accepts("DE"));
        assert!(ExitPolicy::parse("DE,INVALID").is_err());
        assert!(ExitPolicy::parse("!").is_err());
    }

    #[test]
    fn trace_loc_is_read_from_cloudflare_trace() {
        let body = "fl=123\nip=203.0.113.1\nloc=de\ncolo=FRA\n";
        assert_eq!(parse_trace_loc(body).as_deref(), Some("DE"));
        assert_eq!(parse_trace_loc("loc=\n"), None);
        assert_eq!(parse_trace_loc("loc=DEU\n"), None);
    }

    #[test]
    fn ipv4_udp_packet_round_trips_and_checksums() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(162, 159, 198, 1);
        let packet = build_ipv4_udp(src, 40_000, dst, 443, b"quic").expect("build packet");
        assert_eq!(ipv4_checksum(packet.get(..IPV4_HEADER_LEN).expect("header")), 0);
        let (parsed_src, src_port, parsed_dst, dst_port, payload) = parse_ipv4_udp(&packet).expect("parse packet");
        assert_eq!((parsed_src, src_port, parsed_dst, dst_port, payload), (src, 40_000, dst, 443, b"quic".as_slice()));
    }

    #[tokio::test]
    async fn masque_new_validates_handshake_via_and_exit_loc_modes() {
        let (private_key, public_key) = test_key_material();
        let make = |network: &str, handshake_via: &str, exit_loc: &str| MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            ip: "172.16.0.2/32".to_owned(),
            network: network.to_owned(),
            handshake_via: handshake_via.to_owned(),
            exit_loc: exit_loc.to_owned(),
            ..Default::default()
        };

        let err = Masque::new(make("h2", "socks5://127.0.0.1:1080", "")).expect_err("h2 must be refused");
        assert!(err.to_string().contains("handshake-via"), "{err}");
        Masque::new(make("h3", "socks5://127.0.0.1:1080", "")).expect("h3 connect-ip options");
        let err = Masque::new(make("h2", "", "DE")).expect_err("exit-loc on h2 must be refused");
        assert!(err.to_string().contains("exit-loc"), "{err}");
        let err = Masque::new(make("h3-l4proxy", "ftp://127.0.0.1:21", "")).expect_err("scheme must be checked");
        assert!(err.to_string().contains("scheme"), "{err}");

        Masque::new(make("h3-l4proxy", "socks5://127.0.0.1:1080", "DE")).expect("valid l4proxy options");
    }

    #[tokio::test]
    async fn http_connect_sends_connect_and_auth_and_rejects_non_200() {
        let helper = HelperProxy {
            kind: HelperKind::Http,
            host: "127.0.0.1".to_owned(),
            port: 8080,
            username: Some("user".to_owned()),
            password: Some("pass".to_owned()),
        };
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                server.read_exact(&mut byte).await.expect("read request");
                let [value] = byte;
                request.push(value);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            assert!(text.starts_with(&format!("CONNECT {CONNECT_SNI}:443 HTTP/1.1\r\n")), "{text}");
            assert!(text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"), "{text}");
            server.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.expect("write response");
        });
        http_connect(&mut client, &helper, CONNECT_SNI, 443).await.expect("200 accepted");
        server_task.await.expect("server task");

        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                server.read_exact(&mut byte).await.expect("read request");
                let [value] = byte;
                request.push(value);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            server.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await.expect("write response");
        });
        let err = http_connect(&mut client, &helper, CONNECT_SNI, 443).await.expect_err("407 rejected");
        assert!(err.to_string().contains("407"), "{err}");
        server_task.await.expect("server task");
    }

    async fn recv_one(socket: &Socks5UdpSocket, buf: &mut [u8]) -> io::Result<(usize, RecvMeta)> {
        let mut meta = [RecvMeta::default()];
        let n = std::future::poll_fn(|cx| {
            let mut bufs = [io::IoSliceMut::new(&mut *buf)];
            socket.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await?;
        Ok((n, meta[0]))
    }

    #[tokio::test]
    async fn socks5_udp_helper_encapsulates_and_decapsulates_datagrams() {
        let relay_udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind relay");
        let relay_addr = relay_udp.local_addr().expect("relay addr");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind socks listener");
        let socks_addr = listener.local_addr().expect("socks addr");
        let (keep_tx, keep_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept socks");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("read greeting");
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.expect("write auth");
            let mut request = [0u8; 10];
            stream.read_exact(&mut request).await.expect("read request");
            assert_eq!(request[..3], [5, socks5t::CMD_UDP_ASSOCIATE, 0]);
            let port = relay_addr.port().to_be_bytes();
            let reply = [5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]];
            stream.write_all(&reply).await.expect("write reply");
            let _ = keep_rx.await;
        });
        let relay = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = relay_udp.recv_from(&mut buf).await.expect("recv relay");
            let (addr, payload) = socks5t::decode_udp_packet(&buf[..n]).expect("decode socks udp");
            assert_eq!(payload, b"hello");
            let reply = socks5t::encode_udp_packet(&addr, b"world").expect("encode socks udp");
            relay_udp.send_to(&reply, from).await.expect("send relay");
        });

        let (private_key, public_key) = test_key_material();
        let option = MasqueOption {
            name: "test-socks-helper".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key,
            public_key,
            network: "h3-l4proxy".to_owned(),
            handshake_via: format!("socks5://{socks_addr}"),
            ..Default::default()
        };
        let masque = Masque::new(option).expect("construct masque");
        let helper = masque.helper.as_ref().expect("helper parsed").clone();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4443);
        let ctx = CancellationToken::new();
        let socket = Arc::new(masque.open_socks5_udp_helper(&ctx, &helper, remote).await.expect("open helper"));
        let transmit =
            UdpTransmit { destination: remote, ecn: None, contents: b"hello", segment_size: None, src_ip: None };
        let mut poller = Arc::clone(&socket).create_io_poller();
        std::future::poll_fn(|cx| {
            loop {
                match socket.try_send(&transmit) {
                    Ok(()) => return Poll::Ready(Ok(())),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => match poller.as_mut().poll_writable(cx) {
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    },
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        })
        .await
        .expect("send through helper");
        let mut buf = [0u8; 128];
        let (count, meta) = tokio::time::timeout(Duration::from_secs(5), recv_one(&socket, &mut buf))
            .await
            .expect("recv timeout")
            .expect("recv through helper");
        assert_eq!(count, 1);
        assert_eq!(meta.len, 5);
        assert_eq!(&buf[..meta.len], b"world");
        assert_eq!(meta.addr, remote);
        let _ = keep_tx.send(());
        server.await.expect("socks server task");
        relay.await.expect("relay task");
    }

    #[test]
    fn masque_l4_connections_defaults_and_validates() {
        let (private_key, public_key) = test_key_material();
        let make = |l4_connections: i32, exit_loc: &str| MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            network: "h3-l4proxy".to_owned(),
            exit_loc: exit_loc.to_owned(),
            l4_connections,
            ..Default::default()
        };

        for (value, expected) in [(0, DEFAULT_L4_CONNECTIONS), (1, 1), (2, 2), (8, 8), (16, 16), (1024, 1024)] {
            let masque = Masque::new(make(value, "")).expect("valid l4-connections");
            let client = masque.l4_client.as_ref().expect("traffic l4 client");
            assert_eq!(client.pool_size(), expected, "l4-connections={value}");
        }

        let masque = Masque::new(make(3, "DE")).expect("valid l4-connections with exit-loc");
        assert_eq!(masque.l4_client.as_ref().expect("traffic client").pool_size(), 3);
        assert_eq!(masque.exit_l4_client.as_ref().expect("exit client").pool_size(), 1);

        let err = Masque::new(make(-1, "")).expect_err("negative l4-connections");
        assert!(err.to_string().contains("negative"), "{err}");
        let err = Masque::new(make(1025, "")).expect_err("excess l4-connections");
        assert!(err.to_string().contains("1024"), "{err}");

        let option: MasqueOption = serde_json::from_str(r#"{"l4-connections": 4}"#).expect("decode l4-connections");
        assert_eq!(option.l4_connections, 4);
        let option: MasqueOption = serde_json::from_str("{}").expect("decode default l4-connections");
        assert_eq!(option.l4_connections, 0);
        assert!(format!("{:?}", make(4, "")).contains("l4_connections: 4"));
    }

    #[test]
    fn connect_ip_mtu_is_derived_from_the_quic_datagram_budget() {
        assert_eq!(resolve_connect_ip_mtu(0, false, 1423).expect("auto IPv4"), 1423);
        assert_eq!(resolve_connect_ip_mtu(1420, false, 1423).expect("configured cap"), 1420);
        assert_eq!(resolve_connect_ip_mtu(0, true, 1280).expect("auto IPv6"), 1280);
        let err = resolve_connect_ip_mtu(1420, false, 1419).expect_err("configured MTU above budget");
        assert!(err.to_string().contains("exceeds"), "{err}");
        let err = resolve_connect_ip_mtu(0, true, 1279).expect_err("IPv6 below minimum");
        assert!(err.to_string().contains("IPv6 minimum"), "{err}");
        assert_eq!(resolve_connect_ip_mtu(0, false, 1199).expect("initial 1242-byte budget"), 1199);
        let err = resolve_connect_ip_mtu(0, false, 575).expect_err("below IPv4 floor");
        assert!(err.to_string().contains("minimum"), "{err}");
    }

    #[test]
    fn masque_timing_options_default_and_override() {
        let defaults = MasqueTimeouts::default();
        let option = MasqueOption::default();
        let resolved = MasqueTimeouts::from_option(&option).expect("default timings");
        assert_eq!(resolved.helper_setup, defaults.helper_setup);
        assert_eq!(resolved.helper_handshake, defaults.helper_handshake);
        assert_eq!(resolved.helper_max_attempts, defaults.helper_max_attempts);
        assert_eq!(resolved.helper_retry_backoff, defaults.helper_retry_backoff);
        assert_eq!(resolved.migrate, defaults.migrate);
        assert_eq!(resolved.mtu_settle, defaults.mtu_settle);
        assert_eq!(resolved.mtu_monitor_interval, defaults.mtu_monitor_interval);

        let option: MasqueOption = serde_json::from_str(
            r#"{"helper-setup-timeout-ms":5000,"helper-handshake-timeout-ms":3500,"helper-max-attempts":6,"helper-retry-backoff-ms":400,"migrate-timeout-ms":12000,"mtu-settle-timeout-ms":1500,"mtu-monitor-interval-ms":2500}"#,
        )
        .expect("decode timing options");
        let resolved = MasqueTimeouts::from_option(&option).expect("override timings");
        assert_eq!(resolved.helper_setup, Duration::from_millis(5000));
        assert_eq!(resolved.helper_handshake, Duration::from_millis(3500));
        assert_eq!(resolved.helper_max_attempts, 6);
        assert_eq!(resolved.helper_retry_backoff, Duration::from_millis(400));
        assert_eq!(resolved.migrate, Duration::from_millis(12000));
        assert_eq!(resolved.mtu_settle, Duration::from_millis(1500));
        assert_eq!(resolved.mtu_monitor_interval, Duration::from_millis(2500));

        let mut invalid = MasqueOption::default();
        invalid.helper_handshake_timeout_ms = -1;
        let err = MasqueTimeouts::from_option(&invalid).expect_err("negative timeout");
        assert!(err.to_string().contains("helper-handshake-timeout-ms"), "{err}");
        let mut invalid = MasqueOption::default();
        invalid.helper_max_attempts = -1;
        let err = MasqueTimeouts::from_option(&invalid).expect_err("negative attempts");
        assert!(err.to_string().contains("helper-max-attempts"), "{err}");
    }

    #[test]
    fn h3_l4proxy_with_udp_keeps_a_connect_ip_stack_for_udp() {
        let (private_key, public_key) = test_key_material();
        let make = |udp: bool, ip: &str| MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            network: "h3-l4proxy".to_owned(),
            ip: ip.to_owned(),
            udp,
            ..Default::default()
        };
        let hybrid = Masque::new(make(true, "10.0.0.2/32")).expect("hybrid l4proxy+udp");
        assert!(hybrid.l4_client.is_some(), "TCP must stay on the pooled L4 fast path");
        assert!(hybrid.tun_spec.is_some(), "UDP needs the CONNECT-IP stack");
        assert!(hybrid.support_udp(), "hybrid mode must advertise UDP");

        let no_prefix = Masque::new(make(true, "")).expect("l4proxy without prefixes");
        assert!(no_prefix.l4_client.is_some());
        assert!(no_prefix.tun_spec.is_none());
        assert!(!no_prefix.support_udp(), "UDP without prefixes keeps the old fail-closed surface");

        let tcp_only = Masque::new(make(false, "10.0.0.2/32")).expect("TCP-only l4proxy");
        assert!(tcp_only.l4_client.is_some());
        assert!(tcp_only.tun_spec.is_none());
        assert!(!tcp_only.support_udp());
    }

    #[test]
    fn masque_mtu_config_rejects_out_of_range_values() {
        let (private_key, public_key) = test_key_material();
        let make = |mtu: i32| MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            network: "h2".to_owned(),
            ip: "10.0.0.2/32".to_owned(),
            mtu,
            ..Default::default()
        };
        for mtu in [0, 68, 1420, i32::from(u16::MAX)] {
            Masque::new(make(mtu)).expect("valid mtu");
        }
        for mtu in [-1, 67, i32::from(u16::MAX) + 1] {
            let err = Masque::new(make(mtu)).expect_err("invalid mtu");
            assert!(err.to_string().contains("mtu"), "mtu={mtu}: {err}");
        }
    }

    #[test]
    fn masque_initial_mtu_defaults_and_validates() {
        let (private_key, public_key) = test_key_material();
        let make = |initial_mtu: i32| MasqueOption {
            name: "test-masque".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            network: "h3-l4proxy".to_owned(),
            initial_mtu,
            ..Default::default()
        };

        for (value, expected) in [(0, 1242), (1200, 1200), (1360, 1360), (1400, 1400), (1452, 1452)] {
            let masque = Masque::new(make(value)).expect("valid initial-mtu");
            assert_eq!(masque.quic_config.initial_packet_size, expected, "initial-mtu={value}");
        }
        for value in [-1, 1199, 1453] {
            let err = Masque::new(make(value)).expect_err("invalid initial-mtu");
            assert!(err.to_string().contains("initial-mtu"), "initial-mtu={value}: {err}");
        }

        let option: MasqueOption = serde_json::from_str(r#"{"initial-mtu": 1400}"#).expect("decode initial-mtu");
        assert_eq!(option.initial_mtu, 1400);
        assert!(format!("{:?}", make(1400)).contains("initial_mtu: 1400"));
    }
}
