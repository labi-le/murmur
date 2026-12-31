# 0007. Hybrid H3 L4 TCP fast path with CONNECT-IP UDP fallback

## Status

Accepted. Related to ADR 0006 (CONNECT-IP inner MTU from the QUIC datagram budget).

## Context

The router's WARP-FOREIGN adapter used `network: h3` (CONNECT-IP) so UDP and QUIC traffic could
pass, but the single CONNECT-IP tunnel and smoltcp TUN data path capped sustained download
throughput around 200 Mbps on the live PC. A controlled eight-stream `iperf3` download through the
live PC (`146.0.73.72:5201 -R -P 8`) measured 277 Mbits/sec receiver at 2.09 murmur cores and
72.6 percent total router CPU busy; the same path was CPU-bound well below the WAN ceiling.

The `h3-l4proxy` mode already carried TCP over six pooled HTTP/3 connections and had previously
measured roughly 600 to 800 Mbps on the same router, but it refused UDP entirely. CONNECT-IP was
needed for UDP and QUIC flows, while L4 proxy is substantially cheaper per byte for TCP streams.

## Decision

When `network: h3-l4proxy` is combined with `udp: true` and configured `ip`/`ipv6` prefixes, keep
both paths in one adapter:

- TCP requests use the six-connection `L4Client` fast path over HTTP/3 streams;
- UDP/QUIC requests lazily start a CONNECT-IP TUN generation for UDP only, sized from the QUIC
  datagram budget as decided in ADR 0006;
- `network: h3-l4proxy` without UDP prefixes, or with `udp: false`, keeps the previous TCP-only
  fail-closed UDP surface;
- `network: h3` keeps the existing all-in-one CONNECT-IP behavior unchanged.

The router's `WARP-FOREIGN` adapter uses `network: h3-l4proxy`, `udp: true`, `ip:
172.16.0.2/32`, `l4-connections: 6`, `mtu` omitted (auto), `initial-mtu: 1400` and
`congestion-controller: cubic`, with `handshake-via: socks5://192.168.1.2:1081`.

## Measurements

- Hybrid eight-stream `iperf3 -R` download: 676 Mbits/sec receiver, 741 Mbits/sec sender,
  1.81 murmur cores, 78.7 percent total router CPU busy (previous CONNECT-IP-only: 277 Mbits/sec
  receiver, 2.09 murmur cores, 72.6 percent busy).
- Controller delay probe on WARP-FOREIGN: 74 ms after the pooled L4 connections were connected
  (CONNECT-IP-only cold dials were about 4.8 to 6 s because every helper fallback re-ran the
  handshake and migration).
- UDP path: three public NTP exchanges from the live PC (162.159.200.1, 162.159.200.123,
  time.google.com) each returned a 48-byte reply through the CONNECT-IP TUN; logs showed
  `[Masque](WARP-FOREIGN) CONNECT-IP inner MTU 1348 bytes (QUIC datagram budget 1348 bytes)` and
  `[UDP] ... using PC[WARP-FOREIGN]`.
- The helper still rejects SOCKS5 UDP ASSOCIATE with reply code 7, so every QUIC connection uses
  the existing TCP CONNECT/H2 fallback and direct-path migration; the payload path remains direct.

## Alternatives

- Keeping `network: h3` only was rejected: per-packet CONNECT-IP/smoltcp processing made the
  router CPU-bound around 200 Mbps for TCP downloads.
- Reverting to TCP-only `h3-l4proxy` was rejected because it drops UDP and QUIC.
- Splitting TCP and UDP into two separate adapters/groups was rejected as a configuration and
  routing complexity increase for the same behavior now contained in one adapter.

## Consequences

TCP throughput returns to the six-stream HTTP/3 L4 path while UDP and QUIC continue through the
CONNECT-IP TUN. A UDP flow starts the additional CONNECT-IP QUIC connection lazily, so TCP-only
traffic does not pay its startup cost. Per-connection memory and window settings remain those of
the existing L4 pool and the single UDP TUN stack.
