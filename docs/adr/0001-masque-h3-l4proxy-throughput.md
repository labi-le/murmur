# 0001. MASQUE h3-l4proxy throughput settings for the router

## Status

Superseded in part by ADR 0004 (router congestion controller) and ADR 0006 (CONNECT-IP MTU from the QUIC datagram budget).

## Context

The OpenWrt router carries WARP-FOREIGN through Cloudflare MASQUE with `handshake-via` to a
local SOCKS5 helper. The helper (`fptn-helper`) rejects SOCKS5 UDP ASSOCIATE with reply code 7, so
every QUIC handshake falls back to the helper's H2 CONNECT bridge and the payload path migrates to
a direct QUIC flow. The router is a 4-core MediaTek ARM64 SoC with a 1 Gbps WAN port, about 496
MiB RAM and no cpufreq governor. The earlier pool, window and socket-buffer work set the
per-connection defaults; the remaining question was whether connection count, congestion control,
MTU, CPU placement or QUIC cipher choice could raise sustained throughput further.

Measurements used an iperf3 server on the public Internet through the router TPROXY path, with
3 to 4 second `-P 4` and `-P 8` runs and `/proc/stat` plus `/proc/<pid>/stat` snapshots around each
run. The remote server and WARP path vary by roughly 10 to 20 percent between phases; outliers
where the server-side send rate collapsed are called out rather than hidden in an average.

## Decision

Use six pooled L4 connections (`l4-connections: 6`) on the WARP-FOREIGN adapter, keep BBR, keep the
1242-byte initial QUIC packet size, and keep the existing QUIC flow-control windows and 2 MiB UDP
socket buffers. Restrict the QUIC TLS client configuration to
`TLS13_AES_128_GCM_SHA256`; leave the HTTP/2 TLS configuration unchanged. Retire pooled QUIC
connections when `L4Client` is dropped so a configuration reload cannot leave stale sessions behind.
The code default for an omitted `l4-connections` stays 1; the higher pool is an explicit setting
for this high-bandwidth adapter.

## Measurements

### Connection pool size

| `l4-connections` | up4 Mbps | up8 Mbps | down4 Mbps | down8 Mbps | Notes |
|---:|---:|---:|---:|---:|---|
| 3 | 573 to 591 | 554 to 579 | 597 to 665 | 556 to 616 | one server-side collapse at 439 down4 and 502 down8 |
| 4 | 544 to 594 | 565 to 588 | 546 to 641 | 615 to 650 | upload neutral, download mixed |
| 6 | 578 to 591 | 567 to 588 | 603 to 679 | 645 to 709 | best repeatable 8-stream download, upload neutral |
| 8 | 525 to 578 | 506 to 579 | 608 to 687 | 607 to 686 | no consistent gain over 6, more startup handshakes |

Six connections gave about 8 to 15 percent more eight-stream download throughput than three across
two confirmation rounds. Upload stayed inside run-to-run noise. Pooled six-connection runs used
about 40 MiB resident memory with `MemAvailable` around 107 MiB; memory did not scale with pool size
enough to separate 6 from 8. Eight connections added startup handshakes without a repeatable
throughput gain, so six is the operational setting.

### CPU, MTU and congestion control

During 550 to 650 Mbps runs, murmur used about 1.6 to 1.9 cores and total CPU busy across the four
cores was 63 to 75 percent. No core was saturated, the SoC has no cpufreq governor to tune and the
thermal reading was 42.6 C during the session. The router CPU is not the hard ceiling at this
throughput.

ICMP echo with `DF` and 1472-byte payload passes to both `1.1.1.1` and `162.159.198.2`, so the IP
path MTU is 1500. A 2500-packet WAN capture showed every full-size QUIC datagram at 1242 bytes. An
experimental 1452-byte initial MTU caused the connection to black-hole and reset to 1200 bytes, with
subsequent pool handshakes failing; restoring 1242 recovered throughput. Large QUIC UDP packets
above 1242 are dropped on this route or endpoint even though ICMP reaches the same address. Keep
1242 as the safe outer packet size.

CUBIC and BBR were within noise of each other on the same test sequence (CUBIC up8 566 Mbps and
down8 621 Mbps; BBR pool3 up8 563 Mbps and down8 616 Mbps). BBR is the default and was kept.
Disabling QUIC stream send fairness produced no consistent gain across alternating A/B phases and
was reverted. Moving a single Ethernet NAPI thread and changing the RPS mask produced no
repeatable gain beyond network noise; only one of the two NAPI threads was moved, so the
all-thread affinity variant remains untested. The packet-steering default of NAPI on CPU 0 and RPS
to CPU 2 was restored.

### QUIC cipher suite

Pre-filtering and filtered builds were measured in alternating release runs. Up4 received rates
overlapped (511 to 574 Mbps before, 549 to 568 Mbps with AES-128) and user CPU stayed near 29
percent; the test could not isolate a throughput win above network noise. The change is kept
because `TLS13_AES_128_GCM_SHA256` is the mandatory QUIC suite in RFC 9001 and uses fewer AES rounds
on the Cortex-A53 cores, while Cloudflare negotiated it successfully in production. A unit test
asserts the QUIC provider offers only that suite.

### Teardown

`L4Client` now closes its live QUIC connections in `Drop`, and `Masque` cancels its run context in
`Drop`. The targeted test `dropping_client_closes_live_connections` verifies a dropped client closes
the underlying QUIC connection. This removes the stale-session failure mode seen when the adapter is
rebuilt on configuration changes.

## Alternatives considered

An eight-connection pool was rejected because extra startup handshakes and higher CPU during upload
did not produce a repeatable throughput gain over six.

A 1452-byte QUIC initial MTU was rejected after it black-holed and collapsed to 1200 bytes. The
path's IP MTU is 1500, but this endpoint or route drops larger QUIC UDP packets.

CUBIC, disabled send fairness and the tested one-thread NAPI and RPS-mask variants were rejected
because they did not improve the measured result outside noise.

Changing the global `l4-connections` default to six was rejected. Other adapters and routers do not
share this workload, and the existing validation test pins backward-compatible defaults. The
router's WARP-FOREIGN configuration sets six explicitly.

## Consequences

The WARP-FOREIGN adapter opens six QUIC connections through the helper during preconnect, so startup
logs more helper fallbacks and takes slightly longer to fill the pool. Steady-state memory measured
about 40 MiB resident with roughly 107 MiB available. Each connection carries a 16 MiB connection
receive window and an 8 MiB stream receive window, so worst-case buffering is bounded by the number
of active streams and the configured pool; on a 496 MiB router, lower `l4-connections` if memory
pressure appears under many simultaneous downloads.

Observed throughput on the test workstation reached about 580 Mbps upload and 645 to 709 Mbps
download with eight parallel streams, above the 400 Mbps target. The remaining limit appears to be
the Cloudflare WARP path and public iperf3 endpoint variance, not router CPU. Raising the ceiling
further requires a different exit path or provider, not router-side tuning.

Verification for the code changes uses `tools/cargo-slot cargo test -p murmur-transport-masque`,
`tools/cargo-slot cargo test -p murmur-adapter-outbound`, and the repository gate commands in
`AGENTS.md`.
