# 0004. Use CUBIC for the router WARP-FOREIGN CPU budget

## Status

Accepted

This supersedes the router congestion-controller choice in ADR 0001 and ADR 0003. Their other
settings (six pooled connections, 1400-byte initial QUIC MTU, AES-128-GCM, log gating) stay in
effect.

## Context

ADR 0003 left the router at `initial-mtu: 1400` with BBR. A CPU follow-up measured the router
during eight-stream `iperf3` uploads through TPROXY to the public server at `146.0.73.72:5201`
(8 s runs, `/proc/stat`, `/proc/<pid>/task/*/stat`, `/proc/net/dev` snapshots):

- Application send was 0.69 to 0.74 Gbps and server receive was 0.63 to 0.68 Gbps. `eth0` is a
  2.5 Gbps DSA conduit carrying the 1000 Mbps WAN port; its transmit counter read 0.72 to 0.79 Gbps
  during the runs, while the provider plan is 800 Mbps. The DSA `wan` counter was not usable as an
  absolute rate: it read 0.79 to 0.87 Gbps in BBR runs (above `eth0` TX) and 0.64 to 0.68 Gbps in
  CUBIC runs (below application send). Treat the physical/provider path as the throughput ceiling,
  so CPU work below 100 percent is headroom rather than a direct rate guarantee.
- BBR runs used 1.96 to 2.14 murmur cores and 84 to 86 percent total CPU across the four cores
  (CPU 0 about 90 percent, CPUs 1 and 3 about 85 percent, CPU 2 about 76 to 80 percent). The
  remaining ~1.3 cores were kernel softirq, NAPI and other system work.
- ADR 0002's profile showed the hot path is `quinn::connection::ConnectionDriver::poll` (84 percent
  cumulative), `poll_transmit` (36), `sendmsg` (18), `recvfrom` (9), AWS-LC AES-GCM (13) and
  `on_ack_received` (15); tracing spans were already gated out.

The router has no cpufreq governor to tune, and the CPU is a four-core Cortex-A53 with `aes`,
`pmull`, `sha1`, `sha2` and `crc32` features.

## Experiments

### Kernel knobs (all negative, restored)

Each setting was applied, measured on two eight-stream uploads, and restored. All values are
application-sent Mbps and total router CPU busy percent.

| Variant | Sent Mbps | Murmur cores | Total busy | Result |
|---|---:|---:|---:|---|
| baseline BBR | 714 to 736 | 1.96 to 2.14 | 84.6 to 85.6 | reference |
| conntrack accounting off | 725 to 772 | 2.08 to 2.18 | 84.8 to 85.5 | no repeatable gain |
| RPS flow table (`rps_sock_flow_entries=32768`, `rps_flow_cnt=32768`) | 746 to 767 | 2.10 to 2.18 | 87.4 to 87.5 | slightly more CPU |
| `eth0` `rx-udp-gro-forwarding=on` | 735 to 743 | 2.12 to 2.14 | 84.6 to 85.9 | no gain |
| router TCP `cubic` instead of `bbr` | 732 to 736 | 2.08 to 2.15 | 85.6 to 86.2 | no gain |

Turning `rx-udp-gro-forwarding` on, filling the RPS flow table, disabling conntrack accounting and
changing the router's local TCP congestion control were rejected. The RPS flow setup also shifted
softirq work away from CPU 2 without reducing total CPU.

### Build flags (negative, reverted)

A router binary was built with `RUSTFLAGS="-C target-cpu=cortex-a53"` (which adds `aes`, `crc`,
`pmuv3`, `sha2` to the default `neon`), `CARGO_PROFILE_RELEASE_LTO=thin` and
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`. The stripped binary was 48.5 MiB versus 61.8 MiB for the
normal build, but paired runs showed no repeatable user-CPU win: user CPU per sent Gbps stayed
about 1.70, and total CPU busy was 83.2 to 84.4 percent against adjacent baseline runs at 84.6 to
85.6 percent while application throughput stayed within path noise. The default build stays
deployed.

### Connection congestion controller (positive)

The router `WARP-FOREIGN` adapter was switched from `congestion-controller: bbr` to
`congestion-controller: cubic` without changing the binary or any other adapter option. Alternating
runs on the same router, separated by service restarts and a warm-up, measured:

| Direction | Controller | Runs | Sent mean Mbps | Received mean Mbps | Murmur cores | Total busy cores | Total busy percent |
|---|---|---:|---:|---:|---:|---:|---:|
| upload | BBR | 6 | 725.9 | 647.2 | 2.01 | 3.41 | 85.1 |
| upload | CUBIC | 3 | 723.9 | 663.7 | 1.82 | 3.04 | 76.0 |
| download | BBR | 1 valid | 728.2 | 671.0 | 1.58 | 2.94 | 73.6 |
| download | CUBIC | 2 | 801.4 to 818.5 | 729.0 to 737.8 | 1.62 | 3.10 | 77.0 to 78.0 |

Upload application send was unchanged within noise while murmur process CPU fell about 9 percent
(2.01 to 1.82 cores), total router CPU fell about 11 percent (3.41 to 3.04 cores, 85.1 to 76.0
percent busy), and user-space CPU fell from 1.285 to 1.110 cores. Server-received upload improved
by 2.5 percent on average, inside the path's run-to-run variance. One BBR download run collapsed
to 336.6 Mbps; CUBIC's two download runs stayed at 729 to 738 Mbps received and did not use more
CPU per delivered bit. After deployment, a verification upload at a temporary lower path rate
(681 Mbps sent, 627 Mbps received) still showed only 1.67 murmur cores and 70.2 percent total busy.

## Decision

Set `congestion-controller: cubic` on the router's `WARP-FOREIGN` adapter and keep the code default
at BBR for other users and lossy routes. Keep `initial-mtu: 1400`, `l4-connections: 6`,
`TLS13_AES_128_GCM_SHA256`, the 2 MiB UDP socket buffers and RPS on CPU 2 with both Ethernet IRQs
on CPU 0.

## Alternatives considered

Kernel conntrack accounting, RPS flow table, UDP GRO forwarding and router TCP congestion-control
changes were rejected as neutral or worse.

A Cortex-A53 plus thin-LTO build was rejected because it did not reduce CPU per delivered bit
outside run-to-run noise and adds a non-default build requirement. Allocator replacement was not
pursued because the existing profile has no allocator entry in the hot path and no allocator crate
is in the lockfile cache.

Keeping BBR was rejected for this router: it costs about 0.2 to 0.3 additional cores at the same
upload rate without a repeatable throughput advantage on this path.

## Consequences

Router WARP-FOREIGN uploads now leave roughly 20 to 25 percent total CPU idle instead of about 15
percent, freeing about 0.37 cores of aggregate CPU and about 0.18 murmur cores at the same
throughput. The change is configuration-only; the deployed murmur binary and its source commit do
not change. If the WARP path becomes materially more lossy, BBR can be restored in
`/etc/murmur/config.yaml` and the service restarted without a rebuild.
