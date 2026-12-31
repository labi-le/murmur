# Isolated Cortex-A53 CPU microbenchmarks for MASQUE

## Status

Accepted

## Context

ADR 0002 and ADR 0004 reduced router CPU to the nightly `opt-level = "s"` build with CUBIC, leaving
the WARP upload at roughly 2.0 murmur cores and 0.7 to 0.8 Gbps. The remaining hot-path profile is
dominated by `quinn` (84 percent cumulative), with AES-128-GCM at 13 percent and `sendmsg` at
18 percent.

To look for further CPU wins without swapping the production binary on every attempt, two
standalone static `aarch64-unknown-linux-musl` binaries were compiled in a throwaway crate, copied to
the router's `/tmp`, and run with `taskset` against CPU 3 while the live murmur service continued
unchanged. No router service or configuration was modified.

## Experiments

### AES-128-GCM provider: `ring` versus `aws-lc-rs`

The benchmark called `LessSafeKey::seal_in_place_separate_tag` and `open_in_place` in a tight loop
with the same 12-byte nonce and 8-byte AAD, alternating provider order per round to rule out warm-up
effects. Each round measured 400,000 iterations at 1400 bytes (QUIC packet size) and 50,000
iterations at 16384 bytes. Values below are the range of three rounds on CPU 3.

| Size | Operation | `aws-lc-rs` | `ring` | `ring` difference |
|---:|---|---:|---:|---:|
| 1400 B | seal | 1945.1 to 1946.8 ns | 1706.4 to 1706.9 ns | -12.3 percent |
| 1400 B | open | 2137.4 to 2138.1 ns | 1867.8 to 1868.8 ns | -12.6 percent |
| 16384 B | seal | 16904.0 to 16907.9 ns | 16525.7 to 16578.8 ns | -1.9 to -2.2 percent |
| 16384 B | open | 18889.8 to 18964.6 ns | 18426.6 to 18664.7 ns | -1.6 to -2.4 percent |

`ring` saves about 240 ns per 1400-byte seal and 270 ns per open, largely fixed per-call overhead.
The provider is installed process-wide by `prepare_quic_tls_config`'s `crypto_provider()`, and
switching it affects TLS handshake and certificate verification for MASQUE as well as any other
caller relying on the process default. At roughly 70,000 packets per second, 240 ns is about
0.017 core for seal; scaling by the 13 percent AES-GCM profile share gives an estimated
0.03 core, or about 1 percent of the four-core router. That is below the 3 to 5 percent threshold
for an invasive crypto-provider change, and no end-to-end A/B was run.

### UDP GSO batching: quinn's 10-segment cap

`quinn` 0.11.12 hard-codes `MAX_TRANSMIT_SEGMENTS = 10`; the cap is not configurable. A standalone
benchmark sent 512 MiB of 1400-byte UDP payloads with `UDP_SEGMENT` at 1, 8, 10, and 32 segments per
`sendmsg`, measuring the sending thread's CPU time and all-core `/proc/stat` busy time.

| Segments per send | Thread ns per 1400 B | System ns per 1400 B | Thread MiB/s | Wall MiB/s |
|---:|---:|---:|---:|---:|
| 1 | 7478 | 19662 | 178 | 97 |
| 8 | 1279 | 6572 | 1044 | 429 |
| 10 | 1083 | 5920 | 1233 | 488 |
| 32 | 566 | 4016 | 2358 | 766 |

The loopback path overstates GSO benefit because the receive side coalesces superpackets. A second
run sent 128 MiB from the router to the PC at `192.168.1.3:45123` over the physical LAN path:

| Segments per send | Thread ns per 1400 B | System ns per 1400 B | Thread MiB/s |
|---:|---:|---:|---:|
| 8 | 4364 | 7406 | 306 |
| 10 | 4292 | 6781 | 311 |
| 32 | 3599 | 6260 | 371 |

Forty-six segments failed with `Message too large` on this kernel; 32 was the largest working batch
tested. Moving from 10 to 32 saves about 0.5 microseconds per packet of system CPU, roughly
0.036 core at 70,000 packets per second, or just above 1 percent of the four-core router. It
requires vendoring or forking `quinn` because the constant is private. That maintenance cost is not
justified for a low-single-digit gain.

## Decision

No further production CPU change is adopted from these isolated experiments. The router stays on
the nightly `opt-level = "s"` build with CUBIC and six pooled connections. The measured crypto
provider and GSO batch ideas are both real but below the adoption threshold and require dependency
or process-wide changes; they remain documented candidates rather than implemented options.

## Alternatives

- Switching the MASQUE TLS crypto provider to `ring`: rejected for now as an estimated ~1 percent
  total CPU gain in exchange for a process-wide provider change.
- Vendoring `quinn` to raise `MAX_TRANSMIT_SEGMENTS`: rejected as roughly 1 percent total CPU gain
  for a permanent dependency fork.
- PGO or LTO changes: not tested in isolation; they require training infrastructure and a
  production binary swap, and the earlier `opt-level = "s"` nightly build already beat release.

## Consequences

The isolated measurements rule out two plausible micro-optimizations and keep the production binary
unchanged. Further gains would have to come from QUIC/pacing behavior under load or from a
dependency-level change with a larger measured payoff, not from these microbenchmarks.
