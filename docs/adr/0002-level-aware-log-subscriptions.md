# 0002. Gate log record construction by subscriber level

## Status

Accepted

## Context

ADR 0001 set the WARP-FOREIGN pool and QUIC settings. A CPU profile of the same router during an
upload showed tracing span bookkeeping at about 17 percent of sampled CPU. `MurmurSubscriber`
accepted every span, and any active log subscription made `enabled(DEBUG)` return true. The router
uses a persistent `openwrt-murmur-logshipper` subscription on `/logs?level=info`, so the hot QUIC
path constructed trace and debug events even when nobody could observe them.

Returning `Interest::sometimes()` for every callsite fixed the stale-cache problem but exposed the
subscription gate: while the info-level logshipper was connected, every trace and debug callsite
became enabled. Alternating upload runs dropped to 231 to 248 Mbps, below the 613 to 640 Mbps
baseline, because the logger built and forwarded records that `/logs?level=info` discards.

## Decision

Track the requested minimum level of each active subscription, keyed by its subscription handle.
The effective level is the more verbose of the stdout level and the least severe active subscriber
level, stored in one atomic for the hot `enabled` path. `subscribe()` keeps its DEBUG default for
existing callers and tests; `subscribe_with_level(level)` lets the `/logs` handler declare the
level it requested. `MurmurSubscriber::register_callsite` returns `Interest::sometimes()` so a
later `set_level`, subscribe or unsubscribe takes effect without a restart.

`un_subscribe` removes the matching level entry before it decrements the subscriber count.
`subscriber_count()` exposes the count for lifecycle tests that previously observed
`enabled(DEBUG)`. Tests cover the info-level case: an info subscriber must not enable debug record
formatting, while an info record still builds and reaches the subscriber.

## Measurements

The benchmark deployed each release binary on the router, warmed the WARP pool, then ran ten
second eight-stream `iperf3` tests with `/proc/stat` and `/proc/<pid>/stat` snapshots.

| Variant | Up sent Mbps | Up received Mbps | Up murmur cores | Notes |
|---|---:|---:|---:|---|
| Clean HEAD without this change | 612.9 | 562.4 | 2.16 | tracing spans still built |
| Earlier release binary | 640.5 | 565.6 | 2.19 | same span path |
| Span-filter-only experiment | 752.5 | 696.4 | 2.13 | startup cache, no runtime level changes |
| Level-aware gating, run 1 | 740.7 | 676.0 | 2.05 | 750 retransmits |
| Level-aware gating, run 2 | 727.2 | 666.8 | 2.02 | 1231 retransmits |

Upload gain was about 15 percent over the clean baseline. Download runs stayed below the upload
ceiling and varied from 284 to 358 Mbps in these two logfix runs; CPU was only 1.09 to 1.24 cores
with 46 to 55 percent total router busy, matching the path and public iperf3 server variance noted
in ADR 0001. A baseline download run in the same sequence reached 723 Mbps sent and 671.8 Mbps
received, so the log gate is not the download limit.

A CPU profile taken through `/debug/pprof/profile` during a 740 Mbps upload showed no tracing span
entries in the top functions. `quinn::connection::ConnectionDriver::poll` accounted for 84 percent
of sampled cumulative time, with `poll_transmit` 36 percent, `sendmsg` 18 percent, `recvfrom` 9
percent, AES-GCM encryption about 13 percent, and `on_ack_received` 15 percent. Requesting a
ten-packet ACK frequency threshold was tried, measured 733.4 Mbps sent with 2.17 murmur cores, and
reverted as no improvement.

## Alternatives

Keeping the original always-on span gate was rejected because it spends CPU in span map writes and
drop bookkeeping on every QUIC packet while the router's log shipper requests only info records.

Removing the callsite registration override alone was rejected. It measured 752 Mbps in one run,
but its default callsite cache depends on whether a subscriber is connected when each callsite is
first hit. A later `/logs?level=debug` or `set_level(debug)` would not take effect for already
cached callsites.

Enabling all levels whenever any subscriber exists was rejected after the info-level logshipper
made trace and debug record construction active and cut upload throughput to roughly 231 to 248
Mbps.

## Consequences

An info-level `/logs` stream now leaves trace and debug records unbuilt unless stdout also requests
them or another active subscriber requests a more verbose level. Opening `/logs?level=debug` still
turns debug records on immediately and closing it restores the previous gate. Existing callers of
`subscribe()` keep receiving DEBUG records. The new public functions are `subscribe_with_level` and
`subscriber_count` in `murmur-log`.

The remaining upload CPU is dominated by quinn's packet transmit and receive paths and the kernel
send/receive calls. Further gains require changes inside the QUIC transport or a different exit
path, not another router logging setting.
