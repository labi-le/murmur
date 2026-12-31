# 0003. Optional MASQUE initial QUIC MTU override

## Status

Superseded in part by ADR 0004 (router congestion controller) and ADR 0006 (CONNECT-IP MTU from the QUIC datagram budget).

## Context

ADR 0001 kept the 1242-byte initial QUIC packet size because a 1452-byte initial MTU black-holed
and reset the connection to 1200 bytes. The space between those values was not measured. The
router's IPv4 path MTU is 1500, and a 1400-byte QUIC datagram fits with margin.

A WAN capture during an eight-stream upload compared 4000 outer UDP payloads at each setting:

| `initial-mtu` | Full-size datagrams | Mean payload bytes | Maximum |
|---:|---:|---:|---:|
| 1242 | 3725 / 4000 | 1170.4 | 1242 |
| 1400 | 3722 / 4000 | 1319.1 | 1400 |

The 1400-byte connection sent full-size datagrams without fragmentation or black-holing, carrying
12.7 percent more payload per datagram and therefore fewer outer packets and less QUIC/IP/UDP header
overhead for the same bytes.

Same-sequence upload runs showed 1242 at 692.0 and 745.6 Mbps sent (613.9 and 665.4 Mbps received)
and 1400 at 707.8 and 777.6 Mbps sent (629.0 and 721.0 Mbps received), with the second pair both
using 2.05 core-seconds per wall second. The public path varies by more than this difference, so
the measured wall-rate win is not isolated; the repeatable result is the larger outer packet and
lower packet count.

Follow-up tuning also tested a 64-packet BBR initial window, BBRv1, and RPS/IRQ placement variants
(`rps_cpus` 0, `c` (CPUs 2+3), `6` (CPUs 1+2), `a` (CPUs 1+3), `e` (CPUs 1+2+3), both Ethernet IRQ
threads on CPU 1 or 2, and RPS on CPUs 2+3 with both IRQs on CPU 2). Throughput stayed within the
same 709 to 765 Mbps upload range; moving NAPI and RPS came out slightly lower, and no variant
produced a repeatable gain over the default. The default RPS=CPU 2, both IRQs on CPU 0, BBR, six
pooled connections and 1242-byte code default were restored.

## Decision

Add an optional `initial-mtu` integer to `MasqueOption`. Omitted or zero keeps the 1242-byte
default; values from 1200 through 1452 are accepted and applied to the QUIC transport's
`initial_mtu`; other values fail configuration with an explicit error naming the field. The
default stays 1242 so existing adapters and routes are unchanged.

The router's `WARP-FOREIGN` adapter sets `initial-mtu: 1400`. It keeps six pooled L4 connections,
BBR, the 2 MiB UDP socket buffers, `TLS13_AES_128_GCM_SHA256`, RPS to CPU 2 and both Ethernet IRQ
threads on CPU 0.

## Alternatives considered

Raising the code default to 1400 was rejected because other routes and IPv6 paths may have a
smaller usable QUIC payload; the setting belongs in the high-bandwidth adapter configuration.

1452 was rejected after ADR 0001 observed a black-hole and reset to 1200 bytes.

Tuning BBR's initial window, switching to BBRv1, or moving RPS/NAPI work across cores was rejected
because no variant beat the default outside the path's run-to-run variance.

## Consequences

The router sends 1400-byte QUIC datagrams on its IPv4 WAN path instead of 1242, reducing outer
packet count and header overhead while retaining roughly 100 bytes of IP-path MTU margin. A
configuration that sets an invalid `initial-mtu` fails at startup rather than silently falling
back. If a path cannot carry the configured size, QUIC's MTU discovery and path validation remain
enabled; removing the option returns to the 1242-byte default.

The adapter test `masque_initial_mtu_defaults_and_validates` covers the default, valid bounds,
invalid rejection, serde decoding and debug output.
