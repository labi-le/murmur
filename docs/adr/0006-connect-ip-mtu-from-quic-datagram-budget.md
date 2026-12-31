# 0006. Derive CONNECT-IP inner MTU from the QUIC datagram budget

## Status

Accepted. Supersedes the static MTU assumption of ADR 0003 and the 1242-byte initial-MTU
recommendation of ADR 0001 for the router's CONNECT-IP (`network: h3`) path.

## Context

The MASQUE adapter ran its smoltcp TUN stack with a static `mtu` (1420 on the router). CONNECT-IP
sends one IP packet per HTTP/3 DATAGRAM, framed by the quarter-stream-id varint and the CONNECT-IP
context-id varint. The usable IP packet size is therefore:

```text
quinn::Connection::max_datagram_size()
  - varint_len(stream_id / 4)
  - varint_len(0)
```

`max_datagram_size()` already subtracts QUIC packet overhead and caps by the peer's
`max_datagram_frame_size` and path MTU. With the router's 20-byte CID, a 1452-byte path MTU leaves
a 1402-byte datagram budget and a 1400-byte inner MTU. A static 1420-byte stack could emit packets
larger than that budget.

The TUN stack is also created before the tunnel was established, so it cannot see the negotiated
budget, and a path MTU change after setup is invisible to it. On the QUIC side, quinn's DPLPMTUD is
not guaranteed to advance while the connection is idle after helper migration; with the code
default `initial-mtu: 1242`, the router observed `current_mtu=1242` and `probes=0`, which would
derive only a 1190-byte inner MTU.

Separately, the smoltcp UDP sockets allocated only one MTU of payload buffer while their metadata
ring held 32 packets, `send_to` serialized all datagrams behind a single in-flight slot, and a
permanent `send_slice` error or oversized datagram could stay at the head of the queue forever.

## Decision

1. `mtu: 0` (the omitted default) derives the inner CONNECT-IP MTU from the live QUIC datagram
   budget. An explicit positive `mtu` is an upper bound: it must fit inside that budget, or setup
   fails with an error naming both values. Values below the 576-byte IPv4 floor, and below the
   1280-byte IPv6 minimum when an IPv6 prefix is configured, fail closed.
2. The TUN stack is built per tunnel generation after QUIC connect, CONNECT-IP setup and optional
   helper migration. The adapter waits for quinn's path MTU to settle (bounded by two seconds, with
   an early exit when no probes are active) before resolving the inner MTU.
3. A per-generation monitor samples `max_ip_packet_size` every two seconds and cancels the
   generation if the path budget drops below the MTU the stack was built with, forcing a clean
   reconnect through the normal helper-migration path.
4. The H2 path keeps its configured/default static MTU; `h3-l4proxy` carries no TUN stack and is
   unchanged.
5. The UDP stack buffers eight MTU-sized datagrams per socket direction, allows eight queued
   `send_to` calls before waiting for the driver, drops oversized and unaddressable datagrams with
   a rate-limited warning, and retains only `BufferFull` datagrams for retry.
6. The router's `WARP-FOREIGN` adapter uses auto inner MTU and sets `initial-mtu: 1452` for its
   known 1500-byte WAN path so the resolved inner MTU is 1400 instead of the idle 1242 default's
   1190. The setting remains an explicit adapter override, not a code default.

## Alternatives

Keeping a static TUN MTU (1420) was rejected because it exceeds the actual CONNECT-IP datagram
budget and cannot react to path MTU changes.

Waiting indefinitely for DPLPMTUD was rejected: an idle or migrated connection may issue no probes,
stalling setup. Deriving the MTU from quinn's current value with a bounded settle window always
produces a safe budget.

Raising the code default `initial-mtu` to 1452 was rejected because other routes and IPv6 paths can
have smaller usable payloads; the high-bandwidth router adapter sets it explicitly.

Adding a separate user-space packing/MTU-probing stack or a new dependency was rejected; the exact
framing length is already known and quinn's negotiated datagram size is the authoritative budget.

## Consequences

The router logs `CONNECT-IP inner MTU 1400 bytes (QUIC datagram budget 1400 bytes)` and reaches
Cloudflare WARP with `loc=FI` from the helper region while payload traffic uses the direct path.
Explicit `mtu` values that exceed the live budget now fail startup instead of silently emitting
oversized datagrams. A path MTU drop restarts the tunnel rather than black-holing full-size packets.

The adapter's TUN stack is no longer constructed in `Masque::new`; stack construction errors surface
when the first tunnel starts unless caught by the existing configuration validation. UDP memory per
socket grows from roughly one MTU to eight MTU of payload per direction (metadata count unchanged).

Covered by `connect_ip_mtu_is_derived_from_the_quic_datagram_budget`,
`masque_mtu_config_rejects_out_of_range_values`,
`connect_ip_datagram_overhead_tracks_quarter_stream_id_varint`, and
`a_udp_flow_can_queue_a_batch_before_it_waits_for_the_driver`.
