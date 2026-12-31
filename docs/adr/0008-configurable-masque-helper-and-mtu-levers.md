# 0008. Curated configurable MASQUE helper and MTU levers

## Status

Accepted. Supersedes the fixed default L4 pool size in ADR 0001 and the fixed helper timing constants
introduced alongside ADR 0006/0007.

## Context

The router's WARP-FOREIGN tuning surfaced hard-coded values that operators may need to change
without rebuilding the binary: helper setup/handshake/migration timeouts, helper attempts and
backoff, and the CONNECT-IP path-MTU settle/monitor intervals. Raising the L4 pool above 8 also
needed a configurable default and a sanity bound, while simultaneous preconnect of 32+ helper
handshakes was shown to overload the local psiphon gateway.

## Decision

Keep the tuned values as built-in defaults and expose only operational levers in `MasqueOption`
(milliseconds; `0` selects the built-in default, negative values fail configuration):

| Field | Default |
|---|---:|
| `helper-setup-timeout-ms` | 4000 |
| `helper-handshake-timeout-ms` | 2200 |
| `helper-max-attempts` | 4 |
| `helper-retry-backoff-ms` | 250 |
| `migrate-timeout-ms` | 10000 |
| `mtu-settle-timeout-ms` | 2000 |
| `mtu-monitor-interval-ms` | 2000 |

`l4-connections` stays config-driven: omitted/zero uses the safe default **8**, the validation cap
is **1024**, and a warning on `h3-l4proxy` tells the operator the pool can be raised in config.
The helper-handshake concurrency limit remains an internal constant (`8`): it protects the local
helper from preconnect storms and is not a tuning knob. Protocol floors (`576` IPv4, `1280` IPv6),
Quinn's MTU discovery upper bound, internal UDP/TCP buffer sizes, queue depths, CID length, TUN
batch size and idle/keepalive defaults remain compiled constants for now.

## Consequences

The router config can tune helper timeouts, retries, migration timeout and MTU monitoring without a
rebuild; omitting the new fields preserves the current behavior. L4 pool size changes are also
config-only. The existing outer `handshake-timeout` (seconds) still bounds the full tunnel start and
takes precedence if shorter than the sum of helper retry phases.
