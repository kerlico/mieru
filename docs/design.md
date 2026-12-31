# mieru Design

- Repository: `kerlico/mieru` (module `mieru`, config alias `mieru`)
- Role: server inbound (TCP or UDP outer carrier) and landing dialer
- Interoperability: official `mita` server and `mihomo` (enfein/mieru v3)
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: `mieru` over a TCP outer carrier or a UDP outer carrier, IPv4 and IPv6 (`IPV6_V6ONLY=1`), multiplexed sessions with inner SOCKS5 CONNECT (0x01) and UDP ASSOCIATE (0x03).
**Supported landing**: `make_mieru_landing` over TCP or UDP.
**Not supported**: other mieru versions (v1/v2), and the official client's other authentication modes.

## 2. Interoperability

The reference is the official mieru v3 specification (enfein/mieru `docs/protocol.md`, `pkg/cipher`, `pkg/protocol`). `tests/mieru.cpp` checks the crypto and metadata against the official formulas and test vectors; `tests/inbound.cpp` runs a raw official wire client; `tests/stress_boundary.cpp` is a capped stress and fuzz suite.

## 3. Architecture

```mermaid
flowchart TB
    CLI["external mita / mihomo client"]
    subgraph IN["src/inbound.cpp · MieruInbound"]
        DISC["stateless user discovery<br/>4-byte hint + 3 timeSalt keys"]
        TCPS["TCP sessions: implicit-nonce<br/>XChaCha20-Poly1305 stream"]
        UDPS["UDP sessions: explicit nonce,<br/>sliding-window ACK / retransmit"]
        REAS["multi-fragment reassembly"]
    end
    CORE["src/mieru.cpp<br/>crypto + metadata + codecs"]
    URING["src/uring.hpp<br/>zero-dependency io_uring"]
    BBR["src/bbr.hpp<br/>user-space BBRv3 + pacer"]
    CONT["src/containers.hpp<br/>flat open-addressing maps"]
    OUT["kerlico-outbound (SDK)"]
    LAND["make_mieru_landing"]
    RMT["remote mieru server"]
    CLI --> DISC --> CORE
    DISC --> TCPS & UDPS
    UDPS --> BBR
    TCPS & UDPS --> REAS
    UDPS -->|"Linux"| URING
    REAS -- "Handoff per session" --> OUT
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/mieru.cpp/.hpp` | crypto core, metadata, nonce / replay handling, low-entropy codec (`kerlico::mieru`) |
| `src/inbound.cpp/.hpp` | `MieruInbound` (TCP + UDP carriers, sessions, reassembly) and `make_mieru_landing` |
| `src/uring.hpp` | zero-liburing `io_uring` engine and `SENDMSG_ZC` slab tracker (Linux; falls back to epoll / recvmmsg / sendmmsg) |
| `src/bbr.hpp` | self-contained 64-bit fixed-point user-space BBRv3 with a packet pacer for UDP sessions |
| `src/containers.hpp` | flat open-addressing hash maps and bitmap rings for the hot paths |
| `src/module.cpp` | `kerlico::modules::mieru()`: JSON → inbound / landing |

## 4. Wire format

Per the official spec:

- `hashedPassword = sha256(password || 0x00 || username)`, `timeSalt = sha256(BE64(seconds rounded to 2 min))`, `key = pbkdf2-hmac-sha256(hashedPassword, timeSalt, 64, 32)`, AEAD = XChaCha20-Poly1305 with a 24-byte nonce.
- User hint: `nonce[20..24] = sha256(username || nonce[0..16])[0..4]` — the inbound tries three timeSalt keys (±1 minute) and rejects nonce replays.
- Segment: `nonce? | sealed(metadata 32) | tag 16 | prefixPadding? | (sealed(payload) | tag 16)? | suffixPadding?`.
- Sessions: OpenSessionRequest/Response, data segments (low-entropy modes 1–4), AckClientToServer / AckServerToClient (empty payloads do not advance the nonce), CloseSessionRequest/Response.
- Inner target: SOCKS5 style; UDP ASSOCIATE datagrams framed as `0x00 | BE16(len) | socks_udp_pkt | 0xff`.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as mita / mihomo client
    participant I as MieruInbound
    participant O as Outbound
    participant T as target
    C->>I: OpenSessionRequest (nonce, sealed metadata, user hint)
    I->>I: try 3 timeSalt keys, find user, check nonce replay
    alt user found and fresh
        I-->>C: OpenSessionResponse (+ inner SOCKS5 reply)
        I->>O: Handoff(tag, user, target, session)
        O->>T: dial
        loop data segments / ACKs
            C->>I: low-entropy payloads (modes 1..4, padding)
            I-->>C: server data + ACKs
        end
        C->>I: CloseSessionRequest
        I-->>C: CloseSessionResponse
    else unknown user or replayed nonce
        I-->>C: drop (no reply)
    end
```

```mermaid
stateDiagram-v2
    [*] --> OpenRequest
    OpenRequest --> Open : user + time window ok, nonce fresh
    OpenRequest --> Dropped : otherwise
    Open --> Relaying
    Relaying --> Relaying : fragments reassembled, ACKs exchanged
    Relaying --> CloseWait : CloseSessionRequest
    CloseWait --> [*] : CloseSessionResponse
```

The UDP reader holds a shared reference to its link until the reactor exits. An external owner closes the wake pipe after joining the reader. If the client pool evicts a dead link and the reader releases the last reference, the reader detaches during destruction and the destructor closes both pipe ends. The pipe lock protects closure and each closed descriptor is reset to -1.

## 6. Data plane

- TCP: implicit-nonce stream AEAD; `K_sub = HChaCha20(K, nonce[0..16))` cached across 2^64 counter increments, re-derived only on carry wrap. Per-session soft (`2 MiB`) and hard (`8 MiB`) receive buffer caps bound memory and reset stalled streams without head-of-line blocking sibling multiplexed sessions or control frames on the shared TCP carrier.
- UDP: per-datagram subkey derivation shared across metadata and payload AEAD; active sessions dynamically derive outbound keys for the current 2-minute time window and accept current `{-1, 0, +1}` window keys as time advances beyond the initial slot without evicting active sessions in `PeerContext`; reliable delivery via sliding-window ACK, retransmission and reordering; user-space BBRv3 paces sends so lossy cross-border links hold bottleneck bandwidth without kernel `TCP_CONGESTION` dependence; Linux `UDP_SEGMENT` (GSO) / `UDP_GRO` and `io_uring` `SENDMSG_ZC` where available.
- Backend selection is runtime: io_uring when the kernel allows (`available()`), else epoll / kqueue; `KERLICO_NO_URING=1` forces the fallback. On Linux 6.x, `NativeRelayShard` and UDP carrier rings use raw descriptors rather than `IORING_REGISTER_FILES` so long-lived multishot `POLL_ADD`/`RECV` operations never pin `io_rsrc_node` epochs on `ctx->rsrc_ref_list`, and `deregister_entry_events()` submits queued cancellations immediately. Accepted Mieru TCP carriers use `SO_RCVTIMEO` `::recv()` directly instead of allocating a per-connection `io_uring` instance.
- UDP fanout (`cmd == 0x03`): `MieruInboundUdpTargetStream` adopts native UDP sockets onto a lazy 4-shard `MieruUdpRelayReactor` (`kqueue` / `epoll`, zero per-target threads), caps active targets at `256` per session (sweeping closed entries and evicting the least-recently-active adopted target), wakes blocked readers and writers immediately on `abort()`, bounds `SessionWorkerPool` to `256` workers with mutex-synchronized thread creation and unconditional join on shutdown, and catches thread-creation `EAGAIN` errors cleanly.

Details and measured effects: [optimization.md §6.4](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) (io_uring), §6.1 (UDP GSO/GRO), §4.7 (auto-fork parallel AEAD), §7.3 (verification discipline and measured baselines).

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `transport` | string | `"tcp"` | `network` | `tcp` or `udp` outer carrier |
| `mtu` | number | `1400` | | |
| `nonceType` | string | `"random"` | | `random`, `printable`, or `fixed` (defaults to `fixed` if a prefix is set) |
| `noncePrefix` | string | `""` | | Up to 12 bytes placed at `nonce[0..len)` before the user hint |
| `noncePrefixHex` | string | `""` | | Even-length hex string up to 12 bytes; mutually exclusive with `noncePrefix` |
| `applyToAllUdpPackets` | bool | `true` | | Applies the nonce pattern to every outbound UDP datagram instead of only the first |
| `expandSessionPadding` | bool | auto | | Uses 64–160 B printable ASCII suffix padding on TCP session frames; defaults to `true` when nonce shaping or low-entropy TX is enabled |
| `lowEntropyMode` | int / string | `0` (`"off"`) | | `0`/`"off"`, `1`/`32`, `2`/`40`, `3`/`48`, or `4`/`56`/`"ascii7"` for outbound data frames (disables raw-ciphertext native TCP downlink adoption) |
| `lowEntropyPaddingBit` | int | `0` | | Padding bit (`0` or `1`) inserted by low-entropy encoding |

Per-user fields: `email`, `username` (alias `user`), `password` (alias `pass`).

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `transport` | string | `"tcp"` | `network` | |
| `username` | string | required | `user` | |
| `password` | string | required | `pass` | |
| `nonceType` / `noncePrefix` / `noncePrefixHex` / `applyToAllUdpPackets` / `expandSessionPadding` / `lowEntropyMode` / `lowEntropyPaddingBit` | same as inbound | off | | Outbound traffic-pattern shaping matching upstream `enfein/mieru` v3 |

## 8. Security notes

- Discovery is stateless: three timeSalt keys are tried per first segment; full 24-byte nonce replay is rejected across both handshake and active UDP sessions (inbound and client landing) alongside per-session sliding-window sequence validation.
- Auth failures drop silently, indistinguishable from a dropped segment.
- Landing usernames and passwords never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `mieru` | crypto, metadata, nonce, low-entropy codec, `SimdReplayFilter` 16/24-byte replay rejection, and `SessionWorkerPool` concurrent dispatch/shutdown join |
| `mieru_inbound` | raw official wire TCP client (open/data/ACK/close, rotation, padding, wrong password, nonce replay); inbound ↔ landing TCP and UDP; official UDP carrier; `abort()` wakeup on landing and UDP target streams; active-session UDP anti-replay; multi-window (> 4 min) UDP key continuity; multiplexed TCP stalled-stream HoL recovery |
| `mieru_stress` | last UDP link reference released on its reader thread, capped boundary, fuzz, RACK-TLP, out-of-order permutations, user churn, teardown races, FD / memory leak checks, micro-benchmarks (≤ 4 workers, ≤ 16 MiB transfers) |

## 10. Performance

Measured baselines and the verification method are in [optimization.md §7.3](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md); the technique inventory is §1 (SIMD algebra), §2 (zero-copy pipeline), §4 (threadless relay and affinity), §6 (kernel offload).
