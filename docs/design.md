# mieru Design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

`kerlico/mieru` provides the mieru inbound and `make_mieru_landing` dialer for [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md). Both roles accept `mieru`.

Both roles multiplex sessions over TCP or UDP and support IPv4 and IPv6 (`IPV6_V6ONLY=1`). The outer transport is independent of the inner SOCKS5 command, `CONNECT` (`0x01`) or `UDP ASSOCIATE` (`0x03`). The module excludes mieru v1/v2 and authentication modes other than username and password.

## 2. Interoperability

The reference is enfein/mieru v3 (`docs/protocol.md`, `pkg/cipher` and `pkg/protocol`), as used by the official `mita` server and `mihomo`. `tests/mieru.cpp` checks cryptography and metadata against the reference formulas and vectors. `tests/inbound.cpp` exercises a client that implements the wire format directly. `tests/stress_boundary.cpp` bounds resource use during stress and fuzz tests.

## 3. Architecture

```mermaid
flowchart TB
    CLI["mieru / mihomo client"] --> IN["src/inbound.cpp<br/>MieruInbound"]
    IN --> USERS["src/users.cpp<br/>UserDirectory"]
    IN --> LINK["src/link.cpp<br/>MieruLink"]
    LINK --> TCP["tcp_read.cpp / tcp_write.cpp<br/>implicit nonce"]
    LINK --> UDP["udp_read.cpp / udp_write.cpp<br/>ACK and retransmission"]
    TCP & UDP --> SESSION["session.cpp<br/>session_read.cpp / session_write.cpp"]
    SESSION --> CORE["src/mieru.cpp<br/>crypto and metadata"]
    SESSION --> SOCKS["src/inner_socks.cpp"]
    IN -->|"Handoff per flow"| OUT["kerlico-outbound (SDK)"]
    OUT -. "native sockets" .-> RELAY["tcp_relay.cpp / udp_relay.cpp"]
    RELAY --> SESSION
    OUT --> LAND["src/landing.cpp<br/>make_mieru_landing"]
    LAND --> LINK
    LAND --> RMT["remote mieru server"]
```

`MieruInbound` identifies the user and hands off each flow. The SDK selects the exit and invokes the landing dialer when the route requires one.

| File | Role |
| --- | --- |
| `src/mieru.cpp`, `src/mieru.hpp` | Cryptography, metadata, nonce and replay handling, low-entropy codec (`kerlico::mieru`) |
| `src/inbound.cpp`, `src/inbound.hpp` | `MieruInbound`, listeners, stream adapters, UDP target selection and handoff |
| `src/landing.cpp` | `make_mieru_landing`, carrier dialing, the client pool and landing streams |
| `src/link.hpp`, `src/link.cpp` | `MieruLink` owns one carrier, the reader, the session index and timers |
| `src/users.hpp`, `src/users.cpp` | User snapshots, first-segment discovery and three adjacent key windows |
| `src/session_types.hpp`, `src/session_types.cpp` | Shared session limits, peer addresses, timestamps, segment metadata and padding |
| `src/session.hpp`, `src/session.cpp` | `MieruSession` lifecycle, ordering, acknowledgment processing, timers and retransmission |
| `src/session_read.cpp`, `src/session_write.cpp` | Application reads, reassembly, backpressure, batching and send-window accounting |
| `src/tcp_read.cpp`, `src/tcp_write.cpp` | Carrier input, implicit-nonce frames, in-place sealing and coalesced TCP sends |
| `src/udp_read.cpp`, `src/udp_write.cpp` | UDP reactor, deferred ACKs, receive caches, queued batches and kernel offload |
| `src/tcp_relay.hpp`, `src/tcp_relay.cpp` | `NativeRelayReactor` assigns native TCP descriptors to carrier-affine shards |
| `src/inner_socks.cpp`, `src/inner_socks.hpp` | Inner SOCKS5 addressing, request parsing, normalized UDP target keys and reply templates |
| `src/udp_relay.cpp`, `src/udp_relay.hpp` | `MieruUdpRelayReactor` manages adopted UDP target descriptors, readiness and idle expiry |
| `src/pending_socket.hpp` | Owns a socket until its listener or link takes over and closes it on setup failure |
| `src/socket_utils.hpp` | Monotonic timestamps, nonblocking descriptor flags and IPv6 bracket handling |
| `src/uring.hpp` | Linux `io_uring` engine without liburing, `SENDMSG_ZC` slab tracking and `epoll` / `recvmmsg` / `sendmmsg` fallback |
| `src/bbr.hpp` | Self-contained 64-bit fixed-point user-space BBRv3 and packet pacing for UDP sessions |
| `src/containers.hpp` | Flat open-addressing hash maps and bitmap rings on hot paths |
| `src/module.cpp` | `kerlico::modules::mieru()` parses inbound and landing JSON |

## 4. Wire format

The protocol uses XChaCha20-Poly1305 with a 24-byte nonce. In the expressions below, slice end indices are exclusive and `t` is Unix time rounded to the nearest 120 seconds.

| Value | Definition |
| --- | --- |
| `hashedPassword` | `sha256(password ∥ 0x00 ∥ username)` |
| `timeSalt` | `sha256(BE64(t))` |
| `key` | `pbkdf2-hmac-sha256(hashedPassword, timeSalt, 64, 32)` |
| `nonce[20..24]` | `sha256(username ∥ nonce[0..16])[0..4]` |

| Message | Fields in wire order |
| --- | --- |
| Segment | Optional nonce, encrypted 32-byte metadata, 16-byte tag, optional prefix padding, optional encrypted payload with a 16-byte tag, optional suffix padding |
| `UDP ASSOCIATE` | `0x00`, `BE16(len)`, `socks_udp_pkt`, `0xff` |

`OpenSessionRequest` and `OpenSessionResponse` establish a session. Its inner request uses SOCKS5 addressing. Data segments support low-entropy modes 1–4. Empty `AckClientToServer` and `AckServerToClient` payloads do not advance the payload nonce. `CloseSessionRequest` and `CloseSessionResponse` close the session.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as mieru / mihomo client
    participant I as MieruInbound
    participant O as Outbound
    participant T as Target
    C->>I: OpenSessionRequest (nonce, sealed metadata, user hint)
    I->>I: Check three timeSalt keys and nonce freshness
    alt Authenticated
        I-->>C: OpenSessionResponse
        I->>I: Read inner SOCKS5 request
        alt CONNECT
            I->>O: Handoff(tag, user, target, stream)
            O->>T: Dial TCP
            I-->>C: SOCKS5 connect result
        else UDP ASSOCIATE
            I-->>C: SOCKS5 association accepted
            C->>I: UDP datagram
            I->>O: Handoff per target
            O->>T: Dial UDP
        end
        loop Data and acknowledgments
            C->>I: Data segments with optional encoding and padding
            I-->>C: Server data and ACKs
        end
        C->>I: CloseSessionRequest
        I-->>C: CloseSessionResponse
    else Unknown user or replay
        I->>I: Drop without reply
    end
```

`OpenSessionResponse` acknowledges only the mieru session. `CONNECT` reports the outbound dial result, while `UDP ASSOCIATE` acknowledges the association before the first target is known.

```mermaid
stateDiagram-v2
    [*] --> OpenRequest
    OpenRequest --> Open : user + time window ok, nonce fresh
    OpenRequest --> Dropped : otherwise
    Dropped --> [*]
    Open --> Relaying
    Relaying --> Relaying : fragments reassembled, ACKs exchanged
    Relaying --> CloseWait : CloseSessionRequest
    CloseWait --> [*] : CloseSessionResponse
```

If the TCP accept thread or a UDP shard reader fails to start, `listen()` returns `false`. It first stops and joins the readers started by that call and releases all sockets bound by the call. The caller can retry on the same port. Existing listeners remain active.

The UDP reader holds a shared reference to its link until the reactor exits. An external owner joins the reader before closing the wake pipe. If the client pool evicts a dead link and the reader releases the last reference, the reader detaches during destruction. The destructor closes both pipe ends under the pipe lock and resets each closed descriptor to `-1`.

The UDP reader owns its receive cache and delayed ACK list. It pins due sessions under `sessions_mutex_` and releases the lock before firing timers. Callbacks can remove sessions, so the reader reschedules only those that remain open.

## 6. Data plane

```mermaid
flowchart TB
    T["TCP carrier<br/>recv + SO_RCVTIMEO"] --> D["Decrypt and reassemble"]
    U["UDP carrier<br/>io_uring / epoll / kqueue"] --> A["ACK and reorder"] --> D
    D --> S["MieruSession"]
    S --> C["CONNECT"] --> N["NativeRelayShard or stream"]
    S --> F["UDP ASSOCIATE"] --> R["MieruUdpRelayReactor or stream"]
    N & R --> Q["Encode and seal"]
    Q --> T
    Q --> B["BBRv3 and pacing"] --> U
```

The outer carrier controls reliability and pacing. The inner command selects a stream or a set of UDP destinations.

**TCP.** The implicit-nonce AEAD stream caches `K_sub = HChaCha20(K, nonce[0..16))` across 2⁶⁴ counter values and derives it again only on carry. Each session has soft (`2 MiB`) and hard (`8 MiB`) receive limits. Stalled streams can reset without blocking sibling sessions or control frames on the same carrier.

**UDP.** Metadata and payload AEAD share a per-datagram subkey. Active sessions send with the current 2-minute window key and accept keys for windows `{-1, 0, +1}` as time advances. Rotation keeps sessions in `PeerContext`. Sliding-window ACKs, retransmission and reordering provide reliable delivery. User-space BBRv3 paces sends over lossy long-distance links independently of kernel `TCP_CONGESTION`. Linux uses `UDP_SEGMENT` (GSO), `UDP_GRO` and `io_uring` `SENDMSG_ZC` when available.

**I/O.** Runtime `available()` selects `io_uring` when permitted. Otherwise the module uses `epoll` or `kqueue`. `KERLICO_NO_URING=1` forces this fallback. On Linux 6.x, `NativeRelayShard` and UDP carrier rings use raw descriptors without `IORING_REGISTER_FILES`. This keeps long-lived multishot `POLL_ADD` / `RECV` operations from pinning `io_rsrc_node` epochs on `ctx->rsrc_ref_list`. `deregister_entry_events()` submits queued cancellations immediately. Accepted TCP carriers use `::recv()` with `SO_RCVTIMEO` and need no per-connection `io_uring` instance.

A TCP relay shard registers its wake pipe and starts its worker before adopting a target socket. On launch failure the caller retains the descriptor with its original flags and no initial bytes sent. Binding a session can write data immediately. If queuing then fails, the shard closes the target itself so the caller cannot replay those bytes.

`write_serialize_mu_` serializes application writes. TCP and UDP use separate batch writers. Blocking UDP writes wait for a send window and reserve pacing credit before framing. Reactor writes skip the wait and account for actual bytes after framing. Both paths share retransmission tracking and roll back unacknowledged flights on fatal send errors.

**UDP targets.** For `cmd == 0x03`, `MieruInboundUdpTargetStream` transfers native UDP sockets to `MieruUdpRelayReactor`. Its four lazy `kqueue` / `epoll` shards need no per-target thread. `UdpSessionTargets` limits each session to `256` targets. It removes closed entries and evicts the least recently active adopted target when necessary. `abort()` wakes blocked readers and writers immediately. `SessionWorkerPool` limits concurrency to `256` workers, serializes thread creation with a mutex, handles `EAGAIN` on launch and joins every worker at shutdown.

See the [optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for `io_uring` (6.4), UDP GSO/GRO (6.1), auto-fork parallel AEAD (4.7) and measurement methods and baselines (7.3).

## 7. Configuration

`src/module.cpp` reads the following `settings` for both roles.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `transport` | string | `"tcp"` | `network` | `udp` or `UDP` selects UDP. Other values select TCP. |
| `nonceType` | string | `"random"` | — | `random`, `printable` or `fixed`. A prefix changes the default to `fixed`. |
| `noncePrefix` | string | `""` | — | Up to 12 bytes in `nonce[0..len)` before the user hint |
| `noncePrefixHex` | string | `""` | — | Even-length hex encoding of up to 12 bytes. Mutually exclusive with `noncePrefix`. |
| `applyToAllUdpPackets` | bool | `true` | — | Apply the nonce pattern to every outgoing UDP datagram. `false` restricts it to the first. |
| `expandSessionPadding` | bool | automatic | — | 64–160 B printable ASCII suffix padding on TCP session frames. Defaults to `true` for nonrandom nonce types or low-entropy transmission. |
| `lowEntropyMode` | int / string | `0` (`"off"`) | — | Outgoing data frames accept `0`/`"off"`, `1`/`32`, `2`/`40`, `3`/`48`, `4`/`56`/`"ascii7"` and numeric strings. Enabling encoding disables native TCP downlink adoption for raw ciphertext. |
| `lowEntropyPaddingBit` | int | `0` | — | Bit inserted by low-entropy encoding, `0` or `1` |

Only the inbound reads `mtu` (number, default `1400` bytes) for fragmentation and padding. Each inbound user has `email` and must supply the two credentials below. A landing requires them directly in `settings`.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `username` | string | required | `user` | mieru username |
| `password` | string | required | `pass` | mieru password |

## 8. Security notes

- Stateless discovery checks the first segment against three `timeSalt` keys for `t` and `t ± 120 s`. Authentication failures receive no reply.
- Inbound and landing reject repeated 24-byte nonces during the handshake and on active UDP sessions. Each session also checks sequence numbers with a sliding window.
- Keep landing usernames and passwords out of logs, API responses and errors.

## 9. Testing

| Test | Covers |
|---|---|
| `mieru` | short SOCKS5 UDP domain frames and truncated headers, crypto, metadata, nonce, low-entropy codec, `SimdReplayFilter` 16/24-byte replay rejection, and `SessionWorkerPool` concurrent dispatch/shutdown join |
| `mieru_inbound` | descriptor cleanup and same-port retry after TCP and UDP listener startup failures, raw official wire TCP client (open/data/ACK/close, rotation, padding, wrong password, nonce replay); inbound ↔ landing TCP and UDP; official UDP carrier; `abort()` wakeup on landing and UDP target streams; active-session UDP anti-replay; multi-window (> 4 min) UDP key continuity; multiplexed TCP stalled-stream HoL recovery |
| `mieru_stress` | TCP relay launch failure and retry with the same socket and a single initial write, last UDP link reference released on its reader thread, capped boundary, fuzz, RACK-TLP, out-of-order permutations, user churn, teardown races, FD / memory leak checks, micro-benchmarks (≤ 4 workers, ≤ 16 MiB transfers) |

## 10. Performance

Section 7.3 of the [optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) reports measured baselines and the verification method. Sections 1, 2, 4 and 6 cover SIMD algebra, the zero-copy pipeline, relay without dedicated threads and CPU affinity, and kernel offload.
