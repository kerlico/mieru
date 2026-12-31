# mieru 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

`kerlico/mieru` 为 [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 提供 mieru 入站和 `make_mieru_landing` 落地拨号器。两种角色均可使用 `mieru`。

两种角色都支持在 TCP 或 UDP 上复用会话，支持 IPv4 和 IPv6（`IPV6_V6ONLY=1`）。外层传输与内层 SOCKS5 命令相互独立，内层可选 `CONNECT`（`0x01`）或 `UDP ASSOCIATE`（`0x03`）。模块不支持 mieru v1/v2，仅支持用户名和密码认证。

## 2. 互操作性

互操作依据是官方 `mita` 服务端和 `mihomo` 使用的 enfein/mieru v3（`docs/protocol.md`、`pkg/cipher` 和 `pkg/protocol`）。`tests/mieru.cpp` 用参考公式和测试向量核对密码算法和元数据。`tests/inbound.cpp` 使用直接实现报文格式的客户端。`tests/stress_boundary.cpp` 在限定的资源用量内运行压力测试和模糊测试。

## 3. 架构

```mermaid
flowchart TB
    CLI["mieru / mihomo 客户端"] --> IN["src/inbound.cpp<br/>MieruInbound"]
    IN --> USERS["src/users.cpp<br/>UserDirectory"]
    IN --> LINK["src/link.cpp<br/>MieruLink"]
    LINK --> TCP["tcp_read.cpp / tcp_write.cpp<br/>隐式 nonce"]
    LINK --> UDP["udp_read.cpp / udp_write.cpp<br/>ACK 和重传"]
    TCP & UDP --> SESSION["session.cpp<br/>session_read.cpp / session_write.cpp"]
    SESSION --> CORE["src/mieru.cpp<br/>密码算法和元数据"]
    SESSION --> SOCKS["src/inner_socks.cpp"]
    IN -->|"按流移交 Handoff"| OUT["kerlico-outbound (SDK)"]
    OUT -. "原生套接字" .-> RELAY["tcp_relay.cpp / udp_relay.cpp"]
    RELAY --> SESSION
    OUT --> LAND["src/landing.cpp<br/>make_mieru_landing"]
    LAND --> LINK
    LAND --> RMT["远端 mieru 服务端"]
```

`MieruInbound` 识别用户并移交流量。SDK 选择出口，路由需要落地时由 SDK 调用落地拨号器。

| 文件 | 职责 |
| --- | --- |
| `src/mieru.cpp`, `src/mieru.hpp` | 密码算法、元数据、nonce、重放检测和低熵编解码器（`kerlico::mieru`） |
| `src/inbound.cpp`, `src/inbound.hpp` | `MieruInbound`、监听器、流适配、UDP 目标选择和流量移交 |
| `src/landing.cpp` | `make_mieru_landing`、外层连接拨号、客户端连接池和落地流 |
| `src/link.hpp`, `src/link.cpp` | `MieruLink` 管理一条外层连接、读取线程、会话索引和定时器 |
| `src/users.hpp`, `src/users.cpp` | 用户快照、首段用户识别和三个相邻密钥窗口 |
| `src/session_types.hpp`, `src/session_types.cpp` | 会话共用的限制、对端地址、时间戳、报文段元数据和填充 |
| `src/session.hpp`, `src/session.cpp` | `MieruSession` 生命周期、排序、确认处理、定时器和重传 |
| `src/session_read.cpp`, `src/session_write.cpp` | 应用层读取、重组、背压、批处理和发送窗口记账 |
| `src/tcp_read.cpp`, `src/tcp_write.cpp` | 外层 TCP 读取、隐式 nonce 帧、原地加密和合并发送 |
| `src/udp_read.cpp`, `src/udp_write.cpp` | UDP 事件循环、延迟 ACK、接收缓存、发送批次队列和内核卸载 |
| `src/tcp_relay.hpp`, `src/tcp_relay.cpp` | `NativeRelayReactor` 按外层连接将原生 TCP 描述符分配给固定分片 |
| `src/inner_socks.cpp`、`src/inner_socks.hpp` | 内层 SOCKS5 地址、请求解析、规范化 UDP 目标键和响应模板 |
| `src/udp_relay.cpp`、`src/udp_relay.hpp` | `MieruUdpRelayReactor` 管理已接管的 UDP 目标描述符、就绪事件和空闲超时 |
| `src/pending_socket.hpp` | 在监听线程或链路接管描述符前管理套接字，初始化失败时关闭套接字 |
| `src/socket_utils.hpp` | 单调时钟时间戳、描述符非阻塞标志和 IPv6 方括号处理 |
| `src/uring.hpp` | 不依赖 liburing 的 Linux `io_uring` 引擎、`SENDMSG_ZC` 内存块跟踪及 `epoll` / `recvmmsg` / `sendmmsg` 回退路径 |
| `src/bbr.hpp` | 独立实现的 64 位定点用户态 BBRv3 和 UDP 会话发包调度 |
| `src/containers.hpp` | 热路径使用的开放寻址扁平哈希表和环形位图 |
| `src/module.cpp` | `kerlico::modules::mieru()` 解析入站和落地 JSON 配置 |

## 4. 报文格式

协议使用 XChaCha20-Poly1305 和 24 字节 nonce。下式的切片不含右端点，`t` 表示将 Unix 时间四舍五入到最近的 120 秒整倍数所得的秒数。

| 取值 | 定义 |
| --- | --- |
| `hashedPassword` | `sha256(password ∥ 0x00 ∥ username)` |
| `timeSalt` | `sha256(BE64(t))` |
| `key` | `pbkdf2-hmac-sha256(hashedPassword, timeSalt, 64, 32)` |
| `nonce[20..24]` | `sha256(username ∥ nonce[0..16])[0..4]` |

| 消息 | 字段顺序 |
| --- | --- |
| 报文段 | 可选 nonce、加密的 32 字节元数据、16 字节标签、可选前缀填充、可选的加密载荷及其 16 字节标签、可选后缀填充 |
| `UDP ASSOCIATE` | `0x00`、`BE16(len)`、`socks_udp_pkt`、`0xff` |

`OpenSessionRequest` 和 `OpenSessionResponse` 建立会话，内层请求采用 SOCKS5 地址格式。数据段支持低熵模式 1–4。`AckClientToServer` 和 `AckServerToClient` 的载荷为空时，载荷 nonce 不递增。`CloseSessionRequest` 和 `CloseSessionResponse` 用于关闭会话。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as mieru / mihomo 客户端
    participant I as MieruInbound
    participant O as Outbound
    participant T as 目标端
    C->>I: OpenSessionRequest (nonce, 加密元数据、用户提示)
    I->>I: 检查三把 timeSalt 密钥和 nonce 是否重放
    alt 通过认证
        I-->>C: OpenSessionResponse
        I->>I: 读取内层 SOCKS5 请求
        alt CONNECT
            I->>O: Handoff(tag, user, target, stream)
            O->>T: 建立 TCP 连接
            I-->>C: SOCKS5 连接结果
        else UDP ASSOCIATE
            I-->>C: 接受 SOCKS5 关联
            C->>I: UDP 数据报
            I->>O: 按目标移交 Handoff
            O->>T: 建立 UDP 连接
        end
        loop 数据与确认
            C->>I: 数据段，可选编码和填充
            I-->>C: 服务端数据和 ACK
        end
        C->>I: CloseSessionRequest
        I-->>C: CloseSessionResponse
    else 未知用户或重放
        I->>I: 丢弃，不回复
    end
```

`OpenSessionResponse` 仅确认 mieru 会话已建立。`CONNECT` 返回出站拨号结果，`UDP ASSOCIATE` 则在获知第一个目标之前确认关联。

```mermaid
stateDiagram-v2
    [*] --> OpenRequest
    OpenRequest --> Open : 用户和时间窗有效，nonce 未重放
    OpenRequest --> Dropped : 认证失败
    Dropped --> [*]
    Open --> Relaying
    Relaying --> Relaying : 分片重组并交换 ACK
    Relaying --> CloseWait : CloseSessionRequest
    CloseWait --> [*] : CloseSessionResponse
```

启动 TCP 接收线程或任一 UDP 分片的读取线程失败时，`listen()` 返回 `false`。入站先停止并等待本次启动的读取线程退出，释放本次绑定的所有套接字后，调用方即可在同一端口重试。已运行的监听器不受影响。

UDP 读取线程持有链路的共享引用，直到事件循环退出。外部所有者等待读取线程结束后才关闭唤醒管道。如果客户端连接池已移除失效链路，且最后一个引用由读取线程释放，读取线程会在析构期间分离。析构函数在管道锁保护下关闭管道两端，并将已关闭的描述符重置为 `-1`。

UDP 读取线程独占接收缓存和延迟 ACK 列表。它在 `sessions_mutex_` 保护下取得到期会话的强引用，释放锁后再执行定时器回调。回调可能移除会话，因此只为仍然打开的会话重新调度。

## 6. 数据面

```mermaid
flowchart TB
    T["TCP 外层传输<br/>recv + SO_RCVTIMEO"] --> D["解密与重组"]
    U["UDP 外层传输<br/>io_uring / epoll / kqueue"] --> A["ACK 与重排序"] --> D
    D --> S["MieruSession"]
    S --> C["CONNECT"] --> N["NativeRelayShard 或流接口"]
    S --> F["UDP ASSOCIATE"] --> R["MieruUdpRelayReactor 或流接口"]
    N & R --> Q["编码并加密"]
    Q --> T
    Q --> B["BBRv3 与发包调度"] --> U
```

外层传输决定可靠性机制和发包节奏。内层命令决定会话转发一条字节流，还是发往多个 UDP 目标。

**TCP。** 使用隐式 nonce 的 AEAD 流在 2⁶⁴ 个计数值内复用 `K_sub = HChaCha20(K, nonce[0..16))`，仅在进位时重新派生。每个会话的接收缓冲区有 `2 MiB` 软上限和 `8 MiB` 硬上限。停滞的流可以重置，避免阻塞同一连接上的其他会话或控制帧。

**UDP。** 每个数据报的元数据和载荷共用一把 AEAD 子密钥。活跃会话使用当前 2 分钟窗口的密钥发送，并随时间推移接受 `{-1, 0, +1}` 三个窗口的密钥。密钥轮换时，`PeerContext` 保留活跃会话。滑动窗口 ACK、重传和重排序提供可靠传输。用户态 BBRv3 调节长距离丢包链路上的发包节奏，无需依赖内核 `TCP_CONGESTION`。在内核支持时，Linux 启用 `UDP_SEGMENT`（GSO）、`UDP_GRO` 和 `io_uring` 的 `SENDMSG_ZC`。

**I/O。** 运行时通过 `available()` 判断能否使用 `io_uring`，不可用时回退到 `epoll` 或 `kqueue`。设置 `KERLICO_NO_URING=1` 可强制回退。Linux 6.x 上的 `NativeRelayShard` 和 UDP 外层传输环直接使用原始描述符，不调用 `IORING_REGISTER_FILES`，以免长期运行的多次触发操作 `POLL_ADD` / `RECV` 持续占用 `ctx->rsrc_ref_list` 上的 `io_rsrc_node` 代次。`deregister_entry_events()` 立即提交排队的取消请求。已接受的 TCP 连接通过 `SO_RCVTIMEO` 配合 `::recv()` 读取，无需为每条连接分配 `io_uring` 实例。

TCP 转发分片先注册唤醒管道并启动工作线程，再接管目标套接字。启动失败时，原调用方仍持有描述符，文件状态标志保持不变，首段上行数据尚未发送。会话接管后可能立即写入数据。此时即使入队失败，分片也会自行关闭目标，防止调用方重发数据。

`write_serialize_mu_` 串行化应用层写入。TCP 和 UDP 各自批量发送。阻塞式 UDP 写入等待发送窗口，并在组帧前预留发包额度。事件循环发包时跳过等待，组帧后按实际字节数记账。两条路径共用重传记录，发生致命发送错误时回滚该批中尚未确认的记录。

**UDP 目标。** 当 `cmd == 0x03` 时，`MieruInboundUdpTargetStream` 将原生 UDP 套接字移交给 `MieruUdpRelayReactor`。事件循环按需启动四个 `kqueue` / `epoll` 分片，无需为每个目标单独创建线程。`UdpSessionTargets` 将每个会话限制为最多 `256` 个目标，会清理已关闭的条目，必要时淘汰最久未活动的已接管目标。`abort()` 立即唤醒阻塞的读写线程。`SessionWorkerPool` 最多运行 `256` 个工作线程，使用互斥锁串行创建线程，处理启动时的 `EAGAIN`，并在关闭时等待所有线程退出。

[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)介绍了 `io_uring`（6.4）、UDP GSO/GRO（6.1）、按需并行的 AEAD（4.7）以及测量方法和基线（7.3）。

## 7. 配置

`src/module.cpp` 从入站和落地的 `settings` 中读取以下通用配置。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `transport` | string | `"tcp"` | `network` | `udp` 或 `UDP` 选择 UDP，其余取值选择 TCP。 |
| `nonceType` | string | `"random"` | — | 可选 `random`、`printable` 或 `fixed`。设置前缀后默认为 `fixed`。 |
| `noncePrefix` | string | `""` | — | 用户提示之前的 `nonce[0..len)`，最多 12 字节 |
| `noncePrefixHex` | string | `""` | — | 偶数位十六进制字符串，解码后最多 12 字节。与 `noncePrefix` 互斥。 |
| `applyToAllUdpPackets` | bool | `true` | — | 将 nonce 规则应用于所有发出的 UDP 数据报。`false` 表示仅应用于首个数据报。 |
| `expandSessionPadding` | bool | 自动 | — | 为 TCP 会话帧添加 64–160 B 可打印 ASCII 后缀填充。nonce 类型不是随机值或启用低熵发送时默认为 `true`。 |
| `lowEntropyMode` | int / string | `0` (`"off"`) | — | 发送数据帧可选 `0`/`"off"`、`1`/`32`、`2`/`40`、`3`/`48`、`4`/`56`/`"ascii7"`，也接受数字字符串。启用编码后，原生 TCP 下行不能接管原始密文转发。 |
| `lowEntropyPaddingBit` | int | `0` | — | 低熵编码插入的填充位，取 `0` 或 `1` |

仅入站读取 `mtu`（数值，默认 `1400` 字节），用于分片和填充。每个入站用户包含 `email`，并须提供以下两项凭据。落地端须在 `settings` 中直接配置这两项。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `username` | string | 必填 | `user` | mieru 用户名 |
| `password` | string | 必填 | `pass` | mieru 密码 |

## 8. 安全说明

- 无状态用户识别使用 `t` 和 `t ± 120 s` 对应的三把 `timeSalt` 密钥检查首个报文段。认证失败时不回复。
- 入站和落地在握手及活跃 UDP 会话中均拒绝重复的 24 字节 nonce。各会话还通过滑动窗口校验序列号。
- 日志、API 响应和错误信息中不得出现落地用户名和密码。

## 9. 测试

| 测试程序 | 覆盖范围 |
|---|---|
| `mieru` | 短域名 SOCKS5 UDP 报文和截断帧头、密码算法、元数据、nonce、低熵编解码器、`SimdReplayFilter` 对 16/24 字节重放的拒绝，以及 `SessionWorkerPool` 并发分派和关闭时等待线程退出 |
| `mieru_inbound` | TCP 和 UDP 监听器启动失败后的描述符回收和同端口重试、直接实现官方报文格式的 TCP 客户端（打开、数据、ACK、关闭、轮换、填充、错误密码和 nonce 重放）、入站与落地之间的 TCP 和 UDP、官方 UDP 外层传输、落地和 UDP 目标流的 `abort()` 唤醒、活跃 UDP 会话的重放防护、跨多个窗口（> 4 分钟）的 UDP 密钥连续性，以及多路复用 TCP 中停滞流造成的队头阻塞恢复 |
| `mieru_stress` | TCP 转发线程启动失败后保留套接字并重试、首段数据只发送一次、读取线程释放 UDP 链路的最后一个引用、资源受限的边界测试、模糊测试、RACK-TLP、乱序排列、频繁增删用户、关闭竞态、描述符和内存泄漏检查、微基准测试（最多 4 个工作线程，传输量最多 16 MiB） |

## 10. 性能

[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)第 7.3 节列出实测基线和验证方法。第 1、2、4、6 节分别介绍 SIMD 代数运算、零复制流水线、无需专用线程的转发与 CPU 亲和性，以及内核卸载。
