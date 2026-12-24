# kerlico-mieru

高性能 **C++20 Mieru v3 服务端** 与静态协议库（`libkerlico-mieru` + 独立可执行服务端 `kerlico-mieru-server`），抽离自 [kerlico/kerlico](https://github.com/kerlico/kerlico)，与官方 `enfein/mieru`（`mita v3.41.0`）及 `mihomo` 实现字节级线格式互通。

## 核心特性

- **完整 Mieru v3 线格式互通**：
  - TCP 外层隐式递增 nonce XChaCha20-Poly1305 流与 UDP 外层显式 nonce 可靠滑动窗口（多路复用会话、ACK/重传/乱序重组、LowEntropy 载荷模式 1~4、随机前后填充、分片重组）。
  - 无状态用户发现（4B User Hint + 3 窗口 timeSalt 预缓存密钥 + 64 分片 AVX2/NEON 防重放过滤器）。
  - 内层 SOCKS5 `CONNECT` 与 `UDP ASSOCIATE`。
- **极致性能数据面**：
  - **4/8 路纵向转置 SIMD + 机会主义多核并行 `StreamAead`**（AVX2 / SSE2 / ARM NEON）：批量 HChaCha20 子密钥派生与 32B 元数据 AEAD 批量封装（`seal_meta32_stream_batch`），配合 Nonce 批预约 `ParallelCryptoPool` 多核原地载荷加密、接收端 16 帧前瞻剥头多核原地解密散射 `::writev` 与 BoringSSL 融合汇编 ChaCha20-Poly1305。
  - **Linux 6.x 原生 Proactor `io_uring`**：`4..16` 自适应分片无线程 `NativeRelayReactor`（Linux UDP `SO_REUSEPORT` `1..8` 分片）、`SINGLE_ISSUER | DEFER_TASKRUN`、`IORING_REGISTER_FILES`、512 KiB L2 驻留 `PBUF_RING` + 多发 `IORING_OP_RECV` / `IORING_OP_RECVMSG`（支持 `UDP_GRO`）、`UDP_SEGMENT` (GSO) 与 `IORING_OP_SENDMSG_ZC`，老内核或设置 `KERLICO_NO_URING=1` 自动无感回落 `epoll`（支持 Linux 5.11+ `epoll_pwait2` 纳秒级 UDP 步调）。
  - **用户态 64-bit 定点 BBRv3 + RACK-TLP 拥塞控制**：针对公网标准客户端 `rmem_max=212 KiB` 的微突发平滑步调，抗丢包不误砍窗。
  - **零热路径堆分配与低驻留内存**：`AlignedRawBuf` / `FlatHashMap` / `RefWireSlabPool` + Linux `PR_SET_THP_DISABLE` + glibc `mallopt`。

## 实测性能（东京三机真实公网 1 Gbps，MTU 1500，零回环）

测试拓扑：`aws-tyo`（官方 `mieru 3.41.0` 客户端）↔ 2.29 ms 公网 ↔ `gomami-tyo`（2C AMD EPYC 7K62, Linux 7.1.6，被测服务端）↔ 1.15 ms 公网 ↔ `nobrand-tyo`（远端源站），4 并发流：

| 1G 公网场景 | 官方 `mita 3.41.0` | `kerlico-mieru (io_uring)` | 代理 CPU 占官方（同带宽） | 整机 CPU 占官方 | 内存 RSS 占官方 |
|---|---|---|---:|---:|---:|
| **TCP 下行 1G** | `935.6M` · 代理 `52.13%` · 整机 `80.76%` · `17.3M` | **`938.0M` · 代理 `18.25%` · 整机 `43.38%` · `10.5M`** | **34.9%** | **53.6%** | **60.7%** |
| **TCP 上行 1G** | `957.2M` · 代理 `38.37%` · 整机 `69.87%` · `130.8M` | **`939.4M` · 代理 `18.25%` · 整机 `40.50%` · `23.1M`** | **48.5%**（`epoll` **47.0%**） | **59.1%** | **17.7%** |
| **UDP 下行 1G** | `480.6M` · 代理 `102.55%` · 整机 `122.44%` · `21.2M` | **`372.0M` · 代理 `34.43%` · 整机 `53.52%` · `13.3M`** | **43.4%**（`epoll` **40.1%**） | **56.5%** | **62.7%** |
| **UDP 上行 1G** | `251.4M` · 代理 `76.28%` · 整机 `123.04%` · `63.0M` | **`640.3M`（2.55×）· 代理 `47.35%` · 整机 `98.82%` · `14.5M`** | **24.4%** | **31.5%** | **23.0%** |

## 构建与运行

仓库内已内置 `third_party/boringssl` 与 `third_party/nlohmann`，无需外部网络依赖即可一键构建：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

校验配置并启动服务端：

```bash
./build/kerlico-mieru-server -t -c examples/config.json
./build/kerlico-mieru-server -c examples/config.json
```

### 环境变量

- `KERLICO_NO_URING=1`：在 Linux 上强制回落 `epoll` 后端（默认自动优先启用 `io_uring`）。

### 配置示例（`examples/config.json`）

```json
{
  "listen": "0.0.0.0",
  "mtu": 1400,
  "outbound": "auto",
  "portBindings": [
    { "port": 2012, "protocol": "TCP" },
    { "port": 2012, "protocol": "UDP" }
  ],
  "users": [
    { "name": "alice", "password": "change-me-strong-password" }
  ]
}
```

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
