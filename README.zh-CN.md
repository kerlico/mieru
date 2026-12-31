# kerlico/mieru

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) 的入站和落地拨号器都使用 `mieru`。模块面向官方 `mita` 服务端和 `mihomo`（enfein/mieru v3）。

- TCP 和 UDP 外层传输均支持 IPv4、IPv6 和多会话复用。两种传输都可承载 SOCKS5 `CONNECT` 和 `UDP ASSOCIATE`。
- 模块使用 PBKDF2 和 XChaCha20-Poly1305，借助 4 字节提示和三个相邻的 2 分钟 `timeSalt` 窗口无状态识别用户，并拒绝重放的 nonce。
- 数据面采用向量化 HChaCha20（NEON / SSE2 / AVX2）、按需并行的 AEAD（auto-fork）和带发包节奏控制的用户态 BBRv3。
- Linux 支持不依赖 liburing 的 `io_uring`、`UDP_SEGMENT`（GSO）和 `UDP_GRO`，也可自动回退到 `epoll`。

## 构建、测试和运行

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录运行以下命令，假设 Kerlico 仓库位于 `../kerlico`。如需自动下载 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-mieru-server --version
./build/kerlico-mieru-server -t -c examples/config.json
```

独立服务端与 `kerlico-server` 使用相同的配置格式。启动前请替换[示例配置](examples/config.json)中的所有 `REPLACE_ME`。

```bash
./build/kerlico-mieru-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)
- [优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)（第 6.4 和 7.3 节介绍 `io_uring` 和实测基线）

## 许可

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
