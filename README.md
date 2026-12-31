# kerlico/mieru

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) uses `mieru` for both the inbound and the landing dialer. The module targets the official `mita` server and `mihomo` (enfein/mieru v3).

- TCP and UDP carriers support IPv4, IPv6 and multiplexed sessions. Either carrier can carry SOCKS5 `CONNECT` and `UDP ASSOCIATE`.
- PBKDF2 and XChaCha20-Poly1305 support stateless user discovery with a 4-byte hint, three adjacent 2-minute `timeSalt` windows and nonce replay rejection.
- The data plane uses vectorized HChaCha20 (NEON / SSE2 / AVX2), auto-fork parallel AEAD and user-space BBRv3 with packet pacing.
- Linux supports `io_uring` without liburing, `UDP_SEGMENT` (GSO), `UDP_GRO` and automatic fallback to `epoll`.

## Build, test and run

Use CMake 3.22 or newer and a C++20 compiler. Run these commands from the repository root with a Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-mieru-server --version
./build/kerlico-mieru-server -t -c examples/config.json
```

The standalone server accepts the same configuration format as `kerlico-server`. Replace every `REPLACE_ME` in [the example configuration](examples/config.json) before starting the server.

```bash
./build/kerlico-mieru-server -c examples/config.json
```

## Documentation

- [Protocol design](docs/design.md) covers the wire format, lifecycle, data plane and configuration.
- [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)
- [Optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) (sections 6.4 and 7.3 cover `io_uring` and measured baselines)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
