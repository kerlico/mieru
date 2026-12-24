# kerlico/mieru

mieru server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), interoperable with the official `mita` server and `mihomo` (enfein/mieru v3):

- **TCP and UDP outer carriers**, IPv4 and IPv6, multiplexed sessions with inner SOCKS5 CONNECT and UDP ASSOCIATE.
- **Official crypto**: PBKDF2 + XChaCha20-Poly1305 with stateless user discovery (4-byte hint, ±1 minute timeSalt window, nonce replay rejection).
- **Data plane**: vectorized HChaCha20 (NEON / SSE2 / AVX2), auto-fork parallel AEAD, user-space BBRv3 with a packet pacer, Linux `io_uring` (zero liburing dependency) with `UDP_SEGMENT` GSO / `UDP_GRO` and automatic fallback to epoll.

Server inbound alias: `mieru`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-mieru-server -t -c examples/config.json   # check a config
./build/kerlico-mieru-server -c examples/config.json
```

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, data plane, configuration.
- [kerlico/kerlico docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) §6.4, §7.3: io_uring engine and the measured baselines.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
