#pragma once

/// mieru TCP & UDP inbound + landing client dialer (`make_mieru_landing`),
/// targeting byte-level interoperability with official `mita` (enfein/mieru v3)
/// and `mihomo`:
///   - Stateless user discovery on the first segment (4-byte user hint + 3
///     timeSalt keys, +/- 1 minute metadata timestamp check, nonce replay
///     rejection).
///   - Implicit-nonce XChaCha20-Poly1305 stream on TCP; per-packet explicit
///     nonce + reliable sliding-window ACK/retransmission/reordering on UDP.
///   - Multiplexed sessions, CloseSessionRequest/CloseSessionResponse,
///     AckClientToServer/AckServerToClient, LowEntropy payloads (modes 1..4),
///     prefix/suffix padding, and multi-fragment reassembly.
///   - Inner SOCKS5 CONNECT (0x01) and UDP ASSOCIATE (0x03, framed with
///     `0x00 | BE16(len) | socks_udp_pkt | 0xff`).
///   - IPv4 and IPv6 (`IPV6_V6ONLY=1`) outer carriers.

#include "kerlico/core/domain.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "mieru.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

namespace kerlico {

struct MieruTrafficPattern {
    mieru::NoncePatternConfig nonce{};
    uint8_t low_entropy_mode{0};        // 0=off, 1=32, 2=40, 3=48, 4=56 (ascii7)
    uint8_t low_entropy_padding_bit{0}; // 0 or 1
    bool expand_session_padding{false}; // true => 64..160B printable ASCII suffix on TCP session frames

    bool enabled() const noexcept {
        return nonce.type != mieru::NonceType::Random ||
               low_entropy_mode != 0 || expand_session_padding;
    }
};

struct MieruAccount {
    std::string email;
    std::string username;
    std::string password;
};

class MieruInbound {
public:
    MieruInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~MieruInbound();

    bool listen(const std::string& address, uint16_t port);
    bool listen(const std::string& address, uint16_t port, Transport transport,
                uint16_t mtu = 1400);
    bool listen_udp(const std::string& address, uint16_t port, uint16_t mtu = 1400);
    bool add_user(const MieruAccount& account);
    bool remove_user(const std::string& email);

    // Configures TCP handshake, empty/active TCP carrier idle, and UDP session
    // idle timeouts (defaults: 15s / 60s / 300s / 300s).
    void set_idle_timeouts(std::chrono::milliseconds tcp_handshake,
                           std::chrono::milliseconds tcp_empty_idle,
                           std::chrono::milliseconds tcp_active_idle,
                           std::chrono::milliseconds udp_session_idle);
    void set_traffic_pattern(const MieruTrafficPattern& pattern);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct MieruLandingConfig {
    std::string address;
    uint16_t port{};
    Transport transport{Transport::Tcp};  // outer carrier: Tcp (default) or Udp
    std::string username;
    std::string password;
    std::shared_ptr<DnsResolver> dns;
    MieruTrafficPattern traffic_pattern{};
};

LandFn make_mieru_landing(MieruLandingConfig config);

}  // namespace kerlico
