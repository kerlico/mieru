#pragma once

#include "containers.hpp"
#include "inbound.hpp"
#include "socket_utils.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

namespace kerlico::mieru_internal {

namespace m = ::kerlico::mieru;

#ifdef KERLICO_MIERU_TESTS
inline std::atomic<int64_t> g_test_clock_offset_sec{0};
#endif

inline constexpr uint16_t kDefaultWindow = 4096;
inline constexpr size_t kMaxPipeBytes = 2 * 1024 * 1024;
inline constexpr size_t kMaxTcpHardPipeBytes = 8 * 1024 * 1024;
inline constexpr auto kHandshakeTimeout = std::chrono::seconds(8);
inline constexpr auto kTcpFirstSegmentTimeout = std::chrono::seconds(15);
inline constexpr auto kTcpEmptyLinkIdleTimeout = std::chrono::seconds(60);
inline constexpr auto kTcpActiveLinkIdleTimeout = std::chrono::seconds(300);
inline constexpr auto kUdpLandingIdleTimeout = std::chrono::seconds(5);
inline constexpr auto kUdpTargetIdleTimeout = std::chrono::seconds(30);
inline constexpr auto kUdpSessionIdleTimeout = std::chrono::seconds(300);
inline constexpr size_t kMaxRetiredPerPeer = 1024;
inline constexpr size_t kMaxPeersIdleTracked = 4096;
inline constexpr int64_t kDelayedAckNs = 1'500'000;      // 1.5ms max delayed ACK
inline constexpr int64_t kPacingBurstQuantumUs = 250;    // 250us burst quantum avoids micro-futex churn & UDP socket burst loss
inline constexpr int64_t kUdpUplinkBurstGapNs = 600'000; // <= 600us inter-batch gap identifies active streaming UDP flows
inline constexpr int64_t kUdpUplinkCoalesceNs = 1'000'000; // 1.0ms hard cap for streaming UDP uplink writev coalescing
inline constexpr size_t kUdpUplinkCoalesceBytes = 65536; // 64 KiB immediate flush threshold for streaming UDP uplink
inline constexpr size_t kFlatCombineFlushCap = 262144;   // 256 KiB coalesced TCP write batch cap
inline constexpr size_t kUdpIoBatchSize = 64;            // 64 datagrams per reactor wakeup / recvmmsg

struct MieruIdleConfig {
    std::chrono::milliseconds tcp_handshake{kTcpFirstSegmentTimeout};
    std::chrono::milliseconds tcp_empty_idle{kTcpEmptyLinkIdleTimeout};
    std::chrono::milliseconds tcp_active_idle{kTcpActiveLinkIdleTimeout};
    std::chrono::milliseconds udp_session_idle{kUdpSessionIdleTimeout};
};

// Lightweight callback table binding an adopted target TCP socket on
// `MieruSession` to its owning `NativeRelayReactor` shard without per-packet
// locks or virtual dispatch.
struct AdoptedTargetCallbacks {
    void* shard{nullptr};
    uint64_t entry_id{0};
    void (*on_need_writable)(void* shard, uint64_t entry_id) noexcept {nullptr};
    void (*on_tx_unblocked)(void* shard, uint64_t entry_id) noexcept {nullptr};
    void (*on_session_closed)(void* shard, uint64_t entry_id) noexcept {nullptr};
};

inline void credit_traffic_uplink(const TrafficCounters& c, size_t bytes) noexcept {
    if (bytes == 0) return;
    for (int i = 0; i < 3; ++i) {
        if (c.uplink[i]) c.uplink[i]->fetch_add(bytes, std::memory_order_relaxed);
    }
    if (c.endpoint_uplink) {
        c.endpoint_uplink->fetch_add(bytes, std::memory_order_relaxed);
    }
}

inline void credit_traffic_downlink(const TrafficCounters& c, size_t bytes) noexcept {
    if (bytes == 0) return;
    for (int i = 0; i < 3; ++i) {
        if (c.downlink[i]) c.downlink[i]->fetch_add(bytes, std::memory_order_relaxed);
    }
    if (c.endpoint_downlink) {
        c.endpoint_downlink->fetch_add(bytes, std::memory_order_relaxed);
    }
}

inline std::chrono::steady_clock::time_point ns_to_steady(int64_t ns) noexcept {
    return std::chrono::steady_clock::time_point(
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::nanoseconds(ns)));
}

inline int64_t ms_to_ns(std::chrono::milliseconds ms) noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(ms).count();
}

// Upstream enfein/mieru UDP closing & retransmission constants (bc0d46c5, 44524e35).
inline constexpr uint8_t kStatusQuotaExhausted = 1;
inline constexpr uint8_t kCloseRequestTxLimit = 5;
inline constexpr uint8_t kCloseDataTxLimit = 5;
inline constexpr int64_t kCloseDrainStallNs = 5'000'000'000LL;
inline constexpr int64_t kMinRemoteCloseGraceNs = 200'000'000LL;
inline constexpr int64_t kDefaultRemoteCloseGraceNs = 500'000'000LL;
inline constexpr int64_t kMaxRemoteCloseGraceNs = 2'000'000'000LL;
inline constexpr uint8_t kEarlyRetransmission = 2;
inline constexpr uint8_t kEarlyRetransmissionLimit = 4;
inline constexpr uint8_t kTxCountLimit = 12;
inline constexpr int64_t kMaxBackoffNs = 10'000'000'000LL;

inline uint32_t seq_max(uint32_t a, uint32_t b) noexcept {
    return m::seq32_le(a, b) ? b : a;
}

// Pure integer 1.5x exponential RTO backoff in nanoseconds.
inline int64_t packet_tx_timeout_ns(int64_t base_rto_ns, uint8_t tx_count) noexcept {
    int64_t ns = std::max<int64_t>(1'000'000LL, base_rto_ns);
    const int exp = (tx_count > 1) ? static_cast<int>(tx_count - 1) : 0;
    for (int i = 0; i < exp && ns < kMaxBackoffNs; ++i) {
        ns = ns + (ns >> 1);
    }
    return std::min(ns, kMaxBackoffNs);
}

inline uint64_t unix_now_at(int64_t steady_ns) noexcept {
    struct TlsWallClock {
        int64_t last_steady_ns{0};
        uint64_t raw_unix_sec{0};
    };
    thread_local TlsWallClock tls;
    if (tls.raw_unix_sec == 0 || steady_ns < tls.last_steady_ns ||
        steady_ns - tls.last_steady_ns > 50'000'000LL) [[unlikely]] {
        tls.last_steady_ns = steady_ns;
        tls.raw_unix_sec = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
    }
#ifdef KERLICO_MIERU_TESTS
    const int64_t off = g_test_clock_offset_sec.load(std::memory_order_relaxed);
    const int64_t adj = static_cast<int64_t>(tls.raw_unix_sec) + off;
    return (adj > 0) ? static_cast<uint64_t>(adj) : 0ULL;
#else
    return tls.raw_unix_sec;
#endif
}

inline uint64_t unix_now() noexcept {
    return unix_now_at(steady_now_ns());
}

inline uint32_t minutes_now_at(int64_t steady_ns) noexcept {
    return static_cast<uint32_t>(unix_now_at(steady_ns) / 60);
}

inline uint32_t minutes_now() noexcept {
    return minutes_now_at(steady_now_ns());
}

inline bool valid_timestamp_minutes(uint32_t stamp, uint32_t now_min) noexcept {
    const uint32_t diff = (stamp >= now_min) ? (stamp - now_min) : (now_min - stamp);
    return diff <= 1;
}

inline int send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

[[maybe_unused]] inline int send_flags_nowait() noexcept {
#ifdef MSG_DONTWAIT
    return send_flags() | MSG_DONTWAIT;
#else
    return send_flags();
#endif
}

[[maybe_unused]] inline int recv_flags_nowait() noexcept {
#ifdef MSG_DONTWAIT
    return MSG_DONTWAIT;
#else
    return 0;
#endif
}

void set_socket_common(int fd, bool is_tcp) noexcept;
bool parse_sockaddr(const std::string& address, uint16_t port, sockaddr_storage& out,
                    socklen_t& out_len, int& out_family) noexcept;

struct SegmentPadding {
    uint8_t prefix[16];
    uint8_t suffix[160];
    uint8_t prefix_len{0};
    uint8_t suffix_len{0};
};

void choose_padding(bool is_tcp, uint16_t mtu, size_t payload_wire_len,
                    bool is_session, SegmentPadding& pad,
                    bool expand_session_padding = false) noexcept;

inline size_t max_fragment_payload(bool is_tcp, uint16_t mtu,
                                   uint8_t low_mode = 0) noexcept {
    if (is_tcp) {
        return (low_mode == 1) ? m::LOW_ENTROPY_FRAGMENT_MAX
                               : m::DATA_FRAGMENT_MAX;
    }
    constexpr size_t kUdpReserve =
        48 + m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + m::TAG_LEN + 32;
    const size_t capped_mtu =
        std::min<size_t>(mtu, m::RefWireSlab::kMaxWireBytes);
    const size_t wire_max =
        (capped_mtu > kUdpReserve + 64) ? (capped_mtu - kUdpReserve) : 1024;
    if (low_mode == 0) return wire_max;
    const size_t src_w =
        (low_mode == 1) ? 4u : (low_mode == 2) ? 5u : (low_mode == 3) ? 6u : 7u;
    return (wire_max / 8u) * src_w;
}

inline size_t approx_low_entropy_wire_len(size_t plain_len,
                                          uint8_t low_mode) noexcept {
    if (low_mode == 0 || plain_len == 0) return plain_len;
    const size_t src_w =
        (low_mode == 1) ? 4u : (low_mode == 2) ? 5u : (low_mode == 3) ? 6u : 7u;
    return ((plain_len + src_w - 1u) / src_w) * 8u;
}

struct LowEntropyTxSpec {
    uint8_t mode{0};
    uint32_t mask{0};
    uint8_t rot{0};
    uint8_t pad_bit{0};
    uint16_t encoded_len{0};
};

inline uint8_t low_entropy_data_proto(uint8_t base_proto) noexcept {
    if (base_proto == m::DataClientToServer) {
        return m::DataClientToServerLowEntropy;
    }
    if (base_proto == m::DataServerToClient) {
        return m::DataServerToClientLowEntropy;
    }
    return base_proto;
}

struct PeerKey {
    std::array<uint8_t, 16> addr{};
    uint32_t scope_id{0};
    uint16_t port{0};
    uint8_t family{0};
    uint8_t pad{0};

    uint64_t endpoint_hash() const noexcept {
        uint64_t w0 = 0, w1 = 0, w2 = 0;
        std::memcpy(&w0, addr.data(), 8);
        std::memcpy(&w1, addr.data() + 8, 8);
        w2 = (static_cast<uint64_t>(scope_id) << 32) |
             (static_cast<uint64_t>(port) << 16) | family;
        return m::mix64(w0 ^ m::mix64(w1 ^ m::mix64(w2)));
    }

    uint32_t ip_only_hash32() const noexcept {
        uint64_t w0 = 0, w1 = 0;
        std::memcpy(&w0, addr.data(), 8);
        std::memcpy(&w1, addr.data() + 8, 8);
        const uint64_t h = m::mix64(w0 ^ m::mix64(w1 ^ family ^ (uint64_t(scope_id) << 16)));
        const uint32_t h32 = static_cast<uint32_t>(h >> 32) ^ static_cast<uint32_t>(h);
        return (h32 == 0) ? 1u : h32;
    }

    bool operator==(const PeerKey& o) const noexcept {
        return family == o.family && port == o.port && scope_id == o.scope_id &&
               addr == o.addr;
    }

    static PeerKey from_sockaddr(const sockaddr* sa) noexcept;

    void to_sockaddr(sockaddr_storage& ss, socklen_t& len) const noexcept;
};

struct PeerKeyHasher {
    size_t operator()(const PeerKey& k) const noexcept {
        return static_cast<size_t>(k.endpoint_hash());
    }
};

struct UnifiedMeta {
    uint8_t protocol{};
    uint32_t timestamp_minutes{};
    uint32_t session_id{};
    uint32_t sequence{};
    uint32_t unack_sequence{};
    uint16_t window_size{};
    uint8_t status{};
    uint8_t fragment_number{};
    uint8_t prefix_length{};
    uint16_t payload_length{};
    uint8_t suffix_length{};
    uint8_t low_mode{};
    uint32_t low_mask{};
    uint16_t extracted_length{};
    uint8_t rotation{};
};

inline uint32_t load_be32_fast(const uint8_t* p) noexcept {
    uint32_t v;
    std::memcpy(&v, p, 4);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(v);
#else
    return v;
#endif
}

inline uint16_t load_be16_fast(const uint8_t* p) noexcept {
    uint16_t v;
    std::memcpy(&v, p, 2);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap16(v);
#else
    return v;
#endif
}

inline void store_be32_fast(uint8_t* p, uint32_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    std::memcpy(p, &v, 4);
}

inline void store_be16_fast(uint8_t* p, uint16_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap16(v);
#endif
    std::memcpy(p, &v, 2);
}

// Direct 32-byte register-width wire encoder for standard Data/ACK metadata
// (bypasses `DataMetadata` intermediate struct and 32-byte `memset`).
inline void encode_plain_data_meta32(uint8_t proto, uint32_t ts_min,
                                     uint32_t session_id, uint32_t seq,
                                     uint32_t unack_seq, uint16_t win,
                                     uint8_t frag, uint8_t pre_len,
                                     uint16_t pay_len, uint8_t suf_len,
                                     uint8_t out[m::METADATA_LEN]) noexcept {
    out[0] = proto;
    out[1] = 0;
    store_be32_fast(out + 2, ts_min);
    store_be32_fast(out + 6, session_id);
    store_be32_fast(out + 10, seq);
    store_be32_fast(out + 14, unack_seq);
    store_be16_fast(out + 18, win);
    out[20] = frag;
    out[21] = pre_len;
    store_be16_fast(out + 22, pay_len);
    uint64_t tail_zero = 0;
    std::memcpy(out + 24, &tail_zero, 8);
    out[24] = suf_len;
}

inline bool parse_unified_meta_into(const uint8_t* plain, uint32_t now_min,
                                    UnifiedMeta& u) noexcept {
    const uint8_t proto = plain[0];
    // Data and ACK frames share the fixed metadata offsets below.
    if ((proto == m::DataClientToServer || proto == m::DataServerToClient ||
         proto == m::AckClientToServer || proto == m::AckServerToClient)) [[likely]] {
        const uint32_t ts = load_be32_fast(plain + 2);
        if (!valid_timestamp_minutes(ts, now_min)) return false;
        const uint16_t pay_len = load_be16_fast(plain + 22);
        if (pay_len > m::DATA_FRAGMENT_MAX) return false;
        u.protocol = proto;
        u.timestamp_minutes = ts;
        u.session_id = load_be32_fast(plain + 6);
        u.sequence = load_be32_fast(plain + 10);
        u.unack_sequence = load_be32_fast(plain + 14);
        u.window_size = load_be16_fast(plain + 18);
        u.status = 0;
        u.fragment_number = plain[20];
        u.prefix_length = plain[21];
        u.payload_length = pay_len;
        u.suffix_length = plain[24];
        u.low_mode = 0;
        u.low_mask = 0;
        u.extracted_length = 0;
        u.rotation = 0;
        return true;
    }
    if (m::is_session_protocol(proto)) {
        const uint32_t ts = load_be32_fast(plain + 2);
        if (!valid_timestamp_minutes(ts, now_min)) return false;
        const uint16_t pay_len = load_be16_fast(plain + 15);
        if (pay_len > m::SESSION_PAYLOAD_MAX) return false;
        u = UnifiedMeta{};
        u.protocol = proto;
        u.timestamp_minutes = ts;
        u.session_id = load_be32_fast(plain + 6);
        u.sequence = load_be32_fast(plain + 10);
        u.status = plain[14];
        u.payload_length = pay_len;
        u.suffix_length = plain[17];
        return true;
    }
    auto dm = m::decode_data_metadata(plain, m::METADATA_LEN);
    if (!dm.has_value() || !valid_timestamp_minutes(dm->timestamp_minutes, now_min)) {
        return false;
    }
    u = UnifiedMeta{};
    u.protocol = dm->protocol;
    u.timestamp_minutes = dm->timestamp_minutes;
    u.session_id = dm->session_id;
    u.sequence = dm->sequence;
    u.unack_sequence = dm->unack_sequence;
    u.window_size = dm->window_size;
    u.fragment_number = dm->fragment_number;
    u.prefix_length = dm->prefix_length;
    u.payload_length = dm->payload_length;
    u.suffix_length = dm->suffix_length;
    u.low_mode = dm->low_entropy_mode;
    u.low_mask = dm->low_entropy_mask;
    u.extracted_length = dm->extracted_length;
    u.rotation = dm->mask_rotation;
    return true;
}

std::optional<UnifiedMeta> parse_unified_meta(const uint8_t* plain,
                                              size_t len) noexcept;

enum class Role : uint8_t { Client, Server };

class MieruLink;

}  // namespace kerlico::mieru_internal
