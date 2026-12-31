#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "inbound.hpp"
#include "bbr.hpp"
#include "containers.hpp"
#include "uring.hpp"
#include "kerlico/core/parallel_crypto.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#ifdef KERLICO_MIERU_TESTS
#include <cassert>
#include <future>
#endif
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#ifdef __linux__
#include <netinet/udp.h>
#include <sys/epoll.h>
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#endif
#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#endif
#include <poll.h>
#include <shared_mutex>
#include <sys/socket.h>
#include <sys/uio.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico {

namespace m = ::kerlico::mieru;

#ifdef KERLICO_MIERU_TESTS
void test_mieru_reader_release();
void set_mieru_test_clock_offset_sec(int64_t offset_sec) noexcept;
#endif

namespace {

#ifdef KERLICO_MIERU_TESTS
std::atomic<int64_t> g_test_clock_offset_sec{0};
#endif

constexpr uint16_t kDefaultWindow = 4096;
constexpr size_t kMaxPipeBytes = 2 * 1024 * 1024;
constexpr size_t kMaxTcpHardPipeBytes = 8 * 1024 * 1024;
constexpr auto kHandshakeTimeout = std::chrono::seconds(8);
constexpr auto kTcpFirstSegmentTimeout = std::chrono::seconds(15);
constexpr auto kTcpEmptyLinkIdleTimeout = std::chrono::seconds(60);
constexpr auto kTcpActiveLinkIdleTimeout = std::chrono::seconds(300);
constexpr auto kUdpLandingIdleTimeout = std::chrono::seconds(5);
constexpr auto kUdpTargetIdleTimeout = std::chrono::seconds(30);
constexpr auto kUdpSessionIdleTimeout = std::chrono::seconds(300);
constexpr size_t kMaxRetiredPerPeer = 1024;
constexpr size_t kMaxPeersIdleTracked = 4096;
constexpr int64_t kDelayedAckNs = 1'500'000;      // 1.5ms max delayed ACK
constexpr int64_t kPacingBurstQuantumUs = 250;    // 250us burst quantum avoids micro-futex churn & UDP socket burst loss
constexpr int64_t kUdpUplinkBurstGapNs = 600'000; // <= 600us inter-batch gap identifies active streaming UDP flows
constexpr int64_t kUdpUplinkCoalesceNs = 1'000'000; // 1.0ms hard cap for streaming UDP uplink writev coalescing
constexpr size_t kUdpUplinkCoalesceBytes = 65536; // 64 KiB immediate flush threshold for streaming UDP uplink
constexpr size_t kFlatCombineFlushCap = 262144;   // 256 KiB coalesced TCP write batch cap
constexpr size_t kUdpIoBatchSize = 64;            // 64 datagrams per reactor wakeup / recvmmsg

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

inline int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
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
constexpr uint8_t kStatusQuotaExhausted = 1;
constexpr uint8_t kCloseRequestTxLimit = 5;
constexpr uint8_t kCloseDataTxLimit = 5;
constexpr int64_t kCloseDrainStallNs = 5'000'000'000LL;
constexpr int64_t kMinRemoteCloseGraceNs = 200'000'000LL;
constexpr int64_t kDefaultRemoteCloseGraceNs = 500'000'000LL;
constexpr int64_t kMaxRemoteCloseGraceNs = 2'000'000'000LL;
constexpr uint8_t kEarlyRetransmission = 2;
constexpr uint8_t kEarlyRetransmissionLimit = 4;
constexpr uint8_t kTxCountLimit = 12;
constexpr int64_t kMaxBackoffNs = 10'000'000'000LL;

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

void set_socket_common(int fd, bool is_tcp) noexcept {
    if (is_tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

void set_nonblocking(int fd, bool enabled) noexcept {
    if (fd < 0) return;
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return;
    if (enabled) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    } else {
        (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

bool parse_sockaddr(const std::string& address, uint16_t port, sockaddr_storage& out,
                    socklen_t& out_len, int& out_family) noexcept {
    std::memset(&out, 0, sizeof(out));
    std::string clean = strip_brackets(address);
    in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&out);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        out_len = sizeof(sockaddr_in);
        out_family = AF_INET;
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        out_len = sizeof(sockaddr_in6);
        out_family = AF_INET6;
        return true;
    }
    return false;
}

bool write_all_fd(int fd, const uint8_t* data, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, send_flags());
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd{fd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

#if KERLICO_HAS_LINUX_IO_URING
bool write_all_iov_fd(int fd, struct iovec* iov, size_t iovcnt) noexcept {
    size_t idx = 0;
    while (idx < iovcnt) {
        while (idx < iovcnt && iov[idx].iov_len == 0) ++idx;
        if (idx >= iovcnt) break;
        ssize_t n = ::writev(fd, iov + idx, static_cast<int>(iovcnt - idx));
        if (n > 0) {
            size_t rem = static_cast<size_t>(n);
            while (idx < iovcnt && rem >= iov[idx].iov_len) {
                rem -= iov[idx].iov_len;
                ++idx;
            }
            if (rem > 0 && idx < iovcnt) {
                iov[idx].iov_base =
                    static_cast<uint8_t*>(iov[idx].iov_base) + rem;
                iov[idx].iov_len -= rem;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd{fd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}
#endif

// Fast thread-local xoshiro256** PRNG seeded once per thread from batched CSPRNG.
// Used strictly for random prefix/suffix obfuscation padding.
class FastPaddingRng {
public:
    FastPaddingRng() noexcept {
        do {
            m::csprng_bytes(reinterpret_cast<uint8_t*>(s_), sizeof(s_));
        } while ((s_[0] | s_[1] | s_[2] | s_[3]) == 0);
    }

    uint64_t next() noexcept {
        const uint64_t r = rotl(s_[1] * 5ULL, 7) * 9ULL;
        const uint64_t t = s_[1] << 17;
        s_[2] ^= s_[0];
        s_[3] ^= s_[1];
        s_[1] ^= s_[2];
        s_[0] ^= s_[3];
        s_[2] ^= t;
        s_[3] = rotl(s_[3], 45);
        return r;
    }

private:
    static uint64_t rotl(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }
    uint64_t s_[4]{};
};

struct SegmentPadding {
    uint8_t prefix[16];
    uint8_t suffix[160];
    uint8_t prefix_len{0};
    uint8_t suffix_len{0};
};

uint8_t fill_printable_ascii_padding(uint8_t* out, size_t min_len,
                                     size_t max_len) noexcept {
    if (max_len == 0) return 0;
    if (max_len > 160) max_len = 160;
    if (min_len > max_len) min_len = max_len;
    thread_local FastPaddingRng rng;
    const uint64_t r0 = rng.next();
    const size_t len =
        min_len + ((max_len > min_len)
                       ? (static_cast<size_t>(r0) % (max_len - min_len + 1))
                       : 0u);
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = static_cast<uint8_t>(rng.next() & 0xFFu);
        out[i] = static_cast<uint8_t>(0x20u + (b % 95u));
    }
    return static_cast<uint8_t>(len);
}

uint8_t fill_random_padding(uint8_t out[16], size_t max_len) noexcept {
    if (max_len == 0) return 0;
    if (max_len > 16) max_len = 16;
    thread_local FastPaddingRng rng;
    const uint64_t r0 = rng.next();
    const size_t len = 1 + (static_cast<size_t>(r0 & 0xFFu) % max_len);
    const uint64_t w0 = (r0 >> 8) | (rng.next() << 56);
    std::memcpy(out, &w0, 8);
    if (len > 8) {
        const uint64_t w1 = rng.next();
        std::memcpy(out + 8, &w1, 8);
    }
    return static_cast<uint8_t>(len);
}

void choose_padding(bool is_tcp, uint16_t mtu, size_t payload_wire_len,
                    bool is_session, SegmentPadding& pad,
                    bool expand_session_padding = false) noexcept {
    if (is_tcp && is_session && expand_session_padding) {
        pad.prefix_len = 0;
        pad.suffix_len = fill_printable_ascii_padding(pad.suffix, 64, 160);
        return;
    }
    size_t room = 16;
    if (!is_tcp) {
        const size_t base = m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                            (payload_wire_len == 0 ? 0 : (payload_wire_len + m::TAG_LEN));
        const size_t overhead = 48 + base;
        room = (mtu > overhead) ? (static_cast<size_t>(mtu) - overhead) : 0;
    }
    if (!is_session && room >= 16) [[likely]] {
        // Zero-division fast path:
        //   - For UDP (`!is_tcp`), split a constant 12 random padding bytes into
        //     `prefix_len` in {1..8} and `suffix_len = 12 - prefix_len` in {4..11}
        //     so ciphertext offsets remain uniformly randomized while every
        //     full-sized UDP fragment shares an identical wire size `gso_size`,
        //     unlocking Linux `UDP_SEGMENT` (GSO) super-datagram kernel offload!
        //   - For TCP (`is_tcp`), draw independent {1..8} prefix & suffix lengths.
        thread_local FastPaddingRng fast_rng;
        const uint64_t r0 = fast_rng.next();
        const uint64_t r1 = fast_rng.next();
        pad.prefix_len = static_cast<uint8_t>(1u + (r0 & 7u));
        pad.suffix_len = is_tcp ? static_cast<uint8_t>(1u + ((r0 >> 3) & 7u))
                                : static_cast<uint8_t>(12u - pad.prefix_len);
        const uint64_t pw = (r0 >> 6) ^ (r1 << 58);
        const uint64_t sw = r1 ^ (r0 << 13);
        std::memcpy(pad.prefix, &pw, 8);
        std::memcpy(pad.suffix, &sw, 8);
        if (pad.suffix_len > 8) {
            const uint32_t tail4 = static_cast<uint32_t>(r0 >> 32);
            std::memcpy(pad.suffix + 8, &tail4, 4);
        }
        return;
    }
    pad.prefix_len = 0;
    pad.suffix_len = 0;
    if (is_session) {
        pad.suffix_len = fill_random_padding(pad.suffix, std::min<size_t>(room, 16));
        return;
    }
    pad.prefix_len = fill_random_padding(pad.prefix, std::min<size_t>(room, 8));
    const size_t rem = (room > pad.prefix_len) ? (room - pad.prefix_len) : 0;
    pad.suffix_len = fill_random_padding(pad.suffix, std::min<size_t>(rem, 8));
}

inline size_t max_fragment_payload(bool is_tcp, uint16_t mtu,
                                   uint8_t low_mode = 0) noexcept {
    if (is_tcp) {
        return (low_mode == 1) ? m::LOW_ENTROPY_FRAGMENT_MAX
                               : m::DATA_FRAGMENT_MAX;
    }
    constexpr size_t kUdpReserve =
        48 + m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + m::TAG_LEN + 32;
    const size_t wire_max =
        (mtu > kUdpReserve + 64) ? (static_cast<size_t>(mtu) - kUdpReserve) : 1024;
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

// ----------------- Per-User Lock-Free 3-Window Key Triplet ------------------

struct WindowKeyEntry {
    uint64_t window_sec{0};
    uint8_t key[m::KEY_LEN]{};
    m::Aead aead;

    WindowKeyEntry(uint64_t w, const uint8_t k[m::KEY_LEN]) noexcept
        : window_sec(w), aead(k) {
        std::memcpy(key, k, m::KEY_LEN);
    }

    bool key_equals(const uint8_t other[m::KEY_LEN]) const noexcept {
        return std::memcmp(key, other, m::KEY_LEN) == 0;
    }
};

struct WindowTriplet {
    uint64_t center_sec{0};
    // Ordered for fastest hit on synced clocks: [t, t - 120, t + 120].
    std::shared_ptr<const WindowKeyEntry> entries[3];
};

inline bool window_in_current_triplet(uint64_t window_sec,
                                      uint64_t center_sec) noexcept {
    return window_sec == center_sec || window_sec + 120ULL == center_sec ||
           center_sec + 120ULL == window_sec;
}

class UserWindowKeyCache {
public:
    static uint64_t next_cache_id() noexcept {
        static std::atomic<uint64_t> g_id{1};
        return g_id.fetch_add(1, std::memory_order_relaxed);
    }

    explicit UserWindowKeyCache(const uint8_t hashed_password[m::KEY_LEN]) noexcept
        : pbkdf2_(hashed_password) {}

    std::shared_ptr<const WindowKeyEntry> get_or_derive(uint64_t window_sec) {
        struct TlsKeySlot {
            uint64_t cache_id{0};
            uint64_t window_sec{0};
            std::shared_ptr<const WindowKeyEntry> entry;
        };
        thread_local TlsKeySlot tls;
        if (tls.cache_id == cache_id_ && tls.window_sec == window_sec &&
            tls.entry) [[likely]] {
            return tls.entry;
        }
        {
            std::shared_lock<std::shared_mutex> rlock(mu_);
            for (const auto& e : slots_) {
                if (e && e->window_sec == window_sec) {
                    tls = TlsKeySlot{cache_id_, window_sec, e};
                    return e;
                }
            }
        }
        std::unique_lock<std::shared_mutex> wlock(mu_);
        auto res = get_or_derive_locked(window_sec);
        tls = TlsKeySlot{cache_id_, window_sec, res};
        return res;
    }

    WindowTriplet get_triplet(uint64_t center_sec) {
        {
            std::shared_lock<std::shared_mutex> rlock(mu_);
            if (triplet_.center_sec == center_sec && triplet_.entries[0]) {
                return triplet_;
            }
        }
        std::unique_lock<std::shared_mutex> wlock(mu_);
        if (triplet_.center_sec == center_sec && triplet_.entries[0]) {
            return triplet_;
        }
        constexpr uint64_t kInterval = 120;
        WindowTriplet built;
        built.center_sec = center_sec;
        built.entries[0] = get_or_derive_locked(center_sec);
        built.entries[1] = get_or_derive_locked(center_sec - kInterval);
        built.entries[2] = get_or_derive_locked(center_sec + kInterval);
        triplet_ = built;
        return built;
    }

private:
    std::shared_ptr<const WindowKeyEntry> get_or_derive_locked(uint64_t window_sec) {
        for (const auto& e : slots_) {
            if (e && e->window_sec == window_sec) return e;
        }
        uint8_t derived[m::KEY_LEN];
        pbkdf2_.derive_window_key(window_sec, derived);
        auto created = std::make_shared<WindowKeyEntry>(window_sec, derived);
        slots_[next_slot_ & (slots_.size() - 1)] = created;
        ++next_slot_;
        return created;
    }

    const uint64_t cache_id_{next_cache_id()};
    m::PreKeyedPbkdf2 pbkdf2_;
    mutable std::shared_mutex mu_;
    std::array<std::shared_ptr<const WindowKeyEntry>, 8> slots_{};
    size_t next_slot_{0};
    WindowTriplet triplet_{};
};

// ----------------- Compact 24-Byte PeerKey & O(1) Hasher --------------------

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

    static PeerKey from_sockaddr(const sockaddr* sa) noexcept {
        PeerKey k;
        if (sa->sa_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
            k.family = AF_INET;
            std::memcpy(k.addr.data(), &sin->sin_addr, 4);
            k.port = ntohs(sin->sin_port);
        } else if (sa->sa_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
            k.family = AF_INET6;
            std::memcpy(k.addr.data(), &sin6->sin6_addr, 16);
            k.port = ntohs(sin6->sin6_port);
            k.scope_id = sin6->sin6_scope_id;
        }
        return k;
    }

    void to_sockaddr(sockaddr_storage& ss, socklen_t& len) const noexcept {
        std::memset(&ss, 0, sizeof(ss));
        if (family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            std::memcpy(&sin->sin_addr, addr.data(), 4);
            sin->sin_port = htons(port);
            len = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            std::memcpy(&sin6->sin6_addr, addr.data(), 16);
            sin6->sin6_port = htons(port);
            sin6->sin6_scope_id = scope_id;
            len = sizeof(sockaddr_in6);
        }
    }
};

struct PeerKeyHasher {
    size_t operator()(const PeerKey& k) const noexcept {
        return static_cast<size_t>(k.endpoint_hash());
    }
};

// ----------------- Unified Wire Metadata & Inner SOCKS5 Helpers -------------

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
    // Fast path: standard Data & ACK frames (99.99% of steady-state segments).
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
                                              size_t len) noexcept {
    if (len != m::METADATA_LEN) return std::nullopt;
    UnifiedMeta u;
    if (!parse_unified_meta_into(plain, minutes_now(), u)) return std::nullopt;
    return u;
}

// Encodes binary SOCKS5 [ATYP, ADDR..., PORT_BE16] into `out` (returns length or 0).
size_t encode_socks_address_into(const std::string& host, uint16_t port,
                                 uint8_t out[264]) noexcept {
    std::string clean = strip_brackets(host);
    in_addr v4{};
    in6_addr v6{};
    size_t pos = 0;
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        out[pos++] = 0x01;
        std::memcpy(out + pos, &v4, 4);
        pos += 4;
    } else if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        out[pos++] = 0x04;
        std::memcpy(out + pos, &v6, 16);
        pos += 16;
    } else {
        if (clean.empty() || clean.size() > 255) return 0;
        out[pos++] = 0x03;
        out[pos++] = static_cast<uint8_t>(clean.size());
        std::memcpy(out + pos, clean.data(), clean.size());
        pos += clean.size();
    }
    out[pos++] = static_cast<uint8_t>(port >> 8);
    out[pos++] = static_cast<uint8_t>(port & 0xFF);
    return pos;
}

std::optional<std::vector<uint8_t>> build_inner_socks_request(uint8_t cmd,
                                                              const std::string& host,
                                                              uint16_t port) {
    if (cmd == 0x01 && (host.empty() || port == 0)) return std::nullopt;
    uint8_t addr_buf[264];
    const size_t addr_len = encode_socks_address_into(host, port, addr_buf);
    if (addr_len == 0) return std::nullopt;
    std::vector<uint8_t> req(3 + addr_len);
    req[0] = 0x05;
    req[1] = cmd;
    req[2] = 0x00;
    std::memcpy(req.data() + 3, addr_buf, addr_len);
    return req;
}

inline constexpr std::array<uint8_t, 10> make_inner_socks_reply(uint8_t rep = 0x00) noexcept {
    return {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
}

int socks_header_length(const m::ContiguousByteRing& buf) noexcept {
    if (buf.size() < 4) return 0;
    switch (buf.peek_at(3)) {
        case 0x01:
            return (buf.size() < 10) ? 0 : 10;
        case 0x04:
            return (buf.size() < 22) ? 0 : 22;
        case 0x03: {
            if (buf.size() < 5) return 0;
            const size_t need = 7 + static_cast<size_t>(buf.peek_at(4));
            return (buf.size() < need) ? 0 : static_cast<int>(need);
        }
        default:
            return -1;
    }
}

bool parse_socks_address_at(const uint8_t* data, size_t len, size_t at,
                            std::string& host, uint16_t& port, size_t& next_at) {
    if (at >= len) return false;
    switch (data[at]) {
        case 0x01: {
            if (len < at + 7) return false;
            char text[INET_ADDRSTRLEN]{};
            if (!::inet_ntop(AF_INET, data + at + 1, text, sizeof(text))) return false;
            host = text;
            at += 5;
            break;
        }
        case 0x03: {
            if (len < at + 2) return false;
            const size_t n = data[at + 1];
            if (n == 0 || len < at + 2 + n + 2) return false;
            host.assign(reinterpret_cast<const char*>(data + at + 2), n);
            at += 2 + n;
            break;
        }
        case 0x04: {
            if (len < at + 19) return false;
            char text[INET6_ADDRSTRLEN]{};
            if (!::inet_ntop(AF_INET6, data + at + 1, text, sizeof(text))) return false;
            host = text;
            at += 17;
            break;
        }
        default:
            return false;
    }
    port = static_cast<uint16_t>((uint16_t(data[at]) << 8) | data[at + 1]);
    next_at = at + 2;
    return true;
}

// Precomputed SOCKS5 UDP frame prefix (`[0x00, 0x00, 0x00, ATYP, ADDR, PORT]`)
// eliminating per-datagram `inet_pton` and heap allocations on UDP relay writes.
class PrecomputedUdpFrameTemplate {
public:
    bool init(const std::string& host, uint16_t port) noexcept {
        if (host.empty() || port == 0) return false;
        socks_prefix_[0] = 0x00;
        socks_prefix_[1] = 0x00;
        socks_prefix_[2] = 0x00;
        const size_t alen = encode_socks_address_into(host, port, socks_prefix_ + 3);
        if (alen == 0) return false;
        prefix_len_ = 3 + alen;
        valid_ = true;
        return true;
    }

    bool init_from_raw_socks_hdr(const uint8_t* raw_socks_hdr, size_t hdr_len) noexcept {
        if (hdr_len < 7 || hdr_len > sizeof(socks_prefix_)) return false;
        std::memcpy(socks_prefix_, raw_socks_hdr, hdr_len);
        prefix_len_ = hdr_len;
        valid_ = true;
        return true;
    }

    bool valid() const noexcept { return valid_; }

    // Formats `0x00 | BE16(socks_len) | socks_prefix_ | payload | 0xFF` into a
    // thread-local staging buffer without heap allocation in steady state.
    bool format_frame(const uint8_t* payload, size_t payload_len,
                      const uint8_t*& out_ptr, size_t& out_len) const {
        if (!valid_) return false;
        const size_t socks_len = prefix_len_ + payload_len;
        if (socks_len > UINT16_MAX) return false;
        const size_t total = 4 + socks_len;
        thread_local m::AlignedRawBuf tls_frame;
        if (tls_frame.capacity() < total) {
            tls_frame.ensure_capacity(std::max<size_t>(total, 2048));
        }
        uint8_t* p = tls_frame.data();
        p[0] = 0x00;
        p[1] = static_cast<uint8_t>(socks_len >> 8);
        p[2] = static_cast<uint8_t>(socks_len & 0xFF);
        std::memcpy(p + 3, socks_prefix_, prefix_len_);
        if (payload_len > 0 && payload != nullptr) {
            std::memcpy(p + 3 + prefix_len_, payload, payload_len);
        }
        p[3 + socks_len] = 0xFF;
        out_ptr = p;
        out_len = total;
        return true;
    }

private:
    uint8_t socks_prefix_[268]{};
    size_t prefix_len_{0};
    bool valid_{false};
};

// Binary zero-allocation UDP target key replacing per-datagram `inet_ntop` +
// string concatenation in `run_server_udp_fanout`.
struct BinaryUdpTargetKey {
    uint8_t atyp{0};
    uint8_t len{0};
    uint16_t port{0};
    uint64_t prehash{0};
    std::array<uint8_t, 256> addr{};

    bool operator==(const BinaryUdpTargetKey& o) const noexcept {
        return prehash == o.prehash && atyp == o.atyp && len == o.len &&
               port == o.port && std::memcmp(addr.data(), o.addr.data(), len) == 0;
    }
};

struct BinaryUdpTargetKeyHasher {
    size_t operator()(const BinaryUdpTargetKey& k) const noexcept {
        return static_cast<size_t>(k.prehash);
    }
};

struct ParsedUdpFrameFast {
    BinaryUdpTargetKey key;
    uint8_t raw_socks_hdr[268]{};
    size_t raw_socks_hdr_len{0};
    std::vector<uint8_t> payload;

    // Lazily materializes Destination string ONLY when spawning a new target flow.
    bool to_destination(Destination& out) const {
        std::string host;
        uint16_t port = 0;
        size_t next_off = 0;
        if (!parse_socks_address_at(raw_socks_hdr, raw_socks_hdr_len, 3, host, port,
                                    next_off)) {
            return false;
        }
        out = Destination{std::move(host), port, Transport::Udp};
        return true;
    }
};

bool parse_socks_udp_packet_fast(const uint8_t* pkt, size_t len,
                                 ParsedUdpFrameFast& out) {
    if (len < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0) return false;
    const uint8_t atyp = pkt[3];
    size_t hdr_end = 0;
    out.key = BinaryUdpTargetKey{};
    out.key.atyp = atyp;

    if (atyp == 0x01) {
        if (len < 10) return false;
        out.key.len = 4;
        std::memcpy(out.key.addr.data(), pkt + 4, 4);
        out.key.port = static_cast<uint16_t>((uint16_t(pkt[8]) << 8) | pkt[9]);
        hdr_end = 10;
    } else if (atyp == 0x04) {
        if (len < 22) return false;
        out.key.len = 16;
        std::memcpy(out.key.addr.data(), pkt + 4, 16);
        out.key.port = static_cast<uint16_t>((uint16_t(pkt[20]) << 8) | pkt[21]);
        hdr_end = 22;
    } else if (atyp == 0x03) {
        const size_t dlen = pkt[4];
        if (dlen == 0 || len < 7 + dlen) return false;
        size_t norm_len = dlen;
        while (norm_len > 0 && pkt[5 + norm_len - 1] == '.') --norm_len;
        if (norm_len == 0) return false;
        out.key.len = static_cast<uint8_t>(norm_len);
        for (size_t i = 0; i < norm_len; ++i) {
            uint8_t c = pkt[5 + i];
            if (c >= 'A' && c <= 'Z') c = static_cast<uint8_t>(c - 'A' + 'a');
            out.key.addr[i] = c;
        }
        out.key.port = static_cast<uint16_t>(
            (uint16_t(pkt[5 + dlen]) << 8) | pkt[6 + dlen]);
        hdr_end = 7 + dlen;
    } else {
        return false;
    }
    if (out.key.port == 0) return false;

    uint64_t h = (uint64_t(out.key.atyp) << 32) | (uint64_t(out.key.port) << 16) |
                 out.key.len;
    size_t off = 0;
    while (off + 8 <= out.key.len) {
        uint64_t w = 0;
        std::memcpy(&w, out.key.addr.data() + off, 8);
        h = m::mix64(h ^ w);
        off += 8;
    }
    for (; off < out.key.len; ++off) {
        h = m::mix64(h ^ out.key.addr[off]);
    }
    out.key.prehash = h;

    out.raw_socks_hdr_len = hdr_end;
    std::memcpy(out.raw_socks_hdr, pkt, hdr_end);
    out.payload.assign(pkt + hdr_end, pkt + len);
    return true;
}

// --------------- Lock-Free SoA UserDirectory & Peer Predictor ---------------

struct StoredUser {
    std::string email;
    std::string username;
    std::vector<uint8_t> hashed_password;
    m::UserHintHasher hint_hasher;
    std::shared_ptr<UserWindowKeyCache> key_cache;
    std::shared_ptr<void> generation;
};

class UserDirectory {
public:
    static constexpr size_t kAffinitySlots = 1024;

    explicit UserDirectory(std::vector<StoredUser> list = {})
        : users_(std::move(list)) {
        hints_.reserve(users_.size());
        for (const auto& u : users_) {
            hints_.push_back(u.hint_hasher);
        }
        for (auto& slot : peer_affinity_) {
            slot.store(0, std::memory_order_relaxed);
        }
    }

    bool empty() const noexcept { return users_.empty(); }
    size_t size() const noexcept { return users_.size(); }

    struct MatchResult {
        const StoredUser* user{nullptr};
        std::shared_ptr<const WindowKeyEntry> key_entry;
        UnifiedMeta meta{};
    };

    std::optional<MatchResult> discover(uint32_t peer_ip_hash32,
                                        const uint8_t nonce[m::NONCE_LEN],
                                        const uint8_t sealed_meta[48]) const {
        if (users_.empty()) return std::nullopt;
        const uint64_t center = m::rounded_time_window(unix_now());
        uint8_t plain[m::METADATA_LEN];

        auto try_user = [&](size_t idx) -> std::optional<MatchResult> {
            if (!hints_[idx].check(nonce)) return std::nullopt;
            const StoredUser& u = users_[idx];
            if (!u.key_cache) return std::nullopt;
            WindowTriplet trip = u.key_cache->get_triplet(center);
            for (const auto& entry : trip.entries) {
                if (!entry) continue;
                if (entry->aead.open_to(nonce, sealed_meta, 48, plain)) {
                    auto meta = parse_unified_meta(plain, m::METADATA_LEN);
                    if (!meta.has_value()) return std::nullopt;
                    return MatchResult{&u, entry, *meta};
                }
            }
            return std::nullopt;
        };

        // 1. O(1) Peer-IP affinity prediction probe.
        size_t predicted_idx = SIZE_MAX;
        if (peer_ip_hash32 != 0) {
            const uint64_t packed =
                peer_affinity_[peer_ip_hash32 & (kAffinitySlots - 1)].load(
                    std::memory_order_relaxed);
            if (static_cast<uint32_t>(packed >> 32) == peer_ip_hash32) {
                const size_t cand = static_cast<uint32_t>(packed);
                if (cand < users_.size()) {
                    predicted_idx = cand;
                    if (auto hit = try_user(cand)) return hit;
                }
            }
        }

        // 2. Contiguous SoA hint scan fallback.
        for (size_t i = 0; i < users_.size(); ++i) {
            if (i == predicted_idx) continue;
            if (auto hit = try_user(i)) {
                if (peer_ip_hash32 != 0) {
                    const uint64_t packed =
                        (static_cast<uint64_t>(peer_ip_hash32) << 32) |
                        static_cast<uint32_t>(i);
                    peer_affinity_[peer_ip_hash32 & (kAffinitySlots - 1)].store(
                        packed, std::memory_order_relaxed);
                }
                return hit;
            }
        }
        return std::nullopt;
    }

private:
    std::vector<m::UserHintHasher> hints_;
    std::vector<StoredUser> users_;
    mutable std::array<std::atomic<uint64_t>, kAffinitySlots> peer_affinity_{};
};

enum class Role : uint8_t { Client, Server };

class MieruLink;

// ----- Cache-Line-Isolated, Lock-Decoupled Full-Duplex MieruSession ---------

class MieruSession : public std::enable_shared_from_this<MieruSession> {
public:
    MieruSession(std::weak_ptr<MieruLink> link, uint64_t timer_token, Role role,
                 bool is_tcp, uint16_t mtu, uint32_t session_id, PeerKey peer,
                 std::string username, m::UserHintHasher user_hint,
                 std::string user_email, std::weak_ptr<void> user_gen,
                 std::shared_ptr<const WindowKeyEntry> key_entry,
                 std::chrono::milliseconds udp_session_idle = kUdpSessionIdleTimeout,
                 MieruTrafficPattern traffic_pattern = {},
                 std::shared_ptr<UserWindowKeyCache> key_cache = nullptr)
        : link_(std::move(link)),
          timer_token_(timer_token),
          role_(role),
          is_tcp_(is_tcp),
          mtu_(mtu),
          session_id_(session_id),
          peer_(peer),
          username_(std::move(username)),
          user_hint_(user_hint),
          user_email_(std::move(user_email)),
          user_gen_(std::move(user_gen)),
          key_entry_(std::move(key_entry)),
          key_cache_(std::move(key_cache)),
          udp_session_idle_ns_(ms_to_ns(udp_session_idle)),
          traffic_pattern_(traffic_pattern),
          last_activity_ns_(steady_now_ns()),
          bbr_(max_fragment_payload(is_tcp, mtu, traffic_pattern.low_entropy_mode)) {}

    bool is_tcp() const noexcept { return is_tcp_; }
    std::shared_ptr<MieruLink> carrier_link() const noexcept { return link_.lock(); }
    uint32_t id() const noexcept { return session_id_; }
    uint64_t timer_token() const noexcept { return timer_token_; }
    int64_t scheduled_deadline_ns() const noexcept {
        return scheduled_deadline_ns_.load(std::memory_order_relaxed);
    }
    void set_scheduled_deadline_ns(int64_t dl) noexcept {
        scheduled_deadline_ns_.store(dl, std::memory_order_relaxed);
    }
    const PeerKey& peer() const noexcept { return peer_; }
    const std::string& username() const noexcept { return username_; }
    const m::UserHintHasher& user_hint() const noexcept { return user_hint_; }
    const std::string& user_email() const noexcept { return user_email_; }
    const uint8_t* key_bytes() const noexcept { return key_entry_->key; }
    const std::shared_ptr<const WindowKeyEntry>& key_entry() const noexcept {
        return key_entry_;
    }
    const std::shared_ptr<UserWindowKeyCache>& key_cache() const noexcept {
        return key_cache_;
    }
    std::shared_ptr<const WindowKeyEntry> current_tx_key_entry(
        uint64_t now_unix_sec) const {
        if (!is_tcp_ && key_cache_) {
            const uint64_t win = m::rounded_time_window(now_unix_sec);
            if (key_entry_ && key_entry_->window_sec == win) {
                return key_entry_;
            }
            return key_cache_->get_or_derive(win);
        }
        return key_entry_;
    }
    const m::Aead& aead() const noexcept { return key_entry_->aead; }
    bool key_equals(const uint8_t other[m::KEY_LEN]) const noexcept {
        return key_entry_->key_equals(other);
    }
    bool accepts_packet_key(const WindowKeyEntry& pkt_ke,
                            const UserWindowKeyCache* pkt_cache,
                            uint64_t now_center_win) const noexcept {
        if (!is_user_current()) return false;
        if (is_tcp_) {
            return key_entry_ && key_entry_->key_equals(pkt_ke.key);
        }
        if (!window_in_current_triplet(pkt_ke.window_sec, now_center_win)) {
            return false;
        }
        if (key_cache_ && pkt_cache != nullptr) {
            return key_cache_.get() == pkt_cache;
        }
        return key_entry_ && key_entry_->key_equals(pkt_ke.key);
    }
    bool is_user_current() const noexcept {
        return role_ == Role::Client || !user_gen_.expired();
    }
    bool is_closed() const noexcept {
        return closed_.load(std::memory_order_acquire);
    }
    bool is_aborted() const noexcept {
        return aborted_.load(std::memory_order_acquire);
    }
    bool is_both_directions_closed() const noexcept {
        return remote_eof_.load(std::memory_order_acquire) &&
               write_closed_.load(std::memory_order_acquire);
    }
    bool has_adopted_target() const noexcept {
        return has_adopted_target_.load(std::memory_order_acquire);
    }
    bool might_block_on_tcp_rx_backpressure() const noexcept {
        return atomic_adv_win_.load(std::memory_order_relaxed) == 0;
    }

    bool send_open(uint8_t proto, const uint8_t* payload, size_t payload_len);
    bool send_ack();
    bool write_app(const uint8_t* data, size_t len,
                   const std::atomic<bool>* cancel_flag = nullptr);
    void notify_tx_waiters() noexcept {
        {
            std::lock_guard<std::mutex> lock(tx_mu_);
        }
        tx_cv_.notify_all();
    }
    size_t query_downlink_budget_bytes(int64_t& retry_after_ns, bool& fatal_out);
    bool write_app_nonblocking(const uint8_t* data, size_t len);
    bool claim_tcp_downlink_batch(uint32_t count, int64_t now_ns,
                                  uint8_t& out_proto, uint32_t& out_base_seq,
                                  uint32_t& out_unack,
                                  uint16_t& out_win) noexcept {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (is_closed() || aborted_.load(std::memory_order_acquire) ||
            write_closed_.load(std::memory_order_acquire)) {
            return false;
        }
        out_proto =
            (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;
        out_base_seq = claim_send_seq_tx_locked(count);
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        out_unack = atomic_next_recv_.load(std::memory_order_acquire);
        out_win = atomic_adv_win_.load(std::memory_order_relaxed);
        return true;
    }
    void close_write_local();
    void abort_session();
    void close_session(bool send_request, bool discard_unread = true);
    void finalize_close_session(bool discard_unread = true);
    void mark_link_dead();

    bool bind_adopted_target(int fd, const TrafficCounters& counters,
                             const AdoptedTargetCallbacks& cb,
                             std::shared_ptr<std::atomic<int64_t>> activity_ns,
                             const uint8_t* initial_uplink,
                             size_t initial_uplink_len,
                             bool& out_need_write_poll,
                             bool& out_fatal_err) {
        out_need_write_poll = false;
        out_fatal_err = false;
        bool send_win_update = false;
        {
            std::lock_guard<std::mutex> lock(rx_mu_);
            if (is_closed() || aborted_.load(std::memory_order_acquire) ||
                adopted_fd_ >= 0) {
                return false;
            }
            adopted_fd_ = fd;
            adopted_counters_ = counters;
            adopted_cb_ = cb;
            adopted_activity_ns_ = std::move(activity_ns);
            adopted_uplink_waiting_write_ = false;
            adopted_uplink_fin_sent_ = false;
            adopted_uplink_error_ = false;
            has_adopted_target_.store(true, std::memory_order_release);
            if (initial_uplink != nullptr && initial_uplink_len > 0) {
                pipe_.push_front(initial_uplink, initial_uplink_len);
            }
            drain_adopted_uplink_rx_locked(/*from_writable_event=*/true,
                                           send_win_update, out_need_write_poll,
                                           out_fatal_err,
                                           /*notify_shard_on_eagain=*/false);
        }
        if (send_win_update) (void)send_ack();
        return true;
    }

    void flush_adopted_uplink(bool from_writable_event,
                              bool* out_need_write_poll = nullptr,
                              bool* out_fatal_err = nullptr) noexcept {
        bool send_win_update = false;
        bool need_write = false;
        bool fatal_err = false;
        AdoptedTargetCallbacks close_cb{};
        {
            std::lock_guard<std::mutex> lock(rx_mu_);
            drain_adopted_uplink_rx_locked(from_writable_event, send_win_update,
                                           need_write, fatal_err,
                                           /*notify_shard_on_eagain=*/!from_writable_event);
            if (fatal_err) {
                close_cb = adopted_cb_;
            }
        }
        if (out_need_write_poll) *out_need_write_poll = need_write;
        if (out_fatal_err) *out_fatal_err = fatal_err;
        if (send_win_update) (void)send_ack();
        if (fatal_err && !from_writable_event) {
            if (close_cb.on_session_closed) {
                close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
            }
        }
    }

    bool is_adopted_waiting_write() noexcept {
        std::lock_guard<std::mutex> lock(rx_mu_);
        return adopted_fd_ >= 0 && adopted_uplink_waiting_write_;
    }

    bool has_adopted_uplink_error() noexcept {
        std::lock_guard<std::mutex> lock(rx_mu_);
        return adopted_uplink_error_;
    }

    void credit_adopted_downlink(size_t bytes) noexcept {
        credit_traffic_downlink(adopted_counters_, bytes);
    }

#if KERLICO_HAS_LINUX_IO_URING
    std::mutex& rx_mutex_for_batch() noexcept { return rx_mu_; }

    int prepare_adopted_uplink_uring_rx_locked(struct iovec out_iov[2],
                                               uint32_t& out_iovcnt) noexcept {
        out_iovcnt = 0;
        if (adopted_fd_ < 0 || adopted_uplink_error_ ||
            adopted_uplink_waiting_write_ || pipe_.empty()) {
            return -1;
        }
        const uint8_t* p0 = nullptr;
        const uint8_t* p1 = nullptr;
        size_t n0 = 0;
        size_t n1 = 0;
        const size_t nspans = pipe_.peek_read_spans(p0, n0, p1, n1);
        if (nspans == 0 || n0 == 0) return -1;
        out_iov[0].iov_base = const_cast<uint8_t*>(p0);
        out_iov[0].iov_len = n0;
        out_iovcnt = 1;
        if (nspans == 2 && n1 > 0) {
            out_iov[1].iov_base = const_cast<uint8_t*>(p1);
            out_iov[1].iov_len = n1;
            out_iovcnt = 2;
        }
        return adopted_fd_;
    }

    void commit_adopted_uplink_uring_rx_locked(
        int32_t cqe_res, bool& out_send_win_update,
        AdoptedTargetCallbacks& out_close_cb) noexcept {
        out_send_win_update = false;
        out_close_cb = {};
        if (adopted_fd_ < 0 || adopted_uplink_error_) return;

        if (cqe_res > 0) {
            const size_t sent = static_cast<size_t>(cqe_res);
            pipe_.consume(sent);
            note_rx_consumed_locked(sent);
            credit_traffic_uplink(adopted_counters_, sent);
            const int64_t now_ns = steady_now_ns();
            last_activity_ns_.store(now_ns, std::memory_order_relaxed);
            if (adopted_activity_ns_) {
                adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
            }
            refresh_advertised_window_locked();
            if (is_tcp_) {
                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            } else if (zero_window_advertised_ &&
                       pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                zero_window_advertised_ = false;
                out_send_win_update = true;
            }
            if (!pipe_.empty()) {
                bool nw = false;
                bool ferr = false;
                drain_adopted_uplink_rx_locked(false, out_send_win_update, nw,
                                               ferr, true);
                if (ferr) out_close_cb = adopted_cb_;
                return;
            }
            if (remote_eof_.load(std::memory_order_acquire) &&
                !adopted_uplink_fin_sent_) {
                if (aborted_.load(std::memory_order_acquire)) {
                    adopted_uplink_error_ = true;
                    out_close_cb = adopted_cb_;
                } else {
                    adopted_uplink_fin_sent_ = true;
                    (void)::shutdown(adopted_fd_, SHUT_WR);
                }
            }
            return;
        }

        if (cqe_res == -EINTR) {
            bool nw = false;
            bool ferr = false;
            drain_adopted_uplink_rx_locked(false, out_send_win_update, nw, ferr,
                                           true);
            if (ferr) out_close_cb = adopted_cb_;
            return;
        }
        if (cqe_res == -EAGAIN || cqe_res == -EWOULDBLOCK) {
            adopted_uplink_waiting_write_ = true;
            if (adopted_cb_.on_need_writable) {
                adopted_cb_.on_need_writable(adopted_cb_.shard,
                                             adopted_cb_.entry_id);
            }
            return;
        }
        adopted_uplink_error_ = true;
        pipe_.clear_and_release();
        out_close_cb = adopted_cb_;
    }

    // Zero-copy TCP-direct `tcp_direct_iov_` io_uring batch writev preparation.
    int prepare_tcp_direct_uplink_uring_rx_locked(
        const struct iovec*& out_iov, uint32_t& out_iovcnt) noexcept {
        out_iov = nullptr;
        out_iovcnt = 0;
        if (adopted_fd_ < 0 || adopted_uplink_error_ ||
            adopted_uplink_waiting_write_ || !pipe_.empty() ||
            tcp_direct_iov_cnt_ == 0) {
            return -1;
        }
        out_iov = tcp_direct_iov_;
        out_iovcnt = static_cast<uint32_t>(tcp_direct_iov_cnt_);
        return adopted_fd_;
    }

    void commit_tcp_direct_uplink_uring_rx_locked(
        int32_t cqe_res, AdoptedTargetCallbacks& out_close_cb) noexcept {
        out_close_cb = {};
        if (adopted_fd_ < 0 || adopted_uplink_error_) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            return;
        }
        if (cqe_res > 0) {
            size_t rem = static_cast<size_t>(cqe_res);
            note_rx_consumed_locked(rem);
            credit_traffic_uplink(adopted_counters_, rem);
            const int64_t now_ns = steady_now_ns();
            last_activity_ns_.store(now_ns, std::memory_order_relaxed);
            if (adopted_activity_ns_) {
                adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
            }
            size_t idx = 0;
            while (idx < tcp_direct_iov_cnt_ &&
                   rem >= tcp_direct_iov_[idx].iov_len) {
                rem -= tcp_direct_iov_[idx].iov_len;
                ++idx;
            }
            if (rem > 0 && idx < tcp_direct_iov_cnt_) {
                tcp_direct_iov_[idx].iov_base =
                    static_cast<uint8_t*>(tcp_direct_iov_[idx].iov_base) + rem;
                tcp_direct_iov_[idx].iov_len -= rem;
            }
            if (idx < tcp_direct_iov_cnt_) {
                // Partial write: spill unwritten tail into `pipe_` & arm POLLOUT.
                for (size_t k = idx; k < tcp_direct_iov_cnt_; ++k) {
                    if (tcp_direct_iov_[k].iov_len > 0) {
                        pipe_.push_back(
                            static_cast<const uint8_t*>(tcp_direct_iov_[k].iov_base),
                            tcp_direct_iov_[k].iov_len);
                    }
                }
                adopted_uplink_waiting_write_ = true;
                if (adopted_cb_.on_need_writable) {
                    adopted_cb_.on_need_writable(adopted_cb_.shard,
                                                 adopted_cb_.entry_id);
                }
            }
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            refresh_advertised_window_locked();
            if (pipe_.empty() && remote_eof_.load(std::memory_order_acquire) &&
                !adopted_uplink_fin_sent_) {
                if (aborted_.load(std::memory_order_acquire)) {
                    adopted_uplink_error_ = true;
                    out_close_cb = adopted_cb_;
                } else {
                    adopted_uplink_fin_sent_ = true;
                    (void)::shutdown(adopted_fd_, SHUT_WR);
                }
            }
            return;
        }
        if (cqe_res == -EAGAIN || cqe_res == -EWOULDBLOCK) {
            for (size_t k = 0; k < tcp_direct_iov_cnt_; ++k) {
                if (tcp_direct_iov_[k].iov_len > 0) {
                    pipe_.push_back(
                        static_cast<const uint8_t*>(tcp_direct_iov_[k].iov_base),
                        tcp_direct_iov_[k].iov_len);
                }
            }
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            adopted_uplink_waiting_write_ = true;
            if (adopted_cb_.on_need_writable) {
                adopted_cb_.on_need_writable(adopted_cb_.shard,
                                             adopted_cb_.entry_id);
            }
            return;
        }
        if (cqe_res == -EINTR) {
            bool dummy_win = false;
            bool nw = false;
            bool ferr = false;
            drain_adopted_uplink_rx_locked(false, dummy_win, nw, ferr, true);
            if (ferr) out_close_cb = adopted_cb_;
            return;
        }
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        adopted_uplink_error_ = true;
        pipe_.clear_and_release();
        out_close_cb = adopted_cb_;
    }
#endif

    int detach_adopted_fd() noexcept {
        std::lock_guard<std::mutex> lock(rx_mu_);
        const int fd = adopted_fd_;
        adopted_fd_ = -1;
        adopted_uplink_waiting_write_ = false;
        adopted_cb_ = {};
        adopted_activity_ns_.reset();
        has_adopted_target_.store(false, std::memory_order_release);
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        pipe_.clear_and_release();
        return fd;
    }

    bool should_defer_adopted_udp_uplink(bool is_streaming_burst) noexcept {
        if (!is_streaming_burst) return false;
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (adopted_fd_ < 0 || adopted_uplink_error_ ||
            adopted_uplink_waiting_write_ ||
            remote_eof_.load(std::memory_order_acquire) ||
            aborted_.load(std::memory_order_acquire) || is_closed()) {
            return false;
        }
        const size_t pending = pipe_.size();
        return pending > 0 && pending < kUdpUplinkCoalesceBytes;
    }

    // `in_udp_batch`: when true, defers immediate per-packet ACKs to the end of
    // the UDP receive batch (`flush_batch_ack`) or 1.5ms reactor-local delack list.
    // `plain_in_wire_buf`: when true on TCP carrier, `payload` points into the
    // link's `BufferedTcpInput` slab (guaranteed immutable until `flush_rx_batch_notify()`).
    void on_segment(const UnifiedMeta& meta, const uint8_t* payload,
                    size_t payload_len, bool in_udp_batch = false,
                    int64_t now_ns = 0, bool plain_in_wire_buf = false);
    // Returns true if this session now holds an armed reactor-local delayed ACK.
    // When `out_ready_uplink != nullptr`, immediate adopted-target uplink flushes
    // are reported via `*out_ready_uplink = true` instead of issuing an inline
    // `::writev` so the caller can batch them into `io_uring`.
    bool flush_batch_ack(int64_t now_ns, bool& out_deferred_uplink,
                         bool* out_ready_uplink = nullptr);
    int64_t delayed_ack_deadline_ns() const noexcept {
        return delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    }
    bool has_unacked_rx() const noexcept {
        return unacked_rx_pkts_.load(std::memory_order_relaxed) > 0;
    }
    bool has_adopted_target_fast() const noexcept {
        return has_adopted_target_.load(std::memory_order_acquire);
    }
    void clear_rx_batch_notify_flag() noexcept {
        rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
    }
    void flush_rx_batch_notify() noexcept {
        if (rx_pending_batch_notify_.exchange(false, std::memory_order_relaxed)) {
            if (has_adopted_target_.load(std::memory_order_acquire)) {
                flush_adopted_uplink(false);
            } else {
                rx_cv_.notify_all();
            }
        }
    }
    void on_timer_fired(int64_t now_ns);
    std::optional<int64_t> compute_next_deadline_ns(int64_t now_ns);

    // Intrusive batch-dirty / reactor-local delack & uplink-coalesce flags
    // (accessed solely on the owning reader/reactor thread).
    bool batch_dirty_flag{false};
    bool in_reactor_delack_list{false};
    bool in_reactor_uplink_coalesce{false};
    bool tcp_batch_dirty_flag{false};
    int64_t uplink_coalesce_deadline_ns{0};
    int64_t prev_udp_data_batch_ns{0};

    bool wait_open_response(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(rx_mu_);
        const bool ok = rx_cv_.wait_for(lock, timeout, [&] {
            return open_resp_received_.load(std::memory_order_acquire) ||
                   remote_eof_.load(std::memory_order_acquire) ||
                   aborted_.load(std::memory_order_acquire);
        });
        return ok && open_resp_received_.load(std::memory_order_acquire) &&
               open_status_.load(std::memory_order_relaxed) == 0 &&
               !aborted_.load(std::memory_order_acquire);
    }

    size_t read_app(uint8_t* buf, size_t cap,
                    std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt) {
        if (cap == 0) return 0;
        bool send_win_update = false;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            if (!pipe_.empty()) {
                copied = pipe_.pop_front(buf, cap);
            } else if (!remote_eof_.load(std::memory_order_acquire) &&
                       !aborted_.load(std::memory_order_acquire) &&
                       !has_parked_reader_) {
                // Direct-to-reader zero-copy handoff: producers copy in-order
                // decrypted bytes straight into `buf`, bypassing `pipe_` completely!
                parked_read_buf_ = buf;
                parked_read_cap_ = cap;
                parked_read_filled_ = 0;
                has_parked_reader_ = true;
                struct UnparkGuard {
                    MieruSession* self;
                    ~UnparkGuard() {
                        self->has_parked_reader_ = false;
                        self->parked_read_buf_ = nullptr;
                        self->parked_read_cap_ = 0;
                    }
                } unpark{this};

                auto pred = [&] {
                    return parked_read_filled_ > 0 || !pipe_.empty() ||
                           remote_eof_.load(std::memory_order_acquire) ||
                           aborted_.load(std::memory_order_acquire);
                };
                bool woke = true;
                if (idle_timeout.has_value()) {
                    woke = rx_cv_.wait_for(lock, *idle_timeout, pred);
                } else {
                    rx_cv_.wait(lock, pred);
                }
                copied = parked_read_filled_;
                parked_read_filled_ = 0;
                if (!woke && copied == 0 && pipe_.empty()) {
                    return 0;
                }
                if (copied < cap && !pipe_.empty()) {
                    copied += pipe_.pop_front(buf + copied, cap - copied);
                }
            } else if (!has_parked_reader_) {
                // Already at EOF or aborted with empty pipe.
            } else {
                auto pred = [&] {
                    return !pipe_.empty() ||
                           remote_eof_.load(std::memory_order_acquire) ||
                           aborted_.load(std::memory_order_acquire);
                };
                if (idle_timeout.has_value()) {
                    if (!rx_cv_.wait_for(lock, *idle_timeout, pred)) return 0;
                } else {
                    rx_cv_.wait(lock, pred);
                }
                if (!pipe_.empty()) {
                    copied = pipe_.pop_front(buf, cap);
                }
            }

            if (copied > 0) {
                note_rx_consumed_locked(copied);
                refresh_advertised_window_locked();
                if (is_tcp_) {
                    if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                } else if (zero_window_advertised_ &&
                           pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                    zero_window_advertised_ = false;
                    send_win_update = true;
                }
            } else {
                if (aborted_.load(std::memory_order_acquire)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                return 0;
            }
        }
        if (send_win_update) send_ack();
        return copied;
    }

    int64_t read_app_sniff(uint8_t* buf, size_t cap, int timeout_ms) {
        if (cap == 0) return 0;
        bool send_win_update = false;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            auto ready = [&] {
                return !pipe_.empty() ||
                       remote_eof_.load(std::memory_order_acquire) ||
                       aborted_.load(std::memory_order_acquire);
            };
            if (!ready()) {
                if (timeout_ms <= 0) return -1;
                if (!rx_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                    return -1;
                }
            }
            if (!pipe_.empty()) {
                copied = pipe_.pop_front(buf, cap);
                note_rx_consumed_locked(copied);
                refresh_advertised_window_locked();
                if (is_tcp_) {
                    if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                } else if (zero_window_advertised_ &&
                           pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                    zero_window_advertised_ = false;
                    send_win_update = true;
                }
            } else {
                if (aborted_.load(std::memory_order_acquire)) {
                    throw OpenError(OpenError::Kind::Transport);
                }
                return 0;
            }
        }
        if (send_win_update) send_ack();
        return static_cast<int64_t>(copied);
    }

    std::optional<std::pair<uint8_t, Destination>> read_inner_socks_request(
        std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::unique_lock<std::mutex> lock(rx_mu_);
        for (;;) {
            const int hlen = socks_header_length(pipe_);
            if (hlen < 0) return std::nullopt;
            if (hlen > 0) {
                uint8_t hdr[264];
                pipe_.pop_front(hdr, static_cast<size_t>(hlen));
                note_rx_consumed_locked(static_cast<size_t>(hlen));
                refresh_advertised_window_locked();
                if (is_tcp_) rx_space_cv_.notify_all();
                if (hdr[0] != 0x05 || (hdr[1] != 0x01 && hdr[1] != 0x03) ||
                    hdr[2] != 0x00) {
                    return std::nullopt;
                }
                std::string host;
                uint16_t port = 0;
                size_t next_off = 0;
                if (!parse_socks_address_at(hdr, static_cast<size_t>(hlen), 3, host,
                                            port, next_off)) {
                    return std::nullopt;
                }
                if (hdr[1] == 0x01 && (host.empty() || port == 0)) {
                    return std::nullopt;
                }
                const Transport tr =
                    (hdr[1] == 0x03) ? Transport::Udp : Transport::Tcp;
                return std::make_pair(hdr[1], Destination{std::move(host), port, tr});
            }
            if (remote_eof_.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                return std::nullopt;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return std::nullopt;
            rx_cv_.wait_until(lock, deadline);
        }
    }

    bool read_inner_socks_reply(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::unique_lock<std::mutex> lock(rx_mu_);
        for (;;) {
            const int hlen = socks_header_length(pipe_);
            if (hlen < 0) return false;
            if (hlen > 0) {
                uint8_t hdr[264];
                pipe_.pop_front(hdr, static_cast<size_t>(hlen));
                note_rx_consumed_locked(static_cast<size_t>(hlen));
                refresh_advertised_window_locked();
                if (is_tcp_) rx_space_cv_.notify_all();
                return hdr[0] == 0x05 && hdr[1] == 0x00 && hdr[2] == 0x00;
            }
            if (remote_eof_.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                return false;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            rx_cv_.wait_until(lock, deadline);
        }
    }

    // Zero-heap-allocation direct UDP payload reader for client landing streams.
    // Returns: 1 on datagram read (`out_len` set), 0 on clean EOF/idle, -1 on oversize/corrupt.
    int read_udp_payload_direct(
        uint8_t* out_buf, size_t out_cap, size_t& out_len,
        std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt) {
        out_len = 0;
        bool send_win_update = false;
        int status = 0;
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            for (;;) {
                if (!pipe_.empty()) {
                    if (pipe_.peek_at(0) != 0x00) {
                        aborted_.store(true, std::memory_order_release);
                        return -1;
                    }
                    if (pipe_.size() >= 3) {
                        const size_t pkt_len =
                            (static_cast<size_t>(pipe_.peek_at(1)) << 8) |
                            pipe_.peek_at(2);
                        const size_t total = 4 + pkt_len;
                        if (pipe_.size() >= total) {
                            if (pipe_.peek_at(total - 1) != 0xFF) {
                                aborted_.store(true, std::memory_order_release);
                                return -1;
                            }
                            thread_local m::AlignedRawBuf scratch_pkt;
                            if (scratch_pkt.capacity() < pkt_len) {
                                scratch_pkt.ensure_capacity(
                                    std::max<size_t>(pkt_len, 2048));
                            }
                            pipe_.consume(3);
                            if (pkt_len > 0) {
                                pipe_.pop_front(scratch_pkt.data(), pkt_len);
                            }
                            pipe_.consume(1);
                            note_rx_consumed_locked(total);
                            refresh_advertised_window_locked();
                            if (is_tcp_) {
                                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                            } else if (zero_window_advertised_ &&
                                       pipe_.size() + held_.held_bytes() <
                                           kMaxPipeBytes / 2) {
                                zero_window_advertised_ = false;
                                send_win_update = true;
                            }
                            const uint8_t* pkt = scratch_pkt.data();
                            if (pkt_len < 10 || pkt[0] != 0 || pkt[1] != 0 ||
                                pkt[2] != 0) {
                                return -1;
                            }
                            size_t hdr_end = 0;
                            if (pkt[3] == 0x01) {
                                hdr_end = 10;
                            } else if (pkt[3] == 0x04) {
                                if (pkt_len < 22) return -1;
                                hdr_end = 22;
                            } else if (pkt[3] == 0x03) {
                                const size_t dlen = pkt[4];
                                if (dlen == 0 || pkt_len < 7 + dlen) return -1;
                                hdr_end = 7 + dlen;
                            } else {
                                return -1;
                            }
                            const uint16_t dport = static_cast<uint16_t>(
                                (uint16_t(pkt[hdr_end - 2]) << 8) | pkt[hdr_end - 1]);
                            if (dport == 0) return -1;
                            const size_t body_len = pkt_len - hdr_end;
                            if (body_len > out_cap) return -1;
                            if (body_len > 0) {
                                std::memcpy(out_buf, pkt + hdr_end, body_len);
                            }
                            out_len = body_len;
                            status = 1;
                            break;
                        }
                    }
                }
                if (remote_eof_.load(std::memory_order_acquire) ||
                    aborted_.load(std::memory_order_acquire)) {
                    return 0;
                }
                if (idle_timeout.has_value()) {
                    const int64_t deadline_ns =
                        last_activity_ns_.load(std::memory_order_relaxed) +
                        ms_to_ns(*idle_timeout);
                    const int64_t now_ns = steady_now_ns();
                    if (now_ns >= deadline_ns) return 0;
                    rx_cv_.wait_for(lock, std::chrono::nanoseconds(deadline_ns - now_ns));
                } else {
                    rx_cv_.wait(lock);
                }
            }
        }
        if (send_win_update) send_ack();
        return status;
    }

    bool read_udp_frame_fast(
        ParsedUdpFrameFast& out,
        std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt) {
        bool send_win_update = false;
        bool ok = false;
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            for (;;) {
                if (!pipe_.empty()) {
                    if (pipe_.peek_at(0) != 0x00) {
                        aborted_.store(true, std::memory_order_release);
                        return false;
                    }
                    if (pipe_.size() >= 3) {
                        const size_t pkt_len =
                            (static_cast<size_t>(pipe_.peek_at(1)) << 8) |
                            pipe_.peek_at(2);
                        const size_t total = 4 + pkt_len;
                        if (pipe_.size() >= total) {
                            if (pipe_.peek_at(total - 1) != 0xFF) {
                                aborted_.store(true, std::memory_order_release);
                                return false;
                            }
                            thread_local m::AlignedRawBuf scratch_pkt;
                            if (scratch_pkt.capacity() < pkt_len) {
                                scratch_pkt.ensure_capacity(
                                    std::max<size_t>(pkt_len, 2048));
                            }
                            pipe_.consume(3);
                            if (pkt_len > 0) {
                                pipe_.pop_front(scratch_pkt.data(), pkt_len);
                            }
                            pipe_.consume(1);  // 0xFF
                            note_rx_consumed_locked(total);
                            refresh_advertised_window_locked();
                            if (is_tcp_) {
                                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                            } else if (zero_window_advertised_ &&
                                       pipe_.size() + held_.held_bytes() <
                                           kMaxPipeBytes / 2) {
                                zero_window_advertised_ = false;
                                send_win_update = true;
                            }
                            ok = parse_socks_udp_packet_fast(scratch_pkt.data(),
                                                             pkt_len, out);
                            break;
                        }
                    }
                }
                if (remote_eof_.load(std::memory_order_acquire) ||
                    aborted_.load(std::memory_order_acquire)) {
                    return false;
                }
                if (idle_timeout.has_value()) {
                    const int64_t deadline_ns =
                        last_activity_ns_.load(std::memory_order_relaxed) +
                        ms_to_ns(*idle_timeout);
                    const int64_t now_ns = steady_now_ns();
                    if (now_ns >= deadline_ns) return false;
                    rx_cv_.wait_for(lock, std::chrono::nanoseconds(deadline_ns - now_ns));
                } else {
                    rx_cv_.wait(lock);
                }
            }
        }
        if (send_win_update) send_ack();
        return ok;
    }

private:
    struct Flight {
        uint8_t protocol{};
        uint8_t fragment{};
        m::PacketBuf payload;
        m::RefWireSlabHandle wire_slab;
        std::shared_ptr<const WindowKeyEntry> sealed_key;
        size_t wire_bytes{0};
        int64_t sent_at_ns{0};
        int64_t rto_ns{200'000'000LL};
        uint8_t tx_count{1};
        uint8_t ack_count{0};
        bool tlp_probed{false};
        m::UdpBbr::SendStamp bbr_stamp{};
    };

    struct RetxItem {
        uint32_t seq{};
        uint8_t proto{};
        uint8_t frag{};
        m::PacketBuf payload;
    };
    using RetxVec = m::SmallVec<RetxItem, 8>;

    // Extracts plaintext payload for rare (<0.1%) UDP loss recovery from either
    // `fl.payload` (session open frames) or by opening `fl.wire_slab` in ~300ns.
    // Returns false only if a brand-new flight is still mid-seal on its sender core.
    bool materialize_retx_payload_tx_locked(const Flight& fl,
                                            m::PacketBuf& out_payload) {
        if (!fl.payload.empty()) {
            out_payload =
                tx_slab_pool_.copy_from(fl.payload.data.get(), fl.payload.size);
            return true;
        }
        if (!fl.wire_slab) {
            out_payload = m::PacketBuf{};
            return true;
        }
        m::RefWireSlab* ws = fl.wire_slab.get();
        if (!ws->sealed_ready.load(std::memory_order_acquire)) {
            return false;
        }
        if (ws->payload_len == 0) {
            out_payload = m::PacketBuf{};
            return true;
        }
        m::PacketBuf plain = tx_slab_pool_.acquire(ws->payload_len);
        const uint8_t* open_key =
            fl.sealed_key ? fl.sealed_key->key : key_bytes();
        m::PacketSubkeyAead aead(open_key, ws->wire);
        if (!aead.open_to(ws->wire + ws->enc_payload_offset,
                          static_cast<size_t>(ws->payload_len) + m::TAG_LEN,
                          plain.data.get())) {
            tx_slab_pool_.recycle(std::move(plain));
            return false;
        }
        out_payload = std::move(plain);
        return true;
    }

    bool emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                      const uint8_t* payload, size_t payload_len, bool track_flight);
    void recycle_retx_items(RetxVec& items) noexcept;
    void refresh_timer_Registration() noexcept;

    uint16_t compute_window_from_used(size_t used) const noexcept {
        const size_t room = (kMaxPipeBytes > used) ? (kMaxPipeBytes - used) : 0;
        const size_t frag =
            max_fragment_payload(is_tcp_, mtu_, traffic_pattern_.low_entropy_mode);
        const size_t w = room / std::max<size_t>(1, frag);
        return static_cast<uint16_t>(std::min<size_t>(w, kDefaultWindow));
    }

    uint16_t refresh_advertised_window_locked() noexcept {
        const uint16_t w = compute_window_from_used(
            pipe_.size() + tcp_direct_bytes_ + held_.held_bytes());
        atomic_adv_win_.store(w, std::memory_order_relaxed);
        return w;
    }

    void update_rtt_tx_locked(int64_t sample_us) noexcept {
        sample_us = std::clamp<int64_t>(sample_us, 1'000, 10'000'000);
        if (!has_rtt_) {
            srtt_us_ = sample_us;
            rttvar_us_ = sample_us / 2;
            has_rtt_ = true;
        } else {
            const int64_t diff =
                (srtt_us_ >= sample_us) ? (srtt_us_ - sample_us) : (sample_us - srtt_us_);
            rttvar_us_ = (3 * rttvar_us_ + diff) / 4;
            srtt_us_ = (7 * srtt_us_ + sample_us) / 8;
        }
    }

    int64_t base_rto_ns_tx_locked() const noexcept {
        if (!has_rtt_) return 200'000'000LL;
        const int64_t rto_us = srtt_us_ + 4 * rttvar_us_ + 20'000;
        return std::clamp<int64_t>(rto_us * 1'000LL, 100'000'000LL, 2'000'000'000LL);
    }

    int64_t remote_close_grace_ns() const noexcept {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (!has_rtt_) return kDefaultRemoteCloseGraceNs;
        return std::clamp<int64_t>(base_rto_ns_tx_locked() * 2,
                                   kMinRemoteCloseGraceNs, kMaxRemoteCloseGraceNs);
    }

    uint32_t remote_close_target_seq_rx_locked(uint32_t candidate_seq) const noexcept {
        uint32_t target = candidate_seq;
        if (pending_remote_close_seq_.has_value()) {
            target = seq_max(target, *pending_remote_close_seq_);
        }
        return held_.max_seq_plus_one(target);
    }

    void rearm_tlp_tx_locked(int64_t now_ns) noexcept {
        uint32_t top_seq = 0;
        Flight* top = flights_.highest_occupied(&top_seq);
        if (!top || top->protocol == m::CloseSessionRequest || top->tlp_probed) {
            tlp_armed_ = false;
            tlp_deadline_ns_ = 0;
            return;
        }
        const int64_t pto_ns =
            bbr_.tlp_pto_us(srtt_us_, rttvar_us_, flights_.size() == 1) * 1'000LL;
        tlp_armed_ = true;
        tlp_deadline_ns_ = std::max(now_ns, top->sent_at_ns) + pto_ns;
    }

    void acknowledge_tx(uint32_t unack, uint16_t peer_win, int64_t now_ns,
                        RetxVec& early_due,
                        std::optional<uint32_t>& ready_close_seq) {
        if (!is_tcp_ && role_ == Role::Client &&
            !open_resp_received_.load(std::memory_order_acquire)) {
            return;
        }
        // Fast lock-free exit on pure-RX flows when zero TX flights are pending.
        if (atomic_flight_count_.load(std::memory_order_acquire) == 0 &&
            !atomic_closing_.load(std::memory_order_acquire) &&
            peer_win == atomic_peer_win_.load(std::memory_order_relaxed)) {
            return;
        }
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (m::seq32_lt(next_send_.load(std::memory_order_relaxed), unack) ||
            m::seq32_lt(unack, max_unack_seen_)) {
            return;
        }
        max_unack_seen_ = unack;
        peer_window_ = peer_win;
        atomic_peer_win_.store(peer_win, std::memory_order_relaxed);
        if (now_ns <= 0) now_ns = steady_now_ns();
        const auto now_tp = ns_to_steady(now_ns);
        bool acked_any = false;
        size_t acked_wire_bytes = 0;
        int64_t best_rtt_us = 0;
        m::UdpBbr::SendStamp latest_stamp{};
        bool have_stamp = false;

        flights_.erase_before(
            unack,
            [](uint32_t, const Flight& f) {
                return f.protocol != m::CloseSessionRequest;
            },
            [&](uint32_t, Flight& f) {
                if (f.tx_count == 1 && !f.tlp_probed) {
                    const int64_t elapsed_us =
                        std::max<int64_t>(1, (now_ns - f.sent_at_ns) / 1'000LL);
                    update_rtt_tx_locked(elapsed_us);
                    if (best_rtt_us == 0 || elapsed_us < best_rtt_us) {
                        best_rtt_us = elapsed_us;
                    }
                }
                if (inflight_bytes_ >= f.wire_bytes) {
                    inflight_bytes_ -= f.wire_bytes;
                } else {
                    inflight_bytes_ = 0;
                }
                acked_wire_bytes += f.wire_bytes;
                latest_stamp = f.bbr_stamp;
                have_stamp = true;
                acked_any = true;
                f.wire_slab.reset();
                tx_slab_pool_.recycle(std::move(f.payload));
            });
        atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                   std::memory_order_release);

        bool notify_reactor_tx_unblocked = false;
        if (acked_any) {
            if (!is_tcp_ && have_stamp && acked_wire_bytes > 0) {
                bbr_.on_ack(now_tp, acked_wire_bytes, latest_stamp, best_rtt_us,
                            inflight_bytes_);
            }
            last_close_progress_ns_ = now_ns;
            rearm_tlp_tx_locked(now_ns);
            if (tx_waiters_ > 0) {
                tx_cv_.notify_all();
            }
        } else if (peer_win > 0 && tx_waiters_ > 0) {
            tx_cv_.notify_all();
        }
        if (tx_reactor_paused_.load(std::memory_order_relaxed)) {
            const size_t effective_win = std::max<size_t>(
                1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
            if (flights_.size() < effective_win) {
                tx_reactor_paused_.store(false, std::memory_order_release);
                notify_reactor_tx_unblocked = true;
            }
        }

        // Early retransmission on repeated duplicate ACKs (enfein/mieru 44524e35).
        if (Flight* fl = flights_.find(unack);
            fl != nullptr && fl->protocol != m::CloseSessionRequest) {
            fl->ack_count += 1;
            if (fl->ack_count >= kEarlyRetransmission &&
                fl->tx_count <= kEarlyRetransmissionLimit) {
                m::PacketBuf retx_pay;
                if (materialize_retx_payload_tx_locked(*fl, retx_pay)) {
                    fl->ack_count = 0;
                    fl->tx_count += 1;
                    fl->sent_at_ns = now_ns;
                    fl->rto_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(),
                                                      fl->tx_count);
                    bbr_.on_loss(fl->wire_bytes);
                    early_due.push_back(RetxItem{
                        unack, fl->protocol, fl->fragment, std::move(retx_pay)});
                }
            }
        }

        // Once all prior data flights drain during UDP graceful close, send CloseSessionRequest.
        if (!is_tcp_ && closing_ && !close_req_sent_ &&
            pending_close_req_seq_.has_value() && flights_.empty() &&
            pending_tx_ == 0) {
            close_req_sent_ = true;
            ready_close_seq = *pending_close_req_seq_;
        }
        if (notify_reactor_tx_unblocked) {
            wake_adopted_tx_unblocked_.store(true, std::memory_order_release);
        }
    }

    void materialize_tcp_direct_to_pipe_rx_locked() {
        if (tcp_direct_iov_cnt_ == 0) return;
        for (size_t k = 0; k < tcp_direct_iov_cnt_; ++k) {
            if (tcp_direct_iov_[k].iov_len > 0) {
                pipe_.push_back(
                    static_cast<const uint8_t*>(tcp_direct_iov_[k].iov_base),
                    tcp_direct_iov_[k].iov_len);
            }
        }
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
    }

    void append_to_reader_or_pipe_rx_locked(const uint8_t* src, size_t len) {
        if (len == 0) return;
        if (tcp_direct_iov_cnt_ > 0) {
            materialize_tcp_direct_to_pipe_rx_locked();
        }
        size_t off = 0;
        if (has_parked_reader_ && pipe_.empty() &&
            parked_read_filled_ < parked_read_cap_) {
            const size_t take =
                std::min(len, parked_read_cap_ - parked_read_filled_);
            std::memcpy(parked_read_buf_ + parked_read_filled_, src, take);
            parked_read_filled_ += take;
            off = take;
        }
        if (off < len) {
            pipe_.push_back(src + off, len - off);
        }
    }

    void drain_adopted_uplink_rx_locked(bool from_writable_event,
                                        bool& out_send_win_update,
                                        bool& out_need_write_poll,
                                        bool& out_fatal_err,
                                        bool notify_shard_on_eagain) noexcept {
        if (adopted_fd_ < 0 || adopted_uplink_error_) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            return;
        }
        if (adopted_uplink_waiting_write_ && !from_writable_event) {
            if (tcp_direct_iov_cnt_ > 0) {
                materialize_tcp_direct_to_pipe_rx_locked();
            }
            out_need_write_poll = true;
            return;
        }
        if (from_writable_event) {
            adopted_uplink_waiting_write_ = false;
        }

        size_t total_sent = 0;

        // 1. Zero-copy TCP uplink scatter fast path: write in-place decrypted
        //    payload slices straight from `BufferedTcpInput::buf` into `adopted_fd_`
        //    via a single `::writev` without ever touching `pipe_`!
        if (tcp_direct_iov_cnt_ > 0) {
            size_t iov_idx = 0;
            while (iov_idx < tcp_direct_iov_cnt_) {
                ssize_t w = 0;
                do {
                    w = ::writev(
                        adopted_fd_, tcp_direct_iov_ + iov_idx,
                        static_cast<int>(tcp_direct_iov_cnt_ - iov_idx));
                } while (w < 0 && errno == EINTR);
                if (w > 0) {
                    size_t rem = static_cast<size_t>(w);
                    total_sent += rem;
                    tcp_direct_bytes_ -= rem;
                    while (iov_idx < tcp_direct_iov_cnt_ &&
                           rem >= tcp_direct_iov_[iov_idx].iov_len) {
                        rem -= tcp_direct_iov_[iov_idx].iov_len;
                        ++iov_idx;
                    }
                    if (rem > 0 && iov_idx < tcp_direct_iov_cnt_) {
                        tcp_direct_iov_[iov_idx].iov_base =
                            static_cast<uint8_t*>(
                                tcp_direct_iov_[iov_idx].iov_base) +
                            rem;
                        tcp_direct_iov_[iov_idx].iov_len -= rem;
                    }
                    continue;
                }
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    for (size_t k = iov_idx; k < tcp_direct_iov_cnt_; ++k) {
                        if (tcp_direct_iov_[k].iov_len > 0) {
                            pipe_.push_back(
                                static_cast<const uint8_t*>(
                                    tcp_direct_iov_[k].iov_base),
                                tcp_direct_iov_[k].iov_len);
                        }
                    }
                    tcp_direct_iov_cnt_ = 0;
                    tcp_direct_bytes_ = 0;
                    adopted_uplink_waiting_write_ = true;
                    out_need_write_poll = true;
                    if (notify_shard_on_eagain &&
                        adopted_cb_.on_need_writable) {
                        adopted_cb_.on_need_writable(adopted_cb_.shard,
                                                     adopted_cb_.entry_id);
                    }
                    break;
                }
                tcp_direct_iov_cnt_ = 0;
                tcp_direct_bytes_ = 0;
                adopted_uplink_error_ = true;
                out_fatal_err = true;
                pipe_.clear_and_release();
                break;
            }
            if (iov_idx >= tcp_direct_iov_cnt_) {
                tcp_direct_iov_cnt_ = 0;
                tcp_direct_bytes_ = 0;
            }
        }

        while (!adopted_uplink_waiting_write_ && !adopted_uplink_error_ &&
               !pipe_.empty()) {
            const uint8_t* p0 = nullptr;
            const uint8_t* p1 = nullptr;
            size_t n0 = 0;
            size_t n1 = 0;
            const size_t nspans = pipe_.peek_read_spans(p0, n0, p1, n1);
            if (nspans == 0) break;
            struct iovec iov[2];
            iov[0].iov_base = const_cast<uint8_t*>(p0);
            iov[0].iov_len = n0;
            int iovcnt = 1;
            if (nspans == 2 && n1 > 0) {
                iov[1].iov_base = const_cast<uint8_t*>(p1);
                iov[1].iov_len = n1;
                iovcnt = 2;
            }
            ssize_t w = 0;
            do {
                w = ::writev(adopted_fd_, iov, iovcnt);
            } while (w < 0 && errno == EINTR);
            if (w > 0) {
                pipe_.consume(static_cast<size_t>(w));
                total_sent += static_cast<size_t>(w);
                continue;
            }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                adopted_uplink_waiting_write_ = true;
                out_need_write_poll = true;
                if (notify_shard_on_eagain && adopted_cb_.on_need_writable) {
                    adopted_cb_.on_need_writable(adopted_cb_.shard,
                                                 adopted_cb_.entry_id);
                }
                break;
            }
            adopted_uplink_error_ = true;
            out_fatal_err = true;
            pipe_.clear_and_release();
            break;
        }

        if (total_sent > 0) {
            note_rx_consumed_locked(total_sent);
            credit_traffic_uplink(adopted_counters_, total_sent);
            const int64_t now_ns = steady_now_ns();
            last_activity_ns_.store(now_ns, std::memory_order_relaxed);
            if (adopted_activity_ns_) {
                adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
            }
            refresh_advertised_window_locked();
            if (is_tcp_) {
                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            } else if (zero_window_advertised_ &&
                       pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                zero_window_advertised_ = false;
                out_send_win_update = true;
            }
        }

        if (!adopted_uplink_error_ && pipe_.empty() &&
            tcp_direct_iov_cnt_ == 0 &&
            remote_eof_.load(std::memory_order_acquire) &&
            !adopted_uplink_fin_sent_) {
            if (aborted_.load(std::memory_order_acquire)) {
                adopted_uplink_error_ = true;
                out_fatal_err = true;
            } else {
                adopted_uplink_fin_sent_ = true;
                (void)::shutdown(adopted_fd_, SHUT_WR);
            }
        }
    }

    // Pushes ordered/reordered payload under `rx_mu_`; sets `immediate_ack` on
    // gap/duplicate and increments `in_order_added` on contiguous advance.
    void push_ordered_rx_locked(uint32_t seq, const uint8_t* data, size_t len,
                                bool& immediate_ack, uint32_t& in_order_added,
                                bool defer_notify = false,
                                bool* out_adopted_win_update = nullptr,
                                AdoptedTargetCallbacks* out_adopted_fatal_cb = nullptr,
                                bool plain_in_wire_buf = false) {
        const uint32_t offset = seq - next_recv_;
        if (offset == 0) {
            if (is_tcp_ && plain_in_wire_buf && adopted_fd_ >= 0 &&
                !adopted_uplink_waiting_write_ && !adopted_uplink_error_ &&
                pipe_.empty() && held_.empty()) {
                if (len > 0) {
                    if (tcp_direct_iov_cnt_ > 0) {
                        auto& prev = tcp_direct_iov_[tcp_direct_iov_cnt_ - 1];
                        if (static_cast<const uint8_t*>(prev.iov_base) +
                                prev.iov_len ==
                            data) {
                            prev.iov_len += len;
                        } else {
                            tcp_direct_iov_[tcp_direct_iov_cnt_++] =
                                iovec{const_cast<uint8_t*>(data), len};
                        }
                    } else {
                        tcp_direct_iov_[tcp_direct_iov_cnt_++] =
                            iovec{const_cast<uint8_t*>(data), len};
                    }
                    tcp_direct_bytes_ += len;
                }
                ++next_recv_;
                ++in_order_added;
                atomic_next_recv_.store(next_recv_, std::memory_order_release);
                refresh_advertised_window_locked();
                if (defer_notify && tcp_direct_iov_cnt_ < kMaxTcpDirectIov &&
                    tcp_direct_bytes_ < 131072) {
                    rx_pending_batch_notify_.store(true,
                                                   std::memory_order_relaxed);
                } else {
                    rx_pending_batch_notify_.store(false,
                                                   std::memory_order_relaxed);
                    bool swu = false;
                    bool nw = false;
                    bool ferr = false;
                    drain_adopted_uplink_rx_locked(false, swu, nw, ferr, true);
                    if (swu && out_adopted_win_update) *out_adopted_win_update = true;
                    if (ferr && out_adopted_fatal_cb) *out_adopted_fatal_cb = adopted_cb_;
                }
                return;
            }

            if (len > 0) {
                append_to_reader_or_pipe_rx_locked(data, len);
            }
            ++next_recv_;
            ++in_order_added;
            m::PacketBuf ready;
            while (held_.pop_ready(next_recv_, ready)) {
                if (!ready.empty()) {
                    append_to_reader_or_pipe_rx_locked(ready.data.get(),
                                                       ready.size);
                }
                rx_slab_pool_.recycle(std::move(ready));
                ++next_recv_;
                ++in_order_added;
            }
            atomic_next_recv_.store(next_recv_, std::memory_order_release);
            const uint16_t win = refresh_advertised_window_locked();
            if (!is_tcp_ && win <= 4) {
                zero_window_advertised_ = true;
                immediate_ack = true;
            }
            if (adopted_fd_ >= 0) {
                if (defer_notify && pipe_.size() < 131072) {
                    rx_pending_batch_notify_.store(true, std::memory_order_relaxed);
                } else {
                    rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
                    bool swu = false;
                    bool nw = false;
                    bool ferr = false;
                    drain_adopted_uplink_rx_locked(false, swu, nw, ferr, true);
                    if (swu && out_adopted_win_update) *out_adopted_win_update = true;
                    if (ferr && out_adopted_fatal_cb) *out_adopted_fatal_cb = adopted_cb_;
                }
            } else {
                const bool parked_full =
                    has_parked_reader_ && parked_read_filled_ >= parked_read_cap_;
                const size_t buffered_total = parked_read_filled_ + pipe_.size();
                if (!parked_full && defer_notify && buffered_total < 131072) {
                    rx_pending_batch_notify_.store(true, std::memory_order_relaxed);
                } else {
                    rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
                    rx_cv_.notify_all();
                }
            }
        } else if (offset < kDefaultWindow) {
            if (!held_.contains(seq) &&
                held_.held_bytes() + len <= kMaxPipeBytes) {
                (void)held_.insert(next_recv_, seq,
                                   rx_slab_pool_.copy_from(data, len));
                refresh_advertised_window_locked();
            }
            if (!is_tcp_) immediate_ack = true;
        } else if (!is_tcp_ &&
                   static_cast<uint32_t>(next_recv_ - seq) <= kDefaultWindow) {
            // Recent retransmission within the trailing window: immediate ACK so peer advances.
            immediate_ack = true;
        }
    }

    void note_rx_consumed_locked(size_t bytes) noexcept {
        if (bytes > 0) {
            rx_consumed_bytes_ += bytes;
            tcp_rx_stalled_ = false;
        }
    }

    // Immutable session metadata
    std::weak_ptr<MieruLink> link_;
    uint64_t timer_token_{0};
    static uint32_t next_relay_shard_idx() noexcept {
        static std::atomic<uint32_t> g_rr{0};
        return g_rr.fetch_add(1, std::memory_order_relaxed);
    }

    Role role_;
    bool is_tcp_;
    uint32_t relay_shard_idx_{next_relay_shard_idx()};
    uint16_t mtu_;
    uint32_t session_id_;
    PeerKey peer_;
    std::string username_;
    m::UserHintHasher user_hint_;
    std::string user_email_;
    std::weak_ptr<void> user_gen_;
    std::shared_ptr<const WindowKeyEntry> key_entry_;
    std::shared_ptr<UserWindowKeyCache> key_cache_;
    int64_t udp_session_idle_ns_;
    MieruTrafficPattern traffic_pattern_{};

    // Cross-direction lock-free atomic bridge (isolated cache line)
    alignas(64) std::atomic<uint32_t> atomic_next_recv_{0};
    std::atomic<uint16_t> atomic_adv_win_{kDefaultWindow};
    std::atomic<int64_t> last_activity_ns_{0};
    std::atomic<uint32_t> unacked_rx_pkts_{0};
    std::atomic<int64_t> delayed_ack_deadline_ns_{0};
    std::atomic<int64_t> scheduled_deadline_ns_{INT64_MAX};
    std::atomic<uint32_t> atomic_flight_count_{0};
    std::atomic<uint16_t> atomic_peer_win_{kDefaultWindow};
    std::atomic<bool> atomic_closing_{false};
    std::atomic<bool> rx_pending_batch_notify_{false};
    std::atomic<bool> force_immediate_ack_{false};
    std::atomic<bool> open_resp_received_{false};
    std::atomic<uint8_t> open_status_{0};
    std::atomic<bool> remote_eof_{false};
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> aborted_{false};
    std::atomic<bool> closed_{false};
    std::atomic<bool> has_adopted_target_{false};
    std::atomic<bool> tx_reactor_paused_{false};
    std::atomic<bool> wake_adopted_tx_unblocked_{false};

    // Receive channel state (isolated cache line)
    alignas(64) std::mutex rx_mu_;
    std::condition_variable rx_cv_;
    std::condition_variable rx_space_cv_;
    m::ContiguousByteRing pipe_;
    m::SlabPacketPool rx_slab_pool_;
    m::ReorderBitmapRing held_;
    uint8_t* parked_read_buf_{nullptr};
    size_t parked_read_cap_{0};
    size_t parked_read_filled_{0};
    bool has_parked_reader_{false};
    static constexpr size_t kMaxTcpDirectIov = 32;
    struct iovec tcp_direct_iov_[kMaxTcpDirectIov];
    size_t tcp_direct_iov_cnt_{0};
    size_t tcp_direct_bytes_{0};
    int adopted_fd_{-1};
    bool adopted_uplink_waiting_write_{false};
    bool adopted_uplink_fin_sent_{false};
    bool adopted_uplink_error_{false};
    TrafficCounters adopted_counters_{};
    AdoptedTargetCallbacks adopted_cb_{};
    std::shared_ptr<std::atomic<int64_t>> adopted_activity_ns_;
    uint32_t rx_space_waiters_{0};
    uint32_t next_recv_{0};
    uint64_t rx_consumed_bytes_{0};
    bool tcp_rx_stalled_{false};
    bool zero_window_advertised_{false};
    std::optional<uint32_t> pending_remote_close_seq_;
    int64_t remote_close_deadline_ns_{0};

    uint32_t claim_send_seq_tx_locked(uint32_t count = 1) noexcept {
        const uint32_t base = next_send_.load(std::memory_order_relaxed);
        next_send_.store(base + count, std::memory_order_relaxed);
        return base;
    }

    // Transmit channel state (isolated cache line)
    alignas(64) std::mutex write_serialize_mu_;
    mutable std::mutex tx_mu_;
    std::condition_variable tx_cv_;
    m::SlabPacketPool tx_slab_pool_;
    m::SeqRing<Flight> flights_;
    std::atomic<uint32_t> next_send_{0};
    size_t inflight_bytes_{0};
    size_t pending_tx_{0};
    m::UdpBbr bbr_;
    bool has_rtt_{false};
    int64_t srtt_us_{0};
    int64_t rttvar_us_{0};
    uint16_t peer_window_{kDefaultWindow};
    uint32_t max_unack_seen_{0};
    uint32_t tx_waiters_{0};
    int64_t last_zw_probe_ns_{0};
    int64_t last_keepalive_probe_ns_{steady_now_ns()};
    int64_t tlp_deadline_ns_{0};
    bool tlp_armed_{false};
    bool close_sent_{false};
    bool close_req_sent_{false};
    bool closing_{false};
    std::optional<uint32_t> pending_close_req_seq_;
    int64_t last_close_progress_ns_{steady_now_ns()};
};

using SessionHandlerFn =
    std::function<void(std::shared_ptr<MieruLink>, std::shared_ptr<MieruSession>)>;

// ---------- Underlying TCP (Flat-Combining) / UDP (Batch Reactor) Link ------

class MieruLink : public std::enable_shared_from_this<MieruLink> {
#ifdef KERLICO_MIERU_TESTS
    friend void ::kerlico::test_mieru_reader_release();
#endif
public:
    static constexpr size_t kMaxUdpTxBatch = 8;
    using UserDirGetterFn = const UserDirectory* (*)(void*) noexcept;

    struct TcpSegmentSpec {
        const m::UserHintHasher* hint{nullptr};
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
        const uint8_t* payload{nullptr};
        size_t payload_len{0};
        LowEntropyTxSpec le{};
    };

    struct UdpSegmentSpec {
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
        const uint8_t* payload{nullptr};
        size_t payload_len{0};
        m::RefWireSlabHandle slab;
        LowEntropyTxSpec le{};
    };

    const MieruTrafficPattern& traffic_pattern() const noexcept {
        return traffic_pattern_;
    }

    const std::shared_ptr<m::RefWireSlabPool>& wire_slab_pool() const noexcept {
        return wire_slab_pool_;
    }

    MieruLink(Role role, bool is_tcp, int fd, uint16_t mtu, PeerKey default_peer,
              std::shared_ptr<m::SimdReplayFilter> replay,
              void* user_dir_ctx,
              UserDirGetterFn get_user_dir_fn,
              SessionHandlerFn on_new_session, MieruIdleConfig idle_cfg = {},
              MieruTrafficPattern traffic_pattern = {})
        : role_(role),
          is_tcp_(is_tcp),
          fd_(fd),
          mtu_(mtu),
          default_peer_(default_peer),
          replay_(std::move(replay)),
          user_dir_ctx_(user_dir_ctx),
          get_user_dir_fn_(get_user_dir_fn),
          on_new_session_(std::move(on_new_session)),
          idle_cfg_(idle_cfg),
          traffic_pattern_(traffic_pattern),
          last_wire_activity_ns_(steady_now_ns()) {
        if (is_tcp_) {
            tcp_send_.set_nonce_pattern(traffic_pattern_.nonce);
        } else {
            set_nonblocking(fd, true);
            if (::pipe(wake_pipe_) == 0) {
                set_nonblocking(wake_pipe_[0], true);
                set_nonblocking(wake_pipe_[1], true);
            }
        }
    }

    ~MieruLink() {
        shutdown_and_join();
        // The reader holds self until its loop exits. If it drops the last
        // reference, it detaches instead of joining and still owns the pipe.
        close_wake_pipe();
    }

    void shutdown_and_join() {
        close_link();
        CompactThread rt;
        {
            std::lock_guard<std::mutex> jlock(reader_join_mu_);
            if (reader_thread_.joinable()) {
                if (reader_thread_.is_current_thread()) {
                    reader_thread_.detach();
                    return;
                }
                rt = std::move(reader_thread_);
            }
        }
        if (rt.joinable()) {
            rt.join();
            // Only the joining caller knows the reader has stopped polling.
            close_wake_pipe();
        }
    }

    void init_client(const std::string& username,
                     std::shared_ptr<const WindowKeyEntry> key_entry,
                     std::shared_ptr<UserWindowKeyCache> key_cache = nullptr) {
        std::lock_guard<std::mutex> lock(send_mutex_);
        bound_username_ = username;
        bound_hint_ = m::UserHintHasher(username);
        client_key_entry_ = std::move(key_entry);
        client_key_cache_ = std::move(key_cache);
        client_peer_identity_ = std::make_shared<PeerIdentity>(
            PeerIdentity{client_key_entry_, client_key_cache_, bound_username_,
                         "", bound_hint_, std::weak_ptr<void>{}});
        if (is_tcp_) {
            tcp_send_.reset_key(client_key_entry_->key);
        }
    }

    const std::shared_ptr<const WindowKeyEntry>& client_key_entry() const noexcept {
        return client_key_entry_;
    }

    uint32_t approx_open_session_count() const noexcept {
        return open_session_count_.load(std::memory_order_relaxed);
    }

    void start() {
        auto self = shared_from_this();
        std::lock_guard<std::mutex> jlock(reader_join_mu_);
        if (is_tcp_) {
            reader_thread_ = CompactThread([self]() { self->tcp_reader_loop(); });
        } else {
            reader_thread_ = CompactThread([self]() { self->udp_reactor_loop(); });
        }
    }

    bool is_alive() const noexcept { return alive_.load(std::memory_order_acquire); }
    bool is_tcp() const noexcept { return is_tcp_; }
    uint16_t mtu() const noexcept { return mtu_; }
    Role role() const noexcept { return role_; }
    uint32_t relay_shard_idx() const noexcept { return relay_shard_idx_; }
    const PeerKey& default_peer() const noexcept { return default_peer_; }

    bool has_open_sessions() {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        bool any = false;
        peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
            if (any) return;
            pctx.sessions.erase_if([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                auto s = w.lock();
                if (!s || s->is_closed()) return true;
                any = true;
                return false;
            });
            if (!pctx.closing_sessions.empty()) any = true;
        });
        return any;
    }

    size_t active_session_count() {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        size_t count = 0;
        peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
            pctx.sessions.erase_if([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                auto s = w.lock();
                if (!s || s->is_closed()) return true;
                ++count;
                return false;
            });
        });
        return count;
    }

    std::shared_ptr<MieruSession> create_client_session() {
        if (!is_alive() || !client_key_entry_) return nullptr;
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (!is_alive()) return nullptr;
        PeerContext& pctx = peers_.get_or_emplace(default_peer_);
        pctx.primary_id = client_peer_identity_;
        pctx.last_seen_ns = steady_now_ns();

        uint32_t sid = 0;
        for (int tries = 0; tries < 64; ++tries) {
            uint32_t cand = 0;
            m::csprng_bytes(reinterpret_cast<uint8_t*>(&cand), sizeof(cand));
            if (cand == 0) cand = 1;
            if (!pctx.sessions.find(cand) && !pctx.retired.find(cand)) {
                sid = cand;
                break;
            }
        }
        if (sid == 0) return nullptr;

        const uint64_t tok = next_timer_token_++;
        auto init_ke =
            (!is_tcp_ && client_key_cache_)
                ? client_key_cache_->get_or_derive(
                      m::rounded_time_window(unix_now()))
                : client_key_entry_;
        auto sess = std::make_shared<MieruSession>(
            weak_from_this(), tok, Role::Client, is_tcp_, mtu_, sid, default_peer_,
            bound_username_, bound_hint_, "", std::weak_ptr<void>{},
            std::move(init_ke), idle_cfg_.udp_session_idle, traffic_pattern_,
            is_tcp_ ? nullptr : client_key_cache_);
        pctx.sessions.upsert(sid, sess);
        token_to_session_.upsert(tok, sess);
        open_session_count_.fetch_add(1, std::memory_order_relaxed);
        if (!is_tcp_) {
            schedule_session_timer_locked(*sess, pctx.last_seen_ns);
        }
        return sess;
    }

    enum class SendStatus { Ok, Transient, Fatal };

    void mark_session_closing(const PeerKey& peer, uint32_t sid,
                              std::shared_ptr<MieruSession> sess) {
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (!is_alive()) return;
            PeerContext& pctx = peers_.get_or_emplace(peer);
            pctx.sessions.upsert(sid, sess);
            pctx.closing_sessions.upsert(sid, sess);
            sessions_epoch_.fetch_add(1, std::memory_order_release);
            if (!is_tcp_) {
                schedule_session_timer_locked(*sess, steady_now_ns());
            }
        }
        wake_udp_reactor();
    }

    void update_session_timer(MieruSession& sess) noexcept {
        if (is_tcp_ || !is_alive()) return;
        if (sess.is_closed()) {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            timer_heap_.cancel(sess.timer_token());
            sess.set_scheduled_deadline_ns(INT64_MAX);
            sync_timer_top_locked();
            return;
        }
        const int64_t now_ns = steady_now_ns();
        const auto next_dl = sess.compute_next_deadline_ns(now_ns);
        if (next_dl.has_value()) {
            const int64_t cur_sched = sess.scheduled_deadline_ns();
            if (cur_sched != INT64_MAX && *next_dl + 500'000 >= cur_sched) {
                return;
            }
        }
        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (!is_alive()) return;
            const int64_t prev_top = timer_heap_.next_deadline_ns().value_or(INT64_MAX);
            if (next_dl.has_value() && !sess.is_closed()) {
                timer_heap_.schedule(sess.timer_token(), *next_dl);
                sess.set_scheduled_deadline_ns(*next_dl);
            } else {
                timer_heap_.cancel(sess.timer_token());
                sess.set_scheduled_deadline_ns(INT64_MAX);
            }
            const int64_t new_top = sync_timer_top_locked();
            if (new_top + 500'000 < prev_top) {
                need_wake = true;
            }
        }
        if (need_wake) wake_udp_reactor();
    }

    void remove_session(const PeerKey& peer, uint32_t sid, uint64_t timer_token) {
        std::shared_ptr<MieruSession> dropped;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            timer_heap_.cancel(timer_token);
            sync_timer_top_locked();
            token_to_session_.erase(timer_token);
            sessions_epoch_.fetch_add(1, std::memory_order_release);
            if (PeerContext* pctx = peers_.find(peer)) {
                if (pctx->sessions.erase(sid)) {
                    uint32_t cur = open_session_count_.load(std::memory_order_relaxed);
                    if (cur > 0) {
                        open_session_count_.fetch_sub(1, std::memory_order_relaxed);
                    }
                }
                if (auto* cs = pctx->closing_sessions.find(sid)) {
                    dropped = std::move(*cs);
                    pctx->closing_sessions.erase(sid);
                }
                const int64_t now_ns = steady_now_ns();
                pctx->last_seen_ns = now_ns;
                prune_peer_retired_locked(*pctx, now_ns);
                pctx->retired.upsert(sid, now_ns);
            }
        }
        (void)dropped;
    }

    // L2-Cache-Hot Single-Buffer Flat-Combining TCP batch sealer & writer:
    //   - Reuses a single L2-resident 256 KiB `tcp_tx_buf_` (0 cross-core dirty
    //     cache-line migrations on kernel `copyin`, saving 4+ MB RSS vs multi-slot
    //     arenas) and a `thread_local` `std::condition_variable` (0 per-call
    //     `pthread_cond_init` / `pthread_cond_destroy`).
    //   - Sibling threads arriving while the active combiner seals or sends
    //     coalesce zero-copy via stack `TcpCombineNode`s into ONE `::send()`.
    SendStatus send_tcp_batch(const TcpSegmentSpec* specs, size_t count) {
        if (count == 0) return SendStatus::Ok;
        if (!is_alive()) return SendStatus::Fatal;

        thread_local std::condition_variable tls_wait_cv;
        TcpCombineNode node;
        node.specs = specs;
        node.count = count;
        node.cv = &tls_wait_cv;

        {
            std::unique_lock<std::mutex> qlock(combine_queue_mu_);
            if (!is_alive()) return SendStatus::Fatal;
            if (!combiner_busy_) {
                combiner_busy_ = true;
            } else {
                node.next = nullptr;
                if (combine_tail_) {
                    combine_tail_->next = &node;
                    combine_tail_ = &node;
                } else {
                    combine_head_ = combine_tail_ = &node;
                }
                tls_wait_cv.wait(qlock, [&] { return node.done; });
                return node.result;
            }
        }

        SendStatus my_status = SendStatus::Ok;
        TcpCombineNode* current_list = &node;
        node.next = nullptr;

        for (;;) {
            {
                std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                if (combine_head_) {
                    TcpCombineNode* tail_of_cur = current_list;
                    while (tail_of_cur && tail_of_cur->next) {
                        tail_of_cur = tail_of_cur->next;
                    }
                    if (tail_of_cur) {
                        tail_of_cur->next = combine_head_;
                    } else {
                        current_list = combine_head_;
                    }
                    combine_head_ = combine_tail_ = nullptr;
                }
                if (!current_list) {
                    combiner_busy_ = false;
                    break;
                }
            }

            {
                std::lock_guard<std::mutex> slock(send_mutex_);
                const int fd = fd_.load(std::memory_order_acquire);
                if (!is_alive() || fd < 0 || !tcp_send_ready_) {
                    TcpCombineNode* it = current_list;
                    current_list = nullptr;
                    std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                    while (it) {
                        TcpCombineNode* nxt = it->next;
                        it->result = SendStatus::Fatal;
                        it->done = true;
                        if (it == &node) {
                            my_status = SendStatus::Fatal;
                        } else {
                            it->cv->notify_all();
                        }
                        it = nxt;
                    }
                    continue;
                }

                if (tcp_tx_buf_.capacity() < kFlatCombineFlushCap) {
                    tcp_tx_buf_.ensure_capacity(kFlatCombineFlushCap);
                }

                while (current_list) {
                    size_t filled = tcp_cork_filled_;
                    tcp_cork_filled_ = 0;
                    TcpCombineNode* batch_done_head = nullptr;
                    TcpCombineNode* batch_done_tail = nullptr;
                    bool fatal_encode = false;

                    while (current_list) {
                        TcpCombineNode* cur = current_list;
                        while (cur->next_idx < cur->count) {
                            // Fast multi-core parallel batch path when stream
                            // subkey is active and >= 3 segments are queued!
                            const size_t rem_specs = cur->count - cur->next_idx;
                            if (rem_specs >= 3 && tcp_send_.has_nonce() &&
                                cur->specs[cur->next_idx].le.mode == 0) {
                                static constexpr size_t kMaxParSpecs = 16;
                                const size_t max_n =
                                    std::min<size_t>(rem_specs, kMaxParSpecs);
                                size_t batch_n = 0;
                                size_t total_est = 0;
                                size_t total_ops = 0;
                                size_t total_pay_bytes = 0;
                                size_t foff[kMaxParSpecs];
                                uint64_t meta_off_op[kMaxParSpecs];
                                uint64_t pay_off_op[kMaxParSpecs];

                                for (size_t k = 0; k < max_n; ++k) {
                                    const TcpSegmentSpec& spk =
                                        cur->specs[cur->next_idx + k];
                                    if (spk.le.mode != 0) break;
                                    const size_t est_k =
                                        m::METADATA_LEN + m::TAG_LEN +
                                        spk.pad.prefix_len +
                                        (spk.payload_len > 0
                                             ? (spk.payload_len + m::TAG_LEN)
                                             : 0) +
                                        spk.pad.suffix_len;
                                    if ((filled + total_est) > 0 &&
                                        (filled + total_est + est_k) >
                                            tcp_tx_buf_.capacity() &&
                                        (filled + total_est) >=
                                            kFlatCombineFlushCap) {
                                        break;
                                    }
                                    foff[k] = filled + total_est;
                                    meta_off_op[k] = total_ops;
                                    total_ops += 1;
                                    if (spk.payload_len > 0) {
                                        if (spk.payload == nullptr) {
                                            batch_n = 0;
                                            break;
                                        }
                                        pay_off_op[k] = total_ops;
                                        total_ops += 1;
                                        total_pay_bytes += spk.payload_len;
                                    } else {
                                        pay_off_op[k] = 0;
                                    }
                                    total_est += est_k;
                                    ++batch_n;
                                }

                                uint8_t subkey[m::KEY_LEN];
                                uint64_t first_lo64 = 0;
                                if (batch_n >= 3 &&
                                    tcp_send_.try_reserve_parallel_nonces(
                                        total_ops, subkey, first_lo64)) {
                                    if (filled + total_est >
                                        tcp_tx_buf_.capacity()) {
                                        tcp_tx_buf_.ensure_capacity(
                                            std::max(filled + total_est,
                                                     tcp_tx_buf_.capacity() * 2),
                                            filled);
                                    }
                                    uint8_t* base = tcp_tx_buf_.data();
                                    uint64_t meta_lo[kMaxParSpecs];
                                    alignas(16) uint8_t
                                        plain_meta[kMaxParSpecs][m::METADATA_LEN];
                                    alignas(16) uint8_t sealed_meta
                                        [kMaxParSpecs][m::METADATA_LEN + m::TAG_LEN];
                                    for (size_t k = 0; k < batch_n; ++k) {
                                        meta_lo[k] = first_lo64 + meta_off_op[k];
                                        std::memcpy(
                                            plain_meta[k],
                                            cur->specs[cur->next_idx + k].meta32,
                                            m::METADATA_LEN);
                                    }
                                    seal_meta32_stream_batch(
                                        subkey, meta_lo, plain_meta, batch_n,
                                        sealed_meta);

                                    for (size_t k = 0; k < batch_n; ++k) {
                                        const TcpSegmentSpec& spk =
                                            cur->specs[cur->next_idx + k];
                                        uint8_t* pk = base + foff[k];
                                        std::memcpy(pk, sealed_meta[k],
                                                    m::METADATA_LEN + m::TAG_LEN);
                                        pk += m::METADATA_LEN + m::TAG_LEN;
                                        if (spk.pad.prefix_len > 0) {
                                            std::memcpy(pk, spk.pad.prefix,
                                                        spk.pad.prefix_len);
                                            pk += spk.pad.prefix_len;
                                        }
                                        if (spk.payload_len > 0) {
                                            pk += spk.payload_len + m::TAG_LEN;
                                        }
                                        if (spk.pad.suffix_len > 0) {
                                            std::memcpy(pk, spk.pad.suffix,
                                                        spk.pad.suffix_len);
                                        }
                                    }

                                    const size_t min_par =
                                        (total_pay_bytes >= 98304) ? 3 : 17;
                                    const size_t base_idx = cur->next_idx;
                                    ParallelCryptoPool::instance().try_parallel_for(
                                        batch_n, min_par,
                                        [&](size_t b, size_t e) noexcept {
                                            for (size_t k = b; k < e; ++k) {
                                                const TcpSegmentSpec& spk =
                                                    cur->specs[base_idx + k];
                                                if (spk.payload_len == 0) continue;
                                                uint8_t* pay_dst =
                                                    base + foff[k] +
                                                    m::METADATA_LEN +
                                                    m::TAG_LEN +
                                                    spk.pad.prefix_len;
                                                m::StreamAead::seal_reserved_into(
                                                    subkey,
                                                    first_lo64 + pay_off_op[k],
                                                    spk.payload,
                                                    spk.payload_len, pay_dst);
                                            }
                                        });

                                    filled += total_est;
                                    cur->next_idx += batch_n;
                                    continue;
                                }
                            }

                            const TcpSegmentSpec& sp = cur->specs[cur->next_idx];
                            const size_t wire_pay =
                                (sp.le.mode != 0) ? sp.le.encoded_len : sp.payload_len;
                            const size_t est =
                                m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                                sp.pad.prefix_len +
                                (sp.payload_len > 0 ? (wire_pay + m::TAG_LEN) : 0) +
                                sp.pad.suffix_len;
                            if (filled > 0 && filled + est > tcp_tx_buf_.capacity() &&
                                filled >= kFlatCombineFlushCap) {
                                break;
                            }
                            if (filled + est > tcp_tx_buf_.capacity()) {
                                tcp_tx_buf_.ensure_capacity(
                                    std::max(filled + est, tcp_tx_buf_.capacity() * 2),
                                    filled);
                            }
                            uint8_t* p = tcp_tx_buf_.data() + filled;
                            const bool ok =
                                (sp.le.mode != 0 && sp.payload_len > 0)
                                    ? tcp_send_.seal_frame_low_entropy_into(
                                          *sp.hint, sp.meta32, sp.pad.prefix,
                                          sp.pad.prefix_len, sp.payload,
                                          sp.payload_len, sp.le.mode, sp.le.mask,
                                          sp.le.rot, sp.le.pad_bit,
                                          sp.pad.suffix, sp.pad.suffix_len, p)
                                    : tcp_send_.seal_frame_into(
                                          *sp.hint, sp.meta32, sp.pad.prefix,
                                          sp.pad.prefix_len, sp.payload,
                                          sp.payload_len, sp.pad.suffix,
                                          sp.pad.suffix_len, p);
                            if (!ok) {
                                fatal_encode = true;
                                break;
                            }
                            filled = static_cast<size_t>(p - tcp_tx_buf_.data());
                            ++cur->next_idx;
                        }

                        if (fatal_encode) break;

                        if (cur->next_idx >= cur->count) {
                            current_list = cur->next;
                            cur->next = nullptr;
                            if (batch_done_tail) {
                                batch_done_tail->next = cur;
                                batch_done_tail = cur;
                            } else {
                                batch_done_head = batch_done_tail = cur;
                            }
                            if (filled < kFlatCombineFlushCap && !current_list) {
                                std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                                if (combine_head_) {
                                    current_list = combine_head_;
                                    combine_head_ = combine_tail_ = nullptr;
                                }
                            }
                            if (filled >= kFlatCombineFlushCap) break;
                        } else {
                            break;
                        }
                    }

                    bool write_ok = !fatal_encode;
                    if (write_ok && filled > 0) {
                        if (tcp_cork_depth_ > 0 &&
                            filled < kFlatCombineFlushCap &&
                            current_list == nullptr) {
                            tcp_cork_filled_ = filled;
                        } else {
                            write_ok = write_all_fd(fd, tcp_tx_buf_.data(), filled);
                            if (write_ok) {
                                last_wire_activity_ns_.store(
                                    steady_now_ns(), std::memory_order_relaxed);
                            }
                        }
                    }
                    if (!write_ok) {
                        close_link_locked_fd();
                        if (current_list) {
                            if (batch_done_tail) {
                                batch_done_tail->next = current_list;
                            } else {
                                batch_done_head = current_list;
                            }
                            current_list = nullptr;
                        }
                    }

                    const SendStatus st =
                        write_ok ? SendStatus::Ok : SendStatus::Fatal;
                    if (batch_done_head) {
                        std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                        TcpCombineNode* it = batch_done_head;
                        while (it) {
                            TcpCombineNode* nxt = it->next;
                            it->result = st;
                            it->done = true;
                            if (it == &node) {
                                my_status = st;
                            } else {
                                it->cv->notify_all();
                            }
                            it = nxt;
                        }
                    }
                }
            }
        }
        return my_status;
    }

    // Vectorized multi-packet UDP sealer + Asynchronous Flat-Combining writer:
    //   1. Seals `count` (1..8) packets in parallel on the caller's CPU core
    //      using 4-way NEON / 8-way AVX2 batch HChaCha20 + Direct Fused-ASM
    //      ChaCha20-Poly1305.
    //   2. Submits the sealed slot to the intrusive combiner queue: if another
    //      thread is already flushing the UDP socket, returns IMMEDIATELY so
    //      encryption & target reads overlap 100% with kernel I/O while
    //      eliminating all multi-thread kernel `so_lock` contention (and
    //      enabling 64-packet `sendmmsg` batching on Linux downlink!).
    SendStatus send_udp_batch(
        const MieruSession& sess,
        const std::shared_ptr<const WindowKeyEntry>& tx_ke_in,
        const UdpSegmentSpec* specs, size_t count) {
        if (count == 0) return SendStatus::Ok;
        if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
            return SendStatus::Fatal;
        }
        const auto& tx_ke = tx_ke_in ? tx_ke_in : sess.key_entry();
        if (!tx_ke) return SendStatus::Fatal;

        // Fast reactor-local slab path for single control/ACK packets emitted
        // directly from `udp_reactor_loop()`. Pure-metadata packets (ACKs / close)
        // stage lazily and seal via 8/4-way SIMD in `flush_reactor_tx_queue()`.
        if (count == 1 && tls_active_udp_reactor_ == this &&
            !reactor_tx_slab_.empty() && specs[0].le.mode == 0) {
            const UdpSegmentSpec& sp = specs[0];
            const size_t total =
                m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + sp.pad.prefix_len +
                (sp.payload_len > 0 ? (sp.payload_len + m::TAG_LEN) : 0) +
                sp.pad.suffix_len;
            if (total <= kReactorTxSlotBytes) {
                if (reactor_tx_count_ >= kUdpIoBatchSize) {
                    flush_reactor_tx_queue();
                }
                if (sp.payload_len == 0) {
                    QueuedUdpDatagram& q = reactor_tx_meta_[reactor_tx_count_++];
                    q.peer = sess.peer();
                    q.len = total;
                    q.deferred_ack = true;
                    q.ack_sess = sess.shared_from_this();
                    q.ack_ke = tx_ke;
                    std::memcpy(q.meta32, sp.meta32, m::METADATA_LEN);
                    q.pad = sp.pad;
                    if (reactor_tx_count_ >= kUdpIoBatchSize) {
                        flush_reactor_tx_queue();
                    }
                    return SendStatus::Ok;
                }
                uint8_t nonce[m::NONCE_LEN];
                m::csprng_bytes(nonce, sizeof(nonce));
                shape_udp_nonce(nonce);
                sess.user_hint().apply(nonce);
                m::PacketSubkeyAead pkt_aead(tx_ke->key, nonce);
                uint8_t* p =
                    reactor_tx_slab_.data() + reactor_tx_count_ * kReactorTxSlotBytes;
                std::memcpy(p, nonce, m::NONCE_LEN);
                p += m::NONCE_LEN;
                if (!pkt_aead.seal_to(sp.meta32, m::METADATA_LEN, p)) {
                    return SendStatus::Fatal;
                }
                p += m::METADATA_LEN + m::TAG_LEN;
                if (sp.pad.prefix_len > 0) {
                    std::memcpy(p, sp.pad.prefix, sp.pad.prefix_len);
                    p += sp.pad.prefix_len;
                }
                if (!pkt_aead.seal_to(sp.payload, sp.payload_len, p)) {
                    return SendStatus::Fatal;
                }
                p += sp.payload_len + m::TAG_LEN;
                if (sp.pad.suffix_len > 0) {
                    std::memcpy(p, sp.pad.suffix, sp.pad.suffix_len);
                }
                QueuedUdpDatagram& q = reactor_tx_meta_[reactor_tx_count_++];
                q.peer = sess.peer();
                q.len = total;
                q.deferred_ack = false;
                if (reactor_tx_count_ >= kUdpIoBatchSize) {
                    flush_reactor_tx_queue();
                }
                return SendStatus::Ok;
            }
        }

        size_t offset = 0;
        while (offset < count) {
            const size_t batch = std::min(kMaxUdpTxBatch, count - offset);
            UdpTxBatchSlot* slot = acquire_udp_tx_slot();
            if (!slot) return SendStatus::Fatal;

            slot->peer = sess.peer();
            slot->count = batch;
            slot->next = nullptr;

            // 1. Batched CSPRNG + hoisted-template SHA-256 user hints + 4/8-way SIMD HChaCha20!
            alignas(16) uint8_t nonces[kMaxUdpTxBatch][m::NONCE_LEN];
            alignas(16) uint8_t nonces16[kMaxUdpTxBatch][16];
            alignas(16) uint8_t subkeys[kMaxUdpTxBatch][m::KEY_LEN];
            m::csprng_bytes(&nonces[0][0], batch * m::NONCE_LEN);
            for (size_t j = 0; j < batch; ++j) {
                shape_udp_nonce(nonces[j]);
            }

            sess.user_hint().apply_batch(nonces, batch, nonces16);

            const uint8_t* mkey = tx_ke->key;
            alignas(16) uint8_t pre_sealed_meta[kMaxUdpTxBatch][m::METADATA_LEN + m::TAG_LEN];
            size_t meta_sealed_cnt = 0;
            if (batch == 8) {
                m::hchacha20_subkey_batch8(mkey, nonces16, subkeys);
                alignas(16) uint8_t pm8[8][m::METADATA_LEN];
                for (size_t j = 0; j < 8; ++j) {
                    std::memcpy(pm8[j], specs[offset + j].meta32, m::METADATA_LEN);
                }
                m::chacha20_poly1305_seal_meta32_batch8(
                    subkeys, nonces, pm8, pre_sealed_meta);
                meta_sealed_cnt = 8;
            } else {
                if (batch >= 4) {
                    m::hchacha20_subkey_batch4(mkey, nonces16, subkeys);
                    alignas(16) uint8_t pm4[4][m::METADATA_LEN];
                    for (size_t j = 0; j < 4; ++j) {
                        std::memcpy(pm4[j], specs[offset + j].meta32,
                                    m::METADATA_LEN);
                    }
                    m::chacha20_poly1305_seal_meta32_batch4(
                        &subkeys[0], &nonces[0], pm4, &pre_sealed_meta[0]);
                    meta_sealed_cnt = 4;
                }
                const size_t rem = batch - meta_sealed_cnt;
                if (rem > 0) {
                    alignas(16) uint8_t n16_tail[4][16];
                    alignas(16) uint8_t nonces_tail[4][m::NONCE_LEN];
                    alignas(16) uint8_t sub_tail[4][m::KEY_LEN];
                    alignas(16) uint8_t pm4_tail[4][m::METADATA_LEN];
                    alignas(16) uint8_t sealed4_tail[4][m::METADATA_LEN + m::TAG_LEN];
                    for (size_t j = 0; j < 4; ++j) {
                        const size_t src_j =
                            (j < rem) ? (meta_sealed_cnt + j) : meta_sealed_cnt;
                        std::memcpy(n16_tail[j], nonces16[src_j], 16);
                        std::memcpy(nonces_tail[j], nonces[src_j], m::NONCE_LEN);
                        std::memcpy(pm4_tail[j], specs[offset + src_j].meta32,
                                    m::METADATA_LEN);
                    }
                    m::hchacha20_subkey_batch4(mkey, n16_tail, sub_tail);
                    m::chacha20_poly1305_seal_meta32_batch4(
                        sub_tail, nonces_tail, pm4_tail, sealed4_tail);
                    for (size_t j = 0; j < rem; ++j) {
                        std::memcpy(subkeys[meta_sealed_cnt + j], sub_tail[j],
                                    m::KEY_LEN);
                        std::memcpy(pre_sealed_meta[meta_sealed_cnt + j],
                                    sealed4_tail[j],
                                    m::METADATA_LEN + m::TAG_LEN);
                    }
                    meta_sealed_cnt = batch;
                }
            }

            // 3. Seal all `batch` datagrams zero-copy into `RefWireSlab` (shared with `Flight`!).
            bool seal_ok = true;
            for (size_t i = 0; i < batch; ++i) {
                const UdpSegmentSpec& sp = specs[offset + i];
                const size_t wire_pay =
                    (sp.le.mode != 0) ? sp.le.encoded_len : sp.payload_len;
                const size_t total =
                    m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                    sp.pad.prefix_len +
                    (sp.payload_len > 0 ? (wire_pay + m::TAG_LEN) : 0) +
                    sp.pad.suffix_len;
                if (total > m::RefWireSlab::kMaxWireBytes) [[unlikely]] {
                    seal_ok = false;
                    break;
                }

                m::RefWireSlabHandle sh = sp.slab;
                if (!sh) {
                    m::acquire_wire_slabs(wire_slab_pool_, &sh, 1);
                }
                m::RefWireSlab* ws = sh.get();
                uint8_t* p = ws->wire;
                std::memcpy(p, nonces[i], m::NONCE_LEN);
                p += m::NONCE_LEN;

                m::PacketSubkeyAead pkt_aead(
                    m::PacketSubkeyAead::PrecomputedSubkeyTag{}, subkeys[i],
                    nonces[i]);
                if (i < meta_sealed_cnt) {
                    std::memcpy(p, pre_sealed_meta[i],
                                m::METADATA_LEN + m::TAG_LEN);
                } else {
                    if (!pkt_aead.seal_to(sp.meta32, m::METADATA_LEN, p)) {
                        seal_ok = false;
                        break;
                    }
                }
                p += m::METADATA_LEN + m::TAG_LEN;
                if (sp.pad.prefix_len > 0) {
                    std::memcpy(p, sp.pad.prefix, sp.pad.prefix_len);
                    p += sp.pad.prefix_len;
                }
                ws->enc_payload_offset =
                    static_cast<uint16_t>(p - ws->wire);
                ws->payload_len =
                    static_cast<uint16_t>((sp.le.mode != 0) ? 0 : sp.payload_len);
                if (sp.payload_len > 0) {
                    if (sp.le.mode != 0) {
                        uint8_t ctmp[2048];
                        uint8_t tag[m::TAG_LEN];
                        if (sp.payload_len > sizeof(ctmp) ||
                            !pkt_aead.seal_scatter(sp.payload, sp.payload_len,
                                                   ctmp, tag) ||
                            !m::low_entropy_encode_to(
                                ctmp, sp.payload_len, sp.le.mode, sp.le.mask,
                                sp.le.rot, sp.le.pad_bit, p,
                                sp.le.encoded_len)) {
                            seal_ok = false;
                            break;
                        }
                        p += sp.le.encoded_len;
                        std::memcpy(p, tag, m::TAG_LEN);
                        p += m::TAG_LEN;
                    } else {
                        if (!pkt_aead.seal_to(sp.payload, sp.payload_len, p)) {
                            seal_ok = false;
                            break;
                        }
                        p += sp.payload_len + m::TAG_LEN;
                    }
                }
                if (sp.pad.suffix_len > 0) {
                    std::memcpy(p, sp.pad.suffix, sp.pad.suffix_len);
                }
                ws->wire_len = static_cast<uint16_t>(total);
                ws->sealed_ready.store(true, std::memory_order_release);
                slot->slabs[i] = std::move(sh);
            }

            if (!seal_ok) {
                for (size_t i = 0; i < batch; ++i) slot->slabs[i].reset();
                recycle_udp_tx_slots(slot, slot);
                return SendStatus::Fatal;
            }

            const SendStatus st = submit_or_drain_udp_slot(slot);
            if (st == SendStatus::Fatal) return SendStatus::Fatal;
            offset += batch;
        }
        return SendStatus::Ok;
    }

    SendStatus send_wire_segment(
        const MieruSession& sess,
        const std::shared_ptr<const WindowKeyEntry>& tx_ke,
        const uint8_t meta32[m::METADATA_LEN],
        const SegmentPadding& pad, const uint8_t* payload,
        size_t payload_len, const LowEntropyTxSpec* le = nullptr) {
        if (!is_alive()) return SendStatus::Fatal;
        if (is_tcp_) {
            TcpSegmentSpec spec;
            spec.hint = &sess.user_hint();
            std::memcpy(spec.meta32, meta32, m::METADATA_LEN);
            spec.pad = pad;
            spec.payload = payload;
            spec.payload_len = payload_len;
            if (le != nullptr) spec.le = *le;
            return send_tcp_batch(&spec, 1);
        }
        UdpSegmentSpec uspec;
        std::memcpy(uspec.meta32, meta32, m::METADATA_LEN);
        uspec.pad = pad;
        uspec.payload = payload;
        uspec.payload_len = payload_len;
        if (le != nullptr) uspec.le = *le;
        return send_udp_batch(sess, tx_ke, &uspec, 1);
    }

    void close_link() {
        if (!alive_.exchange(false, std::memory_order_acq_rel)) return;
        udp_tx_fatal_.store(true, std::memory_order_relaxed);
        close_link_locked_fd();
        signal_wake_pipe();

        // Wake any UDP slot waiters cleanly.
        {
            std::lock_guard<std::mutex> ulock(udp_combine_mu_);
            for (UdpTxBatchSlot* it = udp_q_head_; it != nullptr; it = it->next) {
                for (size_t i = 0; i < it->count; ++i) it->slabs[i].reset();
                it->count = 0;
            }
            if (udp_q_head_) {
                udp_q_tail_->next = udp_free_head_;
                udp_free_head_ = udp_q_head_;
                udp_q_head_ = udp_q_tail_ = nullptr;
            }
            udp_slot_cv_.notify_all();
        }
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        {
            std::lock_guard<std::mutex> slock(udp_socket_send_mu_);
            // Closing `ring_fd_` inside `shutdown()` synchronously drains all
            // kernel `SENDMSG_ZC` page refs BEFORE `udp_zc_slabs_.clear()`
            // releases `RefWireSlabHandle`s back to `wire_slab_pool_`.
            udp_tx_uring_.shutdown();
            udp_zc_slabs_.clear();
        }
#endif
        wire_slab_pool_->clear_and_release();

        std::vector<std::shared_ptr<MieruSession>> live;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            sessions_epoch_.fetch_add(1, std::memory_order_release);
            peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
                pctx.sessions.for_each([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                    if (auto s = w.lock()) live.push_back(std::move(s));
                });
                pctx.closing_sessions.for_each(
                    [&](uint32_t, std::shared_ptr<MieruSession>& s) {
                        if (s) live.push_back(std::move(s));
                    });
            });
            peers_.clear_and_release();
            token_to_session_.clear_and_release();
            open_session_count_.store(0, std::memory_order_relaxed);
            timer_heap_.clear();
            next_timer_top_ns_.store(INT64_MAX, std::memory_order_relaxed);
        }
        for (auto& s : live) {
            s->mark_link_dead();
        }
    }

    void enable_tcp_send_ready() noexcept {
        std::lock_guard<std::mutex> lock(send_mutex_);
        tcp_send_ready_ = true;
    }

    void begin_tcp_cork() noexcept {
        if (!is_tcp_) return;
        std::lock_guard<std::mutex> slock(send_mutex_);
        ++tcp_cork_depth_;
    }

    void end_tcp_cork() noexcept {
        if (!is_tcp_) return;
        bool dead = false;
        {
            std::lock_guard<std::mutex> slock(send_mutex_);
            if (tcp_cork_depth_ > 0) --tcp_cork_depth_;
            if (tcp_cork_depth_ == 0 && tcp_cork_filled_ > 0) {
                const int fd = fd_.load(std::memory_order_acquire);
                const size_t n = tcp_cork_filled_;
                tcp_cork_filled_ = 0;
                if (!is_alive() || fd < 0 ||
                    !write_all_fd(fd, tcp_tx_buf_.data(), n)) {
                    close_link_locked_fd();
                    dead = true;
                } else {
                    last_wire_activity_ns_.store(steady_now_ns(),
                                                 std::memory_order_relaxed);
                }
            }
        }
        if (dead) close_link();
    }

    // Zero-copy TCP Downlink scatter `::readv` + in-place `StreamAead` encryption:
    //   - Pre-reserves exact wire frame headers (`[nonce24?] + meta32 + tag16 + prefix`)
    //     and trailers (`tag16 + suffix`) for 4 x 32 KiB fragments directly inside
    //     `tcp_tx_buf_`, executes ONE `::readv(target_fd, iov, 4)` straight into
    //     those payload slots (0 intermediate `io_buf`!), and encrypts each filled
    //     fragment 100% in-place with zero byte gaps!
    bool recv_and_seal_tcp_downlink_direct(int target_fd, MieruSession& sess,
                                           bool& io_link_corked,
                                           ssize_t& out_plain_bytes,
                                           bool& out_eagain) {
        out_plain_bytes = 0;
        out_eagain = false;
        if (!is_tcp_ || !is_alive()) return false;

        bool link_dead = false;
        {
            std::lock_guard<std::mutex> slock(send_mutex_);
            const int carrier_fd = fd_.load(std::memory_order_acquire);
            if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
                return false;
            }
            if (!io_link_corked) {
                ++tcp_cork_depth_;
                io_link_corked = true;
            }
            if (tcp_cork_filled_ >= kFlatCombineFlushCap) {
                const size_t pending = tcp_cork_filled_;
                tcp_cork_filled_ = 0;
                if (!write_all_fd(carrier_fd, tcp_tx_buf_.data(), pending)) {
                    close_link_locked_fd();
                    link_dead = true;
                } else {
                    last_wire_activity_ns_.store(steady_now_ns(),
                                                 std::memory_order_relaxed);
                }
            }
            if (!link_dead) {
                static constexpr size_t kDirectSegs = 8;
                SegmentPadding pads[kDirectSegs];
                size_t frame_off[kDirectSegs + 1];
                size_t payload_off[kDirectSegs];
                frame_off[0] = tcp_cork_filled_;
                for (size_t b = 0; b < kDirectSegs; ++b) {
                    choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false,
                                   pads[b]);
                    const size_t nonce_hdr =
                        (b == 0 && !tcp_send_.has_nonce()) ? m::NONCE_LEN : 0;
                    payload_off[b] = frame_off[b] + nonce_hdr + m::METADATA_LEN +
                                     m::TAG_LEN + pads[b].prefix_len;
                    frame_off[b + 1] = payload_off[b] + m::DATA_FRAGMENT_MAX +
                                       m::TAG_LEN + pads[b].suffix_len;
                }

                const size_t need_cap =
                    std::max<size_t>(frame_off[kDirectSegs],
                                     kFlatCombineFlushCap + 275000);
                tcp_tx_buf_.ensure_capacity(need_cap, tcp_cork_filled_);

                uint8_t* base_ptr = tcp_tx_buf_.data();
                struct iovec iov[kDirectSegs];
                for (size_t b = 0; b < kDirectSegs; ++b) {
                    iov[b].iov_base = base_ptr + payload_off[b];
                    iov[b].iov_len = m::DATA_FRAGMENT_MAX;
                }

                ssize_t n = 0;
                do {
                    n = ::readv(target_fd, iov, static_cast<int>(kDirectSegs));
                } while (n < 0 && errno == EINTR);

                if (n == 0) {
                    return true;
                }
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        out_eagain = true;
                        return true;
                    }
                    return false;
                }

                const size_t total_plain = static_cast<size_t>(n);
                const size_t used_segs =
                    (total_plain + m::DATA_FRAGMENT_MAX - 1) /
                    m::DATA_FRAGMENT_MAX;
                const int64_t now_ns = steady_now_ns();
                uint8_t proto = 0;
                uint32_t base_seq = 0;
                uint32_t unack = 0;
                uint16_t win = 0;
                if (!sess.claim_tcp_downlink_batch(
                        static_cast<uint32_t>(used_segs), now_ns, proto,
                        base_seq, unack, win)) {
                    return false;
                }

                const uint32_t now_min = minutes_now_at(now_ns);
                const uint32_t sid = sess.id();
                const m::UserHintHasher& hint = sess.user_hint();
                uint8_t* frame_end = base_ptr + tcp_cork_filled_;

                uint8_t subkey[m::KEY_LEN];
                uint64_t first_lo64 = 0;
                if (used_segs >= 3 && tcp_send_.has_nonce() &&
                    tcp_send_.try_reserve_parallel_nonces(
                        used_segs * 2, subkey, first_lo64)) {
                    uint64_t meta_lo[kDirectSegs];
                    size_t chunk_lens[kDirectSegs];
                    alignas(16) uint8_t plain_meta[kDirectSegs][m::METADATA_LEN];
                    alignas(16) uint8_t
                        sealed_meta[kDirectSegs][m::METADATA_LEN + m::TAG_LEN];
                    size_t rem = total_plain;
                    for (size_t b = 0; b < used_segs; ++b) {
                        const size_t cl =
                            std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                        rem -= cl;
                        chunk_lens[b] = cl;
                        meta_lo[b] = first_lo64 + 2 * b;
                        encode_plain_data_meta32(
                            proto, now_min, sid,
                            base_seq + static_cast<uint32_t>(b), unack, win, 0,
                            pads[b].prefix_len, static_cast<uint16_t>(cl),
                            pads[b].suffix_len, plain_meta[b]);
                    }
                    seal_meta32_stream_batch(subkey, meta_lo, plain_meta,
                                             used_segs, sealed_meta);
                    for (size_t b = 0; b < used_segs; ++b) {
                        uint8_t* p = base_ptr + frame_off[b];
                        std::memcpy(p, sealed_meta[b],
                                    m::METADATA_LEN + m::TAG_LEN);
                        p += m::METADATA_LEN + m::TAG_LEN;
                        if (pads[b].prefix_len > 0) {
                            std::memcpy(p, pads[b].prefix, pads[b].prefix_len);
                        }
                        uint8_t* suf_dst =
                            base_ptr + payload_off[b] + chunk_lens[b] +
                            m::TAG_LEN;
                        if (pads[b].suffix_len > 0) {
                            std::memcpy(suf_dst, pads[b].suffix,
                                        pads[b].suffix_len);
                        }
                        frame_end = suf_dst + pads[b].suffix_len;
                    }
                    const size_t min_par = (total_plain >= 98304) ? 3 : 17;
                    ParallelCryptoPool::instance().try_parallel_for(
                        used_segs, min_par, [&](size_t b, size_t e) noexcept {
                            for (size_t k = b; k < e; ++k) {
                                m::StreamAead::seal_reserved_inplace(
                                    subkey, first_lo64 + 2 * k + 1,
                                    base_ptr + payload_off[k], chunk_lens[k]);
                            }
                        });
                } else {
                    uint8_t meta32[m::METADATA_LEN];
                    size_t rem = total_plain;
                    for (size_t b = 0; b < used_segs; ++b) {
                        const size_t chunk_len =
                            std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                        rem -= chunk_len;
                        encode_plain_data_meta32(
                            proto, now_min, sid,
                            base_seq + static_cast<uint32_t>(b), unack, win, 0,
                            pads[b].prefix_len,
                            static_cast<uint16_t>(chunk_len),
                            pads[b].suffix_len, meta32);
                        if (!tcp_send_.seal_frame_inplace(
                                hint, meta32, pads[b].prefix,
                                pads[b].prefix_len, chunk_len, pads[b].suffix,
                                pads[b].suffix_len, base_ptr + frame_off[b],
                                frame_end)) {
                            close_link_locked_fd();
                            link_dead = true;
                            break;
                        }
                    }
                }

                if (!link_dead) {
                    tcp_cork_filled_ =
                        static_cast<size_t>(frame_end - base_ptr);
                    out_plain_bytes = n;
                    sess.credit_adopted_downlink(total_plain);
                    if (tcp_cork_filled_ >= kFlatCombineFlushCap ||
                        tcp_cork_depth_ == 0) {
                        const size_t flush_n = tcp_cork_filled_;
                        tcp_cork_filled_ = 0;
                        if (!write_all_fd(carrier_fd, base_ptr, flush_n)) {
                            close_link_locked_fd();
                            link_dead = true;
                        } else {
                            last_wire_activity_ns_.store(
                                now_ns, std::memory_order_relaxed);
                        }
                    }
                }
            }
        }
        if (link_dead) {
            close_link();
            return false;
        }
        return true;
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    struct TcpDownlinkUringItem {
        uint64_t entry_id{0};
        int target_fd{-1};
        MieruSession* sess{nullptr};
        ssize_t n_plain{0};
        bool got_eagain{false};
        bool ok{false};
    };

    struct TcpPbufDownlinkItem {
        uint64_t entry_id{0};
        MieruSession* sess{nullptr};
        uint8_t* pbuf_data{nullptr};  // 128B headroom BEFORE, 64B tailroom AFTER!
        uint32_t n_plain{0};
        uint16_t bid{0};
        bool ok{false};
    };

    // True Proactor zero-copy TCP downlink sealer & `IORING_OP_WRITEV` writer:
    //   - Data was ALREADY placed into `pbuf_data` (`[+128 .. +128+n_plain)`) by
    //     kernel `IORING_OP_RECV | MULTISHOT | BUFFER_SELECT` (0 `::readv`!).
    //   - Seals every PBUF_RING buffer 100% in-place (0 `memcpy`!) and submits
    //     all sealed slices across the wave in ONE `IORING_OP_WRITEV` (0 `::send`!).
    void seal_and_send_tcp_pbuf_batch(m::LinuxIoUring& ring,
                                      TcpPbufDownlinkItem* items,
                                      size_t count) {
        if (count == 0) return;
        if (!is_tcp_ || !is_alive() || !ring.available()) {
            for (size_t i = 0; i < count; ++i) items[i].ok = false;
            return;
        }

        static constexpr size_t kDummy = 0;
        (void)kDummy;
        (void)ring;
        bool link_dead = false;
        {
            std::lock_guard<std::mutex> slock(send_mutex_);
            const int carrier_fd = fd_.load(std::memory_order_acquire);
            if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
                for (size_t i = 0; i < count; ++i) items[i].ok = false;
                return;
            }

            const int64_t now_ns = steady_now_ns();
            const uint32_t now_min = minutes_now_at(now_ns);
            struct iovec iovs[65];
            size_t niov = 0;
            size_t total_wire = 0;

            if (tcp_cork_filled_ > 0) {
                iovs[niov].iov_base = tcp_tx_buf_.data();
                iovs[niov].iov_len = tcp_cork_filled_;
                total_wire += tcp_cork_filled_;
                ++niov;
                tcp_cork_filled_ = 0;
            }

            // Write directly on the shard thread via `::writev` instead of a
            // synchronous `IORING_OP_WRITEV + submit_and_drain_matching` on
            // the blocking `carrier_fd`, which avoids extra `io_uring_enter`
            // syscalls and `io-wq` kernel-worker punting under real-WAN
            // TCP send-buffer backpressure.
            auto flush_iovs = [&]() -> bool {
                if (niov == 0 || total_wire == 0) return true;
                if (!write_all_iov_fd(carrier_fd, iovs, niov)) {
                    return false;
                }
                last_wire_activity_ns_.store(now_ns, std::memory_order_relaxed);
                niov = 0;
                total_wire = 0;
                return true;
            };

            size_t idx = 0;
            while (idx < count && !link_dead) {
                if (count - idx >= 4 && tcp_send_.has_nonce() && niov <= 32) {
                    static constexpr size_t kMaxPbufPar = 32;
                    size_t v_idx[kMaxPbufPar];
                    SegmentPadding v_pad[kMaxPbufPar];
                    uint8_t* v_fstart[kMaxPbufPar];
                    size_t v_wlen[kMaxPbufPar];
                    alignas(16) uint8_t v_meta[kMaxPbufPar][m::METADATA_LEN];
                    size_t vcnt = 0;
                    size_t sum_plain = 0;
                    const size_t scan_end =
                        std::min(count, idx + std::min<size_t>(kMaxPbufPar, 64 - niov));
                    for (; idx < scan_end; ++idx) {
                        auto& it = items[idx];
                        if (!it.sess || !it.pbuf_data || it.n_plain == 0 ||
                            it.n_plain > m::DATA_FRAGMENT_MAX) {
                            it.ok = false;
                            continue;
                        }
                        uint8_t proto = 0;
                        uint32_t base_seq = 0;
                        uint32_t unack = 0;
                        uint16_t win = 0;
                        if (!it.sess->claim_tcp_downlink_batch(
                                1, now_ns, proto, base_seq, unack, win)) {
                            it.ok = false;
                            continue;
                        }
                        choose_padding(true, mtu_, it.n_plain, false,
                                       v_pad[vcnt]);
                        const size_t hdr_len = m::METADATA_LEN + m::TAG_LEN +
                                               v_pad[vcnt].prefix_len;
                        v_fstart[vcnt] = it.pbuf_data - hdr_len;
                        v_wlen[vcnt] = hdr_len + it.n_plain + m::TAG_LEN +
                                       v_pad[vcnt].suffix_len;
                        encode_plain_data_meta32(
                            proto, now_min, it.sess->id(), base_seq, unack, win,
                            0, v_pad[vcnt].prefix_len,
                            static_cast<uint16_t>(it.n_plain),
                            v_pad[vcnt].suffix_len, v_meta[vcnt]);
                        v_idx[vcnt++] = idx;
                        sum_plain += it.n_plain;
                    }

                    uint8_t subkey[m::KEY_LEN];
                    uint64_t first_lo64 = 0;
                    if (vcnt > 0 &&
                        tcp_send_.try_reserve_parallel_nonces(
                            vcnt * 2, subkey, first_lo64)) {
                        uint64_t meta_lo[kMaxPbufPar];
                        alignas(16) uint8_t
                            sealed_meta[kMaxPbufPar][m::METADATA_LEN + m::TAG_LEN];
                        for (size_t k = 0; k < vcnt; ++k) {
                            meta_lo[k] = first_lo64 + 2 * k;
                        }
                        seal_meta32_stream_batch(subkey, meta_lo, v_meta, vcnt,
                                                 sealed_meta);
                        for (size_t k = 0; k < vcnt; ++k) {
                            auto& it = items[v_idx[k]];
                            uint8_t* p = v_fstart[k];
                            std::memcpy(p, sealed_meta[k],
                                        m::METADATA_LEN + m::TAG_LEN);
                            if (v_pad[k].prefix_len > 0) {
                                std::memcpy(p + m::METADATA_LEN + m::TAG_LEN,
                                            v_pad[k].prefix,
                                            v_pad[k].prefix_len);
                            }
                            if (v_pad[k].suffix_len > 0) {
                                std::memcpy(it.pbuf_data + it.n_plain +
                                                m::TAG_LEN,
                                            v_pad[k].suffix,
                                            v_pad[k].suffix_len);
                            }
                            it.ok = true;
                            it.sess->credit_adopted_downlink(it.n_plain);
                            iovs[niov].iov_base = v_fstart[k];
                            iovs[niov].iov_len = v_wlen[k];
                            total_wire += v_wlen[k];
                            ++niov;
                        }
                        const size_t min_par = (sum_plain >= 98304) ? 4 : 65;
                        ParallelCryptoPool::instance().try_parallel_for(
                            vcnt, min_par, [&](size_t b, size_t e) noexcept {
                                for (size_t k = b; k < e; ++k) {
                                    auto& it = items[v_idx[k]];
                                    m::StreamAead::seal_reserved_inplace(
                                        subkey, first_lo64 + 2 * k + 1,
                                        it.pbuf_data, it.n_plain);
                                }
                            });
                        if (niov >= 64 || total_wire >= kFlatCombineFlushCap) {
                            if (!flush_iovs()) {
                                close_link_locked_fd();
                                link_dead = true;
                                break;
                            }
                        }
                        continue;
                    }
                    // Fallback if 64-bit nonce wrapped (1 in 2^64): seal sequentially.
                    for (size_t k = 0; k < vcnt && !link_dead; ++k) {
                        auto& it = items[v_idx[k]];
                        uint8_t* fend = v_fstart[k];
                        if (!tcp_send_.seal_frame_inplace(
                                it.sess->user_hint(), v_meta[k], v_pad[k].prefix,
                                v_pad[k].prefix_len, it.n_plain, v_pad[k].suffix,
                                v_pad[k].suffix_len, v_fstart[k], fend)) {
                            close_link_locked_fd();
                            link_dead = true;
                            it.ok = false;
                            break;
                        }
                        it.ok = true;
                        it.sess->credit_adopted_downlink(it.n_plain);
                        const size_t wlen =
                            static_cast<size_t>(fend - v_fstart[k]);
                        iovs[niov].iov_base = v_fstart[k];
                        iovs[niov].iov_len = wlen;
                        total_wire += wlen;
                        ++niov;
                    }
                    if (!link_dead &&
                        (niov >= 64 || total_wire >= kFlatCombineFlushCap) &&
                        !flush_iovs()) {
                        close_link_locked_fd();
                        link_dead = true;
                    }
                    continue;
                }

                uint8_t meta32[m::METADATA_LEN];
                auto& it = items[idx++];
                if (!it.sess || !it.pbuf_data || it.n_plain == 0 ||
                    it.n_plain > m::DATA_FRAGMENT_MAX) {
                    it.ok = false;
                    continue;
                }
                uint8_t proto = 0;
                uint32_t base_seq = 0;
                uint32_t unack = 0;
                uint16_t win = 0;
                if (!it.sess->claim_tcp_downlink_batch(1, now_ns, proto,
                                                       base_seq, unack, win)) {
                    it.ok = false;
                    continue;
                }
                SegmentPadding pad;
                choose_padding(true, mtu_, it.n_plain, false, pad);
                const size_t nonce_hdr =
                    !tcp_send_.has_nonce() ? m::NONCE_LEN : 0u;
                const size_t hdr_len = nonce_hdr + m::METADATA_LEN +
                                       m::TAG_LEN + pad.prefix_len;
                uint8_t* frame_start = it.pbuf_data - hdr_len;
                uint8_t* frame_end = frame_start;
                encode_plain_data_meta32(
                    proto, now_min, it.sess->id(), base_seq, unack, win, 0,
                    pad.prefix_len, static_cast<uint16_t>(it.n_plain),
                    pad.suffix_len, meta32);
                if (!tcp_send_.seal_frame_inplace(
                        it.sess->user_hint(), meta32, pad.prefix,
                        pad.prefix_len, it.n_plain, pad.suffix, pad.suffix_len,
                        frame_start, frame_end)) {
                    close_link_locked_fd();
                    link_dead = true;
                    it.ok = false;
                    break;
                }
                it.ok = true;
                it.sess->credit_adopted_downlink(it.n_plain);
                const size_t wlen = static_cast<size_t>(frame_end - frame_start);
                iovs[niov].iov_base = frame_start;
                iovs[niov].iov_len = wlen;
                total_wire += wlen;
                ++niov;
                if (niov >= 64 || total_wire >= kFlatCombineFlushCap) {
                    if (!flush_iovs()) {
                        close_link_locked_fd();
                        link_dead = true;
                        break;
                    }
                }
            }
            if (!link_dead && niov > 0) {
                if (!flush_iovs()) {
                    close_link_locked_fd();
                    link_dead = true;
                }
            }
        }
        if (link_dead) {
            for (size_t i = 0; i < count; ++i) items[i].ok = false;
            close_link();
        }
    }

    // Linux `io_uring` multi-stream batched TCP downlink reader & in-place sealer:
    //   - Reserves disjoint 2 x 32 KiB headroom regions inside `tcp_tx_buf_` for
    //     `count` ready target TCP sockets sharing this carrier link, submits ALL
    //     `count` `IORING_OP_READV` operations in ONE `io_uring_enter` transition,
    //     seals every filled fragment 100% in-place, and scatters all sealed
    //     regions (+ any prior `tcp_cork_filled_`) to `carrier_fd` in ONE `::writev`!
    void recv_and_seal_tcp_downlink_uring_batch(m::LinuxIoUring& ring,
                                                TcpDownlinkUringItem* items,
                                                size_t count) {
        if (count == 0) return;
        if (!is_tcp_ || !is_alive() || !ring.available()) {
            for (size_t i = 0; i < count; ++i) items[i].ok = false;
            return;
        }

        static constexpr size_t kMaxStreamsPerBatch = 8;
        static constexpr size_t kSegsPerStream = 4;  // 64 KiB/stream, matching epoll kDirectSegs
        static constexpr uint64_t kBatchReadTag = 0x7264'0000'0000'0000ULL;

        bool link_dead = false;
        {
            std::lock_guard<std::mutex> slock(send_mutex_);
            const int carrier_fd = fd_.load(std::memory_order_acquire);
            if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
                for (size_t i = 0; i < count; ++i) items[i].ok = false;
                return;
            }

            size_t pos = 0;
            while (pos < count && !link_dead) {
                const size_t batch =
                    std::min<size_t>(kMaxStreamsPerBatch, count - pos);
                if (tcp_cork_filled_ >= kFlatCombineFlushCap) {
                    const size_t pending = tcp_cork_filled_;
                    tcp_cork_filled_ = 0;
                    if (!write_all_fd(carrier_fd, tcp_tx_buf_.data(),
                                      pending)) {
                        close_link_locked_fd();
                        link_dead = true;
                        break;
                    }
                    last_wire_activity_ns_.store(steady_now_ns(),
                                                 std::memory_order_relaxed);
                }

                // If `tcp_send_` has not yet bound its first 24B stream nonce,
                // handle the very first stream via the single-stream path so
                // all batched regions have deterministic 0-byte nonce headers.
                if (!tcp_send_.has_nonce()) {
                    ++tcp_cork_depth_;
                    items[pos].ok = recv_and_seal_tcp_downlink_direct_locked(
                        carrier_fd, items[pos].target_fd, *items[pos].sess,
                        items[pos].n_plain, items[pos].got_eagain, link_dead);
                    --tcp_cork_depth_;
                    ++pos;
                    continue;
                }

                SegmentPadding pads[kMaxStreamsPerBatch][kSegsPerStream];
                size_t frame_off[kMaxStreamsPerBatch][kSegsPerStream + 1];
                size_t payload_off[kMaxStreamsPerBatch][kSegsPerStream];
                size_t cursor = (tcp_cork_filled_ + 63u) & ~size_t(63u);
                for (size_t s = 0; s < batch; ++s) {
                    frame_off[s][0] = cursor;
                    for (size_t b = 0; b < kSegsPerStream; ++b) {
                        choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false,
                                       pads[s][b]);
                        payload_off[s][b] = frame_off[s][b] + m::METADATA_LEN +
                                            m::TAG_LEN + pads[s][b].prefix_len;
                        frame_off[s][b + 1] = payload_off[s][b] +
                                              m::DATA_FRAGMENT_MAX +
                                              m::TAG_LEN +
                                              pads[s][b].suffix_len;
                    }
                    cursor = (frame_off[s][kSegsPerStream] + 63u) & ~size_t(63u);
                }

                tcp_tx_buf_.ensure_capacity(
                    std::max<size_t>(cursor, kFlatCombineFlushCap + 140000),
                    tcp_cork_filled_);
                uint8_t* base_ptr = tcp_tx_buf_.data();

                struct iovec read_iovs[kMaxStreamsPerBatch][kSegsPerStream];
                struct msghdr read_mhs[kMaxStreamsPerBatch]{};
                size_t queued_reads = 0;
                for (size_t s = 0; s < batch; ++s) {
                    for (size_t b = 0; b < kSegsPerStream; ++b) {
                        read_iovs[s][b].iov_base =
                            base_ptr + payload_off[s][b];
                        read_iovs[s][b].iov_len = m::DATA_FRAGMENT_MAX;
                    }
                    read_mhs[s].msg_iov = read_iovs[s];
                    read_mhs[s].msg_iovlen = kSegsPerStream;
                    if (ring.prep_recvmsg(items[pos + s].target_fd,
                                          &read_mhs[s], recv_flags_nowait(),
                                          kBatchReadTag | s)) {
                        ++queued_reads;
                    }
                }

                int32_t cqe_res[kMaxStreamsPerBatch];
                for (size_t s = 0; s < batch; ++s) cqe_res[s] = -EIO;
                const bool drained = ring.submit_and_drain_matching(
                    queued_reads,
                    [&](const m::uring_abi::Cqe& c) noexcept {
                        return (c.user_data & 0xFFFF'0000'0000'0000ULL) ==
                               kBatchReadTag;
                    },
                    [&](const m::uring_abi::Cqe& c) noexcept {
                        const size_t idx =
                            static_cast<size_t>(c.user_data & 0xFFu);
                        if (idx < batch) cqe_res[idx] = c.res;
                    },
                    [&](const m::uring_abi::Cqe& c) noexcept {
                        defer_shard_cqe(c);
                    });
                if (!drained) {
                    for (size_t s = pos; s < count; ++s) items[s].ok = false;
                    close_link_locked_fd();
                    link_dead = true;
                    break;
                }

                struct iovec out_iov[kMaxStreamsPerBatch + 1];
                size_t out_iov_cnt = 0;
                if (tcp_cork_filled_ > 0) {
                    out_iov[out_iov_cnt++] =
                        iovec{base_ptr, tcp_cork_filled_};
                    tcp_cork_filled_ = 0;
                }

                const int64_t now_ns = steady_now_ns();
                const uint32_t now_min = minutes_now_at(now_ns);
                uint8_t meta32[m::METADATA_LEN];

                for (size_t s = 0; s < batch; ++s) {
                    auto& it = items[pos + s];
                    const int32_t r = cqe_res[s];
                    if (r == 0) {
                        it.ok = true;
                        it.n_plain = 0;
                        continue;
                    }
                    if (r < 0) {
                        if (r == -EAGAIN || r == -EWOULDBLOCK ||
                            r == -EINTR) {
                            it.ok = true;
                            it.got_eagain = true;
                        } else {
                            it.ok = false;
                        }
                        continue;
                    }

                    const size_t total_plain = static_cast<size_t>(r);
                    const size_t used_segs =
                        (total_plain + m::DATA_FRAGMENT_MAX - 1) /
                        m::DATA_FRAGMENT_MAX;
                    uint8_t proto = 0;
                    uint32_t base_seq = 0;
                    uint32_t unack = 0;
                    uint16_t win = 0;
                    if (!it.sess->claim_tcp_downlink_batch(
                            static_cast<uint32_t>(used_segs), now_ns, proto,
                            base_seq, unack, win)) {
                        it.ok = false;
                        continue;
                    }

                    const uint32_t sid = it.sess->id();
                    const m::UserHintHasher& hint = it.sess->user_hint();
                    uint8_t* region_start = base_ptr + frame_off[s][0];
                    uint8_t* frame_end = region_start;
                    size_t rem = total_plain;
                    for (size_t b = 0; b < used_segs; ++b) {
                        const size_t chunk_len =
                            std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                        rem -= chunk_len;
                        encode_plain_data_meta32(
                            proto, now_min, sid,
                            base_seq + static_cast<uint32_t>(b), unack, win, 0,
                            pads[s][b].prefix_len,
                            static_cast<uint16_t>(chunk_len),
                            pads[s][b].suffix_len, meta32);
                        if (!tcp_send_.seal_frame_inplace(
                                hint, meta32, pads[s][b].prefix,
                                pads[s][b].prefix_len, chunk_len,
                                pads[s][b].suffix, pads[s][b].suffix_len,
                                base_ptr + frame_off[s][b], frame_end)) {
                            close_link_locked_fd();
                            link_dead = true;
                            break;
                        }
                    }
                    if (link_dead) break;
                    it.ok = true;
                    it.n_plain = static_cast<ssize_t>(total_plain);
                    it.sess->credit_adopted_downlink(total_plain);
                    out_iov[out_iov_cnt++] = iovec{
                        region_start,
                        static_cast<size_t>(frame_end - region_start)};
                }

                if (!link_dead && out_iov_cnt > 0) {
                    if (!write_all_iov_fd(carrier_fd, out_iov, out_iov_cnt)) {
                        close_link_locked_fd();
                        link_dead = true;
                    } else {
                        last_wire_activity_ns_.store(
                            now_ns, std::memory_order_relaxed);
                    }
                }
                if (link_dead) {
                    for (size_t s = pos; s < count; ++s) items[s].ok = false;
                    break;
                }
                pos += batch;
            }
        }
        if (link_dead) {
            close_link();
        }
    }

    static inline thread_local m::SmallVec<m::uring_abi::Cqe, 32>*
        tls_deferred_shard_cqes_ = nullptr;
    static void defer_shard_cqe(const m::uring_abi::Cqe& c) noexcept {
        if (tls_deferred_shard_cqes_) {
            tls_deferred_shard_cqes_->push_back(c);
        }
    }
#endif

private:
    static void seal_meta32_stream_batch(
        const uint8_t subkey[m::KEY_LEN], const uint64_t* meta_lo64,
        const uint8_t (*plain_meta)[m::METADATA_LEN], size_t count,
        uint8_t (*out_sealed)[m::METADATA_LEN + m::TAG_LEN]) noexcept {
        if (count == 0) return;
        alignas(16) uint8_t sub8[8][m::KEY_LEN];
        const size_t fill_sub = std::min<size_t>(count >= 4 ? (count >= 8 ? 8 : 4) : 0, 8);
        for (size_t j = 0; j < fill_sub; ++j) {
            std::memcpy(sub8[j], subkey, m::KEY_LEN);
        }
        size_t pos = 0;
        while (pos + 8 <= count) {
            alignas(16) uint8_t non8[8][m::NONCE_LEN]{};
            for (size_t j = 0; j < 8; ++j) {
                const uint64_t v = meta_lo64[pos + j];
                for (int b = 7; b >= 0; --b) {
                    non8[j][16 + (7 - b)] = static_cast<uint8_t>((v >> (b * 8)) & 0xFFu);
                }
            }
            m::chacha20_poly1305_seal_meta32_batch8(
                sub8, non8, plain_meta + pos, out_sealed + pos);
            pos += 8;
        }
        if (pos + 4 <= count) {
            alignas(16) uint8_t non4[4][m::NONCE_LEN]{};
            for (size_t j = 0; j < 4; ++j) {
                const uint64_t v = meta_lo64[pos + j];
                for (int b = 7; b >= 0; --b) {
                    non4[j][16 + (7 - b)] = static_cast<uint8_t>((v >> (b * 8)) & 0xFFu);
                }
            }
            m::chacha20_poly1305_seal_meta32_batch4(
                sub8, non4, plain_meta + pos, out_sealed + pos);
            pos += 4;
        }
        for (; pos < count; ++pos) {
            uint8_t* dst = out_sealed[pos];
            m::StreamAead::seal_reserved_into(
                subkey, meta_lo64[pos], plain_meta[pos], m::METADATA_LEN, dst);
        }
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    bool recv_and_seal_tcp_downlink_direct_locked(int carrier_fd,
                                                  int target_fd,
                                                  MieruSession& sess,
                                                  ssize_t& out_plain_bytes,
                                                  bool& out_eagain,
                                                  bool& out_link_dead) {
        out_plain_bytes = 0;
        out_eagain = false;
        static constexpr size_t kDirectSegs = 8;
        SegmentPadding pads[kDirectSegs];
        size_t frame_off[kDirectSegs + 1];
        size_t payload_off[kDirectSegs];
        frame_off[0] = tcp_cork_filled_;
        for (size_t b = 0; b < kDirectSegs; ++b) {
            choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false, pads[b]);
            const size_t nonce_hdr =
                (b == 0 && !tcp_send_.has_nonce()) ? m::NONCE_LEN : 0;
            payload_off[b] = frame_off[b] + nonce_hdr + m::METADATA_LEN +
                             m::TAG_LEN + pads[b].prefix_len;
            frame_off[b + 1] = payload_off[b] + m::DATA_FRAGMENT_MAX +
                               m::TAG_LEN + pads[b].suffix_len;
        }
        tcp_tx_buf_.ensure_capacity(
            std::max<size_t>(frame_off[kDirectSegs],
                             kFlatCombineFlushCap + 275000),
            tcp_cork_filled_);
        uint8_t* base_ptr = tcp_tx_buf_.data();
        struct iovec iov[kDirectSegs];
        for (size_t b = 0; b < kDirectSegs; ++b) {
            iov[b].iov_base = base_ptr + payload_off[b];
            iov[b].iov_len = m::DATA_FRAGMENT_MAX;
        }
        ssize_t n = 0;
        do {
            n = ::readv(target_fd, iov, static_cast<int>(kDirectSegs));
        } while (n < 0 && errno == EINTR);
        if (n == 0) return true;
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                out_eagain = true;
                return true;
            }
            return false;
        }
        const size_t total_plain = static_cast<size_t>(n);
        const size_t used_segs =
            (total_plain + m::DATA_FRAGMENT_MAX - 1) / m::DATA_FRAGMENT_MAX;
        const int64_t now_ns = steady_now_ns();
        uint8_t proto = 0;
        uint32_t base_seq = 0;
        uint32_t unack = 0;
        uint16_t win = 0;
        if (!sess.claim_tcp_downlink_batch(static_cast<uint32_t>(used_segs),
                                           now_ns, proto, base_seq, unack,
                                           win)) {
            return false;
        }
        const uint32_t now_min = minutes_now_at(now_ns);
        const uint32_t sid = sess.id();
        const m::UserHintHasher& hint = sess.user_hint();
        uint8_t* frame_end = base_ptr + tcp_cork_filled_;

        uint8_t subkey[m::KEY_LEN];
        uint64_t first_lo64 = 0;
        if (used_segs >= 3 && tcp_send_.has_nonce() &&
            tcp_send_.try_reserve_parallel_nonces(used_segs * 2, subkey,
                                                  first_lo64)) {
            uint64_t meta_lo[kDirectSegs];
            size_t chunk_lens[kDirectSegs];
            alignas(16) uint8_t plain_meta[kDirectSegs][m::METADATA_LEN];
            alignas(16) uint8_t
                sealed_meta[kDirectSegs][m::METADATA_LEN + m::TAG_LEN];
            size_t rem = total_plain;
            for (size_t b = 0; b < used_segs; ++b) {
                const size_t cl = std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                rem -= cl;
                chunk_lens[b] = cl;
                meta_lo[b] = first_lo64 + 2 * b;
                encode_plain_data_meta32(
                    proto, now_min, sid, base_seq + static_cast<uint32_t>(b),
                    unack, win, 0, pads[b].prefix_len,
                    static_cast<uint16_t>(cl), pads[b].suffix_len,
                    plain_meta[b]);
            }
            seal_meta32_stream_batch(subkey, meta_lo, plain_meta, used_segs,
                                     sealed_meta);
            for (size_t b = 0; b < used_segs; ++b) {
                uint8_t* p = base_ptr + frame_off[b];
                std::memcpy(p, sealed_meta[b], m::METADATA_LEN + m::TAG_LEN);
                p += m::METADATA_LEN + m::TAG_LEN;
                if (pads[b].prefix_len > 0) {
                    std::memcpy(p, pads[b].prefix, pads[b].prefix_len);
                }
                uint8_t* suf_dst =
                    base_ptr + payload_off[b] + chunk_lens[b] + m::TAG_LEN;
                if (pads[b].suffix_len > 0) {
                    std::memcpy(suf_dst, pads[b].suffix, pads[b].suffix_len);
                }
                frame_end = suf_dst + pads[b].suffix_len;
            }
            const size_t min_par = (total_plain >= 98304) ? 3 : 17;
            ParallelCryptoPool::instance().try_parallel_for(
                used_segs, min_par, [&](size_t b, size_t e) noexcept {
                    for (size_t k = b; k < e; ++k) {
                        m::StreamAead::seal_reserved_inplace(
                            subkey, first_lo64 + 2 * k + 1,
                            base_ptr + payload_off[k], chunk_lens[k]);
                    }
                });
        } else {
            uint8_t meta32[m::METADATA_LEN];
            size_t rem = total_plain;
            for (size_t b = 0; b < used_segs; ++b) {
                const size_t chunk_len =
                    std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                rem -= chunk_len;
                encode_plain_data_meta32(
                    proto, now_min, sid, base_seq + static_cast<uint32_t>(b),
                    unack, win, 0, pads[b].prefix_len,
                    static_cast<uint16_t>(chunk_len), pads[b].suffix_len,
                    meta32);
                if (!tcp_send_.seal_frame_inplace(
                        hint, meta32, pads[b].prefix, pads[b].prefix_len,
                        chunk_len, pads[b].suffix, pads[b].suffix_len,
                        base_ptr + frame_off[b], frame_end)) {
                    close_link_locked_fd();
                    out_link_dead = true;
                    return false;
                }
            }
        }
        tcp_cork_filled_ = static_cast<size_t>(frame_end - base_ptr);
        out_plain_bytes = n;
        sess.credit_adopted_downlink(total_plain);
        if (tcp_cork_filled_ >= kFlatCombineFlushCap || tcp_cork_depth_ == 0) {
            const size_t flush_n = tcp_cork_filled_;
            tcp_cork_filled_ = 0;
            if (!write_all_fd(carrier_fd, base_ptr, flush_n)) {
                close_link_locked_fd();
                out_link_dead = true;
                return false;
            }
            last_wire_activity_ns_.store(now_ns, std::memory_order_relaxed);
        }
        return true;
    }
#endif

    struct TcpCombineNode {
        const TcpSegmentSpec* specs{nullptr};
        size_t count{0};
        size_t next_idx{0};
        SendStatus result{SendStatus::Ok};
        bool done{false};
        std::condition_variable* cv{nullptr};
        TcpCombineNode* next{nullptr};
    };

    struct PeerIdentity {
        std::shared_ptr<const WindowKeyEntry> key_entry;
        std::shared_ptr<UserWindowKeyCache> key_cache;
        std::string username;
        std::string email;
        m::UserHintHasher hint;
        std::weak_ptr<void> gen;

        bool is_gen_alive(Role role) const noexcept {
            return role == Role::Client || !gen.expired();
        }
    };

    struct PeerContext {
        static constexpr size_t kMaxExtraIdentities = 8;
        std::shared_ptr<const PeerIdentity> primary_id;
        std::shared_ptr<const PeerIdentity> secondary_id;
        std::vector<std::shared_ptr<const PeerIdentity>> extra_ids;

        m::FlatHashMap<uint32_t, std::weak_ptr<MieruSession>> sessions;
        m::FlatHashMap<uint32_t, std::shared_ptr<MieruSession>> closing_sessions;
        m::FlatHashMap<uint32_t, int64_t> retired;
        int64_t last_seen_ns{0};

        static bool same_user_identity(
            const PeerIdentity& id,
            const std::shared_ptr<UserWindowKeyCache>& kc,
            const std::string& uname) noexcept {
            if (kc && id.key_cache) {
                return id.key_cache.get() == kc.get();
            }
            return id.username == uname;
        }

        bool identity_has_active_session(const PeerIdentity& id) {
            bool active = false;
            sessions.for_each([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                if (active) return;
                if (auto s = w.lock(); s && !s->is_closed()) {
                    if ((id.key_cache &&
                         s->key_cache().get() == id.key_cache.get()) ||
                        s->username() == id.username) {
                        active = true;
                    }
                }
            });
            if (active) return true;
            closing_sessions.for_each(
                [&](uint32_t, std::shared_ptr<MieruSession>& s) {
                    if (active || !s || s->is_closed()) return;
                    if ((id.key_cache &&
                         s->key_cache().get() == id.key_cache.get()) ||
                        s->username() == id.username) {
                        active = true;
                    }
                });
            return active;
        }

        void bind_authenticated_key(
            const std::shared_ptr<const WindowKeyEntry>& ke,
            const std::shared_ptr<UserWindowKeyCache>& kc,
            const std::string& uname, const m::UserHintHasher& hint,
            const std::string& email, const std::weak_ptr<void>& gen) {
            if (primary_id && same_user_identity(*primary_id, kc, uname)) {
                if (primary_id->key_entry &&
                    primary_id->key_entry->key_equals(ke->key) &&
                    primary_id->key_cache == kc &&
                    !primary_id->gen.expired()) {
                    return;
                }
                primary_id = std::make_shared<PeerIdentity>(
                    PeerIdentity{ke, kc, uname, email, hint, gen});
                return;
            }

            if (secondary_id && same_user_identity(*secondary_id, kc, uname)) {
                secondary_id.reset();
            }
            extra_ids.erase(
                std::remove_if(extra_ids.begin(), extra_ids.end(),
                               [&](const std::shared_ptr<const PeerIdentity>& e) {
                                   return !e || e->gen.expired() ||
                                          same_user_identity(*e, kc, uname);
                               }),
                extra_ids.end());

            if (secondary_id) {
                if (!secondary_id->gen.expired()) {
                    extra_ids.insert(extra_ids.begin(),
                                     std::move(secondary_id));
                } else {
                    secondary_id.reset();
                }
            }
            secondary_id = std::move(primary_id);
            primary_id = std::make_shared<PeerIdentity>(
                PeerIdentity{ke, kc, uname, email, hint, gen});

            if (extra_ids.size() > kMaxExtraIdentities) {
                for (size_t i = extra_ids.size(); i > 0 &&
                                                  extra_ids.size() > kMaxExtraIdentities;
                     --i) {
                    const auto& cand = extra_ids[i - 1];
                    if (!cand || cand->gen.expired() ||
                        !identity_has_active_session(*cand)) {
                        extra_ids.erase(extra_ids.begin() +
                                        static_cast<std::ptrdiff_t>(i - 1));
                    }
                }
            }
        }
    };

    static constexpr size_t kMaxPooledUdpBatches = 128;

    // Compact 96-byte zero-copy slot holding 8 refcounted `RefWireSlabHandle`s
    // (shrunk 170x from 16.4 KiB -> fits in 1.5 L1 cache lines!).
    struct UdpTxBatchSlot {
        PeerKey peer{};
        size_t count{0};
        UdpTxBatchSlot* next{nullptr};
        m::RefWireSlabHandle slabs[kMaxUdpTxBatch]{};
    };

    static constexpr size_t kReactorTxSlotBytes = 2048;

    struct QueuedUdpDatagram {
        PeerKey peer{};
        size_t len{0};
        bool deferred_ack{false};
        std::shared_ptr<const MieruSession> ack_sess;
        std::shared_ptr<const WindowKeyEntry> ack_ke;
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
    };

    static inline thread_local MieruLink* tls_active_udp_reactor_ = nullptr;

    UdpTxBatchSlot* acquire_udp_tx_slot() {
        std::unique_lock<std::mutex> lock(udp_combine_mu_);
        for (;;) {
            if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
                return nullptr;
            }
            if (udp_free_head_ != nullptr) {
                UdpTxBatchSlot* s = udp_free_head_;
                udp_free_head_ = s->next;
                s->next = nullptr;
                return s;
            }
            if (udp_slot_arena_.size() < kMaxPooledUdpBatches) {
                auto owned = std::make_unique<UdpTxBatchSlot>();
                UdpTxBatchSlot* raw = owned.get();
                udp_slot_arena_.push_back(std::move(owned));
                return raw;
            }
            ++udp_slot_waiters_;
            udp_slot_cv_.wait(lock, [&] {
                return udp_free_head_ != nullptr || !is_alive() ||
                       udp_tx_fatal_.load(std::memory_order_relaxed);
            });
            --udp_slot_waiters_;
        }
    }

    void recycle_udp_tx_slots(UdpTxBatchSlot* head, UdpTxBatchSlot* tail) noexcept {
        if (!head) return;
        std::lock_guard<std::mutex> lock(udp_combine_mu_);
        tail->next = udp_free_head_;
        udp_free_head_ = head;
        if (udp_slot_waiters_ > 0) {
            udp_slot_cv_.notify_all();
        }
    }

    SendStatus submit_or_drain_udp_slot(UdpTxBatchSlot* slot) noexcept {
        {
            std::lock_guard<std::mutex> lock(udp_combine_mu_);
            if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
                for (size_t i = 0; i < slot->count; ++i) slot->slabs[i].reset();
                slot->count = 0;
                slot->next = udp_free_head_;
                udp_free_head_ = slot;
                if (udp_slot_waiters_ > 0) udp_slot_cv_.notify_all();
                return SendStatus::Fatal;
            }
            slot->next = nullptr;
            if (udp_q_tail_) {
                udp_q_tail_->next = slot;
                udp_q_tail_ = slot;
            } else {
                udp_q_head_ = udp_q_tail_ = slot;
            }
            if (udp_combiner_busy_) {
                return SendStatus::Ok;
            }
            udp_combiner_busy_ = true;
        }

        // Single active UDP combiner: drains all queued batches with ZERO
        // multi-thread kernel `so_lock` contention!
        SendStatus status = SendStatus::Ok;
        for (;;) {
            UdpTxBatchSlot* list = nullptr;
            {
                std::lock_guard<std::mutex> lock(udp_combine_mu_);
                if (!udp_q_head_) {
                    udp_combiner_busy_ = false;
                    break;
                }
                list = udp_q_head_;
                udp_q_head_ = udp_q_tail_ = nullptr;
            }

            const int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0 || !is_alive()) {
                status = SendStatus::Fatal;
            } else {
                std::lock_guard<std::mutex> slock(udp_socket_send_mu_);
#ifdef __linux__
                if (role_ == Role::Server) {
                    static std::atomic<bool> g_linux_udp_gso_ok{true};
                    struct FlatPkt {
                        PeerKey peer;
                        uint8_t* ptr;
                        uint16_t len;
                        const m::RefWireSlabHandle* slab_ref;
                    };
                    std::array<FlatPkt, kUdpIoBatchSize> pkts{};
                    std::array<sockaddr_storage, kUdpIoBatchSize> addrs{};
                    std::array<struct iovec, kUdpIoBatchSize> iovs{};
                    std::array<struct mmsghdr, kUdpIoBatchSize> msgs{};
                    size_t pcnt = 0;

#if KERLICO_HAS_LINUX_IO_URING
                    if (!udp_tx_uring_probed_) {
                        udp_tx_uring_probed_ = true;
                        // Multiple threads take turns acting as the mutex-serialized
                        // flat combiner under `udp_socket_send_mu_`, so disable
                        // `IORING_SETUP_SINGLE_ISSUER` while keeping `COOP_TASKRUN`.
                        (void)udp_tx_uring_.init(256, /*single_issuer=*/false);
                    }
#endif

                    auto flush_flat_linux = [&]() {
                        if (pcnt == 0) return;
#if KERLICO_HAS_LINUX_IO_URING
                        if (pcnt >= 12 && udp_tx_uring_.available()) {
                            m::uring_abi::Cqe notif_cqe;
                            while (udp_tx_uring_.pop_cqe(notif_cqe)) {
                                if (m::UringZcSlabTable<64, 48>::is_zc_user_data(
                                        notif_cqe.user_data)) {
                                    (void)udp_zc_slabs_.on_cqe(notif_cqe);
                                }
                            }

                            static constexpr uint64_t kNormTag =
                                0x5554'0000'0000'0000ULL;
                            static constexpr size_t kCmsgSp =
                                CMSG_SPACE(sizeof(uint16_t));
                            struct UringMsgDesc {
                                size_t pkt_start;
                                size_t pkt_run;
                                uint64_t user_data;
                                bool is_gso;
                                bool is_zc;
                                int32_t res;
                            };
                            struct msghdr uhdrs[kUdpIoBatchSize];
                            alignas(cmsghdr) uint8_t
                                ucbufs[kUdpIoBatchSize][kCmsgSp];
                            UringMsgDesc udescs[kUdpIoBatchSize];
                            size_t ucnt = 0;
                            size_t u_idx = 0;
                            const bool try_gso = g_linux_udp_gso_ok.load(
                                std::memory_order_relaxed);

                            while (u_idx < pcnt) {
                                const uint16_t gso_sz = pkts[u_idx].len;
                                size_t run = 1;
                                size_t total_b = gso_sz;
                                if (try_gso && gso_sz >= 256) {
                                    while (u_idx + run < pcnt && run < 44 &&
                                           pkts[u_idx + run].peer ==
                                               pkts[u_idx].peer &&
                                           pkts[u_idx + run].len <= gso_sz &&
                                           total_b + pkts[u_idx + run].len <=
                                               61440) {
                                        const uint16_t cl =
                                            pkts[u_idx + run].len;
                                        total_b += cl;
                                        ++run;
                                        if (cl < gso_sz) break;
                                    }
                                }

                                socklen_t peer_len = 0;
                                pkts[u_idx].peer.to_sockaddr(addrs[ucnt],
                                                             peer_len);
                                for (size_t k = 0; k < run; ++k) {
                                    iovs[u_idx + k].iov_base =
                                        pkts[u_idx + k].ptr;
                                    iovs[u_idx + k].iov_len =
                                        pkts[u_idx + k].len;
                                }

                                struct msghdr& mh = uhdrs[ucnt];
                                std::memset(&mh, 0, sizeof(mh));
                                mh.msg_name = &addrs[ucnt];
                                mh.msg_namelen = peer_len;
                                mh.msg_iov = &iovs[u_idx];
                                mh.msg_iovlen = run;

                                UringMsgDesc& d = udescs[ucnt];
                                d.pkt_start = u_idx;
                                d.pkt_run = run;
                                d.user_data = 0;
                                d.is_gso = (run >= 2 && gso_sz >= 256);
                                d.is_zc = false;
                                d.res = -EIO;
                                if (d.is_gso) {
                                    std::memset(ucbufs[ucnt], 0, kCmsgSp);
                                    mh.msg_control = ucbufs[ucnt];
                                    mh.msg_controllen = kCmsgSp;
                                    struct cmsghdr* cm = CMSG_FIRSTHDR(&mh);
                                    cm->cmsg_level = SOL_UDP;
                                    cm->cmsg_type = UDP_SEGMENT;
                                    cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                                    std::memcpy(CMSG_DATA(cm), &gso_sz,
                                                sizeof(uint16_t));
                                }

                                // Pin `RefWireSlabHandle`s for `IORING_OP_SENDMSG_ZC`
                                // DMA zero-copy on >= 16 KiB super-datagrams!
                                if (d.is_gso && total_b >= 16384 &&
                                    udp_tx_uring_.sendmsg_zc_supported() &&
                                    udp_zc_slabs_.has_free_slot()) {
                                    m::RefWireSlabHandle pin[48];
                                    for (size_t k = 0; k < run; ++k) {
                                        pin[k] = *pkts[u_idx + k].slab_ref;
                                    }
                                    if (udp_zc_slabs_.acquire(pin, run,
                                                              d.user_data)) {
                                        d.is_zc = true;
                                    }
                                }
                                if (!d.is_zc) {
                                    d.user_data = kNormTag | ucnt;
                                }
                                (void)udp_tx_uring_.prep_sendmsg(
                                    fd, &mh, send_flags_nowait(), d.user_data,
                                    d.is_zc);
                                ++ucnt;
                                u_idx += run;
                            }

                            const bool ok_drain =
                                udp_tx_uring_.submit_and_drain_matching(
                                    ucnt,
                                    [&](const m::uring_abi::Cqe& c) noexcept {
                                        if (m::UringZcSlabTable<
                                                64, 48>::is_zc_user_data(
                                                c.user_data)) {
                                            return udp_zc_slabs_.on_cqe(c);
                                        }
                                        return (c.user_data &
                                                0xFFFF'0000'0000'0000ULL) ==
                                               kNormTag;
                                    },
                                    [&](const m::uring_abi::Cqe& c) noexcept {
                                        for (size_t m = 0; m < ucnt; ++m) {
                                            if (udescs[m].user_data ==
                                                c.user_data) {
                                                udescs[m].res = c.res;
                                                break;
                                            }
                                        }
                                    },
                                    [&](const m::uring_abi::Cqe&) noexcept {});

                            if (ok_drain) {
                                for (size_t m = 0; m < ucnt; ++m) {
                                    const auto& d = udescs[m];
                                    if (d.res >= 0) continue;
                                    if (d.is_zc &&
                                        (d.res == -EOPNOTSUPP ||
                                         d.res == -ENOSYS ||
                                         d.res == -EINVAL ||
                                         d.res == -EBADR)) {
                                        udp_tx_uring_.disable_sendmsg_zc();
                                        if (::sendmsg(fd, &uhdrs[m],
                                                      send_flags()) >= 0) {
                                            continue;
                                        }
                                    }
                                    if (d.is_gso &&
                                        (d.res == -EIO || d.res == -EINVAL ||
                                         d.res == -ENOPROTOOPT ||
                                         d.res == -EMSGSIZE)) {
                                        g_linux_udp_gso_ok.store(
                                            false, std::memory_order_relaxed);
                                        for (size_t k = 0; k < d.pkt_run; ++k) {
                                            const auto& pk =
                                                pkts[d.pkt_start + k];
                                            sockaddr_storage fss{};
                                            socklen_t flen = 0;
                                            pk.peer.to_sockaddr(fss, flen);
                                            (void)::sendto(
                                                fd, pk.ptr, pk.len,
                                                send_flags(),
                                                reinterpret_cast<
                                                    const sockaddr*>(&fss),
                                                flen);
                                        }
                                    }
                                }
                                pcnt = 0;
                                return;
                            }
                            udp_zc_slabs_.clear();
                        }
#endif
                        size_t idx = 0;
                        if (g_linux_udp_gso_ok.load(std::memory_order_relaxed)) {
                            while (idx < pcnt) {
                                const uint16_t gso_sz = pkts[idx].len;
                                size_t run = 1;
                                size_t total_b = gso_sz;
                                while (idx + run < pcnt && run < 44 &&
                                       pkts[idx + run].peer == pkts[idx].peer &&
                                       pkts[idx + run].len <= gso_sz &&
                                       total_b + pkts[idx + run].len <= 61440) {
                                    const uint16_t cur_l = pkts[idx + run].len;
                                    total_b += cur_l;
                                    ++run;
                                    if (cur_l < gso_sz) break;
                                }
                                if (run < 2 || gso_sz < 256) break;

                                sockaddr_storage peer_ss{};
                                socklen_t peer_len = 0;
                                pkts[idx].peer.to_sockaddr(peer_ss, peer_len);
                                for (size_t k = 0; k < run; ++k) {
                                    iovs[k].iov_base = pkts[idx + k].ptr;
                                    iovs[k].iov_len = pkts[idx + k].len;
                                }
                                alignas(cmsghdr) uint8_t cbuf[CMSG_SPACE(sizeof(uint16_t))]{};
                                struct msghdr gmsg{};
                                gmsg.msg_name = &peer_ss;
                                gmsg.msg_namelen = peer_len;
                                gmsg.msg_iov = iovs.data();
                                gmsg.msg_iovlen = run;
                                gmsg.msg_control = cbuf;
                                gmsg.msg_controllen = sizeof(cbuf);
                                struct cmsghdr* cm = CMSG_FIRSTHDR(&gmsg);
                                cm->cmsg_level = SOL_UDP;
                                cm->cmsg_type = UDP_SEGMENT;
                                cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                                std::memcpy(CMSG_DATA(cm), &gso_sz, sizeof(uint16_t));

                                ssize_t sn = 0;
                                do {
                                    sn = ::sendmsg(fd, &gmsg, send_flags());
                                } while (sn < 0 && errno == EINTR);
                                if (sn >= 0) {
                                    idx += run;
                                    continue;
                                }
                                if (errno == EIO || errno == EINVAL ||
                                    errno == ENOPROTOOPT || errno == EMSGSIZE) {
                                    g_linux_udp_gso_ok.store(
                                        false, std::memory_order_relaxed);
                                }
                                break;
                            }
                        }

                        if (idx < pcnt) {
                            const unsigned mcnt =
                                static_cast<unsigned>(pcnt - idx);
                            for (unsigned k = 0; k < mcnt; ++k) {
                                socklen_t peer_len = 0;
                                pkts[idx + k].peer.to_sockaddr(addrs[k], peer_len);
                                iovs[k].iov_base = pkts[idx + k].ptr;
                                iovs[k].iov_len = pkts[idx + k].len;
                                msgs[k].msg_hdr = {};
                                msgs[k].msg_hdr.msg_name = &addrs[k];
                                msgs[k].msg_hdr.msg_namelen = peer_len;
                                msgs[k].msg_hdr.msg_iov = &iovs[k];
                                msgs[k].msg_hdr.msg_iovlen = 1;
                            }
                            int sent = 0;
                            do {
                                sent = ::sendmmsg(fd, msgs.data(), mcnt,
                                                  send_flags());
                            } while (sent < 0 && errno == EINTR);
                            for (unsigned k =
                                     (sent > 0 ? static_cast<unsigned>(sent) : 0u);
                                 k < mcnt; ++k) {
                                (void)::sendto(
                                    fd, iovs[k].iov_base, iovs[k].iov_len,
                                    send_flags(),
                                    reinterpret_cast<const sockaddr*>(&addrs[k]),
                                    msgs[k].msg_hdr.msg_namelen);
                            }
                        }
                        pcnt = 0;
                    };

                    for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
                        for (size_t i = 0; i < it->count; ++i) {
                            if (pcnt >= kUdpIoBatchSize) flush_flat_linux();
                            m::RefWireSlab* ws = it->slabs[i].get();
                            pkts[pcnt] = FlatPkt{it->peer, ws->wire,
                                                 ws->wire_len, &it->slabs[i]};
                            ++pcnt;
                        }
                    }
                    flush_flat_linux();
                } else
#endif
                {
                    PeerKey cached_peer{};
                    bool has_cached_sa = false;
                    sockaddr_storage cached_ss{};
                    socklen_t cached_ss_len = 0;
                    for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
                        if (role_ != Role::Client) {
                            if (!has_cached_sa || !(it->peer == cached_peer)) {
                                cached_peer = it->peer;
                                it->peer.to_sockaddr(cached_ss, cached_ss_len);
                                has_cached_sa = true;
                            }
                        }
                        for (size_t i = 0; i < it->count; ++i) {
                            const m::RefWireSlab* ws = it->slabs[i].get();
                            const uint8_t* ptr = ws->wire;
                            const size_t len = ws->wire_len;
                            ssize_t n = 0;
                            if (role_ == Role::Client) {
                                do {
                                    n = ::send(fd, ptr, len, send_flags());
                                } while (n < 0 && errno == EINTR);
                                if (n < 0 && errno != EAGAIN &&
                                    errno != EWOULDBLOCK && errno != ENOBUFS) {
                                    udp_tx_fatal_.store(true, std::memory_order_relaxed);
                                    status = SendStatus::Fatal;
                                    break;
                                }
                            } else {
                                do {
                                    n = ::sendto(
                                        fd, ptr, len, send_flags(),
                                        reinterpret_cast<const sockaddr*>(&cached_ss),
                                        cached_ss_len);
                                } while (n < 0 && errno == EINTR);
                            }
                        }
                        if (status == SendStatus::Fatal) break;
                    }
                }
            }

            UdpTxBatchSlot* tail = list;
            for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
                for (size_t i = 0; i < it->count; ++i) {
                    it->slabs[i].reset();
                }
                it->count = 0;
                if (it->next == nullptr) tail = it;
            }
            recycle_udp_tx_slots(list, tail);
            if (status == SendStatus::Fatal && role_ == Role::Client) {
                // Connected client UDP `::send()` consumed SO_ERROR (e.g. ICMP
                // ECONNREFUSED); immediately close the dead link so any sibling
                // thread waiting in `wait_open_response` wakes in <1ms!
                close_link();
            }
        }
        return status;
    }

    int64_t sync_timer_top_locked() noexcept {
        const int64_t top = timer_heap_.next_deadline_ns().value_or(INT64_MAX);
        next_timer_top_ns_.store(top, std::memory_order_relaxed);
        return top;
    }

    void signal_wake_pipe() noexcept {
        if (is_tcp_ || tls_active_udp_reactor_ == this) {
            return;
        }
        if (wake_pipe_pending_.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        std::lock_guard<std::mutex> plock(wake_pipe_mu_);
        if (wake_pipe_[1] >= 0) {
            const uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
    }

    void wake_udp_reactor() noexcept {
        if (!is_alive()) return;
        signal_wake_pipe();
    }

    void drain_wake_pipe() noexcept {
        std::lock_guard<std::mutex> plock(wake_pipe_mu_);
        if (wake_pipe_[0] < 0) return;
        wake_pipe_pending_.store(false, std::memory_order_release);
        uint8_t drain[64];
        while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {
        }
    }

    void close_wake_pipe() noexcept {
        std::lock_guard<std::mutex> plock(wake_pipe_mu_);
        for (int i = 0; i < 2; ++i) {
            if (wake_pipe_[i] >= 0) {
                ::close(wake_pipe_[i]);
                wake_pipe_[i] = -1;
            }
        }
    }

    void close_link_locked_fd() noexcept {
        const int fd = fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd >= 0) {
            (void)::shutdown(fd, SHUT_RDWR);
            (void)::close(fd);
        }
    }

    void schedule_session_timer_locked(MieruSession& sess, int64_t now_ns) {
        if (sess.is_closed()) {
            timer_heap_.cancel(sess.timer_token());
            sess.set_scheduled_deadline_ns(INT64_MAX);
            sync_timer_top_locked();
            return;
        }
        auto next_dl = sess.compute_next_deadline_ns(now_ns);
        if (next_dl.has_value()) {
            timer_heap_.schedule(sess.timer_token(), *next_dl);
            sess.set_scheduled_deadline_ns(*next_dl);
        } else {
            timer_heap_.cancel(sess.timer_token());
            sess.set_scheduled_deadline_ns(INT64_MAX);
        }
        sync_timer_top_locked();
    }

    static void prune_peer_retired_locked(PeerContext& pctx, int64_t now_ns) {
        constexpr int64_t kRetireTtlNs = 60'000'000'000LL;
        pctx.retired.erase_if([&](uint32_t, int64_t stamp_ns) {
            return (now_ns - stamp_ns) > kRetireTtlNs;
        });
        if (pctx.retired.size() > kMaxRetiredPerPeer) {
            pctx.retired.clear();
        }
    }

    void sweep_idle_peers_locked(int64_t now_ns) {
        constexpr int64_t kPeerIdleTtlNs = 120'000'000'000LL;
        const bool force_trim = peers_.size() > kMaxPeersIdleTracked;
        peers_.erase_if([&](const PeerKey&, PeerContext& pctx) {
            prune_peer_retired_locked(pctx, now_ns);
            pctx.sessions.erase_if([](uint32_t, std::weak_ptr<MieruSession>& w) {
                auto s = w.lock();
                return !s || s->is_closed();
            });
            if (!pctx.sessions.empty() || !pctx.closing_sessions.empty()) {
                return false;
            }
            if (!pctx.retired.empty() && !force_trim) {
                return false;
            }
            return force_trim || (now_ns - pctx.last_seen_ns > kPeerIdleTtlNs);
        });
    }

    struct BufferedTcpInput {
        static constexpr size_t kStreamBufBytes = 256 * 1024;

        int fd{-1};
        m::AlignedRawBuf buf{kStreamBufBytes};
        size_t head{0};
        size_t tail{0};

        size_t available() const noexcept { return tail - head; }

        template <typename TimeoutCheckFn, typename BeforeBlockFn>
        bool fill(size_t need, TimeoutCheckFn&& check_idle_ok,
                  BeforeBlockFn&& flush_pending_dirty,
                  bool has_pending_dirty,
                  std::atomic<int64_t>& last_wire_ns,
                  int64_t& io_wire_now_ns
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                  , m::LinuxIoUring* rx_uring = nullptr,
                  int fd_fixed_idx = -1,
                  int64_t rcv_slice_ns = 200'000'000LL
#endif
                  ) {
            if (tail - head >= need) return true;

#ifdef MSG_DONTWAIT
            // Non-blocking tail append into `[tail .. buf.capacity())`:
            // writes strictly past `tail >= head` without moving or reallocating
            // `[0 .. head)`, coalescing frames across `::recv` boundaries into
            // a single zero-copy `::writev`!
            if (has_pending_dirty && buf.capacity() - head >= need) {
                while (tail - head < need && tail < buf.capacity()) {
                    ssize_t fast_n =
                        ::recv(fd, buf.data() + tail, buf.capacity() - tail,
                               MSG_DONTWAIT);
                    if (fast_n > 0) {
                        tail += static_cast<size_t>(fast_n);
                        const int64_t rnow = steady_now_ns();
                        io_wire_now_ns = rnow;
                        last_wire_ns.store(rnow, std::memory_order_relaxed);
                        continue;
                    }
                    if (fast_n == 0) {
                        flush_pending_dirty();
                        return false;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    flush_pending_dirty();
                    return false;
                }
                if (tail - head >= need) return true;
            }
#endif

            // CRITICAL ZERO-COPY LIFETIME INVARIANT: flush all `tcp_direct_iov_`
            // slices pointing into `[0..head)` of `buf` BEFORE compacting,
            // reallocating, or blocking in recv!
            if (has_pending_dirty) {
                flush_pending_dirty();
            }
            if (head == tail) {
                head = 0;
                tail = 0;
            } else if (buf.capacity() - head < need || head >= buf.capacity() / 2) {
                std::memmove(buf.data(), buf.data() + head, tail - head);
                tail -= head;
                head = 0;
            }
            if (need > buf.capacity()) [[unlikely]] {
                size_t new_cap =
                    std::max<size_t>(buf.capacity(), kStreamBufBytes);
                while (new_cap < need) new_cap *= 2;
                buf.ensure_capacity(new_cap, tail);
            }
            while (tail - head < need) {
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                if (rx_uring && rx_uring->available()) {
                    static constexpr uint64_t kTcpRecvTag =
                        0x7472'0000'0000'0000ULL;
                    const uint32_t room = static_cast<uint32_t>(
                        std::min<size_t>(buf.capacity() - tail, 0x7FFFFFFFu));
                    m::uring_abi::Sqe* sqe = rx_uring->get_sqe();
                    if (sqe) {
                        sqe->opcode = m::uring_abi::kOpRecv;
                        sqe->flags = (fd_fixed_idx >= 0)
                                         ? m::uring_abi::kSqeFixedFile
                                         : 0u;
                        sqe->fd = (fd_fixed_idx >= 0) ? fd_fixed_idx : fd;
                        sqe->addr = static_cast<uint64_t>(
                            reinterpret_cast<uintptr_t>(buf.data() + tail));
                        sqe->len = room;
                        sqe->op_flags = 0;
                        sqe->user_data = kTcpRecvTag;
                        int32_t rres = -EIO;
                        bool got_cqe = false;
                        for (;;) {
                            (void)rx_uring->submit_and_wait_ns(rcv_slice_ns);
                            rx_uring->for_each_cqe(
                                [&](const m::uring_abi::Cqe& c) noexcept {
                                    if (c.user_data == kTcpRecvTag) {
                                        rres = c.res;
                                        got_cqe = true;
                                    }
                                });
                            if (got_cqe) break;
                            if (!check_idle_ok()) {
                                (void)rx_uring->prep_cancel_ud(
                                    kTcpRecvTag, kTcpRecvTag + 1);
                                (void)rx_uring->submit_and_wait_ns(50'000'000LL);
                                rx_uring->for_each_cqe(
                                    [](const m::uring_abi::Cqe&) noexcept {});
                                return false;
                            }
                        }
                        if (rres > 0) {
                            tail += static_cast<size_t>(rres);
                            const int64_t rnow = steady_now_ns();
                            io_wire_now_ns = rnow;
                            last_wire_ns.store(rnow, std::memory_order_relaxed);
                            continue;
                        }
                        if (rres == 0) return false;
                        if (rres == -EINTR) continue;
                        if (rres == -EAGAIN || rres == -EWOULDBLOCK) {
                            if (!check_idle_ok()) return false;
                            continue;
                        }
                        return false;
                    }
                }
#endif
                // Multiplexed carrier TCP socket stays continuously readable
                // under load: single blocking `::recv()` with 200ms SO_RCVTIMEO
                // eliminates `::poll()` per chunk!
                ssize_t n =
                    ::recv(fd, buf.data() + tail, buf.capacity() - tail, 0);
                if (n > 0) {
                    tail += static_cast<size_t>(n);
                    const int64_t rnow = steady_now_ns();
                    io_wire_now_ns = rnow;
                    last_wire_ns.store(rnow, std::memory_order_relaxed);
                    continue;
                }
                if (n == 0) return false;
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    if (!check_idle_ok()) return false;
                    continue;
                }
                return false;
            }
            return true;
        }

        uint8_t* take_mutable(size_t n) noexcept {
            uint8_t* p = buf.data() + head;
            head += n;
            return p;
        }
    };

    struct DiscoveredAccount {
        std::string email;
        std::string username;
        m::UserHintHasher hint;
        std::shared_ptr<void> generation;
        std::shared_ptr<const WindowKeyEntry> key_entry;
        std::shared_ptr<UserWindowKeyCache> key_cache;
        UnifiedMeta meta;
    };

    std::optional<DiscoveredAccount> discover_first(uint32_t peer_ip_hash32,
                                                    const uint8_t nonce[m::NONCE_LEN],
                                                    const uint8_t sealed_meta[48]) {
        if (role_ == Role::Client) {
            uint8_t plain[m::METADATA_LEN];
            if (!is_tcp_ && client_key_cache_) {
                const uint64_t center = m::rounded_time_window(unix_now());
                WindowTriplet trip = client_key_cache_->get_triplet(center);
                for (const auto& entry : trip.entries) {
                    if (!entry) continue;
                    if (entry->aead.open_to(nonce, sealed_meta, 48, plain)) {
                        auto meta = parse_unified_meta(plain, m::METADATA_LEN);
                        if (!meta.has_value()) return std::nullopt;
                        return DiscoveredAccount{"", bound_username_, bound_hint_,
                                                 nullptr, entry, client_key_cache_,
                                                 *meta};
                    }
                }
                return std::nullopt;
            }
            if (!client_key_entry_ ||
                !client_key_entry_->aead.open_to(nonce, sealed_meta, 48, plain)) {
                return std::nullopt;
            }
            auto meta = parse_unified_meta(plain, m::METADATA_LEN);
            if (!meta.has_value()) return std::nullopt;
            return DiscoveredAccount{"", bound_username_, bound_hint_, nullptr,
                                     client_key_entry_, client_key_cache_,
                                     *meta};
        }

        const UserDirectory* dir =
            get_user_dir_fn_ ? get_user_dir_fn_(user_dir_ctx_) : nullptr;
        if (!dir || dir->empty()) return std::nullopt;
        auto hit = dir->discover(peer_ip_hash32, nonce, sealed_meta);
        if (!hit.has_value() || !hit->user) return std::nullopt;
        return DiscoveredAccount{hit->user->email, hit->user->username,
                                 hit->user->hint_hasher, hit->user->generation,
                                 std::move(hit->key_entry),
                                 hit->user->key_cache, hit->meta};
    }

    bool valid_incoming_proto(uint8_t proto) const noexcept {
        if (role_ == Role::Server) {
            return proto == m::OpenSessionRequest || proto == m::CloseSessionRequest ||
                   proto == m::CloseSessionResponse || proto == m::DataClientToServer ||
                   proto == m::DataClientToServerLowEntropy ||
                   proto == m::AckClientToServer;
        }
        return proto == m::OpenSessionResponse || proto == m::CloseSessionRequest ||
               proto == m::CloseSessionResponse || proto == m::DataServerToClient ||
               proto == m::DataServerToClientLowEntropy || proto == m::AckServerToClient;
    }

    std::shared_ptr<MieruSession> dispatch_segment(
        const PeerKey& peer, const UnifiedMeta& meta, const uint8_t* payload,
        size_t payload_len, const std::string& username,
        const m::UserHintHasher& hint, const std::string& email,
        const std::weak_ptr<void>& gen,
        const std::shared_ptr<const WindowKeyEntry>& key_entry,
        const std::shared_ptr<UserWindowKeyCache>& key_cache = nullptr,
        bool in_udp_batch = false, uint64_t now_center_win = 0) {
        if (!valid_incoming_proto(meta.protocol) || !key_entry) return nullptr;
        if (now_center_win == 0 && !is_tcp_) {
            now_center_win = m::rounded_time_window(unix_now());
        }

        std::shared_ptr<MieruSession> existing;
        bool is_retired = false;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (PeerContext* pctx = peers_.find(peer)) {
                pctx->last_seen_ns = steady_now_ns();
                if (auto* w = pctx->sessions.find(meta.session_id)) {
                    existing = w->lock();
                }
                if (!existing && pctx->retired.find(meta.session_id) != nullptr) {
                    is_retired = true;
                }
                if (!is_tcp_ && role_ == Role::Server && existing &&
                    existing->accepts_packet_key(*key_entry, key_cache.get(),
                                                 now_center_win)) {
                    pctx->bind_authenticated_key(key_entry, key_cache, username,
                                                 hint, email, gen);
                }
            }
        }

        if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
            if (meta.session_id == 0 || is_retired) return nullptr;
            if (existing) {
                if (!existing->accepts_packet_key(*key_entry, key_cache.get(),
                                                  now_center_win)) {
                    return nullptr;
                }
                if (!is_tcp_) existing->send_ack();
                return existing;
            }
            if (gen.expired()) return nullptr;

            std::shared_ptr<MieruSession> sess;
            {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                if (!is_alive()) return nullptr;
                PeerContext& pctx = peers_.get_or_emplace(peer);
                pctx.last_seen_ns = steady_now_ns();
                pctx.bind_authenticated_key(key_entry, key_cache, username,
                                            hint, email, gen);
                if (auto* race_w = pctx.sessions.find(meta.session_id)) {
                    if (auto race_s = race_w->lock()) return race_s;
                }
                const uint64_t tok = next_timer_token_++;
                sess = std::make_shared<MieruSession>(
                    weak_from_this(), tok, Role::Server, is_tcp_, mtu_,
                    meta.session_id, peer, username, hint, email, gen, key_entry,
                    idle_cfg_.udp_session_idle, traffic_pattern_,
                    is_tcp_ ? nullptr : key_cache);
                pctx.sessions.upsert(meta.session_id, sess);
                token_to_session_.upsert(tok, sess);
                open_session_count_.fetch_add(1, std::memory_order_relaxed);
            }
            sess->on_segment(meta, payload, payload_len, false);
            if (!is_tcp_) sess->send_ack();
            if (!sess->send_open(m::OpenSessionResponse, nullptr, 0)) {
                sess->close_session(false);
                return nullptr;
            }
            if (!is_tcp_) update_session_timer(*sess);
            if (on_new_session_) {
                on_new_session_(shared_from_this(), sess);
            }
            return sess;
        }

        if (existing &&
            existing->accepts_packet_key(*key_entry, key_cache.get(),
                                         now_center_win)) {
            existing->on_segment(meta, payload, payload_len, in_udp_batch);
            return existing;
        }
        return nullptr;
    }

    void tcp_reader_loop() {
        BufferedTcpInput in;
        in.fd = fd_.load(std::memory_order_acquire);
        if (in.fd < 0) return;

        if (role_ == Role::Client) {
            std::lock_guard<std::mutex> lock(send_mutex_);
            tcp_send_ready_ = true;
        }
        const int rcv_slice_ms = static_cast<int>(std::clamp<int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::min({idle_cfg_.tcp_handshake, idle_cfg_.tcp_empty_idle,
                          idle_cfg_.tcp_active_idle}))
                .count(),
            10, 200));
        kerlico::set_tcp_socket_timeouts(in.fd, rcv_slice_ms, 0);

        m::StreamAead recv_dir;
        bool has_recv_dir = false;
        std::shared_ptr<const WindowKeyEntry> bound_key_entry;
        std::string bound_email;
        m::UserHintHasher recv_bound_hint;
        std::weak_ptr<void> bound_gen;
        m::AlignedRawBuf low_entropy_scratch;

        // Thread-private 32-slot TCP session cache (0 mutex locks & 0 shared_ptr
        // atomic refcount RMWs on steady-state frames!)
        struct TcpSessCacheSlot {
            uint32_t sid{0};
            std::shared_ptr<MieruSession> sess;
        };
        static constexpr size_t kTcpCacheSlots = 128;
        std::array<TcpSessCacheSlot, kTcpCacheSlots> sess_cache{};
        uint64_t local_epoch = 0;
        m::SmallVec<std::shared_ptr<MieruSession>, 32> tcp_batch_dirty;
        size_t tcp_unflushed_frames = 0;

        auto clear_sess_cache = [&]() noexcept {
            for (auto& sl : sess_cache) {
                sl.sid = 0;
                sl.sess.reset();
            }
        };
        auto flush_tcp_dirty = [&]() noexcept {
            if (tcp_batch_dirty.empty()) return;
            for (auto& s : tcp_batch_dirty) {
                s->tcp_batch_dirty_flag = false;
                s->flush_rx_batch_notify();
            }
            tcp_batch_dirty.clear();
            tcp_unflushed_frames = 0;
        };

        const auto first_deadline =
            std::chrono::steady_clock::now() + idle_cfg_.tcp_handshake;
        int64_t wire_now_ns = steady_now_ns();
        last_wire_activity_ns_.store(wire_now_ns, std::memory_order_relaxed);
        const uint32_t peer_ip_h32 = default_peer_.ip_only_hash32();

        auto check_idle_ok = [&]() -> bool {
            if (!is_alive()) return false;
            if (!has_recv_dir) {
                return std::chrono::steady_clock::now() < first_deadline;
            }
            const bool any_open =
                open_session_count_.load(std::memory_order_relaxed) > 0 ||
                has_open_sessions();
            const auto limit =
                any_open ? idle_cfg_.tcp_active_idle : idle_cfg_.tcp_empty_idle;
            const int64_t idle_ns =
                steady_now_ns() -
                last_wire_activity_ns_.load(std::memory_order_relaxed);
            return idle_ns < ms_to_ns(limit);
        };

        while (is_alive()) {
            // Fast 16-frame lookahead header peel + multi-core parallel in-place
            // payload decrypt when multiple TCP frames are queued in `in.buf`!
            if (has_recv_dir) [[likely]] {
#ifdef MSG_DONTWAIT
                if (in.available() >= 48 && in.available() < 131072 &&
                    in.tail < in.buf.capacity()) {
                    ssize_t top_n =
                        ::recv(in.fd, in.buf.data() + in.tail,
                               in.buf.capacity() - in.tail, MSG_DONTWAIT);
                    if (top_n > 0) {
                        in.tail += static_cast<size_t>(top_n);
                        wire_now_ns = steady_now_ns();
                        last_wire_activity_ns_.store(wire_now_ns,
                                                     std::memory_order_relaxed);
                    }
                }
#endif
                uint8_t subkey[m::KEY_LEN];
                uint64_t cur_lo64 = 0;
                if (in.available() >= 65536 &&
                    recv_dir.can_parallel_no_wrap(32, subkey, cur_lo64)) {
                    static constexpr size_t kMaxPeel = 16;
                    struct PeeledFrame {
                        UnifiedMeta meta;
                        uint8_t* wire_pay{nullptr};
                        size_t wire_pay_len{0};
                        uint64_t pay_lo64{0};
                    };
                    PeeledFrame pf[kMaxPeel];
                    size_t peeled = 0;
                    size_t total_pay_bytes = 0;
                    size_t scan_pos = in.head;
                    uint64_t scan_lo64 = cur_lo64;
                    const uint32_t now_min = minutes_now_at(wire_now_ns);

                    while (peeled < kMaxPeel &&
                           (in.tail - scan_pos) >= (m::METADATA_LEN + m::TAG_LEN)) {
                        uint8_t meta_plain[m::METADATA_LEN];
                        if (!m::StreamAead::open_reserved_to(
                                subkey, scan_lo64 + 1,
                                in.buf.data() + scan_pos,
                                m::METADATA_LEN + m::TAG_LEN, meta_plain)) {
                            break;
                        }
                        UnifiedMeta m_parsed;
                        if (!parse_unified_meta_into(meta_plain, now_min,
                                                     m_parsed)) {
                            break;
                        }
                        if (m::is_low_entropy_protocol(m_parsed.protocol)) {
                            break;
                        }
                        const size_t wpay =
                            (m_parsed.payload_length > 0)
                                ? (static_cast<size_t>(m_parsed.payload_length) +
                                   m::TAG_LEN)
                                : 0;
                        const size_t total_flen =
                            (m::METADATA_LEN + m::TAG_LEN) +
                            static_cast<size_t>(m_parsed.prefix_length) + wpay +
                            static_cast<size_t>(m_parsed.suffix_length);
                        if ((in.tail - scan_pos) < total_flen) {
                            break;
                        }
                        pf[peeled].meta = m_parsed;
                        pf[peeled].wire_pay =
                            (wpay > 0)
                                ? (in.buf.data() + scan_pos +
                                   (m::METADATA_LEN + m::TAG_LEN) +
                                   m_parsed.prefix_length)
                                : nullptr;
                        pf[peeled].wire_pay_len = wpay;
                        pf[peeled].pay_lo64 =
                            (wpay > 0) ? (scan_lo64 + 2) : 0;
                        scan_pos += total_flen;
                        scan_lo64 += (wpay > 0) ? 2ULL : 1ULL;
                        total_pay_bytes += m_parsed.payload_length;
                        ++peeled;
                    }

                    if (peeled >= 2) {
                        in.head = scan_pos;
                        recv_dir.commit_parallel_advance(scan_lo64 - cur_lo64);

                        bool ok_arr[kMaxPeel];
                        const size_t min_par =
                            (total_pay_bytes >= 98304) ? 3 : 17;
                        ParallelCryptoPool::instance().try_parallel_for(
                            peeled, min_par, [&](size_t b, size_t e) noexcept {
                                for (size_t i = b; i < e; ++i) {
                                    if (pf[i].wire_pay_len == 0) {
                                        ok_arr[i] = true;
                                    } else {
                                        ok_arr[i] =
                                            m::StreamAead::open_reserved_to(
                                                subkey, pf[i].pay_lo64,
                                                pf[i].wire_pay,
                                                pf[i].wire_pay_len,
                                                pf[i].wire_pay);
                                    }
                                }
                            });

                        const uint64_t cur_epoch =
                            sessions_epoch_.load(std::memory_order_acquire);
                        if (local_epoch != cur_epoch) [[unlikely]] {
                            clear_sess_cache();
                            local_epoch = cur_epoch;
                        }

                        bool fatal_pay = false;
                        for (size_t i = 0; i < peeled; ++i) {
                            if (!ok_arr[i]) {
                                fatal_pay = true;
                                break;
                            }
                            const UnifiedMeta& pmeta = pf[i].meta;
                            const uint8_t* pptr = pf[i].wire_pay;
                            const size_t plen = pmeta.payload_length;
                            const bool in_wbuf = (plen > 0);

                            MieruSession* raw_sess = nullptr;
                            if (pmeta.protocol != m::OpenSessionRequest &&
                                valid_incoming_proto(pmeta.protocol)) [[likely]] {
                                auto& cslot =
                                    sess_cache[(pmeta.session_id * 0x9E3779B9u) &
                                               (kTcpCacheSlots - 1)];
                                if (cslot.sess &&
                                    cslot.sid == pmeta.session_id &&
                                    !cslot.sess->is_closed() &&
                                    cslot.sess->key_equals(
                                        bound_key_entry->key)) [[likely]] {
                                    raw_sess = cslot.sess.get();
                                    if (!tcp_batch_dirty.empty() &&
                                        raw_sess
                                            ->might_block_on_tcp_rx_backpressure())
                                        [[unlikely]] {
                                        flush_tcp_dirty();
                                    }
                                    raw_sess->on_segment(pmeta, pptr, plen,
                                                         /*in_udp_batch=*/true,
                                                         wire_now_ns, in_wbuf);
                                    if (!raw_sess->tcp_batch_dirty_flag) {
                                        raw_sess->tcp_batch_dirty_flag = true;
                                        tcp_batch_dirty.push_back(cslot.sess);
                                    }
                                }
                            }
                            if (!raw_sess) {
                                if (!tcp_batch_dirty.empty()) {
                                    flush_tcp_dirty();
                                }
                                auto sess = dispatch_segment(
                                    default_peer_, pmeta, pptr, plen,
                                    bound_username_, recv_bound_hint,
                                    bound_email, bound_gen, bound_key_entry,
                                    nullptr, /*in_udp_batch=*/true);
                                if (sess && !sess->is_closed()) {
                                    auto& cslot = sess_cache
                                        [(pmeta.session_id * 0x9E3779B9u) &
                                         (kTcpCacheSlots - 1)];
                                    cslot.sid = pmeta.session_id;
                                    cslot.sess = sess;
                                    if (!sess->tcp_batch_dirty_flag) {
                                        sess->tcp_batch_dirty_flag = true;
                                        tcp_batch_dirty.push_back(
                                            std::move(sess));
                                    }
                                }
                            }
                            if (!tcp_batch_dirty.empty() &&
                                ++tcp_unflushed_frames >= 64) {
                                flush_tcp_dirty();
                            }
                        }
                        if (fatal_pay) break;
                        continue;
                    }
                }
            }

            const size_t hdr_len = !has_recv_dir
                                       ? (m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN)
                                       : (m::METADATA_LEN + m::TAG_LEN);
            if (!in.fill(hdr_len, check_idle_ok, flush_tcp_dirty,
                         !tcp_batch_dirty.empty(), last_wire_activity_ns_,
                         wire_now_ns)) {
                break;
            }
            uint8_t* hdr = in.take_mutable(hdr_len);

            UnifiedMeta meta;
            if (!has_recv_dir) [[unlikely]] {
                auto disc = discover_first(peer_ip_h32, hdr, hdr + m::NONCE_LEN);
                if (!disc.has_value()) break;
                if (replay_ && replay_->reject_and_record_nonce24(0, hdr)) {
                    break;
                }
                recv_dir.reset_key(disc->key_entry->key);
                recv_dir.bind_first_nonce(hdr);
                has_recv_dir = true;
                bound_key_entry = std::move(disc->key_entry);
                bound_email = std::move(disc->email);
                recv_bound_hint = disc->hint;
                bound_gen = disc->generation;
                if (role_ == Role::Server) {
                    std::lock_guard<std::mutex> lock(send_mutex_);
                    bound_username_ = disc->username;
                    bound_hint_ = disc->hint;
                    tcp_send_.reset_key(bound_key_entry->key);
                    tcp_send_ready_ = true;
                }
                meta = disc->meta;
            } else {
                // In-place metadata decrypt right inside `in.buf` (zero HChaCha20!).
                if (!recv_dir.open_next_to(hdr, hdr_len, hdr)) break;
                if (!parse_unified_meta_into(hdr, minutes_now_at(wire_now_ns),
                                             meta)) {
                    break;
                }
            }

            // Single unified fill for `[prefix + (payload + tag)? + suffix]` so
            // `in.buf` is guaranteed never to compact after payload decryption!
            const size_t wire_payload_len =
                (meta.payload_length > 0)
                    ? (static_cast<size_t>(meta.payload_length) + m::TAG_LEN)
                    : 0;
            const size_t frame_rest_len =
                static_cast<size_t>(meta.prefix_length) + wire_payload_len +
                static_cast<size_t>(meta.suffix_length);
            if (frame_rest_len > 0) {
                if (!in.fill(frame_rest_len, check_idle_ok, flush_tcp_dirty,
                             !tcp_batch_dirty.empty(), last_wire_activity_ns_,
                             wire_now_ns)) {
                    break;
                }
            }
            uint8_t* frame_rest = in.take_mutable(frame_rest_len);

            const uint8_t* plain_ptr = nullptr;
            size_t plain_len = 0;
            bool plain_in_wire_buf = false;
            if (meta.payload_length > 0) {
                uint8_t* wire_payload = frame_rest + meta.prefix_length;
                if (m::is_low_entropy_protocol(meta.protocol)) [[unlikely]] {
                    plain_len = meta.extracted_length;
                    if (low_entropy_scratch.capacity() < plain_len) {
                        low_entropy_scratch.ensure_capacity(
                            std::max<size_t>(plain_len, 4096));
                    }
                    if (!m::low_entropy_decode_to(
                            wire_payload, meta.payload_length, plain_len,
                            meta.low_mode, meta.low_mask, meta.rotation,
                            low_entropy_scratch.data())) {
                        break;
                    }
                    if (!recv_dir.open_next_gather(
                            low_entropy_scratch.data(), plain_len,
                            wire_payload + meta.payload_length,
                            low_entropy_scratch.data())) {
                        break;
                    }
                    plain_ptr = low_entropy_scratch.data();
                } else {
                    // 100% in-place AEAD payload decrypt inside `in.buf`!
                    plain_len = meta.payload_length;
                    if (!recv_dir.open_next_to(wire_payload, wire_payload_len,
                                               wire_payload)) {
                        break;
                    }
                    plain_ptr = wire_payload;
                    plain_in_wire_buf = true;
                }
            }

            const uint64_t cur_epoch =
                sessions_epoch_.load(std::memory_order_acquire);
            if (local_epoch != cur_epoch) [[unlikely]] {
                clear_sess_cache();
                local_epoch = cur_epoch;
            }

            MieruSession* raw_sess = nullptr;
            if (meta.protocol != m::OpenSessionRequest &&
                valid_incoming_proto(meta.protocol)) [[likely]] {
                auto& cslot = sess_cache[(meta.session_id * 0x9E3779B9u) &
                                         (kTcpCacheSlots - 1)];
                if (cslot.sess && cslot.sid == meta.session_id &&
                    !cslot.sess->is_closed() &&
                    cslot.sess->key_equals(bound_key_entry->key)) [[likely]] {
                    raw_sess = cslot.sess.get();
                    if (!tcp_batch_dirty.empty() &&
                        raw_sess->might_block_on_tcp_rx_backpressure()) [[unlikely]] {
                        flush_tcp_dirty();
                    }
                    raw_sess->on_segment(meta, plain_ptr, plain_len,
                                         /*in_udp_batch=*/true, wire_now_ns,
                                         plain_in_wire_buf);
                    if (!raw_sess->tcp_batch_dirty_flag) {
                        raw_sess->tcp_batch_dirty_flag = true;
                        tcp_batch_dirty.push_back(cslot.sess);
                    }
                }
            }
            if (!raw_sess) {
                if (!tcp_batch_dirty.empty()) {
                    flush_tcp_dirty();
                }
                auto sess = dispatch_segment(
                    default_peer_, meta, plain_ptr, plain_len,
                    bound_username_, recv_bound_hint, bound_email, bound_gen,
                    bound_key_entry, nullptr, /*in_udp_batch=*/true);
                if (sess && !sess->is_closed()) {
                    auto& cslot = sess_cache[(meta.session_id * 0x9E3779B9u) &
                                             (kTcpCacheSlots - 1)];
                    cslot.sid = meta.session_id;
                    cslot.sess = sess;
                    if (!sess->tcp_batch_dirty_flag) {
                        sess->tcp_batch_dirty_flag = true;
                        tcp_batch_dirty.push_back(std::move(sess));
                    }
                }
            }
            if (!tcp_batch_dirty.empty() && ++tcp_unflushed_frames >= 64) {
                flush_tcp_dirty();
            }
        }

        flush_tcp_dirty();
        clear_sess_cache();
        close_link();
    }

    void materialize_deferred_reactor_acks(size_t cnt_sz) noexcept {
        uint8_t ack_indices[kUdpIoBatchSize];
        size_t ack_cnt = 0;
        for (size_t i = 0; i < cnt_sz; ++i) {
            if (reactor_tx_meta_[i].deferred_ack &&
                reactor_tx_meta_[i].ack_sess) {
                ack_indices[ack_cnt++] = static_cast<uint8_t>(i);
            }
        }
        if (ack_cnt == 0) return;

        alignas(16) uint8_t nonces[kUdpIoBatchSize][m::NONCE_LEN];
        alignas(16) uint8_t nonces16[kUdpIoBatchSize][16];
        m::csprng_bytes(&nonces[0][0], ack_cnt * m::NONCE_LEN);
        for (size_t i = 0; i < ack_cnt; ++i) {
            shape_udp_nonce(nonces[i]);
        }

        // Seal deferred ACKs in runs sharing the same `(WindowKeyEntry*, UserHintHasher)`
        // (100% coalesced across multi-port sessions of the same user!).
        bool done[kUdpIoBatchSize]{};
        const uint64_t ack_now_sec = unix_now();
        for (size_t a = 0; a < ack_cnt; ++a) {
            if (done[a]) continue;
            QueuedUdpDatagram& ref_q = reactor_tx_meta_[ack_indices[a]];
            const MieruSession* ref_s = ref_q.ack_sess.get();
            if (!ref_q.ack_ke) {
                ref_q.ack_ke = ref_s->current_tx_key_entry(ack_now_sec);
            }
            const WindowKeyEntry* ref_ke = ref_q.ack_ke.get();
            const uint8_t* mkey = ref_ke->key;

            uint8_t grp_pos[kUdpIoBatchSize];
            size_t gcnt = 0;
            grp_pos[gcnt++] = static_cast<uint8_t>(a);
            done[a] = true;
            for (size_t b = a + 1; b < ack_cnt; ++b) {
                if (done[b]) continue;
                QueuedUdpDatagram& cand_q = reactor_tx_meta_[ack_indices[b]];
                const MieruSession* cand_s = cand_q.ack_sess.get();
                if (!cand_q.ack_ke) {
                    cand_q.ack_ke = cand_s->current_tx_key_entry(ack_now_sec);
                }
                if (cand_q.ack_ke.get() == ref_ke &&
                    cand_s->username() == ref_s->username()) {
                    grp_pos[gcnt++] = static_cast<uint8_t>(b);
                    done[b] = true;
                }
            }

            alignas(16) uint8_t g_nonces[kUdpIoBatchSize][m::NONCE_LEN];
            alignas(16) uint8_t g_n16[kUdpIoBatchSize][16];
            for (size_t j = 0; j < gcnt; ++j) {
                std::memcpy(g_nonces[j], nonces[grp_pos[j]], m::NONCE_LEN);
            }
            ref_s->user_hint().apply_batch(g_nonces, gcnt, g_n16);

            size_t k = 0;
            auto emit_ack_slot = [&](size_t j,
                                     const uint8_t sealed_m[m::METADATA_LEN + m::TAG_LEN]) noexcept {
                const size_t slot_i = ack_indices[grp_pos[j]];
                QueuedUdpDatagram& q = reactor_tx_meta_[slot_i];
                uint8_t* p =
                    reactor_tx_slab_.data() + slot_i * kReactorTxSlotBytes;
                std::memcpy(p, g_nonces[j], m::NONCE_LEN);
                p += m::NONCE_LEN;
                std::memcpy(p, sealed_m, m::METADATA_LEN + m::TAG_LEN);
                p += m::METADATA_LEN + m::TAG_LEN;
                if (q.pad.prefix_len > 0) {
                    std::memcpy(p, q.pad.prefix, q.pad.prefix_len);
                    p += q.pad.prefix_len;
                }
                if (q.pad.suffix_len > 0) {
                    std::memcpy(p, q.pad.suffix, q.pad.suffix_len);
                }
                q.deferred_ack = false;
                q.ack_sess.reset();
                q.ack_ke.reset();
            };

            while (k + 8 <= gcnt) {
                alignas(16) uint8_t sub8[8][m::KEY_LEN];
                alignas(16) uint8_t pm8[8][m::METADATA_LEN];
                alignas(16) uint8_t sm8[8][m::METADATA_LEN + m::TAG_LEN];
                m::hchacha20_subkey_batch8(mkey, &g_n16[k], sub8);
                for (size_t j = 0; j < 8; ++j) {
                    std::memcpy(
                        pm8[j],
                        reactor_tx_meta_[ack_indices[grp_pos[k + j]]].meta32,
                        m::METADATA_LEN);
                }
                m::chacha20_poly1305_seal_meta32_batch8(sub8, &g_nonces[k], pm8,
                                                        sm8);
                for (size_t j = 0; j < 8; ++j) emit_ack_slot(k + j, sm8[j]);
                k += 8;
            }
            if (k + 4 <= gcnt) {
                alignas(16) uint8_t sub4[4][m::KEY_LEN];
                alignas(16) uint8_t pm4[4][m::METADATA_LEN];
                alignas(16) uint8_t sm4[4][m::METADATA_LEN + m::TAG_LEN];
                m::hchacha20_subkey_batch4(mkey, &g_n16[k], sub4);
                for (size_t j = 0; j < 4; ++j) {
                    std::memcpy(
                        pm4[j],
                        reactor_tx_meta_[ack_indices[grp_pos[k + j]]].meta32,
                        m::METADATA_LEN);
                }
                m::chacha20_poly1305_seal_meta32_batch4(sub4, &g_nonces[k], pm4,
                                                        sm4);
                for (size_t j = 0; j < 4; ++j) emit_ack_slot(k + j, sm4[j]);
                k += 4;
            }
            if (k < gcnt) {
                const size_t rem = gcnt - k;
                alignas(16) uint8_t n16_t[4][16];
                alignas(16) uint8_t non_t[4][m::NONCE_LEN];
                alignas(16) uint8_t sub_t[4][m::KEY_LEN];
                alignas(16) uint8_t pm_t[4][m::METADATA_LEN];
                alignas(16) uint8_t sm_t[4][m::METADATA_LEN + m::TAG_LEN];
                for (size_t j = 0; j < 4; ++j) {
                    const size_t src = k + ((j < rem) ? j : 0);
                    std::memcpy(n16_t[j], g_n16[src], 16);
                    std::memcpy(non_t[j], g_nonces[src], m::NONCE_LEN);
                    std::memcpy(
                        pm_t[j],
                        reactor_tx_meta_[ack_indices[grp_pos[src]]].meta32,
                        m::METADATA_LEN);
                }
                m::hchacha20_subkey_batch4(mkey, n16_t, sub_t);
                m::chacha20_poly1305_seal_meta32_batch4(sub_t, non_t, pm_t,
                                                        sm_t);
                for (size_t j = 0; j < rem; ++j) emit_ack_slot(k + j, sm_t[j]);
            }
        }
        (void)nonces16;
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    // Batches N adopted UDP session `writev(target_fd)` calls + M outgoing ACK
    // `sendmsg(carrier_fd)` calls into ONE single `io_uring_enter` transition!
    void flush_uplinks_and_reactor_tx_uring(
        m::LinuxIoUring& ring, MieruSession** raw_sessions,
        size_t sess_cnt,
        m::SmallVec<m::uring_abi::Cqe, 32>* deferred_other = nullptr) noexcept {
        if (!ring.available()) {
            for (size_t i = 0; i < sess_cnt; ++i) {
                raw_sessions[i]->flush_adopted_uplink(false);
            }
            flush_reactor_tx_queue();
            return;
        }

        // Deduplicate & sort session pointers in global `std::less` total order
        // so locking `rx_mu_` across the batch is 100% deadlock-free.
        MieruSession* uniq[kUdpIoBatchSize];
        size_t ucnt = 0;
        for (size_t i = 0; i < sess_cnt && ucnt < kUdpIoBatchSize; ++i) {
            if (raw_sessions[i] && !raw_sessions[i]->is_closed()) {
                uniq[ucnt++] = raw_sessions[i];
            }
        }
        std::sort(uniq, uniq + ucnt, std::less<MieruSession*>{});
        ucnt = static_cast<size_t>(std::unique(uniq, uniq + ucnt) - uniq);

        if (ucnt < 2 || ucnt + reactor_tx_count_ < 4) {
            for (size_t i = 0; i < ucnt; ++i) {
                uniq[i]->flush_adopted_uplink(false);
            }
            flush_reactor_tx_queue();
            return;
        }

        static constexpr uint64_t kUpTag = 0x5550'0000'0000'0000ULL;
        static constexpr uint64_t kAckTag = 0x414B'0000'0000'0000ULL;

        std::mutex* rx_mus[kUdpIoBatchSize];
        struct iovec up_iovs[kUdpIoBatchSize][2];
        struct msghdr up_mhs[kUdpIoBatchSize]{};
        int32_t up_res[kUdpIoBatchSize];
        bool up_submitted[kUdpIoBatchSize];
        size_t total_sqes = 0;

        for (size_t i = 0; i < ucnt; ++i) {
            up_submitted[i] = false;
            rx_mus[i] = &uniq[i]->rx_mutex_for_batch();
            rx_mus[i]->lock();
            uint32_t iovcnt = 0;
            const int afd =
                uniq[i]->prepare_adopted_uplink_uring_rx_locked(up_iovs[i],
                                                                iovcnt);
            if (afd >= 0 && iovcnt > 0) {
                up_mhs[i].msg_iov = up_iovs[i];
                up_mhs[i].msg_iovlen = iovcnt;
                if (ring.prep_sendmsg(afd, &up_mhs[i], send_flags_nowait(),
                                      kUpTag | i)) {
                    up_submitted[i] = true;
                    up_res[i] = -EIO;
                    ++total_sqes;
                }
            }
        }

        const size_t ack_cnt = reactor_tx_count_;
        const int cfd = fd_.load(std::memory_order_acquire);
        sockaddr_storage ack_addrs[kUdpIoBatchSize];
        struct iovec ack_iovs[kUdpIoBatchSize];
        struct msghdr ack_hdrs[kUdpIoBatchSize];
        bool locked_udp_tx = false;
        if (ack_cnt > 0) {
            reactor_tx_count_ = 0;
            if (cfd >= 0) {
                materialize_deferred_reactor_acks(ack_cnt);
                udp_socket_send_mu_.lock();
                locked_udp_tx = true;
                for (size_t a = 0; a < ack_cnt; ++a) {
                    ack_iovs[a].iov_base =
                        reactor_tx_slab_.data() + a * kReactorTxSlotBytes;
                    ack_iovs[a].iov_len = reactor_tx_meta_[a].len;
                    if (role_ == Role::Client) {
                        if (ring.prep_send(cfd, ack_iovs[a].iov_base,
                                           static_cast<uint32_t>(
                                               ack_iovs[a].iov_len),
                                           send_flags_nowait(), kAckTag | a)) {
                            ++total_sqes;
                        }
                    } else {
                        socklen_t alen = 0;
                        reactor_tx_meta_[a].peer.to_sockaddr(ack_addrs[a],
                                                             alen);
                        ack_hdrs[a].msg_name = &ack_addrs[a];
                        ack_hdrs[a].msg_namelen = alen;
                        ack_hdrs[a].msg_iov = &ack_iovs[a];
                        ack_hdrs[a].msg_iovlen = 1;
                        ack_hdrs[a].msg_control = nullptr;
                        ack_hdrs[a].msg_controllen = 0;
                        ack_hdrs[a].msg_flags = 0;
                        if (ring.prep_sendmsg(cfd, &ack_hdrs[a],
                                              send_flags_nowait(),
                                              kAckTag | a, false)) {
                            ++total_sqes;
                        }
                    }
                }
            } else {
                for (size_t a = 0; a < ack_cnt; ++a) {
                    reactor_tx_meta_[a].deferred_ack = false;
                    reactor_tx_meta_[a].ack_sess.reset();
                    reactor_tx_meta_[a].ack_ke.reset();
                }
            }
        }

        if (total_sqes > 0) {
            (void)ring.submit_and_drain_matching(
                total_sqes,
                [&](const m::uring_abi::Cqe& c) noexcept {
                    const uint64_t hi = c.user_data & 0xFFFF'0000'0000'0000ULL;
                    return hi == kUpTag || hi == kAckTag;
                },
                [&](const m::uring_abi::Cqe& c) noexcept {
                    if ((c.user_data & 0xFFFF'0000'0000'0000ULL) == kUpTag) {
                        const size_t idx =
                            static_cast<size_t>(c.user_data & 0xFFu);
                        if (idx < ucnt) up_res[idx] = c.res;
                    }
                },
                [&](const m::uring_abi::Cqe& c) noexcept {
                    if (deferred_other) deferred_other->push_back(c);
                });
        }
        if (locked_udp_tx) udp_socket_send_mu_.unlock();

        m::SmallVec<MieruSession*, 16> win_update_sessions;
        m::SmallVec<AdoptedTargetCallbacks, 8> close_cbs;
        for (size_t i = 0; i < ucnt; ++i) {
            bool need_win_up = false;
            AdoptedTargetCallbacks cb{};
            if (up_submitted[i]) {
                uniq[i]->commit_adopted_uplink_uring_rx_locked(
                    up_res[i], need_win_up, cb);
            }
            rx_mus[i]->unlock();
            if (need_win_up) win_update_sessions.push_back(uniq[i]);
            if (cb.on_session_closed) close_cbs.push_back(cb);
        }
        for (size_t i = 0; i < win_update_sessions.size(); ++i) {
            (void)win_update_sessions[i]->send_ack();
        }
        for (size_t i = 0; i < close_cbs.size(); ++i) {
            close_cbs[i].on_session_closed(close_cbs[i].shard,
                                           close_cbs[i].entry_id);
        }
        if (reactor_tx_count_ > 0) {
            flush_reactor_tx_queue();
        }
    }
#endif

    void flush_reactor_tx_queue() noexcept {
        if (reactor_tx_count_ == 0) return;
        const size_t cnt_sz = reactor_tx_count_;
        reactor_tx_count_ = 0;
        const int fd = fd_.load(std::memory_order_acquire);
        if (fd < 0) {
            for (size_t i = 0; i < cnt_sz; ++i) {
                reactor_tx_meta_[i].deferred_ack = false;
                reactor_tx_meta_[i].ack_sess.reset();
                reactor_tx_meta_[i].ack_ke.reset();
            }
            return;
        }
        materialize_deferred_reactor_acks(cnt_sz);
        std::lock_guard<std::mutex> slock(udp_socket_send_mu_);
#ifdef __linux__
        if (role_ == Role::Server && cnt_sz > 1) {
            std::array<sockaddr_storage, kUdpIoBatchSize> addrs{};
            std::array<struct iovec, kUdpIoBatchSize> iovs{};
            std::array<struct mmsghdr, kUdpIoBatchSize> msgs{};
            const unsigned cnt =
                static_cast<unsigned>(std::min(cnt_sz, kUdpIoBatchSize));
            for (unsigned i = 0; i < cnt; ++i) {
                socklen_t alen = 0;
                reactor_tx_meta_[i].peer.to_sockaddr(addrs[i], alen);
                iovs[i].iov_base =
                    reactor_tx_slab_.data() + i * kReactorTxSlotBytes;
                iovs[i].iov_len = reactor_tx_meta_[i].len;
                msgs[i].msg_hdr.msg_name = &addrs[i];
                msgs[i].msg_hdr.msg_namelen = alen;
                msgs[i].msg_hdr.msg_iov = &iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
            int sent = 0;
            do {
                sent = ::sendmmsg(fd, msgs.data(), cnt, send_flags());
            } while (sent < 0 && errno == EINTR);
            for (unsigned i = (sent > 0 ? static_cast<unsigned>(sent) : 0u);
                 i < cnt; ++i) {
                socklen_t alen = msgs[i].msg_hdr.msg_namelen;
                (void)::sendto(
                    fd, reactor_tx_slab_.data() + i * kReactorTxSlotBytes,
                    reactor_tx_meta_[i].len, send_flags(),
                    reinterpret_cast<const sockaddr*>(&addrs[i]), alen);
            }
            return;
        }
#endif
        PeerKey cached_peer{};
        bool has_cached_sa = false;
        sockaddr_storage cached_ss{};
        socklen_t cached_ss_len = 0;
        for (size_t i = 0; i < cnt_sz; ++i) {
            const uint8_t* ptr =
                reactor_tx_slab_.data() + i * kReactorTxSlotBytes;
            const size_t len = reactor_tx_meta_[i].len;
            if (role_ == Role::Client) {
                ssize_t n = 0;
                do {
                    n = ::send(fd, ptr, len, send_flags());
                } while (n < 0 && errno == EINTR);
            } else {
                if (!has_cached_sa || !(reactor_tx_meta_[i].peer == cached_peer)) {
                    cached_peer = reactor_tx_meta_[i].peer;
                    cached_peer.to_sockaddr(cached_ss, cached_ss_len);
                    has_cached_sa = true;
                }
                ssize_t n = 0;
                do {
                    n = ::sendto(fd, ptr, len, send_flags(),
                                 reinterpret_cast<const sockaddr*>(&cached_ss),
                                 cached_ss_len);
                } while (n < 0 && errno == EINTR);
            }
        }
    }

    struct ReactorPeerCacheEntry {
        PeerKey peer{};
        std::shared_ptr<const PeerIdentity> primary_id;
        std::shared_ptr<const PeerIdentity> secondary_id;
        std::vector<std::shared_ptr<const PeerIdentity>> extra_ids;
        bool occupied{false};
    };

    struct ReactorSessionCacheEntry {
        PeerKey peer{};
        uint32_t sid{0};
        std::shared_ptr<MieruSession> sess;
    };

    // 2-way set-associative reactor-local peer & session caches (64 sets x 2 ways
    // = 128 slots each), eliminating birthday-paradox collisions when multi-port
    // UDP clients multiplex 8-32 concurrent sockets/sessions!
    struct ReactorRxCache {
        static constexpr size_t kPeerSets = 64;
        static constexpr size_t kSessSets = 64;
        static constexpr size_t kWays = 2;
        uint64_t epoch{0};
        ReactorPeerCacheEntry peers[kPeerSets][kWays]{};
        uint8_t peer_victim[kPeerSets]{};
        ReactorSessionCacheEntry sessions[kSessSets][kWays]{};
        uint8_t sess_victim[kSessSets]{};

        void clear() noexcept {
            for (size_t s = 0; s < kPeerSets; ++s) {
                for (size_t w = 0; w < kWays; ++w) {
                    peers[s][w].primary_id.reset();
                    peers[s][w].secondary_id.reset();
                    peers[s][w].extra_ids.clear();
                    peers[s][w].occupied = false;
                }
            }
            for (size_t s = 0; s < kSessSets; ++s) {
                for (size_t w = 0; w < kWays; ++w) {
                    sessions[s][w].sess.reset();
                    sessions[s][w].sid = 0;
                }
            }
        }

        void sync_epoch(uint64_t cur_epoch) noexcept {
            if (epoch != cur_epoch) {
                clear();
                epoch = cur_epoch;
            }
        }

        ReactorPeerCacheEntry& lookup_or_load_peer(MieruLink& link,
                                                   const PeerKey& peer) {
            const size_t set_idx =
                static_cast<size_t>(peer.endpoint_hash()) & (kPeerSets - 1);
            for (size_t w = 0; w < kWays; ++w) {
                auto& slot = peers[set_idx][w];
                if (slot.occupied && slot.peer == peer && slot.primary_id) {
                    peer_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                    return slot;
                }
            }
            size_t choose = peer_victim[set_idx] & 1u;
            for (size_t w = 0; w < kWays; ++w) {
                if (!peers[set_idx][w].occupied) {
                    choose = w;
                    break;
                }
            }
            peer_victim[set_idx] = static_cast<uint8_t>(choose ^ 1u);
            auto& slot = peers[set_idx][choose];
            slot.peer = peer;
            slot.primary_id.reset();
            slot.secondary_id.reset();
            slot.extra_ids.clear();
            slot.occupied = false;
            if (link.role_ == Role::Client) {
                slot.primary_id = link.client_peer_identity_;
                slot.occupied = (slot.primary_id != nullptr);
            } else {
                std::lock_guard<std::mutex> lock(link.sessions_mutex_);
                if (PeerContext* pctx = link.peers_.find(peer)) {
                    slot.primary_id = pctx->primary_id;
                    slot.secondary_id = pctx->secondary_id;
                    slot.extra_ids = pctx->extra_ids;
                    slot.occupied = (slot.primary_id != nullptr);
                }
            }
            return slot;
        }

        const std::shared_ptr<MieruSession>* lookup_session(
            const PeerKey& peer, uint32_t sid,
            const WindowKeyEntry& pkt_ke,
            const UserWindowKeyCache* pkt_cache,
            uint64_t center_win) noexcept {
            const size_t set_idx = static_cast<size_t>(
                (peer.endpoint_hash() ^
                 (static_cast<uint64_t>(sid) * 0x9E3779B97F4A7C15ULL)) &
                (kSessSets - 1));
            for (size_t w = 0; w < kWays; ++w) {
                const auto& slot = sessions[set_idx][w];
                if (slot.sess && slot.sid == sid && slot.peer == peer &&
                    !slot.sess->is_closed() &&
                    slot.sess->accepts_packet_key(pkt_ke, pkt_cache,
                                                  center_win)) {
                    sess_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                    return &slot.sess;
                }
            }
            return nullptr;
        }

        void store_session(const PeerKey& peer, uint32_t sid,
                           const std::shared_ptr<MieruSession>& s) noexcept {
            if (!s || s->is_closed()) return;
            const size_t set_idx = static_cast<size_t>(
                (peer.endpoint_hash() ^
                 (static_cast<uint64_t>(sid) * 0x9E3779B97F4A7C15ULL)) &
                (kSessSets - 1));
            for (size_t w = 0; w < kWays; ++w) {
                if (sessions[set_idx][w].sid == sid &&
                    sessions[set_idx][w].peer == peer) {
                    sessions[set_idx][w].sess = s;
                    sess_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                    return;
                }
            }
            size_t choose = sess_victim[set_idx] & 1u;
            for (size_t w = 0; w < kWays; ++w) {
                if (!sessions[set_idx][w].sess) {
                    choose = w;
                    break;
                }
            }
            sess_victim[set_idx] = static_cast<uint8_t>(choose ^ 1u);
            sessions[set_idx][choose].peer = peer;
            sessions[set_idx][choose].sid = sid;
            sessions[set_idx][choose].sess = s;
        }
    };

    void process_one_udp_datagram(
        uint8_t* pkt, size_t n, const PeerKey& peer,
        ReactorPeerCacheEntry* preloaded_pslot,
        int64_t batch_now_ns, uint32_t batch_now_min,
        uint64_t batch_center_win,
        const uint8_t* precomputed_primary_subkey,
        const uint8_t* precomputed_primary_meta,
        bool primary_meta_checked,
        ReactorRxCache& rx_cache,
        m::AlignedRawBuf& low_entropy_scratch,
        m::SmallVec<std::shared_ptr<MieruSession>, 64>& batch_dirty_sessions) {
        if (n < m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN) return;
        if (role_ == Role::Client &&
            (peer.port != default_peer_.port || peer.addr != default_peer_.addr)) {
            return;
        }

        const uint8_t* nonce = pkt;
        const uint8_t* sealed_meta = pkt + m::NONCE_LEN;
        uint8_t* rest = pkt + 72;
        const size_t rest_len = n - 72;

        auto* pslot_ptr =
            (preloaded_pslot && preloaded_pslot->occupied &&
             preloaded_pslot->peer == peer && preloaded_pslot->primary_id)
                ? preloaded_pslot
                : &rx_cache.lookup_or_load_peer(*this, peer);
        std::shared_ptr<const PeerIdentity> matched_id;
        std::shared_ptr<const WindowKeyEntry> matched_ke;
        bool rotated_window_key = false;
        UnifiedMeta meta;
        std::optional<m::PacketSubkeyAead> pkt_aead;

        auto try_id = [&](const std::shared_ptr<const PeerIdentity>& id,
                          const uint8_t* pre_sub,
                          const uint8_t* pre_meta,
                          bool pre_checked) -> bool {
            if (!id || !id->is_gen_alive(role_)) return false;
            const WindowKeyEntry* tried_ke = nullptr;
            if (id->key_entry &&
                window_in_current_triplet(id->key_entry->window_sec,
                                          batch_center_win)) [[likely]] {
                tried_ke = id->key_entry.get();
                if (pre_checked) [[likely]] {
                    if (pre_meta != nullptr) {
                        pkt_aead.emplace(
                            m::PacketSubkeyAead::PrecomputedSubkeyTag{},
                            pre_sub, nonce);
                        if (parse_unified_meta_into(pre_meta, batch_now_min,
                                                    meta)) {
                            matched_id = id;
                            matched_ke = id->key_entry;
                            return true;
                        }
                        pkt_aead.reset();
                        return false;
                    }
                } else {
                    if (pre_sub != nullptr) {
                        pkt_aead.emplace(
                            m::PacketSubkeyAead::PrecomputedSubkeyTag{},
                            pre_sub, nonce);
                    } else {
                        pkt_aead.emplace(id->key_entry->key, nonce);
                    }
                    uint8_t plain_meta[m::METADATA_LEN];
                    if (pkt_aead->open_to(sealed_meta, 48, plain_meta)) {
                        if (parse_unified_meta_into(plain_meta, batch_now_min,
                                                    meta)) {
                            matched_id = id;
                            matched_ke = id->key_entry;
                            return true;
                        }
                        pkt_aead.reset();
                        return false;
                    }
                    pkt_aead.reset();
                }
            }

            if (id->key_cache && id->hint.check(nonce)) {
                WindowTriplet trip =
                    id->key_cache->get_triplet(batch_center_win);
                uint8_t plain_meta[m::METADATA_LEN];
                for (const auto& cand_ke : trip.entries) {
                    if (!cand_ke || cand_ke.get() == tried_ke) continue;
                    pkt_aead.emplace(cand_ke->key, nonce);
                    if (!pkt_aead->open_to(sealed_meta, 48, plain_meta)) {
                        pkt_aead.reset();
                        continue;
                    }
                    if (!parse_unified_meta_into(plain_meta, batch_now_min,
                                                 meta)) {
                        pkt_aead.reset();
                        return false;
                    }
                    matched_id = id;
                    matched_ke = cand_ke;
                    rotated_window_key = true;
                    return true;
                }
            }
            return false;
        };

        auto try_slot_all = [&](ReactorPeerCacheEntry& sl,
                                const uint8_t* pre_sub,
                                const uint8_t* pre_meta,
                                bool pre_checked) -> bool {
            if (try_id(sl.primary_id, pre_sub, pre_meta, pre_checked)) {
                return true;
            }
            if (try_id(sl.secondary_id, nullptr, nullptr, false)) {
                return true;
            }
            for (const auto& ext : sl.extra_ids) {
                if (try_id(ext, nullptr, nullptr, false)) return true;
            }
            return false;
        };

        if (!try_slot_all(*pslot_ptr, precomputed_primary_subkey,
                          precomputed_primary_meta, primary_meta_checked))
            [[unlikely]] {
            pslot_ptr->occupied = false;
            pslot_ptr = &rx_cache.lookup_or_load_peer(*this, peer);
            (void)try_slot_all(*pslot_ptr, nullptr, nullptr, false);
        }

        if (matched_id && matched_ke && rotated_window_key) {
            auto updated_id = std::make_shared<PeerIdentity>(PeerIdentity{
                matched_ke, matched_id->key_cache, matched_id->username,
                matched_id->email, matched_id->hint, matched_id->gen});
            if (pslot_ptr->primary_id &&
                PeerContext::same_user_identity(
                    *pslot_ptr->primary_id, matched_id->key_cache,
                    matched_id->username)) {
                pslot_ptr->primary_id = updated_id;
            } else {
                pslot_ptr->secondary_id = std::move(pslot_ptr->primary_id);
                pslot_ptr->primary_id = updated_id;
            }
            pslot_ptr->occupied = true;
            matched_id = std::move(updated_id);
        }

        auto verify_and_decrypt_body = [&](const uint8_t*& out_plain,
                                           size_t& out_len) -> bool {
            out_plain = nullptr;
            out_len = 0;
            if (rest_len < meta.prefix_length) return false;
            uint8_t* body = rest + meta.prefix_length;
            const size_t body_len = rest_len - meta.prefix_length;
            if (meta.payload_length == 0) {
                return body_len == meta.suffix_length;
            }
            const size_t wire_len =
                static_cast<size_t>(meta.payload_length) + m::TAG_LEN;
            if (body_len != wire_len + meta.suffix_length) return false;
            if (m::is_low_entropy_protocol(meta.protocol)) [[unlikely]] {
                out_len = meta.extracted_length;
                if (low_entropy_scratch.capacity() < out_len) {
                    low_entropy_scratch.ensure_capacity(
                        std::max<size_t>(out_len, 2048));
                }
                if (!m::low_entropy_decode_to(
                        body, meta.payload_length, out_len, meta.low_mode,
                        meta.low_mask, meta.rotation,
                        low_entropy_scratch.data())) {
                    return false;
                }
                if (!pkt_aead->open_gather(
                        low_entropy_scratch.data(), out_len,
                        body + meta.payload_length,
                        low_entropy_scratch.data())) {
                    return false;
                }
                out_plain = low_entropy_scratch.data();
                return true;
            }
            out_len = meta.payload_length;
            if (!pkt_aead->open_to(body, wire_len, body)) {
                return false;
            }
            out_plain = body;
            return true;
        };

        // Steady-state hot path: 0 session-table mutex locks on cached sessions.
        if (matched_id && matched_ke) [[likely]] {
            if (meta.protocol != m::OpenSessionRequest &&
                valid_incoming_proto(meta.protocol)) [[likely]] {
                if (const auto* cached_sp = rx_cache.lookup_session(
                        peer, meta.session_id, *matched_ke,
                        matched_id->key_cache.get(), batch_center_win))
                    [[likely]] {
                    const uint8_t* plain_ptr = nullptr;
                    size_t plain_len = 0;
                    if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
                    if (replay_ &&
                        replay_->reject_and_record_nonce24(0, nonce)) {
                        return;
                    }
                    if (rotated_window_key && role_ == Role::Server) {
                        std::lock_guard<std::mutex> lock(sessions_mutex_);
                        if (PeerContext* pctx = peers_.find(peer)) {
                            pctx->bind_authenticated_key(
                                matched_ke, matched_id->key_cache,
                                matched_id->username, matched_id->hint,
                                matched_id->email, matched_id->gen);
                        }
                    }
                    MieruSession* raw_sess = cached_sp->get();
                    raw_sess->on_segment(meta, plain_ptr, plain_len,
                                         /*in_udp_batch=*/true, batch_now_ns);
                    if (!raw_sess->batch_dirty_flag) {
                        raw_sess->batch_dirty_flag = true;
                        batch_dirty_sessions.push_back(*cached_sp);
                    }
                    return;
                }
            }

            std::shared_ptr<MieruSession> existing_sess;
            {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                if (PeerContext* pctx = peers_.find(peer)) {
                    if (auto* w = pctx->sessions.find(meta.session_id)) {
                        if (auto s = w->lock();
                            s && s->accepts_packet_key(
                                     *matched_ke, matched_id->key_cache.get(),
                                     batch_center_win)) {
                            existing_sess = std::move(s);
                            rx_cache.store_session(peer, meta.session_id,
                                                   existing_sess);
                        }
                    }
                }
                if (!existing_sess && role_ == Role::Server &&
                    (meta.protocol != m::OpenSessionRequest ||
                     meta.session_id == 0)) {
                    return;
                }
            }

            const uint8_t* plain_ptr = nullptr;
            size_t plain_len = 0;
            if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
            if (replay_ && replay_->reject_and_record_nonce24(0, nonce)) {
                return;
            }
            if (rotated_window_key && existing_sess && role_ == Role::Server) {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                if (PeerContext* pctx = peers_.find(peer)) {
                    pctx->bind_authenticated_key(
                        matched_ke, matched_id->key_cache,
                        matched_id->username, matched_id->hint,
                        matched_id->email, matched_id->gen);
                }
            }
            std::shared_ptr<MieruSession> sess;
            if (existing_sess && meta.protocol != m::OpenSessionRequest &&
                valid_incoming_proto(meta.protocol)) {
                existing_sess->on_segment(meta, plain_ptr, plain_len,
                                          /*in_udp_batch=*/true, batch_now_ns);
                sess = std::move(existing_sess);
            } else {
                sess = dispatch_segment(
                    peer, meta, plain_ptr, plain_len, matched_id->username,
                    matched_id->hint, matched_id->email, matched_id->gen,
                    matched_ke, matched_id->key_cache,
                    /*in_udp_batch=*/true, batch_center_win);
                if (sess) {
                    pslot_ptr->occupied = false;
                    rx_cache.store_session(peer, meta.session_id, sess);
                }
            }
            if (sess && !sess->batch_dirty_flag) {
                sess->batch_dirty_flag = true;
                batch_dirty_sessions.push_back(std::move(sess));
            }
            return;
        }

        // Cold first-packet peer discovery path (heavy string/hint locals live ONLY here!).
        auto disc = discover_first(peer.ip_only_hash32(), nonce, sealed_meta);
        if (!disc.has_value()) return;
        meta = disc->meta;
        if (meta.session_id == 0) return;
        if (role_ == Role::Server && meta.protocol != m::OpenSessionRequest) {
            bool has_authorized_existing = false;
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (PeerContext* pctx = peers_.find(peer)) {
                if (auto* w = pctx->sessions.find(meta.session_id)) {
                    if (auto s = w->lock();
                        s && s->accepts_packet_key(*disc->key_entry,
                                                   disc->key_cache.get(),
                                                   batch_center_win)) {
                        has_authorized_existing = true;
                    }
                }
            }
            if (!has_authorized_existing) return;
        }
        pkt_aead.emplace(disc->key_entry->key, nonce);
        const uint8_t* plain_ptr = nullptr;
        size_t plain_len = 0;
        if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
        if (replay_ && replay_->reject_and_record_nonce24(0, nonce)) {
            return;
        }
        auto sess = dispatch_segment(
            peer, meta, plain_ptr, plain_len, disc->username, disc->hint,
            disc->email, disc->generation, disc->key_entry, disc->key_cache,
            /*in_udp_batch=*/true, batch_center_win);
        if (sess) {
            pslot_ptr->occupied = false;
            rx_cache.store_session(peer, meta.session_id, sess);
            if (!sess->batch_dirty_flag) {
                sess->batch_dirty_flag = true;
                batch_dirty_sessions.push_back(std::move(sess));
            }
        }
    }

    // Event-driven UDP reactor combining batch I/O (`recvmmsg` + Linux `UDP_GRO`
    // super-datagram slicing / persistent `kqueue` microsecond wakeup),
    // 4/8-way + tail-masked 100% SIMD HChaCha20 & 32B metadata AEAD,
    // reactor-local zero-lock peer/session cache, 250us/32KiB adaptive uplink
    // `::writev` micro-coalescing, batch-coalesced delayed ACKs, and O(log_4 N)
    // microsecond timer heap.
    void udp_reactor_loop() {
        tls_active_udp_reactor_ = this;
        struct ReactorTlsGuard {
            ~ReactorTlsGuard() { tls_active_udp_reactor_ = nullptr; }
        } tls_guard;

        ReactorRxCache rx_cache;
        m::AlignedRawBuf low_entropy_scratch;
        m::SmallVec<std::shared_ptr<MieruSession>, 64> batch_dirty;
        m::SmallVec<std::shared_ptr<MieruSession>, 32> pending_delack;
        m::SmallVec<std::shared_ptr<MieruSession>, 32> pending_uplink_coalesce;
        reactor_tx_slab_.ensure_capacity(kUdpIoBatchSize * kReactorTxSlotBytes);
        reactor_tx_count_ = 0;
        int64_t last_peer_sweep_ns = steady_now_ns();

#if defined(__APPLE__) || defined(__FreeBSD__)
        const int init_fd = fd_.load(std::memory_order_acquire);
        const int kq_fd = (init_fd >= 0) ? ::kqueue() : -1;
        struct KqGuard {
            int fd;
            ~KqGuard() {
                if (fd >= 0) ::close(fd);
            }
        } kq_guard{kq_fd};
        if (kq_fd >= 0) {
            struct kevent reg[2]{};
            int nreg = 0;
            EV_SET(&reg[nreg++], static_cast<uintptr_t>(init_fd), EVFILT_READ,
                   EV_ADD | EV_ENABLE, 0, 0, reinterpret_cast<void*>(1));
            if (wake_pipe_[0] >= 0) {
                EV_SET(&reg[nreg++], static_cast<uintptr_t>(wake_pipe_[0]),
                       EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
                       reinterpret_cast<void*>(2));
            }
            (void)::kevent(kq_fd, reg, nreg, nullptr, 0, nullptr);
        }
#endif

#ifdef __linux__
        static constexpr size_t kLinuxGroMsgs = 8;
        static constexpr size_t kLinuxGroSlotBytes = 65536;
        static constexpr size_t kMaxUdpSubPkts = 384;
        static constexpr size_t kGroCmsgSpace = CMSG_SPACE(sizeof(uint16_t));
        static constexpr size_t kMaxConsecutiveUdpDrains = 8;
#if KERLICO_HAS_LINUX_IO_URING
        static constexpr size_t kProactorCmsgSpace = 64;
        static constexpr uint64_t kUdpWakeTag = 0x7577'0000'0000'0001ULL;
        static constexpr uint64_t kUdpRecvMultiTag = 0x7572'0000'0000'0002ULL;
        m::LinuxIoUring rx_uring;
        bool use_proactor_udp_rx = false;
        int udp_rx_fixed = -1;
        int wake_rx_fixed = -1;
        bool udp_rx_armed = false;
        struct msghdr rx_tpl_msg{};
        rx_tpl_msg.msg_namelen = sizeof(sockaddr_storage);
        rx_tpl_msg.msg_controllen = kProactorCmsgSpace;
        m::SmallVec<m::uring_abi::Cqe, 32> deferred_udp_cqes;
        m::SmallVec<uint16_t, 32> used_rx_bids;
        if (rx_uring.init(256, /*single_issuer=*/true)) {
            const int init_udp_fd = fd_.load(std::memory_order_acquire);
            // Use raw descriptors instead of `IORING_REGISTER_FILES` to avoid
            // pinning `io_rsrc_node` epochs on Linux 6.x `rsrc_ref_list`.
            if (rx_uring.init_pbuf_ring(
                    /*count=*/32u, /*headroom=*/0u,
                    /*data_len=*/kLinuxGroSlotBytes + 256u, /*tailroom=*/0u)) {
                if (wake_pipe_[0] >= 0) {
                    (void)rx_uring.prep_poll_add_fixed(
                        wake_pipe_[0], wake_rx_fixed, POLLIN, kUdpWakeTag,
                        /*multishot=*/true);
                }
                if (init_udp_fd >= 0 &&
                    rx_uring.prep_recvmsg_multishot(
                        init_udp_fd, udp_rx_fixed, &rx_tpl_msg,
                        kUdpRecvMultiTag)) {
                    udp_rx_armed = true;
                    use_proactor_udp_rx = true;
                }
            }
        }
#endif
        m::AlignedRawBuf rx_slab{kLinuxGroMsgs * kLinuxGroSlotBytes};
        m::AlignedRawBuf rx_cmsgs{kLinuxGroMsgs * kGroCmsgSpace};
        std::array<sockaddr_storage, kLinuxGroMsgs> rx_addrs{};
        std::array<struct iovec, kLinuxGroMsgs> rx_iovs{};
        std::array<struct mmsghdr, kLinuxGroMsgs> rx_msgs{};
        for (size_t i = 0; i < kLinuxGroMsgs; ++i) {
            rx_iovs[i].iov_base = rx_slab.data() + i * kLinuxGroSlotBytes;
            rx_iovs[i].iov_len = kLinuxGroSlotBytes;
            rx_msgs[i].msg_hdr.msg_name = &rx_addrs[i];
            rx_msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            rx_msgs[i].msg_hdr.msg_iov = &rx_iovs[i];
            rx_msgs[i].msg_hdr.msg_iovlen = 1;
            rx_msgs[i].msg_hdr.msg_control = rx_cmsgs.data() + i * kGroCmsgSpace;
            rx_msgs[i].msg_hdr.msg_controllen = kGroCmsgSpace;
        }
#else
        static constexpr size_t kFastSlotBytes = 2048;
        static constexpr size_t kMaxUdpSubPkts = kUdpIoBatchSize;
        static constexpr size_t kMaxConsecutiveUdpDrains = 4;
        m::AlignedRawBuf rx_slab{kUdpIoBatchSize * kFastSlotBytes};
        std::array<sockaddr_storage, kUdpIoBatchSize> rx_addrs{};
#endif
        std::array<uint8_t*, kMaxUdpSubPkts> rx_ptrs;
        std::array<size_t, kMaxUdpSubPkts> rx_lens;
        std::array<PeerKey, kMaxUdpSubPkts> rx_peers;
        std::array<ReactorPeerCacheEntry*, kMaxUdpSubPkts> pkt_pslots;
        alignas(16) uint8_t batch_subkeys[kMaxUdpSubPkts][m::KEY_LEN];
        alignas(16) uint8_t batch_plain_meta[kMaxUdpSubPkts][m::METADATA_LEN];
        std::array<uint8_t, kMaxUdpSubPkts> has_pre_subkey;
        std::array<uint8_t, kMaxUdpSubPkts> pre_meta_checked;
        std::array<uint8_t, kMaxUdpSubPkts> pre_meta_valid;

        while (is_alive()) {
            const int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0) break;

            rx_cache.sync_epoch(sessions_epoch_.load(std::memory_order_acquire));

            int64_t wait_ns = 200'000'000LL;
            int64_t top_dl =
                next_timer_top_ns_.load(std::memory_order_relaxed);
            for (const auto& ds : pending_delack) {
                if (!ds->is_closed() && ds->has_unacked_rx()) {
                    const int64_t ddl = ds->delayed_ack_deadline_ns();
                    if (ddl > 0 && ddl < top_dl) top_dl = ddl;
                }
            }
            for (const auto& us : pending_uplink_coalesce) {
                if (!us->is_closed() && us->in_reactor_uplink_coalesce) {
                    if (us->uplink_coalesce_deadline_ns < top_dl) {
                        top_dl = us->uplink_coalesce_deadline_ns;
                    }
                }
            }
            if (top_dl != INT64_MAX) {
                const int64_t diff_ns = top_dl - steady_now_ns();
                wait_ns = (diff_ns <= 0)
                              ? 0LL
                              : std::min<int64_t>(diff_ns, 250'000'000LL);
            }

            bool fd_ready = false;
            bool wake_ready = false;
            bool fd_invalid = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            bool proactor_delivered = false;
            size_t proactor_valid_cnt = 0;
            bool proactor_need_rearm = false;
            bool wake_need_rearm = false;
            used_rx_bids.clear();
            if (use_proactor_udp_rx) {
                if (!udp_rx_armed) {
                    if (rx_uring.prep_recvmsg_multishot(
                            fd, udp_rx_fixed, &rx_tpl_msg, kUdpRecvMultiTag)) {
                        udp_rx_armed = true;
                    }
                }
                const int64_t eff_wait =
                    deferred_udp_cqes.empty() ? wait_ns : 0LL;
                const int urc = rx_uring.submit_and_wait_ns(eff_wait);
                if (urc < 0 && errno != ETIME && errno != EINTR) {
                    use_proactor_udp_rx = false;
                } else {
                    auto handle_udp_cqe = [&](const m::uring_abi::Cqe& c) noexcept {
                        const bool has_more =
                            (c.flags & m::uring_abi::kCqeFMore) != 0;
                        const bool has_buf =
                            (c.flags & m::uring_abi::kCqeFBuffer) != 0;
                        const uint16_t bid = has_buf
                            ? static_cast<uint16_t>(
                                  c.flags >> m::uring_abi::kCqeBufferShift)
                            : 0u;
                        if (c.user_data == kUdpWakeTag) {
                            if (c.res == -EINVAL &&
                                rx_uring.poll_multi_supported()) {
                                rx_uring.disable_poll_multi();
                                wake_need_rearm = true;
                                return;
                            }
                            wake_ready = true;
                            if (!has_more) wake_need_rearm = true;
                            return;
                        }
                        if (c.user_data != kUdpRecvMultiTag) return;
                        if (!has_more) udp_rx_armed = false;
                        if (c.res == -EINVAL) {
                            if (has_buf) rx_uring.recycle_pbuf(bid);
                            rx_uring.disable_recv_multi();
                            use_proactor_udp_rx = false;
                            return;
                        }
                        if (c.res == -ENOBUFS) {
                            if (has_buf) rx_uring.recycle_pbuf(bid);
                            proactor_need_rearm = true;
                            return;
                        }
                        if (c.res == -ECANCELED) {
                            if (has_buf) rx_uring.recycle_pbuf(bid);
                            return;
                        }
                        if (c.res < 0) {
                            if (has_buf) rx_uring.recycle_pbuf(bid);
                            if (role_ == Role::Client) fd_invalid = true;
                            else proactor_need_rearm = true;
                            return;
                        }
                        if (!has_buf ||
                            static_cast<size_t>(c.res) <
                                sizeof(m::uring_abi::UringRecvmsgOut)) {
                            if (has_buf) rx_uring.recycle_pbuf(bid);
                            if (!has_more) proactor_need_rearm = true;
                            return;
                        }
                        uint8_t* raw = rx_uring.pbuf_data(bid);
                        m::uring_abi::UringRecvmsgOut out{};
                        std::memcpy(&out, raw, sizeof(out));
                        const size_t name_off = sizeof(out);
                        const size_t ctrl_off = name_off + rx_tpl_msg.msg_namelen;
                        const size_t pay_off = ctrl_off + rx_tpl_msg.msg_controllen;
                        if ((out.flags & MSG_TRUNC) != 0 ||
                            out.payloadlen < 72 ||
                            pay_off + out.payloadlen > kLinuxGroSlotBytes + 256u) {
                            rx_uring.recycle_pbuf(bid);
                            if (!has_more) proactor_need_rearm = true;
                            return;
                        }
                        uint16_t gro_seg = 0;
                        if (out.controllen >= sizeof(struct cmsghdr)) {
                            struct msghdr cmh{};
                            cmh.msg_control = raw + ctrl_off;
                            cmh.msg_controllen = out.controllen;
                            for (struct cmsghdr* cm = CMSG_FIRSTHDR(&cmh);
                                 cm != nullptr; cm = CMSG_NXTHDR(&cmh, cm)) {
                                if (cm->cmsg_level == SOL_UDP &&
                                    cm->cmsg_type == UDP_GRO &&
                                    cm->cmsg_len >=
                                        CMSG_LEN(sizeof(uint16_t))) {
                                    std::memcpy(&gro_seg, CMSG_DATA(cm),
                                                sizeof(uint16_t));
                                    break;
                                }
                            }
                        }
                        PeerKey pkey = default_peer_;
                        if (out.namelen > 0 &&
                            out.namelen <= sizeof(sockaddr_storage)) {
                            sockaddr_storage ss{};
                            std::memcpy(&ss, raw + name_off, out.namelen);
                            pkey = PeerKey::from_sockaddr(
                                reinterpret_cast<const sockaddr*>(&ss));
                        }
                        uint8_t* pay_base = raw + pay_off;
                        const size_t total_len = out.payloadlen;
                        bool kept = false;
                        if (gro_seg > 0 && total_len > gro_seg) {
                            size_t off = 0;
                            while (off < total_len &&
                                   proactor_valid_cnt < kMaxUdpSubPkts) {
                                const size_t seg_len = std::min<size_t>(
                                    gro_seg, total_len - off);
                                if (seg_len >= 72) {
                                    rx_ptrs[proactor_valid_cnt] =
                                        pay_base + off;
                                    rx_lens[proactor_valid_cnt] = seg_len;
                                    rx_peers[proactor_valid_cnt] = pkey;
                                    ++proactor_valid_cnt;
                                    kept = true;
                                }
                                off += seg_len;
                            }
                        } else if (proactor_valid_cnt < kMaxUdpSubPkts) {
                            rx_ptrs[proactor_valid_cnt] = pay_base;
                            rx_lens[proactor_valid_cnt] = total_len;
                            rx_peers[proactor_valid_cnt] = pkey;
                            ++proactor_valid_cnt;
                            kept = true;
                        }
                        if (kept) {
                            used_rx_bids.push_back(bid);
                        } else {
                            rx_uring.recycle_pbuf(bid);
                        }
                        if (!has_more) proactor_need_rearm = true;
                    };

                    for (size_t di = 0; di < deferred_udp_cqes.size(); ++di) {
                        handle_udp_cqe(deferred_udp_cqes[di]);
                    }
                    deferred_udp_cqes.clear();
                    rx_uring.for_each_cqe(handle_udp_cqe);

                    // First drain any additional CQEs already sitting in the
                    // userspace CQ ring (0 syscalls!), then reap up to 2 extra
                    // bursts on high-rate data flows.
                    while (rx_uring.cqe_ready() && used_rx_bids.size() < 24 &&
                           proactor_valid_cnt + 48 < kMaxUdpSubPkts) {
                        rx_uring.for_each_cqe(handle_udp_cqe);
                    }
                    for (int reap = 0;
                         reap < 2 && use_proactor_udp_rx && udp_rx_armed &&
                         proactor_valid_cnt >= 4 && used_rx_bids.size() < 24 &&
                         proactor_valid_cnt + 48 < kMaxUdpSubPkts;
                         ++reap) {
                        const size_t before = proactor_valid_cnt;
                        (void)rx_uring.submit_and_wait_ns(0);
                        rx_uring.for_each_cqe(handle_udp_cqe);
                        if (proactor_valid_cnt == before) break;
                    }

                    if (wake_need_rearm && wake_pipe_[0] >= 0) {
                        (void)rx_uring.prep_poll_add_fixed(
                            wake_pipe_[0], wake_rx_fixed, POLLIN, kUdpWakeTag,
                            /*multishot=*/true);
                    }
                    if (use_proactor_udp_rx) {
                        proactor_delivered = true;
                        fd_ready = (proactor_valid_cnt > 0);
                    }
                }
            }
            if (!proactor_delivered)
#endif
#if defined(__APPLE__) || defined(__FreeBSD__)
            if (kq_fd >= 0) {
                struct kevent kev_out[2];
                struct timespec ts{
                    static_cast<time_t>(wait_ns / 1'000'000'000LL),
                    static_cast<long>(wait_ns % 1'000'000'000LL)};
                const int nev = ::kevent(kq_fd, nullptr, 0, kev_out, 2, &ts);
                if (nev < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < nev; ++i) {
                    const uintptr_t tag =
                        reinterpret_cast<uintptr_t>(kev_out[i].udata);
                    if (tag == 2) {
                        wake_ready = true;
                    } else if (tag == 1) {
                        if ((kev_out[i].flags & EV_ERROR) != 0) {
                            fd_invalid = true;
                        } else {
                            fd_ready = true;
                        }
                    }
                }
            } else
#endif
            {
                struct pollfd pfds[2];
                nfds_t nfds = 1;
                pfds[0] = pollfd{fd, POLLIN, 0};
                if (wake_pipe_[0] >= 0) {
                    pfds[1] = pollfd{wake_pipe_[0], POLLIN, 0};
                    nfds = 2;
                }
#ifdef __linux__
                struct timespec ts{
                    static_cast<time_t>(wait_ns / 1'000'000'000LL),
                    static_cast<long>(wait_ns % 1'000'000'000LL)};
                const int pr = ::ppoll(pfds, nfds, &ts, nullptr);
#else
                const int timeout_ms =
                    (wait_ns <= 0)
                        ? 0
                        : static_cast<int>((wait_ns + 999'999LL) / 1'000'000LL);
                const int pr = ::poll(pfds, nfds, timeout_ms);
#endif
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
                    wake_ready = true;
                }
                if (pr > 0 && (pfds[0].revents & POLLNVAL) != 0) {
                    fd_invalid = true;
                }
                if (pr > 0 &&
                    (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
                    fd_ready = true;
                }
            }

            if (wake_ready) {
                drain_wake_pipe();
            }
            if (fd_invalid) {
                break;
            }

            rx_cache.sync_epoch(sessions_epoch_.load(std::memory_order_acquire));

            // 1. Multi-batch non-polling UDP drain: skips redundant readiness
            //    syscalls while packets remain in socket buffer and coalesces
            //    reader/uplink wakeups + outgoing ACKs across bursts!
            if (fd_ready) {
                batch_dirty.clear();
                int64_t drain_now_ns = steady_now_ns();
                uint64_t batch_unix_sec = unix_now_at(drain_now_ns);
                uint32_t batch_now_min =
                    static_cast<uint32_t>(batch_unix_sec / 60);
                uint64_t batch_center_win =
                    m::rounded_time_window(batch_unix_sec);
                bool fatal_client_err = false;

                for (size_t drain_round = 0;
                     drain_round < kMaxConsecutiveUdpDrains; ++drain_round) {
                    if (drain_round > 0) {
                        drain_now_ns = steady_now_ns();
                        batch_unix_sec = unix_now_at(drain_now_ns);
                        batch_now_min =
                            static_cast<uint32_t>(batch_unix_sec / 60);
                        batch_center_win =
                            m::rounded_time_window(batch_unix_sec);
                    }
                    size_t valid_cnt = 0;
                    bool socket_had_full_batch = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                    if (proactor_delivered) {
                        valid_cnt = proactor_valid_cnt;
                        socket_had_full_batch = false;
                    } else
#endif
#ifdef __linux__
                    {
                    for (size_t i = 0; i < kLinuxGroMsgs; ++i) {
                        rx_msgs[i].msg_hdr.msg_namelen =
                            sizeof(sockaddr_storage);
                        rx_msgs[i].msg_hdr.msg_controllen = kGroCmsgSpace;
                        rx_msgs[i].msg_hdr.msg_flags = 0;
                        rx_msgs[i].msg_len = 0;
                    }
                    int got = 0;
                    do {
                        got = ::recvmmsg(fd, rx_msgs.data(),
                                         static_cast<unsigned>(kLinuxGroMsgs),
                                         MSG_DONTWAIT, nullptr);
                    } while (got < 0 && errno == EINTR);
                    if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                        role_ == Role::Client) {
                        fatal_client_err = true;
                        break;
                    }
                    socket_had_full_batch =
                        (got == static_cast<int>(kLinuxGroMsgs));
                    for (int i = 0; i < got; ++i) {
                        const size_t slot = static_cast<size_t>(i);
                        if ((rx_msgs[slot].msg_hdr.msg_flags & MSG_TRUNC) != 0) {
                            continue;
                        }
                        const size_t total_len = rx_msgs[slot].msg_len;
                        if (total_len < 72) continue;
                        uint16_t gro_seg = 0;
                        for (struct cmsghdr* cm =
                                 CMSG_FIRSTHDR(&rx_msgs[slot].msg_hdr);
                             cm != nullptr;
                             cm = CMSG_NXTHDR(&rx_msgs[slot].msg_hdr, cm)) {
                            if (cm->cmsg_level == SOL_UDP &&
                                cm->cmsg_type == UDP_GRO &&
                                cm->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
                                std::memcpy(&gro_seg, CMSG_DATA(cm),
                                            sizeof(uint16_t));
                                break;
                            }
                        }
                        const PeerKey pkey =
                            (rx_msgs[slot].msg_hdr.msg_namelen == 0 &&
                             role_ == Role::Client)
                                ? default_peer_
                                : PeerKey::from_sockaddr(
                                      reinterpret_cast<const sockaddr*>(
                                          &rx_addrs[slot]));
                        uint8_t* slot_base =
                            rx_slab.data() + slot * kLinuxGroSlotBytes;
                        if (gro_seg > 0 && total_len > gro_seg) {
                            size_t off = 0;
                            while (off < total_len &&
                                   valid_cnt < kMaxUdpSubPkts) {
                                const size_t seg_len =
                                    std::min<size_t>(gro_seg, total_len - off);
                                if (seg_len >= 72) {
                                    rx_ptrs[valid_cnt] = slot_base + off;
                                    rx_lens[valid_cnt] = seg_len;
                                    rx_peers[valid_cnt] = pkey;
                                    ++valid_cnt;
                                }
                                off += seg_len;
                            }
                        } else if (valid_cnt < kMaxUdpSubPkts) {
                            rx_ptrs[valid_cnt] = slot_base;
                            rx_lens[valid_cnt] = total_len;
                            rx_peers[valid_cnt] = pkey;
                            ++valid_cnt;
                        }
                    }
                    }
#else
                    size_t raw_got = 0;
                    for (size_t pkt_i = 0; pkt_i < kUdpIoBatchSize; ++pkt_i) {
                        uint8_t* slot_base =
                            rx_slab.data() + valid_cnt * kFastSlotBytes;
                        struct iovec iov{slot_base, kFastSlotBytes};
                        struct msghdr msg{};
                        msg.msg_name = &rx_addrs[valid_cnt];
                        msg.msg_namelen = sizeof(sockaddr_storage);
                        msg.msg_iov = &iov;
                        msg.msg_iovlen = 1;
                        ssize_t n = ::recvmsg(fd, &msg, 0);
                        if (n < 0) {
                            if (errno == EINTR) continue;
                            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                            if (role_ == Role::Client) fatal_client_err = true;
                            break;
                        }
                        ++raw_got;
                        if ((msg.msg_flags & MSG_TRUNC) != 0 || n < 72) continue;
                        rx_ptrs[valid_cnt] = slot_base;
                        rx_lens[valid_cnt] = static_cast<size_t>(n);
                        rx_peers[valid_cnt] =
                            (msg.msg_namelen == 0 && role_ == Role::Client)
                                ? default_peer_
                                : PeerKey::from_sockaddr(
                                      reinterpret_cast<const sockaddr*>(
                                          &rx_addrs[valid_cnt]));
                        ++valid_cnt;
                    }
                    socket_had_full_batch = (raw_got == kUdpIoBatchSize);
#endif
                    if (valid_cnt > 0) {
                        // Cross-port Master-Key (`WindowKeyEntry*`) clustered
                        // 8-way SIMD HChaCha20 + 32B Metadata ChaCha20-Poly1305:
                        // packs interleaved packets from 8+ distinct client UDP
                        // ports sharing the same user key into 100%-occupied
                        // 8-lane SIMD batches!
                        std::memset(has_pre_subkey.data(), 0, valid_cnt);
                        std::memset(pre_meta_checked.data(), 0, valid_cnt);
                        std::memset(pre_meta_valid.data(), 0, valid_cnt);

                        static constexpr size_t kMaxKeyGroups = 32;
                        struct KeyGroup {
                            const WindowKeyEntry* ke;
                            uint16_t head;
                            uint16_t tail;
                            uint16_t count;
                        };
                        KeyGroup key_groups[kMaxKeyGroups];
                        uint16_t next_in_grp[kMaxUdpSubPkts];
                        uint16_t grp_indices[kMaxUdpSubPkts];
                        size_t num_groups = 0;
                        size_t mru_g = 0;

                        for (size_t i = 0; i < valid_cnt; ++i) {
                            auto* pslot =
                                &rx_cache.lookup_or_load_peer(*this, rx_peers[i]);
                            pkt_pslots[i] = pslot;
                            if (!pslot->occupied || !pslot->primary_id ||
                                !pslot->primary_id->is_gen_alive(role_)) {
                                continue;
                            }
                            if ((!pslot->primary_id->key_entry ||
                                 !window_in_current_triplet(
                                     pslot->primary_id->key_entry->window_sec,
                                     batch_center_win)) &&
                                pslot->primary_id->key_cache) {
                                auto refreshed =
                                    pslot->primary_id->key_cache->get_or_derive(
                                        batch_center_win);
                                pslot->primary_id =
                                    std::make_shared<PeerIdentity>(PeerIdentity{
                                        std::move(refreshed),
                                        pslot->primary_id->key_cache,
                                        pslot->primary_id->username,
                                        pslot->primary_id->email,
                                        pslot->primary_id->hint,
                                        pslot->primary_id->gen});
                            }
                            if (!pslot->primary_id->key_entry ||
                                !window_in_current_triplet(
                                    pslot->primary_id->key_entry->window_sec,
                                    batch_center_win)) {
                                continue;
                            }
                            const WindowKeyEntry* ke =
                                pslot->primary_id->key_entry.get();
                            size_t found_g = SIZE_MAX;
                            if (mru_g < num_groups &&
                                key_groups[mru_g].ke == ke) [[likely]] {
                                found_g = mru_g;
                            } else {
                                for (size_t g = 0; g < num_groups; ++g) {
                                    if (key_groups[g].ke == ke) {
                                        found_g = g;
                                        mru_g = g;
                                        break;
                                    }
                                }
                            }
                            const uint16_t idx16 = static_cast<uint16_t>(i);
                            if (found_g != SIZE_MAX) {
                                next_in_grp[key_groups[found_g].tail] = idx16;
                                key_groups[found_g].tail = idx16;
                                ++key_groups[found_g].count;
                            } else if (num_groups < kMaxKeyGroups) {
                                mru_g = num_groups;
                                key_groups[num_groups++] =
                                    KeyGroup{ke, idx16, idx16, 1};
                            }
                        }

                        for (size_t g = 0; g < num_groups; ++g) {
                            const uint8_t* mkey = key_groups[g].ke->key;
                            const size_t cnt = key_groups[g].count;
                            uint16_t cur = key_groups[g].head;
                            for (size_t j = 0; j < cnt; ++j) {
                                grp_indices[j] = cur;
                                if (j + 1 < cnt) cur = next_in_grp[cur];
                            }

                            size_t k = 0;
                            while (k + 8 <= cnt) {
                                alignas(16) uint8_t n16[8][16];
                                alignas(16) uint8_t sub8[8][m::KEY_LEN];
                                alignas(16) uint8_t plain8[8][m::METADATA_LEN];
                                const uint8_t* n_ptrs[8];
                                const uint8_t* s_ptrs[8];
                                for (size_t j = 0; j < 8; ++j) {
                                    const uint8_t* p_j =
                                        rx_ptrs[grp_indices[k + j]];
                                    std::memcpy(n16[j], p_j, 16);
                                    n_ptrs[j] = p_j;
                                    s_ptrs[j] = p_j + m::NONCE_LEN;
                                }
                                m::hchacha20_subkey_batch8(mkey, n16, sub8);
                                const uint32_t m8 =
                                    m::chacha20_poly1305_open_meta32_batch8(
                                        sub8, n_ptrs, s_ptrs, plain8);
                                for (size_t j = 0; j < 8; ++j) {
                                    const uint16_t pi = grp_indices[k + j];
                                    std::memcpy(batch_subkeys[pi], sub8[j],
                                                m::KEY_LEN);
                                    const uint8_t ok_bit =
                                        static_cast<uint8_t>((m8 >> j) & 1u);
                                    if (ok_bit) {
                                        std::memcpy(batch_plain_meta[pi],
                                                    plain8[j], m::METADATA_LEN);
                                    }
                                    has_pre_subkey[pi] = 1;
                                    pre_meta_checked[pi] = 1;
                                    pre_meta_valid[pi] = ok_bit;
                                }
                                k += 8;
                            }
                            if (k + 4 <= cnt) {
                                alignas(16) uint8_t n16[4][16];
                                alignas(16) uint8_t sub4[4][m::KEY_LEN];
                                alignas(16) uint8_t plain4[4][m::METADATA_LEN];
                                const uint8_t* n_ptrs[4];
                                const uint8_t* s_ptrs[4];
                                for (size_t j = 0; j < 4; ++j) {
                                    const uint8_t* p_j =
                                        rx_ptrs[grp_indices[k + j]];
                                    std::memcpy(n16[j], p_j, 16);
                                    n_ptrs[j] = p_j;
                                    s_ptrs[j] = p_j + m::NONCE_LEN;
                                }
                                m::hchacha20_subkey_batch4(mkey, n16, sub4);
                                const uint32_t m4 =
                                    m::chacha20_poly1305_open_meta32_batch4(
                                        sub4, n_ptrs, s_ptrs, plain4);
                                for (size_t j = 0; j < 4; ++j) {
                                    const uint16_t pi = grp_indices[k + j];
                                    std::memcpy(batch_subkeys[pi], sub4[j],
                                                m::KEY_LEN);
                                    const uint8_t ok_bit =
                                        static_cast<uint8_t>((m4 >> j) & 1u);
                                    if (ok_bit) {
                                        std::memcpy(batch_plain_meta[pi],
                                                    plain4[j], m::METADATA_LEN);
                                    }
                                    has_pre_subkey[pi] = 1;
                                    pre_meta_checked[pi] = 1;
                                    pre_meta_valid[pi] = ok_bit;
                                }
                                k += 4;
                            }
                            if (k < cnt) {
                                const size_t rem = cnt - k;
                                alignas(16) uint8_t n16[4][16];
                                alignas(16) uint8_t sub_tail[4][m::KEY_LEN];
                                alignas(16) uint8_t plain_tail[4][m::METADATA_LEN];
                                const uint8_t* n_ptrs[4];
                                const uint8_t* s_ptrs[4];
                                for (size_t j = 0; j < 4; ++j) {
                                    const uint8_t* p_j =
                                        rx_ptrs[grp_indices[k + ((j < rem) ? j : 0)]];
                                    std::memcpy(n16[j], p_j, 16);
                                    n_ptrs[j] = p_j;
                                    s_ptrs[j] = p_j + m::NONCE_LEN;
                                }
                                m::hchacha20_subkey_batch4(mkey, n16, sub_tail);
                                const uint32_t m4 =
                                    m::chacha20_poly1305_open_meta32_batch4(
                                        sub_tail, n_ptrs, s_ptrs, plain_tail);
                                for (size_t j = 0; j < rem; ++j) {
                                    const uint16_t pi = grp_indices[k + j];
                                    std::memcpy(batch_subkeys[pi],
                                                sub_tail[j], m::KEY_LEN);
                                    const uint8_t ok_bit =
                                        static_cast<uint8_t>((m4 >> j) & 1u);
                                    if (ok_bit) {
                                        std::memcpy(batch_plain_meta[pi],
                                                    plain_tail[j],
                                                    m::METADATA_LEN);
                                    }
                                    has_pre_subkey[pi] = 1;
                                    pre_meta_checked[pi] = 1;
                                    pre_meta_valid[pi] = ok_bit;
                                }
                            }
                        }

                        for (size_t i = 0; i < valid_cnt; ++i) {
                            process_one_udp_datagram(
                                rx_ptrs[i], rx_lens[i], rx_peers[i],
                                pkt_pslots[i], drain_now_ns, batch_now_min,
                                batch_center_win,
                                has_pre_subkey[i] ? batch_subkeys[i] : nullptr,
                                pre_meta_valid[i] ? batch_plain_meta[i] : nullptr,
                                pre_meta_checked[i] != 0, rx_cache,
                                low_entropy_scratch, batch_dirty);
                        }
                    }

                    if (fatal_client_err || !socket_had_full_batch) break;
                    rx_cache.sync_epoch(
                        sessions_epoch_.load(std::memory_order_acquire));
                }
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                if (!used_rx_bids.empty()) {
                    for (size_t bi = 0; bi < used_rx_bids.size(); ++bi) {
                        rx_uring.recycle_pbuf(used_rx_bids[bi]);
                    }
                    used_rx_bids.clear();
                    rx_uring.commit_pbuf_tail();
                }
                if (use_proactor_udp_rx &&
                    (proactor_need_rearm || !udp_rx_armed)) {
                    if (rx_uring.prep_recvmsg_multishot(
                            fd, udp_rx_fixed, &rx_tpl_msg, kUdpRecvMultiTag)) {
                        udp_rx_armed = true;
                    }
                }
#endif
                if (fatal_client_err) break;

                // Coalesce reader/uplink wakeups & ACKs across all dirty sessions!
                const int64_t flush_ns = steady_now_ns();
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                m::SmallVec<std::shared_ptr<MieruSession>, 32> imm_uring_uplinks;
                MieruSession* imm_uring_raw[kUdpIoBatchSize];
                size_t imm_uring_cnt = 0;
#endif
                for (auto& s : batch_dirty) {
                    s->batch_dirty_flag = false;
                    bool defer_up = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                    bool ready_up = false;
                    const bool want_batch_up =
                        rx_uring.available() &&
                        imm_uring_cnt < kUdpIoBatchSize;
                    if (s->flush_batch_ack(
                            flush_ns, defer_up,
                            want_batch_up ? &ready_up : nullptr) &&
                        !s->in_reactor_delack_list) {
                        s->in_reactor_delack_list = true;
                        pending_delack.push_back(s);
                    }
                    if (ready_up) {
                        imm_uring_raw[imm_uring_cnt++] = s.get();
                        imm_uring_uplinks.push_back(std::move(s));
                        continue;
                    }
#else
                    if (s->flush_batch_ack(flush_ns, defer_up) &&
                        !s->in_reactor_delack_list) {
                        s->in_reactor_delack_list = true;
                        pending_delack.push_back(s);
                    }
#endif
                    if (defer_up && !s->in_reactor_uplink_coalesce) {
                        s->in_reactor_uplink_coalesce = true;
                        s->uplink_coalesce_deadline_ns =
                            flush_ns + kUdpUplinkCoalesceNs;
                        pending_uplink_coalesce.push_back(std::move(s));
                    }
                }
                batch_dirty.clear();
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                if (imm_uring_cnt > 0) {
                    flush_uplinks_and_reactor_tx_uring(
                        rx_uring, imm_uring_raw, imm_uring_cnt,
                        &deferred_udp_cqes);
                } else {
                    flush_reactor_tx_queue();
                }
#else
                flush_reactor_tx_queue();
#endif
            }

            // 1a. Adaptive 1ms / 64KiB UDP uplink `::writev` micro-coalesce sweep.
            if (!pending_uplink_coalesce.empty()) {
                const int64_t check_ns = steady_now_ns();
                size_t wi = 0;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                m::SmallVec<std::shared_ptr<MieruSession>, 32> due_uplinks;
                MieruSession* due_raw[kUdpIoBatchSize];
                size_t due_cnt = 0;
#endif
                for (size_t ri = 0; ri < pending_uplink_coalesce.size(); ++ri) {
                    auto& s = pending_uplink_coalesce[ri];
                    if (s->is_closed() || !s->in_reactor_uplink_coalesce) {
                        s->in_reactor_uplink_coalesce = false;
                        continue;
                    }
                    if (check_ns >= s->uplink_coalesce_deadline_ns ||
                        !s->should_defer_adopted_udp_uplink(true)) {
                        s->in_reactor_uplink_coalesce = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                        if (rx_uring.available() &&
                            due_cnt < kUdpIoBatchSize) {
                            due_raw[due_cnt++] = s.get();
                            due_uplinks.push_back(std::move(s));
                            continue;
                        }
#endif
                        s->flush_adopted_uplink(false);
                        continue;
                    }
                    if (wi != ri) pending_uplink_coalesce[wi] = std::move(s);
                    ++wi;
                }
                pending_uplink_coalesce.resize_truncate(wi);
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                if (due_cnt > 0) {
                    flush_uplinks_and_reactor_tx_uring(
                        rx_uring, due_raw, due_cnt, &deferred_udp_cqes);
                } else {
                    flush_reactor_tx_queue();
                }
#else
                flush_reactor_tx_queue();
#endif
            }

            // 1b. Zero-lock reactor-local delayed-ACK sweep (0 `sessions_mutex_` /
            //     `MicroTimerHeap` / `on_timer_fired` locks!).
            if (!pending_delack.empty()) {
                const int64_t check_ns = steady_now_ns();
                size_t wi = 0;
                for (size_t ri = 0; ri < pending_delack.size(); ++ri) {
                    auto& s = pending_delack[ri];
                    const int64_t dl = s->delayed_ack_deadline_ns();
                    if (s->is_closed() || !s->has_unacked_rx() || dl == 0) {
                        s->in_reactor_delack_list = false;
                        continue;
                    }
                    if (check_ns >= dl) {
                        s->in_reactor_delack_list = false;
                        (void)s->send_ack();
                        continue;
                    }
                    if (wi != ri) pending_delack[wi] = std::move(s);
                    ++wi;
                }
                pending_delack.resize_truncate(wi);
                flush_reactor_tx_queue();
            }

            // 2. Fire due microsecond timers ONLY when `now_ns >= next_timer_top_ns_`
            //    or every 15s idle-peer sweep (skipping `sessions_mutex_` on 99% of bursts!).
            const int64_t now_ns = steady_now_ns();
            if (now_ns >= next_timer_top_ns_.load(std::memory_order_relaxed) ||
                now_ns - last_peer_sweep_ns >= 15'000'000'000LL) {
                m::SmallVec<std::shared_ptr<MieruSession>, 16> due_sessions;
                {
                    std::lock_guard<std::mutex> lock(sessions_mutex_);
                    while (auto due_tok = timer_heap_.pop_due(now_ns)) {
                        if (auto* w = token_to_session_.find(*due_tok)) {
                            if (auto s = w->lock()) {
                                s->set_scheduled_deadline_ns(INT64_MAX);
                                due_sessions.push_back(std::move(s));
                            } else {
                                token_to_session_.erase(*due_tok);
                            }
                        }
                    }
                    sync_timer_top_locked();
                    if (now_ns - last_peer_sweep_ns >= 15'000'000'000LL) {
                        last_peer_sweep_ns = now_ns;
                        sweep_idle_peers_locked(now_ns);
                    }
                }
                for (auto& s : due_sessions) {
                    s->on_timer_fired(now_ns);
                }
                if (!due_sessions.empty()) {
                    const int64_t post_ns = steady_now_ns();
                    std::lock_guard<std::mutex> lock(sessions_mutex_);
                    for (auto& s : due_sessions) {
                        if (s->is_closed()) {
                            timer_heap_.cancel(s->timer_token());
                            s->set_scheduled_deadline_ns(INT64_MAX);
                            continue;
                        }
                        if (auto next_dl = s->compute_next_deadline_ns(post_ns)) {
                            const int64_t clamped_dl =
                                std::max<int64_t>(*next_dl,
                                                  post_ns + 1'000'000LL);
                            timer_heap_.schedule(s->timer_token(), clamped_dl);
                            s->set_scheduled_deadline_ns(clamped_dl);
                        } else {
                            timer_heap_.cancel(s->timer_token());
                            s->set_scheduled_deadline_ns(INT64_MAX);
                        }
                    }
                    sync_timer_top_locked();
                }
                flush_reactor_tx_queue();
            }
        }
        for (auto& s : pending_uplink_coalesce) {
            s->in_reactor_uplink_coalesce = false;
            if (!s->is_closed()) s->flush_adopted_uplink(false);
        }
        pending_uplink_coalesce.clear();
        for (auto& s : pending_delack) {
            s->in_reactor_delack_list = false;
        }
        pending_delack.clear();
        flush_reactor_tx_queue();
        rx_cache.clear();
        close_link();
    }

    static uint32_t next_relay_shard_idx() noexcept {
        static std::atomic<uint32_t> g_rr{0};
        return g_rr.fetch_add(1, std::memory_order_relaxed);
    }

    Role role_;
    bool is_tcp_;
    uint32_t relay_shard_idx_{next_relay_shard_idx()};
    std::atomic<int> fd_;
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> wake_pipe_pending_{false};
    uint16_t mtu_;
    PeerKey default_peer_;
    std::shared_ptr<m::SimdReplayFilter> replay_;
    void* user_dir_ctx_{nullptr};
    UserDirGetterFn get_user_dir_fn_{nullptr};
    SessionHandlerFn on_new_session_;
    void shape_udp_nonce(uint8_t nonce[m::NONCE_LEN]) noexcept {
        if (traffic_pattern_.nonce.type == m::NonceType::Random) return;
        if (traffic_pattern_.nonce.apply_to_all_udp_packets ||
            !udp_first_nonce_sent_.exchange(true, std::memory_order_relaxed)) {
            m::apply_nonce_pattern(nonce, traffic_pattern_.nonce);
        }
    }

    MieruIdleConfig idle_cfg_{};
    MieruTrafficPattern traffic_pattern_{};
    std::atomic<bool> udp_first_nonce_sent_{false};
    std::atomic<int64_t> last_wire_activity_ns_{0};
    std::atomic<bool> alive_{true};

    // TCP L2-hot Flat-Combining writer state
    std::mutex combine_queue_mu_;
    TcpCombineNode* combine_head_{nullptr};
    TcpCombineNode* combine_tail_{nullptr};
    bool combiner_busy_{false};

    std::mutex send_mutex_;
    std::string bound_username_;
    m::UserHintHasher bound_hint_;
    std::shared_ptr<const WindowKeyEntry> client_key_entry_;
    std::shared_ptr<UserWindowKeyCache> client_key_cache_;
    std::shared_ptr<const PeerIdentity> client_peer_identity_;
    m::StreamAead tcp_send_;
    bool tcp_send_ready_{false};
    uint32_t tcp_cork_depth_{0};
    size_t tcp_cork_filled_{0};
    m::AlignedRawBuf tcp_tx_buf_;

    // UDP Async Flat-Combining TX pool, zero-copy RefWireSlabPool & socket lock
    std::shared_ptr<m::RefWireSlabPool> wire_slab_pool_{
        std::make_shared<m::RefWireSlabPool>()};
    std::mutex udp_combine_mu_;
    std::condition_variable udp_slot_cv_;
    std::vector<std::unique_ptr<UdpTxBatchSlot>> udp_slot_arena_;
    UdpTxBatchSlot* udp_free_head_{nullptr};
    UdpTxBatchSlot* udp_q_head_{nullptr};
    UdpTxBatchSlot* udp_q_tail_{nullptr};
    uint32_t udp_slot_waiters_{0};
    bool udp_combiner_busy_{false};
    std::atomic<bool> udp_tx_fatal_{false};
    std::mutex udp_socket_send_mu_;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    m::LinuxIoUring udp_tx_uring_;
    m::UringZcSlabTable<64, 48> udp_zc_slabs_;
    bool udp_tx_uring_probed_{false};
#endif

    // UDP Reactor pre-allocated zero-alloc TX slab (reactor-thread-only)
    m::AlignedRawBuf reactor_tx_slab_;
    std::array<QueuedUdpDatagram, kUdpIoBatchSize> reactor_tx_meta_{};
    size_t reactor_tx_count_{0};

    // Two-level O(1) flat peer & session tables + 4-ary microsecond timer heap
    std::mutex sessions_mutex_;
    std::atomic<uint64_t> sessions_epoch_{1};
    std::atomic<uint32_t> open_session_count_{0};
    std::atomic<int64_t> next_timer_top_ns_{INT64_MAX};
    m::FlatHashMap<PeerKey, PeerContext, PeerKeyHasher> peers_;
    m::FlatHashMap<uint64_t, std::weak_ptr<MieruSession>> token_to_session_;
    m::MicroTimerHeap timer_heap_;
    uint64_t next_timer_token_{1};

    std::mutex reader_join_mu_;
    std::mutex wake_pipe_mu_;
    CompactThread reader_thread_;
};

// ------------------------ MieruSession Implementation -----------------------

void MieruSession::recycle_retx_items(RetxVec& items) noexcept {
    if (items.empty()) return;
    std::lock_guard<std::mutex> lock(tx_mu_);
    for (auto& it : items) {
        tx_slab_pool_.recycle(std::move(it.payload));
    }
    items.clear();
}

void MieruSession::refresh_timer_Registration() noexcept {
    if (is_tcp_) return;
    if (auto link = link_.lock()) {
        link->update_session_timer(*this);
    }
}

std::optional<int64_t> MieruSession::compute_next_deadline_ns(int64_t now_ns) {
    if (is_tcp_ || is_closed()) return std::nullopt;
    int64_t best =
        last_activity_ns_.load(std::memory_order_relaxed) + udp_session_idle_ns_;

    const int64_t dack = delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    if (dack > 0 && unacked_rx_pkts_.load(std::memory_order_relaxed) > 0) {
        best = std::min(best, dack);
    }

    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (pending_remote_close_seq_.has_value()) {
            best = std::min(best, remote_close_deadline_ns_);
        }
    }
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
            flights_.empty() && pending_tx_ == 0) {
            best = std::min(best, now_ns);
        } else if (closing_ && close_req_sent_ && flights_.empty()) {
            best = std::min(best, now_ns);
        }
        if (tlp_armed_ && tlp_deadline_ns_ > 0) {
            best = std::min(best, tlp_deadline_ns_);
        }
        if (peer_window_ == 0 && tx_waiters_ > 0 && !closing_) {
            best = std::min<int64_t>(best, last_zw_probe_ns_ + 300'000'000LL);
        }
        if (role_ == Role::Client && !closing_ && flights_.empty()) {
            static constexpr int64_t kClientUdpKeepaliveNs = 5'000'000'000LL;
            const int64_t ref_ns = std::max(
                last_activity_ns_.load(std::memory_order_relaxed),
                last_keepalive_probe_ns_);
            best = std::min<int64_t>(best, ref_ns + kClientUdpKeepaliveNs);
        }
        flights_.for_each([&](uint32_t, const Flight& f) {
            best = std::min(best, f.sent_at_ns + f.rto_ns);
            return true;
        });
    }
    return std::max(best, now_ns);
}

bool MieruSession::emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                                const uint8_t* payload, size_t payload_len,
                                bool track_flight) {
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    LowEntropyTxSpec le{};
    const bool use_le =
        (low_mode != 0 && m::is_data_protocol(proto) && payload_len > 0);
    size_t wire_pay_len = payload_len;
    if (use_le) {
        const auto enc_opt = m::low_entropy_encoded_len(payload_len, low_mode);
        if (!enc_opt.has_value()) return false;
        le.mode = low_mode;
        le.mask = m::default_low_entropy_half_mask(low_mode);
        le.rot = 0;
        le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
        le.encoded_len = *enc_opt;
        wire_pay_len = le.encoded_len;
    }

    SegmentPadding pad;
    choose_padding(is_tcp_, mtu_, wire_pay_len, m::is_session_protocol(proto),
                   pad, traffic_pattern_.expand_session_padding);

    const int64_t now_ns = steady_now_ns();
    last_activity_ns_.store(now_ns, std::memory_order_relaxed);
    const uint64_t now_unix_sec = unix_now_at(now_ns);
    const uint32_t now_min = static_cast<uint32_t>(now_unix_sec / 60);
    auto tx_ke = current_tx_key_entry(now_unix_sec);

    uint8_t meta32[m::METADATA_LEN];
    if (m::is_session_protocol(proto)) {
        m::SessionMetadata sm;
        sm.protocol = proto;
        sm.timestamp_minutes = now_min;
        sm.session_id = session_id_;
        sm.sequence = seq;
        sm.status = 0;
        sm.payload_length = static_cast<uint16_t>(payload_len);
        sm.suffix_length = pad.suffix_len;
        m::encode_session_metadata_to(sm, meta32);
    } else if (use_le) {
        m::DataMetadata dm;
        dm.protocol = low_entropy_data_proto(proto);
        dm.timestamp_minutes = now_min;
        dm.session_id = session_id_;
        dm.sequence = seq;
        dm.unack_sequence = atomic_next_recv_.load(std::memory_order_acquire);
        dm.window_size = atomic_adv_win_.load(std::memory_order_relaxed);
        dm.fragment_number = fragment;
        dm.prefix_length = pad.prefix_len;
        dm.payload_length = le.encoded_len;
        dm.suffix_length = pad.suffix_len;
        dm.low_entropy_mode = le.mode;
        dm.low_entropy_mask = le.mask;
        dm.extracted_length = static_cast<uint16_t>(payload_len);
        dm.mask_rotation = le.rot;
        m::encode_data_metadata_to(dm, meta32);
        if (!is_tcp_) {
            unacked_rx_pkts_.store(0, std::memory_order_relaxed);
            delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
            force_immediate_ack_.store(false, std::memory_order_relaxed);
        }
    } else {
        encode_plain_data_meta32(
            proto, now_min, session_id_, seq,
            atomic_next_recv_.load(std::memory_order_acquire),
            atomic_adv_win_.load(std::memory_order_relaxed), fragment,
            pad.prefix_len, static_cast<uint16_t>(payload_len), pad.suffix_len,
            meta32);

        // Piggyback ACK cancellation: outgoing Data* or Ack* carries current
        // `unack_sequence` & `window_size`, so any pending standalone ACK is satisfied!
        if (!is_tcp_) {
            unacked_rx_pkts_.store(0, std::memory_order_relaxed);
            delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
            force_immediate_ack_.store(false, std::memory_order_relaxed);
        }
    }

    bool need_timer_refresh = false;
    if (track_flight && !is_tcp_) {
        std::lock_guard<std::mutex> lock(tx_mu_);
        const bool was_empty = flights_.empty();
        const size_t wire_bytes =
            m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + pad.prefix_len +
            (payload_len > 0 ? (wire_pay_len + m::TAG_LEN) : 0) + pad.suffix_len;
        Flight f;
        f.protocol = proto;
        f.fragment = fragment;
        f.sealed_key = tx_ke;
        if (payload_len > 0) {
            f.payload = tx_slab_pool_.copy_from(payload, payload_len);
        }
        f.wire_bytes = wire_bytes;
        f.sent_at_ns = now_ns;
        f.rto_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(), 1);
        f.tx_count = 1;
        f.ack_count = 0;
        f.tlp_probed = false;
        f.bbr_stamp = bbr_.on_send(ns_to_steady(now_ns), inflight_bytes_, wire_bytes);
        inflight_bytes_ += wire_bytes;
        (void)flights_.insert(seq, std::move(f));
        atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                   std::memory_order_release);
        rearm_tlp_tx_locked(now_ns);
        const int64_t cur_sched = scheduled_deadline_ns();
        const int64_t cand_dl =
            (tlp_armed_ && tlp_deadline_ns_ > 0) ? tlp_deadline_ns_ : (now_ns + f.rto_ns);
        if (was_empty || cur_sched == INT64_MAX || cand_dl + 500'000 < cur_sched) {
            need_timer_refresh = true;
        }
    }

    const auto st = link->send_wire_segment(*this, tx_ke, meta32, pad, payload,
                                            payload_len,
                                            use_le ? &le : nullptr);
    if (st == MieruLink::SendStatus::Transient && !is_tcp_) {
        if (need_timer_refresh) refresh_timer_Registration();
        return true;
    }
    if (st != MieruLink::SendStatus::Ok) {
        if (track_flight && !is_tcp_) {
            std::lock_guard<std::mutex> lock(tx_mu_);
            Flight erased;
            if (flights_.erase(seq, &erased)) {
                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                if (inflight_bytes_ >= erased.wire_bytes) {
                    inflight_bytes_ -= erased.wire_bytes;
                } else {
                    inflight_bytes_ = 0;
                }
                tx_slab_pool_.recycle(std::move(erased.payload));
                rearm_tlp_tx_locked(now_ns);
            }
        }
        return false;
    }
    if (need_timer_refresh) {
        refresh_timer_Registration();
    }
    return true;
}

bool MieruSession::send_open(uint8_t proto, const uint8_t* payload,
                             size_t payload_len) {
    if (payload_len > m::SESSION_PAYLOAD_MAX) return false;
    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    uint32_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        seq = claim_send_seq_tx_locked();
    }
    return emit_segment(proto, seq, 0, payload, payload_len, true);
}

bool MieruSession::send_ack() {
    unacked_rx_pkts_.store(0, std::memory_order_relaxed);
    delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
    force_immediate_ack_.store(false, std::memory_order_relaxed);
    if (is_tcp_ || is_closed()) return true;
    if (role_ == Role::Client &&
        !open_resp_received_.load(std::memory_order_acquire)) {
        return true;
    }
    const uint32_t ns = next_send_.load(std::memory_order_relaxed);
    const uint32_t seq = (ns > 0) ? (ns - 1) : 0;
    const uint8_t proto =
        (role_ == Role::Client) ? m::AckClientToServer : m::AckServerToClient;
    return emit_segment(proto, seq, 0, nullptr, 0, false);
}

bool MieruSession::flush_batch_ack(int64_t now_ns, bool& out_deferred_uplink,
                                   bool* out_ready_uplink) {
    out_deferred_uplink = false;
    if (out_ready_uplink) *out_ready_uplink = false;
    if (is_tcp_ || is_closed()) return false;
    if (rx_pending_batch_notify_.exchange(false, std::memory_order_relaxed)) {
        if (has_adopted_target_.load(std::memory_order_acquire)) {
            const bool is_streaming =
                (prev_udp_data_batch_ns > 0 &&
                 (now_ns - prev_udp_data_batch_ns) <= kUdpUplinkBurstGapNs);
            prev_udp_data_batch_ns = now_ns;
            const bool expired_existing =
                (in_reactor_uplink_coalesce &&
                 now_ns >= uplink_coalesce_deadline_ns);
            if (!expired_existing &&
                should_defer_adopted_udp_uplink(is_streaming)) {
                out_deferred_uplink = true;
            } else {
                in_reactor_uplink_coalesce = false;
                if (out_ready_uplink) {
                    *out_ready_uplink = true;
                } else {
                    flush_adopted_uplink(false);
                }
            }
        } else {
            rx_cv_.notify_all();
        }
    }
    const bool immediate =
        force_immediate_ack_.exchange(false, std::memory_order_relaxed);
    const uint32_t unacked = unacked_rx_pkts_.load(std::memory_order_relaxed);
    // RFC 9000 §13.2.1 Adaptive ACK Decimation + Reactor-Local Zero-Lock Delack:
    // ACK every 2 segments during slow start (`next_recv <= 64`), then every 16
    // in-order segments (or within 1.5ms via `pending_delack` with 0 mutexes!).
    const uint32_t ack_thresh =
        (atomic_next_recv_.load(std::memory_order_relaxed) > 64) ? 16u : 2u;
    if (immediate || unacked >= ack_thresh) {
        (void)send_ack();
        return false;
    }
    if (unacked > 0) {
        if (delayed_ack_deadline_ns_.load(std::memory_order_relaxed) == 0) {
            delayed_ack_deadline_ns_.store(now_ns + kDelayedAckNs,
                                           std::memory_order_relaxed);
        }
        return true;
    }
    return false;
}

bool MieruSession::write_app(const uint8_t* data, size_t len,
                             const std::atomic<bool>* cancel_flag) {
    if (len == 0) return true;
    auto is_cancelled = [&]() noexcept {
        return cancel_flag != nullptr &&
               cancel_flag->load(std::memory_order_acquire);
    };
    if (is_cancelled()) return false;
    if (!is_tcp_ && role_ == Role::Client) {
        if (!wait_open_response(kHandshakeTimeout)) return false;
    }
    if (is_cancelled()) return false;
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    const uint8_t proto =
        (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;

    // Fast Path A: TCP Multi-Fragment Batch Coalescing + Flat Combining!
    // Packs up to 8 x 32 KiB fragments (256 KiB) per batch into ONE Flat-Combining
    // submission and ONE single ::send() syscall!
    if (is_tcp_) {
        static constexpr size_t kMaxTcpBatchSegs = 8;
        const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
        const size_t max_tcp_frag = max_fragment_payload(true, mtu_, low_mode);
        const uint32_t low_mask = m::default_low_entropy_half_mask(low_mode);
        MieruLink::TcpSegmentSpec specs[kMaxTcpBatchSegs];
        size_t pos = 0;
        while (pos < len) {
            const size_t rem_bytes = len - pos;
            const size_t batch_cnt = std::min<size_t>(
                kMaxTcpBatchSegs,
                (rem_bytes + max_tcp_frag - 1) / max_tcp_frag);
            uint32_t base_seq = 0;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                if (is_cancelled() || is_closed() ||
                    aborted_.load(std::memory_order_acquire) ||
                    write_closed_.load(std::memory_order_acquire)) {
                    return false;
                }
                base_seq = claim_send_seq_tx_locked(
                    static_cast<uint32_t>(batch_cnt));
            }
            const int64_t now_ns = steady_now_ns();
            last_activity_ns_.store(now_ns, std::memory_order_relaxed);
            const uint32_t now_min = minutes_now_at(now_ns);
            const uint32_t unack =
                atomic_next_recv_.load(std::memory_order_acquire);
            const uint16_t win =
                atomic_adv_win_.load(std::memory_order_relaxed);
            for (size_t b = 0; b < batch_cnt; ++b) {
                const size_t chunk_len = std::min(max_tcp_frag, len - pos);
                auto& sp = specs[b];
                sp.hint = &user_hint_;
                if (low_mode != 0) {
                    const auto enc_opt =
                        m::low_entropy_encoded_len(chunk_len, low_mode);
                    if (!enc_opt.has_value()) return false;
                    sp.le.mode = low_mode;
                    sp.le.mask = low_mask;
                    sp.le.rot = 0;
                    sp.le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
                    sp.le.encoded_len = *enc_opt;
                    choose_padding(true, mtu_, sp.le.encoded_len, false, sp.pad);
                    m::DataMetadata dm;
                    dm.protocol = low_entropy_data_proto(proto);
                    dm.timestamp_minutes = now_min;
                    dm.session_id = session_id_;
                    dm.sequence = base_seq + static_cast<uint32_t>(b);
                    dm.unack_sequence = unack;
                    dm.window_size = win;
                    dm.fragment_number = 0;
                    dm.prefix_length = sp.pad.prefix_len;
                    dm.payload_length = sp.le.encoded_len;
                    dm.suffix_length = sp.pad.suffix_len;
                    dm.low_entropy_mode = sp.le.mode;
                    dm.low_entropy_mask = sp.le.mask;
                    dm.extracted_length = static_cast<uint16_t>(chunk_len);
                    dm.mask_rotation = sp.le.rot;
                    m::encode_data_metadata_to(dm, sp.meta32);
                } else {
                    sp.le = LowEntropyTxSpec{};
                    choose_padding(true, mtu_, chunk_len, false, sp.pad);
                    encode_plain_data_meta32(
                        proto, now_min, session_id_,
                        base_seq + static_cast<uint32_t>(b), unack, win, 0,
                        sp.pad.prefix_len, static_cast<uint16_t>(chunk_len),
                        sp.pad.suffix_len, sp.meta32);
                }
                sp.payload = data + pos;
                sp.payload_len = chunk_len;
                pos += chunk_len;
            }
            if (link->send_tcp_batch(specs, batch_cnt) !=
                MieruLink::SendStatus::Ok) {
                return false;
            }
        }
        return true;
    }

    // Path B: Reliable UDP with Batched Window Claiming (up to 8 fragments per
    // `tx_mu_` lock), zero-copy `RefWireSlab` (0 `memcpy` under `tx_mu_`, 0
    // duplicate 16 KiB slot copy), 4/8-way SIMD HChaCha20 + 4-way SIMD 32B
    // Metadata AEAD, and Async Flat-Combining / Linux `UDP_SEGMENT` GSO I/O!
    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    const uint32_t low_mask = m::default_low_entropy_half_mask(low_mode);
    const size_t max_frag = max_fragment_payload(false, mtu_, low_mode);
    MieruLink::UdpSegmentSpec udp_specs[MieruLink::kMaxUdpTxBatch];
    std::array<m::RefWireSlabHandle, MieruLink::kMaxUdpTxBatch> pre_slabs{};
    uint32_t claimed_seqs[MieruLink::kMaxUdpTxBatch];
    const auto& wpool = link->wire_slab_pool();
    size_t pos = 0;
    while (pos < len) {
        const size_t pdu_len = std::min(m::DATA_FRAGMENT_MAX, len - pos);
        const size_t frag_count = (pdu_len + max_frag - 1) / max_frag;
        size_t frag_idx = 0;
        while (frag_idx < frag_count) {
            const size_t max_possible =
                std::min(frag_count - frag_idx, MieruLink::kMaxUdpTxBatch);
            m::acquire_wire_slabs(wpool, pre_slabs.data(), max_possible);

            size_t claim = 0;
            bool need_timer_refresh = false;
            int64_t batch_now_ns = 0;
            std::shared_ptr<const WindowKeyEntry> batch_tx_ke;
            {
                std::unique_lock<std::mutex> lock(tx_mu_);
                ++tx_waiters_;
                struct WaitGuard {
                    uint32_t* w;
                    ~WaitGuard() { --(*w); }
                } wg{&tx_waiters_};
                size_t effective_win = 1;
                const bool ok = tx_cv_.wait_for(lock, std::chrono::seconds(15), [&] {
                    if (is_cancelled() || is_closed() ||
                        aborted_.load(std::memory_order_acquire) ||
                        write_closed_.load(std::memory_order_acquire)) {
                        return true;
                    }
                    if (peer_window_ == 0) return false;
                    effective_win =
                        std::min<size_t>(peer_window_, bbr_.cwnd_segments());
                    if (effective_win == 0) effective_win = 1;
                    return flights_.size() < effective_win;
                });
                if (!ok || is_cancelled() || is_closed() ||
                    aborted_.load(std::memory_order_acquire) ||
                    write_closed_.load(std::memory_order_acquire)) {
                    for (size_t z = 0; z < max_possible; ++z) pre_slabs[z].reset();
                    return false;
                }

                effective_win =
                    std::max<size_t>(1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
                const size_t avail =
                    (flights_.size() < effective_win) ? (effective_win - flights_.size()) : 1;
                claim = std::min(max_possible, avail);

                size_t batch_approx_wire = 0;
                for (size_t b = 0; b < claim; ++b) {
                    const size_t c_off = pos + (frag_idx + b) * max_frag;
                    const size_t c_len = std::min(max_frag, pos + pdu_len - c_off);
                    batch_approx_wire +=
                        m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                        approx_low_entropy_wire_len(c_len, low_mode) +
                        m::TAG_LEN + 12;
                }

                const auto now_tp = std::chrono::steady_clock::now();
                const auto send_at = bbr_.reserve_pacing_slot(now_tp, batch_approx_wire);
                if (send_at > now_tp + std::chrono::microseconds(kPacingBurstQuantumUs)) {
                    tx_cv_.wait_until(lock, send_at, [&] {
                        return is_cancelled() || is_closed() ||
                               aborted_.load(std::memory_order_acquire) ||
                               write_closed_.load(std::memory_order_acquire);
                    });
                }
                if (is_cancelled() || is_closed() ||
                    aborted_.load(std::memory_order_acquire) ||
                    write_closed_.load(std::memory_order_acquire)) {
                    for (size_t z = 0; z < max_possible; ++z) pre_slabs[z].reset();
                    return false;
                }

                batch_now_ns = steady_now_ns();
                last_activity_ns_.store(batch_now_ns, std::memory_order_relaxed);
                const uint64_t batch_unix_sec = unix_now_at(batch_now_ns);
                const uint32_t now_min = static_cast<uint32_t>(batch_unix_sec / 60);
                batch_tx_ke = current_tx_key_entry(batch_unix_sec);
                const uint32_t unack = atomic_next_recv_.load(std::memory_order_acquire);
                const uint16_t win = atomic_adv_win_.load(std::memory_order_relaxed);

                unacked_rx_pkts_.store(0, std::memory_order_relaxed);
                delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
                force_immediate_ack_.store(false, std::memory_order_relaxed);

                const bool was_empty = flights_.empty();
                const int64_t rto1_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(), 1);
                const auto steady_tp = ns_to_steady(batch_now_ns);

                const uint32_t base_seq =
                    claim_send_seq_tx_locked(static_cast<uint32_t>(claim));
                for (size_t b = 0; b < claim; ++b) {
                    const size_t c_off = pos + (frag_idx + b) * max_frag;
                    const size_t c_len = std::min(max_frag, pos + pdu_len - c_off);
                    const uint8_t f_num =
                        static_cast<uint8_t>(frag_count - 1 - (frag_idx + b));
                    const uint32_t seq = base_seq + static_cast<uint32_t>(b);
                    claimed_seqs[b] = seq;

                    auto& sp = udp_specs[b];
                    Flight f;
                    size_t wire_pay_len = c_len;
                    if (low_mode != 0) {
                        const auto enc_opt =
                            m::low_entropy_encoded_len(c_len, low_mode);
                        sp.le.mode = low_mode;
                        sp.le.mask = low_mask;
                        sp.le.rot = 0;
                        sp.le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
                        sp.le.encoded_len = enc_opt.value_or(0);
                        wire_pay_len = sp.le.encoded_len;
                        choose_padding(false, mtu_, wire_pay_len, false, sp.pad);
                        m::DataMetadata dm;
                        dm.protocol = low_entropy_data_proto(proto);
                        dm.timestamp_minutes = now_min;
                        dm.session_id = session_id_;
                        dm.sequence = seq;
                        dm.unack_sequence = unack;
                        dm.window_size = win;
                        dm.fragment_number = f_num;
                        dm.prefix_length = sp.pad.prefix_len;
                        dm.payload_length = sp.le.encoded_len;
                        dm.suffix_length = sp.pad.suffix_len;
                        dm.low_entropy_mode = sp.le.mode;
                        dm.low_entropy_mask = sp.le.mask;
                        dm.extracted_length = static_cast<uint16_t>(c_len);
                        dm.mask_rotation = sp.le.rot;
                        m::encode_data_metadata_to(dm, sp.meta32);
                        f.payload = tx_slab_pool_.copy_from(data + c_off, c_len);
                    } else {
                        sp.le = LowEntropyTxSpec{};
                        choose_padding(false, mtu_, c_len, false, sp.pad);
                        encode_plain_data_meta32(
                            proto, now_min, session_id_, seq, unack, win, f_num,
                            sp.pad.prefix_len, static_cast<uint16_t>(c_len),
                            sp.pad.suffix_len, sp.meta32);
                    }
                    sp.payload = data + c_off;
                    sp.payload_len = c_len;
                    sp.slab = pre_slabs[b];  // Shares zero-copy ref with Flight!

                    const size_t wire_bytes =
                        m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                        sp.pad.prefix_len +
                        (c_len > 0 ? (wire_pay_len + m::TAG_LEN) : 0) +
                        sp.pad.suffix_len;
                    f.protocol = proto;
                    f.fragment = f_num;
                    f.wire_slab = std::move(pre_slabs[b]);
                    f.sealed_key = batch_tx_ke;
                    f.wire_bytes = wire_bytes;
                    f.sent_at_ns = batch_now_ns;
                    f.rto_ns = rto1_ns;
                    f.tx_count = 1;
                    f.ack_count = 0;
                    f.tlp_probed = false;
                    f.bbr_stamp = bbr_.on_send(steady_tp, inflight_bytes_, wire_bytes);
                    inflight_bytes_ += wire_bytes;
                    (void)flights_.insert(seq, std::move(f));
                }

                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                rearm_tlp_tx_locked(batch_now_ns);
                const int64_t cur_sched = scheduled_deadline_ns();
                const int64_t cand_dl =
                    (tlp_armed_ && tlp_deadline_ns_ > 0) ? tlp_deadline_ns_
                                                         : (batch_now_ns + rto1_ns);
                if (was_empty || cur_sched == INT64_MAX ||
                    cand_dl + 500'000 < cur_sched) {
                    need_timer_refresh = true;
                }
            }
            for (size_t z = claim; z < max_possible; ++z) pre_slabs[z].reset();

            const auto st =
                link->send_udp_batch(*this, batch_tx_ke, udp_specs, claim);
            for (size_t b = 0; b < claim; ++b) udp_specs[b].slab.reset();
            if (st == MieruLink::SendStatus::Fatal) {
                std::lock_guard<std::mutex> lock(tx_mu_);
                for (size_t b = 0; b < claim; ++b) {
                    Flight erased;
                    if (flights_.erase(claimed_seqs[b], &erased)) {
                        if (inflight_bytes_ >= erased.wire_bytes) {
                            inflight_bytes_ -= erased.wire_bytes;
                        } else {
                            inflight_bytes_ = 0;
                        }
                        erased.wire_slab.reset();
                        tx_slab_pool_.recycle(std::move(erased.payload));
                    }
                }
                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                rearm_tlp_tx_locked(batch_now_ns);
                return false;
            }
            if (need_timer_refresh) {
                refresh_timer_Registration();
            }
            frag_idx += claim;
        }
        pos += pdu_len;
    }
    return true;
}

size_t MieruSession::query_downlink_budget_bytes(int64_t& retry_after_ns,
                                                 bool& fatal_out) {
    retry_after_ns = 0;
    fatal_out = false;
    auto link = link_.lock();
    if (!link || !link->is_alive() || is_closed() ||
        aborted_.load(std::memory_order_acquire) ||
        write_closed_.load(std::memory_order_acquire)) {
        fatal_out = true;
        return 0;
    }
    if (is_tcp_) {
        return 262144;
    }
    if (role_ == Role::Client &&
        !open_resp_received_.load(std::memory_order_acquire)) {
        retry_after_ns = 1'000'000LL;
        return 0;
    }
    const size_t max_frag =
        max_fragment_payload(false, mtu_, traffic_pattern_.low_entropy_mode);
    std::lock_guard<std::mutex> lock(tx_mu_);
    if (is_closed() || aborted_.load(std::memory_order_acquire) ||
        write_closed_.load(std::memory_order_acquire)) {
        fatal_out = true;
        return 0;
    }
    const size_t effective_win =
        std::max<size_t>(1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
    if (flights_.size() >= effective_win) {
        tx_reactor_paused_.store(true, std::memory_order_release);
        retry_after_ns = 5'000'000LL;
        return 0;
    }
    const auto now_tp = std::chrono::steady_clock::now();
    const auto next_tp = bbr_.peek_next_send_time();
    if (next_tp > now_tp) {
        const int64_t lead_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(next_tp - now_tp)
                .count();
        if (lead_ns > 400'000LL) {
            retry_after_ns = lead_ns;
            return 0;
        }
    }
    // Cap per-burst downlink emission to <= 24 datagrams (~30 KiB, ~0.5 ms
    // pacing quantum) so concurrent streams do not overflow default Linux
    // client `net.core.rmem_max` (212 KiB) over real WAN while retaining
    // full `UDP_SEGMENT` GSO batching.
    size_t avail_segs = std::min<size_t>(effective_win - flights_.size(), 24);
    const uint64_t rate_bps = bbr_.pacing_rate_bps_u64();
    if (rate_bps > 0) {
        const size_t wire_per_seg = max_frag + 84;
        const size_t paced_bytes =
            static_cast<size_t>((rate_bps * 500ULL) / 1'000'000ULL);
        const size_t paced_segs = std::clamp<size_t>(
            paced_bytes / wire_per_seg, MieruLink::kMaxUdpTxBatch, 24);
        avail_segs = std::min(avail_segs, paced_segs);
    }
    return std::min<size_t>(32768, avail_segs * max_frag);
}

bool MieruSession::write_app_nonblocking(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    if (is_tcp_) {
        return write_app(data, len);
    }
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    const uint8_t proto =
        (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;
    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    const uint32_t low_mask = m::default_low_entropy_half_mask(low_mode);
    const size_t max_frag = max_fragment_payload(false, mtu_, low_mode);
    MieruLink::UdpSegmentSpec udp_specs[MieruLink::kMaxUdpTxBatch];
    std::array<m::RefWireSlabHandle, MieruLink::kMaxUdpTxBatch> pre_slabs{};
    uint32_t claimed_seqs[MieruLink::kMaxUdpTxBatch];
    const auto& wpool = link->wire_slab_pool();

    size_t pos = 0;
    while (pos < len) {
        const size_t pdu_len = std::min(m::DATA_FRAGMENT_MAX, len - pos);
        const size_t frag_count = (pdu_len + max_frag - 1) / max_frag;
        size_t frag_idx = 0;
        while (frag_idx < frag_count) {
            const size_t claim =
                std::min(frag_count - frag_idx, MieruLink::kMaxUdpTxBatch);
            m::acquire_wire_slabs(wpool, pre_slabs.data(), claim);

            bool need_timer_refresh = false;
            int64_t batch_now_ns = 0;
            std::shared_ptr<const WindowKeyEntry> batch_tx_ke;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                if (is_closed() || aborted_.load(std::memory_order_acquire) ||
                    write_closed_.load(std::memory_order_acquire)) {
                    for (size_t z = 0; z < claim; ++z) pre_slabs[z].reset();
                    return false;
                }
                batch_now_ns = steady_now_ns();
                last_activity_ns_.store(batch_now_ns, std::memory_order_relaxed);
                const uint64_t batch_unix_sec = unix_now_at(batch_now_ns);
                const uint32_t now_min =
                    static_cast<uint32_t>(batch_unix_sec / 60);
                batch_tx_ke = current_tx_key_entry(batch_unix_sec);
                const uint32_t unack =
                    atomic_next_recv_.load(std::memory_order_acquire);
                const uint16_t win =
                    atomic_adv_win_.load(std::memory_order_relaxed);
                unacked_rx_pkts_.store(0, std::memory_order_relaxed);
                delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
                force_immediate_ack_.store(false, std::memory_order_relaxed);

                const bool was_empty = flights_.empty();
                const int64_t rto1_ns =
                    packet_tx_timeout_ns(base_rto_ns_tx_locked(), 1);
                const auto steady_tp = ns_to_steady(batch_now_ns);
                const uint32_t base_seq =
                    claim_send_seq_tx_locked(static_cast<uint32_t>(claim));

                size_t batch_wire_bytes = 0;
                for (size_t b = 0; b < claim; ++b) {
                    const size_t c_off = pos + (frag_idx + b) * max_frag;
                    const size_t c_len =
                        std::min(max_frag, pos + pdu_len - c_off);
                    const uint8_t f_num =
                        static_cast<uint8_t>(frag_count - 1 - (frag_idx + b));
                    const uint32_t seq = base_seq + static_cast<uint32_t>(b);
                    claimed_seqs[b] = seq;

                    auto& sp = udp_specs[b];
                    Flight f;
                    size_t wire_pay_len = c_len;
                    if (low_mode != 0) {
                        const auto enc_opt =
                            m::low_entropy_encoded_len(c_len, low_mode);
                        sp.le.mode = low_mode;
                        sp.le.mask = low_mask;
                        sp.le.rot = 0;
                        sp.le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
                        sp.le.encoded_len = enc_opt.value_or(0);
                        wire_pay_len = sp.le.encoded_len;
                        choose_padding(false, mtu_, wire_pay_len, false, sp.pad);
                        m::DataMetadata dm;
                        dm.protocol = low_entropy_data_proto(proto);
                        dm.timestamp_minutes = now_min;
                        dm.session_id = session_id_;
                        dm.sequence = seq;
                        dm.unack_sequence = unack;
                        dm.window_size = win;
                        dm.fragment_number = f_num;
                        dm.prefix_length = sp.pad.prefix_len;
                        dm.payload_length = sp.le.encoded_len;
                        dm.suffix_length = sp.pad.suffix_len;
                        dm.low_entropy_mode = sp.le.mode;
                        dm.low_entropy_mask = sp.le.mask;
                        dm.extracted_length = static_cast<uint16_t>(c_len);
                        dm.mask_rotation = sp.le.rot;
                        m::encode_data_metadata_to(dm, sp.meta32);
                        f.payload = tx_slab_pool_.copy_from(data + c_off, c_len);
                    } else {
                        sp.le = LowEntropyTxSpec{};
                        choose_padding(false, mtu_, c_len, false, sp.pad);
                        encode_plain_data_meta32(
                            proto, now_min, session_id_, seq, unack, win, f_num,
                            sp.pad.prefix_len, static_cast<uint16_t>(c_len),
                            sp.pad.suffix_len, sp.meta32);
                    }
                    sp.payload = data + c_off;
                    sp.payload_len = c_len;
                    sp.slab = pre_slabs[b];

                    const size_t wire_bytes =
                        m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                        sp.pad.prefix_len +
                        (c_len > 0 ? (wire_pay_len + m::TAG_LEN) : 0) +
                        sp.pad.suffix_len;
                    batch_wire_bytes += wire_bytes;
                    f.protocol = proto;
                    f.fragment = f_num;
                    f.wire_slab = std::move(pre_slabs[b]);
                    f.sealed_key = batch_tx_ke;
                    f.wire_bytes = wire_bytes;
                    f.sent_at_ns = batch_now_ns;
                    f.rto_ns = rto1_ns;
                    f.tx_count = 1;
                    f.ack_count = 0;
                    f.tlp_probed = false;
                    f.bbr_stamp =
                        bbr_.on_send(steady_tp, inflight_bytes_, wire_bytes);
                    inflight_bytes_ += wire_bytes;
                    (void)flights_.insert(seq, std::move(f));
                }
                (void)bbr_.reserve_pacing_slot(steady_tp, batch_wire_bytes);

                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                rearm_tlp_tx_locked(batch_now_ns);
                const int64_t cur_sched = scheduled_deadline_ns();
                const int64_t cand_dl =
                    (tlp_armed_ && tlp_deadline_ns_ > 0)
                        ? tlp_deadline_ns_
                        : (batch_now_ns + rto1_ns);
                if (was_empty || cur_sched == INT64_MAX ||
                    cand_dl + 500'000 < cur_sched) {
                    need_timer_refresh = true;
                }
            }

            const auto st =
                link->send_udp_batch(*this, batch_tx_ke, udp_specs, claim);
            for (size_t b = 0; b < claim; ++b) udp_specs[b].slab.reset();
            if (st == MieruLink::SendStatus::Fatal) {
                std::lock_guard<std::mutex> lock(tx_mu_);
                for (size_t b = 0; b < claim; ++b) {
                    Flight erased;
                    if (flights_.erase(claimed_seqs[b], &erased)) {
                        if (inflight_bytes_ >= erased.wire_bytes) {
                            inflight_bytes_ -= erased.wire_bytes;
                        } else {
                            inflight_bytes_ = 0;
                        }
                        erased.wire_slab.reset();
                        tx_slab_pool_.recycle(std::move(erased.payload));
                    }
                }
                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                rearm_tlp_tx_locked(batch_now_ns);
                return false;
            }
            if (need_timer_refresh) {
                refresh_timer_Registration();
            }
            frag_idx += claim;
        }
        pos += pdu_len;
    }
    return true;
}

void MieruSession::close_write_local() {
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        write_closed_.store(true, std::memory_order_release);
    }
    tx_cv_.notify_all();
    if (remote_eof_.load(std::memory_order_acquire)) {
        close_session(true, /*discard_unread=*/false);
    }
}

void MieruSession::abort_session() {
    aborted_.store(true, std::memory_order_release);
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> rlock(rx_mu_);
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        pipe_.clear_and_release();
        parked_read_filled_ = 0;
    }
    {
        std::lock_guard<std::mutex> tlock(tx_mu_);
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    close_session(/*send_request=*/true, /*discard_unread=*/true);
}

void MieruSession::finalize_close_session(bool discard_unread) {
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    unacked_rx_pkts_.store(0, std::memory_order_relaxed);
    delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        closing_ = false;
        atomic_closing_.store(false, std::memory_order_release);
        tlp_armed_ = false;
        tlp_deadline_ns_ = 0;
        flights_.clear_and_release();
        atomic_flight_count_.store(0, std::memory_order_release);
        tx_slab_pool_.clear_and_release();
        inflight_bytes_ = 0;
    }
    AdoptedTargetCallbacks close_cb{};
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        held_.clear_and_release(rx_slab_pool_);
        rx_slab_pool_.clear_and_release();
        if (discard_unread || aborted_.load(std::memory_order_acquire)) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            pipe_.clear_and_release();
            parked_read_filled_ = 0;
        } else if (tcp_direct_iov_cnt_ > 0) {
            materialize_tcp_direct_to_pipe_rx_locked();
        }
        if (adopted_fd_ >= 0) {
            close_cb = adopted_cb_;
        }
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (auto link = link_.lock()) {
            link->remove_session(peer_, session_id_, timer_token_);
        }
    }
    if (close_cb.on_session_closed) {
        close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
    }
}

void MieruSession::close_session(bool send_request, bool discard_unread) {
    if (!is_tcp_ && send_request) {
        bool send_close_now = false;
        bool already_closing = false;
        uint32_t seq = 0;
        remote_eof_.store(true, std::memory_order_release);
        write_closed_.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(tx_mu_);
            if (is_closed() || closing_) {
                already_closing = true;
            } else {
                closing_ = true;
                atomic_closing_.store(true, std::memory_order_release);
                last_close_progress_ns_ = steady_now_ns();
                if (!close_sent_) {
                    close_sent_ = true;
                    seq = claim_send_seq_tx_locked();
                    pending_close_req_seq_ = seq;
                    if (flights_.empty() && pending_tx_ == 0) {
                        close_req_sent_ = true;
                        send_close_now = true;
                    }
                }
            }
        }
        AdoptedTargetCallbacks close_cb{};
        {
            std::lock_guard<std::mutex> rlock(rx_mu_);
            if (!already_closing && adopted_fd_ >= 0) close_cb = adopted_cb_;
        }
        rx_cv_.notify_all();
        rx_space_cv_.notify_all();
        tx_cv_.notify_all();
        if (already_closing) return;
        if (close_cb.on_session_closed) {
            close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
        }

        auto link = link_.lock();
        if (!link || !link->is_alive()) {
            finalize_close_session(discard_unread);
            return;
        }
        link->mark_session_closing(peer_, session_id_, shared_from_this());
        if (send_close_now) {
            (void)emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0,
                               /*track_flight=*/true);
        }
        return;
    }

    bool do_send = false;
    uint32_t seq = 0;
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (send_request && !close_sent_ && !is_closed()) {
            close_sent_ = true;
            seq = claim_send_seq_tx_locked();
            do_send = true;
        }
    }
    {
        std::lock_guard<std::mutex> rlock(rx_mu_);
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();

    if (do_send) {
        (void)emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0, false);
    }
    finalize_close_session(discard_unread);
}

void MieruSession::mark_link_dead() {
    closed_.store(true, std::memory_order_release);
    aborted_.store(true, std::memory_order_release);
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        closing_ = false;
        atomic_closing_.store(false, std::memory_order_release);
        tlp_armed_ = false;
        flights_.clear_and_release();
        atomic_flight_count_.store(0, std::memory_order_release);
        tx_slab_pool_.clear_and_release();
        inflight_bytes_ = 0;
    }
    AdoptedTargetCallbacks close_cb{};
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        held_.clear_and_release(rx_slab_pool_);
        rx_slab_pool_.clear_and_release();
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        pipe_.clear_and_release();
        parked_read_filled_ = 0;
        if (adopted_fd_ >= 0) {
            close_cb = adopted_cb_;
        }
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    if (close_cb.on_session_closed) {
        close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
    }
}

void MieruSession::on_segment(const UnifiedMeta& meta, const uint8_t* payload,
                              size_t payload_len, bool in_udp_batch,
                              int64_t now_ns, bool plain_in_wire_buf) {
    if (now_ns <= 0) now_ns = steady_now_ns();
    last_activity_ns_.store(now_ns, std::memory_order_relaxed);

    auto check_wake_adopted_tx = [&]() noexcept {
        if (wake_adopted_tx_unblocked_.exchange(false, std::memory_order_acq_rel)) {
            AdoptedTargetCallbacks cb{};
            {
                std::lock_guard<std::mutex> rlock(rx_mu_);
                if (adopted_fd_ >= 0) cb = adopted_cb_;
            }
            if (cb.on_tx_unblocked) {
                cb.on_tx_unblocked(cb.shard, cb.entry_id);
            }
        }
    };

    if (m::is_ack_protocol(meta.protocol)) {
        RetxVec early_due;
        std::optional<uint32_t> ready_close_seq;
        acknowledge_tx(meta.unack_sequence, meta.window_size, now_ns, early_due,
                       ready_close_seq);
        check_wake_adopted_tx();
        for (const auto& r : early_due) {
            (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                               r.payload.size, false);
        }
        recycle_retx_items(early_due);
        if (ready_close_seq.has_value()) {
            (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr,
                               0, /*track_flight=*/true);
        } else {
            refresh_timer_Registration();
        }
        return;
    }

    if (meta.protocol == m::CloseSessionRequest) {
        bool reply_close = false;
        bool need_gap_ack = false;
        bool both_closed = false;
        {
            std::lock_guard<std::mutex> lock(rx_mu_);
            const uint32_t target_seq =
                remote_close_target_seq_rx_locked(meta.sequence);
            const bool quota_close = (meta.status == kStatusQuotaExhausted);
            if (is_tcp_ || quota_close ||
                (m::seq32_le(target_seq, next_recv_) && held_.empty())) {
                pending_remote_close_seq_.reset();
                remote_eof_.store(true, std::memory_order_release);
                both_closed = write_closed_.load(std::memory_order_acquire);
                reply_close = true;
            } else {
                if (!pending_remote_close_seq_.has_value()) {
                    remote_close_deadline_ns_ = now_ns + remote_close_grace_ns();
                }
                pending_remote_close_seq_ = target_seq;
                need_gap_ack = true;
            }
        }
        if (reply_close) {
            uint32_t close_resp_seq = 0;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                close_resp_seq = claim_send_seq_tx_locked();
            }
            (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr,
                               0, false);
            rx_cv_.notify_all();
            rx_space_cv_.notify_all();
            tx_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            } else if (has_adopted_target()) {
                flush_adopted_uplink(false);
            }
        } else if (need_gap_ack) {
            (void)send_ack();
            refresh_timer_Registration();
        }
        return;
    }

    if (meta.protocol == m::CloseSessionResponse) {
        bool should_finalize = true;
        if (!is_tcp_) {
            std::lock_guard<std::mutex> lock(tx_mu_);
            should_finalize = close_req_sent_;
        }
        if (should_finalize) {
            finalize_close_session(/*discard_unread=*/false);
        }
        return;
    }

    if (meta.protocol == m::OpenSessionResponse && role_ == Role::Client) {
        if (open_resp_received_.load(std::memory_order_acquire)) {
            if (!is_tcp_ && meta.status == 0 && meta.sequence == 0) {
                (void)send_ack();
            }
            return;
        }
        if (meta.status != 0) {
            open_status_.store(meta.status, std::memory_order_relaxed);
            aborted_.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(rx_mu_);
            }
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
            }
        } else {
            {
                std::lock_guard<std::mutex> lock(rx_mu_);
                bool imm = false;
                uint32_t added = 0;
                push_ordered_rx_locked(meta.sequence, payload, payload_len, imm, added);
            }
            if (!open_resp_received_.exchange(true, std::memory_order_acq_rel)) {
                std::lock_guard<std::mutex> lock(tx_mu_);
                Flight f0;
                if (flights_.erase(0, &f0)) {
                    atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                               std::memory_order_release);
                    if (inflight_bytes_ >= f0.wire_bytes) {
                        inflight_bytes_ -= f0.wire_bytes;
                    } else {
                        inflight_bytes_ = 0;
                    }
                    tx_slab_pool_.recycle(std::move(f0.payload));
                }
                rearm_tlp_tx_locked(now_ns);
            }
        }
        rx_cv_.notify_all();
        tx_cv_.notify_all();
        if (!is_tcp_) (void)send_ack();
        return;
    }

    if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
        std::lock_guard<std::mutex> lock(rx_mu_);
        bool imm = false;
        uint32_t added = 0;
        push_ordered_rx_locked(meta.sequence, payload, payload_len, imm, added);
        return;
    }

    if (m::is_data_protocol(meta.protocol)) {
        bool opened_early = false;
        RetxVec early_due;
        std::optional<uint32_t> ready_close_seq;

        if (!is_tcp_) {
            const uint32_t cur_next =
                atomic_next_recv_.load(std::memory_order_acquire);
            const bool early_client_seq1 =
                role_ == Role::Client &&
                !open_resp_received_.load(std::memory_order_acquire) &&
                cur_next == 0 && meta.sequence == 1 &&
                (meta.protocol == m::DataServerToClient ||
                 meta.protocol == m::DataServerToClientLowEntropy);
            if (!early_client_seq1) {
                const uint32_t fwd_off = meta.sequence - cur_next;
                const uint32_t back_dist = cur_next - meta.sequence;
                if (fwd_off >= kDefaultWindow && back_dist > kDefaultWindow) {
                    return;
                }
            }
            if (role_ == Role::Client &&
                !open_resp_received_.load(std::memory_order_acquire) &&
                (meta.protocol == m::DataServerToClient ||
                 meta.protocol == m::DataServerToClientLowEntropy)) {
                {
                    std::lock_guard<std::mutex> lock(rx_mu_);
                    if (next_recv_ == 0 && meta.sequence == 1) {
                        next_recv_ = 1;
                        atomic_next_recv_.store(1, std::memory_order_release);
                    }
                }
                open_status_.store(0, std::memory_order_relaxed);
                if (!open_resp_received_.exchange(true, std::memory_order_acq_rel)) {
                    std::lock_guard<std::mutex> lock(tx_mu_);
                    Flight f0;
                    if (flights_.erase(0, &f0)) {
                        if (inflight_bytes_ >= f0.wire_bytes) {
                            inflight_bytes_ -= f0.wire_bytes;
                        } else {
                            inflight_bytes_ = 0;
                        }
                        tx_slab_pool_.recycle(std::move(f0.payload));
                    }
                    rearm_tlp_tx_locked(now_ns);
                }
                opened_early = true;
            }
            acknowledge_tx(meta.unack_sequence, meta.window_size, now_ns,
                           early_due, ready_close_seq);
            check_wake_adopted_tx();
        }

        bool immediate_ack = false;
        uint32_t in_order_added = 0;
        bool close_completed = false;
        bool both_closed = false;
        bool adopted_win_update = false;
        bool reset_stalled_tcp_stream = false;
        AdoptedTargetCallbacks adopted_fatal_cb{};
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            if (is_tcp_ && payload_len > 0 &&
                pipe_.size() + tcp_direct_bytes_ >= kMaxPipeBytes) {
                if (tcp_direct_iov_cnt_ > 0) {
                    materialize_tcp_direct_to_pipe_rx_locked();
                }
                auto link_sp = link_.lock();
                const bool muxed =
                    link_sp && link_sp->approx_open_session_count() > 1;
                ++rx_space_waiters_;
                struct RxSpaceWaitGuard {
                    uint32_t* w;
                    ~RxSpaceWaitGuard() { --(*w); }
                } wg{&rx_space_waiters_};

                if (!tcp_rx_stalled_) {
                    const uint64_t snap = rx_consumed_bytes_;
                    const auto soft_wait = muxed ? std::chrono::milliseconds(5)
                                                 : std::chrono::milliseconds(20);
                    rx_space_cv_.wait_for(lock, soft_wait, [&] {
                        return pipe_.size() < kMaxPipeBytes || is_closed() ||
                               aborted_.load(std::memory_order_acquire) ||
                               remote_eof_.load(std::memory_order_acquire);
                    });
                    if (pipe_.size() >= kMaxPipeBytes &&
                        rx_consumed_bytes_ == snap) {
                        tcp_rx_stalled_ = true;
                    }
                }

                while (!is_closed() &&
                       !aborted_.load(std::memory_order_acquire) &&
                       !remote_eof_.load(std::memory_order_acquire) &&
                       pipe_.size() + payload_len > kMaxTcpHardPipeBytes) {
                    const uint64_t snap = rx_consumed_bytes_;
                    const auto hard_wait = muxed ? std::chrono::milliseconds(50)
                                                 : std::chrono::milliseconds(150);
                    rx_space_cv_.wait_for(lock, hard_wait, [&] {
                        return pipe_.size() + payload_len <=
                                   kMaxTcpHardPipeBytes ||
                               is_closed() ||
                               aborted_.load(std::memory_order_acquire) ||
                               remote_eof_.load(std::memory_order_acquire);
                    });
                    if (pipe_.size() + payload_len > kMaxTcpHardPipeBytes &&
                        rx_consumed_bytes_ == snap) {
                        reset_stalled_tcp_stream = true;
                        break;
                    }
                }

                if (reset_stalled_tcp_stream || is_closed() ||
                    aborted_.load(std::memory_order_acquire) ||
                    remote_eof_.load(std::memory_order_acquire)) {
                    lock.unlock();
                    recycle_retx_items(early_due);
                    if (reset_stalled_tcp_stream) {
                        abort_session();
                    }
                    return;
                }
            }
            push_ordered_rx_locked(meta.sequence, payload, payload_len,
                                   immediate_ack, in_order_added,
                                   /*defer_notify=*/in_udp_batch,
                                   &adopted_win_update, &adopted_fatal_cb,
                                   plain_in_wire_buf);
            if (pending_remote_close_seq_.has_value()) {
                const uint32_t target =
                    remote_close_target_seq_rx_locked(*pending_remote_close_seq_);
                pending_remote_close_seq_ = target;
                if (m::seq32_le(target, next_recv_) && held_.empty()) {
                    pending_remote_close_seq_.reset();
                    remote_eof_.store(true, std::memory_order_release);
                    both_closed = write_closed_.load(std::memory_order_acquire);
                    close_completed = true;
                }
            }
        }

        if (adopted_win_update) {
            (void)send_ack();
        }
        if (adopted_fatal_cb.on_session_closed) {
            adopted_fatal_cb.on_session_closed(adopted_fatal_cb.shard,
                                               adopted_fatal_cb.entry_id);
        }

        if (opened_early) {
            rx_cv_.notify_all();
            tx_cv_.notify_all();
        }
        for (const auto& r : early_due) {
            (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                               r.payload.size, false);
        }
        recycle_retx_items(early_due);
        if (ready_close_seq.has_value()) {
            (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr,
                               0, /*track_flight=*/true);
        }

        if (close_completed) {
            uint32_t close_resp_seq = 0;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                close_resp_seq = claim_send_seq_tx_locked();
            }
            (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr,
                               0, false);
            rx_cv_.notify_all();
            rx_space_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            } else if (has_adopted_target()) {
                flush_adopted_uplink(false);
            }
        } else if (!is_tcp_) {
            if (in_order_added > 0) {
                unacked_rx_pkts_.fetch_add(in_order_added, std::memory_order_relaxed);
            }
            if (in_udp_batch) {
                if (immediate_ack) {
                    force_immediate_ack_.store(true, std::memory_order_relaxed);
                }
            } else {
                if (immediate_ack ||
                    unacked_rx_pkts_.load(std::memory_order_relaxed) >= 2) {
                    (void)send_ack();
                } else if (delayed_ack_deadline_ns_.load(
                               std::memory_order_relaxed) == 0) {
                    delayed_ack_deadline_ns_.store(now_ns + kDelayedAckNs,
                                                   std::memory_order_relaxed);
                    refresh_timer_Registration();
                }
            }
        }
    }
}

void MieruSession::on_timer_fired(int64_t now_ns) {
    if (is_tcp_ || is_closed()) return;

    // 1. Check delayed ACK deadline first.
    const int64_t dack = delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    bool fire_delayed_ack =
        (dack > 0 && now_ns >= dack &&
         unacked_rx_pkts_.load(std::memory_order_relaxed) > 0);

    // 2. Check RX remote-close grace deadline.
    bool expired_remote_close = false;
    bool both_closed_on_expire = false;
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (pending_remote_close_seq_.has_value() &&
            now_ns >= remote_close_deadline_ns_) {
            const uint32_t target =
                remote_close_target_seq_rx_locked(*pending_remote_close_seq_);
            if (!m::seq32_le(target, next_recv_)) {
                aborted_.store(true, std::memory_order_release);
            }
            pending_remote_close_seq_.reset();
            remote_eof_.store(true, std::memory_order_release);
            both_closed_on_expire = write_closed_.load(std::memory_order_acquire);
            expired_remote_close = true;
        }
    }

    // 3. Check TX idle, graceful close, zero-window probe, RACK-TLP, and RTOs.
    RetxVec due;
    std::optional<uint32_t> ready_close_seq;
    bool finalize_close = false;
    bool expired_idle = false;
    bool send_zw_probe = false;
    bool give_up = false;
    uint32_t close_resp_seq = 0;

    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (expired_remote_close) {
            close_resp_seq = claim_send_seq_tx_locked();
        } else if (!closing_ &&
                   now_ns - last_activity_ns_.load(std::memory_order_relaxed) >=
                       udp_session_idle_ns_) {
            aborted_.store(true, std::memory_order_release);
            expired_idle = true;
        } else {
            if (closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
                flights_.empty() && pending_tx_ == 0) {
                close_req_sent_ = true;
                ready_close_seq = *pending_close_req_seq_;
            } else if (closing_ && close_req_sent_ && flights_.empty()) {
                finalize_close = true;
            }
            if (peer_window_ == 0 && tx_waiters_ > 0 && !closing_ &&
                now_ns - last_zw_probe_ns_ >= 300'000'000LL) {
                last_zw_probe_ns_ = now_ns;
                send_zw_probe = true;
            }
            if (role_ == Role::Client && !closing_ && flights_.empty()) {
                static constexpr int64_t kClientUdpKeepaliveNs = 5'000'000'000LL;
                const int64_t ref_ns = std::max(
                    last_activity_ns_.load(std::memory_order_relaxed),
                    last_keepalive_probe_ns_);
                if (now_ns - ref_ns >= kClientUdpKeepaliveNs) {
                    last_keepalive_probe_ns_ = now_ns;
                    send_zw_probe = true;
                }
            }

            const int64_t base_rto_ns = base_rto_ns_tx_locked();
            flights_.for_each([&](uint32_t seq, Flight& fl) {
                if (now_ns - fl.sent_at_ns < fl.rto_ns) return true;
                if (fl.protocol == m::CloseSessionRequest) {
                    if (fl.tx_count >= kCloseRequestTxLimit) {
                        finalize_close = true;
                        return false;
                    }
                    fl.ack_count = 0;
                    fl.tx_count += 1;
                    fl.sent_at_ns = now_ns;
                    fl.rto_ns = packet_tx_timeout_ns(base_rto_ns, fl.tx_count);
                    due.push_back(RetxItem{seq, fl.protocol, fl.fragment,
                                           m::PacketBuf{}});
                    return true;
                }
                if (fl.tx_count >= kTxCountLimit) {
                    give_up = true;
                    return false;
                }
                if (closing_ && fl.tx_count >= kCloseDataTxLimit &&
                    now_ns - last_close_progress_ns_ >= kCloseDrainStallNs) {
                    finalize_close = true;
                    return false;
                }
                m::PacketBuf retx_pay;
                if (!materialize_retx_payload_tx_locked(fl, retx_pay)) {
                    return true;
                }
                fl.ack_count = 0;
                fl.tx_count += 1;
                fl.sent_at_ns = now_ns;
                fl.rto_ns = packet_tx_timeout_ns(base_rto_ns, fl.tx_count);
                bbr_.on_timeout();
                due.push_back(
                    RetxItem{seq, fl.protocol, fl.fragment, std::move(retx_pay)});
                return true;
            });

            // RFC 8985 RACK-TLP: if no RTO fired yet and PTO elapsed on tail flight,
            // emit a single Tail Loss Probe without penalizing consecutive RTO count!
            if (due.empty() && !finalize_close && !give_up && tlp_armed_ &&
                now_ns >= tlp_deadline_ns_) {
                tlp_armed_ = false;
                uint32_t top_seq = 0;
                if (Flight* top = flights_.highest_occupied(&top_seq);
                    top && top->protocol != m::CloseSessionRequest &&
                    !top->tlp_probed) {
                    m::PacketBuf probe_pay;
                    if (materialize_retx_payload_tx_locked(*top, probe_pay)) {
                        top->tlp_probed = true;
                        due.push_back(RetxItem{top_seq, top->protocol,
                                               top->fragment,
                                               std::move(probe_pay)});
                    }
                }
            }
        }
    }

    if (finalize_close || expired_idle) {
        recycle_retx_items(due);
        finalize_close_session(/*discard_unread=*/expired_idle);
        return;
    }
    if (expired_remote_close) {
        recycle_retx_items(due);
        (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr, 0,
                           false);
        rx_cv_.notify_all();
        rx_space_cv_.notify_all();
        if (both_closed_on_expire) {
            close_session(true, /*discard_unread=*/false);
        } else if (has_adopted_target()) {
            flush_adopted_uplink(false);
        }
        return;
    }
    if (give_up) {
        recycle_retx_items(due);
        aborted_.store(true, std::memory_order_release);
        finalize_close_session(/*discard_unread=*/true);
        return;
    }
    if (fire_delayed_ack || send_zw_probe) {
        (void)send_ack();
    }
    if (ready_close_seq.has_value()) {
        (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr, 0,
                           /*track_flight=*/true);
    }
    for (const auto& r : due) {
        (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                           r.payload.size, false);
    }
    recycle_retx_items(due);
}

// ------------ Event-Driven Zero-Thread Native TCP Relay Reactor -------------
//
// Eliminates the 2-threads-per-substream (`SessionWorkerPool` uplink thread +
// `Outbound::dial_native` downlink thread) and per-read `::poll()` + `condvar`
// context-switch tax for native TCP target relays:
//   - Uplink: `tcp_reader_loop` / `udp_reactor_loop` flushes accumulated
//     in-order decrypted spans directly from `MieruSession::pipe_` via a single
//     coalesced non-blocking `::writev(target_fd, iov, 1..2)` (arming
//     `EVFILT_WRITE` / `EPOLLOUT` only on rare `EAGAIN`).
//   - Downlink: 4 lazy-spawned `kqueue` (macOS/BSD) / `epoll` (Linux) shards
//     harvest ready `target_fd`s directly into a 128 KiB shard slab and drive
//     non-blocking window/BBR-budgeted `write_app_nonblocking`.

class NativeRelayShard {
public:
    enum class OpKind : uint8_t { ArmWrite = 0, ResumeRead = 1, CheckClose = 2 };

    NativeRelayShard() {
        if (::pipe(wake_pipe_) == 0) {
            set_nonblocking(wake_pipe_[0], true);
            set_nonblocking(wake_pipe_[1], true);
        }
#if defined(__APPLE__) || defined(__FreeBSD__)
        kq_fd_ = ::kqueue();
        if (kq_fd_ >= 0 && wake_pipe_[0] >= 0) {
            struct kevent kev{};
            EV_SET(&kev, static_cast<uintptr_t>(wake_pipe_[0]), EVFILT_READ,
                   EV_ADD | EV_ENABLE | EV_CLEAR, 0, 0, nullptr);
            (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
        }
#elif defined(__linux__)
        ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_fd_ >= 0 && wake_pipe_[0] >= 0) {
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = 0;
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev);
        }
#endif
    }

    ~NativeRelayShard() { shutdown(); }

    bool valid() const noexcept {
        if (wake_pipe_[0] < 0 || wake_pipe_[1] < 0) return false;
#if defined(__APPLE__) || defined(__FreeBSD__)
        return kq_fd_ >= 0;
#elif defined(__linux__)
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_acquire)) return true;
#endif
        return ep_fd_ >= 0;
#else
        return true;
#endif
    }

    bool adopt(int fd, const std::shared_ptr<MieruSession>& sess,
               const TrafficCounters& counters, int idle_timeout_sec,
               const uint8_t* initial_uplink, size_t initial_uplink_len) {
        if (!valid() || stopping_.load(std::memory_order_acquire) || !sess) {
            return false;
        }
        set_nonblocking(fd, true);

        const uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
        auto activity_ns =
            std::make_shared<std::atomic<int64_t>>(steady_now_ns());

        AdoptedTargetCallbacks cb{};
        cb.shard = this;
        cb.entry_id = id;
        cb.on_need_writable = &NativeRelayShard::cb_need_writable;
        cb.on_tx_unblocked = &NativeRelayShard::cb_tx_unblocked;
        cb.on_session_closed = &NativeRelayShard::cb_session_closed;

        bool need_write = false;
        bool fatal_err = false;
        if (!sess->bind_adopted_target(fd, counters, cb, activity_ns,
                                       initial_uplink, initial_uplink_len,
                                       need_write, fatal_err)) {
            return false;
        }
        if (fatal_err) {
            const int cfd = sess->detach_adopted_fd();
            if (cfd >= 0) {
                (void)::shutdown(cfd, SHUT_RDWR);
                (void)::close(cfd);
            }
            sess->close_session(true);
            return true;
        }

        auto entry = std::make_unique<Entry>();
        entry->id = id;
        entry->fd = fd;
        entry->sess = sess;
        entry->counters = counters;
        entry->idle_timeout_ns =
            static_cast<int64_t>(std::max(1, idle_timeout_sec)) * 1'000'000'000LL;
        entry->last_activity_ns = std::move(activity_ns);
        entry->initial_need_write = need_write;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) {
                const int cfd = sess->detach_adopted_fd();
                if (cfd >= 0) {
                    (void)::shutdown(cfd, SHUT_RDWR);
                    (void)::close(cfd);
                }
                sess->close_session(false);
                return true;
            }
            if (!started_) {
                started_ = true;
                thread_ = CompactThread([this]() { run_loop(); });
            }
            incoming_.push_back(std::move(entry));
            has_pending_.store(true, std::memory_order_release);
        }
        signal_wake();
        return true;
    }

    void shutdown() {
        CompactThread th;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.exchange(true, std::memory_order_acq_rel)) {
                if (thread_.joinable() && !thread_.is_current_thread()) {
                    th = std::move(thread_);
                }
            } else if (thread_.joinable()) {
                if (thread_.is_current_thread()) {
                    thread_.detach();
                } else {
                    th = std::move(thread_);
                }
            }
        }
        signal_wake();
        if (th.joinable()) {
            th.join();
        }
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        // Close `ring_fd_` immediately after `thread_` joins so `close_entry`
        // below never pushes `POLL_REMOVE` SQEs from a non-issuer thread.
        uring_.shutdown();
        use_uring_.store(false, std::memory_order_release);
#endif

        std::vector<std::unique_ptr<Entry>> rem_in;
        {
            std::lock_guard<std::mutex> lock(mu_);
            rem_in.swap(incoming_);
            pending_ops_.clear();
            has_pending_.store(false, std::memory_order_relaxed);
        }
        for (auto& e : rem_in) {
            if (!e) continue;
            const int cfd = e->sess ? e->sess->detach_adopted_fd() : e->fd;
            if (cfd >= 0) {
                (void)::shutdown(cfd, SHUT_RDWR);
                (void)::close(cfd);
            }
            if (e->sess) e->sess->close_session(false);
        }

        std::vector<uint64_t> rem_ids;
        entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>&) {
            rem_ids.push_back(id);
        });
        for (uint64_t id : rem_ids) {
            close_entry(id, /*clean_down_eof=*/false, /*send_close_req=*/false);
        }
        entries_.clear_and_release();
        resume_timers_.clear();

#if defined(__APPLE__) || defined(__FreeBSD__)
        if (kq_fd_ >= 0) {
            ::close(kq_fd_);
            kq_fd_ = -1;
        }
#elif defined(__linux__)
        if (ep_fd_ >= 0) {
            ::close(ep_fd_);
            ep_fd_ = -1;
        }
#endif
        std::lock_guard<std::mutex> plock(wake_mu_);
        for (int i = 0; i < 2; ++i) {
            if (wake_pipe_[i] >= 0) {
                ::close(wake_pipe_[i]);
                wake_pipe_[i] = -1;
            }
        }
    }

private:
    struct Entry {
        uint64_t id{0};
        int fd{-1};
        std::shared_ptr<MieruSession> sess;
        TrafficCounters counters{};
        int64_t idle_timeout_ns{300'000'000'000LL};
        std::shared_ptr<std::atomic<int64_t>> last_activity_ns;
        bool read_enabled{false};
        bool write_enabled{false};
        bool initial_need_write{false};
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        int fixed_idx{-1};
        uint16_t uring_read_gen{1};
        uint16_t uring_write_gen{1};
        uint16_t uring_active_recv_gen{0};
        bool uring_read_armed{false};
        bool uring_write_armed{false};
        bool uring_proactor_recv{false};
        bool in_uring_read_batch{false};
        uint64_t uring_read_ud{0};
        uint64_t uring_write_ud{0};
#endif
    };

    struct PendingOp {
        uint64_t id{0};
        OpKind kind{OpKind::CheckClose};
    };

    static void cb_need_writable(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::ArmWrite);
    }
    static void cb_tx_unblocked(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::ResumeRead);
    }
    static void cb_session_closed(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::CheckClose);
    }

    void enqueue_op(uint64_t id, OpKind kind) noexcept {
        if (stopping_.load(std::memory_order_acquire)) return;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) return;
            pending_ops_.push_back(PendingOp{id, kind});
            has_pending_.store(true, std::memory_order_release);
        }
        signal_wake();
    }

    void signal_wake() noexcept {
        if (wake_pending_.exchange(true, std::memory_order_acq_rel)) return;
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[1] >= 0) {
            const uint8_t b = 1;
            (void)::write(wake_pipe_[1], &b, 1);
        }
    }

    void drain_wake() noexcept {
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[0] < 0) return;
        wake_pending_.store(false, std::memory_order_release);
        uint8_t buf[64];
        while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {
        }
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    static constexpr uint64_t kUringTagShift = 61;
    static constexpr uint64_t kUringGenShift = 48;
    static constexpr uint64_t kUringIdMask = (1ULL << 48) - 1ULL;
    static constexpr uint64_t kUringWakeTag = 0ULL;
    static constexpr uint64_t kUringPollReadKind = 1ULL;
    static constexpr uint64_t kUringPollWriteKind = 2ULL;
    static constexpr uint64_t kUringCancelIgnoreTag = (3ULL << kUringTagShift);
    static constexpr uint64_t kUringUdpRecvTag = (4ULL << kUringTagShift);
    static constexpr uint64_t kUringRecvMultiKind = 5ULL;

    static uint16_t next_uring_gen(uint16_t& g) noexcept {
        g = static_cast<uint16_t>((g + 1u) & 0x1FFFu);
        if (g == 0) g = 1;
        return g;
    }

    static uint64_t make_uring_poll_ud(uint64_t kind, uint16_t gen,
                                       uint64_t id) noexcept {
        return (kind << kUringTagShift) |
               (static_cast<uint64_t>(gen & 0x1FFFu) << kUringGenShift) |
               (id & kUringIdMask);
    }

    void sync_uring_entry_polls(Entry& e) noexcept {
        if (e.fd < 0) return;
        const bool want_proactor =
            e.sess && e.sess->is_tcp() && uring_.pbuf_ready();
        if (e.read_enabled && !e.uring_read_armed) {
            if (want_proactor) {
                if (e.uring_active_recv_gen == 0) {
                    const uint16_t rg = next_uring_gen(e.uring_read_gen);
                    e.uring_read_ud =
                        make_uring_poll_ud(kUringRecvMultiKind, rg, e.id);
                    if (uring_.prep_recv_multishot(e.fd, e.fixed_idx,
                                                   e.uring_read_ud)) {
                        e.uring_read_armed = true;
                        e.uring_proactor_recv = true;
                        e.uring_active_recv_gen = rg;
                    }
                }
            } else {
                const uint16_t rg = next_uring_gen(e.uring_read_gen);
                e.uring_read_ud =
                    make_uring_poll_ud(kUringPollReadKind, rg, e.id);
                if (uring_.prep_poll_add_fixed(e.fd, e.fixed_idx,
                                               POLLIN | POLLHUP | POLLERR,
                                               e.uring_read_ud,
                                               /*multishot=*/true)) {
                    e.uring_read_armed = true;
                    e.uring_proactor_recv = false;
                }
            }
        } else if (!e.read_enabled && e.uring_read_armed) {
            if (e.uring_proactor_recv) {
                (void)uring_.prep_cancel_ud(e.uring_read_ud,
                                            kUringCancelIgnoreTag);
                // Keep `uring_active_recv_gen` non-zero until `!has_more`
                // (`-ECANCELED` or final CQE) arrives so any already-consumed
                // kernel TCP bytes completed before cancel are never dropped.
            } else {
                (void)uring_.prep_poll_remove(e.uring_read_ud,
                                              kUringCancelIgnoreTag);
                (void)next_uring_gen(e.uring_read_gen);
            }
            e.uring_read_armed = false;
            e.uring_proactor_recv = false;
        }

        if (e.write_enabled && !e.uring_write_armed) {
            const uint16_t wg = next_uring_gen(e.uring_write_gen);
            e.uring_write_ud =
                make_uring_poll_ud(kUringPollWriteKind, wg, e.id);
            if (uring_.prep_poll_add_fixed(e.fd, e.fixed_idx, POLLOUT,
                                           e.uring_write_ud,
                                           /*multishot=*/false)) {
                e.uring_write_armed = true;
            }
        } else if (!e.write_enabled && e.uring_write_armed) {
            (void)uring_.prep_poll_remove(e.uring_write_ud,
                                          kUringCancelIgnoreTag);
            e.uring_write_armed = false;
            (void)next_uring_gen(e.uring_write_gen);
        }
    }
#endif

    void register_entry_events(Entry& e, bool want_read, bool want_write) noexcept {
        if (e.fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        int n = 0;
        void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(e.id));
        EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_READ,
               EV_ADD | (want_read ? EV_ENABLE : EV_DISABLE), 0, 0, ud);
        EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_WRITE,
               EV_ADD | (want_write ? EV_ENABLE : EV_DISABLE), 0, 0, ud);
        (void)::kevent(kq_fd_, kev, n, nullptr, 0, nullptr);
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#elif defined(__linux__)
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            sync_uring_entry_polls(e);
            return;
        }
#endif
        struct epoll_event ev{};
        ev.events = (want_read ? EPOLLIN : 0u) | (want_write ? EPOLLOUT : 0u);
        ev.data.u64 = e.id;
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, e.fd, &ev);
#else
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#endif
    }

    void update_entry_events(Entry& e, bool want_read, bool want_write) noexcept {
        if (e.fd < 0 || (e.read_enabled == want_read && e.write_enabled == want_write)) {
            return;
        }
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        int n = 0;
        void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(e.id));
        if (e.read_enabled != want_read) {
            EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_READ,
                   want_read ? EV_ENABLE : EV_DISABLE, 0, 0, ud);
            e.read_enabled = want_read;
        }
        if (e.write_enabled != want_write) {
            EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_WRITE,
                   want_write ? EV_ENABLE : EV_DISABLE, 0, 0, ud);
            e.write_enabled = want_write;
        }
        if (n > 0) (void)::kevent(kq_fd_, kev, n, nullptr, 0, nullptr);
#elif defined(__linux__)
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            sync_uring_entry_polls(e);
            return;
        }
#endif
        struct epoll_event ev{};
        ev.events = (want_read ? EPOLLIN : 0u) | (want_write ? EPOLLOUT : 0u);
        ev.data.u64 = e.id;
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_MOD, e.fd, &ev);
#else
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#endif
    }

    void deregister_entry_events(Entry& e) noexcept {
        if (e.fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        EV_SET(&kev[0], static_cast<uintptr_t>(e.fd), EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        EV_SET(&kev[1], static_cast<uintptr_t>(e.fd), EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        (void)::kevent(kq_fd_, kev, 2, nullptr, 0, nullptr);
#elif defined(__linux__)
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            bool queued_cancel = false;
            if (e.uring_read_armed || e.uring_active_recv_gen != 0) {
                if (e.uring_proactor_recv || e.uring_active_recv_gen != 0) {
                    const uint64_t cancel_ud =
                        (e.uring_active_recv_gen != 0)
                            ? make_uring_poll_ud(kUringRecvMultiKind,
                                                 e.uring_active_recv_gen, e.id)
                            : e.uring_read_ud;
                    queued_cancel |= uring_.prep_cancel_ud(
                        cancel_ud, kUringCancelIgnoreTag);
                } else {
                    queued_cancel |= uring_.prep_poll_remove(
                        e.uring_read_ud, kUringCancelIgnoreTag);
                }
                e.uring_read_armed = false;
                e.uring_proactor_recv = false;
                e.uring_active_recv_gen = 0;
            }
            if (e.uring_write_armed) {
                queued_cancel |= uring_.prep_poll_remove(
                    e.uring_write_ud, kUringCancelIgnoreTag);
                e.uring_write_armed = false;
            }
            if (e.fixed_idx >= 0) {
                uring_.unregister_fixed_fd(e.fixed_idx);
                e.fixed_idx = -1;
            }
            if (queued_cancel) {
                (void)uring_.submit();
            }
            (void)next_uring_gen(e.uring_read_gen);
            (void)next_uring_gen(e.uring_write_gen);
            e.read_enabled = false;
            e.write_enabled = false;
            return;
        }
#endif
        if (ep_fd_ >= 0) {
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_DEL, e.fd, nullptr);
        }
#endif
        e.read_enabled = false;
        e.write_enabled = false;
    }

    void close_entry(uint64_t id, bool clean_down_eof, bool send_close_req = true) {
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        std::unique_ptr<Entry> e = std::move(*found);
        entries_.erase(id);
        resume_timers_.cancel(id);

        if (clean_down_eof && e->sess && !e->sess->is_closed()) {
            e->sess->flush_adopted_uplink(false);
        }
        deregister_entry_events(*e);

        const int cfd = e->sess ? e->sess->detach_adopted_fd() : e->fd;
        if (cfd >= 0) {
            if (clean_down_eof) {
                (void)::shutdown(cfd, SHUT_WR);
            } else {
                (void)::shutdown(cfd, SHUT_RDWR);
            }
            (void)::close(cfd);
        }
        if (e->sess) {
            e->sess->close_session(send_close_req);
        }
    }

    using CorkList = m::SmallVec<std::shared_ptr<MieruLink>, 8>;

    void service_readable(uint64_t id, m::AlignedRawBuf& io_buf,
                          CorkList* corked_links = nullptr,
                          bool* out_full_read = nullptr) {
        if (out_full_read) *out_full_read = false;
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        Entry& e = **found;
        if (!e.sess || e.sess->is_closed() || e.sess->is_aborted()) {
            close_entry(id, false);
            return;
        }

        // Fast Path A: TCP Carrier Zero-Copy `::readv` -> `tcp_tx_buf_` headroom
        // + 100% in-place `StreamAead::seal_frame_inplace` (0 `io_buf` touch!).
        if (e.sess->is_tcp()) {
            auto lk = e.sess->carrier_link();
            if (!lk || !lk->is_alive()) {
                close_entry(id, false);
                return;
            }
            bool already_corked = false;
            if (corked_links) {
                for (const auto& existing : *corked_links) {
                    if (existing.get() == lk.get()) {
                        already_corked = true;
                        break;
                    }
                }
            }
            bool link_corked = already_corked || (corked_links == nullptr);
            ssize_t n_plain = 0;
            bool got_eagain = false;
            const bool ok = lk->recv_and_seal_tcp_downlink_direct(
                e.fd, *e.sess, link_corked, n_plain, got_eagain);
            if (corked_links && !already_corked && link_corked) {
                corked_links->push_back(std::move(lk));
            }
            if (!ok) {
                close_entry(id, false);
                return;
            }
            if (n_plain > 0) {
                e.last_activity_ns->store(steady_now_ns(),
                                          std::memory_order_relaxed);
                if (out_full_read &&
                    static_cast<size_t>(n_plain) >= 4u * m::DATA_FRAGMENT_MAX) {
                    *out_full_read = true;
                }
                return;
            }
            if (got_eagain) {
                return;
            }
            close_entry(id, /*clean_down_eof=*/true);
            return;
        }

        // Path B: UDP Carrier BBRv3-budgeted non-blocking downlink.
        int64_t retry_ns = 0;
        bool budget_fatal = false;
        const size_t budget =
            e.sess->query_downlink_budget_bytes(retry_ns, budget_fatal);
        if (budget_fatal) {
            close_entry(id, false);
            return;
        }
        if (budget == 0) {
            update_entry_events(e, false, e.write_enabled);
            resume_timers_.schedule(
                id, steady_now_ns() + std::max<int64_t>(200'000LL, retry_ns));
            return;
        }

        const size_t ask = std::min(io_buf.capacity(), budget);
        ssize_t n = 0;
        do {
            n = ::recv(e.fd, io_buf.data(), ask, 0);
        } while (n < 0 && errno == EINTR);

        if (n > 0) {
            const int64_t now_ns = steady_now_ns();
            e.last_activity_ns->store(now_ns, std::memory_order_relaxed);
            credit_traffic_downlink(e.counters, static_cast<size_t>(n));
            if (!e.sess->write_app_nonblocking(io_buf.data(),
                                               static_cast<size_t>(n))) {
                close_entry(id, false);
                return;
            }
            if (out_full_read && static_cast<size_t>(n) >= ask) {
                *out_full_read = true;
            }
            return;
        }
        if (n == 0) {
            close_entry(id, /*clean_down_eof=*/true);
            return;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        close_entry(id, false);
    }

    void service_writable(uint64_t id) {
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        Entry& e = **found;
        if (!e.sess || e.sess->is_closed() || e.sess->is_aborted()) {
            close_entry(id, false);
            return;
        }
        bool need_write = false;
        bool fatal_err = false;
        e.sess->flush_adopted_uplink(/*from_writable_event=*/true, &need_write,
                                     &fatal_err);
        if (fatal_err) {
            close_entry(id, false);
            return;
        }
        if (!need_write && e.write_enabled) {
            update_entry_events(e, e.read_enabled, false);
        }
    }

    void drain_pending(m::AlignedRawBuf& io_buf) {
        if (!has_pending_.load(std::memory_order_acquire)) return;
        std::vector<std::unique_ptr<Entry>> new_entries;
        std::vector<PendingOp> ops;
        {
            std::lock_guard<std::mutex> lock(mu_);
            new_entries.swap(incoming_);
            ops.swap(pending_ops_);
            has_pending_.store(false, std::memory_order_release);
        }

        for (auto& e : new_entries) {
            if (!e) continue;
            if (stopping_.load(std::memory_order_acquire) || !e->sess ||
                e->sess->is_closed() || e->sess->is_aborted() ||
                e->sess->has_adopted_uplink_error()) {
                const int cfd = e->sess ? e->sess->detach_adopted_fd() : e->fd;
                if (cfd >= 0) {
                    (void)::shutdown(cfd, SHUT_RDWR);
                    (void)::close(cfd);
                }
                if (e->sess) e->sess->close_session(true);
                continue;
            }
            const bool want_w =
                e->initial_need_write || e->sess->is_adopted_waiting_write();
            register_entry_events(*e, /*want_read=*/true, want_w);
            const uint64_t id = e->id;
            entries_.upsert(id, std::move(e));
        }

        for (const auto& op : ops) {
            auto* found = entries_.find(op.id);
            if (!found || !*found) continue;
            Entry& e = **found;
            if (!e.sess || e.sess->is_closed() || e.sess->is_aborted() ||
                e.sess->has_adopted_uplink_error() ||
                e.sess->is_both_directions_closed()) {
                close_entry(op.id, false);
                continue;
            }
            switch (op.kind) {
                case OpKind::ArmWrite:
                    if (e.sess->is_adopted_waiting_write()) {
                        update_entry_events(e, e.read_enabled, true);
                    }
                    break;
                case OpKind::ResumeRead:
                    resume_timers_.cancel(op.id);
                    update_entry_events(e, true, e.write_enabled);
                    service_readable(op.id, io_buf);
                    break;
                case OpKind::CheckClose:
                    break;
            }
        }
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    void service_uring_readable_batch(const uint64_t* ids, size_t count,
                                      m::AlignedRawBuf& io_buf,
                                      m::AlignedRawBuf& udp_batch_slab,
                                      CorkList& corked_links,
                                      m::SmallVec<uint64_t, 64>& carry_reads) {
        if (count == 0) return;
        if (count == 1) {
            bool full_read = false;
            service_readable(ids[0], io_buf, &corked_links, &full_read);
            if (auto* f = entries_.find(ids[0]); f && *f) {
                if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                if (full_read && (*f)->read_enabled) carry_reads.push_back(ids[0]);
            }
            return;
        }

        // Partition ready streams into TCP-carrier (grouped by MieruLink) and
        // UDP-carrier (harvested via batched `IORING_OP_RECV`).
        struct TcpGroup {
            std::shared_ptr<MieruLink> link;
            m::SmallVec<MieruLink::TcpDownlinkUringItem, 16> items;
        };
        m::SmallVec<TcpGroup, 4> tcp_groups;
        m::SmallVec<uint64_t, 32> udp_ids;

        for (size_t i = 0; i < count; ++i) {
            auto* found = entries_.find(ids[i]);
            if (!found || !*found) continue;
            Entry& e = **found;
            if (!e.sess || e.sess->is_closed() || e.sess->is_aborted()) {
                close_entry(ids[i], false);
                continue;
            }
            if (e.sess->is_tcp()) {
                auto lk = e.sess->carrier_link();
                if (!lk || !lk->is_alive()) {
                    close_entry(ids[i], false);
                    continue;
                }
                size_t g_idx = SIZE_MAX;
                for (size_t g = 0; g < tcp_groups.size(); ++g) {
                    if (tcp_groups[g].link.get() == lk.get()) {
                        g_idx = g;
                        break;
                    }
                }
                if (g_idx == SIZE_MAX) {
                    g_idx = tcp_groups.size();
                    auto& ng = tcp_groups.emplace_back();
                    ng.link = std::move(lk);
                }
                tcp_groups[g_idx].items.push_back(
                    MieruLink::TcpDownlinkUringItem{
                        ids[i], e.fd, e.sess.get(), 0, false, false});
            } else {
                udp_ids.push_back(ids[i]);
            }
        }

        // 1. Service TCP-carrier groups:
        //    - For 1..3 ready streams on the same MieruLink, direct 64 KiB `::readv`
        //      under link `tcp_cork` avoids an extra `io_uring_enter` + `io_kiocb`
        //      allocation and preserves full `kFlatCombineFlushCap` write coalescing.
        //    - For >= 4 ready streams on the same MieruLink, batch all 64 KiB
        //      `IORING_OP_READV` operations into ONE `io_uring_enter`!
        for (size_t g = 0; g < tcp_groups.size(); ++g) {
            auto& grp = tcp_groups[g];
            if (grp.items.size() < 4) {
                for (const auto& it : grp.items) {
                    bool full_read = false;
                    service_readable(it.entry_id, io_buf, &corked_links, &full_read);
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                        if (full_read && (*f)->read_enabled) {
                            carry_reads.push_back(it.entry_id);
                        }
                    }
                }
                continue;
            }
            grp.link->recv_and_seal_tcp_downlink_uring_batch(
                uring_, grp.items.data(), grp.items.size());
            const int64_t now_ns = steady_now_ns();
            for (const auto& it : grp.items) {
                if (!it.ok) {
                    close_entry(it.entry_id, false);
                    continue;
                }
                if (it.n_plain > 0) {
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        (*f)->last_activity_ns->store(
                            now_ns, std::memory_order_relaxed);
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                        if (static_cast<size_t>(it.n_plain) >=
                                4u * m::DATA_FRAGMENT_MAX &&
                            (*f)->read_enabled) {
                            carry_reads.push_back(it.entry_id);
                        }
                    }
                } else if (it.got_eagain) {
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                    }
                } else {
                    close_entry(it.entry_id, /*clean_down_eof=*/true);
                }
            }
        }

        // 2. Service UDP-carrier ready streams:
        //    - For 1..3 ready streams, direct 128 KiB `::recv` into L2-hot `io_buf`
        //      matches `epoll` buffer size and avoids extra `io_uring_enter` overhead.
        //    - For >= 4 ready streams, batch `IORING_OP_RECV` in 8-socket waves.
        if (udp_ids.size() < 4) {
            for (size_t i = 0; i < udp_ids.size(); ++i) {
                bool full_read = false;
                service_readable(udp_ids[i], io_buf, &corked_links, &full_read);
                if (auto* f = entries_.find(udp_ids[i]); f && *f) {
                    if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                    if (full_read && (*f)->read_enabled) {
                        carry_reads.push_back(udp_ids[i]);
                    }
                }
            }
        } else {
            static constexpr size_t kUdpBatchSlots = 8;
            static constexpr size_t kUdpSlotBytes = 131072;
            udp_batch_slab.ensure_capacity(kUdpBatchSlots * kUdpSlotBytes);

            size_t pos = 0;
            while (pos < udp_ids.size()) {
                const size_t chunk =
                    std::min<size_t>(kUdpBatchSlots, udp_ids.size() - pos);
                uint64_t slot_id[kUdpBatchSlots];
                uint32_t slot_ask[kUdpBatchSlots];
                int32_t slot_res[kUdpBatchSlots];
                size_t queued = 0;

                for (size_t s = 0; s < chunk; ++s) {
                    const uint64_t uid = udp_ids[pos + s];
                    auto* f = entries_.find(uid);
                    if (!f || !*f) continue;
                    Entry& e = **f;
                    int64_t retry_ns = 0;
                    bool budget_fatal = false;
                    const size_t budget = e.sess->query_downlink_budget_bytes(
                        retry_ns, budget_fatal);
                    if (budget_fatal) {
                        close_entry(uid, false);
                        continue;
                    }
                    if (budget == 0) {
                        update_entry_events(e, false, e.write_enabled);
                        resume_timers_.schedule(
                            uid, steady_now_ns() +
                                     std::max<int64_t>(200'000LL, retry_ns));
                        continue;
                    }
                    const uint32_t ask =
                        static_cast<uint32_t>(std::min(kUdpSlotBytes, budget));
                    uint8_t* dst =
                        udp_batch_slab.data() + queued * kUdpSlotBytes;
                    if (uring_.prep_recv(e.fd, dst, ask, recv_flags_nowait(),
                                         kUringUdpRecvTag | queued)) {
                        slot_id[queued] = uid;
                        slot_ask[queued] = ask;
                        slot_res[queued] = -EIO;
                        ++queued;
                    }
                }

                if (queued > 0) {
                    (void)uring_.submit_and_drain_matching(
                        queued,
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            return (c.user_data & (7ULL << kUringTagShift)) ==
                                   kUringUdpRecvTag;
                        },
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            const size_t idx =
                                static_cast<size_t>(c.user_data & 0xFFu);
                            if (idx < queued) slot_res[idx] = c.res;
                        },
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            MieruLink::defer_shard_cqe(c);
                        });

                    const int64_t now_ns = steady_now_ns();
                    for (size_t q = 0; q < queued; ++q) {
                        const uint64_t uid = slot_id[q];
                        const int32_t r = slot_res[q];
                        auto* f = entries_.find(uid);
                        if (!f || !*f) continue;
                        Entry& e = **f;
                        if (r > 0) {
                            e.last_activity_ns->store(
                                now_ns, std::memory_order_relaxed);
                            credit_traffic_downlink(e.counters,
                                                    static_cast<size_t>(r));
                            const uint8_t* src =
                                udp_batch_slab.data() + q * kUdpSlotBytes;
                            if (!e.sess->write_app_nonblocking(
                                    src, static_cast<size_t>(r))) {
                                close_entry(uid, false);
                                continue;
                            }
                            if (!e.uring_read_armed) sync_uring_entry_polls(e);
                            if (static_cast<uint32_t>(r) >= slot_ask[q] &&
                                e.read_enabled) {
                                carry_reads.push_back(uid);
                            }
                        } else if (r == 0) {
                            close_entry(uid, /*clean_down_eof=*/true);
                        } else if (r == -EAGAIN || r == -EWOULDBLOCK ||
                                   r == -EINTR) {
                            if (!e.uring_read_armed) sync_uring_entry_polls(e);
                        } else {
                            close_entry(uid, false);
                        }
                    }
                }
                pos += chunk;
            }
        }
    }
#endif

    void run_loop() {
        m::AlignedRawBuf io_buf{131072};
        CorkList corked_links;
        auto flush_corked = [&]() noexcept {
            if (corked_links.empty()) return;
            for (auto& lk : corked_links) {
                if (lk) lk->end_tcp_cork();
            }
            corked_links.clear();
        };
        int64_t last_idle_sweep_ns = steady_now_ns();
#if defined(__APPLE__) || defined(__FreeBSD__)
        std::array<struct kevent, 64> events{};
#elif defined(__linux__)
        std::array<struct epoll_event, 64> events{};
#if KERLICO_HAS_LINUX_IO_URING
        // Initialize `uring_` ON the dedicated shard worker thread so Linux 6.0+
        // `IORING_SETUP_SINGLE_ISSUER | DEFER_TASKRUN` binds to this thread.
        int wake_fixed_idx = -1;
        if (wake_pipe_[0] >= 0 && uring_.init(512, /*single_issuer=*/true)) {
            use_uring_.store(true, std::memory_order_release);
            if (ep_fd_ >= 0) {
                ::close(ep_fd_);
                ep_fd_ = -1;
            }
            // Do not register fixed files (`IORING_REGISTER_FILES`). On Linux
            // 6.x, `IORING_REGISTER_FILES_UPDATE` rotates `io_rsrc_node` onto
            // `ctx->rsrc_ref_list` and drains `fput()` in FIFO order; the
            // permanent multishot `wake_pipe_[0]` POLL_ADD pins the head node
            // forever and leaks every closed adopted socket in kernel slab.
            // 128B headroom (nonce24+meta32+tag16+prefix<=32) + 16384B payload
            // + 64B tailroom (tag16+suffix<=32) for 100% in-place TCP sealing!
            // 32 × 16576B = 518 KiB stays resident inside a 512 KiB per-core L2.
            (void)uring_.init_pbuf_ring(/*count=*/32u, /*headroom=*/128u,
                                        /*data_len=*/m::DATA_FRAGMENT_MAX,
                                        /*tailroom=*/64u);
            (void)uring_.prep_poll_add_fixed(wake_pipe_[0], wake_fixed_idx,
                                             POLLIN, kUringWakeTag,
                                             /*multishot=*/true);
        }
        m::AlignedRawBuf uring_udp_slab;
        m::SmallVec<m::uring_abi::Cqe, 32> deferred_cqes;
        m::SmallVec<uint64_t, 64> carry_reads;
        uint32_t carry_streak = 0;
        MieruLink::tls_deferred_shard_cqes_ = &deferred_cqes;
        struct DeferredTlsGuard {
            ~DeferredTlsGuard() {
                MieruLink::tls_deferred_shard_cqes_ = nullptr;
            }
        } deferred_guard;
#endif
#else
        std::vector<struct pollfd> pfds;
        std::vector<uint64_t> pfd_ids;
#endif

        while (!stopping_.load(std::memory_order_acquire)) {
            drain_pending(io_buf);
            if (stopping_.load(std::memory_order_acquire)) break;

            const int64_t now_ns = steady_now_ns();
            int64_t wait_ns = -1;
            if (!entries_.empty()) {
                wait_ns = 1'000'000'000LL;
                if (auto next_dl = resume_timers_.next_deadline_ns()) {
                    wait_ns = std::clamp<int64_t>(*next_dl - now_ns, 0LL, wait_ns);
                }
            }
            if (has_pending_.load(std::memory_order_acquire)) {
                wait_ns = 0;
            }

#if defined(__APPLE__) || defined(__FreeBSD__)
            struct timespec ts{};
            const struct timespec* ts_ptr = nullptr;
            if (wait_ns >= 0) {
                ts.tv_sec = static_cast<time_t>(wait_ns / 1'000'000'000LL);
                ts.tv_nsec = static_cast<long>(wait_ns % 1'000'000'000LL);
                ts_ptr = &ts;
            }
            const int nev = ::kevent(kq_fd_, nullptr, 0, events.data(),
                                     static_cast<int>(events.size()), ts_ptr);
            if (nev < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < nev; ++i) {
                const auto& ev = events[static_cast<size_t>(i)];
                if (ev.udata == nullptr) {
                    drain_wake();
                    continue;
                }
                const uint64_t id =
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ev.udata));
                if (ev.filter == EVFILT_WRITE) {
                    service_writable(id);
                } else if (ev.filter == EVFILT_READ) {
                    service_readable(id, io_buf, &corked_links);
                }
            }
            flush_corked();
#elif defined(__linux__)
#if KERLICO_HAS_LINUX_IO_URING
            if (use_uring_.load(std::memory_order_relaxed)) {
                m::SmallVec<uint64_t, 64> ready_reads;
                m::SmallVec<uint64_t, 32> ready_writes;
                struct TcpPbufArrival {
                    uint64_t id;
                    uint16_t bid;
                    uint32_t len;
                };
                m::SmallVec<TcpPbufArrival, 64> tcp_pbuf_arrivals;
                m::SmallVec<uint64_t, 16> tcp_pbuf_eofs;
                m::SmallVec<uint64_t, 16> tcp_pbuf_errs;
                m::SmallVec<uint64_t, 16> enobufs_rearm;

                const bool have_carry = !carry_reads.empty();
                if (have_carry) {
                    ++carry_streak;
                    if (carry_streak >= 4u || uring_.pending_sqes() > 0 ||
                        uring_.cqe_ready()) {
                        carry_streak = 0;
                        (void)uring_.submit_and_wait_ns(0);
                    }
                } else {
                    carry_streak = 0;
                    if (!deferred_cqes.empty()) {
                        wait_ns = 0;
                    }
                    const int urc = uring_.submit_and_wait_ns(wait_ns);
                    if (urc < 0 && errno != ETIME && errno != EINTR) {
                        break;
                    }
                }

                for (uint64_t cid : carry_reads) {
                    if (auto* f = entries_.find(cid); f && *f &&
                        (*f)->read_enabled && !(*f)->in_uring_read_batch) {
                        (*f)->in_uring_read_batch = true;
                        ready_reads.push_back(cid);
                    }
                }
                carry_reads.clear();

                auto classify_cqe = [&](const m::uring_abi::Cqe& c) noexcept {
                    const bool has_more =
                        (c.flags & m::uring_abi::kCqeFMore) != 0;
                    const bool has_buf =
                        (c.flags & m::uring_abi::kCqeFBuffer) != 0;
                    const uint16_t bid = has_buf
                        ? static_cast<uint16_t>(
                              c.flags >> m::uring_abi::kCqeBufferShift)
                        : 0u;
                    if (c.user_data == kUringWakeTag) {
                        if (c.res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            if (wake_pipe_[0] >= 0) {
                                (void)uring_.prep_poll_add_fixed(
                                    wake_pipe_[0], wake_fixed_idx, POLLIN,
                                    kUringWakeTag, false);
                            }
                            return;
                        }
                        drain_wake();
                        if (!has_more && wake_pipe_[0] >= 0) {
                            (void)uring_.prep_poll_add_fixed(
                                wake_pipe_[0], wake_fixed_idx, POLLIN,
                                kUringWakeTag, /*multishot=*/true);
                        }
                        return;
                    }
                    const uint64_t kind = c.user_data >> kUringTagShift;
                    if (kind != kUringPollReadKind &&
                        kind != kUringPollWriteKind &&
                        kind != kUringRecvMultiKind) {
                        if (has_buf) uring_.recycle_pbuf(bid);
                        return;
                    }
                    const uint64_t id = c.user_data & kUringIdMask;
                    const uint16_t gen = static_cast<uint16_t>(
                        (c.user_data >> kUringGenShift) & 0x1FFFu);
                    auto* found = entries_.find(id);
                    if (!found || !*found) {
                        if (has_buf) uring_.recycle_pbuf(bid);
                        return;
                    }
                    Entry& e = **found;
                    if (kind == kUringRecvMultiKind) {
                        if (e.uring_active_recv_gen == 0 ||
                            (e.uring_active_recv_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (!has_more) {
                            e.uring_active_recv_gen = 0;
                            e.uring_read_armed = false;
                            e.uring_proactor_recv = false;
                        }
                        if (c.res == -EINVAL && uring_.pbuf_ready()) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            uring_.disable_recv_multi();
                            sync_uring_entry_polls(e);
                            return;
                        }
                        if (c.res == -ECANCELED) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (e.read_enabled && !e.uring_read_armed) {
                                enobufs_rearm.push_back(id);
                            }
                            return;
                        }
                        if (c.res == -ENOBUFS) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (e.read_enabled) enobufs_rearm.push_back(id);
                            return;
                        }
                        if (c.res == 0) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            tcp_pbuf_eofs.push_back(id);
                            return;
                        }
                        if (c.res < 0) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            tcp_pbuf_errs.push_back(id);
                            return;
                        }
                        if (has_buf) {
                            tcp_pbuf_arrivals.push_back(
                                TcpPbufArrival{id, bid,
                                               static_cast<uint32_t>(c.res)});
                            if (!has_more && e.read_enabled) {
                                enobufs_rearm.push_back(id);
                            }
                        }
                        return;
                    }
                    if (kind == kUringPollReadKind) {
                        if ((e.uring_read_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (c.res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            e.uring_read_armed = false;
                            sync_uring_entry_polls(e);
                            return;
                        }
                        if (!has_more) {
                            e.uring_read_armed = false;
                        }
                        if (c.res >= 0 && e.read_enabled &&
                            !e.in_uring_read_batch) {
                            e.in_uring_read_batch = true;
                            ready_reads.push_back(id);
                        }
                    } else {
                        if ((e.uring_write_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (!has_more) {
                            e.uring_write_armed = false;
                        }
                        if (c.res >= 0 && e.write_enabled) {
                            ready_writes.push_back(id);
                        }
                    }
                };

                // Copy deferred_cqes into a local vector so new CQEs deferred
                // during `seal_and_send_tcp_pbuf_batch` append cleanly.
                if (!deferred_cqes.empty()) {
                    m::SmallVec<m::uring_abi::Cqe, 32> local_def;
                    for (const auto& dc : deferred_cqes) local_def.push_back(dc);
                    deferred_cqes.clear();
                    for (const auto& dc : local_def) classify_cqe(dc);
                }

                uring_.for_each_cqe(classify_cqe);

                for (uint64_t rid : ready_reads) {
                    if (auto* f = entries_.find(rid); f && *f) {
                        (*f)->in_uring_read_batch = false;
                    }
                }

                for (uint64_t wid : ready_writes) {
                    service_writable(wid);
                    if (auto* f = entries_.find(wid); f && *f) {
                        sync_uring_entry_polls(**f);
                    }
                }

                // Process Proactor PBUF_RING TCP downlink arrivals grouped by MieruLink!
                if (!tcp_pbuf_arrivals.empty()) {
                    struct PbufLinkGroup {
                        std::shared_ptr<MieruLink> link;
                        m::SmallVec<MieruLink::TcpPbufDownlinkItem, 32> items;
                    };
                    m::SmallVec<PbufLinkGroup, 4> groups;
                    for (size_t i = 0; i < tcp_pbuf_arrivals.size(); ++i) {
                        const auto& arr = tcp_pbuf_arrivals[i];
                        auto* found = entries_.find(arr.id);
                        if (!found || !*found || !(*found)->sess ||
                            (*found)->sess->is_closed() ||
                            (*found)->sess->is_aborted()) {
                            uring_.recycle_pbuf(arr.bid);
                            if (found && *found) close_entry(arr.id, false);
                            continue;
                        }
                        auto lk = (*found)->sess->carrier_link();
                        if (!lk || !lk->is_alive()) {
                            uring_.recycle_pbuf(arr.bid);
                            close_entry(arr.id, false);
                            continue;
                        }
                        size_t g_idx = SIZE_MAX;
                        for (size_t g = 0; g < groups.size(); ++g) {
                            if (groups[g].link.get() == lk.get()) {
                                g_idx = g;
                                break;
                            }
                        }
                        if (g_idx == SIZE_MAX) {
                            g_idx = groups.size();
                            auto& ng = groups.emplace_back();
                            ng.link = std::move(lk);
                        }
                        groups[g_idx].items.push_back(
                            MieruLink::TcpPbufDownlinkItem{
                                arr.id, (*found)->sess.get(),
                                uring_.pbuf_data(arr.bid), arr.len, arr.bid,
                                false});
                    }
                    const int64_t pbuf_now_ns = steady_now_ns();
                    for (size_t g = 0; g < groups.size(); ++g) {
                        auto& grp = groups[g];
                        grp.link->seal_and_send_tcp_pbuf_batch(
                            uring_, grp.items.data(), grp.items.size());
                        for (size_t k = 0; k < grp.items.size(); ++k) {
                            const auto& it = grp.items[k];
                            uring_.recycle_pbuf(it.bid);
                            if (!it.ok) {
                                close_entry(it.entry_id, false);
                                continue;
                            }
                            if (auto* f = entries_.find(it.entry_id); f && *f) {
                                (*f)->last_activity_ns->store(
                                    pbuf_now_ns, std::memory_order_relaxed);
                            }
                        }
                    }
                    uring_.commit_pbuf_tail();
                }

                for (uint64_t eid : tcp_pbuf_eofs) {
                    close_entry(eid, /*clean_down_eof=*/true);
                }
                for (uint64_t eid : tcp_pbuf_errs) {
                    close_entry(eid, false);
                }
                for (uint64_t rid : enobufs_rearm) {
                    if (auto* f = entries_.find(rid);
                        f && *f && (*f)->read_enabled &&
                        !(*f)->uring_read_armed) {
                        sync_uring_entry_polls(**f);
                    }
                }

                if (!ready_reads.empty()) {
                    service_uring_readable_batch(
                        ready_reads.data(), ready_reads.size(), io_buf,
                        uring_udp_slab, corked_links, carry_reads);
                }
                flush_corked();
            } else
#endif
            {
                int nev = -1;
#ifdef __NR_epoll_pwait2
                static std::atomic<bool> epoll_pwait2_ok{true};
                if (wait_ns > 0 && wait_ns < 10'000'000LL &&
                    epoll_pwait2_ok.load(std::memory_order_relaxed)) {
                    struct timespec ets{
                        static_cast<time_t>(wait_ns / 1'000'000'000LL),
                        static_cast<long>(wait_ns % 1'000'000'000LL)};
                    nev = static_cast<int>(::syscall(
                        __NR_epoll_pwait2, ep_fd_, events.data(),
                        static_cast<int>(events.size()), &ets, nullptr,
                        size_t{0}));
                    if (nev < 0 && errno == ENOSYS) {
                        epoll_pwait2_ok.store(false, std::memory_order_relaxed);
                    }
                }
                if (nev < 0 && (wait_ns <= 0 || wait_ns >= 10'000'000LL ||
                                !epoll_pwait2_ok.load(std::memory_order_relaxed)))
#endif
                {
                    int timeout_ms = -1;
                    if (wait_ns == 0) {
                        timeout_ms = 0;
                    } else if (wait_ns > 0) {
                        timeout_ms = static_cast<int>(
                            std::max<int64_t>(1, (wait_ns + 999'999LL) / 1'000'000LL));
                    }
                    nev = ::epoll_wait(
                        ep_fd_, events.data(), static_cast<int>(events.size()), timeout_ms);
                }
                if (nev < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < nev; ++i) {
                    const auto& ev = events[static_cast<size_t>(i)];
                    if (ev.data.u64 == 0) {
                        drain_wake();
                        continue;
                    }
                    const uint64_t id = ev.data.u64;
                    if ((ev.events & EPOLLOUT) != 0) {
                        service_writable(id);
                    }
                    if ((ev.events & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0) {
                        service_readable(id, io_buf, &corked_links);
                    }
                }
                flush_corked();
            }
#else
            pfds.clear();
            pfd_ids.clear();
            pfds.push_back(pollfd{wake_pipe_[0], POLLIN, 0});
            pfd_ids.push_back(0);
            entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>& ep) {
                if (!ep || ep->fd < 0) return;
                short ev = static_cast<short>(
                    (ep->read_enabled ? POLLIN : 0) |
                    (ep->write_enabled ? POLLOUT : 0));
                if (ev != 0) {
                    pfds.push_back(pollfd{ep->fd, ev, 0});
                    pfd_ids.push_back(id);
                }
            });
            int timeout_ms = (wait_ns < 0)
                                 ? -1
                                 : static_cast<int>((wait_ns + 999'999LL) / 1'000'000LL);
            const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr > 0) {
                if ((pfds[0].revents & POLLIN) != 0) drain_wake();
                for (size_t i = 1; i < pfds.size(); ++i) {
                    if ((pfds[i].revents & POLLOUT) != 0) service_writable(pfd_ids[i]);
                    if ((pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                        service_readable(pfd_ids[i], io_buf, &corked_links);
                    }
                }
                flush_corked();
            }
#endif

            const int64_t post_ns = steady_now_ns();
            while (auto due_opt = resume_timers_.pop_due(post_ns)) {
                const uint64_t due_id = *due_opt;
                auto* found = entries_.find(due_id);
                if (!found || !*found) continue;
                Entry& e = **found;
                update_entry_events(e, true, e.write_enabled);
                service_readable(due_id, io_buf);
            }

            if (post_ns - last_idle_sweep_ns >= 1'000'000'000LL) {
                last_idle_sweep_ns = post_ns;
                std::vector<uint64_t> stale;
                entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>& ep) {
                    if (!ep || !ep->sess || ep->sess->is_closed() ||
                        ep->sess->is_aborted() ||
                        ep->sess->is_both_directions_closed() ||
                        post_ns - ep->last_activity_ns->load(
                                      std::memory_order_relaxed) >=
                            ep->idle_timeout_ns) {
                        stale.push_back(id);
                    }
                });
                for (uint64_t id : stale) {
                    close_entry(id, false);
                }
            }
        }
    }

#if defined(__APPLE__) || defined(__FreeBSD__)
    int kq_fd_{-1};
#elif defined(__linux__)
    int ep_fd_{-1};
#if KERLICO_HAS_LINUX_IO_URING
    m::LinuxIoUring uring_;
    std::atomic<bool> use_uring_{false};
#endif
#endif
    int wake_pipe_[2]{-1, -1};
    std::mutex wake_mu_;
    std::atomic<bool> wake_pending_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> has_pending_{false};
    std::atomic<uint64_t> next_id_{1};

    std::mutex mu_;
    bool started_{false};
    CompactThread thread_;
    std::vector<std::unique_ptr<Entry>> incoming_;
    std::vector<PendingOp> pending_ops_;

    // Shard-thread-private hot tables (0 locks in steady state!)
    m::FlatHashMap<uint64_t, std::unique_ptr<Entry>> entries_;
    m::MicroTimerHeap resume_timers_;
};

class NativeRelayReactor {
public:
    static constexpr size_t kMaxShards = 16;

    NativeRelayReactor() noexcept
        : num_shards_(std::clamp<size_t>(effective_cpu_count(), 4, kMaxShards)) {}

    ~NativeRelayReactor() { shutdown(); }

    bool adopt(int fd, uint32_t shard_hint,
               const std::shared_ptr<MieruSession>& sess,
               const TrafficCounters& counters, int idle_timeout_sec,
               const uint8_t* initial_uplink, size_t initial_uplink_len) {
        if (stopping_.load(std::memory_order_acquire) || fd < 0 || !sess) {
            return false;
        }
        const size_t idx = static_cast<size_t>(shard_hint) % num_shards_;
        NativeRelayShard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(init_mu_);
            if (stopping_.load(std::memory_order_relaxed)) return false;
            if (!shards_[idx]) {
                shards_[idx] = std::make_unique<NativeRelayShard>();
            }
            shard = shards_[idx].get();
        }
        return shard->adopt(fd, sess, counters, idle_timeout_sec,
                            initial_uplink, initial_uplink_len);
    }

    void shutdown() {
        stopping_.store(true, std::memory_order_release);
        std::array<std::unique_ptr<NativeRelayShard>, kMaxShards> local;
        {
            std::lock_guard<std::mutex> lock(init_mu_);
            for (size_t i = 0; i < num_shards_; ++i) {
                local[i] = std::move(shards_[i]);
            }
        }
        for (size_t i = 0; i < num_shards_; ++i) {
            if (local[i]) local[i]->shutdown();
        }
    }

private:
    size_t num_shards_{4};
    std::atomic<bool> stopping_{false};
    std::atomic<size_t> rr_{0};
    std::mutex init_mu_;
    std::array<std::unique_ptr<NativeRelayShard>, kMaxShards> shards_;
};

// --------- Threadless 4-Shard Native UDP Target Relay Reactor ---------------

struct UdpRelayTarget {
    virtual ~UdpRelayTarget() = default;
    virtual bool receive_udp(int fd, uint8_t* buf, size_t cap) noexcept = 0;
    virtual int64_t last_active_ns() const noexcept = 0;
    virtual bool is_closed_or_dead() const noexcept = 0;
    virtual void detach_and_close_fd(int fd) noexcept = 0;
};

class MieruUdpRelayReactor {
public:
    static constexpr size_t kNumShards = 4;
    static constexpr size_t kNoShard = SIZE_MAX;

    MieruUdpRelayReactor() = default;
    ~MieruUdpRelayReactor() { shutdown(); }

    MieruUdpRelayReactor(const MieruUdpRelayReactor&) = delete;
    MieruUdpRelayReactor& operator=(const MieruUdpRelayReactor&) = delete;

    bool register_udp(uint32_t shard_hint, int fd, int idle_timeout_sec,
                      std::shared_ptr<UdpRelayTarget> target,
                      size_t& out_shard_idx, uint64_t& out_entry_id) {
        out_shard_idx = kNoShard;
        out_entry_id = 0;
        if (stopping_.load(std::memory_order_acquire) || fd < 0 || !target) {
            return false;
        }
        const size_t idx = static_cast<size_t>(shard_hint) % kNumShards;
        Shard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(init_mu_);
            if (stopping_.load(std::memory_order_relaxed)) return false;
            if (!shards_[idx]) {
                shards_[idx] = std::make_unique<Shard>();
            }
            shard = shards_[idx].get();
        }
        const uint64_t id = shard->register_udp(fd, idle_timeout_sec, std::move(target));
        if (id == 0) return false;
        out_shard_idx = idx;
        out_entry_id = id;
        return true;
    }

    void request_close(size_t shard_idx, uint64_t entry_id) noexcept {
        if (shard_idx >= kNumShards || entry_id == 0) return;
        Shard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(init_mu_);
            if (stopping_.load(std::memory_order_relaxed)) return;
            shard = shards_[shard_idx].get();
        }
        if (shard) shard->request_close(entry_id);
    }

    void shutdown() {
        stopping_.store(true, std::memory_order_release);
        std::array<std::unique_ptr<Shard>, kNumShards> local;
        {
            std::lock_guard<std::mutex> lock(init_mu_);
            for (size_t i = 0; i < kNumShards; ++i) {
                local[i] = std::move(shards_[i]);
            }
        }
        for (size_t i = 0; i < kNumShards; ++i) {
            if (local[i]) local[i]->shutdown();
        }
    }

private:
    struct Entry {
        uint64_t id{0};
        int fd{-1};
        int64_t idle_timeout_ns{300'000'000'000LL};
        std::shared_ptr<UdpRelayTarget> target;
    };

    class Shard {
    public:
        Shard() {
            if (::pipe(wake_pipe_) == 0) {
                set_nonblocking(wake_pipe_[0], true);
                set_nonblocking(wake_pipe_[1], true);
            }
#if defined(__APPLE__) || defined(__FreeBSD__)
            kq_fd_ = ::kqueue();
            if (kq_fd_ >= 0 && wake_pipe_[0] >= 0) {
                struct kevent kev{};
                EV_SET(&kev, static_cast<uintptr_t>(wake_pipe_[0]), EVFILT_READ,
                       EV_ADD | EV_ENABLE | EV_CLEAR, 0, 0, nullptr);
                (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
            }
#elif defined(__linux__)
            ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
            if (ep_fd_ >= 0 && wake_pipe_[0] >= 0) {
                struct epoll_event ev{};
                ev.events = EPOLLIN;
                ev.data.u64 = 0;
                (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev);
            }
#endif
        }

        ~Shard() { shutdown(); }

        uint64_t register_udp(int fd, int idle_timeout_sec,
                              std::shared_ptr<UdpRelayTarget> target) {
            if (!valid() || stopping_.load(std::memory_order_acquire) || fd < 0 ||
                !target) {
                return 0;
            }
            const uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
            const int64_t idle_ns =
                static_cast<int64_t>(std::max(1, idle_timeout_sec)) * 1'000'000'000LL;
            bool need_wake = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (stopping_.load(std::memory_order_relaxed)) return 0;
                if (!started_) {
                    try {
                        thread_ = CompactThread([this]() { run_loop(); });
                        started_ = true;
                    } catch (...) {
                        return 0;
                    }
                }
                need_wake = incoming_.empty() && remove_ids_.empty();
                incoming_.push_back(Entry{id, fd, idle_ns, std::move(target)});
            }
            if (need_wake) write_wake_byte();
            return id;
        }

        void request_close(uint64_t id) noexcept {
            if (stopping_.load(std::memory_order_acquire) || id == 0) return;
            bool need_wake = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (stopping_.load(std::memory_order_relaxed)) return;
                need_wake = incoming_.empty() && remove_ids_.empty();
                remove_ids_.push_back(id);
            }
            if (need_wake) write_wake_byte();
        }

        void shutdown() {
            CompactThread th;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (stopping_.exchange(true, std::memory_order_acq_rel)) {
                    if (thread_.joinable() && !thread_.is_current_thread()) {
                        th = std::move(thread_);
                    }
                } else if (thread_.joinable()) {
                    if (thread_.is_current_thread()) {
                        thread_.detach();
                    } else {
                        th = std::move(thread_);
                    }
                }
            }
            write_wake_byte();
            if (th.joinable()) th.join();

            std::vector<Entry> rem_in;
            {
                std::lock_guard<std::mutex> lock(mu_);
                rem_in.swap(incoming_);
                remove_ids_.clear();
            }
            for (auto& e : rem_in) {
                if (e.target) {
                    e.target->detach_and_close_fd(e.fd);
                } else if (e.fd >= 0) {
                    (void)::close(e.fd);
                }
            }
            std::vector<uint64_t> rem_ids;
            entries_.for_each([&](uint64_t id, Entry&) { rem_ids.push_back(id); });
            for (uint64_t id : rem_ids) close_entry(id);
            entries_.clear_and_release();

#if defined(__APPLE__) || defined(__FreeBSD__)
            if (kq_fd_ >= 0) {
                ::close(kq_fd_);
                kq_fd_ = -1;
            }
#elif defined(__linux__)
            if (ep_fd_ >= 0) {
                ::close(ep_fd_);
                ep_fd_ = -1;
            }
#endif
            std::lock_guard<std::mutex> plock(wake_mu_);
            for (int i = 0; i < 2; ++i) {
                if (wake_pipe_[i] >= 0) {
                    ::close(wake_pipe_[i]);
                    wake_pipe_[i] = -1;
                }
            }
        }

    private:
        bool valid() const noexcept {
            if (wake_pipe_[0] < 0 || wake_pipe_[1] < 0) return false;
#if defined(__APPLE__) || defined(__FreeBSD__)
            return kq_fd_ >= 0;
#elif defined(__linux__)
            return ep_fd_ >= 0;
#else
            return false;
#endif
        }

        void write_wake_byte() noexcept {
            std::lock_guard<std::mutex> plock(wake_mu_);
            if (wake_pipe_[1] >= 0) {
                const uint8_t b = 1;
                (void)::write(wake_pipe_[1], &b, 1);
            }
        }

        void drain_wake_pipe() noexcept {
            std::lock_guard<std::mutex> plock(wake_mu_);
            if (wake_pipe_[0] < 0) return;
            uint8_t buf[64];
            while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {
            }
        }

        void register_fd(uint64_t id, int fd) noexcept {
#if defined(__APPLE__) || defined(__FreeBSD__)
            struct kevent kev{};
            void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(id));
            EV_SET(&kev, static_cast<uintptr_t>(fd), EVFILT_READ,
                   EV_ADD | EV_ENABLE, 0, 0, ud);
            (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
#elif defined(__linux__)
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = id;
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, fd, &ev);
#else
            (void)id;
            (void)fd;
#endif
        }

        void deregister_fd(int fd) noexcept {
            if (fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
            struct kevent kev{};
            EV_SET(&kev, static_cast<uintptr_t>(fd), EVFILT_READ, EV_DELETE, 0,
                   0, nullptr);
            (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
#elif defined(__linux__)
            if (ep_fd_ >= 0) (void)::epoll_ctl(ep_fd_, EPOLL_CTL_DEL, fd, nullptr);
#endif
        }

        void close_entry(uint64_t id) noexcept {
            auto* found = entries_.find(id);
            if (!found) return;
            Entry e = std::move(*found);
            entries_.erase(id);
            deregister_fd(e.fd);
            if (e.target) {
                e.target->detach_and_close_fd(e.fd);
            } else if (e.fd >= 0) {
                (void)::close(e.fd);
            }
        }

        void drain_pending() {
            std::vector<Entry> add_list;
            std::vector<uint64_t> del_list;
            drain_wake_pipe();
            {
                std::lock_guard<std::mutex> lock(mu_);
                add_list.swap(incoming_);
                del_list.swap(remove_ids_);
            }
            for (auto& e : add_list) {
                if (stopping_.load(std::memory_order_acquire) || !e.target ||
                    e.target->is_closed_or_dead()) {
                    if (e.target) {
                        e.target->detach_and_close_fd(e.fd);
                    } else if (e.fd >= 0) {
                        (void)::close(e.fd);
                    }
                    continue;
                }
                register_fd(e.id, e.fd);
                const uint64_t id = e.id;
                entries_.upsert(id, std::move(e));
            }
            for (uint64_t id : del_list) {
                close_entry(id);
            }
        }

        void run_loop() {
            m::AlignedRawBuf buf{65536};
            int64_t last_sweep_ns = steady_now_ns();
#if defined(__APPLE__) || defined(__FreeBSD__)
            std::array<struct kevent, 64> events{};
#elif defined(__linux__)
            std::array<struct epoll_event, 64> events{};
#endif
            while (!stopping_.load(std::memory_order_acquire)) {
                drain_pending();
                if (stopping_.load(std::memory_order_acquire)) break;

#if defined(__APPLE__) || defined(__FreeBSD__)
                struct timespec ts{1, 0};
                const int nev = ::kevent(kq_fd_, nullptr, 0, events.data(),
                                         static_cast<int>(events.size()), &ts);
                if (nev < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < nev; ++i) {
                    if (events[static_cast<size_t>(i)].udata == nullptr) {
                        drain_pending();
                        continue;
                    }
                    const uint64_t id = static_cast<uint64_t>(
                        reinterpret_cast<uintptr_t>(
                            events[static_cast<size_t>(i)].udata));
                    auto* found = entries_.find(id);
                    if (!found || !found->target) continue;
                    if (!found->target->receive_udp(found->fd, buf.data(),
                                                    buf.capacity())) {
                        close_entry(id);
                    }
                }
#elif defined(__linux__)
                const int nev = ::epoll_wait(
                    ep_fd_, events.data(), static_cast<int>(events.size()), 1000);
                if (nev < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < nev; ++i) {
                    const uint64_t id = events[static_cast<size_t>(i)].data.u64;
                    if (id == 0) {
                        drain_pending();
                        continue;
                    }
                    auto* found = entries_.find(id);
                    if (!found || !found->target) continue;
                    if (!found->target->receive_udp(found->fd, buf.data(),
                                                    buf.capacity())) {
                        close_entry(id);
                    }
                }
#endif
                const int64_t now_ns = steady_now_ns();
                if (now_ns - last_sweep_ns >= 1'000'000'000LL) {
                    last_sweep_ns = now_ns;
                    std::vector<uint64_t> stale;
                    entries_.for_each([&](uint64_t id, Entry& e) {
                        if (!e.target || e.target->is_closed_or_dead() ||
                            now_ns - e.target->last_active_ns() >= e.idle_timeout_ns) {
                            stale.push_back(id);
                        }
                    });
                    for (uint64_t id : stale) close_entry(id);
                }
            }
        }

#if defined(__APPLE__) || defined(__FreeBSD__)
        int kq_fd_{-1};
#elif defined(__linux__)
        int ep_fd_{-1};
#endif
        int wake_pipe_[2]{-1, -1};
        std::mutex wake_mu_;
        std::atomic<bool> stopping_{false};
        std::atomic<uint64_t> next_id_{1};
        std::mutex mu_;
        bool started_{false};
        CompactThread thread_;
        std::vector<Entry> incoming_;
        std::vector<uint64_t> remove_ids_;
        m::FlatHashMap<uint64_t, Entry> entries_;
    };

    std::atomic<bool> stopping_{false};
    std::mutex init_mu_;
    std::array<std::unique_ptr<Shard>, kNumShards> shards_;
};

struct InboundSharedState;

// -------------------- InboundStream Wrappers for MieruInbound ---------------

class MieruInboundTcpStream : public InboundStream {
public:
    MieruInboundTcpStream(std::weak_ptr<InboundSharedState> weak_state,
                          std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess)
        : weak_state_(std::move(weak_state)),
          link_(std::move(link)),
          sess_(std::move(sess)) {}

    ~MieruInboundTcpStream() override {
        if (!adopted_.load(std::memory_order_acquire)) {
            sess_->close_session(true);
        }
    }

    bool is_adopted() const noexcept {
        return adopted_.load(std::memory_order_acquire);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return sess_->read_app(buffer, capacity);
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        return sess_->read_app_sniff(buffer, capacity, timeout_ms);
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!sess_->write_app(data, length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void close_write() override { sess_->close_session(true); }
    void abort() override { sess_->abort_session(); }

    void report_connect(bool ok) override {
        if (replied_.exchange(true, std::memory_order_acq_rel)) return;
        const auto reply = make_inner_socks_reply(ok ? 0x00 : 0x01);
        (void)sess_->write_app(reply.data(), reply.size());
        if (!ok) sess_->close_session(true);
    }

    bool needs_connect_reply_before_sniff() const override { return true; }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink,
                                 size_t initial_uplink_len) override;

private:
    std::weak_ptr<InboundSharedState> weak_state_;
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
    std::atomic<bool> replied_{false};
    std::atomic<bool> adopted_{false};
};

class MieruInboundUdpTargetStream
    : public InboundStream,
      public UdpRelayTarget,
      public std::enable_shared_from_this<MieruInboundUdpTargetStream> {
public:
    static constexpr size_t kMaxPendingPackets = 16;
    static constexpr size_t kMaxPendingBytes = 65536;

    MieruInboundUdpTargetStream(std::weak_ptr<MieruSession> weak_sess,
                                std::weak_ptr<MieruUdpRelayReactor> weak_reactor,
                                uint32_t shard_hint,
                                PrecomputedUdpFrameTemplate tmpl)
        : weak_sess_(std::move(weak_sess)),
          weak_reactor_(std::move(weak_reactor)),
          shard_hint_(shard_hint),
          tmpl_(tmpl),
          last_active_ns_(steady_now_ns()) {}

    void set_on_closed(std::function<void()> cb) {
        std::lock_guard<std::mutex> lock(mutex_);
        on_closed_ = std::move(cb);
    }

    bool is_adopted() const noexcept {
        return adopted_.load(std::memory_order_acquire);
    }

    int64_t last_active_ns() const noexcept override {
        return last_active_ns_.load(std::memory_order_relaxed);
    }

    bool is_closed_or_dead() const noexcept override {
        if (closed_flag_.load(std::memory_order_acquire)) return true;
        auto s = weak_sess_.lock();
        return !s || s->is_closed() || s->is_aborted();
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (target_fd < 0) return false;
        auto reactor = weak_reactor_.lock();
        if (!reactor) return false;

        const int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_flags < 0) return false;

        size_t reg_shard = MieruUdpRelayReactor::kNoShard;
        uint64_t reg_entry = 0;
        bool need_immediate_close = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto sess = weak_sess_.lock();
            if (closed_ || !sess || sess->is_closed() || sess->is_aborted()) {
                (void)::close(target_fd);
                return true;
            }
            if (adopted_.load(std::memory_order_relaxed)) return false;
            if (::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) {
                return false;
            }
            int buf_sz = 256 * 1024;
            (void)::setsockopt(target_fd, SOL_SOCKET, SO_RCVBUF, &buf_sz,
                               sizeof(buf_sz));
            (void)::setsockopt(target_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz,
                               sizeof(buf_sz));

            counters_ = counters;
            const int64_t now_ns = steady_now_ns();
            last_active_ns_.store(now_ns, std::memory_order_relaxed);
            if (!reactor->register_udp(shard_hint_, target_fd, idle_timeout_sec,
                                       shared_from_this(), reg_shard,
                                       reg_entry)) {
                (void)::fcntl(target_fd, F_SETFL, orig_flags);
                return false;
            }
            adopted_fd_ = target_fd;
            shard_idx_ = reg_shard;
            entry_id_ = reg_entry;
            adopted_.store(true, std::memory_order_release);

            bool any_sent = false;
            bool hard_err = false;
            auto send_dgram = [&](const uint8_t* data, size_t len) {
                if (len == 0) return;
                ssize_t n;
                do {
                    n = ::send(target_fd, data, len, send_flags_nowait());
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    any_sent = true;
                    credit_traffic_uplink(counters_, static_cast<size_t>(n));
                    last_active_ns_.store(steady_now_ns(),
                                          std::memory_order_relaxed);
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    hard_err = true;
                }
            };

            if (initial_datagram && initial_datagram_len > 0) {
                send_dgram(initial_datagram, initial_datagram_len);
            }
            while (!hard_err && !pending_.empty()) {
                const auto& pkt = pending_.front();
                send_dgram(pkt.data(), pkt.size());
                pending_.pop_front();
            }
            std::deque<std::vector<uint8_t>>().swap(pending_);
            pending_bytes_ = 0;
            ready_.notify_all();
            if (hard_err && !any_sent) {
                need_immediate_close = true;
            }
        }
        if (need_immediate_close) {
            reactor->request_close(reg_shard, reg_entry);
        }
        return true;
    }

    bool receive_udp(int fd, uint8_t* buf, size_t cap) noexcept override {
        const size_t max_pkt = std::min<size_t>(cap, 65535);
        for (int i = 0; i < 16; ++i) {
            auto s = weak_sess_.lock();
            if (!s || s->is_closed() || s->is_aborted()) return false;
            ssize_t n = ::recv(fd, buf, max_pkt, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                return errno == EAGAIN || errno == EWOULDBLOCK;
            }
            if (n == 0) continue;
            const uint8_t* frame_ptr = nullptr;
            size_t frame_len = 0;
            if (!tmpl_.format_frame(buf, static_cast<size_t>(n), frame_ptr,
                                    frame_len)) {
                continue;
            }
            credit_traffic_downlink(counters_, static_cast<size_t>(n));
            last_active_ns_.store(steady_now_ns(), std::memory_order_relaxed);
            if (!s->write_app_nonblocking(frame_ptr, frame_len)) {
                return false;
            }
        }
        return true;
    }

    void detach_and_close_fd(int fd) noexcept override {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (adopted_fd_ == fd && fd >= 0) {
                adopted_fd_ = -1;
                (void)::close(fd);
            }
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            pending_.clear();
            pending_bytes_ = 0;
            cb.swap(on_closed_);
        }
        ready_.notify_all();
        if (cb) cb();
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        const bool ok = ready_.wait_for(
            lock, kUdpTargetIdleTimeout,
            [&] { return !pending_.empty() || closed_ ||
                         adopted_.load(std::memory_order_relaxed); });
        if (!ok || pending_.empty()) return 0;
        if (pending_.front().size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const size_t n = pending_.front().size();
        if (n > 0) std::memcpy(buffer, pending_.front().data(), n);
        pending_bytes_ -= n;
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (closed_flag_.load(std::memory_order_acquire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        auto s = weak_sess_.lock();
        if (!s || s->is_closed() || s->is_aborted()) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const uint8_t* frame_ptr = nullptr;
        size_t frame_len = 0;
        if (!tmpl_.format_frame(data, length, frame_ptr, frame_len) ||
            !s->write_app(frame_ptr, frame_len, &closed_flag_)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void close_write() override { close_input(); }
    void abort() override { close_input(); }

    void send_or_push(const uint8_t* data, size_t len) {
        bool notify = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            if (adopted_fd_ >= 0) {
                if (len > 0) {
                    ssize_t n;
                    do {
                        n = ::send(adopted_fd_, data, len, send_flags_nowait());
                    } while (n < 0 && errno == EINTR);
                    if (n > 0) {
                        credit_traffic_uplink(counters_, static_cast<size_t>(n));
                        last_active_ns_.store(steady_now_ns(),
                                              std::memory_order_relaxed);
                    }
                }
                return;
            }
            if (pending_.size() >= kMaxPendingPackets ||
                pending_bytes_ + len > kMaxPendingBytes) {
                return;
            }
            pending_.emplace_back(data, data + len);
            pending_bytes_ += len;
            notify = true;
        }
        if (notify) ready_.notify_all();
    }

    void close_input() {
        size_t sidx = MieruUdpRelayReactor::kNoShard;
        uint64_t eid = 0;
        bool need_reactor_close = false;
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            pending_.clear();
            pending_bytes_ = 0;
            if (adopted_.load(std::memory_order_relaxed) &&
                adopted_fd_ >= 0 &&
                shard_idx_ != MieruUdpRelayReactor::kNoShard &&
                entry_id_ != 0) {
                sidx = shard_idx_;
                eid = entry_id_;
                entry_id_ = 0;
                need_reactor_close = true;
            } else {
                cb.swap(on_closed_);
            }
        }
        ready_.notify_all();
        if (auto s = weak_sess_.lock()) {
            s->notify_tx_waiters();
        }
        if (need_reactor_close) {
            if (auto reactor = weak_reactor_.lock()) {
                reactor->request_close(sidx, eid);
            }
        } else if (cb) {
            cb();
        }
    }

    bool is_closed() const {
        return closed_flag_.load(std::memory_order_acquire);
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t pending_bytes_{0};
    bool closed_{false};
    std::atomic<bool> closed_flag_{false};
    std::atomic<bool> adopted_{false};
    int adopted_fd_{-1};
    size_t shard_idx_{MieruUdpRelayReactor::kNoShard};
    uint64_t entry_id_{0};
    TrafficCounters counters_{};
    std::function<void()> on_closed_;
    std::weak_ptr<MieruSession> weak_sess_;
    std::weak_ptr<MieruUdpRelayReactor> weak_reactor_;
    uint32_t shard_hint_{0};
    PrecomputedUdpFrameTemplate tmpl_;
    std::atomic<int64_t> last_active_ns_{0};
};

// ------------------------- InboundSharedState -------------------------------

struct InboundSharedState {
    static uint64_t next_instance_id() noexcept {
        static std::atomic<uint64_t> g_id{1};
        return g_id.fetch_add(1, std::memory_order_relaxed);
    }

    const uint64_t instance_id{next_instance_id()};
    std::string tag;
    Outbound& outbound;
    Stats& stats;
    std::atomic<bool> stopping{false};
    std::shared_ptr<m::SimdReplayFilter> replay{
        std::make_shared<m::SimdReplayFilter>()};

    std::mutex users_mutex;
    m::FlatHashMap<std::string, StoredUser> users;
    std::shared_ptr<const UserDirectory> users_dir{
        std::make_shared<UserDirectory>()};
    std::atomic<uint64_t> users_version{1};

    std::mutex links_mutex;
    std::vector<std::weak_ptr<MieruLink>> links;

    m::SessionWorkerPool worker_pool;
    NativeRelayReactor relay_reactor;
    std::shared_ptr<MieruUdpRelayReactor> udp_relay_reactor{
        std::make_shared<MieruUdpRelayReactor>()};

    std::mutex idle_mutex;
    MieruIdleConfig idle_cfg{};
    MieruTrafficPattern traffic_pattern_{};

    InboundSharedState(std::string t, Outbound& ob, Stats& st)
        : tag(std::move(t)), outbound(ob), stats(st) {}

    MieruIdleConfig snapshot_idle_cfg() {
        std::lock_guard<std::mutex> lock(idle_mutex);
        return idle_cfg;
    }

    MieruTrafficPattern snapshot_traffic_pattern() {
        std::lock_guard<std::mutex> lock(idle_mutex);
        return traffic_pattern_;
    }

    void rebuild_users_snapshot_locked() {
        std::vector<StoredUser> list;
        list.reserve(users.size());
        users.for_each([&](const std::string&, const StoredUser& u) {
            list.push_back(u);
        });
        auto dir = std::make_shared<UserDirectory>(std::move(list));
        users_dir = std::move(dir);
        users_version.fetch_add(1, std::memory_order_release);
    }

    // Zero-lock, zero-atomic-refcount, ABA-proof thread-local directory cache!
    const UserDirectory* fast_user_dir() noexcept {
        struct TlsCache {
            uint64_t instance_id{0};
            uint64_t version{0};
            std::shared_ptr<const UserDirectory> dir;
        };
        thread_local TlsCache tls;
        const uint64_t cur_v = users_version.load(std::memory_order_acquire);
        if (tls.instance_id == instance_id && tls.version == cur_v && tls.dir) {
            return tls.dir.get();
        }
        std::lock_guard<std::mutex> lock(users_mutex);
        tls.instance_id = instance_id;
        tls.version = users_version.load(std::memory_order_relaxed);
        tls.dir = users_dir;
        return tls.dir.get();
    }

    static const UserDirectory* get_user_dir_cb(void* ctx) noexcept {
        return static_cast<InboundSharedState*>(ctx)->fast_user_dir();
    }

    void register_link(const std::shared_ptr<MieruLink>& link) {
        std::lock_guard<std::mutex> lock(links_mutex);
        links.erase(std::remove_if(links.begin(), links.end(),
                                   [](const std::weak_ptr<MieruLink>& w) {
                                       return w.expired();
                                   }),
                    links.end());
        links.push_back(link);
    }

    void close_all_links() {
        std::vector<std::shared_ptr<MieruLink>> active;
        {
            std::lock_guard<std::mutex> lock(links_mutex);
            for (auto& w : links) {
                if (auto l = w.lock()) active.push_back(std::move(l));
            }
            links.clear();
        }
        for (auto& l : active) l->shutdown_and_join();
    }
};

bool MieruInboundTcpStream::try_adopt_native_tcp_fd(
    int target_fd, const TrafficCounters& counters, int idle_timeout_sec,
    const uint8_t* initial_uplink, size_t initial_uplink_len) {
    auto st = weak_state_.lock();
    if (!st || st->stopping.load(std::memory_order_acquire)) {
        return false;
    }
    if (link_ && link_->traffic_pattern().low_entropy_mode != 0) {
        return false;
    }
    const uint32_t shard_hint =
        link_ ? link_->relay_shard_idx() : static_cast<uint32_t>(target_fd);
    if (!st->relay_reactor.adopt(target_fd, shard_hint, sess_, counters,
                                 idle_timeout_sec, initial_uplink,
                                 initial_uplink_len)) {
        return false;
    }
    adopted_.store(true, std::memory_order_release);
    return true;
}

void run_server_udp_fanout(const std::shared_ptr<InboundSharedState>& state,
                           const std::shared_ptr<MieruLink>& link,
                           const std::shared_ptr<MieruSession>& sess) {
    static constexpr size_t kMaxUdpTargetsPerSession = 256;
    const uint32_t shard_hint =
        link ? link->relay_shard_idx() : static_cast<uint32_t>(sess->id());
    auto targets_mutex = std::make_shared<std::mutex>();
    auto targets = std::make_shared<m::FlatHashMap<
        BinaryUdpTargetKey, std::shared_ptr<MieruInboundUdpTargetStream>,
        BinaryUdpTargetKeyHasher>>();
    const auto udp_idle = state->snapshot_idle_cfg().udp_session_idle;

    ParsedUdpFrameFast frame;
    while (!state->stopping.load(std::memory_order_acquire) && !sess->is_closed()) {
        if (!sess->read_udp_frame_fast(frame, udp_idle)) break;

        std::shared_ptr<MieruInboundUdpTargetStream> target_stream;
        std::shared_ptr<MieruInboundUdpTargetStream> evicted;
        Destination dest_to_dial;
        bool spawn = false;
        {
            std::lock_guard<std::mutex> lock(*targets_mutex);
            auto* found = targets->find(frame.key);
            if (found && *found && !(*found)->is_closed()) {
                target_stream = *found;
            } else {
                if (!sess->is_user_current()) continue;
                if (targets->size() >= kMaxUdpTargetsPerSession) {
                    targets->erase_if(
                        [](const BinaryUdpTargetKey&,
                           std::shared_ptr<MieruInboundUdpTargetStream>& ts) {
                            return !ts || ts->is_closed();
                        });
                }
                if (targets->size() >= kMaxUdpTargetsPerSession) {
                    bool have_lru = false;
                    BinaryUdpTargetKey lru_key{};
                    int64_t lru_ns = INT64_MAX;
                    targets->for_each(
                        [&](const BinaryUdpTargetKey& k,
                            std::shared_ptr<MieruInboundUdpTargetStream>& ts) {
                            if (ts && ts->is_adopted()) {
                                const int64_t act = ts->last_active_ns();
                                if (!have_lru || act < lru_ns) {
                                    have_lru = true;
                                    lru_ns = act;
                                    lru_key = k;
                                }
                            }
                        });
                    if (!have_lru) {
                        // All slots are un-adopted in-flight dials; drop packet.
                        continue;
                    }
                    if (auto* ep = targets->find(lru_key)) {
                        evicted = std::move(*ep);
                    }
                    targets->erase(lru_key);
                }
                PrecomputedUdpFrameTemplate tmpl;
                if (!tmpl.init_from_raw_socks_hdr(frame.raw_socks_hdr,
                                                  frame.raw_socks_hdr_len) ||
                    !frame.to_destination(dest_to_dial)) {
                    if (evicted) {
                        // Close evicted target below outside lock.
                    }
                    target_stream.reset();
                } else {
                    target_stream = std::make_shared<MieruInboundUdpTargetStream>(
                        sess, state->udp_relay_reactor, shard_hint, tmpl);
                    BinaryUdpTargetKey key_copy = frame.key;
                    std::weak_ptr<std::mutex> wmu = targets_mutex;
                    std::weak_ptr<m::FlatHashMap<
                        BinaryUdpTargetKey,
                        std::shared_ptr<MieruInboundUdpTargetStream>,
                        BinaryUdpTargetKeyHasher>>
                        wt = targets;
                    std::weak_ptr<MieruInboundUdpTargetStream> wts = target_stream;
                    target_stream->set_on_closed([wmu, wt, key_copy, wts]() {
                        auto mu = wmu.lock();
                        auto t = wt.lock();
                        auto ts = wts.lock();
                        if (!mu || !t) return;
                        std::lock_guard<std::mutex> lock(*mu);
                        auto* cur = t->find(key_copy);
                        if (cur && (!ts || *cur == ts)) {
                            t->erase(key_copy);
                        }
                    });
                    targets->upsert(frame.key, target_stream);
                    spawn = true;
                }
            }
        }
        if (evicted) evicted->close_input();
        if (!target_stream) continue;

        target_stream->send_or_push(frame.payload.data(), frame.payload.size());
        if (spawn) {
            BinaryUdpTargetKey key_copy = frame.key;
            Handoff flow{state->tag, sess->user_email(), std::move(dest_to_dial),
                         target_stream};
            state->worker_pool.submit(
                [state, flow = std::move(flow), targets_mutex, targets, key_copy,
                 target_stream]() mutable {
                    state->outbound.dispatch_node(std::move(flow), state->stats);
                    if (!target_stream->is_adopted()) {
                        target_stream->close_input();
                        std::lock_guard<std::mutex> lock(*targets_mutex);
                        auto* cur = targets->find(key_copy);
                        if (cur && *cur == target_stream) {
                            targets->erase(key_copy);
                        }
                    }
                });
        }
    }

    std::vector<std::shared_ptr<MieruInboundUdpTargetStream>> to_close;
    {
        std::lock_guard<std::mutex> lock(*targets_mutex);
        targets->for_each(
            [&](const BinaryUdpTargetKey&,
                std::shared_ptr<MieruInboundUdpTargetStream>& ts) {
                if (ts) to_close.push_back(ts);
            });
        targets->clear_and_release();
    }
    for (auto& ts : to_close) ts->close_input();
    sess->close_session(true);
}

void handle_server_session(const std::shared_ptr<InboundSharedState>& state,
                           const std::shared_ptr<MieruLink>& link,
                           const std::shared_ptr<MieruSession>& sess) {
    auto req = sess->read_inner_socks_request(kHandshakeTimeout);
    if (!req.has_value() || !sess->is_user_current()) {
        sess->close_session(true);
        return;
    }

    const uint8_t cmd = req->first;
    Destination dest = std::move(req->second);
    if (cmd == 0x01) {
        auto stream = std::make_shared<MieruInboundTcpStream>(state, link, sess);
        Handoff flow{state->tag, sess->user_email(), std::move(dest), stream};
        state->outbound.dispatch_node(std::move(flow), state->stats);
        if (!stream->is_adopted()) {
            sess->close_session(true);
        }
    } else if (cmd == 0x03) {
        const auto reply = make_inner_socks_reply(0x00);
        if (!sess->write_app(reply.data(), reply.size())) {
            sess->close_session(false);
            return;
        }
        run_server_udp_fanout(state, link, sess);
    } else {
        const auto reply = make_inner_socks_reply(0x07);
        (void)sess->write_app(reply.data(), reply.size());
        sess->close_session(true);
    }
}

}  // namespace

#ifdef KERLICO_MIERU_TESTS
void set_mieru_test_clock_offset_sec(int64_t offset_sec) noexcept {
    g_test_clock_offset_sec.store(offset_sec, std::memory_order_relaxed);
}

// Model the reader dropping the last link reference after the pool evicts it.
void test_mieru_reader_release() {
    auto link = std::make_shared<MieruLink>(Role::Client, false, -1, 1400, PeerKey{},
                                            nullptr, nullptr, nullptr, nullptr);
    assert(link->wake_pipe_[0] >= 0 && link->wake_pipe_[1] >= 0);
    std::promise<void> ready, finished;
    auto done = finished.get_future();
    link->reader_thread_ = CompactThread([self = link, start = ready.get_future(),
                                         end = std::move(finished)]() mutable {
        start.wait();
        self.reset();
        end.set_value();
    });
    link.reset();
    ready.set_value();
    done.get();
}
#endif

// ------------------------------------------------------------ MieruInbound --

struct MieruInbound::Impl {
    std::shared_ptr<InboundSharedState> state;
    std::mutex listeners_mutex;
    std::vector<int> listen_fds;
    std::vector<CompactThread> accept_threads;
    std::vector<std::shared_ptr<MieruLink>> udp_links;

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : state(std::make_shared<InboundSharedState>(std::move(tag), outbound, stats)) {}
};

MieruInbound::MieruInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

MieruInbound::~MieruInbound() {
    impl_->state->stopping.store(true, std::memory_order_release);
    std::vector<int> fds;
    std::vector<CompactThread> threads;
    std::vector<std::shared_ptr<MieruLink>> ulinks;
    {
        std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
        fds.swap(impl_->listen_fds);
        threads.swap(impl_->accept_threads);
        ulinks.swap(impl_->udp_links);
    }
    for (int lfd : fds) {
        if (lfd >= 0) {
            (void)::shutdown(lfd, SHUT_RDWR);
        }
    }
    // Join accept threads BEFORE closing listen_fds or sweeping active links so
    // an in-flight `accept()` can never race a recycled FD or register a new link.
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    for (int lfd : fds) {
        if (lfd >= 0) {
            (void)::close(lfd);
        }
    }
    for (auto& ulink : ulinks) {
        if (ulink) ulink->shutdown_and_join();
    }
    ulinks.clear();
    impl_->state->close_all_links();
    impl_->state->worker_pool.shutdown();
    impl_->state->relay_reactor.shutdown();
    impl_->state->udp_relay_reactor->shutdown();
}

bool MieruInbound::add_user(const MieruAccount& account) {
    if (account.username.empty() || account.password.empty()) return false;
    std::string key = account.email.empty() ? account.username : account.email;
    auto hashed = m::hash_password(account.password, account.username);
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);

    bool conflict = false;
    impl_->state->users.for_each([&](const std::string& email_k,
                                     const StoredUser& existing) {
        if (existing.username == account.username && email_k != key) {
            conflict = true;
        }
    });
    if (conflict) return false;

    std::shared_ptr<void> gen = std::make_shared<int>(1);
    std::shared_ptr<UserWindowKeyCache> cache;
    if (auto* prev = impl_->state->users.find(key)) {
        if (prev->username == account.username && prev->hashed_password == hashed) {
            gen = prev->generation;
            cache = prev->key_cache;
        }
    }
    if (!cache) {
        cache = std::make_shared<UserWindowKeyCache>(hashed.data());
    }
    m::UserHintHasher hint_hasher(account.username);
    impl_->state->users.upsert(
        key, StoredUser{key, account.username, std::move(hashed), hint_hasher,
                        std::move(cache), std::move(gen)});
    impl_->state->rebuild_users_snapshot_locked();
    return true;
}

bool MieruInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);
    const bool removed = impl_->state->users.erase(email);
    if (removed) impl_->state->rebuild_users_snapshot_locked();
    return removed;
}

void MieruInbound::set_idle_timeouts(std::chrono::milliseconds tcp_handshake,
                                     std::chrono::milliseconds tcp_empty_idle,
                                     std::chrono::milliseconds tcp_active_idle,
                                     std::chrono::milliseconds udp_session_idle) {
    std::lock_guard<std::mutex> lock(impl_->state->idle_mutex);
    impl_->state->idle_cfg.tcp_handshake =
        std::max(std::chrono::milliseconds(20), tcp_handshake);
    impl_->state->idle_cfg.tcp_empty_idle =
        std::max(std::chrono::milliseconds(20), tcp_empty_idle);
    impl_->state->idle_cfg.tcp_active_idle =
        std::max(std::chrono::milliseconds(20), tcp_active_idle);
    impl_->state->idle_cfg.udp_session_idle =
        std::max(std::chrono::milliseconds(20), udp_session_idle);
}

void MieruInbound::set_traffic_pattern(const MieruTrafficPattern& pattern) {
    std::lock_guard<std::mutex> lock(impl_->state->idle_mutex);
    impl_->state->traffic_pattern_ = pattern;
}

bool MieruInbound::listen(const std::string& address, uint16_t port) {
    return listen(address, port, Transport::Tcp, 1400);
}

bool MieruInbound::listen_udp(const std::string& address, uint16_t port, uint16_t mtu) {
    return listen(address, port, Transport::Udp, mtu);
}

bool MieruInbound::listen(const std::string& address, uint16_t port,
                          Transport transport, uint16_t mtu) {
    if (mtu < 1280 || mtu > 1400) return false;

    sockaddr_storage bind_ss{};
    socklen_t bind_len = 0;
    int family = 0;
    if (!parse_sockaddr(address, port, bind_ss, bind_len, family)) return false;

    auto state = impl_->state;
    if (transport == Transport::Tcp) {
        const int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) return false;
        int yes = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (family == AF_INET6) {
            int v6only = 1;
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                             sizeof(v6only)) < 0) {
                ::close(fd);
                return false;
            }
        }
        set_socket_common(fd, true);
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) < 0 ||
            ::listen(fd, 256) < 0) {
            ::close(fd);
            return false;
        }

        set_nonblocking(fd, true);
        CompactThread acceptor([state, fd, mtu]() {
            while (!state->stopping.load(std::memory_order_acquire)) {
                struct pollfd lpfd{fd, POLLIN, 0};
                const int pr = ::poll(&lpfd, 1, 50);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (pr == 0) continue;
                if ((lpfd.revents & POLLNVAL) != 0) break;

                sockaddr_storage peer_ss{};
                socklen_t peer_len = sizeof(peer_ss);
                const int cfd =
                    ::accept(fd, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
                if (cfd < 0) {
                    if (state->stopping.load(std::memory_order_acquire)) break;
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                        continue;
                    }
                    break;
                }
                set_nonblocking(cfd, false);
                if (state->stopping.load(std::memory_order_acquire)) {
                    ::close(cfd);
                    break;
                }
                set_socket_common(cfd, true);
                const PeerKey peer = PeerKey::from_sockaddr(
                    reinterpret_cast<const sockaddr*>(&peer_ss));
                auto full_link = std::make_shared<MieruLink>(
                    Role::Server, /*is_tcp=*/true, cfd, mtu, peer, state->replay,
                    state.get(), &InboundSharedState::get_user_dir_cb,
                    [state](std::shared_ptr<MieruLink> owner,
                            std::shared_ptr<MieruSession> sess) {
                        state->worker_pool.submit(
                            [state, owner = std::move(owner),
                             sess = std::move(sess)]() {
                                handle_server_session(state, owner, sess);
                            });
                    },
                    state->snapshot_idle_cfg(),
                    state->snapshot_traffic_pattern());
                state->register_link(full_link);
                try {
                    full_link->start();
                } catch (...) {
                    full_link->close_link();
                }
            }
        });
        {
            std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
            impl_->listen_fds.push_back(fd);
            impl_->accept_threads.push_back(std::move(acceptor));
        }
        return true;
    }

    // UDP carrier: on Linux (`SO_REUSEPORT` 4-tuple hash distribution) with an
    // explicit port != 0, spawn up to 4 Shared-Nothing UDP reactor shards so
    // packet processing scales linearly across cores with zero cross-shard locks!
    // On macOS/BSD (where UDP SO_REUSEPORT does not hash-distribute), use 1
    // non-blocking batch-draining reactor shard.
    size_t num_shards = 1;
#if defined(__linux__) && defined(SO_REUSEPORT)
    if (port != 0) {
        const size_t cpus = effective_cpu_count();
        num_shards = std::clamp<size_t>(cpus / 2, 1, 8);
    }
#endif

    std::vector<int> bound_fds;
    bound_fds.reserve(num_shards);
    for (size_t s = 0; s < num_shards; ++s) {
        const int fd = ::socket(family, SOCK_DGRAM, 0);
        if (fd < 0) break;
        int yes = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#if defined(__linux__) && defined(SO_REUSEPORT)
        if (num_shards > 1) {
            if (::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes)) < 0) {
                ::close(fd);
                break;
            }
        }
#endif
        if (family == AF_INET6) {
            int v6only = 1;
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                             sizeof(v6only)) < 0) {
                ::close(fd);
                break;
            }
        }
        set_socket_common(fd, false);
        int rcv = 4 * 1024 * 1024;
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
        int snd = 4 * 1024 * 1024;
        (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
#ifdef __linux__
        int gro_on = 1;
        (void)::setsockopt(fd, SOL_UDP, UDP_GRO, &gro_on, sizeof(gro_on));
#endif

        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) < 0) {
            ::close(fd);
            break;
        }
        bound_fds.push_back(fd);
    }

    if (bound_fds.empty() || bound_fds.size() != num_shards) {
        for (int fd : bound_fds) ::close(fd);
        return false;
    }

    const PeerKey empty_peer{};
    const auto idle_snap = state->snapshot_idle_cfg();
    const auto tp_snap = state->snapshot_traffic_pattern();
    for (int fd : bound_fds) {
        auto ulink = std::make_shared<MieruLink>(
            Role::Server, /*is_tcp=*/false, fd, mtu, empty_peer, state->replay,
            state.get(), &InboundSharedState::get_user_dir_cb,
            [state](std::shared_ptr<MieruLink> owner,
                    std::shared_ptr<MieruSession> sess) {
                state->worker_pool.submit(
                    [state, owner = std::move(owner), sess = std::move(sess)]() {
                        handle_server_session(state, owner, sess);
                    });
            },
            idle_snap, tp_snap);
        {
            std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
            impl_->udp_links.push_back(ulink);
        }
        state->register_link(ulink);
        ulink->start();
    }
    return true;
}

// ------------------------------------------------------ make_mieru_landing --

namespace {

int dial_carrier_socket(const std::string& ip, uint16_t port, Transport transport,
                        PeerKey& out_peer) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_sockaddr(ip, port, ss, ss_len, family)) return -1;

    const int socktype = (transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    const int fd = ::socket(family, socktype, 0);
    if (fd < 0) return -1;
    set_socket_common(fd, transport == Transport::Tcp);

    if (transport == Transport::Tcp) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
        if (rc < 0) {
            if (errno != EINPROGRESS) {
                ::close(fd);
                return -1;
            }
            struct pollfd pfd{fd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) {
                ::close(fd);
                return -1;
            }
            int so_err = 0;
            socklen_t err_len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 ||
                so_err != 0) {
                ::close(fd);
                return -1;
            }
        }
        if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    } else {
        int rcv = 2 * 1024 * 1024;
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
#ifdef __linux__
        int gro_on = 1;
        (void)::setsockopt(fd, SOL_UDP, UDP_GRO, &gro_on, sizeof(gro_on));
#endif
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0) {
            ::close(fd);
            return -1;
        }
    }
    out_peer = PeerKey::from_sockaddr(reinterpret_cast<const sockaddr*>(&ss));
    return fd;
}

class MieruLandingTcpStream : public InboundStream {
public:
    MieruLandingTcpStream(std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess)
        : link_(std::move(link)), sess_(std::move(sess)) {}

    ~MieruLandingTcpStream() override { sess_->close_session(true); }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return sess_->read_app(buffer, capacity);
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!sess_->write_app(data, length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void close_write() override { sess_->close_write_local(); }
    void abort() override { sess_->abort_session(); }

private:
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
};

class MieruLandingUdpStream : public InboundStream {
public:
    MieruLandingUdpStream(std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess,
                          PrecomputedUdpFrameTemplate tmpl)
        : link_(std::move(link)), sess_(std::move(sess)), tmpl_(tmpl) {}

    ~MieruLandingUdpStream() override { sess_->close_session(true); }

    void close_write() override { sess_->close_session(true); }
    void abort() override { sess_->abort_session(); }

    size_t read(uint8_t* buffer, size_t capacity) override {
        size_t out_len = 0;
        const int rc =
            sess_->read_udp_payload_direct(buffer, capacity, out_len, kUdpLandingIdleTimeout);
        if (rc < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return (rc > 0) ? out_len : 0;
    }

    size_t write(const uint8_t* data, size_t length) override {
        const uint8_t* frame_ptr = nullptr;
        size_t frame_len = 0;
        if (!tmpl_.format_frame(data, length, frame_ptr, frame_len) ||
            !sess_->write_app(frame_ptr, frame_len)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

private:
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
    PrecomputedUdpFrameTemplate tmpl_;
};

class MieruClientPool {
public:
    explicit MieruClientPool(MieruLandingConfig cfg)
        : cfg_(std::move(cfg)),
          hashed_pw_(m::hash_password(cfg_.password, cfg_.username)),
          key_cache_(std::make_shared<UserWindowKeyCache>(hashed_pw_.data())),
          replay_(std::make_shared<m::SimdReplayFilter>()) {
        if (!cfg_.dns) cfg_.dns = std::make_shared<DnsResolver>();
    }

    ~MieruClientPool() {
        std::vector<std::shared_ptr<MieruLink>> to_close;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            to_close.swap(links_);
        }
        for (auto& l : to_close) {
            if (l) l->shutdown_and_join();
        }
    }

    std::shared_ptr<InboundStream> dial(const Destination& destination) {
        if (cfg_.address.empty() || cfg_.port == 0 || cfg_.username.empty() ||
            cfg_.password.empty()) {
            throw OpenError(OpenError::Kind::Settings);
        }
        if (destination.host.empty() || destination.port == 0) {
            throw OpenError(OpenError::Kind::Settings);
        }

        const uint8_t cmd =
            (destination.transport == Transport::Udp) ? 0x03 : 0x01;
        auto socks_req =
            (cmd == 0x01)
                ? build_inner_socks_request(0x01, destination.host, destination.port)
                : build_inner_socks_request(0x03, "0.0.0.0", 0);
        if (!socks_req.has_value()) {
            throw OpenError(OpenError::Kind::Settings);
        }

        PrecomputedUdpFrameTemplate udp_tmpl;
        if (cmd == 0x03 && !udp_tmpl.init(destination.host, destination.port)) {
            throw OpenError(OpenError::Kind::Settings);
        }

        auto link = acquire_link();
        if (!link) {
            throw OpenError(OpenError::Kind::Transport);
        }

        auto sess = link->create_client_session();
        if (!sess) {
            throw OpenError(OpenError::Kind::Transport);
        }

        if (!sess->send_open(m::OpenSessionRequest, socks_req->data(),
                             socks_req->size()) ||
            !sess->wait_open_response(kHandshakeTimeout)) {
            sess->close_session(false);
            throw OpenError(OpenError::Kind::Transport);
        }
        if (!sess->read_inner_socks_reply(kHandshakeTimeout)) {
            sess->close_session(true);
            throw OpenError(OpenError::Kind::Transport);
        }

        if (destination.transport == Transport::Udp) {
            return std::make_shared<MieruLandingUdpStream>(link, sess, udp_tmpl);
        }
        return std::make_shared<MieruLandingTcpStream>(link, sess);
    }

private:
    std::shared_ptr<MieruLink> acquire_link() {
        auto key_entry =
            key_cache_->get_or_derive(m::rounded_time_window(unix_now()));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            links_.erase(std::remove_if(links_.begin(), links_.end(),
                                        [](const std::shared_ptr<MieruLink>& l) {
                                            return !l || !l->is_alive();
                                        }),
                         links_.end());
            for (auto& l : links_) {
                const bool key_compatible =
                    !l->is_tcp() ||
                    (l->client_key_entry() &&
                     l->client_key_entry()->key_equals(key_entry->key));
                if (key_compatible && l->active_session_count() < 8) {
                    return l;
                }
            }
        }

        const std::string host = strip_brackets(cfg_.address);
        std::vector<std::string> candidates;
        if (dns_wire::ip_literal_family(host) != 0) {
            candidates.push_back(host);
        } else {
            candidates = cfg_.dns->lookup(host);
        }
        if (candidates.empty()) return nullptr;

        int fd = -1;
        PeerKey peer{};
        for (const auto& ip : candidates) {
            fd = dial_carrier_socket(ip, cfg_.port, cfg_.transport, peer);
            if (fd >= 0) break;
        }
        if (fd < 0) return nullptr;

        auto link = std::make_shared<MieruLink>(
            Role::Client, cfg_.transport == Transport::Tcp, fd, /*mtu=*/1400, peer,
            replay_, nullptr, nullptr, nullptr, MieruIdleConfig{},
            cfg_.traffic_pattern);
        link->init_client(cfg_.username, key_entry, key_cache_);
        if (cfg_.transport == Transport::Tcp) {
            link->enable_tcp_send_ready();
        }
        link->start();

        {
            std::lock_guard<std::mutex> lock(mutex_);
            links_.push_back(link);
        }
        return link;
    }

    MieruLandingConfig cfg_;
    std::vector<uint8_t> hashed_pw_;
    std::shared_ptr<UserWindowKeyCache> key_cache_;
    std::shared_ptr<m::SimdReplayFilter> replay_;
    std::mutex mutex_;
    std::vector<std::shared_ptr<MieruLink>> links_;
};

}  // namespace

LandFn make_mieru_landing(MieruLandingConfig config) {
    auto pool = std::make_shared<MieruClientPool>(std::move(config));
    return [pool](const Destination& destination) -> std::shared_ptr<InboundStream> {
        return pool->dial(destination);
    };
}

}  // namespace kerlico
