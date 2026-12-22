#include "inbound.hpp"
#include "bbr.hpp"
#include "../../core/socket_tune.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace kerlico {

namespace m = ::kerlico::mieru;

namespace {

constexpr uint16_t kDefaultWindow = 4096;
constexpr size_t kMaxPipeBytes = 2 * 1024 * 1024;
constexpr size_t kReplayGenCapacity = 65536;
constexpr auto kHandshakeTimeout = std::chrono::seconds(8);
constexpr auto kTcpFirstSegmentTimeout = std::chrono::seconds(15);
constexpr auto kTcpEmptyLinkIdleTimeout = std::chrono::seconds(60);
constexpr auto kTcpActiveLinkIdleTimeout = std::chrono::seconds(300);
constexpr auto kUdpLandingIdleTimeout = std::chrono::seconds(5);
constexpr auto kUdpTargetIdleTimeout = std::chrono::seconds(30);
constexpr auto kUdpSessionIdleTimeout = std::chrono::seconds(300);
constexpr size_t kMaxRetiredSessions = 4096;

struct MieruIdleConfig {
    std::chrono::milliseconds tcp_handshake{kTcpFirstSegmentTimeout};
    std::chrono::milliseconds tcp_empty_idle{kTcpEmptyLinkIdleTimeout};
    std::chrono::milliseconds tcp_active_idle{kTcpActiveLinkIdleTimeout};
    std::chrono::milliseconds udp_session_idle{kUdpSessionIdleTimeout};
};

int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// Upstream enfein/mieru UDP closing & retransmission constants (bc0d46c5, 44524e35).
constexpr uint8_t kStatusQuotaExhausted = 1;
constexpr uint8_t kCloseRequestTxLimit = 5;
constexpr uint8_t kCloseDataTxLimit = 5;
constexpr auto kCloseDrainStallTimeout = std::chrono::seconds(5);
constexpr auto kMinRemoteCloseGrace = std::chrono::milliseconds(200);
constexpr auto kDefaultRemoteCloseGrace = std::chrono::milliseconds(500);
constexpr auto kMaxRemoteCloseGrace = std::chrono::milliseconds(2000);
constexpr uint8_t kEarlyRetransmission = 2;
constexpr uint8_t kEarlyRetransmissionLimit = 4;
constexpr uint8_t kTxCountLimit = 12;
constexpr int64_t kMaxBackoffMs = 10'000;

inline bool seq_le(uint32_t a, uint32_t b) noexcept {
    return static_cast<uint32_t>(b - a) <= 0x80000000u;
}

inline bool seq_lt(uint32_t a, uint32_t b) noexcept {
    return a != b && seq_le(a, b);
}

inline uint32_t seq_max(uint32_t a, uint32_t b) noexcept {
    return seq_le(a, b) ? b : a;
}

inline std::chrono::milliseconds packet_tx_timeout(std::chrono::milliseconds base_rto,
                                                   uint8_t tx_count) noexcept {
    double ms = static_cast<double>(std::max<int64_t>(1, base_rto.count()));
    const int exp = (tx_count > 1) ? static_cast<int>(tx_count - 1) : 0;
    for (int i = 0; i < exp && ms < static_cast<double>(kMaxBackoffMs); ++i) {
        ms *= 1.5;
    }
    if (ms > static_cast<double>(kMaxBackoffMs)) ms = static_cast<double>(kMaxBackoffMs);
    return std::chrono::milliseconds(static_cast<int64_t>(ms));
}

uint64_t unix_now() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

uint32_t minutes_now() {
    return static_cast<uint32_t>(unix_now() / 60);
}

bool valid_timestamp_minutes(uint32_t stamp, uint32_t now_min) {
    uint32_t diff = (stamp >= now_min) ? (stamp - now_min) : (now_min - stamp);
    return diff <= 1;
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void set_socket_common(int fd, bool is_tcp) {
    if (is_tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

bool parse_sockaddr(const std::string& address, uint16_t port, sockaddr_storage& out,
                    socklen_t& out_len, int& out_family) {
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

bool write_all_fd(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, send_flags());
        if (n > 0) {
            done += static_cast<size_t>(n);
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

// Fast thread-local xoshiro256** PRNG seeded once per thread from BoringSSL
// RAND_bytes. Used strictly for random prefix/suffix obfuscation padding; all
// AEAD nonces still come directly from CSPRNG RAND_bytes.
class FastPaddingRng {
public:
    FastPaddingRng() {
        do {
            RAND_bytes(reinterpret_cast<uint8_t*>(s_), sizeof(s_));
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
    uint8_t suffix[16];
    uint8_t prefix_len{0};
    uint8_t suffix_len{0};
};

uint8_t fill_random_padding(uint8_t out[16], size_t max_len) noexcept {
    if (max_len == 0) return 0;
    if (max_len > 16) max_len = 16;
    thread_local FastPaddingRng rng;
    uint64_t r0 = rng.next();
    size_t len = 1 + (static_cast<size_t>(r0 & 0xFFu) % max_len);
    uint64_t w0 = (r0 >> 8) | (rng.next() << 56);
    std::memcpy(out, &w0, 8);
    if (len > 8) {
        uint64_t w1 = rng.next();
        std::memcpy(out + 8, &w1, 8);
    }
    return static_cast<uint8_t>(len);
}

void choose_padding(bool is_tcp, uint16_t mtu, size_t payload_wire_len, bool is_session,
                    SegmentPadding& pad) noexcept {
    pad.prefix_len = 0;
    pad.suffix_len = 0;
    size_t room = 16;
    if (!is_tcp) {
        size_t base = m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                      (payload_wire_len == 0 ? 0 : (payload_wire_len + m::TAG_LEN));
        size_t overhead = 48 + base;
        room = (mtu > overhead) ? (static_cast<size_t>(mtu) - overhead) : 0;
    }
    if (is_session) {
        pad.suffix_len = fill_random_padding(pad.suffix, std::min<size_t>(room, 16));
        return;
    }
    pad.prefix_len = fill_random_padding(pad.prefix, std::min<size_t>(room, 8));
    size_t rem = (room > pad.prefix_len) ? (room - pad.prefix_len) : 0;
    pad.suffix_len = fill_random_padding(pad.suffix, std::min<size_t>(rem, 8));
}

// Contiguous power-of-2 byte ring buffer replacing std::deque<uint8_t>.
class ByteRing {
public:
    bool empty() const noexcept { return size_ == 0; }
    size_t size() const noexcept { return size_; }

    uint8_t peek_at(size_t index) const noexcept {
        return buf_[(head_ + index) & (buf_.size() - 1)];
    }

    void push_back(const uint8_t* data, size_t len) {
        if (len == 0) return;
        reserve_extra(len);
        const size_t cap = buf_.size();
        const size_t mask = cap - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap - tail);
        std::memcpy(buf_.data() + tail, data, first);
        if (len > first) {
            std::memcpy(buf_.data(), data + first, len - first);
        }
        size_ += len;
    }

    size_t pop_front(uint8_t* out, size_t max_len) {
        const size_t take = std::min(max_len, size_);
        if (take == 0) return 0;
        const size_t cap = buf_.size();
        const size_t first = std::min(take, cap - head_);
        std::memcpy(out, buf_.data() + head_, first);
        if (take > first) {
            std::memcpy(out + first, buf_.data(), take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            return;
        }
        head_ = (head_ + n) & (buf_.size() - 1);
        size_ -= n;
    }

    void clear_and_release() noexcept {
        std::vector<uint8_t>().swap(buf_);
        head_ = 0;
        size_ = 0;
    }

private:
    void reserve_extra(size_t extra) {
        const size_t needed = size_ + extra;
        if (needed <= buf_.size()) return;
        size_t new_cap = buf_.empty() ? (4 * 1024) : buf_.size();
        while (new_cap < needed) {
            new_cap <<= 1;
        }
        std::vector<uint8_t> grown(new_cap);
        if (size_ > 0) {
            const size_t cap = buf_.size();
            const size_t first = std::min(size_, cap - head_);
            std::memcpy(grown.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(grown.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_.swap(grown);
        head_ = 0;
    }

    std::vector<uint8_t> buf_;
    size_t head_{0};
    size_t size_{0};
};

// Per-user cache of (2-minute rounded window timestamp -> derived 32-byte key +
// initialized XChaCha20-Poly1305 AEAD context) so concurrent connections in the
// same window pay zero PBKDF2 cost.
struct WindowKeyEntry {
    uint64_t window_sec{0};
    std::vector<uint8_t> key;
    m::Aead aead;

    WindowKeyEntry(uint64_t w, std::vector<uint8_t> k)
        : window_sec(w), key(std::move(k)), aead(key) {}
};

class UserWindowKeyCache {
public:
    explicit UserWindowKeyCache(std::vector<uint8_t> hashed_password)
        : hashed_password_(std::move(hashed_password)) {}

    std::shared_ptr<const WindowKeyEntry> get_or_derive(uint64_t window_sec) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& entry : slots_) {
            if (entry && entry->window_sec == window_sec) {
                return entry;
            }
        }
        uint8_t salt_raw[m::KEY_LEN];
        m::time_salt_for_window(window_sec, salt_raw);
        std::vector<uint8_t> salt(salt_raw, salt_raw + m::KEY_LEN);
        auto derived = m::derive_key(hashed_password_, salt);
        auto created =
            std::make_shared<WindowKeyEntry>(window_sec, std::move(derived));
        slots_[next_slot_ & (slots_.size() - 1)] = created;
        ++next_slot_;
        return created;
    }

private:
    std::vector<uint8_t> hashed_password_;
    std::mutex mutex_;
    std::array<std::shared_ptr<const WindowKeyEntry>, 8> slots_{};
    size_t next_slot_{0};
};

size_t max_fragment_payload(bool is_tcp, uint16_t mtu) {
    if (is_tcp) return m::DATA_FRAGMENT_MAX;
    constexpr size_t kUdpReserve = 48 + m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                                   m::TAG_LEN + 32;
    return (mtu > kUdpReserve + 64) ? (static_cast<size_t>(mtu) - kUdpReserve) : 1024;
}

// Two-generation (peer_endpoint_hash, 16-byte nonce prefix) replay filter,
// populated strictly AFTER AEAD authentication succeeds so unauthenticated
// floods can never evict legitimate entries.
class NonceReplayFilter {
public:
    struct Entry {
        uint64_t peer_hash{0};
        std::array<uint8_t, 16> nonce16{};

        bool operator<(const Entry& o) const noexcept {
            if (peer_hash != o.peer_hash) return peer_hash < o.peer_hash;
            return nonce16 < o.nonce16;
        }
    };

    bool reject_and_record(uint64_t peer_hash, const uint8_t* nonce16) {
        Entry key;
        key.peer_hash = peer_hash;
        std::memcpy(key.nonce16.data(), nonce16, 16);
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        if (now - last_rotate_ > std::chrono::minutes(4) ||
            current_.size() >= kReplayGenCapacity) {
            previous_ = std::move(current_);
            current_.clear();
            last_rotate_ = now;
        }
        if (current_.count(key) > 0 || previous_.count(key) > 0) {
            return true;
        }
        current_.insert(key);
        return false;
    }

private:
    std::mutex mutex_;
    std::set<Entry> current_;
    std::set<Entry> previous_;
    std::chrono::steady_clock::time_point last_rotate_{std::chrono::steady_clock::now()};
};

// Peer address key for UDP session multiplexing.
struct PeerKey {
    int family{0};
    std::array<uint8_t, 16> addr{};
    uint16_t port{0};
    uint32_t scope_id{0};

    uint64_t endpoint_hash() const noexcept {
        uint64_t h = 14695981039346656037ULL;
        auto mix = [&h](uint8_t b) {
            h ^= static_cast<uint64_t>(b);
            h *= 1099511628211ULL;
        };
        mix(static_cast<uint8_t>(family & 0xFF));
        mix(static_cast<uint8_t>((port >> 8) & 0xFF));
        mix(static_cast<uint8_t>(port & 0xFF));
        for (uint8_t b : addr) mix(b);
        for (int i = 0; i < 4; ++i) {
            mix(static_cast<uint8_t>((scope_id >> (i * 8)) & 0xFF));
        }
        return h;
    }

    bool operator==(const PeerKey& o) const {
        return family == o.family && port == o.port && scope_id == o.scope_id &&
               addr == o.addr;
    }
    bool operator<(const PeerKey& o) const {
        if (family != o.family) return family < o.family;
        if (port != o.port) return port < o.port;
        if (scope_id != o.scope_id) return scope_id < o.scope_id;
        return addr < o.addr;
    }

    static PeerKey from_sockaddr(const sockaddr* sa) {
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

    void to_sockaddr(sockaddr_storage& ss, socklen_t& len) const {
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

// Unified parsed metadata across session / data / ack segments.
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

std::optional<UnifiedMeta> parse_unified_meta(const uint8_t* plain, size_t len) {
    if (len != m::METADATA_LEN) return std::nullopt;
    uint8_t proto = plain[0];
    uint32_t now_min = minutes_now();
    if (m::is_session_protocol(proto)) {
        auto sm = m::decode_session_metadata(plain, len);
        if (!sm.has_value() || !valid_timestamp_minutes(sm->timestamp_minutes, now_min)) {
            return std::nullopt;
        }
        UnifiedMeta u;
        u.protocol = sm->protocol;
        u.timestamp_minutes = sm->timestamp_minutes;
        u.session_id = sm->session_id;
        u.sequence = sm->sequence;
        u.status = sm->status;
        u.payload_length = sm->payload_length;
        u.suffix_length = sm->suffix_length;
        return u;
    }
    auto dm = m::decode_data_metadata(plain, len);
    if (!dm.has_value() || !valid_timestamp_minutes(dm->timestamp_minutes, now_min)) {
        return std::nullopt;
    }
    UnifiedMeta u;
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
    return u;
}

// Stateful implicit-nonce cipher for one direction of a TCP carrier.
class TcpDirection {
public:
    explicit TcpDirection(const std::vector<uint8_t>& key)
        : key_(key), aead_(key) {}

    TcpDirection(const std::vector<uint8_t>& key, const uint8_t first_nonce[m::NONCE_LEN])
        : key_(key), aead_(key), has_nonce_(true) {
        std::memcpy(nonce_, first_nonce, m::NONCE_LEN);
    }

    const std::vector<uint8_t>& key() const { return key_; }
    bool is_first() const noexcept { return !has_nonce_; }

    bool seal_into(const std::string& username, const uint8_t* plain, size_t len,
                   uint8_t*& dst) {
        if (!has_nonce_) {
            RAND_bytes(nonce_, m::NONCE_LEN);
            m::apply_user_hint(nonce_, username);
            has_nonce_ = true;
            std::memcpy(dst, nonce_, m::NONCE_LEN);
            dst += m::NONCE_LEN;
        } else {
            m::increment_nonce(nonce_);
        }
        if (!aead_.seal_to(nonce_, plain, len, dst)) return false;
        dst += len + m::TAG_LEN;
        return true;
    }

    bool open_next_to(const uint8_t* sealed, size_t len, uint8_t* plain_out) {
        if (!has_nonce_) return false;
        m::increment_nonce(nonce_);
        return aead_.open_to(nonce_, sealed, len, plain_out);
    }

private:
    std::vector<uint8_t> key_;
    m::Aead aead_;
    uint8_t nonce_[m::NONCE_LEN]{};
    bool has_nonce_{false};
};

// Inner SOCKS5 address encoding & decoding (preserves domains as ATYP 0x03).
std::optional<std::vector<uint8_t>> build_socks_address(const std::string& host,
                                                        uint16_t port) {
    std::vector<uint8_t> out;
    std::string clean = strip_brackets(host);
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        out.push_back(0x01);
        const auto* p = reinterpret_cast<const uint8_t*>(&v4);
        out.insert(out.end(), p, p + 4);
    } else if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        out.push_back(0x04);
        const auto* p = reinterpret_cast<const uint8_t*>(&v6);
        out.insert(out.end(), p, p + 16);
    } else {
        if (clean.empty() || clean.size() > 255) return std::nullopt;
        out.push_back(0x03);
        out.push_back(static_cast<uint8_t>(clean.size()));
        out.insert(out.end(), clean.begin(), clean.end());
    }
    out.push_back(static_cast<uint8_t>(port >> 8));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    return out;
}

std::optional<std::vector<uint8_t>> build_inner_socks_request(uint8_t cmd,
                                                              const std::string& host,
                                                              uint16_t port) {
    if (cmd == 0x01 && (host.empty() || port == 0)) return std::nullopt;
    auto addr = build_socks_address(host, port);
    if (!addr.has_value()) return std::nullopt;
    std::vector<uint8_t> req = {0x05, cmd, 0x00};
    req.insert(req.end(), addr->begin(), addr->end());
    return req;
}

std::vector<uint8_t> build_inner_socks_reply(uint8_t rep = 0x00) {
    return {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
}

// Returns <0 on malformed header, 0 if more bytes needed, or total header length.
int socks_header_length(const ByteRing& buf) noexcept {
    if (buf.size() < 4) return 0;
    switch (buf.peek_at(3)) {
        case 0x01:
            return (buf.size() < 10) ? 0 : 10;
        case 0x04:
            return (buf.size() < 22) ? 0 : 22;
        case 0x03: {
            if (buf.size() < 5) return 0;
            size_t need = 7 + static_cast<size_t>(buf.peek_at(4));
            return (buf.size() < need) ? 0 : static_cast<int>(need);
        }
        default:
            return -1;
    }
}

bool parse_socks_address_at(const uint8_t* data, size_t len, size_t at, std::string& host,
                            uint16_t& port, size_t& next_at) {
    if (at >= len) return false;
    switch (data[at]) {
        case 0x01: {
            if (len < at + 1 + 4 + 2) return false;
            char text[INET_ADDRSTRLEN]{};
            if (!::inet_ntop(AF_INET, data + at + 1, text, sizeof(text))) return false;
            host = text;
            at += 5;
            break;
        }
        case 0x03: {
            if (len < at + 2) return false;
            size_t n = data[at + 1];
            if (n == 0 || len < at + 2 + n + 2) return false;
            host.assign(reinterpret_cast<const char*>(data + at + 2), n);
            at += 2 + n;
            break;
        }
        case 0x04: {
            if (len < at + 1 + 16 + 2) return false;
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

// Wraps one UDP datagram in official mieru PacketOverStreamTunnel framing:
//   0x00 | BE16(socks_pkt_len) | [0x00, 0x00, 0x00, ATYP, ADDR, PORT, payload] | 0xff
std::optional<std::vector<uint8_t>> wrap_mieru_udp_frame(const std::string& host,
                                                         uint16_t port,
                                                         const uint8_t* payload,
                                                         size_t payload_len) {
    if (host.empty() || port == 0) return std::nullopt;
    auto addr = build_socks_address(host, port);
    if (!addr.has_value()) return std::nullopt;
    size_t socks_len = 3 + addr->size() + payload_len;
    if (socks_len > UINT16_MAX) return std::nullopt;

    std::vector<uint8_t> frame;
    frame.reserve(4 + socks_len);
    frame.push_back(0x00);
    frame.push_back(static_cast<uint8_t>(socks_len >> 8));
    frame.push_back(static_cast<uint8_t>(socks_len & 0xFF));
    frame.push_back(0x00);
    frame.push_back(0x00);
    frame.push_back(0x00);
    frame.insert(frame.end(), addr->begin(), addr->end());
    if (payload_len > 0) {
        frame.insert(frame.end(), payload, payload + payload_len);
    }
    frame.push_back(0xFF);
    return frame;
}

struct ParsedUdpDatagram {
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> payload;
};

std::optional<ParsedUdpDatagram> parse_socks_udp_packet(const uint8_t* pkt, size_t len) {
    if (len < 6 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0) return std::nullopt;
    ParsedUdpDatagram out;
    size_t body_off = 0;
    if (!parse_socks_address_at(pkt, len, 3, out.host, out.port, body_off)) {
        return std::nullopt;
    }
    if (out.port == 0) return std::nullopt;
    out.payload.assign(pkt + body_off, pkt + len);
    return out;
}

enum class Role { Client, Server };

class MieruLink;

// One multiplexed mieru session over either a TCP or UDP MieruLink.
class MieruSession : public std::enable_shared_from_this<MieruSession> {
public:
    MieruSession(std::weak_ptr<MieruLink> link, Role role, bool is_tcp, uint16_t mtu,
                 uint32_t session_id, PeerKey peer, std::string username,
                 std::string user_email, std::weak_ptr<void> user_gen,
                 std::vector<uint8_t> key,
                 std::chrono::milliseconds udp_session_idle = kUdpSessionIdleTimeout)
        : link_(std::move(link)),
          role_(role),
          is_tcp_(is_tcp),
          mtu_(mtu),
          session_id_(session_id),
          peer_(peer),
          username_(std::move(username)),
          user_email_(std::move(user_email)),
          user_gen_(std::move(user_gen)),
          key_(std::move(key)),
          aead_(key_),
          bbr_(max_fragment_payload(is_tcp, mtu)),
          udp_session_idle_(udp_session_idle) {}

    uint32_t id() const { return session_id_; }
    const PeerKey& peer() const { return peer_; }
    const std::string& username() const { return username_; }
    const std::string& user_email() const { return user_email_; }
    const std::vector<uint8_t>& key() const { return key_; }
    const m::Aead& aead() const { return aead_; }
    bool is_user_current() const {
        return role_ == Role::Client || !user_gen_.expired();
    }
    bool is_closed() const { return closed_.load(std::memory_order_acquire); }

    bool send_open(uint8_t proto, const std::vector<uint8_t>& payload);
    bool send_ack();
    bool write_app(const uint8_t* data, size_t len);
    void close_write_local();
    void close_session(bool send_request, bool discard_unread = true);
    void finalize_close_session(bool discard_unread = true);
    void mark_link_dead();

    void on_segment(const UnifiedMeta& meta, const uint8_t* payload, size_t payload_len);
    void tick_udp();

    bool wait_open_response(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        bool ok = cv_.wait_for(lock, timeout, [&] {
            return open_resp_received_ || remote_eof_ || aborted_;
        });
        return ok && open_resp_received_ && open_status_ == 0 && !aborted_;
    }

    // Reads up to `cap` application bytes. Returns 0 on clean EOF; throws on abort.
    size_t read_app(uint8_t* buf, size_t cap,
                    std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt) {
        bool send_win_update = false;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (idle_timeout.has_value()) {
                bool ready = cv_.wait_for(lock, *idle_timeout, [&] {
                    return !pipe_.empty() || remote_eof_ || aborted_;
                });
                if (!ready) return 0;
            } else {
                cv_.wait(lock, [&] { return !pipe_.empty() || remote_eof_ || aborted_; });
            }
            if (!pipe_.empty()) {
                copied = pipe_.pop_front(buf, cap);
                if (is_tcp_) {
                    pipe_space_cv_.notify_all();
                } else if (zero_window_advertised_ &&
                           pipe_.size() + held_bytes_ < kMaxPipeBytes / 2) {
                    zero_window_advertised_ = false;
                    send_win_update = true;
                }
            } else {
                if (aborted_) throw OpenError(OpenError::Kind::Transport);
                return 0;
            }
        }
        if (send_win_update) send_ack();
        return copied;
    }

    // Timed read used by protocol sniffing (timeout_ms > 0).
    // Returns >0 bytes read, 0 on EOF, -1 on timeout.
    int64_t read_app_sniff(uint8_t* buf, size_t cap, int timeout_ms) {
        if (cap == 0) return 0;
        bool send_win_update = false;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            auto ready = [&] { return !pipe_.empty() || remote_eof_ || aborted_; };
            if (!ready()) {
                if (timeout_ms <= 0) return -1;
                if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                    return -1;
                }
            }
            if (!pipe_.empty()) {
                copied = pipe_.pop_front(buf, cap);
                if (is_tcp_) {
                    pipe_space_cv_.notify_all();
                } else if (zero_window_advertised_ &&
                           pipe_.size() + held_bytes_ < kMaxPipeBytes / 2) {
                    zero_window_advertised_ = false;
                    send_win_update = true;
                }
            } else {
                if (aborted_) throw OpenError(OpenError::Kind::Transport);
                return 0;
            }
        }
        if (send_win_update) send_ack();
        return static_cast<int64_t>(copied);
    }

    // Reads an inner SOCKS5 request (VER CMD RSV ATYP ADDR PORT).
    std::optional<std::pair<uint8_t, Destination>> read_inner_socks_request(
        std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            int hlen = socks_header_length(pipe_);
            if (hlen < 0) return std::nullopt;
            if (hlen > 0) {
                uint8_t hdr[264];
                pipe_.pop_front(hdr, static_cast<size_t>(hlen));
                if (is_tcp_) pipe_space_cv_.notify_all();
                if (hdr[0] != 0x05 || (hdr[1] != 0x01 && hdr[1] != 0x03) || hdr[2] != 0x00) {
                    return std::nullopt;
                }
                std::string host;
                uint16_t port = 0;
                size_t next_off = 0;
                if (!parse_socks_address_at(hdr, static_cast<size_t>(hlen), 3, host, port,
                                            next_off)) {
                    return std::nullopt;
                }
                if (hdr[1] == 0x01 && (host.empty() || port == 0)) return std::nullopt;
                Transport tr = (hdr[1] == 0x03) ? Transport::Udp : Transport::Tcp;
                return std::make_pair(hdr[1], Destination{std::move(host), port, tr});
            }
            if (remote_eof_ || aborted_) return std::nullopt;
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return std::nullopt;
            cv_.wait_until(lock, deadline);
        }
    }

    // Reads and validates an inner SOCKS5 reply (VER==5, REP==0, RSV==0).
    bool read_inner_socks_reply(std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            int hlen = socks_header_length(pipe_);
            if (hlen < 0) return false;
            if (hlen > 0) {
                uint8_t hdr[264];
                pipe_.pop_front(hdr, static_cast<size_t>(hlen));
                if (is_tcp_) pipe_space_cv_.notify_all();
                return hdr[0] == 0x05 && hdr[1] == 0x00 && hdr[2] == 0x00;
            }
            if (remote_eof_ || aborted_) return false;
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            cv_.wait_until(lock, deadline);
        }
    }

    // Reads one PacketOverStreamTunnel UDP frame: 0x00 | BE16(len) | socks_pkt | 0xff.
    // `idle_timeout` is measured against bidirectional `last_activity_` (updated on
    // both received segments and transmitted reply segments).
    std::optional<ParsedUdpDatagram> read_udp_frame(
        std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt) {
        bool send_win_update = false;
        std::optional<ParsedUdpDatagram> result;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            for (;;) {
                if (!pipe_.empty()) {
                    if (pipe_.peek_at(0) != 0x00) {
                        aborted_ = true;
                        return std::nullopt;
                    }
                    if (pipe_.size() >= 3) {
                        size_t pkt_len =
                            (static_cast<size_t>(pipe_.peek_at(1)) << 8) | pipe_.peek_at(2);
                        size_t total = 4 + pkt_len;
                        if (pipe_.size() >= total) {
                            if (pipe_.peek_at(total - 1) != 0xFF) {
                                aborted_ = true;
                                return std::nullopt;
                            }
                            std::vector<uint8_t> pkt(pkt_len);
                            pipe_.consume(3);
                            if (pkt_len > 0) {
                                pipe_.pop_front(pkt.data(), pkt_len);
                            }
                            pipe_.consume(1);  // 0xFF
                            if (is_tcp_) {
                                pipe_space_cv_.notify_all();
                            } else if (zero_window_advertised_ &&
                                       pipe_.size() + held_bytes_ < kMaxPipeBytes / 2) {
                                zero_window_advertised_ = false;
                                send_win_update = true;
                            }
                            result = parse_socks_udp_packet(pkt.data(), pkt.size());
                            break;
                        }
                    }
                }
                if (remote_eof_ || aborted_) return std::nullopt;
                if (idle_timeout.has_value()) {
                    auto deadline = last_activity_ + *idle_timeout;
                    auto now = std::chrono::steady_clock::now();
                    if (now >= deadline) return std::nullopt;
                    cv_.wait_until(lock, deadline);
                } else {
                    cv_.wait(lock);
                }
            }
        }
        if (send_win_update) send_ack();
        return result;
    }

private:
    struct Flight {
        uint8_t protocol{};
        uint8_t fragment{};
        std::vector<uint8_t> payload;
        size_t wire_bytes{0};
        std::chrono::steady_clock::time_point sent_at{};
        std::chrono::milliseconds rto{200};
        uint8_t tx_count{1};
        uint8_t ack_count{0};
        m::UdpBbr::SendStamp bbr_stamp{};
    };

    struct RetxItem {
        uint32_t seq{};
        uint8_t proto{};
        uint8_t frag{};
        std::vector<uint8_t> payload;
    };

    bool emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                      const uint8_t* payload, size_t payload_len, bool track_flight);

    uint16_t current_window_locked() const {
        size_t used = pipe_.size() + held_bytes_;
        size_t room = (kMaxPipeBytes > used) ? (kMaxPipeBytes - used) : 0;
        size_t frag = max_fragment_payload(is_tcp_, mtu_);
        size_t w = room / std::max<size_t>(1, frag);
        return static_cast<uint16_t>(std::min<size_t>(w, kDefaultWindow));
    }

    void update_rtt_locked(int64_t sample_us) noexcept {
        sample_us = std::clamp<int64_t>(sample_us, 1'000, 10'000'000);
        if (!has_rtt_) {
            srtt_us_ = sample_us;
            rttvar_us_ = sample_us / 2;
            has_rtt_ = true;
        } else {
            int64_t diff = (srtt_us_ >= sample_us) ? (srtt_us_ - sample_us)
                                                   : (sample_us - srtt_us_);
            rttvar_us_ = (3 * rttvar_us_ + diff) / 4;
            srtt_us_ = (7 * srtt_us_ + sample_us) / 8;
        }
    }

    std::chrono::milliseconds base_rto_locked() const noexcept {
        if (!has_rtt_) return std::chrono::milliseconds(200);
        int64_t rto_ms = (srtt_us_ + 4 * rttvar_us_) / 1000 + 20;
        return std::chrono::milliseconds(std::clamp<int64_t>(rto_ms, 100, 2000));
    }

    std::chrono::milliseconds remote_close_grace_period_locked() const noexcept {
        if (!has_rtt_) return kDefaultRemoteCloseGrace;
        auto grace = base_rto_locked() * 2;
        return std::clamp(grace, kMinRemoteCloseGrace, kMaxRemoteCloseGrace);
    }

    uint32_t remote_close_target_seq_locked(uint32_t candidate_seq) const noexcept {
        uint32_t target = candidate_seq;
        if (pending_remote_close_seq_.has_value()) {
            target = seq_max(target, *pending_remote_close_seq_);
        }
        if (!held_.empty()) {
            uint32_t max_held = held_.begin()->first;
            for (const auto& [hseq, _] : held_) {
                max_held = seq_max(max_held, hseq);
            }
            target = seq_max(target, max_held + 1);
        }
        return target;
    }

    void acknowledge_locked(uint32_t unack, std::vector<RetxItem>& early_due,
                            std::optional<uint32_t>& ready_close_seq) {
        if (!is_tcp_ && role_ == Role::Client && !open_resp_received_) {
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        bool acked_any = false;
        size_t acked_wire_bytes = 0;
        int64_t best_rtt_us = 0;
        m::UdpBbr::SendStamp latest_stamp{};
        bool have_stamp = false;
        for (auto it = flights_.begin(); it != flights_.end();) {
            uint32_t seq = it->first;
            if (seq_lt(seq, unack) && it->second.protocol != m::CloseSessionRequest) {
                if (it->second.tx_count == 1) {
                    int64_t elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                             now - it->second.sent_at)
                                             .count();
                    update_rtt_locked(elapsed_us);
                    if (best_rtt_us == 0 || elapsed_us < best_rtt_us) {
                        best_rtt_us = std::max<int64_t>(elapsed_us, 1);
                    }
                }
                if (inflight_bytes_ >= it->second.wire_bytes) {
                    inflight_bytes_ -= it->second.wire_bytes;
                } else {
                    inflight_bytes_ = 0;
                }
                acked_wire_bytes += it->second.wire_bytes;
                latest_stamp = it->second.bbr_stamp;
                have_stamp = true;
                acked_any = true;
                it = flights_.erase(it);
            } else {
                ++it;
            }
        }
        if (acked_any) {
            if (!is_tcp_ && have_stamp && acked_wire_bytes > 0) {
                bbr_.on_ack(now, acked_wire_bytes, latest_stamp, best_rtt_us, inflight_bytes_);
            }
            last_close_progress_ = now;
            send_cv_.notify_all();
        }

        // Early retransmission on repeated duplicate ACKs (enfein/mieru 44524e35).
        if (auto it = flights_.find(unack);
            it != flights_.end() && it->second.protocol != m::CloseSessionRequest) {
            it->second.ack_count += 1;
            if (it->second.ack_count >= kEarlyRetransmission &&
                it->second.tx_count <= kEarlyRetransmissionLimit) {
                it->second.ack_count = 0;
                it->second.tx_count += 1;
                it->second.sent_at = now;
                it->second.rto = packet_tx_timeout(base_rto_locked(), it->second.tx_count);
                bbr_.on_loss();
                early_due.push_back(RetxItem{it->first, it->second.protocol, it->second.fragment,
                                             it->second.payload});
            }
        }

        // Once all prior data flights are acknowledged during UDP graceful close,
        // transmit CloseSessionRequest now (enfein/mieru#332 / bc0d46c5).
        if (!is_tcp_ && closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
            flights_.empty() && pending_tx_ == 0) {
            close_req_sent_ = true;
            ready_close_seq = *pending_close_req_seq_;
        }
    }

    void push_ordered_locked(uint32_t seq, const uint8_t* data, size_t len,
                             bool& trigger_ack) {
        uint32_t offset = seq - next_recv_;
        if (offset == 0) {
            if (len > 0) {
                pipe_.push_back(data, len);
            }
            next_recv_ = next_recv_ + 1;
            for (;;) {
                auto it = held_.find(next_recv_);
                if (it == held_.end()) break;
                held_bytes_ -= it->second.size();
                if (!it->second.empty()) {
                    pipe_.push_back(it->second.data(), it->second.size());
                }
                held_.erase(it);
                next_recv_ = next_recv_ + 1;
            }
            cv_.notify_one();
        } else if (offset < kDefaultWindow) {
            if (held_.find(seq) == held_.end() &&
                held_bytes_ + len <= kMaxPipeBytes) {
                held_.emplace(seq, std::vector<uint8_t>(data, data + len));
                held_bytes_ += len;
            }
            if (!is_tcp_) trigger_ack = true;
        } else if (!is_tcp_) {
            // Duplicate old segment: re-ACK so peer advances.
            trigger_ack = true;
        }
    }

    std::weak_ptr<MieruLink> link_;
    Role role_;
    bool is_tcp_;
    uint16_t mtu_;
    uint32_t session_id_;
    PeerKey peer_;
    std::string username_;
    std::string user_email_;
    std::weak_ptr<void> user_gen_;
    std::vector<uint8_t> key_;
    m::Aead aead_;

    std::mutex write_serialize_mutex_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable send_cv_;
    std::condition_variable pipe_space_cv_;
    ByteRing pipe_;
    uint32_t next_recv_{0};
    std::map<uint32_t, std::vector<uint8_t>> held_;
    size_t held_bytes_{0};

    uint32_t next_send_{0};
    std::map<uint32_t, Flight> flights_;
    size_t inflight_bytes_{0};
    size_t pending_tx_{0};
    m::UdpBbr bbr_;
    bool has_rtt_{false};
    int64_t srtt_us_{0};
    int64_t rttvar_us_{0};
    uint16_t peer_window_{kDefaultWindow};
    uint32_t tx_waiters_{0};
    bool zero_window_advertised_{false};
    std::chrono::steady_clock::time_point last_zw_probe_{};
    std::chrono::steady_clock::time_point last_activity_{std::chrono::steady_clock::now()};
    std::chrono::milliseconds udp_session_idle_{kUdpSessionIdleTimeout};

    bool open_resp_received_{false};
    uint8_t open_status_{0};
    bool remote_eof_{false};
    bool write_closed_{false};
    bool aborted_{false};
    bool close_sent_{false};
    bool close_req_sent_{false};
    std::optional<uint32_t> pending_close_req_seq_;
    bool closing_{false};
    std::chrono::steady_clock::time_point last_close_progress_{std::chrono::steady_clock::now()};
    std::optional<uint32_t> pending_remote_close_seq_;
    std::chrono::steady_clock::time_point remote_close_deadline_{};
    std::atomic<bool> closed_{false};
};

struct StoredUser {
    std::string email;
    std::string username;
    std::vector<uint8_t> hashed_password;
    std::shared_ptr<UserWindowKeyCache> key_cache;
    std::shared_ptr<void> generation;
};

using UserSnapshot = std::vector<StoredUser>;
using SessionHandlerFn =
    std::function<void(std::shared_ptr<MieruLink>, std::shared_ptr<MieruSession>)>;

// Underlying TCP or UDP mieru carrier multiplexing sessions.
class MieruLink : public std::enable_shared_from_this<MieruLink> {
public:
    MieruLink(Role role, bool is_tcp, int fd, uint16_t mtu, PeerKey default_peer,
              std::shared_ptr<NonceReplayFilter> replay,
              std::function<std::shared_ptr<const UserSnapshot>()> get_users,
              SessionHandlerFn on_new_session, MieruIdleConfig idle_cfg = {})
        : role_(role),
          is_tcp_(is_tcp),
          fd_(fd),
          mtu_(mtu),
          default_peer_(default_peer),
          replay_(std::move(replay)),
          get_users_(std::move(get_users)),
          on_new_session_(std::move(on_new_session)),
          idle_cfg_(idle_cfg),
          last_wire_activity_ns_(steady_now_ns()) {}

    ~MieruLink() {
        close_link();
        if (reader_thread_.joinable()) {
            if (reader_thread_.is_current_thread()) {
                reader_thread_.detach();
            } else {
                reader_thread_.join();
            }
        }
        if (timer_thread_.joinable()) {
            if (timer_thread_.is_current_thread()) {
                timer_thread_.detach();
            } else {
                timer_thread_.join();
            }
        }
    }

    void init_client(const std::string& username,
                     std::shared_ptr<const WindowKeyEntry> key_entry) {
        std::lock_guard<std::mutex> lock(send_mutex_);
        bound_username_ = username;
        client_key_entry_ = std::move(key_entry);
        client_key_ = client_key_entry_->key;
        if (is_tcp_) {
            tcp_send_ = std::make_unique<TcpDirection>(client_key_);
        }
    }

    const std::vector<uint8_t>& client_key() const { return client_key_; }

    void start() {
        auto self = shared_from_this();
        if (is_tcp_) {
            reader_thread_ = CompactThread([self]() { self->tcp_reader_loop(); });
        } else {
            reader_thread_ = CompactThread([self]() { self->udp_reader_loop(); });
            timer_thread_ = CompactThread([self]() { self->udp_timer_loop(); });
        }
    }

    bool is_alive() const { return alive_.load(std::memory_order_acquire); }
    bool is_tcp() const { return is_tcp_; }
    uint16_t mtu() const { return mtu_; }
    Role role() const { return role_; }
    const PeerKey& default_peer() const { return default_peer_; }

    bool has_open_sessions() {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            auto s = it->second.lock();
            if (!s || s->is_closed()) {
                it = sessions_.erase(it);
            } else {
                return true;
            }
        }
        return !closing_sessions_.empty();
    }

    size_t active_session_count() {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        size_t count = 0;
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            auto s = it->second.lock();
            if (!s || s->is_closed()) {
                it = sessions_.erase(it);
            } else {
                ++count;
                ++it;
            }
        }
        return count;
    }

    std::shared_ptr<MieruSession> create_client_session() {
        if (!is_alive()) return nullptr;
        uint32_t sid = 0;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            for (int tries = 0; tries < 64; ++tries) {
                uint32_t cand = 0;
                RAND_bytes(reinterpret_cast<uint8_t*>(&cand), sizeof(cand));
                if (cand == 0) cand = 1;
                auto key = std::make_pair(default_peer_, cand);
                if (sessions_.find(key) == sessions_.end()) {
                    sid = cand;
                    break;
                }
            }
            if (sid == 0) return nullptr;
            auto sess = std::make_shared<MieruSession>(
                weak_from_this(), Role::Client, is_tcp_, mtu_, sid, default_peer_,
                bound_username_, "", std::weak_ptr<void>{}, client_key_,
                idle_cfg_.udp_session_idle);
            sessions_[{default_peer_, sid}] = sess;
            return sess;
        }
    }

    enum class SendStatus { Ok, Transient, Fatal };

    void mark_session_closing(const PeerKey& peer, uint32_t sid,
                              std::shared_ptr<MieruSession> sess) {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (!is_alive()) return;
        sessions_[{peer, sid}] = sess;
        closing_sessions_[{peer, sid}] = std::move(sess);
    }

    void prune_retired_locked(std::chrono::steady_clock::time_point now) {
        for (auto it = retired_.begin(); it != retired_.end();) {
            if (now - it->second > std::chrono::seconds(60)) {
                it = retired_.erase(it);
            } else {
                ++it;
            }
        }
        while (retired_.size() > kMaxRetiredSessions) {
            auto oldest = retired_.begin();
            for (auto it = std::next(oldest); it != retired_.end(); ++it) {
                if (it->second < oldest->second) oldest = it;
            }
            retired_.erase(oldest);
        }
    }

    void remove_session(const PeerKey& peer, uint32_t sid) {
        std::shared_ptr<MieruSession> dropped;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            sessions_.erase({peer, sid});
            auto cit = closing_sessions_.find({peer, sid});
            if (cit != closing_sessions_.end()) {
                dropped = std::move(cit->second);
                closing_sessions_.erase(cit);
            }
            auto now = std::chrono::steady_clock::now();
            prune_retired_locked(now);
            retired_[{peer, sid}] = now;
        }
        (void)dropped;
    }

    SendStatus send_wire_segment(const MieruSession& sess,
                                 const uint8_t meta32[m::METADATA_LEN],
                                 const SegmentPadding& pad, const uint8_t* payload,
                                 size_t payload_len) {
        if (!is_alive()) return SendStatus::Fatal;
        if (is_tcp_) {
            std::lock_guard<std::mutex> lock(send_mutex_);
            if (!is_alive() || !tcp_send_) return SendStatus::Fatal;
            const size_t total =
                (tcp_send_->is_first() ? m::NONCE_LEN : 0) +
                (m::METADATA_LEN + m::TAG_LEN) + pad.prefix_len +
                (payload_len > 0 ? (payload_len + m::TAG_LEN) : 0) + pad.suffix_len;
            if (tcp_tx_buf_.size() < total) {
                tcp_tx_buf_.resize(total);
            }
            uint8_t* p = tcp_tx_buf_.data();
            if (!tcp_send_->seal_into(sess.username(), meta32, m::METADATA_LEN, p)) {
                return SendStatus::Fatal;
            }
            if (pad.prefix_len > 0) {
                std::memcpy(p, pad.prefix, pad.prefix_len);
                p += pad.prefix_len;
            }
            if (payload_len > 0) {
                if (!tcp_send_->seal_into(sess.username(), payload, payload_len, p)) {
                    return SendStatus::Fatal;
                }
            }
            if (pad.suffix_len > 0) {
                std::memcpy(p, pad.suffix, pad.suffix_len);
                p += pad.suffix_len;
            }
            int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0 || !write_all_fd(fd, tcp_tx_buf_.data(), total)) {
                close_link_locked_fd();
                return SendStatus::Fatal;
            }
            last_wire_activity_ns_.store(steady_now_ns(), std::memory_order_relaxed);
            if (tcp_tx_buf_.capacity() > 65536) {
                tcp_tx_buf_.clear();
                tcp_tx_buf_.shrink_to_fit();
            }
            return SendStatus::Ok;
        } else {
            uint8_t nonce[m::NONCE_LEN];
            RAND_bytes(nonce, sizeof(nonce));
            m::apply_user_hint(nonce, sess.username());
            const size_t total =
                m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + pad.prefix_len +
                (payload_len > 0 ? (payload_len + m::TAG_LEN) : 0) + pad.suffix_len;
            thread_local std::vector<uint8_t> udp_tx_buf;
            if (udp_tx_buf.size() < total) {
                udp_tx_buf.resize(std::max<size_t>(total, 2048));
            }
            uint8_t* p = udp_tx_buf.data();
            std::memcpy(p, nonce, m::NONCE_LEN);
            p += m::NONCE_LEN;
            if (!sess.aead().seal_to(nonce, meta32, m::METADATA_LEN, p)) {
                return SendStatus::Fatal;
            }
            p += m::METADATA_LEN + m::TAG_LEN;
            if (pad.prefix_len > 0) {
                std::memcpy(p, pad.prefix, pad.prefix_len);
                p += pad.prefix_len;
            }
            if (payload_len > 0) {
                if (!sess.aead().seal_to(nonce, payload, payload_len, p)) {
                    return SendStatus::Fatal;
                }
                p += payload_len + m::TAG_LEN;
            }
            if (pad.suffix_len > 0) {
                std::memcpy(p, pad.suffix, pad.suffix_len);
                p += pad.suffix_len;
            }

            int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0) return SendStatus::Fatal;
            ssize_t n = 0;
            if (role_ == Role::Client) {
                do {
                    n = ::send(fd, udp_tx_buf.data(), total, send_flags());
                } while (n < 0 && errno == EINTR);
            } else {
                sockaddr_storage ss{};
                socklen_t ss_len = 0;
                sess.peer().to_sockaddr(ss, ss_len);
                do {
                    n = ::sendto(fd, udp_tx_buf.data(), total, send_flags(),
                                 reinterpret_cast<const sockaddr*>(&ss), ss_len);
                } while (n < 0 && errno == EINTR);
            }
            if (n == static_cast<ssize_t>(total)) return SendStatus::Ok;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) {
                return SendStatus::Transient;
            }
            return SendStatus::Fatal;
        }
    }

    void close_link() {
        if (!alive_.exchange(false, std::memory_order_acq_rel)) return;
        close_link_locked_fd();
        std::vector<std::shared_ptr<MieruSession>> live;
        std::map<std::pair<PeerKey, uint32_t>, std::shared_ptr<MieruSession>> closing_copy;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            for (auto& [k, w] : sessions_) {
                if (auto s = w.lock()) live.push_back(std::move(s));
            }
            sessions_.clear();
            closing_copy.swap(closing_sessions_);
        }
        for (auto& s : live) {
            s->mark_link_dead();
        }
        for (auto& [_, s] : closing_copy) {
            if (s) s->mark_link_dead();
        }
    }

private:
    void close_link_locked_fd() {
        int fd = fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd >= 0) {
            ::shutdown(fd, SHUT_RDWR);
            ::close(fd);
        }
    }

    struct BufferedTcpInput {
        int fd{-1};
        std::vector<uint8_t> buf{std::vector<uint8_t>(4 * 1024)};
        size_t head{0};
        size_t tail{0};

        template <typename WaitFn>
        bool fill(size_t need, WaitFn&& wait_readable, std::atomic<int64_t>& last_wire_ns) {
            if (tail - head >= need) return true;
            if (head == tail) {
                head = 0;
                tail = 0;
                if (need <= 4 * 1024 && buf.capacity() > 16 * 1024) {
                    std::vector<uint8_t>(4 * 1024).swap(buf);
                }
            } else if (buf.size() - head < need) {
                std::memmove(buf.data(), buf.data() + head, tail - head);
                tail -= head;
                head = 0;
            }
            if (need > buf.size()) {
                size_t new_cap = std::max<size_t>(buf.size(), 4 * 1024);
                while (new_cap < need) new_cap = std::min<size_t>(new_cap * 2, 128 * 1024);
                if (new_cap < need) new_cap = need;
                buf.resize(new_cap);
            }
            while (tail - head < need) {
                if (!wait_readable(fd)) return false;
                ssize_t n = ::recv(fd, buf.data() + tail, buf.size() - tail, 0);
                if (n > 0) {
                    tail += static_cast<size_t>(n);
                    last_wire_ns.store(steady_now_ns(), std::memory_order_relaxed);
                    if (tail == buf.size() && buf.size() < 32 * 1024) {
                        buf.resize(std::min<size_t>(buf.size() * 2, 32 * 1024));
                    }
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                return false;
            }
            return true;
        }

        const uint8_t* take(size_t n) {
            const uint8_t* p = buf.data() + head;
            head += n;
            return p;
        }
    };

    struct DiscoveredAccount {
        std::string email;
        std::string username;
        std::shared_ptr<void> generation;
        std::shared_ptr<const WindowKeyEntry> key_entry;
        UnifiedMeta meta;
    };

    std::optional<DiscoveredAccount> discover_first(const uint8_t nonce[m::NONCE_LEN],
                                                    const uint8_t sealed_meta[48]) {
        uint8_t plain[m::METADATA_LEN];
        if (role_ == Role::Client) {
            if (!client_key_entry_ ||
                !client_key_entry_->aead.open_to(nonce, sealed_meta, 48, plain)) {
                return std::nullopt;
            }
            auto meta = parse_unified_meta(plain, m::METADATA_LEN);
            if (!meta.has_value()) return std::nullopt;
            return DiscoveredAccount{"", bound_username_, nullptr, client_key_entry_,
                                     *meta};
        }

        auto users = get_users_ ? get_users_() : nullptr;
        if (!users || users->empty()) return std::nullopt;

        constexpr uint64_t kInterval = 120;
        const uint64_t rounded = m::rounded_time_window(unix_now());
        // Check current 2-minute window first (hits on first try for synced clocks),
        // then adjacent +/- 2-minute windows.
        const uint64_t windows[3] = {rounded, rounded - kInterval, rounded + kInterval};

        for (const auto& user : *users) {
            if (!user.key_cache || !m::check_user_hint(nonce, user.username)) continue;
            for (uint64_t w : windows) {
                auto entry = user.key_cache->get_or_derive(w);
                if (entry->aead.open_to(nonce, sealed_meta, 48, plain)) {
                    auto meta = parse_unified_meta(plain, m::METADATA_LEN);
                    if (!meta.has_value()) return std::nullopt;
                    return DiscoveredAccount{user.email, user.username, user.generation,
                                             std::move(entry), *meta};
                }
            }
        }
        return std::nullopt;
    }

    bool valid_incoming_proto(uint8_t proto) const {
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

    void dispatch_segment(const PeerKey& peer, const UnifiedMeta& meta,
                          const uint8_t* payload, size_t payload_len,
                          const std::string& username, const std::string& email,
                          const std::weak_ptr<void>& gen,
                          const std::vector<uint8_t>& key) {
        if (!valid_incoming_proto(meta.protocol)) return;

        std::shared_ptr<MieruSession> existing;
        bool is_retired = false;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            auto it = sessions_.find({peer, meta.session_id});
            if (it != sessions_.end()) existing = it->second.lock();
            if (!existing && retired_.find({peer, meta.session_id}) != retired_.end()) {
                is_retired = true;
            }
        }

        if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
            if (meta.session_id == 0 || is_retired) return;
            if (existing) {
                if (!is_tcp_) existing->send_ack();
                return;
            }
            if (gen.expired()) return;

            auto sess = std::make_shared<MieruSession>(
                weak_from_this(), Role::Server, is_tcp_, mtu_, meta.session_id, peer,
                username, email, gen, key, idle_cfg_.udp_session_idle);
            {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                if (!is_alive()) return;
                sessions_[{peer, meta.session_id}] = sess;
            }
            sess->on_segment(meta, payload, payload_len);
            if (!is_tcp_) sess->send_ack();
            if (!sess->send_open(m::OpenSessionResponse, {})) {
                sess->close_session(false);
                return;
            }
            if (on_new_session_) {
                on_new_session_(shared_from_this(), std::move(sess));
            }
            return;
        }

        if (existing) {
            if (existing->key() != key) return;
            existing->on_segment(meta, payload, payload_len);
        }
    }

    void tcp_reader_loop() {
        BufferedTcpInput in;
        in.fd = fd_.load(std::memory_order_acquire);
        if (in.fd < 0) return;

        std::unique_ptr<TcpDirection> recv_dir;
        std::string bound_email;
        std::weak_ptr<void> bound_gen;
        std::vector<uint8_t> payload_plain;

        const auto first_deadline =
            std::chrono::steady_clock::now() + idle_cfg_.tcp_handshake;
        last_wire_activity_ns_.store(steady_now_ns(), std::memory_order_relaxed);

        auto wait_readable = [&](int sock_fd) -> bool {
            for (;;) {
                if (!is_alive()) return false;
                int slice_ms = 200;
                if (!recv_dir) {
                    auto now = std::chrono::steady_clock::now();
                    if (now >= first_deadline) return false;
                    auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      first_deadline - now)
                                      .count();
                    slice_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, 200));
                } else {
                    const auto limit =
                        has_open_sessions() ? idle_cfg_.tcp_active_idle
                                            : idle_cfg_.tcp_empty_idle;
                    const int64_t limit_ns =
                        std::chrono::duration_cast<std::chrono::nanoseconds>(limit).count();
                    const int64_t idle_ns =
                        steady_now_ns() -
                        last_wire_activity_ns_.load(std::memory_order_relaxed);
                    if (idle_ns >= limit_ns) return false;
                    const int64_t rem_ms = std::max<int64_t>(1, (limit_ns - idle_ns) / 1'000'000);
                    slice_ms = static_cast<int>(std::min<int64_t>(rem_ms, 200));
                }
                struct pollfd pfd{sock_fd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, slice_ms);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if (pr == 0) continue;
                if ((pfd.revents & POLLNVAL) != 0) return false;
                return true;
            }
        };

        while (is_alive()) {
            bool first = (recv_dir == nullptr);
            size_t hdr_len = first ? (m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN)
                                   : (m::METADATA_LEN + m::TAG_LEN);
            if (!in.fill(hdr_len, wait_readable, last_wire_activity_ns_)) break;
            const uint8_t* hdr = in.take(hdr_len);

            UnifiedMeta meta{};
            if (first) {
                // Authenticate AEAD + timestamp FIRST before consulting/recording
                // in NonceReplayFilter so unauthenticated garbage cannot evict entries.
                auto disc = discover_first(hdr, hdr + m::NONCE_LEN);
                if (!disc.has_value()) break;
                if (replay_ && replay_->reject_and_record(0, hdr)) {
                    break;
                }
                recv_dir = std::make_unique<TcpDirection>(disc->key_entry->key, hdr);
                bound_email = disc->email;
                bound_gen = disc->generation;
                if (role_ == Role::Server) {
                    std::lock_guard<std::mutex> lock(send_mutex_);
                    bound_username_ = disc->username;
                    tcp_send_ = std::make_unique<TcpDirection>(disc->key_entry->key);
                }
                meta = disc->meta;
            } else {
                uint8_t plain_meta[m::METADATA_LEN];
                if (!recv_dir->open_next_to(hdr, hdr_len, plain_meta)) break;
                auto parsed = parse_unified_meta(plain_meta, m::METADATA_LEN);
                if (!parsed.has_value()) break;
                meta = *parsed;
            }

            if (meta.prefix_length > 0) {
                if (!in.fill(meta.prefix_length, wait_readable, last_wire_activity_ns_)) break;
                in.take(meta.prefix_length);
            }

            size_t plain_len = 0;
            if (meta.payload_length > 0) {
                size_t wire_len = static_cast<size_t>(meta.payload_length) + m::TAG_LEN;
                if (!in.fill(wire_len, wait_readable, last_wire_activity_ns_)) break;
                const uint8_t* wire_payload = in.take(wire_len);
                if (m::is_low_entropy_protocol(meta.protocol)) {
                    auto decoded = m::low_entropy_decode(
                        wire_payload, meta.payload_length, meta.extracted_length,
                        meta.low_mode, meta.low_mask, meta.rotation);
                    if (!decoded.has_value()) break;
                    decoded->insert(decoded->end(), wire_payload + meta.payload_length,
                                    wire_payload + wire_len);
                    plain_len = meta.extracted_length;
                    if (payload_plain.size() < plain_len) {
                        payload_plain.resize(plain_len);
                    }
                    if (!recv_dir->open_next_to(decoded->data(), decoded->size(),
                                                payload_plain.data())) {
                        break;
                    }
                } else {
                    plain_len = meta.payload_length;
                    if (payload_plain.size() < plain_len) {
                        payload_plain.resize(plain_len);
                    }
                    if (!recv_dir->open_next_to(wire_payload, wire_len,
                                                payload_plain.data())) {
                        break;
                    }
                }
            }

            if (meta.suffix_length > 0) {
                if (!in.fill(meta.suffix_length, wait_readable, last_wire_activity_ns_)) break;
                in.take(meta.suffix_length);
            }

            dispatch_segment(default_peer_, meta,
                             plain_len > 0 ? payload_plain.data() : nullptr, plain_len,
                             bound_username_, bound_email, bound_gen, recv_dir->key());
        }

        close_link();
    }

    void udp_reader_loop() {
        std::vector<uint8_t> pkt(65536);
        std::vector<uint8_t> payload_plain;
        payload_plain.reserve(4096);
        std::vector<std::shared_ptr<MieruSession>> peer_sessions;

        while (is_alive()) {
            int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0) break;
            struct pollfd pfd{fd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, 100);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;

            sockaddr_storage from{};
            socklen_t from_len = sizeof(from);
            ssize_t n = ::recvfrom(fd, pkt.data(), pkt.size(), 0,
                                   reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (role_ == Role::Client) break;
                continue;
            }
            if (n < static_cast<ssize_t>(m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN)) {
                continue;
            }

            PeerKey peer = (role_ == Role::Client)
                               ? default_peer_
                               : PeerKey::from_sockaddr(
                                     reinterpret_cast<const sockaddr*>(&from));
            if (role_ == Role::Client) {
                PeerKey actual = PeerKey::from_sockaddr(
                    reinterpret_cast<const sockaddr*>(&from));
                if (actual.port != default_peer_.port ||
                    actual.addr != default_peer_.addr) {
                    continue;
                }
            }

            const uint8_t* nonce = pkt.data();
            const uint8_t* sealed_meta = pkt.data() + m::NONCE_LEN;
            const uint8_t* rest = pkt.data() + 72;
            size_t rest_len = static_cast<size_t>(n) - 72;

            // 1. Check already-known sessions for this peer first.
            std::shared_ptr<MieruSession> matched_sess;
            UnifiedMeta meta{};
            {
                peer_sessions.clear();
                {
                    std::lock_guard<std::mutex> lock(sessions_mutex_);
                    auto it = sessions_.lower_bound({peer, 0});
                    while (it != sessions_.end() && it->first.first == peer) {
                        if (auto s = it->second.lock()) peer_sessions.push_back(std::move(s));
                        ++it;
                    }
                }
                for (size_t i = 0; i < peer_sessions.size(); ++i) {
                    const auto& s = peer_sessions[i];
                    bool dup_key = false;
                    for (size_t k = 0; k < i; ++k) {
                        if (peer_sessions[k]->key() == s->key()) {
                            dup_key = true;
                            break;
                        }
                    }
                    if (dup_key) continue;
                    uint8_t plain_meta[m::METADATA_LEN];
                    if (!s->aead().open_to(nonce, sealed_meta, 48, plain_meta)) continue;
                    auto parsed = parse_unified_meta(plain_meta, m::METADATA_LEN);
                    if (!parsed.has_value()) break;
                    meta = *parsed;
                    for (const auto& cand : peer_sessions) {
                        if (cand->id() == meta.session_id && cand->key() == s->key()) {
                            matched_sess = cand;
                            break;
                        }
                    }
                    break;
                }
            }

            std::shared_ptr<const WindowKeyEntry> disc_entry;
            const m::Aead* pkt_aead = nullptr;
            const std::vector<uint8_t>* ukey_ptr = nullptr;
            std::string uname;
            std::string uemail;
            std::weak_ptr<void> ugen;
            if (matched_sess) {
                uname = matched_sess->username();
                uemail = matched_sess->user_email();
                pkt_aead = &matched_sess->aead();
                ukey_ptr = &matched_sess->key();
            } else {
                auto disc = discover_first(nonce, sealed_meta);
                if (!disc.has_value()) continue;
                meta = disc->meta;
                if (role_ == Role::Server &&
                    (meta.protocol != m::OpenSessionRequest || meta.session_id == 0)) {
                    continue;
                }
                uname = std::move(disc->username);
                uemail = std::move(disc->email);
                ugen = disc->generation;
                disc_entry = std::move(disc->key_entry);
                pkt_aead = &disc_entry->aead;
                ukey_ptr = &disc_entry->key;
            }

            if (rest_len < meta.prefix_length) continue;
            const uint8_t* body = rest + meta.prefix_length;
            size_t body_len = rest_len - meta.prefix_length;

            size_t plain_len = 0;
            if (meta.payload_length == 0) {
                if (body_len != meta.suffix_length) continue;
            } else {
                size_t wire_len = static_cast<size_t>(meta.payload_length) + m::TAG_LEN;
                if (body_len != wire_len + meta.suffix_length) continue;
                if (m::is_low_entropy_protocol(meta.protocol)) {
                    auto decoded = m::low_entropy_decode(
                        body, meta.payload_length, meta.extracted_length, meta.low_mode,
                        meta.low_mask, meta.rotation);
                    if (!decoded.has_value()) continue;
                    decoded->insert(decoded->end(), body + meta.payload_length,
                                    body + wire_len);
                    plain_len = meta.extracted_length;
                    if (payload_plain.size() < plain_len) {
                        payload_plain.resize(plain_len);
                    }
                    if (!pkt_aead->open_to(nonce, decoded->data(), decoded->size(),
                                           payload_plain.data())) {
                        continue;
                    }
                } else {
                    plain_len = meta.payload_length;
                    if (payload_plain.size() < plain_len) {
                        payload_plain.resize(plain_len);
                    }
                    if (!pkt_aead->open_to(nonce, body, wire_len, payload_plain.data())) {
                        continue;
                    }
                }
            }

            // Post-AEAD replay check on newly discovered / session-open packets only:
            // unauthenticated floods never touch the filter, and established UDP
            // sessions rely on sequence ordering without birthday-paradox drops.
            if (!matched_sess && replay_ &&
                replay_->reject_and_record(0, nonce)) {
                continue;
            }

            dispatch_segment(peer, meta,
                             plain_len > 0 ? payload_plain.data() : nullptr, plain_len,
                             uname, uemail, ugen, *ukey_ptr);
        }
        close_link();
    }

    void udp_timer_loop() {
        while (is_alive()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            if (!is_alive()) break;
            std::vector<std::shared_ptr<MieruSession>> live;
            {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                prune_retired_locked(std::chrono::steady_clock::now());
                for (auto it = sessions_.begin(); it != sessions_.end();) {
                    if (auto s = it->second.lock()) {
                        live.push_back(std::move(s));
                        ++it;
                    } else {
                        it = sessions_.erase(it);
                    }
                }
            }
            for (auto& s : live) {
                s->tick_udp();
            }
        }
    }

    Role role_;
    bool is_tcp_;
    std::atomic<int> fd_;
    uint16_t mtu_;
    PeerKey default_peer_;
    std::shared_ptr<NonceReplayFilter> replay_;
    std::function<std::shared_ptr<const UserSnapshot>()> get_users_;
    SessionHandlerFn on_new_session_;
    MieruIdleConfig idle_cfg_{};
    std::atomic<int64_t> last_wire_activity_ns_{0};

    std::atomic<bool> alive_{true};
    std::mutex send_mutex_;
    std::string bound_username_;
    std::shared_ptr<const WindowKeyEntry> client_key_entry_;
    std::vector<uint8_t> client_key_;
    std::unique_ptr<TcpDirection> tcp_send_;
    std::vector<uint8_t> tcp_tx_buf_;

    std::mutex sessions_mutex_;
    std::map<std::pair<PeerKey, uint32_t>, std::weak_ptr<MieruSession>> sessions_;
    std::map<std::pair<PeerKey, uint32_t>, std::shared_ptr<MieruSession>> closing_sessions_;
    std::map<std::pair<PeerKey, uint32_t>, std::chrono::steady_clock::time_point> retired_;

    CompactThread reader_thread_;
    CompactThread timer_thread_;
};

bool MieruSession::emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                                const uint8_t* payload, size_t payload_len,
                                bool track_flight) {
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    SegmentPadding pad;
    choose_padding(is_tcp_, mtu_, payload_len, m::is_session_protocol(proto), pad);

    uint8_t meta32[m::METADATA_LEN];
    {
        std::lock_guard<std::mutex> lock(mutex_);
        last_activity_ = std::chrono::steady_clock::now();
        if (m::is_session_protocol(proto)) {
            m::SessionMetadata sm;
            sm.protocol = proto;
            sm.timestamp_minutes = minutes_now();
            sm.session_id = session_id_;
            sm.sequence = seq;
            sm.status = 0;
            sm.payload_length = static_cast<uint16_t>(payload_len);
            sm.suffix_length = pad.suffix_len;
            m::encode_session_metadata_to(sm, meta32);
        } else {
            m::DataMetadata dm;
            dm.protocol = proto;
            dm.timestamp_minutes = minutes_now();
            dm.session_id = session_id_;
            dm.sequence = seq;
            dm.unack_sequence = next_recv_;
            uint16_t win = current_window_locked();
            dm.window_size = win;
            if (!is_tcp_) {
                if (win <= 4) {
                    zero_window_advertised_ = true;
                } else {
                    zero_window_advertised_ = false;
                }
            }
            dm.fragment_number = fragment;
            dm.prefix_length = pad.prefix_len;
            dm.payload_length = static_cast<uint16_t>(payload_len);
            dm.suffix_length = pad.suffix_len;
            m::encode_data_metadata_to(dm, meta32);
        }

        if (track_flight && !is_tcp_) {
            const auto now = std::chrono::steady_clock::now();
            const size_t wire_bytes =
                m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + pad.prefix_len +
                (payload_len > 0 ? (payload_len + m::TAG_LEN) : 0) + pad.suffix_len;
            Flight f;
            f.protocol = proto;
            f.fragment = fragment;
            if (payload_len > 0) f.payload.assign(payload, payload + payload_len);
            f.wire_bytes = wire_bytes;
            f.sent_at = now;
            f.rto = packet_tx_timeout(base_rto_locked(), 1);
            f.tx_count = 1;
            f.ack_count = 0;
            f.bbr_stamp = bbr_.on_send(now, inflight_bytes_);
            inflight_bytes_ += wire_bytes;
            flights_[seq] = std::move(f);
        }
    }

    auto st = link->send_wire_segment(*this, meta32, pad, payload, payload_len);
    if (st == MieruLink::SendStatus::Transient && !is_tcp_) {
        // Keep the segment in `flights_` so `tick_udp()` retransmits it instead
        // of leaving a permanent sequence hole on transient EAGAIN/ENOBUFS.
        return true;
    }
    if (st != MieruLink::SendStatus::Ok) {
        if (track_flight && !is_tcp_) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (auto it = flights_.find(seq); it != flights_.end()) {
                if (inflight_bytes_ >= it->second.wire_bytes) {
                    inflight_bytes_ -= it->second.wire_bytes;
                } else {
                    inflight_bytes_ = 0;
                }
                flights_.erase(it);
            }
        }
        return false;
    }
    return true;
}

bool MieruSession::send_open(uint8_t proto, const std::vector<uint8_t>& payload) {
    if (payload.size() > m::SESSION_PAYLOAD_MAX) return false;
    std::lock_guard<std::mutex> wlock(write_serialize_mutex_);
    uint32_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        seq = next_send_++;
    }
    return emit_segment(proto, seq, 0, payload.data(), payload.size(), true);
}

bool MieruSession::send_ack() {
    if (is_tcp_ || is_closed()) return true;
    uint32_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (role_ == Role::Client && !open_resp_received_) return true;
        seq = (next_send_ > 0) ? (next_send_ - 1) : 0;
    }
    uint8_t proto = (role_ == Role::Client) ? m::AckClientToServer : m::AckServerToClient;
    return emit_segment(proto, seq, 0, nullptr, 0, false);
}

bool MieruSession::write_app(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    if (!is_tcp_ && role_ == Role::Client) {
        if (!wait_open_response(kHandshakeTimeout)) return false;
    }
    std::lock_guard<std::mutex> wlock(write_serialize_mutex_);
    uint8_t proto =
        (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;
    size_t max_frag = max_fragment_payload(is_tcp_, mtu_);

    size_t pos = 0;
    while (pos < len) {
        size_t pdu_len = std::min(m::DATA_FRAGMENT_MAX, len - pos);
        size_t frag_count = (pdu_len + max_frag - 1) / max_frag;
        for (size_t i = 0; i < frag_count; ++i) {
            size_t chunk_off = pos + i * max_frag;
            size_t chunk_len = std::min(max_frag, pos + pdu_len - chunk_off);
            uint8_t frag_num = static_cast<uint8_t>(frag_count - 1 - i);

            uint32_t seq = 0;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                if (!is_tcp_) {
                    ++tx_waiters_;
                    struct WaitGuard {
                        uint32_t* w;
                        ~WaitGuard() { --(*w); }
                    } wg{&tx_waiters_};
                    bool ok = send_cv_.wait_for(
                        lock, std::chrono::seconds(15), [&] {
                            if (closed_.load(std::memory_order_acquire) || aborted_ ||
                                write_closed_) {
                                return true;
                            }
                            if (peer_window_ == 0) return false;
                            size_t effective_win =
                                std::min<size_t>(peer_window_, bbr_.cwnd_segments());
                            if (effective_win == 0) effective_win = 1;
                            return flights_.size() < effective_win;
                        });
                    if (!ok) return false;
                    if (closed_.load(std::memory_order_acquire) || aborted_ || write_closed_) {
                        return false;
                    }
                    // Smooth user-space BBR packet pacing (non-blocking wake on close).
                    const auto now = std::chrono::steady_clock::now();
                    const size_t approx_wire =
                        m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + chunk_len + m::TAG_LEN;
                    const auto send_at = bbr_.reserve_pacing_slot(now, approx_wire);
                    if (send_at > now + std::chrono::microseconds(50)) {
                        send_cv_.wait_until(lock, send_at, [&] {
                            return closed_.load(std::memory_order_acquire) || aborted_ ||
                                   write_closed_;
                        });
                    }
                }
                if (closed_.load(std::memory_order_acquire) || aborted_ || write_closed_) {
                    return false;
                }
                seq = next_send_++;
                if (!is_tcp_) ++pending_tx_;
            }

            bool sent_ok = emit_segment(proto, seq, frag_num, data + chunk_off, chunk_len, true);
            if (!is_tcp_) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (pending_tx_ > 0) --pending_tx_;
            }
            if (!sent_ok) {
                return false;
            }
        }
        pos += pdu_len;
    }
    return true;
}

void MieruSession::close_write_local() {
    bool both_closed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        write_closed_ = true;
        both_closed = remote_eof_;
    }
    send_cv_.notify_all();
    if (both_closed) {
        close_session(true);
    }
}

void MieruSession::finalize_close_session(bool discard_unread) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        remote_eof_ = true;
        write_closed_ = true;
        closing_ = false;
        flights_.clear();
        inflight_bytes_ = 0;
        held_.clear();
        held_bytes_ = 0;
        if (discard_unread || aborted_) {
            pipe_.clear_and_release();
        }
    }
    cv_.notify_all();
    send_cv_.notify_all();
    pipe_space_cv_.notify_all();
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (auto link = link_.lock()) {
            link->remove_session(peer_, session_id_);
        }
    }
}

void MieruSession::close_session(bool send_request, bool discard_unread) {
    if (!is_tcp_ && send_request) {
        // UDP graceful close (enfein/mieru#332 / bc0d46c5):
        // Keep the session in CLOSING state so all unacknowledged in-flight data
        // segments finish retransmitting and get ACKed BEFORE transmitting
        // `CloseSessionRequest`. Once `flights_` drains to empty, send
        // `CloseSessionRequest` and retransmit it up to `kCloseRequestTxLimit`
        // times until `CloseSessionResponse` arrives.
        bool send_close_now = false;
        uint32_t seq = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_eof_ = true;
            write_closed_ = true;
            if (closed_.load(std::memory_order_acquire) || closing_) {
                cv_.notify_all();
                send_cv_.notify_all();
                pipe_space_cv_.notify_all();
                return;
            }
            closing_ = true;
            last_close_progress_ = std::chrono::steady_clock::now();
            if (!close_sent_) {
                close_sent_ = true;
                seq = next_send_++;
                pending_close_req_seq_ = seq;
                if (flights_.empty() && pending_tx_ == 0) {
                    close_req_sent_ = true;
                    send_close_now = true;
                }
            }
        }
        cv_.notify_all();
        send_cv_.notify_all();
        pipe_space_cv_.notify_all();

        auto link = link_.lock();
        if (!link || !link->is_alive()) {
            finalize_close_session();
            return;
        }
        link->mark_session_closing(peer_, session_id_, shared_from_this());
        if (send_close_now) {
            emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0, /*track_flight=*/true);
        }
        return;
    }

    bool do_send = false;
    uint32_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        remote_eof_ = true;
        write_closed_ = true;
        if (send_request && !close_sent_ && !closed_.load(std::memory_order_acquire)) {
            close_sent_ = true;
            seq = next_send_++;
            do_send = true;
        }
    }
    cv_.notify_all();
    send_cv_.notify_all();
    pipe_space_cv_.notify_all();

    if (do_send) {
        emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0, false);
    }
    finalize_close_session(discard_unread);
}

void MieruSession::mark_link_dead() {
    closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        remote_eof_ = true;
        write_closed_ = true;
        closing_ = false;
        flights_.clear();
        inflight_bytes_ = 0;
        held_.clear();
        held_bytes_ = 0;
        pipe_.clear_and_release();
    }
    cv_.notify_all();
    send_cv_.notify_all();
    pipe_space_cv_.notify_all();
}

void MieruSession::on_segment(const UnifiedMeta& meta, const uint8_t* payload,
                              size_t payload_len) {
    if (m::is_ack_protocol(meta.protocol)) {
        // Per enfein/mieru b99dde99, an ACK alone MUST NOT open a client packet
        // session (only OpenSessionResponse or server data opens it).
        std::vector<RetxItem> early_due;
        std::optional<uint32_t> ready_close_seq;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            last_activity_ = std::chrono::steady_clock::now();
            peer_window_ = meta.window_size;
            acknowledge_locked(meta.unack_sequence, early_due, ready_close_seq);
        }
        for (const auto& r : early_due) {
            emit_segment(r.proto, r.seq, r.frag, r.payload.data(), r.payload.size(), false);
        }
        if (ready_close_seq.has_value()) {
            emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr, 0,
                         /*track_flight=*/true);
        }
        return;
    }

    if (meta.protocol == m::CloseSessionRequest) {
        bool reply_close = false;
        bool need_gap_ack = false;
        bool both_closed = false;
        uint32_t close_resp_seq = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto now = std::chrono::steady_clock::now();
            last_activity_ = now;
            const uint32_t target_seq = remote_close_target_seq_locked(meta.sequence);
            const bool quota_close = (meta.status == kStatusQuotaExhausted);
            if (is_tcp_ || quota_close ||
                (seq_le(target_seq, next_recv_) && held_.empty())) {
                pending_remote_close_seq_.reset();
                remote_eof_ = true;
                both_closed = write_closed_;
                close_resp_seq = next_send_++;
                reply_close = true;
            } else {
                // Anchor remote_close_deadline_ ONCE on the first CloseSessionRequest
                // so duplicate close requests cannot extend the grace timer forever.
                if (!pending_remote_close_seq_.has_value()) {
                    remote_close_deadline_ = now + remote_close_grace_period_locked();
                }
                pending_remote_close_seq_ = target_seq;
                need_gap_ack = true;
            }
        }
        if (reply_close) {
            emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr, 0, false);
            cv_.notify_all();
            send_cv_.notify_all();
            pipe_space_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            }
        } else if (need_gap_ack) {
            send_ack();
        }
        return;
    }

    if (meta.protocol == m::CloseSessionResponse) {
        bool should_finalize = true;
        if (!is_tcp_) {
            std::lock_guard<std::mutex> lock(mutex_);
            should_finalize = close_req_sent_;
        }
        if (should_finalize) {
            finalize_close_session(/*discard_unread=*/false);
        }
        return;
    }

    if (meta.protocol == m::OpenSessionResponse && role_ == Role::Client) {
        bool trigger_ack = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            last_activity_ = std::chrono::steady_clock::now();
            open_status_ = meta.status;
            if (meta.status != 0) {
                aborted_ = true;
            } else {
                push_ordered_locked(meta.sequence, payload, payload_len, trigger_ack);
                if (!open_resp_received_) {
                    open_resp_received_ = true;
                    flights_.erase(0);
                }
            }
        }
        cv_.notify_all();
        send_cv_.notify_all();
        if (!is_tcp_) send_ack();
        return;
    }

    if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
        bool trigger_ack = false;
        std::lock_guard<std::mutex> lock(mutex_);
        last_activity_ = std::chrono::steady_clock::now();
        push_ordered_locked(meta.sequence, payload, payload_len, trigger_ack);
        return;
    }

    if (m::is_data_protocol(meta.protocol)) {
        bool trigger_ack = !is_tcp_;
        bool close_completed = false;
        bool both_closed = false;
        bool opened_early = false;
        uint32_t close_resp_seq = 0;
        std::vector<RetxItem> early_due;
        std::optional<uint32_t> ready_close_seq;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            last_activity_ = std::chrono::steady_clock::now();
            if (is_tcp_ && payload_len > 0) {
                // Bound TCP mode `pipe_` at kMaxPipeBytes so slow downstream targets
                // exert TCP flow-control backpressure instead of OOMing.
                pipe_space_cv_.wait(lock, [&] {
                    return pipe_.size() < kMaxPipeBytes ||
                           closed_.load(std::memory_order_acquire) || aborted_ || remote_eof_;
                });
                if (closed_.load(std::memory_order_acquire) || aborted_ || remote_eof_) {
                    return;
                }
            }
            if (!is_tcp_) {
                if (role_ == Role::Client && !open_resp_received_ &&
                    (meta.protocol == m::DataServerToClient ||
                     meta.protocol == m::DataServerToClientLowEntropy)) {
                    open_resp_received_ = true;
                    open_status_ = 0;
                    flights_.erase(0);
                    if (next_recv_ == 0 && meta.sequence == 1) {
                        // Server's OpenSessionResponse (seq 0) carries empty payload;
                        // advance past it so early DataServerToClient (seq 1) is delivered.
                        next_recv_ = 1;
                    }
                    opened_early = true;
                }
                peer_window_ = meta.window_size;
                acknowledge_locked(meta.unack_sequence, early_due, ready_close_seq);
            }
            push_ordered_locked(meta.sequence, payload, payload_len, trigger_ack);
            if (pending_remote_close_seq_.has_value()) {
                uint32_t target = remote_close_target_seq_locked(*pending_remote_close_seq_);
                pending_remote_close_seq_ = target;
                if (seq_le(target, next_recv_) && held_.empty()) {
                    pending_remote_close_seq_.reset();
                    remote_eof_ = true;
                    both_closed = write_closed_;
                    close_resp_seq = next_send_++;
                    close_completed = true;
                }
            }
        }
        if (opened_early) {
            cv_.notify_all();
            send_cv_.notify_all();
        }
        for (const auto& r : early_due) {
            emit_segment(r.proto, r.seq, r.frag, r.payload.data(), r.payload.size(), false);
        }
        if (ready_close_seq.has_value()) {
            emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr, 0,
                         /*track_flight=*/true);
        }
        if (close_completed) {
            emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr, 0, false);
            cv_.notify_all();
            pipe_space_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            }
        } else if (trigger_ack) {
            send_ack();
        }
    }
}

void MieruSession::tick_udp() {
    if (is_tcp_ || is_closed()) return;
    const auto now = std::chrono::steady_clock::now();

    std::vector<RetxItem> due;
    std::optional<uint32_t> ready_close_seq;
    bool expired_remote_close = false;
    bool both_closed_on_expire = false;
    bool finalize_close = false;
    bool expired_idle = false;
    bool send_zw_probe = false;
    uint32_t close_resp_seq = 0;
    bool give_up = false;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!closing_ && now - last_activity_ >= udp_session_idle_) {
            aborted_ = true;
            expired_idle = true;
        } else {
            if (pending_remote_close_seq_.has_value() && now >= remote_close_deadline_) {
                uint32_t target = remote_close_target_seq_locked(*pending_remote_close_seq_);
                if (!seq_le(target, next_recv_)) {
                    aborted_ = true;
                }
                pending_remote_close_seq_.reset();
                remote_eof_ = true;
                both_closed_on_expire = write_closed_;
                close_resp_seq = next_send_++;
                expired_remote_close = true;
            }
            if (closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
                flights_.empty() && pending_tx_ == 0) {
                close_req_sent_ = true;
                ready_close_seq = *pending_close_req_seq_;
            } else if (closing_ && close_req_sent_ && flights_.empty()) {
                finalize_close = true;
            }
            if (peer_window_ == 0 && tx_waiters_ > 0 && !closing_ &&
                now - last_zw_probe_ >= std::chrono::milliseconds(300)) {
                last_zw_probe_ = now;
                send_zw_probe = true;
            }
            const auto base_rto = base_rto_locked();
            for (auto& [seq, fl] : flights_) {
                if (now - fl.sent_at >= fl.rto) {
                    if (fl.protocol == m::CloseSessionRequest) {
                        if (fl.tx_count >= kCloseRequestTxLimit) {
                            finalize_close = true;
                            break;
                        }
                        fl.ack_count = 0;
                        fl.tx_count += 1;
                        fl.sent_at = now;
                        fl.rto = packet_tx_timeout(base_rto, fl.tx_count);
                        due.push_back(RetxItem{seq, fl.protocol, fl.fragment, fl.payload});
                        continue;
                    }
                    if (fl.tx_count >= kTxCountLimit) {
                        give_up = true;
                        break;
                    }
                    if (closing_ && fl.tx_count >= kCloseDataTxLimit &&
                        now - last_close_progress_ >= kCloseDrainStallTimeout) {
                        finalize_close = true;
                        break;
                    }
                    fl.ack_count = 0;
                    fl.tx_count += 1;
                    fl.sent_at = now;
                    fl.rto = packet_tx_timeout(base_rto, fl.tx_count);
                    bbr_.on_timeout();
                    due.push_back(RetxItem{seq, fl.protocol, fl.fragment, fl.payload});
                }
            }
        }
    }

    if (finalize_close || expired_idle) {
        finalize_close_session();
        return;
    }
    if (expired_remote_close) {
        emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr, 0, false);
        cv_.notify_all();
        pipe_space_cv_.notify_all();
        if (both_closed_on_expire) {
            close_session(true);
        }
        return;
    }
    if (give_up) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            aborted_ = true;
        }
        finalize_close_session();
        return;
    }
    if (send_zw_probe) {
        send_ack();
    }
    if (ready_close_seq.has_value()) {
        emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr, 0,
                     /*track_flight=*/true);
    }
    for (const auto& r : due) {
        emit_segment(r.proto, r.seq, r.frag, r.payload.data(), r.payload.size(), false);
    }
}

// InboundStream wrappers for MieruInbound.
class MieruInboundTcpStream : public InboundStream {
public:
    MieruInboundTcpStream(std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess)
        : link_(std::move(link)), sess_(std::move(sess)) {}

    ~MieruInboundTcpStream() override { sess_->close_session(true); }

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

    // Preserve TCP half-close semantics: mark local write side closed without
    // killing the uplink while the client is still uploading.
    void close_write() override { sess_->close_session(true); }
    void abort() override { sess_->close_session(true); }

    void report_connect(bool ok) override {
        if (replied_.exchange(true, std::memory_order_acq_rel)) return;
        auto reply = build_inner_socks_reply(ok ? 0x00 : 0x01);
        (void)sess_->write_app(reply.data(), reply.size());
        if (!ok) sess_->close_session(true);
    }

private:
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
    std::atomic<bool> replied_{false};
};

class MieruInboundUdpTargetStream : public InboundStream {
public:
    explicit MieruInboundUdpTargetStream(
        std::function<bool(const uint8_t*, size_t)> on_reply)
        : on_reply_(std::move(on_reply)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        bool ok = ready_.wait_for(lock, kUdpTargetIdleTimeout,
                                  [&] { return !pending_.empty() || closed_; });
        if (!ok || pending_.empty()) return 0;
        if (pending_.front().size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        size_t n = pending_.front().size();
        if (n > 0) std::memcpy(buffer, pending_.front().data(), n);
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!on_reply_(data, length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void push(std::vector<uint8_t> datagram) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || pending_.size() >= 64) return;
            pending_.push_back(std::move(datagram));
        }
        ready_.notify_all();
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            pending_.clear();
        }
        ready_.notify_all();
    }

    bool is_closed() {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    bool closed_{false};
    std::function<bool(const uint8_t*, size_t)> on_reply_;
};

// Shared state kept alive across detached session handler threads so
// ~MieruInbound() never races with in-flight handlers.
struct InboundSharedState {
    std::string tag;
    Outbound& outbound;
    Stats& stats;
    std::atomic<bool> stopping{false};
    std::shared_ptr<NonceReplayFilter> replay{std::make_shared<NonceReplayFilter>()};

    std::mutex users_mutex;
    std::map<std::string, StoredUser> users;  // email -> StoredUser
    std::shared_ptr<const UserSnapshot> users_snapshot{
        std::make_shared<UserSnapshot>()};

    std::mutex links_mutex;
    std::vector<std::weak_ptr<MieruLink>> links;

    std::mutex workers_mutex;
    std::condition_variable workers_cv;
    size_t active_tcp_workers{0};

    std::mutex idle_mutex;
    MieruIdleConfig idle_cfg{};

    InboundSharedState(std::string t, Outbound& ob, Stats& st)
        : tag(std::move(t)), outbound(ob), stats(st) {}

    MieruIdleConfig snapshot_idle_cfg() {
        std::lock_guard<std::mutex> lock(idle_mutex);
        return idle_cfg;
    }

    void enter_tcp() {
        std::lock_guard<std::mutex> lock(workers_mutex);
        ++active_tcp_workers;
    }

    void leave_tcp() {
        {
            std::lock_guard<std::mutex> lock(workers_mutex);
            if (active_tcp_workers > 0) --active_tcp_workers;
        }
        workers_cv.notify_all();
    }

    void wait_tcp_drained() {
        std::unique_lock<std::mutex> lock(workers_mutex);
        workers_cv.wait_for(lock, std::chrono::seconds(2),
                            [&] { return active_tcp_workers == 0; });
    }

    void rebuild_users_snapshot_locked() {
        auto snap = std::make_shared<UserSnapshot>();
        snap->reserve(users.size());
        for (const auto& [_, u] : users) snap->push_back(u);
        users_snapshot = std::move(snap);
    }

    std::shared_ptr<const UserSnapshot> snapshot_users() {
        std::lock_guard<std::mutex> lock(users_mutex);
        return users_snapshot;
    }

    void register_link(const std::shared_ptr<MieruLink>& link) {
        std::lock_guard<std::mutex> lock(links_mutex);
        for (auto it = links.begin(); it != links.end();) {
            if (it->expired()) it = links.erase(it);
            else ++it;
        }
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
        for (auto& l : active) l->close_link();
    }
};

void run_server_udp_fanout(const std::shared_ptr<InboundSharedState>& state,
                           const std::shared_ptr<MieruLink>& link,
                           const std::shared_ptr<MieruSession>& sess) {
    (void)link;
    auto targets_mutex = std::make_shared<std::mutex>();
    auto targets = std::make_shared<
        std::map<std::string, std::shared_ptr<MieruInboundUdpTargetStream>>>();
    const auto udp_idle = state->snapshot_idle_cfg().udp_session_idle;

    while (!state->stopping.load(std::memory_order_acquire) && !sess->is_closed()) {
        auto frame = sess->read_udp_frame(udp_idle);
        if (!frame.has_value()) break;

        std::string key = dns_wire::normalize_host(frame->host) + ":" +
                          std::to_string(frame->port);
        std::shared_ptr<MieruInboundUdpTargetStream> target_stream;
        bool spawn = false;
        {
            std::lock_guard<std::mutex> lock(*targets_mutex);
            auto it = targets->find(key);
            if (it != targets->end() && !it->second->is_closed()) {
                target_stream = it->second;
            } else {
                if (!sess->is_user_current()) continue;
                std::string host_copy = frame->host;
                uint16_t port_copy = frame->port;
                std::weak_ptr<MieruSession> weak_sess = sess;
                target_stream = std::make_shared<MieruInboundUdpTargetStream>(
                    [weak_sess, host_copy, port_copy](const uint8_t* data,
                                                      size_t len) -> bool {
                        auto s = weak_sess.lock();
                        if (!s || s->is_closed()) return false;
                        auto wrapped =
                            wrap_mieru_udp_frame(host_copy, port_copy, data, len);
                        if (!wrapped.has_value()) return false;
                        return s->write_app(wrapped->data(), wrapped->size());
                    });
                (*targets)[key] = target_stream;
                spawn = true;
            }
        }

        target_stream->push(std::move(frame->payload));
        if (spawn) {
            state->enter_tcp();
            Handoff flow{state->tag, sess->user_email(),
                         Destination{frame->host, frame->port, Transport::Udp},
                         target_stream};
            spawn_detached_worker([state, flow = std::move(flow), targets_mutex, targets, key,
                                   target_stream]() mutable {
                state->outbound.dispatch_node(std::move(flow), state->stats);
                target_stream->close_input();
                {
                    std::lock_guard<std::mutex> lock(*targets_mutex);
                    auto it = targets->find(key);
                    if (it != targets->end() && it->second == target_stream) {
                        targets->erase(it);
                    }
                }
                state->leave_tcp();
            });
        }
    }

    std::vector<std::shared_ptr<MieruInboundUdpTargetStream>> to_close;
    {
        std::lock_guard<std::mutex> lock(*targets_mutex);
        for (auto& [_, ts] : *targets) to_close.push_back(ts);
        targets->clear();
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

    uint8_t cmd = req->first;
    Destination dest = std::move(req->second);
    if (cmd == 0x01) {
        auto stream = std::make_shared<MieruInboundTcpStream>(link, sess);
        Handoff flow{state->tag, sess->user_email(), std::move(dest), stream};
        state->enter_tcp();
        state->outbound.dispatch_node(std::move(flow), state->stats);
        sess->close_session(true);
        state->leave_tcp();
    } else if (cmd == 0x03) {
        auto reply = build_inner_socks_reply(0x00);
        if (!sess->write_app(reply.data(), reply.size())) {
            sess->close_session(false);
            return;
        }
        state->enter_tcp();
        run_server_udp_fanout(state, link, sess);
        state->leave_tcp();
    } else {
        auto reply = build_inner_socks_reply(0x07);
        (void)sess->write_app(reply.data(), reply.size());
        sess->close_session(true);
    }
}

}  // namespace

// ------------------------------------------------------------ MieruInbound --

struct MieruInbound::Impl {
    std::shared_ptr<InboundSharedState> state;
    std::mutex listeners_mutex;
    std::vector<int> listen_fds;
    std::vector<std::thread> accept_threads;
    std::vector<std::shared_ptr<MieruLink>> udp_links;

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : state(std::make_shared<InboundSharedState>(std::move(tag), outbound, stats)) {}
};

MieruInbound::MieruInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

MieruInbound::~MieruInbound() {
    impl_->state->stopping.store(true, std::memory_order_release);
    std::vector<int> fds;
    std::vector<std::thread> threads;
    std::vector<std::shared_ptr<MieruLink>> ulinks;
    {
        std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
        fds.swap(impl_->listen_fds);
        threads.swap(impl_->accept_threads);
        ulinks.swap(impl_->udp_links);
    }
    for (int lfd : fds) {
        if (lfd >= 0) {
            ::shutdown(lfd, SHUT_RDWR);
            ::close(lfd);
        }
    }
    for (auto& ulink : ulinks) {
        if (ulink) ulink->close_link();
    }
    ulinks.clear();
    impl_->state->close_all_links();
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    impl_->state->wait_tcp_drained();
}

bool MieruInbound::add_user(const MieruAccount& account) {
    if (account.username.empty() || account.password.empty()) return false;
    std::string key = account.email.empty() ? account.username : account.email;
    auto hashed = m::hash_password(account.password, account.username);
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);
    for (const auto& [email_k, existing] : impl_->state->users) {
        if (existing.username == account.username && email_k != key) {
            return false;
        }
    }
    std::shared_ptr<void> gen = std::make_shared<int>(1);
    std::shared_ptr<UserWindowKeyCache> cache;
    auto it = impl_->state->users.find(key);
    if (it != impl_->state->users.end() && it->second.username == account.username &&
        it->second.hashed_password == hashed) {
        gen = it->second.generation;
        cache = it->second.key_cache;
    }
    if (!cache) {
        cache = std::make_shared<UserWindowKeyCache>(hashed);
    }
    impl_->state->users[key] = StoredUser{
        key, account.username, std::move(hashed), std::move(cache), std::move(gen)};
    impl_->state->rebuild_users_snapshot_locked();
    return true;
}

bool MieruInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);
    bool removed = impl_->state->users.erase(email) > 0;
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

bool MieruInbound::listen(const std::string& address, uint16_t port) {
    return listen(address, port, Transport::Tcp, 1400);
}

bool MieruInbound::listen_udp(const std::string& address, uint16_t port, uint16_t mtu) {
    return listen(address, port, Transport::Udp, mtu);
}

bool MieruInbound::listen(const std::string& address, uint16_t port, Transport transport,
                          uint16_t mtu) {
    if (mtu < 1280 || mtu > 1400) return false;

    sockaddr_storage bind_ss{};
    socklen_t bind_len = 0;
    int family = 0;
    if (!parse_sockaddr(address, port, bind_ss, bind_len, family)) return false;

    int socktype = (transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = ::socket(family, socktype, 0);
    if (fd < 0) return false;

    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        int v6only = 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) < 0) {
            ::close(fd);
            return false;
        }
    }
    set_socket_common(fd, transport == Transport::Tcp);

    if (transport == Transport::Udp) {
        int rcv = 4 * 1024 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
        int snd = 4 * 1024 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
    }

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ss), bind_len) < 0) {
        ::close(fd);
        return false;
    }

    auto state = impl_->state;
    if (transport == Transport::Tcp) {
        if (::listen(fd, 128) < 0) {
            ::close(fd);
            return false;
        }
        std::thread acceptor([state, fd, mtu]() {
            while (!state->stopping.load(std::memory_order_acquire)) {
                sockaddr_storage peer_ss{};
                socklen_t peer_len = sizeof(peer_ss);
                int cfd = ::accept(fd, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
                if (cfd < 0) {
                    if (state->stopping.load(std::memory_order_acquire)) break;
                    if (errno == EINTR) continue;
                    break;
                }
                set_socket_common(cfd, true);
                PeerKey peer = PeerKey::from_sockaddr(
                    reinterpret_cast<const sockaddr*>(&peer_ss));
                auto full_link = std::make_shared<MieruLink>(
                    Role::Server, /*is_tcp=*/true, cfd, mtu, peer, state->replay,
                    [state]() { return state->snapshot_users(); },
                    [state](std::shared_ptr<MieruLink> owner,
                            std::shared_ptr<MieruSession> sess) {
                        spawn_detached_worker([state, owner = std::move(owner),
                                               sess = std::move(sess)]() {
                            handle_server_session(state, owner, sess);
                        });
                    },
                    state->snapshot_idle_cfg());
                state->register_link(full_link);
                full_link->start();
            }
        });
        {
            std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
            impl_->listen_fds.push_back(fd);
            impl_->accept_threads.push_back(std::move(acceptor));
        }
        return true;
    } else {
        PeerKey empty_peer{};
        auto ulink = std::make_shared<MieruLink>(
            Role::Server, /*is_tcp=*/false, fd, mtu, empty_peer, state->replay,
            [state]() { return state->snapshot_users(); },
            [state](std::shared_ptr<MieruLink> owner,
                    std::shared_ptr<MieruSession> sess) {
                spawn_detached_worker([state, owner = std::move(owner),
                                       sess = std::move(sess)]() {
                    handle_server_session(state, owner, sess);
                });
            },
            state->snapshot_idle_cfg());
        {
            std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
            impl_->udp_links.push_back(ulink);
        }
        state->register_link(ulink);
        ulink->start();
        return true;
    }
}

// ------------------------------------------------------ make_mieru_landing --

namespace {

int dial_carrier_socket(const std::string& ip, uint16_t port, Transport transport,
                        PeerKey& out_peer) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_sockaddr(ip, port, ss, ss_len, family)) return -1;

    int socktype = (transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = ::socket(family, socktype, 0);
    if (fd < 0) return -1;
    set_socket_common(fd, transport == Transport::Tcp);

    if (transport == Transport::Tcp) {
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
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
        if (flags >= 0) ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    } else {
        int rcv = 2 * 1024 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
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

private:
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
};

class MieruLandingUdpStream : public InboundStream {
public:
    MieruLandingUdpStream(std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess, Destination dest)
        : link_(std::move(link)), sess_(std::move(sess)), dest_(std::move(dest)) {}

    ~MieruLandingUdpStream() override { sess_->close_session(true); }

    void close_write() override { sess_->close_session(true); }

    size_t read(uint8_t* buffer, size_t capacity) override {
        auto pkt = sess_->read_udp_frame(kUdpLandingIdleTimeout);
        if (!pkt.has_value()) return 0;
        if (pkt->payload.size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        if (!pkt->payload.empty()) {
            std::memcpy(buffer, pkt->payload.data(), pkt->payload.size());
        }
        return pkt->payload.size();
    }

    size_t write(const uint8_t* data, size_t length) override {
        auto frame = wrap_mieru_udp_frame(dest_.host, dest_.port, data, length);
        if (!frame.has_value() || !sess_->write_app(frame->data(), frame->size())) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

private:
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
    Destination dest_;
};

class MieruClientPool {
public:
    explicit MieruClientPool(MieruLandingConfig cfg)
        : cfg_(std::move(cfg)),
          hashed_pw_(m::hash_password(cfg_.password, cfg_.username)),
          key_cache_(hashed_pw_),
          replay_(std::make_shared<NonceReplayFilter>()) {
        if (!cfg_.dns) cfg_.dns = std::make_shared<DnsResolver>();
    }

    ~MieruClientPool() {
        std::vector<std::shared_ptr<MieruLink>> to_close;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            to_close.swap(links_);
        }
        for (auto& l : to_close) {
            if (l) l->close_link();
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

        uint8_t cmd = (destination.transport == Transport::Udp) ? 0x03 : 0x01;
        auto socks_req =
            (cmd == 0x01)
                ? build_inner_socks_request(0x01, destination.host, destination.port)
                : build_inner_socks_request(0x03, "0.0.0.0", 0);
        if (!socks_req.has_value()) {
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

        if (!sess->send_open(m::OpenSessionRequest, *socks_req) ||
            !sess->wait_open_response(kHandshakeTimeout)) {
            // Isolate single-session open failure: remove ONLY this session
            // instead of calling link->close_link() which kills sibling muxed sessions.
            sess->close_session(false);
            throw OpenError(OpenError::Kind::Transport);
        }
        if (!sess->read_inner_socks_reply(kHandshakeTimeout)) {
            sess->close_session(true);
            throw OpenError(OpenError::Kind::Transport);
        }

        if (destination.transport == Transport::Udp) {
            return std::make_shared<MieruLandingUdpStream>(link, sess, destination);
        }
        return std::make_shared<MieruLandingTcpStream>(link, sess);
    }

private:
    std::shared_ptr<MieruLink> acquire_link() {
        auto key_entry = key_cache_.get_or_derive(m::rounded_time_window(unix_now()));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            links_.erase(std::remove_if(links_.begin(), links_.end(),
                                        [](const std::shared_ptr<MieruLink>& l) {
                                            return !l || !l->is_alive();
                                        }),
                         links_.end());
            // Only reuse an active link when its derived timeSalt key still
            // matches the current 2-minute window and has room.
            for (auto& l : links_) {
                if (l->client_key() == key_entry->key &&
                    l->active_session_count() < 8) {
                    return l;
                }
            }
        }

        std::string host = strip_brackets(cfg_.address);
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
            replay_, nullptr, nullptr);
        link->init_client(cfg_.username, key_entry);
        link->start();

        {
            std::lock_guard<std::mutex> lock(mutex_);
            links_.push_back(link);
        }
        return link;
    }

    MieruLandingConfig cfg_;
    std::vector<uint8_t> hashed_pw_;
    UserWindowKeyCache key_cache_;
    std::shared_ptr<NonceReplayFilter> replay_;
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
