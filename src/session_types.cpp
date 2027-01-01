#include "session_types.hpp"

#include <netinet/in.h>

namespace kerlico::mieru_internal {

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

namespace {

// The generator is only for padding. Nonces use the protocol CSPRNG.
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

}  // namespace

void choose_padding(bool is_tcp, uint16_t mtu, size_t payload_wire_len,
                    bool is_session, SegmentPadding& pad,
                    bool expand_session_padding) noexcept {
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
        // A constant 12-byte UDP padding budget keeps full fragments the same
        // size for Linux UDP_SEGMENT. TCP can vary both lengths independently.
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

std::optional<UnifiedMeta> parse_unified_meta(const uint8_t* plain,
                                              size_t len) noexcept {
    if (len != m::METADATA_LEN) return std::nullopt;
    UnifiedMeta u;
    if (!parse_unified_meta_into(plain, minutes_now(), u)) return std::nullopt;
    return u;
}

PeerKey PeerKey::from_sockaddr(const sockaddr* sa) noexcept {
    PeerKey k;
    if (!sa) return k;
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
void PeerKey::to_sockaddr(sockaddr_storage& ss, socklen_t& len) const noexcept {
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

}  // namespace kerlico::mieru_internal
