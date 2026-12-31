#pragma once

#include "containers.hpp"
#include "kerlico/core/domain.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::mieru_internal {

std::optional<std::vector<uint8_t>> build_inner_socks_request(uint8_t cmd,
                                                              const std::string& host,
                                                              uint16_t port);
inline constexpr std::array<uint8_t, 10> make_inner_socks_reply(uint8_t rep = 0x00) noexcept {
    return {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
}

// Zero means incomplete. A negative result rejects an unknown address type.
int socks_header_length(const mieru::ContiguousByteRing& buf) noexcept;
bool parse_socks_address_at(const uint8_t* data, size_t len, size_t at,
                            std::string& host, uint16_t& port, size_t& next_at);

// A formatted frame borrows thread-local storage until the next format_frame
// call on this thread. Copy or consume it before yielding control.
class PrecomputedUdpFrameTemplate {
public:
    bool init(const std::string& host, uint16_t port) noexcept;
    bool init_from_raw_socks_hdr(const uint8_t* raw_socks_hdr, size_t hdr_len) noexcept;
    bool valid() const noexcept { return valid_; }
    bool format_frame(const uint8_t* payload, size_t payload_len,
                      const uint8_t*& out_ptr, size_t& out_len) const;

private:
    uint8_t socks_prefix_[268]{};
    size_t prefix_len_{0};
    bool valid_{false};
};

// The normalized key identifies a destination. Replies preserve the original
// address bytes, even when a domain key ignores case and trailing dots.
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

    bool to_destination(Destination& out) const;
};

bool parse_socks_udp_packet_fast(const uint8_t* pkt, size_t len,
                                 ParsedUdpFrameFast& out);

}  // namespace kerlico::mieru_internal
