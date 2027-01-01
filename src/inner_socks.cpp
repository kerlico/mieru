#include "inner_socks.hpp"
#include "socket_utils.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <string_view>
#include <utility>

namespace kerlico::mieru_internal {

namespace m = ::kerlico::mieru;

namespace {

bool has_valid_domain_octets(const uint8_t* ptr, size_t len) noexcept {
    if (len == 0 || len > 255 || std::memchr(ptr, 0, len) != nullptr) {
        return false;
    }
    size_t norm_len = len;
    while (norm_len > 0 && ptr[norm_len - 1] == '.') --norm_len;
    return norm_len > 0;
}

// Encodes binary SOCKS5 [ATYP, ADDR..., PORT_BE16] into `out` (returns length or 0).
size_t encode_socks_address_into(const std::string& host, uint16_t port,
                                 uint8_t out[264]) noexcept {
    std::string_view clean(host);
    bool had_brackets = false;
    if (clean.size() >= 2 && clean.front() == '[' && clean.back() == ']') {
        clean.remove_prefix(1);
        clean.remove_suffix(1);
        had_brackets = true;
    }
    if (clean.empty() || clean.size() > 255 ||
        clean.find('\0') != std::string_view::npos) {
        return 0;
    }
    char zbuf[256];
    std::memcpy(zbuf, clean.data(), clean.size());
    zbuf[clean.size()] = '\0';

    in_addr v4{};
    in6_addr v6{};
    size_t pos = 0;
    if (!had_brackets && ::inet_pton(AF_INET, zbuf, &v4) == 1) {
        out[pos++] = 0x01;
        std::memcpy(out + pos, &v4, 4);
        pos += 4;
    } else if (::inet_pton(AF_INET6, zbuf, &v6) == 1) {
        out[pos++] = 0x04;
        std::memcpy(out + pos, &v6, 16);
        pos += 16;
    } else {
        if (had_brackets ||
            !has_valid_domain_octets(reinterpret_cast<const uint8_t*>(clean.data()),
                                     clean.size())) {
            return 0;
        }
        out[pos++] = 0x03;
        out[pos++] = static_cast<uint8_t>(clean.size());
        std::memcpy(out + pos, clean.data(), clean.size());
        pos += clean.size();
    }
    out[pos++] = static_cast<uint8_t>(port >> 8);
    out[pos++] = static_cast<uint8_t>(port & 0xFF);
    return pos;
}

}  // namespace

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
    if (data == nullptr || at >= len) return false;
    const size_t rem = len - at;
    switch (data[at]) {
        case 0x01: {
            if (rem < 7) return false;
            char text[INET_ADDRSTRLEN]{};
            if (!::inet_ntop(AF_INET, data + at + 1, text, sizeof(text))) return false;
            host = text;
            at += 5;
            break;
        }
        case 0x03: {
            if (rem < 2) return false;
            const size_t n = data[at + 1];
            if (n == 0 || rem - 2 < n + 2 ||
                !has_valid_domain_octets(data + at + 2, n)) {
                return false;
            }
            host.assign(reinterpret_cast<const char*>(data + at + 2), n);
            at += 2 + n;
            break;
        }
        case 0x04: {
            if (rem < 19) return false;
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

bool PrecomputedUdpFrameTemplate::init(const std::string& host, uint16_t port) noexcept {
    valid_ = false;
    prefix_len_ = 0;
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

bool PrecomputedUdpFrameTemplate::init_from_raw_socks_hdr(const uint8_t* raw_socks_hdr, size_t hdr_len) noexcept {
    valid_ = false;
    prefix_len_ = 0;
    if (raw_socks_hdr == nullptr || hdr_len < 8 || hdr_len > sizeof(socks_prefix_)) {
        return false;
    }
    if (raw_socks_hdr[0] != 0 || raw_socks_hdr[1] != 0 || raw_socks_hdr[2] != 0) {
        return false;
    }
    switch (raw_socks_hdr[3]) {
        case 0x01:
            if (hdr_len != 10) return false;
            break;
        case 0x03: {
            const size_t dlen = raw_socks_hdr[4];
            if (hdr_len != 7 + dlen ||
                !has_valid_domain_octets(raw_socks_hdr + 5, dlen)) {
                return false;
            }
            break;
        }
        case 0x04:
            if (hdr_len != 22) return false;
            break;
        default:
            return false;
    }
    if (raw_socks_hdr[hdr_len - 2] == 0 && raw_socks_hdr[hdr_len - 1] == 0) {
        return false;
    }
    std::memcpy(socks_prefix_, raw_socks_hdr, hdr_len);
    prefix_len_ = hdr_len;
    valid_ = true;
    return true;
}

bool PrecomputedUdpFrameTemplate::format_frame(const uint8_t* payload, size_t payload_len,
                  const uint8_t*& out_ptr, size_t& out_len) const {
    if (!valid_ || (payload_len > 0 && payload == nullptr)) return false;
    if (prefix_len_ > UINT16_MAX || payload_len > UINT16_MAX - prefix_len_) return false;
    const size_t socks_len = prefix_len_ + payload_len;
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
    if (payload_len > 0) {
        std::memcpy(p + 3 + prefix_len_, payload, payload_len);
    }
    p[3 + socks_len] = 0xFF;
    out_ptr = p;
    out_len = total;
    return true;
}

bool ParsedUdpFrameFast::to_destination(Destination& out) const {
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

bool parse_socks_udp_packet_fast(const uint8_t* pkt, size_t len,
                                 ParsedUdpFrameFast& out) {
    // A one-byte domain needs only 8 bytes. Each ATYP checks its own length.
    if (pkt == nullptr || len < 8 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0) {
        return false;
    }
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
        if (dlen == 0 || len < 7 + dlen ||
            std::memchr(pkt + 5, 0, dlen) != nullptr) {
            return false;
        }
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

}  // namespace kerlico::mieru_internal
