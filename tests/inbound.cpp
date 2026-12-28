// mieru inbound + make_mieru_landing end-to-end tests:
//   1. Official raw wire TCP client: OpenSessionRequest -> OpenSessionResponse
//      + 10-byte inner SOCKS5 reply [5,0,0,1,0,0,0,0,0,0], multi-fragment data,
//      DataClientToServerLowEntropy (mode 1 + rotation + prefix/suffix padding),
//      AckClientToServer (empty payload does not advance nonce), and
//      CloseSessionRequest -> CloseSessionResponse; wrong password & exact
//      nonce replay rejection.
//   2. MieruInbound <-> make_mieru_landing TCP (ATYP=0x03 domain preservation,
//      large multi-segment relay, concurrent multiplexed sessions).
//   3. MieruInbound <-> make_mieru_landing UDP (inner SOCKS5 0x03 framed
//      UDP ASSOCIATE datagrams, small + multi-KB).
//   4. MieruInbound::listen_udp <-> make_mieru_landing(Transport::Udp) for
//      both inner TCP and inner UDP over mieru UDP outer transport.
//   5. Outbound landing policy failover [wrong_creds_mieru, good_mieru].
//   6. IPv6 (::1) MieruInbound <-> make_mieru_landing when ::1 is available.

#include "inbound.hpp"
#include "mieru.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <set>
#include <sys/random.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#ifdef __APPLE__
#include <mach/mach.h>
#endif

using namespace kerlico;
namespace m = kerlico::mieru;

namespace {

uint16_t free_tcp_port(int family = AF_INET) {
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    uint16_t port = 0;
    if (family == AF_INET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin_port);
        }
    } else {
        int v6only = 1;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in6 bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin6_port);
        }
    }
    ::close(fd);
    return port;
}

uint16_t free_udp_port(int family = AF_INET) {
    int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    uint16_t port = 0;
    if (family == AF_INET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin_port);
        }
    } else {
        int v6only = 1;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in6 bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin6_port);
        }
    }
    ::close(fd);
    return port;
}

uint64_t unix_now() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

uint32_t minutes_now() { return static_cast<uint32_t>(unix_now() / 60); }

uint16_t start_tcp_echo(bool close_after_first_read = false) {
    uint16_t port = free_tcp_port(AF_INET);
    std::thread([port, close_after_first_read]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            ::listen(fd, 32) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client, close_after_first_read]() {
                uint8_t buffer[8192];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, size_t(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                    if (close_after_first_read) break;
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    return port;
}

uint16_t start_udp_echo() {
    uint16_t port = free_udp_port(AF_INET);
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(fd);
            return;
        }
        uint8_t buffer[65535];
        for (;;) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof(peer);
            ssize_t n = ::recvfrom(fd, buffer, sizeof(buffer), 0,
                                   reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) break;
            ::sendto(fd, buffer, size_t(n), 0, reinterpret_cast<sockaddr*>(&peer), peer_len);
        }
        ::close(fd);
    }).detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    return port;
}

bool read_exact(int fd, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

void read_stream_exact(InboundStream& stream, uint8_t* out, size_t total) {
    size_t got = 0;
    while (got < total) {
        size_t n = stream.read(out + got, total - got);
        assert(n > 0);
        got += n;
    }
}

void write_stream_all(InboundStream& stream, const uint8_t* data, size_t total) {
    size_t sent = 0;
    while (sent < total) {
        size_t n = stream.write(data + sent, total - sent);
        assert(n > 0);
        sent += n;
    }
}

class RawMieruTcpClient {
public:
    RawMieruTcpClient(uint16_t port, const std::string& username, const std::string& password)
        : username_(username),
          key_(m::derive_key(m::hash_password(password, username),
                             m::time_salts(unix_now())[1])) {
        aead_ = std::make_unique<m::Aead>(key_);
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        int rc = ::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        assert(rc == 0);
        struct timeval tv{5, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    ~RawMieruTcpClient() {
        if (fd_ >= 0) ::close(fd_);
    }

    int fd() const { return fd_; }
    const std::vector<uint8_t>& initial_nonce() const { return first_nonce_; }

    bool open_session(uint32_t session_id, uint16_t target_port,
                      const std::vector<uint8_t>& tail,
                      const std::vector<uint8_t>* forced_nonce = nullptr) {
        if (forced_nonce) {
            nonce_ = *forced_nonce;
        } else {
            nonce_.resize(m::NONCE_LEN);
            ::getentropy(nonce_.data(), nonce_.size());
            m::apply_user_hint(nonce_, username_);
        }
        first_nonce_ = nonce_;

        std::vector<uint8_t> socks = {5, 1, 0, 1, 127, 0, 0, 1,
                                      uint8_t(target_port >> 8), uint8_t(target_port)};
        socks.insert(socks.end(), tail.begin(), tail.end());

        m::SessionMetadata metadata;
        metadata.protocol = m::OpenSessionRequest;
        metadata.timestamp_minutes = minutes_now();
        metadata.session_id = session_id;
        metadata.sequence = next_seq_++;
        metadata.payload_length = uint16_t(socks.size());
        metadata.suffix_length = 5;

        auto encoded = m::encode_session_metadata(metadata);
        std::vector<uint8_t> sealed_meta, sealed_payload;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        if (!aead_->seal(nonce_.data(), socks, sealed_payload)) return false;
        m::increment_nonce(nonce_);

        std::vector<uint8_t> out = first_nonce_;
        out.insert(out.end(), sealed_meta.begin(), sealed_meta.end());
        out.insert(out.end(), sealed_payload.begin(), sealed_payload.end());
        out.insert(out.end(), 5, 0xaa);
        return write_all(fd_, out.data(), out.size());
    }

    bool open_udp_associate_session(uint32_t session_id) {
        nonce_.resize(m::NONCE_LEN);
        ::getentropy(nonce_.data(), nonce_.size());
        m::apply_user_hint(nonce_, username_);
        first_nonce_ = nonce_;

        std::vector<uint8_t> socks = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};

        m::SessionMetadata metadata;
        metadata.protocol = m::OpenSessionRequest;
        metadata.timestamp_minutes = minutes_now();
        metadata.session_id = session_id;
        metadata.sequence = next_seq_++;
        metadata.payload_length = uint16_t(socks.size());
        metadata.suffix_length = 2;

        auto encoded = m::encode_session_metadata(metadata);
        std::vector<uint8_t> sealed_meta, sealed_payload;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        if (!aead_->seal(nonce_.data(), socks, sealed_payload)) return false;
        m::increment_nonce(nonce_);

        std::vector<uint8_t> out = first_nonce_;
        out.insert(out.end(), sealed_meta.begin(), sealed_meta.end());
        out.insert(out.end(), sealed_payload.begin(), sealed_payload.end());
        out.insert(out.end(), 2, 0xbb);
        return write_all(fd_, out.data(), out.size());
    }

    bool send_ack(uint32_t session_id, uint32_t unack_seq) {
        m::DataMetadata meta{};
        meta.protocol = m::AckClientToServer;
        meta.timestamp_minutes = minutes_now();
        meta.session_id = session_id;
        meta.sequence = 0;
        meta.unack_sequence = unack_seq;
        meta.window_size = 4096;
        meta.prefix_length = 2;
        meta.payload_length = 0;
        meta.suffix_length = 3;
        auto encoded = m::encode_data_metadata(meta);
        std::vector<uint8_t> sealed_meta;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        // Empty payload MUST NOT be sealed or advance nonce!
        std::vector<uint8_t> out = sealed_meta;
        out.insert(out.end(), 2, 0x11);
        out.insert(out.end(), 3, 0x22);
        return write_all(fd_, out.data(), out.size());
    }

    bool send_data(uint32_t session_id, const std::vector<uint8_t>& payload,
                   uint8_t fragment_number = 0) {
        m::DataMetadata meta{};
        meta.protocol = m::DataClientToServer;
        meta.timestamp_minutes = minutes_now();
        meta.session_id = session_id;
        meta.sequence = next_seq_++;
        meta.window_size = 4096;
        meta.fragment_number = fragment_number;
        meta.prefix_length = 3;
        meta.payload_length = uint16_t(payload.size());
        meta.suffix_length = 4;

        auto encoded = m::encode_data_metadata(meta);
        std::vector<uint8_t> sealed_meta, sealed_payload;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        if (!payload.empty()) {
            if (!aead_->seal(nonce_.data(), payload, sealed_payload)) return false;
            m::increment_nonce(nonce_);
        }
        std::vector<uint8_t> out = sealed_meta;
        out.insert(out.end(), 3, 0x33);
        out.insert(out.end(), sealed_payload.begin(), sealed_payload.end());
        out.insert(out.end(), 4, 0x44);
        return write_all(fd_, out.data(), out.size());
    }

    bool send_low_entropy_data(uint32_t session_id, const std::vector<uint8_t>& plain) {
        m::DataMetadata meta{};
        meta.protocol = m::DataClientToServerLowEntropy;
        meta.timestamp_minutes = minutes_now();
        meta.session_id = session_id;
        meta.sequence = next_seq_++;
        meta.window_size = 4096;
        meta.fragment_number = 0;
        meta.prefix_length = 4;
        meta.extracted_length = uint16_t(plain.size());
        meta.low_entropy_mode = 1;
        meta.low_entropy_mask = 0x0f0f0f0fU;
        meta.mask_rotation = 3;
        auto exp_len = m::low_entropy_encoded_len(plain.size(), meta.low_entropy_mode);
        if (!exp_len.has_value()) return false;
        meta.payload_length = *exp_len;
        meta.suffix_length = 6;

        auto encoded = m::encode_data_metadata(meta);
        std::vector<uint8_t> sealed_meta, raw_sealed;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        if (!aead_->seal(nonce_.data(), plain, raw_sealed)) return false;
        m::increment_nonce(nonce_);

        // Expand ciphertext portion only; keep trailing 16-byte Poly1305 tag intact.
        auto expanded = m::low_entropy_encode(raw_sealed.data(), plain.size(),
                                              meta.low_entropy_mode, meta.low_entropy_mask,
                                              meta.mask_rotation, 1);
        if (!expanded.has_value()) return false;

        std::vector<uint8_t> out = sealed_meta;
        out.insert(out.end(), 4, 0x55);
        out.insert(out.end(), expanded->begin(), expanded->end());
        out.insert(out.end(), raw_sealed.end() - ptrdiff_t(m::TAG_LEN), raw_sealed.end());
        out.insert(out.end(), 6, 0x66);
        return write_all(fd_, out.data(), out.size());
    }

    bool send_close_session(uint32_t session_id) {
        m::SessionMetadata meta{};
        meta.protocol = m::CloseSessionRequest;
        meta.timestamp_minutes = minutes_now();
        meta.session_id = session_id;
        meta.sequence = next_seq_++;
        meta.status = 0;
        meta.payload_length = 0;
        meta.suffix_length = 2;
        auto encoded = m::encode_session_metadata(meta);
        std::vector<uint8_t> sealed_meta;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        m::increment_nonce(nonce_);
        sealed_meta.insert(sealed_meta.end(), 2, 0x77);
        return write_all(fd_, sealed_meta.data(), sealed_meta.size());
    }

    bool read_next_segment(uint8_t& out_protocol, std::vector<uint8_t>& out_payload) {
        out_payload.clear();
        if (down_nonce_.empty()) {
            down_nonce_.resize(m::NONCE_LEN);
            if (!read_exact(fd_, down_nonce_.data(), down_nonce_.size())) return false;
            assert(m::check_user_hint(down_nonce_.data(), username_));
        }
        uint8_t meta_sealed[m::METADATA_LEN + m::TAG_LEN];
        if (!read_exact(fd_, meta_sealed, sizeof(meta_sealed))) return false;
        std::vector<uint8_t> meta_plain;
        if (!aead_->open(down_nonce_.data(), meta_sealed, sizeof(meta_sealed), meta_plain)) {
            return false;
        }
        m::increment_nonce(down_nonce_);
        out_protocol = meta_plain[0];

        if (m::is_session_protocol(out_protocol)) {
            auto sess = m::decode_session_metadata(meta_plain.data(), meta_plain.size());
            if (!sess.has_value()) return false;
            if (sess->protocol == m::OpenSessionResponse && sess->status != 0) return false;
            if (sess->payload_length > 0) {
                std::vector<uint8_t> sealed(size_t(sess->payload_length) + m::TAG_LEN);
                if (!read_exact(fd_, sealed.data(), sealed.size())) return false;
                if (!aead_->open(down_nonce_.data(), sealed, out_payload)) return false;
                m::increment_nonce(down_nonce_);
            }
            if (sess->suffix_length > 0) {
                std::vector<uint8_t> pad(sess->suffix_length);
                if (!read_exact(fd_, pad.data(), pad.size())) return false;
            }
            return true;
        }

        auto data = m::decode_data_metadata(meta_plain.data(), meta_plain.size());
        if (!data.has_value()) return false;
        if (data->prefix_length > 0) {
            std::vector<uint8_t> pad(data->prefix_length);
            if (!read_exact(fd_, pad.data(), pad.size())) return false;
        }
        if (data->payload_length > 0) {
            std::vector<uint8_t> sealed(size_t(data->payload_length) + m::TAG_LEN);
            if (!read_exact(fd_, sealed.data(), sealed.size())) return false;
            if (m::is_low_entropy_protocol(data->protocol)) {
                auto collapsed = m::low_entropy_decode(
                    sealed.data(), data->payload_length, data->extracted_length,
                    data->low_entropy_mode, data->low_entropy_mask, data->mask_rotation);
                if (!collapsed.has_value()) return false;
                collapsed->insert(collapsed->end(), sealed.end() - ptrdiff_t(m::TAG_LEN),
                                  sealed.end());
                if (!aead_->open(down_nonce_.data(), *collapsed, out_payload)) return false;
            } else {
                if (!aead_->open(down_nonce_.data(), sealed, out_payload)) return false;
            }
            m::increment_nonce(down_nonce_);
        }
        if (data->suffix_length > 0) {
            std::vector<uint8_t> pad(data->suffix_length);
            if (!read_exact(fd_, pad.data(), pad.size())) return false;
        }
        return true;
    }

    std::vector<uint8_t> collect_data_bytes(size_t wanted) {
        std::vector<uint8_t> buf;
        while (buf.size() < wanted) {
            uint8_t proto = 0;
            std::vector<uint8_t> payload;
            if (!read_next_segment(proto, payload)) return {};
            if (m::is_data_protocol(proto)) {
                buf.insert(buf.end(), payload.begin(), payload.end());
            }
        }
        return buf;
    }

private:
    std::string username_;
    std::vector<uint8_t> key_;
    std::unique_ptr<m::Aead> aead_;
    int fd_{-1};
    uint32_t next_seq_{0};
    std::vector<uint8_t> first_nonce_;
    std::vector<uint8_t> nonce_;
    std::vector<uint8_t> down_nonce_;
};

class FailoverUserStream : public InboundStream {
public:
    explicit FailoverUserStream(std::string payload) : payload_(std::move(payload)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (read_pos_ >= payload_.size()) return 0;
        size_t n = std::min(capacity, payload_.size() - read_pos_);
        std::memcpy(buffer, payload_.data() + read_pos_, n);
        read_pos_ += n;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        received_.append(reinterpret_cast<const char*>(data), length);
        return length;
    }

    void report_connect(bool ok) override {
        std::lock_guard<std::mutex> lock(mutex_);
        connected_ = ok;
    }

    bool connected() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return connected_;
    }

    size_t bytes_consumed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return read_pos_;
    }

    std::string received() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

private:
    mutable std::mutex mutex_;
    std::string payload_;
    size_t read_pos_{0};
    std::string received_;
    bool connected_{false};
};

}  // namespace

int main() {
    uint16_t echo_port = start_tcp_echo(false);
    uint16_t oneshot_echo_port = start_tcp_echo(true);
    uint16_t udp_echo_port = start_udp_echo();

    Stats server_stats;
    Outbound server_outbound;
    {
        DnsConfig dns_cfg;
        dns_cfg.hosts["mieru-echo.test"] = {"127.0.0.1"};
        server_outbound.set_dns(std::make_shared<DnsResolver>(dns_cfg));
    }

    uint16_t mieru_tcp_port = free_tcp_port(AF_INET);
    MieruInbound inbound("mieru-node", server_outbound, server_stats);
    assert(inbound.add_user({"alice@example", "alice", "secret-pass"}));
    assert(inbound.listen("127.0.0.1", mieru_tcp_port));

    // 1. Official raw wire TCP client: SOCKS5 reply + multi-fragment + low-entropy + close + replay.
    std::vector<uint8_t> captured_nonce;
    {
        RawMieruTcpClient client(mieru_tcp_port, "alice", "secret-pass");
        const std::vector<uint8_t> tail = {'m', 'p', 'i', 'n', 'g'};
        assert(client.open_session(7, echo_port, tail));
        captured_nonce = client.initial_nonce();

        // Expect OpenSessionResponse first, then 10-byte inner SOCKS5 reply + echoed tail.
        uint8_t proto = 0;
        std::vector<uint8_t> seg;
        assert(client.read_next_segment(proto, seg));
        assert(proto == m::OpenSessionResponse);

        const std::vector<uint8_t> kSocks5Ok = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        auto first_bytes = client.collect_data_bytes(kSocks5Ok.size() + tail.size());
        assert(first_bytes.size() == kSocks5Ok.size() + tail.size());
        assert(std::equal(kSocks5Ok.begin(), kSocks5Ok.end(), first_bytes.begin()));
        assert(std::equal(tail.begin(), tail.end(),
                          first_bytes.begin() + ptrdiff_t(kSocks5Ok.size())));

        // Empty-payload ACK must not desynchronize the implicit nonce stream.
        assert(client.send_ack(7, 1));

        // Multi-fragment data: fragment_number=1 ("multi-") + fragment_number=0 ("frag").
        const std::vector<uint8_t> frag1 = {'m', 'u', 'l', 't', 'i', '-'};
        const std::vector<uint8_t> frag0 = {'f', 'r', 'a', 'g'};
        assert(client.send_data(7, frag1, /*fragment_number=*/1));
        assert(client.send_data(7, frag0, /*fragment_number=*/0));
        auto frag_reply = client.collect_data_bytes(frag1.size() + frag0.size());
        std::vector<uint8_t> expected_frag = frag1;
        expected_frag.insert(expected_frag.end(), frag0.begin(), frag0.end());
        assert(frag_reply == expected_frag);

        // Low-entropy DataClientToServerLowEntropy segment with padding & rotation.
        const std::vector<uint8_t> le_msg = {'l', 'o', 'w', '-', 'e', 'n', 't', 'r', 'o', 'p', 'y'};
        assert(client.send_low_entropy_data(7, le_msg));
        auto le_reply = client.collect_data_bytes(le_msg.size());
        assert(le_reply == le_msg);

        // CloseSessionRequest -> CloseSessionResponse.
        assert(client.send_close_session(7));
        bool saw_close_resp = false;
        for (int tries = 0; tries < 8; ++tries) {
            uint8_t p = 0;
            std::vector<uint8_t> s;
            if (!client.read_next_segment(p, s)) break;
            if (p == m::CloseSessionResponse) {
                saw_close_resp = true;
                break;
            }
        }
        assert(saw_close_resp);
    }

    // Wrong password: server silently drops without replying.
    {
        RawMieruTcpClient bad(mieru_tcp_port, "alice", "wrong-pass");
        assert(bad.open_session(8, echo_port, {'x'}));
        struct timeval tv{1, 0};
        ::setsockopt(bad.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint8_t byte = 0;
        assert(::recv(bad.fd(), &byte, 1, 0) <= 0);
    }

    // Replay of the exact same initial nonce on a second connection is rejected.
    {
        RawMieruTcpClient replay(mieru_tcp_port, "alice", "secret-pass");
        assert(replay.open_session(9, echo_port, {'r'}, &captured_nonce));
        struct timeval tv{1, 0};
        ::setsockopt(replay.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint8_t byte = 0;
        assert(::recv(replay.fd(), &byte, 1, 0) <= 0);
    }

    // 2. MieruInbound <-> make_mieru_landing TCP (domain ATYP=0x03, large payload, multiplexing).
    {
        auto land = make_mieru_landing(MieruLandingConfig{
            "127.0.0.1",
            mieru_tcp_port,
            Transport::Tcp,
            "alice",
            "secret-pass",
            nullptr,
        });

        // Domain target resolved only on server_outbound ("mieru-echo.test").
        auto stream = land(Destination{"mieru-echo.test", echo_port, Transport::Tcp});
        assert(stream != nullptr);

        std::vector<uint8_t> big(512 * 1024 + 97);
        for (size_t i = 0; i < big.size(); ++i) big[i] = uint8_t((i * 31 + 7) & 0xff);
        std::thread writer([&]() { write_stream_all(*stream, big.data(), big.size()); });
        std::vector<uint8_t> echoed(big.size());
        read_stream_exact(*stream, echoed.data(), echoed.size());
        writer.join();
        assert(echoed == big);

        // While `stream` is still open on the multiplexed link, a second dial
        // to a closed TCP target fails cleanly via inner SOCKS5 reply without
        // breaking `stream`!
        uint16_t closed_port = free_tcp_port(AF_INET);
        bool threw_closed = false;
        try {
            (void)land(Destination{"127.0.0.1", closed_port, Transport::Tcp});
        } catch (const OpenError&) {
            threw_closed = true;
        }
        assert(threw_closed);

        const std::string after_fail = "still-alive-after-sibling-fail";
        write_stream_all(*stream, reinterpret_cast<const uint8_t*>(after_fail.data()),
                         after_fail.size());
        std::vector<uint8_t> after_echo(after_fail.size());
        read_stream_exact(*stream, after_echo.data(), after_echo.size());
        assert(std::string(after_echo.begin(), after_echo.end()) == after_fail);
        stream->close_write();
        stream.reset();

        // 4 concurrent sessions multiplexed over the same MieruLandingConfig dialer.
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                auto s = land(Destination{"mieru-echo.test", echo_port, Transport::Tcp});
                assert(s != nullptr);
                std::vector<uint8_t> msg(4096, uint8_t(0x20 + t));
                write_stream_all(*s, msg.data(), msg.size());
                std::vector<uint8_t> got(msg.size());
                read_stream_exact(*s, got.data(), got.size());
                assert(got == msg);
            });
        }
        for (auto& w : workers) w.join();
    }

    // 3. MieruInbound <-> make_mieru_landing UDP (inner SOCKS5 0x03 framed UDP ASSOCIATE).
    {
        auto land = make_mieru_landing(MieruLandingConfig{
            "127.0.0.1",
            mieru_tcp_port,
            Transport::Tcp,
            "alice",
            "secret-pass",
            nullptr,
        });
        auto udp_stream = land(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
        assert(udp_stream != nullptr);

        for (size_t dgram_len : {size_t(32), size_t(512), size_t(2400)}) {
            std::vector<uint8_t> dgram(dgram_len);
            for (size_t i = 0; i < dgram_len; ++i) dgram[i] = uint8_t((i * 17 + dgram_len) & 0xff);
            assert(udp_stream->write(dgram.data(), dgram.size()) == dgram.size());
            std::vector<uint8_t> buf(4096);
            size_t n = udp_stream->read(buf.data(), buf.size());
            assert(n == dgram.size());
            buf.resize(n);
            assert(buf == dgram);
        }
    }

    // 4. MieruInbound::listen_udp <-> make_mieru_landing(Transport::Udp) outer UDP carrier.
    uint16_t mieru_udp_port = free_udp_port(AF_INET);
    assert(inbound.listen_udp("127.0.0.1", mieru_udp_port));
    {
        auto udp_land = make_mieru_landing(MieruLandingConfig{
            "127.0.0.1",
            mieru_udp_port,
            Transport::Udp,
            "alice",
            "secret-pass",
            nullptr,
        });

        // Inner TCP over mieru UDP outer transport (multi-segment reliable window).
        {
            auto tcp_over_udp =
                udp_land(Destination{"mieru-echo.test", echo_port, Transport::Tcp});
            assert(tcp_over_udp != nullptr);
            std::vector<uint8_t> payload(16 * 1024);
            for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t((i * 13 + 3) & 0xff);
            std::thread writer([&]() {
                write_stream_all(*tcp_over_udp, payload.data(), payload.size());
            });
            std::vector<uint8_t> got(payload.size());
            read_stream_exact(*tcp_over_udp, got.data(), got.size());
            writer.join();
            assert(got == payload);
        }

        // Inner UDP over mieru UDP outer transport.
        {
            auto udp_over_udp =
                udp_land(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
            assert(udp_over_udp != nullptr);
            std::vector<uint8_t> dgram(900, 0x5a);
            assert(udp_over_udp->write(dgram.data(), dgram.size()) == dgram.size());
            std::vector<uint8_t> buf(2048);
            size_t n = udp_over_udp->read(buf.data(), buf.size());
            assert(n == dgram.size());
            buf.resize(n);
            assert(buf == dgram);
        }
    }

    // 5. Outbound landing policy failover: [wrong_creds_mieru, good_mieru].
    {
        Outbound client_outbound;
        client_outbound.add_landing_endpoint(
            {"bad-mieru",
             make_mieru_landing(MieruLandingConfig{
                 "127.0.0.1", mieru_tcp_port, Transport::Tcp, "alice", "wrong-secret", nullptr})});
        client_outbound.add_landing_endpoint(
            {"good-mieru",
             make_mieru_landing(MieruLandingConfig{
                 "127.0.0.1", mieru_tcp_port, Transport::Tcp, "alice", "secret-pass", nullptr})});
        client_outbound.add_landing_policy({"mieru-pool", {"bad-mieru", "good-mieru"}});
        client_outbound.set_default_landing_policy("mieru-pool");

        auto user = std::make_shared<FailoverUserStream>("failover-mieru-payload");
        Handoff flow{"entry-node",
                     "u@test",
                     Destination{"mieru-echo.test", oneshot_echo_port, Transport::Tcp},
                     user};
        Stats client_stats;
        std::vector<Rule> no_rules;
        assert(client_outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Landing,
                                        client_stats, std::nullopt));
        assert(user->connected());
        assert(user->received() == "failover-mieru-payload");
    }

    // 6. IPv6 (::1) MieruInbound <-> make_mieru_landing (when IPv6 loopback is available).
    if (uint16_t v6_port = free_tcp_port(AF_INET6); v6_port != 0) {
        MieruInbound v6_inbound("mieru-v6", server_outbound, server_stats);
        assert(v6_inbound.add_user({"v6@example", "v6user", "v6-pass"}));
        if (v6_inbound.listen("::1", v6_port, Transport::Tcp)) {
            auto v6_land = make_mieru_landing(MieruLandingConfig{
                "::1", v6_port, Transport::Tcp, "v6user", "v6-pass", nullptr});
            auto s = v6_land(Destination{"mieru-echo.test", echo_port, Transport::Tcp});
            assert(s != nullptr);
            const std::string msg = "ipv6-mieru-ok";
            write_stream_all(*s, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
            std::vector<uint8_t> got(msg.size());
            read_stream_exact(*s, got.data(), got.size());
            assert(std::string(got.begin(), got.end()) == msg);
        }
    }

    // 7. P0 + P1 regressions:
    //    7a. Unauthenticated UDP flood must NOT evict valid NonceReplayFilter entries.
    //    7b. UDP close_session keeps in-flight flights_ retransmission alive.
    //    7c. Early DataServerToClient before OpenSessionResponse opens client session cleanly.
    //    7d. UDP zero-window advertisement followed by proactive recovery ACK on pipe drain.
    {
        auto hashed_alice = m::hash_password("secret-pass", "alice");
        const uint64_t alice_win0 = m::rounded_time_window(unix_now());
        struct MultiWinAead {
            std::vector<std::unique_ptr<m::Aead>> wins;
            bool open_to(const uint8_t* nonce, const uint8_t* ct, size_t ct_len,
                         uint8_t* out) const {
                for (const auto& a : wins) {
                    if (a->open_to(nonce, ct, ct_len, out)) return true;
                }
                return false;
            }
            bool seal_to(const uint8_t* nonce, const uint8_t* pt, size_t pt_len,
                         uint8_t* out) const {
                return wins[0]->seal_to(nonce, pt, pt_len, out);
            }
        } alice_aead;
        for (int64_t d : {int64_t(0), int64_t(120), int64_t(-120), int64_t(240)}) {
            uint8_t sr[m::KEY_LEN];
            m::time_salt_for_window(static_cast<uint64_t>(int64_t(alice_win0) + d), sr);
            auto k = m::derive_key(hashed_alice, std::vector<uint8_t>(sr, sr + m::KEY_LEN));
            alice_aead.wins.push_back(std::make_unique<m::Aead>(k));
        }

        auto build_udp_pkt = [&](const uint8_t meta32[m::METADATA_LEN], const uint8_t* payload,
                                 size_t payload_len, uint8_t out_nonce[m::NONCE_LEN]) {
            assert(::getentropy(out_nonce, m::NONCE_LEN) == 0);
            m::apply_user_hint(out_nonce, "alice");
            std::vector<uint8_t> pkt(m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                                     (payload_len > 0 ? payload_len + m::TAG_LEN : 0));
            std::memcpy(pkt.data(), out_nonce, m::NONCE_LEN);
            assert(alice_aead.seal_to(out_nonce, meta32, m::METADATA_LEN, pkt.data() + m::NONCE_LEN));
            if (payload_len > 0) {
                assert(alice_aead.seal_to(out_nonce, payload, payload_len,
                                          pkt.data() + m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN));
            }
            return pkt;
        };

        // 7a. Post-AEAD NonceReplayFilter survives 20,000 unauthenticated UDP flood packets.
        {
            int cfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(cfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(cfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::vector<uint8_t> socks_req = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
                                              uint8_t(echo_port >> 8), uint8_t(echo_port)};
            m::SessionMetadata om;
            om.protocol = m::OpenSessionRequest;
            om.timestamp_minutes = minutes_now();
            om.session_id = 4242;
            om.sequence = 0;
            om.payload_length = static_cast<uint16_t>(socks_req.size());
            uint8_t ometa[m::METADATA_LEN];
            m::encode_session_metadata_to(om, ometa);
            uint8_t valid_nonce[m::NONCE_LEN];
            auto open_pkt = build_udp_pkt(ometa, socks_req.data(), socks_req.size(), valid_nonce);
            assert(::send(cfd, open_pkt.data(), open_pkt.size(), 0) ==
                   static_cast<ssize_t>(open_pkt.size()));

            // Wait for server response confirming session opened & nonce recorded.
            struct pollfd pfd{cfd, POLLIN, 0};
            assert(::poll(&pfd, 1, 2000) > 0);
            uint8_t rbuf[2048];
            while (::poll(&pfd, 1, 50) > 0) {
                (void)::recv(cfd, rbuf, sizeof(rbuf), 0);
            }

            // Close session 4242 cleanly so it is no longer an active session.
            m::SessionMetadata cm;
            cm.protocol = m::CloseSessionRequest;
            cm.timestamp_minutes = minutes_now();
            cm.session_id = 4242;
            cm.sequence = 1;
            uint8_t cmeta[m::METADATA_LEN];
            m::encode_session_metadata_to(cm, cmeta);
            uint8_t cnonce[m::NONCE_LEN];
            auto close_pkt = build_udp_pkt(cmeta, nullptr, 0, cnonce);
            assert(::send(cfd, close_pkt.data(), close_pkt.size(), 0) ==
                   static_cast<ssize_t>(close_pkt.size()));
            while (::poll(&pfd, 1, 100) > 0) {
                (void)::recv(cfd, rbuf, sizeof(rbuf), 0);
            }

            // Flood 20,000 unauthenticated garbage UDP packets (> old 16,384 table limit).
            int ffd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(ffd >= 0);
            uint8_t junk[80]{};
            for (uint32_t i = 0; i < 20000; ++i) {
                std::memcpy(junk, &i, sizeof(i));
                junk[4] = 0xDE;
                junk[5] = 0xAD;
                (void)::sendto(ffd, junk, sizeof(junk), 0,
                               reinterpret_cast<sockaddr*>(&srv), sizeof(srv));
            }
            ::close(ffd);
            std::this_thread::sleep_for(std::chrono::milliseconds(50));

            // Drain any stale retransmits before replaying the original OpenSessionRequest.
            while (::poll(&pfd, 1, 50) > 0) {
                (void)::recv(cfd, rbuf, sizeof(rbuf), 0);
            }

            // Replay the EXACT SAME 16-byte nonce prefix with a DIFFERENT session_id (4243,
            // not in `retired_`): ONLY NonceReplayFilter can reject it, proving the 20,000
            // garbage UDP packets did NOT evict valid nonces!
            m::SessionMetadata om2 = om;
            om2.session_id = 4243;
            uint8_t ometa2[m::METADATA_LEN];
            m::encode_session_metadata_to(om2, ometa2);
            std::vector<uint8_t> replay_pkt(m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                                            socks_req.size() + m::TAG_LEN);
            std::memcpy(replay_pkt.data(), valid_nonce, m::NONCE_LEN);
            assert(alice_aead.seal_to(valid_nonce, ometa2, m::METADATA_LEN,
                                      replay_pkt.data() + m::NONCE_LEN));
            assert(alice_aead.seal_to(valid_nonce, socks_req.data(), socks_req.size(),
                                      replay_pkt.data() + m::NONCE_LEN + m::METADATA_LEN +
                                          m::TAG_LEN));
            ::close(cfd);

            // Send the replay from a fresh UDP socket so stale retransmits of session 4242
            // cannot confound poll(), and verify port-independent replay rejection.
            int cfd2 = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(cfd2 >= 0);
            assert(::connect(cfd2, reinterpret_cast<const sockaddr*>(&srv),
                             sizeof(srv)) == 0);
            assert(::send(cfd2, replay_pkt.data(), replay_pkt.size(), 0) ==
                   static_cast<ssize_t>(replay_pkt.size()));
            pollfd pfd2{cfd2, POLLIN, 0};
            assert(::poll(&pfd2, 1, 200) == 0);
            ::close(cfd2);

            // Legitimate new session still works cleanly after the flood.
            auto post_flood = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", mieru_udp_port, Transport::Udp, "alice", "secret-pass", nullptr});
            auto s = post_flood(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s != nullptr);
            const std::string ok_msg = "post-flood-ok";
            write_stream_all(*s, reinterpret_cast<const uint8_t*>(ok_msg.data()), ok_msg.size());
            std::vector<uint8_t> got(ok_msg.size());
            read_stream_exact(*s, got.data(), got.size());
            assert(std::string(got.begin(), got.end()) == ok_msg);
        }

        // 7b. Reliable UDP close_session keeps in-flight retransmission alive:
        //     drop the first DataServerToClient payload packet sent right before server closes.
        {
            int pfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(pfd >= 0);
            sockaddr_in paddr{};
            paddr.sin_family = AF_INET;
            paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            paddr.sin_port = 0;
            assert(::bind(pfd, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0);
            socklen_t plen = sizeof(paddr);
            assert(::getsockname(pfd, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
            uint16_t proxy_port = ntohs(paddr.sin_port);

            int sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(sfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::atomic<bool> stop_proxy{false};
            std::atomic<bool> dropped_data{false};
            std::thread proxy([pfd, sfd, &stop_proxy, &dropped_data, &alice_aead]() {
                sockaddr_in client_sa{};
                socklen_t client_len = 0;
                int server_data_seen = 0;
                uint8_t buf[65536];
                while (!stop_proxy.load(std::memory_order_acquire)) {
                    struct pollfd pfds[2] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0}};
                    int pr = ::poll(pfds, 2, 50);
                    if (pr <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        ssize_t n = ::recvfrom(pfd, buf, sizeof(buf), 0,
                                               reinterpret_cast<sockaddr*>(&from), &flen);
                        if (n > 0) {
                            client_sa = from;
                            client_len = flen;
                            (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                        }
                    }
                    if (pfds[1].revents & POLLIN) {
                        ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
                        if (n > 0 && client_len > 0) {
                            uint8_t meta[m::METADATA_LEN];
                            bool drop = false;
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta)) {
                                if (m::is_data_protocol(meta[0])) {
                                    ++server_data_seen;
                                    // 1st DataServerToClient is the 10B SOCKS5 reply;
                                    // 2nd DataServerToClient is the oneshot echo payload right before close_session(true)!
                                    if (server_data_seen == 2 && !dropped_data.exchange(true)) {
                                        drop = true;
                                    }
                                }
                            }
                            if (!drop) {
                                (void)::sendto(pfd, buf, static_cast<size_t>(n), 0,
                                               reinterpret_cast<sockaddr*>(&client_sa), client_len);
                            }
                        }
                    }
                }
            });

            {
                auto land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", proxy_port, Transport::Udp, "alice", "secret-pass", nullptr});
                auto s = land(Destination{"127.0.0.1", oneshot_echo_port, Transport::Tcp});
                assert(s != nullptr);
                const std::string payload = "retransmit-while-closing-ok";
                write_stream_all(*s, reinterpret_cast<const uint8_t*>(payload.data()),
                                 payload.size());
                std::vector<uint8_t> got(payload.size());
                read_stream_exact(*s, got.data(), got.size());
                assert(std::string(got.begin(), got.end()) == payload);
            }
            assert(dropped_data.load());
            stop_proxy.store(true, std::memory_order_release);
            proxy.join();
            ::close(sfd);
            ::close(pfd);
        }

        // 7c. Early DataServerToClient before OpenSessionResponse:
        //     drop server's OpenSessionResponse (and initial AckServerToClient) so
        //     DataServerToClient arrives first on the client UDP landing.
        {
            int pfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(pfd >= 0);
            sockaddr_in paddr{};
            paddr.sin_family = AF_INET;
            paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            paddr.sin_port = 0;
            assert(::bind(pfd, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0);
            socklen_t plen = sizeof(paddr);
            assert(::getsockname(pfd, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
            uint16_t proxy_port = ntohs(paddr.sin_port);

            int sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(sfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::atomic<bool> stop_proxy{false};
            std::atomic<bool> dropped_open_resp{false};
            std::thread proxy([pfd, sfd, &stop_proxy, &dropped_open_resp, &alice_aead]() {
                sockaddr_in client_sa{};
                socklen_t client_len = 0;
                bool forwarded_first_data = false;
                uint8_t buf[65536];
                while (!stop_proxy.load(std::memory_order_acquire)) {
                    struct pollfd pfds[2] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0}};
                    int pr = ::poll(pfds, 2, 50);
                    if (pr <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        ssize_t n = ::recvfrom(pfd, buf, sizeof(buf), 0,
                                               reinterpret_cast<sockaddr*>(&from), &flen);
                        if (n > 0) {
                            client_sa = from;
                            client_len = flen;
                            (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                        }
                    }
                    if (pfds[1].revents & POLLIN) {
                        ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
                        if (n > 0 && client_len > 0) {
                            uint8_t meta[m::METADATA_LEN];
                            bool drop = false;
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta)) {
                                if (meta[0] == m::OpenSessionResponse) {
                                    dropped_open_resp.store(true, std::memory_order_release);
                                    drop = true;
                                } else if (!forwarded_first_data &&
                                           meta[0] == m::AckServerToClient) {
                                    drop = true;
                                } else if (m::is_data_protocol(meta[0])) {
                                    forwarded_first_data = true;
                                }
                            }
                            if (!drop) {
                                (void)::sendto(pfd, buf, static_cast<size_t>(n), 0,
                                               reinterpret_cast<sockaddr*>(&client_sa), client_len);
                            }
                        }
                    }
                }
            });

            {
                auto land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", proxy_port, Transport::Udp, "alice", "secret-pass", nullptr});
                auto s = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(s != nullptr);
                const std::string payload = "early-data-before-open-resp-ok";
                write_stream_all(*s, reinterpret_cast<const uint8_t*>(payload.data()),
                                 payload.size());
                std::vector<uint8_t> got(payload.size());
                read_stream_exact(*s, got.data(), got.size());
                assert(std::string(got.begin(), got.end()) == payload);
            }
            assert(dropped_open_resp.load());
            stop_proxy.store(true, std::memory_order_release);
            proxy.join();
            ::close(sfd);
            ::close(pfd);
        }

        // 7d. UDP zero-window advertisement & proactive recovery ACK when pipe drains below 50%.
        {
            int sink_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(sink_lfd >= 0);
            int yes = 1;
            ::setsockopt(sink_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            int small_rcv = 4096;
            ::setsockopt(sink_lfd, SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv));
            sockaddr_in saddr{};
            saddr.sin_family = AF_INET;
            saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            saddr.sin_port = 0;
            assert(::bind(sink_lfd, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr)) == 0);
            assert(::listen(sink_lfd, 4) == 0);
            socklen_t slen = sizeof(saddr);
            assert(::getsockname(sink_lfd, reinterpret_cast<sockaddr*>(&saddr), &slen) == 0);
            uint16_t sink_port = ntohs(saddr.sin_port);

            std::atomic<bool> release_sink{false};
            std::atomic<bool> stop_sink{false};
            std::thread sink_thread([sink_lfd, &release_sink, &stop_sink]() {
                int cfd = ::accept(sink_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    while (!release_sink.load(std::memory_order_acquire) &&
                           !stop_sink.load(std::memory_order_acquire)) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                    uint8_t drain[32768];
                    while (!stop_sink.load(std::memory_order_acquire)) {
                        struct pollfd p{cfd, POLLIN, 0};
                        if (::poll(&p, 1, 50) <= 0) continue;
                        ssize_t n = ::recv(cfd, drain, sizeof(drain), 0);
                        if (n <= 0) break;
                    }
                    ::close(cfd);
                }
                ::close(sink_lfd);
            });

            int cfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(cfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(cfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::vector<uint8_t> socks_req = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
                                              uint8_t(sink_port >> 8), uint8_t(sink_port)};
            m::SessionMetadata om;
            om.protocol = m::OpenSessionRequest;
            om.timestamp_minutes = minutes_now();
            om.session_id = 7777;
            om.sequence = 0;
            om.payload_length = static_cast<uint16_t>(socks_req.size());
            uint8_t ometa[m::METADATA_LEN];
            m::encode_session_metadata_to(om, ometa);
            uint8_t nonce[m::NONCE_LEN];
            auto open_pkt = build_udp_pkt(ometa, socks_req.data(), socks_req.size(), nonce);
            assert(::send(cfd, open_pkt.data(), open_pkt.size(), 0) ==
                   static_cast<ssize_t>(open_pkt.size()));

            // Wait briefly for OpenSessionResponse + SOCKS5 reply so sink is connected.
            uint8_t rbuf[2048];
            struct pollfd pfd{cfd, POLLIN, 0};
            assert(::poll(&pfd, 1, 2000) > 0);
            while (::poll(&pfd, 1, 50) > 0) {
                (void)::recv(cfd, rbuf, sizeof(rbuf), 0);
            }

            // Fill server pipe_ in-order (paced every 16 packets so kernel UDP never drops)
            // past 2 MiB until server advertises low/zero window (<= 4).
            std::vector<uint8_t> chunk(1024, 0x7B);
            bool saw_low_window = false;
            uint32_t seq = 1;
            uint32_t acked_seq = 1;
            for (int i = 0; i < 6000 && !saw_low_window; ++i) {
                m::DataMetadata dm;
                dm.protocol = m::DataClientToServer;
                dm.timestamp_minutes = minutes_now();
                dm.session_id = 7777;
                dm.sequence = seq++;
                dm.unack_sequence = 2;
                dm.window_size = 4096;
                dm.payload_length = static_cast<uint16_t>(chunk.size());
                uint8_t dmeta[m::METADATA_LEN];
                m::encode_data_metadata_to(dm, dmeta);
                auto dpkt = build_udp_pkt(dmeta, chunk.data(), chunk.size(), nonce);
                (void)::send(cfd, dpkt.data(), dpkt.size(), 0);

                int wait_ms = ((i & 15) == 15) ? 50 : 0;
                while (::poll(&pfd, 1, wait_ms) > 0) {
                    wait_ms = 0;
                    ssize_t n = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                    uint8_t plain_meta[m::METADATA_LEN];
                    if (n >= 72 && alice_aead.open_to(rbuf, rbuf + 24, 48, plain_meta) &&
                        plain_meta[0] == m::AckServerToClient) {
                        auto parsed = m::decode_data_metadata(plain_meta, m::METADATA_LEN);
                        if (parsed.has_value() && parsed->session_id == 7777) {
                            if (parsed->unack_sequence > acked_seq) {
                                acked_seq = parsed->unack_sequence;
                            }
                            if (parsed->window_size <= 4) {
                                saw_low_window = true;
                            }
                        }
                    }
                }
            }
            assert(saw_low_window);
            assert(acked_seq > 1);

            // Drain any already-in-flight ACKs, then release the stalled sink WITHOUT sending
            // any more client packets: server MUST proactively emit a window-update ACK!
            while (::poll(&pfd, 1, 30) > 0) {
                (void)::recv(cfd, rbuf, sizeof(rbuf), 0);
            }
            release_sink.store(true, std::memory_order_release);

            bool saw_window_recovery = false;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!saw_window_recovery && std::chrono::steady_clock::now() < deadline) {
                if (::poll(&pfd, 1, 100) <= 0) continue;
                ssize_t n = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                uint8_t plain_meta[m::METADATA_LEN];
                if (n >= 72 && alice_aead.open_to(rbuf, rbuf + 24, 48, plain_meta) &&
                    plain_meta[0] == m::AckServerToClient) {
                    auto parsed = m::decode_data_metadata(plain_meta, m::METADATA_LEN);
                    if (parsed.has_value() && parsed->session_id == 7777 &&
                        parsed->window_size > 100) {
                        saw_window_recovery = true;
                    }
                }
            }
            assert(saw_window_recovery);

            stop_sink.store(true, std::memory_order_release);
            ::close(cfd);
            sink_thread.join();
        }

        // 7e. Upstream enfein/mieru#332 (bc0d46c5 + 44524e35):
        //     256 KiB upload over UDP with ~1 in 12 data datagrams dropped, closed
        //     immediately after the final write. All 262,144 bytes MUST arrive intact
        //     (no short EOF / data loss), and CloseSessionRequest MUST wait until
        //     all prior data segments have been acknowledged.
        {
            // Target TCP collector that reads until EOF and records exact bytes received.
            int col_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(col_lfd >= 0);
            int yes = 1;
            ::setsockopt(col_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in col_addr{};
            col_addr.sin_family = AF_INET;
            col_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(col_lfd, reinterpret_cast<sockaddr*>(&col_addr), sizeof(col_addr)) == 0);
            assert(::listen(col_lfd, 4) == 0);
            socklen_t col_len = sizeof(col_addr);
            assert(::getsockname(col_lfd, reinterpret_cast<sockaddr*>(&col_addr), &col_len) == 0);
            uint16_t col_port = ntohs(col_addr.sin_port);

            std::vector<uint8_t> collected;
            std::atomic<bool> col_done{false};
            std::thread col_thread([col_lfd, &collected, &col_done]() {
                int cfd = ::accept(col_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    uint8_t b[8192];
                    for (;;) {
                        ssize_t n = ::recv(cfd, b, sizeof(b), 0);
                        if (n <= 0) break;
                        collected.insert(collected.end(), b, b + n);
                    }
                    ::close(cfd);
                }
                ::close(col_lfd);
                col_done.store(true, std::memory_order_release);
            });

            // Lossy UDP relay dropping 1 in 12 client->server data packets (first time each
            // seq is seen, plus never dropping ACKs or CloseSessionRequest).
            int pfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(pfd >= 0);
            sockaddr_in paddr{};
            paddr.sin_family = AF_INET;
            paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(pfd, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0);
            socklen_t plen = sizeof(paddr);
            assert(::getsockname(pfd, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
            uint16_t lossy_port = ntohs(paddr.sin_port);

            int sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(sfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::atomic<bool> stop_proxy{false};
            std::atomic<size_t> dropped_cnt{0};
            std::atomic<bool> close_sent_before_ack{false};
            std::thread proxy([pfd, sfd, &stop_proxy, &dropped_cnt, &close_sent_before_ack,
                               &alice_aead]() {
                sockaddr_in client_sa{};
                socklen_t client_len = 0;
                std::set<uint32_t> dropped_once;
                uint32_t max_server_unack = 0;
                uint8_t buf[65536];
                while (!stop_proxy.load(std::memory_order_acquire)) {
                    struct pollfd pfds[2] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0}};
                    int pr = ::poll(pfds, 2, 20);
                    if (pr <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        ssize_t n = ::recvfrom(pfd, buf, sizeof(buf), 0,
                                               reinterpret_cast<sockaddr*>(&from), &flen);
                        if (n > 0) {
                            client_sa = from;
                            client_len = flen;
                            bool drop = false;
                            uint8_t meta[m::METADATA_LEN];
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta)) {
                                if (m::is_data_protocol(meta[0])) {
                                    auto dm = m::decode_data_metadata(meta, m::METADATA_LEN);
                                    if (dm.has_value() && dm->sequence > 0 &&
                                        (dm->sequence % 12 == 5) &&
                                        dropped_once.insert(dm->sequence).second) {
                                        drop = true;
                                        dropped_cnt.fetch_add(1, std::memory_order_relaxed);
                                    }
                                } else if (meta[0] == m::CloseSessionRequest) {
                                    auto sm = m::decode_session_metadata(meta, m::METADATA_LEN);
                                    if (sm.has_value() && max_server_unack < sm->sequence) {
                                        close_sent_before_ack.store(true,
                                                                    std::memory_order_relaxed);
                                    }
                                }
                            }
                            if (!drop) {
                                (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                            }
                        }
                    }
                    if (pfds[1].revents & POLLIN) {
                        ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
                        if (n > 0 && client_len > 0) {
                            uint8_t meta[m::METADATA_LEN];
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta)) {
                                if (m::is_ack_protocol(meta[0]) || m::is_data_protocol(meta[0])) {
                                    auto dm = m::decode_data_metadata(meta, m::METADATA_LEN);
                                    if (dm.has_value() && dm->unack_sequence > max_server_unack) {
                                        max_server_unack = dm->unack_sequence;
                                    }
                                }
                            }
                            (void)::sendto(pfd, buf, static_cast<size_t>(n), 0,
                                           reinterpret_cast<sockaddr*>(&client_sa), client_len);
                        }
                    }
                }
            });

            std::vector<uint8_t> upload(256 * 1024);
            for (size_t i = 0; i < upload.size(); ++i) {
                upload[i] = static_cast<uint8_t>((i * 29 + 11) & 0xFF);
            }
            {
                // Keep `land` (MieruClientPool) alive while the closed session finishes
                // draining its final retransmissions asynchronously.
                auto land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", lossy_port, Transport::Udp, "alice", "secret-pass", nullptr});
                {
                    auto s = land(Destination{"127.0.0.1", col_port, Transport::Tcp});
                    assert(s != nullptr);
                    write_stream_all(*s, upload.data(), upload.size());
                    // Immediately destroy `s` -> triggers non-blocking close_session(true)!
                }
                auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
                while (!col_done.load(std::memory_order_acquire) &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
            }
            stop_proxy.store(true, std::memory_order_release);
            proxy.join();
            col_thread.join();
            ::close(sfd);
            ::close(pfd);

            assert(col_done.load());
            assert(dropped_cnt.load() >= 10);
            assert(!close_sent_before_ack.load());
            assert(collected == upload);
        }

        // 7f. Upstream enfein/mieru 44524e35: quota-exhausted CloseSessionRequest (status=1)
        //     with a sequence gap finishes immediately with clean EOF (all prior data intact,
        //     no truncation wait).
        {
            int col_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(col_lfd >= 0);
            int yes = 1;
            ::setsockopt(col_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in col_addr{};
            col_addr.sin_family = AF_INET;
            col_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(col_lfd, reinterpret_cast<sockaddr*>(&col_addr), sizeof(col_addr)) == 0);
            assert(::listen(col_lfd, 4) == 0);
            socklen_t col_len = sizeof(col_addr);
            assert(::getsockname(col_lfd, reinterpret_cast<sockaddr*>(&col_addr), &col_len) == 0);
            uint16_t col_port = ntohs(col_addr.sin_port);

            std::string received;
            std::thread col_thread([col_lfd, &received]() {
                int cfd = ::accept(col_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    char b[256];
                    for (;;) {
                        ssize_t n = ::recv(cfd, b, sizeof(b), 0);
                        if (n <= 0) break;
                        received.append(b, static_cast<size_t>(n));
                    }
                    ::close(cfd);
                }
                ::close(col_lfd);
            });

            int cfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(cfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(mieru_udp_port);
            assert(::connect(cfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::vector<uint8_t> socks_req = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
                                              uint8_t(col_port >> 8), uint8_t(col_port)};
            m::SessionMetadata om;
            om.protocol = m::OpenSessionRequest;
            om.timestamp_minutes = minutes_now();
            om.session_id = 8899;
            om.sequence = 0;
            om.payload_length = static_cast<uint16_t>(socks_req.size());
            uint8_t ometa[m::METADATA_LEN];
            m::encode_session_metadata_to(om, ometa);
            uint8_t nonce[m::NONCE_LEN];
            auto open_pkt = build_udp_pkt(ometa, socks_req.data(), socks_req.size(), nonce);
            assert(::send(cfd, open_pkt.data(), open_pkt.size(), 0) ==
                   static_cast<ssize_t>(open_pkt.size()));

            // Send seq=1 ("quota-ok"), then skip seq=2 and send CloseSessionRequest(seq=3, status=1).
            const std::string msg = "quota-ok";
            m::DataMetadata dm;
            dm.protocol = m::DataClientToServer;
            dm.timestamp_minutes = minutes_now();
            dm.session_id = 8899;
            dm.sequence = 1;
            dm.unack_sequence = 1;
            dm.window_size = 4096;
            dm.payload_length = static_cast<uint16_t>(msg.size());
            uint8_t dmeta[m::METADATA_LEN];
            m::encode_data_metadata_to(dm, dmeta);
            auto dpkt = build_udp_pkt(dmeta, reinterpret_cast<const uint8_t*>(msg.data()),
                                      msg.size(), nonce);
            assert(::send(cfd, dpkt.data(), dpkt.size(), 0) == static_cast<ssize_t>(dpkt.size()));

            m::SessionMetadata cm;
            cm.protocol = m::CloseSessionRequest;
            cm.timestamp_minutes = minutes_now();
            cm.session_id = 8899;
            cm.sequence = 3;
            cm.status = 1;  // statusQuotaExhausted
            uint8_t cmeta[m::METADATA_LEN];
            m::encode_session_metadata_to(cm, cmeta);
            auto cpkt = build_udp_pkt(cmeta, nullptr, 0, nonce);
            auto t0 = std::chrono::steady_clock::now();
            assert(::send(cfd, cpkt.data(), cpkt.size(), 0) == static_cast<ssize_t>(cpkt.size()));

            // Server MUST send CloseSessionResponse immediately without 500ms grace wait.
            bool got_close_resp = false;
            struct pollfd pfd{cfd, POLLIN, 0};
            uint8_t rbuf[2048];
            while (!got_close_resp && ::poll(&pfd, 1, 300) > 0) {
                ssize_t n = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                uint8_t pm[m::METADATA_LEN];
                if (n >= 72 && alice_aead.open_to(rbuf, rbuf + 24, 48, pm) &&
                    pm[0] == m::CloseSessionResponse) {
                    got_close_resp = true;
                }
            }
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            ::close(cfd);
            col_thread.join();
            assert(got_close_resp);
            assert(elapsed_ms < 250);
            assert(received == msg);
        }

        // 7g. Upstream enfein/mieru b99dde99: AckServerToClient alone MUST NOT open a
        //     client packet session (only OpenSessionResponse or server data opens it).
        {
            int fake_sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(fake_sfd >= 0);
            sockaddr_in faddr{};
            faddr.sin_family = AF_INET;
            faddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(fake_sfd, reinterpret_cast<sockaddr*>(&faddr), sizeof(faddr)) == 0);
            socklen_t flen = sizeof(faddr);
            assert(::getsockname(fake_sfd, reinterpret_cast<sockaddr*>(&faddr), &flen) == 0);
            uint16_t fake_port = ntohs(faddr.sin_port);

            std::atomic<bool> ack_sent{false};
            std::atomic<bool> stop_fake{false};
            std::thread fake_srv([fake_sfd, &alice_aead, &build_udp_pkt, &ack_sent, &stop_fake]() {
                uint8_t buf[2048];
                while (!stop_fake.load(std::memory_order_acquire)) {
                    struct pollfd pfd{fake_sfd, POLLIN, 0};
                    if (::poll(&pfd, 1, 50) <= 0) continue;
                    sockaddr_in cli{};
                    socklen_t clen = sizeof(cli);
                    ssize_t n = ::recvfrom(fake_sfd, buf, sizeof(buf), 0,
                                           reinterpret_cast<sockaddr*>(&cli), &clen);
                    if (n < 72) continue;
                    uint8_t pm[m::METADATA_LEN];
                    if (!alice_aead.open_to(buf, buf + 24, 48, pm)) continue;
                    if (pm[0] == m::OpenSessionRequest) {
                        auto sm = m::decode_session_metadata(pm, m::METADATA_LEN);
                        if (!sm.has_value()) continue;
                        // Reply ONLY with AckServerToClient (no OpenSessionResponse, no Data),
                        // then after 150ms send CloseSessionRequest(status=0) so dial fails cleanly.
                        m::DataMetadata ack;
                        ack.protocol = m::AckServerToClient;
                        ack.timestamp_minutes = minutes_now();
                        ack.session_id = sm->session_id;
                        ack.sequence = 0;
                        ack.unack_sequence = 1;
                        ack.window_size = 4096;
                        uint8_t ameta[m::METADATA_LEN];
                        m::encode_data_metadata_to(ack, ameta);
                        uint8_t nonce[m::NONCE_LEN];
                        auto apkt = build_udp_pkt(ameta, nullptr, 0, nonce);
                        (void)::sendto(fake_sfd, apkt.data(), apkt.size(), 0,
                                       reinterpret_cast<sockaddr*>(&cli), clen);
                        ack_sent.store(true, std::memory_order_release);

                        // Wait 120ms: client must NOT have sent any DataClientToServer!
                        std::this_thread::sleep_for(std::chrono::milliseconds(120));
                        // Now send OpenSessionResponse with non-zero status to end dial promptly.
                        m::SessionMetadata rej;
                        rej.protocol = m::OpenSessionResponse;
                        rej.timestamp_minutes = minutes_now();
                        rej.session_id = sm->session_id;
                        rej.sequence = 0;
                        rej.status = 1;
                        uint8_t rmeta[m::METADATA_LEN];
                        m::encode_session_metadata_to(rej, rmeta);
                        auto rpkt = build_udp_pkt(rmeta, nullptr, 0, nonce);
                        (void)::sendto(fake_sfd, rpkt.data(), rpkt.size(), 0,
                                       reinterpret_cast<sockaddr*>(&cli), clen);
                        break;
                    }
                }
            });

            auto land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", fake_port, Transport::Udp, "alice", "secret-pass", nullptr});
            bool dial_failed = false;
            try {
                (void)land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            } catch (const OpenError&) {
                dial_failed = true;
            }
            stop_fake.store(true, std::memory_order_release);
            fake_srv.join();
            ::close(fake_sfd);
            assert(ack_sent.load());
            assert(dial_failed);
        }
    }

    // 8. Idle timeout & thread/FD leak regression tests:
    //    8a. Unauthenticated silent TCP connection (e.g. half-open relay) is closed promptly.
    //    8b. Authenticated TCP MieruLink with 0 remaining open sessions is reaped promptly.
    //    8c. Abandoned inner UDP ASSOCIATE (0x03) session without CloseSessionRequest is reaped.
    {
        MieruInbound idle_inbound("mieru-idle", server_outbound, server_stats);
        assert(idle_inbound.add_user({"alice@kerlico", "alice", "secret-pass"}));
        idle_inbound.set_idle_timeouts(std::chrono::milliseconds(100),
                                       std::chrono::milliseconds(140),
                                       std::chrono::milliseconds(450),
                                       std::chrono::milliseconds(140));
        uint16_t idle_tcp_port = free_tcp_port(AF_INET);
        assert(idle_inbound.listen("127.0.0.1", idle_tcp_port, Transport::Tcp));

        // 8a. Raw TCP client connects and sends zero bytes -> server closes within ~100ms.
        {
            int raw_fd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(raw_fd >= 0);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(idle_tcp_port);
            assert(::connect(raw_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
            struct timeval tv{1, 0};
            ::setsockopt(raw_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            auto t0 = std::chrono::steady_clock::now();
            uint8_t byte = 0;
            ssize_t n = ::recv(raw_fd, &byte, 1, 0);
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            ::close(raw_fd);
            assert(n == 0);
            assert(elapsed_ms < 600);
        }

        // 8b. Authenticated TCP link closes all sessions -> empty link reaped within ~140ms.
        {
            RawMieruTcpClient cli(idle_tcp_port, "alice", "secret-pass");
            assert(cli.open_session(101, echo_port, {'k'}));
            uint8_t proto = 0;
            std::vector<uint8_t> seg;
            std::vector<uint8_t> rx_app;
            while (rx_app.size() < 11) {
                assert(cli.read_next_segment(proto, seg));
                if (!seg.empty()) rx_app.insert(rx_app.end(), seg.begin(), seg.end());
            }
            assert(rx_app.size() == 11 && rx_app[10] == 'k');
            assert(cli.send_close_session(101));
            // Drain CloseSessionResponse / CloseSessionRequest so session 101 is retired.
            while (cli.read_next_segment(proto, seg)) {
                if (proto == m::CloseSessionResponse) break;
            }
            struct timeval tv{2, 0};
            ::setsockopt(cli.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            auto t0 = std::chrono::steady_clock::now();
            uint8_t drain[256];
            ssize_t n = 0;
            while ((n = ::recv(cli.fd(), drain, sizeof(drain), 0)) > 0) {
            }
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            assert(n == 0);
            assert(elapsed_ms < 800);
        }

        // 8c. Abandoned inner UDP ASSOCIATE (0x03) session with no CloseSessionRequest
        //     times out via `udp_session_idle` (140ms < tcp_active_idle 450ms) and sends
        //     CloseSessionRequest, releasing the fanout worker thread!
        {
            RawMieruTcpClient cli(idle_tcp_port, "alice", "secret-pass");
            assert(cli.open_udp_associate_session(202));
            uint8_t proto = 0;
            std::vector<uint8_t> seg;
            std::vector<uint8_t> rx_app;
            while (rx_app.size() < 10) {
                assert(cli.read_next_segment(proto, seg));
                if (!seg.empty()) rx_app.insert(rx_app.end(), seg.begin(), seg.end());
            }
            assert(rx_app[0] == 5 && rx_app[1] == 0);
            // Send nothing; wait for server's udp_session_idle (140ms) to emit CloseSessionRequest!
            auto t0 = std::chrono::steady_clock::now();
            bool got_server_close = false;
            while (cli.read_next_segment(proto, seg)) {
                if (proto == m::CloseSessionRequest) {
                    got_server_close = true;
                    break;
                }
            }
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
            assert(got_server_close);
            assert(elapsed_ms < 600);
        }
    }

    // 9. Sniffed-flow (`PrebufferedStream::try_adopt_native_tcp_fd`) + `NativeRelayReactor`
    //    exact byte ordering & `Stats` uplink/downlink byte-accounting over TCP and UDP.
    {
        Stats sniff_stats;
        Outbound sniff_ob;
        NodeRoute nroute;
        nroute.sniff = true;
        nroute.default_choice = OutboundChoice::NativeV6;  // Would fail on IPv4 echo unless sniff rule hits!
        nroute.rules.push_back(Rule{{"domain:sniff-adopt.test"}, OutboundChoice::NativeV4, std::nullopt});
        sniff_ob.set_node_route("mieru-sniff-node", std::move(nroute));

        const uint16_t sn_tcp = free_tcp_port(AF_INET);
        const uint16_t sn_udp = free_udp_port(AF_INET);
        MieruInbound sn_in("mieru-sniff-node", sniff_ob, sniff_stats);
        assert(sn_in.add_user({"sn@test", "snuser", "snpass"}));
        assert(sn_in.listen("127.0.0.1", sn_tcp, Transport::Tcp));
        assert(sn_in.listen_udp("127.0.0.1", sn_udp, 1400));

        const std::string hdr = "POST /upload HTTP/1.1\r\nHost: api.sniff-adopt.test\r\n\r\n";
        std::vector<uint8_t> full_payload(hdr.begin(), hdr.end());
        for (size_t i = 0; i < 65536; ++i) {
            full_payload.push_back(static_cast<uint8_t>((i * 41 + 17) & 0xFF));
        }

        for (Transport outer : {Transport::Tcp, Transport::Udp}) {
            auto land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", (outer == Transport::Tcp) ? sn_tcp : sn_udp, outer,
                "snuser", "snpass", nullptr});
            auto s = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s != nullptr);

            std::vector<uint8_t> echoed(full_payload.size());
            std::thread rth([&]() {
                size_t got = 0;
                while (got < echoed.size()) {
                    size_t r = s->read(echoed.data() + got, echoed.size() - got);
                    assert(r > 0);
                    got += r;
                }
            });
            size_t written = 0;
            while (written < full_payload.size()) {
                const size_t step = std::min<size_t>(16384, full_payload.size() - written);
                assert(s->write(full_payload.data() + written, step) == step);
                written += step;
            }
            rth.join();
            assert(echoed == full_payload);
        }

        const uint64_t expected_bytes = static_cast<uint64_t>(full_payload.size()) * 2ULL;
        assert(sniff_stats.get("inbound>>>mieru-sniff-node>>>traffic>>>uplink") == expected_bytes);
        assert(sniff_stats.get("inbound>>>mieru-sniff-node>>>traffic>>>downlink") == expected_bytes);
        assert(sniff_stats.get("user>>>sn@test>>>traffic>>>uplink") == expected_bytes);
        assert(sniff_stats.get("user>>>sn@test>>>traffic>>>downlink") == expected_bytes);
    }

    // 10. Multi-stream high-volume zero-copy scatter/gather stress:
    //     4 multiplexed streams x 333,337 bytes (crossing 256 KiB BufferedTcpInput
    //     compactions, 4-way ::readv headroom seal_frame_inplace + partial tail,
    //     in.buf zero-copy ::writev, UDP batch8 + tail-masked SIMD, and 250us/32KiB
    //     UDP uplink micro-coalescing) with byte-exact Stats verification.
    {
        Stats zc_stats;
        Outbound zc_ob;
        NodeRoute zroute;
        zroute.sniff = false;
        zroute.default_choice = OutboundChoice::NativeV4;
        zc_ob.set_node_route("mieru-zc-node", std::move(zroute));

        const uint16_t zc_tcp = free_tcp_port(AF_INET);
        const uint16_t zc_udp = free_udp_port(AF_INET);
        MieruInbound zc_in("mieru-zc-node", zc_ob, zc_stats);
        assert(zc_in.add_user({"zc@test", "zcuser", "zcpass"}));
        assert(zc_in.listen("127.0.0.1", zc_tcp, Transport::Tcp));
        assert(zc_in.listen_udp("127.0.0.1", zc_udp, 1400));

        static constexpr size_t kStreams = 4;
        static constexpr size_t kBytesPerStream = 333337;  // non-power-of-2 > 256 KiB

        for (Transport outer : {Transport::Tcp, Transport::Udp}) {
            auto land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", (outer == Transport::Tcp) ? zc_tcp : zc_udp, outer,
                "zcuser", "zcpass", nullptr});

            std::vector<std::thread> workers;
            workers.reserve(kStreams);
            for (size_t sid = 0; sid < kStreams; ++sid) {
                workers.emplace_back([&, sid]() {
                    std::vector<uint8_t> payload(kBytesPerStream);
                    for (size_t i = 0; i < payload.size(); ++i) {
                        payload[i] = static_cast<uint8_t>(
                            ((i * 73) ^ (sid * 199) ^ (i >> 9)) & 0xFF);
                    }
                    auto s = land(
                        Destination{"127.0.0.1", echo_port, Transport::Tcp});
                    assert(s != nullptr);
                    std::vector<uint8_t> echoed(payload.size());
                    std::thread rth([&]() {
                        read_stream_exact(*s, echoed.data(), echoed.size());
                    });
                    size_t off = 0;
                    size_t chunk = 91003;  // prime write step exercises every partial boundary
                    while (off < payload.size()) {
                        const size_t step =
                            std::min(chunk, payload.size() - off);
                        write_stream_all(*s, payload.data() + off, step);
                        off += step;
                        chunk = (chunk == 91003) ? 4099 : 91003;
                    }
                    rth.join();
                    assert(echoed == payload);
                });
            }
            for (auto& w : workers) w.join();
        }

        const uint64_t expected_total =
            static_cast<uint64_t>(kStreams) * kBytesPerStream * 2ULL;
        assert(zc_stats.get("inbound>>>mieru-zc-node>>>traffic>>>uplink") ==
               expected_total);
        assert(zc_stats.get("inbound>>>mieru-zc-node>>>traffic>>>downlink") ==
               expected_total);
        assert(zc_stats.get("user>>>zc@test>>>traffic>>>uplink") ==
               expected_total);
        assert(zc_stats.get("user>>>zc@test>>>traffic>>>downlink") ==
               expected_total);

        // 10b. Multi-port + multi-user interleaved UDP burst test:
        //      6 separate UDP client sockets (4 for zcuser + 2 for zcuser2)
        //      sending interleaved streams simultaneously into zc_udp, verifying
        //      cross-port WindowKeyEntry* 8-way SIMD clustering & batch ACK sealing.
        assert(zc_in.add_user({"zc2@test", "zcuser2", "zcpass2"}));
        static constexpr size_t kMultiPortSockets = 6;
        static constexpr size_t kMultiPortBytes = 150007;
        std::vector<std::thread> mp_workers;
        mp_workers.reserve(kMultiPortSockets);
        for (size_t idx = 0; idx < kMultiPortSockets; ++idx) {
            mp_workers.emplace_back([&, idx]() {
                const bool second_user = (idx >= 4);
                // Separate make_mieru_landing instance forces a distinct local UDP port!
                auto mp_land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", zc_udp, Transport::Udp,
                    second_user ? "zcuser2" : "zcuser",
                    second_user ? "zcpass2" : "zcpass", nullptr});
                std::vector<uint8_t> payload(kMultiPortBytes);
                for (size_t i = 0; i < payload.size(); ++i) {
                    payload[i] = static_cast<uint8_t>(
                        ((i * 53) ^ (idx * 131) ^ (i >> 8)) & 0xFF);
                }
                auto s = mp_land(
                    Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(s != nullptr);
                std::vector<uint8_t> echoed(payload.size());
                std::thread rth([&]() {
                    read_stream_exact(*s, echoed.data(), echoed.size());
                });
                write_stream_all(*s, payload.data(), payload.size());
                rth.join();
                assert(echoed == payload);
            });
        }
        for (auto& w : mp_workers) w.join();
        assert(zc_stats.get("user>>>zc2@test>>>traffic>>>uplink") ==
               2ULL * kMultiPortBytes);
        assert(zc_stats.get("user>>>zc2@test>>>traffic>>>downlink") ==
               2ULL * kMultiPortBytes);

        // 10c. 4 MiB single-stream Mieru TCP bulk transfer with 256 KiB writes:
        //      exercises 8/4-way SIMD `seal_meta32_stream_batch` + multi-core
        //      `ParallelCryptoPool` payload encryption in `send_tcp_batch`,
        //      8-segment 256 KiB `recv_and_seal_tcp_downlink_direct`, and
        //      16-frame lookahead header peel + parallel payload decryption in
        //      `MieruLink::tcp_reader_loop()`.
        {
            static constexpr size_t kBulkTcpBytes = 4 * 1024 * 1024;
            std::vector<uint8_t> bulk_payload(kBulkTcpBytes);
            for (size_t i = 0; i < bulk_payload.size(); ++i) {
                bulk_payload[i] =
                    static_cast<uint8_t>(((i * 97) ^ (i >> 10) ^ 0x5C) & 0xFF);
            }
            auto tcp_land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", zc_tcp, Transport::Tcp, "zcuser", "zcpass", nullptr});
            auto s = tcp_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s != nullptr);
            std::vector<uint8_t> bulk_echoed(kBulkTcpBytes);
            std::thread rth([&]() {
                read_stream_exact(*s, bulk_echoed.data(), bulk_echoed.size());
            });
            size_t off = 0;
            while (off < bulk_payload.size()) {
                const size_t step =
                    std::min<size_t>(262144, bulk_payload.size() - off);
                write_stream_all(*s, bulk_payload.data() + off, step);
                off += step;
            }
            rth.join();
            assert(bulk_echoed == bulk_payload);
        }
    }

    // 11. High-fanout Mieru UDP ASSOCIATE regression test:
    //     320 distinct UDP targets over one TCP carrier session must adopt
    //     native UDP sockets onto the 4-shard MieruUdpRelayReactor (bounded
    //     threads, never 2x targets), echo live UDP targets reliably, and
    //     release target descriptors promptly after session close.
    {
        auto count_fds = []() -> size_t {
            size_t count = 0;
#ifdef __linux__
            DIR* d = ::opendir("/proc/self/fd");
#else
            DIR* d = ::opendir("/dev/fd");
#endif
            if (!d) return 0;
            while (auto* ent = ::readdir(d)) {
                if (ent->d_name[0] != '.') ++count;
            }
            ::closedir(d);
            return count;
        };
        auto count_threads = []() -> size_t {
#ifdef __APPLE__
            thread_act_array_t list = nullptr;
            mach_msg_type_number_t n = 0;
            if (::task_threads(mach_task_self(), &list, &n) != KERN_SUCCESS) return 0;
            ::vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(list),
                            n * sizeof(thread_t));
            return static_cast<size_t>(n);
#elif defined(__linux__)
            std::ifstream in("/proc/self/status");
            std::string line;
            while (std::getline(in, line)) {
                if (line.rfind("Threads:", 0) == 0) {
                    return static_cast<size_t>(std::strtoul(line.c_str() + 8, nullptr, 10));
                }
            }
            return 0;
#else
            return 0;
#endif
        };

        auto make_udp_frame = [](uint16_t port, const char* tag) {
            const size_t tlen = std::strlen(tag);
            const size_t pkt_len = 10 + tlen;
            std::vector<uint8_t> out;
            out.reserve(pkt_len + 4);
            out.push_back(0x00);
            out.push_back(static_cast<uint8_t>(pkt_len >> 8));
            out.push_back(static_cast<uint8_t>(pkt_len & 0xFF));
            out.push_back(0x00);  // RSV
            out.push_back(0x00);  // RSV
            out.push_back(0x00);  // FRAG
            out.push_back(0x01);  // ATYP IPv4
            out.push_back(127);
            out.push_back(0);
            out.push_back(0);
            out.push_back(1);
            out.push_back(static_cast<uint8_t>(port >> 8));
            out.push_back(static_cast<uint8_t>(port & 0xFF));
            out.insert(out.end(), tag, tag + tlen);
            out.push_back(0xFF);
            return out;
        };

        // Dedicated joinable UDP echo sockets for the live-reply assertions.
        std::array<int, 4> efds{-1, -1, -1, -1};
        std::array<uint16_t, 4> eports{};
        std::set<uint16_t> echo_port_set;
        for (size_t i = 0; i < efds.size(); ++i) {
            efds[i] = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(efds[i] >= 0);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            assert(::bind(efds[i], reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
            socklen_t alen = sizeof(addr);
            assert(::getsockname(efds[i], reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
            eports[i] = ntohs(addr.sin_port);
            echo_port_set.insert(eports[i]);
        }
        std::atomic<bool> stop_echo{false};
        std::thread echo_thr([&]() {
            struct pollfd pfds[4]{};
            for (size_t i = 0; i < 4; ++i) pfds[i] = pollfd{efds[i], POLLIN, 0};
            uint8_t buf[2048];
            while (!stop_echo.load(std::memory_order_acquire)) {
                int pr = ::poll(pfds, 4, 25);
                if (pr <= 0) continue;
                for (size_t i = 0; i < 4; ++i) {
                    if ((pfds[i].revents & POLLIN) == 0) continue;
                    sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    ssize_t n = ::recvfrom(efds[i], buf, sizeof(buf), 0,
                                           reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n > 0) {
                        (void)::sendto(efds[i], buf, static_cast<size_t>(n), 0,
                                       reinterpret_cast<sockaddr*>(&peer), plen);
                    }
                }
            }
        });

        Outbound fan_ob;
        Stats fan_stats;
        MieruInbound fan_in("mieru-udp-fanout", fan_ob, fan_stats);
        assert(fan_in.add_user({"fan@test", "fanuser", "fanpass"}));
        const uint16_t fan_port = free_tcp_port(AF_INET);
        assert(fan_in.listen("127.0.0.1", fan_port));
        assert(fan_port > 0);

        const size_t base_threads = count_threads();
        const size_t base_fds = count_fds();

        {
            RawMieruTcpClient cli(fan_port, "fanuser", "fanpass");
            assert(cli.fd() >= 0);
            constexpr uint32_t kFanSid = 77;
            assert(cli.open_udp_associate_session(kFanSid));
            uint8_t proto = 0;
            std::vector<uint8_t> resp;
            std::vector<uint8_t> rx_app;
            while (rx_app.size() < 10) {
                assert(cli.read_next_segment(proto, resp));
                if (!resp.empty()) rx_app.insert(rx_app.end(), resp.begin(), resp.end());
            }
            assert(rx_app[0] == 5 && rx_app[1] == 0);

            // Blast 320 distinct loopback UDP target ports (exceeds 256 cap).
            uint16_t probe_port = 36000;
            for (int i = 0; i < 316; ++i) {
                while (echo_port_set.count(probe_port) != 0) ++probe_port;
                auto f = make_udp_frame(probe_port++, "p");
                assert(cli.send_data(kFanSid, f));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));

            // Send to the 4 live echo sockets; cap LRU-evicts old entries cleanly.
            for (size_t i = 0; i < eports.size(); ++i) {
                std::string msg = "E" + std::to_string(i);
                auto f = make_udp_frame(eports[i], msg.c_str());
                assert(cli.send_data(kFanSid, f));
            }

            std::string rx_stream;
            std::set<std::string> got_tags;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (got_tags.size() < eports.size() &&
                   std::chrono::steady_clock::now() < deadline) {
                uint8_t p = 0;
                std::vector<uint8_t> d;
                if (!cli.read_next_segment(p, d)) break;
                if (m::is_data_protocol(p) && !d.empty()) {
                    rx_stream.append(reinterpret_cast<const char*>(d.data()), d.size());
                    for (size_t i = 0; i < eports.size(); ++i) {
                        std::string needle = "E" + std::to_string(i);
                        if (rx_stream.find(needle) != std::string::npos) {
                            got_tags.insert(needle);
                        }
                    }
                }
            }
            assert(got_tags.size() == eports.size());

            const size_t peak_threads = count_threads();
            // Before native UDP adoption + cap, 320 targets spawned 640+ threads.
            assert(peak_threads <= base_threads + 40);
            (void)peak_threads;
        }

        // Wait briefly for the reactor shards to reclaim closed target FDs.
        auto fd_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (count_fds() > base_fds + 12 &&
               std::chrono::steady_clock::now() < fd_deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        const size_t after_fds = count_fds();
        assert(after_fds <= base_fds + 12);
        (void)after_fds;

        stop_echo.store(true, std::memory_order_release);
        echo_thr.join();
        for (int fd : efds) ::close(fd);
    }

    // 10. TrafficPattern: fixed nonce prefix ("SSH-2.0-Open") wire check in both
    // directions, printable nonce check, and bidirectional LowEntropy TX (mode 2 & 4)
    // across TCP and UDP outer carriers.
    {
        struct TapCapture {
            std::mutex mu;
            std::vector<uint8_t> c2s_first;
            std::vector<uint8_t> s2c_first;
        };

        auto start_wire_tap = [](uint16_t backend_port,
                                 std::shared_ptr<TapCapture> cap)
            -> std::pair<uint16_t, std::thread> {
            const uint16_t port = free_tcp_port(AF_INET);
            std::thread thr([port, backend_port, cap]() {
                int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
                int yes = 1;
                ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
                sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                addr.sin_port = htons(port);
                if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
                    ::listen(lfd, 8) < 0) {
                    ::close(lfd);
                    return;
                }
                int cfd = ::accept(lfd, nullptr, nullptr);
                ::close(lfd);
                if (cfd < 0) return;
                int bfd = ::socket(AF_INET, SOCK_STREAM, 0);
                sockaddr_in baddr{};
                baddr.sin_family = AF_INET;
                baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                baddr.sin_port = htons(backend_port);
                if (::connect(bfd, reinterpret_cast<sockaddr*>(&baddr), sizeof(baddr)) < 0) {
                    ::close(cfd);
                    ::close(bfd);
                    return;
                }
                auto pump = [cap](int src, int dst, bool is_c2s) {
                    uint8_t buf[16384];
                    for (;;) {
                        ssize_t n = ::recv(src, buf, sizeof(buf), 0);
                        if (n <= 0) break;
                        {
                            std::lock_guard<std::mutex> lock(cap->mu);
                            auto& dst_cap = is_c2s ? cap->c2s_first : cap->s2c_first;
                            if (dst_cap.size() < 24) {
                                size_t take = std::min<size_t>(size_t(n), 24 - dst_cap.size());
                                dst_cap.insert(dst_cap.end(), buf, buf + take);
                            }
                        }
                        if (!write_all(dst, buf, size_t(n))) break;
                    }
                    ::shutdown(dst, SHUT_WR);
                };
                std::thread t1([&]() { pump(cfd, bfd, true); });
                std::thread t2([&]() { pump(bfd, cfd, false); });
                t1.join();
                t2.join();
                ::close(cfd);
                ::close(bfd);
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            return {port, std::move(thr)};
        };

        const uint16_t tcp_echo = start_tcp_echo();
        const uint16_t udp_echo = start_udp_echo();

        // 10a. Fixed prefix "SSH-2.0-Open" wire verification (both C->S and S->C) + TCP/UDP transfer
        {
            MieruTrafficPattern tp;
            tp.nonce.type = m::NonceType::Fixed;
            const char* pfx = "SSH-2.0-Open";
            std::memcpy(tp.nonce.fixed_prefix, pfx, 12);
            tp.nonce.fixed_prefix_len = 12;
            tp.expand_session_padding = true;

            Outbound ob;
            Stats st;
            MieruInbound in("mieru-tp-fixed", ob, st);
            in.set_traffic_pattern(tp);
            assert(in.add_user({"tp@test", "tpuser", "tppass"}));
            const uint16_t backend_port = free_tcp_port(AF_INET);
            assert(in.listen("127.0.0.1", backend_port));

            auto cap = std::make_shared<TapCapture>();
            auto [tap_port, tap_thr] = start_wire_tap(backend_port, cap);

            MieruLandingConfig lcfg;
            lcfg.address = "127.0.0.1";
            lcfg.port = tap_port;
            lcfg.transport = Transport::Tcp;
            lcfg.username = "tpuser";
            lcfg.password = "tppass";
            lcfg.traffic_pattern = tp;
            auto land = make_mieru_landing(lcfg);

            auto s_tcp = land({"127.0.0.1", tcp_echo, Transport::Tcp});
            std::vector<uint8_t> payload(128 * 1024);
            for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t((i * 73 + 19) & 0xFF);
            assert(s_tcp->write(payload.data(), payload.size()) == payload.size());
            std::vector<uint8_t> got;
            got.reserve(payload.size());
            uint8_t rbuf[16384];
            while (got.size() < payload.size()) {
                size_t n = s_tcp->read(rbuf, sizeof(rbuf));
                assert(n > 0);
                got.insert(got.end(), rbuf, rbuf + n);
            }
            assert(got == payload);

            auto s_udp = land({"127.0.0.1", udp_echo, Transport::Udp});
            const char* umsg = "ssh-prefix-udp-ok";
            assert(s_udp->write(reinterpret_cast<const uint8_t*>(umsg), std::strlen(umsg)) ==
                   std::strlen(umsg));
            size_t un = s_udp->read(rbuf, sizeof(rbuf));
            assert(un == std::strlen(umsg) && std::memcmp(rbuf, umsg, un) == 0);
            s_udp.reset();
            s_tcp.reset();
            land = {};
            if (tap_thr.joinable()) tap_thr.join();

            {
                std::lock_guard<std::mutex> lock(cap->mu);
                assert(cap->c2s_first.size() >= 12);
                assert(cap->s2c_first.size() >= 12);
                assert(std::memcmp(cap->c2s_first.data(), pfx, 12) == 0);
                assert(std::memcmp(cap->s2c_first.data(), pfx, 12) == 0);
            }
        }

        // 10b. Printable nonce check (>= 6 leading printable ASCII bytes, never "GET ")
        {
            m::NoncePatternConfig pcfg;
            pcfg.type = m::NonceType::Printable;
            pcfg.min_len = 6;
            pcfg.max_len = 12;
            for (int iter = 0; iter < 64; ++iter) {
                uint8_t n[m::NONCE_LEN]{};
                m::csprng_bytes(n, sizeof(n));
                m::apply_nonce_pattern(n, pcfg);
                for (size_t i = 0; i < 6; ++i) {
                    assert(n[i] >= 0x20 && n[i] <= 0x7E);
                }
                assert(std::memcmp(n, "GET ", 4) != 0);
            }
        }

        // 10c. Bidirectional LowEntropy TX (mode 2 = MODE_40, mode 4 = MODE_56/ascii7)
        // over both TCP and UDP outer carriers.
        for (uint8_t le_mode : {uint8_t(2), uint8_t(4)}) {
            for (Transport carrier : {Transport::Tcp, Transport::Udp}) {
                MieruTrafficPattern tp;
                tp.nonce.type = m::NonceType::Fixed;
                std::memcpy(tp.nonce.fixed_prefix, "SSH-2.0-Open", 12);
                tp.nonce.fixed_prefix_len = 12;
                tp.low_entropy_mode = le_mode;
                tp.low_entropy_padding_bit = 0;
                tp.expand_session_padding = true;

                Outbound ob;
                Stats st;
                MieruInbound in("mieru-tp-le", ob, st);
                in.set_traffic_pattern(tp);
                assert(in.add_user({"le@test", "leuser", "lepass"}));
                const uint16_t port = (carrier == Transport::Tcp)
                                          ? free_tcp_port(AF_INET)
                                          : free_udp_port(AF_INET);
                assert(in.listen("127.0.0.1", port, carrier, 1400));

                MieruLandingConfig lcfg;
                lcfg.address = "127.0.0.1";
                lcfg.port = port;
                lcfg.transport = carrier;
                lcfg.username = "leuser";
                lcfg.password = "lepass";
                lcfg.traffic_pattern = tp;
                auto land = make_mieru_landing(lcfg);

                auto s = land({"127.0.0.1", tcp_echo, Transport::Tcp});
                const size_t total_len = 256 * 1024;
                std::vector<uint8_t> data(total_len);
                for (size_t i = 0; i < total_len; ++i) data[i] = uint8_t((i * 131 + 7) & 0xFF);
                std::vector<uint8_t> got;
                got.reserve(total_len);
                std::thread reader([&]() {
                    uint8_t rbuf[16384];
                    while (got.size() < total_len) {
                        size_t n = s->read(rbuf, sizeof(rbuf));
                        assert(n > 0);
                        got.insert(got.end(), rbuf, rbuf + n);
                    }
                });
                size_t sent = 0;
                while (sent < total_len) {
                    size_t chunk = std::min<size_t>(32768, total_len - sent);
                    assert(s->write(data.data() + sent, chunk) == chunk);
                    sent += chunk;
                }
                reader.join();
                assert(got == data);
                s.reset();
            }
        }
    }

    std::printf("mieru inbound + landing end-to-end tests ok\n");
    return 0;
}
