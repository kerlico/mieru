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

#include "../inbound.hpp"
#include "../mieru.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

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

    std::printf("mieru inbound + landing end-to-end tests ok\n");
    return 0;
}
