// mieru TCP inbound end-to-end: an official-format client (implicit nonce
// XChaCha20 stream, open-session with inner SOCKS5) relays through a TCP
// echo; a wrong password never authenticates.

#include "../inbound.hpp"
#include "../mieru.hpp"

#include <openssl/sha.h>

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;
namespace m = kerlico::mieru;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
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

uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 8) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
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

void increment_nonce(std::vector<uint8_t>& nonce) {
    for (size_t i = 0; i < nonce.size(); ++i) {
        size_t j = nonce.size() - 1 - i;
        nonce[j] += 1;
        if (nonce[j] != 0) break;
    }
}

class MieruClient {
public:
    MieruClient(uint16_t port, const std::string& username, const std::string& password)
        : username_(username), key_(m::derive_key(m::hash_password(password, username),
                                                  m::time_salts(unix_now())[1])) {
        aead_ = std::make_unique<m::Aead>(key_);
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        ::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    }

    ~MieruClient() { ::close(fd_); }

    int fd() const { return fd_; }

    // Sends nonce + open-session segment carrying the SOCKS request payload.
    bool open_session(uint32_t session_id, uint16_t target, const std::vector<uint8_t>& tail) {
        nonce_.resize(m::NONCE_LEN);
        ::getentropy(nonce_.data(), nonce_.size());
        m::apply_user_hint(nonce_, username_);

        std::vector<uint8_t> socks = {5, 1, 0, 1, 127, 0, 0, 1, uint8_t(target >> 8),
                                      uint8_t(target)};
        socks.insert(socks.end(), tail.begin(), tail.end());

        m::SessionMetadata metadata;
        metadata.protocol = m::OpenSessionRequest;
        metadata.timestamp_minutes = minutes_now();
        metadata.session_id = session_id;
        metadata.sequence = 0;
        metadata.payload_length = uint16_t(socks.size());

        auto encoded = m::encode_session_metadata(metadata);
        std::vector<uint8_t> sealed_meta, sealed_payload;
        std::vector<uint8_t> initial_nonce = nonce_;
        if (!aead_->seal(nonce_.data(), encoded, sealed_meta)) return false;
        increment_nonce(nonce_);
        if (!aead_->seal(nonce_.data(), socks, sealed_payload)) return false;
        increment_nonce(nonce_);

        // The wire carries the nonce the metadata was sealed with (the
        // internal counter already advanced past it).
        std::vector<uint8_t> out = initial_nonce;
        out.insert(out.end(), sealed_meta.begin(), sealed_meta.end());
        out.insert(out.end(), sealed_payload.begin(), sealed_payload.end());
        return write_all(fd_, out.data(), out.size());
    }

    // Reads the open-session response and one data segment; returns data.
    std::vector<uint8_t> read_reply(size_t wanted) {
        struct timeval tv{5, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        std::vector<uint8_t> collected;
        while (collected.size() < wanted) {
            // Response: sealed metadata; the down nonce is random + user hint,
            // so parse length fields after decrypting the first 48 bytes.
            uint8_t meta_sealed[m::METADATA_LEN + m::TAG_LEN];
            if (!read_exact(fd_, meta_sealed, sizeof meta_sealed)) return {};
            if (down_nonce_.empty()) {
                // The server's first write also carries its nonce.
                std::vector<uint8_t> prefix(m::NONCE_LEN);
                // We must know the nonce position: server sends nonce first.
                // Read it before the metadata: re-order — see open_response.
                return {};
            }
            std::vector<uint8_t> meta_plain;
            if (!aead_->open(down_nonce_.data(),
                             std::vector<uint8_t>(meta_sealed,
                                                 meta_sealed + sizeof meta_sealed),
                             meta_plain)) {
                return {};
            }
            increment_nonce(down_nonce_);
            auto session = m::decode_session_metadata(meta_plain.data(), meta_plain.size());
            if (!session.has_value()) return {};
            if (session->protocol == m::OpenSessionResponse) {
                if (session->payload_length > 0) {
                    std::vector<uint8_t> payload_sealed(size_t(session->payload_length) +
                                                        m::TAG_LEN);
                    if (!read_exact(fd_, payload_sealed.data(), payload_sealed.size())) {
                        return {};
                    }
                    std::vector<uint8_t> payload;
                    if (!aead_->open(down_nonce_.data(), payload_sealed, payload)) return {};
                    increment_nonce(down_nonce_);
                    collected.insert(collected.end(), payload.begin(), payload.end());
                }
                if (session->suffix_length > 0) {
                    std::vector<uint8_t> discard(session->suffix_length);
                    if (!read_exact(fd_, discard.data(), discard.size())) return {};
                }
                continue;
            }
            auto data = m::decode_data_metadata(meta_plain.data(), meta_plain.size());
            if (!data.has_value()) return {};
            if (data->prefix_length > 0) {
                std::vector<uint8_t> discard(data->prefix_length);
                if (!read_exact(fd_, discard.data(), discard.size())) return {};
            }
            if (data->payload_length > 0) {
                std::vector<uint8_t> payload_sealed(size_t(data->payload_length) + m::TAG_LEN);
                if (!read_exact(fd_, payload_sealed.data(), payload_sealed.size())) return {};
                std::vector<uint8_t> payload;
                if (!aead_->open(down_nonce_.data(), payload_sealed, payload)) return {};
                increment_nonce(down_nonce_);
                collected.insert(collected.end(), payload.begin(), payload.end());
            }
            if (data->suffix_length > 0) {
                std::vector<uint8_t> discard(data->suffix_length);
                if (!read_exact(fd_, discard.data(), discard.size())) return {};
            }
        }
        return collected;
    }

    // Learns the server's nonce from the open response: nonce(24) then the
    // sealed metadata.
    bool learn_down_nonce() {
        down_nonce_.resize(m::NONCE_LEN);
        return read_exact(fd_, down_nonce_.data(), down_nonce_.size());
    }

private:
    std::string username_;
    std::vector<uint8_t> key_;
    std::unique_ptr<m::Aead> aead_;
    int fd_{-1};
    std::vector<uint8_t> nonce_;
    std::vector<uint8_t> down_nonce_;
};

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t mieru_port = free_port();

    Stats stats;
    Outbound outbound;
    MieruInbound inbound("mieru-node", outbound, stats);
    inbound.add_user({"alice@example", "alice", "secret-pass"});
    assert(inbound.listen("127.0.0.1", mieru_port));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Correct credentials relay through the echo.
    {
        MieruClient client(mieru_port, "alice", "secret-pass");
        const std::vector<uint8_t> tail = {'m', 'p', 'i', 'n', 'g'};
        assert(client.open_session(7, echo_port, tail));
        assert(client.learn_down_nonce());
        auto reply = client.read_reply(tail.size());
        assert(reply == tail);
    }

    // Wrong password: no reply at all.
    {
        MieruClient client(mieru_port, "alice", "wrong");
        assert(client.open_session(8, echo_port, {'x'}));
        struct timeval tv{2, 0};
        ::setsockopt(client.fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        uint8_t byte;
        assert(::recv(client.fd(), &byte, 1, 0) <= 0);
    }

    std::printf("mieru inbound end-to-end tests ok\n");
    return 0;
}
