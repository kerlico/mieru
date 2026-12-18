#include "inbound.hpp"

#include <openssl/sha.h>

#include <arpa/inet.h>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <unistd.h>

namespace kerlico {

namespace m = ::kerlico::mieru;

namespace {

using m::Aead;
using m::DataMetadata;
using m::SessionMetadata;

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

uint64_t unix_now() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

uint32_t minutes_now() {
    return static_cast<uint32_t>(unix_now() / 60);
}

// Implicit nonce increments little-endian (official increaseNonce).
void increment_nonce(std::vector<uint8_t>& nonce) {
    for (size_t i = 0; i < nonce.size(); ++i) {
        size_t j = nonce.size() - 1 - i;
        nonce[j] += 1;
        if (nonce[j] != 0) break;
    }
}

// One decrypted mieru segment, either session or data metadata.
struct Segment {
    uint8_t protocol{};
    uint32_t session_id{};
    uint32_t sequence{};
    uint16_t payload_length{};
    uint8_t suffix_length{};
    uint8_t prefix_length{};  // data segments only
    std::vector<uint8_t> payload;
    bool is_data{false};
    DataMetadata data{};
};

// Parses the inner SOCKS5 request from the open-session payload:
// VER(5) CMD(1) RSV(0) ATYP address PORT.
std::optional<Destination> parse_inner_socks(const std::vector<uint8_t>& payload,
                                              size_t& consumed, uint8_t& command) {
    if (payload.size() < 4 + 1 + 2) return std::nullopt;
    if (payload[0] != 5) return std::nullopt;
    command = payload[1];
    if (payload[2] != 0) return std::nullopt;
    size_t at = 3;
    std::string host;
    switch (payload[at]) {
        case 0x01: {
            if (payload.size() < at + 1 + 4 + 2) return std::nullopt;
            char text[16];
            std::snprintf(text, sizeof text, "%u.%u.%u.%u", payload[at + 1],
                          payload[at + 2], payload[at + 3], payload[at + 4]);
            host = text;
            at += 5;
            break;
        }
        case 0x03: {
            uint8_t length = payload[at + 1];
            if (payload.size() < at + 2 + length + 2) return std::nullopt;
            host.assign(reinterpret_cast<const char*>(payload.data()) + at + 2, length);
            at += 2 + length;
            break;
        }
        case 0x04: {
            if (payload.size() < at + 1 + 16 + 2) return std::nullopt;
            char text[46];
            std::snprintf(text, sizeof text,
                          "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                          payload[at + 1], payload[at + 2], payload[at + 3],
                          payload[at + 4], payload[at + 5], payload[at + 6],
                          payload[at + 7], payload[at + 8], payload[at + 9],
                          payload[at + 10], payload[at + 11], payload[at + 12],
                          payload[at + 13], payload[at + 14], payload[at + 15],
                          payload[at + 16]);
            host = text;
            at += 17;
            break;
        }
        default:
            return std::nullopt;
    }
    if (payload.size() < at + 2) return std::nullopt;
    uint16_t port = (uint16_t(payload[at]) << 8) | payload[at + 1];
    at += 2;
    if (port == 0) return std::nullopt;
    consumed = at;
    return Destination{std::move(host), port, Transport::Tcp};
}

/// The decrypted mieru session handed to the outbound module.
class MieruStream : public InboundStream {
public:
    MieruStream(int fd, std::vector<uint8_t> up_nonce, std::vector<uint8_t> down_nonce,
                std::vector<uint8_t> key, uint32_t session_id,
                std::vector<uint8_t> initial)
        : fd_(fd), up_nonce_(std::move(up_nonce)), down_nonce_(std::move(down_nonce)),
          down_nonce_prefix_(down_nonce_), session_id_(session_id) {
        up_ = std::make_unique<Aead>(key);
        down_ = std::make_unique<Aead>(key);
        if (!initial.empty()) pending_.push_back(std::move(initial));
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (!pending_.empty()) {
            size_t n = std::min(capacity, pending_.front().size());
            std::memcpy(buffer, pending_.front().data(), n);
            pending_.pop_front();
            return n;
        }
        // Read one data segment: sealed metadata (32+16), optional payload.
        uint8_t meta_sealed[m::METADATA_LEN + m::TAG_LEN];
        if (!read_exact(fd_, meta_sealed, sizeof meta_sealed)) return 0;
        std::vector<uint8_t> meta_plain;
        if (!up_->open(up_nonce_.data(),
                       std::vector<uint8_t>(meta_sealed, meta_sealed + sizeof meta_sealed),
                       meta_plain)) {
            return 0;
        }
        increment_nonce(up_nonce_);
        auto metadata = m::decode_data_metadata(meta_plain.data(), meta_plain.size());
        if (!metadata.has_value()) return 0;
        if (metadata->session_id != session_id_) return 0;

        // Data metadata order: prefix padding, sealed payload, suffix padding.
        if (metadata->prefix_length > 0) {
            std::vector<uint8_t> discard(metadata->prefix_length);
            if (!read_exact(fd_, discard.data(), discard.size())) return 0;
        }
        std::vector<uint8_t> payload_plain;
        if (metadata->payload_length > 0) {
            std::vector<uint8_t> payload_sealed(size_t(metadata->payload_length) +
                                                m::TAG_LEN);
            if (!read_exact(fd_, payload_sealed.data(), payload_sealed.size())) return 0;
            if (!up_->open(up_nonce_.data(), payload_sealed, payload_plain)) return 0;
            increment_nonce(up_nonce_);
        }
        if (metadata->suffix_length > 0) {
            std::vector<uint8_t> discard(metadata->suffix_length);
            if (!read_exact(fd_, discard.data(), discard.size())) return 0;
        }
        size_t n = std::min(capacity, payload_plain.size());
        std::memcpy(buffer, payload_plain.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        // Every write seals one data segment: sealed metadata, then sealed
        // payload. The down direction started at open-session response
        // (which used nonce 0), so the first data write uses nonce 1.
        DataMetadata metadata;
        metadata.protocol = m::DataServerToClient;
        metadata.timestamp_minutes = minutes_now();
        metadata.session_id = session_id_;
        metadata.sequence = down_sequence_++;
        metadata.unack_sequence = 0;
        metadata.window_size = 1024;
        metadata.payload_length = uint16_t(length);

        auto encoded = m::encode_data_metadata(metadata);
        std::vector<uint8_t> sealed_meta;
        if (!down_->seal(down_nonce_.data(), encoded, sealed_meta)) return 0;
        increment_nonce(down_nonce_);

        std::vector<uint8_t> sealed_payload;
        if (!down_->seal(down_nonce_.data(),
                         std::vector<uint8_t>(data, data + length), sealed_payload)) {
            return 0;
        }
        increment_nonce(down_nonce_);

        std::vector<uint8_t> out = sealed_meta;
        out.insert(out.end(), sealed_payload.begin(), sealed_payload.end());
        if (!write_all(fd_, out.data(), out.size())) return 0;
        return length;
    }

    // Sends the open-session response before the first data segment
    // (nonce 0 on the down direction).
    bool send_open_response() {
        SessionMetadata metadata;
        metadata.protocol = m::OpenSessionResponse;
        metadata.timestamp_minutes = minutes_now();
        metadata.session_id = session_id_;
        metadata.sequence = 0;
        auto encoded = m::encode_session_metadata(metadata);
        std::vector<uint8_t> sealed;
        if (!down_->seal(down_nonce_.data(), encoded, sealed)) return false;
        increment_nonce(down_nonce_);
        // The first down write carries the server's nonce, like the client's.
        std::vector<uint8_t> out = down_nonce_prefix_;
        out.insert(out.end(), sealed.begin(), sealed.end());
        return write_all(fd_, out.data(), out.size());
    }

    void report_connect(bool) override {}

    uint32_t session_id() const { return session_id_; }

private:
    int fd_;
    std::vector<uint8_t> up_nonce_, down_nonce_, down_nonce_prefix_;
    std::unique_ptr<Aead> up_, down_;
    uint32_t session_id_;
    uint32_t down_sequence_{1};
    std::deque<std::vector<uint8_t>> pending_;
};

}  // namespace

MieruInbound::MieruInbound(std::string tag, Outbound& outbound, Stats& stats)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {}

MieruInbound::~MieruInbound() {
    stopping_ = true;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
    }
    if (accept_thread_.joinable()) accept_thread_.join();
}

void MieruInbound::add_user(const MieruAccount& account) {
    auto hashed = m::hash_password(account.password, account.username);
    // The user hint for discovery: the first 4 bytes of sha256(username) —
    // clients replace nonce[20..24] with sha256(username||nonce[0..16])[0..4],
    // so the server registry can't index by hint alone; it indexes by the
    // username hash prefix and verifies after decrypt.
    std::vector<uint8_t> hint_input(account.username.begin(), account.username.end());
    std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
    SHA256(hint_input.data(), hint_input.size(), digest.data());
    std::vector<uint8_t> hint(digest.begin(), digest.begin() + 4);
    std::lock_guard<std::mutex> lock(users_mutex_);
    by_hint_[hint] = {account.username, hashed};
}

bool MieruInbound::listen(const std::string& address, uint16_t port) {
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1 ||
        ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
        ::listen(listen_fd_, 64) < 0) {
        return false;
    }
    accept_thread_ = std::thread([this]() { serve(); });
    return true;
}

void MieruInbound::serve() {
    while (!stopping_) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_) break;
            continue;
        }
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
}

void MieruInbound::handle_connection(int fd) {
    // First segment: nonce(24) | sealed metadata(32+16) | payload | suffix.
    std::vector<uint8_t> nonce(m::NONCE_LEN);
    if (!read_exact(fd, nonce.data(), nonce.size())) {
        ::close(fd);
        return;
    }

    uint8_t meta_sealed[m::METADATA_LEN + m::TAG_LEN];
    if (!read_exact(fd, meta_sealed, sizeof meta_sealed)) {
        ::close(fd);
        return;
    }

    // Stateless discovery: try every user's three timeSalt keys.
    std::vector<uint8_t> meta_plain;
    std::string username;
    std::vector<uint8_t> session_key;
    {
        std::lock_guard<std::mutex> lock(users_mutex_);
        auto salts = m::time_salts(unix_now());
        for (const auto& [hint, user] : by_hint_) {
            // The client overwrites the nonce hint bytes, so the registry
            // hint cannot index the wire; try every user.
            (void)hint;
            for (const auto& salt : salts) {
                auto key = m::derive_key(user.second, salt);
                Aead attempt(key);
                if (attempt.open(nonce.data(),
                                 std::vector<uint8_t>(meta_sealed,
                                                      meta_sealed + sizeof meta_sealed),
                                 meta_plain)) {
                    username = user.first;
                    session_key = key;
                    break;
                }
            }
            if (!username.empty()) break;
        }
    }
    if (username.empty()) {
        ::close(fd);
        return;
    }

    auto session = m::decode_session_metadata(meta_plain.data(), meta_plain.size());
    if (!session.has_value() || session->protocol != m::OpenSessionRequest) {
        ::close(fd);
        return;
    }
    // The payload was sealed with the next counter value (the official
    // cipher bumps the nonce after every encryption).
    increment_nonce(nonce);

    // Session segment payload (up to 1024 bytes), then suffix padding.
    std::vector<uint8_t> initial;
    if (session->payload_length > 0) {
        std::vector<uint8_t> payload_sealed(size_t(session->payload_length) +
                                            m::TAG_LEN);
        if (!read_exact(fd, payload_sealed.data(), payload_sealed.size())) {
            ::close(fd);
            return;
        }
        std::vector<uint8_t> payload_plain;
        Aead session_aead(session_key);
        if (!session_aead.open(nonce.data(), payload_sealed, payload_plain)) {
            ::close(fd);
            return;
        }
        initial = std::move(payload_plain);
    }
    if (session->suffix_length > 0) {
        std::vector<uint8_t> discard(session->suffix_length);
        if (!read_exact(fd, discard.data(), discard.size())) {
            ::close(fd);
            return;
        }
    }

    // The open-session payload is the inner SOCKS5 request.
    size_t consumed = 0;
    uint8_t command = 0;
    auto destination = parse_inner_socks(initial, consumed, command);
    if (!destination.has_value() || command != 1) {
        ::close(fd);
        return;
    }
    std::vector<uint8_t> after_request(initial.begin() + static_cast<long>(consumed),
                                       initial.end());

    // The down direction uses a fresh random nonce with our user hint.
    std::vector<uint8_t> down_nonce(m::NONCE_LEN);
    if (::getentropy(down_nonce.data(), down_nonce.size()) != 0) {
        ::close(fd);
        return;
    }
    m::apply_user_hint(down_nonce, username);

    // The up nonce for subsequent segments increments from the client's.
    std::vector<uint8_t> up_nonce = nonce;
    increment_nonce(up_nonce);

    auto stream = std::make_shared<MieruStream>(fd, up_nonce, down_nonce, session_key,
                                                session->session_id,
                                                std::move(after_request));
    if (!stream->send_open_response()) {
        ::close(fd);
        return;
    }

    Handoff flow{tag_, username, *destination, stream};
    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_,
                       std::nullopt);
    ::close(fd);
}

}  // namespace kerlico
