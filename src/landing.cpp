#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"
#include "pending_socket.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico {

namespace {

using namespace mieru_internal;

int dial_carrier_socket(const std::string& ip, uint16_t port, Transport transport,
                        PeerKey& out_peer) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_sockaddr(ip, port, ss, ss_len, family)) return -1;

    const int socktype = (transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    const int fd = ::socket(family, socktype, 0);
    if (fd < 0) return -1;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    PendingSocket pending(fd);
    set_socket_common(fd, transport == Transport::Tcp);

    if (transport == Transport::Tcp) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
        if (rc < 0) {
            if (errno != EINPROGRESS) return -1;
            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
            for (;;) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) return -1;
                int rem_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - now)
                        .count());
                if (rem_ms <= 0) rem_ms = 1;
                struct pollfd pfd{fd, POLLOUT, 0};
                const int pr = ::poll(&pfd, 1, rem_ms);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return -1;
                }
                if (pr == 0) return -1;
                break;
            }
            int so_err = 0;
            socklen_t err_len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 ||
                so_err != 0) {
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
            return -1;
        }
    }
    out_peer = PeerKey::from_sockaddr(reinterpret_cast<const sockaddr*>(&ss));
    return pending.release();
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
    std::shared_ptr<MieruLink> find_available_link(const WindowKeyEntry& current) {
        // A dead link may own a joinable reader. Release its last pool
        // reference after unlocking, even when a reusable link is found.
        std::vector<std::shared_ptr<MieruLink>> retired;
        std::lock_guard<std::mutex> lock(mutex_);
        std::erase_if(links_, [&](const auto& link) {
            if (link->is_alive()) return false;
            retired.push_back(link);
            return true;
        });
        for (const auto& link : links_) {
            const auto& entry = link->client_key_entry();
            if (link->is_tcp() && (!entry || !entry->key_equals(current.key))) continue;
            if (link->active_session_count() < 8) return link;
        }
        return nullptr;
    }

    std::shared_ptr<MieruLink> acquire_link() {
        auto key_entry = key_cache_->get_or_derive(m::rounded_time_window(unix_now()));
        if (auto reused = find_available_link(*key_entry)) return reused;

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

        PendingSocket pending(fd);
        auto link = std::make_shared<MieruLink>(
            Role::Client, cfg_.transport == Transport::Tcp, pending.get(), /*mtu=*/1400, peer,
            replay_, nullptr, nullptr, nullptr, MieruIdleConfig{},
            cfg_.traffic_pattern);
        pending.release();
        link->init_client(cfg_.username, key_entry, key_cache_);
        if (cfg_.transport == Transport::Tcp) {
            link->enable_tcp_send_ready();
        }
        link->start();

        try {
            std::lock_guard<std::mutex> lock(mutex_);
            links_.push_back(link);
        } catch (...) {
            link->shutdown_and_join();
            throw;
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
