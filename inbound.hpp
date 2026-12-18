#pragma once

/// mieru TCP inbound: stateless user discovery on the first segment (three
/// timeSalt generations per user, the nonce's 4-byte user hint selects the
/// user), implicit-nonce segment stream, session open/close, and the inner
/// SOCKS5 request carried as the open-session payload. The decrypted stream
/// is handed to the outbound module.

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"
#include "mieru.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct MieruAccount {
    std::string email;
    std::string username;
    std::string password;
};

class MieruInbound {
public:
    MieruInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~MieruInbound();

    bool listen(const std::string& address, uint16_t port);
    void add_user(const MieruAccount& account);

private:
    void serve();
    void handle_connection(int fd);

    // First segment: discovers the user, decrypts metadata + payload.
    // Returns the decrypted stream state or nullptr.
    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    int listen_fd_{-1};
    std::thread accept_thread_;
    bool stopping_{false};
    std::mutex users_mutex_;
    // user-hint (4 bytes) -> (username, hashed password)
    std::map<std::vector<uint8_t>, std::pair<std::string, std::vector<uint8_t>>> by_hint_;
};

}  // namespace kerlico
