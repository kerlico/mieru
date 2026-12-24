#include "protocols/mieru/inbound.hpp"
#include "nlohmann/json.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <sys/prctl.h>
#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif
#endif

#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

namespace {

constexpr const char* kVersion = "1.1.0";
std::atomic<bool> g_stop_requested{false};

void on_signal(int) {
    g_stop_requested.store(true);
}

std::optional<std::string> read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

struct BindingSpec {
    std::string listen{"0.0.0.0"};
    uint16_t port{0};
    kerlico::Transport transport{kerlico::Transport::Tcp};
};

struct ParsedConfig {
    std::string tag{"mieru"};
    std::vector<BindingSpec> bindings;
    std::vector<kerlico::MieruAccount> users;
    uint16_t mtu{1400};
    kerlico::OutboundChoice outbound_choice{kerlico::OutboundChoice::Default};
    int tcp_handshake_ms{15000};
    int tcp_empty_idle_ms{60000};
    int tcp_active_idle_ms{300000};
    int udp_session_idle_ms{300000};
};

bool parse_transport(const std::string& raw, kerlico::Transport& out) {
    const std::string s = to_lower(raw);
    if (s == "tcp" || s.empty()) {
        out = kerlico::Transport::Tcp;
        return true;
    }
    if (s == "udp") {
        out = kerlico::Transport::Udp;
        return true;
    }
    return false;
}

bool parse_outbound_choice(const std::string& raw, kerlico::OutboundChoice& out) {
    const std::string s = to_lower(raw);
    if (s.empty() || s == "auto" || s == "default") {
        out = kerlico::OutboundChoice::Default;
        return true;
    }
    if (s == "native-v4" || s == "ipv4") {
        out = kerlico::OutboundChoice::NativeV4;
        return true;
    }
    if (s == "native-v6" || s == "ipv6") {
        out = kerlico::OutboundChoice::NativeV6;
        return true;
    }
    return false;
}

bool parse_config(const std::string& text, ParsedConfig& out, std::string& err) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(text);
    } catch (const std::exception& e) {
        err = std::string("invalid JSON: ") + e.what();
        return false;
    }
    if (!j.is_object()) {
        err = "root JSON must be an object";
        return false;
    }

    if (j.contains("tag") && j["tag"].is_string()) {
        out.tag = j["tag"].get<std::string>();
    }
    if (j.contains("mtu")) {
        if (!j["mtu"].is_number_integer()) {
            err = "mtu must be an integer";
            return false;
        }
        int m = j["mtu"].get<int>();
        if (m < 1280 || m > 1500) {
            err = "mtu must be in [1280, 1500]";
            return false;
        }
        out.mtu = static_cast<uint16_t>(m);
    }
    if (j.contains("outbound") && j["outbound"].is_string()) {
        if (!parse_outbound_choice(j["outbound"].get<std::string>(), out.outbound_choice)) {
            err = "outbound must be one of auto, native-v4, native-v6";
            return false;
        }
    }

    const std::string default_listen =
        (j.contains("listen") && j["listen"].is_string())
            ? j["listen"].get<std::string>()
            : std::string("0.0.0.0");

    if (j.contains("portBindings")) {
        if (!j["portBindings"].is_array() || j["portBindings"].empty()) {
            err = "portBindings must be a non-empty array";
            return false;
        }
        for (const auto& b : j["portBindings"]) {
            if (!b.is_object() || !b.contains("port") || !b["port"].is_number_integer()) {
                err = "each portBindings entry requires integer port";
                return false;
            }
            int p = b["port"].get<int>();
            if (p <= 0 || p > 65535) {
                err = "port out of range [1, 65535]";
                return false;
            }
            BindingSpec spec;
            spec.listen = (b.contains("listen") && b["listen"].is_string())
                              ? b["listen"].get<std::string>()
                              : default_listen;
            spec.port = static_cast<uint16_t>(p);
            std::string proto = "tcp";
            if (b.contains("protocol") && b["protocol"].is_string()) {
                proto = b["protocol"].get<std::string>();
            } else if (b.contains("transport") && b["transport"].is_string()) {
                proto = b["transport"].get<std::string>();
            }
            if (!parse_transport(proto, spec.transport)) {
                err = "unsupported protocol/transport: " + proto;
                return false;
            }
            out.bindings.push_back(std::move(spec));
        }
    } else if (j.contains("port") && j["port"].is_number_integer()) {
        int p = j["port"].get<int>();
        if (p <= 0 || p > 65535) {
            err = "port out of range [1, 65535]";
            return false;
        }
        BindingSpec spec;
        spec.listen = default_listen;
        spec.port = static_cast<uint16_t>(p);
        std::string proto = "tcp";
        if (j.contains("transport") && j["transport"].is_string()) {
            proto = j["transport"].get<std::string>();
        } else if (j.contains("protocol") && j["protocol"].is_string()) {
            proto = j["protocol"].get<std::string>();
        }
        if (!parse_transport(proto, spec.transport)) {
            err = "unsupported transport: " + proto;
            return false;
        }
        out.bindings.push_back(std::move(spec));
    } else {
        err = "config must specify either portBindings or port";
        return false;
    }

    if (!j.contains("users") || !j["users"].is_array() || j["users"].empty()) {
        err = "users must be a non-empty array";
        return false;
    }
    for (const auto& u : j["users"]) {
        if (!u.is_object()) {
            err = "each user must be an object";
            return false;
        }
        kerlico::MieruAccount acc;
        if (u.contains("username") && u["username"].is_string()) {
            acc.username = u["username"].get<std::string>();
        } else if (u.contains("name") && u["name"].is_string()) {
            acc.username = u["name"].get<std::string>();
        }
        if (u.contains("password") && u["password"].is_string()) {
            acc.password = u["password"].get<std::string>();
        }
        if (u.contains("email") && u["email"].is_string()) {
            acc.email = u["email"].get<std::string>();
        } else {
            acc.email = acc.username;
        }
        if (acc.username.empty() || acc.password.empty()) {
            err = "each user requires non-empty username/name and password";
            return false;
        }
        out.users.push_back(std::move(acc));
    }

    if (j.contains("idleTimeouts") && j["idleTimeouts"].is_object()) {
        const auto& t = j["idleTimeouts"];
        if (t.contains("tcpHandshakeMs") && t["tcpHandshakeMs"].is_number_integer()) {
            out.tcp_handshake_ms = std::max(1000, t["tcpHandshakeMs"].get<int>());
        }
        if (t.contains("tcpEmptyIdleMs") && t["tcpEmptyIdleMs"].is_number_integer()) {
            out.tcp_empty_idle_ms = std::max(1000, t["tcpEmptyIdleMs"].get<int>());
        }
        if (t.contains("tcpActiveIdleMs") && t["tcpActiveIdleMs"].is_number_integer()) {
            out.tcp_active_idle_ms = std::max(5000, t["tcpActiveIdleMs"].get<int>());
        }
        if (t.contains("udpSessionIdleMs") && t["udpSessionIdleMs"].is_number_integer()) {
            out.udp_session_idle_ms = std::max(5000, t["udpSessionIdleMs"].get<int>());
        }
    }

    return true;
}

void print_usage(const char* argv0) {
    std::fprintf(stderr,
                 "Usage: %s [-c|--config <config.json>] [-t|--check] [-v|--version]\n",
                 argv0);
}

}  // namespace

int main(int argc, char** argv) {
#if defined(__linux__)
    (void)::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
#endif
#if defined(__linux__) && defined(__GLIBC__)
    ::mallopt(M_ARENA_MAX, 4);
    ::mallopt(M_TRIM_THRESHOLD, 256 * 1024);
    ::mallopt(M_MMAP_THRESHOLD, 512 * 1024);
#endif
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    std::string config_path;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--version") {
            std::printf("kerlico-mieru-server %s\n", kVersion);
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "-t" || arg == "--test" || arg == "--check") {
            check_only = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (!arg.empty() && arg[0] != '-' && config_path.empty()) {
            config_path = std::move(arg);
            continue;
        }
        print_usage(argv[0]);
        return 2;
    }

    if (config_path.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    auto text = read_file_text(config_path);
    if (!text.has_value()) {
        std::fprintf(stderr, "failed to read config file: %s\n", config_path.c_str());
        return 1;
    }

    ParsedConfig cfg;
    std::string error;
    if (!parse_config(*text, cfg, error)) {
        std::fprintf(stderr, "config invalid: %s\n", error.c_str());
        return 1;
    }
    if (check_only) {
        std::printf("config ok (%zu bindings, %zu users, mtu=%u)\n",
                    cfg.bindings.size(), cfg.users.size(), cfg.mtu);
        return 0;
    }

    kerlico::Stats stats;
    kerlico::Outbound outbound;
    kerlico::NodeRoute route;
    route.default_choice = cfg.outbound_choice;
    outbound.set_node_route(cfg.tag, std::move(route));

    kerlico::MieruInbound inbound(cfg.tag, outbound, stats);
    inbound.set_idle_timeouts(
        std::chrono::milliseconds(cfg.tcp_handshake_ms),
        std::chrono::milliseconds(cfg.tcp_empty_idle_ms),
        std::chrono::milliseconds(cfg.tcp_active_idle_ms),
        std::chrono::milliseconds(cfg.udp_session_idle_ms));

    for (const auto& u : cfg.users) {
        if (!inbound.add_user(u)) {
            std::fprintf(stderr, "failed to add user: %s\n", u.email.c_str());
            return 1;
        }
    }

    for (const auto& b : cfg.bindings) {
        if (!inbound.listen(b.listen, b.port, b.transport, cfg.mtu)) {
            std::fprintf(stderr, "failed to listen on %s:%u (%s)\n",
                         b.listen.c_str(), b.port,
                         b.transport == kerlico::Transport::Tcp ? "TCP" : "UDP");
            return 1;
        }
    }

    std::fprintf(stderr, "kerlico-mieru-server %s listening (%zu bindings, %zu users, mtu=%u)\n",
                 kVersion, cfg.bindings.size(), cfg.users.size(), cfg.mtu);

    uint32_t ticks = 0;
    while (!g_stop_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (++ticks >= 300) {
            ticks = 0;
            (void)outbound.prune_expired();
#if defined(__linux__) && defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
    }
    return 0;
}
