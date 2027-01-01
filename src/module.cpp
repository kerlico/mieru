// mieru module entry point: TCP / UDP inbound and landing, interoperable with
// the official mita server and client. See docs/design.md.

#include "kerlico/module/module.hpp"
#include "inbound.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex_prefix(const std::string& hex, uint8_t out[mieru::MAX_NONCE_PREFIX_LEN],
                      uint8_t& out_len, std::string& error) {
    if (hex.empty() || (hex.size() % 2) != 0) {
        error = "noncePrefixHex must be a non-empty even-length hex string";
        return false;
    }
    const size_t n = hex.size() / 2;
    if (n > mieru::MAX_NONCE_PREFIX_LEN) {
        error = "noncePrefixHex must decode to at most 12 bytes";
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            error = "noncePrefixHex contains non-hex characters";
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    out_len = static_cast<uint8_t>(n);
    return true;
}

bool parse_traffic_pattern(const json& settings, MieruTrafficPattern& out,
                           std::string& error) {
    out = MieruTrafficPattern{};
    if (!settings.is_object()) return true;

    if (settings.contains("noncePrefix") &&
        !settings["noncePrefix"].is_null() &&
        !settings["noncePrefix"].is_string()) {
        error = "noncePrefix must be a string";
        return false;
    }
    if (settings.contains("noncePrefixHex") &&
        !settings["noncePrefixHex"].is_null() &&
        !settings["noncePrefixHex"].is_string()) {
        error = "noncePrefixHex must be a string";
        return false;
    }
    const std::string prefix = str(settings, "noncePrefix");
    const std::string prefix_hex = str(settings, "noncePrefixHex");
    if (!prefix.empty() && !prefix_hex.empty()) {
        error = "noncePrefix and noncePrefixHex are mutually exclusive";
        return false;
    }
    bool has_prefix = false;
    if (!prefix.empty()) {
        if (prefix.size() > mieru::MAX_NONCE_PREFIX_LEN) {
            error = "noncePrefix must be at most 12 bytes";
            return false;
        }
        std::memcpy(out.nonce.fixed_prefix, prefix.data(), prefix.size());
        out.nonce.fixed_prefix_len = static_cast<uint8_t>(prefix.size());
        has_prefix = true;
    } else if (!prefix_hex.empty()) {
        if (!parse_hex_prefix(prefix_hex, out.nonce.fixed_prefix,
                              out.nonce.fixed_prefix_len, error)) {
            return false;
        }
        has_prefix = true;
    }

    if (settings.contains("nonceType") &&
        !settings["nonceType"].is_null() &&
        !settings["nonceType"].is_string()) {
        error = "nonceType must be random, printable, or fixed";
        return false;
    }
    const std::string ntype = str(settings, "nonceType");
    if (ntype.empty()) {
        out.nonce.type = has_prefix ? mieru::NonceType::Fixed
                                    : mieru::NonceType::Random;
    } else if (ntype == "random") {
        out.nonce.type = mieru::NonceType::Random;
    } else if (ntype == "printable") {
        out.nonce.type = mieru::NonceType::Printable;
    } else if (ntype == "fixed") {
        out.nonce.type = mieru::NonceType::Fixed;
    } else {
        error = "nonceType must be random, printable, or fixed";
        return false;
    }

    if (settings.contains("applyToAllUdpPackets")) {
        out.nonce.apply_to_all_udp_packets =
            boolean(settings, "applyToAllUdpPackets", true);
    }

    if (settings.contains("lowEntropyMode")) {
        const auto& v = settings["lowEntropyMode"];
        if (v.is_number_unsigned()) {
            const uint64_t m = v.get<uint64_t>();
            switch (m) {
                case 0: out.low_entropy_mode = 0; break;
                case 1: case 32: out.low_entropy_mode = 1; break;
                case 2: case 40: out.low_entropy_mode = 2; break;
                case 3: case 48: out.low_entropy_mode = 3; break;
                case 4: case 56: out.low_entropy_mode = 4; break;
                default:
                    error = "lowEntropyMode must be 0, 1/32, 2/40, 3/48, or 4/56";
                    return false;
            }
        } else if (v.is_number_integer()) {
            const int64_t m = v.get<int64_t>();
            switch (m) {
                case 0: out.low_entropy_mode = 0; break;
                case 1: case 32: out.low_entropy_mode = 1; break;
                case 2: case 40: out.low_entropy_mode = 2; break;
                case 3: case 48: out.low_entropy_mode = 3; break;
                case 4: case 56: out.low_entropy_mode = 4; break;
                default:
                    error = "lowEntropyMode must be 0, 1/32, 2/40, 3/48, or 4/56";
                    return false;
            }
        } else if (v.is_string()) {
            const std::string ms = v.get<std::string>();
            if (ms.empty() || ms == "0" || ms == "off") {
                out.low_entropy_mode = 0;
            } else if (ms == "1" || ms == "32") {
                out.low_entropy_mode = 1;
            } else if (ms == "2" || ms == "40") {
                out.low_entropy_mode = 2;
            } else if (ms == "3" || ms == "48") {
                out.low_entropy_mode = 3;
            } else if (ms == "4" || ms == "56" || ms == "ascii7") {
                out.low_entropy_mode = 4;
            } else {
                error = "lowEntropyMode must be off, 32, 40, 48, 56, or ascii7";
                return false;
            }
        } else {
            error = "lowEntropyMode must be an integer or string";
            return false;
        }
    }

    if (settings.contains("lowEntropyPaddingBit")) {
        const auto& v = settings["lowEntropyPaddingBit"];
        if (v.is_number_unsigned()) {
            const uint64_t b = v.get<uint64_t>();
            if (b > 1) {
                error = "lowEntropyPaddingBit must be 0 or 1";
                return false;
            }
            out.low_entropy_padding_bit = static_cast<uint8_t>(b);
        } else if (v.is_number_integer()) {
            const int64_t b = v.get<int64_t>();
            if (b != 0 && b != 1) {
                error = "lowEntropyPaddingBit must be 0 or 1";
                return false;
            }
            out.low_entropy_padding_bit = static_cast<uint8_t>(b);
        } else {
            error = "lowEntropyPaddingBit must be 0 or 1";
            return false;
        }
    }

    const bool default_expand =
        (out.nonce.type != mieru::NonceType::Random || out.low_entropy_mode != 0);
    out.expand_session_padding =
        settings.contains("expandSessionPadding")
            ? boolean(settings, "expandSessionPadding", default_expand)
            : default_expand;
    return true;
}

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    uint16_t mtu = u16(spec.settings, "mtu", 1400);
    MieruTrafficPattern tp;
    if (!parse_traffic_pattern(spec.settings, tp, error)) {
        return nullptr;
    }
    auto inbound = std::make_unique<MieruInbound>(spec.tag, outbound, stats);
    inbound->set_traffic_pattern(tp);
    for (const auto& account : spec.accounts) {
        auto username = str(account.fields, "username", "user");
        auto password = str(account.fields, "password", "pass");
        if (password.empty()) password = account.password;
        if (username.empty() || password.empty()) {
            error = "every user needs username and password";
            return nullptr;
        }
        if (!inbound->add_user({account.email, username, password})) {
            error = "duplicate mieru username";
            return nullptr;
        }
    }
    if (!inbound->listen(spec.listen, spec.port, transport(spec.settings), mtu)) {
        error = "listen failed";
        return nullptr;
    }
    MieruInbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& us) {
        return ptr->add_user({email, setting(us, "username", "user"), setting(us, "password", "pass")});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<MieruInbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    MieruLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.transport = transport(spec.settings);
    cfg.username = str(spec.settings, "username", "user");
    cfg.password = str(spec.settings, "password", "pass");
    cfg.dns = spec.dns;
    if (!parse_traffic_pattern(spec.settings, cfg.traffic_pattern, error)) {
        return {};
    }
    if (cfg.username.empty() || cfg.password.empty()) {
        error = "username and password are required";
        return {};
    }
    return make_mieru_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& mieru() {
    static const ProtocolModule module{"mieru", {"mieru"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
