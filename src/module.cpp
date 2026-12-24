// mieru module entry point: TCP / UDP inbound and landing, interoperable with
// the official mita server and client. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "inbound.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    uint16_t mtu = u16(spec.settings, "mtu", 1400);
    auto inbound = std::make_unique<MieruInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        auto username = str(account.fields, "username", "user");
        auto password = str(account.fields, "password", "pass");
        if (username.empty() || password.empty()) {
            error = "every user needs username and password";
            return nullptr;
        }
        inbound->add_user({account.email, username, password});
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
