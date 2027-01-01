#include "users.hpp"

namespace kerlico::mieru_internal {

std::optional<UserDirectory::MatchResult> UserDirectory::discover(
    uint32_t peer_ip_hash32, const uint8_t nonce[m::NONCE_LEN], const uint8_t sealed_meta[48]) const {
    if (users_.empty() || nonce == nullptr || sealed_meta == nullptr) return std::nullopt;
    const uint64_t center = m::rounded_time_window(unix_now());
    uint8_t plain[m::METADATA_LEN];

    auto try_user = [&](size_t idx) -> std::optional<MatchResult> {
        if (!hints_[idx].check(nonce)) return std::nullopt;
        const StoredUser& u = users_[idx];
        if (!u.key_cache) return std::nullopt;
        WindowTriplet trip = u.key_cache->get_triplet(center);
        for (const auto& entry : trip.entries) {
            if (!entry) continue;
            if (entry->aead.open_to(nonce, sealed_meta, 48, plain)) {
                auto meta = parse_unified_meta(plain, m::METADATA_LEN);
                if (!meta.has_value()) return std::nullopt;
                return MatchResult{&u, entry, *meta};
            }
        }
        return std::nullopt;
    };

    // A source-IP prediction changes lookup order only. Always verify the hint.
    size_t predicted_idx = SIZE_MAX;
    if (peer_ip_hash32 != 0) {
        const uint64_t packed =
            peer_affinity_[peer_ip_hash32 & (kAffinitySlots - 1)].load(
                std::memory_order_relaxed);
        if (static_cast<uint32_t>(packed >> 32) == peer_ip_hash32) {
            const size_t cand = static_cast<uint32_t>(packed);
            if (cand < users_.size()) {
                predicted_idx = cand;
                if (auto hit = try_user(cand)) return hit;
            }
        }
    }

    for (size_t i = 0; i < users_.size(); ++i) {
        if (i == predicted_idx) continue;
        if (auto hit = try_user(i)) {
            if (peer_ip_hash32 != 0 && i <= UINT32_MAX) {
                const uint64_t packed =
                    (static_cast<uint64_t>(peer_ip_hash32) << 32) |
                    static_cast<uint32_t>(i);
                peer_affinity_[peer_ip_hash32 & (kAffinitySlots - 1)].store(
                    packed, std::memory_order_relaxed);
            }
            return hit;
        }
    }
    return std::nullopt;
}

WindowTriplet UserWindowKeyCache::get_triplet(uint64_t center_sec) {
    {
        std::shared_lock<std::shared_mutex> rlock(mu_);
        if (triplet_.center_sec == center_sec && triplet_.entries[0]) {
            return triplet_;
        }
    }
    std::unique_lock<std::shared_mutex> wlock(mu_);
    if (triplet_.center_sec == center_sec && triplet_.entries[0]) {
        return triplet_;
    }
    constexpr uint64_t kInterval = 120;
    WindowTriplet built;
    built.center_sec = center_sec;
    built.entries[0] = get_or_derive_locked(center_sec);
    built.entries[1] = get_or_derive_locked(center_sec - kInterval);
    built.entries[2] = get_or_derive_locked(center_sec + kInterval);
    triplet_ = built;
    return built;
}

}  // namespace kerlico::mieru_internal
