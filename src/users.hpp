#pragma once

#include "session_types.hpp"

#include <openssl/mem.h>

namespace kerlico::mieru_internal {

struct WindowKeyEntry {
    uint64_t window_sec{0};
    uint8_t key[m::KEY_LEN]{};
    m::Aead aead;

    WindowKeyEntry(uint64_t w, const uint8_t k[m::KEY_LEN]) noexcept
        : window_sec(w), aead(k) {
        std::memcpy(key, k, m::KEY_LEN);
    }

    bool key_equals(const uint8_t other[m::KEY_LEN]) const noexcept {
        return other != nullptr && CRYPTO_memcmp(key, other, m::KEY_LEN) == 0;
    }
};

struct WindowTriplet {
    uint64_t center_sec{0};
    // Ordered for fastest hit on synced clocks: [t, t - 120, t + 120].
    std::shared_ptr<const WindowKeyEntry> entries[3];
};

inline bool window_in_current_triplet(uint64_t window_sec,
                                      uint64_t center_sec) noexcept {
    return window_sec == center_sec || window_sec + 120ULL == center_sec ||
           center_sec + 120ULL == window_sec;
}

class UserWindowKeyCache {
public:
    static uint64_t next_cache_id() noexcept {
        static std::atomic<uint64_t> g_id{1};
        return g_id.fetch_add(1, std::memory_order_relaxed);
    }

    explicit UserWindowKeyCache(const uint8_t hashed_password[m::KEY_LEN]) noexcept
        : pbkdf2_(hashed_password) {}

    std::shared_ptr<const WindowKeyEntry> get_or_derive(uint64_t window_sec) {
        struct TlsKeySlot {
            uint64_t cache_id{0};
            uint64_t window_sec{0};
            std::shared_ptr<const WindowKeyEntry> entry;
        };
        thread_local TlsKeySlot tls;
        if (tls.cache_id == cache_id_ && tls.window_sec == window_sec &&
            tls.entry) [[likely]] {
            return tls.entry;
        }
        {
            std::shared_lock<std::shared_mutex> rlock(mu_);
            for (const auto& e : slots_) {
                if (e && e->window_sec == window_sec) {
                    tls = TlsKeySlot{cache_id_, window_sec, e};
                    return e;
                }
            }
        }
        std::unique_lock<std::shared_mutex> wlock(mu_);
        auto res = get_or_derive_locked(window_sec);
        tls = TlsKeySlot{cache_id_, window_sec, res};
        return res;
    }

    WindowTriplet get_triplet(uint64_t center_sec);

private:
    std::shared_ptr<const WindowKeyEntry> get_or_derive_locked(uint64_t window_sec) {
        for (const auto& e : slots_) {
            if (e && e->window_sec == window_sec) return e;
        }
        uint8_t derived[m::KEY_LEN];
        pbkdf2_.derive_window_key(window_sec, derived);
        auto created = std::make_shared<WindowKeyEntry>(window_sec, derived);
        slots_[next_slot_ & (slots_.size() - 1)] = created;
        ++next_slot_;
        return created;
    }

    const uint64_t cache_id_{next_cache_id()};
    m::PreKeyedPbkdf2 pbkdf2_;
    mutable std::shared_mutex mu_;
    std::array<std::shared_ptr<const WindowKeyEntry>, 8> slots_{};
    size_t next_slot_{0};
    WindowTriplet triplet_{};
};

// Published directories are immutable. Sessions keep only a weak generation
// token so that removing a user also invalidates outstanding sessions.
struct StoredUser {
    std::string email;
    std::string username;
    std::vector<uint8_t> hashed_password;
    m::UserHintHasher hint_hasher;
    std::shared_ptr<UserWindowKeyCache> key_cache;
    std::shared_ptr<void> generation;
};

class UserDirectory {
public:
    static constexpr size_t kAffinitySlots = 1024;

    explicit UserDirectory(std::vector<StoredUser> list = {})
        : users_(std::move(list)) {
        hints_.reserve(users_.size());
        for (const auto& u : users_) {
            hints_.push_back(u.hint_hasher);
        }
        for (auto& slot : peer_affinity_) {
            slot.store(0, std::memory_order_relaxed);
        }
    }

    bool empty() const noexcept { return users_.empty(); }
    size_t size() const noexcept { return users_.size(); }

    struct MatchResult {
        const StoredUser* user{nullptr};
        std::shared_ptr<const WindowKeyEntry> key_entry;
        UnifiedMeta meta{};
    };

    std::optional<MatchResult> discover(uint32_t peer_ip_hash32,
                                        const uint8_t nonce[m::NONCE_LEN],
                                        const uint8_t sealed_meta[48]) const;

private:
    std::vector<m::UserHintHasher> hints_;
    std::vector<StoredUser> users_;
    mutable std::array<std::atomic<uint64_t>, kAffinitySlots> peer_affinity_{};
};

}  // namespace kerlico::mieru_internal
