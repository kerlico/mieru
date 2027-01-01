#pragma once

/// High-performance, zero-tree, low-residency C++20 containers for the Mieru
/// data plane:
///   - AlignedRawBuf & SmallVec: 64-byte-aligned uninitialized byte buffers and
///     inline-storage vectors avoiding zero-fill and steady-state heap traffic.
///   - SimdReplayFilter: 64-shard, 16-way set-associative SIMD (NEON / SSE2)
///     post-AEAD 128-bit/192-bit nonce replay filter with 4-minute TTL expiry.
///   - FlatHashMap: Open-addressing power-of-2 flat hash table with automatic
///     tombstone compaction under insert/erase churn.
///   - SlabPacketPool & RefWireSlabPool: Fixed-2KiB recycled packet buffers and
///     intrusive reference-counted wire datagram slabs.
///   - SeqRing & ReorderBitmapRing: Power-of-2 dynamic circular sliding-window
///     rings (64 -> 4096/8192 slots, 32-bit wrap-safe).
///   - ContiguousByteRing: Power-of-2 byte ring exposing direct writable tail
///     and readable scatter spans.
///   - MicroTimerHeap: O(log_4 N) 4-ary indexed min-heap timer for microsecond
///     RTO, RACK-TLP, delayed ACK, and EDF packet pacing.
///   - SessionWorkerPool: Bounded LIFO reusable 1 MiB-stack worker pool with
///     deterministic shutdown join.

#include "kerlico/core/socket_tune.hpp"

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#elif defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace kerlico::mieru {

// ----------- 0. 64B-Aligned Uninitialized Slab & Zero-Init SmallVec ---------

// 64-byte-aligned raw byte buffer that leaves storage uninitialized on
// construction and growth.
class AlignedRawBuf {
public:
    AlignedRawBuf() noexcept = default;
    explicit AlignedRawBuf(size_t initial_cap) { ensure_capacity(initial_cap); }

    ~AlignedRawBuf() noexcept { release(); }

    AlignedRawBuf(const AlignedRawBuf&) = delete;
    AlignedRawBuf& operator=(const AlignedRawBuf&) = delete;

    AlignedRawBuf(AlignedRawBuf&& o) noexcept : ptr_(o.ptr_), cap_(o.cap_) {
        o.ptr_ = nullptr;
        o.cap_ = 0;
    }

    AlignedRawBuf& operator=(AlignedRawBuf&& o) noexcept {
        if (this != &o) {
            release();
            ptr_ = o.ptr_;
            cap_ = o.cap_;
            o.ptr_ = nullptr;
            o.cap_ = 0;
        }
        return *this;
    }

    uint8_t* data() noexcept { return ptr_; }
    const uint8_t* data() const noexcept { return ptr_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return cap_ == 0; }

    uint8_t& operator[](size_t i) noexcept { return ptr_[i]; }
    const uint8_t& operator[](size_t i) const noexcept { return ptr_[i]; }

    void ensure_capacity(size_t min_cap, size_t preserve_bytes = 0) {
        if (min_cap <= cap_) return;
        if (min_cap > SIZE_MAX - 63u) [[unlikely]] {
            throw std::bad_alloc();
        }
        const size_t aligned_cap = (min_cap + 63u) & ~size_t(63u);
        auto* next = static_cast<uint8_t*>(
            ::operator new[](aligned_cap, std::align_val_t{64}));
        if (preserve_bytes > 0 && ptr_ != nullptr) {
            std::memcpy(next, ptr_, std::min(preserve_bytes, cap_));
        }
        release();
        ptr_ = next;
        cap_ = aligned_cap;
    }

    void release() noexcept {
        if (ptr_ != nullptr) {
            ::operator delete[](ptr_, std::align_val_t{64});
            ptr_ = nullptr;
            cap_ = 0;
        }
    }

private:
    uint8_t* ptr_{nullptr};
    size_t cap_{0};
};

// Inline buffer with heap spill beyond InlineN. Empty construction avoids
// element default construction, zeroing, and heap allocation while
// `size() <= InlineN`.
template <typename T, size_t InlineN>
class SmallVec {
public:
    static_assert(InlineN > 0, "InlineN must be > 0");

    SmallVec() noexcept : data_(inline_storage()) {}
    ~SmallVec() noexcept {
        clear();
        if (data_ != inline_storage()) {
            ::operator delete[](data_, std::align_val_t{alignof(T)});
        }
    }

    SmallVec(const SmallVec&) = delete;
    SmallVec& operator=(const SmallVec&) = delete;

    SmallVec(SmallVec&& o) noexcept(std::is_nothrow_move_constructible_v<T>)
        : data_(inline_storage()) {
        if (o.data_ != o.inline_storage()) {
            data_ = o.data_;
            size_ = o.size_;
            cap_ = o.cap_;
            o.data_ = o.inline_storage();
            o.size_ = 0;
            o.cap_ = InlineN;
        } else {
            try {
                for (; size_ < o.size_; ++size_) {
                    new (data_ + size_) T(std::move(o.data_[size_]));
                }
            } catch (...) {
                clear();
                throw;
            }
            o.clear();
        }
    }

    SmallVec& operator=(SmallVec&& o) noexcept(
        std::is_nothrow_move_constructible_v<T>) {
        if (this == &o) return *this;
        clear();
        if (data_ != inline_storage()) {
            ::operator delete[](data_, std::align_val_t{alignof(T)});
            data_ = inline_storage();
            cap_ = InlineN;
        }
        if (o.data_ != o.inline_storage()) {
            data_ = o.data_;
            size_ = o.size_;
            cap_ = o.cap_;
            o.data_ = o.inline_storage();
            o.size_ = 0;
            o.cap_ = InlineN;
        } else {
            for (; size_ < o.size_; ++size_) {
                new (data_ + size_) T(std::move(o.data_[size_]));
            }
            o.clear();
        }
        return *this;
    }

    T* data() noexcept { return data_; }
    const T* data() const noexcept { return data_; }
    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return size_ == 0; }

    T* begin() noexcept { return data_; }
    T* end() noexcept { return data_ + size_; }
    const T* begin() const noexcept { return data_; }
    const T* end() const noexcept { return data_ + size_; }

    T& operator[](size_t i) noexcept { return data_[i]; }
    const T& operator[](size_t i) const noexcept { return data_[i]; }
    T& back() noexcept { return data_[size_ - 1]; }
    const T& back() const noexcept { return data_[size_ - 1]; }

    template <typename... Args>
    T& emplace_back(Args&&... args) {
        if (size_ >= cap_) [[unlikely]] {
            return emplace_back_slow(std::forward<Args>(args)...);
        }
        T* slot = new (data_ + size_) T(std::forward<Args>(args)...);
        ++size_;
        return *slot;
    }

    void push_back(const T& v) { (void)emplace_back(v); }
    void push_back(T&& v) { (void)emplace_back(std::move(v)); }

    void pop_back() noexcept {
        --size_;
        if constexpr (!std::is_trivially_destructible_v<T>) {
            data_[size_].~T();
        }
    }

    void resize_truncate(size_t new_size) noexcept {
        if (new_size >= size_) return;
        if constexpr (!std::is_trivially_destructible_v<T>) {
            while (size_ > new_size) {
                --size_;
                data_[size_].~T();
            }
        } else {
            size_ = new_size;
        }
    }

    void clear() noexcept {
        if constexpr (!std::is_trivially_destructible_v<T>) {
            for (size_t i = size_; i > 0; --i) {
                data_[i - 1].~T();
            }
        }
        size_ = 0;
    }

private:
    T* inline_storage() noexcept {
        return reinterpret_cast<T*>(inline_raw_);
    }

    template <typename... Args>
    T& emplace_back_slow(Args&&... args) {
        if (cap_ > (SIZE_MAX / sizeof(T)) / 2) [[unlikely]] {
            throw std::bad_alloc();
        }
        const size_t new_cap = cap_ * 2;
        auto* next = static_cast<T*>(
            ::operator new[](sizeof(T) * new_cap, std::align_val_t{alignof(T)}));
        // Construct the new element before moving or destroying existing items
        // so `v.push_back(v[i])` reads from live storage and throwing leaves
        // `*this` unchanged.
        try {
            new (next + size_) T(std::forward<Args>(args)...);
        } catch (...) {
            ::operator delete[](next, std::align_val_t{alignof(T)});
            throw;
        }
        size_t built = 0;
        try {
            for (; built < size_; ++built) {
                new (next + built) T(std::move_if_noexcept(data_[built]));
            }
        } catch (...) {
            if constexpr (!std::is_trivially_destructible_v<T>) {
                next[size_].~T();
                while (built > 0) {
                    --built;
                    next[built].~T();
                }
            }
            ::operator delete[](next, std::align_val_t{alignof(T)});
            throw;
        }
        if constexpr (!std::is_trivially_destructible_v<T>) {
            for (size_t i = size_; i > 0; --i) {
                data_[i - 1].~T();
            }
        }
        if (data_ != inline_storage()) {
            ::operator delete[](data_, std::align_val_t{alignof(T)});
        }
        data_ = next;
        cap_ = new_cap;
        ++size_;
        return data_[size_ - 1];
    }

    T* data_;
    size_t size_{0};
    size_t cap_{InlineN};
    alignas(T) std::byte inline_raw_[sizeof(T) * InlineN];
};

// Strong 64-bit SplitMix64 / WyHash-style finalizer.
inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

// -------------------- 1. Sharded 16-Way SIMD Replay Filter ------------------

class SimdReplayFilter {
public:
    static constexpr size_t kNumShards = 64;
    static constexpr size_t kSetsPerShard = 128;  // 64 * 128 * 16 = 131,072 slots
    static constexpr size_t kWays = 16;
    static constexpr uint32_t kTtlSeconds = 240;  // 4-minute replay window

    SimdReplayFilter() : shards_(std::make_unique<Shard[]>(kNumShards)) {}

    bool reject_and_record(uint64_t peer_hash, const uint8_t nonce16[16]) noexcept {
        uint64_t n_lo = 0, n_hi = 0;
        std::memcpy(&n_lo, nonce16, 8);
        std::memcpy(&n_hi, nonce16 + 8, 8);

        const uint64_t key_lo = n_lo ^ mix64(peer_hash ^ 0x9e3779b97f4a7c15ULL);
        const uint64_t key_hi = n_hi ^ (peer_hash * 0x517cc1b727220a95ULL);
        return reject_and_record_keys(key_lo, key_hi);
    }

    bool reject_and_record_nonce24(uint64_t peer_hash,
                                   const uint8_t nonce24[24]) noexcept {
        uint64_t n0 = 0, n1 = 0, n2 = 0;
        std::memcpy(&n0, nonce24, 8);
        std::memcpy(&n1, nonce24 + 8, 8);
        std::memcpy(&n2, nonce24 + 16, 8);

        const uint64_t scope =
            mix64(peer_hash ^ mix64(n2 ^ 0x9e3779b97f4a7c15ULL));
        const uint64_t key_lo = n0 ^ mix64(scope ^ 0x9e3779b97f4a7c15ULL);
        const uint64_t key_hi = n1 ^ (scope * 0x517cc1b727220a95ULL) ^ n2;
        return reject_and_record_keys(key_lo, key_hi);
    }

private:
    bool reject_and_record_keys(uint64_t key_lo, uint64_t key_hi) noexcept {
        const uint64_t h = mix64(key_lo ^ mix64(key_hi));

        const size_t shard_idx = static_cast<size_t>(h >> 58);  // top 6 bits -> 0..63
        const size_t set_idx = static_cast<size_t>((h >> 8) & (kSetsPerShard - 1));
        const uint8_t tag = static_cast<uint8_t>(0x80u | (h & 0x7Fu));
        const uint32_t now_s = monotonic_sec();

        Shard& shard = shards_[shard_idx];
        std::lock_guard<std::mutex> lock(shard.mu);
        Bucket& b = shard.sets[set_idx];

        uint32_t match_mask = simd_match_tag16(b.tags, tag);
        while (match_mask != 0) {
            const unsigned w = static_cast<unsigned>(__builtin_ctz(match_mask));
            match_mask &= (match_mask - 1u);
            if (now_s - b.stamp[w] <= kTtlSeconds &&
                b.lo[w] == key_lo && b.hi[w] == key_hi) {
                return true;
            }
        }

        // Insert into first empty/expired slot, else clock-hand victim.
        size_t slot = kWays;
        for (size_t w = 0; w < kWays; ++w) {
            if (b.tags[w] == 0 || (now_s - b.stamp[w] > kTtlSeconds)) {
                slot = w;
                break;
            }
        }
        if (slot == kWays) {
            slot = b.clock_hand & (kWays - 1);
            b.clock_hand = static_cast<uint8_t>((slot + 1) & (kWays - 1));
        }
        b.tags[slot] = tag;
        b.lo[slot] = key_lo;
        b.hi[slot] = key_hi;
        b.stamp[slot] = now_s;
        return false;
    }
    struct Bucket {
        alignas(16) uint8_t tags[kWays]{};
        uint64_t lo[kWays]{};
        uint64_t hi[kWays]{};
        uint32_t stamp[kWays]{};
        uint8_t clock_hand{0};
    };

    struct alignas(64) Shard {
        std::mutex mu;
        Bucket sets[kSetsPerShard]{};
    };

    static uint32_t monotonic_sec() noexcept {
        static const auto t0 = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - t0);
        return static_cast<uint32_t>(elapsed.count() + 1000);
    }

    static uint32_t simd_match_tag16(const uint8_t tags[16], uint8_t needle) noexcept {
#if defined(__aarch64__) || defined(_M_ARM64)
        const uint8x16_t v = vld1q_u8(tags);
        const uint8x16_t eq = vceqq_u8(v, vdupq_n_u8(needle));
        static constexpr uint8_t kBitWeights[16] = {
            1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128
        };
        const uint8x16_t masked = vandq_u8(eq, vld1q_u8(kBitWeights));
        const uint32_t lo = vaddv_u8(vget_low_u8(masked));
        const uint32_t hi = vaddv_u8(vget_high_u8(masked));
        return lo | (hi << 8);
#elif defined(__x86_64__) || defined(_M_X64)
        const __m128i v = _mm_load_si128(reinterpret_cast<const __m128i*>(tags));
        const __m128i eq = _mm_cmpeq_epi8(v, _mm_set1_epi8(static_cast<char>(needle)));
        return static_cast<uint32_t>(_mm_movemask_epi8(eq)) & 0xFFFFu;
#else
        uint32_t m = 0;
        for (unsigned i = 0; i < 16; ++i) {
            if (tags[i] == needle) m |= (1u << i);
        }
        return m;
#endif
    }

    std::unique_ptr<Shard[]> shards_;
};

// --------- 2. Open-Addressing Flat Hash Table with Tombstone Compaction -----

template <typename K, typename V, typename Hash = std::hash<K>,
          typename KeyEq = std::equal_to<K>>
class FlatHashMap {
public:
    enum class SlotState : uint8_t { Empty = 0, Occupied = 1, Tombstone = 2 };

    struct Slot {
        SlotState state{SlotState::Empty};
        uint8_t tag{0};
        K key{};
        V value{};
    };

    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }
    size_t capacity() const noexcept { return slots_.size(); }

    void clear() noexcept {
        for (auto& s : slots_) {
            if (s.state == SlotState::Occupied) {
                s.value = V{};
                s.key = K{};
            }
            s.state = SlotState::Empty;
            s.tag = 0;
        }
        size_ = 0;
        tombstones_ = 0;
    }

    void clear_and_release() noexcept {
        std::vector<Slot>().swap(slots_);
        size_ = 0;
        tombstones_ = 0;
    }

    V* find(const K& key) noexcept {
        if (slots_.empty() || size_ == 0) return nullptr;
        const uint64_t h = mix64(hasher_(key));
        const uint8_t tag = static_cast<uint8_t>(h & 0xFFu);
        const size_t mask = slots_.size() - 1;
        size_t idx = static_cast<size_t>(h >> 8) & mask;
        for (size_t probe = 0; probe < slots_.size(); ++probe) {
            Slot& s = slots_[idx];
            if (s.state == SlotState::Empty) return nullptr;
            if (s.state == SlotState::Occupied && s.tag == tag && eq_(s.key, key)) {
                return &s.value;
            }
            idx = (idx + 1) & mask;
        }
        return nullptr;
    }

    const V* find(const K& key) const noexcept {
        return const_cast<FlatHashMap*>(this)->find(key);
    }

    // Inserts or overwrites `key`, returning a reference to its stored value.
    V& upsert(K key, V value) {
        ensure_room();
        const uint64_t h = mix64(hasher_(key));
        const uint8_t tag = static_cast<uint8_t>(h & 0xFFu);
        const size_t mask = slots_.size() - 1;
        size_t idx = static_cast<size_t>(h >> 8) & mask;
        size_t first_tomb = SIZE_MAX;

        for (size_t probe = 0; probe < slots_.size(); ++probe) {
            Slot& s = slots_[idx];
            if (s.state == SlotState::Empty) {
                Slot& target = (first_tomb != SIZE_MAX) ? slots_[first_tomb] : s;
                if (first_tomb != SIZE_MAX) --tombstones_;
                target.state = SlotState::Occupied;
                target.tag = tag;
                target.key = std::move(key);
                target.value = std::move(value);
                ++size_;
                return target.value;
            }
            if (s.state == SlotState::Tombstone) {
                if (first_tomb == SIZE_MAX) first_tomb = idx;
            } else if (s.tag == tag && eq_(s.key, key)) {
                s.value = std::move(value);
                return s.value;
            }
            idx = (idx + 1) & mask;
        }
        rehash(slots_.size() * 2);
        return upsert(std::move(key), std::move(value));
    }

    // Returns pointer to existing value, or default-constructs one in-place.
    V& get_or_emplace(const K& key, bool* inserted = nullptr) {
        ensure_room();
        const uint64_t h = mix64(hasher_(key));
        const uint8_t tag = static_cast<uint8_t>(h & 0xFFu);
        const size_t mask = slots_.size() - 1;
        size_t idx = static_cast<size_t>(h >> 8) & mask;
        size_t first_tomb = SIZE_MAX;

        for (size_t probe = 0; probe < slots_.size(); ++probe) {
            Slot& s = slots_[idx];
            if (s.state == SlotState::Empty) {
                Slot& target = (first_tomb != SIZE_MAX) ? slots_[first_tomb] : s;
                if (first_tomb != SIZE_MAX) --tombstones_;
                target.state = SlotState::Occupied;
                target.tag = tag;
                target.key = key;
                target.value = V{};
                ++size_;
                if (inserted) *inserted = true;
                return target.value;
            }
            if (s.state == SlotState::Tombstone) {
                if (first_tomb == SIZE_MAX) first_tomb = idx;
            } else if (s.tag == tag && eq_(s.key, key)) {
                if (inserted) *inserted = false;
                return s.value;
            }
            idx = (idx + 1) & mask;
        }
        rehash(slots_.size() * 2);
        return get_or_emplace(key, inserted);
    }

    bool erase(const K& key) noexcept {
        if (slots_.empty() || size_ == 0) return false;
        const uint64_t h = mix64(hasher_(key));
        const uint8_t tag = static_cast<uint8_t>(h & 0xFFu);
        const size_t mask = slots_.size() - 1;
        size_t idx = static_cast<size_t>(h >> 8) & mask;
        for (size_t probe = 0; probe < slots_.size(); ++probe) {
            Slot& s = slots_[idx];
            if (s.state == SlotState::Empty) return false;
            if (s.state == SlotState::Occupied && s.tag == tag && eq_(s.key, key)) {
                s.state = SlotState::Tombstone;
                s.tag = 0;
                s.key = K{};
                s.value = V{};
                --size_;
                ++tombstones_;
                if (size_ == 0) {
                    if (slots_.size() > 32) {
                        clear_and_release();
                    } else {
                        clear();
                    }
                } else if (slots_.size() > 32 && size_ * 8 < slots_.size() &&
                           tombstones_ * 2 > slots_.size()) {
                    try {
                        rehash(std::max<size_t>(16, slots_.size() / 2));
                    } catch (...) {
                    }
                }
                return true;
            }
            idx = (idx + 1) & mask;
        }
        return false;
    }

    template <typename Pred>
    size_t erase_if(Pred&& pred) {
        size_t removed = 0;
        for (auto& s : slots_) {
            if (s.state == SlotState::Occupied && pred(s.key, s.value)) {
                s.state = SlotState::Tombstone;
                s.tag = 0;
                s.key = K{};
                s.value = V{};
                --size_;
                ++tombstones_;
                ++removed;
            }
        }
        if (removed > 0) {
            if (size_ == 0) {
                if (slots_.size() > 32) {
                    clear_and_release();
                } else {
                    clear();
                }
            } else if (slots_.size() > 32 && size_ * 8 < slots_.size()) {
                rehash(std::max<size_t>(16, slots_.size() / 2));
            }
        }
        return removed;
    }

    template <typename Fn>
    void for_each(Fn&& fn) {
        for (auto& s : slots_) {
            if (s.state == SlotState::Occupied) {
                fn(s.key, s.value);
            }
        }
    }

private:
    void ensure_room() {
        if (slots_.empty()) {
            slots_.resize(16);
            return;
        }
        if ((size_ + tombstones_ + 1) * 4 >= slots_.size() * 3) {
            // Compact tombstones in-place if load is actually < 37.5%, else grow 2x.
            const size_t next_cap =
                (size_ * 8 < slots_.size() * 3) ? slots_.size() : (slots_.size() * 2);
            rehash(next_cap);
        }
    }

    void rehash(size_t new_cap) {
        size_t cap = 16;
        while (cap < new_cap || (size_ + 1) * 4 >= cap * 3) cap <<= 1;
        std::vector<Slot> old;
        old.swap(slots_);
        slots_.resize(cap);
        size_ = 0;
        tombstones_ = 0;
        for (auto& s : old) {
            if (s.state == SlotState::Occupied) {
                upsert(std::move(s.key), std::move(s.value));
            }
        }
    }

    std::vector<Slot> slots_;
    size_t size_{0};
    size_t tombstones_{0};
    [[no_unique_address]] Hash hasher_{};
    [[no_unique_address]] KeyEq eq_{};
};

// ------------------ 3. Recycled 2 KiB Packet Buffer Pool --------------------

struct PacketBuf {
    std::unique_ptr<uint8_t[]> data;
    uint32_t capacity{0};
    uint32_t size{0};

    bool empty() const noexcept { return size == 0; }
};

class SlabPacketPool {
public:
    static constexpr uint32_t kSlabBytes = 2048;
    static constexpr size_t kMaxCached = 512;

    PacketBuf acquire(size_t len) {
        PacketBuf b;
        if (len == 0) return b;
        if (len <= kSlabBytes && !free_.empty()) {
            b.data = std::move(free_.back());
            free_.pop_back();
            b.capacity = kSlabBytes;
            b.size = static_cast<uint32_t>(len);
            return b;
        }
        const uint32_t alloc_cap =
            (len <= kSlabBytes) ? kSlabBytes : static_cast<uint32_t>(len);
        b.data.reset(new uint8_t[alloc_cap]);
        b.capacity = alloc_cap;
        b.size = static_cast<uint32_t>(len);
        return b;
    }

    PacketBuf copy_from(const uint8_t* src, size_t len) {
        PacketBuf b = acquire(len);
        if (len > 0 && src != nullptr) {
            std::memcpy(b.data.get(), src, len);
        }
        return b;
    }

    void recycle(PacketBuf&& b) noexcept {
        if (!b.data) return;
        if (b.capacity == kSlabBytes && free_.size() < kMaxCached) {
            b.size = 0;
            free_.push_back(std::move(b.data));
        } else {
            b.data.reset();
            b.capacity = 0;
            b.size = 0;
        }
    }

    void clear_and_release() noexcept {
        std::vector<std::unique_ptr<uint8_t[]>>().swap(free_);
    }

private:
    std::vector<std::unique_ptr<uint8_t[]>> free_;
};

// Intrusive reference-counted 2 KiB wire datagram slab shared between
// `MieruSession::flights_` (which decrypts the sealed payload on retransmission)
// and `MieruLink`'s asynchronous UDP send queue, GSO batcher, and zero-copy DMA table.
class RefWireSlabPool;

struct alignas(64) RefWireSlab {
    static constexpr size_t kMaxWireBytes = 2048;

    std::shared_ptr<RefWireSlabPool> owner;
    RefWireSlab* next_free{nullptr};
    std::atomic<uint32_t> refs{1};
    std::atomic<bool> sealed_ready{false};
    uint16_t wire_len{0};
    uint16_t enc_payload_offset{0};
    uint16_t payload_len{0};
    alignas(16) uint8_t wire[kMaxWireBytes];
};

class RefWireSlabPool : public std::enable_shared_from_this<RefWireSlabPool> {
public:
    static constexpr size_t kMaxCached = 1024;

    ~RefWireSlabPool() noexcept { clear_and_release(); }

    void acquire_batch(RefWireSlab** out, size_t count) {
        size_t got = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            while (got < count && free_head_ != nullptr) {
                RefWireSlab* s = free_head_;
                free_head_ = s->next_free;
                --free_count_;
                s->next_free = nullptr;
                s->refs.store(1, std::memory_order_relaxed);
                s->sealed_ready.store(false, std::memory_order_relaxed);
                s->wire_len = 0;
                s->enc_payload_offset = 0;
                s->payload_len = 0;
                out[got++] = s;
            }
        }
        if (got < count) {
            auto self = shared_from_this();
            try {
                while (got < count) {
                    auto* s = new RefWireSlab();
                    s->owner = self;
                    out[got++] = s;
                }
            } catch (...) {
                while (got > 0) {
                    release_one(out[--got]);
                }
                throw;
            }
        }
    }

    void release_one(RefWireSlab* s) noexcept {
        if (!s) return;
        // Clear `owner` before caching on `free_head_` so cached slabs do not
        // retain a cyclic reference to `RefWireSlabPool`.
        std::shared_ptr<RefWireSlabPool> keep_alive = std::move(s->owner);
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (free_count_ < kMaxCached && !closed_) {
                s->next_free = free_head_;
                free_head_ = s;
                ++free_count_;
                return;
            }
        }
        delete s;
    }

    void attach_owner(RefWireSlab* s) noexcept {
        if (s && !s->owner) {
            s->owner = shared_from_this();
        }
    }

    void clear_and_release() noexcept {
        RefWireSlab* list = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            closed_ = true;
            list = free_head_;
            free_head_ = nullptr;
            free_count_ = 0;
        }
        while (list != nullptr) {
            RefWireSlab* nxt = list->next_free;
            delete list;
            list = nxt;
        }
    }

private:
    std::mutex mu_;
    RefWireSlab* free_head_{nullptr};
    size_t free_count_{0};
    bool closed_{false};
};

class RefWireSlabHandle {
public:
    RefWireSlabHandle() noexcept = default;
    explicit RefWireSlabHandle(RefWireSlab* s) noexcept : ptr_(s) {}

    RefWireSlabHandle(const RefWireSlabHandle& o) noexcept : ptr_(o.ptr_) {
        if (ptr_) ptr_->refs.fetch_add(1, std::memory_order_relaxed);
    }

    RefWireSlabHandle& operator=(const RefWireSlabHandle& o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            if (ptr_) ptr_->refs.fetch_add(1, std::memory_order_relaxed);
        }
        return *this;
    }

    RefWireSlabHandle(RefWireSlabHandle&& o) noexcept : ptr_(o.ptr_) {
        o.ptr_ = nullptr;
    }

    RefWireSlabHandle& operator=(RefWireSlabHandle&& o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            o.ptr_ = nullptr;
        }
        return *this;
    }

    ~RefWireSlabHandle() noexcept { reset(); }

    void reset() noexcept {
        if (!ptr_) return;
        RefWireSlab* s = ptr_;
        ptr_ = nullptr;
        if (s->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            if (auto pool = std::move(s->owner)) {
                pool->release_one(s);
            } else {
                delete s;
            }
        }
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    RefWireSlab* get() const noexcept { return ptr_; }
    RefWireSlab* operator->() const noexcept { return ptr_; }

private:
    RefWireSlab* ptr_{nullptr};
};

inline void acquire_wire_slabs(const std::shared_ptr<RefWireSlabPool>& pool,
                               RefWireSlabHandle* out_handles, size_t count) {
    if (count == 0) return;
    if (!pool) {
        for (size_t i = 0; i < count; ++i) {
            out_handles[i] = RefWireSlabHandle(new RefWireSlab());
        }
        return;
    }
    RefWireSlab* raw[16];
    size_t pos = 0;
    while (pos < count) {
        const size_t chunk = std::min<size_t>(16, count - pos);
        pool->acquire_batch(raw, chunk);
        for (size_t i = 0; i < chunk; ++i) {
            pool->attach_owner(raw[i]);
            out_handles[pos + i] = RefWireSlabHandle(raw[i]);
        }
        pos += chunk;
    }
}

// ------------- 4. Power-of-2 Dynamic Circular Sequence Rings ----------------

// Wrap-safe 32-bit sequence helpers (RFC 1982 serial number arithmetic).
inline bool seq32_le(uint32_t a, uint32_t b) noexcept {
    return static_cast<uint32_t>(b - a) < 0x80000000u;
}
inline bool seq32_lt(uint32_t a, uint32_t b) noexcept {
    return a != b && seq32_le(a, b);
}

// Dynamic circular ring for unacknowledged outbound flights in [base_, end_).
template <typename T>
class SeqRing {
public:
    static constexpr size_t kMaxCap = 8192;

    bool empty() const noexcept { return count_ == 0; }
    size_t size() const noexcept { return count_; }
    uint32_t base_seq() const noexcept { return base_; }
    uint32_t end_seq() const noexcept { return end_; }

    T* find(uint32_t seq) noexcept {
        if (count_ == 0 || slots_.empty()) return nullptr;
        const uint32_t span = end_ - base_;
        const uint32_t off = seq - base_;
        if (off >= span) return nullptr;
        Slot& s = slots_[seq & (slots_.size() - 1)];
        return (s.occupied && s.seq == seq) ? &s.val : nullptr;
    }

    const T* find(uint32_t seq) const noexcept {
        return const_cast<SeqRing*>(this)->find(seq);
    }

    T* insert(uint32_t seq, T value) {
        if (count_ == 0) {
            base_ = seq;
            end_ = seq;
        } else if (seq32_lt(seq, base_)) {
            const uint32_t need_back = base_ - seq;
            const uint32_t cur_span = end_ - base_;
            if (static_cast<uint64_t>(need_back) +
                    static_cast<uint64_t>(cur_span) >
                kMaxCap) {
                return nullptr;
            }
            ensure_span(static_cast<size_t>(need_back) +
                        static_cast<size_t>(cur_span));
            base_ = seq;
        }
        const uint32_t off = seq - base_;
        if (off >= kMaxCap) return nullptr;
        ensure_span(off + 1);

        Slot& s = slots_[seq & (slots_.size() - 1)];
        if (!s.occupied) ++count_;
        s.occupied = true;
        s.seq = seq;
        s.val = std::move(value);
        if (seq32_le(end_, seq)) {
            end_ = seq + 1;
        }
        return &s.val;
    }

    bool erase(uint32_t seq, T* moved_out = nullptr) noexcept {
        if (count_ == 0 || slots_.empty()) return false;
        const uint32_t off = seq - base_;
        if (off >= (end_ - base_)) return false;
        Slot& s = slots_[seq & (slots_.size() - 1)];
        if (!s.occupied || s.seq != seq) return false;
        if (moved_out) *moved_out = std::move(s.val);
        s.val = T{};
        s.occupied = false;
        --count_;
        advance_base();
        return true;
    }

    // Erases all occupied entries with `seq < unack` matching `pred(seq, val)`.
    template <typename Pred, typename OnErase>
    void erase_before(uint32_t unack, Pred&& pred, OnErase&& on_erase) {
        if (count_ == 0 || slots_.empty() || seq32_le(unack, base_)) return;
        const uint32_t limit = seq32_lt(unack, end_) ? unack : end_;
        const size_t mask = slots_.size() - 1;
        for (uint32_t s_seq = base_; s_seq != limit; ++s_seq) {
            Slot& s = slots_[s_seq & mask];
            if (s.occupied && s.seq == s_seq && pred(s_seq, s.val)) {
                on_erase(s_seq, s.val);
                s.val = T{};
                s.occupied = false;
                --count_;
            }
        }
        advance_base();
    }

    template <typename Fn>
    void for_each(Fn&& fn) {
        if (count_ == 0 || slots_.empty()) return;
        const size_t mask = slots_.size() - 1;
        for (uint32_t s_seq = base_; s_seq != end_; ++s_seq) {
            Slot& s = slots_[s_seq & mask];
            if (s.occupied && s.seq == s_seq) {
                if (!fn(s_seq, s.val)) break;
            }
        }
    }

    // Highest occupied sequence number (for RACK-TLP tail probe).
    T* highest_occupied(uint32_t* out_seq = nullptr) noexcept {
        if (count_ == 0 || slots_.empty()) return nullptr;
        const size_t mask = slots_.size() - 1;
        for (uint32_t s_seq = end_ - 1;; --s_seq) {
            Slot& s = slots_[s_seq & mask];
            if (s.occupied && s.seq == s_seq) {
                if (out_seq) *out_seq = s_seq;
                return &s.val;
            }
            if (s_seq == base_) break;
        }
        return nullptr;
    }

    void clear_and_release() noexcept {
        std::vector<Slot>().swap(slots_);
        base_ = 0;
        end_ = 0;
        count_ = 0;
    }

private:
    struct Slot {
        bool occupied{false};
        uint32_t seq{0};
        T val{};
    };

    void advance_base() noexcept {
        if (count_ == 0) {
            base_ = end_;
            return;
        }
        const size_t mask = slots_.size() - 1;
        while (base_ != end_) {
            const Slot& s = slots_[base_ & mask];
            if (s.occupied && s.seq == base_) break;
            ++base_;
        }
    }

    void ensure_span(size_t needed) {
        if (needed <= slots_.size()) return;
        size_t new_cap = slots_.empty() ? 64 : slots_.size();
        while (new_cap < needed) new_cap <<= 1;
        std::vector<Slot> grown(new_cap);
        if (count_ > 0 && !slots_.empty()) {
            const size_t old_mask = slots_.size() - 1;
            const size_t new_mask = new_cap - 1;
            for (uint32_t s_seq = base_; s_seq != end_; ++s_seq) {
                Slot& old_s = slots_[s_seq & old_mask];
                if (old_s.occupied && old_s.seq == s_seq) {
                    grown[s_seq & new_mask] = std::move(old_s);
                }
            }
        }
        slots_.swap(grown);
    }

    std::vector<Slot> slots_;
    uint32_t base_{0};
    uint32_t end_{0};
    size_t count_{0};
};

// Out-of-order UDP packet reorder ring backed by a 64-bit slot bitmap.
class ReorderBitmapRing {
public:
    static constexpr size_t kMaxWindow = 4096;

    bool empty() const noexcept { return count_ == 0; }
    size_t size() const noexcept { return count_; }
    size_t held_bytes() const noexcept { return held_bytes_; }
    uint32_t max_seq_plus_one(uint32_t fallback) const noexcept {
        return (count_ > 0 && seq32_lt(fallback, max_end_)) ? max_end_ : fallback;
    }

    bool contains(uint32_t seq) const noexcept {
        if (count_ == 0 || slots_.empty()) return false;
        const size_t idx = seq & (slots_.size() - 1);
        if (((bitmap_[idx >> 6] >> (idx & 63)) & 1ULL) == 0) return false;
        return seqs_[idx] == seq;
    }

    bool insert(uint32_t next_recv, uint32_t seq, PacketBuf&& pkt) {
        const uint32_t offset = seq - next_recv;
        if (offset == 0 || offset >= kMaxWindow) return false;
        if (contains(seq)) return false;

        ensure_capacity(next_recv, offset + 1);
        const size_t idx = seq & (slots_.size() - 1);
        const uint64_t bit = 1ULL << (idx & 63);
        if ((bitmap_[idx >> 6] & bit) != 0) {
            if (held_bytes_ >= slots_[idx].size) held_bytes_ -= slots_[idx].size;
            else held_bytes_ = 0;
        } else {
            bitmap_[idx >> 6] |= bit;
            ++count_;
        }
        seqs_[idx] = seq;
        held_bytes_ += pkt.size;
        slots_[idx] = std::move(pkt);
        if (count_ == 1 || seq32_le(max_end_, seq)) {
            max_end_ = seq + 1;
        }
        return true;
    }

    // Pops `next_recv` if ready in O(1) via bitmap test.
    bool pop_ready(uint32_t next_recv, PacketBuf& out) noexcept {
        if (count_ == 0 || slots_.empty()) return false;
        const size_t idx = next_recv & (slots_.size() - 1);
        const uint64_t bit = 1ULL << (idx & 63);
        if ((bitmap_[idx >> 6] & bit) == 0 || seqs_[idx] != next_recv) {
            return false;
        }
        bitmap_[idx >> 6] &= ~bit;
        out = std::move(slots_[idx]);
        if (held_bytes_ >= out.size) held_bytes_ -= out.size;
        else held_bytes_ = 0;
        --count_;
        return true;
    }

    void clear_and_release(SlabPacketPool& pool) noexcept {
        for (size_t i = 0; i < slots_.size(); ++i) {
            if (slots_[i].data) pool.recycle(std::move(slots_[i]));
        }
        std::vector<PacketBuf>().swap(slots_);
        std::vector<uint32_t>().swap(seqs_);
        bitmap_.fill(0);
        count_ = 0;
        held_bytes_ = 0;
        max_end_ = 0;
    }

private:
    void ensure_capacity(uint32_t next_recv, size_t needed) {
        if (needed <= slots_.size()) return;
        size_t new_cap = slots_.empty() ? 64 : slots_.size();
        while (new_cap < needed && new_cap < kMaxWindow) new_cap <<= 1;
        std::vector<PacketBuf> new_slots(new_cap);
        std::vector<uint32_t> new_seqs(new_cap, 0);
        std::array<uint64_t, kMaxWindow / 64> new_bm{};

        size_t new_count = 0;
        size_t new_held = 0;
        if (count_ > 0 && !slots_.empty()) {
            const size_t old_cap = slots_.size();
            for (size_t i = 0; i < old_cap; ++i) {
                if (((bitmap_[i >> 6] >> (i & 63)) & 1ULL) != 0) {
                    const uint32_t s = seqs_[i];
                    const uint32_t off = s - next_recv;
                    if (off > 0 && off < new_cap) {
                        const size_t nidx = s & (new_cap - 1);
                        new_bm[nidx >> 6] |= (1ULL << (nidx & 63));
                        new_seqs[nidx] = s;
                        new_held += slots_[i].size;
                        new_slots[nidx] = std::move(slots_[i]);
                        ++new_count;
                    }
                }
            }
        }
        slots_.swap(new_slots);
        seqs_.swap(new_seqs);
        bitmap_ = new_bm;
        count_ = new_count;
        held_bytes_ = new_held;
    }

    std::vector<PacketBuf> slots_;
    std::vector<uint32_t> seqs_;
    std::array<uint64_t, kMaxWindow / 64> bitmap_{};
    size_t count_{0};
    size_t held_bytes_{0};
    uint32_t max_end_{0};
};

// --------- 5. Contiguous Byte Ring Supporting Direct In-Place Decrypt -------

class ContiguousByteRing {
public:
    bool empty() const noexcept { return size_ == 0; }
    size_t size() const noexcept { return size_; }

    uint8_t peek_at(size_t index) const noexcept {
        return buf_[(head_ + index) & (cap_ - 1)];
    }

    // Returns a contiguous writable pointer of at least `len` bytes at the tail
    // whenever possible without wrapping (resets head_=0 automatically when empty),
    // or nullptr if wrapping across the ring boundary is required.
    uint8_t* try_prepare_contiguous_write(size_t len) {
        if (len == 0) return buf_.data();
        if (size_ == 0) head_ = 0;
        reserve_extra(len);
        const size_t tail = (head_ + size_) & (cap_ - 1);
        if (tail + len <= cap_) {
            return buf_.data() + tail;
        }
        return nullptr;
    }

    void commit_write(size_t len) noexcept { size_ += len; }

    void push_back(const uint8_t* __restrict data, size_t len) {
        if (len == 0) return;
        if (uint8_t* __restrict dst = try_prepare_contiguous_write(len)) {
            std::memcpy(dst, data, len);
            commit_write(len);
            return;
        }
        const size_t mask = cap_ - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap_ - tail);
        uint8_t* __restrict b = buf_.data();
        std::memcpy(b + tail, data, first);
        if (len > first) {
            std::memcpy(b, data + first, len - first);
        }
        size_ += len;
    }

    void push_front(const uint8_t* __restrict data, size_t len) {
        if (len == 0) return;
        if (size_ == 0) {
            push_back(data, len);
            return;
        }
        reserve_extra(len);
        head_ = (head_ + cap_ - len) & (cap_ - 1);
        const size_t first = std::min(len, cap_ - head_);
        uint8_t* __restrict b = buf_.data();
        std::memcpy(b + head_, data, first);
        if (len > first) {
            std::memcpy(b, data + first, len - first);
        }
        size_ += len;
    }

    // Exposes up to 2 contiguous readable spans directly inside `buf_` for
    // zero-copy non-blocking `::writev(target_fd, iov, iovcnt)`.
    size_t peek_read_spans(const uint8_t*& p0, size_t& n0,
                           const uint8_t*& p1, size_t& n1) const noexcept {
        if (size_ == 0) {
            p0 = p1 = nullptr;
            n0 = n1 = 0;
            return 0;
        }
        p0 = buf_.data() + head_;
        n0 = std::min(size_, cap_ - head_);
        if (size_ > n0) {
            p1 = buf_.data();
            n1 = size_ - n0;
            return 2;
        }
        p1 = nullptr;
        n1 = 0;
        return 1;
    }

    size_t pop_front(uint8_t* __restrict out, size_t max_len) noexcept {
        const size_t take = std::min(max_len, size_);
        if (take == 0) return 0;
        const size_t first = std::min(take, cap_ - head_);
        const uint8_t* __restrict b = buf_.data();
        std::memcpy(out, b + head_, first);
        if (take > first) {
            std::memcpy(out + first, b, take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            // Reclaim only oversized (> 256 KiB) rings down to 32 KiB once empty
            // so 64–128 KiB relay bursts never thrash malloc/free/munmap.
            if (cap_ > 262144) {
                try {
                    AlignedRawBuf shrunk(32768);
                    buf_ = std::move(shrunk);
                    cap_ = 32768;
                } catch (...) {
                    buf_.release();
                    cap_ = 0;
                }
            }
            return;
        }
        head_ = (head_ + n) & (cap_ - 1);
        size_ -= n;
    }

    void clear_and_release() noexcept {
        buf_.release();
        cap_ = 0;
        head_ = 0;
        size_ = 0;
    }

private:
    void reserve_extra(size_t extra) {
        if (extra > SIZE_MAX - size_) [[unlikely]] {
            throw std::bad_alloc();
        }
        const size_t needed = size_ + extra;
        if (needed <= cap_) return;
        size_t new_cap = (cap_ == 0) ? 16384 : cap_;
        while (new_cap < needed) {
            if (new_cap > (SIZE_MAX >> 1)) [[unlikely]] {
                throw std::bad_alloc();
            }
            new_cap <<= 1;
        }
        AlignedRawBuf grown(new_cap);
        if (size_ > 0) {
            const size_t first = std::min(size_, cap_ - head_);
            std::memcpy(grown.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(grown.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_ = std::move(grown);
        cap_ = new_cap;
        head_ = 0;
    }

    AlignedRawBuf buf_;
    size_t cap_{0};
    size_t head_{0};
    size_t size_{0};
};

// ---------------- 6. 4-ary Indexed Microsecond Timer Min-Heap ---------------

class MicroTimerHeap {
public:
    bool empty() const noexcept { return nodes_.empty(); }
    size_t size() const noexcept { return nodes_.size(); }

    std::optional<int64_t> next_deadline_ns() const noexcept {
        if (nodes_.empty()) return std::nullopt;
        return nodes_[0].deadline_ns;
    }

    void schedule(uint64_t key, int64_t deadline_ns) {
        if (size_t* existing = index_.find(key)) {
            const size_t pos = *existing;
            const int64_t old = nodes_[pos].deadline_ns;
            nodes_[pos].deadline_ns = deadline_ns;
            if (deadline_ns < old) sift_up(pos);
            else if (deadline_ns > old) sift_down(pos);
            return;
        }
        const size_t pos = nodes_.size();
        nodes_.push_back(Node{deadline_ns, key});
        index_.upsert(key, pos);
        sift_up(pos);
    }

    void cancel(uint64_t key) noexcept {
        size_t* existing = index_.find(key);
        if (!existing) return;
        const size_t pos = *existing;
        index_.erase(key);
        const size_t last = nodes_.size() - 1;
        if (pos == last) {
            nodes_.pop_back();
            return;
        }
        nodes_[pos] = nodes_[last];
        nodes_.pop_back();
        if (size_t* moved_idx = index_.find(nodes_[pos].key)) {
            *moved_idx = pos;
        }
        if (pos > 0 && nodes_[pos].deadline_ns < nodes_[(pos - 1) >> 2].deadline_ns) {
            sift_up(pos);
        } else {
            sift_down(pos);
        }
    }

    std::optional<uint64_t> pop_due(int64_t now_ns) noexcept {
        if (nodes_.empty() || nodes_[0].deadline_ns > now_ns) {
            return std::nullopt;
        }
        const uint64_t due_key = nodes_[0].key;
        cancel(due_key);
        return due_key;
    }

    void clear() noexcept {
        nodes_.clear();
        index_.clear_and_release();
    }

private:
    struct Node {
        int64_t deadline_ns{0};
        uint64_t key{0};
    };

    void sift_up(size_t pos) noexcept {
        while (pos > 0) {
            const size_t parent = (pos - 1) >> 2;
            if (nodes_[pos].deadline_ns >= nodes_[parent].deadline_ns) break;
            swap_nodes(pos, parent);
            pos = parent;
        }
    }

    void sift_down(size_t pos) noexcept {
        const size_t n = nodes_.size();
        for (;;) {
            const size_t first_child = (pos << 2) + 1;
            if (first_child >= n) break;
            size_t best = pos;
            const size_t end_child = std::min(n, first_child + 4);
            for (size_t c = first_child; c < end_child; ++c) {
                if (nodes_[c].deadline_ns < nodes_[best].deadline_ns) {
                    best = c;
                }
            }
            if (best == pos) break;
            swap_nodes(pos, best);
            pos = best;
        }
    }

    void swap_nodes(size_t a, size_t b) noexcept {
        std::swap(nodes_[a], nodes_[b]);
        if (size_t* pa = index_.find(nodes_[a].key)) *pa = a;
        if (size_t* pb = index_.find(nodes_[b].key)) *pb = b;
    }

    std::vector<Node> nodes_;
    FlatHashMap<uint64_t, size_t> index_;
};

// --------- 7. Bounded LIFO Reusable 1 MiB-Stack Worker Pool -----------------

class SessionWorkerPool {
public:
    static constexpr size_t kMaxWarmIdle = 8;
    static constexpr size_t kDefaultMaxWorkers = 256;

    explicit SessionWorkerPool(size_t max_workers = kDefaultMaxWorkers)
        : max_workers_(std::max<size_t>(1, max_workers)) {
        const size_t init_cap = std::min<size_t>(max_workers_, 256);
        active_threads_.reserve(init_cap);
        exited_threads_.reserve(init_cap);
    }
    ~SessionWorkerPool() { shutdown(); }

    SessionWorkerPool(const SessionWorkerPool&) = delete;
    SessionWorkerPool& operator=(const SessionWorkerPool&) = delete;

    void submit(std::function<void()> task) {
        std::vector<CompactThread> to_reap;
        bool notify_waiter = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopped_) return;
            if (!exited_threads_.empty()) {
                to_reap.swap(exited_threads_);
                ++active_reapers_;
            }
            queue_.push_back(std::move(task));
            if (queue_.size() > idle_workers_ && live_workers_ < max_workers_) {
                const uint64_t id = ++next_id_;
                ++live_workers_;
                try {
                    active_threads_.reserve(active_threads_.size() + 1);
                    exited_threads_.reserve(active_threads_.size() +
                                            exited_threads_.size() + 1);
                    CompactThread th([this, id]() { worker_loop(id); });
                    active_threads_.emplace_back(id, std::move(th));
                } catch (...) {
                    if (live_workers_ > 0) --live_workers_;
                    if (live_workers_ > 0) {
                        notify_waiter = true;
                    } else {
                        queue_.clear();
                        drained_cv_.notify_all();
                    }
                }
            } else {
                notify_waiter = true;
            }
        }
        if (notify_waiter) {
            cv_.notify_one();
        }
        if (!to_reap.empty()) {
            join_threads(to_reap);
            std::lock_guard<std::mutex> lock(mu_);
            if (active_reapers_ > 0) --active_reapers_;
            if (active_reapers_ == 0) {
                drained_cv_.notify_all();
            }
        }
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!stopped_) {
                stopped_ = true;
                cv_.notify_all();
            }
        }
        for (;;) {
            std::vector<CompactThread> to_join;
            CompactThread self_thread;
            bool done = false;
            {
                std::unique_lock<std::mutex> lock(mu_);
                const size_t self_live =
                    is_caller_active_worker_locked() ? 1u : 0u;
                drained_cv_.wait(lock, [&] {
                    return !exited_threads_.empty() ||
                           (live_workers_ <= self_live &&
                            active_reapers_ == 0);
                });
                if (!exited_threads_.empty()) {
                    to_join.swap(exited_threads_);
                    ++active_reapers_;
                } else if (live_workers_ <= self_live &&
                           active_reapers_ == 0) {
                    for (auto it = active_threads_.begin();
                         it != active_threads_.end();) {
                        if (it->second.is_current_thread()) {
                            self_thread = std::move(it->second);
                            it = active_threads_.erase(it);
                        } else {
                            to_join.push_back(std::move(it->second));
                            it = active_threads_.erase(it);
                        }
                    }
                    if (!to_join.empty()) {
                        ++active_reapers_;
                    } else {
                        done = true;
                    }
                }
            }
            if (self_thread.joinable()) {
                self_thread.detach();
            }
            if (!to_join.empty()) {
                join_threads(to_join);
                std::lock_guard<std::mutex> lock(mu_);
                if (active_reapers_ > 0) --active_reapers_;
                if (active_reapers_ == 0) {
                    drained_cv_.notify_all();
                }
            }
            if (done) break;
        }
    }

    size_t live_workers() const {
        std::lock_guard<std::mutex> lock(mu_);
        return live_workers_;
    }

private:
    static void join_threads(std::vector<CompactThread>& list) noexcept {
        for (auto& t : list) {
            if (t.joinable()) {
                if (t.is_current_thread()) t.detach();
                else t.join();
            }
        }
    }

    bool is_caller_active_worker_locked() const noexcept {
        for (const auto& [_, t] : active_threads_) {
            if (t.is_current_thread()) return true;
        }
        return false;
    }

    void worker_loop(uint64_t id) {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu_);
                while (queue_.empty() && !stopped_) {
                    if (idle_workers_ >= kMaxWarmIdle) {
                        retire_self_locked(id);
                        return;
                    }
                    ++idle_workers_;
                    const bool got = cv_.wait_for(
                        lock, std::chrono::seconds(15),
                        [&] { return !queue_.empty() || stopped_; });
                    --idle_workers_;
                    if (!got && queue_.empty()) {
                        retire_self_locked(id);
                        return;
                    }
                }
                if (queue_.empty() && stopped_) {
                    retire_self_locked(id);
                    return;
                }
                // LIFO pop keeps top-of-stack worker caches hot on bursty streams.
                task = std::move(queue_.back());
                queue_.pop_back();
            }
            if (task) {
                try {
                    task();
                } catch (...) {
                }
            }
        }
    }

    void retire_self_locked(uint64_t id) {
        for (auto it = active_threads_.begin(); it != active_threads_.end(); ++it) {
            if (it->first == id) {
                exited_threads_.push_back(std::move(it->second));
                active_threads_.erase(it);
                break;
            }
        }
        if (live_workers_ > 0) --live_workers_;
        if (stopped_ || live_workers_ == 0) drained_cv_.notify_all();
    }

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable drained_cv_;
    std::vector<std::function<void()>> queue_;
    std::vector<std::pair<uint64_t, CompactThread>> active_threads_;
    std::vector<CompactThread> exited_threads_;
    uint64_t next_id_{0};
    size_t max_workers_{kDefaultMaxWorkers};
    size_t live_workers_{0};
    size_t idle_workers_{0};
    size_t active_reapers_{0};
    bool stopped_{false};
};

}  // namespace kerlico::mieru
