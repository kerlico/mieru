#include "mieru.hpp"

#include <openssl/aead.h>
#include <openssl/chacha.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/poly1305.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#elif defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#include <immintrin.h>
#endif

#include <algorithm>
#include <array>

namespace kerlico::mieru {

namespace {

constexpr uint32_t kSha256Iv[8] = {
    0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL,
    0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL,
};

constexpr uint32_t kChaChaSigma[4] = {
    0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
};

inline uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    std::memcpy(p, &v, sizeof(v));
}

inline uint32_t load_be32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}

inline void store_be32(uint8_t* p, uint32_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    std::memcpy(p, &v, sizeof(v));
}

inline uint64_t load_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    return v;
}

inline void store_be64(uint8_t* p, uint64_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    std::memcpy(p, &v, sizeof(v));
}

inline uint32_t rotl32(uint32_t v, unsigned s) noexcept {
    return (s == 0) ? v : ((v << s) | (v >> (32 - s)));
}

inline uint32_t rotr32(uint32_t v, unsigned s) noexcept {
    return (s == 0) ? v : ((v >> s) | (v << (32 - s)));
}

// Generic fallback PBKDF2-HMAC-SHA256 for non-32-byte inputs.
void pbkdf2_hmac_sha256_generic(const uint8_t* password, size_t password_len,
                                const uint8_t* salt, size_t salt_len,
                                uint64_t iterations, size_t out_len, uint8_t* out) {
    if (out_len == 0) return;
    static constexpr uint8_t kEmptyKey = 0;
    const uint8_t* key_ptr = (password != nullptr) ? password : &kEmptyKey;

    HMAC_CTX ctx;
    HMAC_CTX_init(&ctx);
    struct CtxGuard {
        HMAC_CTX* c;
        ~CtxGuard() { HMAC_CTX_cleanup(c); }
    } guard{&ctx};

    if (!HMAC_Init_ex(&ctx, key_ptr, password_len, EVP_sha256(), nullptr)) {
        std::memset(out, 0, out_len);
        return;
    }

    size_t done = 0;
    uint32_t block_index = 1;
    while (done < out_len) {
        if (block_index > 1) {
            HMAC_Init_ex(&ctx, nullptr, 0, nullptr, nullptr);
        }
        uint8_t be_block[4];
        store_be32(be_block, block_index);
        if (salt_len > 0 && salt != nullptr) {
            HMAC_Update(&ctx, salt, salt_len);
        }
        HMAC_Update(&ctx, be_block, sizeof(be_block));

        alignas(8) uint8_t u[SHA256_DIGEST_LENGTH];
        unsigned u_len = 0;
        HMAC_Final(&ctx, u, &u_len);

        alignas(8) uint8_t t[SHA256_DIGEST_LENGTH];
        std::memcpy(t, u, sizeof(t));

        for (uint64_t i = 1; i < iterations; ++i) {
            HMAC_Init_ex(&ctx, nullptr, 0, nullptr, nullptr);
            HMAC_Update(&ctx, u, SHA256_DIGEST_LENGTH);
            HMAC_Final(&ctx, u, &u_len);
            for (size_t j = 0; j < SHA256_DIGEST_LENGTH; j += 8) {
                uint64_t tv, uv;
                std::memcpy(&tv, t + j, 8);
                std::memcpy(&uv, u + j, 8);
                tv ^= uv;
                std::memcpy(t + j, &tv, 8);
            }
        }
        size_t take = std::min(out_len - done, size_t(SHA256_DIGEST_LENGTH));
        std::memcpy(out + done, t, take);
        done += take;
        block_index += 1;
    }
}

[[maybe_unused]] void hchacha20_scalar(uint8_t out[KEY_LEN],
                                       const uint8_t key[KEY_LEN],
                                       const uint8_t nonce16[16]) noexcept {
    uint32_t x[16] = {
        kChaChaSigma[0], kChaChaSigma[1], kChaChaSigma[2], kChaChaSigma[3],
        load_le32(key + 0), load_le32(key + 4), load_le32(key + 8), load_le32(key + 12),
        load_le32(key + 16), load_le32(key + 20), load_le32(key + 24), load_le32(key + 28),
        load_le32(nonce16 + 0), load_le32(nonce16 + 4), load_le32(nonce16 + 8), load_le32(nonce16 + 12),
    };
    auto qr = [&](int a, int b, int c, int d) noexcept {
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }
    for (int i = 0; i < 4; ++i) store_le32(out + 4 * i, x[i]);
    for (int i = 0; i < 4; ++i) store_le32(out + 16 + 4 * i, x[12 + i]);
}

#if defined(__x86_64__) || defined(_M_X64)

__attribute__((target("avx2"), always_inline))
inline void chacha_qr_avx2(__m256i (&x)[16], int a, int b, int c, int d,
                           __m256i rot16_mask, __m256i rot8_mask) noexcept {
    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), rot16_mask);

    x[c] = _mm256_add_epi32(x[c], x[d]);
    __m256i t12 = _mm256_xor_si256(x[b], x[c]);
    x[b] = _mm256_or_si256(_mm256_slli_epi32(t12, 12), _mm256_srli_epi32(t12, 20));

    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), rot8_mask);

    x[c] = _mm256_add_epi32(x[c], x[d]);
    __m256i t7 = _mm256_xor_si256(x[b], x[c]);
    x[b] = _mm256_or_si256(_mm256_slli_epi32(t7, 7), _mm256_srli_epi32(t7, 25));
}

__attribute__((target("avx2")))
void hchacha20_avx2_x8(const uint8_t key[KEY_LEN], const uint8_t nonces16[8][16],
                       uint8_t out_subkeys[8][KEY_LEN]) noexcept {
    __m256i x[16];
    x[0] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[0]));
    x[1] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[1]));
    x[2] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[2]));
    x[3] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[3]));
    for (int w = 0; w < 8; ++w) {
        x[4 + w] = _mm256_set1_epi32(static_cast<int>(load_le32(key + w * 4)));
    }
    for (int nw = 0; nw < 4; ++nw) {
        alignas(32) int32_t lane[8];
        for (int p = 0; p < 8; ++p) {
            lane[p] = static_cast<int32_t>(load_le32(nonces16[p] + nw * 4));
        }
        x[12 + nw] = _mm256_load_si256(reinterpret_cast<const __m256i*>(lane));
    }

    const __m256i rot16_mask = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    const __m256i rot8_mask = _mm256_set_epi8(
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);

    for (int i = 0; i < 10; ++i) {
        chacha_qr_avx2(x, 0, 4, 8, 12, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 1, 5, 9, 13, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 2, 6, 10, 14, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 3, 7, 11, 15, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 0, 5, 10, 15, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 1, 6, 11, 12, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 2, 7, 8, 13, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 3, 4, 9, 14, rot16_mask, rot8_mask);
    }

    alignas(32) uint32_t words[8][8];
    for (int w = 0; w < 4; ++w) {
        alignas(32) uint32_t col0[8], col3[8];
        _mm256_store_si256(reinterpret_cast<__m256i*>(col0), x[w]);
        _mm256_store_si256(reinterpret_cast<__m256i*>(col3), x[12 + w]);
        for (int p = 0; p < 8; ++p) {
            words[p][w] = col0[p];
            words[p][4 + w] = col3[p];
        }
    }
    for (int p = 0; p < 8; ++p) {
        std::memcpy(out_subkeys[p], words[p], KEY_LEN);
    }
}

bool cpu_has_avx2() noexcept {
    static const bool supported = []() noexcept {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
        return (ebx & (1u << 5)) != 0;  // AVX2
    }();
    return supported;
}

bool cpu_has_sse41() noexcept {
    static const bool supported = []() noexcept {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;
        return (ecx & (1u << 19)) != 0;  // SSE4.1
    }();
    return supported;
}

bool cpu_has_avx2_bmi2() noexcept {
    static const bool supported = []() noexcept {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
        return ((ebx & (1u << 5)) != 0) && ((ebx & (1u << 8)) != 0);
    }();
    return supported;
}

// Fast hardware BMI2 detection: returns true ONLY when BMI2 is present AND not
// microcoded AMD Family 0x17 (Zen 1 / Zen 2 where PDEP/PEXT takes 18 cycles).
bool cpu_has_fast_bmi2() noexcept {
    static const bool supported = []() noexcept {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
        if ((ebx & (1u << 8)) == 0) return false;  // BMI2 bit

        unsigned max_leaf = 0, v_ebx = 0, v_ecx = 0, v_edx = 0;
        if (__get_cpuid(0, &max_leaf, &v_ebx, &v_ecx, &v_edx)) {
            // "AuthenticAMD": ebx=0x68747541, edx=0x69746e65, ecx=0x444d4163
            if (v_ebx == 0x68747541u && v_edx == 0x69746e65u && v_ecx == 0x444d4163u) {
                unsigned f_eax = 0, f_ebx = 0, f_ecx = 0, f_edx = 0;
                if (__get_cpuid(1, &f_eax, &f_ebx, &f_ecx, &f_edx)) {
                    unsigned base_fam = (f_eax >> 8) & 0x0Fu;
                    unsigned ext_fam = (f_eax >> 20) & 0xFFu;
                    unsigned fam = (base_fam == 0x0Fu) ? (base_fam + ext_fam) : base_fam;
                    if (fam <= 0x17u) return false;  // Pre-Zen3 microcoded BMI2
                }
            }
        }
        return true;
    }();
    return supported;
}

#endif  // x86_64

// Thread-local 16 KiB SIMD ChaCha20 CSPRNG cache seeded & periodically re-keyed
// (every 256 KiB) from BoringSSL RAND_bytes, slashing per-batch DRBG overhead by >15x.
struct ThreadCsprngPool {
    static constexpr size_t kPoolBytes = 16384;
    static constexpr uint32_t kReseedBlocks = 16;  // 16 * 16 KiB = 256 KiB per RAND_bytes seed
    alignas(64) uint8_t buf[kPoolBytes];
    alignas(16) uint8_t key[KEY_LEN];
    uint8_t nonce[IETF_NONCE_LEN];
    uint32_t block_counter{0};
    uint32_t blocks_since_seed{kReseedBlocks};
    size_t pos{kPoolBytes};

    void refill() noexcept {
        if (blocks_since_seed >= kReseedBlocks) {
            uint8_t seed[KEY_LEN + IETF_NONCE_LEN];
            RAND_bytes(seed, sizeof(seed));
            std::memcpy(key, seed, KEY_LEN);
            std::memcpy(nonce, seed + KEY_LEN, IETF_NONCE_LEN);
            block_counter = 1;
            blocks_since_seed = 0;
        }
        std::memset(buf, 0, kPoolBytes);
        CRYPTO_chacha_20(buf, buf, kPoolBytes, key, nonce, block_counter);
        block_counter += static_cast<uint32_t>(kPoolBytes / 64);
        ++blocks_since_seed;
        pos = 0;
    }

    void next(uint8_t* __restrict out, size_t len) noexcept {
        if (len > 2048) [[unlikely]] {
            RAND_bytes(out, len);
            return;
        }
        if (kPoolBytes - pos < len) [[unlikely]] {
            refill();
        }
        std::memcpy(out, buf + pos, len);
        pos += len;
    }
};

// ---------------- Low-Entropy Period-32 Orbit & Parallel Prefix SIMD --------

constexpr size_t kLowChunk = 8;

std::optional<size_t> low_source_bytes(uint8_t mode) noexcept {
    switch (mode) {
        case 1: return 4;
        case 2: return 5;
        case 3: return 6;
        case 4: return 7;
        default: return std::nullopt;
    }
}

std::optional<uint32_t> low_half_ones(uint8_t mode) noexcept {
    switch (mode) {
        case 1: return 16;
        case 2: return 20;
        case 3: return 24;
        case 4: return 28;
        default: return std::nullopt;
    }
}

bool low_valid_rotation(uint8_t rotation) noexcept {
    return rotation == 0 || (rotation >= 1 && rotation <= 15) ||
           (rotation >= 16 && rotation <= 240 && (rotation % 16) == 0);
}

uint32_t popcount32(uint32_t x) noexcept {
    return static_cast<uint32_t>(__builtin_popcount(x));
}

uint64_t repeat_u32(uint32_t v) noexcept {
    return (static_cast<uint64_t>(v) << 32) | static_cast<uint64_t>(v);
}

uint64_t low_bits64(size_t n) noexcept {
    if (n >= 64) return ~uint64_t(0);
    return (uint64_t(1) << n) - 1;
}

// Computes the 32-bit half-mask for chunk `index` under the period-32 theorem:
//   rot64(H || H, s) == rot32(H, s % 32) || rot32(H, s % 32).
uint32_t low_half_mask_at(uint32_t initial_half, uint8_t rotation, size_t index) noexcept {
    if (rotation == 0 || index == 0) return initial_half;
    const unsigned steps = static_cast<unsigned>(index & 31u);
    if (rotation <= 15) {
        const unsigned r = (steps * static_cast<unsigned>(rotation)) & 31u;
        return rotr32(initial_half, r);
    }
    const unsigned r = (steps * static_cast<unsigned>(rotation / 16)) & 31u;
    return rotl32(initial_half, r);
}

// Power-of-2 orbit period P in {1, 2, 4, 8, 16, 32} for `rotation`.
size_t low_orbit_period(uint8_t rotation) noexcept {
    if (rotation == 0) return 1;
    const unsigned delta =
        (rotation <= 15) ? static_cast<unsigned>(rotation)
                         : static_cast<unsigned>(rotation / 16);
    const unsigned step_mod32 = delta & 31u;
    if (step_mod32 == 0) return 1;
    const unsigned gcd_pow2 = 1u << static_cast<unsigned>(__builtin_ctz(step_mod32));
    return 32u / gcd_pow2;
}

// Hacker's Delight §7-4 5-stage parallel prefix plan for 32-bit compress/expand.
// Since (A \ V) and (V >> s) are strictly disjoint at every stage, `emv[i] = mv[i] >> s`
// gives the exact bijection inverse `u = x & emv[i]; x = (x ^ u) | (u << s)`.
struct HalfMaskPlan {
    uint32_t mask;
    uint32_t mv[5];
    uint32_t emv[5];
};

HalfMaskPlan make_half_mask_plan(uint32_t m) noexcept {
    HalfMaskPlan p{};
    p.mask = m;
    uint32_t mk = (~m) << 1;
    for (int i = 0; i < 5; ++i) {
        uint32_t mp = mk ^ (mk << 1);
        mp ^= (mp << 2);
        mp ^= (mp << 4);
        mp ^= (mp << 8);
        mp ^= (mp << 16);
        uint32_t mv = mp & m;
        const unsigned shift = 1u << i;
        p.mv[i] = mv;
        p.emv[i] = mv >> shift;
        m = (m ^ mv) | p.emv[i];
        mk &= ~mp;
    }
    return p;
}

inline uint32_t pext32_plan(uint32_t x, const HalfMaskPlan& p) noexcept {
    x &= p.mask;
    uint32_t t;
    t = x & p.mv[0]; x = (x ^ t) | (t >> 1);
    t = x & p.mv[1]; x = (x ^ t) | (t >> 2);
    t = x & p.mv[2]; x = (x ^ t) | (t >> 4);
    t = x & p.mv[3]; x = (x ^ t) | (t >> 8);
    t = x & p.mv[4]; x = (x ^ t) | (t >> 16);
    return x;
}

inline uint32_t pdep32_plan(uint32_t x, const HalfMaskPlan& p) noexcept {
    uint32_t u;
    u = x & p.emv[4]; x = (x ^ u) | (u << 16);
    u = x & p.emv[3]; x = (x ^ u) | (u << 8);
    u = x & p.emv[2]; x = (x ^ u) | (u << 4);
    u = x & p.emv[1]; x = (x ^ u) | (u << 2);
    u = x & p.emv[0]; x = (x ^ u) | (u << 1);
    return x & p.mask;
}

inline uint64_t pdep64_plan_pair(uint64_t source, const HalfMaskPlan& p,
                                 unsigned w_half) noexcept {
    const uint32_t half_mask = (1u << w_half) - 1u;
    const uint32_t lo = pdep32_plan(static_cast<uint32_t>(source) & half_mask, p);
    const uint32_t hi = pdep32_plan(static_cast<uint32_t>(source >> w_half) & half_mask, p);
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

inline uint64_t pext64_plan_pair(uint64_t value, const HalfMaskPlan& p,
                                 unsigned w_half) noexcept {
    const uint32_t lo = pext32_plan(static_cast<uint32_t>(value), p);
    const uint32_t hi = pext32_plan(static_cast<uint32_t>(value >> 32), p);
    return (static_cast<uint64_t>(hi) << w_half) | static_cast<uint64_t>(lo);
}

// Scalar 64-bit pdep used ONLY for the single partial tail chunk (`take < width`).
uint64_t pdep64_tail(uint64_t source, uint64_t mask) noexcept {
    uint64_t result = 0;
    while (mask != 0 && source != 0) {
        unsigned bit = static_cast<unsigned>(__builtin_ctzll(mask));
        result |= (source & 1ULL) << bit;
        source >>= 1;
        mask &= (mask - 1ULL);
    }
    return result;
}

inline uint64_t load_source_width(const uint8_t* p, size_t width) noexcept {
    switch (width) {
        case 4:
            return static_cast<uint64_t>(load_be32(p));
        case 5:
            return (static_cast<uint64_t>(load_be32(p)) << 8) | p[4];
        case 6:
            return (static_cast<uint64_t>(load_be32(p)) << 16) |
                   (static_cast<uint64_t>(p[4]) << 8) | p[5];
        case 7:
            return (static_cast<uint64_t>(load_be32(p)) << 24) |
                   (static_cast<uint64_t>(p[4]) << 16) |
                   (static_cast<uint64_t>(p[5]) << 8) | p[6];
        default: {
            uint8_t scratch[kLowChunk]{};
            std::memcpy(scratch + (kLowChunk - width), p, width);
            return load_be64(scratch);
        }
    }
}

inline void store_source_width(uint8_t* p, uint64_t v, size_t width) noexcept {
    switch (width) {
        case 4:
            store_be32(p, static_cast<uint32_t>(v));
            return;
        case 5:
            store_be32(p, static_cast<uint32_t>(v >> 8));
            p[4] = static_cast<uint8_t>(v);
            return;
        case 6:
            store_be32(p, static_cast<uint32_t>(v >> 16));
            p[4] = static_cast<uint8_t>(v >> 8);
            p[5] = static_cast<uint8_t>(v);
            return;
        case 7:
            store_be32(p, static_cast<uint32_t>(v >> 24));
            p[4] = static_cast<uint8_t>(v >> 16);
            p[5] = static_cast<uint8_t>(v >> 8);
            p[6] = static_cast<uint8_t>(v);
            return;
        default: {
            uint8_t scratch[kLowChunk];
            store_be64(scratch, v);
            std::memcpy(p, scratch + (kLowChunk - width), width);
            return;
        }
    }
}

#if defined(__x86_64__) || defined(_M_X64)

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("bmi2")
#endif
__attribute__((target("bmi2")))
void low_encode_full_bmi2(const uint8_t* src, uint8_t* out, size_t full_chunks,
                          size_t width, uint32_t half_mask, uint8_t rotation,
                          uint64_t pad_fill) noexcept {
    for (size_t i = 0; i < full_chunks; ++i) {
        const uint64_t mask = repeat_u32(low_half_mask_at(half_mask, rotation, i));
        const uint64_t source = load_source_width(src + i * width, width);
        uint64_t chunk = _pdep_u64(source, mask) | (pad_fill & ~mask);
        store_be64(out + i * kLowChunk, chunk);
    }
}

__attribute__((target("bmi2")))
bool low_decode_full_bmi2(const uint8_t* encoded, uint8_t* out, size_t full_chunks,
                          size_t width, uint32_t half_mask, uint8_t rotation,
                          uint64_t pad_fill) noexcept {
    uint64_t bad_pad = 0;
    for (size_t i = 0; i < full_chunks; ++i) {
        const uint64_t mask = repeat_u32(low_half_mask_at(half_mask, rotation, i));
        const uint64_t chunk = load_be64(encoded + i * kLowChunk);
        bad_pad |= ((chunk ^ pad_fill) & ~mask);
        const uint64_t source = _pext_u64(chunk, mask);
        store_source_width(out + i * width, source, width);
    }
    return bad_pad == 0;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

#endif  // x86_64

// -------- Direct Fused-ASM IETF ChaCha20-Poly1305 (Zero EVP_AEAD_CTX) -------
//
// Invokes BoringSSL's vendored fused assembly (`chacha20_poly1305_seal` /
// `chacha20_poly1305_open`) directly with 48B/64B stack parameter unions,
// bypassing the 584B `EVP_AEAD_CTX` init/cleanse and `CRYPTO_IOVEC` wrappers.

union BsslChachaPolyOpenData {
    struct {
        alignas(16) uint8_t key[32];
        uint32_t counter;
        uint8_t nonce[12];
    } in;
    struct {
        uint8_t tag[16];
    } out;
};
static_assert(sizeof(BsslChachaPolyOpenData) == 48,
              "BsslChachaPolyOpenData must match BoringSSL ABI");

union BsslChachaPolySealData {
    struct {
        alignas(16) uint8_t key[32];
        uint32_t counter;
        uint8_t nonce[12];
        const uint8_t* extra_ciphertext;
        size_t extra_ciphertext_len;
    } in;
    struct {
        uint8_t tag[16];
    } out;
};
static_assert(sizeof(BsslChachaPolySealData) == 64,
              "BsslChachaPolySealData must match BoringSSL ABI");

#if !defined(OPENSSL_NO_ASM) && (defined(__aarch64__) || defined(_M_ARM64))
extern "C" void chacha20_poly1305_open(uint8_t* out_plaintext,
                                       const uint8_t* ciphertext,
                                       size_t plaintext_len, const uint8_t* ad,
                                       size_t ad_len,
                                       BsslChachaPolyOpenData* data);
extern "C" void chacha20_poly1305_seal(uint8_t* out_ciphertext,
                                       const uint8_t* plaintext,
                                       size_t plaintext_len, const uint8_t* ad,
                                       size_t ad_len,
                                       BsslChachaPolySealData* data);
#elif !defined(OPENSSL_NO_ASM) && (defined(__x86_64__) || defined(_M_X64))
extern "C" void chacha20_poly1305_open_sse41(uint8_t* out_plaintext,
                                             const uint8_t* ciphertext,
                                             size_t plaintext_len,
                                             const uint8_t* ad, size_t ad_len,
                                             BsslChachaPolyOpenData* data);
extern "C" void chacha20_poly1305_open_avx2(uint8_t* out_plaintext,
                                            const uint8_t* ciphertext,
                                            size_t plaintext_len,
                                            const uint8_t* ad, size_t ad_len,
                                            BsslChachaPolyOpenData* data);
extern "C" void chacha20_poly1305_seal_sse41(uint8_t* out_ciphertext,
                                             const uint8_t* plaintext,
                                             size_t plaintext_len,
                                             const uint8_t* ad, size_t ad_len,
                                             BsslChachaPolySealData* data);
extern "C" void chacha20_poly1305_seal_avx2(uint8_t* out_ciphertext,
                                            const uint8_t* plaintext,
                                            size_t plaintext_len,
                                            const uint8_t* ad, size_t ad_len,
                                            BsslChachaPolySealData* data);
#endif

[[maybe_unused]] void chacha20_poly1305_calc_tag_portable(
    const uint8_t key[KEY_LEN], const uint8_t nonce[IETF_NONCE_LEN],
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t out_tag[TAG_LEN]) noexcept {
    alignas(16) uint8_t poly_key[32]{};
    CRYPTO_chacha_20(poly_key, poly_key, sizeof(poly_key), key, nonce, 0);
    poly1305_state st;
    CRYPTO_poly1305_init(&st, poly_key);
    if (ciphertext_len > 0) {
        CRYPTO_poly1305_update(&st, ciphertext, ciphertext_len);
        const size_t rem = ciphertext_len & 15u;
        if (rem != 0) {
            static constexpr uint8_t kPad[16]{};
            CRYPTO_poly1305_update(&st, kPad, 16 - rem);
        }
    }
    uint8_t lengths[16]{};  // 8B LE aad_len (0) + 8B LE ciphertext_len
    uint64_t clen = static_cast<uint64_t>(ciphertext_len);
    for (int i = 0; i < 8; ++i) {
        lengths[8 + i] = static_cast<uint8_t>(clen >> (8 * i));
    }
    CRYPTO_poly1305_update(&st, lengths, sizeof(lengths));
    CRYPTO_poly1305_finish(&st, out_tag);
}

inline void direct_ietf_seal_scatter(const uint8_t subkey[KEY_LEN],
                                     const uint8_t ietf_nonce[IETF_NONCE_LEN],
                                     const uint8_t* plaintext, size_t len,
                                     uint8_t* out_cipher,
                                     uint8_t out_tag[TAG_LEN]) noexcept {
#if !defined(OPENSSL_NO_ASM) && (defined(__aarch64__) || defined(_M_ARM64))
    BsslChachaPolySealData data;
    std::memcpy(data.in.key, subkey, KEY_LEN);
    data.in.counter = 0;
    std::memcpy(data.in.nonce, ietf_nonce, IETF_NONCE_LEN);
    data.in.extra_ciphertext = nullptr;
    data.in.extra_ciphertext_len = 0;
    chacha20_poly1305_seal(len > 0 ? out_cipher : nullptr,
                           len > 0 ? plaintext : nullptr, len, nullptr, 0,
                           &data);
    std::memcpy(out_tag, data.out.tag, TAG_LEN);
    return;
#elif !defined(OPENSSL_NO_ASM) && (defined(__x86_64__) || defined(_M_X64))
    using SealFn = void (*)(uint8_t*, const uint8_t*, size_t, const uint8_t*,
                            size_t, BsslChachaPolySealData*);
    static const SealFn seal_fn = cpu_has_avx2_bmi2()
                                      ? &chacha20_poly1305_seal_avx2
                                      : (cpu_has_sse41()
                                             ? &chacha20_poly1305_seal_sse41
                                             : nullptr);
    if (seal_fn != nullptr) [[likely]] {
        BsslChachaPolySealData data;
        std::memcpy(data.in.key, subkey, KEY_LEN);
        data.in.counter = 0;
        std::memcpy(data.in.nonce, ietf_nonce, IETF_NONCE_LEN);
        data.in.extra_ciphertext = nullptr;
        data.in.extra_ciphertext_len = 0;
        seal_fn(len > 0 ? out_cipher : nullptr, len > 0 ? plaintext : nullptr,
                len, nullptr, 0, &data);
        std::memcpy(out_tag, data.out.tag, TAG_LEN);
        return;
    }
#endif
    if (len > 0) {
        CRYPTO_chacha_20(out_cipher, plaintext, len, subkey, ietf_nonce, 1);
    }
    chacha20_poly1305_calc_tag_portable(subkey, ietf_nonce, out_cipher, len,
                                        out_tag);
}

inline bool direct_ietf_open_gather(const uint8_t subkey[KEY_LEN],
                                    const uint8_t ietf_nonce[IETF_NONCE_LEN],
                                    const uint8_t* ciphertext,
                                    size_t cipher_len,
                                    const uint8_t expected_tag[TAG_LEN],
                                    uint8_t* out_plain) noexcept {
#if !defined(OPENSSL_NO_ASM) && (defined(__aarch64__) || defined(_M_ARM64))
    BsslChachaPolyOpenData data;
    std::memcpy(data.in.key, subkey, KEY_LEN);
    data.in.counter = 0;
    std::memcpy(data.in.nonce, ietf_nonce, IETF_NONCE_LEN);
    chacha20_poly1305_open(cipher_len > 0 ? out_plain : nullptr,
                           cipher_len > 0 ? ciphertext : nullptr, cipher_len,
                           nullptr, 0, &data);
    if (CRYPTO_memcmp(data.out.tag, expected_tag, TAG_LEN) != 0) [[unlikely]] {
        if (cipher_len > 0) std::memset(out_plain, 0, cipher_len);
        return false;
    }
    return true;
#elif !defined(OPENSSL_NO_ASM) && (defined(__x86_64__) || defined(_M_X64))
    using OpenFn = void (*)(uint8_t*, const uint8_t*, size_t, const uint8_t*,
                            size_t, BsslChachaPolyOpenData*);
    static const OpenFn open_fn = cpu_has_avx2_bmi2()
                                      ? &chacha20_poly1305_open_avx2
                                      : (cpu_has_sse41()
                                             ? &chacha20_poly1305_open_sse41
                                             : nullptr);
    if (open_fn != nullptr) [[likely]] {
        BsslChachaPolyOpenData data;
        std::memcpy(data.in.key, subkey, KEY_LEN);
        data.in.counter = 0;
        std::memcpy(data.in.nonce, ietf_nonce, IETF_NONCE_LEN);
        open_fn(cipher_len > 0 ? out_plain : nullptr,
                cipher_len > 0 ? ciphertext : nullptr, cipher_len, nullptr, 0,
                &data);
        if (CRYPTO_memcmp(data.out.tag, expected_tag, TAG_LEN) != 0) [[unlikely]] {
            if (cipher_len > 0) std::memset(out_plain, 0, cipher_len);
            return false;
        }
        return true;
    }
#endif
    uint8_t computed_tag[TAG_LEN];
    chacha20_poly1305_calc_tag_portable(subkey, ietf_nonce, ciphertext,
                                        cipher_len, computed_tag);
    if (CRYPTO_memcmp(computed_tag, expected_tag, TAG_LEN) != 0) [[unlikely]] {
        if (cipher_len > 0 && out_plain != ciphertext) {
            std::memset(out_plain, 0, cipher_len);
        }
        return false;
    }
    if (cipher_len > 0) {
        CRYPTO_chacha_20(out_plain, ciphertext, cipher_len, subkey, ietf_nonce, 1);
    }
    return true;
}

#if defined(__SIZEOF_INT128__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
// Unrolled constant-time 3-block radix-2^44 Poly1305 MAC specialized for
// fixed 32-byte ciphertext with empty AAD (`ad_len = 0, cipher_len = 32`).
inline void poly1305_mac_32b_ad0(const uint8_t poly_key[32],
                                 const uint8_t cipher32[32],
                                 uint8_t out_tag[16]) noexcept {
    using u128 = unsigned __int128;
    static constexpr uint64_t kMask44 = (1ULL << 44) - 1ULL;
    static constexpr uint64_t kMask42 = (1ULL << 42) - 1ULL;

    uint64_t t0 = 0, t1 = 0;
    std::memcpy(&t0, poly_key, 8);
    std::memcpy(&t1, poly_key + 8, 8);
    t0 &= 0x0ffffffc0fffffffULL;
    t1 &= 0x0ffffffc0ffffffcULL;

    const uint64_t r0 = t0 & kMask44;
    const uint64_t r1 = ((t0 >> 44) | (t1 << 20)) & kMask44;
    const uint64_t r2 = (t1 >> 24) & kMask42;
    const uint64_t s1_20 = r1 * 20ULL;
    const uint64_t s2_20 = r2 * 20ULL;

    auto mul_reduce = [&](uint64_t& h0, uint64_t& h1, uint64_t& h2) noexcept {
        const u128 d0 = static_cast<u128>(h0) * r0 +
                        static_cast<u128>(h1) * s2_20 +
                        static_cast<u128>(h2) * s1_20;
        u128 d1 = static_cast<u128>(h0) * r1 +
                  static_cast<u128>(h1) * r0 +
                  static_cast<u128>(h2) * s2_20;
        u128 d2 = static_cast<u128>(h0) * r2 +
                  static_cast<u128>(h1) * r1 +
                  static_cast<u128>(h2) * r0;

        uint64_t c = static_cast<uint64_t>(d0 >> 44);
        h0 = static_cast<uint64_t>(d0) & kMask44;
        d1 += c;
        c = static_cast<uint64_t>(d1 >> 44);
        h1 = static_cast<uint64_t>(d1) & kMask44;
        d2 += c;
        c = static_cast<uint64_t>(d2 >> 42);
        h2 = static_cast<uint64_t>(d2) & kMask42;
        h0 += c * 5ULL;
        c = h0 >> 44;
        h0 &= kMask44;
        h1 += c;
    };

    // Block 0: cipher32[0..16) + 2^128 hibit
    uint64_t m0 = 0, m1 = 0;
    std::memcpy(&m0, cipher32, 8);
    std::memcpy(&m1, cipher32 + 8, 8);
    uint64_t h0 = m0 & kMask44;
    uint64_t h1 = ((m0 >> 44) | (m1 << 20)) & kMask44;
    uint64_t h2 = ((m1 >> 24) & 0xffffffffffULL) | (1ULL << 40);
    mul_reduce(h0, h1, h2);

    // Block 1: cipher32[16..32) + 2^128 hibit
    std::memcpy(&m0, cipher32 + 16, 8);
    std::memcpy(&m1, cipher32 + 24, 8);
    h0 += m0 & kMask44;
    h1 += ((m0 >> 44) | (m1 << 20)) & kMask44;
    h2 += ((m1 >> 24) & 0xffffffffffULL) | (1ULL << 40);
    mul_reduce(h0, h1, h2);

    // Block 2: [LE64(0), LE64(32)] + 2^128 hibit -> m0 = 0, m1 = 32
    h1 += (32ULL << 20);
    h2 += (1ULL << 40);
    mul_reduce(h0, h1, h2);

    // Final canonical modular reduction mod (2^130 - 5)
    uint64_t c = h1 >> 44;
    h1 &= kMask44;
    h2 += c;
    c = h2 >> 42;
    h2 &= kMask42;
    h0 += c * 5ULL;
    c = h0 >> 44;
    h0 &= kMask44;
    h1 += c;
    c = h1 >> 44;
    h1 &= kMask44;
    h2 += c;
    c = h2 >> 42;
    h2 &= kMask42;
    h0 += c * 5ULL;
    c = h0 >> 44;
    h0 &= kMask44;
    h1 += c;

    uint64_t g0 = h0 + 5ULL;
    c = g0 >> 44;
    g0 &= kMask44;
    uint64_t g1 = h1 + c;
    c = g1 >> 44;
    g1 &= kMask44;
    const uint64_t g2 = h2 + c - (1ULL << 42);

    const uint64_t sel = (g2 >> 63) - 1ULL;  // ~0ULL if h + 5 >= 2^130, else 0
    h0 = (h0 & ~sel) | (g0 & sel);
    h1 = (h1 & ~sel) | (g1 & sel);
    h2 = (h2 & ~sel) | (g2 & sel);

    const uint64_t f0 = (h0 | (h1 << 44));
    const uint64_t f1 = ((h1 >> 20) | (h2 << 24));
    uint64_t pad0 = 0, pad1 = 0;
    std::memcpy(&pad0, poly_key + 16, 8);
    std::memcpy(&pad1, poly_key + 24, 8);
    const u128 tag128 =
        ((static_cast<u128>(f1) << 64) | f0) +
        ((static_cast<u128>(pad1) << 64) | pad0);
    const uint64_t out0 = static_cast<uint64_t>(tag128);
    const uint64_t out1 = static_cast<uint64_t>(tag128 >> 64);
    std::memcpy(out_tag, &out0, 8);
    std::memcpy(out_tag + 8, &out1, 8);
}
#endif

#if (defined(__aarch64__) || defined(_M_ARM64)) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
// Generates both `counter = 0` (32B Poly1305 keys) and `counter = 1` (32B
// ChaCha20 keystream) across 4 independent `(subkey, nonce_tail8)` pairs in
// one fused transposed NEON register pass.
inline void chacha20_meta32_dual_x4_neon(
    const uint8_t subkeys[4][KEY_LEN],
    const uint8_t nonce_tails[4][8],
    uint8_t out_poly_keys[4][32],
    uint8_t out_keystreams[4][32]) noexcept {
    uint32x4_t init[16];
    init[0] = vdupq_n_u32(kChaChaSigma[0]);
    init[1] = vdupq_n_u32(kChaChaSigma[1]);
    init[2] = vdupq_n_u32(kChaChaSigma[2]);
    init[3] = vdupq_n_u32(kChaChaSigma[3]);

    // Transpose 4 x 32-byte subkeys into init[4..7] and init[8..11] via vld4q_u32.
    alignas(16) uint32_t k_lo[4][4];
    alignas(16) uint32_t k_hi[4][4];
    alignas(16) uint32_t n_t[4][2];
    for (int p = 0; p < 4; ++p) {
        std::memcpy(k_lo[p], subkeys[p], 16);
        std::memcpy(k_hi[p], subkeys[p] + 16, 16);
        std::memcpy(n_t[p], nonce_tails[p], 8);
    }
    const uint32x4x4_t kv_lo = vld4q_u32(&k_lo[0][0]);
    const uint32x4x4_t kv_hi = vld4q_u32(&k_hi[0][0]);
    init[4] = kv_lo.val[0];
    init[5] = kv_lo.val[1];
    init[6] = kv_lo.val[2];
    init[7] = kv_lo.val[3];
    init[8] = kv_hi.val[0];
    init[9] = kv_hi.val[1];
    init[10] = kv_hi.val[2];
    init[11] = kv_hi.val[3];
    init[12] = vdupq_n_u32(0);
    init[13] = vdupq_n_u32(0);  // XChaCha20 IETF nonce[0..4) == 0

    const uint32_t n14[4] = {n_t[0][0], n_t[1][0], n_t[2][0], n_t[3][0]};
    const uint32_t n15[4] = {n_t[0][1], n_t[1][1], n_t[2][1], n_t[3][1]};
    init[14] = vld1q_u32(n14);
    init[15] = vld1q_u32(n15);

    alignas(16) static constexpr uint8_t kRot8Idx[16] = {
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    const uint8x16_t rot8_tbl = vld1q_u8(kRot8Idx);

    auto run_halfblock = [&](uint32_t counter, uint8_t out32[4][32]) noexcept {
        uint32x4_t x[16];
        for (int i = 0; i < 16; ++i) x[i] = init[i];
        x[12] = vdupq_n_u32(counter);

        auto qr = [&](int a, int b, int c, int d) noexcept {
            x[a] = vaddq_u32(x[a], x[b]);
            x[d] = vreinterpretq_u32_u16(
                vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(x[d], x[a]))));

            x[c] = vaddq_u32(x[c], x[d]);
            const uint32x4_t t12 = veorq_u32(x[b], x[c]);
            x[b] = vsliq_n_u32(vshrq_n_u32(t12, 20), t12, 12);

            x[a] = vaddq_u32(x[a], x[b]);
            x[d] = vreinterpretq_u32_u8(
                vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(x[d], x[a])),
                           rot8_tbl));

            x[c] = vaddq_u32(x[c], x[d]);
            const uint32x4_t t7 = veorq_u32(x[b], x[c]);
            x[b] = vsliq_n_u32(vshrq_n_u32(t7, 25), t7, 7);
        };

        for (int r = 0; r < 10; ++r) {
            qr(0, 4, 8, 12);
            qr(1, 5, 9, 13);
            qr(2, 6, 10, 14);
            qr(3, 7, 11, 15);
            qr(0, 5, 10, 15);
            qr(1, 6, 11, 12);
            qr(2, 7, 8, 13);
            qr(3, 4, 9, 14);
        }

        for (int i = 0; i < 8; ++i) {
            x[i] = vaddq_u32(x[i], init[i]);
        }
        const uint32x4x4_t w_lo{{x[0], x[1], x[2], x[3]}};
        const uint32x4x4_t w_hi{{x[4], x[5], x[6], x[7]}};
        alignas(16) uint32_t dst_lo[4][4];
        alignas(16) uint32_t dst_hi[4][4];
        vst4q_u32(&dst_lo[0][0], w_lo);
        vst4q_u32(&dst_hi[0][0], w_hi);
        for (int p = 0; p < 4; ++p) {
            std::memcpy(out32[p], dst_lo[p], 16);
            std::memcpy(out32[p] + 16, dst_hi[p], 16);
        }
    };

    run_halfblock(0, out_poly_keys);
    run_halfblock(1, out_keystreams);
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif
#endif

#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
// 4-way transposed x86_64 SSE2 ChaCha20 dual half-block (`counter=0` + `counter=1`).
void chacha20_meta32_dual_x4_sse2(const uint8_t subkeys[4][KEY_LEN],
                                  const uint8_t nonce_tails[4][8],
                                  uint8_t out_poly_keys[4][32],
                                  uint8_t out_keystreams[4][32]) noexcept {
    __m128i init[16];
    init[0] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[0]));
    init[1] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[1]));
    init[2] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[2]));
    init[3] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[3]));
    for (int w = 0; w < 8; ++w) {
        init[4 + w] = _mm_set_epi32(
            static_cast<int>(load_le32(subkeys[3] + 4 * w)),
            static_cast<int>(load_le32(subkeys[2] + 4 * w)),
            static_cast<int>(load_le32(subkeys[1] + 4 * w)),
            static_cast<int>(load_le32(subkeys[0] + 4 * w)));
    }
    init[12] = _mm_setzero_si128();
    init[13] = _mm_setzero_si128();
    init[14] = _mm_set_epi32(
        static_cast<int>(load_le32(nonce_tails[3])),
        static_cast<int>(load_le32(nonce_tails[2])),
        static_cast<int>(load_le32(nonce_tails[1])),
        static_cast<int>(load_le32(nonce_tails[0])));
    init[15] = _mm_set_epi32(
        static_cast<int>(load_le32(nonce_tails[3] + 4)),
        static_cast<int>(load_le32(nonce_tails[2] + 4)),
        static_cast<int>(load_le32(nonce_tails[1] + 4)),
        static_cast<int>(load_le32(nonce_tails[0] + 4)));

    auto run_halfblock = [&](uint32_t counter, uint8_t out32[4][32]) noexcept {
        __m128i x[16];
        for (int i = 0; i < 16; ++i) x[i] = init[i];
        x[12] = _mm_set1_epi32(static_cast<int>(counter));

        auto qr = [&](int a, int b, int c, int d) noexcept {
            x[a] = _mm_add_epi32(x[a], x[b]);
            __m128i t16 = _mm_xor_si128(x[d], x[a]);
            x[d] = _mm_or_si128(_mm_slli_epi32(t16, 16), _mm_srli_epi32(t16, 16));

            x[c] = _mm_add_epi32(x[c], x[d]);
            __m128i t12 = _mm_xor_si128(x[b], x[c]);
            x[b] = _mm_or_si128(_mm_slli_epi32(t12, 12), _mm_srli_epi32(t12, 20));

            x[a] = _mm_add_epi32(x[a], x[b]);
            __m128i t8 = _mm_xor_si128(x[d], x[a]);
            x[d] = _mm_or_si128(_mm_slli_epi32(t8, 8), _mm_srli_epi32(t8, 24));

            x[c] = _mm_add_epi32(x[c], x[d]);
            __m128i t7 = _mm_xor_si128(x[b], x[c]);
            x[b] = _mm_or_si128(_mm_slli_epi32(t7, 7), _mm_srli_epi32(t7, 25));
        };

        for (int r = 0; r < 10; ++r) {
            qr(0, 4, 8, 12);
            qr(1, 5, 9, 13);
            qr(2, 6, 10, 14);
            qr(3, 7, 11, 15);
            qr(0, 5, 10, 15);
            qr(1, 6, 11, 12);
            qr(2, 7, 8, 13);
            qr(3, 4, 9, 14);
        }

        alignas(16) uint32_t cols[8][4];
        for (int w = 0; w < 8; ++w) {
            _mm_store_si128(reinterpret_cast<__m128i*>(cols[w]),
                            _mm_add_epi32(x[w], init[w]));
        }
        for (int p = 0; p < 4; ++p) {
            uint32_t row[8];
            for (int w = 0; w < 8; ++w) row[w] = cols[w][p];
            std::memcpy(out32[p], row, 32);
        }
    };

    run_halfblock(0, out_poly_keys);
    run_halfblock(1, out_keystreams);
}

// 8-way transposed x86_64 AVX2 ChaCha20 dual half-block (`counter=0` + `counter=1`).
__attribute__((target("avx2"), always_inline))
inline void chacha20_halfblock_x8_avx2(const __m256i (&init)[16],
                                       uint32_t counter,
                                       __m256i rot16_mask,
                                       __m256i rot8_mask,
                                       uint8_t out32[8][32]) noexcept {
    __m256i x[16];
    for (int i = 0; i < 16; ++i) x[i] = init[i];
    x[12] = _mm256_set1_epi32(static_cast<int>(counter));

    for (int r = 0; r < 10; ++r) {
        chacha_qr_avx2(x, 0, 4, 8, 12, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 1, 5, 9, 13, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 2, 6, 10, 14, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 3, 7, 11, 15, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 0, 5, 10, 15, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 1, 6, 11, 12, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 2, 7, 8, 13, rot16_mask, rot8_mask);
        chacha_qr_avx2(x, 3, 4, 9, 14, rot16_mask, rot8_mask);
    }

    alignas(32) uint32_t cols[8][8];
    for (int w = 0; w < 8; ++w) {
        _mm256_store_si256(reinterpret_cast<__m256i*>(cols[w]),
                           _mm256_add_epi32(x[w], init[w]));
    }
    for (int p = 0; p < 8; ++p) {
        uint32_t row[8];
        for (int w = 0; w < 8; ++w) row[w] = cols[w][p];
        std::memcpy(out32[p], row, 32);
    }
}

__attribute__((target("avx2")))
void chacha20_meta32_dual_x8_avx2(const uint8_t subkeys[8][KEY_LEN],
                                  const uint8_t nonce_tails[8][8],
                                  uint8_t out_poly_keys[8][32],
                                  uint8_t out_keystreams[8][32]) noexcept {
    __m256i init[16];
    init[0] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[0]));
    init[1] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[1]));
    init[2] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[2]));
    init[3] = _mm256_set1_epi32(static_cast<int>(kChaChaSigma[3]));
    for (int w = 0; w < 8; ++w) {
        alignas(32) int32_t lane[8];
        for (int p = 0; p < 8; ++p) {
            lane[p] = static_cast<int32_t>(load_le32(subkeys[p] + 4 * w));
        }
        init[4 + w] = _mm256_load_si256(reinterpret_cast<const __m256i*>(lane));
    }
    init[12] = _mm256_setzero_si256();
    init[13] = _mm256_setzero_si256();
    {
        alignas(32) int32_t n14[8], n15[8];
        for (int p = 0; p < 8; ++p) {
            n14[p] = static_cast<int32_t>(load_le32(nonce_tails[p]));
            n15[p] = static_cast<int32_t>(load_le32(nonce_tails[p] + 4));
        }
        init[14] = _mm256_load_si256(reinterpret_cast<const __m256i*>(n14));
        init[15] = _mm256_load_si256(reinterpret_cast<const __m256i*>(n15));
    }

    const __m256i rot16_mask = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    const __m256i rot8_mask = _mm256_set_epi8(
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);

    chacha20_halfblock_x8_avx2(init, 0, rot16_mask, rot8_mask, out_poly_keys);
    chacha20_halfblock_x8_avx2(init, 1, rot16_mask, rot8_mask, out_keystreams);
}
#endif

#if (defined(__aarch64__) || defined(_M_ARM64)) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
// 4-way transposed ARM64 NEON HChaCha20: processes 4 independent packets in
// parallel across all 4 NEON SIMD execution pipes with ZERO diagonal row
// shuffles (`vextq_u32`), 1-cycle `REV32`/`TBL` byte rotations, and 2-instruction
// `USHR + SLI` bit rotations.
void hchacha20_neon_x4(const uint8_t key[KEY_LEN],
                       const uint8_t nonces16[4][16],
                       uint8_t out_subkeys[4][KEY_LEN]) noexcept {
    uint32x4_t x[16];
    x[0] = vdupq_n_u32(kChaChaSigma[0]);
    x[1] = vdupq_n_u32(kChaChaSigma[1]);
    x[2] = vdupq_n_u32(kChaChaSigma[2]);
    x[3] = vdupq_n_u32(kChaChaSigma[3]);
    for (int w = 0; w < 8; ++w) {
        x[4 + w] = vdupq_n_u32(load_le32(key + 4 * w));
    }
    alignas(16) uint32_t nbuf[16];
    std::memcpy(nbuf, nonces16, sizeof(nbuf));
    const uint32x4x4_t nv = vld4q_u32(nbuf);
    x[12] = nv.val[0];
    x[13] = nv.val[1];
    x[14] = nv.val[2];
    x[15] = nv.val[3];

    alignas(16) static constexpr uint8_t kRot8Idx[16] = {
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    const uint8x16_t rot8_tbl = vld1q_u8(kRot8Idx);

    auto qr = [&](int a, int b, int c, int d) noexcept {
        x[a] = vaddq_u32(x[a], x[b]);
        x[d] = vreinterpretq_u32_u16(
            vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(x[d], x[a]))));

        x[c] = vaddq_u32(x[c], x[d]);
        const uint32x4_t t12 = veorq_u32(x[b], x[c]);
        x[b] = vsliq_n_u32(vshrq_n_u32(t12, 20), t12, 12);

        x[a] = vaddq_u32(x[a], x[b]);
        x[d] = vreinterpretq_u32_u8(
            vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(x[d], x[a])), rot8_tbl));

        x[c] = vaddq_u32(x[c], x[d]);
        const uint32x4_t t7 = veorq_u32(x[b], x[c]);
        x[b] = vsliq_n_u32(vshrq_n_u32(t7, 25), t7, 7);
    };

    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }

    const uint32x4x4_t lo{{x[0], x[1], x[2], x[3]}};
    const uint32x4x4_t hi{{x[12], x[13], x[14], x[15]}};
    alignas(16) uint32_t out_lo[4][4];
    alignas(16) uint32_t out_hi[4][4];
    vst4q_u32(&out_lo[0][0], lo);
    vst4q_u32(&out_hi[0][0], hi);
    for (int p = 0; p < 4; ++p) {
        std::memcpy(out_subkeys[p], out_lo[p], 16);
        std::memcpy(out_subkeys[p] + 16, out_hi[p], 16);
    }
}
#endif

#if defined(__x86_64__) || defined(_M_X64)
// 4-way transposed x86_64 SSE2 HChaCha20: processes 4 independent 16-byte nonces
// across the 4 32-bit XMM lanes with zero diagonal row shuffles and 8-instruction
// in-register 4x4 transpose on load/store.
void hchacha20_sse2_x4(const uint8_t key[KEY_LEN],
                       const uint8_t nonces16[4][16],
                       uint8_t out_subkeys[4][KEY_LEN]) noexcept {
    __m128i x[16];
    x[0] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[0]));
    x[1] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[1]));
    x[2] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[2]));
    x[3] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[3]));
    for (int w = 0; w < 8; ++w) {
        x[4 + w] = _mm_set1_epi32(static_cast<int>(load_le32(key + 4 * w)));
    }

    const __m128i n0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[0]));
    const __m128i n1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[1]));
    const __m128i n2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[2]));
    const __m128i n3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[3]));
    const __m128i nt0 = _mm_unpacklo_epi32(n0, n1);
    const __m128i nt1 = _mm_unpackhi_epi32(n0, n1);
    const __m128i nt2 = _mm_unpacklo_epi32(n2, n3);
    const __m128i nt3 = _mm_unpackhi_epi32(n2, n3);
    x[12] = _mm_unpacklo_epi64(nt0, nt2);
    x[13] = _mm_unpackhi_epi64(nt0, nt2);
    x[14] = _mm_unpacklo_epi64(nt1, nt3);
    x[15] = _mm_unpackhi_epi64(nt1, nt3);

    auto qr = [&](int a, int b, int c, int d) noexcept {
        x[a] = _mm_add_epi32(x[a], x[b]);
        __m128i t16 = _mm_xor_si128(x[d], x[a]);
        x[d] = _mm_or_si128(_mm_slli_epi32(t16, 16), _mm_srli_epi32(t16, 16));

        x[c] = _mm_add_epi32(x[c], x[d]);
        __m128i t12 = _mm_xor_si128(x[b], x[c]);
        x[b] = _mm_or_si128(_mm_slli_epi32(t12, 12), _mm_srli_epi32(t12, 20));

        x[a] = _mm_add_epi32(x[a], x[b]);
        __m128i t8 = _mm_xor_si128(x[d], x[a]);
        x[d] = _mm_or_si128(_mm_slli_epi32(t8, 8), _mm_srli_epi32(t8, 24));

        x[c] = _mm_add_epi32(x[c], x[d]);
        __m128i t7 = _mm_xor_si128(x[b], x[c]);
        x[b] = _mm_or_si128(_mm_slli_epi32(t7, 7), _mm_srli_epi32(t7, 25));
    };

    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }

    auto store_transposed16 = [&](__m128i a0, __m128i a1, __m128i a2,
                                  __m128i a3, size_t off) noexcept {
        const __m128i u0 = _mm_unpacklo_epi32(a0, a1);
        const __m128i u1 = _mm_unpackhi_epi32(a0, a1);
        const __m128i u2 = _mm_unpacklo_epi32(a2, a3);
        const __m128i u3 = _mm_unpackhi_epi32(a2, a3);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[0] + off),
                         _mm_unpacklo_epi64(u0, u2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[1] + off),
                         _mm_unpackhi_epi64(u0, u2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[2] + off),
                         _mm_unpacklo_epi64(u1, u3));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[3] + off),
                         _mm_unpackhi_epi64(u1, u3));
    };

    store_transposed16(x[0], x[1], x[2], x[3], 0);
    store_transposed16(x[12], x[13], x[14], x[15], 16);
}
#endif

}  // namespace

void csprng_bytes(uint8_t* out, size_t len) noexcept {
    if (len == 0) return;
    thread_local ThreadCsprngPool pool;
    pool.next(out, len);
}

void hchacha20_subkey(uint8_t out_subkey[KEY_LEN], const uint8_t key[KEY_LEN],
                      const uint8_t nonce16[16]) noexcept {
#if (defined(__aarch64__) || defined(_M_ARM64)) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint32x4_t r0 = vld1q_u32(kChaChaSigma);
    uint32x4_t r1 = vreinterpretq_u32_u8(vld1q_u8(key));
    uint32x4_t r2 = vreinterpretq_u32_u8(vld1q_u8(key + 16));
    uint32x4_t r3 = vreinterpretq_u32_u8(vld1q_u8(nonce16));
    alignas(16) static constexpr uint8_t kRot8Idx[16] = {
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    const uint8x16_t rot8_tbl = vld1q_u8(kRot8Idx);

    auto round4 = [&]() noexcept {
        r0 = vaddq_u32(r0, r1);
        r3 = vreinterpretq_u32_u16(
            vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(r3, r0))));

        r2 = vaddq_u32(r2, r3);
        const uint32x4_t t12 = veorq_u32(r1, r2);
        r1 = vsliq_n_u32(vshrq_n_u32(t12, 20), t12, 12);

        r0 = vaddq_u32(r0, r1);
        r3 = vreinterpretq_u32_u8(
            vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(r3, r0)), rot8_tbl));

        r2 = vaddq_u32(r2, r3);
        const uint32x4_t t7 = veorq_u32(r1, r2);
        r1 = vsliq_n_u32(vshrq_n_u32(t7, 25), t7, 7);
    };

    for (int i = 0; i < 10; ++i) {
        round4();
        r1 = vextq_u32(r1, r1, 1);
        r2 = vextq_u32(r2, r2, 2);
        r3 = vextq_u32(r3, r3, 3);
        round4();
        r1 = vextq_u32(r1, r1, 3);
        r2 = vextq_u32(r2, r2, 2);
        r3 = vextq_u32(r3, r3, 1);
    }

    vst1q_u8(out_subkey, vreinterpretq_u8_u32(r0));
    vst1q_u8(out_subkey + 16, vreinterpretq_u8_u32(r3));
#elif defined(__x86_64__) || defined(_M_X64)
    __m128i r0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(kChaChaSigma));
    __m128i r1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key));
    __m128i r2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key + 16));
    __m128i r3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonce16));

    auto round4 = [&]() noexcept {
        r0 = _mm_add_epi32(r0, r1);
        __m128i t16 = _mm_xor_si128(r3, r0);
        r3 = _mm_or_si128(_mm_slli_epi32(t16, 16), _mm_srli_epi32(t16, 16));

        r2 = _mm_add_epi32(r2, r3);
        __m128i t12 = _mm_xor_si128(r1, r2);
        r1 = _mm_or_si128(_mm_slli_epi32(t12, 12), _mm_srli_epi32(t12, 20));

        r0 = _mm_add_epi32(r0, r1);
        __m128i t8 = _mm_xor_si128(r3, r0);
        r3 = _mm_or_si128(_mm_slli_epi32(t8, 8), _mm_srli_epi32(t8, 24));

        r2 = _mm_add_epi32(r2, r3);
        __m128i t7 = _mm_xor_si128(r1, r2);
        r1 = _mm_or_si128(_mm_slli_epi32(t7, 7), _mm_srli_epi32(t7, 25));
    };

    for (int i = 0; i < 10; ++i) {
        round4();
        r1 = _mm_shuffle_epi32(r1, _MM_SHUFFLE(0, 3, 2, 1));
        r2 = _mm_shuffle_epi32(r2, _MM_SHUFFLE(1, 0, 3, 2));
        r3 = _mm_shuffle_epi32(r3, _MM_SHUFFLE(2, 1, 0, 3));
        round4();
        r1 = _mm_shuffle_epi32(r1, _MM_SHUFFLE(2, 1, 0, 3));
        r2 = _mm_shuffle_epi32(r2, _MM_SHUFFLE(1, 0, 3, 2));
        r3 = _mm_shuffle_epi32(r3, _MM_SHUFFLE(0, 3, 2, 1));
    }

    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkey), r0);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkey + 16), r3);
#else
    hchacha20_scalar(out_subkey, key, nonce16);
#endif
}

void hchacha20_subkey_batch4(const uint8_t key[KEY_LEN],
                             const uint8_t nonces16[4][16],
                             uint8_t out_subkeys[4][KEY_LEN]) noexcept {
#if (defined(__aarch64__) || defined(_M_ARM64)) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    hchacha20_neon_x4(key, nonces16, out_subkeys);
#elif defined(__x86_64__) || defined(_M_X64)
    hchacha20_sse2_x4(key, nonces16, out_subkeys);
#else
    for (int i = 0; i < 4; ++i) {
        hchacha20_subkey(out_subkeys[i], key, nonces16[i]);
    }
#endif
}

void hchacha20_subkey_batch8(const uint8_t key[KEY_LEN],
                             const uint8_t nonces16[8][16],
                             uint8_t out_subkeys[8][KEY_LEN]) noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    if (cpu_has_avx2()) {
        hchacha20_avx2_x8(key, nonces16, out_subkeys);
        return;
    }
    hchacha20_sse2_x4(key, nonces16, out_subkeys);
    hchacha20_sse2_x4(key, nonces16 + 4, out_subkeys + 4);
    return;
#elif (defined(__aarch64__) || defined(_M_ARM64)) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    hchacha20_neon_x4(key, nonces16, out_subkeys);
    hchacha20_neon_x4(key, nonces16 + 4, out_subkeys + 4);
    return;
#endif
    for (int i = 0; i < 8; ++i) {
        hchacha20_subkey(out_subkeys[i], key, nonces16[i]);
    }
}

std::vector<uint8_t> hash_password(const std::string& password,
                                   const std::string& username) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, password.data(), password.size());
    const uint8_t zero = 0x00;
    SHA256_Update(&ctx, &zero, 1);
    SHA256_Update(&ctx, username.data(), username.size());
    std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
    SHA256_Final(digest.data(), &ctx);
    return digest;
}

uint64_t rounded_time_window(uint64_t unix_now) noexcept {
    constexpr uint64_t kInterval = 120;
    return ((unix_now + kInterval / 2) / kInterval) * kInterval;
}

void time_salt_for_window(uint64_t window_sec, uint8_t out_salt[KEY_LEN]) noexcept {
    alignas(64) uint8_t blk[64]{};
    store_be64(blk, window_sec);
    blk[8] = 0x80;
    store_be64(blk + 56, 64);  // 8 bytes = 64 bits
    uint32_t st[8];
    std::memcpy(st, kSha256Iv, sizeof(st));
    SHA256_TransformBlocks(st, blk, 1);
    for (int i = 0; i < 8; ++i) {
        store_be32(out_salt + 4 * i, st[i]);
    }
}

std::vector<std::vector<uint8_t>> time_salts(uint64_t unix_now) {
    constexpr uint64_t kInterval = 120;
    uint64_t rounded = rounded_time_window(unix_now);
    std::vector<std::vector<uint8_t>> salts;
    salts.reserve(3);
    for (uint64_t t : {rounded - kInterval, rounded, rounded + kInterval}) {
        std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
        time_salt_for_window(t, digest.data());
        salts.push_back(std::move(digest));
    }
    return salts;
}

PreKeyedPbkdf2::PreKeyedPbkdf2(const uint8_t hashed_password[KEY_LEN]) noexcept {
    alignas(64) uint8_t ipad[64];
    alignas(64) uint8_t opad[64];
    std::memset(ipad, 0x36, sizeof(ipad));
    std::memset(opad, 0x5c, sizeof(opad));
    for (size_t i = 0; i < KEY_LEN; ++i) {
        ipad[i] ^= hashed_password[i];
        opad[i] ^= hashed_password[i];
    }
    std::memcpy(ipad_state_, kSha256Iv, sizeof(kSha256Iv));
    std::memcpy(opad_state_, kSha256Iv, sizeof(kSha256Iv));
    SHA256_TransformBlocks(ipad_state_, ipad, 1);
    SHA256_TransformBlocks(opad_state_, opad, 1);
    valid_ = true;
}

void PreKeyedPbkdf2::derive_from_salt(const uint8_t salt[KEY_LEN],
                                      uint8_t out_key[KEY_LEN]) const noexcept {
    if (!valid_) {
        std::memset(out_key, 0, KEY_LEN);
        return;
    }

    // U1 = HMAC(P, salt[32] || BE32(1)):
    //   inner message = 64B ipad + 36B = 100B = 800 bits (1 tail block)
    //   outer message = 64B opad + 32B =  96B = 768 bits (1 tail block)
    alignas(64) uint8_t blk[64]{};
    std::memcpy(blk, salt, KEY_LEN);
    store_be32(blk + 32, 1);
    blk[36] = 0x80;
    store_be64(blk + 56, 800);

    uint32_t st[8];
    std::memcpy(st, ipad_state_, sizeof(st));
    SHA256_TransformBlocks(st, blk, 1);

    std::memset(blk, 0, sizeof(blk));
    for (int w = 0; w < 8; ++w) store_be32(blk + 4 * w, st[w]);
    blk[32] = 0x80;
    store_be64(blk + 56, 768);

    uint32_t u[8];
    std::memcpy(u, opad_state_, sizeof(u));
    SHA256_TransformBlocks(u, blk, 1);

    uint32_t acc[8];
    std::memcpy(acc, u, sizeof(acc));

    // Iterations 2..64: both inner and outer messages are 64B + 32B = 96B (768 bits),
    // so `blk[32] = 0x80` and `blk[56..64] = BE64(768)` stay constant across all 63 rounds!
    for (int iter = 1; iter < 64; ++iter) {
        for (int w = 0; w < 8; ++w) store_be32(blk + 4 * w, u[w]);
        std::memcpy(st, ipad_state_, sizeof(st));
        SHA256_TransformBlocks(st, blk, 1);

        for (int w = 0; w < 8; ++w) store_be32(blk + 4 * w, st[w]);
        std::memcpy(u, opad_state_, sizeof(u));
        SHA256_TransformBlocks(u, blk, 1);

        for (int w = 0; w < 8; ++w) acc[w] ^= u[w];
    }

    for (int w = 0; w < 8; ++w) {
        store_be32(out_key + 4 * w, acc[w]);
    }
}

void PreKeyedPbkdf2::derive_window_key(uint64_t window_sec,
                                       uint8_t out_key[KEY_LEN]) const noexcept {
    uint8_t salt[KEY_LEN];
    time_salt_for_window(window_sec, salt);
    derive_from_salt(salt, out_key);
}

void derive_key_raw(const uint8_t hashed_password[KEY_LEN],
                    const uint8_t salt[KEY_LEN],
                    uint8_t out_key[KEY_LEN]) noexcept {
    PreKeyedPbkdf2 pbkdf2(hashed_password);
    pbkdf2.derive_from_salt(salt, out_key);
}

std::vector<uint8_t> derive_key(const std::vector<uint8_t>& hashed_password,
                                const std::vector<uint8_t>& salt) {
    std::vector<uint8_t> key(KEY_LEN);
    if (hashed_password.size() == KEY_LEN && salt.size() == KEY_LEN) {
        derive_key_raw(hashed_password.data(), salt.data(), key.data());
        return key;
    }
    pbkdf2_hmac_sha256_generic(hashed_password.data(), hashed_password.size(),
                               salt.data(), salt.size(), 64, KEY_LEN, key.data());
    return key;
}

UserHintHasher::UserHintHasher(std::string_view username) noexcept {
    std::memcpy(midstate_, kSha256Iv, sizeof(kSha256Iv));
    const size_t len = username.size();
    const size_t full_blocks = len / 64;
    if (full_blocks > 0) {
        SHA256_TransformBlocks(midstate_,
                               reinterpret_cast<const uint8_t*>(username.data()),
                               full_blocks);
    }
    const size_t rem = len % 64;
    nonce_offset_ = static_cast<uint8_t>(rem);
    std::memset(tpl_, 0, sizeof(tpl_));
    if (rem > 0) {
        std::memcpy(tpl_, username.data() + full_blocks * 64, rem);
    }
    const size_t after_nonce = rem + USER_HINT_PREFIX;
    tpl_[after_nonce] = 0x80;
    const uint64_t total_bits = static_cast<uint64_t>(len + USER_HINT_PREFIX) * 8ULL;
    if (after_nonce + 1 + 8 <= 64) {
        tail_blocks_ = 1;
        store_be64(tpl_ + 56, total_bits);
    } else {
        tail_blocks_ = 2;
        store_be64(tpl_ + 120, total_bits);
    }
}

uint32_t UserHintHasher::compute_be32(
    const uint8_t nonce16[USER_HINT_PREFIX]) const noexcept {
    uint32_t st[8];
    std::memcpy(st, midstate_, sizeof(st));
    alignas(64) uint8_t blk[128];
    const size_t copy_bytes = static_cast<size_t>(tail_blocks_) * 64;
    std::memcpy(blk, tpl_, copy_bytes);
    std::memcpy(blk + nonce_offset_, nonce16, USER_HINT_PREFIX);
    SHA256_TransformBlocks(st, blk, tail_blocks_);
    return st[0];
}

void UserHintHasher::apply(uint8_t nonce[NONCE_LEN]) const noexcept {
    const uint32_t h0 = compute_be32(nonce);
    store_be32(nonce + NONCE_LEN - USER_HINT_SUFFIX, h0);
}

void UserHintHasher::apply_batch(uint8_t (* __restrict nonces)[NONCE_LEN],
                                 size_t count,
                                 uint8_t (* __restrict out_nonces16)[16]) const noexcept {
    if (count == 0) return;
    alignas(64) uint8_t blk[128];
    const size_t copy_bytes = static_cast<size_t>(tail_blocks_) * 64;
    std::memcpy(blk, tpl_, copy_bytes);
    const uint8_t n_off = nonce_offset_;
    const uint8_t t_blks = tail_blocks_;
    for (size_t i = 0; i < count; ++i) {
        uint32_t st[8];
        std::memcpy(st, midstate_, sizeof(st));
        std::memcpy(blk + n_off, nonces[i], USER_HINT_PREFIX);
        if (out_nonces16 != nullptr) {
            std::memcpy(out_nonces16[i], nonces[i], 16);
        }
        SHA256_TransformBlocks(st, blk, t_blks);
        store_be32(nonces[i] + NONCE_LEN - USER_HINT_SUFFIX, st[0]);
    }
}

bool UserHintHasher::check(const uint8_t nonce[NONCE_LEN]) const noexcept {
    return compute_be32(nonce) == load_be32(nonce + NONCE_LEN - USER_HINT_SUFFIX);
}

// ------------------------- PacketSubkeyAead ---------------------------------

PacketSubkeyAead::PacketSubkeyAead(const uint8_t master_key[KEY_LEN],
                                   const uint8_t nonce[NONCE_LEN]) noexcept {
    if (master_key == nullptr || nonce == nullptr) return;
    hchacha20_subkey(subkey_, master_key, nonce);
    std::memset(ietf_nonce_, 0, 4);
    std::memcpy(ietf_nonce_ + 4, nonce + 16, 8);
    ok_ = true;
}

PacketSubkeyAead::PacketSubkeyAead(PrecomputedSubkeyTag,
                                   const uint8_t subkey[KEY_LEN],
                                   const uint8_t nonce[NONCE_LEN]) noexcept {
    if (subkey == nullptr || nonce == nullptr) return;
    std::memcpy(subkey_, subkey, KEY_LEN);
    std::memset(ietf_nonce_, 0, 4);
    std::memcpy(ietf_nonce_ + 4, nonce + 16, 8);
    ok_ = true;
}

bool PacketSubkeyAead::seal_to(const uint8_t* plaintext, size_t length,
                               uint8_t* out) const noexcept {
    if (!ok_ || out == nullptr || (length > 0 && plaintext == nullptr)) {
        return false;
    }
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, plaintext, length, out,
                             out + length);
    return true;
}

bool PacketSubkeyAead::seal_scatter(const uint8_t* plaintext, size_t length,
                                    uint8_t* out_cipher,
                                    uint8_t out_tag[TAG_LEN]) const noexcept {
    if (!ok_ || out_tag == nullptr ||
        (length > 0 && (plaintext == nullptr || out_cipher == nullptr))) {
        return false;
    }
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, plaintext, length,
                             out_cipher, out_tag);
    return true;
}

bool PacketSubkeyAead::open_to(const uint8_t* ciphertext, size_t length_with_tag,
                               uint8_t* out) const noexcept {
    if (!ok_ || length_with_tag < TAG_LEN || ciphertext == nullptr) return false;
    const size_t cipher_len = length_with_tag - TAG_LEN;
    if (cipher_len > 0 && out == nullptr) return false;
    uint8_t expected_tag[TAG_LEN];
    std::memcpy(expected_tag, ciphertext + cipher_len, TAG_LEN);
    return direct_ietf_open_gather(subkey_, ietf_nonce_, ciphertext, cipher_len,
                                   expected_tag, out);
}

bool PacketSubkeyAead::open_gather(const uint8_t* ciphertext, size_t cipher_len,
                                   const uint8_t tag[TAG_LEN],
                                   uint8_t* out) const noexcept {
    if (!ok_ || tag == nullptr ||
        (cipher_len > 0 && (ciphertext == nullptr || out == nullptr))) {
        return false;
    }
    uint8_t expected_tag[TAG_LEN];
    std::memcpy(expected_tag, tag, TAG_LEN);
    return direct_ietf_open_gather(subkey_, ietf_nonce_, ciphertext, cipher_len,
                                   expected_tag, out);
}

void chacha20_poly1305_seal_meta32_batch4(
    const uint8_t subkeys[4][KEY_LEN],
    const uint8_t nonces[4][NONCE_LEN],
    const uint8_t plain_meta[4][METADATA_LEN],
    uint8_t out_sealed[4][METADATA_LEN + TAG_LEN]) noexcept {
#if (defined(__aarch64__) || defined(_M_ARM64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint8_t tails[4][8];
    for (int p = 0; p < 4; ++p) {
        std::memcpy(tails[p], nonces[p] + 16, 8);
    }
    alignas(16) uint8_t poly_keys[4][32];
    alignas(16) uint8_t keystreams[4][32];
    chacha20_meta32_dual_x4_neon(subkeys, tails, poly_keys, keystreams);
    for (int p = 0; p < 4; ++p) {
        const uint8x16_t m0 = vld1q_u8(plain_meta[p]);
        const uint8x16_t m1 = vld1q_u8(plain_meta[p] + 16);
        const uint8x16_t c0 = veorq_u8(m0, vld1q_u8(keystreams[p]));
        const uint8x16_t c1 = veorq_u8(m1, vld1q_u8(keystreams[p] + 16));
        vst1q_u8(out_sealed[p], c0);
        vst1q_u8(out_sealed[p] + 16, c1);
        poly1305_mac_32b_ad0(poly_keys[p], out_sealed[p],
                             out_sealed[p] + METADATA_LEN);
    }
#elif (defined(__x86_64__) || defined(_M_X64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint8_t tails[4][8];
    for (int p = 0; p < 4; ++p) {
        std::memcpy(tails[p], nonces[p] + 16, 8);
    }
    alignas(16) uint8_t poly_keys[4][32];
    alignas(16) uint8_t keystreams[4][32];
    chacha20_meta32_dual_x4_sse2(subkeys, tails, poly_keys, keystreams);
    for (int p = 0; p < 4; ++p) {
        const __m128i m0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(plain_meta[p]));
        const __m128i m1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(plain_meta[p] + 16));
        const __m128i c0 = _mm_xor_si128(m0, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p])));
        const __m128i c1 = _mm_xor_si128(m1, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p] + 16)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_sealed[p]), c0);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_sealed[p] + 16), c1);
        poly1305_mac_32b_ad0(poly_keys[p], out_sealed[p], out_sealed[p] + METADATA_LEN);
    }
#else
    for (int p = 0; p < 4; ++p) {
        uint8_t ietf_n[IETF_NONCE_LEN]{};
        std::memcpy(ietf_n + 4, nonces[p] + 16, 8);
        direct_ietf_seal_scatter(subkeys[p], ietf_n, plain_meta[p],
                                 METADATA_LEN, out_sealed[p],
                                 out_sealed[p] + METADATA_LEN);
    }
#endif
}

uint32_t chacha20_poly1305_open_meta32_batch4(
    const uint8_t subkeys[4][KEY_LEN],
    const uint8_t* const nonce_ptrs[4],
    const uint8_t* const sealed_ptrs[4],
    uint8_t out_plain[4][METADATA_LEN]) noexcept {
    uint32_t ok_mask = 0;
#if (defined(__aarch64__) || defined(_M_ARM64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint8_t tails[4][8];
    for (int p = 0; p < 4; ++p) {
        std::memcpy(tails[p], nonce_ptrs[p] + 16, 8);
    }
    alignas(16) uint8_t poly_keys[4][32];
    alignas(16) uint8_t keystreams[4][32];
    chacha20_meta32_dual_x4_neon(subkeys, tails, poly_keys, keystreams);
    for (int p = 0; p < 4; ++p) {
        uint8_t calc_tag[TAG_LEN];
        poly1305_mac_32b_ad0(poly_keys[p], sealed_ptrs[p], calc_tag);
        if (CRYPTO_memcmp(calc_tag, sealed_ptrs[p] + METADATA_LEN, TAG_LEN) == 0)
            [[likely]] {
            const uint8x16_t c0 = vld1q_u8(sealed_ptrs[p]);
            const uint8x16_t c1 = vld1q_u8(sealed_ptrs[p] + 16);
            vst1q_u8(out_plain[p], veorq_u8(c0, vld1q_u8(keystreams[p])));
            vst1q_u8(out_plain[p] + 16,
                     veorq_u8(c1, vld1q_u8(keystreams[p] + 16)));
            ok_mask |= (1u << p);
        } else {
            std::memset(out_plain[p], 0, METADATA_LEN);
        }
    }
#elif (defined(__x86_64__) || defined(_M_X64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint8_t tails[4][8];
    for (int p = 0; p < 4; ++p) {
        std::memcpy(tails[p], nonce_ptrs[p] + 16, 8);
    }
    alignas(16) uint8_t poly_keys[4][32];
    alignas(16) uint8_t keystreams[4][32];
    chacha20_meta32_dual_x4_sse2(subkeys, tails, poly_keys, keystreams);
    for (int p = 0; p < 4; ++p) {
        uint8_t calc_tag[TAG_LEN];
        poly1305_mac_32b_ad0(poly_keys[p], sealed_ptrs[p], calc_tag);
        if (CRYPTO_memcmp(calc_tag, sealed_ptrs[p] + METADATA_LEN, TAG_LEN) == 0) [[likely]] {
            const __m128i c0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sealed_ptrs[p]));
            const __m128i c1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sealed_ptrs[p] + 16));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out_plain[p]),
                             _mm_xor_si128(c0, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p]))));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out_plain[p] + 16),
                             _mm_xor_si128(c1, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p] + 16))));
            ok_mask |= (1u << p);
        } else {
            std::memset(out_plain[p], 0, METADATA_LEN);
        }
    }
#else
    for (int p = 0; p < 4; ++p) {
        uint8_t ietf_n[IETF_NONCE_LEN]{};
        std::memcpy(ietf_n + 4, nonce_ptrs[p] + 16, 8);
        if (direct_ietf_open_gather(subkeys[p], ietf_n, sealed_ptrs[p],
                                    METADATA_LEN,
                                    sealed_ptrs[p] + METADATA_LEN,
                                    out_plain[p])) {
            ok_mask |= (1u << p);
        }
    }
#endif
    return ok_mask;
}

void chacha20_poly1305_seal_meta32_batch8(
    const uint8_t subkeys[8][KEY_LEN],
    const uint8_t nonces[8][NONCE_LEN],
    const uint8_t plain_meta[8][METADATA_LEN],
    uint8_t out_sealed[8][METADATA_LEN + TAG_LEN]) noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    if (cpu_has_avx2()) [[likely]] {
        uint8_t tails[8][8];
        for (int p = 0; p < 8; ++p) {
            std::memcpy(tails[p], nonces[p] + 16, 8);
        }
        alignas(32) uint8_t poly_keys[8][32];
        alignas(32) uint8_t keystreams[8][32];
        chacha20_meta32_dual_x8_avx2(subkeys, tails, poly_keys, keystreams);
        for (int p = 0; p < 8; ++p) {
            const __m128i m0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(plain_meta[p]));
            const __m128i m1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(plain_meta[p] + 16));
            const __m128i c0 = _mm_xor_si128(m0, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p])));
            const __m128i c1 = _mm_xor_si128(m1, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p] + 16)));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out_sealed[p]), c0);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out_sealed[p] + 16), c1);
            poly1305_mac_32b_ad0(poly_keys[p], out_sealed[p], out_sealed[p] + METADATA_LEN);
        }
        return;
    }
#endif
    chacha20_poly1305_seal_meta32_batch4(subkeys, nonces, plain_meta, out_sealed);
    chacha20_poly1305_seal_meta32_batch4(subkeys + 4, nonces + 4, plain_meta + 4,
                                         out_sealed + 4);
}

uint32_t chacha20_poly1305_open_meta32_batch8(
    const uint8_t subkeys[8][KEY_LEN],
    const uint8_t* const nonce_ptrs[8],
    const uint8_t* const sealed_ptrs[8],
    uint8_t out_plain[8][METADATA_LEN]) noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SIZEOF_INT128__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    if (cpu_has_avx2()) [[likely]] {
        uint8_t tails[8][8];
        for (int p = 0; p < 8; ++p) {
            std::memcpy(tails[p], nonce_ptrs[p] + 16, 8);
        }
        alignas(32) uint8_t poly_keys[8][32];
        alignas(32) uint8_t keystreams[8][32];
        chacha20_meta32_dual_x8_avx2(subkeys, tails, poly_keys, keystreams);
        uint32_t ok_mask = 0;
        for (int p = 0; p < 8; ++p) {
            uint8_t calc_tag[TAG_LEN];
            poly1305_mac_32b_ad0(poly_keys[p], sealed_ptrs[p], calc_tag);
            if (CRYPTO_memcmp(calc_tag, sealed_ptrs[p] + METADATA_LEN, TAG_LEN) == 0) [[likely]] {
                const __m128i c0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sealed_ptrs[p]));
                const __m128i c1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(sealed_ptrs[p] + 16));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(out_plain[p]),
                                 _mm_xor_si128(c0, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p]))));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(out_plain[p] + 16),
                                 _mm_xor_si128(c1, _mm_load_si128(reinterpret_cast<const __m128i*>(keystreams[p] + 16))));
                ok_mask |= (1u << p);
            } else {
                std::memset(out_plain[p], 0, METADATA_LEN);
            }
        }
        return ok_mask;
    }
#endif
    const uint32_t lo = chacha20_poly1305_open_meta32_batch4(
        subkeys, nonce_ptrs, sealed_ptrs, out_plain);
    const uint32_t hi = chacha20_poly1305_open_meta32_batch4(
        subkeys + 4, nonce_ptrs + 4, sealed_ptrs + 4, out_plain + 4);
    return lo | (hi << 4);
}

// ------------------------------ StreamAead ----------------------------------

StreamAead::StreamAead(const uint8_t master_key[KEY_LEN]) noexcept {
    reset_key(master_key);
}

StreamAead::StreamAead(const uint8_t master_key[KEY_LEN],
                       const uint8_t first_nonce[NONCE_LEN]) noexcept {
    reset_key(master_key);
    bind_first_nonce(first_nonce);
}

void StreamAead::reset_key(const uint8_t master_key[KEY_LEN]) noexcept {
    sub_ok_ = false;
    has_nonce_ = false;
    if (master_key == nullptr) {
        key_valid_ = false;
        return;
    }
    std::memcpy(master_key_, master_key, KEY_LEN);
    key_valid_ = true;
}

void StreamAead::bind_first_nonce(const uint8_t first_nonce[NONCE_LEN]) noexcept {
    std::memcpy(nonce_, first_nonce, NONCE_LEN);
    nonce_lo64_ = load_be64(nonce_ + 16);
    std::memset(ietf_nonce_, 0, 4);
    std::memcpy(ietf_nonce_ + 4, nonce_ + 16, 8);
    has_nonce_ = true;
    refresh_subkey();
}

void StreamAead::refresh_subkey() noexcept {
    if (!key_valid_) {
        sub_ok_ = false;
        return;
    }
    hchacha20_subkey(subkey_, master_key_, nonce_);
    sub_ok_ = true;
}

void StreamAead::advance_nonce() noexcept {
    const uint64_t next_lo = ++nonce_lo64_;
    store_be64(nonce_ + 16, next_lo);
    store_be64(ietf_nonce_ + 4, next_lo);
    if (next_lo == 0) [[unlikely]] {
        uint64_t hi_lo = load_be64(nonce_ + 8) + 1ULL;
        store_be64(nonce_ + 8, hi_lo);
        if (hi_lo == 0) {
            store_be64(nonce_, load_be64(nonce_) + 1ULL);
        }
        refresh_subkey();
    }
}

void apply_nonce_pattern(uint8_t nonce[NONCE_LEN],
                         const NoncePatternConfig& cfg) noexcept {
    if (nonce == nullptr) return;
    if (cfg.type == NonceType::Random) return;
    if (cfg.type == NonceType::Fixed) {
        if (cfg.fixed_prefix_len > 0) {
            const size_t n =
                std::min<size_t>(cfg.fixed_prefix_len, MAX_NONCE_PREFIX_LEN);
            std::memcpy(nonce, cfg.fixed_prefix, n);
        }
        return;
    }
    if (cfg.type == NonceType::Printable) {
        const uint8_t lo =
            std::min<uint8_t>(cfg.min_len, static_cast<uint8_t>(MAX_NONCE_PREFIX_LEN));
        uint8_t hi =
            std::min<uint8_t>(cfg.max_len, static_cast<uint8_t>(MAX_NONCE_PREFIX_LEN));
        if (hi < lo) hi = lo;
        uint8_t rnd[MAX_NONCE_PREFIX_LEN + 1];
        csprng_bytes(rnd, sizeof(rnd));
        const size_t len =
            lo + ((hi > lo) ? (static_cast<size_t>(rnd[MAX_NONCE_PREFIX_LEN]) %
                               static_cast<size_t>(hi - lo + 1))
                            : 0u);
        for (size_t i = 0; i < len; ++i) {
            nonce[i] = static_cast<uint8_t>(0x20u + (rnd[i] % 95u));
        }
        if (len >= 4 && std::memcmp(nonce, "GET ", 4) == 0) {
            nonce[0] = 'P';
        }
    }
}

uint32_t default_low_entropy_half_mask(uint8_t mode) noexcept {
    switch (mode) {
        case 1: return 0x0F0F0F0Fu;
        case 2: return 0x1F1F1F1Fu;
        case 3: return 0x3F3F3F3Fu;
        case 4: return 0x7F7F7F7Fu;
        default: return 0u;
    }
}

bool StreamAead::seal_into(const UserHintHasher& hint, const uint8_t* plain,
                           size_t len, uint8_t*& dst) noexcept {
    if (!key_valid_ || dst == nullptr || (len > 0 && plain == nullptr)) {
        return false;
    }
    if (!has_nonce_) [[unlikely]] {
        uint8_t fresh[NONCE_LEN];
        csprng_bytes(fresh, NONCE_LEN);
        apply_nonce_pattern(fresh, nonce_pat_);
        hint.apply(fresh);
        bind_first_nonce(fresh);
        std::memcpy(dst, nonce_, NONCE_LEN);
        dst += NONCE_LEN;
    } else {
        advance_nonce();
    }
    if (!sub_ok_) return false;
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, plain, len, dst, dst + len);
    dst += len + TAG_LEN;
    return true;
}

bool StreamAead::seal_frame_into(const UserHintHasher& hint,
                                 const uint8_t meta32[METADATA_LEN],
                                 const uint8_t* prefix, size_t prefix_len,
                                 const uint8_t* payload, size_t payload_len,
                                 const uint8_t* suffix, size_t suffix_len,
                                 uint8_t*& dst) noexcept {
    if (!key_valid_ || dst == nullptr || meta32 == nullptr ||
        (payload_len > 0 && payload == nullptr)) {
        return false;
    }
    if (!has_nonce_) [[unlikely]] {
        uint8_t fresh[NONCE_LEN];
        csprng_bytes(fresh, NONCE_LEN);
        apply_nonce_pattern(fresh, nonce_pat_);
        hint.apply(fresh);
        bind_first_nonce(fresh);
        std::memcpy(dst, nonce_, NONCE_LEN);
        dst += NONCE_LEN;
    } else {
        advance_nonce();
    }
    if (!sub_ok_) return false;
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, meta32, METADATA_LEN, dst,
                             dst + METADATA_LEN);
    dst += METADATA_LEN + TAG_LEN;
    if (prefix_len > 0) {
        std::memcpy(dst, prefix, prefix_len);
        dst += prefix_len;
    }
    if (payload_len > 0) {
        advance_nonce();
        direct_ietf_seal_scatter(subkey_, ietf_nonce_, payload, payload_len,
                                 dst, dst + payload_len);
        dst += payload_len + TAG_LEN;
    }
    if (suffix_len > 0) {
        std::memcpy(dst, suffix, suffix_len);
        dst += suffix_len;
    }
    return true;
}

bool StreamAead::seal_frame_low_entropy_into(
    const UserHintHasher& hint, const uint8_t meta32[METADATA_LEN],
    const uint8_t* prefix, size_t prefix_len,
    const uint8_t* payload, size_t payload_len,
    uint8_t low_mode, uint32_t low_mask, uint8_t low_rot, uint8_t low_pad_bit,
    const uint8_t* suffix, size_t suffix_len,
    uint8_t*& dst) noexcept {
    if (!key_valid_ || dst == nullptr || meta32 == nullptr ||
        (payload_len > 0 && payload == nullptr)) {
        return false;
    }
    std::optional<uint16_t> enc_len;
    if (payload_len > 0) {
        enc_len = low_entropy_encoded_len(payload_len, low_mode);
        if (!enc_len.has_value() ||
            !low_entropy_valid_params(low_mode, low_mask, low_rot) ||
            low_pad_bit > 1) {
            return false;
        }
    }
    if (!has_nonce_) [[unlikely]] {
        uint8_t fresh[NONCE_LEN];
        csprng_bytes(fresh, NONCE_LEN);
        apply_nonce_pattern(fresh, nonce_pat_);
        hint.apply(fresh);
        bind_first_nonce(fresh);
        std::memcpy(dst, nonce_, NONCE_LEN);
        dst += NONCE_LEN;
    } else {
        advance_nonce();
    }
    if (!sub_ok_) return false;
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, meta32, METADATA_LEN, dst,
                             dst + METADATA_LEN);
    dst += METADATA_LEN + TAG_LEN;
    if (prefix_len > 0) {
        std::memcpy(dst, prefix, prefix_len);
        dst += prefix_len;
    }
    if (payload_len > 0) {
        advance_nonce();
        thread_local std::vector<uint8_t> tls_cipher;
        if (tls_cipher.size() < payload_len) {
            try {
                tls_cipher.resize(std::max<size_t>(payload_len, DATA_FRAGMENT_MAX));
            } catch (...) {
                return false;
            }
        }
        uint8_t tag[TAG_LEN];
        direct_ietf_seal_scatter(subkey_, ietf_nonce_, payload, payload_len,
                                 tls_cipher.data(), tag);
        if (!low_entropy_encode_to(tls_cipher.data(), payload_len, low_mode,
                                   low_mask, low_rot, low_pad_bit, dst,
                                   *enc_len)) {
            return false;
        }
        dst += *enc_len;
        std::memcpy(dst, tag, TAG_LEN);
        dst += TAG_LEN;
    }
    if (suffix_len > 0) {
        std::memcpy(dst, suffix, suffix_len);
        dst += suffix_len;
    }
    return true;
}

bool StreamAead::seal_frame_inplace(const UserHintHasher& hint,
                                    const uint8_t meta32[METADATA_LEN],
                                    const uint8_t* __restrict prefix,
                                    size_t prefix_len,
                                    size_t payload_len,
                                    const uint8_t* __restrict suffix,
                                    size_t suffix_len,
                                    uint8_t* frame_start,
                                    uint8_t*& out_frame_end) noexcept {
    if (!key_valid_ || frame_start == nullptr || meta32 == nullptr) {
        return false;
    }
    uint8_t* p = frame_start;
    if (!has_nonce_) [[unlikely]] {
        uint8_t fresh[NONCE_LEN];
        csprng_bytes(fresh, NONCE_LEN);
        apply_nonce_pattern(fresh, nonce_pat_);
        hint.apply(fresh);
        bind_first_nonce(fresh);
        std::memcpy(p, nonce_, NONCE_LEN);
        p += NONCE_LEN;
    } else {
        advance_nonce();
    }
    if (!sub_ok_) return false;
    direct_ietf_seal_scatter(subkey_, ietf_nonce_, meta32, METADATA_LEN, p,
                             p + METADATA_LEN);
    p += METADATA_LEN + TAG_LEN;
    if (prefix_len > 0) {
        std::memcpy(p, prefix, prefix_len);
        p += prefix_len;
    }
    if (payload_len > 0) {
        advance_nonce();
        // 100% in-place encryption (`out_cipher == plaintext == p`) right where
        // `::readv(target_fd)` deposited the plaintext!
        direct_ietf_seal_scatter(subkey_, ietf_nonce_, p, payload_len, p,
                                 p + payload_len);
        p += payload_len + TAG_LEN;
    }
    if (suffix_len > 0) {
        std::memcpy(p, suffix, suffix_len);
        p += suffix_len;
    }
    out_frame_end = p;
    return true;
}

bool StreamAead::try_reserve_parallel_nonces(size_t num_ops,
                                             uint8_t out_subkey[KEY_LEN],
                                             uint64_t& out_first_lo64) noexcept {
    if (!key_valid_ || !has_nonce_ || !sub_ok_ || num_ops == 0) {
        return false;
    }
    if (UINT64_MAX - nonce_lo64_ < num_ops) [[unlikely]] {
        return false;
    }
    out_first_lo64 = nonce_lo64_ + 1ULL;
    nonce_lo64_ += num_ops;
    store_be64(nonce_ + 16, nonce_lo64_);
    store_be64(ietf_nonce_ + 4, nonce_lo64_);
    std::memcpy(out_subkey, subkey_, KEY_LEN);
    return true;
}

void StreamAead::seal_reserved_into(const uint8_t subkey[KEY_LEN],
                                    uint64_t nonce_lo64,
                                    const uint8_t* plain, size_t len,
                                    uint8_t*& dst) noexcept {
    uint8_t ietf_nonce[IETF_NONCE_LEN]{};
    store_be64(ietf_nonce + 4, nonce_lo64);
    direct_ietf_seal_scatter(subkey, ietf_nonce, plain, len, dst, dst + len);
    dst += len + TAG_LEN;
}

void StreamAead::seal_reserved_inplace(const uint8_t subkey[KEY_LEN],
                                       uint64_t nonce_lo64,
                                       uint8_t* buf, size_t len) noexcept {
    uint8_t ietf_nonce[IETF_NONCE_LEN]{};
    store_be64(ietf_nonce + 4, nonce_lo64);
    direct_ietf_seal_scatter(subkey, ietf_nonce, buf, len, buf, buf + len);
}

bool StreamAead::can_parallel_no_wrap(size_t max_ops,
                                      uint8_t out_subkey[KEY_LEN],
                                      uint64_t& out_cur_lo64) const noexcept {
    if (!key_valid_ || !has_nonce_ || !sub_ok_ || max_ops == 0) {
        return false;
    }
    if (UINT64_MAX - nonce_lo64_ < max_ops) [[unlikely]] {
        return false;
    }
    std::memcpy(out_subkey, subkey_, KEY_LEN);
    out_cur_lo64 = nonce_lo64_;
    return true;
}

void StreamAead::commit_parallel_advance(size_t used_ops) noexcept {
    if (used_ops == 0) return;
    nonce_lo64_ += used_ops;
    store_be64(nonce_ + 16, nonce_lo64_);
    store_be64(ietf_nonce_ + 4, nonce_lo64_);
}

bool StreamAead::open_reserved_to(const uint8_t subkey[KEY_LEN],
                                  uint64_t nonce_lo64,
                                  const uint8_t* sealed, size_t sealed_len,
                                  uint8_t* plain_out) noexcept {
    if (sealed_len < TAG_LEN || sealed == nullptr) return false;
    const size_t cipher_len = sealed_len - TAG_LEN;
    if (cipher_len > 0 && plain_out == nullptr) return false;
    uint8_t ietf_nonce[IETF_NONCE_LEN]{};
    store_be64(ietf_nonce + 4, nonce_lo64);
    uint8_t expected_tag[TAG_LEN];
    std::memcpy(expected_tag, sealed + cipher_len, TAG_LEN);
    return direct_ietf_open_gather(subkey, ietf_nonce, sealed, cipher_len,
                                   expected_tag, plain_out);
}

bool StreamAead::open_next_to(const uint8_t* sealed, size_t sealed_len,
                              uint8_t* plain_out) noexcept {
    if (!has_nonce_ || sealed_len < TAG_LEN || sealed == nullptr) return false;
    const size_t cipher_len = sealed_len - TAG_LEN;
    if (cipher_len > 0 && plain_out == nullptr) return false;
    advance_nonce();
    if (!sub_ok_) return false;
    uint8_t expected_tag[TAG_LEN];
    std::memcpy(expected_tag, sealed + cipher_len, TAG_LEN);
    return direct_ietf_open_gather(subkey_, ietf_nonce_, sealed, cipher_len,
                                   expected_tag, plain_out);
}

bool StreamAead::open_next_gather(const uint8_t* cipher, size_t cipher_len,
                                  const uint8_t tag[TAG_LEN],
                                  uint8_t* plain_out) noexcept {
    if (!has_nonce_ || tag == nullptr ||
        (cipher_len > 0 && (cipher == nullptr || plain_out == nullptr))) {
        return false;
    }
    advance_nonce();
    if (!sub_ok_) return false;
    uint8_t expected_tag[TAG_LEN];
    std::memcpy(expected_tag, tag, TAG_LEN);
    return direct_ietf_open_gather(subkey_, ietf_nonce_, cipher, cipher_len,
                                   expected_tag, plain_out);
}

// --------------------------------- Aead -------------------------------------

Aead::Aead(const uint8_t key[KEY_LEN]) noexcept {
    if (key != nullptr) {
        std::memcpy(key_, key, KEY_LEN);
        ok_ = true;
    }
}

Aead::Aead(const std::vector<uint8_t>& key) noexcept {
    if (key.size() == KEY_LEN) {
        std::memcpy(key_, key.data(), KEY_LEN);
        ok_ = true;
    }
}

Aead::~Aead() noexcept = default;

bool Aead::seal_to(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext,
                   size_t length, uint8_t* out) const noexcept {
    if (!ok_ || nonce == nullptr) return false;
    PacketSubkeyAead pkt(key_, nonce);
    return pkt.seal_to(plaintext, length, out);
}

bool Aead::open_to(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext,
                   size_t length, uint8_t* out) const noexcept {
    if (!ok_ || nonce == nullptr) return false;
    PacketSubkeyAead pkt(key_, nonce);
    return pkt.open_to(ciphertext, length, out);
}

bool Aead::open_gather(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext,
                       size_t cipher_len, const uint8_t tag[TAG_LEN],
                       uint8_t* out) const noexcept {
    if (!ok_ || nonce == nullptr) return false;
    PacketSubkeyAead pkt(key_, nonce);
    return pkt.open_gather(ciphertext, cipher_len, tag, out);
}

bool Aead::seal(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext,
                size_t length, std::vector<uint8_t>& out) const {
    if (!ok_) return false;
    out.resize(length + TAG_LEN);
    if (!seal_to(nonce, plaintext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool Aead::seal(const uint8_t nonce[NONCE_LEN],
                const std::vector<uint8_t>& plaintext,
                std::vector<uint8_t>& out) const {
    return seal(nonce, plaintext.data(), plaintext.size(), out);
}

bool Aead::open(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext,
                size_t length, std::vector<uint8_t>& out) const {
    if (!ok_ || length < TAG_LEN) return false;
    out.resize(length - TAG_LEN);
    if (!open_to(nonce, ciphertext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool Aead::open(const uint8_t nonce[NONCE_LEN],
                const std::vector<uint8_t>& ciphertext,
                std::vector<uint8_t>& out) const {
    return open(nonce, ciphertext.data(), ciphertext.size(), out);
}

void apply_user_hint(uint8_t nonce[NONCE_LEN], const std::string& username) {
    UserHintHasher(username).apply(nonce);
}

void apply_user_hint(std::vector<uint8_t>& nonce, const std::string& username) {
    if (nonce.size() < NONCE_LEN) return;
    apply_user_hint(nonce.data(), username);
}

bool check_user_hint(const uint8_t nonce[NONCE_LEN], const std::string& username) {
    return UserHintHasher(username).check(nonce);
}

void increment_nonce(uint8_t nonce[NONCE_LEN]) noexcept {
    uint64_t lo = load_be64(nonce + 16) + 1ULL;
    store_be64(nonce + 16, lo);
    if (lo == 0) [[unlikely]] {
        uint64_t mid = load_be64(nonce + 8) + 1ULL;
        store_be64(nonce + 8, mid);
        if (mid == 0) {
            store_be64(nonce, load_be64(nonce) + 1ULL);
        }
    }
}

void increment_nonce(std::vector<uint8_t>& nonce) noexcept {
    if (nonce.size() == NONCE_LEN) {
        increment_nonce(nonce.data());
        return;
    }
    for (size_t i = 0; i < nonce.size(); ++i) {
        size_t j = nonce.size() - 1 - i;
        nonce[j] = static_cast<uint8_t>(nonce[j] + 1);
        if (nonce[j] != 0) break;
    }
}

// --------------------------- Low-Entropy Codec ------------------------------

std::optional<uint16_t> low_entropy_encoded_len(size_t extracted,
                                                uint8_t mode) noexcept {
    auto width = low_source_bytes(mode);
    if (!width.has_value()) return std::nullopt;
    if (extracted == 0) return uint16_t(0);
    size_t chunks = (extracted + *width - 1) / *width;
    if (chunks > (UINT16_MAX / kLowChunk)) return std::nullopt;
    size_t bytes = chunks * kLowChunk;
    if (bytes > UINT16_MAX) return std::nullopt;
    return static_cast<uint16_t>(bytes);
}

bool low_entropy_valid_params(uint8_t mode, uint32_t half_mask,
                              uint8_t rotation) noexcept {
    auto ones = low_half_ones(mode);
    if (!ones.has_value()) return false;
    return popcount32(half_mask) == *ones && low_valid_rotation(rotation);
}

bool low_entropy_encode_to(const uint8_t* __restrict src, size_t length,
                           uint8_t mode, uint32_t half_mask, uint8_t rotation,
                           uint8_t padding_bit, uint8_t* __restrict out,
                           size_t out_capacity) noexcept {
    if (padding_bit > 1 || !low_entropy_valid_params(mode, half_mask, rotation)) {
        return false;
    }
    auto width_opt = low_source_bytes(mode);
    auto out_len_opt = low_entropy_encoded_len(length, mode);
    if (!width_opt.has_value() || !out_len_opt.has_value()) return false;
    if (out_capacity < *out_len_opt) return false;
    if (length == 0) return true;
    if (src == nullptr || out == nullptr) return false;

    const size_t width = *width_opt;
    const unsigned w_half = static_cast<unsigned>(width * 4);
    const size_t full_chunks = length / width;
    const size_t tail_bytes = length - full_chunks * width;
    const uint64_t pad_fill = (padding_bit == 1) ? ~uint64_t(0) : uint64_t(0);

    bool handled_full = false;
#if defined(__x86_64__) || defined(_M_X64)
    if (full_chunks > 0 && cpu_has_fast_bmi2()) {
        low_encode_full_bmi2(src, out, full_chunks, width, half_mask, rotation,
                             pad_fill);
        handled_full = true;
    }
#endif

    if (!handled_full && full_chunks > 0) {
        const size_t period = std::min(low_orbit_period(rotation), full_chunks);
        HalfMaskPlan orbit[32];
        for (size_t k = 0; k < period; ++k) {
            orbit[k] = make_half_mask_plan(low_half_mask_at(half_mask, rotation, k));
        }
        const size_t period_mask = low_orbit_period(rotation) - 1;
        // Fill remaining power-of-2 orbit slots when full_chunks >= low_orbit_period
        if (period < low_orbit_period(rotation)) {
            for (size_t k = period; k < low_orbit_period(rotation); ++k) {
                orbit[k] = make_half_mask_plan(low_half_mask_at(half_mask, rotation, k));
            }
        }

        size_t i = 0;
#if defined(__aarch64__) || defined(_M_ARM64)
        const uint32_t half_val_mask = (1u << w_half) - 1u;
        const uint32x4_t pad_vec = vdupq_n_u32(padding_bit == 1 ? ~0u : 0u);
        for (; i + 2 <= full_chunks; i += 2) {
            const HalfMaskPlan& p0 = orbit[i & period_mask];
            const HalfMaskPlan& p1 = orbit[(i + 1) & period_mask];
            const uint64_t s0 = load_source_width(src + i * width, width);
            const uint64_t s1 = load_source_width(src + (i + 1) * width, width);

            const uint32_t in_lanes[4] = {
                static_cast<uint32_t>(s0 >> w_half) & half_val_mask,
                static_cast<uint32_t>(s0) & half_val_mask,
                static_cast<uint32_t>(s1 >> w_half) & half_val_mask,
                static_cast<uint32_t>(s1) & half_val_mask,
            };
            const uint32_t m_lanes[4] = {p0.mask, p0.mask, p1.mask, p1.mask};
            const uint32_t emv4_l[4] = {p0.emv[4], p0.emv[4], p1.emv[4], p1.emv[4]};
            const uint32_t emv3_l[4] = {p0.emv[3], p0.emv[3], p1.emv[3], p1.emv[3]};
            const uint32_t emv2_l[4] = {p0.emv[2], p0.emv[2], p1.emv[2], p1.emv[2]};
            const uint32_t emv1_l[4] = {p0.emv[1], p0.emv[1], p1.emv[1], p1.emv[1]};
            const uint32_t emv0_l[4] = {p0.emv[0], p0.emv[0], p1.emv[0], p1.emv[0]};

            uint32x4_t v = vld1q_u32(in_lanes);
            uint32x4_t u;
            u = vandq_u32(v, vld1q_u32(emv4_l));
            v = vorrq_u32(veorq_u32(v, u), vshlq_n_u32(u, 16));
            u = vandq_u32(v, vld1q_u32(emv3_l));
            v = vorrq_u32(veorq_u32(v, u), vshlq_n_u32(u, 8));
            u = vandq_u32(v, vld1q_u32(emv2_l));
            v = vorrq_u32(veorq_u32(v, u), vshlq_n_u32(u, 4));
            u = vandq_u32(v, vld1q_u32(emv1_l));
            v = vorrq_u32(veorq_u32(v, u), vshlq_n_u32(u, 2));
            u = vandq_u32(v, vld1q_u32(emv0_l));
            v = vorrq_u32(veorq_u32(v, u), vshlq_n_u32(u, 1));

            const uint32x4_t mv = vld1q_u32(m_lanes);
            v = vorrq_u32(vandq_u32(v, mv), vandq_u32(pad_vec, vmvnq_u32(mv)));

            uint32_t out_l[4];
            vst1q_u32(out_l, v);
            store_be64(out + i * kLowChunk,
                       (static_cast<uint64_t>(out_l[0]) << 32) | out_l[1]);
            store_be64(out + (i + 1) * kLowChunk,
                       (static_cast<uint64_t>(out_l[2]) << 32) | out_l[3]);
        }
#endif
        for (; i < full_chunks; ++i) {
            const HalfMaskPlan& p = orbit[i & period_mask];
            const uint64_t mask = repeat_u32(p.mask);
            const uint64_t source = load_source_width(src + i * width, width);
            uint64_t chunk = pdep64_plan_pair(source, p, w_half) | (pad_fill & ~mask);
            store_be64(out + i * kLowChunk, chunk);
        }
    }

    if (tail_bytes > 0) {
        uint8_t scratch[kLowChunk]{};
        std::memcpy(scratch + (kLowChunk - tail_bytes), src + full_chunks * width,
                    tail_bytes);
        const uint64_t source = load_be64(scratch);
        const uint64_t mask =
            repeat_u32(low_half_mask_at(half_mask, rotation, full_chunks));
        const uint64_t data_mask = pdep64_tail(low_bits64(tail_bytes * 8), mask);
        uint64_t chunk = pdep64_tail(source, mask);
        if (padding_bit == 1) chunk |= ~data_mask;
        store_be64(out + full_chunks * kLowChunk, chunk);
    }
    return true;
}

bool low_entropy_decode_to(const uint8_t* __restrict encoded,
                           size_t encoded_length, size_t extracted,
                           uint8_t mode, uint32_t half_mask, uint8_t rotation,
                           uint8_t* __restrict out) noexcept {
    if (!low_entropy_valid_params(mode, half_mask, rotation)) return false;
    auto expect = low_entropy_encoded_len(extracted, mode);
    if (!expect.has_value() || encoded_length != *expect) return false;
    if (extracted == 0) return true;
    if (encoded == nullptr || out == nullptr) return false;

    auto width_opt = low_source_bytes(mode);
    if (!width_opt.has_value()) return false;
    const size_t width = *width_opt;
    const unsigned w_half = static_cast<unsigned>(width * 4);
    const size_t full_chunks = extracted / width;
    const size_t tail_bytes = extracted - full_chunks * width;

    // Determine expected padding bit from chunk 0 (exact same rule as official spec).
    uint64_t pad_fill = 0;
    {
        const uint64_t chunk0 = load_be64(encoded);
        const uint64_t mask0 = repeat_u32(half_mask);
        const size_t take0 = std::min(width, extracted);
        const uint64_t data_mask0 =
            (take0 == width) ? mask0 : pdep64_tail(low_bits64(take0 * 8), mask0);
        const uint64_t pad_mask0 = ~data_mask0;
        const uint64_t pad0 = chunk0 & pad_mask0;
        if (pad0 == 0) {
            pad_fill = 0;
        } else if (pad0 == pad_mask0) {
            pad_fill = ~uint64_t(0);
        } else {
            return false;
        }
    }

    bool handled_full = false;
#if defined(__x86_64__) || defined(_M_X64)
    if (full_chunks > 0 && cpu_has_fast_bmi2()) {
        if (!low_decode_full_bmi2(encoded, out, full_chunks, width, half_mask,
                                  rotation, pad_fill)) {
            return false;
        }
        handled_full = true;
    }
#endif

    if (!handled_full && full_chunks > 0) {
        const size_t orbit_len = low_orbit_period(rotation);
        const size_t period_mask = orbit_len - 1;
        HalfMaskPlan orbit[32];
        for (size_t k = 0; k < orbit_len; ++k) {
            orbit[k] = make_half_mask_plan(low_half_mask_at(half_mask, rotation, k));
        }

        uint64_t bad_pad = 0;
        size_t i = 0;
#if defined(__aarch64__) || defined(_M_ARM64)
        const uint32x4_t pad_vec = vdupq_n_u32(static_cast<uint32_t>(pad_fill));
        uint32x4_t bad_vec = vdupq_n_u32(0);
        for (; i + 2 <= full_chunks; i += 2) {
            const HalfMaskPlan& p0 = orbit[i & period_mask];
            const HalfMaskPlan& p1 = orbit[(i + 1) & period_mask];
            const uint64_t c0 = load_be64(encoded + i * kLowChunk);
            const uint64_t c1 = load_be64(encoded + (i + 1) * kLowChunk);

            const uint32_t in_lanes[4] = {
                static_cast<uint32_t>(c0 >> 32),
                static_cast<uint32_t>(c0),
                static_cast<uint32_t>(c1 >> 32),
                static_cast<uint32_t>(c1),
            };
            const uint32_t m_lanes[4] = {p0.mask, p0.mask, p1.mask, p1.mask};
            const uint32_t mv0_l[4] = {p0.mv[0], p0.mv[0], p1.mv[0], p1.mv[0]};
            const uint32_t mv1_l[4] = {p0.mv[1], p0.mv[1], p1.mv[1], p1.mv[1]};
            const uint32_t mv2_l[4] = {p0.mv[2], p0.mv[2], p1.mv[2], p1.mv[2]};
            const uint32_t mv3_l[4] = {p0.mv[3], p0.mv[3], p1.mv[3], p1.mv[3]};
            const uint32_t mv4_l[4] = {p0.mv[4], p0.mv[4], p1.mv[4], p1.mv[4]};

            uint32x4_t v = vld1q_u32(in_lanes);
            const uint32x4_t mv = vld1q_u32(m_lanes);
            bad_vec = vorrq_u32(bad_vec, vandq_u32(veorq_u32(v, pad_vec), vmvnq_u32(mv)));

            v = vandq_u32(v, mv);
            uint32x4_t t;
            t = vandq_u32(v, vld1q_u32(mv0_l));
            v = vorrq_u32(veorq_u32(v, t), vshrq_n_u32(t, 1));
            t = vandq_u32(v, vld1q_u32(mv1_l));
            v = vorrq_u32(veorq_u32(v, t), vshrq_n_u32(t, 2));
            t = vandq_u32(v, vld1q_u32(mv2_l));
            v = vorrq_u32(veorq_u32(v, t), vshrq_n_u32(t, 4));
            t = vandq_u32(v, vld1q_u32(mv3_l));
            v = vorrq_u32(veorq_u32(v, t), vshrq_n_u32(t, 8));
            t = vandq_u32(v, vld1q_u32(mv4_l));
            v = vorrq_u32(veorq_u32(v, t), vshrq_n_u32(t, 16));

            uint32_t out_l[4];
            vst1q_u32(out_l, v);
            const uint64_t s0 =
                (static_cast<uint64_t>(out_l[0]) << w_half) | out_l[1];
            const uint64_t s1 =
                (static_cast<uint64_t>(out_l[2]) << w_half) | out_l[3];
            store_source_width(out + i * width, s0, width);
            store_source_width(out + (i + 1) * width, s1, width);
        }
        if (vmaxvq_u32(bad_vec) != 0) return false;
#endif
        for (; i < full_chunks; ++i) {
            const HalfMaskPlan& p = orbit[i & period_mask];
            const uint64_t mask = repeat_u32(p.mask);
            const uint64_t chunk = load_be64(encoded + i * kLowChunk);
            bad_pad |= ((chunk ^ pad_fill) & ~mask);
            const uint64_t source = pext64_plan_pair(chunk, p, w_half);
            store_source_width(out + i * width, source, width);
        }
        if (bad_pad != 0) return false;
    }

    if (tail_bytes > 0) {
        const uint64_t chunk = load_be64(encoded + full_chunks * kLowChunk);
        const HalfMaskPlan tail_plan =
            make_half_mask_plan(low_half_mask_at(half_mask, rotation, full_chunks));
        const uint64_t mask = repeat_u32(tail_plan.mask);
        const uint64_t data_mask = pdep64_tail(low_bits64(tail_bytes * 8), mask);
        const uint64_t pad_mask = ~data_mask;
        if (((chunk ^ pad_fill) & pad_mask) != 0) return false;
        const uint64_t source = pext64_plan_pair(chunk, tail_plan, w_half);
        uint8_t scratch[kLowChunk];
        store_be64(scratch, source);
        std::memcpy(out + full_chunks * width, scratch + (kLowChunk - tail_bytes),
                    tail_bytes);
    }
    return true;
}

std::optional<std::vector<uint8_t>> low_entropy_encode(const uint8_t* src,
                                                       size_t length, uint8_t mode,
                                                       uint32_t half_mask,
                                                       uint8_t rotation,
                                                       uint8_t padding_bit) {
    auto out_len = low_entropy_encoded_len(length, mode);
    if (!out_len.has_value()) return std::nullopt;
    std::vector<uint8_t> out(*out_len, 0);
    if (!low_entropy_encode_to(src, length, mode, half_mask, rotation, padding_bit,
                               out.data(), out.size())) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::vector<uint8_t>> low_entropy_decode(const uint8_t* encoded,
                                                       size_t encoded_length,
                                                       size_t extracted,
                                                       uint8_t mode,
                                                       uint32_t half_mask,
                                                       uint8_t rotation) {
    auto expect = low_entropy_encoded_len(extracted, mode);
    if (!expect.has_value() || encoded_length != *expect) return std::nullopt;
    std::vector<uint8_t> out(extracted, 0);
    if (!low_entropy_decode_to(encoded, encoded_length, extracted, mode, half_mask,
                               rotation, out.data())) {
        return std::nullopt;
    }
    return out;
}

// --------------------------- Metadata Wire Codec ----------------------------

void encode_session_metadata_to(const SessionMetadata& metadata,
                                uint8_t out[METADATA_LEN]) noexcept {
    std::memset(out, 0, METADATA_LEN);
    out[0] = metadata.protocol;
    store_be32(out + 2, metadata.timestamp_minutes);
    store_be32(out + 6, metadata.session_id);
    store_be32(out + 10, metadata.sequence);
    out[14] = metadata.status;
    out[15] = uint8_t(metadata.payload_length >> 8);
    out[16] = uint8_t(metadata.payload_length);
    out[17] = metadata.suffix_length;
}

std::vector<uint8_t> encode_session_metadata(const SessionMetadata& metadata) {
    std::vector<uint8_t> out(METADATA_LEN);
    encode_session_metadata_to(metadata, out.data());
    return out;
}

std::optional<SessionMetadata> decode_session_metadata(const uint8_t* data,
                                                       size_t length) noexcept {
    if (length != METADATA_LEN || data == nullptr) return std::nullopt;
    if (!is_session_protocol(data[0])) return std::nullopt;
    SessionMetadata metadata;
    metadata.protocol = data[0];
    metadata.timestamp_minutes = load_be32(data + 2);
    metadata.session_id = load_be32(data + 6);
    metadata.sequence = load_be32(data + 10);
    metadata.status = data[14];
    metadata.payload_length =
        static_cast<uint16_t>((uint16_t(data[15]) << 8) | data[16]);
    if (metadata.payload_length > SESSION_PAYLOAD_MAX) return std::nullopt;
    metadata.suffix_length = data[17];
    return metadata;
}

void encode_data_metadata_to(const DataMetadata& metadata,
                             uint8_t out[METADATA_LEN]) noexcept {
    std::memset(out, 0, METADATA_LEN);
    out[0] = metadata.protocol;
    if (is_low_entropy_protocol(metadata.protocol)) {
        out[1] = metadata.low_entropy_mode;
    }
    store_be32(out + 2, metadata.timestamp_minutes);
    store_be32(out + 6, metadata.session_id);
    store_be32(out + 10, metadata.sequence);
    store_be32(out + 14, metadata.unack_sequence);
    out[18] = uint8_t(metadata.window_size >> 8);
    out[19] = uint8_t(metadata.window_size);
    out[20] = metadata.fragment_number;
    out[21] = metadata.prefix_length;
    out[22] = uint8_t(metadata.payload_length >> 8);
    out[23] = uint8_t(metadata.payload_length);
    out[24] = metadata.suffix_length;
    if (is_low_entropy_protocol(metadata.protocol)) {
        store_be32(out + 25, metadata.low_entropy_mask);
        out[29] = uint8_t(metadata.extracted_length >> 8);
        out[30] = uint8_t(metadata.extracted_length);
        out[31] = metadata.mask_rotation;
    }
}

std::vector<uint8_t> encode_data_metadata(const DataMetadata& metadata) {
    std::vector<uint8_t> out(METADATA_LEN);
    encode_data_metadata_to(metadata, out.data());
    return out;
}

std::optional<DataMetadata> decode_data_metadata(const uint8_t* data,
                                                 size_t length) noexcept {
    if (length != METADATA_LEN || data == nullptr) return std::nullopt;
    uint8_t proto = data[0];
    if (!is_data_protocol(proto) && !is_ack_protocol(proto)) return std::nullopt;

    DataMetadata metadata;
    metadata.protocol = proto;
    metadata.timestamp_minutes = load_be32(data + 2);
    metadata.session_id = load_be32(data + 6);
    metadata.sequence = load_be32(data + 10);
    metadata.unack_sequence = load_be32(data + 14);
    metadata.window_size =
        static_cast<uint16_t>((uint16_t(data[18]) << 8) | data[19]);
    metadata.fragment_number = data[20];
    metadata.prefix_length = data[21];
    metadata.payload_length =
        static_cast<uint16_t>((uint16_t(data[22]) << 8) | data[23]);
    metadata.suffix_length = data[24];

    if (is_low_entropy_protocol(proto)) {
        metadata.low_entropy_mode = data[1];
        metadata.low_entropy_mask = load_be32(data + 25);
        metadata.extracted_length =
            static_cast<uint16_t>((uint16_t(data[29]) << 8) | data[30]);
        metadata.mask_rotation = data[31];

        auto expect = low_entropy_encoded_len(metadata.extracted_length,
                                              metadata.low_entropy_mode);
        if (!expect.has_value() || metadata.payload_length != *expect ||
            !low_entropy_valid_params(metadata.low_entropy_mode,
                                      metadata.low_entropy_mask,
                                      metadata.mask_rotation)) {
            return std::nullopt;
        }
        size_t limit = (metadata.low_entropy_mode == 1) ? LOW_ENTROPY_FRAGMENT_MAX
                                                        : DATA_FRAGMENT_MAX;
        if (metadata.extracted_length > limit) return std::nullopt;
    } else if (metadata.payload_length > DATA_FRAGMENT_MAX) {
        return std::nullopt;
    }
    return metadata;
}

#if defined(__x86_64__) || defined(_M_X64)
// 4-way transposed x86_64 SSE2 HChaCha20: processes 4 independent 16-byte nonces
// across the 4 32-bit XMM lanes with zero diagonal row shuffles and 8-instruction
// in-register 4x4 transpose on load/store.
void hchacha20_sse2_x4(const uint8_t key[KEY_LEN],
                       const uint8_t nonces16[4][16],
                       uint8_t out_subkeys[4][KEY_LEN]) noexcept {
    __m128i x[16];
    x[0] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[0]));
    x[1] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[1]));
    x[2] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[2]));
    x[3] = _mm_set1_epi32(static_cast<int>(kChaChaSigma[3]));
    for (int w = 0; w < 8; ++w) {
        x[4 + w] = _mm_set1_epi32(static_cast<int>(load_le32(key + 4 * w)));
    }

    const __m128i n0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[0]));
    const __m128i n1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[1]));
    const __m128i n2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[2]));
    const __m128i n3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(nonces16[3]));
    const __m128i nt0 = _mm_unpacklo_epi32(n0, n1);
    const __m128i nt1 = _mm_unpackhi_epi32(n0, n1);
    const __m128i nt2 = _mm_unpacklo_epi32(n2, n3);
    const __m128i nt3 = _mm_unpackhi_epi32(n2, n3);
    x[12] = _mm_unpacklo_epi64(nt0, nt2);
    x[13] = _mm_unpackhi_epi64(nt0, nt2);
    x[14] = _mm_unpacklo_epi64(nt1, nt3);
    x[15] = _mm_unpackhi_epi64(nt1, nt3);

    auto qr = [&](int a, int b, int c, int d) noexcept {
        x[a] = _mm_add_epi32(x[a], x[b]);
        __m128i t16 = _mm_xor_si128(x[d], x[a]);
        x[d] = _mm_or_si128(_mm_slli_epi32(t16, 16), _mm_srli_epi32(t16, 16));

        x[c] = _mm_add_epi32(x[c], x[d]);
        __m128i t12 = _mm_xor_si128(x[b], x[c]);
        x[b] = _mm_or_si128(_mm_slli_epi32(t12, 12), _mm_srli_epi32(t12, 20));

        x[a] = _mm_add_epi32(x[a], x[b]);
        __m128i t8 = _mm_xor_si128(x[d], x[a]);
        x[d] = _mm_or_si128(_mm_slli_epi32(t8, 8), _mm_srli_epi32(t8, 24));

        x[c] = _mm_add_epi32(x[c], x[d]);
        __m128i t7 = _mm_xor_si128(x[b], x[c]);
        x[b] = _mm_or_si128(_mm_slli_epi32(t7, 7), _mm_srli_epi32(t7, 25));
    };

    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }

    auto store_transposed16 = [&](__m128i a0, __m128i a1, __m128i a2,
                                  __m128i a3, size_t off) noexcept {
        const __m128i u0 = _mm_unpacklo_epi32(a0, a1);
        const __m128i u1 = _mm_unpackhi_epi32(a0, a1);
        const __m128i u2 = _mm_unpacklo_epi32(a2, a3);
        const __m128i u3 = _mm_unpackhi_epi32(a2, a3);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[0] + off),
                         _mm_unpacklo_epi64(u0, u2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[1] + off),
                         _mm_unpackhi_epi64(u0, u2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[2] + off),
                         _mm_unpacklo_epi64(u1, u3));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_subkeys[3] + off),
                         _mm_unpackhi_epi64(u1, u3));
    };

    store_transposed16(x[0], x[1], x[2], x[3], 0);
    store_transposed16(x[12], x[13], x[14], x[15], 16);
}
#endif

}  // namespace kerlico::mieru
