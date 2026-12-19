#include "mieru.hpp"

#include <openssl/aead.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#if defined(__BMI2__) && (defined(__x86_64__) || defined(_M_X64))
#include <immintrin.h>
#endif

#include <algorithm>

namespace kerlico::mieru {

namespace {

// Standard PBKDF2-HMAC-SHA256: U1 = HMAC(P, salt || BE32(block)),
// Ui = HMAC(P, U(i-1)); T = U1 ^ U2 ^ ... ^ U(iterations).
// Reuses a single keyed HMAC_CTX across all 64 iterations so ipad/opad SHA-256
// states are computed once instead of 64 times.
void pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len, uint64_t iterations,
                        size_t out_len, uint8_t* out) {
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
        const uint8_t be_block[4] = {
            static_cast<uint8_t>(block_index >> 24),
            static_cast<uint8_t>(block_index >> 16),
            static_cast<uint8_t>(block_index >> 8),
            static_cast<uint8_t>(block_index),
        };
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

constexpr size_t kLowChunk = 8;

std::optional<size_t> low_source_bytes(uint8_t mode) {
    switch (mode) {
        case 1: return 4;
        case 2: return 5;
        case 3: return 6;
        case 4: return 7;
        default: return std::nullopt;
    }
}

std::optional<uint32_t> low_half_ones(uint8_t mode) {
    switch (mode) {
        case 1: return 16;
        case 2: return 20;
        case 3: return 24;
        case 4: return 28;
        default: return std::nullopt;
    }
}

bool low_valid_rotation(uint8_t rotation) {
    return rotation == 0 || (rotation >= 1 && rotation <= 15) ||
           (rotation >= 16 && rotation <= 240 && (rotation % 16) == 0);
}

uint32_t popcount32(uint32_t x) noexcept {
    return static_cast<uint32_t>(__builtin_popcount(x));
}

uint64_t rotr64(uint64_t v, uint32_t s) {
    s %= 64;
    return s == 0 ? v : ((v >> s) | (v << (64 - s)));
}

uint64_t rotl64(uint64_t v, uint32_t s) {
    s %= 64;
    return s == 0 ? v : ((v << s) | (v >> (64 - s)));
}

std::optional<uint64_t> low_chunk_mask(uint64_t initial, uint8_t rotation, size_t index) {
    if (!low_valid_rotation(rotation)) return std::nullopt;
    if (rotation == 0 || index == 0) return initial;
    uint32_t steps = static_cast<uint32_t>(index % 64);
    if (rotation <= 15) {
        return rotr64(initial, steps * static_cast<uint32_t>(rotation));
    }
    return rotl64(initial, steps * static_cast<uint32_t>(rotation / 16));
}

uint64_t repeat_u32(uint32_t v) {
    return (static_cast<uint64_t>(v) << 32) | static_cast<uint64_t>(v);
}

uint64_t low_bits(size_t n) {
    if (n >= 64) return ~uint64_t(0);
    return (uint64_t(1) << n) - 1;
}

uint64_t pdep64(uint64_t source, uint64_t mask) noexcept {
#if defined(__BMI2__) && (defined(__x86_64__) || defined(_M_X64))
    return _pdep_u64(source, mask);
#else
    uint64_t result = 0;
    while (mask != 0 && source != 0) {
        unsigned bit = static_cast<unsigned>(__builtin_ctzll(mask));
        result |= (source & 1ULL) << bit;
        source >>= 1;
        mask &= (mask - 1ULL);
    }
    return result;
#endif
}

uint64_t pext64(uint64_t value, uint64_t mask) noexcept {
#if defined(__BMI2__) && (defined(__x86_64__) || defined(_M_X64))
    return _pext_u64(value, mask);
#else
    uint64_t result = 0;
    unsigned out_pos = 0;
    while (mask != 0) {
        unsigned bit = static_cast<unsigned>(__builtin_ctzll(mask));
        result |= ((value >> bit) & 1ULL) << out_pos;
        ++out_pos;
        mask &= (mask - 1ULL);
    }
    return result;
#endif
}

uint64_t load_be64(const uint8_t* p) {
    return (uint64_t(p[0]) << 56) | (uint64_t(p[1]) << 48) | (uint64_t(p[2]) << 40) |
           (uint64_t(p[3]) << 32) | (uint64_t(p[4]) << 24) | (uint64_t(p[5]) << 16) |
           (uint64_t(p[6]) << 8) | uint64_t(p[7]);
}

void store_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (56 - i * 8));
}

}  // namespace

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
    // Round to the nearest 2 minutes like Go's time.Round on an even
    // interval: half-up rounding of seconds since the epoch.
    constexpr uint64_t kInterval = 120;
    return ((unix_now + kInterval / 2) / kInterval) * kInterval;
}

void time_salt_for_window(uint64_t window_sec, uint8_t out_salt[KEY_LEN]) noexcept {
    uint8_t b[8];
    store_be64(b, window_sec);
    SHA256(b, sizeof(b), out_salt);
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

std::vector<uint8_t> derive_key(const std::vector<uint8_t>& hashed_password,
                                const std::vector<uint8_t>& salt) {
    std::vector<uint8_t> key(KEY_LEN);
    pbkdf2_hmac_sha256(hashed_password.data(), hashed_password.size(), salt.data(),
                       salt.size(), 64, KEY_LEN, key.data());
    return key;
}

struct Aead::Impl {
    EVP_AEAD_CTX ctx{};
    bool ok{false};
    ~Impl() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }
};

Aead::Aead(const std::vector<uint8_t>& key) : impl_(std::make_unique<Impl>()) {
    impl_->ok =
        key.size() == KEY_LEN &&
        EVP_AEAD_CTX_init(&impl_->ctx, EVP_aead_xchacha20_poly1305(), key.data(), key.size(),
                          TAG_LEN, nullptr);
}

Aead::~Aead() = default;

bool Aead::seal_to(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext,
                   size_t length, uint8_t* out) const {
    if (!impl_->ok || out == nullptr) return false;
    static constexpr uint8_t kEmpty = 0;
    const uint8_t* in_ptr = (length > 0) ? plaintext : &kEmpty;
    size_t out_len = 0;
    return EVP_AEAD_CTX_seal(&impl_->ctx, out, &out_len, length + TAG_LEN, nonce,
                             NONCE_LEN, in_ptr, length, nullptr, 0) == 1 &&
           out_len == length + TAG_LEN;
}

bool Aead::open_to(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext,
                   size_t length, uint8_t* out) const {
    if (!impl_->ok || length < TAG_LEN || ciphertext == nullptr) return false;
    uint8_t dummy = 0;
    uint8_t* out_ptr = (length > TAG_LEN) ? out : &dummy;
    if (length > TAG_LEN && out_ptr == nullptr) return false;
    size_t out_len = 0;
    return EVP_AEAD_CTX_open(&impl_->ctx, out_ptr, &out_len, length - TAG_LEN, nonce,
                             NONCE_LEN, ciphertext, length, nullptr, 0) == 1 &&
           out_len == length - TAG_LEN;
}

bool Aead::seal(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext, size_t length,
                std::vector<uint8_t>& out) const {
    if (!impl_->ok) return false;
    out.resize(length + TAG_LEN);
    if (!seal_to(nonce, plaintext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool Aead::seal(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& plaintext,
                std::vector<uint8_t>& out) const {
    return seal(nonce, plaintext.data(), plaintext.size(), out);
}

bool Aead::open(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext, size_t length,
                std::vector<uint8_t>& out) const {
    if (!impl_->ok || length < TAG_LEN) return false;
    out.resize(length - TAG_LEN);
    if (!open_to(nonce, ciphertext, length, out.data())) {
        out.clear();
        return false;
    }
    return true;
}

bool Aead::open(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& ciphertext,
                std::vector<uint8_t>& out) const {
    return open(nonce, ciphertext.data(), ciphertext.size(), out);
}

void apply_user_hint(uint8_t nonce[NONCE_LEN], const std::string& username) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, username.data(), username.size());
    SHA256_Update(&ctx, nonce, USER_HINT_PREFIX);
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &ctx);
    std::memcpy(nonce + NONCE_LEN - USER_HINT_SUFFIX, digest, USER_HINT_SUFFIX);
}

void apply_user_hint(std::vector<uint8_t>& nonce, const std::string& username) {
    if (nonce.size() < NONCE_LEN) return;
    apply_user_hint(nonce.data(), username);
}

bool check_user_hint(const uint8_t nonce[NONCE_LEN], const std::string& username) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, username.data(), username.size());
    SHA256_Update(&ctx, nonce, USER_HINT_PREFIX);
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &ctx);
    return std::memcmp(nonce + NONCE_LEN - USER_HINT_SUFFIX, digest, USER_HINT_SUFFIX) == 0;
}

void increment_nonce(uint8_t nonce[NONCE_LEN]) {
    for (size_t i = 0; i < NONCE_LEN; ++i) {
        size_t j = NONCE_LEN - 1 - i;
        nonce[j] = static_cast<uint8_t>(nonce[j] + 1);
        if (nonce[j] != 0) break;
    }
}

void increment_nonce(std::vector<uint8_t>& nonce) {
    for (size_t i = 0; i < nonce.size(); ++i) {
        size_t j = nonce.size() - 1 - i;
        nonce[j] = static_cast<uint8_t>(nonce[j] + 1);
        if (nonce[j] != 0) break;
    }
}

std::optional<uint16_t> low_entropy_encoded_len(size_t extracted, uint8_t mode) {
    auto width = low_source_bytes(mode);
    if (!width.has_value()) return std::nullopt;
    if (extracted == 0) return uint16_t(0);
    size_t chunks = (extracted + *width - 1) / *width;
    if (chunks > (UINT16_MAX / kLowChunk)) return std::nullopt;
    size_t bytes = chunks * kLowChunk;
    if (bytes > UINT16_MAX) return std::nullopt;
    return static_cast<uint16_t>(bytes);
}

bool low_entropy_valid_params(uint8_t mode, uint32_t half_mask, uint8_t rotation) {
    auto ones = low_half_ones(mode);
    if (!ones.has_value()) return false;
    return popcount32(half_mask) == *ones && low_valid_rotation(rotation);
}

std::optional<std::vector<uint8_t>> low_entropy_encode(const uint8_t* src, size_t length,
                                                       uint8_t mode, uint32_t half_mask,
                                                       uint8_t rotation, uint8_t padding_bit) {
    if (padding_bit > 1 || !low_entropy_valid_params(mode, half_mask, rotation)) {
        return std::nullopt;
    }
    auto width = low_source_bytes(mode);
    auto out_len = low_entropy_encoded_len(length, mode);
    if (!width.has_value() || !out_len.has_value()) return std::nullopt;
    if (length == 0) return std::vector<uint8_t>{};

    std::vector<uint8_t> out(*out_len, 0);
    uint64_t initial = repeat_u32(half_mask);
    size_t offset = 0;
    size_t chunk_index = 0;
    while (offset < length) {
        size_t take = std::min(*width, length - offset);
        uint8_t scratch[kLowChunk] = {};
        std::memcpy(scratch + (kLowChunk - take), src + offset, take);
        uint64_t source = load_be64(scratch);
        auto mask = low_chunk_mask(initial, rotation, chunk_index);
        if (!mask.has_value()) return std::nullopt;
        uint64_t data_mask =
            (take == *width) ? *mask : pdep64(low_bits(take * 8), *mask);
        uint64_t chunk = pdep64(source, *mask);
        if (padding_bit == 1) chunk |= ~data_mask;
        store_be64(out.data() + chunk_index * kLowChunk, chunk);
        offset += take;
        ++chunk_index;
    }
    return out;
}

std::optional<std::vector<uint8_t>> low_entropy_decode(const uint8_t* encoded,
                                                       size_t encoded_length,
                                                       size_t extracted, uint8_t mode,
                                                       uint32_t half_mask, uint8_t rotation) {
    if (!low_entropy_valid_params(mode, half_mask, rotation)) return std::nullopt;
    auto expect = low_entropy_encoded_len(extracted, mode);
    if (!expect.has_value() || encoded_length != *expect) return std::nullopt;
    if (extracted == 0) return std::vector<uint8_t>{};

    auto width = low_source_bytes(mode);
    if (!width.has_value()) return std::nullopt;
    std::vector<uint8_t> out(extracted, 0);
    uint64_t initial = repeat_u32(half_mask);
    size_t offset = 0;
    size_t chunk_index = 0;
    std::optional<uint8_t> padding_bit;
    while (offset < extracted) {
        size_t take = std::min(*width, extracted - offset);
        uint64_t chunk = load_be64(encoded + chunk_index * kLowChunk);
        auto mask = low_chunk_mask(initial, rotation, chunk_index);
        if (!mask.has_value()) return std::nullopt;
        uint64_t data_mask =
            (take == *width) ? *mask : pdep64(low_bits(take * 8), *mask);
        uint64_t padding_mask = ~data_mask;
        uint64_t pad = chunk & padding_mask;
        uint8_t bit = 0;
        if (pad == 0) {
            bit = 0;
        } else if (pad == padding_mask) {
            bit = 1;
        } else {
            return std::nullopt;
        }
        if (!padding_bit.has_value()) {
            padding_bit = bit;
        } else if (*padding_bit != bit) {
            return std::nullopt;
        }
        uint64_t source = pext64(chunk, *mask);
        uint8_t scratch[kLowChunk];
        store_be64(scratch, source);
        std::memcpy(out.data() + offset, scratch + (kLowChunk - take), take);
        offset += take;
        ++chunk_index;
    }
    return out;
}

void encode_session_metadata_to(const SessionMetadata& metadata,
                                uint8_t out[METADATA_LEN]) noexcept {
    std::memset(out, 0, METADATA_LEN);
    out[0] = metadata.protocol;
    uint32_t ts = metadata.timestamp_minutes;
    out[2] = uint8_t(ts >> 24);
    out[3] = uint8_t(ts >> 16);
    out[4] = uint8_t(ts >> 8);
    out[5] = uint8_t(ts);
    uint32_t session = metadata.session_id;
    out[6] = uint8_t(session >> 24);
    out[7] = uint8_t(session >> 16);
    out[8] = uint8_t(session >> 8);
    out[9] = uint8_t(session);
    uint32_t seq = metadata.sequence;
    out[10] = uint8_t(seq >> 24);
    out[11] = uint8_t(seq >> 16);
    out[12] = uint8_t(seq >> 8);
    out[13] = uint8_t(seq);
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
                                                       size_t length) {
    if (length != METADATA_LEN) return std::nullopt;
    if (!is_session_protocol(data[0])) return std::nullopt;
    SessionMetadata metadata;
    metadata.protocol = data[0];
    metadata.timestamp_minutes = (uint32_t(data[2]) << 24) | (uint32_t(data[3]) << 16) |
                                 (uint32_t(data[4]) << 8) | data[5];
    metadata.session_id = (uint32_t(data[6]) << 24) | (uint32_t(data[7]) << 16) |
                          (uint32_t(data[8]) << 8) | data[9];
    metadata.sequence = (uint32_t(data[10]) << 24) | (uint32_t(data[11]) << 16) |
                        (uint32_t(data[12]) << 8) | data[13];
    metadata.status = data[14];
    metadata.payload_length = static_cast<uint16_t>((uint16_t(data[15]) << 8) | data[16]);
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
    uint32_t ts = metadata.timestamp_minutes;
    out[2] = uint8_t(ts >> 24);
    out[3] = uint8_t(ts >> 16);
    out[4] = uint8_t(ts >> 8);
    out[5] = uint8_t(ts);
    uint32_t session = metadata.session_id;
    out[6] = uint8_t(session >> 24);
    out[7] = uint8_t(session >> 16);
    out[8] = uint8_t(session >> 8);
    out[9] = uint8_t(session);
    uint32_t seq = metadata.sequence;
    out[10] = uint8_t(seq >> 24);
    out[11] = uint8_t(seq >> 16);
    out[12] = uint8_t(seq >> 8);
    out[13] = uint8_t(seq);
    uint32_t unack = metadata.unack_sequence;
    out[14] = uint8_t(unack >> 24);
    out[15] = uint8_t(unack >> 16);
    out[16] = uint8_t(unack >> 8);
    out[17] = uint8_t(unack);
    out[18] = uint8_t(metadata.window_size >> 8);
    out[19] = uint8_t(metadata.window_size);
    out[20] = metadata.fragment_number;
    out[21] = metadata.prefix_length;
    out[22] = uint8_t(metadata.payload_length >> 8);
    out[23] = uint8_t(metadata.payload_length);
    out[24] = metadata.suffix_length;
    if (is_low_entropy_protocol(metadata.protocol)) {
        uint32_t mask = metadata.low_entropy_mask;
        out[25] = uint8_t(mask >> 24);
        out[26] = uint8_t(mask >> 16);
        out[27] = uint8_t(mask >> 8);
        out[28] = uint8_t(mask);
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

std::optional<DataMetadata> decode_data_metadata(const uint8_t* data, size_t length) {
    if (length != METADATA_LEN) return std::nullopt;
    uint8_t proto = data[0];
    if (!is_data_protocol(proto) && !is_ack_protocol(proto)) return std::nullopt;

    DataMetadata metadata;
    metadata.protocol = proto;
    metadata.timestamp_minutes = (uint32_t(data[2]) << 24) | (uint32_t(data[3]) << 16) |
                                 (uint32_t(data[4]) << 8) | data[5];
    metadata.session_id = (uint32_t(data[6]) << 24) | (uint32_t(data[7]) << 16) |
                          (uint32_t(data[8]) << 8) | data[9];
    metadata.sequence = (uint32_t(data[10]) << 24) | (uint32_t(data[11]) << 16) |
                        (uint32_t(data[12]) << 8) | data[13];
    metadata.unack_sequence = (uint32_t(data[14]) << 24) | (uint32_t(data[15]) << 16) |
                              (uint32_t(data[16]) << 8) | data[17];
    metadata.window_size = static_cast<uint16_t>((uint16_t(data[18]) << 8) | data[19]);
    metadata.fragment_number = data[20];
    metadata.prefix_length = data[21];
    metadata.payload_length = static_cast<uint16_t>((uint16_t(data[22]) << 8) | data[23]);
    metadata.suffix_length = data[24];

    if (is_low_entropy_protocol(proto)) {
        metadata.low_entropy_mode = data[1];
        metadata.low_entropy_mask = (uint32_t(data[25]) << 24) | (uint32_t(data[26]) << 16) |
                                    (uint32_t(data[27]) << 8) | data[28];
        metadata.extracted_length =
            static_cast<uint16_t>((uint16_t(data[29]) << 8) | data[30]);
        metadata.mask_rotation = data[31];

        auto expect = low_entropy_encoded_len(metadata.extracted_length,
                                              metadata.low_entropy_mode);
        if (!expect.has_value() || metadata.payload_length != *expect ||
            !low_entropy_valid_params(metadata.low_entropy_mode, metadata.low_entropy_mask,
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

}  // namespace kerlico::mieru
