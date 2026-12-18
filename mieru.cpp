#include "mieru.hpp"

#include <openssl/aead.h>
#include <openssl/hmac.h>
#include <openssl/hkdf.h>
#include <openssl/sha.h>

#include <chrono>

namespace kerlico::mieru {

namespace {

// PBKDF2-HMAC-SHA256 with an explicit iteration count, built on the
// BoringSSL HKDF primitives (extract + expand with a counter).
void pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len, uint64_t iterations,
                        size_t out_len, uint8_t* out) {
    // PRK = HMAC-SHA256(salt, password)
    uint8_t prk[SHA256_DIGEST_LENGTH];
    unsigned prk_len = 0;
    HMAC(EVP_sha256(), salt, int(salt_len), password, password_len, prk, &prk_len);

    // T(i) = HMAC-SHA256(PRK, T(i-1) || BE32(i)), T(0) = empty
    uint8_t block[SHA256_DIGEST_LENGTH];
    size_t done = 0;
    uint32_t counter = 1;
    while (done < out_len) {
        uint8_t input[SHA256_DIGEST_LENGTH + 4];
        size_t input_len = 0;
        if (counter > 1) {
            std::memcpy(input, block, SHA256_DIGEST_LENGTH);
            input_len = SHA256_DIGEST_LENGTH;
        }
        input[input_len++] = uint8_t(counter >> 24);
        input[input_len++] = uint8_t(counter >> 16);
        input[input_len++] = uint8_t(counter >> 8);
        input[input_len++] = uint8_t(counter);
        unsigned block_len = 0;
        HMAC(EVP_sha256(), prk, sizeof prk, input, input_len, block, &block_len);
        size_t take = std::min(out_len - done, size_t(SHA256_DIGEST_LENGTH));
        std::memcpy(out + done, block, take);
        done += take;
        counter += 1;
    }
}

}  // namespace

std::vector<uint8_t> hash_password(const std::string& password,
                                   const std::string& username) {
    std::vector<uint8_t> input(password.begin(), password.end());
    input.push_back(0x00);
    input.insert(input.end(), username.begin(), username.end());
    std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
    SHA256(input.data(), input.size(), digest.data());
    return digest;
}

std::vector<std::vector<uint8_t>> time_salts(uint64_t unix_now) {
    // Round to the nearest 2 minutes like Go's time.Round on an even
    // interval: half-up rounding of seconds since the epoch.
    constexpr uint64_t INTERVAL = 120;
    uint64_t rounded = ((unix_now + INTERVAL / 2) / INTERVAL) * INTERVAL;
    std::vector<std::vector<uint8_t>> salts;
    for (uint64_t t : {rounded - INTERVAL, rounded, rounded + INTERVAL}) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = uint8_t(t >> (56 - i * 8));
        std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
        SHA256(b, sizeof b, digest.data());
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

bool Aead::seal(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& plaintext,
                std::vector<uint8_t>& out) {
    if (!impl_->ok) return false;
    out.resize(plaintext.size() + TAG_LEN);
    size_t out_len = 0;
    if (!EVP_AEAD_CTX_seal(&impl_->ctx, out.data(), &out_len, out.size(), nonce, NONCE_LEN,
                           plaintext.data(), plaintext.size(), nullptr, 0)) {
        out.clear();
        return false;
    }
    out.resize(out_len);
    return true;
}

bool Aead::open(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& ciphertext,
                std::vector<uint8_t>& out) {
    if (!impl_->ok || ciphertext.size() < TAG_LEN) return false;
    out.resize(ciphertext.size() - TAG_LEN);
    size_t out_len = 0;
    if (!EVP_AEAD_CTX_open(&impl_->ctx, out.data(), &out_len, out.size(), nonce, NONCE_LEN,
                           ciphertext.data(), ciphertext.size(), nullptr, 0)) {
        out.clear();
        return false;
    }
    out.resize(out_len);
    return true;
}

void apply_user_hint(std::vector<uint8_t>& nonce, const std::string& username) {
    if (nonce.size() < USER_HINT_PREFIX + USER_HINT_SUFFIX) return;
    std::vector<uint8_t> input(username.begin(), username.end());
    input.insert(input.end(), nonce.begin(), nonce.begin() + USER_HINT_PREFIX);
    std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
    SHA256(input.data(), input.size(), digest.data());
    std::memcpy(nonce.data() + NONCE_LEN - USER_HINT_SUFFIX, digest.data(),
               USER_HINT_SUFFIX);
}

std::vector<uint8_t> encode_session_metadata(const SessionMetadata& metadata) {
    std::vector<uint8_t> out(METADATA_LEN, 0);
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
    return out;
}

std::optional<SessionMetadata> decode_session_metadata(const uint8_t* data,
                                                       size_t length) {
    if (length != METADATA_LEN) return std::nullopt;
    SessionMetadata metadata;
    metadata.protocol = data[0];
    metadata.timestamp_minutes = (uint32_t(data[2]) << 24) | (uint32_t(data[3]) << 16) |
                                 (uint32_t(data[4]) << 8) | data[5];
    metadata.session_id = (uint32_t(data[6]) << 24) | (uint32_t(data[7]) << 16) |
                         (uint32_t(data[8]) << 8) | data[9];
    metadata.sequence = (uint32_t(data[10]) << 24) | (uint32_t(data[11]) << 16) |
                       (uint32_t(data[12]) << 8) | data[13];
    metadata.status = data[14];
    metadata.payload_length = (uint16_t(data[15]) << 8) | data[16];
    metadata.suffix_length = data[17];
    return metadata;
}

std::vector<uint8_t> encode_data_metadata(const DataMetadata& metadata) {
    std::vector<uint8_t> out(METADATA_LEN, 0);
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
    return out;
}

std::optional<DataMetadata> decode_data_metadata(const uint8_t* data, size_t length) {
    if (length != METADATA_LEN) return std::nullopt;
    DataMetadata metadata;
    metadata.protocol = data[0];
    metadata.timestamp_minutes = (uint32_t(data[2]) << 24) | (uint32_t(data[3]) << 16) |
                                 (uint32_t(data[4]) << 8) | data[5];
    metadata.session_id = (uint32_t(data[6]) << 24) | (uint32_t(data[7]) << 16) |
                         (uint32_t(data[8]) << 8) | data[9];
    metadata.sequence = (uint32_t(data[10]) << 24) | (uint32_t(data[11]) << 16) |
                       (uint32_t(data[12]) << 8) | data[13];
    metadata.unack_sequence = (uint32_t(data[14]) << 24) | (uint32_t(data[15]) << 16) |
                             (uint32_t(data[16]) << 8) | data[17];
    metadata.window_size = (uint16_t(data[18]) << 8) | data[19];
    metadata.fragment_number = data[20];
    metadata.prefix_length = data[21];
    metadata.payload_length = (uint16_t(data[22]) << 8) | data[23];
    metadata.suffix_length = data[24];
    return metadata;
}

}  // namespace kerlico::mieru
