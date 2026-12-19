#pragma once

/// mieru proxy protocol crypto and metadata core, following the official spec
/// (enfein/mieru docs/protocol.md, pkg/cipher, pkg/protocol):
///
///   hashedPassword = sha256(password || 0x00 || username)
///   timeSalt       = sha256(BE64(unix seconds rounded to 2 minutes))
///   key            = pbkdf2-hmac-sha256(hashedPassword, timeSalt, 64, 32)
///   AEAD           = XChaCha20-Poly1305, 24-byte nonce
///   user hint      = nonce[20..24] = sha256(username || nonce[0..16])[0..4]
///   segment        = nonce? | sealed(metadata 32) | tag 16
///                    | prefixPadding? | (sealed(payload) | tag 16)?
///                    | suffixPadding?
///
/// The server tries three timeSalts (t-2m, t, t+2m) per user key.

#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::mieru {

constexpr size_t KEY_LEN = 32;
constexpr size_t NONCE_LEN = 24;
constexpr size_t METADATA_LEN = 32;
constexpr size_t TAG_LEN = 16;
constexpr size_t USER_HINT_PREFIX = 16;  // nonce bytes fed to the hint hash
constexpr size_t USER_HINT_SUFFIX = 4;   // nonce bytes replaced by the hint

// sha256(password || 0x00 || username)
std::vector<uint8_t> hash_password(const std::string& password,
                                   const std::string& username);

// The three time salts around `unix_now`, each sha256(BE64(rounded seconds)).
std::vector<std::vector<uint8_t>> time_salts(uint64_t unix_now);

// Half-up rounded 2-minute window timestamp (in unix seconds) for `unix_now`.
uint64_t rounded_time_window(uint64_t unix_now) noexcept;

// Computes sha256(BE64(window_sec)) into `out_salt` without heap allocation.
void time_salt_for_window(uint64_t window_sec, uint8_t out_salt[KEY_LEN]) noexcept;

// pbkdf2-hmac-sha256(hashed_password, salt, 64 iterations, 32 bytes).
std::vector<uint8_t> derive_key(const std::vector<uint8_t>& hashed_password,
                                const std::vector<uint8_t>& salt);

// XChaCha20-Poly1305 with the mieru nonce scheme.
class Aead {
public:
    explicit Aead(const std::vector<uint8_t>& key);
    ~Aead();
    Aead(const Aead&) = delete;
    Aead& operator=(const Aead&) = delete;

    bool seal_to(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext, size_t length,
                 uint8_t* out) const;
    bool open_to(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext, size_t length,
                 uint8_t* out) const;

    bool seal(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext, size_t length,
              std::vector<uint8_t>& out) const;
    bool seal(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& plaintext,
              std::vector<uint8_t>& out) const;
    // `ciphertext` includes the trailing 16-byte tag.
    bool open(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext, size_t length,
              std::vector<uint8_t>& out) const;
    bool open(const uint8_t nonce[NONCE_LEN], const std::vector<uint8_t>& ciphertext,
              std::vector<uint8_t>& out) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Applies the user hint: nonce[20..24] = sha256(username||nonce[0..16])[0..4].
void apply_user_hint(uint8_t nonce[NONCE_LEN], const std::string& username);
void apply_user_hint(std::vector<uint8_t>& nonce, const std::string& username);
bool check_user_hint(const uint8_t nonce[NONCE_LEN], const std::string& username);

// Official big-endian 24-byte nonce increment (nonce[23]++ with carry toward nonce[0]).
void increment_nonce(uint8_t nonce[NONCE_LEN]);
void increment_nonce(std::vector<uint8_t>& nonce);

// Metadata protocol types (docs/protocol.md).
enum Protocol : uint8_t {
    OpenSessionRequest = 2,
    OpenSessionResponse = 3,
    CloseSessionRequest = 4,
    CloseSessionResponse = 5,
    DataClientToServer = 6,
    DataServerToClient = 7,
    AckClientToServer = 8,
    AckServerToClient = 9,
    DataClientToServerLowEntropy = 10,
    DataServerToClientLowEntropy = 11,
};

constexpr size_t SESSION_PAYLOAD_MAX = 1024;       // MaxSessionOpenPayload
constexpr size_t DATA_FRAGMENT_MAX = 32768;        // max fragment before low entropy
constexpr size_t LOW_ENTROPY_FRAGMENT_MAX = 32764; // max fragment in LOW_ENTROPY_MODE_32

inline bool is_session_protocol(uint8_t p) {
    return p >= OpenSessionRequest && p <= CloseSessionResponse;
}

inline bool is_data_protocol(uint8_t p) {
    return p == DataClientToServer || p == DataServerToClient ||
           p == DataClientToServerLowEntropy || p == DataServerToClientLowEntropy;
}

inline bool is_ack_protocol(uint8_t p) {
    return p == AckClientToServer || p == AckServerToClient;
}

inline bool is_low_entropy_protocol(uint8_t p) {
    return p == DataClientToServerLowEntropy || p == DataServerToClientLowEntropy;
}

// Low-entropy bit-expansion codec used by protocol types 10 and 11.
// The 16-byte Poly1305 tag stays outside this transform.
std::optional<uint16_t> low_entropy_encoded_len(size_t extracted, uint8_t mode);
bool low_entropy_valid_params(uint8_t mode, uint32_t half_mask, uint8_t rotation);
std::optional<std::vector<uint8_t>> low_entropy_encode(const uint8_t* src, size_t length,
                                                       uint8_t mode, uint32_t half_mask,
                                                       uint8_t rotation, uint8_t padding_bit);
std::optional<std::vector<uint8_t>> low_entropy_decode(const uint8_t* encoded,
                                                       size_t encoded_length,
                                                       size_t extracted, uint8_t mode,
                                                       uint32_t half_mask, uint8_t rotation);

// Session metadata (32 bytes): protocol, timestamp(minutes), session id,
// sequence, status, payload length, suffix length.
struct SessionMetadata {
    uint8_t protocol{};
    uint32_t timestamp_minutes{};
    uint32_t session_id{};
    uint32_t sequence{};
    uint8_t status{};
    uint16_t payload_length{};
    uint8_t suffix_length{};
};

void encode_session_metadata_to(const SessionMetadata& metadata,
                                uint8_t out[METADATA_LEN]) noexcept;
std::vector<uint8_t> encode_session_metadata(const SessionMetadata& metadata);
std::optional<SessionMetadata> decode_session_metadata(const uint8_t* data,
                                                       size_t length);

// Data / ACK metadata (32 bytes) with flow-control and optional low-entropy fields.
struct DataMetadata {
    uint8_t protocol{};
    uint32_t timestamp_minutes{};
    uint32_t session_id{};
    uint32_t sequence{};
    uint32_t unack_sequence{};
    uint16_t window_size{};
    uint8_t fragment_number{};
    uint8_t prefix_length{};
    uint16_t payload_length{};
    uint8_t suffix_length{};
    // Low-entropy extension fields (active when is_low_entropy_protocol(protocol)).
    uint8_t low_entropy_mode{};
    uint32_t low_entropy_mask{};
    uint16_t extracted_length{};
    uint8_t mask_rotation{};
};

void encode_data_metadata_to(const DataMetadata& metadata,
                             uint8_t out[METADATA_LEN]) noexcept;
std::vector<uint8_t> encode_data_metadata(const DataMetadata& metadata);
std::optional<DataMetadata> decode_data_metadata(const uint8_t* data, size_t length);

}  // namespace kerlico::mieru
