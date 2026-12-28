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
/// Algebraic data-plane specializations (100% byte-identical on the wire):
///   - Vectorized HChaCha20 subkey derivation (NEON / SSE2 / 8-way AVX2).
///   - StreamAead caches K_sub = HChaCha20(K, nonce[0..16)) in an inline
///     12-byte IETF ChaCha20-Poly1305 context across 2^64 TCP increments,
///     re-deriving K_sub only on low-64-bit carry wrap.
///   - PacketSubkeyAead derives K_sub once per UDP datagram and shares it
///     across metadata and payload AEAD operations (in-place & detached tag).
///   - UserHintHasher & PreKeyedPbkdf2 drive BoringSSL SHA256_TransformBlocks
///     (hardware SHA-NI / ARMv8 SHA2) from precomputed midstates and templates.
///   - Low-entropy codec exploits rot64(H||H, s) == rot32(H, s)||rot32(H, s)
///     with power-of-2 orbit plans, 5-stage parallel prefix SIMD, and runtime
///     CPUID BMI2 dispatch without heap allocation.

#include <openssl/aead.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::mieru {

constexpr size_t KEY_LEN = 32;
constexpr size_t NONCE_LEN = 24;
constexpr size_t IETF_NONCE_LEN = 12;
constexpr size_t METADATA_LEN = 32;
constexpr size_t TAG_LEN = 16;
constexpr size_t USER_HINT_PREFIX = 16;  // nonce bytes fed to the hint hash
constexpr size_t USER_HINT_SUFFIX = 4;   // nonce bytes replaced by the hint

// Nonce prefix pattern matching upstream enfein/mieru NoncePattern.
enum class NonceType : uint8_t {
    Random = 0,
    Printable = 1,
    Fixed = 2,
};

constexpr size_t MAX_NONCE_PREFIX_LEN = 12;

struct NoncePatternConfig {
    NonceType type{NonceType::Random};
    uint8_t fixed_prefix[MAX_NONCE_PREFIX_LEN]{};
    uint8_t fixed_prefix_len{0};       // 0..12, used when Fixed
    uint8_t min_len{6};                // 0..12, used when Printable
    uint8_t max_len{12};               // 0..12, used when Printable
    bool apply_to_all_udp_packets{true};
};

// Mutates nonce[0..12) according to `cfg` (must be called before UserHintHasher::apply).
void apply_nonce_pattern(uint8_t nonce[NONCE_LEN],
                         const NoncePatternConfig& cfg) noexcept;

// Canonical 32-bit half-mask for LowEntropy modes 1..4 (0x0F0F0F0F, 0x1F1F1F1F,
// 0x3F3F3F3F, 0x7F7F7F7F); returns 0 for unsupported modes.
uint32_t default_low_entropy_half_mask(uint8_t mode) noexcept;

// Thread-local batched CSPRNG backed by BoringSSL RAND_bytes (cuts DRBG lock
// transitions by ~170x on per-packet UDP nonces).
void csprng_bytes(uint8_t* out, size_t len) noexcept;

// Vectorized HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha §2.2).
void hchacha20_subkey(uint8_t out_subkey[KEY_LEN], const uint8_t key[KEY_LEN],
                      const uint8_t nonce16[16]) noexcept;

// Derives 4 independent HChaCha20 subkeys in parallel (4-way transposed NEON on
// ARM64, 4x SSE2 on x86_64).
void hchacha20_subkey_batch4(const uint8_t key[KEY_LEN],
                             const uint8_t nonces16[4][16],
                             uint8_t out_subkeys[4][KEY_LEN]) noexcept;

// Derives 8 independent HChaCha20 subkeys from one 32-byte key and 8 x 16-byte
// nonce prefixes (8-way vertical AVX2 on x86_64, 2x 4-way NEON on ARM64).
void hchacha20_subkey_batch8(const uint8_t key[KEY_LEN],
                             const uint8_t nonces16[8][16],
                             uint8_t out_subkeys[8][KEY_LEN]) noexcept;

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
void derive_key_raw(const uint8_t hashed_password[KEY_LEN],
                    const uint8_t salt[KEY_LEN],
                    uint8_t out_key[KEY_LEN]) noexcept;

// Pre-keyed PBKDF2-HMAC-SHA256 holding pre-transformed ipad/opad SHA-256
// midstates for a user's 32-byte hashedPassword (zero HMAC_CTX overhead).
class PreKeyedPbkdf2 {
public:
    PreKeyedPbkdf2() noexcept = default;
    explicit PreKeyedPbkdf2(const uint8_t hashed_password[KEY_LEN]) noexcept;

    void derive_window_key(uint64_t window_sec, uint8_t out_key[KEY_LEN]) const noexcept;
    void derive_from_salt(const uint8_t salt[KEY_LEN],
                          uint8_t out_key[KEY_LEN]) const noexcept;

private:
    uint32_t ipad_state_[8]{};
    uint32_t opad_state_[8]{};
    bool valid_{false};
};

// Precomputed SHA-256 midstate + pre-padded block template for a username's
// 4-byte nonce hint: sha256(username || nonce[0..16])[0..4].
class UserHintHasher {
public:
    UserHintHasher() noexcept = default;
    explicit UserHintHasher(std::string_view username) noexcept;

    // Returns the 4-byte hint loaded as a host-order big-endian uint32_t
    // (i.e. hint_byte[0] << 24 | hint_byte[1] << 16 | hint_byte[2] << 8 | hint_byte[3]).
    uint32_t compute_be32(const uint8_t nonce16[USER_HINT_PREFIX]) const noexcept;
    void apply(uint8_t nonce[NONCE_LEN]) const noexcept;
    // Applies user hints across `count` 24-byte nonces while hoisting template
    // setup out of the per-packet loop and optionally extracting `nonces16`.
    void apply_batch(uint8_t (*nonces)[NONCE_LEN], size_t count,
                     uint8_t (*out_nonces16)[16] = nullptr) const noexcept;
    bool check(const uint8_t nonce[NONCE_LEN]) const noexcept;

    bool is_single_tail_block() const noexcept { return tail_blocks_ == 1; }
    uint8_t nonce_offset() const noexcept { return nonce_offset_; }
    const uint32_t* midstate() const noexcept { return midstate_; }
    const uint8_t* tail_template() const noexcept { return tpl_; }

private:
    alignas(64) uint8_t tpl_[128]{};
    uint32_t midstate_[8]{};
    uint8_t nonce_offset_{0};
    uint8_t tail_blocks_{1};
};

// Per-packet inline AEAD context sharing a single HChaCha20 subkey across
// metadata and payload operations that use the same 24-byte nonce.
// Directly invokes BoringSSL's fused ChaCha20-Poly1305 assembly without 584B
// EVP_AEAD_CTX allocation/cleanse overhead.
class PacketSubkeyAead {
public:
    struct PrecomputedSubkeyTag {};

    PacketSubkeyAead(const uint8_t master_key[KEY_LEN],
                     const uint8_t nonce[NONCE_LEN]) noexcept;
    PacketSubkeyAead(PrecomputedSubkeyTag, const uint8_t subkey[KEY_LEN],
                     const uint8_t nonce[NONCE_LEN]) noexcept;
    ~PacketSubkeyAead() noexcept = default;
    PacketSubkeyAead(const PacketSubkeyAead&) = delete;
    PacketSubkeyAead& operator=(const PacketSubkeyAead&) = delete;

    bool seal_to(const uint8_t* plaintext, size_t length, uint8_t* out) const noexcept;
    bool seal_scatter(const uint8_t* plaintext, size_t length, uint8_t* out_cipher,
                      uint8_t out_tag[TAG_LEN]) const noexcept;
    // Supports in-place decryption (`out == ciphertext`).
    bool open_to(const uint8_t* ciphertext, size_t length_with_tag,
                 uint8_t* out) const noexcept;
    bool open_gather(const uint8_t* ciphertext, size_t cipher_len,
                     const uint8_t tag[TAG_LEN], uint8_t* out) const noexcept;

private:
    alignas(16) uint8_t subkey_[KEY_LEN]{};
    uint8_t ietf_nonce_[IETF_NONCE_LEN]{};
    bool ok_{false};
};

// 4-packet transposed SIMD ChaCha20-Poly1305 specialized for fixed 32-byte
// mieru metadata (`ad_len = 0`, 100% SIMD lane occupancy across 4 packets +
// unrolled 3-block 128-bit radix-2^44 Poly1305).
void chacha20_poly1305_seal_meta32_batch4(
    const uint8_t subkeys[4][KEY_LEN],
    const uint8_t nonces[4][NONCE_LEN],
    const uint8_t plain_meta[4][METADATA_LEN],
    uint8_t out_sealed[4][METADATA_LEN + TAG_LEN]) noexcept;

// Authenticates & decrypts 4 independent 48-byte (`32B + 16B tag`) metadata
// headers in parallel; returns a 4-bit mask (`0..15`) where bit `p` is 1 iff
// packet `p` passed Poly1305 verification (unverified lanes in `out_plain` are zeroed).
uint32_t chacha20_poly1305_open_meta32_batch4(
    const uint8_t subkeys[4][KEY_LEN],
    const uint8_t* const nonce_ptrs[4],
    const uint8_t* const sealed_ptrs[4],
    uint8_t out_plain[4][METADATA_LEN]) noexcept;

// 8-packet transposed SIMD ChaCha20-Poly1305 (8-way AVX2 YMM on x86_64,
// 2x 4-way NEON on ARM64) for full 8-packet UDP TX/RX bursts.
void chacha20_poly1305_seal_meta32_batch8(
    const uint8_t subkeys[8][KEY_LEN],
    const uint8_t nonces[8][NONCE_LEN],
    const uint8_t plain_meta[8][METADATA_LEN],
    uint8_t out_sealed[8][METADATA_LEN + TAG_LEN]) noexcept;

uint32_t chacha20_poly1305_open_meta32_batch8(
    const uint8_t subkeys[8][KEY_LEN],
    const uint8_t* const nonce_ptrs[8],
    const uint8_t* const sealed_ptrs[8],
    uint8_t out_plain[8][METADATA_LEN]) noexcept;

// Implicit-nonce stream AEAD for one direction of a TCP carrier. Caches the
// 32-byte HChaCha20 subkey across 2^64 increments and calls BoringSSL's fused
// ChaCha20-Poly1305 assembly directly, re-deriving only on 64-bit counter wrap.
class StreamAead {
public:
    StreamAead() noexcept = default;
    explicit StreamAead(const uint8_t master_key[KEY_LEN]) noexcept;
    StreamAead(const uint8_t master_key[KEY_LEN],
               const uint8_t first_nonce[NONCE_LEN]) noexcept;
    ~StreamAead() noexcept = default;
    StreamAead(const StreamAead&) = delete;
    StreamAead& operator=(const StreamAead&) = delete;

    void reset_key(const uint8_t master_key[KEY_LEN]) noexcept;
    void bind_first_nonce(const uint8_t first_nonce[NONCE_LEN]) noexcept;
    void set_nonce_pattern(const NoncePatternConfig& pat) noexcept {
        nonce_pat_ = pat;
    }

    bool has_nonce() const noexcept { return has_nonce_; }
    const uint8_t* key_data() const noexcept { return master_key_; }
    const uint8_t* current_nonce() const noexcept { return nonce_; }

    // Generates random first nonce with `hint` on the very first call (writing
    // 24B nonce + ciphertext + 16B tag and advancing `dst`), or increments the
    // implicit nonce and writes ciphertext + 16B tag on subsequent calls.
    bool seal_into(const UserHintHasher& hint, const uint8_t* plain, size_t len,
                   uint8_t*& dst) noexcept;

    // Fused TCP segment sealer: seals 32B metadata + optional prefix padding +
    // optional payload + optional suffix padding directly into `dst`.
    bool seal_frame_into(const UserHintHasher& hint,
                         const uint8_t meta32[METADATA_LEN],
                         const uint8_t* prefix, size_t prefix_len,
                         const uint8_t* payload, size_t payload_len,
                         const uint8_t* suffix, size_t suffix_len,
                         uint8_t*& dst) noexcept;

    // Zero-copy in-place TCP segment sealer for `::readv` headroom buffers:
    // assumes `payload_len` bytes of plaintext ALREADY sit inside `frame_start`
    // at exact offset `(has_nonce() ? 0 : NONCE_LEN) + METADATA_LEN + TAG_LEN + prefix_len`,
    // seals metadata + encrypts payload 100% in-place + appends tag & suffix,
    // and sets `out_frame_end` to the byte immediately past the sealed frame.
    bool seal_frame_inplace(const UserHintHasher& hint,
                            const uint8_t meta32[METADATA_LEN],
                            const uint8_t* prefix, size_t prefix_len,
                            size_t payload_len,
                            const uint8_t* suffix, size_t suffix_len,
                            uint8_t* frame_start,
                            uint8_t*& out_frame_end) noexcept;

    // Seals a TCP frame with LowEntropy bit expansion applied to the payload
    // ciphertext (the 16-byte Poly1305 tag remains unencoded after it).
    bool seal_frame_low_entropy_into(const UserHintHasher& hint,
                                     const uint8_t meta32[METADATA_LEN],
                                     const uint8_t* prefix, size_t prefix_len,
                                     const uint8_t* payload, size_t payload_len,
                                     uint8_t low_mode, uint32_t low_mask,
                                     uint8_t low_rot, uint8_t low_pad_bit,
                                     const uint8_t* suffix, size_t suffix_len,
                                     uint8_t*& dst) noexcept;

    // Reserves `num_ops` consecutive implicit nonces in O(1) when the stream
    // subkey is already active and `[nonce_lo64_ + 1, nonce_lo64_ + num_ops]`
    // does not wrap 2^64, enabling multi-core parallel StreamAead sealing.
    bool try_reserve_parallel_nonces(size_t num_ops,
                                     uint8_t out_subkey[KEY_LEN],
                                     uint64_t& out_first_lo64) noexcept;

    // Stateless thread-safe sealer using a `(subkey, nonce_lo64)` pair reserved
    // via `try_reserve_parallel_nonces`.
    static void seal_reserved_into(const uint8_t subkey[KEY_LEN],
                                   uint64_t nonce_lo64,
                                   const uint8_t* plain, size_t len,
                                   uint8_t*& dst) noexcept;

    // Stateless thread-safe in-place sealer: encrypts `buf[0..len)` in-place
    // and writes the 16-byte tag to `buf + len`.
    static void seal_reserved_inplace(const uint8_t subkey[KEY_LEN],
                                      uint64_t nonce_lo64,
                                      uint8_t* buf, size_t len) noexcept;

    // Non-mutating parallel lookahead check for multi-frame TCP RX header peeling:
    // returns true when the stream subkey is active and `[nonce_lo64_ + 1,
    // nonce_lo64_ + max_ops]` does not wrap 2^64.
    bool can_parallel_no_wrap(size_t max_ops, uint8_t out_subkey[KEY_LEN],
                              uint64_t& out_cur_lo64) const noexcept;
    void commit_parallel_advance(size_t used_ops) noexcept;

    // Stateless thread-safe opener using `(subkey, nonce_lo64)` (supports
    // in-place `plain_out == sealed`).
    static bool open_reserved_to(const uint8_t subkey[KEY_LEN],
                                 uint64_t nonce_lo64,
                                 const uint8_t* sealed, size_t sealed_len,
                                 uint8_t* plain_out) noexcept;

    // Increments the implicit nonce and decrypts `sealed_len` (ciphertext + 16B
    // tag) into `plain_out` (supports in-place `plain_out == sealed`).
    bool open_next_to(const uint8_t* sealed, size_t sealed_len,
                      uint8_t* plain_out) noexcept;

    // Increments the implicit nonce and decrypts detached `(cipher, cipher_len)`
    // + `tag[16]` into `plain_out` (supports in-place `plain_out == cipher`).
    bool open_next_gather(const uint8_t* cipher, size_t cipher_len,
                          const uint8_t tag[TAG_LEN], uint8_t* plain_out) noexcept;

private:
    void advance_nonce() noexcept;
    void refresh_subkey() noexcept;

    alignas(16) uint8_t subkey_[KEY_LEN]{};
    uint8_t master_key_[KEY_LEN]{};
    uint8_t nonce_[NONCE_LEN]{};
    uint8_t ietf_nonce_[IETF_NONCE_LEN]{};
    uint64_t nonce_lo64_{0};
    NoncePatternConfig nonce_pat_{};
    bool key_valid_{false};
    bool has_nonce_{false};
    bool sub_ok_{false};
};

// Zero-heap-allocation XChaCha20-Poly1305 wrapper (inline EVP_AEAD_CTX).
class Aead {
public:
    Aead() noexcept = default;
    explicit Aead(const uint8_t key[KEY_LEN]) noexcept;
    explicit Aead(const std::vector<uint8_t>& key) noexcept;
    ~Aead() noexcept;
    Aead(const Aead&) = delete;
    Aead& operator=(const Aead&) = delete;

    const uint8_t* key_bytes() const noexcept { return key_; }
    bool valid() const noexcept { return ok_; }

    PacketSubkeyAead bind_packet(const uint8_t nonce[NONCE_LEN]) const noexcept {
        return PacketSubkeyAead(key_, nonce);
    }

    bool seal_to(const uint8_t nonce[NONCE_LEN], const uint8_t* plaintext, size_t length,
                 uint8_t* out) const noexcept;
    bool open_to(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext, size_t length,
                 uint8_t* out) const noexcept;
    bool open_gather(const uint8_t nonce[NONCE_LEN], const uint8_t* ciphertext,
                     size_t cipher_len, const uint8_t tag[TAG_LEN],
                     uint8_t* out) const noexcept;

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
    uint8_t key_[KEY_LEN]{};
    bool ok_{false};
};

// Applies the user hint: nonce[20..24] = sha256(username||nonce[0..16])[0..4].
void apply_user_hint(uint8_t nonce[NONCE_LEN], const std::string& username);
void apply_user_hint(std::vector<uint8_t>& nonce, const std::string& username);
bool check_user_hint(const uint8_t nonce[NONCE_LEN], const std::string& username);

// Official big-endian 24-byte nonce increment (nonce[23]++ with carry toward nonce[0]).
void increment_nonce(uint8_t nonce[NONCE_LEN]) noexcept;
void increment_nonce(std::vector<uint8_t>& nonce) noexcept;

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

inline bool is_session_protocol(uint8_t p) noexcept {
    return p >= OpenSessionRequest && p <= CloseSessionResponse;
}

inline bool is_data_protocol(uint8_t p) noexcept {
    return p == DataClientToServer || p == DataServerToClient ||
           p == DataClientToServerLowEntropy || p == DataServerToClientLowEntropy;
}

inline bool is_ack_protocol(uint8_t p) noexcept {
    return p == AckClientToServer || p == AckServerToClient;
}

inline bool is_low_entropy_protocol(uint8_t p) noexcept {
    return p == DataClientToServerLowEntropy || p == DataServerToClientLowEntropy;
}

// Low-entropy bit-expansion codec used by protocol types 10 and 11.
// The 16-byte Poly1305 tag stays outside this transform.
std::optional<uint16_t> low_entropy_encoded_len(size_t extracted, uint8_t mode) noexcept;
bool low_entropy_valid_params(uint8_t mode, uint32_t half_mask, uint8_t rotation) noexcept;

// Zero-allocation streaming low-entropy encode/decode directly into caller buffers.
bool low_entropy_encode_to(const uint8_t* src, size_t length, uint8_t mode,
                           uint32_t half_mask, uint8_t rotation, uint8_t padding_bit,
                           uint8_t* out, size_t out_capacity) noexcept;
bool low_entropy_decode_to(const uint8_t* encoded, size_t encoded_length,
                           size_t extracted, uint8_t mode, uint32_t half_mask,
                           uint8_t rotation, uint8_t* out) noexcept;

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
                                                       size_t length) noexcept;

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
std::optional<DataMetadata> decode_data_metadata(const uint8_t* data,
                                                 size_t length) noexcept;

}  // namespace kerlico::mieru
