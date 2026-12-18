// mieru crypto core tests against the official formulas
// (enfein/mieru pkg/cipher): password hashing, the 3-salt time window,
// key derivation, XChaCha20-Poly1305 roundtrip, the user-hint nonce
// layout, and metadata encode/decode.

#include "../mieru.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::mieru;

int main() {
    // hashedPassword = sha256(password || 0x00 || username)
    auto hashed = hash_password("secret-pass", "alice");
    assert(hashed.size() == 32);
    auto same = hash_password("secret-pass", "alice");
    assert(hashed == same);
    auto other_user = hash_password("secret-pass", "bob");
    assert(hashed != other_user);

    // Three salts around the rounded time, deterministic for a fixed clock.
    auto salts = time_salts(1'700'000'000);
    assert(salts.size() == 3);
    auto again = time_salts(1'700'000'000);
    assert(salts == again);
    // 1'700'000'000 rounds (half=60) to ...0'000? 1.7e9 % 120 = 40, +60 = 100
    // rounds up to the next multiple of 120. The three salts differ.
    assert(salts[0] != salts[1] && salts[1] != salts[2]);

    // Key derivation is deterministic per (password, salt).
    auto key_a = derive_key(hashed, salts[1]);
    auto key_b = derive_key(hashed, salts[1]);
    assert(key_a == key_b && key_a.size() == 32);
    auto key_c = derive_key(hashed, salts[0]);
    assert(key_a != key_c);

    // XChaCha20-Poly1305 roundtrip; tampering fails.
    {
        Aead aead(key_a);
        std::vector<uint8_t> nonce(NONCE_LEN, 7);
        std::vector<uint8_t> message = {'m', 'i', 'e', 'r', 'u'};
        std::vector<uint8_t> sealed, opened;
        assert(aead.seal(nonce.data(), message, sealed));
        assert(sealed.size() == message.size() + TAG_LEN);
        assert(aead.open(nonce.data(), sealed, opened));
        assert(opened == message);

        sealed[0] ^= 1;
        assert(!aead.open(nonce.data(), sealed, opened));
    }

    // User hint replaces the last 4 nonce bytes with
    // sha256(username || nonce[0..16])[0..4].
    {
        std::vector<uint8_t> nonce(NONCE_LEN, 0);
        for (size_t i = 0; i < nonce.size(); ++i) nonce[i] = uint8_t(i);
        std::vector<uint8_t> raw = nonce;
        apply_user_hint(nonce, "alice");
        assert(std::memcmp(nonce.data(), raw.data(), NONCE_LEN - 4) == 0);
        assert(std::memcmp(nonce.data() + 20, raw.data() + 20, 4) != 0);

        // The server reproduces the same hint from the same inputs.
        std::vector<uint8_t> check = raw;
        apply_user_hint(check, "alice");
        assert(check == nonce);
    }

    // Session metadata roundtrip.
    {
        SessionMetadata metadata;
        metadata.protocol = OpenSessionRequest;
        metadata.timestamp_minutes = 12'345'678;
        metadata.session_id = 0xdeadbeef;
        metadata.sequence = 42;
        metadata.status = 0;
        metadata.payload_length = 128;
        metadata.suffix_length = 7;
        auto encoded = encode_session_metadata(metadata);
        assert(encoded.size() == METADATA_LEN);
        auto decoded = decode_session_metadata(encoded.data(), encoded.size());
        assert(decoded.has_value());
        assert(decoded->protocol == metadata.protocol);
        assert(decoded->timestamp_minutes == metadata.timestamp_minutes);
        assert(decoded->session_id == metadata.session_id);
        assert(decoded->sequence == metadata.sequence);
        assert(decoded->payload_length == metadata.payload_length);
        assert(decoded->suffix_length == metadata.suffix_length);
    }

    // Data metadata roundtrip.
    {
        DataMetadata metadata;
        metadata.protocol = DataClientToServer;
        metadata.timestamp_minutes = 99'999;
        metadata.session_id = 7;
        metadata.sequence = 1000;
        metadata.unack_sequence = 999;
        metadata.window_size = 4096;
        metadata.fragment_number = 1;
        metadata.prefix_length = 3;
        metadata.payload_length = 900;
        metadata.suffix_length = 5;
        auto encoded = encode_data_metadata(metadata);
        assert(encoded.size() == METADATA_LEN);
        auto decoded = decode_data_metadata(encoded.data(), encoded.size());
        assert(decoded.has_value());
        assert(decoded->sequence == metadata.sequence);
        assert(decoded->unack_sequence == metadata.unack_sequence);
        assert(decoded->window_size == metadata.window_size);
        assert(decoded->payload_length == metadata.payload_length);
        assert(decoded->prefix_length == metadata.prefix_length);
    }

    std::printf("mieru crypto tests ok\n");
    return 0;
}
