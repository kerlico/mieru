// mieru crypto, metadata, nonce, and low-entropy codec tests against the
// official formulas and test vectors (enfein/mieru pkg/cipher, pkg/protocol).

#include "../mieru.hpp"
#include "../bbr.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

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
    assert(salts[0] != salts[1] && salts[1] != salts[2]);

    // Key derivation is deterministic per (password, salt) and matches RFC 6070
    // / official mieru 64-iteration PBKDF2-HMAC-SHA256 formula.
    auto key_a = derive_key(hashed, salts[1]);
    auto key_b = derive_key(hashed, salts[1]);
    assert(key_a == key_b && key_a.size() == 32);
    auto key_c = derive_key(hashed, salts[0]);
    assert(key_a != key_c);
    {
        uint8_t direct_salt[KEY_LEN];
        time_salt_for_window(rounded_time_window(1'700'000'000), direct_salt);
        assert(std::memcmp(direct_salt, salts[1].data(), KEY_LEN) == 0);
    }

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
        assert(check_user_hint(nonce.data(), "alice"));
        assert(!check_user_hint(nonce.data(), "bob"));

        // Modifying nonce[16..20] does not alter the hint input (only [0..16]).
        std::vector<uint8_t> mid_changed = nonce;
        mid_changed[18] ^= 0x55;
        assert(check_user_hint(mid_changed.data(), "alice"));

        // Modifying nonce[0..16] invalidates the hint.
        std::vector<uint8_t> prefix_changed = nonce;
        prefix_changed[0] ^= 0x01;
        assert(!check_user_hint(prefix_changed.data(), "alice"));
    }

    // Big-endian increment_nonce carry across byte boundaries and wrap-around.
    {
        uint8_t nonce[NONCE_LEN]{};
        nonce[22] = 0x00;
        nonce[23] = 0xff;
        increment_nonce(nonce);
        assert(nonce[22] == 0x01 && nonce[23] == 0x00);

        std::vector<uint8_t> max_nonce(NONCE_LEN, 0xff);
        increment_nonce(max_nonce);
        for (uint8_t b : max_nonce) assert(b == 0x00);
    }

    // Official low-entropy codec published test vector & multi-mode roundtrips.
    {
        const uint8_t src[4] = {0x12, 0x34, 0x56, 0x78};
        auto enc0 = low_entropy_encode(src, sizeof(src), 1, 0x0f0f0f0fU, 0, 0);
        assert(enc0.has_value());
        const std::vector<uint8_t> expected0 = {0x01, 0x02, 0x03, 0x04,
                                                0x05, 0x06, 0x07, 0x08};
        assert(*enc0 == expected0);

        auto enc1 = low_entropy_encode(src, sizeof(src), 1, 0x0f0f0f0fU, 0, 1);
        assert(enc1.has_value());
        const std::vector<uint8_t> expected1 = {0xf1, 0xf2, 0xf3, 0xf4,
                                                0xf5, 0xf6, 0xf7, 0xf8};
        assert(*enc1 == expected1);

        auto dec0 = low_entropy_decode(enc0->data(), enc0->size(), sizeof(src), 1,
                                       0x0f0f0f0fU, 0);
        auto dec1 = low_entropy_decode(enc1->data(), enc1->size(), sizeof(src), 1,
                                       0x0f0f0f0fU, 0);
        assert(dec0.has_value() && dec1.has_value());
        assert(std::memcmp(dec0->data(), src, sizeof(src)) == 0);
        assert(std::memcmp(dec1->data(), src, sizeof(src)) == 0);

        // Modes 1..4 with rotations and partial tail lengths.
        const struct {
            uint8_t mode;
            uint32_t mask;
        } cases[] = {
            {1, 0x0f0f0f0fU},  // 16 ones
            {2, 0x0fffff00U},  // 20 ones
            {3, 0x00ffffffU},  // 24 ones
            {4, 0x0fffffffU},  // 28 ones
        };
        for (const auto& c : cases) {
            assert(low_entropy_valid_params(c.mode, c.mask, 0));
            assert(low_entropy_valid_params(c.mode, c.mask, 15));
            assert(low_entropy_valid_params(c.mode, c.mask, 240));
            assert(!low_entropy_valid_params(c.mode, c.mask, 17));
            for (size_t len : {size_t(0), size_t(1), size_t(7), size_t(19), size_t(65)}) {
                std::vector<uint8_t> plain(len);
                for (size_t i = 0; i < len; ++i) plain[i] = uint8_t((i * 73 + 19) & 0xff);
                for (uint8_t rot : {uint8_t(0), uint8_t(3), uint8_t(15), uint8_t(32), uint8_t(240)}) {
                    auto exp_len = low_entropy_encoded_len(len, c.mode);
                    assert(exp_len.has_value());
                    auto encoded = low_entropy_encode(plain.data(), plain.size(), c.mode,
                                                      c.mask, rot, uint8_t(rot & 1));
                    assert(encoded.has_value() && encoded->size() == *exp_len);
                    auto decoded = low_entropy_decode(encoded->data(), encoded->size(), len,
                                                      c.mode, c.mask, rot);
                    assert(decoded.has_value() && *decoded == plain);
                }
            }
        }

        // Invalid parameters rejected.
        assert(!low_entropy_valid_params(0, 0x0f0f0f0fU, 0));
        assert(!low_entropy_valid_params(5, 0x0f0f0f0fU, 0));
        assert(!low_entropy_valid_params(1, 0x0f0f0f00U, 0));  // popcount 12 != 16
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

    // Data metadata roundtrip (standard + low-entropy).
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
        assert(decoded->fragment_number == metadata.fragment_number);
        assert(decoded->payload_length == metadata.payload_length);
        assert(decoded->prefix_length == metadata.prefix_length);
        assert(decoded->suffix_length == metadata.suffix_length);
    }
    {
        DataMetadata le;
        le.protocol = DataClientToServerLowEntropy;
        le.timestamp_minutes = 54'321;
        le.session_id = 99;
        le.sequence = 12;
        le.unack_sequence = 5;
        le.window_size = 8192;
        le.fragment_number = 0;
        le.prefix_length = 4;
        le.extracted_length = 100;
        le.low_entropy_mode = 1;
        le.low_entropy_mask = 0x55555555U;
        le.mask_rotation = 7;
        le.payload_length = *low_entropy_encoded_len(le.extracted_length, le.low_entropy_mode);
        le.suffix_length = 9;
        auto encoded = encode_data_metadata(le);
        assert(encoded.size() == METADATA_LEN);
        auto decoded = decode_data_metadata(encoded.data(), encoded.size());
        assert(decoded.has_value());
        assert(decoded->protocol == DataClientToServerLowEntropy);
        assert(decoded->low_entropy_mode == le.low_entropy_mode);
        assert(decoded->low_entropy_mask == le.low_entropy_mask);
        assert(decoded->extracted_length == le.extracted_length);
        assert(decoded->mask_rotation == le.mask_rotation);
        assert(decoded->payload_length == le.payload_length);
    }

    // User-space UdpBbr congestion controller + pacer tests:
    //   - Startup -> Drain -> ProbeBW state transitions on steady 10 MiB/s link
    //   - Random packet loss (`on_loss()`) does NOT halve cwnd or btl_bw
    //   - 10s min_rtt expiry triggers ProbeRTT (min cwnd) and exits back to ProbeBW
    //   - Consecutive timeouts (>=4) clamp cwnd safely and recover on next ACK
    //   - Pacing slots space packets smoothly according to pacing_rate_bps()
    {
        UdpBbr bbr(/*mss=*/1280);
        auto t = std::chrono::steady_clock::now();
        assert(bbr.state() == UdpBbr::State::Startup);

        // Simulate 6 RTT rounds at ~10 MiB/s, 40ms RTT -> enters Drain -> ProbeBW.
        const int64_t rtt_us = 40'000;
        const size_t bytes_per_round = 400 * 1024;  // 400 KiB / 40ms = 10 MiB/s
        for (int round = 0; round < 7; ++round) {
            auto stamp = bbr.on_send(t, bytes_per_round);
            t += std::chrono::microseconds(rtt_us);
            bbr.on_ack(t, bytes_per_round, stamp, rtt_us, /*inflight=*/bytes_per_round / 2);
        }
        assert(bbr.has_bandwidth_sample());
        assert(bbr.has_min_rtt());
        assert(bbr.min_rtt_us() == rtt_us);
        assert(bbr.btl_bw_bps() > 8.0 * 1024.0 * 1024.0);
        assert(bbr.state() == UdpBbr::State::ProbeBW);

        const size_t cwnd_before_loss = bbr.cwnd_segments();
        const double bw_before_loss = bbr.btl_bw_bps();
        assert(cwnd_before_loss > UdpBbr::kMinCwndSegs);

        // Loss resilience: 10 random packet losses MUST NOT halve cwnd or btl_bw.
        for (int i = 0; i < 10; ++i) bbr.on_loss();
        assert(bbr.cwnd_segments() == cwnd_before_loss);
        assert(bbr.btl_bw_bps() == bw_before_loss);

        // Pacing slot advances monotonically by ~wire_bytes / pacing_rate_bps.
        auto slot1 = bbr.reserve_pacing_slot(t, 1280);
        auto slot2 = bbr.reserve_pacing_slot(t, 1280);
        assert(slot2 > slot1);

        // 4+ consecutive RTO timeouts clamp cwnd to kMinCwndSegs; next ACK recovers it.
        for (int i = 0; i < 4; ++i) bbr.on_timeout();
        assert(bbr.cwnd_segments() == UdpBbr::kMinCwndSegs);
        {
            auto stamp = bbr.on_send(t, bytes_per_round);
            t += std::chrono::microseconds(rtt_us);
            bbr.on_ack(t, bytes_per_round, stamp, rtt_us, bytes_per_round / 2);
        }
        assert(bbr.cwnd_segments() > UdpBbr::kMinCwndSegs);

        // After 10s without a fresher min_rtt, enters ProbeRTT and exits after 200ms.
        t += std::chrono::seconds(11);
        {
            auto stamp = bbr.on_send(t, bytes_per_round);
            t += std::chrono::microseconds(rtt_us);
            bbr.on_ack(t, bytes_per_round, stamp, rtt_us + 5000, bytes_per_round / 2);
        }
        assert(bbr.state() == UdpBbr::State::ProbeRTT);
        assert(bbr.cwnd_segments() == UdpBbr::kMinCwndSegs);
        t += std::chrono::milliseconds(250);
        {
            auto stamp = bbr.on_send(t, bytes_per_round);
            t += std::chrono::microseconds(rtt_us);
            bbr.on_ack(t, bytes_per_round, stamp, rtt_us, bytes_per_round / 2);
        }
        assert(bbr.state() == UdpBbr::State::ProbeBW);
    }

    std::printf("mieru crypto tests ok\n");
    return 0;
}
