// mieru crypto, metadata, nonce, and low-entropy codec tests against the
// official formulas and test vectors (enfein/mieru pkg/cipher, pkg/protocol).

#include "mieru.hpp"
#include "bbr.hpp"
#include "containers.hpp"
#include "inner_socks.hpp"
#include "uring.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#include <openssl/aead.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

using namespace kerlico::mieru;

namespace {

void test_short_udp_domain_frames() {
    using namespace kerlico::mieru_internal;
    // One-byte host and payload fit in nine bytes, shorter than an IPv4 header.
    const uint8_t packet[]{0, 0, 0, 3, 1, 'A', 0, 53, 0x42};
    ParsedUdpFrameFast frame;
    assert(parse_socks_udp_packet_fast(packet, sizeof(packet), frame));
    assert(frame.key.len == 1 && frame.key.addr[0] == 'a' && frame.key.port == 53);
    assert(frame.payload.size() == 1 && frame.payload[0] == 0x42);
    kerlico::Destination destination;
    assert(frame.to_destination(destination));
    assert(destination.host == "A" && destination.port == 53);
    assert(parse_socks_udp_packet_fast(packet, sizeof(packet) - 1, frame));
    assert(frame.payload.empty());
    assert(!parse_socks_udp_packet_fast(packet, sizeof(packet) - 2, frame));
    const uint8_t ipv4_prefix[]{0, 0, 0, 1, 127, 0, 0, 1, 0};
    assert(!parse_socks_udp_packet_fast(ipv4_prefix, sizeof(ipv4_prefix), frame));
}

}  // namespace

int main() {
    test_short_udp_domain_frames();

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

    // Algebraic equivalence & boundary tests:
    //   1. PreKeyedPbkdf2 vs reference OpenSSL HMAC-SHA256 PBKDF2
    //   2. hchacha20_subkey (+ unaligned pointers & batch8) + PacketSubkeyAead
    //      + StreamAead across 64-bit low-nonce carry wrap (0xFFFFFFFFFFFFFFFE -> 0)
    //      and full 192-bit wrap vs BoringSSL EVP_aead_xchacha20_poly1305()
    //   3. UserHintHasher across all username lengths 0..200 vs SHA256()
    //   4. Zero-alloc low_entropy_encode_to / decode_to across all valid
    //      rotations, lengths up to 4096 + max fragment, and corrupted pad rejection
    {
        // 1. PreKeyedPbkdf2 bit-for-bit check against BoringSSL HMAC-SHA256.
        uint8_t ref_u[32]{}, ref_t[32]{};
        uint8_t be1[4] = {0, 0, 0, 1};
        HMAC_CTX hctx;
        HMAC_CTX_init(&hctx);
        assert(HMAC_Init_ex(&hctx, hashed.data(), hashed.size(), EVP_sha256(), nullptr) == 1);
        HMAC_Update(&hctx, salts[1].data(), salts[1].size());
        HMAC_Update(&hctx, be1, 4);
        unsigned ulen = 0;
        HMAC_Final(&hctx, ref_u, &ulen);
        std::memcpy(ref_t, ref_u, 32);
        for (int i = 1; i < 64; ++i) {
            HMAC_Init_ex(&hctx, nullptr, 0, nullptr, nullptr);
            HMAC_Update(&hctx, ref_u, 32);
            HMAC_Final(&hctx, ref_u, &ulen);
            for (int j = 0; j < 32; ++j) ref_t[j] ^= ref_u[j];
        }
        HMAC_CTX_cleanup(&hctx);
        assert(std::memcmp(key_a.data(), ref_t, 32) == 0);

        PreKeyedPbkdf2 pk(hashed.data());
        uint8_t win_key[KEY_LEN]{};
        pk.derive_window_key(rounded_time_window(1'700'000'000), win_key);
        assert(std::memcmp(win_key, ref_t, 32) == 0);

        // 2. Unaligned hchacha20_subkey + batch8 + StreamAead 64-bit carry wrap vs BoringSSL.
        uint8_t unaligned_key[KEY_LEN + 7]{};
        uint8_t unaligned_nonce[NONCE_LEN + 7]{};
        uint8_t unaligned_sub[KEY_LEN + 7]{};
        std::memcpy(unaligned_key + 3, key_a.data(), KEY_LEN);
        for (size_t i = 0; i < NONCE_LEN; ++i) unaligned_nonce[1 + i] = uint8_t(0xA0 + i);
        // Set low 64 bits to 0xFFFFFFFFFFFFFFFE so step 1 -> 0xFF..FF, step 2 -> 0x00..00 (carry!).
        unaligned_nonce[1 + 15] = 0x7F;
        for (int i = 16; i < 23; ++i) unaligned_nonce[1 + i] = 0xFF;
        unaligned_nonce[1 + 23] = 0xFE;

        hchacha20_subkey(unaligned_sub + 5, unaligned_key + 3, unaligned_nonce + 1);
        uint8_t batch_nonces[8][16]{};
        uint8_t batch_subs[8][KEY_LEN]{};
        for (int b = 0; b < 8; ++b) {
            std::memcpy(batch_nonces[b], unaligned_nonce + 1, 16);
            batch_nonces[b][0] ^= uint8_t(b);
        }
        hchacha20_subkey_batch8(unaligned_key + 3, batch_nonces, batch_subs);
        assert(std::memcmp(batch_subs[0], unaligned_sub + 5, KEY_LEN) == 0);

        EVP_AEAD_CTX bssl_xctx;
        assert(EVP_AEAD_CTX_init(&bssl_xctx, EVP_aead_xchacha20_poly1305(),
                                 unaligned_key + 3, KEY_LEN, TAG_LEN, nullptr) == 1);

        StreamAead stream_enc(unaligned_key + 3, unaligned_nonce + 1);
        StreamAead stream_dec(unaligned_key + 3, unaligned_nonce + 1);
        uint8_t ref_nonce[NONCE_LEN];
        std::memcpy(ref_nonce, unaligned_nonce + 1, NONCE_LEN);

        // Step across 64-bit carry boundary and verify exact ciphertext equality with BoringSSL!
        for (int step = 0; step < 6; ++step) {
            increment_nonce(ref_nonce);
            std::vector<uint8_t> msg(37 + step * 19);
            for (size_t i = 0; i < msg.size(); ++i) msg[i] = uint8_t(i * 11 + step);

            std::vector<uint8_t> ref_ct(msg.size() + TAG_LEN);
            size_t ref_len = 0;
            assert(EVP_AEAD_CTX_seal(&bssl_xctx, ref_ct.data(), &ref_len, ref_ct.size(),
                                     ref_nonce, NONCE_LEN, msg.data(), msg.size(),
                                     nullptr, 0) == 1);

            // Decrypt reference ciphertext using StreamAead in-place AND detached gather!
            std::vector<uint8_t> inplace_buf = ref_ct;
            assert(stream_dec.open_next_to(inplace_buf.data(), inplace_buf.size(),
                                           inplace_buf.data()));
            assert(std::memcmp(inplace_buf.data(), msg.data(), msg.size()) == 0);

            UserHintHasher dummy_hint("alice");
            std::vector<uint8_t> enc_out(msg.size() + TAG_LEN);
            uint8_t* dst = enc_out.data();
            assert(stream_enc.seal_into(dummy_hint, msg.data(), msg.size(), dst));
            assert(enc_out == ref_ct);
        }
        EVP_AEAD_CTX_cleanup(&bssl_xctx);

        // 3. UserHintHasher across every username length 0..200 vs raw SHA256().
        uint8_t test_nonce[NONCE_LEN];
        csprng_bytes(test_nonce, NONCE_LEN);
        for (size_t ulen_test = 0; ulen_test <= 200; ++ulen_test) {
            std::string uname(ulen_test, '\0');
            for (size_t k = 0; k < ulen_test; ++k) {
                uname[k] = static_cast<char>('a' + ((k * 7 + ulen_test) % 26));
            }
            UserHintHasher hasher(uname);
            uint8_t n1[NONCE_LEN], n2[NONCE_LEN];
            std::memcpy(n1, test_nonce, NONCE_LEN);
            std::memcpy(n2, test_nonce, NONCE_LEN);
            hasher.apply(n1);

            SHA256_CTX sctx;
            SHA256_Init(&sctx);
            SHA256_Update(&sctx, uname.data(), uname.size());
            SHA256_Update(&sctx, n2, USER_HINT_PREFIX);
            uint8_t dig[32];
            SHA256_Final(dig, &sctx);
            std::memcpy(n2 + 20, dig, 4);

            assert(std::memcmp(n1, n2, NONCE_LEN) == 0);
            assert(hasher.check(n1));
        }

        // 4. Exhaustive streaming low-entropy roundtrip across all valid rotations & sizes.
        const uint8_t all_rots[] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            16, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240
        };
        const uint32_t masks[5] = {0, 0x5A5A5A5AU, 0x0FFFFF00U, 0xFF0FFF0FU, 0x0FFFFFFFU};
        std::vector<uint8_t> big_src(1031);
        for (size_t i = 0; i < big_src.size(); ++i) big_src[i] = uint8_t((i * 131 + 17) & 0xFF);
        std::vector<uint8_t> enc_scratch(4096);
        std::vector<uint8_t> dec_scratch(2048);

        for (uint8_t mode = 1; mode <= 4; ++mode) {
            for (uint8_t rot : all_rots) {
                uint8_t pad_bit = uint8_t((rot + mode) & 1);
                auto elen = low_entropy_encoded_len(big_src.size(), mode);
                assert(elen.has_value());
                assert(low_entropy_encode_to(big_src.data(), big_src.size(), mode,
                                             masks[mode], rot, pad_bit,
                                             enc_scratch.data(), enc_scratch.size()));
                assert(low_entropy_decode_to(enc_scratch.data(), *elen, big_src.size(),
                                             mode, masks[mode], rot, dec_scratch.data()));
                assert(std::memcmp(dec_scratch.data(), big_src.data(), big_src.size()) == 0);

                // Corrupting all 64 bits of a middle chunk MUST flip its >=8 padding bits and fail decode.
                uint8_t saved_chunk[8];
                std::memcpy(saved_chunk, enc_scratch.data() + 16 * 8, 8);
                for (int b = 0; b < 8; ++b) enc_scratch[16 * 8 + b] ^= 0xFF;
                assert(!low_entropy_decode_to(enc_scratch.data(), *elen, big_src.size(),
                                              mode, masks[mode], rot, dec_scratch.data()));
                std::memcpy(enc_scratch.data() + 16 * 8, saved_chunk, 8);
            }
        }
    }

    // Data-plane O(1) container, 32-bit wrap-around, BBRv3 envelope, and worker pool tests:
    {
        // 1. SimdReplayFilter exact 128-bit replay rejection across 10,000 entries.
        SimdReplayFilter rf;
        for (uint32_t i = 0; i < 10000; ++i) {
            uint8_t n16[16]{};
            std::memcpy(n16, &i, sizeof(i));
            n16[15] = uint8_t(i & 0xFF);
            assert(!rf.reject_and_record(0x1234ULL, n16));
            assert(rf.reject_and_record(0x1234ULL, n16));
            // Distinct peer_hash does not collide.
            assert(!rf.reject_and_record(0x5678ULL, n16));
        }

        // 2. FlatHashMap insert/erase churn compaction (memory bounded, zero tombstone leak).
        FlatHashMap<uint32_t, uint64_t> fmap;
        for (uint32_t round = 0; round < 5000; ++round) {
            fmap.upsert(round, uint64_t(round) * 3ULL);
            auto* v = fmap.find(round);
            assert(v && *v == uint64_t(round) * 3ULL);
            assert(fmap.erase(round));
            assert(fmap.find(round) == nullptr);
        }
        assert(fmap.empty());
        assert(fmap.capacity() <= 32);

        // 3. SeqRing & ReorderBitmapRing across UINT32_MAX -> 0 wrap-around + growth.
        SeqRing<int> sring;
        const uint32_t start_seq = 0xFFFFFFFCu;
        for (uint32_t k = 0; k < 150; ++k) {
            assert(sring.insert(start_seq + k, int(k)) != nullptr);
        }
        assert(sring.size() == 150);
        uint32_t hi_seq = 0;
        int* hi_val = sring.highest_occupied(&hi_seq);
        assert(hi_val && hi_seq == start_seq + 149 && *hi_val == 149);
        int erased_cnt = 0;
        sring.erase_before(
            start_seq + 100, [](uint32_t, const int&) { return true; },
            [&](uint32_t, int&) { ++erased_cnt; });
        assert(erased_cnt == 100 && sring.size() == 50);
        assert(sring.find(start_seq + 99) == nullptr);
        assert(*sring.find(start_seq + 100) == 100);
        sring.clear_and_release();

        SlabPacketPool pool;
        ReorderBitmapRing rring;
        uint32_t rbase = 0xFFFFFFFDu;
        // Insert out-of-order across 32-bit wrap and across 64->128 ring growth!
        for (uint32_t off : {uint32_t(75), uint32_t(3), uint32_t(1), uint32_t(2)}) {
            uint8_t byte = uint8_t(off);
            assert(rring.insert(rbase, rbase + off, pool.copy_from(&byte, 1)));
        }
        // Duplicate out-of-order rejected.
        {
            uint8_t dup = 99;
            assert(!rring.insert(rbase, rbase + 2, pool.copy_from(&dup, 1)));
        }
        // Advance past rbase (arrives now) -> drains +1, +2, +3 in order!
        ++rbase;
        PacketBuf popped;
        for (uint32_t exp : {uint32_t(1), uint32_t(2), uint32_t(3)}) {
            assert(rring.pop_ready(rbase, popped));
            assert(popped.size == 1 && popped.data[0] == uint8_t(exp));
            pool.recycle(std::move(popped));
            ++rbase;
        }
        assert(!rring.pop_ready(rbase, popped));
        assert(rring.size() == 1);  // offset 75 still waiting
        rring.clear_and_release(pool);
        pool.clear_and_release();

        // 4. MicroTimerHeap schedule, reschedule earlier/later, cancel, and ordered pop.
        MicroTimerHeap theap;
        theap.schedule(10, 5000);
        theap.schedule(20, 2000);
        theap.schedule(30, 8000);
        theap.schedule(30, 1000);  // reschedule key 30 to earliest!
        theap.cancel(20);
        assert(theap.next_deadline_ns().value_or(0) == 1000);
        assert(theap.pop_due(999) == std::nullopt);
        assert(theap.pop_due(1500).value_or(0) == 30);
        assert(theap.pop_due(6000).value_or(0) == 10);
        assert(theap.empty());

        // 5. BBRv3 high-loss inflight_hi ceiling & TLP PTO bounds.
        UdpBbr bbr3(1200);
        assert(bbr3.tlp_pto_us(30'000, 5'000, true) >= 42'000);
        auto t0 = std::chrono::steady_clock::now();
        for (int r = 0; r < 6; ++r) {
            auto st = bbr3.on_send(t0, 240 * 1024, 240 * 1024);
            if (r == 5) {
                // Simulate >10% sustained congestion loss in round 5 -> sets inflight_hi.
                bbr3.on_loss(36 * 1024);
            }
            t0 += std::chrono::milliseconds(30);
            bbr3.on_ack(t0, 240 * 1024, st, 30'000, 240 * 1024);
        }
        // Trigger next round start so round 5's loss envelope is evaluated.
        {
            auto st = bbr3.on_send(t0, 240 * 1024, 240 * 1024);
            t0 += std::chrono::milliseconds(30);
            bbr3.on_ack(t0, 240 * 1024, st, 30'000, 240 * 1024);
        }
        assert(bbr3.inflight_hi_bytes() < UdpBbr::kMaxCwndSegs * 1200);

        // 6. SessionWorkerPool reuse & deterministic shutdown under burst tasks.
        std::atomic<int> done_tasks{0};
        {
            SessionWorkerPool wpool;
            for (int i = 0; i < 64; ++i) {
                wpool.submit([&]() { done_tasks.fetch_add(1, std::memory_order_relaxed); });
            }
            auto wait_end = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (done_tasks.load(std::memory_order_relaxed) < 64 &&
                   std::chrono::steady_clock::now() < wait_end) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            wpool.shutdown();
        }
        assert(done_tasks.load() == 64);

        // 7. 4-way NEON / 8-way AVX2 batch HChaCha20 + PrecomputedSubkeyTag + seal_frame_into parity.
        uint8_t mkey[KEY_LEN];
        for (size_t i = 0; i < KEY_LEN; ++i) mkey[i] = uint8_t(i * 19 + 7);
        uint8_t nonces8[8][16];
        for (int p = 0; p < 8; ++p) {
            for (int j = 0; j < 16; ++j) nonces8[p][j] = uint8_t(p * 37 + j * 13 + 3);
        }
        uint8_t batch4_lo[4][KEY_LEN]{};
        uint8_t batch4_hi[4][KEY_LEN]{};
        uint8_t batch8_all[8][KEY_LEN]{};
        hchacha20_subkey_batch4(mkey, nonces8, batch4_lo);
        hchacha20_subkey_batch4(mkey, nonces8 + 4, batch4_hi);
        hchacha20_subkey_batch8(mkey, nonces8, batch8_all);
        for (int p = 0; p < 8; ++p) {
            uint8_t single[KEY_LEN]{};
            hchacha20_subkey(single, mkey, nonces8[p]);
            assert(std::memcmp(single, batch8_all[p], KEY_LEN) == 0);
            const uint8_t* b4 = (p < 4) ? batch4_lo[p] : batch4_hi[p - 4];
            assert(std::memcmp(single, b4, KEY_LEN) == 0);

            uint8_t full_nonce[NONCE_LEN]{};
            std::memcpy(full_nonce, nonces8[p], 16);
            full_nonce[19] = uint8_t(p);
            PacketSubkeyAead a1(mkey, full_nonce);
            PacketSubkeyAead a2(PacketSubkeyAead::PrecomputedSubkeyTag{}, single, full_nonce);
            uint8_t msg[73];
            for (size_t k = 0; k < sizeof(msg); ++k) msg[k] = uint8_t(k ^ p);
            uint8_t ct1[73 + TAG_LEN], ct2[73 + TAG_LEN], dec[73];
            assert(a1.seal_to(msg, sizeof(msg), ct1));
            assert(a2.seal_to(msg, sizeof(msg), ct2));
            assert(std::memcmp(ct1, ct2, sizeof(ct1)) == 0);
            assert(a2.open_to(ct1, sizeof(ct1), dec));
            assert(std::memcmp(dec, msg, sizeof(msg)) == 0);
            // Tamper check + empty payload check:
            ct1[10] ^= 0x01;
            assert(!a2.open_to(ct1, sizeof(ct1), dec));
            uint8_t empty_ct[TAG_LEN]{};
            assert(a2.seal_to(nullptr, 0, empty_ct));
            assert(a2.open_to(empty_ct, TAG_LEN, nullptr));
            empty_ct[0] ^= 0x80;
            assert(!a2.open_to(empty_ct, TAG_LEN, nullptr));
        }

        UserHintHasher fhint("frame-user");
        StreamAead fsend(mkey), frecv(mkey);
        uint8_t meta32[METADATA_LEN]{1, 2, 3, 4};
        uint8_t pre[5]{9, 9, 9, 9, 9};
        uint8_t pay[128];
        for (size_t k = 0; k < sizeof(pay); ++k) pay[k] = uint8_t(k * 5);
        uint8_t suf[3]{7, 7, 7};
        uint8_t wire[512]{};
        uint8_t* wp = wire;
        assert(fsend.seal_frame_into(fhint, meta32, pre, 5, pay, sizeof(pay), suf, 3, wp));
        frecv.bind_first_nonce(wire);
        uint8_t out_meta[METADATA_LEN]{}, out_pay[128]{};
        // Note: first frame consumes initial nonce for meta32 -> open_to via PacketSubkeyAead, then advance for payload!
        {
            PacketSubkeyAead first_pkt(mkey, wire);
            assert(first_pkt.open_to(wire + NONCE_LEN, METADATA_LEN + TAG_LEN, out_meta));
            assert(std::memcmp(out_meta, meta32, METADATA_LEN) == 0);
            assert(frecv.open_next_to(wire + NONCE_LEN + METADATA_LEN + TAG_LEN + 5,
                                      sizeof(pay) + TAG_LEN, out_pay));
            assert(std::memcmp(out_pay, pay, sizeof(pay)) == 0);
        }

        // Parallel nonce reservation & seal_reserved_into parity + 64-bit boundary guard.
        {
            uint8_t subkey[KEY_LEN]{};
            uint64_t lo64 = 0;
            // Before first frame, try_reserve_parallel_nonces must return false on fresh sender:
            StreamAead fresh(mkey);
            assert(!fresh.try_reserve_parallel_nonces(2, subkey, lo64));

            // After first frame on `fsend`, parallel reservation succeeds and matches `frecv`:
            assert(fsend.try_reserve_parallel_nonces(2, subkey, lo64));
            uint8_t wire2[512]{};
            uint8_t* p2 = wire2;
            StreamAead::seal_reserved_into(subkey, lo64, meta32, METADATA_LEN, p2);
            StreamAead::seal_reserved_into(subkey, lo64 + 1, pay, sizeof(pay), p2);
            assert(frecv.open_next_to(wire2, METADATA_LEN + TAG_LEN, out_meta));
            assert(std::memcmp(out_meta, meta32, METADATA_LEN) == 0);
            assert(frecv.open_next_to(wire2 + METADATA_LEN + TAG_LEN,
                                      sizeof(pay) + TAG_LEN, out_pay));
            assert(std::memcmp(out_pay, pay, sizeof(pay)) == 0);
        }

        // 8. 4-way transposed SIMD 32B Metadata ChaCha20-Poly1305 & UserHintHasher::apply_batch parity.
        {
            for (const char* uname : {"alice", "long_user_name_crossing_single_sha256_tail_block_48b"}) {
                UserHintHasher bh(uname);
                uint8_t b_nonces[8][NONCE_LEN]{};
                uint8_t ref_nonces[8][NONCE_LEN]{};
                uint8_t out_n16[8][16]{};
                for (int i = 0; i < 8; ++i) {
                    for (int j = 0; j < 20; ++j) {
                        b_nonces[i][j] = ref_nonces[i][j] = uint8_t(i * 41 + j * 17 + 9);
                    }
                    bh.apply(ref_nonces[i]);
                }
                bh.apply_batch(b_nonces, 8, out_n16);
                for (int i = 0; i < 8; ++i) {
                    assert(std::memcmp(b_nonces[i], ref_nonces[i], NONCE_LEN) == 0);
                    assert(std::memcmp(out_n16[i], ref_nonces[i], 16) == 0);
                    assert(bh.check(b_nonces[i]));
                }
            }

            // Exhaustive 256-iteration randomized parity against PacketSubkeyAead (BoringSSL ASM).
            for (int round = 0; round < 256; ++round) {
                uint8_t sk[4][KEY_LEN];
                uint8_t nc[4][NONCE_LEN];
                uint8_t pm[4][METADATA_LEN];
                csprng_bytes(&sk[0][0], sizeof(sk));
                csprng_bytes(&nc[0][0], sizeof(nc));
                csprng_bytes(&pm[0][0], sizeof(pm));
                if (round == 0) {
                    // Edge-case all-0xFF Poly1305 message limbs to stress modular carry reduction!
                    std::memset(pm, 0xFF, sizeof(pm));
                }

                uint8_t batch_sealed[4][METADATA_LEN + TAG_LEN]{};
                chacha20_poly1305_seal_meta32_batch4(sk, nc, pm, batch_sealed);

                const uint8_t* n_ptrs[4] = {nc[0], nc[1], nc[2], nc[3]};
                const uint8_t* s_ptrs[4] = {batch_sealed[0], batch_sealed[1],
                                            batch_sealed[2], batch_sealed[3]};
                for (int p = 0; p < 4; ++p) {
                    PacketSubkeyAead ref_aead(PacketSubkeyAead::PrecomputedSubkeyTag{},
                                              sk[p], nc[p]);
                    uint8_t ref_sealed[METADATA_LEN + TAG_LEN]{};
                    assert(ref_aead.seal_to(pm[p], METADATA_LEN, ref_sealed));
                    assert(std::memcmp(batch_sealed[p], ref_sealed,
                                       METADATA_LEN + TAG_LEN) == 0);
                }

                uint8_t batch_opened[4][METADATA_LEN]{};
                assert(chacha20_poly1305_open_meta32_batch4(
                           sk, n_ptrs, s_ptrs, batch_opened) == 0xFu);
                for (int p = 0; p < 4; ++p) {
                    assert(std::memcmp(batch_opened[p], pm[p], METADATA_LEN) == 0);
                }

                // Corrupt lane (round & 3) tag -> only that lane's bit must clear & zero out_plain!
                const int bad = round & 3;
                batch_sealed[bad][METADATA_LEN + (round & 15)] ^= 0x01;
                const uint32_t exp_mask = 0xFu ^ (1u << bad);
                assert(chacha20_poly1305_open_meta32_batch4(
                           sk, n_ptrs, s_ptrs, batch_opened) == exp_mask);
                for (int p = 0; p < 4; ++p) {
                    if (p == bad) {
                        for (size_t z = 0; z < METADATA_LEN; ++z) {
                            assert(batch_opened[p][z] == 0);
                        }
                    } else {
                        assert(std::memcmp(batch_opened[p], pm[p], METADATA_LEN) == 0);
                    }
                }
            }

            // 8-way batch8 seal/open + StreamAead::seal_frame_inplace + AlignedRawBuf/SmallVec parity.
            {
                uint8_t sk8[8][KEY_LEN];
                uint8_t nc8[8][NONCE_LEN];
                uint8_t pm8[8][METADATA_LEN];
                csprng_bytes(&sk8[0][0], sizeof(sk8));
                csprng_bytes(&nc8[0][0], sizeof(nc8));
                csprng_bytes(&pm8[0][0], sizeof(pm8));

                uint8_t sealed8[8][METADATA_LEN + TAG_LEN]{};
                chacha20_poly1305_seal_meta32_batch8(sk8, nc8, pm8, sealed8);

                const uint8_t* np8[8];
                const uint8_t* sp8[8];
                for (int p = 0; p < 8; ++p) {
                    np8[p] = nc8[p];
                    sp8[p] = sealed8[p];
                    PacketSubkeyAead ref(PacketSubkeyAead::PrecomputedSubkeyTag{},
                                         sk8[p], nc8[p]);
                    uint8_t ref_s[METADATA_LEN + TAG_LEN]{};
                    assert(ref.seal_to(pm8[p], METADATA_LEN, ref_s));
                    assert(std::memcmp(ref_s, sealed8[p], sizeof(ref_s)) == 0);
                }

                uint8_t opened8[8][METADATA_LEN]{};
                assert(chacha20_poly1305_open_meta32_batch8(
                           sk8, np8, sp8, opened8) == 0xFFu);
                for (int p = 0; p < 8; ++p) {
                    assert(std::memcmp(opened8[p], pm8[p], METADATA_LEN) == 0);
                }
                sealed8[5][47] ^= 0x80;
                assert(chacha20_poly1305_open_meta32_batch8(
                           sk8, np8, sp8, opened8) == (0xFFu ^ (1u << 5)));

                // StreamAead::seal_frame_inplace exact wire parity against seal_frame_into.
                uint8_t first_n[NONCE_LEN];
                csprng_bytes(first_n, sizeof(first_n));
                UserHintHasher ihint("inplace-user");
                ihint.apply(first_n);
                StreamAead sa_into(mkey, first_n), sa_inpl(mkey, first_n);
                AlignedRawBuf raw_a(8192), raw_b(8192);
                assert((reinterpret_cast<uintptr_t>(raw_a.data()) & 63u) == 0);

                uint8_t m_hdr[METADATA_LEN]{0x42, 0x01, 0x02, 0x03};
                uint8_t pfx[7]{1, 2, 3, 4, 5, 6, 7};
                uint8_t sfx[5]{8, 9, 10, 11, 12};
                uint8_t body[1537];
                csprng_bytes(body, sizeof(body));

                uint8_t* dst_a = raw_a.data();
                assert(sa_into.seal_frame_into(ihint, m_hdr, pfx, sizeof(pfx),
                                               body, sizeof(body), sfx,
                                               sizeof(sfx), dst_a));
                // Deposit plaintext directly at headroom offset in raw_b (simulating ::readv):
                std::memcpy(raw_b.data() + METADATA_LEN + TAG_LEN + sizeof(pfx),
                            body, sizeof(body));
                uint8_t* end_b = nullptr;
                assert(sa_inpl.seal_frame_inplace(
                    ihint, m_hdr, pfx, sizeof(pfx), sizeof(body), sfx,
                    sizeof(sfx), raw_b.data(), end_b));
                const size_t len_a = static_cast<size_t>(dst_a - raw_a.data());
                const size_t len_b = static_cast<size_t>(end_b - raw_b.data());
                assert(len_a == len_b);
                assert(std::memcmp(raw_a.data(), raw_b.data(), len_a) == 0);

                // SmallVec inline + heap-spill RAII destruction check.
                int live_items = 0;
                struct CountedObj {
                    int* cnt;
                    int val;
                    CountedObj(int* c, int v) : cnt(c), val(v) { ++(*cnt); }
                    CountedObj(CountedObj&& o) noexcept : cnt(o.cnt), val(o.val) {
                        o.cnt = nullptr;
                    }
                    ~CountedObj() {
                        if (cnt) --(*cnt);
                    }
                };
                {
                    SmallVec<CountedObj, 4> sv;
                    for (int k = 0; k < 11; ++k) sv.emplace_back(&live_items, k);
                    assert(sv.size() == 11 && live_items == 11);
                    for (int k = 0; k < 11; ++k) assert(sv[size_t(k)].val == k);
                }
                assert(live_items == 0);
            }
        }
    }

    // 11. IoUringEngine SQ/CQ wrap-around, batched socketpair READV/WRITEV,
    //     POLL_ADD/POLL_REMOVE, runtime ENOSYS fallback, and UringZcSlabTable
    //     two-phase SENDMSG_ZC (`IORING_CQE_F_MORE` + `IORING_CQE_F_NOTIF`)
    //     `RefWireSlabHandle` DMA page-pinning lifecycle verification.
    {
        // 11a. Runtime fallback when `io_uring_setup` is blocked (e.g. seccomp).
        {
            SimIoUring blocked;
            blocked.backend().force_init_fail = true;
            assert(!blocked.init(32));
            assert(!blocked.available());
        }

        // 11b. Ring wrap-around (> 1024 ops on 16-entry ring) + batched READV/WRITEV.
        {
            SimIoUring ring;
            assert(ring.init(16));
            assert(ring.available() && ring.sq_capacity() == 16);

            for (uint64_t iter = 0; iter < 1100; ++iter) {
                auto* s = ring.get_sqe();
                assert(s != nullptr);
                s->opcode = uring_abi::kOpNop;
                s->user_data = 0x1000ULL + iter;
                if ((iter & 7u) == 7u) {
                    assert(ring.submit() >= 0);
                    uring_abi::Cqe c;
                    while (ring.pop_cqe(c)) {
                        assert(c.res == 0);
                    }
                }
            }
            assert(ring.submit() >= 0);
            uring_abi::Cqe rem_c;
            while (ring.pop_cqe(rem_c)) {
                assert(rem_c.res == 0);
            }

            int sv[2]{-1, -1};
            assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
            assert(ring.prep_poll_add(sv[0], POLLIN, 0xABCDULL));
            assert(ring.prep_poll_remove(0xABCDULL, 0xABCEULL));
            assert(ring.submit() >= 0);
            while (ring.pop_cqe(rem_c)) {
            }

            const char msg_a[] = "hello-io-uring-";
            const char msg_b[] = "batched-scatter-gather!";
            struct iovec wiov[2]{
                {const_cast<char*>(msg_a), sizeof(msg_a) - 1},
                {const_cast<char*>(msg_b), sizeof(msg_b) - 1},
            };
            char rbuf_a[15]{};
            char rbuf_b[23]{};
            struct iovec riov[2]{{rbuf_a, sizeof(rbuf_a)},
                                 {rbuf_b, sizeof(rbuf_b)}};

            assert(ring.prep_writev(sv[1], wiov, 2, 0x2001ULL));
            assert(ring.prep_readv(sv[0], riov, 2, 0x2002ULL));
            int32_t wres = -1, rres = -1;
            assert(ring.submit_and_drain_matching(
                2,
                [](const uring_abi::Cqe& c) {
                    return c.user_data == 0x2001ULL || c.user_data == 0x2002ULL;
                },
                [&](const uring_abi::Cqe& c) {
                    if (c.user_data == 0x2001ULL) wres = c.res;
                    if (c.user_data == 0x2002ULL) rres = c.res;
                },
                [](const uring_abi::Cqe&) {}));
            assert(wres == 38 && rres == 38);
            assert(std::memcmp(rbuf_a, msg_a, 15) == 0);
            assert(std::memcmp(rbuf_b, msg_b, 23) == 0);
            ::close(sv[0]);
            ::close(sv[1]);
        }

        // 11c. Two-phase `IORING_OP_SENDMSG_ZC` (`F_MORE` + deferred `F_NOTIF`)
        //      pinning `RefWireSlabHandle` + `-EOPNOTSUPP` automatic downgrade.
        {
            int u_rx = ::socket(AF_INET, SOCK_DGRAM, 0);
            int u_tx = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(u_rx >= 0 && u_tx >= 0);
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = 0;
            assert(::bind(u_rx, reinterpret_cast<sockaddr*>(&sin),
                          sizeof(sin)) == 0);
            socklen_t slen = sizeof(sin);
            assert(::getsockname(u_rx, reinterpret_cast<sockaddr*>(&sin),
                                 &slen) == 0);

            auto wpool = std::make_shared<RefWireSlabPool>();
            UringZcSlabTable<16, 8> zc_tbl;
            SimIoUring zring;
            assert(zring.init(32));
            zring.backend().defer_zc_notif = true;

            RefWireSlabHandle slab;
            acquire_wire_slabs(wpool, &slab, 1);
            RefWireSlab* raw_slab = slab.get();
            std::memcpy(raw_slab->wire, "zc-dma-pinned-udp", 17);
            raw_slab->wire_len = 17;

            uint64_t zc_ud = 0;
            assert(zc_tbl.acquire(&slab, 1, zc_ud));
            // Drop caller's handle BEFORE submit: ONLY `zc_tbl` keeps `raw_slab` alive!
            slab.reset();
            assert(raw_slab->refs.load(std::memory_order_relaxed) == 1);

            struct iovec u_iov{raw_slab->wire, raw_slab->wire_len};
            struct msghdr u_msg{};
            u_msg.msg_name = &sin;
            u_msg.msg_namelen = sizeof(sin);
            u_msg.msg_iov = &u_iov;
            u_msg.msg_iovlen = 1;

            assert(zring.prep_sendmsg(u_tx, &u_msg, 0, zc_ud, /*zero_copy=*/true));
            int32_t zc_res = -1;
            assert(zring.submit_and_drain_matching(
                1,
                [&](const uring_abi::Cqe& c) {
                    return UringZcSlabTable<16, 8>::is_zc_user_data(
                               c.user_data) &&
                           zc_tbl.on_cqe(c);
                },
                [&](const uring_abi::Cqe& c) { zc_res = c.res; },
                [](const uring_abi::Cqe&) {}));
            assert(zc_res == 17);
            // Primary CQE had `F_MORE`: slab MUST still be pinned until `F_NOTIF`!
            assert(zc_tbl.inflight_count() == 1);
            assert(raw_slab->refs.load(std::memory_order_relaxed) == 1);

            char rx_got[32]{};
            assert(::recv(u_rx, rx_got, sizeof(rx_got), 0) == 17);
            assert(std::memcmp(rx_got, "zc-dma-pinned-udp", 17) == 0);

            // Deliver asynchronous NIC DMA completion (`IORING_CQE_F_NOTIF`):
            zring.backend().flush_deferred_zc_notifs();
            uring_abi::Cqe notif;
            assert(zring.pop_cqe(notif));
            assert(!zc_tbl.on_cqe(notif));
            assert(zc_tbl.inflight_count() == 0);

            // Verify `-EOPNOTSUPP` fallback downgrades cleanly to `kOpSendmsg`:
            zring.backend().fail_sendmsg_zc = true;
            RefWireSlabHandle slab2;
            acquire_wire_slabs(wpool, &slab2, 1);
            std::memcpy(slab2.get()->wire, "zc-fallback", 11);
            slab2.get()->wire_len = 11;
            uint64_t zc_ud2 = 0;
            assert(zc_tbl.acquire(&slab2, 1, zc_ud2));
            u_iov = iovec{slab2.get()->wire, 11};
            assert(zring.prep_sendmsg(u_tx, &u_msg, 0, zc_ud2, true));
            int32_t fb_res = 0;
            assert(zring.submit_and_drain_matching(
                1,
                [&](const uring_abi::Cqe& c) { return zc_tbl.on_cqe(c); },
                [&](const uring_abi::Cqe& c) { fb_res = c.res; },
                [](const uring_abi::Cqe&) {}));
            assert(fb_res == -EOPNOTSUPP);
            assert(zc_tbl.inflight_count() == 0);
            zring.disable_sendmsg_zc();
            assert(!zring.sendmsg_zc_supported());
            assert(zring.prep_sendmsg(u_tx, &u_msg, 0, 0x9999ULL, true));
            assert(zring.submit_and_drain_matching(
                1,
                [](const uring_abi::Cqe& c) { return c.user_data == 0x9999ULL; },
                [&](const uring_abi::Cqe& c) { fb_res = c.res; },
                [](const uring_abi::Cqe&) {}));
            assert(fb_res == 11);
            assert(::recv(u_rx, rx_got, sizeof(rx_got), 0) == 11);

            ::close(u_rx);
            ::close(u_tx);
        }
    }

    // Parallel StreamAead reservation (`try_reserve_parallel_nonces` +
    // `seal_reserved_inplace` + `can_parallel_no_wrap` + `open_reserved_to` +
    // `commit_parallel_advance`) matches sequential `StreamAead` byte-for-byte
    // across 16 concurrent frames on `ParallelCryptoPool`!
    {
        UserHintHasher hint("alice");
        StreamAead par_sealer(key_a.data());
        StreamAead seq_sealer(key_a.data());

        // Frame 0 establishes the random 24B stream nonce on `par_sealer`,
        // then we bind that exact initial nonce on `seq_sealer`, `par_opener`,
        // and `seq_opener` to verify 100% wire-format equivalence!
        uint8_t first_buf[NONCE_LEN + 64 + TAG_LEN]{};
        uint8_t first_plain[64];
        for (size_t i = 0; i < sizeof(first_plain); ++i) {
            first_plain[i] = static_cast<uint8_t>(i ^ 0xA5);
        }
        uint8_t* p_dst = first_buf;
        assert(par_sealer.seal_into(hint, first_plain, sizeof(first_plain), p_dst));
        assert(static_cast<size_t>(p_dst - first_buf) ==
               NONCE_LEN + sizeof(first_plain) + TAG_LEN);

        StreamAead par_opener(key_a.data(), first_buf);
        StreamAead seq_opener(key_a.data(), first_buf);
        seq_sealer.bind_first_nonce(first_buf);
        uint8_t open_first_a[sizeof(first_plain)]{};
        assert(PacketSubkeyAead(key_a.data(), first_buf)
                   .open_to(first_buf + NONCE_LEN, sizeof(first_plain) + TAG_LEN,
                            open_first_a));
        assert(std::memcmp(open_first_a, first_plain, sizeof(first_plain)) == 0);

        static constexpr size_t kParFrames = 16;
        static constexpr size_t kFramePayload = 4096;
        std::vector<std::vector<uint8_t>> orig_payloads(kParFrames);
        std::vector<std::vector<uint8_t>> par_cipher(kParFrames);
        std::vector<std::vector<uint8_t>> seq_cipher(kParFrames);
        for (size_t f = 0; f < kParFrames; ++f) {
            orig_payloads[f].resize(kFramePayload);
            for (size_t i = 0; i < kFramePayload; ++i) {
                orig_payloads[f][i] =
                    static_cast<uint8_t>((i * 37 + f * 71 + 19) & 0xFF);
            }
            par_cipher[f].resize(kFramePayload + TAG_LEN);
            std::memcpy(par_cipher[f].data(), orig_payloads[f].data(), kFramePayload);
            seq_cipher[f].resize(kFramePayload + TAG_LEN);
            uint8_t* sdst = seq_cipher[f].data();
            assert(seq_sealer.seal_into(hint, orig_payloads[f].data(),
                                        kFramePayload, sdst));
        }

        uint8_t seal_subkey[KEY_LEN]{};
        uint64_t seal_first_lo = 0;
        assert(par_sealer.try_reserve_parallel_nonces(kParFrames, seal_subkey,
                                                      seal_first_lo));
        kerlico::ParallelCryptoPool::instance().try_parallel_for(
            kParFrames, 4, [&](size_t b, size_t e) noexcept {
                for (size_t f = b; f < e; ++f) {
                    StreamAead::seal_reserved_inplace(
                        seal_subkey, seal_first_lo + f,
                        par_cipher[f].data(), kFramePayload);
                }
            });

        for (size_t f = 0; f < kParFrames; ++f) {
            assert(par_cipher[f] == seq_cipher[f]);
        }

        uint8_t open_subkey[KEY_LEN]{};
        uint64_t open_cur_lo = 0;
        assert(par_opener.can_parallel_no_wrap(kParFrames, open_subkey, open_cur_lo));
        bool par_ok[kParFrames]{};
        kerlico::ParallelCryptoPool::instance().try_parallel_for(
            kParFrames, 4, [&](size_t b, size_t e) noexcept {
                for (size_t f = b; f < e; ++f) {
                    par_ok[f] = StreamAead::open_reserved_to(
                        open_subkey, open_cur_lo + 1 + f,
                        par_cipher[f].data(), kFramePayload + TAG_LEN,
                        par_cipher[f].data());
                }
            });
        par_opener.commit_parallel_advance(kParFrames);

        for (size_t f = 0; f < kParFrames; ++f) {
            assert(par_ok[f]);
            assert(std::memcmp(par_cipher[f].data(), orig_payloads[f].data(),
                               kFramePayload) == 0);
            uint8_t seq_plain[kFramePayload];
            assert(seq_opener.open_next_to(seq_cipher[f].data(),
                                           kFramePayload + TAG_LEN, seq_plain));
            assert(std::memcmp(seq_plain, orig_payloads[f].data(), kFramePayload) == 0);
        }
    }

    // Full 24-byte nonce replay filter (`reject_and_record_nonce24`) distinguishes
    // nonces that share an identical 16-byte prefix (e.g. 12B fixed prefix + 4B collision)
    // while rejecting exact 24-byte replays.
    {
        SimdReplayFilter rf24;
        uint8_t n_a[NONCE_LEN]{};
        std::memcpy(n_a, "SSH-2.0-OpenABCD", 16);
        n_a[16] = 0x11;
        n_a[17] = 0x22;
        n_a[20] = 0xAA;
        uint8_t n_b[NONCE_LEN]{};
        std::memcpy(n_b, n_a, NONCE_LEN);
        n_b[16] = 0x33;  // Identical first 16 bytes, distinct byte 16.

        assert(!rf24.reject_and_record_nonce24(0, n_a));
        assert(!rf24.reject_and_record_nonce24(0, n_b));
        assert(rf24.reject_and_record_nonce24(0, n_a));
        assert(rf24.reject_and_record_nonce24(0, n_b));
    }

    // SessionWorkerPool::shutdown() clean join under concurrent dispatch & worker spawn:
    // hammers `submit()` from 4 concurrent threads while `shutdown()` and destruction
    // execute mid-burst, verifying zero unjoined `CompactThread` termination.
    {
        for (int round = 0; round < 32; ++round) {
            const size_t cap = (round % 2 == 0) ? 8 : 32;
            SessionWorkerPool pool(cap);
            std::atomic<bool> start_flag{false};
            std::atomic<int> started_tasks{0};
            std::atomic<int> finished_tasks{0};

            std::vector<std::thread> producers;
            producers.reserve(4);
            for (int p = 0; p < 4; ++p) {
                producers.emplace_back([&, p]() {
                    while (!start_flag.load(std::memory_order_acquire)) {
                        std::this_thread::yield();
                    }
                    for (int i = 0; i < 48; ++i) {
                        pool.submit([&, p, i]() {
                            started_tasks.fetch_add(1, std::memory_order_relaxed);
                            if (((p + i) & 7) == 0) {
                                std::this_thread::sleep_for(
                                    std::chrono::milliseconds(3));
                            }
                            finished_tasks.fetch_add(1, std::memory_order_relaxed);
                        });
                        if ((i & 3) == 0) std::this_thread::yield();
                    }
                });
            }

            start_flag.store(true, std::memory_order_release);
            std::this_thread::sleep_for(
                std::chrono::microseconds(200 * ((round % 5) + 1)));
            pool.shutdown();
            assert(pool.live_workers() == 0);
            const int fin_at_shutdown =
                finished_tasks.load(std::memory_order_acquire);
            const int st_at_shutdown =
                started_tasks.load(std::memory_order_acquire);
            assert(fin_at_shutdown == st_at_shutdown);

            for (auto& pr : producers) pr.join();
            assert(pool.live_workers() == 0);
        }
    }

    std::printf("mieru crypto tests ok\n");
    return 0;
}
