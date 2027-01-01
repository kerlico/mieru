#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

struct MieruLink::BufferedTcpInput {
    static constexpr size_t kStreamBufBytes = 256 * 1024;

    int fd{-1};
    m::AlignedRawBuf buf{kStreamBufBytes};
    size_t head{0};
    size_t tail{0};

    size_t available() const noexcept { return tail - head; }

    template <typename TimeoutCheckFn, typename BeforeBlockFn>
    bool fill(size_t need, TimeoutCheckFn&& check_idle_ok,
              BeforeBlockFn&& flush_pending_dirty,
              bool has_pending_dirty,
              std::atomic<int64_t>& last_wire_ns,
              int64_t& io_wire_now_ns
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
              , m::LinuxIoUring* rx_uring = nullptr,
              int fd_fixed_idx = -1,
              int64_t rcv_slice_ns = 200'000'000LL
#endif
              ) {
        if (tail - head >= need) return true;

#ifdef MSG_DONTWAIT
        // Only append beyond the borrowed prefix while direct writes are pending.
        if (has_pending_dirty && buf.capacity() - head >= need) {
            while (tail - head < need && tail < buf.capacity()) {
                ssize_t fast_n =
                    ::recv(fd, buf.data() + tail, buf.capacity() - tail,
                           MSG_DONTWAIT);
                if (fast_n > 0) {
                    tail += static_cast<size_t>(fast_n);
                    const int64_t rnow = steady_now_ns();
                    io_wire_now_ns = rnow;
                    last_wire_ns.store(rnow, std::memory_order_relaxed);
                    continue;
                }
                if (fast_n == 0) {
                    flush_pending_dirty();
                    return false;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                flush_pending_dirty();
                return false;
            }
            if (tail - head >= need) return true;
        }
#endif

        // Flush borrowed iovecs before moving the buffer or blocking on more input.
        if (has_pending_dirty) {
            flush_pending_dirty();
        }
        if (head == tail) {
            head = 0;
            tail = 0;
        } else if (buf.capacity() - head < need || head >= buf.capacity() / 2) {
            std::memmove(buf.data(), buf.data() + head, tail - head);
            tail -= head;
            head = 0;
        }
        if (need > buf.capacity()) [[unlikely]] {
            size_t new_cap =
                std::max<size_t>(buf.capacity(), kStreamBufBytes);
            while (new_cap < need) new_cap *= 2;
            buf.ensure_capacity(new_cap, tail);
        }
        while (tail - head < need) {
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            if (rx_uring && rx_uring->available()) {
                static constexpr uint64_t kTcpRecvTag =
                    0x7472'0000'0000'0000ULL;
                const uint32_t room = static_cast<uint32_t>(
                    std::min<size_t>(buf.capacity() - tail, 0x7FFFFFFFu));
                m::uring_abi::Sqe* sqe = rx_uring->get_sqe();
                if (sqe) {
                    sqe->opcode = m::uring_abi::kOpRecv;
                    sqe->flags = (fd_fixed_idx >= 0)
                                     ? m::uring_abi::kSqeFixedFile
                                     : 0u;
                    sqe->fd = (fd_fixed_idx >= 0) ? fd_fixed_idx : fd;
                    sqe->addr = static_cast<uint64_t>(
                        reinterpret_cast<uintptr_t>(buf.data() + tail));
                    sqe->len = room;
                    sqe->op_flags = 0;
                    sqe->user_data = kTcpRecvTag;
                    int32_t rres = -EIO;
                    bool got_cqe = false;
                    for (;;) {
                        (void)rx_uring->submit_and_wait_ns(rcv_slice_ns);
                        rx_uring->for_each_cqe(
                            [&](const m::uring_abi::Cqe& c) noexcept {
                                if (c.user_data == kTcpRecvTag) {
                                    rres = c.res;
                                    got_cqe = true;
                                }
                            });
                        if (got_cqe) break;
                        if (!check_idle_ok()) {
                            (void)rx_uring->prep_cancel_ud(
                                kTcpRecvTag, kTcpRecvTag + 1);
                            (void)rx_uring->submit_and_wait_ns(50'000'000LL);
                            rx_uring->for_each_cqe(
                                [](const m::uring_abi::Cqe&) noexcept {});
                            return false;
                        }
                    }
                    if (rres > 0) {
                        tail += static_cast<size_t>(rres);
                        const int64_t rnow = steady_now_ns();
                        io_wire_now_ns = rnow;
                        last_wire_ns.store(rnow, std::memory_order_relaxed);
                        continue;
                    }
                    if (rres == 0) return false;
                    if (rres == -EINTR) continue;
                    if (rres == -EAGAIN || rres == -EWOULDBLOCK) {
                        if (!check_idle_ok()) return false;
                        continue;
                    }
                    return false;
                }
            }
#endif
            // Multiplexed carrier TCP socket stays continuously readable
            // under load: single blocking `::recv()` with 200ms SO_RCVTIMEO
            // eliminates `::poll()` per chunk.
            ssize_t n =
                ::recv(fd, buf.data() + tail, buf.capacity() - tail, 0);
            if (n > 0) {
                tail += static_cast<size_t>(n);
                const int64_t rnow = steady_now_ns();
                io_wire_now_ns = rnow;
                last_wire_ns.store(rnow, std::memory_order_relaxed);
                continue;
            }
            if (n == 0) return false;
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!check_idle_ok()) return false;
                continue;
            }
            return false;
        }
        return true;
    }

    uint8_t* take_mutable(size_t n) noexcept {
        uint8_t* p = buf.data() + head;
        head += n;
        return p;
    }
};

void MieruLink::tcp_reader_loop() {
    BufferedTcpInput in;
    in.fd = fd_.load(std::memory_order_acquire);
    if (in.fd < 0) return;

    if (role_ == Role::Client) {
        std::lock_guard<std::mutex> lock(send_mutex_);
        tcp_send_ready_ = true;
    }
    const int rcv_slice_ms = static_cast<int>(std::clamp<int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::min({idle_cfg_.tcp_handshake, idle_cfg_.tcp_empty_idle,
                      idle_cfg_.tcp_active_idle}))
            .count(),
        10, 200));
    kerlico::set_tcp_socket_timeouts(in.fd, rcv_slice_ms, 0);

    m::StreamAead recv_dir;
    bool has_recv_dir = false;
    std::shared_ptr<const WindowKeyEntry> bound_key_entry;
    std::string bound_email;
    m::UserHintHasher recv_bound_hint;
    std::weak_ptr<void> bound_gen;
    m::AlignedRawBuf low_entropy_scratch;

    // Cached references are private to this reader and cleared with the link.
    struct TcpSessCacheSlot {
        uint32_t sid{0};
        std::shared_ptr<MieruSession> sess;
    };
    static constexpr size_t kTcpCacheSlots = 128;
    std::array<TcpSessCacheSlot, kTcpCacheSlots> sess_cache{};
    uint64_t local_epoch = 0;
    m::SmallVec<std::shared_ptr<MieruSession>, 32> tcp_batch_dirty;
    size_t tcp_unflushed_frames = 0;

    auto clear_sess_cache = [&]() noexcept {
        for (auto& sl : sess_cache) {
            sl.sid = 0;
            sl.sess.reset();
        }
    };
    auto flush_tcp_dirty = [&]() noexcept {
        if (tcp_batch_dirty.empty()) return;
        for (auto& s : tcp_batch_dirty) {
            s->tcp_batch_dirty_flag = false;
            s->flush_rx_batch_notify();
        }
        tcp_batch_dirty.clear();
        tcp_unflushed_frames = 0;
    };

    const auto first_deadline =
        std::chrono::steady_clock::now() + idle_cfg_.tcp_handshake;
    int64_t wire_now_ns = steady_now_ns();
    last_wire_activity_ns_.store(wire_now_ns, std::memory_order_relaxed);
    const uint32_t peer_ip_h32 = default_peer_.ip_only_hash32();

    auto check_idle_ok = [&]() -> bool {
        if (!is_alive()) return false;
        if (!has_recv_dir) {
            return std::chrono::steady_clock::now() < first_deadline;
        }
        if (role_ == Role::Server && bound_gen.expired()) {
            return false;
        }
        const bool any_open =
            open_session_count_.load(std::memory_order_relaxed) > 0 ||
            has_open_sessions();
        const auto limit =
            any_open ? idle_cfg_.tcp_active_idle : idle_cfg_.tcp_empty_idle;
        const int64_t idle_ns =
            steady_now_ns() -
            last_wire_activity_ns_.load(std::memory_order_relaxed);
        return idle_ns < ms_to_ns(limit);
    };

    while (is_alive()) {
        if (role_ == Role::Server && has_recv_dir && bound_gen.expired()) {
            break;
        }
        // Read ahead only after the first frame establishes the receive state.
        if (has_recv_dir) [[likely]] {
#ifdef MSG_DONTWAIT
            if (in.available() >= 48 && in.available() < 131072 &&
                in.tail < in.buf.capacity()) {
                ssize_t top_n =
                    ::recv(in.fd, in.buf.data() + in.tail,
                           in.buf.capacity() - in.tail, MSG_DONTWAIT);
                if (top_n > 0) {
                    in.tail += static_cast<size_t>(top_n);
                    wire_now_ns = steady_now_ns();
                    last_wire_activity_ns_.store(wire_now_ns,
                                                 std::memory_order_relaxed);
                }
            }
#endif
            uint8_t subkey[m::KEY_LEN];
            uint64_t cur_lo64 = 0;
            if (in.available() >= 65536 &&
                recv_dir.can_parallel_no_wrap(32, subkey, cur_lo64)) {
                static constexpr size_t kMaxPeel = 16;
                struct PeeledFrame {
                    UnifiedMeta meta;
                    uint8_t* wire_pay{nullptr};
                    size_t wire_pay_len{0};
                    uint64_t pay_lo64{0};
                };
                PeeledFrame pf[kMaxPeel];
                size_t peeled = 0;
                size_t total_pay_bytes = 0;
                size_t scan_pos = in.head;
                uint64_t scan_lo64 = cur_lo64;
                const uint32_t now_min = minutes_now_at(wire_now_ns);

                while (peeled < kMaxPeel &&
                       (in.tail - scan_pos) >= (m::METADATA_LEN + m::TAG_LEN)) {
                    uint8_t meta_plain[m::METADATA_LEN];
                    if (!m::StreamAead::open_reserved_to(
                            subkey, scan_lo64 + 1,
                            in.buf.data() + scan_pos,
                            m::METADATA_LEN + m::TAG_LEN, meta_plain)) {
                        break;
                    }
                    UnifiedMeta m_parsed;
                    if (!parse_unified_meta_into(meta_plain, now_min,
                                                 m_parsed)) {
                        break;
                    }
                    if (m::is_low_entropy_protocol(m_parsed.protocol)) {
                        break;
                    }
                    const size_t wpay =
                        (m_parsed.payload_length > 0)
                            ? (static_cast<size_t>(m_parsed.payload_length) +
                               m::TAG_LEN)
                            : 0;
                    const size_t total_flen =
                        (m::METADATA_LEN + m::TAG_LEN) +
                        static_cast<size_t>(m_parsed.prefix_length) + wpay +
                        static_cast<size_t>(m_parsed.suffix_length);
                    if ((in.tail - scan_pos) < total_flen) {
                        break;
                    }
                    pf[peeled].meta = m_parsed;
                    pf[peeled].wire_pay =
                        (wpay > 0)
                            ? (in.buf.data() + scan_pos +
                               (m::METADATA_LEN + m::TAG_LEN) +
                               m_parsed.prefix_length)
                            : nullptr;
                    pf[peeled].wire_pay_len = wpay;
                    pf[peeled].pay_lo64 =
                        (wpay > 0) ? (scan_lo64 + 2) : 0;
                    scan_pos += total_flen;
                    scan_lo64 += (wpay > 0) ? 2ULL : 1ULL;
                    total_pay_bytes += m_parsed.payload_length;
                    ++peeled;
                }

                if (peeled >= 2) {
                    in.head = scan_pos;
                    recv_dir.commit_parallel_advance(scan_lo64 - cur_lo64);

                    bool ok_arr[kMaxPeel];
                    const size_t min_par =
                        (total_pay_bytes >= 98304) ? 3 : 17;
                    ParallelCryptoPool::instance().try_parallel_for(
                        peeled, min_par, [&](size_t b, size_t e) noexcept {
                            for (size_t i = b; i < e; ++i) {
                                if (pf[i].wire_pay_len == 0) {
                                    ok_arr[i] = true;
                                } else {
                                    ok_arr[i] =
                                        m::StreamAead::open_reserved_to(
                                            subkey, pf[i].pay_lo64,
                                            pf[i].wire_pay,
                                            pf[i].wire_pay_len,
                                            pf[i].wire_pay);
                                }
                            }
                        });

                    const uint64_t cur_epoch =
                        sessions_epoch_.load(std::memory_order_acquire);
                    if (local_epoch != cur_epoch) [[unlikely]] {
                        clear_sess_cache();
                        local_epoch = cur_epoch;
                    }

                    bool fatal_pay = false;
                    for (size_t i = 0; i < peeled; ++i) {
                        if (!ok_arr[i]) {
                            fatal_pay = true;
                            break;
                        }
                        const UnifiedMeta& pmeta = pf[i].meta;
                        const uint8_t* pptr = pf[i].wire_pay;
                        const size_t plen = pmeta.payload_length;
                        const bool in_wbuf = (plen > 0);

                        MieruSession* raw_sess = nullptr;
                        if (pmeta.protocol != m::OpenSessionRequest &&
                            valid_incoming_proto(pmeta.protocol)) [[likely]] {
                            auto& cslot =
                                sess_cache[(pmeta.session_id * 0x9E3779B9u) &
                                           (kTcpCacheSlots - 1)];
                            if (cslot.sess &&
                                cslot.sid == pmeta.session_id &&
                                !cslot.sess->is_closed() &&
                                cslot.sess->is_user_current() &&
                                cslot.sess->key_equals(
                                    bound_key_entry->key)) [[likely]] {
                                raw_sess = cslot.sess.get();
                                if (!tcp_batch_dirty.empty() &&
                                    raw_sess
                                        ->might_block_on_tcp_rx_backpressure())
                                    [[unlikely]] {
                                    flush_tcp_dirty();
                                }
                                raw_sess->on_segment(pmeta, pptr, plen,
                                                     /*in_udp_batch=*/true,
                                                     wire_now_ns, in_wbuf);
                                if (!raw_sess->tcp_batch_dirty_flag) {
                                    raw_sess->tcp_batch_dirty_flag = true;
                                    tcp_batch_dirty.push_back(cslot.sess);
                                }
                            }
                        }
                        if (!raw_sess) {
                            if (!tcp_batch_dirty.empty()) {
                                flush_tcp_dirty();
                            }
                            auto sess = dispatch_segment(
                                default_peer_, pmeta, pptr, plen,
                                bound_username_, recv_bound_hint,
                                bound_email, bound_gen, bound_key_entry,
                                nullptr, /*in_udp_batch=*/true);
                            if (sess && !sess->is_closed()) {
                                auto& cslot = sess_cache
                                    [(pmeta.session_id * 0x9E3779B9u) &
                                     (kTcpCacheSlots - 1)];
                                cslot.sid = pmeta.session_id;
                                cslot.sess = sess;
                                if (!sess->tcp_batch_dirty_flag) {
                                    sess->tcp_batch_dirty_flag = true;
                                    tcp_batch_dirty.push_back(
                                        std::move(sess));
                                }
                            }
                        }
                        if (!tcp_batch_dirty.empty() &&
                            ++tcp_unflushed_frames >= 64) {
                            flush_tcp_dirty();
                        }
                    }
                    if (fatal_pay) break;
                    continue;
                }
            }
        }

        const size_t hdr_len = !has_recv_dir
                                   ? (m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN)
                                   : (m::METADATA_LEN + m::TAG_LEN);
        if (!in.fill(hdr_len, check_idle_ok, flush_tcp_dirty,
                     !tcp_batch_dirty.empty(), last_wire_activity_ns_,
                     wire_now_ns)) {
            break;
        }
        uint8_t* hdr = in.take_mutable(hdr_len);

        UnifiedMeta meta;
        if (!has_recv_dir) [[unlikely]] {
            auto disc = discover_first(peer_ip_h32, hdr, hdr + m::NONCE_LEN);
            if (!disc.has_value()) break;
            if (replay_ && replay_->reject_and_record_nonce24(0, hdr)) {
                break;
            }
            recv_dir.reset_key(disc->key_entry->key);
            recv_dir.bind_first_nonce(hdr);
            has_recv_dir = true;
            bound_key_entry = std::move(disc->key_entry);
            bound_email = std::move(disc->email);
            recv_bound_hint = disc->hint;
            bound_gen = disc->generation;
            if (role_ == Role::Server) {
                std::lock_guard<std::mutex> lock(send_mutex_);
                bound_username_ = disc->username;
                bound_hint_ = disc->hint;
                tcp_send_.reset_key(bound_key_entry->key);
                tcp_send_ready_ = true;
            }
            meta = disc->meta;
        } else {
            if (!recv_dir.open_next_to(hdr, hdr_len, hdr)) break;
            if (!parse_unified_meta_into(hdr, minutes_now_at(wire_now_ns),
                                         meta)) {
                break;
            }
        }

        // Single unified fill for `[prefix + (payload + tag)? + suffix]` so
        // `in.buf` is guaranteed never to compact after payload decryption.
        const size_t wire_payload_len =
            (meta.payload_length > 0)
                ? (static_cast<size_t>(meta.payload_length) + m::TAG_LEN)
                : 0;
        const size_t frame_rest_len =
            static_cast<size_t>(meta.prefix_length) + wire_payload_len +
            static_cast<size_t>(meta.suffix_length);
        if (frame_rest_len > 0) {
            if (!in.fill(frame_rest_len, check_idle_ok, flush_tcp_dirty,
                         !tcp_batch_dirty.empty(), last_wire_activity_ns_,
                         wire_now_ns)) {
                break;
            }
        }
        uint8_t* frame_rest = in.take_mutable(frame_rest_len);

        const uint8_t* plain_ptr = nullptr;
        size_t plain_len = 0;
        bool plain_in_wire_buf = false;
        if (meta.payload_length > 0) {
            uint8_t* wire_payload = frame_rest + meta.prefix_length;
            if (m::is_low_entropy_protocol(meta.protocol)) [[unlikely]] {
                plain_len = meta.extracted_length;
                if (low_entropy_scratch.capacity() < plain_len) {
                    low_entropy_scratch.ensure_capacity(
                        std::max<size_t>(plain_len, 4096));
                }
                if (!m::low_entropy_decode_to(
                        wire_payload, meta.payload_length, plain_len,
                        meta.low_mode, meta.low_mask, meta.rotation,
                        low_entropy_scratch.data())) {
                    break;
                }
                if (!recv_dir.open_next_gather(
                        low_entropy_scratch.data(), plain_len,
                        wire_payload + meta.payload_length,
                        low_entropy_scratch.data())) {
                    break;
                }
                plain_ptr = low_entropy_scratch.data();
            } else {
                // in-place AEAD payload decrypt inside `in.buf`.
                plain_len = meta.payload_length;
                if (!recv_dir.open_next_to(wire_payload, wire_payload_len,
                                           wire_payload)) {
                    break;
                }
                plain_ptr = wire_payload;
                plain_in_wire_buf = true;
            }
        }

        const uint64_t cur_epoch =
            sessions_epoch_.load(std::memory_order_acquire);
        if (local_epoch != cur_epoch) [[unlikely]] {
            clear_sess_cache();
            local_epoch = cur_epoch;
        }

        MieruSession* raw_sess = nullptr;
        if (meta.protocol != m::OpenSessionRequest &&
            valid_incoming_proto(meta.protocol)) [[likely]] {
            auto& cslot = sess_cache[(meta.session_id * 0x9E3779B9u) &
                                     (kTcpCacheSlots - 1)];
            if (cslot.sess && cslot.sid == meta.session_id &&
                !cslot.sess->is_closed() &&
                cslot.sess->is_user_current() &&
                cslot.sess->key_equals(bound_key_entry->key)) [[likely]] {
                raw_sess = cslot.sess.get();
                if (!tcp_batch_dirty.empty() &&
                    raw_sess->might_block_on_tcp_rx_backpressure()) [[unlikely]] {
                    flush_tcp_dirty();
                }
                raw_sess->on_segment(meta, plain_ptr, plain_len,
                                     /*in_udp_batch=*/true, wire_now_ns,
                                     plain_in_wire_buf);
                if (!raw_sess->tcp_batch_dirty_flag) {
                    raw_sess->tcp_batch_dirty_flag = true;
                    tcp_batch_dirty.push_back(cslot.sess);
                }
            }
        }
        if (!raw_sess) {
            if (!tcp_batch_dirty.empty()) {
                flush_tcp_dirty();
            }
            auto sess = dispatch_segment(
                default_peer_, meta, plain_ptr, plain_len,
                bound_username_, recv_bound_hint, bound_email, bound_gen,
                bound_key_entry, nullptr, /*in_udp_batch=*/true);
            if (sess && !sess->is_closed()) {
                auto& cslot = sess_cache[(meta.session_id * 0x9E3779B9u) &
                                         (kTcpCacheSlots - 1)];
                cslot.sid = meta.session_id;
                cslot.sess = sess;
                if (!sess->tcp_batch_dirty_flag) {
                    sess->tcp_batch_dirty_flag = true;
                    tcp_batch_dirty.push_back(std::move(sess));
                }
            }
        }
        if (!tcp_batch_dirty.empty() && ++tcp_unflushed_frames >= 64) {
            flush_tcp_dirty();
        }
    }

    flush_tcp_dirty();
    clear_sess_cache();
    close_link();
    reap_carrier_fd_after_reader();
}

}  // namespace kerlico::mieru_internal
