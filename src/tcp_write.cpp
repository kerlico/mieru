#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

namespace {

bool write_all_fd(int fd, const uint8_t* data, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, send_flags());
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd{fd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

#if KERLICO_HAS_LINUX_IO_URING
bool write_all_iov_fd(int fd, struct iovec* iov, size_t iovcnt) noexcept {
    size_t idx = 0;
    while (idx < iovcnt) {
        while (idx < iovcnt && iov[idx].iov_len == 0) ++idx;
        if (idx >= iovcnt) break;
        ssize_t n = ::writev(fd, iov + idx, static_cast<int>(iovcnt - idx));
        if (n > 0) {
            size_t rem = static_cast<size_t>(n);
            while (idx < iovcnt && rem >= iov[idx].iov_len) {
                rem -= iov[idx].iov_len;
                ++idx;
            }
            if (rem > 0 && idx < iovcnt) {
                iov[idx].iov_base =
                    static_cast<uint8_t*>(iov[idx].iov_base) + rem;
                iov[idx].iov_len -= rem;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd{fd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}
#endif

}  // namespace

MieruLink::SendStatus MieruLink::send_tcp_batch(const TcpSegmentSpec* specs, size_t count) {
    if (count == 0) return SendStatus::Ok;
    if (!is_alive()) return SendStatus::Fatal;

    thread_local std::condition_variable tls_wait_cv;
    TcpCombineNode node;
    node.specs = specs;
    node.count = count;
    node.cv = &tls_wait_cv;

    {
        std::unique_lock<std::mutex> qlock(combine_queue_mu_);
        if (!is_alive()) return SendStatus::Fatal;
        if (!combiner_busy_) {
            combiner_busy_ = true;
        } else {
            node.next = nullptr;
            if (combine_tail_) {
                combine_tail_->next = &node;
                combine_tail_ = &node;
            } else {
                combine_head_ = combine_tail_ = &node;
            }
            tls_wait_cv.wait(qlock, [&] { return node.done; });
            return node.result;
        }
    }

    SendStatus my_status = SendStatus::Ok;
    TcpCombineNode* current_list = &node;
    node.next = nullptr;

    for (;;) {
        {
            std::lock_guard<std::mutex> qlock(combine_queue_mu_);
            if (combine_head_) {
                TcpCombineNode* tail_of_cur = current_list;
                while (tail_of_cur && tail_of_cur->next) {
                    tail_of_cur = tail_of_cur->next;
                }
                if (tail_of_cur) {
                    tail_of_cur->next = combine_head_;
                } else {
                    current_list = combine_head_;
                }
                combine_head_ = combine_tail_ = nullptr;
            }
            if (!current_list) {
                combiner_busy_ = false;
                break;
            }
        }

        bool link_dead = false;
        {
            std::lock_guard<std::mutex> slock(send_mutex_);
            const int fd = fd_.load(std::memory_order_acquire);
            if (!is_alive() || fd < 0 || !tcp_send_ready_) {
                TcpCombineNode* it = current_list;
                current_list = nullptr;
                std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                while (it) {
                    TcpCombineNode* nxt = it->next;
                    it->result = SendStatus::Fatal;
                    it->done = true;
                    if (it == &node) {
                        my_status = SendStatus::Fatal;
                    } else {
                        it->cv->notify_all();
                    }
                    it = nxt;
                }
                continue;
            }

            if (tcp_tx_buf_.capacity() < kFlatCombineFlushCap) {
                tcp_tx_buf_.ensure_capacity(kFlatCombineFlushCap);
            }

            while (current_list) {
                size_t filled = tcp_cork_filled_;
                tcp_cork_filled_ = 0;
                TcpCombineNode* batch_done_head = nullptr;
                TcpCombineNode* batch_done_tail = nullptr;
                bool fatal_encode = false;

                while (current_list) {
                    TcpCombineNode* cur = current_list;
                    while (cur->next_idx < cur->count) {
                        const size_t rem_specs = cur->count - cur->next_idx;
                        if (rem_specs >= 3 && tcp_send_.has_nonce() &&
                            cur->specs[cur->next_idx].le.mode == 0) {
                            static constexpr size_t kMaxParSpecs = 16;
                            const size_t max_n =
                                std::min<size_t>(rem_specs, kMaxParSpecs);
                            size_t batch_n = 0;
                            size_t total_est = 0;
                            size_t total_ops = 0;
                            size_t total_pay_bytes = 0;
                            size_t foff[kMaxParSpecs];
                            uint64_t meta_off_op[kMaxParSpecs];
                            uint64_t pay_off_op[kMaxParSpecs];

                            for (size_t k = 0; k < max_n; ++k) {
                                const TcpSegmentSpec& spk =
                                    cur->specs[cur->next_idx + k];
                                if (spk.le.mode != 0) break;
                                const size_t est_k =
                                    m::METADATA_LEN + m::TAG_LEN +
                                    spk.pad.prefix_len +
                                    (spk.payload_len > 0
                                         ? (spk.payload_len + m::TAG_LEN)
                                         : 0) +
                                    spk.pad.suffix_len;
                                if ((filled + total_est) > 0 &&
                                    (filled + total_est + est_k) >
                                        tcp_tx_buf_.capacity() &&
                                    (filled + total_est) >=
                                        kFlatCombineFlushCap) {
                                    break;
                                }
                                foff[k] = filled + total_est;
                                meta_off_op[k] = total_ops;
                                total_ops += 1;
                                if (spk.payload_len > 0) {
                                    if (spk.payload == nullptr) {
                                        batch_n = 0;
                                        break;
                                    }
                                    pay_off_op[k] = total_ops;
                                    total_ops += 1;
                                    total_pay_bytes += spk.payload_len;
                                } else {
                                    pay_off_op[k] = 0;
                                }
                                total_est += est_k;
                                ++batch_n;
                            }

                            uint8_t subkey[m::KEY_LEN];
                            uint64_t first_lo64 = 0;
                            if (batch_n >= 3 &&
                                tcp_send_.try_reserve_parallel_nonces(
                                    total_ops, subkey, first_lo64)) {
                                if (filled + total_est >
                                    tcp_tx_buf_.capacity()) {
                                    tcp_tx_buf_.ensure_capacity(
                                        std::max(filled + total_est,
                                                 tcp_tx_buf_.capacity() * 2),
                                        filled);
                                }
                                uint8_t* base = tcp_tx_buf_.data();
                                uint64_t meta_lo[kMaxParSpecs];
                                alignas(16) uint8_t
                                    plain_meta[kMaxParSpecs][m::METADATA_LEN];
                                alignas(16) uint8_t sealed_meta
                                    [kMaxParSpecs][m::METADATA_LEN + m::TAG_LEN];
                                for (size_t k = 0; k < batch_n; ++k) {
                                    meta_lo[k] = first_lo64 + meta_off_op[k];
                                    std::memcpy(
                                        plain_meta[k],
                                        cur->specs[cur->next_idx + k].meta32,
                                        m::METADATA_LEN);
                                }
                                seal_meta32_stream_batch(
                                    subkey, meta_lo, plain_meta, batch_n,
                                    sealed_meta);

                                for (size_t k = 0; k < batch_n; ++k) {
                                    const TcpSegmentSpec& spk =
                                        cur->specs[cur->next_idx + k];
                                    uint8_t* pk = base + foff[k];
                                    std::memcpy(pk, sealed_meta[k],
                                                m::METADATA_LEN + m::TAG_LEN);
                                    pk += m::METADATA_LEN + m::TAG_LEN;
                                    if (spk.pad.prefix_len > 0) {
                                        std::memcpy(pk, spk.pad.prefix,
                                                    spk.pad.prefix_len);
                                        pk += spk.pad.prefix_len;
                                    }
                                    if (spk.payload_len > 0) {
                                        pk += spk.payload_len + m::TAG_LEN;
                                    }
                                    if (spk.pad.suffix_len > 0) {
                                        std::memcpy(pk, spk.pad.suffix,
                                                    spk.pad.suffix_len);
                                    }
                                }

                                const size_t min_par =
                                    (total_pay_bytes >= 98304) ? 3 : 17;
                                const size_t base_idx = cur->next_idx;
                                ParallelCryptoPool::instance().try_parallel_for(
                                    batch_n, min_par,
                                    [&](size_t b, size_t e) noexcept {
                                        for (size_t k = b; k < e; ++k) {
                                            const TcpSegmentSpec& spk =
                                                cur->specs[base_idx + k];
                                            if (spk.payload_len == 0) continue;
                                            uint8_t* pay_dst =
                                                base + foff[k] +
                                                m::METADATA_LEN +
                                                m::TAG_LEN +
                                                spk.pad.prefix_len;
                                            m::StreamAead::seal_reserved_into(
                                                subkey,
                                                first_lo64 + pay_off_op[k],
                                                spk.payload,
                                                spk.payload_len, pay_dst);
                                        }
                                    });

                                filled += total_est;
                                cur->next_idx += batch_n;
                                continue;
                            }
                        }

                        const TcpSegmentSpec& sp = cur->specs[cur->next_idx];
                        const size_t wire_pay =
                            (sp.le.mode != 0) ? sp.le.encoded_len : sp.payload_len;
                        const size_t est =
                            m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                            sp.pad.prefix_len +
                            (sp.payload_len > 0 ? (wire_pay + m::TAG_LEN) : 0) +
                            sp.pad.suffix_len;
                        if (filled > 0 && filled + est > tcp_tx_buf_.capacity() &&
                            filled >= kFlatCombineFlushCap) {
                            break;
                        }
                        if (filled + est > tcp_tx_buf_.capacity()) {
                            tcp_tx_buf_.ensure_capacity(
                                std::max(filled + est, tcp_tx_buf_.capacity() * 2),
                                filled);
                        }
                        uint8_t* p = tcp_tx_buf_.data() + filled;
                        const bool ok =
                            (sp.le.mode != 0 && sp.payload_len > 0)
                                ? tcp_send_.seal_frame_low_entropy_into(
                                      *sp.hint, sp.meta32, sp.pad.prefix,
                                      sp.pad.prefix_len, sp.payload,
                                      sp.payload_len, sp.le.mode, sp.le.mask,
                                      sp.le.rot, sp.le.pad_bit,
                                      sp.pad.suffix, sp.pad.suffix_len, p)
                                : tcp_send_.seal_frame_into(
                                      *sp.hint, sp.meta32, sp.pad.prefix,
                                      sp.pad.prefix_len, sp.payload,
                                      sp.payload_len, sp.pad.suffix,
                                      sp.pad.suffix_len, p);
                        if (!ok) {
                            fatal_encode = true;
                            break;
                        }
                        filled = static_cast<size_t>(p - tcp_tx_buf_.data());
                        ++cur->next_idx;
                    }

                    if (fatal_encode) break;

                    if (cur->next_idx >= cur->count) {
                        current_list = cur->next;
                        cur->next = nullptr;
                        if (batch_done_tail) {
                            batch_done_tail->next = cur;
                            batch_done_tail = cur;
                        } else {
                            batch_done_head = batch_done_tail = cur;
                        }
                        if (filled < kFlatCombineFlushCap && !current_list) {
                            std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                            if (combine_head_) {
                                current_list = combine_head_;
                                combine_head_ = combine_tail_ = nullptr;
                            }
                        }
                        if (filled >= kFlatCombineFlushCap) break;
                    } else {
                        break;
                    }
                }

                bool write_ok = !fatal_encode;
                if (write_ok && filled > 0) {
                    if (tcp_cork_depth_ > 0 &&
                        filled < kFlatCombineFlushCap &&
                        current_list == nullptr) {
                        tcp_cork_filled_ = filled;
                    } else {
                        write_ok = write_all_fd(fd, tcp_tx_buf_.data(), filled);
                        if (write_ok) {
                            last_wire_activity_ns_.store(
                                steady_now_ns(), std::memory_order_relaxed);
                        }
                    }
                }
                if (!write_ok) {
                    interrupt_carrier_fd();
                    link_dead = true;
                    if (current_list) {
                        if (batch_done_tail) {
                            batch_done_tail->next = current_list;
                        } else {
                            batch_done_head = current_list;
                        }
                        current_list = nullptr;
                    }
                }

                const SendStatus st =
                    write_ok ? SendStatus::Ok : SendStatus::Fatal;
                if (batch_done_head) {
                    std::lock_guard<std::mutex> qlock(combine_queue_mu_);
                    TcpCombineNode* it = batch_done_head;
                    while (it) {
                        TcpCombineNode* nxt = it->next;
                        it->result = st;
                        it->done = true;
                        if (it == &node) {
                            my_status = st;
                        } else {
                            it->cv->notify_all();
                        }
                        it = nxt;
                    }
                }
            }
        }
        if (link_dead) {
            close_link();
        }
    }
    return my_status;
}

void MieruLink::enable_tcp_send_ready() noexcept {
    std::lock_guard<std::mutex> lock(send_mutex_);
    tcp_send_ready_ = true;
}

void MieruLink::begin_tcp_cork() noexcept {
    if (!is_tcp_) return;
    std::lock_guard<std::mutex> slock(send_mutex_);
    ++tcp_cork_depth_;
}

void MieruLink::end_tcp_cork() noexcept {
    if (!is_tcp_) return;
    bool dead = false;
    {
        std::lock_guard<std::mutex> slock(send_mutex_);
        if (tcp_cork_depth_ > 0) --tcp_cork_depth_;
        if (tcp_cork_depth_ == 0 && tcp_cork_filled_ > 0) {
            const int fd = fd_.load(std::memory_order_acquire);
            const size_t n = tcp_cork_filled_;
            tcp_cork_filled_ = 0;
            if (!is_alive() || fd < 0 ||
                !write_all_fd(fd, tcp_tx_buf_.data(), n)) {
                interrupt_carrier_fd();
                dead = true;
            } else {
                last_wire_activity_ns_.store(steady_now_ns(),
                                             std::memory_order_relaxed);
            }
        }
    }
    if (dead) close_link();
}

bool MieruLink::recv_and_seal_tcp_downlink_direct(int target_fd, MieruSession& sess,
                                                  bool& io_link_corked,
                                                  ssize_t& out_plain_bytes,
                                                  bool& out_eagain) {
    out_plain_bytes = 0;
    out_eagain = false;
    if (!is_tcp_ || !is_alive()) return false;

    bool link_dead = false;
    {
        std::lock_guard<std::mutex> slock(send_mutex_);
        const int carrier_fd = fd_.load(std::memory_order_acquire);
        if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
            return false;
        }
        if (!io_link_corked) {
            ++tcp_cork_depth_;
            io_link_corked = true;
        }
        if (tcp_cork_filled_ >= kFlatCombineFlushCap) {
            const size_t pending = tcp_cork_filled_;
            tcp_cork_filled_ = 0;
            if (!write_all_fd(carrier_fd, tcp_tx_buf_.data(), pending)) {
                interrupt_carrier_fd();
                link_dead = true;
            } else {
                last_wire_activity_ns_.store(steady_now_ns(),
                                             std::memory_order_relaxed);
            }
        }
        if (!link_dead) {
            static constexpr size_t kDirectSegs = 8;
            SegmentPadding pads[kDirectSegs];
            size_t frame_off[kDirectSegs + 1];
            size_t payload_off[kDirectSegs];
            frame_off[0] = tcp_cork_filled_;
            for (size_t b = 0; b < kDirectSegs; ++b) {
                choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false,
                               pads[b]);
                const size_t nonce_hdr =
                    (b == 0 && !tcp_send_.has_nonce()) ? m::NONCE_LEN : 0;
                payload_off[b] = frame_off[b] + nonce_hdr + m::METADATA_LEN +
                                 m::TAG_LEN + pads[b].prefix_len;
                frame_off[b + 1] = payload_off[b] + m::DATA_FRAGMENT_MAX +
                                   m::TAG_LEN + pads[b].suffix_len;
            }

            const size_t need_cap =
                std::max<size_t>(frame_off[kDirectSegs],
                                 kFlatCombineFlushCap + 275000);
            tcp_tx_buf_.ensure_capacity(need_cap, tcp_cork_filled_);

            uint8_t* base_ptr = tcp_tx_buf_.data();
            struct iovec iov[kDirectSegs];
            for (size_t b = 0; b < kDirectSegs; ++b) {
                iov[b].iov_base = base_ptr + payload_off[b];
                iov[b].iov_len = m::DATA_FRAGMENT_MAX;
            }

            ssize_t n = 0;
            do {
                n = ::readv(target_fd, iov, static_cast<int>(kDirectSegs));
            } while (n < 0 && errno == EINTR);

            if (n == 0) {
                return true;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    out_eagain = true;
                    return true;
                }
                return false;
            }

            const size_t total_plain = static_cast<size_t>(n);
            const size_t used_segs =
                (total_plain + m::DATA_FRAGMENT_MAX - 1) /
                m::DATA_FRAGMENT_MAX;
            const int64_t now_ns = steady_now_ns();
            uint8_t proto = 0;
            uint32_t base_seq = 0;
            uint32_t unack = 0;
            uint16_t win = 0;
            if (!sess.claim_tcp_downlink_batch(
                    static_cast<uint32_t>(used_segs), now_ns, proto,
                    base_seq, unack, win)) {
                return false;
            }

            const uint32_t now_min = minutes_now_at(now_ns);
            const uint32_t sid = sess.id();
            const m::UserHintHasher& hint = sess.user_hint();
            uint8_t* frame_end = base_ptr + tcp_cork_filled_;

            uint8_t subkey[m::KEY_LEN];
            uint64_t first_lo64 = 0;
            if (used_segs >= 3 && tcp_send_.has_nonce() &&
                tcp_send_.try_reserve_parallel_nonces(
                    used_segs * 2, subkey, first_lo64)) {
                uint64_t meta_lo[kDirectSegs];
                size_t chunk_lens[kDirectSegs];
                alignas(16) uint8_t plain_meta[kDirectSegs][m::METADATA_LEN];
                alignas(16) uint8_t
                    sealed_meta[kDirectSegs][m::METADATA_LEN + m::TAG_LEN];
                size_t rem = total_plain;
                for (size_t b = 0; b < used_segs; ++b) {
                    const size_t cl =
                        std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                    rem -= cl;
                    chunk_lens[b] = cl;
                    meta_lo[b] = first_lo64 + 2 * b;
                    encode_plain_data_meta32(
                        proto, now_min, sid,
                        base_seq + static_cast<uint32_t>(b), unack, win, 0,
                        pads[b].prefix_len, static_cast<uint16_t>(cl),
                        pads[b].suffix_len, plain_meta[b]);
                }
                seal_meta32_stream_batch(subkey, meta_lo, plain_meta,
                                         used_segs, sealed_meta);
                for (size_t b = 0; b < used_segs; ++b) {
                    uint8_t* p = base_ptr + frame_off[b];
                    std::memcpy(p, sealed_meta[b],
                                m::METADATA_LEN + m::TAG_LEN);
                    p += m::METADATA_LEN + m::TAG_LEN;
                    if (pads[b].prefix_len > 0) {
                        std::memcpy(p, pads[b].prefix, pads[b].prefix_len);
                    }
                    uint8_t* suf_dst =
                        base_ptr + payload_off[b] + chunk_lens[b] +
                        m::TAG_LEN;
                    if (pads[b].suffix_len > 0) {
                        std::memcpy(suf_dst, pads[b].suffix,
                                    pads[b].suffix_len);
                    }
                    frame_end = suf_dst + pads[b].suffix_len;
                }
                const size_t min_par = (total_plain >= 98304) ? 3 : 17;
                ParallelCryptoPool::instance().try_parallel_for(
                    used_segs, min_par, [&](size_t b, size_t e) noexcept {
                        for (size_t k = b; k < e; ++k) {
                            m::StreamAead::seal_reserved_inplace(
                                subkey, first_lo64 + 2 * k + 1,
                                base_ptr + payload_off[k], chunk_lens[k]);
                        }
                    });
            } else {
                uint8_t meta32[m::METADATA_LEN];
                size_t rem = total_plain;
                for (size_t b = 0; b < used_segs; ++b) {
                    const size_t chunk_len =
                        std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                    rem -= chunk_len;
                    encode_plain_data_meta32(
                        proto, now_min, sid,
                        base_seq + static_cast<uint32_t>(b), unack, win, 0,
                        pads[b].prefix_len,
                        static_cast<uint16_t>(chunk_len),
                        pads[b].suffix_len, meta32);
                    if (!tcp_send_.seal_frame_inplace(
                            hint, meta32, pads[b].prefix,
                            pads[b].prefix_len, chunk_len, pads[b].suffix,
                            pads[b].suffix_len, base_ptr + frame_off[b],
                            frame_end)) {
                        interrupt_carrier_fd();
                        link_dead = true;
                        break;
                    }
                }
            }

            if (!link_dead) {
                tcp_cork_filled_ =
                    static_cast<size_t>(frame_end - base_ptr);
                out_plain_bytes = n;
                sess.credit_adopted_downlink(total_plain);
                if (tcp_cork_filled_ >= kFlatCombineFlushCap ||
                    tcp_cork_depth_ == 0) {
                    const size_t flush_n = tcp_cork_filled_;
                    tcp_cork_filled_ = 0;
                    if (!write_all_fd(carrier_fd, base_ptr, flush_n)) {
                        interrupt_carrier_fd();
                        link_dead = true;
                    } else {
                        last_wire_activity_ns_.store(
                            now_ns, std::memory_order_relaxed);
                    }
                }
            }
        }
    }
    if (link_dead) {
        close_link();
        return false;
    }
    return true;
}

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
void MieruLink::seal_and_send_tcp_pbuf_batch(m::LinuxIoUring& ring,
                                             TcpPbufDownlinkItem* items,
                                             size_t count) {
    if (count == 0) return;
    if (!is_tcp_ || !is_alive() || !ring.available()) {
        for (size_t i = 0; i < count; ++i) items[i].ok = false;
        return;
    }

    (void)ring;
    bool link_dead = false;
    {
        std::lock_guard<std::mutex> slock(send_mutex_);
        const int carrier_fd = fd_.load(std::memory_order_acquire);
        if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
            for (size_t i = 0; i < count; ++i) items[i].ok = false;
            return;
        }

        const int64_t now_ns = steady_now_ns();
        const uint32_t now_min = minutes_now_at(now_ns);
        struct iovec iovs[65];
        size_t niov = 0;
        size_t total_wire = 0;

        if (tcp_cork_filled_ > 0) {
            iovs[niov].iov_base = tcp_tx_buf_.data();
            iovs[niov].iov_len = tcp_cork_filled_;
            total_wire += tcp_cork_filled_;
            ++niov;
            tcp_cork_filled_ = 0;
        }

        // Write directly on the shard thread via `::writev` instead of a
        // synchronous `IORING_OP_WRITEV + submit_and_drain_matching` on
        // the blocking `carrier_fd`, which avoids extra `io_uring_enter`
        // syscalls and `io-wq` kernel-worker punting under real-WAN
        // TCP send-buffer backpressure.
        auto flush_iovs = [&]() -> bool {
            if (niov == 0 || total_wire == 0) return true;
            if (!write_all_iov_fd(carrier_fd, iovs, niov)) {
                return false;
            }
            last_wire_activity_ns_.store(now_ns, std::memory_order_relaxed);
            niov = 0;
            total_wire = 0;
            return true;
        };

        size_t idx = 0;
        while (idx < count && !link_dead) {
            if (count - idx >= 4 && tcp_send_.has_nonce() && niov <= 32) {
                static constexpr size_t kMaxPbufPar = 32;
                size_t v_idx[kMaxPbufPar];
                SegmentPadding v_pad[kMaxPbufPar];
                uint8_t* v_fstart[kMaxPbufPar];
                size_t v_wlen[kMaxPbufPar];
                alignas(16) uint8_t v_meta[kMaxPbufPar][m::METADATA_LEN];
                size_t vcnt = 0;
                size_t sum_plain = 0;
                const size_t scan_end =
                    std::min(count, idx + std::min<size_t>(kMaxPbufPar, 64 - niov));
                for (; idx < scan_end; ++idx) {
                    auto& it = items[idx];
                    if (!it.sess || !it.pbuf_data || it.n_plain == 0 ||
                        it.n_plain > m::DATA_FRAGMENT_MAX) {
                        it.ok = false;
                        continue;
                    }
                    uint8_t proto = 0;
                    uint32_t base_seq = 0;
                    uint32_t unack = 0;
                    uint16_t win = 0;
                    if (!it.sess->claim_tcp_downlink_batch(
                            1, now_ns, proto, base_seq, unack, win)) {
                        it.ok = false;
                        continue;
                    }
                    choose_padding(true, mtu_, it.n_plain, false,
                                   v_pad[vcnt]);
                    const size_t hdr_len = m::METADATA_LEN + m::TAG_LEN +
                                           v_pad[vcnt].prefix_len;
                    v_fstart[vcnt] = it.pbuf_data - hdr_len;
                    v_wlen[vcnt] = hdr_len + it.n_plain + m::TAG_LEN +
                                   v_pad[vcnt].suffix_len;
                    encode_plain_data_meta32(
                        proto, now_min, it.sess->id(), base_seq, unack, win,
                        0, v_pad[vcnt].prefix_len,
                        static_cast<uint16_t>(it.n_plain),
                        v_pad[vcnt].suffix_len, v_meta[vcnt]);
                    v_idx[vcnt++] = idx;
                    sum_plain += it.n_plain;
                }

                uint8_t subkey[m::KEY_LEN];
                uint64_t first_lo64 = 0;
                if (vcnt > 0 &&
                    tcp_send_.try_reserve_parallel_nonces(
                        vcnt * 2, subkey, first_lo64)) {
                    uint64_t meta_lo[kMaxPbufPar];
                    alignas(16) uint8_t
                        sealed_meta[kMaxPbufPar][m::METADATA_LEN + m::TAG_LEN];
                    for (size_t k = 0; k < vcnt; ++k) {
                        meta_lo[k] = first_lo64 + 2 * k;
                    }
                    seal_meta32_stream_batch(subkey, meta_lo, v_meta, vcnt,
                                             sealed_meta);
                    for (size_t k = 0; k < vcnt; ++k) {
                        auto& it = items[v_idx[k]];
                        uint8_t* p = v_fstart[k];
                        std::memcpy(p, sealed_meta[k],
                                    m::METADATA_LEN + m::TAG_LEN);
                        if (v_pad[k].prefix_len > 0) {
                            std::memcpy(p + m::METADATA_LEN + m::TAG_LEN,
                                        v_pad[k].prefix,
                                        v_pad[k].prefix_len);
                        }
                        if (v_pad[k].suffix_len > 0) {
                            std::memcpy(it.pbuf_data + it.n_plain +
                                            m::TAG_LEN,
                                        v_pad[k].suffix,
                                        v_pad[k].suffix_len);
                        }
                        it.ok = true;
                        it.sess->credit_adopted_downlink(it.n_plain);
                        iovs[niov].iov_base = v_fstart[k];
                        iovs[niov].iov_len = v_wlen[k];
                        total_wire += v_wlen[k];
                        ++niov;
                    }
                    const size_t min_par = (sum_plain >= 98304) ? 4 : 65;
                    ParallelCryptoPool::instance().try_parallel_for(
                        vcnt, min_par, [&](size_t b, size_t e) noexcept {
                            for (size_t k = b; k < e; ++k) {
                                auto& it = items[v_idx[k]];
                                m::StreamAead::seal_reserved_inplace(
                                    subkey, first_lo64 + 2 * k + 1,
                                    it.pbuf_data, it.n_plain);
                            }
                        });
                    if (niov >= 64 || total_wire >= kFlatCombineFlushCap) {
                        if (!flush_iovs()) {
                            interrupt_carrier_fd();
                            link_dead = true;
                            break;
                        }
                    }
                    continue;
                }
                // Fallback if 64-bit nonce wrapped (1 in 2^64): seal sequentially.
                for (size_t k = 0; k < vcnt && !link_dead; ++k) {
                    auto& it = items[v_idx[k]];
                    uint8_t* fend = v_fstart[k];
                    if (!tcp_send_.seal_frame_inplace(
                            it.sess->user_hint(), v_meta[k], v_pad[k].prefix,
                            v_pad[k].prefix_len, it.n_plain, v_pad[k].suffix,
                            v_pad[k].suffix_len, v_fstart[k], fend)) {
                        interrupt_carrier_fd();
                        link_dead = true;
                        it.ok = false;
                        break;
                    }
                    it.ok = true;
                    it.sess->credit_adopted_downlink(it.n_plain);
                    const size_t wlen =
                        static_cast<size_t>(fend - v_fstart[k]);
                    iovs[niov].iov_base = v_fstart[k];
                    iovs[niov].iov_len = wlen;
                    total_wire += wlen;
                    ++niov;
                }
                if (!link_dead &&
                    (niov >= 64 || total_wire >= kFlatCombineFlushCap) &&
                    !flush_iovs()) {
                    interrupt_carrier_fd();
                    link_dead = true;
                }
                continue;
            }

            uint8_t meta32[m::METADATA_LEN];
            auto& it = items[idx++];
            if (!it.sess || !it.pbuf_data || it.n_plain == 0 ||
                it.n_plain > m::DATA_FRAGMENT_MAX) {
                it.ok = false;
                continue;
            }
            uint8_t proto = 0;
            uint32_t base_seq = 0;
            uint32_t unack = 0;
            uint16_t win = 0;
            if (!it.sess->claim_tcp_downlink_batch(1, now_ns, proto,
                                                   base_seq, unack, win)) {
                it.ok = false;
                continue;
            }
            SegmentPadding pad;
            choose_padding(true, mtu_, it.n_plain, false, pad);
            const size_t nonce_hdr =
                !tcp_send_.has_nonce() ? m::NONCE_LEN : 0u;
            const size_t hdr_len = nonce_hdr + m::METADATA_LEN +
                                   m::TAG_LEN + pad.prefix_len;
            uint8_t* frame_start = it.pbuf_data - hdr_len;
            uint8_t* frame_end = frame_start;
            encode_plain_data_meta32(
                proto, now_min, it.sess->id(), base_seq, unack, win, 0,
                pad.prefix_len, static_cast<uint16_t>(it.n_plain),
                pad.suffix_len, meta32);
            if (!tcp_send_.seal_frame_inplace(
                    it.sess->user_hint(), meta32, pad.prefix,
                    pad.prefix_len, it.n_plain, pad.suffix, pad.suffix_len,
                    frame_start, frame_end)) {
                interrupt_carrier_fd();
                link_dead = true;
                it.ok = false;
                break;
            }
            it.ok = true;
            it.sess->credit_adopted_downlink(it.n_plain);
            const size_t wlen = static_cast<size_t>(frame_end - frame_start);
            iovs[niov].iov_base = frame_start;
            iovs[niov].iov_len = wlen;
            total_wire += wlen;
            ++niov;
            if (niov >= 64 || total_wire >= kFlatCombineFlushCap) {
                if (!flush_iovs()) {
                    interrupt_carrier_fd();
                    link_dead = true;
                    break;
                }
            }
        }
        if (!link_dead && niov > 0) {
            if (!flush_iovs()) {
                interrupt_carrier_fd();
                link_dead = true;
            }
        }
    }
    if (link_dead) {
        for (size_t i = 0; i < count; ++i) items[i].ok = false;
        close_link();
    }
}
#endif

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
void MieruLink::recv_and_seal_tcp_downlink_uring_batch(m::LinuxIoUring& ring,
                                                       TcpDownlinkUringItem* items,
                                                       size_t count) {
    if (count == 0) return;
    if (!is_tcp_ || !is_alive() || !ring.available()) {
        for (size_t i = 0; i < count; ++i) items[i].ok = false;
        return;
    }

    static constexpr size_t kMaxStreamsPerBatch = 8;
    static constexpr size_t kSegsPerStream = 4;  // 64 KiB/stream, matching epoll kDirectSegs
    static constexpr uint64_t kBatchReadTag = 0x7264'0000'0000'0000ULL;

    bool link_dead = false;
    {
        std::lock_guard<std::mutex> slock(send_mutex_);
        const int carrier_fd = fd_.load(std::memory_order_acquire);
        if (!is_alive() || carrier_fd < 0 || !tcp_send_ready_) {
            for (size_t i = 0; i < count; ++i) items[i].ok = false;
            return;
        }

        size_t pos = 0;
        while (pos < count && !link_dead) {
            const size_t batch =
                std::min<size_t>(kMaxStreamsPerBatch, count - pos);
            if (tcp_cork_filled_ >= kFlatCombineFlushCap) {
                const size_t pending = tcp_cork_filled_;
                tcp_cork_filled_ = 0;
                if (!write_all_fd(carrier_fd, tcp_tx_buf_.data(),
                                  pending)) {
                    interrupt_carrier_fd();
                    link_dead = true;
                    break;
                }
                last_wire_activity_ns_.store(steady_now_ns(),
                                             std::memory_order_relaxed);
            }

            // If `tcp_send_` has not yet bound its first 24B stream nonce,
            // handle the very first stream via the single-stream path so
            // all batched regions have deterministic 0-byte nonce headers.
            if (!tcp_send_.has_nonce()) {
                ++tcp_cork_depth_;
                items[pos].ok = recv_and_seal_tcp_downlink_direct_locked(
                    carrier_fd, items[pos].target_fd, *items[pos].sess,
                    items[pos].n_plain, items[pos].got_eagain, link_dead);
                --tcp_cork_depth_;
                ++pos;
                continue;
            }

            SegmentPadding pads[kMaxStreamsPerBatch][kSegsPerStream];
            size_t frame_off[kMaxStreamsPerBatch][kSegsPerStream + 1];
            size_t payload_off[kMaxStreamsPerBatch][kSegsPerStream];
            size_t cursor = (tcp_cork_filled_ + 63u) & ~size_t(63u);
            for (size_t s = 0; s < batch; ++s) {
                frame_off[s][0] = cursor;
                for (size_t b = 0; b < kSegsPerStream; ++b) {
                    choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false,
                                   pads[s][b]);
                    payload_off[s][b] = frame_off[s][b] + m::METADATA_LEN +
                                        m::TAG_LEN + pads[s][b].prefix_len;
                    frame_off[s][b + 1] = payload_off[s][b] +
                                          m::DATA_FRAGMENT_MAX +
                                          m::TAG_LEN +
                                          pads[s][b].suffix_len;
                }
                cursor = (frame_off[s][kSegsPerStream] + 63u) & ~size_t(63u);
            }

            tcp_tx_buf_.ensure_capacity(
                std::max<size_t>(cursor, kFlatCombineFlushCap + 140000),
                tcp_cork_filled_);
            uint8_t* base_ptr = tcp_tx_buf_.data();

            struct iovec read_iovs[kMaxStreamsPerBatch][kSegsPerStream];
            struct msghdr read_mhs[kMaxStreamsPerBatch]{};
            size_t queued_reads = 0;
            for (size_t s = 0; s < batch; ++s) {
                for (size_t b = 0; b < kSegsPerStream; ++b) {
                    read_iovs[s][b].iov_base =
                        base_ptr + payload_off[s][b];
                    read_iovs[s][b].iov_len = m::DATA_FRAGMENT_MAX;
                }
                read_mhs[s].msg_iov = read_iovs[s];
                read_mhs[s].msg_iovlen = kSegsPerStream;
                if (ring.prep_recvmsg(items[pos + s].target_fd,
                                      &read_mhs[s], recv_flags_nowait(),
                                      kBatchReadTag | s)) {
                    ++queued_reads;
                }
            }

            int32_t cqe_res[kMaxStreamsPerBatch];
            for (size_t s = 0; s < batch; ++s) cqe_res[s] = -EIO;
            const bool drained = ring.submit_and_drain_matching(
                queued_reads,
                [&](const m::uring_abi::Cqe& c) noexcept {
                    return (c.user_data & 0xFFFF'0000'0000'0000ULL) ==
                           kBatchReadTag;
                },
                [&](const m::uring_abi::Cqe& c) noexcept {
                    const size_t idx =
                        static_cast<size_t>(c.user_data & 0xFFu);
                    if (idx < batch) cqe_res[idx] = c.res;
                },
                [&](const m::uring_abi::Cqe& c) noexcept {
                    defer_shard_cqe(c);
                });
            if (!drained) {
                for (size_t s = pos; s < count; ++s) items[s].ok = false;
                interrupt_carrier_fd();
                link_dead = true;
                break;
            }

            struct iovec out_iov[kMaxStreamsPerBatch + 1];
            size_t out_iov_cnt = 0;
            if (tcp_cork_filled_ > 0) {
                out_iov[out_iov_cnt++] =
                    iovec{base_ptr, tcp_cork_filled_};
                tcp_cork_filled_ = 0;
            }

            const int64_t now_ns = steady_now_ns();
            const uint32_t now_min = minutes_now_at(now_ns);
            uint8_t meta32[m::METADATA_LEN];

            for (size_t s = 0; s < batch; ++s) {
                auto& it = items[pos + s];
                const int32_t r = cqe_res[s];
                if (r == 0) {
                    it.ok = true;
                    it.n_plain = 0;
                    continue;
                }
                if (r < 0) {
                    if (r == -EAGAIN || r == -EWOULDBLOCK ||
                        r == -EINTR) {
                        it.ok = true;
                        it.got_eagain = true;
                    } else {
                        it.ok = false;
                    }
                    continue;
                }

                const size_t total_plain = static_cast<size_t>(r);
                const size_t used_segs =
                    (total_plain + m::DATA_FRAGMENT_MAX - 1) /
                    m::DATA_FRAGMENT_MAX;
                uint8_t proto = 0;
                uint32_t base_seq = 0;
                uint32_t unack = 0;
                uint16_t win = 0;
                if (!it.sess->claim_tcp_downlink_batch(
                        static_cast<uint32_t>(used_segs), now_ns, proto,
                        base_seq, unack, win)) {
                    it.ok = false;
                    continue;
                }

                const uint32_t sid = it.sess->id();
                const m::UserHintHasher& hint = it.sess->user_hint();
                uint8_t* region_start = base_ptr + frame_off[s][0];
                uint8_t* frame_end = region_start;
                size_t rem = total_plain;
                for (size_t b = 0; b < used_segs; ++b) {
                    const size_t chunk_len =
                        std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
                    rem -= chunk_len;
                    encode_plain_data_meta32(
                        proto, now_min, sid,
                        base_seq + static_cast<uint32_t>(b), unack, win, 0,
                        pads[s][b].prefix_len,
                        static_cast<uint16_t>(chunk_len),
                        pads[s][b].suffix_len, meta32);
                    if (!tcp_send_.seal_frame_inplace(
                            hint, meta32, pads[s][b].prefix,
                            pads[s][b].prefix_len, chunk_len,
                            pads[s][b].suffix, pads[s][b].suffix_len,
                            base_ptr + frame_off[s][b], frame_end)) {
                        interrupt_carrier_fd();
                        link_dead = true;
                        break;
                    }
                }
                if (link_dead) break;
                it.ok = true;
                it.n_plain = static_cast<ssize_t>(total_plain);
                it.sess->credit_adopted_downlink(total_plain);
                out_iov[out_iov_cnt++] = iovec{
                    region_start,
                    static_cast<size_t>(frame_end - region_start)};
            }

            if (!link_dead && out_iov_cnt > 0) {
                if (!write_all_iov_fd(carrier_fd, out_iov, out_iov_cnt)) {
                    interrupt_carrier_fd();
                    link_dead = true;
                } else {
                    last_wire_activity_ns_.store(
                        now_ns, std::memory_order_relaxed);
                }
            }
            if (link_dead) {
                for (size_t s = pos; s < count; ++s) items[s].ok = false;
                break;
            }
            pos += batch;
        }
        if (!link_dead && tcp_cork_depth_ == 0 && tcp_cork_filled_ > 0) {
            const size_t pending = tcp_cork_filled_;
            tcp_cork_filled_ = 0;
            if (!write_all_fd(carrier_fd, tcp_tx_buf_.data(), pending)) {
                interrupt_carrier_fd();
                link_dead = true;
                for (size_t s = 0; s < count; ++s) items[s].ok = false;
            } else {
                last_wire_activity_ns_.store(steady_now_ns(),
                                             std::memory_order_relaxed);
            }
        }
    }
    if (link_dead) {
        close_link();
    }
}
#endif

void MieruLink::seal_meta32_stream_batch(
    const uint8_t subkey[m::KEY_LEN], const uint64_t* meta_lo64,
    const uint8_t (*plain_meta)[m::METADATA_LEN], size_t count,
    uint8_t (*out_sealed)[m::METADATA_LEN + m::TAG_LEN]) noexcept {
    if (count == 0) return;
    alignas(16) uint8_t sub8[8][m::KEY_LEN];
    const size_t fill_sub = std::min<size_t>(count >= 4 ? (count >= 8 ? 8 : 4) : 0, 8);
    for (size_t j = 0; j < fill_sub; ++j) {
        std::memcpy(sub8[j], subkey, m::KEY_LEN);
    }
    size_t pos = 0;
    while (pos + 8 <= count) {
        alignas(16) uint8_t non8[8][m::NONCE_LEN]{};
        for (size_t j = 0; j < 8; ++j) {
            const uint64_t v = meta_lo64[pos + j];
            for (int b = 7; b >= 0; --b) {
                non8[j][16 + (7 - b)] = static_cast<uint8_t>((v >> (b * 8)) & 0xFFu);
            }
        }
        m::chacha20_poly1305_seal_meta32_batch8(
            sub8, non8, plain_meta + pos, out_sealed + pos);
        pos += 8;
    }
    if (pos + 4 <= count) {
        alignas(16) uint8_t non4[4][m::NONCE_LEN]{};
        for (size_t j = 0; j < 4; ++j) {
            const uint64_t v = meta_lo64[pos + j];
            for (int b = 7; b >= 0; --b) {
                non4[j][16 + (7 - b)] = static_cast<uint8_t>((v >> (b * 8)) & 0xFFu);
            }
        }
        m::chacha20_poly1305_seal_meta32_batch4(
            sub8, non4, plain_meta + pos, out_sealed + pos);
        pos += 4;
    }
    for (; pos < count; ++pos) {
        uint8_t* dst = out_sealed[pos];
        m::StreamAead::seal_reserved_into(
            subkey, meta_lo64[pos], plain_meta[pos], m::METADATA_LEN, dst);
    }
}

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
bool MieruLink::recv_and_seal_tcp_downlink_direct_locked(int carrier_fd,
                                                         int target_fd,
                                                         MieruSession& sess,
                                                         ssize_t& out_plain_bytes,
                                                         bool& out_eagain,
                                                         bool& out_link_dead) {
    out_plain_bytes = 0;
    out_eagain = false;
    static constexpr size_t kDirectSegs = 8;
    SegmentPadding pads[kDirectSegs];
    size_t frame_off[kDirectSegs + 1];
    size_t payload_off[kDirectSegs];
    frame_off[0] = tcp_cork_filled_;
    for (size_t b = 0; b < kDirectSegs; ++b) {
        choose_padding(true, mtu_, m::DATA_FRAGMENT_MAX, false, pads[b]);
        const size_t nonce_hdr =
            (b == 0 && !tcp_send_.has_nonce()) ? m::NONCE_LEN : 0;
        payload_off[b] = frame_off[b] + nonce_hdr + m::METADATA_LEN +
                         m::TAG_LEN + pads[b].prefix_len;
        frame_off[b + 1] = payload_off[b] + m::DATA_FRAGMENT_MAX +
                           m::TAG_LEN + pads[b].suffix_len;
    }
    tcp_tx_buf_.ensure_capacity(
        std::max<size_t>(frame_off[kDirectSegs],
                         kFlatCombineFlushCap + 275000),
        tcp_cork_filled_);
    uint8_t* base_ptr = tcp_tx_buf_.data();
    struct iovec iov[kDirectSegs];
    for (size_t b = 0; b < kDirectSegs; ++b) {
        iov[b].iov_base = base_ptr + payload_off[b];
        iov[b].iov_len = m::DATA_FRAGMENT_MAX;
    }
    ssize_t n = 0;
    do {
        n = ::readv(target_fd, iov, static_cast<int>(kDirectSegs));
    } while (n < 0 && errno == EINTR);
    if (n == 0) return true;
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            out_eagain = true;
            return true;
        }
        return false;
    }
    const size_t total_plain = static_cast<size_t>(n);
    const size_t used_segs =
        (total_plain + m::DATA_FRAGMENT_MAX - 1) / m::DATA_FRAGMENT_MAX;
    const int64_t now_ns = steady_now_ns();
    uint8_t proto = 0;
    uint32_t base_seq = 0;
    uint32_t unack = 0;
    uint16_t win = 0;
    if (!sess.claim_tcp_downlink_batch(static_cast<uint32_t>(used_segs),
                                       now_ns, proto, base_seq, unack,
                                       win)) {
        return false;
    }
    const uint32_t now_min = minutes_now_at(now_ns);
    const uint32_t sid = sess.id();
    const m::UserHintHasher& hint = sess.user_hint();
    uint8_t* frame_end = base_ptr + tcp_cork_filled_;

    uint8_t subkey[m::KEY_LEN];
    uint64_t first_lo64 = 0;
    if (used_segs >= 3 && tcp_send_.has_nonce() &&
        tcp_send_.try_reserve_parallel_nonces(used_segs * 2, subkey,
                                              first_lo64)) {
        uint64_t meta_lo[kDirectSegs];
        size_t chunk_lens[kDirectSegs];
        alignas(16) uint8_t plain_meta[kDirectSegs][m::METADATA_LEN];
        alignas(16) uint8_t
            sealed_meta[kDirectSegs][m::METADATA_LEN + m::TAG_LEN];
        size_t rem = total_plain;
        for (size_t b = 0; b < used_segs; ++b) {
            const size_t cl = std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
            rem -= cl;
            chunk_lens[b] = cl;
            meta_lo[b] = first_lo64 + 2 * b;
            encode_plain_data_meta32(
                proto, now_min, sid, base_seq + static_cast<uint32_t>(b),
                unack, win, 0, pads[b].prefix_len,
                static_cast<uint16_t>(cl), pads[b].suffix_len,
                plain_meta[b]);
        }
        seal_meta32_stream_batch(subkey, meta_lo, plain_meta, used_segs,
                                 sealed_meta);
        for (size_t b = 0; b < used_segs; ++b) {
            uint8_t* p = base_ptr + frame_off[b];
            std::memcpy(p, sealed_meta[b], m::METADATA_LEN + m::TAG_LEN);
            p += m::METADATA_LEN + m::TAG_LEN;
            if (pads[b].prefix_len > 0) {
                std::memcpy(p, pads[b].prefix, pads[b].prefix_len);
            }
            uint8_t* suf_dst =
                base_ptr + payload_off[b] + chunk_lens[b] + m::TAG_LEN;
            if (pads[b].suffix_len > 0) {
                std::memcpy(suf_dst, pads[b].suffix, pads[b].suffix_len);
            }
            frame_end = suf_dst + pads[b].suffix_len;
        }
        const size_t min_par = (total_plain >= 98304) ? 3 : 17;
        ParallelCryptoPool::instance().try_parallel_for(
            used_segs, min_par, [&](size_t b, size_t e) noexcept {
                for (size_t k = b; k < e; ++k) {
                    m::StreamAead::seal_reserved_inplace(
                        subkey, first_lo64 + 2 * k + 1,
                        base_ptr + payload_off[k], chunk_lens[k]);
                }
            });
    } else {
        uint8_t meta32[m::METADATA_LEN];
        size_t rem = total_plain;
        for (size_t b = 0; b < used_segs; ++b) {
            const size_t chunk_len =
                std::min<size_t>(m::DATA_FRAGMENT_MAX, rem);
            rem -= chunk_len;
            encode_plain_data_meta32(
                proto, now_min, sid, base_seq + static_cast<uint32_t>(b),
                unack, win, 0, pads[b].prefix_len,
                static_cast<uint16_t>(chunk_len), pads[b].suffix_len,
                meta32);
            if (!tcp_send_.seal_frame_inplace(
                    hint, meta32, pads[b].prefix, pads[b].prefix_len,
                    chunk_len, pads[b].suffix, pads[b].suffix_len,
                    base_ptr + frame_off[b], frame_end)) {
                interrupt_carrier_fd();
                out_link_dead = true;
                return false;
            }
        }
    }
    tcp_cork_filled_ = static_cast<size_t>(frame_end - base_ptr);
    out_plain_bytes = n;
    sess.credit_adopted_downlink(total_plain);
    if (tcp_cork_filled_ >= kFlatCombineFlushCap || tcp_cork_depth_ == 0) {
        const size_t flush_n = tcp_cork_filled_;
        tcp_cork_filled_ = 0;
        if (!write_all_fd(carrier_fd, base_ptr, flush_n)) {
            interrupt_carrier_fd();
            out_link_dead = true;
            return false;
        }
        last_wire_activity_ns_.store(now_ns, std::memory_order_relaxed);
    }
    return true;
}
#endif

}  // namespace kerlico::mieru_internal
