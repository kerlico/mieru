#include "session.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

bool MieruSession::bind_adopted_target(int fd, const TrafficCounters& counters,
                                       const AdoptedTargetCallbacks& cb,
                                       std::shared_ptr<std::atomic<int64_t>> activity_ns,
                                       const uint8_t* initial_uplink,
                                       size_t initial_uplink_len,
                                       bool& out_need_write_poll,
                                       bool& out_fatal_err) {
    out_need_write_poll = false;
    out_fatal_err = false;
    bool send_win_update = false;
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (is_closed() || aborted_.load(std::memory_order_acquire) ||
            adopted_fd_ >= 0) {
            return false;
        }
        adopted_fd_ = fd;
        adopted_counters_ = counters;
        adopted_cb_ = cb;
        adopted_activity_ns_ = std::move(activity_ns);
        adopted_uplink_waiting_write_ = false;
        adopted_uplink_fin_sent_ = false;
        adopted_uplink_error_ = false;
        has_adopted_target_.store(true, std::memory_order_release);
        if (initial_uplink != nullptr && initial_uplink_len > 0) {
            pipe_.push_front(initial_uplink, initial_uplink_len);
        }
        drain_adopted_uplink_rx_locked(/*from_writable_event=*/true,
                                       send_win_update, out_need_write_poll,
                                       out_fatal_err,
                                       /*notify_shard_on_eagain=*/false);
    }
    if (send_win_update) (void)send_ack();
    return true;
}

void MieruSession::flush_adopted_uplink(bool from_writable_event,
                                        bool* out_need_write_poll,
                                        bool* out_fatal_err) noexcept {
    bool send_win_update = false;
    bool need_write = false;
    bool fatal_err = false;
    AdoptedTargetCallbacks close_cb{};
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        drain_adopted_uplink_rx_locked(from_writable_event, send_win_update,
                                       need_write, fatal_err,
                                       /*notify_shard_on_eagain=*/!from_writable_event);
        if (fatal_err) {
            close_cb = adopted_cb_;
        }
    }
    if (out_need_write_poll) *out_need_write_poll = need_write;
    if (out_fatal_err) *out_fatal_err = fatal_err;
    if (send_win_update) (void)send_ack();
    if (fatal_err && !from_writable_event) {
        if (close_cb.on_session_closed) {
            close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
        }
    }
}

#if KERLICO_HAS_LINUX_IO_URING
int MieruSession::prepare_adopted_uplink_uring_rx_locked(struct iovec out_iov[2],
                                                         uint32_t& out_iovcnt) noexcept {
    out_iovcnt = 0;
    if (adopted_fd_ < 0 || adopted_uplink_error_ ||
        adopted_uplink_waiting_write_ || pipe_.empty()) {
        return -1;
    }
    const uint8_t* p0 = nullptr;
    const uint8_t* p1 = nullptr;
    size_t n0 = 0;
    size_t n1 = 0;
    const size_t nspans = pipe_.peek_read_spans(p0, n0, p1, n1);
    if (nspans == 0 || n0 == 0) return -1;
    out_iov[0].iov_base = const_cast<uint8_t*>(p0);
    out_iov[0].iov_len = n0;
    out_iovcnt = 1;
    if (nspans == 2 && n1 > 0) {
        out_iov[1].iov_base = const_cast<uint8_t*>(p1);
        out_iov[1].iov_len = n1;
        out_iovcnt = 2;
    }
    return adopted_fd_;
}
#endif

#if KERLICO_HAS_LINUX_IO_URING
void MieruSession::commit_adopted_uplink_uring_rx_locked(
    int32_t cqe_res, bool& out_send_win_update,
    AdoptedTargetCallbacks& out_close_cb) noexcept {
    out_send_win_update = false;
    out_close_cb = {};
    if (adopted_fd_ < 0 || adopted_uplink_error_) return;

    if (cqe_res > 0) {
        const size_t sent = static_cast<size_t>(cqe_res);
        pipe_.consume(sent);
        note_rx_consumed_locked(sent);
        credit_traffic_uplink(adopted_counters_, sent);
        const int64_t now_ns = steady_now_ns();
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        if (adopted_activity_ns_) {
            adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
        }
        refresh_advertised_window_locked();
        if (is_tcp_) {
            if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
        } else if (zero_window_advertised_ &&
                   pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
            zero_window_advertised_ = false;
            out_send_win_update = true;
        }
        if (!pipe_.empty()) {
            bool nw = false;
            bool ferr = false;
            drain_adopted_uplink_rx_locked(false, out_send_win_update, nw,
                                           ferr, true);
            if (ferr) out_close_cb = adopted_cb_;
            return;
        }
        if (remote_eof_.load(std::memory_order_acquire) &&
            !adopted_uplink_fin_sent_) {
            if (aborted_.load(std::memory_order_acquire)) {
                adopted_uplink_error_ = true;
                out_close_cb = adopted_cb_;
            } else {
                adopted_uplink_fin_sent_ = true;
                (void)::shutdown(adopted_fd_, SHUT_WR);
            }
        }
        return;
    }

    if (cqe_res == -EINTR) {
        bool nw = false;
        bool ferr = false;
        drain_adopted_uplink_rx_locked(false, out_send_win_update, nw, ferr,
                                       true);
        if (ferr) out_close_cb = adopted_cb_;
        return;
    }
    if (cqe_res == -EAGAIN || cqe_res == -EWOULDBLOCK) {
        adopted_uplink_waiting_write_ = true;
        if (adopted_cb_.on_need_writable) {
            adopted_cb_.on_need_writable(adopted_cb_.shard,
                                         adopted_cb_.entry_id);
        }
        return;
    }
    adopted_uplink_error_ = true;
    pipe_.clear_and_release();
    out_close_cb = adopted_cb_;
}
#endif

#if KERLICO_HAS_LINUX_IO_URING
int MieruSession::prepare_tcp_direct_uplink_uring_rx_locked(
    const struct iovec*& out_iov, uint32_t& out_iovcnt) noexcept {
    out_iov = nullptr;
    out_iovcnt = 0;
    if (adopted_fd_ < 0 || adopted_uplink_error_ ||
        adopted_uplink_waiting_write_ || !pipe_.empty() ||
        tcp_direct_iov_cnt_ == 0) {
        return -1;
    }
    out_iov = tcp_direct_iov_;
    out_iovcnt = static_cast<uint32_t>(tcp_direct_iov_cnt_);
    return adopted_fd_;
}
#endif

#if KERLICO_HAS_LINUX_IO_URING
void MieruSession::commit_tcp_direct_uplink_uring_rx_locked(
    int32_t cqe_res, AdoptedTargetCallbacks& out_close_cb) noexcept {
    out_close_cb = {};
    if (adopted_fd_ < 0 || adopted_uplink_error_) {
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        return;
    }
    if (cqe_res > 0) {
        size_t rem = static_cast<size_t>(cqe_res);
        note_rx_consumed_locked(rem);
        credit_traffic_uplink(adopted_counters_, rem);
        const int64_t now_ns = steady_now_ns();
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        if (adopted_activity_ns_) {
            adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
        }
        size_t idx = 0;
        while (idx < tcp_direct_iov_cnt_ &&
               rem >= tcp_direct_iov_[idx].iov_len) {
            rem -= tcp_direct_iov_[idx].iov_len;
            ++idx;
        }
        if (rem > 0 && idx < tcp_direct_iov_cnt_) {
            tcp_direct_iov_[idx].iov_base =
                static_cast<uint8_t*>(tcp_direct_iov_[idx].iov_base) + rem;
            tcp_direct_iov_[idx].iov_len -= rem;
        }
        if (idx < tcp_direct_iov_cnt_) {
            // Partial write: spill unwritten tail into `pipe_` & arm POLLOUT.
            try {
                for (size_t k = idx; k < tcp_direct_iov_cnt_; ++k) {
                    if (tcp_direct_iov_[k].iov_len > 0) {
                        pipe_.push_back(
                            static_cast<const uint8_t*>(
                                tcp_direct_iov_[k].iov_base),
                            tcp_direct_iov_[k].iov_len);
                    }
                }
            } catch (...) {
                tcp_direct_iov_cnt_ = 0;
                tcp_direct_bytes_ = 0;
                adopted_uplink_error_ = true;
                pipe_.clear_and_release();
                out_close_cb = adopted_cb_;
                return;
            }
            adopted_uplink_waiting_write_ = true;
            if (adopted_cb_.on_need_writable) {
                adopted_cb_.on_need_writable(adopted_cb_.shard,
                                             adopted_cb_.entry_id);
            }
        }
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        refresh_advertised_window_locked();
        if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
        if (pipe_.empty() && remote_eof_.load(std::memory_order_acquire) &&
            !adopted_uplink_fin_sent_) {
            if (aborted_.load(std::memory_order_acquire)) {
                adopted_uplink_error_ = true;
                out_close_cb = adopted_cb_;
            } else {
                adopted_uplink_fin_sent_ = true;
                (void)::shutdown(adopted_fd_, SHUT_WR);
            }
        }
        return;
    }
    if (cqe_res == -EAGAIN || cqe_res == -EWOULDBLOCK) {
        try {
            for (size_t k = 0; k < tcp_direct_iov_cnt_; ++k) {
                if (tcp_direct_iov_[k].iov_len > 0) {
                    pipe_.push_back(
                        static_cast<const uint8_t*>(
                            tcp_direct_iov_[k].iov_base),
                        tcp_direct_iov_[k].iov_len);
                }
            }
        } catch (...) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            adopted_uplink_error_ = true;
            pipe_.clear_and_release();
            out_close_cb = adopted_cb_;
            return;
        }
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        adopted_uplink_waiting_write_ = true;
        if (adopted_cb_.on_need_writable) {
            adopted_cb_.on_need_writable(adopted_cb_.shard,
                                         adopted_cb_.entry_id);
        }
        return;
    }
    if (cqe_res == -EINTR) {
        bool dummy_win = false;
        bool nw = false;
        bool ferr = false;
        drain_adopted_uplink_rx_locked(false, dummy_win, nw, ferr, true);
        if (ferr) out_close_cb = adopted_cb_;
        return;
    }
    tcp_direct_iov_cnt_ = 0;
    tcp_direct_bytes_ = 0;
    adopted_uplink_error_ = true;
    pipe_.clear_and_release();
    out_close_cb = adopted_cb_;
}
#endif

int MieruSession::detach_adopted_fd() noexcept {
    std::lock_guard<std::mutex> lock(rx_mu_);
    const int fd = adopted_fd_;
    adopted_fd_ = -1;
    adopted_uplink_waiting_write_ = false;
    adopted_cb_ = {};
    adopted_activity_ns_.reset();
    has_adopted_target_.store(false, std::memory_order_release);
    tcp_direct_iov_cnt_ = 0;
    tcp_direct_bytes_ = 0;
    pipe_.clear_and_release();
    return fd;
}

bool MieruSession::should_defer_adopted_udp_uplink(bool is_streaming_burst) noexcept {
    if (!is_streaming_burst) return false;
    std::lock_guard<std::mutex> lock(rx_mu_);
    if (adopted_fd_ < 0 || adopted_uplink_error_ ||
        adopted_uplink_waiting_write_ ||
        remote_eof_.load(std::memory_order_acquire) ||
        aborted_.load(std::memory_order_acquire) || is_closed()) {
        return false;
    }
    const size_t pending = pipe_.size();
    return pending > 0 && pending < kUdpUplinkCoalesceBytes;
}

bool MieruSession::wait_open_response(std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(rx_mu_);
    const bool ok = rx_cv_.wait_for(lock, timeout, [&] {
        return open_resp_received_.load(std::memory_order_acquire) ||
               remote_eof_.load(std::memory_order_acquire) ||
               aborted_.load(std::memory_order_acquire);
    });
    return ok && open_resp_received_.load(std::memory_order_acquire) &&
           open_status_.load(std::memory_order_relaxed) == 0 &&
           !aborted_.load(std::memory_order_acquire);
}

size_t MieruSession::read_app(uint8_t* buf, size_t cap,
                              std::optional<std::chrono::milliseconds> idle_timeout) {
    if (cap == 0) return 0;
    bool send_win_update = false;
    size_t copied = 0;
    {
        std::unique_lock<std::mutex> lock(rx_mu_);
        if (!pipe_.empty()) {
            copied = pipe_.pop_front(buf, cap);
        } else if (!remote_eof_.load(std::memory_order_acquire) &&
                   !aborted_.load(std::memory_order_acquire) &&
                   !has_parked_reader_) {
            // Direct-to-reader zero-copy handoff: producers copy in-order
            // decrypted bytes straight into `buf`, bypassing `pipe_` completely.
            parked_read_buf_ = buf;
            parked_read_cap_ = cap;
            parked_read_filled_ = 0;
            has_parked_reader_ = true;
            struct UnparkGuard {
                MieruSession* self;
                ~UnparkGuard() {
                    self->has_parked_reader_ = false;
                    self->parked_read_buf_ = nullptr;
                    self->parked_read_cap_ = 0;
                    self->parked_read_filled_ = 0;
                }
            } unpark{this};

            auto pred = [&] {
                return parked_read_filled_ > 0 || !pipe_.empty() ||
                       remote_eof_.load(std::memory_order_acquire) ||
                       aborted_.load(std::memory_order_acquire);
            };
            bool woke = true;
            if (idle_timeout.has_value()) {
                woke = rx_cv_.wait_for(lock, *idle_timeout, pred);
            } else {
                rx_cv_.wait(lock, pred);
            }
            copied = parked_read_filled_;
            parked_read_filled_ = 0;
            if (!woke && copied == 0 && pipe_.empty()) {
                return 0;
            }
            if (copied < cap && !pipe_.empty()) {
                copied += pipe_.pop_front(buf + copied, cap - copied);
            }
        } else if (!has_parked_reader_) {
            // Already at EOF or aborted with empty pipe.
        } else {
            auto pred = [&] {
                return !pipe_.empty() ||
                       remote_eof_.load(std::memory_order_acquire) ||
                       aborted_.load(std::memory_order_acquire);
            };
            if (idle_timeout.has_value()) {
                if (!rx_cv_.wait_for(lock, *idle_timeout, pred)) return 0;
            } else {
                rx_cv_.wait(lock, pred);
            }
            if (!pipe_.empty()) {
                copied = pipe_.pop_front(buf, cap);
            }
        }

        if (copied > 0) {
            note_rx_consumed_locked(copied);
            refresh_advertised_window_locked();
            if (is_tcp_) {
                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            } else if (zero_window_advertised_ &&
                       pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                zero_window_advertised_ = false;
                send_win_update = true;
            }
        } else {
            if (aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            return 0;
        }
    }
    if (send_win_update) send_ack();
    return copied;
}

int64_t MieruSession::read_app_sniff(uint8_t* buf, size_t cap, int timeout_ms) {
    if (cap == 0) return 0;
    bool send_win_update = false;
    size_t copied = 0;
    {
        std::unique_lock<std::mutex> lock(rx_mu_);
        auto ready = [&] {
            return !pipe_.empty() ||
                   remote_eof_.load(std::memory_order_acquire) ||
                   aborted_.load(std::memory_order_acquire);
        };
        if (!ready()) {
            if (timeout_ms <= 0) return -1;
            if (!rx_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                return -1;
            }
        }
        if (!pipe_.empty()) {
            copied = pipe_.pop_front(buf, cap);
            note_rx_consumed_locked(copied);
            refresh_advertised_window_locked();
            if (is_tcp_) {
                if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            } else if (zero_window_advertised_ &&
                       pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
                zero_window_advertised_ = false;
                send_win_update = true;
            }
        } else {
            if (aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            return 0;
        }
    }
    if (send_win_update) send_ack();
    return static_cast<int64_t>(copied);
}

std::optional<std::pair<uint8_t, Destination>> MieruSession::read_inner_socks_request(
    std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::unique_lock<std::mutex> lock(rx_mu_);
    for (;;) {
        const int hlen = socks_header_length(pipe_);
        if (hlen < 0) return std::nullopt;
        if (hlen > 0) {
            uint8_t hdr[264];
            pipe_.pop_front(hdr, static_cast<size_t>(hlen));
            note_rx_consumed_locked(static_cast<size_t>(hlen));
            refresh_advertised_window_locked();
            if (is_tcp_ && rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            if (hdr[0] != 0x05 || (hdr[1] != 0x01 && hdr[1] != 0x03) ||
                hdr[2] != 0x00) {
                return std::nullopt;
            }
            std::string host;
            uint16_t port = 0;
            size_t next_off = 0;
            if (!parse_socks_address_at(hdr, static_cast<size_t>(hlen), 3, host,
                                        port, next_off)) {
                return std::nullopt;
            }
            if (hdr[1] == 0x01 && (host.empty() || port == 0)) {
                return std::nullopt;
            }
            const Transport tr =
                (hdr[1] == 0x03) ? Transport::Udp : Transport::Tcp;
            return std::make_pair(hdr[1], Destination{std::move(host), port, tr});
        }
        if (remote_eof_.load(std::memory_order_acquire) ||
            aborted_.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return std::nullopt;
        rx_cv_.wait_until(lock, deadline);
    }
}

bool MieruSession::read_inner_socks_reply(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::unique_lock<std::mutex> lock(rx_mu_);
    for (;;) {
        const int hlen = socks_header_length(pipe_);
        if (hlen < 0) return false;
        if (hlen > 0) {
            uint8_t hdr[264];
            pipe_.pop_front(hdr, static_cast<size_t>(hlen));
            note_rx_consumed_locked(static_cast<size_t>(hlen));
            refresh_advertised_window_locked();
            if (is_tcp_ && rx_space_waiters_ > 0) rx_space_cv_.notify_all();
            return hdr[0] == 0x05 && hdr[1] == 0x00 && hdr[2] == 0x00;
        }
        if (remote_eof_.load(std::memory_order_acquire) ||
            aborted_.load(std::memory_order_acquire)) {
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        rx_cv_.wait_until(lock, deadline);
    }
}

int MieruSession::read_udp_payload_direct(
    uint8_t* out_buf, size_t out_cap, size_t& out_len,
    std::optional<std::chrono::milliseconds> idle_timeout) {
    out_len = 0;
    bool send_win_update = false;
    int status = 0;
    {
        std::unique_lock<std::mutex> lock(rx_mu_);
        for (;;) {
            if (!pipe_.empty()) {
                if (pipe_.peek_at(0) != 0x00) {
                    aborted_.store(true, std::memory_order_release);
                    return -1;
                }
                if (pipe_.size() >= 3) {
                    const size_t pkt_len =
                        (static_cast<size_t>(pipe_.peek_at(1)) << 8) |
                        pipe_.peek_at(2);
                    const size_t total = 4 + pkt_len;
                    if (pipe_.size() >= total) {
                        if (pipe_.peek_at(total - 1) != 0xFF) {
                            aborted_.store(true, std::memory_order_release);
                            return -1;
                        }
                        thread_local m::AlignedRawBuf scratch_pkt;
                        if (scratch_pkt.capacity() < pkt_len) {
                            scratch_pkt.ensure_capacity(
                                std::max<size_t>(pkt_len, 2048));
                        }
                        pipe_.consume(3);
                        if (pkt_len > 0) {
                            pipe_.pop_front(scratch_pkt.data(), pkt_len);
                        }
                        pipe_.consume(1);
                        note_rx_consumed_locked(total);
                        refresh_advertised_window_locked();
                        if (is_tcp_) {
                            if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                        } else if (zero_window_advertised_ &&
                                   pipe_.size() + held_.held_bytes() <
                                       kMaxPipeBytes / 2) {
                            zero_window_advertised_ = false;
                            send_win_update = true;
                        }
                        const uint8_t* pkt = scratch_pkt.data();
                        if (pkt_len < 10 || pkt[0] != 0 || pkt[1] != 0 ||
                            pkt[2] != 0) {
                            status = -1;
                            break;
                        }
                        size_t hdr_end = 0;
                        if (pkt[3] == 0x01) {
                            hdr_end = 10;
                        } else if (pkt[3] == 0x04) {
                            if (pkt_len < 22) {
                                status = -1;
                                break;
                            }
                            hdr_end = 22;
                        } else if (pkt[3] == 0x03) {
                            const size_t dlen = pkt[4];
                            if (dlen == 0 || pkt_len < 7 + dlen) {
                                status = -1;
                                break;
                            }
                            hdr_end = 7 + dlen;
                        } else {
                            status = -1;
                            break;
                        }
                        const uint16_t dport = static_cast<uint16_t>(
                            (uint16_t(pkt[hdr_end - 2]) << 8) | pkt[hdr_end - 1]);
                        if (dport == 0) {
                            status = -1;
                            break;
                        }
                        const size_t body_len = pkt_len - hdr_end;
                        if (body_len > out_cap) {
                            status = -1;
                            break;
                        }
                        if (body_len > 0) {
                            std::memcpy(out_buf, pkt + hdr_end, body_len);
                        }
                        out_len = body_len;
                        status = 1;
                        break;
                    }
                }
            }
            if (remote_eof_.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                return 0;
            }
            if (idle_timeout.has_value()) {
                const int64_t deadline_ns =
                    last_activity_ns_.load(std::memory_order_relaxed) +
                    ms_to_ns(*idle_timeout);
                const int64_t now_ns = steady_now_ns();
                if (now_ns >= deadline_ns) return 0;
                rx_cv_.wait_for(lock, std::chrono::nanoseconds(deadline_ns - now_ns));
            } else {
                rx_cv_.wait(lock);
            }
        }
    }
    if (send_win_update) send_ack();
    return status;
}

bool MieruSession::read_udp_frame_fast(
    ParsedUdpFrameFast& out,
    std::optional<std::chrono::milliseconds> idle_timeout) {
    bool send_win_update = false;
    bool ok = false;
    {
        std::unique_lock<std::mutex> lock(rx_mu_);
        for (;;) {
            if (!pipe_.empty()) {
                if (pipe_.peek_at(0) != 0x00) {
                    aborted_.store(true, std::memory_order_release);
                    return false;
                }
                if (pipe_.size() >= 3) {
                    const size_t pkt_len =
                        (static_cast<size_t>(pipe_.peek_at(1)) << 8) |
                        pipe_.peek_at(2);
                    const size_t total = 4 + pkt_len;
                    if (pipe_.size() >= total) {
                        if (pipe_.peek_at(total - 1) != 0xFF) {
                            aborted_.store(true, std::memory_order_release);
                            return false;
                        }
                        thread_local m::AlignedRawBuf scratch_pkt;
                        if (scratch_pkt.capacity() < pkt_len) {
                            scratch_pkt.ensure_capacity(
                                std::max<size_t>(pkt_len, 2048));
                        }
                        pipe_.consume(3);
                        if (pkt_len > 0) {
                            pipe_.pop_front(scratch_pkt.data(), pkt_len);
                        }
                        pipe_.consume(1);  // 0xFF
                        note_rx_consumed_locked(total);
                        refresh_advertised_window_locked();
                        if (is_tcp_) {
                            if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
                        } else if (zero_window_advertised_ &&
                                   pipe_.size() + held_.held_bytes() <
                                       kMaxPipeBytes / 2) {
                            zero_window_advertised_ = false;
                            send_win_update = true;
                        }
                        ok = parse_socks_udp_packet_fast(scratch_pkt.data(),
                                                         pkt_len, out);
                        break;
                    }
                }
            }
            if (remote_eof_.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                return false;
            }
            if (idle_timeout.has_value()) {
                const int64_t deadline_ns =
                    last_activity_ns_.load(std::memory_order_relaxed) +
                    ms_to_ns(*idle_timeout);
                const int64_t now_ns = steady_now_ns();
                if (now_ns >= deadline_ns) return false;
                rx_cv_.wait_for(lock, std::chrono::nanoseconds(deadline_ns - now_ns));
            } else {
                rx_cv_.wait(lock);
            }
        }
    }
    if (send_win_update) send_ack();
    return ok;
}

void MieruSession::materialize_tcp_direct_to_pipe_rx_locked() {
    if (tcp_direct_iov_cnt_ == 0) return;
    for (size_t k = 0; k < tcp_direct_iov_cnt_; ++k) {
        if (tcp_direct_iov_[k].iov_len > 0) {
            pipe_.push_back(
                static_cast<const uint8_t*>(tcp_direct_iov_[k].iov_base),
                tcp_direct_iov_[k].iov_len);
        }
    }
    tcp_direct_iov_cnt_ = 0;
    tcp_direct_bytes_ = 0;
}

void MieruSession::append_to_reader_or_pipe_rx_locked(const uint8_t* src, size_t len) {
    if (len == 0) return;
    if (tcp_direct_iov_cnt_ > 0) {
        materialize_tcp_direct_to_pipe_rx_locked();
    }
    size_t off = 0;
    if (has_parked_reader_ && pipe_.empty() &&
        parked_read_filled_ < parked_read_cap_) {
        const size_t take =
            std::min(len, parked_read_cap_ - parked_read_filled_);
        std::memcpy(parked_read_buf_ + parked_read_filled_, src, take);
        parked_read_filled_ += take;
        off = take;
    }
    if (off < len) {
        pipe_.push_back(src + off, len - off);
    }
}

void MieruSession::drain_adopted_uplink_rx_locked(bool from_writable_event,
                                                  bool& out_send_win_update,
                                                  bool& out_need_write_poll,
                                                  bool& out_fatal_err,
                                                  bool notify_shard_on_eagain) noexcept {
    if (adopted_fd_ < 0 || adopted_uplink_error_) {
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        return;
    }
    if (adopted_uplink_waiting_write_ && !from_writable_event) {
        if (tcp_direct_iov_cnt_ > 0) {
            try {
                materialize_tcp_direct_to_pipe_rx_locked();
            } catch (...) {
                tcp_direct_iov_cnt_ = 0;
                tcp_direct_bytes_ = 0;
                adopted_uplink_error_ = true;
                out_fatal_err = true;
                pipe_.clear_and_release();
                return;
            }
        }
        out_need_write_poll = true;
        return;
    }
    if (from_writable_event) {
        adopted_uplink_waiting_write_ = false;
    }

    size_t total_sent = 0;

    // Borrowed slices precede queued data. Preserve this order on a partial write.
    if (tcp_direct_iov_cnt_ > 0) {
        size_t iov_idx = 0;
        while (iov_idx < tcp_direct_iov_cnt_) {
            ssize_t w = 0;
            do {
                w = ::writev(
                    adopted_fd_, tcp_direct_iov_ + iov_idx,
                    static_cast<int>(tcp_direct_iov_cnt_ - iov_idx));
            } while (w < 0 && errno == EINTR);
            if (w > 0) {
                size_t rem = static_cast<size_t>(w);
                total_sent += rem;
                tcp_direct_bytes_ -= rem;
                while (iov_idx < tcp_direct_iov_cnt_ &&
                       rem >= tcp_direct_iov_[iov_idx].iov_len) {
                    rem -= tcp_direct_iov_[iov_idx].iov_len;
                    ++iov_idx;
                }
                if (rem > 0 && iov_idx < tcp_direct_iov_cnt_) {
                    tcp_direct_iov_[iov_idx].iov_base =
                        static_cast<uint8_t*>(
                            tcp_direct_iov_[iov_idx].iov_base) +
                        rem;
                    tcp_direct_iov_[iov_idx].iov_len -= rem;
                }
                continue;
            }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                try {
                    for (size_t k = iov_idx; k < tcp_direct_iov_cnt_; ++k) {
                        if (tcp_direct_iov_[k].iov_len > 0) {
                            pipe_.push_back(
                                static_cast<const uint8_t*>(
                                    tcp_direct_iov_[k].iov_base),
                                tcp_direct_iov_[k].iov_len);
                        }
                    }
                } catch (...) {
                    tcp_direct_iov_cnt_ = 0;
                    tcp_direct_bytes_ = 0;
                    adopted_uplink_error_ = true;
                    out_fatal_err = true;
                    pipe_.clear_and_release();
                    break;
                }
                tcp_direct_iov_cnt_ = 0;
                tcp_direct_bytes_ = 0;
                adopted_uplink_waiting_write_ = true;
                out_need_write_poll = true;
                if (notify_shard_on_eagain &&
                    adopted_cb_.on_need_writable) {
                    adopted_cb_.on_need_writable(adopted_cb_.shard,
                                                 adopted_cb_.entry_id);
                }
                break;
            }
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            adopted_uplink_error_ = true;
            out_fatal_err = true;
            pipe_.clear_and_release();
            break;
        }
        if (iov_idx >= tcp_direct_iov_cnt_) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
        }
    }

    while (!adopted_uplink_waiting_write_ && !adopted_uplink_error_ &&
           !pipe_.empty()) {
        const uint8_t* p0 = nullptr;
        const uint8_t* p1 = nullptr;
        size_t n0 = 0;
        size_t n1 = 0;
        const size_t nspans = pipe_.peek_read_spans(p0, n0, p1, n1);
        if (nspans == 0) break;
        struct iovec iov[2];
        iov[0].iov_base = const_cast<uint8_t*>(p0);
        iov[0].iov_len = n0;
        int iovcnt = 1;
        if (nspans == 2 && n1 > 0) {
            iov[1].iov_base = const_cast<uint8_t*>(p1);
            iov[1].iov_len = n1;
            iovcnt = 2;
        }
        ssize_t w = 0;
        do {
            w = ::writev(adopted_fd_, iov, iovcnt);
        } while (w < 0 && errno == EINTR);
        if (w > 0) {
            pipe_.consume(static_cast<size_t>(w));
            total_sent += static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            adopted_uplink_waiting_write_ = true;
            out_need_write_poll = true;
            if (notify_shard_on_eagain && adopted_cb_.on_need_writable) {
                adopted_cb_.on_need_writable(adopted_cb_.shard,
                                             adopted_cb_.entry_id);
            }
            break;
        }
        adopted_uplink_error_ = true;
        out_fatal_err = true;
        pipe_.clear_and_release();
        break;
    }

    if (total_sent > 0) {
        note_rx_consumed_locked(total_sent);
        credit_traffic_uplink(adopted_counters_, total_sent);
        const int64_t now_ns = steady_now_ns();
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        if (adopted_activity_ns_) {
            adopted_activity_ns_->store(now_ns, std::memory_order_relaxed);
        }
        refresh_advertised_window_locked();
        if (is_tcp_) {
            if (rx_space_waiters_ > 0) rx_space_cv_.notify_all();
        } else if (zero_window_advertised_ &&
                   pipe_.size() + held_.held_bytes() < kMaxPipeBytes / 2) {
            zero_window_advertised_ = false;
            out_send_win_update = true;
        }
    }

    if (!adopted_uplink_error_ && pipe_.empty() &&
        tcp_direct_iov_cnt_ == 0 &&
        remote_eof_.load(std::memory_order_acquire) &&
        !adopted_uplink_fin_sent_) {
        if (aborted_.load(std::memory_order_acquire)) {
            adopted_uplink_error_ = true;
            out_fatal_err = true;
        } else {
            adopted_uplink_fin_sent_ = true;
            (void)::shutdown(adopted_fd_, SHUT_WR);
        }
    }
}

void MieruSession::push_ordered_rx_locked(uint32_t seq, const uint8_t* data, size_t len,
                                          bool& immediate_ack, uint32_t& in_order_added,
                                          bool defer_notify,
                                          bool* out_adopted_win_update,
                                          AdoptedTargetCallbacks* out_adopted_fatal_cb,
                                          bool plain_in_wire_buf) {
    const uint32_t offset = seq - next_recv_;
    if (offset == 0) {
        if (is_tcp_ && plain_in_wire_buf && adopted_fd_ >= 0 &&
            !adopted_uplink_waiting_write_ && !adopted_uplink_error_ &&
            pipe_.empty() && held_.empty()) {
            if (len > 0) {
                if (tcp_direct_iov_cnt_ > 0) {
                    auto& prev = tcp_direct_iov_[tcp_direct_iov_cnt_ - 1];
                    if (static_cast<const uint8_t*>(prev.iov_base) +
                            prev.iov_len ==
                        data) {
                        prev.iov_len += len;
                    } else {
                        tcp_direct_iov_[tcp_direct_iov_cnt_++] =
                            iovec{const_cast<uint8_t*>(data), len};
                    }
                } else {
                    tcp_direct_iov_[tcp_direct_iov_cnt_++] =
                        iovec{const_cast<uint8_t*>(data), len};
                }
                tcp_direct_bytes_ += len;
            }
            ++next_recv_;
            ++in_order_added;
            atomic_next_recv_.store(next_recv_, std::memory_order_release);
            refresh_advertised_window_locked();
            if (defer_notify && tcp_direct_iov_cnt_ < kMaxTcpDirectIov &&
                tcp_direct_bytes_ < 131072) {
                rx_pending_batch_notify_.store(true,
                                               std::memory_order_relaxed);
            } else {
                rx_pending_batch_notify_.store(false,
                                               std::memory_order_relaxed);
                bool swu = false;
                bool nw = false;
                bool ferr = false;
                drain_adopted_uplink_rx_locked(false, swu, nw, ferr, true);
                if (swu && out_adopted_win_update) *out_adopted_win_update = true;
                if (ferr && out_adopted_fatal_cb) *out_adopted_fatal_cb = adopted_cb_;
            }
            return;
        }

        if (len > 0) {
            append_to_reader_or_pipe_rx_locked(data, len);
        }
        ++next_recv_;
        ++in_order_added;
        m::PacketBuf ready;
        while (held_.pop_ready(next_recv_, ready)) {
            if (!ready.empty()) {
                append_to_reader_or_pipe_rx_locked(ready.data.get(),
                                                   ready.size);
            }
            rx_slab_pool_.recycle(std::move(ready));
            ++next_recv_;
            ++in_order_added;
        }
        atomic_next_recv_.store(next_recv_, std::memory_order_release);
        const uint16_t win = refresh_advertised_window_locked();
        if (!is_tcp_ && win <= 4) {
            zero_window_advertised_ = true;
            immediate_ack = true;
        }
        if (adopted_fd_ >= 0) {
            if (defer_notify && pipe_.size() < 131072) {
                rx_pending_batch_notify_.store(true, std::memory_order_relaxed);
            } else {
                rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
                bool swu = false;
                bool nw = false;
                bool ferr = false;
                drain_adopted_uplink_rx_locked(false, swu, nw, ferr, true);
                if (swu && out_adopted_win_update) *out_adopted_win_update = true;
                if (ferr && out_adopted_fatal_cb) *out_adopted_fatal_cb = adopted_cb_;
            }
        } else {
            const bool parked_full =
                has_parked_reader_ && parked_read_filled_ >= parked_read_cap_;
            const size_t buffered_total = parked_read_filled_ + pipe_.size();
            if (!parked_full && defer_notify && buffered_total < 131072) {
                rx_pending_batch_notify_.store(true, std::memory_order_relaxed);
            } else {
                rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
                rx_cv_.notify_all();
            }
        }
    } else if (offset < kDefaultWindow) {
        if (!held_.contains(seq) &&
            held_.held_bytes() + len <= kMaxPipeBytes) {
            (void)held_.insert(next_recv_, seq,
                               rx_slab_pool_.copy_from(data, len));
            refresh_advertised_window_locked();
        }
        if (!is_tcp_) immediate_ack = true;
    } else if (!is_tcp_ &&
               static_cast<uint32_t>(next_recv_ - seq) <= kDefaultWindow) {
        // Recent retransmission within the trailing window: immediate ACK so peer advances.
        immediate_ack = true;
    }
}

void MieruSession::note_rx_consumed_locked(size_t bytes) noexcept {
    if (bytes > 0) {
        rx_consumed_bytes_ += bytes;
        tcp_rx_stalled_ = false;
    }
}

}  // namespace kerlico::mieru_internal
