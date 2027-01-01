#include "link.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

MieruSession::MieruSession(std::weak_ptr<MieruLink> link, uint64_t timer_token, Role role,
                           bool is_tcp, uint16_t mtu, uint32_t session_id, PeerKey peer,
                           std::string username, m::UserHintHasher user_hint,
                           std::string user_email, std::weak_ptr<void> user_gen,
                           std::shared_ptr<const WindowKeyEntry> key_entry,
                           std::chrono::milliseconds udp_session_idle,
                           MieruTrafficPattern traffic_pattern,
                           std::shared_ptr<UserWindowKeyCache> key_cache)
    : link_(std::move(link)),
      timer_token_(timer_token),
      role_(role),
      is_tcp_(is_tcp),
      mtu_(mtu),
      session_id_(session_id),
      peer_(peer),
      username_(std::move(username)),
      user_hint_(user_hint),
      user_email_(std::move(user_email)),
      user_gen_(std::move(user_gen)),
      key_entry_(std::move(key_entry)),
      key_cache_(std::move(key_cache)),
      udp_session_idle_ns_(ms_to_ns(udp_session_idle)),
      traffic_pattern_(traffic_pattern),
      last_activity_ns_(steady_now_ns()),
      bbr_(max_fragment_payload(is_tcp, mtu, traffic_pattern.low_entropy_mode)) {}

bool MieruSession::materialize_retx_payload_tx_locked(const Flight& fl,
                                                      m::PacketBuf& out_payload) {
    if (!fl.payload.empty()) {
        out_payload =
            tx_slab_pool_.copy_from(fl.payload.data.get(), fl.payload.size);
        return true;
    }
    if (!fl.wire_slab) {
        out_payload = m::PacketBuf{};
        return true;
    }
    m::RefWireSlab* ws = fl.wire_slab.get();
    if (!ws->sealed_ready.load(std::memory_order_acquire)) {
        return false;
    }
    if (ws->payload_len == 0) {
        out_payload = m::PacketBuf{};
        return true;
    }
    m::PacketBuf plain = tx_slab_pool_.acquire(ws->payload_len);
    const uint8_t* open_key =
        fl.sealed_key ? fl.sealed_key->key : key_bytes();
    m::PacketSubkeyAead aead(open_key, ws->wire);
    if (!aead.open_to(ws->wire + ws->enc_payload_offset,
                      static_cast<size_t>(ws->payload_len) + m::TAG_LEN,
                      plain.data.get())) {
        tx_slab_pool_.recycle(std::move(plain));
        return false;
    }
    out_payload = std::move(plain);
    return true;
}

void MieruSession::update_rtt_tx_locked(int64_t sample_us) noexcept {
    sample_us = std::clamp<int64_t>(sample_us, 1'000, 10'000'000);
    if (!has_rtt_) {
        srtt_us_ = sample_us;
        rttvar_us_ = sample_us / 2;
        has_rtt_ = true;
    } else {
        const int64_t diff =
            (srtt_us_ >= sample_us) ? (srtt_us_ - sample_us) : (sample_us - srtt_us_);
        rttvar_us_ = (3 * rttvar_us_ + diff) / 4;
        srtt_us_ = (7 * srtt_us_ + sample_us) / 8;
    }
}

void MieruSession::rearm_tlp_tx_locked(int64_t now_ns) noexcept {
    uint32_t top_seq = 0;
    Flight* top = flights_.highest_occupied(&top_seq);
    if (!top || top->protocol == m::CloseSessionRequest || top->tlp_probed) {
        tlp_armed_ = false;
        tlp_deadline_ns_ = 0;
        return;
    }
    const int64_t pto_ns =
        bbr_.tlp_pto_us(srtt_us_, rttvar_us_, flights_.size() == 1) * 1'000LL;
    tlp_armed_ = true;
    tlp_deadline_ns_ = std::max(now_ns, top->sent_at_ns) + pto_ns;
}

void MieruSession::acknowledge_tx(uint32_t unack, uint16_t peer_win, int64_t now_ns,
                                  RetxVec& early_due,
                                  std::optional<uint32_t>& ready_close_seq) {
    if (!is_tcp_ && role_ == Role::Client &&
        !open_resp_received_.load(std::memory_order_acquire)) {
        return;
    }
    if (atomic_flight_count_.load(std::memory_order_acquire) == 0 &&
        !atomic_closing_.load(std::memory_order_acquire) &&
        peer_win == atomic_peer_win_.load(std::memory_order_relaxed)) {
        return;
    }
    std::lock_guard<std::mutex> lock(tx_mu_);
    if (m::seq32_lt(next_send_.load(std::memory_order_relaxed), unack) ||
        m::seq32_lt(unack, max_unack_seen_)) {
        return;
    }
    max_unack_seen_ = unack;
    peer_window_ = peer_win;
    atomic_peer_win_.store(peer_win, std::memory_order_relaxed);
    if (now_ns <= 0) now_ns = steady_now_ns();
    const auto now_tp = ns_to_steady(now_ns);
    bool acked_any = false;
    size_t acked_wire_bytes = 0;
    int64_t best_rtt_us = -1;
    m::UdpBbr::SendStamp latest_stamp{};
    bool have_stamp = false;

    flights_.erase_before(
        unack,
        [](uint32_t, const Flight& f) {
            return f.protocol != m::CloseSessionRequest;
        },
        [&](uint32_t, Flight& f) {
            if (f.tx_count == 1 && !f.tlp_probed) {
                const int64_t elapsed_us =
                    std::max<int64_t>(1, (now_ns - f.sent_at_ns) / 1'000LL);
                update_rtt_tx_locked(elapsed_us);
                if (best_rtt_us < 0 || elapsed_us < best_rtt_us) {
                    best_rtt_us = elapsed_us;
                }
            }
            if (inflight_bytes_ >= f.wire_bytes) {
                inflight_bytes_ -= f.wire_bytes;
            } else {
                inflight_bytes_ = 0;
            }
            acked_wire_bytes += f.wire_bytes;
            latest_stamp = f.bbr_stamp;
            have_stamp = true;
            acked_any = true;
            f.wire_slab.reset();
            tx_slab_pool_.recycle(std::move(f.payload));
        });
    atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                               std::memory_order_release);

    bool notify_reactor_tx_unblocked = false;
    if (acked_any) {
        if (!is_tcp_ && have_stamp && acked_wire_bytes > 0) {
            bbr_.on_ack(now_tp, acked_wire_bytes, latest_stamp, best_rtt_us,
                        inflight_bytes_);
        }
        last_close_progress_ns_ = now_ns;
        rearm_tlp_tx_locked(now_ns);
        if (tx_waiters_ > 0) {
            tx_cv_.notify_all();
        }
    } else if (peer_win > 0 && tx_waiters_ > 0) {
        tx_cv_.notify_all();
    }
    if (tx_reactor_paused_.load(std::memory_order_relaxed) && peer_window_ > 0) {
        const size_t effective_win = std::max<size_t>(
            1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
        if (flights_.size() < effective_win) {
            tx_reactor_paused_.store(false, std::memory_order_release);
            notify_reactor_tx_unblocked = true;
        }
    }

    // Early retransmission on repeated duplicate ACKs (enfein/mieru 44524e35).
    if (Flight* fl = flights_.find(unack);
        fl != nullptr && fl->protocol != m::CloseSessionRequest) {
        fl->ack_count += 1;
        if (fl->ack_count >= kEarlyRetransmission &&
            fl->tx_count <= kEarlyRetransmissionLimit) {
            m::PacketBuf retx_pay;
            if (materialize_retx_payload_tx_locked(*fl, retx_pay)) {
                fl->ack_count = 0;
                fl->tx_count += 1;
                fl->sent_at_ns = now_ns;
                fl->rto_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(),
                                                  fl->tx_count);
                bbr_.on_loss(fl->wire_bytes);
                early_due.push_back(RetxItem{
                    unack, fl->protocol, fl->fragment, std::move(retx_pay)});
            }
        }
    }

    // Once all prior data flights drain during UDP graceful close, send CloseSessionRequest.
    if (!is_tcp_ && closing_ && !close_req_sent_ &&
        pending_close_req_seq_.has_value() && flights_.empty() &&
        pending_tx_ == 0) {
        close_req_sent_ = true;
        ready_close_seq = *pending_close_req_seq_;
    }
    if (notify_reactor_tx_unblocked) {
        wake_adopted_tx_unblocked_.store(true, std::memory_order_release);
    }
}

void MieruSession::recycle_retx_items(RetxVec& items) noexcept {
    if (items.empty()) return;
    std::lock_guard<std::mutex> lock(tx_mu_);
    for (auto& it : items) {
        tx_slab_pool_.recycle(std::move(it.payload));
    }
    items.clear();
}

void MieruSession::refresh_timer_Registration() noexcept {
    if (is_tcp_) return;
    if (auto link = link_.lock()) {
        link->update_session_timer(*this);
    }
}

std::optional<int64_t> MieruSession::compute_next_deadline_ns(int64_t now_ns) {
    if (is_tcp_ || is_closed()) return std::nullopt;
    int64_t best =
        last_activity_ns_.load(std::memory_order_relaxed) + udp_session_idle_ns_;

    const int64_t dack = delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    if (dack > 0 && unacked_rx_pkts_.load(std::memory_order_relaxed) > 0) {
        best = std::min(best, dack);
    }

    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (pending_remote_close_seq_.has_value()) {
            best = std::min(best, remote_close_deadline_ns_);
        }
    }
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
            flights_.empty() && pending_tx_ == 0) {
            best = std::min(best, now_ns);
        } else if (closing_ && close_req_sent_ && flights_.empty()) {
            best = std::min(best, now_ns);
        }
        if (tlp_armed_ && tlp_deadline_ns_ > 0) {
            best = std::min(best, tlp_deadline_ns_);
        }
        if (peer_window_ == 0 &&
            (tx_waiters_ > 0 ||
             tx_reactor_paused_.load(std::memory_order_relaxed)) &&
            !closing_) {
            best = std::min<int64_t>(best, last_zw_probe_ns_ + 300'000'000LL);
        }
        if (role_ == Role::Client && !closing_ && flights_.empty()) {
            static constexpr int64_t kClientUdpKeepaliveNs = 5'000'000'000LL;
            const int64_t ref_ns = std::max(
                last_activity_ns_.load(std::memory_order_relaxed),
                last_keepalive_probe_ns_);
            best = std::min<int64_t>(best, ref_ns + kClientUdpKeepaliveNs);
        }
        flights_.for_each([&](uint32_t, const Flight& f) {
            best = std::min(best, f.sent_at_ns + f.rto_ns);
            return true;
        });
    }
    return std::max(best, now_ns);
}

void MieruSession::close_write_local() {
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        write_closed_.store(true, std::memory_order_release);
    }
    tx_cv_.notify_all();
    if (remote_eof_.load(std::memory_order_acquire)) {
        close_session(true, /*discard_unread=*/false);
    }
}

void MieruSession::abort_session() {
    aborted_.store(true, std::memory_order_release);
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> rlock(rx_mu_);
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        pipe_.clear_and_release();
        parked_read_filled_ = 0;
    }
    {
        std::lock_guard<std::mutex> tlock(tx_mu_);
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    close_session(/*send_request=*/true, /*discard_unread=*/true);
}

void MieruSession::finalize_close_session(bool discard_unread) {
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    unacked_rx_pkts_.store(0, std::memory_order_relaxed);
    delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        closing_ = false;
        atomic_closing_.store(false, std::memory_order_release);
        tlp_armed_ = false;
        tlp_deadline_ns_ = 0;
        flights_.clear_and_release();
        atomic_flight_count_.store(0, std::memory_order_release);
        tx_slab_pool_.clear_and_release();
        inflight_bytes_ = 0;
    }
    AdoptedTargetCallbacks close_cb{};
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        held_.clear_and_release(rx_slab_pool_);
        rx_slab_pool_.clear_and_release();
        if (discard_unread || aborted_.load(std::memory_order_acquire)) {
            tcp_direct_iov_cnt_ = 0;
            tcp_direct_bytes_ = 0;
            pipe_.clear_and_release();
            parked_read_filled_ = 0;
        } else if (tcp_direct_iov_cnt_ > 0) {
            materialize_tcp_direct_to_pipe_rx_locked();
        }
        if (adopted_fd_ >= 0) {
            close_cb = adopted_cb_;
        }
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (auto link = link_.lock()) {
            link->remove_session(peer_, session_id_, timer_token_);
        }
    }
    if (close_cb.on_session_closed) {
        close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
    }
}

void MieruSession::close_session(bool send_request, bool discard_unread) {
    if (!is_tcp_ && send_request) {
        bool send_close_now = false;
        bool already_closing = false;
        uint32_t seq = 0;
        remote_eof_.store(true, std::memory_order_release);
        write_closed_.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(tx_mu_);
            if (is_closed() || closing_) {
                already_closing = true;
            } else {
                closing_ = true;
                atomic_closing_.store(true, std::memory_order_release);
                last_close_progress_ns_ = steady_now_ns();
                if (!close_sent_) {
                    close_sent_ = true;
                    seq = claim_send_seq_tx_locked();
                    pending_close_req_seq_ = seq;
                    if (flights_.empty() && pending_tx_ == 0) {
                        close_req_sent_ = true;
                        send_close_now = true;
                    }
                }
            }
        }
        AdoptedTargetCallbacks close_cb{};
        {
            std::lock_guard<std::mutex> rlock(rx_mu_);
            if (!already_closing && adopted_fd_ >= 0) close_cb = adopted_cb_;
        }
        rx_cv_.notify_all();
        rx_space_cv_.notify_all();
        tx_cv_.notify_all();
        if (already_closing) return;
        if (close_cb.on_session_closed) {
            close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
        }

        auto link = link_.lock();
        if (!link || !link->is_alive()) {
            finalize_close_session(discard_unread);
            return;
        }
        link->mark_session_closing(peer_, session_id_, shared_from_this());
        if (send_close_now) {
            (void)emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0,
                               /*track_flight=*/true);
        }
        return;
    }

    bool do_send = false;
    uint32_t seq = 0;
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (send_request && !close_sent_ && !is_closed()) {
            close_sent_ = true;
            seq = claim_send_seq_tx_locked();
            do_send = true;
        }
    }
    {
        std::lock_guard<std::mutex> rlock(rx_mu_);
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();

    if (do_send) {
        (void)emit_segment(m::CloseSessionRequest, seq, 0, nullptr, 0, false);
    }
    finalize_close_session(discard_unread);
}

void MieruSession::mark_link_dead() {
    closed_.store(true, std::memory_order_release);
    aborted_.store(true, std::memory_order_release);
    remote_eof_.store(true, std::memory_order_release);
    write_closed_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        closing_ = false;
        atomic_closing_.store(false, std::memory_order_release);
        tlp_armed_ = false;
        flights_.clear_and_release();
        atomic_flight_count_.store(0, std::memory_order_release);
        tx_slab_pool_.clear_and_release();
        inflight_bytes_ = 0;
    }
    AdoptedTargetCallbacks close_cb{};
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        held_.clear_and_release(rx_slab_pool_);
        rx_slab_pool_.clear_and_release();
        tcp_direct_iov_cnt_ = 0;
        tcp_direct_bytes_ = 0;
        pipe_.clear_and_release();
        parked_read_filled_ = 0;
        if (adopted_fd_ >= 0) {
            close_cb = adopted_cb_;
        }
    }
    rx_cv_.notify_all();
    rx_space_cv_.notify_all();
    tx_cv_.notify_all();
    if (close_cb.on_session_closed) {
        close_cb.on_session_closed(close_cb.shard, close_cb.entry_id);
    }
}

void MieruSession::on_segment(const UnifiedMeta& meta, const uint8_t* payload,
                              size_t payload_len, bool in_udp_batch,
                              int64_t now_ns, bool plain_in_wire_buf) {
    if (now_ns <= 0) now_ns = steady_now_ns();
    last_activity_ns_.store(now_ns, std::memory_order_relaxed);

    auto check_wake_adopted_tx = [&]() noexcept {
        if (wake_adopted_tx_unblocked_.exchange(false, std::memory_order_acq_rel)) {
            AdoptedTargetCallbacks cb{};
            {
                std::lock_guard<std::mutex> rlock(rx_mu_);
                if (adopted_fd_ >= 0) cb = adopted_cb_;
            }
            if (cb.on_tx_unblocked) {
                cb.on_tx_unblocked(cb.shard, cb.entry_id);
            }
        }
    };

    if (m::is_ack_protocol(meta.protocol)) {
        RetxVec early_due;
        std::optional<uint32_t> ready_close_seq;
        acknowledge_tx(meta.unack_sequence, meta.window_size, now_ns, early_due,
                       ready_close_seq);
        check_wake_adopted_tx();
        for (const auto& r : early_due) {
            (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                               r.payload.size, false);
        }
        recycle_retx_items(early_due);
        if (ready_close_seq.has_value()) {
            (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr,
                               0, /*track_flight=*/true);
        } else {
            refresh_timer_Registration();
        }
        return;
    }

    if (meta.protocol == m::CloseSessionRequest) {
        bool reply_close = false;
        bool need_gap_ack = false;
        bool both_closed = false;
        const bool quota_close = (meta.status == kStatusQuotaExhausted);
        // Compute grace duration before locking rx_mu_ so rx_mu_ and tx_mu_ never nest.
        const int64_t close_grace_ns =
            (!is_tcp_ && !quota_close) ? remote_close_grace_ns() : 0;
        {
            std::lock_guard<std::mutex> lock(rx_mu_);
            const uint32_t target_seq =
                remote_close_target_seq_rx_locked(meta.sequence);
            if (is_tcp_ || quota_close ||
                (m::seq32_le(target_seq, next_recv_) && held_.empty())) {
                pending_remote_close_seq_.reset();
                remote_eof_.store(true, std::memory_order_release);
                both_closed = write_closed_.load(std::memory_order_acquire);
                reply_close = true;
            } else {
                if (!pending_remote_close_seq_.has_value()) {
                    remote_close_deadline_ns_ = now_ns + close_grace_ns;
                }
                pending_remote_close_seq_ = target_seq;
                need_gap_ack = true;
            }
        }
        if (reply_close) {
            uint32_t close_resp_seq = 0;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                close_resp_seq = claim_send_seq_tx_locked();
            }
            (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr,
                               0, false);
            rx_cv_.notify_all();
            rx_space_cv_.notify_all();
            tx_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            } else if (has_adopted_target()) {
                flush_adopted_uplink(false);
            }
        } else if (need_gap_ack) {
            (void)send_ack();
            refresh_timer_Registration();
        }
        return;
    }

    if (meta.protocol == m::CloseSessionResponse) {
        bool should_finalize = true;
        if (!is_tcp_) {
            std::lock_guard<std::mutex> lock(tx_mu_);
            should_finalize = close_req_sent_;
        }
        if (should_finalize) {
            finalize_close_session(/*discard_unread=*/false);
        }
        return;
    }

    if (meta.protocol == m::OpenSessionResponse && role_ == Role::Client) {
        if (open_resp_received_.load(std::memory_order_acquire)) {
            if (!is_tcp_ && meta.status == 0 && meta.sequence == 0) {
                (void)send_ack();
            }
            return;
        }
        if (meta.status != 0) {
            open_status_.store(meta.status, std::memory_order_relaxed);
            aborted_.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(rx_mu_);
            }
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
            }
        } else {
            {
                std::lock_guard<std::mutex> lock(rx_mu_);
                bool imm = false;
                uint32_t added = 0;
                push_ordered_rx_locked(meta.sequence, payload, payload_len, imm, added);
            }
            if (!open_resp_received_.exchange(true, std::memory_order_acq_rel)) {
                std::lock_guard<std::mutex> lock(tx_mu_);
                Flight f0;
                if (flights_.erase(0, &f0)) {
                    atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                               std::memory_order_release);
                    if (inflight_bytes_ >= f0.wire_bytes) {
                        inflight_bytes_ -= f0.wire_bytes;
                    } else {
                        inflight_bytes_ = 0;
                    }
                    f0.wire_slab.reset();
                    tx_slab_pool_.recycle(std::move(f0.payload));
                }
                rearm_tlp_tx_locked(now_ns);
            }
        }
        rx_cv_.notify_all();
        tx_cv_.notify_all();
        if (!is_tcp_) (void)send_ack();
        return;
    }

    if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
        std::lock_guard<std::mutex> lock(rx_mu_);
        bool imm = false;
        uint32_t added = 0;
        push_ordered_rx_locked(meta.sequence, payload, payload_len, imm, added);
        return;
    }

    if (m::is_data_protocol(meta.protocol)) {
        bool opened_early = false;
        RetxVec early_due;
        std::optional<uint32_t> ready_close_seq;

        if (!is_tcp_) {
            const uint32_t cur_next =
                atomic_next_recv_.load(std::memory_order_acquire);
            const bool pending_client_open =
                role_ == Role::Client &&
                !open_resp_received_.load(std::memory_order_acquire);
            if (pending_client_open && cur_next == 0 && meta.sequence == 0) {
                // Sequence 0 on UDP server-to-client belongs to OpenSessionResponse.
                return;
            }
            const bool early_client_data =
                pending_client_open && cur_next == 0 && meta.sequence > 0 &&
                meta.sequence <= kDefaultWindow &&
                (meta.protocol == m::DataServerToClient ||
                 meta.protocol == m::DataServerToClientLowEntropy);
            if (!early_client_data) {
                const uint32_t fwd_off = meta.sequence - cur_next;
                const uint32_t back_dist = cur_next - meta.sequence;
                if (fwd_off >= kDefaultWindow && back_dist > kDefaultWindow) {
                    return;
                }
            }
            if (pending_client_open &&
                (meta.protocol == m::DataServerToClient ||
                 meta.protocol == m::DataServerToClientLowEntropy)) {
                {
                    std::lock_guard<std::mutex> lock(rx_mu_);
                    if (next_recv_ == 0 && meta.sequence > 0 &&
                        meta.sequence <= kDefaultWindow) {
                        // OpenSessionResponse carries 0 payload bytes at sequence 0;
                        // advance past sequence 0 even when segments 1..N arrive reordered.
                        next_recv_ = 1;
                        m::PacketBuf ready;
                        while (held_.pop_ready(next_recv_, ready)) {
                            if (!ready.empty()) {
                                append_to_reader_or_pipe_rx_locked(
                                    ready.data.get(), ready.size);
                            }
                            rx_slab_pool_.recycle(std::move(ready));
                            ++next_recv_;
                        }
                        atomic_next_recv_.store(next_recv_,
                                                std::memory_order_release);
                        refresh_advertised_window_locked();
                    }
                }
                open_status_.store(0, std::memory_order_relaxed);
                if (!open_resp_received_.exchange(true, std::memory_order_acq_rel)) {
                    std::lock_guard<std::mutex> lock(tx_mu_);
                    Flight f0;
                    if (flights_.erase(0, &f0)) {
                        atomic_flight_count_.store(
                            static_cast<uint32_t>(flights_.size()),
                            std::memory_order_release);
                        if (inflight_bytes_ >= f0.wire_bytes) {
                            inflight_bytes_ -= f0.wire_bytes;
                        } else {
                            inflight_bytes_ = 0;
                        }
                        f0.wire_slab.reset();
                        tx_slab_pool_.recycle(std::move(f0.payload));
                    }
                    rearm_tlp_tx_locked(now_ns);
                }
                opened_early = true;
            }
            acknowledge_tx(meta.unack_sequence, meta.window_size, now_ns,
                           early_due, ready_close_seq);
            check_wake_adopted_tx();
        }

        bool immediate_ack = false;
        uint32_t in_order_added = 0;
        bool close_completed = false;
        bool both_closed = false;
        bool adopted_win_update = false;
        bool reset_stalled_tcp_stream = false;
        AdoptedTargetCallbacks adopted_fatal_cb{};
        {
            std::unique_lock<std::mutex> lock(rx_mu_);
            if (is_tcp_ && payload_len > 0 &&
                pipe_.size() + tcp_direct_bytes_ >= kMaxPipeBytes) {
                if (tcp_direct_iov_cnt_ > 0) {
                    materialize_tcp_direct_to_pipe_rx_locked();
                }
                auto link_sp = link_.lock();
                const bool muxed =
                    link_sp && link_sp->approx_open_session_count() > 1;
                ++rx_space_waiters_;
                struct RxSpaceWaitGuard {
                    uint32_t* w;
                    ~RxSpaceWaitGuard() { --(*w); }
                } wg{&rx_space_waiters_};

                if (!tcp_rx_stalled_) {
                    const uint64_t snap = rx_consumed_bytes_;
                    const auto soft_wait = muxed ? std::chrono::milliseconds(5)
                                                 : std::chrono::milliseconds(20);
                    rx_space_cv_.wait_for(lock, soft_wait, [&] {
                        return pipe_.size() < kMaxPipeBytes || is_closed() ||
                               aborted_.load(std::memory_order_acquire) ||
                               remote_eof_.load(std::memory_order_acquire);
                    });
                    if (pipe_.size() >= kMaxPipeBytes &&
                        rx_consumed_bytes_ == snap) {
                        tcp_rx_stalled_ = true;
                    }
                }

                while (!is_closed() &&
                       !aborted_.load(std::memory_order_acquire) &&
                       !remote_eof_.load(std::memory_order_acquire) &&
                       pipe_.size() + payload_len > kMaxTcpHardPipeBytes) {
                    const uint64_t snap = rx_consumed_bytes_;
                    const auto hard_wait = muxed ? std::chrono::milliseconds(50)
                                                 : std::chrono::milliseconds(150);
                    rx_space_cv_.wait_for(lock, hard_wait, [&] {
                        return pipe_.size() + payload_len <=
                                   kMaxTcpHardPipeBytes ||
                               is_closed() ||
                               aborted_.load(std::memory_order_acquire) ||
                               remote_eof_.load(std::memory_order_acquire);
                    });
                    if (pipe_.size() + payload_len > kMaxTcpHardPipeBytes &&
                        rx_consumed_bytes_ == snap) {
                        reset_stalled_tcp_stream = true;
                        break;
                    }
                }

                if (reset_stalled_tcp_stream || is_closed() ||
                    aborted_.load(std::memory_order_acquire) ||
                    remote_eof_.load(std::memory_order_acquire)) {
                    lock.unlock();
                    recycle_retx_items(early_due);
                    if (reset_stalled_tcp_stream) {
                        abort_session();
                    }
                    return;
                }
            }
            push_ordered_rx_locked(meta.sequence, payload, payload_len,
                                   immediate_ack, in_order_added,
                                   /*defer_notify=*/in_udp_batch,
                                   &adopted_win_update, &adopted_fatal_cb,
                                   plain_in_wire_buf);
            if (pending_remote_close_seq_.has_value()) {
                const uint32_t target =
                    remote_close_target_seq_rx_locked(*pending_remote_close_seq_);
                pending_remote_close_seq_ = target;
                if (m::seq32_le(target, next_recv_) && held_.empty()) {
                    pending_remote_close_seq_.reset();
                    remote_eof_.store(true, std::memory_order_release);
                    both_closed = write_closed_.load(std::memory_order_acquire);
                    close_completed = true;
                }
            }
        }

        if (adopted_win_update) {
            (void)send_ack();
        }
        if (adopted_fatal_cb.on_session_closed) {
            adopted_fatal_cb.on_session_closed(adopted_fatal_cb.shard,
                                               adopted_fatal_cb.entry_id);
        }

        if (opened_early) {
            rx_cv_.notify_all();
            tx_cv_.notify_all();
        }
        for (const auto& r : early_due) {
            (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                               r.payload.size, false);
        }
        recycle_retx_items(early_due);
        if (ready_close_seq.has_value()) {
            (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr,
                               0, /*track_flight=*/true);
        }

        if (close_completed) {
            uint32_t close_resp_seq = 0;
            {
                std::lock_guard<std::mutex> lock(tx_mu_);
                close_resp_seq = claim_send_seq_tx_locked();
            }
            (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr,
                               0, false);
            rx_cv_.notify_all();
            rx_space_cv_.notify_all();
            if (both_closed) {
                close_session(true, /*discard_unread=*/false);
            } else if (has_adopted_target()) {
                flush_adopted_uplink(false);
            }
        } else if (!is_tcp_) {
            if (in_order_added > 0) {
                unacked_rx_pkts_.fetch_add(in_order_added, std::memory_order_relaxed);
            }
            if (in_udp_batch) {
                if (immediate_ack) {
                    force_immediate_ack_.store(true, std::memory_order_relaxed);
                }
            } else {
                if (immediate_ack ||
                    unacked_rx_pkts_.load(std::memory_order_relaxed) >= 2) {
                    (void)send_ack();
                } else if (delayed_ack_deadline_ns_.load(
                               std::memory_order_relaxed) == 0) {
                    delayed_ack_deadline_ns_.store(now_ns + kDelayedAckNs,
                                                   std::memory_order_relaxed);
                    refresh_timer_Registration();
                }
            }
        }
    }
}

void MieruSession::on_timer_fired(int64_t now_ns) {
    if (is_tcp_ || is_closed()) return;

    const int64_t dack = delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    bool fire_delayed_ack =
        (dack > 0 && now_ns >= dack &&
         unacked_rx_pkts_.load(std::memory_order_relaxed) > 0);

    bool expired_remote_close = false;
    bool both_closed_on_expire = false;
    {
        std::lock_guard<std::mutex> lock(rx_mu_);
        if (pending_remote_close_seq_.has_value() &&
            now_ns >= remote_close_deadline_ns_) {
            const uint32_t target =
                remote_close_target_seq_rx_locked(*pending_remote_close_seq_);
            if (!m::seq32_le(target, next_recv_)) {
                aborted_.store(true, std::memory_order_release);
            }
            pending_remote_close_seq_.reset();
            remote_eof_.store(true, std::memory_order_release);
            both_closed_on_expire = write_closed_.load(std::memory_order_acquire);
            expired_remote_close = true;
        }
    }

    RetxVec due;
    std::optional<uint32_t> ready_close_seq;
    bool finalize_close = false;
    bool expired_idle = false;
    bool send_zw_probe = false;
    bool give_up = false;
    uint32_t close_resp_seq = 0;

    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (expired_remote_close) {
            close_resp_seq = claim_send_seq_tx_locked();
        } else if (!closing_ &&
                   now_ns - last_activity_ns_.load(std::memory_order_relaxed) >=
                       udp_session_idle_ns_) {
            aborted_.store(true, std::memory_order_release);
            expired_idle = true;
        } else {
            if (closing_ && !close_req_sent_ && pending_close_req_seq_.has_value() &&
                flights_.empty() && pending_tx_ == 0) {
                close_req_sent_ = true;
                ready_close_seq = *pending_close_req_seq_;
            } else if (closing_ && close_req_sent_ && flights_.empty()) {
                finalize_close = true;
            }
            if (peer_window_ == 0 &&
                (tx_waiters_ > 0 ||
                 tx_reactor_paused_.load(std::memory_order_relaxed)) &&
                !closing_ &&
                now_ns - last_zw_probe_ns_ >= 300'000'000LL) {
                last_zw_probe_ns_ = now_ns;
                send_zw_probe = true;
            }
            if (role_ == Role::Client && !closing_ && flights_.empty()) {
                static constexpr int64_t kClientUdpKeepaliveNs = 5'000'000'000LL;
                const int64_t ref_ns = std::max(
                    last_activity_ns_.load(std::memory_order_relaxed),
                    last_keepalive_probe_ns_);
                if (now_ns - ref_ns >= kClientUdpKeepaliveNs) {
                    last_keepalive_probe_ns_ = now_ns;
                    send_zw_probe = true;
                }
            }

            const int64_t base_rto_ns = base_rto_ns_tx_locked();
            flights_.for_each([&](uint32_t seq, Flight& fl) {
                if (now_ns - fl.sent_at_ns < fl.rto_ns) return true;
                if (fl.protocol == m::CloseSessionRequest) {
                    if (fl.tx_count >= kCloseRequestTxLimit) {
                        finalize_close = true;
                        return false;
                    }
                    fl.ack_count = 0;
                    fl.tx_count += 1;
                    fl.sent_at_ns = now_ns;
                    fl.rto_ns = packet_tx_timeout_ns(base_rto_ns, fl.tx_count);
                    due.push_back(RetxItem{seq, fl.protocol, fl.fragment,
                                           m::PacketBuf{}});
                    return true;
                }
                if (fl.tx_count >= kTxCountLimit) {
                    give_up = true;
                    return false;
                }
                if (closing_ && fl.tx_count >= kCloseDataTxLimit &&
                    now_ns - last_close_progress_ns_ >= kCloseDrainStallNs) {
                    finalize_close = true;
                    return false;
                }
                m::PacketBuf retx_pay;
                if (!materialize_retx_payload_tx_locked(fl, retx_pay)) {
                    return true;
                }
                fl.ack_count = 0;
                fl.tx_count += 1;
                fl.sent_at_ns = now_ns;
                fl.rto_ns = packet_tx_timeout_ns(base_rto_ns, fl.tx_count);
                bbr_.on_timeout();
                due.push_back(
                    RetxItem{seq, fl.protocol, fl.fragment, std::move(retx_pay)});
                return true;
            });

            // RFC 8985 RACK-TLP: if no RTO fired yet and PTO elapsed on tail flight,
            // emit a single Tail Loss Probe without penalizing consecutive RTO count.
            if (due.empty() && !finalize_close && !give_up && tlp_armed_ &&
                now_ns >= tlp_deadline_ns_) {
                uint32_t top_seq = 0;
                if (Flight* top = flights_.highest_occupied(&top_seq);
                    top && top->protocol != m::CloseSessionRequest &&
                    !top->tlp_probed) {
                    m::PacketBuf probe_pay;
                    if (materialize_retx_payload_tx_locked(*top, probe_pay)) {
                        tlp_armed_ = false;
                        tlp_deadline_ns_ = 0;
                        top->tlp_probed = true;
                        due.push_back(RetxItem{top_seq, top->protocol,
                                               top->fragment,
                                               std::move(probe_pay)});
                    } else {
                        tlp_deadline_ns_ = now_ns + 1'000'000LL;
                    }
                } else {
                    tlp_armed_ = false;
                    tlp_deadline_ns_ = 0;
                }
            }
        }
    }

    if (finalize_close || expired_idle) {
        recycle_retx_items(due);
        finalize_close_session(/*discard_unread=*/expired_idle);
        return;
    }
    if (expired_remote_close) {
        recycle_retx_items(due);
        (void)emit_segment(m::CloseSessionResponse, close_resp_seq, 0, nullptr, 0,
                           false);
        rx_cv_.notify_all();
        rx_space_cv_.notify_all();
        if (both_closed_on_expire) {
            close_session(true, /*discard_unread=*/false);
        } else if (has_adopted_target()) {
            flush_adopted_uplink(false);
        }
        return;
    }
    if (give_up) {
        recycle_retx_items(due);
        aborted_.store(true, std::memory_order_release);
        finalize_close_session(/*discard_unread=*/true);
        return;
    }
    if (fire_delayed_ack || send_zw_probe) {
        (void)send_ack();
    }
    if (ready_close_seq.has_value()) {
        (void)emit_segment(m::CloseSessionRequest, *ready_close_seq, 0, nullptr, 0,
                           /*track_flight=*/true);
    }
    for (const auto& r : due) {
        (void)emit_segment(r.proto, r.seq, r.frag, r.payload.data.get(),
                           r.payload.size, false);
    }
    recycle_retx_items(due);
}

}  // namespace kerlico::mieru_internal
