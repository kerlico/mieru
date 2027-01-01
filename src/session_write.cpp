#include "link.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

bool MieruSession::emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                                const uint8_t* payload, size_t payload_len,
                                bool track_flight) {
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    LowEntropyTxSpec le{};
    const bool use_le =
        (low_mode != 0 && m::is_data_protocol(proto) && payload_len > 0);
    size_t wire_pay_len = payload_len;
    if (use_le) {
        const auto enc_opt = m::low_entropy_encoded_len(payload_len, low_mode);
        if (!enc_opt.has_value()) return false;
        le.mode = low_mode;
        le.mask = m::default_low_entropy_half_mask(low_mode);
        le.rot = 0;
        le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
        le.encoded_len = *enc_opt;
        wire_pay_len = le.encoded_len;
    }

    SegmentPadding pad;
    choose_padding(is_tcp_, mtu_, wire_pay_len, m::is_session_protocol(proto),
                   pad, traffic_pattern_.expand_session_padding);

    const int64_t now_ns = steady_now_ns();
    last_activity_ns_.store(now_ns, std::memory_order_relaxed);
    const uint64_t now_unix_sec = unix_now_at(now_ns);
    const uint32_t now_min = static_cast<uint32_t>(now_unix_sec / 60);
    auto tx_ke = current_tx_key_entry(now_unix_sec);

    uint8_t meta32[m::METADATA_LEN];
    if (m::is_session_protocol(proto)) {
        m::SessionMetadata sm;
        sm.protocol = proto;
        sm.timestamp_minutes = now_min;
        sm.session_id = session_id_;
        sm.sequence = seq;
        sm.status = 0;
        sm.payload_length = static_cast<uint16_t>(payload_len);
        sm.suffix_length = pad.suffix_len;
        m::encode_session_metadata_to(sm, meta32);
    } else if (use_le) {
        m::DataMetadata dm;
        dm.protocol = low_entropy_data_proto(proto);
        dm.timestamp_minutes = now_min;
        dm.session_id = session_id_;
        dm.sequence = seq;
        dm.unack_sequence = atomic_next_recv_.load(std::memory_order_acquire);
        dm.window_size = atomic_adv_win_.load(std::memory_order_relaxed);
        dm.fragment_number = fragment;
        dm.prefix_length = pad.prefix_len;
        dm.payload_length = le.encoded_len;
        dm.suffix_length = pad.suffix_len;
        dm.low_entropy_mode = le.mode;
        dm.low_entropy_mask = le.mask;
        dm.extracted_length = static_cast<uint16_t>(payload_len);
        dm.mask_rotation = le.rot;
        m::encode_data_metadata_to(dm, meta32);
        if (!is_tcp_) {
            unacked_rx_pkts_.store(0, std::memory_order_relaxed);
            delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
            force_immediate_ack_.store(false, std::memory_order_relaxed);
        }
    } else {
        encode_plain_data_meta32(
            proto, now_min, session_id_, seq,
            atomic_next_recv_.load(std::memory_order_acquire),
            atomic_adv_win_.load(std::memory_order_relaxed), fragment,
            pad.prefix_len, static_cast<uint16_t>(payload_len), pad.suffix_len,
            meta32);

        // Piggyback ACK cancellation: outgoing Data* or Ack* carries current
        // `unack_sequence` & `window_size`, so any pending standalone ACK is satisfied.
        if (!is_tcp_) {
            unacked_rx_pkts_.store(0, std::memory_order_relaxed);
            delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
            force_immediate_ack_.store(false, std::memory_order_relaxed);
        }
    }

    bool need_timer_refresh = false;
    if (track_flight && !is_tcp_) {
        std::lock_guard<std::mutex> lock(tx_mu_);
        const bool was_empty = flights_.empty();
        const size_t wire_bytes =
            m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + pad.prefix_len +
            (payload_len > 0 ? (wire_pay_len + m::TAG_LEN) : 0) + pad.suffix_len;
        Flight f;
        f.protocol = proto;
        f.fragment = fragment;
        f.sealed_key = tx_ke;
        if (payload_len > 0) {
            f.payload = tx_slab_pool_.copy_from(payload, payload_len);
        }
        f.wire_bytes = wire_bytes;
        f.sent_at_ns = now_ns;
        f.rto_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(), 1);
        f.tx_count = 1;
        f.ack_count = 0;
        f.tlp_probed = false;
        f.bbr_stamp = bbr_.on_send(ns_to_steady(now_ns), inflight_bytes_, wire_bytes);
        if (flights_.insert(seq, std::move(f)) != nullptr) {
            inflight_bytes_ += wire_bytes;
        }
        atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                   std::memory_order_release);
        rearm_tlp_tx_locked(now_ns);
        const int64_t cur_sched = scheduled_deadline_ns();
        const int64_t cand_dl =
            (tlp_armed_ && tlp_deadline_ns_ > 0) ? tlp_deadline_ns_ : (now_ns + f.rto_ns);
        if (was_empty || cur_sched == INT64_MAX || cand_dl + 500'000 < cur_sched) {
            need_timer_refresh = true;
        }
    }

    const auto st = link->send_wire_segment(*this, tx_ke, meta32, pad, payload,
                                            payload_len,
                                            use_le ? &le : nullptr);
    if (st == MieruLink::SendStatus::Transient && !is_tcp_) {
        if (need_timer_refresh) refresh_timer_Registration();
        return true;
    }
    if (st != MieruLink::SendStatus::Ok) {
        if (track_flight && !is_tcp_) {
            std::lock_guard<std::mutex> lock(tx_mu_);
            Flight erased;
            if (flights_.erase(seq, &erased)) {
                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                if (inflight_bytes_ >= erased.wire_bytes) {
                    inflight_bytes_ -= erased.wire_bytes;
                } else {
                    inflight_bytes_ = 0;
                }
                tx_slab_pool_.recycle(std::move(erased.payload));
                rearm_tlp_tx_locked(now_ns);
            }
        }
        return false;
    }
    if (need_timer_refresh) {
        refresh_timer_Registration();
    }
    return true;
}

bool MieruSession::send_open(uint8_t proto, const uint8_t* payload,
                             size_t payload_len) {
    if (payload_len > m::SESSION_PAYLOAD_MAX) return false;
    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    uint32_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        seq = claim_send_seq_tx_locked();
    }
    return emit_segment(proto, seq, 0, payload, payload_len, true);
}

bool MieruSession::send_ack() {
    unacked_rx_pkts_.store(0, std::memory_order_relaxed);
    delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
    force_immediate_ack_.store(false, std::memory_order_relaxed);
    if (is_tcp_ || is_closed()) return true;
    if (role_ == Role::Client &&
        !open_resp_received_.load(std::memory_order_acquire)) {
        return true;
    }
    const uint32_t ns = next_send_.load(std::memory_order_relaxed);
    const uint32_t seq = (ns > 0) ? (ns - 1) : 0;
    const uint8_t proto =
        (role_ == Role::Client) ? m::AckClientToServer : m::AckServerToClient;
    return emit_segment(proto, seq, 0, nullptr, 0, false);
}

bool MieruSession::flush_batch_ack(int64_t now_ns, bool& out_deferred_uplink,
                                   bool* out_ready_uplink) {
    out_deferred_uplink = false;
    if (out_ready_uplink) *out_ready_uplink = false;
    if (is_tcp_ || is_closed()) return false;
    if (rx_pending_batch_notify_.exchange(false, std::memory_order_relaxed)) {
        if (has_adopted_target_.load(std::memory_order_acquire)) {
            const bool is_streaming =
                (prev_udp_data_batch_ns > 0 &&
                 (now_ns - prev_udp_data_batch_ns) <= kUdpUplinkBurstGapNs);
            prev_udp_data_batch_ns = now_ns;
            const bool expired_existing =
                (in_reactor_uplink_coalesce &&
                 now_ns >= uplink_coalesce_deadline_ns);
            if (!expired_existing &&
                should_defer_adopted_udp_uplink(is_streaming)) {
                out_deferred_uplink = true;
            } else {
                in_reactor_uplink_coalesce = false;
                if (out_ready_uplink) {
                    *out_ready_uplink = true;
                } else {
                    flush_adopted_uplink(false);
                }
            }
        } else {
            rx_cv_.notify_all();
        }
    }
    const bool immediate =
        force_immediate_ack_.exchange(false, std::memory_order_relaxed);
    const uint32_t unacked = unacked_rx_pkts_.load(std::memory_order_relaxed);
    // After sequence 64 the acknowledgment threshold rises from 2 to 16.
    // The delayed ACK deadline still bounds the wait to 1.5 ms.
    const uint32_t ack_thresh =
        (atomic_next_recv_.load(std::memory_order_relaxed) > 64) ? 16u : 2u;
    if (immediate || unacked >= ack_thresh) {
        (void)send_ack();
        return false;
    }
    if (unacked > 0) {
        if (delayed_ack_deadline_ns_.load(std::memory_order_relaxed) == 0) {
            delayed_ack_deadline_ns_.store(now_ns + kDelayedAckNs,
                                           std::memory_order_relaxed);
        }
        return true;
    }
    return false;
}

bool MieruSession::write_app(const uint8_t* data, size_t len,
                             const std::atomic<bool>* cancel_flag) {
    if (len == 0) return true;
    auto is_cancelled = [&]() noexcept {
        return cancel_flag != nullptr &&
               cancel_flag->load(std::memory_order_acquire);
    };
    if (is_cancelled()) return false;
    if (!is_tcp_ && role_ == Role::Client) {
        if (!wait_open_response(kHandshakeTimeout)) return false;
    }
    if (is_cancelled()) return false;
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    const uint8_t proto =
        (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;

    if (is_tcp_) return write_tcp_locked(*link, data, len, proto, cancel_flag);
    return write_udp_locked(*link, data, len, proto, UdpWriteMode::WaitForWindow, cancel_flag);
}

bool MieruSession::write_tcp_locked(MieruLink& link, const uint8_t* data, size_t len,
                                    uint8_t proto, const std::atomic<bool>* cancel_flag) {
    auto is_cancelled = [&]() noexcept {
        return cancel_flag != nullptr &&
               cancel_flag->load(std::memory_order_acquire);
    };
    static constexpr size_t kMaxTcpBatchSegs = 8;
    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    const size_t max_tcp_frag = max_fragment_payload(true, mtu_, low_mode);
    const uint32_t low_mask = m::default_low_entropy_half_mask(low_mode);
    MieruLink::TcpSegmentSpec specs[kMaxTcpBatchSegs];
    size_t pos = 0;
    while (pos < len) {
        const size_t rem_bytes = len - pos;
        const size_t batch_cnt = std::min<size_t>(
            kMaxTcpBatchSegs,
            (rem_bytes + max_tcp_frag - 1) / max_tcp_frag);
        uint32_t base_seq = 0;
        {
            std::lock_guard<std::mutex> lock(tx_mu_);
            if (is_cancelled() || is_closed() ||
                aborted_.load(std::memory_order_acquire) ||
                write_closed_.load(std::memory_order_acquire)) {
                return false;
            }
            base_seq = claim_send_seq_tx_locked(
                static_cast<uint32_t>(batch_cnt));
        }
        const int64_t now_ns = steady_now_ns();
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        const uint32_t now_min = minutes_now_at(now_ns);
        const uint32_t unack =
            atomic_next_recv_.load(std::memory_order_acquire);
        const uint16_t win =
            atomic_adv_win_.load(std::memory_order_relaxed);
        for (size_t b = 0; b < batch_cnt; ++b) {
            const size_t chunk_len = std::min(max_tcp_frag, len - pos);
            auto& sp = specs[b];
            sp.hint = &user_hint_;
            if (low_mode != 0) {
                const auto enc_opt =
                    m::low_entropy_encoded_len(chunk_len, low_mode);
                if (!enc_opt.has_value()) return false;
                sp.le.mode = low_mode;
                sp.le.mask = low_mask;
                sp.le.rot = 0;
                sp.le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
                sp.le.encoded_len = *enc_opt;
                choose_padding(true, mtu_, sp.le.encoded_len, false, sp.pad);
                m::DataMetadata dm;
                dm.protocol = low_entropy_data_proto(proto);
                dm.timestamp_minutes = now_min;
                dm.session_id = session_id_;
                dm.sequence = base_seq + static_cast<uint32_t>(b);
                dm.unack_sequence = unack;
                dm.window_size = win;
                dm.fragment_number = 0;
                dm.prefix_length = sp.pad.prefix_len;
                dm.payload_length = sp.le.encoded_len;
                dm.suffix_length = sp.pad.suffix_len;
                dm.low_entropy_mode = sp.le.mode;
                dm.low_entropy_mask = sp.le.mask;
                dm.extracted_length = static_cast<uint16_t>(chunk_len);
                dm.mask_rotation = sp.le.rot;
                m::encode_data_metadata_to(dm, sp.meta32);
            } else {
                sp.le = LowEntropyTxSpec{};
                choose_padding(true, mtu_, chunk_len, false, sp.pad);
                encode_plain_data_meta32(
                    proto, now_min, session_id_,
                    base_seq + static_cast<uint32_t>(b), unack, win, 0,
                    sp.pad.prefix_len, static_cast<uint16_t>(chunk_len),
                    sp.pad.suffix_len, sp.meta32);
            }
            sp.payload = data + pos;
            sp.payload_len = chunk_len;
            pos += chunk_len;
        }
        if (link.send_tcp_batch(specs, batch_cnt) !=
            MieruLink::SendStatus::Ok) {
            return false;
        }
    }
    return true;
}

// The wait releases tx_mu_ while blocked. Check cancellation and closure
// after each wake before claiming sequence numbers for this batch.
size_t MieruSession::wait_for_udp_window(std::unique_lock<std::mutex>& lock,
                                         size_t pending, size_t bytes, size_t max_frag,
                                         uint8_t low_mode, const std::atomic<bool>* cancel_flag) {
    const auto stopped = [&] {
        return (cancel_flag && cancel_flag->load(std::memory_order_acquire)) ||
               is_closed() || aborted_.load(std::memory_order_acquire) ||
               write_closed_.load(std::memory_order_acquire);
    };
    const auto window = [&] {
        return std::max<size_t>(1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
    };
    if (peer_window_ == 0 && !stopped()) {
        // Arm the 300ms zero-window probe timer outside tx_mu_ before waiting.
        lock.unlock();
        refresh_timer_Registration();
        lock.lock();
    }
    if (!tx_cv_.wait_for(lock, std::chrono::seconds(15), [&] {
            return stopped() || (peer_window_ != 0 && flights_.size() < window());
        }) || stopped()) {
        return 0;
    }

    const size_t effective = window();
    const size_t available = flights_.size() < effective ? effective - flights_.size() : 1;
    const size_t claim = std::min(pending, available);
    size_t wire_bytes = 0;
    for (size_t i = 0; i < claim; ++i) {
        const size_t chunk = std::min(max_frag, bytes - i * max_frag);
        wire_bytes += m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                      approx_low_entropy_wire_len(chunk, low_mode) + m::TAG_LEN + 12;
    }

    const auto now = std::chrono::steady_clock::now();
    const auto send_at = bbr_.reserve_pacing_slot(now, wire_bytes);
    if (send_at > now + std::chrono::microseconds(kPacingBurstQuantumUs)) {
        tx_cv_.wait_until(lock, send_at, stopped);
    }
    return stopped() ? 0 : claim;
}

// ACKs can retire individual flights while the batch is being submitted.
void MieruSession::rollback_udp_batch(const uint32_t* seqs, size_t count, int64_t batch_now_ns) {
    std::lock_guard<std::mutex> lock(tx_mu_);
    for (size_t b = 0; b < count; ++b) {
        Flight erased;
        if (flights_.erase(seqs[b], &erased)) {
            if (inflight_bytes_ >= erased.wire_bytes) {
                inflight_bytes_ -= erased.wire_bytes;
            } else {
                inflight_bytes_ = 0;
            }
            erased.wire_slab.reset();
            tx_slab_pool_.recycle(std::move(erased.payload));
        }
    }
    atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                               std::memory_order_release);
    rearm_tlp_tx_locked(batch_now_ns);
}

bool MieruSession::write_udp_locked(MieruLink& link, const uint8_t* data, size_t len,
                                    uint8_t proto, UdpWriteMode mode,
                                    const std::atomic<bool>* cancel_flag) {
    const uint8_t low_mode = traffic_pattern_.low_entropy_mode;
    const uint32_t low_mask = m::default_low_entropy_half_mask(low_mode);
    const size_t max_frag = max_fragment_payload(false, mtu_, low_mode);
    const size_t max_pdu = std::min<size_t>(m::DATA_FRAGMENT_MAX, max_frag * 256);
    MieruLink::UdpSegmentSpec udp_specs[MieruLink::kMaxUdpTxBatch];
    std::array<m::RefWireSlabHandle, MieruLink::kMaxUdpTxBatch> pre_slabs{};
    uint32_t claimed_seqs[MieruLink::kMaxUdpTxBatch];
    const auto& wpool = link.wire_slab_pool();
    size_t pos = 0;
    while (pos < len) {
        const size_t pdu_len = std::min(max_pdu, len - pos);
        const size_t frag_count = (pdu_len + max_frag - 1) / max_frag;
        size_t frag_idx = 0;
        while (frag_idx < frag_count) {
            const size_t max_possible =
                std::min(frag_count - frag_idx, MieruLink::kMaxUdpTxBatch);
            m::acquire_wire_slabs(wpool, pre_slabs.data(), max_possible);

            size_t claim = 0;
            bool need_timer_refresh = false;
            int64_t batch_now_ns = 0;
            std::shared_ptr<const WindowKeyEntry> batch_tx_ke;
            {
                std::unique_lock<std::mutex> lock(tx_mu_);
                // A reactor must never wait for the send window. Charge its
                // actual byte count to the pacer after framing.
                const bool waiting = mode == UdpWriteMode::WaitForWindow;
                struct WaitGuard {
                    uint32_t* waiters;
                    ~WaitGuard() { if (waiters) --*waiters; }
                } guard{waiting ? &tx_waiters_ : nullptr};
                if (waiting) {
                    ++tx_waiters_;
                    claim = wait_for_udp_window(lock, max_possible, pdu_len - frag_idx * max_frag,
                                                max_frag, low_mode, cancel_flag);
                } else if (!is_closed() && !aborted_.load(std::memory_order_acquire) &&
                           !write_closed_.load(std::memory_order_acquire)) {
                    claim = max_possible;
                }
                if (claim == 0) {
                    for (size_t z = 0; z < max_possible; ++z) pre_slabs[z].reset();
                    return false;
                }

                batch_now_ns = steady_now_ns();
                last_activity_ns_.store(batch_now_ns, std::memory_order_relaxed);
                const uint64_t batch_unix_sec = unix_now_at(batch_now_ns);
                const uint32_t now_min = static_cast<uint32_t>(batch_unix_sec / 60);
                batch_tx_ke = current_tx_key_entry(batch_unix_sec);
                const uint32_t unack = atomic_next_recv_.load(std::memory_order_acquire);
                const uint16_t win = atomic_adv_win_.load(std::memory_order_relaxed);

                unacked_rx_pkts_.store(0, std::memory_order_relaxed);
                delayed_ack_deadline_ns_.store(0, std::memory_order_relaxed);
                force_immediate_ack_.store(false, std::memory_order_relaxed);

                const bool was_empty = flights_.empty();
                const int64_t rto1_ns = packet_tx_timeout_ns(base_rto_ns_tx_locked(), 1);
                const auto steady_tp = ns_to_steady(batch_now_ns);

                const uint32_t base_seq =
                    claim_send_seq_tx_locked(static_cast<uint32_t>(claim));
                size_t batch_wire_bytes = 0;
                for (size_t b = 0; b < claim; ++b) {
                    const size_t c_off = pos + (frag_idx + b) * max_frag;
                    const size_t c_len = std::min(max_frag, pos + pdu_len - c_off);
                    const uint8_t f_num =
                        static_cast<uint8_t>(frag_count - 1 - (frag_idx + b));
                    const uint32_t seq = base_seq + static_cast<uint32_t>(b);
                    claimed_seqs[b] = seq;

                    auto& sp = udp_specs[b];
                    Flight f;
                    size_t wire_pay_len = c_len;
                    if (low_mode != 0) {
                        const auto enc_opt =
                            m::low_entropy_encoded_len(c_len, low_mode);
                        sp.le.mode = low_mode;
                        sp.le.mask = low_mask;
                        sp.le.rot = 0;
                        sp.le.pad_bit = traffic_pattern_.low_entropy_padding_bit;
                        sp.le.encoded_len = enc_opt.value_or(0);
                        wire_pay_len = sp.le.encoded_len;
                        choose_padding(false, mtu_, wire_pay_len, false, sp.pad);
                        m::DataMetadata dm;
                        dm.protocol = low_entropy_data_proto(proto);
                        dm.timestamp_minutes = now_min;
                        dm.session_id = session_id_;
                        dm.sequence = seq;
                        dm.unack_sequence = unack;
                        dm.window_size = win;
                        dm.fragment_number = f_num;
                        dm.prefix_length = sp.pad.prefix_len;
                        dm.payload_length = sp.le.encoded_len;
                        dm.suffix_length = sp.pad.suffix_len;
                        dm.low_entropy_mode = sp.le.mode;
                        dm.low_entropy_mask = sp.le.mask;
                        dm.extracted_length = static_cast<uint16_t>(c_len);
                        dm.mask_rotation = sp.le.rot;
                        m::encode_data_metadata_to(dm, sp.meta32);
                        f.payload = tx_slab_pool_.copy_from(data + c_off, c_len);
                    } else {
                        sp.le = LowEntropyTxSpec{};
                        choose_padding(false, mtu_, c_len, false, sp.pad);
                        encode_plain_data_meta32(
                            proto, now_min, session_id_, seq, unack, win, f_num,
                            sp.pad.prefix_len, static_cast<uint16_t>(c_len),
                            sp.pad.suffix_len, sp.meta32);
                    }
                    sp.payload = data + c_off;
                    sp.payload_len = c_len;
                    sp.slab = pre_slabs[b];  // Flight retains the same slab for retransmission.

                    const size_t wire_bytes =
                        m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                        sp.pad.prefix_len +
                        (c_len > 0 ? (wire_pay_len + m::TAG_LEN) : 0) +
                        sp.pad.suffix_len;
                    if (!waiting) batch_wire_bytes += wire_bytes;
                    f.protocol = proto;
                    f.fragment = f_num;
                    f.wire_slab = std::move(pre_slabs[b]);
                    f.sealed_key = batch_tx_ke;
                    f.wire_bytes = wire_bytes;
                    f.sent_at_ns = batch_now_ns;
                    f.rto_ns = rto1_ns;
                    f.tx_count = 1;
                    f.ack_count = 0;
                    f.tlp_probed = false;
                    f.bbr_stamp = bbr_.on_send(steady_tp, inflight_bytes_, wire_bytes);
                    if (flights_.insert(seq, std::move(f)) != nullptr) {
                        inflight_bytes_ += wire_bytes;
                    }
                }
                if (!waiting) (void)bbr_.reserve_pacing_slot(steady_tp, batch_wire_bytes);

                atomic_flight_count_.store(static_cast<uint32_t>(flights_.size()),
                                           std::memory_order_release);
                rearm_tlp_tx_locked(batch_now_ns);
                const int64_t cur_sched = scheduled_deadline_ns();
                const int64_t cand_dl =
                    (tlp_armed_ && tlp_deadline_ns_ > 0) ? tlp_deadline_ns_
                                                         : (batch_now_ns + rto1_ns);
                if (was_empty || cur_sched == INT64_MAX ||
                    cand_dl + 500'000 < cur_sched) {
                    need_timer_refresh = true;
                }
            }
            for (size_t z = claim; z < max_possible; ++z) pre_slabs[z].reset();

            const auto st =
                link.send_udp_batch(*this, batch_tx_ke, udp_specs, claim);
            for (size_t b = 0; b < claim; ++b) udp_specs[b].slab.reset();
            if (st == MieruLink::SendStatus::Fatal) {
                rollback_udp_batch(claimed_seqs, claim, batch_now_ns);
                return false;
            }
            if (need_timer_refresh) {
                refresh_timer_Registration();
            }
            frag_idx += claim;
        }
        pos += pdu_len;
    }
    return true;
}

size_t MieruSession::query_downlink_budget_bytes(int64_t& retry_after_ns,
                                                 bool& fatal_out) {
    retry_after_ns = 0;
    fatal_out = false;
    auto link = link_.lock();
    if (!link || !link->is_alive() || is_closed() ||
        aborted_.load(std::memory_order_acquire) ||
        write_closed_.load(std::memory_order_acquire)) {
        fatal_out = true;
        return 0;
    }
    if (is_tcp_) {
        return 262144;
    }
    if (role_ == Role::Client &&
        !open_resp_received_.load(std::memory_order_acquire)) {
        retry_after_ns = 1'000'000LL;
        return 0;
    }
    const size_t max_frag =
        max_fragment_payload(false, mtu_, traffic_pattern_.low_entropy_mode);
    bool need_zw_timer = false;
    size_t budget = 0;
    {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (is_closed() || aborted_.load(std::memory_order_acquire) ||
            write_closed_.load(std::memory_order_acquire)) {
            fatal_out = true;
            return 0;
        }
        const size_t effective_win =
            (peer_window_ == 0)
                ? 0
                : std::max<size_t>(
                      1, std::min<size_t>(peer_window_, bbr_.cwnd_segments()));
        if (flights_.size() >= effective_win) {
            const bool was_paused =
                tx_reactor_paused_.exchange(true, std::memory_order_acq_rel);
            retry_after_ns = 5'000'000LL;
            need_zw_timer =
                (peer_window_ == 0 && !was_paused && flights_.empty());
        } else {
            const auto now_tp = std::chrono::steady_clock::now();
            const auto next_tp = bbr_.peek_next_send_time();
            if (next_tp > now_tp) {
                const int64_t lead_ns =
                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                        next_tp - now_tp)
                        .count();
                if (lead_ns > 400'000LL) {
                    retry_after_ns = lead_ns;
                    return 0;
                }
            }
            // Cap per-burst downlink emission to <= 24 datagrams (~30 KiB, ~0.5 ms
            // pacing quantum) so concurrent streams do not overflow default Linux
            // client `net.core.rmem_max` (212 KiB) over real WAN while retaining
            // full `UDP_SEGMENT` GSO batching.
            size_t avail_segs =
                std::min<size_t>(effective_win - flights_.size(), 24);
            const uint64_t rate_bps = bbr_.pacing_rate_bps_u64();
            if (rate_bps > 0) {
                const size_t wire_per_seg = max_frag + 84;
                const size_t paced_bytes =
                    static_cast<size_t>((rate_bps * 500ULL) / 1'000'000ULL);
                const size_t paced_segs = std::clamp<size_t>(
                    paced_bytes / wire_per_seg, MieruLink::kMaxUdpTxBatch, 24);
                avail_segs = std::min(avail_segs, paced_segs);
            }
            budget = std::min<size_t>(32768, avail_segs * max_frag);
        }
    }
    if (need_zw_timer) {
        refresh_timer_Registration();
    }
    return budget;
}

bool MieruSession::write_app_nonblocking(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    if (is_tcp_) {
        return write_app(data, len);
    }
    auto link = link_.lock();
    if (!link || !link->is_alive()) return false;

    std::lock_guard<std::mutex> wlock(write_serialize_mu_);
    const uint8_t proto =
        (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;
    return write_udp_locked(*link, data, len, proto, UdpWriteMode::Reactor, nullptr);
}

}  // namespace kerlico::mieru_internal
