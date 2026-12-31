#pragma once

#include "users.hpp"
#include "inner_socks.hpp"
#include "bbr.hpp"
#include "uring.hpp"

#include <condition_variable>
#include <sys/uio.h>

namespace kerlico::mieru_internal {

class MieruSession : public std::enable_shared_from_this<MieruSession> {
public:
    MieruSession(std::weak_ptr<MieruLink> link, uint64_t timer_token, Role role,
                 bool is_tcp, uint16_t mtu, uint32_t session_id, PeerKey peer,
                 std::string username, m::UserHintHasher user_hint,
                 std::string user_email, std::weak_ptr<void> user_gen,
                 std::shared_ptr<const WindowKeyEntry> key_entry,
                 std::chrono::milliseconds udp_session_idle = kUdpSessionIdleTimeout,
                 MieruTrafficPattern traffic_pattern = {},
                 std::shared_ptr<UserWindowKeyCache> key_cache = nullptr);

    bool is_tcp() const noexcept { return is_tcp_; }
    std::shared_ptr<MieruLink> carrier_link() const noexcept { return link_.lock(); }
    uint32_t id() const noexcept { return session_id_; }
    uint64_t timer_token() const noexcept { return timer_token_; }
    int64_t scheduled_deadline_ns() const noexcept {
        return scheduled_deadline_ns_.load(std::memory_order_relaxed);
    }
    void set_scheduled_deadline_ns(int64_t dl) noexcept {
        scheduled_deadline_ns_.store(dl, std::memory_order_relaxed);
    }
    const PeerKey& peer() const noexcept { return peer_; }
    const std::string& username() const noexcept { return username_; }
    const m::UserHintHasher& user_hint() const noexcept { return user_hint_; }
    const std::string& user_email() const noexcept { return user_email_; }
    const uint8_t* key_bytes() const noexcept { return key_entry_->key; }
    const std::shared_ptr<const WindowKeyEntry>& key_entry() const noexcept {
        return key_entry_;
    }
    const std::shared_ptr<UserWindowKeyCache>& key_cache() const noexcept {
        return key_cache_;
    }
    std::shared_ptr<const WindowKeyEntry> current_tx_key_entry(
        uint64_t now_unix_sec) const {
        if (!is_tcp_ && key_cache_) {
            const uint64_t win = m::rounded_time_window(now_unix_sec);
            if (key_entry_ && key_entry_->window_sec == win) {
                return key_entry_;
            }
            return key_cache_->get_or_derive(win);
        }
        return key_entry_;
    }
    const m::Aead& aead() const noexcept { return key_entry_->aead; }
    bool key_equals(const uint8_t other[m::KEY_LEN]) const noexcept {
        return key_entry_->key_equals(other);
    }
    bool accepts_packet_key(const WindowKeyEntry& pkt_ke,
                            const UserWindowKeyCache* pkt_cache,
                            uint64_t now_center_win) const noexcept {
        if (!is_user_current()) return false;
        if (is_tcp_) {
            return key_entry_ && key_entry_->key_equals(pkt_ke.key);
        }
        if (!window_in_current_triplet(pkt_ke.window_sec, now_center_win)) {
            return false;
        }
        if (key_cache_ && pkt_cache != nullptr) {
            return key_cache_.get() == pkt_cache;
        }
        return key_entry_ && key_entry_->key_equals(pkt_ke.key);
    }
    bool is_user_current() const noexcept {
        return role_ == Role::Client || !user_gen_.expired();
    }
    bool is_closed() const noexcept {
        return closed_.load(std::memory_order_acquire);
    }
    bool is_aborted() const noexcept {
        return aborted_.load(std::memory_order_acquire);
    }
    bool is_both_directions_closed() const noexcept {
        return remote_eof_.load(std::memory_order_acquire) &&
               write_closed_.load(std::memory_order_acquire);
    }
    bool has_adopted_target() const noexcept {
        return has_adopted_target_.load(std::memory_order_acquire);
    }
    bool might_block_on_tcp_rx_backpressure() const noexcept {
        return atomic_adv_win_.load(std::memory_order_relaxed) == 0;
    }

    bool send_open(uint8_t proto, const uint8_t* payload, size_t payload_len);
    bool send_ack();
    bool write_app(const uint8_t* data, size_t len,
                   const std::atomic<bool>* cancel_flag = nullptr);
    void notify_tx_waiters() noexcept {
        {
            std::lock_guard<std::mutex> lock(tx_mu_);
        }
        tx_cv_.notify_all();
    }
    size_t query_downlink_budget_bytes(int64_t& retry_after_ns, bool& fatal_out);
    bool write_app_nonblocking(const uint8_t* data, size_t len);
    bool claim_tcp_downlink_batch(uint32_t count, int64_t now_ns,
                                  uint8_t& out_proto, uint32_t& out_base_seq,
                                  uint32_t& out_unack,
                                  uint16_t& out_win) noexcept {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (is_closed() || aborted_.load(std::memory_order_acquire) ||
            write_closed_.load(std::memory_order_acquire)) {
            return false;
        }
        out_proto =
            (role_ == Role::Client) ? m::DataClientToServer : m::DataServerToClient;
        out_base_seq = claim_send_seq_tx_locked(count);
        last_activity_ns_.store(now_ns, std::memory_order_relaxed);
        out_unack = atomic_next_recv_.load(std::memory_order_acquire);
        out_win = atomic_adv_win_.load(std::memory_order_relaxed);
        return true;
    }
    void close_write_local();
    void abort_session();
    void close_session(bool send_request, bool discard_unread = true);
    void finalize_close_session(bool discard_unread = true);
    void mark_link_dead();

    bool bind_adopted_target(int fd, const TrafficCounters& counters,
                             const AdoptedTargetCallbacks& cb,
                             std::shared_ptr<std::atomic<int64_t>> activity_ns,
                             const uint8_t* initial_uplink,
                             size_t initial_uplink_len,
                             bool& out_need_write_poll,
                             bool& out_fatal_err);

    void flush_adopted_uplink(bool from_writable_event,
                              bool* out_need_write_poll = nullptr,
                              bool* out_fatal_err = nullptr) noexcept;

    bool is_adopted_waiting_write() noexcept {
        std::lock_guard<std::mutex> lock(rx_mu_);
        return adopted_fd_ >= 0 && adopted_uplink_waiting_write_;
    }

    bool has_adopted_uplink_error() noexcept {
        std::lock_guard<std::mutex> lock(rx_mu_);
        return adopted_uplink_error_;
    }

    void credit_adopted_downlink(size_t bytes) noexcept {
        credit_traffic_downlink(adopted_counters_, bytes);
    }

#if KERLICO_HAS_LINUX_IO_URING
    std::mutex& rx_mutex_for_batch() noexcept { return rx_mu_; }

    int prepare_adopted_uplink_uring_rx_locked(struct iovec out_iov[2],
                                               uint32_t& out_iovcnt) noexcept;

    void commit_adopted_uplink_uring_rx_locked(
        int32_t cqe_res, bool& out_send_win_update,
        AdoptedTargetCallbacks& out_close_cb) noexcept;

    // Zero-copy TCP-direct `tcp_direct_iov_` io_uring batch writev preparation.
    int prepare_tcp_direct_uplink_uring_rx_locked(
        const struct iovec*& out_iov, uint32_t& out_iovcnt) noexcept;

    void commit_tcp_direct_uplink_uring_rx_locked(
        int32_t cqe_res, AdoptedTargetCallbacks& out_close_cb) noexcept;
#endif

    int detach_adopted_fd() noexcept;

    bool should_defer_adopted_udp_uplink(bool is_streaming_burst) noexcept;

    // `in_udp_batch`: when true, defers immediate per-packet ACKs to the end of
    // the UDP receive batch (`flush_batch_ack`) or 1.5ms reactor-local delack list.
    // `plain_in_wire_buf`: when true on TCP carrier, `payload` points into the
    // link's `BufferedTcpInput` slab (guaranteed immutable until `flush_rx_batch_notify()`).
    void on_segment(const UnifiedMeta& meta, const uint8_t* payload,
                    size_t payload_len, bool in_udp_batch = false,
                    int64_t now_ns = 0, bool plain_in_wire_buf = false);
    // Returns true if this session now holds an armed reactor-local delayed ACK.
    // When `out_ready_uplink != nullptr`, immediate adopted-target uplink flushes
    // are reported via `*out_ready_uplink = true` instead of issuing an inline
    // `::writev` so the caller can batch them into `io_uring`.
    bool flush_batch_ack(int64_t now_ns, bool& out_deferred_uplink,
                         bool* out_ready_uplink = nullptr);
    int64_t delayed_ack_deadline_ns() const noexcept {
        return delayed_ack_deadline_ns_.load(std::memory_order_relaxed);
    }
    bool has_unacked_rx() const noexcept {
        return unacked_rx_pkts_.load(std::memory_order_relaxed) > 0;
    }
    bool has_adopted_target_fast() const noexcept {
        return has_adopted_target_.load(std::memory_order_acquire);
    }
    void clear_rx_batch_notify_flag() noexcept {
        rx_pending_batch_notify_.store(false, std::memory_order_relaxed);
    }
    void flush_rx_batch_notify() noexcept {
        if (rx_pending_batch_notify_.exchange(false, std::memory_order_relaxed)) {
            if (has_adopted_target_.load(std::memory_order_acquire)) {
                flush_adopted_uplink(false);
            } else {
                rx_cv_.notify_all();
            }
        }
    }
    void on_timer_fired(int64_t now_ns);
    std::optional<int64_t> compute_next_deadline_ns(int64_t now_ns);

    // Intrusive batch-dirty / reactor-local delack & uplink-coalesce flags
    // (accessed solely on the owning reader/reactor thread).
    bool batch_dirty_flag{false};
    bool in_reactor_delack_list{false};
    bool in_reactor_uplink_coalesce{false};
    bool tcp_batch_dirty_flag{false};
    int64_t uplink_coalesce_deadline_ns{0};
    int64_t prev_udp_data_batch_ns{0};

    bool wait_open_response(std::chrono::milliseconds timeout);

    size_t read_app(uint8_t* buf, size_t cap,
                    std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt);

    int64_t read_app_sniff(uint8_t* buf, size_t cap, int timeout_ms);

    std::optional<std::pair<uint8_t, Destination>> read_inner_socks_request(
        std::chrono::milliseconds timeout);

    bool read_inner_socks_reply(std::chrono::milliseconds timeout);

    // Returns 1 on datagram read (`out_len` set), 0 on clean EOF/idle, -1 on oversize/corrupt.
    int read_udp_payload_direct(
        uint8_t* out_buf, size_t out_cap, size_t& out_len,
        std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt);

    bool read_udp_frame_fast(
        ParsedUdpFrameFast& out,
        std::optional<std::chrono::milliseconds> idle_timeout = std::nullopt);

private:
    // write_serialize_mu_ spans an entire application write. tx_mu_ only
    // protects sequence allocation, pacing and the retransmission window.
    bool write_tcp_locked(MieruLink& link, const uint8_t* data, size_t len,
                          uint8_t proto, const std::atomic<bool>* cancel_flag);
    enum class UdpWriteMode { WaitForWindow, Reactor };
    bool write_udp_locked(MieruLink& link, const uint8_t* data, size_t len,
                          uint8_t proto, UdpWriteMode mode, const std::atomic<bool>* cancel_flag);
    size_t wait_for_udp_window(std::unique_lock<std::mutex>& lock, size_t pending,
                               size_t bytes, size_t max_frag, uint8_t low_mode,
                               const std::atomic<bool>* cancel_flag);
    void rollback_udp_batch(const uint32_t* seqs, size_t count, int64_t batch_now_ns);

    struct Flight {
        uint8_t protocol{};
        uint8_t fragment{};
        m::PacketBuf payload;
        m::RefWireSlabHandle wire_slab;
        std::shared_ptr<const WindowKeyEntry> sealed_key;
        size_t wire_bytes{0};
        int64_t sent_at_ns{0};
        int64_t rto_ns{200'000'000LL};
        uint8_t tx_count{1};
        uint8_t ack_count{0};
        bool tlp_probed{false};
        m::UdpBbr::SendStamp bbr_stamp{};
    };

    struct RetxItem {
        uint32_t seq{};
        uint8_t proto{};
        uint8_t frag{};
        m::PacketBuf payload;
    };
    using RetxVec = m::SmallVec<RetxItem, 8>;

    // During a concurrent seal the retransmission copy may not yet be available.
    bool materialize_retx_payload_tx_locked(const Flight& fl,
                                            m::PacketBuf& out_payload);

    bool emit_segment(uint8_t proto, uint32_t seq, uint8_t fragment,
                      const uint8_t* payload, size_t payload_len, bool track_flight);
    void recycle_retx_items(RetxVec& items) noexcept;
    void refresh_timer_Registration() noexcept;

    uint16_t compute_window_from_used(size_t used) const noexcept {
        const size_t room = (kMaxPipeBytes > used) ? (kMaxPipeBytes - used) : 0;
        const size_t frag =
            max_fragment_payload(is_tcp_, mtu_, traffic_pattern_.low_entropy_mode);
        const size_t w = room / std::max<size_t>(1, frag);
        return static_cast<uint16_t>(std::min<size_t>(w, kDefaultWindow));
    }

    uint16_t refresh_advertised_window_locked() noexcept {
        const uint16_t w = compute_window_from_used(
            pipe_.size() + tcp_direct_bytes_ + held_.held_bytes());
        atomic_adv_win_.store(w, std::memory_order_relaxed);
        return w;
    }

    void update_rtt_tx_locked(int64_t sample_us) noexcept;

    int64_t base_rto_ns_tx_locked() const noexcept {
        if (!has_rtt_) return 200'000'000LL;
        const int64_t rto_us = srtt_us_ + 4 * rttvar_us_ + 20'000;
        return std::clamp<int64_t>(rto_us * 1'000LL, 100'000'000LL, 2'000'000'000LL);
    }

    int64_t remote_close_grace_ns() const noexcept {
        std::lock_guard<std::mutex> lock(tx_mu_);
        if (!has_rtt_) return kDefaultRemoteCloseGraceNs;
        return std::clamp<int64_t>(base_rto_ns_tx_locked() * 2,
                                   kMinRemoteCloseGraceNs, kMaxRemoteCloseGraceNs);
    }

    uint32_t remote_close_target_seq_rx_locked(uint32_t candidate_seq) const noexcept {
        uint32_t target = candidate_seq;
        if (pending_remote_close_seq_.has_value()) {
            target = seq_max(target, *pending_remote_close_seq_);
        }
        return held_.max_seq_plus_one(target);
    }

    void rearm_tlp_tx_locked(int64_t now_ns) noexcept;

    void acknowledge_tx(uint32_t unack, uint16_t peer_win, int64_t now_ns,
                        RetxVec& early_due,
                        std::optional<uint32_t>& ready_close_seq);

    void materialize_tcp_direct_to_pipe_rx_locked();

    void append_to_reader_or_pipe_rx_locked(const uint8_t* src, size_t len);

    void drain_adopted_uplink_rx_locked(bool from_writable_event,
                                        bool& out_send_win_update,
                                        bool& out_need_write_poll,
                                        bool& out_fatal_err,
                                        bool notify_shard_on_eagain) noexcept;

    // Pushes ordered/reordered payload under `rx_mu_`; sets `immediate_ack` on
    // gap/duplicate and increments `in_order_added` on contiguous advance.
    void push_ordered_rx_locked(uint32_t seq, const uint8_t* data, size_t len,
                                bool& immediate_ack, uint32_t& in_order_added,
                                bool defer_notify = false,
                                bool* out_adopted_win_update = nullptr,
                                AdoptedTargetCallbacks* out_adopted_fatal_cb = nullptr,
                                bool plain_in_wire_buf = false);

    void note_rx_consumed_locked(size_t bytes) noexcept;

    // The link can own closing sessions. A weak back-reference avoids a cycle.
    std::weak_ptr<MieruLink> link_;
    uint64_t timer_token_{0};
    static uint32_t next_relay_shard_idx() noexcept {
        static std::atomic<uint32_t> g_rr{0};
        return g_rr.fetch_add(1, std::memory_order_relaxed);
    }

    Role role_;
    bool is_tcp_;
    uint32_t relay_shard_idx_{next_relay_shard_idx()};
    uint16_t mtu_;
    uint32_t session_id_;
    PeerKey peer_;
    std::string username_;
    m::UserHintHasher user_hint_;
    std::string user_email_;
    std::weak_ptr<void> user_gen_;
    std::shared_ptr<const WindowKeyEntry> key_entry_;
    std::shared_ptr<UserWindowKeyCache> key_cache_;
    int64_t udp_session_idle_ns_;
    MieruTrafficPattern traffic_pattern_{};

    // The opposite direction reads these fields without nesting rx_mu_ and tx_mu_.
    alignas(64) std::atomic<uint32_t> atomic_next_recv_{0};
    std::atomic<uint16_t> atomic_adv_win_{kDefaultWindow};
    std::atomic<int64_t> last_activity_ns_{0};
    std::atomic<uint32_t> unacked_rx_pkts_{0};
    std::atomic<int64_t> delayed_ack_deadline_ns_{0};
    std::atomic<int64_t> scheduled_deadline_ns_{INT64_MAX};
    std::atomic<uint32_t> atomic_flight_count_{0};
    std::atomic<uint16_t> atomic_peer_win_{kDefaultWindow};
    std::atomic<bool> atomic_closing_{false};
    std::atomic<bool> rx_pending_batch_notify_{false};
    std::atomic<bool> force_immediate_ack_{false};
    std::atomic<bool> open_resp_received_{false};
    std::atomic<uint8_t> open_status_{0};
    std::atomic<bool> remote_eof_{false};
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> aborted_{false};
    std::atomic<bool> closed_{false};
    std::atomic<bool> has_adopted_target_{false};
    std::atomic<bool> tx_reactor_paused_{false};
    std::atomic<bool> wake_adopted_tx_unblocked_{false};

    // Receive channel state (isolated cache line)
    alignas(64) std::mutex rx_mu_;
    std::condition_variable rx_cv_;
    std::condition_variable rx_space_cv_;
    m::ContiguousByteRing pipe_;
    m::SlabPacketPool rx_slab_pool_;
    m::ReorderBitmapRing held_;
    uint8_t* parked_read_buf_{nullptr};
    size_t parked_read_cap_{0};
    size_t parked_read_filled_{0};
    bool has_parked_reader_{false};
    static constexpr size_t kMaxTcpDirectIov = 32;
    struct iovec tcp_direct_iov_[kMaxTcpDirectIov];
    size_t tcp_direct_iov_cnt_{0};
    size_t tcp_direct_bytes_{0};
    int adopted_fd_{-1};
    bool adopted_uplink_waiting_write_{false};
    bool adopted_uplink_fin_sent_{false};
    bool adopted_uplink_error_{false};
    TrafficCounters adopted_counters_{};
    AdoptedTargetCallbacks adopted_cb_{};
    std::shared_ptr<std::atomic<int64_t>> adopted_activity_ns_;
    uint32_t rx_space_waiters_{0};
    uint32_t next_recv_{0};
    uint64_t rx_consumed_bytes_{0};
    bool tcp_rx_stalled_{false};
    bool zero_window_advertised_{false};
    std::optional<uint32_t> pending_remote_close_seq_;
    int64_t remote_close_deadline_ns_{0};

    uint32_t claim_send_seq_tx_locked(uint32_t count = 1) noexcept {
        const uint32_t base = next_send_.load(std::memory_order_relaxed);
        next_send_.store(base + count, std::memory_order_relaxed);
        return base;
    }

    // Transmit channel state (isolated cache line)
    alignas(64) std::mutex write_serialize_mu_;
    mutable std::mutex tx_mu_;
    std::condition_variable tx_cv_;
    m::SlabPacketPool tx_slab_pool_;
    m::SeqRing<Flight> flights_;
    std::atomic<uint32_t> next_send_{0};
    size_t inflight_bytes_{0};
    size_t pending_tx_{0};
    m::UdpBbr bbr_;
    bool has_rtt_{false};
    int64_t srtt_us_{0};
    int64_t rttvar_us_{0};
    uint16_t peer_window_{kDefaultWindow};
    uint32_t max_unack_seen_{0};
    uint32_t tx_waiters_{0};
    int64_t last_zw_probe_ns_{0};
    int64_t last_keepalive_probe_ns_{steady_now_ns()};
    int64_t tlp_deadline_ns_{0};
    bool tlp_armed_{false};
    bool close_sent_{false};
    bool close_req_sent_{false};
    bool closing_{false};
    std::optional<uint32_t> pending_close_req_seq_;
    int64_t last_close_progress_ns_{steady_now_ns()};
};

}  // namespace kerlico::mieru_internal
