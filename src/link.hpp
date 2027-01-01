#pragma once

#include "session.hpp"

#include <functional>

#ifdef KERLICO_MIERU_TESTS
namespace kerlico {
void test_mieru_reader_release();
}
#endif

namespace kerlico::mieru_internal {

using SessionHandlerFn =
    std::function<void(std::shared_ptr<MieruLink>, std::shared_ptr<MieruSession>)>;

// One link owns the carrier descriptor, reader thread and session index.
// The reader holds a shared reference until it has flushed borrowed buffers.
class MieruLink : public std::enable_shared_from_this<MieruLink> {
#ifdef KERLICO_MIERU_TESTS
    friend void ::kerlico::test_mieru_reader_release();
#endif
public:
    static constexpr size_t kMaxUdpTxBatch = 8;
    using UserDirGetterFn =
        std::shared_ptr<const UserDirectory> (*)(void*) noexcept;

    struct TcpSegmentSpec {
        const m::UserHintHasher* hint{nullptr};
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
        const uint8_t* payload{nullptr};
        size_t payload_len{0};
        LowEntropyTxSpec le{};
    };

    struct UdpSegmentSpec {
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
        const uint8_t* payload{nullptr};
        size_t payload_len{0};
        m::RefWireSlabHandle slab;
        LowEntropyTxSpec le{};
    };

    const MieruTrafficPattern& traffic_pattern() const noexcept {
        return traffic_pattern_;
    }

    const std::shared_ptr<m::RefWireSlabPool>& wire_slab_pool() const noexcept {
        return wire_slab_pool_;
    }

    MieruLink(Role role, bool is_tcp, int fd, uint16_t mtu, PeerKey default_peer,
              std::shared_ptr<m::SimdReplayFilter> replay,
              void* user_dir_ctx,
              UserDirGetterFn get_user_dir_fn,
              SessionHandlerFn on_new_session, MieruIdleConfig idle_cfg = {},
              MieruTrafficPattern traffic_pattern = {});

    ~MieruLink();

    void shutdown_and_join();

    void init_client(const std::string& username,
                     std::shared_ptr<const WindowKeyEntry> key_entry,
                     std::shared_ptr<UserWindowKeyCache> key_cache = nullptr);

    const std::shared_ptr<const WindowKeyEntry>& client_key_entry() const noexcept {
        return client_key_entry_;
    }

    uint32_t approx_open_session_count() const noexcept {
        return open_session_count_.load(std::memory_order_relaxed);
    }

    void start();

    bool is_alive() const noexcept { return alive_.load(std::memory_order_acquire); }
    bool is_tcp() const noexcept { return is_tcp_; }
    uint16_t mtu() const noexcept { return mtu_; }
    Role role() const noexcept { return role_; }
    uint32_t relay_shard_idx() const noexcept { return relay_shard_idx_; }
    const PeerKey& default_peer() const noexcept { return default_peer_; }

    bool has_open_sessions();

    size_t active_session_count();

    std::shared_ptr<MieruSession> create_client_session();

    enum class SendStatus { Ok, Transient, Fatal };

    void mark_session_closing(const PeerKey& peer, uint32_t sid,
                              std::shared_ptr<MieruSession> sess);

    void update_session_timer(MieruSession& sess) noexcept;

    void remove_session(const PeerKey& peer, uint32_t sid, uint64_t timer_token);

    // The combiner borrows stack nodes. Each sender must wait until its
    // node has been removed and the result published before returning.
    SendStatus send_tcp_batch(const TcpSegmentSpec* specs, size_t count);

    // UDP queues own slab references. Once queued, the caller need not wait
    // for the thread performing the socket write.
    SendStatus send_udp_batch(
        const MieruSession& sess,
        const std::shared_ptr<const WindowKeyEntry>& tx_ke_in,
        const UdpSegmentSpec* specs, size_t count);

    SendStatus send_wire_segment(
        const MieruSession& sess,
        const std::shared_ptr<const WindowKeyEntry>& tx_ke,
        const uint8_t meta32[m::METADATA_LEN],
        const SegmentPadding& pad, const uint8_t* payload,
        size_t payload_len, const LowEntropyTxSpec* le = nullptr);

    void close_link();

    void enable_tcp_send_ready() noexcept;

    void begin_tcp_cork() noexcept;

    void end_tcp_cork() noexcept;

    // Header and trailer gaps let readv place payloads at their final offsets.
    bool recv_and_seal_tcp_downlink_direct(int target_fd, MieruSession& sess,
                                           bool& io_link_corked,
                                           ssize_t& out_plain_bytes,
                                           bool& out_eagain);

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    struct TcpDownlinkUringItem {
        uint64_t entry_id{0};
        int target_fd{-1};
        MieruSession* sess{nullptr};
        ssize_t n_plain{0};
        bool got_eagain{false};
        bool ok{false};
    };

    struct TcpPbufDownlinkItem {
        uint64_t entry_id{0};
        MieruSession* sess{nullptr};
        uint8_t* pbuf_data{nullptr};  // 128 B headroom and 64 B tailroom
        uint32_t n_plain{0};
        uint16_t bid{0};
        bool ok{false};
    };

    // The shard retains each selected buffer until the corresponding write finishes.
    void seal_and_send_tcp_pbuf_batch(m::LinuxIoUring& ring,
                                      TcpPbufDownlinkItem* items,
                                      size_t count);

    void recv_and_seal_tcp_downlink_uring_batch(m::LinuxIoUring& ring,
                                                TcpDownlinkUringItem* items,
                                                size_t count);

    static inline thread_local m::SmallVec<m::uring_abi::Cqe, 32>*
        tls_deferred_shard_cqes_ = nullptr;
    static void defer_shard_cqe(const m::uring_abi::Cqe& c) noexcept {
        if (tls_deferred_shard_cqes_) {
            tls_deferred_shard_cqes_->push_back(c);
        }
    }
#endif

private:
    static void seal_meta32_stream_batch(
        const uint8_t subkey[m::KEY_LEN], const uint64_t* meta_lo64,
        const uint8_t (*plain_meta)[m::METADATA_LEN], size_t count,
        uint8_t (*out_sealed)[m::METADATA_LEN + m::TAG_LEN]) noexcept;

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    bool recv_and_seal_tcp_downlink_direct_locked(int carrier_fd,
                                                  int target_fd,
                                                  MieruSession& sess,
                                                  ssize_t& out_plain_bytes,
                                                  bool& out_eagain,
                                                  bool& out_link_dead);
#endif

    struct TcpCombineNode {
        const TcpSegmentSpec* specs{nullptr};
        size_t count{0};
        size_t next_idx{0};
        SendStatus result{SendStatus::Ok};
        bool done{false};
        std::condition_variable* cv{nullptr};
        TcpCombineNode* next{nullptr};
    };

    struct PeerIdentity {
        std::shared_ptr<const WindowKeyEntry> key_entry;
        std::shared_ptr<UserWindowKeyCache> key_cache;
        std::string username;
        std::string email;
        m::UserHintHasher hint;
        std::weak_ptr<void> gen;

        bool is_gen_alive(Role role) const noexcept {
            return role == Role::Client || !gen.expired();
        }
    };

    struct PeerContext {
        static constexpr size_t kMaxExtraIdentities = 8;
        std::shared_ptr<const PeerIdentity> primary_id;
        std::shared_ptr<const PeerIdentity> secondary_id;
        std::vector<std::shared_ptr<const PeerIdentity>> extra_ids;

        m::FlatHashMap<uint32_t, std::weak_ptr<MieruSession>> sessions;
        m::FlatHashMap<uint32_t, std::shared_ptr<MieruSession>> closing_sessions;
        m::FlatHashMap<uint32_t, int64_t> retired;
        int64_t last_seen_ns{0};

        static bool same_user_identity(
            const PeerIdentity& id,
            const std::shared_ptr<UserWindowKeyCache>& kc,
            const std::string& uname) noexcept {
            if (kc && id.key_cache) {
                return id.key_cache.get() == kc.get();
            }
            return id.username == uname;
        }

        bool identity_has_active_session(const PeerIdentity& id) {
            bool active = false;
            sessions.for_each([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                if (active) return;
                if (auto s = w.lock(); s && !s->is_closed()) {
                    if ((id.key_cache &&
                         s->key_cache().get() == id.key_cache.get()) ||
                        s->username() == id.username) {
                        active = true;
                    }
                }
            });
            if (active) return true;
            closing_sessions.for_each(
                [&](uint32_t, std::shared_ptr<MieruSession>& s) {
                    if (active || !s || s->is_closed()) return;
                    if ((id.key_cache &&
                         s->key_cache().get() == id.key_cache.get()) ||
                        s->username() == id.username) {
                        active = true;
                    }
                });
            return active;
        }

        void bind_authenticated_key(
            const std::shared_ptr<const WindowKeyEntry>& ke,
            const std::shared_ptr<UserWindowKeyCache>& kc,
            const std::string& uname, const m::UserHintHasher& hint,
            const std::string& email, const std::weak_ptr<void>& gen) {
            if (primary_id && same_user_identity(*primary_id, kc, uname)) {
                if (primary_id->key_entry &&
                    primary_id->key_entry->key_equals(ke->key) &&
                    primary_id->key_cache == kc &&
                    !primary_id->gen.expired()) {
                    return;
                }
                primary_id = std::make_shared<PeerIdentity>(
                    PeerIdentity{ke, kc, uname, email, hint, gen});
                return;
            }

            if (secondary_id && same_user_identity(*secondary_id, kc, uname)) {
                secondary_id.reset();
            }
            extra_ids.erase(
                std::remove_if(extra_ids.begin(), extra_ids.end(),
                               [&](const std::shared_ptr<const PeerIdentity>& e) {
                                   return !e || e->gen.expired() ||
                                          same_user_identity(*e, kc, uname);
                               }),
                extra_ids.end());

            if (secondary_id) {
                if (!secondary_id->gen.expired()) {
                    extra_ids.insert(extra_ids.begin(),
                                     std::move(secondary_id));
                } else {
                    secondary_id.reset();
                }
            }
            secondary_id = std::move(primary_id);
            primary_id = std::make_shared<PeerIdentity>(
                PeerIdentity{ke, kc, uname, email, hint, gen});

            if (extra_ids.size() > kMaxExtraIdentities) {
                for (size_t i = extra_ids.size(); i > 0 &&
                                                  extra_ids.size() > kMaxExtraIdentities;
                     --i) {
                    const auto& cand = extra_ids[i - 1];
                    if (!cand || cand->gen.expired() ||
                        !identity_has_active_session(*cand)) {
                        extra_ids.erase(extra_ids.begin() +
                                        static_cast<std::ptrdiff_t>(i - 1));
                    }
                }
            }
        }
    };

    static constexpr size_t kMaxPooledUdpBatches = 128;

    // Send slots and retransmission flights retain references to the same slab.
    struct UdpTxBatchSlot {
        PeerKey peer{};
        size_t count{0};
        UdpTxBatchSlot* next{nullptr};
        m::RefWireSlabHandle slabs[kMaxUdpTxBatch]{};
    };

    static constexpr size_t kReactorTxSlotBytes = 2048;

    struct QueuedUdpDatagram {
        PeerKey peer{};
        size_t len{0};
        bool deferred_ack{false};
        std::shared_ptr<const MieruSession> ack_sess;
        std::shared_ptr<const WindowKeyEntry> ack_ke;
        uint8_t meta32[m::METADATA_LEN];
        SegmentPadding pad;
    };

    static inline thread_local MieruLink* tls_active_udp_reactor_ = nullptr;

    UdpTxBatchSlot* acquire_udp_tx_slot();

    void recycle_udp_tx_slots(UdpTxBatchSlot* head, UdpTxBatchSlot* tail) noexcept;

    SendStatus submit_or_drain_udp_slot(UdpTxBatchSlot* slot) noexcept;

    int64_t sync_timer_top_locked() noexcept;

    void signal_wake_pipe() noexcept;

    void wake_udp_reactor() noexcept;

    void drain_wake_pipe() noexcept;

    void close_wake_pipe() noexcept;

    void interrupt_carrier_fd() noexcept;

    void reap_carrier_fd_after_reader() noexcept;

    void schedule_session_timer_locked(MieruSession& sess, int64_t now_ns);

    static void prune_peer_retired_locked(PeerContext& pctx, int64_t now_ns);

    void sweep_idle_peers_locked(int64_t now_ns);

    struct BufferedTcpInput;

    struct DiscoveredAccount {
        std::string email;
        std::string username;
        m::UserHintHasher hint;
        std::weak_ptr<void> generation;
        std::shared_ptr<const WindowKeyEntry> key_entry;
        std::shared_ptr<UserWindowKeyCache> key_cache;
        UnifiedMeta meta;
    };

    std::optional<DiscoveredAccount> discover_first(uint32_t peer_ip_hash32,
                                                    const uint8_t nonce[m::NONCE_LEN],
                                                    const uint8_t sealed_meta[48]);

    bool valid_incoming_proto(uint8_t proto) const noexcept;

    std::shared_ptr<MieruSession> dispatch_segment(
        const PeerKey& peer, const UnifiedMeta& meta, const uint8_t* payload,
        size_t payload_len, const std::string& username,
        const m::UserHintHasher& hint, const std::string& email,
        const std::weak_ptr<void>& gen,
        const std::shared_ptr<const WindowKeyEntry>& key_entry,
        const std::shared_ptr<UserWindowKeyCache>& key_cache = nullptr,
        bool in_udp_batch = false, uint64_t now_center_win = 0);

    void tcp_reader_loop();

    void materialize_deferred_reactor_acks(size_t cnt_sz) noexcept;

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    // Batches N adopted UDP session `writev(target_fd)` calls + M outgoing ACK
    // `sendmsg(carrier_fd)` calls into one `io_uring_enter` transition.
    void flush_uplinks_and_reactor_tx_uring(
        m::LinuxIoUring& ring, MieruSession** raw_sessions,
        size_t sess_cnt,
        m::SmallVec<m::uring_abi::Cqe, 32>* deferred_other = nullptr) noexcept;
#endif

    void flush_reactor_tx_queue() noexcept;

    struct ReactorPeerCacheEntry;
    struct ReactorSessionCacheEntry;
    struct ReactorRxCache;

    void process_one_udp_datagram(
        uint8_t* pkt, size_t n, const PeerKey& peer,
        ReactorPeerCacheEntry* preloaded_pslot,
        int64_t batch_now_ns, uint32_t batch_now_min,
        uint64_t batch_center_win,
        const uint8_t* precomputed_primary_subkey,
        const uint8_t* precomputed_primary_meta,
        bool primary_meta_checked,
        ReactorRxCache& rx_cache,
        m::AlignedRawBuf& low_entropy_scratch,
        m::SmallVec<std::shared_ptr<MieruSession>, 64>& batch_dirty_sessions);

    // The UDP reader owns its receive cache and delayed ACK list.
    void udp_reactor_loop();

    using PendingSessions = m::SmallVec<std::shared_ptr<MieruSession>, 32>;
    int64_t udp_wait_ns(const PendingSessions& pending_delack,
                        const PendingSessions& pending_uplink_coalesce) const;
    void flush_delayed_acks(PendingSessions& pending_delack);
    void run_due_timers(int64_t& last_peer_sweep_ns);

    static uint32_t next_relay_shard_idx() noexcept {
        static std::atomic<uint32_t> g_rr{0};
        return g_rr.fetch_add(1, std::memory_order_relaxed);
    }

    Role role_;
    bool is_tcp_;
    uint32_t relay_shard_idx_{next_relay_shard_idx()};
    std::atomic<int> fd_;
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> wake_pipe_pending_{false};
    uint16_t mtu_;
    PeerKey default_peer_;
    std::shared_ptr<m::SimdReplayFilter> replay_;
    void* user_dir_ctx_{nullptr};
    UserDirGetterFn get_user_dir_fn_{nullptr};
    SessionHandlerFn on_new_session_;
    void shape_udp_nonce(uint8_t nonce[m::NONCE_LEN]) noexcept {
        if (traffic_pattern_.nonce.type == m::NonceType::Random) return;
        if (traffic_pattern_.nonce.apply_to_all_udp_packets ||
            !udp_first_nonce_sent_.exchange(true, std::memory_order_relaxed)) {
            m::apply_nonce_pattern(nonce, traffic_pattern_.nonce);
        }
    }

    MieruIdleConfig idle_cfg_{};
    MieruTrafficPattern traffic_pattern_{};
    std::atomic<bool> udp_first_nonce_sent_{false};
    std::atomic<int64_t> last_wire_activity_ns_{0};
    std::atomic<bool> alive_{true};

    // The active TCP combiner drains stack nodes under combine_queue_mu_.
    std::mutex combine_queue_mu_;
    TcpCombineNode* combine_head_{nullptr};
    TcpCombineNode* combine_tail_{nullptr};
    bool combiner_busy_{false};

    std::mutex send_mutex_;
    std::string bound_username_;
    m::UserHintHasher bound_hint_;
    std::shared_ptr<const WindowKeyEntry> client_key_entry_;
    std::shared_ptr<UserWindowKeyCache> client_key_cache_;
    std::shared_ptr<const PeerIdentity> client_peer_identity_;
    m::StreamAead tcp_send_;
    bool tcp_send_ready_{false};
    uint32_t tcp_cork_depth_{0};
    size_t tcp_cork_filled_{0};
    m::AlignedRawBuf tcp_tx_buf_;

    // A UDP slot stays live until its last queued write releases the slab.
    std::shared_ptr<m::RefWireSlabPool> wire_slab_pool_{
        std::make_shared<m::RefWireSlabPool>()};
    std::mutex udp_combine_mu_;
    std::condition_variable udp_slot_cv_;
    std::vector<std::unique_ptr<UdpTxBatchSlot>> udp_slot_arena_;
    UdpTxBatchSlot* udp_free_head_{nullptr};
    UdpTxBatchSlot* udp_q_head_{nullptr};
    UdpTxBatchSlot* udp_q_tail_{nullptr};
    uint32_t udp_slot_waiters_{0};
    bool udp_combiner_busy_{false};
    std::atomic<bool> udp_tx_fatal_{false};
    std::mutex udp_socket_send_mu_;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    m::LinuxIoUring udp_tx_uring_;
    m::UringZcSlabTable<64, 48> udp_zc_slabs_;
    bool udp_tx_uring_probed_{false};
#endif

    // Only the UDP reactor may mutate staged acknowledgments.
    m::AlignedRawBuf reactor_tx_slab_;
    std::array<QueuedUdpDatagram, kUdpIoBatchSize> reactor_tx_meta_{};
    size_t reactor_tx_count_{0};

    // sessions_mutex_ protects the peer index, token lookup and timer heap.
    std::mutex sessions_mutex_;
    std::atomic<uint64_t> sessions_epoch_{1};
    std::atomic<uint32_t> open_session_count_{0};
    std::atomic<int64_t> next_timer_top_ns_{INT64_MAX};
    m::FlatHashMap<PeerKey, PeerContext, PeerKeyHasher> peers_;
    m::FlatHashMap<uint64_t, std::weak_ptr<MieruSession>> token_to_session_;
    m::MicroTimerHeap timer_heap_;
    uint64_t next_timer_token_{1};

    std::mutex fd_lifecycle_mu_;
    std::mutex reader_join_mu_;
    std::mutex wake_pipe_mu_;
    bool reader_started_{false};
    CompactThread reader_thread_;
};

}  // namespace kerlico::mieru_internal
