#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"

#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#endif
#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

struct MieruLink::ReactorPeerCacheEntry {
    PeerKey peer{};
    std::shared_ptr<const PeerIdentity> primary_id;
    std::shared_ptr<const PeerIdentity> secondary_id;
    std::vector<std::shared_ptr<const PeerIdentity>> extra_ids;
    bool occupied{false};
};

struct MieruLink::ReactorSessionCacheEntry {
    PeerKey peer{};
    uint32_t sid{0};
    std::shared_ptr<MieruSession> sess;
};

// Epoch changes invalidate both the peer and session caches.
struct MieruLink::ReactorRxCache {
    static constexpr size_t kPeerSets = 64;
    static constexpr size_t kSessSets = 64;
    static constexpr size_t kWays = 2;
    uint64_t epoch{0};
    ReactorPeerCacheEntry peers[kPeerSets][kWays]{};
    uint8_t peer_victim[kPeerSets]{};
    ReactorSessionCacheEntry sessions[kSessSets][kWays]{};
    uint8_t sess_victim[kSessSets]{};

    void clear() noexcept {
        for (size_t s = 0; s < kPeerSets; ++s) {
            for (size_t w = 0; w < kWays; ++w) {
                peers[s][w].primary_id.reset();
                peers[s][w].secondary_id.reset();
                peers[s][w].extra_ids.clear();
                peers[s][w].occupied = false;
            }
        }
        for (size_t s = 0; s < kSessSets; ++s) {
            for (size_t w = 0; w < kWays; ++w) {
                sessions[s][w].sess.reset();
                sessions[s][w].sid = 0;
            }
        }
    }

    void sync_epoch(uint64_t cur_epoch) noexcept {
        if (epoch != cur_epoch) {
            clear();
            epoch = cur_epoch;
        }
    }

    ReactorPeerCacheEntry& lookup_or_load_peer(MieruLink& link,
                                               const PeerKey& peer) {
        const size_t set_idx =
            static_cast<size_t>(peer.endpoint_hash()) & (kPeerSets - 1);
        for (size_t w = 0; w < kWays; ++w) {
            auto& slot = peers[set_idx][w];
            if (slot.occupied && slot.peer == peer && slot.primary_id) {
                peer_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                return slot;
            }
        }
        size_t choose = peer_victim[set_idx] & 1u;
        for (size_t w = 0; w < kWays; ++w) {
            if (!peers[set_idx][w].occupied) {
                choose = w;
                break;
            }
        }
        peer_victim[set_idx] = static_cast<uint8_t>(choose ^ 1u);
        auto& slot = peers[set_idx][choose];
        slot.peer = peer;
        slot.primary_id.reset();
        slot.secondary_id.reset();
        slot.extra_ids.clear();
        slot.occupied = false;
        if (link.role_ == Role::Client) {
            slot.primary_id = link.client_peer_identity_;
            slot.occupied = (slot.primary_id != nullptr);
        } else {
            std::lock_guard<std::mutex> lock(link.sessions_mutex_);
            if (PeerContext* pctx = link.peers_.find(peer)) {
                slot.primary_id = pctx->primary_id;
                slot.secondary_id = pctx->secondary_id;
                slot.extra_ids = pctx->extra_ids;
                slot.occupied = (slot.primary_id != nullptr);
            }
        }
        return slot;
    }

    const std::shared_ptr<MieruSession>* lookup_session(
        const PeerKey& peer, uint32_t sid,
        const WindowKeyEntry& pkt_ke,
        const UserWindowKeyCache* pkt_cache,
        uint64_t center_win) noexcept {
        const size_t set_idx = static_cast<size_t>(
            (peer.endpoint_hash() ^
             (static_cast<uint64_t>(sid) * 0x9E3779B97F4A7C15ULL)) &
            (kSessSets - 1));
        for (size_t w = 0; w < kWays; ++w) {
            const auto& slot = sessions[set_idx][w];
            if (slot.sess && slot.sid == sid && slot.peer == peer &&
                !slot.sess->is_closed() &&
                slot.sess->accepts_packet_key(pkt_ke, pkt_cache,
                                              center_win)) {
                sess_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                return &slot.sess;
            }
        }
        return nullptr;
    }

    void store_session(const PeerKey& peer, uint32_t sid,
                       const std::shared_ptr<MieruSession>& s) noexcept {
        if (!s || s->is_closed()) return;
        const size_t set_idx = static_cast<size_t>(
            (peer.endpoint_hash() ^
             (static_cast<uint64_t>(sid) * 0x9E3779B97F4A7C15ULL)) &
            (kSessSets - 1));
        for (size_t w = 0; w < kWays; ++w) {
            if (sessions[set_idx][w].sid == sid &&
                sessions[set_idx][w].peer == peer) {
                sessions[set_idx][w].sess = s;
                sess_victim[set_idx] = static_cast<uint8_t>(w ^ 1u);
                return;
            }
        }
        size_t choose = sess_victim[set_idx] & 1u;
        for (size_t w = 0; w < kWays; ++w) {
            if (!sessions[set_idx][w].sess) {
                choose = w;
                break;
            }
        }
        sess_victim[set_idx] = static_cast<uint8_t>(choose ^ 1u);
        sessions[set_idx][choose].peer = peer;
        sessions[set_idx][choose].sid = sid;
        sessions[set_idx][choose].sess = s;
    }
};

int64_t MieruLink::udp_wait_ns(const PendingSessions& pending_delack,
                               const PendingSessions& pending_uplink_coalesce) const {
    int64_t wait_ns = 200'000'000LL;
    int64_t top_dl =
        next_timer_top_ns_.load(std::memory_order_relaxed);
    for (const auto& ds : pending_delack) {
        if (!ds->is_closed() && ds->has_unacked_rx()) {
            const int64_t ddl = ds->delayed_ack_deadline_ns();
            if (ddl > 0 && ddl < top_dl) top_dl = ddl;
        }
    }
    for (const auto& us : pending_uplink_coalesce) {
        if (!us->is_closed() && us->in_reactor_uplink_coalesce) {
            if (us->uplink_coalesce_deadline_ns < top_dl) {
                top_dl = us->uplink_coalesce_deadline_ns;
            }
        }
    }
    if (top_dl != INT64_MAX) {
        const int64_t diff_ns = top_dl - steady_now_ns();
        wait_ns = (diff_ns <= 0)
                      ? 0LL
                      : std::min<int64_t>(diff_ns, 250'000'000LL);
    }
    return wait_ns;
}

void MieruLink::flush_delayed_acks(PendingSessions& pending_delack) {
    if (!pending_delack.empty()) {
        const int64_t check_ns = steady_now_ns();
        size_t wi = 0;
        for (size_t ri = 0; ri < pending_delack.size(); ++ri) {
            auto& s = pending_delack[ri];
            const int64_t dl = s->delayed_ack_deadline_ns();
            if (s->is_closed() || !s->has_unacked_rx() || dl == 0) {
                s->in_reactor_delack_list = false;
                continue;
            }
            if (check_ns >= dl) {
                s->in_reactor_delack_list = false;
                (void)s->send_ack();
                continue;
            }
            if (wi != ri) pending_delack[wi] = std::move(s);
            ++wi;
        }
        pending_delack.resize_truncate(wi);
        flush_reactor_tx_queue();
    }
}

void MieruLink::run_due_timers(int64_t& last_peer_sweep_ns) {
    // Callbacks may change the session index. Pin due sessions, release the
    // index lock for callbacks, then reschedule only the survivors.
    const int64_t now_ns = steady_now_ns();
    if (now_ns >= next_timer_top_ns_.load(std::memory_order_relaxed) ||
        now_ns - last_peer_sweep_ns >= 15'000'000'000LL) {
        m::SmallVec<std::shared_ptr<MieruSession>, 16> due_sessions;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            while (auto due_tok = timer_heap_.pop_due(now_ns)) {
                if (auto* w = token_to_session_.find(*due_tok)) {
                    if (auto s = w->lock()) {
                        s->set_scheduled_deadline_ns(INT64_MAX);
                        due_sessions.push_back(std::move(s));
                    } else {
                        token_to_session_.erase(*due_tok);
                    }
                }
            }
            sync_timer_top_locked();
            if (now_ns - last_peer_sweep_ns >= 15'000'000'000LL) {
                last_peer_sweep_ns = now_ns;
                sweep_idle_peers_locked(now_ns);
            }
        }
        for (auto& s : due_sessions) {
            if (!s->is_user_current()) {
                s->abort_session();
                continue;
            }
            s->on_timer_fired(now_ns);
        }
        if (!due_sessions.empty()) {
            const int64_t post_ns = steady_now_ns();
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            for (auto& s : due_sessions) {
                if (s->is_closed()) {
                    timer_heap_.cancel(s->timer_token());
                    s->set_scheduled_deadline_ns(INT64_MAX);
                    continue;
                }
                if (auto next_dl = s->compute_next_deadline_ns(post_ns)) {
                    const int64_t clamped_dl =
                        std::max<int64_t>(*next_dl,
                                          post_ns + 1'000'000LL);
                    timer_heap_.schedule(s->timer_token(), clamped_dl);
                    s->set_scheduled_deadline_ns(clamped_dl);
                } else {
                    timer_heap_.cancel(s->timer_token());
                    s->set_scheduled_deadline_ns(INT64_MAX);
                }
            }
            sync_timer_top_locked();
        }
        flush_reactor_tx_queue();
    }
}

void MieruLink::process_one_udp_datagram(
    uint8_t* pkt, size_t n, const PeerKey& peer,
    ReactorPeerCacheEntry* preloaded_pslot,
    int64_t batch_now_ns, uint32_t batch_now_min,
    uint64_t batch_center_win,
    const uint8_t* precomputed_primary_subkey,
    const uint8_t* precomputed_primary_meta,
    bool primary_meta_checked,
    ReactorRxCache& rx_cache,
    m::AlignedRawBuf& low_entropy_scratch,
    m::SmallVec<std::shared_ptr<MieruSession>, 64>& batch_dirty_sessions) {
    if (n < m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN) return;
    if (role_ == Role::Client &&
        (peer.port != default_peer_.port || peer.addr != default_peer_.addr)) {
        return;
    }

    const uint8_t* nonce = pkt;
    const uint8_t* sealed_meta = pkt + m::NONCE_LEN;
    uint8_t* rest = pkt + 72;
    const size_t rest_len = n - 72;

    auto* pslot_ptr =
        (preloaded_pslot && preloaded_pslot->occupied &&
         preloaded_pslot->peer == peer && preloaded_pslot->primary_id)
            ? preloaded_pslot
            : &rx_cache.lookup_or_load_peer(*this, peer);
    std::shared_ptr<const PeerIdentity> matched_id;
    std::shared_ptr<const WindowKeyEntry> matched_ke;
    bool rotated_window_key = false;
    UnifiedMeta meta;
    std::optional<m::PacketSubkeyAead> pkt_aead;

    auto try_id = [&](const std::shared_ptr<const PeerIdentity>& id,
                      const uint8_t* pre_sub,
                      const uint8_t* pre_meta,
                      bool pre_checked) -> bool {
        if (!id || !id->is_gen_alive(role_)) return false;
        const WindowKeyEntry* tried_ke = nullptr;
        if (id->key_entry &&
            window_in_current_triplet(id->key_entry->window_sec,
                                      batch_center_win)) [[likely]] {
            tried_ke = id->key_entry.get();
            if (pre_checked) [[likely]] {
                if (pre_meta != nullptr) {
                    pkt_aead.emplace(
                        m::PacketSubkeyAead::PrecomputedSubkeyTag{},
                        pre_sub, nonce);
                    if (parse_unified_meta_into(pre_meta, batch_now_min,
                                                meta)) {
                        matched_id = id;
                        matched_ke = id->key_entry;
                        return true;
                    }
                    pkt_aead.reset();
                    return false;
                }
            } else {
                if (pre_sub != nullptr) {
                    pkt_aead.emplace(
                        m::PacketSubkeyAead::PrecomputedSubkeyTag{},
                        pre_sub, nonce);
                } else {
                    pkt_aead.emplace(id->key_entry->key, nonce);
                }
                uint8_t plain_meta[m::METADATA_LEN];
                if (pkt_aead->open_to(sealed_meta, 48, plain_meta)) {
                    if (parse_unified_meta_into(plain_meta, batch_now_min,
                                                meta)) {
                        matched_id = id;
                        matched_ke = id->key_entry;
                        return true;
                    }
                    pkt_aead.reset();
                    return false;
                }
                pkt_aead.reset();
            }
        }

        if (id->key_cache && id->hint.check(nonce)) {
            WindowTriplet trip =
                id->key_cache->get_triplet(batch_center_win);
            uint8_t plain_meta[m::METADATA_LEN];
            for (const auto& cand_ke : trip.entries) {
                if (!cand_ke || cand_ke.get() == tried_ke) continue;
                pkt_aead.emplace(cand_ke->key, nonce);
                if (!pkt_aead->open_to(sealed_meta, 48, plain_meta)) {
                    pkt_aead.reset();
                    continue;
                }
                if (!parse_unified_meta_into(plain_meta, batch_now_min,
                                             meta)) {
                    pkt_aead.reset();
                    return false;
                }
                matched_id = id;
                matched_ke = cand_ke;
                rotated_window_key = true;
                return true;
            }
        }
        return false;
    };

    auto try_slot_all = [&](ReactorPeerCacheEntry& sl,
                            const uint8_t* pre_sub,
                            const uint8_t* pre_meta,
                            bool pre_checked) -> bool {
        if (try_id(sl.primary_id, pre_sub, pre_meta, pre_checked)) {
            return true;
        }
        if (try_id(sl.secondary_id, nullptr, nullptr, false)) {
            return true;
        }
        for (const auto& ext : sl.extra_ids) {
            if (try_id(ext, nullptr, nullptr, false)) return true;
        }
        return false;
    };

    if (!try_slot_all(*pslot_ptr, precomputed_primary_subkey,
                      precomputed_primary_meta, primary_meta_checked))
        [[unlikely]] {
        pslot_ptr->occupied = false;
        pslot_ptr = &rx_cache.lookup_or_load_peer(*this, peer);
        (void)try_slot_all(*pslot_ptr, nullptr, nullptr, false);
    }

    if (matched_id && matched_ke && rotated_window_key) {
        auto updated_id = std::make_shared<PeerIdentity>(PeerIdentity{
            matched_ke, matched_id->key_cache, matched_id->username,
            matched_id->email, matched_id->hint, matched_id->gen});
        if (pslot_ptr->primary_id &&
            PeerContext::same_user_identity(
                *pslot_ptr->primary_id, matched_id->key_cache,
                matched_id->username)) {
            pslot_ptr->primary_id = updated_id;
        } else {
            pslot_ptr->secondary_id = std::move(pslot_ptr->primary_id);
            pslot_ptr->primary_id = updated_id;
        }
        pslot_ptr->occupied = true;
        matched_id = std::move(updated_id);
    }

    auto verify_and_decrypt_body = [&](const uint8_t*& out_plain,
                                       size_t& out_len) -> bool {
        out_plain = nullptr;
        out_len = 0;
        if (rest_len < meta.prefix_length) return false;
        uint8_t* body = rest + meta.prefix_length;
        const size_t body_len = rest_len - meta.prefix_length;
        if (meta.payload_length == 0) {
            return body_len == meta.suffix_length;
        }
        const size_t wire_len =
            static_cast<size_t>(meta.payload_length) + m::TAG_LEN;
        if (body_len != wire_len + meta.suffix_length) return false;
        if (m::is_low_entropy_protocol(meta.protocol)) [[unlikely]] {
            out_len = meta.extracted_length;
            if (low_entropy_scratch.capacity() < out_len) {
                low_entropy_scratch.ensure_capacity(
                    std::max<size_t>(out_len, 2048));
            }
            if (!m::low_entropy_decode_to(
                    body, meta.payload_length, out_len, meta.low_mode,
                    meta.low_mask, meta.rotation,
                    low_entropy_scratch.data())) {
                return false;
            }
            if (!pkt_aead->open_gather(
                    low_entropy_scratch.data(), out_len,
                    body + meta.payload_length,
                    low_entropy_scratch.data())) {
                return false;
            }
            out_plain = low_entropy_scratch.data();
            return true;
        }
        out_len = meta.payload_length;
        if (!pkt_aead->open_to(body, wire_len, body)) {
            return false;
        }
        out_plain = body;
        return true;
    };

    if (matched_id && matched_ke) [[likely]] {
        if (meta.protocol != m::OpenSessionRequest &&
            valid_incoming_proto(meta.protocol)) [[likely]] {
            if (const auto* cached_sp = rx_cache.lookup_session(
                    peer, meta.session_id, *matched_ke,
                    matched_id->key_cache.get(), batch_center_win))
                [[likely]] {
                const uint8_t* plain_ptr = nullptr;
                size_t plain_len = 0;
                if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
                if (replay_ &&
                    replay_->reject_and_record_nonce24(0, nonce)) {
                    return;
                }
                if (rotated_window_key && role_ == Role::Server) {
                    std::lock_guard<std::mutex> lock(sessions_mutex_);
                    if (PeerContext* pctx = peers_.find(peer)) {
                        pctx->bind_authenticated_key(
                            matched_ke, matched_id->key_cache,
                            matched_id->username, matched_id->hint,
                            matched_id->email, matched_id->gen);
                    }
                }
                MieruSession* raw_sess = cached_sp->get();
                raw_sess->on_segment(meta, plain_ptr, plain_len,
                                     /*in_udp_batch=*/true, batch_now_ns);
                if (!raw_sess->batch_dirty_flag) {
                    raw_sess->batch_dirty_flag = true;
                    batch_dirty_sessions.push_back(*cached_sp);
                }
                return;
            }
        }

        std::shared_ptr<MieruSession> existing_sess;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (PeerContext* pctx = peers_.find(peer)) {
                if (auto* w = pctx->sessions.find(meta.session_id)) {
                    if (auto s = w->lock();
                        s && s->accepts_packet_key(
                                 *matched_ke, matched_id->key_cache.get(),
                                 batch_center_win)) {
                        existing_sess = std::move(s);
                        rx_cache.store_session(peer, meta.session_id,
                                               existing_sess);
                    }
                }
            }
            if (!existing_sess && role_ == Role::Server &&
                (meta.protocol != m::OpenSessionRequest ||
                 meta.session_id == 0)) {
                return;
            }
        }

        const uint8_t* plain_ptr = nullptr;
        size_t plain_len = 0;
        if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
        if (replay_ && replay_->reject_and_record_nonce24(0, nonce)) {
            return;
        }
        if (rotated_window_key && existing_sess && role_ == Role::Server) {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (PeerContext* pctx = peers_.find(peer)) {
                pctx->bind_authenticated_key(
                    matched_ke, matched_id->key_cache,
                    matched_id->username, matched_id->hint,
                    matched_id->email, matched_id->gen);
            }
        }
        std::shared_ptr<MieruSession> sess;
        if (existing_sess && meta.protocol != m::OpenSessionRequest &&
            valid_incoming_proto(meta.protocol)) {
            existing_sess->on_segment(meta, plain_ptr, plain_len,
                                      /*in_udp_batch=*/true, batch_now_ns);
            sess = std::move(existing_sess);
        } else {
            sess = dispatch_segment(
                peer, meta, plain_ptr, plain_len, matched_id->username,
                matched_id->hint, matched_id->email, matched_id->gen,
                matched_ke, matched_id->key_cache,
                /*in_udp_batch=*/true, batch_center_win);
            if (sess) {
                pslot_ptr->occupied = false;
                rx_cache.store_session(peer, meta.session_id, sess);
            }
        }
        if (sess && !sess->batch_dirty_flag) {
            sess->batch_dirty_flag = true;
            batch_dirty_sessions.push_back(std::move(sess));
        }
        return;
    }

    // Keep first-packet discovery allocations out of established sessions.
    auto disc = discover_first(peer.ip_only_hash32(), nonce, sealed_meta);
    if (!disc.has_value()) return;
    meta = disc->meta;
    if (meta.session_id == 0) return;
    if (role_ == Role::Server && meta.protocol != m::OpenSessionRequest) {
        bool has_authorized_existing = false;
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (PeerContext* pctx = peers_.find(peer)) {
            if (auto* w = pctx->sessions.find(meta.session_id)) {
                if (auto s = w->lock();
                    s && s->accepts_packet_key(*disc->key_entry,
                                               disc->key_cache.get(),
                                               batch_center_win)) {
                    has_authorized_existing = true;
                }
            }
        }
        if (!has_authorized_existing) return;
    }
    pkt_aead.emplace(disc->key_entry->key, nonce);
    const uint8_t* plain_ptr = nullptr;
    size_t plain_len = 0;
    if (!verify_and_decrypt_body(plain_ptr, plain_len)) return;
    if (replay_ && replay_->reject_and_record_nonce24(0, nonce)) {
        return;
    }
    auto sess = dispatch_segment(
        peer, meta, plain_ptr, plain_len, disc->username, disc->hint,
        disc->email, disc->generation, disc->key_entry, disc->key_cache,
        /*in_udp_batch=*/true, batch_center_win);
    if (sess) {
        pslot_ptr->occupied = false;
        rx_cache.store_session(peer, meta.session_id, sess);
        if (!sess->batch_dirty_flag) {
            sess->batch_dirty_flag = true;
            batch_dirty_sessions.push_back(std::move(sess));
        }
    }
}

void MieruLink::udp_reactor_loop() {
    tls_active_udp_reactor_ = this;
    struct ReactorTlsGuard {
        ~ReactorTlsGuard() { tls_active_udp_reactor_ = nullptr; }
    } tls_guard;

    ReactorRxCache rx_cache;
    m::AlignedRawBuf low_entropy_scratch;
    m::SmallVec<std::shared_ptr<MieruSession>, 64> batch_dirty;
    PendingSessions pending_delack;
    PendingSessions pending_uplink_coalesce;
    reactor_tx_slab_.ensure_capacity(kUdpIoBatchSize * kReactorTxSlotBytes);
    reactor_tx_count_ = 0;
    int64_t last_peer_sweep_ns = steady_now_ns();

#if defined(__APPLE__) || defined(__FreeBSD__)
    const int init_fd = fd_.load(std::memory_order_acquire);
    const int kq_fd = (init_fd >= 0) ? ::kqueue() : -1;
    struct KqGuard {
        int fd;
        ~KqGuard() {
            if (fd >= 0) ::close(fd);
        }
    } kq_guard{kq_fd};
    if (kq_fd >= 0) {
        (void)::fcntl(kq_fd, F_SETFD, FD_CLOEXEC);
        struct kevent reg[2]{};
        int nreg = 0;
        EV_SET(&reg[nreg++], static_cast<uintptr_t>(init_fd), EVFILT_READ,
               EV_ADD | EV_ENABLE, 0, 0, reinterpret_cast<void*>(1));
        if (wake_pipe_[0] >= 0) {
            EV_SET(&reg[nreg++], static_cast<uintptr_t>(wake_pipe_[0]),
                   EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
                   reinterpret_cast<void*>(2));
        }
        (void)::kevent(kq_fd, reg, nreg, nullptr, 0, nullptr);
    }
#endif

#ifdef __linux__
    static constexpr size_t kLinuxGroMsgs = 8;
    static constexpr size_t kLinuxGroSlotBytes = 65536;
    static constexpr size_t kMaxUdpSubPkts = 384;
    static constexpr size_t kGroCmsgSpace = CMSG_SPACE(sizeof(uint16_t));
    static constexpr size_t kMaxConsecutiveUdpDrains = 8;
#if KERLICO_HAS_LINUX_IO_URING
    static constexpr size_t kProactorCmsgSpace = 64;
    static constexpr uint64_t kUdpWakeTag = 0x7577'0000'0000'0001ULL;
    static constexpr uint64_t kUdpRecvMultiTag = 0x7572'0000'0000'0002ULL;
    m::LinuxIoUring rx_uring;
    bool use_proactor_udp_rx = false;
    int udp_rx_fixed = -1;
    int wake_rx_fixed = -1;
    bool udp_rx_armed = false;
    struct msghdr rx_tpl_msg{};
    rx_tpl_msg.msg_namelen = sizeof(sockaddr_storage);
    rx_tpl_msg.msg_controllen = kProactorCmsgSpace;
    m::SmallVec<m::uring_abi::Cqe, 32> deferred_udp_cqes;
    m::SmallVec<uint16_t, 32> used_rx_bids;
    if (rx_uring.init(256, /*single_issuer=*/true)) {
        const int init_udp_fd = fd_.load(std::memory_order_acquire);
        // Use raw descriptors instead of `IORING_REGISTER_FILES` to avoid
        // pinning `io_rsrc_node` epochs on Linux 6.x `rsrc_ref_list`.
        if (rx_uring.init_pbuf_ring(
                /*count=*/32u, /*headroom=*/0u,
                /*data_len=*/kLinuxGroSlotBytes + 256u, /*tailroom=*/0u)) {
            if (wake_pipe_[0] >= 0) {
                (void)rx_uring.prep_poll_add_fixed(
                    wake_pipe_[0], wake_rx_fixed, POLLIN, kUdpWakeTag,
                    /*multishot=*/true);
            }
            if (init_udp_fd >= 0 &&
                rx_uring.prep_recvmsg_multishot(
                    init_udp_fd, udp_rx_fixed, &rx_tpl_msg,
                    kUdpRecvMultiTag)) {
                udp_rx_armed = true;
                use_proactor_udp_rx = true;
            }
        }
    }
#endif
    m::AlignedRawBuf rx_slab{kLinuxGroMsgs * kLinuxGroSlotBytes};
    m::AlignedRawBuf rx_cmsgs{kLinuxGroMsgs * kGroCmsgSpace};
    std::array<sockaddr_storage, kLinuxGroMsgs> rx_addrs{};
    std::array<struct iovec, kLinuxGroMsgs> rx_iovs{};
    std::array<struct mmsghdr, kLinuxGroMsgs> rx_msgs{};
    for (size_t i = 0; i < kLinuxGroMsgs; ++i) {
        rx_iovs[i].iov_base = rx_slab.data() + i * kLinuxGroSlotBytes;
        rx_iovs[i].iov_len = kLinuxGroSlotBytes;
        rx_msgs[i].msg_hdr.msg_name = &rx_addrs[i];
        rx_msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
        rx_msgs[i].msg_hdr.msg_iov = &rx_iovs[i];
        rx_msgs[i].msg_hdr.msg_iovlen = 1;
        rx_msgs[i].msg_hdr.msg_control = rx_cmsgs.data() + i * kGroCmsgSpace;
        rx_msgs[i].msg_hdr.msg_controllen = kGroCmsgSpace;
    }
#else
    static constexpr size_t kFastSlotBytes = 2048;
    static constexpr size_t kMaxUdpSubPkts = kUdpIoBatchSize;
    static constexpr size_t kMaxConsecutiveUdpDrains = 4;
    m::AlignedRawBuf rx_slab{kUdpIoBatchSize * kFastSlotBytes};
    std::array<sockaddr_storage, kUdpIoBatchSize> rx_addrs{};
#endif
    std::array<uint8_t*, kMaxUdpSubPkts> rx_ptrs;
    std::array<size_t, kMaxUdpSubPkts> rx_lens;
    std::array<PeerKey, kMaxUdpSubPkts> rx_peers;
    std::array<ReactorPeerCacheEntry*, kMaxUdpSubPkts> pkt_pslots;
    alignas(16) uint8_t batch_subkeys[kMaxUdpSubPkts][m::KEY_LEN];
    alignas(16) uint8_t batch_plain_meta[kMaxUdpSubPkts][m::METADATA_LEN];
    std::array<uint8_t, kMaxUdpSubPkts> has_pre_subkey;
    std::array<uint8_t, kMaxUdpSubPkts> pre_meta_checked;
    std::array<uint8_t, kMaxUdpSubPkts> pre_meta_valid;

    while (is_alive()) {
        const int fd = fd_.load(std::memory_order_acquire);
        if (fd < 0) break;

        rx_cache.sync_epoch(sessions_epoch_.load(std::memory_order_acquire));

        const int64_t wait_ns = udp_wait_ns(pending_delack, pending_uplink_coalesce);

        bool fd_ready = false;
        bool wake_ready = false;
        bool fd_invalid = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        bool proactor_delivered = false;
        size_t proactor_valid_cnt = 0;
        bool proactor_need_rearm = false;
        bool wake_need_rearm = false;
        used_rx_bids.clear();
        if (use_proactor_udp_rx) {
            if (!udp_rx_armed) {
                if (rx_uring.prep_recvmsg_multishot(
                        fd, udp_rx_fixed, &rx_tpl_msg, kUdpRecvMultiTag)) {
                    udp_rx_armed = true;
                }
            }
            const int64_t eff_wait =
                deferred_udp_cqes.empty() ? wait_ns : 0LL;
            const int urc = rx_uring.submit_and_wait_ns(eff_wait);
            if (urc < 0 && errno != ETIME && errno != EINTR) {
                use_proactor_udp_rx = false;
            } else {
                auto handle_udp_cqe = [&](const m::uring_abi::Cqe& c) noexcept {
                    const bool has_more =
                        (c.flags & m::uring_abi::kCqeFMore) != 0;
                    const bool has_buf =
                        (c.flags & m::uring_abi::kCqeFBuffer) != 0;
                    const uint16_t bid = has_buf
                        ? static_cast<uint16_t>(
                              c.flags >> m::uring_abi::kCqeBufferShift)
                        : 0u;
                    if (c.user_data == kUdpWakeTag) {
                        if (c.res == -EINVAL &&
                            rx_uring.poll_multi_supported()) {
                            rx_uring.disable_poll_multi();
                            wake_need_rearm = true;
                            return;
                        }
                        wake_ready = true;
                        if (!has_more) wake_need_rearm = true;
                        return;
                    }
                    if (c.user_data != kUdpRecvMultiTag) return;
                    if (!has_more) udp_rx_armed = false;
                    if (c.res == -EINVAL) {
                        if (has_buf) rx_uring.recycle_pbuf(bid);
                        rx_uring.disable_recv_multi();
                        use_proactor_udp_rx = false;
                        return;
                    }
                    if (c.res == -ENOBUFS) {
                        if (has_buf) rx_uring.recycle_pbuf(bid);
                        proactor_need_rearm = true;
                        return;
                    }
                    if (c.res == -ECANCELED) {
                        if (has_buf) rx_uring.recycle_pbuf(bid);
                        return;
                    }
                    if (c.res < 0) {
                        if (has_buf) rx_uring.recycle_pbuf(bid);
                        if (role_ == Role::Client) fd_invalid = true;
                        else proactor_need_rearm = true;
                        return;
                    }
                    const size_t name_off = sizeof(m::uring_abi::UringRecvmsgOut);
                    const size_t ctrl_off = name_off + rx_tpl_msg.msg_namelen;
                    const size_t pay_off = ctrl_off + rx_tpl_msg.msg_controllen;
                    if (!has_buf || static_cast<size_t>(c.res) < pay_off) {
                        if (has_buf) rx_uring.recycle_pbuf(bid);
                        if (!has_more) proactor_need_rearm = true;
                        return;
                    }
                    uint8_t* raw = rx_uring.pbuf_data(bid);
                    m::uring_abi::UringRecvmsgOut out{};
                    std::memcpy(&out, raw, sizeof(out));
                    const size_t avail_payload =
                        static_cast<size_t>(c.res) - pay_off;
                    if ((out.flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
                        out.controllen > rx_tpl_msg.msg_controllen ||
                        out.payloadlen < 72 ||
                        out.payloadlen > avail_payload ||
                        pay_off + out.payloadlen > kLinuxGroSlotBytes + 256u) {
                        rx_uring.recycle_pbuf(bid);
                        if (!has_more) proactor_need_rearm = true;
                        return;
                    }
                    uint16_t gro_seg = 0;
                    if (out.controllen >= sizeof(struct cmsghdr)) {
                        struct msghdr cmh{};
                        cmh.msg_control = raw + ctrl_off;
                        cmh.msg_controllen = out.controllen;
                        for (struct cmsghdr* cm = CMSG_FIRSTHDR(&cmh);
                             cm != nullptr; cm = CMSG_NXTHDR(&cmh, cm)) {
                            if (cm->cmsg_level == SOL_UDP &&
                                cm->cmsg_type == UDP_GRO &&
                                cm->cmsg_len >=
                                    CMSG_LEN(sizeof(uint16_t))) {
                                std::memcpy(&gro_seg, CMSG_DATA(cm),
                                            sizeof(uint16_t));
                                break;
                            }
                        }
                    }
                    PeerKey pkey = default_peer_;
                    if (out.namelen > 0 &&
                        out.namelen <= sizeof(sockaddr_storage)) {
                        sockaddr_storage ss{};
                        std::memcpy(&ss, raw + name_off, out.namelen);
                        pkey = PeerKey::from_sockaddr(
                            reinterpret_cast<const sockaddr*>(&ss));
                    }
                    uint8_t* pay_base = raw + pay_off;
                    const size_t total_len = out.payloadlen;
                    bool kept = false;
                    if (gro_seg > 0 && total_len > gro_seg) {
                        size_t off = 0;
                        while (off < total_len &&
                               proactor_valid_cnt < kMaxUdpSubPkts) {
                            const size_t seg_len = std::min<size_t>(
                                gro_seg, total_len - off);
                            if (seg_len >= 72) {
                                rx_ptrs[proactor_valid_cnt] =
                                    pay_base + off;
                                rx_lens[proactor_valid_cnt] = seg_len;
                                rx_peers[proactor_valid_cnt] = pkey;
                                ++proactor_valid_cnt;
                                kept = true;
                            }
                            off += seg_len;
                        }
                    } else if (proactor_valid_cnt < kMaxUdpSubPkts) {
                        rx_ptrs[proactor_valid_cnt] = pay_base;
                        rx_lens[proactor_valid_cnt] = total_len;
                        rx_peers[proactor_valid_cnt] = pkey;
                        ++proactor_valid_cnt;
                        kept = true;
                    }
                    if (kept) {
                        used_rx_bids.push_back(bid);
                    } else {
                        rx_uring.recycle_pbuf(bid);
                    }
                    if (!has_more) proactor_need_rearm = true;
                };

                for (size_t di = 0; di < deferred_udp_cqes.size(); ++di) {
                    handle_udp_cqe(deferred_udp_cqes[di]);
                }
                deferred_udp_cqes.clear();
                rx_uring.for_each_cqe(handle_udp_cqe);

                // Drain queued completions before polling the kernel for more.
                while (rx_uring.cqe_ready() && used_rx_bids.size() < 24 &&
                       proactor_valid_cnt + 48 < kMaxUdpSubPkts) {
                    rx_uring.for_each_cqe(handle_udp_cqe);
                }
                for (int reap = 0;
                     reap < 2 && use_proactor_udp_rx && udp_rx_armed &&
                     proactor_valid_cnt >= 4 && used_rx_bids.size() < 24 &&
                     proactor_valid_cnt + 48 < kMaxUdpSubPkts;
                     ++reap) {
                    const size_t before = proactor_valid_cnt;
                    (void)rx_uring.submit_and_wait_ns(0);
                    rx_uring.for_each_cqe(handle_udp_cqe);
                    if (proactor_valid_cnt == before) break;
                }

                if (wake_need_rearm && wake_pipe_[0] >= 0) {
                    (void)rx_uring.prep_poll_add_fixed(
                        wake_pipe_[0], wake_rx_fixed, POLLIN, kUdpWakeTag,
                        /*multishot=*/true);
                }
                if (use_proactor_udp_rx) {
                    proactor_delivered = true;
                    fd_ready = (proactor_valid_cnt > 0);
                }
            }
        }
        if (!proactor_delivered)
#endif
#if defined(__APPLE__) || defined(__FreeBSD__)
        if (kq_fd >= 0) {
            struct kevent kev_out[2];
            struct timespec ts{
                static_cast<time_t>(wait_ns / 1'000'000'000LL),
                static_cast<long>(wait_ns % 1'000'000'000LL)};
            const int nev = ::kevent(kq_fd, nullptr, 0, kev_out, 2, &ts);
            if (nev < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < nev; ++i) {
                const uintptr_t tag =
                    reinterpret_cast<uintptr_t>(kev_out[i].udata);
                if (tag == 2) {
                    wake_ready = true;
                } else if (tag == 1) {
                    if ((kev_out[i].flags & EV_ERROR) != 0) {
                        fd_invalid = true;
                    } else {
                        fd_ready = true;
                    }
                }
            }
        } else
#endif
        {
            struct pollfd pfds[2];
            nfds_t nfds = 1;
            pfds[0] = pollfd{fd, POLLIN, 0};
            if (wake_pipe_[0] >= 0) {
                pfds[1] = pollfd{wake_pipe_[0], POLLIN, 0};
                nfds = 2;
            }
#ifdef __linux__
            struct timespec ts{
                static_cast<time_t>(wait_ns / 1'000'000'000LL),
                static_cast<long>(wait_ns % 1'000'000'000LL)};
            const int pr = ::ppoll(pfds, nfds, &ts, nullptr);
#else
            const int timeout_ms =
                (wait_ns <= 0)
                    ? 0
                    : static_cast<int>((wait_ns + 999'999LL) / 1'000'000LL);
            const int pr = ::poll(pfds, nfds, timeout_ms);
#endif
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
                wake_ready = true;
            }
            if (pr > 0 && (pfds[0].revents & POLLNVAL) != 0) {
                fd_invalid = true;
            }
            if (pr > 0 &&
                (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
                fd_ready = true;
            }
        }

        if (wake_ready) {
            drain_wake_pipe();
        }
        if (fd_invalid) {
            break;
        }

        rx_cache.sync_epoch(sessions_epoch_.load(std::memory_order_acquire));

        // Defer reader wakeups and ACKs until the receive burst ends.
        if (fd_ready) {
            batch_dirty.clear();
            int64_t drain_now_ns = steady_now_ns();
            uint64_t batch_unix_sec = unix_now_at(drain_now_ns);
            uint32_t batch_now_min =
                static_cast<uint32_t>(batch_unix_sec / 60);
            uint64_t batch_center_win =
                m::rounded_time_window(batch_unix_sec);
            bool fatal_client_err = false;

            for (size_t drain_round = 0;
                 drain_round < kMaxConsecutiveUdpDrains; ++drain_round) {
                if (drain_round > 0) {
                    drain_now_ns = steady_now_ns();
                    batch_unix_sec = unix_now_at(drain_now_ns);
                    batch_now_min =
                        static_cast<uint32_t>(batch_unix_sec / 60);
                    batch_center_win =
                        m::rounded_time_window(batch_unix_sec);
                }
                size_t valid_cnt = 0;
                bool socket_had_full_batch = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                if (proactor_delivered) {
                    valid_cnt = proactor_valid_cnt;
                    socket_had_full_batch = false;
                } else
#endif
#ifdef __linux__
                {
                for (size_t i = 0; i < kLinuxGroMsgs; ++i) {
                    rx_msgs[i].msg_hdr.msg_namelen =
                        sizeof(sockaddr_storage);
                    rx_msgs[i].msg_hdr.msg_controllen = kGroCmsgSpace;
                    rx_msgs[i].msg_hdr.msg_flags = 0;
                    rx_msgs[i].msg_len = 0;
                }
                int got = 0;
                do {
                    got = ::recvmmsg(fd, rx_msgs.data(),
                                     static_cast<unsigned>(kLinuxGroMsgs),
                                     MSG_DONTWAIT, nullptr);
                } while (got < 0 && errno == EINTR);
                if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                    role_ == Role::Client) {
                    fatal_client_err = true;
                    break;
                }
                socket_had_full_batch =
                    (got == static_cast<int>(kLinuxGroMsgs));
                for (int i = 0; i < got; ++i) {
                    const size_t slot = static_cast<size_t>(i);
                    if ((rx_msgs[slot].msg_hdr.msg_flags & MSG_TRUNC) != 0) {
                        continue;
                    }
                    const size_t total_len = rx_msgs[slot].msg_len;
                    if (total_len < 72) continue;
                    uint16_t gro_seg = 0;
                    for (struct cmsghdr* cm =
                             CMSG_FIRSTHDR(&rx_msgs[slot].msg_hdr);
                         cm != nullptr;
                         cm = CMSG_NXTHDR(&rx_msgs[slot].msg_hdr, cm)) {
                        if (cm->cmsg_level == SOL_UDP &&
                            cm->cmsg_type == UDP_GRO &&
                            cm->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
                            std::memcpy(&gro_seg, CMSG_DATA(cm),
                                        sizeof(uint16_t));
                            break;
                        }
                    }
                    const PeerKey pkey =
                        (rx_msgs[slot].msg_hdr.msg_namelen == 0 &&
                         role_ == Role::Client)
                            ? default_peer_
                            : PeerKey::from_sockaddr(
                                  reinterpret_cast<const sockaddr*>(
                                      &rx_addrs[slot]));
                    uint8_t* slot_base =
                        rx_slab.data() + slot * kLinuxGroSlotBytes;
                    if (gro_seg > 0 && total_len > gro_seg) {
                        size_t off = 0;
                        while (off < total_len &&
                               valid_cnt < kMaxUdpSubPkts) {
                            const size_t seg_len =
                                std::min<size_t>(gro_seg, total_len - off);
                            if (seg_len >= 72) {
                                rx_ptrs[valid_cnt] = slot_base + off;
                                rx_lens[valid_cnt] = seg_len;
                                rx_peers[valid_cnt] = pkey;
                                ++valid_cnt;
                            }
                            off += seg_len;
                        }
                    } else if (valid_cnt < kMaxUdpSubPkts) {
                        rx_ptrs[valid_cnt] = slot_base;
                        rx_lens[valid_cnt] = total_len;
                        rx_peers[valid_cnt] = pkey;
                        ++valid_cnt;
                    }
                }
                }
#else
                size_t raw_got = 0;
                for (size_t pkt_i = 0; pkt_i < kUdpIoBatchSize; ++pkt_i) {
                    uint8_t* slot_base =
                        rx_slab.data() + valid_cnt * kFastSlotBytes;
                    struct iovec iov{slot_base, kFastSlotBytes};
                    struct msghdr msg{};
                    msg.msg_name = &rx_addrs[valid_cnt];
                    msg.msg_namelen = sizeof(sockaddr_storage);
                    msg.msg_iov = &iov;
                    msg.msg_iovlen = 1;
                    ssize_t n = ::recvmsg(fd, &msg, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (role_ == Role::Client) fatal_client_err = true;
                        break;
                    }
                    ++raw_got;
                    if ((msg.msg_flags & MSG_TRUNC) != 0 || n < 72) continue;
                    rx_ptrs[valid_cnt] = slot_base;
                    rx_lens[valid_cnt] = static_cast<size_t>(n);
                    rx_peers[valid_cnt] =
                        (msg.msg_namelen == 0 && role_ == Role::Client)
                            ? default_peer_
                            : PeerKey::from_sockaddr(
                                  reinterpret_cast<const sockaddr*>(
                                      &rx_addrs[valid_cnt]));
                    ++valid_cnt;
                }
                socket_had_full_batch = (raw_got == kUdpIoBatchSize);
#endif
                if (valid_cnt > 0) {
                    // Group packets across ports by shared window key before batch processing.
                    std::memset(has_pre_subkey.data(), 0, valid_cnt);
                    std::memset(pre_meta_checked.data(), 0, valid_cnt);
                    std::memset(pre_meta_valid.data(), 0, valid_cnt);

                    static constexpr size_t kMaxKeyGroups = 32;
                    struct KeyGroup {
                        const WindowKeyEntry* ke;
                        uint16_t head;
                        uint16_t tail;
                        uint16_t count;
                    };
                    KeyGroup key_groups[kMaxKeyGroups];
                    uint16_t next_in_grp[kMaxUdpSubPkts];
                    uint16_t grp_indices[kMaxUdpSubPkts];
                    size_t num_groups = 0;
                    size_t mru_g = 0;

                    for (size_t i = 0; i < valid_cnt; ++i) {
                        auto* pslot =
                            &rx_cache.lookup_or_load_peer(*this, rx_peers[i]);
                        pkt_pslots[i] = pslot;
                        if (!pslot->occupied || !pslot->primary_id ||
                            !pslot->primary_id->is_gen_alive(role_)) {
                            continue;
                        }
                        if ((!pslot->primary_id->key_entry ||
                             !window_in_current_triplet(
                                 pslot->primary_id->key_entry->window_sec,
                                 batch_center_win)) &&
                            pslot->primary_id->key_cache) {
                            auto refreshed =
                                pslot->primary_id->key_cache->get_or_derive(
                                    batch_center_win);
                            pslot->primary_id =
                                std::make_shared<PeerIdentity>(PeerIdentity{
                                    std::move(refreshed),
                                    pslot->primary_id->key_cache,
                                    pslot->primary_id->username,
                                    pslot->primary_id->email,
                                    pslot->primary_id->hint,
                                    pslot->primary_id->gen});
                        }
                        if (!pslot->primary_id->key_entry ||
                            !window_in_current_triplet(
                                pslot->primary_id->key_entry->window_sec,
                                batch_center_win)) {
                            continue;
                        }
                        const WindowKeyEntry* ke =
                            pslot->primary_id->key_entry.get();
                        size_t found_g = SIZE_MAX;
                        if (mru_g < num_groups &&
                            key_groups[mru_g].ke == ke) [[likely]] {
                            found_g = mru_g;
                        } else {
                            for (size_t g = 0; g < num_groups; ++g) {
                                if (key_groups[g].ke == ke) {
                                    found_g = g;
                                    mru_g = g;
                                    break;
                                }
                            }
                        }
                        const uint16_t idx16 = static_cast<uint16_t>(i);
                        if (found_g != SIZE_MAX) {
                            next_in_grp[key_groups[found_g].tail] = idx16;
                            key_groups[found_g].tail = idx16;
                            ++key_groups[found_g].count;
                        } else if (num_groups < kMaxKeyGroups) {
                            mru_g = num_groups;
                            key_groups[num_groups++] =
                                KeyGroup{ke, idx16, idx16, 1};
                        }
                    }

                    for (size_t g = 0; g < num_groups; ++g) {
                        const uint8_t* mkey = key_groups[g].ke->key;
                        const size_t cnt = key_groups[g].count;
                        uint16_t cur = key_groups[g].head;
                        for (size_t j = 0; j < cnt; ++j) {
                            grp_indices[j] = cur;
                            if (j + 1 < cnt) cur = next_in_grp[cur];
                        }

                        size_t k = 0;
                        while (k + 8 <= cnt) {
                            alignas(16) uint8_t n16[8][16];
                            alignas(16) uint8_t sub8[8][m::KEY_LEN];
                            alignas(16) uint8_t plain8[8][m::METADATA_LEN];
                            const uint8_t* n_ptrs[8];
                            const uint8_t* s_ptrs[8];
                            for (size_t j = 0; j < 8; ++j) {
                                const uint8_t* p_j =
                                    rx_ptrs[grp_indices[k + j]];
                                std::memcpy(n16[j], p_j, 16);
                                n_ptrs[j] = p_j;
                                s_ptrs[j] = p_j + m::NONCE_LEN;
                            }
                            m::hchacha20_subkey_batch8(mkey, n16, sub8);
                            const uint32_t m8 =
                                m::chacha20_poly1305_open_meta32_batch8(
                                    sub8, n_ptrs, s_ptrs, plain8);
                            for (size_t j = 0; j < 8; ++j) {
                                const uint16_t pi = grp_indices[k + j];
                                std::memcpy(batch_subkeys[pi], sub8[j],
                                            m::KEY_LEN);
                                const uint8_t ok_bit =
                                    static_cast<uint8_t>((m8 >> j) & 1u);
                                if (ok_bit) {
                                    std::memcpy(batch_plain_meta[pi],
                                                plain8[j], m::METADATA_LEN);
                                }
                                has_pre_subkey[pi] = 1;
                                pre_meta_checked[pi] = 1;
                                pre_meta_valid[pi] = ok_bit;
                            }
                            k += 8;
                        }
                        if (k + 4 <= cnt) {
                            alignas(16) uint8_t n16[4][16];
                            alignas(16) uint8_t sub4[4][m::KEY_LEN];
                            alignas(16) uint8_t plain4[4][m::METADATA_LEN];
                            const uint8_t* n_ptrs[4];
                            const uint8_t* s_ptrs[4];
                            for (size_t j = 0; j < 4; ++j) {
                                const uint8_t* p_j =
                                    rx_ptrs[grp_indices[k + j]];
                                std::memcpy(n16[j], p_j, 16);
                                n_ptrs[j] = p_j;
                                s_ptrs[j] = p_j + m::NONCE_LEN;
                            }
                            m::hchacha20_subkey_batch4(mkey, n16, sub4);
                            const uint32_t m4 =
                                m::chacha20_poly1305_open_meta32_batch4(
                                    sub4, n_ptrs, s_ptrs, plain4);
                            for (size_t j = 0; j < 4; ++j) {
                                const uint16_t pi = grp_indices[k + j];
                                std::memcpy(batch_subkeys[pi], sub4[j],
                                            m::KEY_LEN);
                                const uint8_t ok_bit =
                                    static_cast<uint8_t>((m4 >> j) & 1u);
                                if (ok_bit) {
                                    std::memcpy(batch_plain_meta[pi],
                                                plain4[j], m::METADATA_LEN);
                                }
                                has_pre_subkey[pi] = 1;
                                pre_meta_checked[pi] = 1;
                                pre_meta_valid[pi] = ok_bit;
                            }
                            k += 4;
                        }
                        if (k < cnt) {
                            const size_t rem = cnt - k;
                            alignas(16) uint8_t n16[4][16];
                            alignas(16) uint8_t sub_tail[4][m::KEY_LEN];
                            alignas(16) uint8_t plain_tail[4][m::METADATA_LEN];
                            const uint8_t* n_ptrs[4];
                            const uint8_t* s_ptrs[4];
                            for (size_t j = 0; j < 4; ++j) {
                                const uint8_t* p_j =
                                    rx_ptrs[grp_indices[k + ((j < rem) ? j : 0)]];
                                std::memcpy(n16[j], p_j, 16);
                                n_ptrs[j] = p_j;
                                s_ptrs[j] = p_j + m::NONCE_LEN;
                            }
                            m::hchacha20_subkey_batch4(mkey, n16, sub_tail);
                            const uint32_t m4 =
                                m::chacha20_poly1305_open_meta32_batch4(
                                    sub_tail, n_ptrs, s_ptrs, plain_tail);
                            for (size_t j = 0; j < rem; ++j) {
                                const uint16_t pi = grp_indices[k + j];
                                std::memcpy(batch_subkeys[pi],
                                            sub_tail[j], m::KEY_LEN);
                                const uint8_t ok_bit =
                                    static_cast<uint8_t>((m4 >> j) & 1u);
                                if (ok_bit) {
                                    std::memcpy(batch_plain_meta[pi],
                                                plain_tail[j],
                                                m::METADATA_LEN);
                                }
                                has_pre_subkey[pi] = 1;
                                pre_meta_checked[pi] = 1;
                                pre_meta_valid[pi] = ok_bit;
                            }
                        }
                    }

                    for (size_t i = 0; i < valid_cnt; ++i) {
                        process_one_udp_datagram(
                            rx_ptrs[i], rx_lens[i], rx_peers[i],
                            pkt_pslots[i], drain_now_ns, batch_now_min,
                            batch_center_win,
                            has_pre_subkey[i] ? batch_subkeys[i] : nullptr,
                            pre_meta_valid[i] ? batch_plain_meta[i] : nullptr,
                            pre_meta_checked[i] != 0, rx_cache,
                            low_entropy_scratch, batch_dirty);
                    }
                }

                if (fatal_client_err || !socket_had_full_batch) break;
                rx_cache.sync_epoch(
                    sessions_epoch_.load(std::memory_order_acquire));
            }
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            if (!used_rx_bids.empty()) {
                for (size_t bi = 0; bi < used_rx_bids.size(); ++bi) {
                    rx_uring.recycle_pbuf(used_rx_bids[bi]);
                }
                used_rx_bids.clear();
                rx_uring.commit_pbuf_tail();
            }
            if (use_proactor_udp_rx &&
                (proactor_need_rearm || !udp_rx_armed)) {
                if (rx_uring.prep_recvmsg_multishot(
                        fd, udp_rx_fixed, &rx_tpl_msg, kUdpRecvMultiTag)) {
                    udp_rx_armed = true;
                }
            }
#endif
            if (fatal_client_err) break;

            // Coalesce reader/uplink wakeups & ACKs across all dirty sessions.
            const int64_t flush_ns = steady_now_ns();
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            m::SmallVec<std::shared_ptr<MieruSession>, 32> imm_uring_uplinks;
            MieruSession* imm_uring_raw[kUdpIoBatchSize];
            size_t imm_uring_cnt = 0;
#endif
            for (auto& s : batch_dirty) {
                s->batch_dirty_flag = false;
                bool defer_up = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                bool ready_up = false;
                const bool want_batch_up =
                    rx_uring.available() &&
                    imm_uring_cnt < kUdpIoBatchSize;
                if (s->flush_batch_ack(
                        flush_ns, defer_up,
                        want_batch_up ? &ready_up : nullptr) &&
                    !s->in_reactor_delack_list) {
                    s->in_reactor_delack_list = true;
                    pending_delack.push_back(s);
                }
                if (ready_up) {
                    imm_uring_raw[imm_uring_cnt++] = s.get();
                    imm_uring_uplinks.push_back(std::move(s));
                    continue;
                }
#else
                if (s->flush_batch_ack(flush_ns, defer_up) &&
                    !s->in_reactor_delack_list) {
                    s->in_reactor_delack_list = true;
                    pending_delack.push_back(s);
                }
#endif
                if (defer_up && !s->in_reactor_uplink_coalesce) {
                    s->in_reactor_uplink_coalesce = true;
                    s->uplink_coalesce_deadline_ns =
                        flush_ns + kUdpUplinkCoalesceNs;
                    pending_uplink_coalesce.push_back(std::move(s));
                }
            }
            batch_dirty.clear();
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            if (imm_uring_cnt > 0) {
                flush_uplinks_and_reactor_tx_uring(
                    rx_uring, imm_uring_raw, imm_uring_cnt,
                    &deferred_udp_cqes);
            } else {
                flush_reactor_tx_queue();
            }
#else
            flush_reactor_tx_queue();
#endif
        }

        if (!pending_uplink_coalesce.empty()) {
            const int64_t check_ns = steady_now_ns();
            size_t wi = 0;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            m::SmallVec<std::shared_ptr<MieruSession>, 32> due_uplinks;
            MieruSession* due_raw[kUdpIoBatchSize];
            size_t due_cnt = 0;
#endif
            for (size_t ri = 0; ri < pending_uplink_coalesce.size(); ++ri) {
                auto& s = pending_uplink_coalesce[ri];
                if (s->is_closed() || !s->in_reactor_uplink_coalesce) {
                    s->in_reactor_uplink_coalesce = false;
                    continue;
                }
                if (check_ns >= s->uplink_coalesce_deadline_ns ||
                    !s->should_defer_adopted_udp_uplink(true)) {
                    s->in_reactor_uplink_coalesce = false;
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
                    if (rx_uring.available() &&
                        due_cnt < kUdpIoBatchSize) {
                        due_raw[due_cnt++] = s.get();
                        due_uplinks.push_back(std::move(s));
                        continue;
                    }
#endif
                    s->flush_adopted_uplink(false);
                    continue;
                }
                if (wi != ri) pending_uplink_coalesce[wi] = std::move(s);
                ++wi;
            }
            pending_uplink_coalesce.resize_truncate(wi);
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
            if (due_cnt > 0) {
                flush_uplinks_and_reactor_tx_uring(
                    rx_uring, due_raw, due_cnt, &deferred_udp_cqes);
            } else {
                flush_reactor_tx_queue();
            }
#else
            flush_reactor_tx_queue();
#endif
        }

        flush_delayed_acks(pending_delack);
        run_due_timers(last_peer_sweep_ns);
    }
    for (auto& s : pending_uplink_coalesce) {
        s->in_reactor_uplink_coalesce = false;
        if (!s->is_closed()) s->flush_adopted_uplink(false);
    }
    pending_uplink_coalesce.clear();
    for (auto& s : pending_delack) {
        s->in_reactor_delack_list = false;
    }
    pending_delack.clear();
    flush_reactor_tx_queue();
    rx_cache.clear();
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    rx_uring.shutdown();
#endif
#if defined(__APPLE__) || defined(__FreeBSD__)
    if (kq_guard.fd >= 0) {
        ::close(kq_guard.fd);
        kq_guard.fd = -1;
    }
#endif
    close_link();
    reap_carrier_fd_after_reader();
}

}  // namespace kerlico::mieru_internal
