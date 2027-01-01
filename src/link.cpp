#include "link.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

MieruLink::MieruLink(Role role, bool is_tcp, int fd, uint16_t mtu, PeerKey default_peer,
                     std::shared_ptr<m::SimdReplayFilter> replay,
                     void* user_dir_ctx,
                     UserDirGetterFn get_user_dir_fn,
                     SessionHandlerFn on_new_session, MieruIdleConfig idle_cfg,
                     MieruTrafficPattern traffic_pattern)
    : role_(role),
      is_tcp_(is_tcp),
      fd_(fd),
      mtu_(mtu),
      default_peer_(default_peer),
      replay_(std::move(replay)),
      user_dir_ctx_(user_dir_ctx),
      get_user_dir_fn_(get_user_dir_fn),
      on_new_session_(std::move(on_new_session)),
      idle_cfg_(idle_cfg),
      traffic_pattern_(traffic_pattern),
      last_wire_activity_ns_(steady_now_ns()) {
    if (is_tcp_) {
        tcp_send_.set_nonce_pattern(traffic_pattern_.nonce);
    } else {
        set_nonblocking(fd, true);
        if (::pipe(wake_pipe_) == 0) {
            (void)::fcntl(wake_pipe_[0], F_SETFD, FD_CLOEXEC);
            (void)::fcntl(wake_pipe_[1], F_SETFD, FD_CLOEXEC);
            set_nonblocking(wake_pipe_[0], true);
            set_nonblocking(wake_pipe_[1], true);
        }
    }
}

MieruLink::~MieruLink() {
    shutdown_and_join();
    // The reader holds self until its loop exits. If it drops the last
    // reference, it detaches instead of joining and still owns the descriptors.
    reap_carrier_fd_after_reader();
    close_wake_pipe();
}

void MieruLink::shutdown_and_join() {
    close_link();
    CompactThread rt;
    bool was_started = false;
    {
        std::lock_guard<std::mutex> jlock(reader_join_mu_);
        was_started = reader_started_;
        if (reader_thread_.joinable()) {
            if (reader_thread_.is_current_thread()) {
                reader_thread_.detach();
                return;
            }
            rt = std::move(reader_thread_);
        }
    }
    if (rt.joinable()) {
        rt.join();
        // Only the joining caller knows the reader has stopped polling.
        reap_carrier_fd_after_reader();
        close_wake_pipe();
    } else if (!was_started) {
        reap_carrier_fd_after_reader();
        close_wake_pipe();
    }
}

void MieruLink::init_client(const std::string& username,
                            std::shared_ptr<const WindowKeyEntry> key_entry,
                            std::shared_ptr<UserWindowKeyCache> key_cache) {
    std::lock_guard<std::mutex> lock(send_mutex_);
    bound_username_ = username;
    bound_hint_ = m::UserHintHasher(username);
    client_key_entry_ = std::move(key_entry);
    client_key_cache_ = std::move(key_cache);
    client_peer_identity_ = std::make_shared<PeerIdentity>(
        PeerIdentity{client_key_entry_, client_key_cache_, bound_username_,
                     "", bound_hint_, std::weak_ptr<void>{}});
    if (is_tcp_) {
        tcp_send_.reset_key(client_key_entry_->key);
    }
}

void MieruLink::start() {
    auto self = shared_from_this();
    std::lock_guard<std::mutex> jlock(reader_join_mu_);
    if (is_tcp_) {
        reader_thread_ = CompactThread([self]() { self->tcp_reader_loop(); });
    } else {
        reader_thread_ = CompactThread([self]() { self->udp_reactor_loop(); });
    }
    reader_started_ = true;
}

bool MieruLink::has_open_sessions() {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    bool any = false;
    peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
        if (any) return;
        pctx.sessions.erase_if([&](uint32_t, std::weak_ptr<MieruSession>& w) {
            auto s = w.lock();
            if (!s || s->is_closed()) return true;
            any = true;
            return false;
        });
        if (!pctx.closing_sessions.empty()) any = true;
    });
    return any;
}

size_t MieruLink::active_session_count() {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    size_t count = 0;
    peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
        pctx.sessions.erase_if([&](uint32_t, std::weak_ptr<MieruSession>& w) {
            auto s = w.lock();
            if (!s || s->is_closed()) return true;
            ++count;
            return false;
        });
    });
    return count;
}

std::shared_ptr<MieruSession> MieruLink::create_client_session() {
    if (!is_alive() || !client_key_entry_) return nullptr;
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    if (!is_alive()) return nullptr;
    PeerContext& pctx = peers_.get_or_emplace(default_peer_);
    pctx.primary_id = client_peer_identity_;
    pctx.last_seen_ns = steady_now_ns();

    uint32_t sid = 0;
    for (int tries = 0; tries < 64; ++tries) {
        uint32_t cand = 0;
        m::csprng_bytes(reinterpret_cast<uint8_t*>(&cand), sizeof(cand));
        if (cand == 0) cand = 1;
        if (!pctx.sessions.find(cand) && !pctx.retired.find(cand)) {
            sid = cand;
            break;
        }
    }
    if (sid == 0) return nullptr;

    const uint64_t tok = next_timer_token_++;
    auto init_ke =
        (!is_tcp_ && client_key_cache_)
            ? client_key_cache_->get_or_derive(
                  m::rounded_time_window(unix_now()))
            : client_key_entry_;
    auto sess = std::make_shared<MieruSession>(
        weak_from_this(), tok, Role::Client, is_tcp_, mtu_, sid, default_peer_,
        bound_username_, bound_hint_, "", std::weak_ptr<void>{},
        std::move(init_ke), idle_cfg_.udp_session_idle, traffic_pattern_,
        is_tcp_ ? nullptr : client_key_cache_);
    pctx.sessions.upsert(sid, sess);
    token_to_session_.upsert(tok, sess);
    open_session_count_.fetch_add(1, std::memory_order_relaxed);
    if (!is_tcp_) {
        schedule_session_timer_locked(*sess, pctx.last_seen_ns);
    }
    return sess;
}

void MieruLink::mark_session_closing(const PeerKey& peer, uint32_t sid,
                                     std::shared_ptr<MieruSession> sess) {
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (!is_alive()) return;
        PeerContext& pctx = peers_.get_or_emplace(peer);
        pctx.sessions.upsert(sid, sess);
        pctx.closing_sessions.upsert(sid, sess);
        sessions_epoch_.fetch_add(1, std::memory_order_release);
        if (!is_tcp_) {
            schedule_session_timer_locked(*sess, steady_now_ns());
        }
    }
    wake_udp_reactor();
}

void MieruLink::update_session_timer(MieruSession& sess) noexcept {
    if (is_tcp_ || !is_alive()) return;
    if (sess.is_closed()) {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        timer_heap_.cancel(sess.timer_token());
        sess.set_scheduled_deadline_ns(INT64_MAX);
        sync_timer_top_locked();
        return;
    }
    const int64_t now_ns = steady_now_ns();
    const auto next_dl = sess.compute_next_deadline_ns(now_ns);
    if (next_dl.has_value()) {
        const int64_t cur_sched = sess.scheduled_deadline_ns();
        if (cur_sched != INT64_MAX && *next_dl + 500'000 >= cur_sched) {
            return;
        }
    }
    bool need_wake = false;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (!is_alive()) return;
        const int64_t prev_top = timer_heap_.next_deadline_ns().value_or(INT64_MAX);
        if (next_dl.has_value() && !sess.is_closed()) {
            timer_heap_.schedule(sess.timer_token(), *next_dl);
            sess.set_scheduled_deadline_ns(*next_dl);
        } else {
            timer_heap_.cancel(sess.timer_token());
            sess.set_scheduled_deadline_ns(INT64_MAX);
        }
        const int64_t new_top = sync_timer_top_locked();
        if (new_top + 500'000 < prev_top) {
            need_wake = true;
        }
    }
    if (need_wake) wake_udp_reactor();
}

void MieruLink::remove_session(const PeerKey& peer, uint32_t sid, uint64_t timer_token) {
    std::shared_ptr<MieruSession> dropped;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        timer_heap_.cancel(timer_token);
        sync_timer_top_locked();
        token_to_session_.erase(timer_token);
        sessions_epoch_.fetch_add(1, std::memory_order_release);
        if (PeerContext* pctx = peers_.find(peer)) {
            if (pctx->sessions.erase(sid)) {
                uint32_t cur = open_session_count_.load(std::memory_order_relaxed);
                if (cur > 0) {
                    open_session_count_.fetch_sub(1, std::memory_order_relaxed);
                }
            }
            if (auto* cs = pctx->closing_sessions.find(sid)) {
                dropped = std::move(*cs);
                pctx->closing_sessions.erase(sid);
            }
            const int64_t now_ns = steady_now_ns();
            pctx->last_seen_ns = now_ns;
            prune_peer_retired_locked(*pctx, now_ns);
            pctx->retired.upsert(sid, now_ns);
        }
    }
    (void)dropped;
}

MieruLink::SendStatus MieruLink::send_wire_segment(
    const MieruSession& sess,
    const std::shared_ptr<const WindowKeyEntry>& tx_ke,
    const uint8_t meta32[m::METADATA_LEN],
    const SegmentPadding& pad, const uint8_t* payload,
    size_t payload_len, const LowEntropyTxSpec* le) {
    if (!is_alive()) return SendStatus::Fatal;
    if (is_tcp_) {
        TcpSegmentSpec spec;
        spec.hint = &sess.user_hint();
        std::memcpy(spec.meta32, meta32, m::METADATA_LEN);
        spec.pad = pad;
        spec.payload = payload;
        spec.payload_len = payload_len;
        if (le != nullptr) spec.le = *le;
        return send_tcp_batch(&spec, 1);
    }
    UdpSegmentSpec uspec;
    std::memcpy(uspec.meta32, meta32, m::METADATA_LEN);
    uspec.pad = pad;
    uspec.payload = payload;
    uspec.payload_len = payload_len;
    if (le != nullptr) uspec.le = *le;
    return send_udp_batch(sess, tx_ke, &uspec, 1);
}

void MieruLink::close_link() {
    if (!alive_.exchange(false, std::memory_order_acq_rel)) return;
    udp_tx_fatal_.store(true, std::memory_order_release);
    interrupt_carrier_fd();
    signal_wake_pipe();

    // Wake any UDP slot waiters cleanly.
    {
        std::lock_guard<std::mutex> ulock(udp_combine_mu_);
        for (UdpTxBatchSlot* it = udp_q_head_; it != nullptr; it = it->next) {
            for (size_t i = 0; i < it->count; ++i) it->slabs[i].reset();
            it->count = 0;
        }
        if (udp_q_head_) {
            udp_q_tail_->next = udp_free_head_;
            udp_free_head_ = udp_q_head_;
            udp_q_head_ = udp_q_tail_ = nullptr;
        }
        udp_slot_cv_.notify_all();
    }
    wire_slab_pool_->clear_and_release();

    std::vector<std::shared_ptr<MieruSession>> live;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        sessions_epoch_.fetch_add(1, std::memory_order_release);
        peers_.for_each([&](const PeerKey&, PeerContext& pctx) {
            pctx.sessions.for_each([&](uint32_t, std::weak_ptr<MieruSession>& w) {
                if (auto s = w.lock()) live.push_back(std::move(s));
            });
            pctx.closing_sessions.for_each(
                [&](uint32_t, std::shared_ptr<MieruSession>& s) {
                    if (s) live.push_back(std::move(s));
                });
        });
        peers_.clear_and_release();
        token_to_session_.clear_and_release();
        open_session_count_.store(0, std::memory_order_relaxed);
        timer_heap_.clear();
        next_timer_top_ns_.store(INT64_MAX, std::memory_order_relaxed);
    }
    for (auto& s : live) {
        s->mark_link_dead();
    }
}

int64_t MieruLink::sync_timer_top_locked() noexcept {
    const int64_t top = timer_heap_.next_deadline_ns().value_or(INT64_MAX);
    next_timer_top_ns_.store(top, std::memory_order_relaxed);
    return top;
}

void MieruLink::signal_wake_pipe() noexcept {
    if (is_tcp_ || tls_active_udp_reactor_ == this) {
        return;
    }
    if (wake_pipe_pending_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    std::lock_guard<std::mutex> plock(wake_pipe_mu_);
    if (wake_pipe_[1] >= 0) {
        const uint8_t b = 1;
        while (::write(wake_pipe_[1], &b, 1) < 0 && errno == EINTR) {}
    }
}

void MieruLink::wake_udp_reactor() noexcept {
    if (!is_alive()) return;
    signal_wake_pipe();
}

void MieruLink::drain_wake_pipe() noexcept {
    std::lock_guard<std::mutex> plock(wake_pipe_mu_);
    if (wake_pipe_[0] < 0) return;
    wake_pipe_pending_.store(false, std::memory_order_release);
    uint8_t drain[64];
    while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {
    }
}

void MieruLink::close_wake_pipe() noexcept {
    std::lock_guard<std::mutex> plock(wake_pipe_mu_);
    for (int i = 0; i < 2; ++i) {
        if (wake_pipe_[i] >= 0) {
            ::close(wake_pipe_[i]);
            wake_pipe_[i] = -1;
        }
    }
}

void MieruLink::interrupt_carrier_fd() noexcept {
    std::lock_guard<std::mutex> flock(fd_lifecycle_mu_);
    const int fd = fd_.load(std::memory_order_relaxed);
    if (fd >= 0) {
        (void)::shutdown(fd, SHUT_RDWR);
    }
}

void MieruLink::reap_carrier_fd_after_reader() noexcept {
    std::unique_lock<std::mutex> slock(is_tcp_ ? send_mutex_
                                               : udp_socket_send_mu_);
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    if (!is_tcp_) {
        // Closing `ring_fd_` inside `shutdown()` synchronously drains all
        // kernel `SENDMSG_ZC` page refs before `udp_zc_slabs_.clear()`
        // releases `RefWireSlabHandle`s back to `wire_slab_pool_`.
        udp_tx_uring_.shutdown();
        udp_zc_slabs_.clear();
    }
#endif
    int fd = -1;
    {
        std::lock_guard<std::mutex> flock(fd_lifecycle_mu_);
        fd = fd_.exchange(-1, std::memory_order_acq_rel);
    }
    if (fd >= 0) {
        (void)::shutdown(fd, SHUT_RDWR);
        (void)::close(fd);
    }
    slock.unlock();
    wire_slab_pool_->clear_and_release();
}

void MieruLink::schedule_session_timer_locked(MieruSession& sess, int64_t now_ns) {
    if (sess.is_closed()) {
        timer_heap_.cancel(sess.timer_token());
        sess.set_scheduled_deadline_ns(INT64_MAX);
        sync_timer_top_locked();
        return;
    }
    auto next_dl = sess.compute_next_deadline_ns(now_ns);
    if (next_dl.has_value()) {
        timer_heap_.schedule(sess.timer_token(), *next_dl);
        sess.set_scheduled_deadline_ns(*next_dl);
    } else {
        timer_heap_.cancel(sess.timer_token());
        sess.set_scheduled_deadline_ns(INT64_MAX);
    }
    sync_timer_top_locked();
}

void MieruLink::prune_peer_retired_locked(PeerContext& pctx, int64_t now_ns) {
    constexpr int64_t kRetireTtlNs = 60'000'000'000LL;
    pctx.retired.erase_if([&](uint32_t, int64_t stamp_ns) {
        return (now_ns - stamp_ns) > kRetireTtlNs;
    });
    if (pctx.retired.size() > kMaxRetiredPerPeer) {
        pctx.retired.clear();
    }
}

void MieruLink::sweep_idle_peers_locked(int64_t now_ns) {
    constexpr int64_t kPeerIdleTtlNs = 120'000'000'000LL;
    const bool force_trim = peers_.size() > kMaxPeersIdleTracked;
    peers_.erase_if([&](const PeerKey&, PeerContext& pctx) {
        prune_peer_retired_locked(pctx, now_ns);
        pctx.sessions.erase_if([](uint32_t, std::weak_ptr<MieruSession>& w) {
            auto s = w.lock();
            return !s || s->is_closed();
        });
        if (!pctx.sessions.empty() || !pctx.closing_sessions.empty()) {
            return false;
        }
        if (!pctx.retired.empty() && !force_trim) {
            return false;
        }
        return force_trim || (now_ns - pctx.last_seen_ns > kPeerIdleTtlNs);
    });
}

std::optional<MieruLink::DiscoveredAccount> MieruLink::discover_first(uint32_t peer_ip_hash32,
                                                                      const uint8_t nonce[m::NONCE_LEN],
                                                                      const uint8_t sealed_meta[48]) {
    if (role_ == Role::Client) {
        uint8_t plain[m::METADATA_LEN];
        if (!is_tcp_ && client_key_cache_) {
            const uint64_t center = m::rounded_time_window(unix_now());
            WindowTriplet trip = client_key_cache_->get_triplet(center);
            for (const auto& entry : trip.entries) {
                if (!entry) continue;
                if (entry->aead.open_to(nonce, sealed_meta, 48, plain)) {
                    auto meta = parse_unified_meta(plain, m::METADATA_LEN);
                    if (!meta.has_value()) return std::nullopt;
                    return DiscoveredAccount{"", bound_username_, bound_hint_,
                                             std::weak_ptr<void>{}, entry,
                                             client_key_cache_, *meta};
                }
            }
            return std::nullopt;
        }
        if (!client_key_entry_ ||
            !client_key_entry_->aead.open_to(nonce, sealed_meta, 48, plain)) {
            return std::nullopt;
        }
        auto meta = parse_unified_meta(plain, m::METADATA_LEN);
        if (!meta.has_value()) return std::nullopt;
        return DiscoveredAccount{"", bound_username_, bound_hint_,
                                 std::weak_ptr<void>{}, client_key_entry_,
                                 client_key_cache_, *meta};
    }

    const auto dir =
        get_user_dir_fn_ ? get_user_dir_fn_(user_dir_ctx_) : nullptr;
    if (!dir || dir->empty()) return std::nullopt;
    auto hit = dir->discover(peer_ip_hash32, nonce, sealed_meta);
    if (!hit.has_value() || !hit->user) return std::nullopt;
    return DiscoveredAccount{hit->user->email, hit->user->username,
                             hit->user->hint_hasher, hit->user->generation,
                             std::move(hit->key_entry),
                             hit->user->key_cache, hit->meta};
}

bool MieruLink::valid_incoming_proto(uint8_t proto) const noexcept {
    if (role_ == Role::Server) {
        return proto == m::OpenSessionRequest || proto == m::CloseSessionRequest ||
               proto == m::CloseSessionResponse || proto == m::DataClientToServer ||
               proto == m::DataClientToServerLowEntropy ||
               proto == m::AckClientToServer;
    }
    return proto == m::OpenSessionResponse || proto == m::CloseSessionRequest ||
           proto == m::CloseSessionResponse || proto == m::DataServerToClient ||
           proto == m::DataServerToClientLowEntropy || proto == m::AckServerToClient;
}

std::shared_ptr<MieruSession> MieruLink::dispatch_segment(
    const PeerKey& peer, const UnifiedMeta& meta, const uint8_t* payload,
    size_t payload_len, const std::string& username,
    const m::UserHintHasher& hint, const std::string& email,
    const std::weak_ptr<void>& gen,
    const std::shared_ptr<const WindowKeyEntry>& key_entry,
    const std::shared_ptr<UserWindowKeyCache>& key_cache,
    bool in_udp_batch, uint64_t now_center_win) {
    if (!valid_incoming_proto(meta.protocol) || !key_entry) return nullptr;
    if (now_center_win == 0 && !is_tcp_) {
        now_center_win = m::rounded_time_window(unix_now());
    }

    std::shared_ptr<MieruSession> existing;
    bool is_retired = false;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        if (PeerContext* pctx = peers_.find(peer)) {
            pctx->last_seen_ns = steady_now_ns();
            if (auto* w = pctx->sessions.find(meta.session_id)) {
                existing = w->lock();
            }
            if (!existing && pctx->retired.find(meta.session_id) != nullptr) {
                is_retired = true;
            }
            if (!is_tcp_ && role_ == Role::Server && existing &&
                existing->accepts_packet_key(*key_entry, key_cache.get(),
                                             now_center_win)) {
                pctx->bind_authenticated_key(key_entry, key_cache, username,
                                             hint, email, gen);
            }
        }
    }

    if (meta.protocol == m::OpenSessionRequest && role_ == Role::Server) {
        if (meta.session_id == 0 || is_retired) return nullptr;
        if (existing) {
            if (!existing->accepts_packet_key(*key_entry, key_cache.get(),
                                              now_center_win)) {
                return nullptr;
            }
            if (!is_tcp_) existing->send_ack();
            return existing;
        }
        if (gen.expired()) return nullptr;

        std::shared_ptr<MieruSession> sess;
        {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            if (!is_alive()) return nullptr;
            PeerContext& pctx = peers_.get_or_emplace(peer);
            pctx.last_seen_ns = steady_now_ns();
            pctx.bind_authenticated_key(key_entry, key_cache, username,
                                        hint, email, gen);
            if (auto* race_w = pctx.sessions.find(meta.session_id)) {
                if (auto race_s = race_w->lock()) return race_s;
            }
            const uint64_t tok = next_timer_token_++;
            sess = std::make_shared<MieruSession>(
                weak_from_this(), tok, Role::Server, is_tcp_, mtu_,
                meta.session_id, peer, username, hint, email, gen, key_entry,
                idle_cfg_.udp_session_idle, traffic_pattern_,
                is_tcp_ ? nullptr : key_cache);
            pctx.sessions.upsert(meta.session_id, sess);
            token_to_session_.upsert(tok, sess);
            open_session_count_.fetch_add(1, std::memory_order_relaxed);
        }
        sess->on_segment(meta, payload, payload_len, false);
        if (!is_tcp_) sess->send_ack();
        if (!sess->send_open(m::OpenSessionResponse, nullptr, 0)) {
            sess->close_session(false);
            return nullptr;
        }
        if (!is_tcp_) update_session_timer(*sess);
        if (on_new_session_) {
            on_new_session_(shared_from_this(), sess);
        }
        return sess;
    }

    if (existing &&
        existing->accepts_packet_key(*key_entry, key_cache.get(),
                                     now_center_win)) {
        existing->on_segment(meta, payload, payload_len, in_udp_batch);
        return existing;
    }
    return nullptr;
}

}  // namespace kerlico::mieru_internal
