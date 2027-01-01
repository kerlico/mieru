#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "tcp_relay.hpp"
#include "link.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#ifdef __linux__
#include <sys/epoll.h>
#endif
#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#endif
#include <poll.h>
#ifdef KERLICO_MIERU_TESTS
#include <system_error>
#endif
#include <unistd.h>

namespace kerlico::mieru_internal {

#ifdef KERLICO_MIERU_TESTS
static thread_local bool fail_relay_start = false;
void fail_next_relay_start_for_test() noexcept {
    fail_relay_start = true;
}
#endif

class NativeRelayShard {
public:
    enum class OpKind : uint8_t { ArmWrite = 0, ResumeRead = 1, CheckClose = 2 };

    ~NativeRelayShard() { shutdown(); }

    // The reactor publishes a shard only after its command pipe, readiness
    // backend and reader are live. The worker alone may switch to io_uring.
    bool start() {
        if (::pipe(wake_pipe_) != 0) return false;
        for (int fd : wake_pipe_) {
            (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
            const int flags = ::fcntl(fd, F_GETFL, 0);
            if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return false;
        }
        if (!open_poller()) return false;
#ifdef KERLICO_MIERU_TESTS
        if (std::exchange(fail_relay_start, false)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        }
#endif
        thread_ = CompactThread([this] { run_loop(); });
        return true;
    }

    bool adopt(int fd, const std::shared_ptr<MieruSession>& sess,
               const TrafficCounters& counters, int idle_timeout_sec,
               const uint8_t* initial_uplink, size_t initial_uplink_len) {
        if (stopping_.load(std::memory_order_acquire) || !sess) return false;
        auto entry = std::make_unique<Entry>();
        entry->id = next_id_.fetch_add(1, std::memory_order_relaxed);
        entry->fd = fd;
        entry->sess = sess;
        entry->counters = counters;
        entry->idle_timeout_ns =
            static_cast<int64_t>(std::max(1, idle_timeout_sec)) * 1'000'000'000LL;
        entry->last_activity_ns = std::make_shared<std::atomic<int64_t>>(steady_now_ns());

        AdoptedTargetCallbacks cb{};
        cb.shard = this;
        cb.entry_id = entry->id;
        cb.on_need_writable = &NativeRelayShard::cb_need_writable;
        cb.on_tx_unblocked = &NativeRelayShard::cb_tx_unblocked;
        cb.on_session_closed = &NativeRelayShard::cb_session_closed;

        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return false;
        bool fatal_err = false;
        if (!sess->bind_adopted_target(fd, counters, cb, entry->last_activity_ns,
                                       initial_uplink, initial_uplink_len,
                                       entry->initial_need_write, fatal_err)) {
            (void)::fcntl(fd, F_SETFL, flags);
            return false;
        }

        // Binding can send initial bytes. From here onward the caller must
        // never replay them or close the descriptor a second time.
        if (fatal_err || !enqueue_target(std::move(entry))) {
            close_unregistered(*sess, fatal_err);
        }
        return true;
    }

    void shutdown() {
        CompactThread th;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.exchange(true, std::memory_order_acq_rel)) {
                if (thread_.joinable() && !thread_.is_current_thread()) {
                    th = std::move(thread_);
                }
            } else if (thread_.joinable()) {
                if (thread_.is_current_thread()) {
                    thread_.detach();
                } else {
                    th = std::move(thread_);
                }
            }
        }
        signal_wake();
        if (th.joinable()) {
            th.join();
        }
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        // Close `ring_fd_` immediately after `thread_` joins so `close_entry`
        // below never pushes `POLL_REMOVE` SQEs from a non-issuer thread.
        uring_.shutdown();
        use_uring_.store(false, std::memory_order_release);
#endif

        std::vector<std::unique_ptr<Entry>> rem_in;
        {
            std::lock_guard<std::mutex> lock(mu_);
            rem_in.swap(incoming_);
            pending_ops_.clear();
            has_pending_.store(false, std::memory_order_relaxed);
        }
        for (auto& e : rem_in) {
            if (e) close_unregistered(*e->sess, false);
        }

        std::vector<uint64_t> rem_ids;
        entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>&) {
            rem_ids.push_back(id);
        });
        for (uint64_t id : rem_ids) {
            close_entry(id, /*clean_down_eof=*/false, /*send_close_req=*/false);
        }
        entries_.clear_and_release();
        resume_timers_.clear();

#if defined(__APPLE__) || defined(__FreeBSD__)
        if (kq_fd_ >= 0) {
            ::close(kq_fd_);
            kq_fd_ = -1;
        }
#elif defined(__linux__)
        if (ep_fd_ >= 0) {
            ::close(ep_fd_);
            ep_fd_ = -1;
        }
#endif
        std::lock_guard<std::mutex> plock(wake_mu_);
        for (int i = 0; i < 2; ++i) {
            if (wake_pipe_[i] >= 0) {
                ::close(wake_pipe_[i]);
                wake_pipe_[i] = -1;
            }
        }
    }

private:
    struct Entry {
        uint64_t id{0};
        int fd{-1};
        std::shared_ptr<MieruSession> sess;
        TrafficCounters counters{};
        int64_t idle_timeout_ns{300'000'000'000LL};
        std::shared_ptr<std::atomic<int64_t>> last_activity_ns;
        bool read_enabled{false};
        bool write_enabled{false};
        bool initial_need_write{false};
#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
        int fixed_idx{-1};
        uint16_t uring_read_gen{1};
        uint16_t uring_write_gen{1};
        uint16_t uring_active_recv_gen{0};
        bool uring_read_armed{false};
        bool uring_write_armed{false};
        bool uring_proactor_recv{false};
        bool in_uring_read_batch{false};
        uint64_t uring_read_ud{0};
        uint64_t uring_write_ud{0};
#endif
    };

    bool open_poller() {
#if defined(__APPLE__) || defined(__FreeBSD__)
        kq_fd_ = ::kqueue();
        if (kq_fd_ < 0) return false;
        (void)::fcntl(kq_fd_, F_SETFD, FD_CLOEXEC);
        struct kevent ev{};
        EV_SET(&ev, static_cast<uintptr_t>(wake_pipe_[0]), EVFILT_READ,
               EV_ADD | EV_ENABLE | EV_CLEAR, 0, 0, nullptr);
        return ::kevent(kq_fd_, &ev, 1, nullptr, 0, nullptr) == 0;
#elif defined(__linux__)
        ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_fd_ < 0) return false;
        struct epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.u64 = 0;
        return ::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev) == 0;
#else
        return true;
#endif
    }

    bool enqueue_target(std::unique_ptr<Entry> entry) {
        try {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) return false;
            incoming_.push_back(std::move(entry));
            has_pending_.store(true, std::memory_order_release);
        } catch (...) {
            return false;
        }
        signal_wake();
        return true;
    }

    // Detaching and closing a session can invoke callbacks that need mu_.
    static void close_unregistered(MieruSession& session, bool send_close) {
        const int fd = session.detach_adopted_fd();
        if (fd >= 0) {
            (void)::shutdown(fd, SHUT_RDWR);
            (void)::close(fd);
        }
        session.close_session(send_close);
    }

    struct PendingOp {
        uint64_t id{0};
        OpKind kind{OpKind::CheckClose};
    };

    static void cb_need_writable(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::ArmWrite);
    }
    static void cb_tx_unblocked(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::ResumeRead);
    }
    static void cb_session_closed(void* raw, uint64_t id) noexcept {
        static_cast<NativeRelayShard*>(raw)->enqueue_op(id, OpKind::CheckClose);
    }

    void enqueue_op(uint64_t id, OpKind kind) noexcept {
        if (stopping_.load(std::memory_order_acquire)) return;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) return;
            pending_ops_.push_back(PendingOp{id, kind});
            has_pending_.store(true, std::memory_order_release);
        }
        signal_wake();
    }

    void signal_wake() noexcept {
        if (wake_pending_.exchange(true, std::memory_order_acq_rel)) return;
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[1] >= 0) {
            const uint8_t b = 1;
            while (::write(wake_pipe_[1], &b, 1) < 0 && errno == EINTR) {}
        }
    }

    void drain_wake() noexcept {
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[0] < 0) return;
        wake_pending_.store(false, std::memory_order_release);
        uint8_t buf[64];
        while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {
        }
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    static constexpr uint64_t kUringTagShift = 61;
    static constexpr uint64_t kUringGenShift = 48;
    static constexpr uint64_t kUringIdMask = (1ULL << 48) - 1ULL;
    static constexpr uint64_t kUringWakeTag = 0ULL;
    static constexpr uint64_t kUringPollReadKind = 1ULL;
    static constexpr uint64_t kUringPollWriteKind = 2ULL;
    static constexpr uint64_t kUringCancelIgnoreTag = (3ULL << kUringTagShift);
    static constexpr uint64_t kUringUdpRecvTag = (4ULL << kUringTagShift);
    static constexpr uint64_t kUringRecvMultiKind = 5ULL;

    static uint16_t next_uring_gen(uint16_t& g) noexcept {
        g = static_cast<uint16_t>((g + 1u) & 0x1FFFu);
        if (g == 0) g = 1;
        return g;
    }

    static uint64_t make_uring_poll_ud(uint64_t kind, uint16_t gen,
                                       uint64_t id) noexcept {
        return (kind << kUringTagShift) |
               (static_cast<uint64_t>(gen & 0x1FFFu) << kUringGenShift) |
               (id & kUringIdMask);
    }

    void sync_uring_entry_polls(Entry& e) noexcept {
        if (e.fd < 0) return;
        const bool want_proactor =
            e.sess && e.sess->is_tcp() && uring_.pbuf_ready();
        if (e.read_enabled && !e.uring_read_armed) {
            if (want_proactor) {
                if (e.uring_active_recv_gen == 0) {
                    const uint16_t rg = next_uring_gen(e.uring_read_gen);
                    e.uring_read_ud =
                        make_uring_poll_ud(kUringRecvMultiKind, rg, e.id);
                    if (uring_.prep_recv_multishot(e.fd, e.fixed_idx,
                                                   e.uring_read_ud)) {
                        e.uring_read_armed = true;
                        e.uring_proactor_recv = true;
                        e.uring_active_recv_gen = rg;
                    }
                }
            } else {
                const uint16_t rg = next_uring_gen(e.uring_read_gen);
                e.uring_read_ud =
                    make_uring_poll_ud(kUringPollReadKind, rg, e.id);
                if (uring_.prep_poll_add_fixed(e.fd, e.fixed_idx,
                                               POLLIN | POLLHUP | POLLERR,
                                               e.uring_read_ud,
                                               /*multishot=*/true)) {
                    e.uring_read_armed = true;
                    e.uring_proactor_recv = false;
                }
            }
        } else if (!e.read_enabled && e.uring_read_armed) {
            if (e.uring_proactor_recv) {
                (void)uring_.prep_cancel_ud(e.uring_read_ud,
                                            kUringCancelIgnoreTag);
                // Keep `uring_active_recv_gen` non-zero until `!has_more`
                // (`-ECANCELED` or final CQE) arrives so any already-consumed
                // kernel TCP bytes completed before cancel are never dropped.
            } else {
                (void)uring_.prep_poll_remove(e.uring_read_ud,
                                              kUringCancelIgnoreTag);
                (void)next_uring_gen(e.uring_read_gen);
            }
            e.uring_read_armed = false;
            e.uring_proactor_recv = false;
        }

        if (e.write_enabled && !e.uring_write_armed) {
            const uint16_t wg = next_uring_gen(e.uring_write_gen);
            e.uring_write_ud =
                make_uring_poll_ud(kUringPollWriteKind, wg, e.id);
            if (uring_.prep_poll_add_fixed(e.fd, e.fixed_idx, POLLOUT,
                                           e.uring_write_ud,
                                           /*multishot=*/false)) {
                e.uring_write_armed = true;
            }
        } else if (!e.write_enabled && e.uring_write_armed) {
            (void)uring_.prep_poll_remove(e.uring_write_ud,
                                          kUringCancelIgnoreTag);
            e.uring_write_armed = false;
            (void)next_uring_gen(e.uring_write_gen);
        }
    }
#endif

    void register_entry_events(Entry& e, bool want_read, bool want_write) noexcept {
        if (e.fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        int n = 0;
        void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(e.id));
        EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_READ,
               EV_ADD | (want_read ? EV_ENABLE : EV_DISABLE), 0, 0, ud);
        EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_WRITE,
               EV_ADD | (want_write ? EV_ENABLE : EV_DISABLE), 0, 0, ud);
        (void)::kevent(kq_fd_, kev, n, nullptr, 0, nullptr);
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#elif defined(__linux__)
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            sync_uring_entry_polls(e);
            return;
        }
#endif
        struct epoll_event ev{};
        ev.events = (want_read ? EPOLLIN : 0u) | (want_write ? EPOLLOUT : 0u);
        ev.data.u64 = e.id;
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, e.fd, &ev);
#else
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#endif
    }

    void update_entry_events(Entry& e, bool want_read, bool want_write) noexcept {
        if (e.fd < 0 || (e.read_enabled == want_read && e.write_enabled == want_write)) {
            return;
        }
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        int n = 0;
        void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(e.id));
        if (e.read_enabled != want_read) {
            EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_READ,
                   want_read ? EV_ENABLE : EV_DISABLE, 0, 0, ud);
            e.read_enabled = want_read;
        }
        if (e.write_enabled != want_write) {
            EV_SET(&kev[n++], static_cast<uintptr_t>(e.fd), EVFILT_WRITE,
                   want_write ? EV_ENABLE : EV_DISABLE, 0, 0, ud);
            e.write_enabled = want_write;
        }
        if (n > 0) (void)::kevent(kq_fd_, kev, n, nullptr, 0, nullptr);
#elif defined(__linux__)
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            sync_uring_entry_polls(e);
            return;
        }
#endif
        struct epoll_event ev{};
        ev.events = (want_read ? EPOLLIN : 0u) | (want_write ? EPOLLOUT : 0u);
        ev.data.u64 = e.id;
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_MOD, e.fd, &ev);
#else
        e.read_enabled = want_read;
        e.write_enabled = want_write;
#endif
    }

    void deregister_entry_events(Entry& e) noexcept {
        if (e.fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev[2]{};
        EV_SET(&kev[0], static_cast<uintptr_t>(e.fd), EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        EV_SET(&kev[1], static_cast<uintptr_t>(e.fd), EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        (void)::kevent(kq_fd_, kev, 2, nullptr, 0, nullptr);
#elif defined(__linux__)
#if KERLICO_HAS_LINUX_IO_URING
        if (use_uring_.load(std::memory_order_relaxed)) {
            bool queued_cancel = false;
            if (e.uring_read_armed || e.uring_active_recv_gen != 0) {
                if (e.uring_proactor_recv || e.uring_active_recv_gen != 0) {
                    const uint64_t cancel_ud =
                        (e.uring_active_recv_gen != 0)
                            ? make_uring_poll_ud(kUringRecvMultiKind,
                                                 e.uring_active_recv_gen, e.id)
                            : e.uring_read_ud;
                    queued_cancel |= uring_.prep_cancel_ud(
                        cancel_ud, kUringCancelIgnoreTag);
                } else {
                    queued_cancel |= uring_.prep_poll_remove(
                        e.uring_read_ud, kUringCancelIgnoreTag);
                }
                e.uring_read_armed = false;
                e.uring_proactor_recv = false;
                e.uring_active_recv_gen = 0;
            }
            if (e.uring_write_armed) {
                queued_cancel |= uring_.prep_poll_remove(
                    e.uring_write_ud, kUringCancelIgnoreTag);
                e.uring_write_armed = false;
            }
            if (e.fixed_idx >= 0) {
                uring_.unregister_fixed_fd(e.fixed_idx);
                e.fixed_idx = -1;
            }
            if (queued_cancel) {
                (void)uring_.submit();
            }
            (void)next_uring_gen(e.uring_read_gen);
            (void)next_uring_gen(e.uring_write_gen);
            e.read_enabled = false;
            e.write_enabled = false;
            return;
        }
#endif
        if (ep_fd_ >= 0) {
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_DEL, e.fd, nullptr);
        }
#endif
        e.read_enabled = false;
        e.write_enabled = false;
    }

    void close_entry(uint64_t id, bool clean_down_eof, bool send_close_req = true) {
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        std::unique_ptr<Entry> e = std::move(*found);
        entries_.erase(id);
        resume_timers_.cancel(id);

        if (clean_down_eof && e->sess && !e->sess->is_closed()) {
            e->sess->flush_adopted_uplink(false);
        }
        deregister_entry_events(*e);

        const int cfd = e->sess ? e->sess->detach_adopted_fd() : e->fd;
        if (cfd >= 0) {
            if (clean_down_eof) {
                (void)::shutdown(cfd, SHUT_WR);
            } else {
                (void)::shutdown(cfd, SHUT_RDWR);
            }
            (void)::close(cfd);
        }
        if (e->sess) {
            e->sess->close_session(send_close_req);
        }
    }

    using CorkList = m::SmallVec<std::shared_ptr<MieruLink>, 8>;

    void service_readable(uint64_t id, m::AlignedRawBuf& io_buf,
                          CorkList* corked_links = nullptr,
                          bool* out_full_read = nullptr) {
        if (out_full_read) *out_full_read = false;
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        Entry& e = **found;
        if (!e.sess || e.sess->is_closed() || e.sess->is_aborted() ||
            !e.sess->is_user_current()) {
            close_entry(id, false);
            return;
        }

        if (e.sess->is_tcp()) {
            auto lk = e.sess->carrier_link();
            if (!lk || !lk->is_alive()) {
                close_entry(id, false);
                return;
            }
            bool already_corked = false;
            if (corked_links) {
                for (const auto& existing : *corked_links) {
                    if (existing.get() == lk.get()) {
                        already_corked = true;
                        break;
                    }
                }
            }
            bool link_corked = already_corked || (corked_links == nullptr);
            ssize_t n_plain = 0;
            bool got_eagain = false;
            const bool ok = lk->recv_and_seal_tcp_downlink_direct(
                e.fd, *e.sess, link_corked, n_plain, got_eagain);
            if (corked_links && !already_corked && link_corked) {
                corked_links->push_back(std::move(lk));
            }
            if (!ok) {
                close_entry(id, false);
                return;
            }
            if (n_plain > 0) {
                e.last_activity_ns->store(steady_now_ns(),
                                          std::memory_order_relaxed);
                if (out_full_read &&
                    static_cast<size_t>(n_plain) >= 4u * m::DATA_FRAGMENT_MAX) {
                    *out_full_read = true;
                }
                return;
            }
            if (got_eagain) {
                return;
            }
            close_entry(id, /*clean_down_eof=*/true);
            return;
        }

        // Path B: UDP Carrier BBRv3-budgeted non-blocking downlink.
        int64_t retry_ns = 0;
        bool budget_fatal = false;
        const size_t budget =
            e.sess->query_downlink_budget_bytes(retry_ns, budget_fatal);
        if (budget_fatal) {
            close_entry(id, false);
            return;
        }
        if (budget == 0) {
            update_entry_events(e, false, e.write_enabled);
            resume_timers_.schedule(
                id, steady_now_ns() + std::max<int64_t>(200'000LL, retry_ns));
            return;
        }

        const size_t ask = std::min(io_buf.capacity(), budget);
        ssize_t n = 0;
        do {
            n = ::recv(e.fd, io_buf.data(), ask, 0);
        } while (n < 0 && errno == EINTR);

        if (n > 0) {
            const int64_t now_ns = steady_now_ns();
            e.last_activity_ns->store(now_ns, std::memory_order_relaxed);
            credit_traffic_downlink(e.counters, static_cast<size_t>(n));
            if (!e.sess->write_app_nonblocking(io_buf.data(),
                                               static_cast<size_t>(n))) {
                close_entry(id, false);
                return;
            }
            if (out_full_read && static_cast<size_t>(n) >= ask) {
                *out_full_read = true;
            }
            return;
        }
        if (n == 0) {
            close_entry(id, /*clean_down_eof=*/true);
            return;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        close_entry(id, false);
    }

    void service_writable(uint64_t id) {
        auto* found = entries_.find(id);
        if (!found || !*found) return;
        Entry& e = **found;
        if (!e.sess || e.sess->is_closed() || e.sess->is_aborted() ||
            !e.sess->is_user_current()) {
            close_entry(id, false);
            return;
        }
        bool need_write = false;
        bool fatal_err = false;
        e.sess->flush_adopted_uplink(/*from_writable_event=*/true, &need_write,
                                     &fatal_err);
        if (fatal_err) {
            close_entry(id, false);
            return;
        }
        if (!need_write && e.write_enabled) {
            update_entry_events(e, e.read_enabled, false);
        }
    }

    void drain_pending(m::AlignedRawBuf& io_buf) {
        if (!has_pending_.load(std::memory_order_acquire)) return;
        std::vector<std::unique_ptr<Entry>> new_entries;
        std::vector<PendingOp> ops;
        {
            std::lock_guard<std::mutex> lock(mu_);
            new_entries.swap(incoming_);
            ops.swap(pending_ops_);
            has_pending_.store(false, std::memory_order_release);
        }

        for (auto& e : new_entries) {
            if (!e) continue;
            if (stopping_.load(std::memory_order_acquire) || !e->sess ||
                e->sess->is_closed() || e->sess->is_aborted() ||
                !e->sess->is_user_current() ||
                e->sess->has_adopted_uplink_error()) {
                const int cfd = e->sess ? e->sess->detach_adopted_fd() : e->fd;
                if (cfd >= 0) {
                    (void)::shutdown(cfd, SHUT_RDWR);
                    (void)::close(cfd);
                }
                if (e->sess) e->sess->close_session(true);
                continue;
            }
            const bool want_w =
                e->initial_need_write || e->sess->is_adopted_waiting_write();
            register_entry_events(*e, /*want_read=*/true, want_w);
            const uint64_t id = e->id;
            entries_.upsert(id, std::move(e));
        }

        for (const auto& op : ops) {
            auto* found = entries_.find(op.id);
            if (!found || !*found) continue;
            Entry& e = **found;
            if (!e.sess || e.sess->is_closed() || e.sess->is_aborted() ||
                !e.sess->is_user_current() ||
                e.sess->has_adopted_uplink_error() ||
                e.sess->is_both_directions_closed()) {
                close_entry(op.id, false);
                continue;
            }
            switch (op.kind) {
                case OpKind::ArmWrite:
                    if (e.sess->is_adopted_waiting_write()) {
                        update_entry_events(e, e.read_enabled, true);
                    }
                    break;
                case OpKind::ResumeRead:
                    resume_timers_.cancel(op.id);
                    update_entry_events(e, true, e.write_enabled);
                    service_readable(op.id, io_buf);
                    break;
                case OpKind::CheckClose:
                    break;
            }
        }
    }

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
    void service_uring_readable_batch(const uint64_t* ids, size_t count,
                                      m::AlignedRawBuf& io_buf,
                                      m::AlignedRawBuf& udp_batch_slab,
                                      CorkList& corked_links,
                                      m::SmallVec<uint64_t, 64>& carry_reads) {
        if (count == 0) return;
        if (count == 1) {
            bool full_read = false;
            service_readable(ids[0], io_buf, &corked_links, &full_read);
            if (auto* f = entries_.find(ids[0]); f && *f) {
                if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                if (full_read && (*f)->read_enabled) carry_reads.push_back(ids[0]);
            }
            return;
        }

        // Partition ready streams into TCP-carrier (grouped by MieruLink) and
        // UDP-carrier (harvested via batched `IORING_OP_RECV`).
        struct TcpGroup {
            std::shared_ptr<MieruLink> link;
            m::SmallVec<MieruLink::TcpDownlinkUringItem, 16> items;
        };
        m::SmallVec<TcpGroup, 4> tcp_groups;
        m::SmallVec<uint64_t, 32> udp_ids;

        for (size_t i = 0; i < count; ++i) {
            auto* found = entries_.find(ids[i]);
            if (!found || !*found) continue;
            Entry& e = **found;
            if (!e.sess || e.sess->is_closed() || e.sess->is_aborted() ||
                !e.sess->is_user_current()) {
                close_entry(ids[i], false);
                continue;
            }
            if (e.sess->is_tcp()) {
                auto lk = e.sess->carrier_link();
                if (!lk || !lk->is_alive()) {
                    close_entry(ids[i], false);
                    continue;
                }
                size_t g_idx = SIZE_MAX;
                for (size_t g = 0; g < tcp_groups.size(); ++g) {
                    if (tcp_groups[g].link.get() == lk.get()) {
                        g_idx = g;
                        break;
                    }
                }
                if (g_idx == SIZE_MAX) {
                    g_idx = tcp_groups.size();
                    auto& ng = tcp_groups.emplace_back();
                    ng.link = std::move(lk);
                }
                tcp_groups[g_idx].items.push_back(
                    MieruLink::TcpDownlinkUringItem{
                        ids[i], e.fd, e.sess.get(), 0, false, false});
            } else {
                udp_ids.push_back(ids[i]);
            }
        }

        // For fewer than four streams the extra io_uring submission costs more
        // than a direct readv. Cork writes until all siblings are ready.
        for (size_t g = 0; g < tcp_groups.size(); ++g) {
            auto& grp = tcp_groups[g];
            if (grp.items.size() < 4) {
                for (const auto& it : grp.items) {
                    bool full_read = false;
                    service_readable(it.entry_id, io_buf, &corked_links, &full_read);
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                        if (full_read && (*f)->read_enabled) {
                            carry_reads.push_back(it.entry_id);
                        }
                    }
                }
                continue;
            }
            grp.link->recv_and_seal_tcp_downlink_uring_batch(
                uring_, grp.items.data(), grp.items.size());
            const int64_t now_ns = steady_now_ns();
            for (const auto& it : grp.items) {
                if (!it.ok) {
                    close_entry(it.entry_id, false);
                    continue;
                }
                if (it.n_plain > 0) {
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        (*f)->last_activity_ns->store(
                            now_ns, std::memory_order_relaxed);
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                        if (static_cast<size_t>(it.n_plain) >=
                                4u * m::DATA_FRAGMENT_MAX &&
                            (*f)->read_enabled) {
                            carry_reads.push_back(it.entry_id);
                        }
                    }
                } else if (it.got_eagain) {
                    if (auto* f = entries_.find(it.entry_id); f && *f) {
                        if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                    }
                } else {
                    close_entry(it.entry_id, /*clean_down_eof=*/true);
                }
            }
        }

        // Use direct reads for small groups and batches of eight for larger groups.
        if (udp_ids.size() < 4) {
            for (size_t i = 0; i < udp_ids.size(); ++i) {
                bool full_read = false;
                service_readable(udp_ids[i], io_buf, &corked_links, &full_read);
                if (auto* f = entries_.find(udp_ids[i]); f && *f) {
                    if (!(*f)->uring_read_armed) sync_uring_entry_polls(**f);
                    if (full_read && (*f)->read_enabled) {
                        carry_reads.push_back(udp_ids[i]);
                    }
                }
            }
        } else {
            static constexpr size_t kUdpBatchSlots = 8;
            static constexpr size_t kUdpSlotBytes = 131072;
            udp_batch_slab.ensure_capacity(kUdpBatchSlots * kUdpSlotBytes);

            size_t pos = 0;
            while (pos < udp_ids.size()) {
                const size_t chunk =
                    std::min<size_t>(kUdpBatchSlots, udp_ids.size() - pos);
                uint64_t slot_id[kUdpBatchSlots];
                uint32_t slot_ask[kUdpBatchSlots];
                int32_t slot_res[kUdpBatchSlots];
                size_t queued = 0;

                for (size_t s = 0; s < chunk; ++s) {
                    const uint64_t uid = udp_ids[pos + s];
                    auto* f = entries_.find(uid);
                    if (!f || !*f) continue;
                    Entry& e = **f;
                    int64_t retry_ns = 0;
                    bool budget_fatal = false;
                    const size_t budget = e.sess->query_downlink_budget_bytes(
                        retry_ns, budget_fatal);
                    if (budget_fatal) {
                        close_entry(uid, false);
                        continue;
                    }
                    if (budget == 0) {
                        update_entry_events(e, false, e.write_enabled);
                        resume_timers_.schedule(
                            uid, steady_now_ns() +
                                     std::max<int64_t>(200'000LL, retry_ns));
                        continue;
                    }
                    const uint32_t ask =
                        static_cast<uint32_t>(std::min(kUdpSlotBytes, budget));
                    uint8_t* dst =
                        udp_batch_slab.data() + queued * kUdpSlotBytes;
                    if (uring_.prep_recv(e.fd, dst, ask, recv_flags_nowait(),
                                         kUringUdpRecvTag | queued)) {
                        slot_id[queued] = uid;
                        slot_ask[queued] = ask;
                        slot_res[queued] = -EIO;
                        ++queued;
                    }
                }

                if (queued > 0) {
                    (void)uring_.submit_and_drain_matching(
                        queued,
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            return (c.user_data & (7ULL << kUringTagShift)) ==
                                   kUringUdpRecvTag;
                        },
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            const size_t idx =
                                static_cast<size_t>(c.user_data & 0xFFu);
                            if (idx < queued) slot_res[idx] = c.res;
                        },
                        [&](const m::uring_abi::Cqe& c) noexcept {
                            MieruLink::defer_shard_cqe(c);
                        });

                    const int64_t now_ns = steady_now_ns();
                    for (size_t q = 0; q < queued; ++q) {
                        const uint64_t uid = slot_id[q];
                        const int32_t r = slot_res[q];
                        auto* f = entries_.find(uid);
                        if (!f || !*f) continue;
                        Entry& e = **f;
                        if (r > 0) {
                            e.last_activity_ns->store(
                                now_ns, std::memory_order_relaxed);
                            credit_traffic_downlink(e.counters,
                                                    static_cast<size_t>(r));
                            const uint8_t* src =
                                udp_batch_slab.data() + q * kUdpSlotBytes;
                            if (!e.sess->write_app_nonblocking(
                                    src, static_cast<size_t>(r))) {
                                close_entry(uid, false);
                                continue;
                            }
                            if (!e.uring_read_armed) sync_uring_entry_polls(e);
                            if (static_cast<uint32_t>(r) >= slot_ask[q] &&
                                e.read_enabled) {
                                carry_reads.push_back(uid);
                            }
                        } else if (r == 0) {
                            close_entry(uid, /*clean_down_eof=*/true);
                        } else if (r == -EAGAIN || r == -EWOULDBLOCK ||
                                   r == -EINTR) {
                            if (!e.uring_read_armed) sync_uring_entry_polls(e);
                        } else {
                            close_entry(uid, false);
                        }
                    }
                }
                pos += chunk;
            }
        }
    }
#endif

    void run_loop() {
        m::AlignedRawBuf io_buf{131072};
        CorkList corked_links;
        auto flush_corked = [&]() noexcept {
            if (corked_links.empty()) return;
            for (auto& lk : corked_links) {
                if (lk) lk->end_tcp_cork();
            }
            corked_links.clear();
        };
        int64_t last_idle_sweep_ns = steady_now_ns();
#if defined(__APPLE__) || defined(__FreeBSD__)
        std::array<struct kevent, 64> events{};
#elif defined(__linux__)
        std::array<struct epoll_event, 64> events{};
#if KERLICO_HAS_LINUX_IO_URING
        // The issuing thread must initialize a single-issuer ring.
        int wake_fixed_idx = -1;
        if (wake_pipe_[0] >= 0 && uring_.init(512, /*single_issuer=*/true)) {
            use_uring_.store(true, std::memory_order_release);
            if (ep_fd_ >= 0) {
                ::close(ep_fd_);
                ep_fd_ = -1;
            }
            // A permanent multishot wake poll can pin the fixed-file table on Linux 6.x.
            // Use raw descriptors and reserve headroom and tailroom for in-place sealing.
            (void)uring_.init_pbuf_ring(/*count=*/32u, /*headroom=*/128u,
                                        /*data_len=*/m::DATA_FRAGMENT_MAX,
                                        /*tailroom=*/64u);
            (void)uring_.prep_poll_add_fixed(wake_pipe_[0], wake_fixed_idx,
                                             POLLIN, kUringWakeTag,
                                             /*multishot=*/true);
        }
        m::AlignedRawBuf uring_udp_slab;
        m::SmallVec<m::uring_abi::Cqe, 32> deferred_cqes;
        m::SmallVec<uint64_t, 64> carry_reads;
        uint32_t carry_streak = 0;
        MieruLink::tls_deferred_shard_cqes_ = &deferred_cqes;
        struct DeferredTlsGuard {
            ~DeferredTlsGuard() {
                MieruLink::tls_deferred_shard_cqes_ = nullptr;
            }
        } deferred_guard;
#endif
#else
        std::vector<struct pollfd> pfds;
        std::vector<uint64_t> pfd_ids;
#endif

        while (!stopping_.load(std::memory_order_acquire)) {
            drain_pending(io_buf);
            if (stopping_.load(std::memory_order_acquire)) break;

            const int64_t now_ns = steady_now_ns();
            int64_t wait_ns = -1;
            if (!entries_.empty()) {
                wait_ns = 1'000'000'000LL;
                if (auto next_dl = resume_timers_.next_deadline_ns()) {
                    wait_ns = std::clamp<int64_t>(*next_dl - now_ns, 0LL, wait_ns);
                }
            }
            if (has_pending_.load(std::memory_order_acquire)) {
                wait_ns = 0;
            }

#if defined(__APPLE__) || defined(__FreeBSD__)
            struct timespec ts{};
            const struct timespec* ts_ptr = nullptr;
            if (wait_ns >= 0) {
                ts.tv_sec = static_cast<time_t>(wait_ns / 1'000'000'000LL);
                ts.tv_nsec = static_cast<long>(wait_ns % 1'000'000'000LL);
                ts_ptr = &ts;
            }
            const int nev = ::kevent(kq_fd_, nullptr, 0, events.data(),
                                     static_cast<int>(events.size()), ts_ptr);
            if (nev < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < nev; ++i) {
                const auto& ev = events[static_cast<size_t>(i)];
                if (ev.udata == nullptr) {
                    drain_wake();
                    continue;
                }
                const uint64_t id =
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ev.udata));
                if (ev.filter == EVFILT_WRITE) {
                    service_writable(id);
                } else if (ev.filter == EVFILT_READ) {
                    service_readable(id, io_buf, &corked_links);
                }
            }
            flush_corked();
#elif defined(__linux__)
#if KERLICO_HAS_LINUX_IO_URING
            if (use_uring_.load(std::memory_order_relaxed)) {
                m::SmallVec<uint64_t, 64> ready_reads;
                m::SmallVec<uint64_t, 32> ready_writes;
                struct TcpPbufArrival {
                    uint64_t id;
                    uint16_t bid;
                    uint32_t len;
                };
                m::SmallVec<TcpPbufArrival, 64> tcp_pbuf_arrivals;
                m::SmallVec<uint64_t, 16> tcp_pbuf_eofs;
                m::SmallVec<uint64_t, 16> tcp_pbuf_errs;
                m::SmallVec<uint64_t, 16> enobufs_rearm;

                const bool have_carry = !carry_reads.empty();
                if (have_carry) {
                    ++carry_streak;
                    if (carry_streak >= 4u || uring_.pending_sqes() > 0 ||
                        uring_.cqe_ready()) {
                        carry_streak = 0;
                        (void)uring_.submit_and_wait_ns(0);
                    }
                } else {
                    carry_streak = 0;
                    if (!deferred_cqes.empty()) {
                        wait_ns = 0;
                    }
                    const int urc = uring_.submit_and_wait_ns(wait_ns);
                    if (urc < 0 && errno != ETIME && errno != EINTR) {
                        break;
                    }
                }

                for (uint64_t cid : carry_reads) {
                    if (auto* f = entries_.find(cid); f && *f &&
                        (*f)->read_enabled && !(*f)->in_uring_read_batch) {
                        (*f)->in_uring_read_batch = true;
                        ready_reads.push_back(cid);
                    }
                }
                carry_reads.clear();

                auto classify_cqe = [&](const m::uring_abi::Cqe& c) noexcept {
                    const bool has_more =
                        (c.flags & m::uring_abi::kCqeFMore) != 0;
                    const bool has_buf =
                        (c.flags & m::uring_abi::kCqeFBuffer) != 0;
                    const uint16_t bid = has_buf
                        ? static_cast<uint16_t>(
                              c.flags >> m::uring_abi::kCqeBufferShift)
                        : 0u;
                    if (c.user_data == kUringWakeTag) {
                        if (c.res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            if (wake_pipe_[0] >= 0) {
                                (void)uring_.prep_poll_add_fixed(
                                    wake_pipe_[0], wake_fixed_idx, POLLIN,
                                    kUringWakeTag, false);
                            }
                            return;
                        }
                        drain_wake();
                        if (!has_more && wake_pipe_[0] >= 0) {
                            (void)uring_.prep_poll_add_fixed(
                                wake_pipe_[0], wake_fixed_idx, POLLIN,
                                kUringWakeTag, /*multishot=*/true);
                        }
                        return;
                    }
                    const uint64_t kind = c.user_data >> kUringTagShift;
                    if (kind != kUringPollReadKind &&
                        kind != kUringPollWriteKind &&
                        kind != kUringRecvMultiKind) {
                        if (has_buf) uring_.recycle_pbuf(bid);
                        return;
                    }
                    const uint64_t id = c.user_data & kUringIdMask;
                    const uint16_t gen = static_cast<uint16_t>(
                        (c.user_data >> kUringGenShift) & 0x1FFFu);
                    auto* found = entries_.find(id);
                    if (!found || !*found) {
                        if (has_buf) uring_.recycle_pbuf(bid);
                        return;
                    }
                    Entry& e = **found;
                    if (kind == kUringRecvMultiKind) {
                        if (e.uring_active_recv_gen == 0 ||
                            (e.uring_active_recv_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (!has_more) {
                            e.uring_active_recv_gen = 0;
                            e.uring_read_armed = false;
                            e.uring_proactor_recv = false;
                        }
                        if (c.res == -EINVAL && uring_.pbuf_ready()) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            uring_.disable_recv_multi();
                            sync_uring_entry_polls(e);
                            return;
                        }
                        if (c.res == -ECANCELED) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (e.read_enabled && !e.uring_read_armed) {
                                enobufs_rearm.push_back(id);
                            }
                            return;
                        }
                        if (c.res == -ENOBUFS) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (e.read_enabled) enobufs_rearm.push_back(id);
                            return;
                        }
                        if (c.res == 0) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            tcp_pbuf_eofs.push_back(id);
                            return;
                        }
                        if (c.res < 0) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            tcp_pbuf_errs.push_back(id);
                            return;
                        }
                        if (has_buf) {
                            tcp_pbuf_arrivals.push_back(
                                TcpPbufArrival{id, bid,
                                               static_cast<uint32_t>(c.res)});
                            if (!has_more && e.read_enabled) {
                                enobufs_rearm.push_back(id);
                            }
                        }
                        return;
                    }
                    if (kind == kUringPollReadKind) {
                        if ((e.uring_read_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (c.res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            e.uring_read_armed = false;
                            sync_uring_entry_polls(e);
                            return;
                        }
                        if (!has_more) {
                            e.uring_read_armed = false;
                        }
                        if (c.res >= 0 && e.read_enabled &&
                            !e.in_uring_read_batch) {
                            e.in_uring_read_batch = true;
                            ready_reads.push_back(id);
                        }
                    } else {
                        if ((e.uring_write_gen & 0x1FFFu) != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (!has_more) {
                            e.uring_write_armed = false;
                        }
                        if (c.res >= 0 && e.write_enabled) {
                            ready_writes.push_back(id);
                        }
                    }
                };

                // Copy deferred_cqes into a local vector so new CQEs deferred
                // during `seal_and_send_tcp_pbuf_batch` append cleanly.
                if (!deferred_cqes.empty()) {
                    m::SmallVec<m::uring_abi::Cqe, 32> local_def;
                    for (const auto& dc : deferred_cqes) local_def.push_back(dc);
                    deferred_cqes.clear();
                    for (const auto& dc : local_def) classify_cqe(dc);
                }

                uring_.for_each_cqe(classify_cqe);

                for (uint64_t rid : ready_reads) {
                    if (auto* f = entries_.find(rid); f && *f) {
                        (*f)->in_uring_read_batch = false;
                    }
                }

                for (uint64_t wid : ready_writes) {
                    service_writable(wid);
                    if (auto* f = entries_.find(wid); f && *f) {
                        sync_uring_entry_polls(**f);
                    }
                }

                // Process Proactor PBUF_RING TCP downlink arrivals grouped by MieruLink.
                if (!tcp_pbuf_arrivals.empty()) {
                    struct PbufLinkGroup {
                        std::shared_ptr<MieruLink> link;
                        m::SmallVec<MieruLink::TcpPbufDownlinkItem, 32> items;
                    };
                    m::SmallVec<PbufLinkGroup, 4> groups;
                    for (size_t i = 0; i < tcp_pbuf_arrivals.size(); ++i) {
                        const auto& arr = tcp_pbuf_arrivals[i];
                        auto* found = entries_.find(arr.id);
                        if (!found || !*found || !(*found)->sess ||
                            (*found)->sess->is_closed() ||
                            (*found)->sess->is_aborted()) {
                            uring_.recycle_pbuf(arr.bid);
                            if (found && *found) close_entry(arr.id, false);
                            continue;
                        }
                        auto lk = (*found)->sess->carrier_link();
                        if (!lk || !lk->is_alive()) {
                            uring_.recycle_pbuf(arr.bid);
                            close_entry(arr.id, false);
                            continue;
                        }
                        size_t g_idx = SIZE_MAX;
                        for (size_t g = 0; g < groups.size(); ++g) {
                            if (groups[g].link.get() == lk.get()) {
                                g_idx = g;
                                break;
                            }
                        }
                        if (g_idx == SIZE_MAX) {
                            g_idx = groups.size();
                            auto& ng = groups.emplace_back();
                            ng.link = std::move(lk);
                        }
                        groups[g_idx].items.push_back(
                            MieruLink::TcpPbufDownlinkItem{
                                arr.id, (*found)->sess.get(),
                                uring_.pbuf_data(arr.bid), arr.len, arr.bid,
                                false});
                    }
                    const int64_t pbuf_now_ns = steady_now_ns();
                    for (size_t g = 0; g < groups.size(); ++g) {
                        auto& grp = groups[g];
                        grp.link->seal_and_send_tcp_pbuf_batch(
                            uring_, grp.items.data(), grp.items.size());
                        for (size_t k = 0; k < grp.items.size(); ++k) {
                            const auto& it = grp.items[k];
                            uring_.recycle_pbuf(it.bid);
                            if (!it.ok) {
                                close_entry(it.entry_id, false);
                                continue;
                            }
                            if (auto* f = entries_.find(it.entry_id); f && *f) {
                                (*f)->last_activity_ns->store(
                                    pbuf_now_ns, std::memory_order_relaxed);
                            }
                        }
                    }
                    uring_.commit_pbuf_tail();
                }

                for (uint64_t eid : tcp_pbuf_eofs) {
                    close_entry(eid, /*clean_down_eof=*/true);
                }
                for (uint64_t eid : tcp_pbuf_errs) {
                    close_entry(eid, false);
                }
                for (uint64_t rid : enobufs_rearm) {
                    if (auto* f = entries_.find(rid);
                        f && *f && (*f)->read_enabled &&
                        !(*f)->uring_read_armed) {
                        sync_uring_entry_polls(**f);
                    }
                }

                if (!ready_reads.empty()) {
                    service_uring_readable_batch(
                        ready_reads.data(), ready_reads.size(), io_buf,
                        uring_udp_slab, corked_links, carry_reads);
                }
                flush_corked();
            } else
#endif
            {
                int nev = -1;
#ifdef __NR_epoll_pwait2
                static std::atomic<bool> epoll_pwait2_ok{true};
                if (wait_ns > 0 && wait_ns < 10'000'000LL &&
                    epoll_pwait2_ok.load(std::memory_order_relaxed)) {
                    struct timespec ets{
                        static_cast<time_t>(wait_ns / 1'000'000'000LL),
                        static_cast<long>(wait_ns % 1'000'000'000LL)};
                    nev = static_cast<int>(::syscall(
                        __NR_epoll_pwait2, ep_fd_, events.data(),
                        static_cast<int>(events.size()), &ets, nullptr,
                        size_t{0}));
                    if (nev < 0 && errno == ENOSYS) {
                        epoll_pwait2_ok.store(false, std::memory_order_relaxed);
                    }
                }
                if (nev < 0 && (wait_ns <= 0 || wait_ns >= 10'000'000LL ||
                                !epoll_pwait2_ok.load(std::memory_order_relaxed)))
#endif
                {
                    int timeout_ms = -1;
                    if (wait_ns == 0) {
                        timeout_ms = 0;
                    } else if (wait_ns > 0) {
                        timeout_ms = static_cast<int>(
                            std::max<int64_t>(1, (wait_ns + 999'999LL) / 1'000'000LL));
                    }
                    nev = ::epoll_wait(
                        ep_fd_, events.data(), static_cast<int>(events.size()), timeout_ms);
                }
                if (nev < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < nev; ++i) {
                    const auto& ev = events[static_cast<size_t>(i)];
                    if (ev.data.u64 == 0) {
                        drain_wake();
                        continue;
                    }
                    const uint64_t id = ev.data.u64;
                    if ((ev.events & EPOLLOUT) != 0) {
                        service_writable(id);
                    }
                    if ((ev.events & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0) {
                        service_readable(id, io_buf, &corked_links);
                    }
                }
                flush_corked();
            }
#else
            pfds.clear();
            pfd_ids.clear();
            pfds.push_back(pollfd{wake_pipe_[0], POLLIN, 0});
            pfd_ids.push_back(0);
            entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>& ep) {
                if (!ep || ep->fd < 0) return;
                short ev = static_cast<short>(
                    (ep->read_enabled ? POLLIN : 0) |
                    (ep->write_enabled ? POLLOUT : 0));
                if (ev != 0) {
                    pfds.push_back(pollfd{ep->fd, ev, 0});
                    pfd_ids.push_back(id);
                }
            });
            int timeout_ms = (wait_ns < 0)
                                 ? -1
                                 : static_cast<int>((wait_ns + 999'999LL) / 1'000'000LL);
            const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr > 0) {
                if ((pfds[0].revents & POLLIN) != 0) drain_wake();
                for (size_t i = 1; i < pfds.size(); ++i) {
                    if ((pfds[i].revents & POLLOUT) != 0) service_writable(pfd_ids[i]);
                    if ((pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                        service_readable(pfd_ids[i], io_buf, &corked_links);
                    }
                }
                flush_corked();
            }
#endif

            const int64_t post_ns = steady_now_ns();
            while (auto due_opt = resume_timers_.pop_due(post_ns)) {
                const uint64_t due_id = *due_opt;
                auto* found = entries_.find(due_id);
                if (!found || !*found) continue;
                Entry& e = **found;
                update_entry_events(e, true, e.write_enabled);
                service_readable(due_id, io_buf);
            }

            if (post_ns - last_idle_sweep_ns >= 1'000'000'000LL) {
                last_idle_sweep_ns = post_ns;
                std::vector<uint64_t> stale;
                entries_.for_each([&](uint64_t id, std::unique_ptr<Entry>& ep) {
                    if (!ep || !ep->sess || ep->sess->is_closed() ||
                        ep->sess->is_aborted() ||
                        !ep->sess->is_user_current() ||
                        ep->sess->is_both_directions_closed() ||
                        post_ns - ep->last_activity_ns->load(
                                      std::memory_order_relaxed) >=
                            ep->idle_timeout_ns) {
                        stale.push_back(id);
                    }
                });
                for (uint64_t id : stale) {
                    close_entry(id, false);
                }
            }
        }
    }

#if defined(__APPLE__) || defined(__FreeBSD__)
    int kq_fd_{-1};
#elif defined(__linux__)
    int ep_fd_{-1};
#if KERLICO_HAS_LINUX_IO_URING
    m::LinuxIoUring uring_;
    std::atomic<bool> use_uring_{false};
#endif
#endif
    int wake_pipe_[2]{-1, -1};
    std::mutex wake_mu_;
    std::atomic<bool> wake_pending_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> has_pending_{false};
    std::atomic<uint64_t> next_id_{1};

    std::mutex mu_;
    CompactThread thread_;
    std::vector<std::unique_ptr<Entry>> incoming_;
    std::vector<PendingOp> pending_ops_;

    // Only the shard thread mutates these tables until shutdown joins it.
    m::FlatHashMap<uint64_t, std::unique_ptr<Entry>> entries_;
    m::MicroTimerHeap resume_timers_;
};

NativeRelayReactor::NativeRelayReactor() noexcept
    : num_shards_(std::clamp<size_t>(effective_cpu_count(), 4, kMaxShards)) {}

NativeRelayReactor::~NativeRelayReactor() { shutdown(); }

bool NativeRelayReactor::adopt(int fd, uint32_t shard_hint,
                               const std::shared_ptr<MieruSession>& sess,
                               const TrafficCounters& counters, int idle_timeout_sec,
                               const uint8_t* initial_uplink, size_t initial_uplink_len) {
    if (stopping_.load(std::memory_order_acquire) || fd < 0 || !sess) {
        return false;
    }
    const size_t idx = static_cast<size_t>(shard_hint) % num_shards_;
    NativeRelayShard* shard = nullptr;
    {
        std::lock_guard<std::mutex> lock(init_mu_);
        if (stopping_.load(std::memory_order_relaxed)) return false;
        if (!shards_[idx]) {
            try {
                auto candidate = std::make_unique<NativeRelayShard>();
                if (!candidate->start()) return false;
                shards_[idx] = std::move(candidate);
            } catch (...) {
                return false;
            }
        }
        shard = shards_[idx].get();
    }
    return shard->adopt(fd, sess, counters, idle_timeout_sec,
                        initial_uplink, initial_uplink_len);
}

void NativeRelayReactor::shutdown() {
    stopping_.store(true, std::memory_order_release);
    std::array<std::unique_ptr<NativeRelayShard>, kMaxShards> local;
    {
        std::lock_guard<std::mutex> lock(init_mu_);
        for (size_t i = 0; i < num_shards_; ++i) {
            local[i] = std::move(shards_[i]);
        }
    }
    for (size_t i = 0; i < num_shards_; ++i) {
        if (local[i]) local[i]->shutdown();
    }
}

}  // namespace kerlico::mieru_internal
