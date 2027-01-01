#include "udp_relay.hpp"
#include "containers.hpp"
#include "socket_utils.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <algorithm>
#include <cerrno>
#include <unistd.h>
#include <utility>
#include <vector>

#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#elif defined(__linux__)
#include <sys/epoll.h>
#endif

namespace kerlico::mieru_internal {

namespace m = ::kerlico::mieru;

class MieruUdpRelayReactor::Shard {
    struct Entry {
        uint64_t id{0};
        int fd{-1};
        int64_t idle_timeout_ns{300'000'000'000LL};
        std::shared_ptr<UdpRelayTarget> target;
    };

public:
    Shard() {
        if (::pipe(wake_pipe_) == 0) {
            (void)::fcntl(wake_pipe_[0], F_SETFD, FD_CLOEXEC);
            (void)::fcntl(wake_pipe_[1], F_SETFD, FD_CLOEXEC);
            set_nonblocking(wake_pipe_[0], true);
            set_nonblocking(wake_pipe_[1], true);
        }
#if defined(__APPLE__) || defined(__FreeBSD__)
        kq_fd_ = ::kqueue();
        if (kq_fd_ >= 0) {
            (void)::fcntl(kq_fd_, F_SETFD, FD_CLOEXEC);
        }
        if (kq_fd_ >= 0 && wake_pipe_[0] >= 0) {
            struct kevent kev{};
            EV_SET(&kev, static_cast<uintptr_t>(wake_pipe_[0]), EVFILT_READ,
                   EV_ADD | EV_ENABLE | EV_CLEAR, 0, 0, nullptr);
            (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
        }
#elif defined(__linux__)
        ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_fd_ >= 0 && wake_pipe_[0] >= 0) {
            struct epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.u64 = 0;
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev);
        }
#endif
    }

    ~Shard() { shutdown(); }

    uint64_t register_udp(int fd, int idle_timeout_sec,
                          std::shared_ptr<UdpRelayTarget> target) {
        if (!valid() || stopping_.load(std::memory_order_acquire) || fd < 0 ||
            !target) {
            return 0;
        }
        const uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
        const int64_t idle_ns =
            static_cast<int64_t>(std::max(1, idle_timeout_sec)) * 1'000'000'000LL;
        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) return 0;
            if (!started_) {
                try {
                    thread_ = CompactThread([this]() { run_loop(); });
                    started_ = true;
                } catch (...) {
                    return 0;
                }
            }
            need_wake = incoming_.empty() && remove_ids_.empty();
            incoming_.push_back(Entry{id, fd, idle_ns, std::move(target)});
        }
        if (need_wake) write_wake_byte();
        return id;
    }

    void request_close(uint64_t id) noexcept {
        if (stopping_.load(std::memory_order_acquire) || id == 0) return;
        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_.load(std::memory_order_relaxed)) return;
            need_wake = incoming_.empty() && remove_ids_.empty();
            remove_ids_.push_back(id);
        }
        if (need_wake) write_wake_byte();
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
        write_wake_byte();
        // The worker owns entries_ until it exits. Final callbacks run without mu_.
        if (th.joinable()) th.join();

        std::vector<Entry> rem_in;
        {
            std::lock_guard<std::mutex> lock(mu_);
            rem_in.swap(incoming_);
            remove_ids_.clear();
        }
        for (auto& e : rem_in) {
            if (e.target) {
                e.target->detach_and_close_fd(e.fd);
            } else if (e.fd >= 0) {
                (void)::close(e.fd);
            }
        }
        std::vector<uint64_t> rem_ids;
        entries_.for_each([&](uint64_t id, Entry&) { rem_ids.push_back(id); });
        for (uint64_t id : rem_ids) close_entry(id);
        entries_.clear_and_release();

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
    bool valid() const noexcept {
        if (wake_pipe_[0] < 0 || wake_pipe_[1] < 0) return false;
#if defined(__APPLE__) || defined(__FreeBSD__)
        return kq_fd_ >= 0;
#elif defined(__linux__)
        return ep_fd_ >= 0;
#else
        return false;
#endif
    }

    void write_wake_byte() noexcept {
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[1] >= 0) {
            const uint8_t b = 1;
            while (::write(wake_pipe_[1], &b, 1) < 0 && errno == EINTR) {}
        }
    }

    void drain_wake_pipe() noexcept {
        std::lock_guard<std::mutex> plock(wake_mu_);
        if (wake_pipe_[0] < 0) return;
        uint8_t buf[64];
        while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {
        }
    }

    void register_fd(uint64_t id, int fd) noexcept {
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev{};
        void* ud = reinterpret_cast<void*>(static_cast<uintptr_t>(id));
        EV_SET(&kev, static_cast<uintptr_t>(fd), EVFILT_READ,
               EV_ADD | EV_ENABLE, 0, 0, ud);
        (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
#elif defined(__linux__)
        struct epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.u64 = id;
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, fd, &ev);
#else
        (void)id;
        (void)fd;
#endif
    }

    void deregister_fd(int fd) noexcept {
        if (fd < 0) return;
#if defined(__APPLE__) || defined(__FreeBSD__)
        struct kevent kev{};
        EV_SET(&kev, static_cast<uintptr_t>(fd), EVFILT_READ, EV_DELETE, 0,
               0, nullptr);
        (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
#elif defined(__linux__)
        if (ep_fd_ >= 0) (void)::epoll_ctl(ep_fd_, EPOLL_CTL_DEL, fd, nullptr);
#endif
    }

    void close_entry(uint64_t id) noexcept {
        auto* found = entries_.find(id);
        if (!found) return;
        Entry e = std::move(*found);
        entries_.erase(id);
        deregister_fd(e.fd);
        if (e.target) {
            e.target->detach_and_close_fd(e.fd);
        } else if (e.fd >= 0) {
            (void)::close(e.fd);
        }
    }

    void drain_pending() {
        std::vector<Entry> add_list;
        std::vector<uint64_t> del_list;
        drain_wake_pipe();
        {
            std::lock_guard<std::mutex> lock(mu_);
            add_list.swap(incoming_);
            del_list.swap(remove_ids_);
        }
        for (auto& e : add_list) {
            if (stopping_.load(std::memory_order_acquire) || !e.target ||
                e.target->is_closed_or_dead()) {
                if (e.target) {
                    e.target->detach_and_close_fd(e.fd);
                } else if (e.fd >= 0) {
                    (void)::close(e.fd);
                }
                continue;
            }
            register_fd(e.id, e.fd);
            const uint64_t id = e.id;
            entries_.upsert(id, std::move(e));
        }
        for (uint64_t id : del_list) {
            close_entry(id);
        }
    }

    void receive_ready(uint64_t id, m::AlignedRawBuf& buf) {
        if (id == 0) {
            drain_pending();
            return;
        }
        // Earlier events in this batch may already have removed the entry.
        auto* found = entries_.find(id);
        if (!found || !found->target) return;
        if (!found->target->receive_udp(found->fd, buf.data(), buf.capacity())) {
            close_entry(id);
        }
    }

    void run_loop() {
        m::AlignedRawBuf buf{65536};
        int64_t last_sweep_ns = steady_now_ns();
#if defined(__APPLE__) || defined(__FreeBSD__)
        std::array<struct kevent, 64> events{};
#elif defined(__linux__)
        std::array<struct epoll_event, 64> events{};
#endif
        while (!stopping_.load(std::memory_order_acquire)) {
            drain_pending();
            if (stopping_.load(std::memory_order_acquire)) break;

#if defined(__APPLE__) || defined(__FreeBSD__)
            struct timespec ts{1, 0};
            const struct timespec* ts_ptr = entries_.empty() ? nullptr : &ts;
            const int nev = ::kevent(kq_fd_, nullptr, 0, events.data(),
                                     static_cast<int>(events.size()), ts_ptr);
            if (nev < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < nev; ++i) {
                const auto token = reinterpret_cast<uintptr_t>(
                    events[static_cast<size_t>(i)].udata);
                receive_ready(static_cast<uint64_t>(token), buf);
            }
#elif defined(__linux__)
            const int timeout_ms = entries_.empty() ? -1 : 1000;
            const int nev = ::epoll_wait(
                ep_fd_, events.data(), static_cast<int>(events.size()), timeout_ms);
            if (nev < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < nev; ++i) {
                receive_ready(events[static_cast<size_t>(i)].data.u64, buf);
            }
#endif
            const int64_t now_ns = steady_now_ns();
            if (now_ns - last_sweep_ns >= 1'000'000'000LL) {
                last_sweep_ns = now_ns;
                std::vector<uint64_t> stale;
                entries_.for_each([&](uint64_t id, Entry& e) {
                    if (!e.target || e.target->is_closed_or_dead() ||
                        now_ns - e.target->last_active_ns() >= e.idle_timeout_ns) {
                        stale.push_back(id);
                    }
                });
                for (uint64_t id : stale) close_entry(id);
            }
        }
    }

#if defined(__APPLE__) || defined(__FreeBSD__)
    int kq_fd_{-1};
#elif defined(__linux__)
    int ep_fd_{-1};
#endif
    int wake_pipe_[2]{-1, -1};
    std::mutex wake_mu_;
    std::atomic<bool> stopping_{false};
    std::atomic<uint64_t> next_id_{1};
    std::mutex mu_;
    bool started_{false};
    CompactThread thread_;
    std::vector<Entry> incoming_;
    std::vector<uint64_t> remove_ids_;
    m::FlatHashMap<uint64_t, Entry> entries_;
};

MieruUdpRelayReactor::MieruUdpRelayReactor() = default;
MieruUdpRelayReactor::~MieruUdpRelayReactor() { shutdown(); }

bool MieruUdpRelayReactor::register_udp(uint32_t shard_hint, int fd, int idle_timeout_sec,
                                        std::shared_ptr<UdpRelayTarget> target,
                                        size_t& out_shard_idx, uint64_t& out_entry_id) {
    out_shard_idx = kNoShard;
    out_entry_id = 0;
    if (stopping_.load(std::memory_order_acquire) || fd < 0 || !target) {
        return false;
    }
    const size_t idx = static_cast<size_t>(shard_hint) % kNumShards;
    Shard* shard = nullptr;
    {
        std::lock_guard<std::mutex> lock(init_mu_);
        if (stopping_.load(std::memory_order_relaxed)) return false;
        if (!shards_[idx]) {
            shards_[idx] = std::make_unique<Shard>();
        }
        shard = shards_[idx].get();
    }
    const uint64_t id = shard->register_udp(fd, idle_timeout_sec, std::move(target));
    if (id == 0) return false;
    out_shard_idx = idx;
    out_entry_id = id;
    return true;
}

void MieruUdpRelayReactor::request_close(size_t shard_idx, uint64_t entry_id) noexcept {
    if (shard_idx >= kNumShards || entry_id == 0) return;
    Shard* shard = nullptr;
    {
        std::lock_guard<std::mutex> lock(init_mu_);
        if (stopping_.load(std::memory_order_relaxed)) return;
        shard = shards_[shard_idx].get();
    }
    if (shard) shard->request_close(entry_id);
}

void MieruUdpRelayReactor::shutdown() {
    stopping_.store(true, std::memory_order_release);
    std::array<std::unique_ptr<Shard>, kNumShards> local;
    {
        std::lock_guard<std::mutex> lock(init_mu_);
        for (size_t i = 0; i < kNumShards; ++i) {
            local[i] = std::move(shards_[i]);
        }
    }
    for (size_t i = 0; i < kNumShards; ++i) {
        if (local[i]) local[i]->shutdown();
    }
}

}  // namespace kerlico::mieru_internal
