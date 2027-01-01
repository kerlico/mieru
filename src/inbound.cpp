#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"
#include "pending_socket.hpp"
#include "tcp_relay.hpp"
#include "udp_relay.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#ifdef KERLICO_MIERU_TESTS
#include <cassert>
#include <future>
#include <system_error>
#endif
#include <deque>
#include <poll.h>
#include <unistd.h>

namespace kerlico {

namespace {

using namespace mieru_internal;

struct InboundSharedState;

class MieruInboundTcpStream : public InboundStream {
public:
    MieruInboundTcpStream(std::weak_ptr<InboundSharedState> weak_state,
                          std::shared_ptr<MieruLink> link,
                          std::shared_ptr<MieruSession> sess)
        : weak_state_(std::move(weak_state)),
          link_(std::move(link)),
          sess_(std::move(sess)) {}

    ~MieruInboundTcpStream() override {
        if (!adopted_.load(std::memory_order_acquire)) {
            sess_->close_session(true);
        }
    }

    bool is_adopted() const noexcept {
        return adopted_.load(std::memory_order_acquire);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return sess_->read_app(buffer, capacity);
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        return sess_->read_app_sniff(buffer, capacity, timeout_ms);
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!sess_->write_app(data, length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void close_write() override { sess_->close_session(true); }
    void abort() override { sess_->abort_session(); }

    void report_connect(bool ok) override {
        if (replied_.exchange(true, std::memory_order_acq_rel)) return;
        const auto reply = make_inner_socks_reply(ok ? 0x00 : 0x01);
        (void)sess_->write_app(reply.data(), reply.size());
        if (!ok) sess_->close_session(true);
    }

    bool needs_connect_reply_before_sniff() const override { return true; }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink,
                                 size_t initial_uplink_len) override;

private:
    std::weak_ptr<InboundSharedState> weak_state_;
    std::shared_ptr<MieruLink> link_;
    std::shared_ptr<MieruSession> sess_;
    std::atomic<bool> replied_{false};
    std::atomic<bool> adopted_{false};
};

class MieruInboundUdpTargetStream
    : public InboundStream,
      public UdpRelayTarget,
      public std::enable_shared_from_this<MieruInboundUdpTargetStream> {
public:
    static constexpr size_t kMaxPendingPackets = 16;
    static constexpr size_t kMaxPendingBytes = 65536;

    MieruInboundUdpTargetStream(std::weak_ptr<MieruSession> weak_sess,
                                std::weak_ptr<MieruUdpRelayReactor> weak_reactor,
                                uint32_t shard_hint,
                                PrecomputedUdpFrameTemplate tmpl)
        : weak_sess_(std::move(weak_sess)),
          weak_reactor_(std::move(weak_reactor)),
          shard_hint_(shard_hint),
          tmpl_(tmpl),
          last_active_ns_(steady_now_ns()) {}

    void set_on_closed(std::function<void()> cb) {
        std::lock_guard<std::mutex> lock(mutex_);
        on_closed_ = std::move(cb);
    }

    bool is_adopted() const noexcept {
        return adopted_.load(std::memory_order_acquire);
    }

    int64_t last_active_ns() const noexcept override {
        return last_active_ns_.load(std::memory_order_relaxed);
    }

    bool is_closed_or_dead() const noexcept override {
        if (closed_flag_.load(std::memory_order_acquire)) return true;
        auto s = weak_sess_.lock();
        return !s || s->is_closed() || s->is_aborted() || !s->is_user_current();
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (target_fd < 0) return false;
        auto reactor = weak_reactor_.lock();
        if (!reactor) return false;

        const int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_flags < 0) return false;

        size_t reg_shard = MieruUdpRelayReactor::kNoShard;
        uint64_t reg_entry = 0;
        bool need_immediate_close = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto sess = weak_sess_.lock();
            if (closed_ || !sess || sess->is_closed() || sess->is_aborted() ||
                !sess->is_user_current()) {
                (void)::close(target_fd);
                return true;
            }
            if (adopted_.load(std::memory_order_relaxed)) return false;
            if (::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) {
                return false;
            }
            int buf_sz = 256 * 1024;
            (void)::setsockopt(target_fd, SOL_SOCKET, SO_RCVBUF, &buf_sz,
                               sizeof(buf_sz));
            (void)::setsockopt(target_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz,
                               sizeof(buf_sz));

            counters_ = counters;
            const int64_t now_ns = steady_now_ns();
            last_active_ns_.store(now_ns, std::memory_order_relaxed);
            if (!reactor->register_udp(shard_hint_, target_fd, idle_timeout_sec,
                                       shared_from_this(), reg_shard,
                                       reg_entry)) {
                (void)::fcntl(target_fd, F_SETFL, orig_flags);
                return false;
            }
            adopted_fd_ = target_fd;
            shard_idx_ = reg_shard;
            entry_id_ = reg_entry;
            adopted_.store(true, std::memory_order_release);

            bool any_sent = false;
            bool hard_err = false;
            auto send_dgram = [&](const uint8_t* data, size_t len) {
                if (len == 0) return;
                ssize_t n;
                do {
                    n = ::send(target_fd, data, len, send_flags_nowait());
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    any_sent = true;
                    credit_traffic_uplink(counters_, static_cast<size_t>(n));
                    last_active_ns_.store(steady_now_ns(),
                                          std::memory_order_relaxed);
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    hard_err = true;
                }
            };

            if (initial_datagram && initial_datagram_len > 0) {
                send_dgram(initial_datagram, initial_datagram_len);
            }
            while (!hard_err && !pending_.empty()) {
                const auto& pkt = pending_.front();
                send_dgram(pkt.data(), pkt.size());
                pending_.pop_front();
            }
            std::deque<std::vector<uint8_t>>().swap(pending_);
            pending_bytes_ = 0;
            ready_.notify_all();
            if (hard_err && !any_sent) {
                need_immediate_close = true;
            }
        }
        if (need_immediate_close) {
            reactor->request_close(reg_shard, reg_entry);
        }
        return true;
    }

    bool receive_udp(int fd, uint8_t* buf, size_t cap) noexcept override {
        const size_t max_pkt = std::min<size_t>(cap, 65535);
        for (int i = 0; i < 16; ++i) {
            auto s = weak_sess_.lock();
            if (!s || s->is_closed() || s->is_aborted() ||
                !s->is_user_current()) {
                return false;
            }
            ssize_t n = ::recv(fd, buf, max_pkt, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                return errno == EAGAIN || errno == EWOULDBLOCK;
            }
            if (n == 0) continue;
            const uint8_t* frame_ptr = nullptr;
            size_t frame_len = 0;
            if (!tmpl_.format_frame(buf, static_cast<size_t>(n), frame_ptr,
                                    frame_len)) {
                continue;
            }
            credit_traffic_downlink(counters_, static_cast<size_t>(n));
            last_active_ns_.store(steady_now_ns(), std::memory_order_relaxed);
            if (!s->write_app_nonblocking(frame_ptr, frame_len)) {
                return false;
            }
        }
        return true;
    }

    void detach_and_close_fd(int fd) noexcept override {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (adopted_fd_ == fd && fd >= 0) {
                adopted_fd_ = -1;
                (void)::close(fd);
            }
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            pending_.clear();
            pending_bytes_ = 0;
            cb.swap(on_closed_);
        }
        ready_.notify_all();
        if (cb) cb();
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        const bool ok = ready_.wait_for(
            lock, kUdpTargetIdleTimeout,
            [&] { return !pending_.empty() || closed_ ||
                         adopted_.load(std::memory_order_relaxed); });
        if (!ok || pending_.empty()) return 0;
        if (pending_.front().size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const size_t n = pending_.front().size();
        if (n > 0) std::memcpy(buffer, pending_.front().data(), n);
        pending_bytes_ -= n;
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (closed_flag_.load(std::memory_order_acquire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        auto s = weak_sess_.lock();
        if (!s || s->is_closed() || s->is_aborted() || !s->is_user_current()) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const uint8_t* frame_ptr = nullptr;
        size_t frame_len = 0;
        if (!tmpl_.format_frame(data, length, frame_ptr, frame_len) ||
            !s->write_app(frame_ptr, frame_len, &closed_flag_)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

    void close_write() override { close_input(); }
    void abort() override { close_input(); }

    void send_or_push(const uint8_t* data, size_t len) {
        bool notify = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            if (adopted_fd_ >= 0) {
                if (len > 0) {
                    ssize_t n;
                    do {
                        n = ::send(adopted_fd_, data, len, send_flags_nowait());
                    } while (n < 0 && errno == EINTR);
                    if (n > 0) {
                        credit_traffic_uplink(counters_, static_cast<size_t>(n));
                        last_active_ns_.store(steady_now_ns(),
                                              std::memory_order_relaxed);
                    }
                }
                return;
            }
            if (pending_.size() >= kMaxPendingPackets ||
                pending_bytes_ + len > kMaxPendingBytes) {
                return;
            }
            pending_.emplace_back(data, data + len);
            pending_bytes_ += len;
            notify = true;
        }
        if (notify) ready_.notify_all();
    }

    void close_input() {
        size_t sidx = MieruUdpRelayReactor::kNoShard;
        uint64_t eid = 0;
        bool need_reactor_close = false;
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            pending_.clear();
            pending_bytes_ = 0;
            if (adopted_.load(std::memory_order_relaxed) &&
                adopted_fd_ >= 0 &&
                shard_idx_ != MieruUdpRelayReactor::kNoShard &&
                entry_id_ != 0) {
                sidx = shard_idx_;
                eid = entry_id_;
                entry_id_ = 0;
                need_reactor_close = true;
            } else {
                cb.swap(on_closed_);
            }
        }
        ready_.notify_all();
        if (auto s = weak_sess_.lock()) {
            s->notify_tx_waiters();
        }
        if (need_reactor_close) {
            if (auto reactor = weak_reactor_.lock()) {
                reactor->request_close(sidx, eid);
            }
        } else if (cb) {
            cb();
        }
    }

    bool is_closed() const {
        return closed_flag_.load(std::memory_order_acquire);
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t pending_bytes_{0};
    bool closed_{false};
    std::atomic<bool> closed_flag_{false};
    std::atomic<bool> adopted_{false};
    int adopted_fd_{-1};
    size_t shard_idx_{MieruUdpRelayReactor::kNoShard};
    uint64_t entry_id_{0};
    TrafficCounters counters_{};
    std::function<void()> on_closed_;
    std::weak_ptr<MieruSession> weak_sess_;
    std::weak_ptr<MieruUdpRelayReactor> weak_reactor_;
    uint32_t shard_hint_{0};
    PrecomputedUdpFrameTemplate tmpl_;
    std::atomic<int64_t> last_active_ns_{0};
};

// ------------------------- InboundSharedState -------------------------------

struct InboundSharedState {
    std::string tag;
    Outbound& outbound;
    Stats& stats;
    std::atomic<bool> stopping{false};
    std::shared_ptr<m::SimdReplayFilter> replay{
        std::make_shared<m::SimdReplayFilter>()};

    std::mutex users_mutex;
    m::FlatHashMap<std::string, StoredUser> users;
    std::shared_ptr<const UserDirectory> users_dir{
        std::make_shared<UserDirectory>()};

    std::mutex links_mutex;
    std::vector<std::weak_ptr<MieruLink>> links;

    m::SessionWorkerPool worker_pool;
    NativeRelayReactor relay_reactor;
    std::shared_ptr<MieruUdpRelayReactor> udp_relay_reactor{
        std::make_shared<MieruUdpRelayReactor>()};

    std::mutex idle_mutex;
    MieruIdleConfig idle_cfg{};
    MieruTrafficPattern traffic_pattern_{};

    InboundSharedState(std::string t, Outbound& ob, Stats& st)
        : tag(std::move(t)), outbound(ob), stats(st) {}

    MieruIdleConfig snapshot_idle_cfg() {
        std::lock_guard<std::mutex> lock(idle_mutex);
        return idle_cfg;
    }

    MieruTrafficPattern snapshot_traffic_pattern() {
        std::lock_guard<std::mutex> lock(idle_mutex);
        return traffic_pattern_;
    }

    void rebuild_users_snapshot_locked() {
        std::vector<StoredUser> list;
        list.reserve(users.size());
        users.for_each([&](const std::string&, const StoredUser& u) {
            list.push_back(u);
        });
        auto dir = std::make_shared<UserDirectory>(std::move(list));
        users_dir = std::move(dir);
    }

    // Returning a stack-scoped snapshot avoids retaining an older directory in
    // thread-local storage after `remove_user()` revokes an account's generation.
    std::shared_ptr<const UserDirectory> snapshot_user_dir() noexcept {
        std::lock_guard<std::mutex> lock(users_mutex);
        return users_dir;
    }

    static std::shared_ptr<const UserDirectory> get_user_dir_cb(void* ctx) noexcept {
        return static_cast<InboundSharedState*>(ctx)->snapshot_user_dir();
    }

    void register_link(const std::shared_ptr<MieruLink>& link) {
        std::lock_guard<std::mutex> lock(links_mutex);
        links.erase(std::remove_if(links.begin(), links.end(),
                                   [](const std::weak_ptr<MieruLink>& w) {
                                       return w.expired();
                                   }),
                    links.end());
        links.push_back(link);
    }

    void close_all_links() {
        std::vector<std::shared_ptr<MieruLink>> active;
        {
            std::lock_guard<std::mutex> lock(links_mutex);
            for (auto& w : links) {
                if (auto l = w.lock()) active.push_back(std::move(l));
            }
            links.clear();
        }
        for (auto& l : active) l->shutdown_and_join();
    }
};

bool MieruInboundTcpStream::try_adopt_native_tcp_fd(
    int target_fd, const TrafficCounters& counters, int idle_timeout_sec,
    const uint8_t* initial_uplink, size_t initial_uplink_len) {
    auto st = weak_state_.lock();
    if (!st || st->stopping.load(std::memory_order_acquire)) {
        return false;
    }
    if (link_ && link_->traffic_pattern().low_entropy_mode != 0) {
        return false;
    }
    const uint32_t shard_hint =
        link_ ? link_->relay_shard_idx() : static_cast<uint32_t>(target_fd);
    if (!st->relay_reactor.adopt(target_fd, shard_hint, sess_, counters,
                                 idle_timeout_sec, initial_uplink,
                                 initial_uplink_len)) {
        return false;
    }
    adopted_.store(true, std::memory_order_release);
    return true;
}

// A target can close on a dial worker or reactor while the session reads the
// next datagram. Detach entries under mutex_ and close them after unlocking:
// close_input() can synchronously invoke the removal callback.
class UdpSessionTargets : public std::enable_shared_from_this<UdpSessionTargets> {
    using Target = std::shared_ptr<MieruInboundUdpTargetStream>;
    static constexpr size_t kLimit = 256;

public:
    struct Lookup {
        Target stream;
        Target evicted;
        std::optional<Destination> destination;
    };

    Lookup acquire(const ParsedUdpFrameFast& frame, const std::shared_ptr<MieruSession>& session,
                   const std::shared_ptr<MieruUdpRelayReactor>& reactor, uint32_t shard_hint) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (auto* existing = targets_.find(frame.key);
            existing && *existing && !(*existing)->is_closed()) {
            return {*existing, {}, {}};
        }
        if (!session->is_user_current()) return {};
        Lookup result;
        if (!make_room(result.evicted)) return {};

        PrecomputedUdpFrameTemplate header;
        Destination destination;
        if (!header.init_from_raw_socks_hdr(frame.raw_socks_hdr, frame.raw_socks_hdr_len) ||
            !frame.to_destination(destination)) {
            return result;
        }
        auto stream = std::make_shared<MieruInboundUdpTargetStream>(
            session, reactor, shard_hint, header);
        stream->set_on_closed([owner = weak_from_this(), key = frame.key,
                               target = std::weak_ptr(stream)] {
            if (auto table = owner.lock()) table->remove_if_same(key, target.lock());
        });
        targets_.upsert(frame.key, stream);
        result.stream = std::move(stream);
        result.destination = std::move(destination);
        return result;
    }

    void remove_if_same(const BinaryUdpTargetKey& key, const Target& stream) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto* current = targets_.find(key);
        if (current && *current == stream) targets_.erase(key);
    }

    void close_all() {
        std::vector<Target> detached;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            targets_.for_each([&](const BinaryUdpTargetKey&, Target& stream) {
                if (stream) detached.push_back(std::move(stream));
            });
            targets_.clear_and_release();
        }
        for (auto& stream : detached) stream->close_input();
    }

private:
    // Pending dials have no adopted descriptor to reclaim. Drop this datagram
    // if all slots are still waiting for a dial.
    bool make_room(Target& evicted) {
        if (targets_.size() < kLimit) return true;
        targets_.erase_if([](const BinaryUdpTargetKey&, Target& stream) {
            return !stream || stream->is_closed();
        });
        if (targets_.size() < kLimit) return true;

        std::optional<BinaryUdpTargetKey> oldest;
        int64_t oldest_ns = INT64_MAX;
        targets_.for_each([&](const BinaryUdpTargetKey& key, Target& stream) {
            if (!stream || !stream->is_adopted()) return;
            const int64_t active = stream->last_active_ns();
            if (!oldest || active < oldest_ns) {
                oldest_ns = active;
                oldest = key;
            }
        });
        if (!oldest) return false;
        evicted = std::move(*targets_.find(*oldest));
        targets_.erase(*oldest);
        return true;
    }

    std::mutex mutex_;
    m::FlatHashMap<BinaryUdpTargetKey, Target, BinaryUdpTargetKeyHasher> targets_;
};

void run_server_udp_fanout(const std::shared_ptr<InboundSharedState>& state,
                           const std::shared_ptr<MieruLink>& link,
                           const std::shared_ptr<MieruSession>& sess) {
    const uint32_t shard_hint =
        link ? link->relay_shard_idx() : static_cast<uint32_t>(sess->id());
    auto targets = std::make_shared<UdpSessionTargets>();
    const auto udp_idle = state->snapshot_idle_cfg().udp_session_idle;
    ParsedUdpFrameFast frame;
    while (!state->stopping.load(std::memory_order_acquire) && !sess->is_closed()) {
        if (!sess->read_udp_frame_fast(frame, udp_idle)) break;

        auto route = targets->acquire(frame, sess, state->udp_relay_reactor, shard_hint);
        if (route.evicted) route.evicted->close_input();
        if (!route.stream) continue;
        route.stream->send_or_push(frame.payload.data(), frame.payload.size());
        if (!route.destination) continue;

        Handoff flow{state->tag, sess->user_email(), std::move(*route.destination), route.stream};
        struct TargetDropGuard {
            std::shared_ptr<UdpSessionTargets> targets;
            BinaryUdpTargetKey key;
            std::shared_ptr<MieruInboundUdpTargetStream> stream;
            TargetDropGuard(std::shared_ptr<UdpSessionTargets> t,
                            BinaryUdpTargetKey k,
                            std::shared_ptr<MieruInboundUdpTargetStream> s)
                : targets(std::move(t)), key(k), stream(std::move(s)) {}
            TargetDropGuard(const TargetDropGuard&) = delete;
            TargetDropGuard& operator=(const TargetDropGuard&) = delete;
            ~TargetDropGuard() {
                if (stream && !stream->is_adopted()) {
                    stream->close_input();
                    if (targets) targets->remove_if_same(key, stream);
                }
            }
        };
        auto drop_guard = std::make_shared<TargetDropGuard>(
            targets, frame.key, route.stream);
        state->worker_pool.submit([state, flow = std::move(flow),
                                   drop_guard = std::move(drop_guard)]() mutable {
            state->outbound.dispatch_node(std::move(flow), state->stats);
        });
    }

    targets->close_all();
    sess->close_session(true);
}

void handle_server_session(const std::shared_ptr<InboundSharedState>& state,
                           const std::shared_ptr<MieruLink>& link,
                           const std::shared_ptr<MieruSession>& sess) {
    auto req = sess->read_inner_socks_request(kHandshakeTimeout);
    if (!req.has_value() || !sess->is_user_current()) {
        sess->close_session(true);
        return;
    }

    const uint8_t cmd = req->first;
    Destination dest = std::move(req->second);
    if (cmd == 0x01) {
        auto stream = std::make_shared<MieruInboundTcpStream>(state, link, sess);
        Handoff flow{state->tag, sess->user_email(), std::move(dest), stream};
        state->outbound.dispatch_node(std::move(flow), state->stats);
        if (!stream->is_adopted()) {
            sess->close_session(true);
        }
    } else if (cmd == 0x03) {
        const auto reply = make_inner_socks_reply(0x00);
        if (!sess->write_app(reply.data(), reply.size())) {
            sess->close_session(false);
            return;
        }
        run_server_udp_fanout(state, link, sess);
    } else {
        const auto reply = make_inner_socks_reply(0x07);
        (void)sess->write_app(reply.data(), reply.size());
        sess->close_session(true);
    }
}

}  // namespace

#ifdef KERLICO_MIERU_TESTS
static thread_local bool fail_listener_launch = false;
static thread_local bool fail_after_start = false;

void fail_next_mieru_listener_launch_for_test(bool after_start) noexcept {
    fail_listener_launch = true;
    fail_after_start = after_start;
}

static void check_listener_launch_for_test(bool after_start = false) {
    if (fail_listener_launch && after_start == fail_after_start) {
        fail_listener_launch = false;
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
}

void set_mieru_test_clock_offset_sec(int64_t offset_sec) noexcept {
    g_test_clock_offset_sec.store(offset_sec, std::memory_order_relaxed);
}

// Model the reader dropping the last link reference after the pool evicts it.
void test_mieru_reader_release() {
    auto link = std::make_shared<MieruLink>(Role::Client, false, -1, 1400, PeerKey{},
                                            nullptr, nullptr, nullptr, nullptr);
    assert(link->wake_pipe_[0] >= 0 && link->wake_pipe_[1] >= 0);
    std::promise<void> ready, finished;
    auto done = finished.get_future();
    link->reader_thread_ = CompactThread([self = link, start = ready.get_future(),
                                         end = std::move(finished)]() mutable {
        start.wait();
        self.reset();
        end.set_value();
    });
    link.reset();
    ready.set_value();
    done.get();
}
#endif

struct MieruInbound::Impl {
    std::shared_ptr<InboundSharedState> state;
    std::mutex listeners_mutex;
    StopPipe stop_pipe;
    std::vector<int> listen_fds;
    std::vector<CompactThread> accept_threads;
    std::vector<std::shared_ptr<MieruLink>> udp_links;

    bool start_tcp(const sockaddr* address, socklen_t length, uint16_t mtu);
    bool start_udp(const sockaddr* address, socklen_t length, uint16_t port, uint16_t mtu);

    Impl(std::string tag, Outbound& outbound, Stats& stats)
        : state(std::make_shared<InboundSharedState>(std::move(tag), outbound, stats)) {}
};

MieruInbound::MieruInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

MieruInbound::~MieruInbound() {
    impl_->state->stopping.store(true, std::memory_order_release);
    impl_->stop_pipe.signal();
    std::vector<int> fds;
    std::vector<CompactThread> threads;
    std::vector<std::shared_ptr<MieruLink>> ulinks;
    {
        std::lock_guard<std::mutex> lock(impl_->listeners_mutex);
        fds.swap(impl_->listen_fds);
        threads.swap(impl_->accept_threads);
        ulinks.swap(impl_->udp_links);
    }
    for (int lfd : fds) {
        if (lfd >= 0) {
            (void)::shutdown(lfd, SHUT_RDWR);
        }
    }
    // Join accept threads before closing listen_fds or resetting stop_pipe so
    // an in-flight `accept()` can never race a recycled FD or register a new link.
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    for (int lfd : fds) {
        if (lfd >= 0) {
            (void)::close(lfd);
        }
    }
    impl_->stop_pipe.reset();
    for (auto& ulink : ulinks) {
        if (ulink) ulink->shutdown_and_join();
    }
    ulinks.clear();
    impl_->state->close_all_links();
    // Dial workers may still register descriptors on either reactor.
    impl_->state->worker_pool.shutdown();
    impl_->state->relay_reactor.shutdown();
    impl_->state->udp_relay_reactor->shutdown();
}

bool MieruInbound::add_user(const MieruAccount& account) {
    if (account.username.empty() || account.password.empty()) return false;
    std::string key = account.email.empty() ? account.username : account.email;
    auto hashed = m::hash_password(account.password, account.username);
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);

    bool conflict = false;
    impl_->state->users.for_each([&](const std::string& email_k,
                                     const StoredUser& existing) {
        if (existing.username == account.username && email_k != key) {
            conflict = true;
        }
    });
    if (conflict) return false;

    std::shared_ptr<void> gen = std::make_shared<int>(1);
    std::shared_ptr<UserWindowKeyCache> cache;
    if (auto* prev = impl_->state->users.find(key)) {
        if (prev->username == account.username && prev->hashed_password == hashed) {
            gen = prev->generation;
            cache = prev->key_cache;
        }
    }
    if (!cache) {
        cache = std::make_shared<UserWindowKeyCache>(hashed.data());
    }
    m::UserHintHasher hint_hasher(account.username);
    impl_->state->users.upsert(
        key, StoredUser{key, account.username, std::move(hashed), hint_hasher,
                        std::move(cache), std::move(gen)});
    impl_->state->rebuild_users_snapshot_locked();
    return true;
}

bool MieruInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->state->users_mutex);
    const bool removed = impl_->state->users.erase(email);
    if (removed) impl_->state->rebuild_users_snapshot_locked();
    return removed;
}

void MieruInbound::set_idle_timeouts(std::chrono::milliseconds tcp_handshake,
                                     std::chrono::milliseconds tcp_empty_idle,
                                     std::chrono::milliseconds tcp_active_idle,
                                     std::chrono::milliseconds udp_session_idle) {
    std::lock_guard<std::mutex> lock(impl_->state->idle_mutex);
    impl_->state->idle_cfg.tcp_handshake =
        std::max(std::chrono::milliseconds(20), tcp_handshake);
    impl_->state->idle_cfg.tcp_empty_idle =
        std::max(std::chrono::milliseconds(20), tcp_empty_idle);
    impl_->state->idle_cfg.tcp_active_idle =
        std::max(std::chrono::milliseconds(20), tcp_active_idle);
    impl_->state->idle_cfg.udp_session_idle =
        std::max(std::chrono::milliseconds(20), udp_session_idle);
}

void MieruInbound::set_traffic_pattern(const MieruTrafficPattern& pattern) {
    std::lock_guard<std::mutex> lock(impl_->state->idle_mutex);
    impl_->state->traffic_pattern_ = pattern;
}

bool MieruInbound::listen(const std::string& address, uint16_t port) {
    return listen(address, port, Transport::Tcp, 1400);
}

bool MieruInbound::listen_udp(const std::string& address, uint16_t port, uint16_t mtu) {
    return listen(address, port, Transport::Udp, mtu);
}

bool MieruInbound::listen(const std::string& address, uint16_t port,
                          Transport transport, uint16_t mtu) {
    if (mtu < 1280 || mtu > 1400) return false;

    sockaddr_storage bind_ss{};
    socklen_t bind_len = 0;
    int family = 0;
    if (!parse_sockaddr(address, port, bind_ss, bind_len, family)) return false;

    auto* addr = reinterpret_cast<const sockaddr*>(&bind_ss);
    if (transport == Transport::Tcp) return impl_->start_tcp(addr, bind_len, mtu);
    return impl_->start_udp(addr, bind_len, port, mtu);
}

namespace {

std::shared_ptr<MieruLink> make_server_link(
    const std::shared_ptr<InboundSharedState>& state, PendingSocket socket,
    bool tcp, uint16_t mtu, PeerKey peer, MieruIdleConfig idle, MieruTrafficPattern pattern) {
    auto link = std::make_shared<MieruLink>(
        Role::Server, tcp, socket.get(), mtu, peer, state->replay, state.get(),
        &InboundSharedState::get_user_dir_cb,
        [state](std::shared_ptr<MieruLink> owner, std::shared_ptr<MieruSession> session) {
            struct SessionDropGuard {
                std::shared_ptr<MieruSession> sess;
                explicit SessionDropGuard(std::shared_ptr<MieruSession> s)
                    : sess(std::move(s)) {}
                SessionDropGuard(const SessionDropGuard&) = delete;
                SessionDropGuard& operator=(const SessionDropGuard&) = delete;
                ~SessionDropGuard() {
                    if (sess && !sess->is_closed()) sess->close_session(false);
                }
            };
            auto drop_guard = std::make_shared<SessionDropGuard>(session);
            state->worker_pool.submit(
                [state, owner = std::move(owner), session = std::move(session),
                 drop_guard = std::move(drop_guard)] {
                    drop_guard->sess.reset();
                    handle_server_session(state, owner, session);
                });
        },
        idle, pattern);
    socket.release();
    state->register_link(link);
    return link;
}

void accept_tcp_links(const std::shared_ptr<InboundSharedState>& state,
                      const StopPipe& stop, int fd, uint16_t mtu) {
    while (!state->stopping.load(std::memory_order_acquire)) {
        sockaddr_storage address{};
        auto* remote = reinterpret_cast<sockaddr*>(&address);
        socklen_t length = sizeof(address);
        PendingSocket client(accept_client(fd, stop, remote, &length));
        if (client.get() < 0) break;
        if (state->stopping.load(std::memory_order_acquire)) break;
        set_nonblocking(client.get(), false);
        set_socket_common(client.get(), true);
        try {
            auto link = make_server_link(state, std::move(client), true, mtu,
                                         PeerKey::from_sockaddr(remote),
                                         state->snapshot_idle_cfg(),
                                         state->snapshot_traffic_pattern());
            link->start();
        } catch (...) {
            // A failed handoff retires only the accepted socket.
            continue;
        }
    }
}

bool configure_listener(int fd, int family, bool tcp) {
    int yes = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6 &&
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
        return false;
    }
    set_socket_common(fd, tcp);
    return true;
}

}  // namespace

bool MieruInbound::Impl::start_tcp(const sockaddr* address, socklen_t length, uint16_t mtu) {
    const int fd = ::socket(address->sa_family, SOCK_STREAM, 0);
    if (fd < 0) return false;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    PendingSocket listener(fd);
    if (!configure_listener(fd, address->sa_family, true) ||
        ::bind(fd, address, length) < 0 || ::listen(fd, 256) < 0 ||
        !prepare_listener(fd)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(listeners_mutex);
    if (!stop_pipe.open()) return false;
    try {
        // Reserve both slots before launch so publication cannot strand a
        // joinable thread if either vector needs to grow.
        listen_fds.reserve(listen_fds.size() + 1);
        accept_threads.reserve(accept_threads.size() + 1);
#ifdef KERLICO_MIERU_TESTS
        check_listener_launch_for_test();
#endif
        const StopPipe* stop_ptr = &stop_pipe;
        accept_threads.emplace_back(
            [owner = state, stop_ptr, fd, mtu] { accept_tcp_links(owner, *stop_ptr, fd, mtu); });
        listen_fds.push_back(listener.release());
        return true;
    } catch (...) {
        if (accept_threads.empty()) stop_pipe.reset();
        return false;
    }
}

bool MieruInbound::Impl::start_udp(const sockaddr* address, socklen_t length, uint16_t port,
                                  uint16_t mtu) {
    // Only Linux distributes UDP flows by 4-tuple across SO_REUSEPORT
    // listeners. Ephemeral binds must also stay on one socket.
    size_t num_shards = 1;
#if defined(__linux__) && defined(SO_REUSEPORT)
    if (port != 0) num_shards = std::clamp<size_t>(effective_cpu_count() / 2, 1, 8);
#endif

    std::vector<PendingSocket> sockets;
    sockets.reserve(num_shards);
    for (size_t i = 0; i < num_shards; ++i) {
        const int fd = ::socket(address->sa_family, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        sockets.emplace_back(fd);
        if (!configure_listener(fd, address->sa_family, false)) return false;
#if defined(__linux__) && defined(SO_REUSEPORT)
        int yes = 1;
        if (num_shards > 1 &&
            ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes)) < 0) {
            return false;
        }
#endif
        int size = 4 * 1024 * 1024;
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
        (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
#ifdef __linux__
        int gro_on = 1;
        (void)::setsockopt(fd, SOL_UDP, UDP_GRO, &gro_on, sizeof(gro_on));
#endif
        if (::bind(fd, address, length) < 0) return false;
    }

    const auto idle = state->snapshot_idle_cfg();
    const auto pattern = state->snapshot_traffic_pattern();
    std::vector<std::shared_ptr<MieruLink>> pending;
    try {
        pending.reserve(num_shards);
        for (auto& socket : sockets) {
            pending.push_back(make_server_link(state, std::move(socket), false, mtu,
                                               PeerKey{}, idle, pattern));
        }
        for (auto& link : pending) {
#ifdef KERLICO_MIERU_TESTS
            check_listener_launch_for_test();
#endif
            link->start();
#ifdef KERLICO_MIERU_TESTS
            check_listener_launch_for_test(true);
#endif
        }
        std::lock_guard<std::mutex> lock(listeners_mutex);
        udp_links.insert(udp_links.end(), pending.begin(), pending.end());
        return true;
    } catch (...) {
        // Started readers retain their links. Stop them before dropping
        // the pending set so every shard releases its port before retry.
        for (const auto& link : pending) link->shutdown_and_join();
        return false;
    }
}

}  // namespace kerlico
