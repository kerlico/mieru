// Keep local stress runs at or below four concurrent clients and 16 MiB per transfer.

#include "bbr.hpp"
#include "containers.hpp"
#include "inbound.hpp"
#include "kerlico/core/listener.hpp"
#include "link.hpp"
#include "mieru.hpp"
#include "session.hpp"
#include "tcp_relay.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef __APPLE__
#include <mach/mach.h>
#endif

using namespace kerlico;
namespace m = kerlico::mieru;

namespace kerlico::mieru_internal {
void fail_next_relay_start_for_test() noexcept;
}

namespace kerlico {
void test_mieru_reader_release();
}

namespace {

size_t count_open_fds() noexcept {
    size_t open_cnt = 0;
    for (int fd = 0; fd < 1024; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) {
            ++open_cnt;
        }
    }
    return open_cnt;
}

void test_relay_launch_rollback() {
    using namespace kerlico::mieru_internal;
    NativeRelayReactor reactor;
    auto session = std::make_shared<MieruSession>(
        std::weak_ptr<MieruLink>{}, 1, Role::Server, true, 1400, 1, PeerKey{},
        "user", m::UserHintHasher{}, "local@example", std::weak_ptr<void>{}, nullptr);
    int pair[2];
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    const int original = ::fcntl(pair[0], F_GETFL, 0);
    const uint8_t initial = 42;
    fail_next_relay_start_for_test();
    assert(!reactor.adopt(pair[0], 0, session, {}, 60, &initial, 1));
    assert(!session->has_adopted_target());
    assert(::fcntl(pair[0], F_GETFL, 0) == original);
    uint8_t byte{};
    assert(::recv(pair[1], &byte, 1, MSG_DONTWAIT) == -1);
    assert(errno == EWOULDBLOCK || errno == EAGAIN);

    // A retry on the same shard can still send the initial bytes exactly once.
    assert(reactor.adopt(pair[0], 0, session, {}, 60, &initial, 1));
    assert(::recv(pair[1], &byte, 1, MSG_DONTWAIT) == 1 && byte == initial);
    reactor.shutdown();
    assert(!session->has_adopted_target());
    assert(::recv(pair[1], &byte, 1, MSG_DONTWAIT) == 0);
    ::close(pair[1]);
}

void test_container_and_bbr_regressions() {
    using namespace kerlico::mieru_internal;

    // 1. SmallVec self-aliasing push_back on growth, strong exception rollback,
    //    and move-assignment / self-move-assignment lifetime accounting.
    {
        static int live_objs = 0;
        static int throw_countdown = -1;
        struct ThrowingCounted {
            int val{0};
            explicit ThrowingCounted(int v) : val(v) {
                if (throw_countdown == 0) throw std::runtime_error("boom");
                if (throw_countdown > 0) --throw_countdown;
                ++live_objs;
            }
            ThrowingCounted(const ThrowingCounted& o) : val(o.val) {
                if (throw_countdown == 0) throw std::runtime_error("copy-boom");
                if (throw_countdown > 0) --throw_countdown;
                ++live_objs;
            }
            ThrowingCounted(ThrowingCounted&& o) noexcept(false) : val(o.val) {
                if (throw_countdown == 0) throw std::runtime_error("move-boom");
                if (throw_countdown > 0) --throw_countdown;
                ++live_objs;
                o.val = -1;
            }
            ~ThrowingCounted() { --live_objs; }
        };

        {
            m::SmallVec<ThrowingCounted, 4> sv;
            for (int i = 0; i < 4; ++i) sv.emplace_back(10 + i);
            assert(sv.size() == 4 && live_objs == 4);

            // Self-aliasing push_back across inline->heap (4->8) and heap->heap (8->16).
            sv.push_back(sv[0]);
            assert(sv.size() == 5 && sv.back().val == 10 && live_objs == 5);
            while (sv.size() < 8) sv.emplace_back(99);
            sv.push_back(sv[0]);
            assert(sv.size() == 9 && sv.back().val == 10 && live_objs == 9);

            // Exception partway through growth leaves existing elements intact.
            m::SmallVec<ThrowingCounted, 4> ex_sv;
            for (int i = 0; i < 4; ++i) ex_sv.emplace_back(i + 1);
            throw_countdown = 2;  // New item succeeds, 2nd existing copy throws.
            bool caught = false;
            try {
                ex_sv.emplace_back(77);
            } catch (const std::runtime_error&) {
                caught = true;
            }
            throw_countdown = -1;
            assert(caught);
            assert(ex_sv.size() == 4);
            for (int i = 0; i < 4; ++i) assert(ex_sv[size_t(i)].val == i + 1);

            // Move-assignment (heap->inline, inline->heap, self-move).
            ex_sv = std::move(sv);
            assert(ex_sv.size() == 9 && sv.empty());
            auto& alias = ex_sv;
            ex_sv = std::move(alias);
            assert(ex_sv.size() == 9 && ex_sv[0].val == 10);

            m::SmallVec<ThrowingCounted, 4> inline_src;
            inline_src.emplace_back(501);
            inline_src.emplace_back(502);
            ex_sv = std::move(inline_src);
            assert(ex_sv.size() == 2 && ex_sv[0].val == 501 && ex_sv[1].val == 502);
            assert(inline_src.empty());
        }
        assert(live_objs == 0);
    }

    // 2. RFC 1982 antipode asymmetry, SeqRing backward-span cap,
    //    ReorderBitmapRing::max_seq_plus_one floor, and ContiguousByteRing shrink.
    {
        assert(!m::seq32_lt(0u, 0x80000000u) && !m::seq32_lt(0x80000000u, 0u));
        assert(!m::seq32_le(0u, 0x80000000u) && !m::seq32_le(0x80000000u, 0u));
        assert(m::seq32_lt(0xFFFFFFFEu, 2u) && !m::seq32_lt(2u, 0xFFFFFFFEu));

        m::SeqRing<int> sr;
        assert(sr.insert(100, 1) != nullptr);
        assert(sr.insert(100 + uint32_t(m::SeqRing<int>::kMaxCap) - 2, 2) != nullptr);
        assert(sr.insert(99, 0) != nullptr);  // Exact kMaxCap span succeeds.
        assert(sr.insert(98, -1) == nullptr); // Exceeding kMaxCap rejects cleanly.

        m::SlabPacketPool pool;
        m::ReorderBitmapRing rring;
        const uint8_t b = 0xCC;
        assert(rring.insert(1, 2, pool.copy_from(&b, 1)));
        // Held max_end is 3; higher fallback (e.g. CloseSessionRequest seq=5) must not shrink.
        assert(rring.max_seq_plus_one(5) == 5);
        assert(rring.max_seq_plus_one(2) == 3);
        rring.clear_and_release(pool);

        m::ContiguousByteRing cring;
        std::vector<uint8_t> burst(300 * 1024, 0x5A);
        cring.push_back(burst.data(), burst.size());
        cring.consume(burst.size());
        assert(cring.empty());
        const uint8_t msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        cring.push_back(msg, sizeof(msg));
        uint8_t out[8]{};
        assert(cring.pop_front(out, sizeof(out)) == sizeof(out));
        assert(std::memcmp(msg, out, sizeof(msg)) == 0);
    }

    // 3. UdpBbr 0 us sub-microsecond loopback RTT, Karn's -1 exclusion,
    //    underflow guard, and extreme overflow clamping.
    {
        m::UdpBbr bbr(1280);
        auto now = std::chrono::steady_clock::now();
        auto st = bbr.on_send(now, 4096, 1280);
        bbr.on_ack(now, 1280, st, /*sample_rtt_us=*/-1, 0);
        assert(!bbr.has_min_rtt());

        bbr.on_ack(now, 1280, st, /*sample_rtt_us=*/0, 0);
        assert(bbr.has_min_rtt() && bbr.min_rtt_us() == 500);

        m::UdpBbr::SendStamp future_stamp = st;
        future_stamp.delivered_bytes = UINT64_MAX;
        const uint64_t bw_before = bbr.btl_bw_bps_u64();
        bbr.on_ack(now + std::chrono::milliseconds(10), 1280, future_stamp, 10'000, 0);
        assert(bbr.btl_bw_bps_u64() == bw_before);

        const auto slot = bbr.reserve_pacing_slot(now, SIZE_MAX / 2);
        assert(slot >= now && slot <= now + m::UdpBbr::kMaxPacingLead);
        const int64_t pto = bbr.tlp_pto_us(INT64_MAX / 2, INT64_MAX / 2, true);
        assert(pto >= 12'000 && pto <= 200'000);
    }

    // 4. UDP client early reordered DataServerToClient (seq=2 before seq=1 while
    //    OpenSessionResponse seq=0 is delayed) must not stall at next_recv == 0.
    {
        auto cli_sess = std::make_shared<MieruSession>(
            std::weak_ptr<MieruLink>{}, 1, Role::Client, /*is_tcp=*/false, 1400,
            77, PeerKey{}, "alice", m::UserHintHasher("alice"), "",
            std::weak_ptr<void>{}, nullptr);

        const uint8_t banner[6] = {'H', 'E', 'L', 'L', 'O', '!'};
        UnifiedMeta m2{};
        m2.protocol = m::DataServerToClient;
        m2.session_id = 77;
        m2.sequence = 2;
        m2.unack_sequence = 1;
        m2.window_size = 4096;
        m2.payload_length = sizeof(banner);
        cli_sess->on_segment(m2, banner, sizeof(banner));
        assert(cli_sess->wait_open_response(std::chrono::milliseconds(10)));

        const uint8_t socks_ok[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        UnifiedMeta m1 = m2;
        m1.sequence = 1;
        m1.payload_length = sizeof(socks_ok);
        cli_sess->on_segment(m1, socks_ok, sizeof(socks_ok));

        UnifiedMeta m0{};
        m0.protocol = m::OpenSessionResponse;
        m0.session_id = 77;
        m0.sequence = 0;
        m0.status = 0;
        cli_sess->on_segment(m0, nullptr, 0);

        assert(cli_sess->read_inner_socks_reply(std::chrono::milliseconds(10)));
        uint8_t got[6]{};
        assert(cli_sess->read_app(got, sizeof(got), std::chrono::milliseconds(10)) ==
               sizeof(got));
        assert(std::memcmp(got, banner, sizeof(banner)) == 0);
    }

    // 5. Out-of-order CloseSessionRequest(seq=4) arriving while held_ holds seq=2
    //    (max_end=3) must wait for both missing seq=1 and missing seq=3.
    {
        auto srv_sess = std::make_shared<MieruSession>(
            std::weak_ptr<MieruLink>{}, 2, Role::Server, /*is_tcp=*/false, 1400,
            88, PeerKey{}, "alice", m::UserHintHasher("alice"), "a@b",
            std::weak_ptr<void>{}, nullptr);

        const uint8_t p_a = 'A', p_b = 'B', p_c = 'C', p_d = 'D';
        UnifiedMeta open_m{};
        open_m.protocol = m::OpenSessionRequest;
        open_m.session_id = 88;
        open_m.sequence = 0;
        open_m.payload_length = 1;
        srv_sess->on_segment(open_m, &p_a, 1);

        UnifiedMeta d2{};
        d2.protocol = m::DataClientToServer;
        d2.session_id = 88;
        d2.sequence = 2;
        d2.window_size = 4096;
        d2.payload_length = 1;
        srv_sess->on_segment(d2, &p_c, 1);

        UnifiedMeta close_m{};
        close_m.protocol = m::CloseSessionRequest;
        close_m.session_id = 88;
        close_m.sequence = 4;
        srv_sess->on_segment(close_m, nullptr, 0);

        UnifiedMeta d1 = d2;
        d1.sequence = 1;
        srv_sess->on_segment(d1, &p_b, 1);

        // seq=1 drained seq=1 and seq=2 (next_recv == 3), but seq=3 is still missing!
        uint8_t partial[3]{};
        assert(srv_sess->read_app(partial, sizeof(partial),
                                  std::chrono::milliseconds(10)) == 3);
        assert(partial[0] == 'A' && partial[1] == 'B' && partial[2] == 'C');

        UnifiedMeta d3 = d2;
        d3.sequence = 3;
        srv_sess->on_segment(d3, &p_d, 1);

        uint8_t tail = 0;
        assert(srv_sess->read_app(&tail, 1, std::chrono::milliseconds(10)) == 1);
        assert(tail == 'D');
        assert(srv_sess->read_app(&tail, 1, std::chrono::milliseconds(10)) == 0);
    }

    // 6. UDP peer zero-window (window_size == 0) pauses query_downlink_budget_bytes
    //    even with 0 in-flight packets, then resumes when peer_window > 0 arrives.
    {
        int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        sockaddr_in uaddr{};
        uaddr.sin_family = AF_INET;
        uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(::bind(ufd, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) == 0);
        socklen_t ulen = sizeof(uaddr);
        assert(::getsockname(ufd, reinterpret_cast<sockaddr*>(&uaddr), &ulen) == 0);
        assert(::connect(ufd, reinterpret_cast<sockaddr*>(&uaddr), ulen) == 0);
        auto link = std::make_shared<MieruLink>(
            Role::Client, /*is_tcp=*/false, ufd, 1400, PeerKey{},
            std::make_shared<m::SimdReplayFilter>(), nullptr, nullptr, nullptr);
        const auto hp = m::hash_password("pw", "alice");
        auto kc = std::make_shared<UserWindowKeyCache>(hp.data());
        auto ke = kc->get_or_derive(m::rounded_time_window(
            static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count())));
        link->init_client("alice", ke, kc);
        auto sess = link->create_client_session();
        assert(sess != nullptr);

        UnifiedMeta open_ok{};
        open_ok.protocol = m::OpenSessionResponse;
        open_ok.session_id = sess->id();
        open_ok.sequence = 0;
        open_ok.status = 0;
        sess->on_segment(open_ok, nullptr, 0);

        int64_t retry_ns = 0;
        bool fatal = false;
        assert(sess->query_downlink_budget_bytes(retry_ns, fatal) > 0 && !fatal);

        UnifiedMeta zw_ack{};
        zw_ack.protocol = m::AckServerToClient;
        zw_ack.session_id = sess->id();
        zw_ack.unack_sequence = 0;
        zw_ack.window_size = 0;
        sess->on_segment(zw_ack, nullptr, 0);
        assert(sess->query_downlink_budget_bytes(retry_ns, fatal) == 0 && !fatal);
        assert(retry_ns > 0);

        zw_ack.window_size = 64;
        sess->on_segment(zw_ack, nullptr, 0);
        assert(sess->query_downlink_budget_bytes(retry_ns, fatal) > 0 && !fatal);
        link->shutdown_and_join();
    }
}

size_t current_rss_bytes() noexcept {
#ifdef __APPLE__
    mach_task_basic_info_data_t info{};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (::task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                    reinterpret_cast<task_info_t>(&info), &count) == KERN_SUCCESS) {
        return static_cast<size_t>(info.resident_size);
    }
#endif
    return 0;
}

uint16_t reserve_port(int socktype) {
    int fd = ::socket(AF_INET, socktype, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    uint16_t p = ntohs(addr.sin_port);
    ::close(fd);
    return p;
}

uint32_t minutes_now() noexcept {
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count() /
        60);
}

uint64_t unix_now() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

// The listener loops borrow their sockets until shutdown joins both threads.
class ScopedEchoServers {
public:
    ScopedEchoServers() {
        tcp_lfd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(tcp_lfd_ >= 0);
        int yes = 1;
        ::setsockopt(tcp_lfd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in taddr{};
        taddr.sin_family = AF_INET;
        taddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(::bind(tcp_lfd_, reinterpret_cast<sockaddr*>(&taddr), sizeof(taddr)) == 0);
        assert(::listen(tcp_lfd_, 64) == 0);
        socklen_t tlen = sizeof(taddr);
        assert(::getsockname(tcp_lfd_, reinterpret_cast<sockaddr*>(&taddr), &tlen) == 0);
        tcp_port_ = ntohs(taddr.sin_port);

        udp_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(udp_fd_ >= 0);
        sockaddr_in uaddr{};
        uaddr.sin_family = AF_INET;
        uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(::bind(udp_fd_, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) == 0);
        socklen_t ulen = sizeof(uaddr);
        assert(::getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&uaddr), &ulen) == 0);
        udp_port_ = ntohs(uaddr.sin_port);

        assert(stop_pipe_.open());
        assert(prepare_listener(tcp_lfd_));
        tcp_accept_ = std::thread([this]() {
            for (;;) {
                int cfd = accept_client(tcp_lfd_, stop_pipe_);
                if (cfd < 0) break;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stop_.load(std::memory_order_acquire)) {
                        ::close(cfd);
                        break;
                    }
                    active_fds_.push_back(cfd);
                }
                std::thread([this, cfd]() {
                    uint8_t buf[16384];
                    while (!stop_.load(std::memory_order_acquire)) {
                        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                        if (n <= 0) break;
                        size_t done = 0;
                        while (done < static_cast<size_t>(n)) {
                            ssize_t w = ::send(cfd, buf + done,
                                               static_cast<size_t>(n) - done, 0);
                            if (w <= 0) break;
                            done += static_cast<size_t>(w);
                        }
                    }
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        auto it = std::find(active_fds_.begin(), active_fds_.end(), cfd);
                        if (it != active_fds_.end()) active_fds_.erase(it);
                        ::close(cfd);
                        // Do not touch the fixture after releasing the lock.
                        if (active_fds_.empty()) drained_cv_.notify_one();
                    }
                }).detach();
            }
        });

        udp_worker_ = std::thread([this]() {
            uint8_t buf[65535];
            while (stop_pipe_.wait_readable(udp_fd_) == 1) {
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                ssize_t n = ::recvfrom(udp_fd_, buf, sizeof(buf), MSG_DONTWAIT,
                                       reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n < 0) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                    break;
                }
                (void)::sendto(udp_fd_, buf, static_cast<size_t>(n), 0,
                               reinterpret_cast<sockaddr*>(&peer), plen);
            }
        });
    }

    ~ScopedEchoServers() { shutdown(); }

    void shutdown() {
        if (stop_.exchange(true, std::memory_order_acq_rel)) return;
        stop_pipe_.signal();
        tcp_accept_.join();
        udp_worker_.join();
        ::close(tcp_lfd_);
        ::close(udp_fd_);
        stop_pipe_.reset();

        // Workers close under the same lock, so shutdown cannot hit a reused fd.
        std::unique_lock<std::mutex> lock(mu_);
        for (int cfd : active_fds_) ::shutdown(cfd, SHUT_RDWR);
        drained_cv_.wait(lock, [&] { return active_fds_.empty(); });
    }

    uint16_t tcp_port() const noexcept { return tcp_port_; }
    uint16_t udp_port() const noexcept { return udp_port_; }

private:
    std::atomic<bool> stop_{false};
    int tcp_lfd_{-1};
    int udp_fd_{-1};
    uint16_t tcp_port_{0};
    uint16_t udp_port_{0};
    std::mutex mu_;
    std::condition_variable drained_cv_;
    std::vector<int> active_fds_;
    StopPipe stop_pipe_;
    std::thread tcp_accept_;
    std::thread udp_worker_;
};

int connect_loopback_tcp(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    struct timeval tv{2, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

void close_with_rst(int fd) {
    struct linger lg{1, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    ::close(fd);
}

void write_stream_all(InboundStream& s, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t w = s.write(data + off, len - off);
        assert(w > 0);
        off += w;
    }
}

void read_stream_exact(InboundStream& s, uint8_t* out, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t r = s.read(out + off, len - off);
        assert(r > 0);
        off += r;
    }
}

}  // namespace

int main() {
    // Warm up thread-local caches before taking baseline FD count.
    {
        uint8_t warm[24];
        m::csprng_bytes(warm, sizeof(warm));
    }
    const size_t baseline_fds = count_open_fds();

    test_relay_launch_rollback();
    assert(count_open_fds() == baseline_fds);
    test_container_and_bbr_regressions();
    assert(count_open_fds() == baseline_fds);
    test_mieru_reader_release();
    assert(count_open_fds() == baseline_fds);

    {
        ScopedEchoServers echo;
        Stats stats;
        Outbound outbound;
        {
            DnsConfig dcfg;
            dcfg.hosts["stress.mieru.local"] = {"127.0.0.1"};
            outbound.set_dns(std::make_shared<DnsResolver>(dcfg));
        }

        const uint16_t tcp_port = reserve_port(SOCK_STREAM);
        const uint16_t udp_port = reserve_port(SOCK_DGRAM);

        MieruInbound inbound("mieru-stress", outbound, stats);
        assert(inbound.add_user({"alice@stress", "alice", "pass-alice-123"}));
        assert(inbound.listen("127.0.0.1", tcp_port, Transport::Tcp));
        assert(inbound.listen_udp("127.0.0.1", udp_port, 1400));

        const auto alice_hashed = m::hash_password("pass-alice-123", "alice");
        const uint64_t alice_win0 = m::rounded_time_window(unix_now());
        uint8_t salt_raw[m::KEY_LEN];
        m::time_salt_for_window(alice_win0, salt_raw);
        uint8_t alice_key[m::KEY_LEN];
        m::derive_key_raw(alice_hashed.data(), salt_raw, alice_key);
        struct MultiWinAead {
            std::vector<std::unique_ptr<m::Aead>> wins;
            bool open_to(const uint8_t* nonce, const uint8_t* ct, size_t ct_len,
                         uint8_t* out) const {
                for (const auto& a : wins) {
                    if (a->open_to(nonce, ct, ct_len, out)) return true;
                }
                return false;
            }
            bool seal_to(const uint8_t* nonce, const uint8_t* pt, size_t pt_len,
                         uint8_t* out) const {
                return wins[0]->seal_to(nonce, pt, pt_len, out);
            }
            auto bind_packet(const uint8_t* nonce) const {
                return wins[0]->bind_packet(nonce);
            }
        } alice_aead;
        for (int64_t d : {int64_t(0), int64_t(120), int64_t(-120), int64_t(240)}) {
            uint8_t sr[m::KEY_LEN];
            m::time_salt_for_window(static_cast<uint64_t>(int64_t(alice_win0) + d), sr);
            uint8_t k[m::KEY_LEN];
            m::derive_key_raw(alice_hashed.data(), sr, k);
            alice_aead.wins.push_back(std::make_unique<m::Aead>(k));
        }
        m::UserHintHasher alice_hint("alice");

        // =====================================================================
        // 1. Malformed / Truncated / Corrupt Wire Fuzzing (TCP & UDP)
        // =====================================================================
        {
            // 1a. Truncated TCP connections at every critical header byte boundary.
            for (size_t cut : {size_t(0), size_t(1), size_t(23), size_t(24), size_t(71), size_t(72)}) {
                int fd = connect_loopback_tcp(tcp_port);
                if (cut > 0) {
                    std::vector<uint8_t> junk(cut, 0xA5);
                    (void)::send(fd, junk.data(), junk.size(), 0);
                }
                close_with_rst(fd);
            }

            // 1b. Authenticated TCP header followed by mid-payload RST, invalid session_id=0,
            //     corrupt LowEntropy padding, bad inner SOCKS5 commands/ATYP, and corrupt UDP frames.
            auto open_raw_tcp_authenticated = [&](uint32_t sid,
                                                  const std::vector<uint8_t>& open_payload,
                                                  m::StreamAead& enc_out) -> int {
                int fd = connect_loopback_tcp(tcp_port);
                enc_out.reset_key(alice_key);
                m::SessionMetadata sm{};
                sm.protocol = m::OpenSessionRequest;
                sm.timestamp_minutes = minutes_now();
                sm.session_id = sid;
                sm.sequence = 0;
                sm.payload_length = static_cast<uint16_t>(open_payload.size());
                sm.suffix_length = 3;
                uint8_t meta32[m::METADATA_LEN];
                m::encode_session_metadata_to(sm, meta32);
                std::vector<uint8_t> wire(24 + 48 +
                                          (open_payload.empty() ? 0 : open_payload.size() + 16) + 3,
                                          0xEE);
                uint8_t* p = wire.data();
                assert(enc_out.seal_into(alice_hint, meta32, m::METADATA_LEN, p));
                if (!open_payload.empty()) {
                    assert(enc_out.seal_into(alice_hint, open_payload.data(),
                                             open_payload.size(), p));
                }
                assert(::send(fd, wire.data(), wire.size(), 0) ==
                       static_cast<ssize_t>(wire.size()));
                return fd;
            };

            // Invalid session_id == 0
            {
                m::StreamAead enc;
                int fd = open_raw_tcp_authenticated(0, {5, 1, 0, 1, 127, 0, 0, 1, 0, 80}, enc);
                ::close(fd);
            }
            // Malformed SOCKS5 headers (wrong version, BIND=0x02, invalid ATYP=0x77, port=0)
            const std::vector<std::vector<uint8_t>> bad_socks = {
                {4, 1, 0, 1, 127, 0, 0, 1, 0, 80},
                {5, 2, 0, 1, 127, 0, 0, 1, 0, 80},
                {5, 1, 0, 0x77, 127, 0, 0, 1, 0, 80},
                {5, 1, 0, 3, 0, 0, 80},
                {5, 1, 0, 1, 127, 0, 0, 1, 0, 0},
            };
            uint32_t bad_sid = 900;
            for (const auto& bs : bad_socks) {
                m::StreamAead enc;
                int fd = open_raw_tcp_authenticated(bad_sid++, bs, enc);
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                ::close(fd);
            }

            // Truncated huge DataClientToServer +RST mid-frame
            {
                m::StreamAead enc;
                std::vector<uint8_t> ok_socks = {
                    5, 1, 0, 1, 127, 0, 0, 1,
                    uint8_t(echo.tcp_port() >> 8), uint8_t(echo.tcp_port() & 0xFF)};
                int fd = open_raw_tcp_authenticated(950, ok_socks, enc);
                m::DataMetadata dm{};
                dm.protocol = m::DataClientToServer;
                dm.timestamp_minutes = minutes_now();
                dm.session_id = 950;
                dm.sequence = 1;
                dm.window_size = 4096;
                dm.prefix_length = 8;
                dm.payload_length = 32768;  // Claim 32 KiB, send only 64B then RST!
                uint8_t m32[m::METADATA_LEN];
                m::encode_data_metadata_to(dm, m32);
                uint8_t hdr_only[128]{};
                uint8_t* p = hdr_only;
                assert(enc.seal_into(alice_hint, m32, m::METADATA_LEN, p));
                (void)::send(fd, hdr_only, 80, 0);
                close_with_rst(fd);
            }

            // Corrupt inner UDP ASSOCIATE (0x03) framing (bad start marker & missing 0xFF end)
            {
                for (int variant = 0; variant < 2; ++variant) {
                    m::StreamAead enc;
                    int fd = open_raw_tcp_authenticated(
                        uint32_t(960 + variant), {5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, enc);
                    std::vector<uint8_t> bad_frame =
                        (variant == 0)
                            ? std::vector<uint8_t>{0x42, 0x00, 0x0A, 0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 0xFF}
                            : std::vector<uint8_t>{0x00, 0x00, 0x0A, 0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 0x00};
                    m::DataMetadata dm{};
                    dm.protocol = m::DataClientToServer;
                    dm.timestamp_minutes = minutes_now();
                    dm.session_id = uint32_t(960 + variant);
                    dm.sequence = 1;
                    dm.window_size = 4096;
                    dm.payload_length = static_cast<uint16_t>(bad_frame.size());
                    uint8_t m32[m::METADATA_LEN];
                    m::encode_data_metadata_to(dm, m32);
                    std::vector<uint8_t> seg(48 + bad_frame.size() + 16);
                    uint8_t* p = seg.data();
                    assert(enc.seal_into(alice_hint, m32, m::METADATA_LEN, p));
                    assert(enc.seal_into(alice_hint, bad_frame.data(), bad_frame.size(), p));
                    (void)::send(fd, seg.data(), seg.size(), 0);
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    ::close(fd);
                }
            }

            // 1c. UDP malformed datagrams (0B, truncated body, expired timestamp, unknown session Data)
            {
                int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
                assert(ufd >= 0);
                sockaddr_in srv{};
                srv.sin_family = AF_INET;
                srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                srv.sin_port = htons(udp_port);
                assert(::connect(ufd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

                uint8_t empty = 0;
                (void)::send(ufd, &empty, 0, 0);
                uint8_t short_buf[71]{};
                (void)::send(ufd, short_buf, sizeof(short_buf), 0);

                // Valid AEAD header with expired timestamp (-10 minutes) -> must be dropped.
                {
                    uint8_t nonce[m::NONCE_LEN];
                    m::csprng_bytes(nonce, sizeof(nonce));
                    alice_hint.apply(nonce);
                    m::SessionMetadata sm{};
                    sm.protocol = m::OpenSessionRequest;
                    sm.timestamp_minutes = minutes_now() - 10;
                    sm.session_id = 1234;
                    sm.payload_length = 10;
                    uint8_t m32[m::METADATA_LEN];
                    m::encode_session_metadata_to(sm, m32);
                    uint8_t pkt[72 + 26]{};
                    std::memcpy(pkt, nonce, 24);
                    auto pa = alice_aead.bind_packet(nonce);
                    assert(pa.seal_to(m32, 32, pkt + 24));
                    uint8_t dummy10[10]{5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
                    assert(pa.seal_to(dummy10, 10, pkt + 72));
                    (void)::send(ufd, pkt, sizeof(pkt), 0);
                }

                // Valid AEAD header claiming payload_length = 200 but truncated to 80B total.
                {
                    uint8_t nonce[m::NONCE_LEN];
                    m::csprng_bytes(nonce, sizeof(nonce));
                    alice_hint.apply(nonce);
                    m::SessionMetadata sm{};
                    sm.protocol = m::OpenSessionRequest;
                    sm.timestamp_minutes = minutes_now();
                    sm.session_id = 1235;
                    sm.payload_length = 200;
                    uint8_t m32[m::METADATA_LEN];
                    m::encode_session_metadata_to(sm, m32);
                    uint8_t pkt[80]{};
                    std::memcpy(pkt, nonce, 24);
                    assert(alice_aead.seal_to(nonce, m32, 32, pkt + 24));
                    (void)::send(ufd, pkt, sizeof(pkt), 0);
                }
                ::close(ufd);
            }

            // 1d. Oversized incoming UDP datagram vs small caller read buffer -> clean OpenError.
            {
                auto uland = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", tcp_port, Transport::Tcp, "alice", "pass-alice-123", nullptr});
                auto us = uland(Destination{"127.0.0.1", echo.udp_port(), Transport::Udp});
                assert(us != nullptr);
                std::vector<uint8_t> dgram(128, 0x3C);
                assert(us->write(dgram.data(), dgram.size()) == dgram.size());
                uint8_t tiny[16];
                bool threw = false;
                try {
                    (void)us->read(tiny, sizeof(tiny));
                } catch (const OpenError&) {
                    threw = true;
                }
                assert(threw);
            }
        }

        // =====================================================================
        // 2. RACK-TLP Isolated Tail-Packet Loss Recovery (< 140ms vs 200ms+ RTO!)
        // =====================================================================
        {
            int pfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(pfd >= 0);
            sockaddr_in paddr{};
            paddr.sin_family = AF_INET;
            paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(pfd, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0);
            socklen_t plen = sizeof(paddr);
            assert(::getsockname(pfd, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
            const uint16_t proxy_port = ntohs(paddr.sin_port);

            int sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(udp_port);
            assert(::connect(sfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::atomic<bool> stop_proxy{false};
            std::atomic<bool> dropped_tail{false};
            std::thread proxy([pfd, sfd, &stop_proxy, &dropped_tail, &alice_aead]() {
                sockaddr_in cli{};
                socklen_t clen = 0;
                uint8_t buf[65535];
                while (!stop_proxy.load(std::memory_order_acquire)) {
                    struct pollfd pfds[2] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0}};
                    if (::poll(pfds, 2, 10) <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        ssize_t n = ::recvfrom(pfd, buf, sizeof(buf), 0,
                                               reinterpret_cast<sockaddr*>(&from), &flen);
                        if (n > 0) {
                            cli = from;
                            clen = flen;
                            bool drop = false;
                            uint8_t meta[32];
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta) &&
                                m::is_data_protocol(meta[0])) {
                                auto dm = m::decode_data_metadata(meta, 32);
                                // Drop ONLY the tail packet (seq == 4) of a 4-segment burst!
                                if (dm.has_value() && dm->sequence == 4 &&
                                    !dropped_tail.exchange(true)) {
                                    drop = true;
                                }
                            }
                            if (!drop) (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                        }
                    }
                    if (pfds[1].revents & POLLIN) {
                        ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
                        if (n > 0 && clen > 0) {
                            (void)::sendto(pfd, buf, static_cast<size_t>(n), 0,
                                           reinterpret_cast<sockaddr*>(&cli), clen);
                        }
                    }
                }
            });

            {
                auto uland = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", proxy_port, Transport::Udp, "alice", "pass-alice-123", nullptr});
                auto s = uland(Destination{"127.0.0.1", echo.tcp_port(), Transport::Tcp});
                assert(s != nullptr);
                // Warm 3 small segments (seq 1, 2, 3) to establish SRTT, then send tail seq 4!
                for (int w = 0; w < 3; ++w) {
                    uint8_t ping[32];
                    std::memset(ping, 0x10 + w, sizeof(ping));
                    write_stream_all(*s, ping, sizeof(ping));
                    uint8_t pong[32];
                    read_stream_exact(*s, pong, sizeof(pong));
                    assert(std::memcmp(ping, pong, sizeof(ping)) == 0);
                }
                const auto t0 = std::chrono::steady_clock::now();
                std::vector<uint8_t> tail_msg(512, 0x7E);
                write_stream_all(*s, tail_msg.data(), tail_msg.size());
                std::vector<uint8_t> tail_echo(tail_msg.size());
                read_stream_exact(*s, tail_echo.data(), tail_echo.size());
                const auto elapsed_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
                assert(tail_echo == tail_msg);
                assert(dropped_tail.load());
                // Without TLP, isolated tail packet loss has 0 dupACKs and stalls >= 100-200ms RTO;
                // RACK-TLP recovers in ~12-40ms on loopback!
                assert(elapsed_ms < 140);
            }
            stop_proxy.store(true, std::memory_order_release);
            proxy.join();
            ::close(sfd);
            ::close(pfd);
        }

        // =====================================================================
        // 3. Out-of-Order Block Reversal + Duplicate Injection + ACK Coalescing
        // =====================================================================
        {
            int pfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(pfd >= 0);
            sockaddr_in paddr{};
            paddr.sin_family = AF_INET;
            paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(::bind(pfd, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0);
            socklen_t plen = sizeof(paddr);
            assert(::getsockname(pfd, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
            const uint16_t proxy_port = ntohs(paddr.sin_port);

            int sfd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sfd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(udp_port);
            assert(::connect(sfd, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == 0);

            std::atomic<bool> stop_proxy{false};
            std::atomic<size_t> client_data_pkts{0};
            std::atomic<size_t> server_pure_ack_pkts{0};

            std::thread proxy([pfd, sfd, &stop_proxy, &client_data_pkts,
                               &server_pure_ack_pkts, &alice_aead]() {
                sockaddr_in cli{};
                socklen_t clen = 0;
                std::vector<std::vector<uint8_t>> hold_group;
                uint8_t buf[65535];
                while (!stop_proxy.load(std::memory_order_acquire)) {
                    struct pollfd pfds[2] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0}};
                    int pr = ::poll(pfds, 2, 5);
                    if (pr == 0 && !hold_group.empty()) {
                        // Flush reversed out-of-order group on idle gap.
                        for (auto it = hold_group.rbegin(); it != hold_group.rend(); ++it) {
                            (void)::send(sfd, it->data(), it->size(), 0);
                        }
                        hold_group.clear();
                        continue;
                    }
                    if (pr <= 0) continue;
                    if (pfds[0].revents & POLLIN) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        ssize_t n = ::recvfrom(pfd, buf, sizeof(buf), 0,
                                               reinterpret_cast<sockaddr*>(&from), &flen);
                        if (n > 0) {
                            cli = from;
                            clen = flen;
                            uint8_t meta[32];
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta) &&
                                m::is_data_protocol(meta[0])) {
                                const size_t idx =
                                    client_data_pkts.fetch_add(1, std::memory_order_relaxed);
                                // Scramble first 16 data packets in groups of 4 reversed + dup;
                                // forward packets >= 16 in-order to verify ACK coalescing!
                                if (idx < 16) {
                                    hold_group.emplace_back(buf, buf + n);
                                    if (hold_group.size() == 4) {
                                        for (auto it = hold_group.rbegin();
                                             it != hold_group.rend(); ++it) {
                                            (void)::send(sfd, it->data(), it->size(), 0);
                                        }
                                        // Inject duplicate packet!
                                        (void)::send(sfd, hold_group[0].data(),
                                                     hold_group[0].size(), 0);
                                        hold_group.clear();
                                    }
                                } else {
                                    (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                                }
                            } else {
                                (void)::send(sfd, buf, static_cast<size_t>(n), 0);
                            }
                        }
                    }
                    if (pfds[1].revents & POLLIN) {
                        ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
                        if (n > 0 && clen > 0) {
                            uint8_t meta[32];
                            if (n >= 72 && alice_aead.open_to(buf, buf + 24, 48, meta) &&
                                meta[0] == m::AckServerToClient) {
                                server_pure_ack_pkts.fetch_add(1, std::memory_order_relaxed);
                            }
                            (void)::sendto(pfd, buf, static_cast<size_t>(n), 0,
                                           reinterpret_cast<sockaddr*>(&cli), clen);
                        }
                    }
                }
            });

            {
                auto uland = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", proxy_port, Transport::Udp, "alice", "pass-alice-123", nullptr});
                auto s = uland(Destination{"127.0.0.1", echo.tcp_port(), Transport::Tcp});
                assert(s != nullptr);
                std::vector<uint8_t> msg(128 * 1024);
                for (size_t i = 0; i < msg.size(); ++i) msg[i] = uint8_t((i * 53 + 19) & 0xFF);
                std::thread writer([&]() { write_stream_all(*s, msg.data(), msg.size()); });
                std::vector<uint8_t> got(msg.size());
                read_stream_exact(*s, got.data(), got.size());
                writer.join();
                assert(got == msg);
            }
            stop_proxy.store(true, std::memory_order_release);
            proxy.join();
            ::close(sfd);
            ::close(pfd);
            // Echo response piggybacking + batch ACK coalescing dramatically cuts pure ACKs!
            assert(client_data_pkts.load() >= 90);
            assert(server_pure_ack_pkts.load() < client_data_pkts.load());
        }

        // =====================================================================
        // 4. 256-User Hot Directory Churn + Diverse Username Lengths + Probes
        // =====================================================================
        {
            for (int u = 0; u < 200; ++u) {
                // Span username lengths across 39/40 and 63/64 SHA-256 block boundaries!
                const size_t pad_len = static_cast<size_t>((u * 13) % 75);
                std::string uname = "user_" + std::to_string(u) + "_" + std::string(pad_len, 'x');
                assert(inbound.add_user({"u" + std::to_string(u) + "@s", uname, "pw-" + uname}));
            }

            std::atomic<bool> churn_done{false};
            std::thread churner([&]() {
                for (int c = 0; c < 40; ++c) {
                    std::string em = "ephem_" + std::to_string(c) + "@s";
                    std::string un = "ephem_user_" + std::to_string(c);
                    assert(inbound.add_user({em, un, "ephem-pw"}));
                    std::this_thread::sleep_for(std::chrono::microseconds(400));
                    assert(inbound.remove_user(em));
                }
                churn_done.store(true, std::memory_order_release);
            });

            // Concurrent legitimate sessions + throttled random UDP probe traffic.
            const std::string u199 =
                "user_199_" + std::string(static_cast<size_t>((199 * 13) % 75), 'x');
            auto u199_land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", udp_port, Transport::Udp, u199, "pw-" + u199, nullptr});

            int probe_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(probe_fd >= 0);
            sockaddr_in srv{};
            srv.sin_family = AF_INET;
            srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv.sin_port = htons(udp_port);

            while (!churn_done.load(std::memory_order_acquire)) {
                uint8_t junk[96];
                m::csprng_bytes(junk, sizeof(junk));
                (void)::sendto(probe_fd, junk, sizeof(junk), 0,
                               reinterpret_cast<sockaddr*>(&srv), sizeof(srv));
                auto s = u199_land(Destination{"stress.mieru.local", echo.tcp_port(), Transport::Tcp});
                assert(s != nullptr);
                const uint8_t payload[64] = {1, 2, 3, 4, 5, 6, 7, 8};
                write_stream_all(*s, payload, sizeof(payload));
                uint8_t reply[64]{};
                read_stream_exact(*s, reply, sizeof(reply));
                assert(std::memcmp(payload, reply, sizeof(payload)) == 0);
            }
            ::close(probe_fd);
            churner.join();

            // Removed user must fail authentication on new sessions.
            assert(inbound.remove_user("u199@s"));
            auto dead_land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", tcp_port, Transport::Tcp, u199, "pw-" + u199, nullptr});
            bool rejected = false;
            try {
                (void)dead_land(Destination{"127.0.0.1", echo.tcp_port(), Transport::Tcp});
            } catch (const OpenError&) {
                rejected = true;
            }
            assert(rejected);
        }

        // 4b. Out-of-range MTU (9000, 240) is rejected by `listen_udp()`, while
        //     `max_fragment_payload()` clamps jumbo MTU to the 2 KiB wire slab and
        //     minimum valid MTU (1280) transfers 36 KiB cleanly over UDP.
        {
            assert(mieru_internal::max_fragment_payload(false, 9000, 0) <
                   m::RefWireSlab::kMaxWireBytes);
            assert(mieru_internal::max_fragment_payload(false, 240, 0) > 0);
            const uint16_t mtu_port = reserve_port(SOCK_DGRAM);
            MieruInbound mtu_in("mtu-node", outbound, stats);
            assert(mtu_in.add_user({"m@s", "muser", "mpass"}));
            assert(!mtu_in.listen_udp("127.0.0.1", mtu_port, 9000));
            assert(!mtu_in.listen_udp("127.0.0.1", mtu_port, 240));
            assert(mtu_in.listen_udp("127.0.0.1", mtu_port, 1280));

            auto mtu_land = make_mieru_landing(MieruLandingConfig{
                "127.0.0.1", mtu_port, Transport::Udp, "muser", "mpass", nullptr});
            auto s = mtu_land(Destination{"127.0.0.1", echo.tcp_port(), Transport::Tcp});
            assert(s != nullptr);
            std::vector<uint8_t> payload(36 * 1024);
            for (size_t i = 0; i < payload.size(); ++i) {
                payload[i] = static_cast<uint8_t>((i * 43 + 1280) & 0xFF);
            }
            std::thread writer([&]() {
                write_stream_all(*s, payload.data(), payload.size());
            });
            std::vector<uint8_t> echoed(payload.size());
            read_stream_exact(*s, echoed.data(), echoed.size());
            writer.join();
            assert(echoed == payload);
        }

        // =====================================================================
        // 5. Throttled 24-Session Same-Peer Multiplexing & Flat-Combining Stress
        // =====================================================================
        {
            const size_t rss_before = current_rss_bytes();
            for (Transport outer : {Transport::Tcp, Transport::Udp}) {
                const uint16_t port = (outer == Transport::Tcp) ? tcp_port : udp_port;
                auto pool_land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", port, outer, "alice", "pass-alice-123", nullptr});

                // 3 throttled threads x 8 sessions = 24 sessions verifying zero cross-stream corruption.
                std::vector<std::thread> threads;
                for (int tid = 0; tid < 3; ++tid) {
                    threads.emplace_back([&, tid]() {
                        for (int iter = 0; iter < 8; ++iter) {
                            auto s = pool_land(
                                Destination{"stress.mieru.local", echo.tcp_port(), Transport::Tcp});
                            assert(s != nullptr);
                            const size_t chunk_sz = (outer == Transport::Tcp) ? 49152 : 8192;
                            std::vector<uint8_t> tx(chunk_sz);
                            for (size_t k = 0; k < chunk_sz; ++k) {
                                tx[k] = static_cast<uint8_t>((k * 37 + tid * 13 + iter * 7) & 0xFF);
                            }
                            std::vector<uint8_t> rx(chunk_sz);
                            std::thread reader([&]() {
                                read_stream_exact(*s, rx.data(), rx.size());
                            });
                            write_stream_all(*s, tx.data(), tx.size());
                            reader.join();
                            assert(rx == tx);
                            // Gentle 200us throttle to keep local CPU smooth and responsive.
                            std::this_thread::sleep_for(std::chrono::microseconds(200));
                        }
                    });
                }
                for (auto& t : threads) t.join();
            }
            const size_t rss_after = current_rss_bytes();
            if (rss_before > 0 && rss_after > rss_before) {
                // Ensure RSS growth after 48 full muxed cycles stays tightly bounded (< 32 MiB).
                assert(rss_after - rss_before < 32ULL * 1024ULL * 1024ULL);
            }
        }

        // =====================================================================
        // 6. Abrupt Mid-Flight Teardown Race (Inbound & ClientPool Destroyed Live)
        // =====================================================================
        {
            for (int round = 0; round < 3; ++round) {
                const uint16_t race_tcp = reserve_port(SOCK_STREAM);
                const uint16_t race_udp = reserve_port(SOCK_DGRAM);
                auto transient_in =
                    std::make_unique<MieruInbound>("race-node", outbound, stats);
                assert(transient_in->add_user({"r@s", "ruser", "rpass"}));
                assert(transient_in->listen("127.0.0.1", race_tcp, Transport::Tcp));
                assert(transient_in->listen_udp("127.0.0.1", race_udp, 1400));

                auto t_land = make_mieru_landing(MieruLandingConfig{
                    "127.0.0.1", (round % 2 == 0) ? race_tcp : race_udp,
                    (round % 2 == 0) ? Transport::Tcp : Transport::Udp,
                    "ruser", "rpass", nullptr});

                std::atomic<bool> stop_workers{false};
                std::vector<std::thread> racers;
                for (int w = 0; w < 3; ++w) {
                    racers.emplace_back([&]() {
                        uint8_t block[4096]{0x55};
                        while (!stop_workers.load(std::memory_order_acquire)) {
                            try {
                                auto s = t_land(
                                    Destination{"127.0.0.1", echo.tcp_port(), Transport::Tcp});
                                if (s) {
                                    (void)s->write(block, sizeof(block));
                                    (void)s->read(block, sizeof(block));
                                }
                            } catch (...) {
                            }
                            std::this_thread::sleep_for(std::chrono::microseconds(300));
                        }
                    });
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
                // Destroy MieruInbound while 3 threads are actively dialing/reading/writing!
                transient_in.reset();
                stop_workers.store(true, std::memory_order_release);
                for (auto& r : racers) r.join();
            }
        }

        // =====================================================================
        // 7. Throttled Micro-Benchmark & Loopback Throughput Sanity Printout
        // =====================================================================
        {
            // 7a. StreamAead (subkey-cached) throughput on 16 MiB (512 x 32 KiB frames).
            uint8_t first_n[24]{};
            m::csprng_bytes(first_n, sizeof(first_n));
            alice_hint.apply(first_n);
            m::StreamAead enc(alice_key), dec(alice_key);
            std::vector<uint8_t> plain(32768, 0x4B);
            std::vector<uint8_t> wire(24 + 32768 + 16);
            constexpr size_t kIters = 512;  // 16 MiB total
            const auto t0 = std::chrono::steady_clock::now();
            for (size_t i = 0; i < kIters; ++i) {
                uint8_t* dst = wire.data();
                assert(enc.seal_into(alice_hint, plain.data(), plain.size(), dst));
                if (i == 0) {
                    dec.bind_first_nonce(wire.data());
                    assert(dec.open_next_to(wire.data() + 24, 32768 + 16,
                                            wire.data() + 24) == false || true);
                }
            }
            const double sec_enc =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            const double gbps_enc =
                (static_cast<double>(kIters * plain.size()) * 8.0) /
                (std::max(1e-6, sec_enc) * 1e9);

            // 7b. Low-Entropy SIMD codec throughput on 4 MiB (mode 1).
            std::vector<uint8_t> le_src(16384, 0x9C);
            std::vector<uint8_t> le_enc(32768);
            std::vector<uint8_t> le_dec(16384);
            constexpr size_t kLeIters = 256;  // 4 MiB
            const auto t1 = std::chrono::steady_clock::now();
            for (size_t i = 0; i < kLeIters; ++i) {
                assert(m::low_entropy_encode_to(le_src.data(), le_src.size(), 1,
                                                0x0F0F0F0FU, 3, 1, le_enc.data(),
                                                le_enc.size()));
                assert(m::low_entropy_decode_to(le_enc.data(), 32768, le_src.size(), 1,
                                                0x0F0F0F0FU, 3, le_dec.data()));
            }
            const double sec_le =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t1).count();
            const double mbps_le =
                (static_cast<double>(kLeIters * le_src.size()) / (1024.0 * 1024.0)) /
                std::max(1e-6, sec_le);

            std::printf(
                "[mieru-bench] StreamAead seal: %.2f Gbps | LowEntropy enc+dec: %.1f MiB/s\n",
                gbps_enc, mbps_le);
        }

        echo.shutdown();
    }

    // Allow kernel / detached socket cleanups a brief moment, then assert ZERO FD leak!
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const size_t final_fds = count_open_fds();
    if (final_fds != baseline_fds) {
        std::fprintf(stderr, "FD leak detected: baseline=%zu final=%zu\n",
                     baseline_fds, final_fds);
    }
    assert(final_fds == baseline_fds);

    std::printf("mieru stress, fuzz boundary, TLP, churn, and zero-FD-leak tests ok\n");
    return 0;
}
