#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>

namespace kerlico::mieru_internal {

struct UdpRelayTarget {
    virtual ~UdpRelayTarget() = default;
    virtual bool receive_udp(int fd, uint8_t* buf, size_t cap) noexcept = 0;
    virtual int64_t last_active_ns() const noexcept = 0;
    virtual bool is_closed_or_dead() const noexcept = 0;
    virtual void detach_and_close_fd(int fd) noexcept = 0;
};

class MieruUdpRelayReactor {
public:
    static constexpr size_t kNumShards = 4;
    static constexpr size_t kNoShard = SIZE_MAX;

    MieruUdpRelayReactor();
    ~MieruUdpRelayReactor();

    MieruUdpRelayReactor(const MieruUdpRelayReactor&) = delete;
    MieruUdpRelayReactor& operator=(const MieruUdpRelayReactor&) = delete;

    // Success transfers fd to the shard. It retains the target and calls
    // detach_and_close_fd on removal. Failure leaves fd with the caller.
    bool register_udp(uint32_t shard_hint, int fd, int idle_timeout_sec,
                      std::shared_ptr<UdpRelayTarget> target,
                      size_t& out_shard_idx, uint64_t& out_entry_id);
    void request_close(size_t shard_idx, uint64_t entry_id) noexcept;

    // Stop submitting registrations and close requests before shutdown.
    void shutdown();

private:
    class Shard;

    std::atomic<bool> stopping_{false};
    std::mutex init_mu_;
    std::array<std::unique_ptr<Shard>, kNumShards> shards_;
};

}  // namespace kerlico::mieru_internal
