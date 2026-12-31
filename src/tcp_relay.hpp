#pragma once

#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>

namespace kerlico::mieru_internal {

class NativeRelayShard;
class MieruSession;

// A successful adoption transfers the descriptor to the selected shard.
// Join all workers that can adopt descriptors before shutting down the shards.
class NativeRelayReactor {
public:
    static constexpr size_t kMaxShards = 16;

    NativeRelayReactor() noexcept;
    ~NativeRelayReactor();

    bool adopt(int fd, uint32_t shard_hint,
               const std::shared_ptr<MieruSession>& sess,
               const TrafficCounters& counters, int idle_timeout_sec,
               const uint8_t* initial_uplink, size_t initial_uplink_len);

    void shutdown();

private:
    size_t num_shards_{4};
    std::atomic<bool> stopping_{false};
    std::mutex init_mu_;
    std::array<std::unique_ptr<NativeRelayShard>, kMaxShards> shards_;
};

}  // namespace kerlico::mieru_internal
