#pragma once

#include <unistd.h>
#include <utility>

namespace kerlico::mieru_internal {

// A listener or link assumes ownership only after its construction succeeds.
class PendingSocket {
public:
    explicit PendingSocket(int fd) noexcept : fd_(fd) {}
    PendingSocket(const PendingSocket&) = delete;
    PendingSocket& operator=(const PendingSocket&) = delete;
    PendingSocket(PendingSocket&& other) noexcept : fd_(other.release()) {}
    ~PendingSocket() {
        if (fd_ >= 0) ::close(fd_);
    }

    int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }

private:
    int fd_;
};

}  // namespace kerlico::mieru_internal
