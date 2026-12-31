#pragma once

#include <chrono>
#include <cstdint>
#include <fcntl.h>
#include <string>

#ifdef __linux__
#include <netinet/udp.h>
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#endif

namespace kerlico::mieru_internal {

inline int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline void set_nonblocking(int fd, bool enabled) noexcept {
    if (fd < 0) return;
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return;
    if (enabled) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    } else {
        (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
}

inline std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

}  // namespace kerlico::mieru_internal
