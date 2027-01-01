#pragma once

/// Zero-dependency C++20 `io_uring` engine and `SENDMSG_ZC` zero-copy slab
/// lifecycle tracker for the Mieru Linux data plane:
///   - Speaks directly to the Linux kernel UAPI (`<linux/io_uring.h>` +
///     `__NR_io_uring_setup` / `__NR_io_uring_enter` / `__NR_io_uring_register`)
///     with ZERO external `liburing` dependency.
///   - Dynamically negotiates Linux 6.0+ `IORING_SETUP_SINGLE_ISSUER` and
///     Linux 5.19+ `IORING_SETUP_COOP_TASKRUN`, falling back gracefully to
///     older 5.x flags and returning `available() == false` on `< 5.4` kernels
///     or container `seccomp` blocks (`ENOSYS` / `EPERM`) so callers seamlessly
///     fall back to `epoll` / `recvmmsg` / `sendmmsg`.
///   - Parameterized `IoUringEngine<Backend>` separates lock-free SQ/CQ ring
///     arithmetic and `IORING_OP_SENDMSG_ZC` two-phase (`IORING_CQE_F_MORE` +
///     `IORING_CQE_F_NOTIF`) `RefWireSlabHandle` DMA-pinning from raw syscalls,
///     allowing full deterministic unit & ASan/UBSan testing on non-Linux hosts.

#include "containers.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#if (defined(__linux__) && __has_include(<linux/io_uring.h>)) || \
    defined(KERLICO_FORCE_LINUX_IO_URING)
#define KERLICO_HAS_LINUX_IO_URING 1
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#ifndef MAP_POPULATE
#define MAP_POPULATE 0
#endif
#else
#define KERLICO_HAS_LINUX_IO_URING 0
#endif

namespace kerlico::mieru {

// Portable UAPI constants (guarded so any Linux 5.4..6.12+ header compiles).
namespace uring_abi {

inline constexpr uint8_t kOpNop = 0;
inline constexpr uint8_t kOpReadv = 1;
inline constexpr uint8_t kOpWritev = 2;
inline constexpr uint8_t kOpPollAdd = 6;
inline constexpr uint8_t kOpPollRemove = 7;
inline constexpr uint8_t kOpSendmsg = 9;
inline constexpr uint8_t kOpRecvmsg = 10;
inline constexpr uint8_t kOpTimeout = 11;
inline constexpr uint8_t kOpAsyncCancel = 14;
inline constexpr uint8_t kOpRead = 22;
inline constexpr uint8_t kOpWrite = 23;
inline constexpr uint8_t kOpSend = 26;
inline constexpr uint8_t kOpRecv = 27;
inline constexpr uint8_t kOpSendZc = 47;
inline constexpr uint8_t kOpSendmsgZc = 48;

inline constexpr uint32_t kCqeFBuffer = (1u << 0);
inline constexpr uint32_t kCqeFMore = (1u << 1);
inline constexpr uint32_t kCqeFSockNonempty = (1u << 2);
inline constexpr uint32_t kCqeFNotif = (1u << 3);
inline constexpr uint32_t kCqeBufferShift = 16u;

inline constexpr uint8_t kSqeFixedFile = (1u << 0);
inline constexpr uint8_t kSqeIoLink = (1u << 2);
inline constexpr uint8_t kSqeBufferSelect = (1u << 5);

inline constexpr uint16_t kRecvSendPollFirst = (1u << 0);
inline constexpr uint16_t kRecvMultishot = (1u << 1);

inline constexpr uint32_t kRegFiles = 2u;
inline constexpr uint32_t kRegFilesUpdate = 6u;
inline constexpr uint32_t kRegPbufRing = 22u;
inline constexpr uint32_t kUnregPbufRing = 23u;

inline constexpr uint32_t kSetupCoopTaskrun = (1u << 8);
inline constexpr uint32_t kSetupSingleIssuer = (1u << 12);
inline constexpr uint32_t kSetupDeferTaskrun = (1u << 13);

inline constexpr uint32_t kPollAddMulti = (1u << 0);

struct UringBuf {
    uint64_t addr;
    uint32_t len;
    uint16_t bid;
    uint16_t resv;
};

struct UringBufRing {
    union {
        struct {
            uint64_t resv1;
            uint32_t resv2;
            uint16_t resv3;
            uint16_t tail;
        };
        UringBuf bufs[1];
    };
};

struct UringBufReg {
    uint64_t ring_addr;
    uint32_t ring_entries;
    uint16_t bgid;
    uint16_t flags;
    uint64_t resv[3];
};

struct UringFilesUpdate {
    uint32_t offset;
    uint32_t resv;
    uint64_t fds;
};

struct UringRecvmsgOut {
    uint32_t namelen;
    uint32_t controllen;
    uint32_t payloadlen;
    uint32_t flags;
};

static_assert(sizeof(UringBuf) == 16, "UringBuf must be 16 bytes");
static_assert(sizeof(UringBufReg) == 40, "UringBufReg must be 40 bytes");
static_assert(sizeof(UringFilesUpdate) == 16, "UringFilesUpdate must be 16 bytes");
static_assert(sizeof(UringRecvmsgOut) == 16, "UringRecvmsgOut must be 16 bytes");

inline constexpr uint32_t kFeatSingleMmap = (1u << 0);
inline constexpr uint32_t kFeatExtArg = (1u << 8);

inline constexpr uint32_t kEnterGetevents = (1u << 0);
inline constexpr uint32_t kEnterExtArg = (1u << 3);

inline constexpr uint64_t kOffSqRing = 0ULL;
inline constexpr uint64_t kOffCqRing = 0x8000000ULL;
inline constexpr uint64_t kOffSqes = 0x10000000ULL;

inline constexpr uint64_t kInternalTimeoutUserData = UINT64_MAX;

struct KernelTimespec64 {
    int64_t tv_sec{0};
    long long tv_nsec{0};
};

struct GeteventsArg {
    uint64_t sigmask{0};
    uint32_t sigmask_sz{0};
    uint32_t pad{0};
    uint64_t ts{0};
};

// Binary-compatible 64-byte SQE & 16-byte CQE layout matching Linux UAPI.
struct Sqe {
    uint8_t opcode;
    uint8_t flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off;
    uint64_t addr;
    uint32_t len;
    uint32_t op_flags;
    uint64_t user_data;
    uint16_t buf_index;
    uint16_t personality;
    int32_t splice_fd_in;
    uint64_t addr3;
    uint64_t pad2;
};

struct Cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};

static_assert(sizeof(Sqe) == 64, "io_uring_sqe must be 64 bytes");
static_assert(sizeof(Cqe) == 16, "io_uring_cqe must be 16 bytes");
#if KERLICO_HAS_LINUX_IO_URING
static_assert(sizeof(Sqe) == sizeof(struct io_uring_sqe),
              "Sqe must match kernel struct io_uring_sqe");
static_assert(sizeof(Cqe) == sizeof(struct io_uring_cqe),
              "Cqe must match kernel struct io_uring_cqe");
#endif

struct RingView {
    uint32_t* sq_head{nullptr};
    uint32_t* sq_tail{nullptr};
    uint32_t* sq_mask{nullptr};
    uint32_t* sq_entries{nullptr};
    uint32_t* sq_flags{nullptr};
    uint32_t* sq_array{nullptr};
    Sqe* sqes{nullptr};

    uint32_t* cq_head{nullptr};
    uint32_t* cq_tail{nullptr};
    uint32_t* cq_mask{nullptr};
    uint32_t* cq_entries{nullptr};
    Cqe* cqes{nullptr};

    uint32_t features{0};
};

}  // namespace uring_abi

// ---------------- Two-Phase SENDMSG_ZC RefWireSlab Pin Table ----------------
//
// Tracks in-flight `IORING_OP_SENDMSG_ZC` super-datagrams so their underlying
// `RefWireSlab` physical pages stay pinned (`refcnt >= 1`) until the kernel
// posts the second `IORING_CQE_F_NOTIF` DMA-completion CQE.

template <size_t MaxSlots = 64, size_t MaxSlabsPerOp = 48>
class UringZcSlabTable {
public:
    static constexpr uint64_t kZcTagMask = 0x5A43'0000'0000'0000ULL;
    static constexpr uint64_t kZcTagPrefix = 0x5A43'0000'0000'0000ULL;

    UringZcSlabTable() noexcept {
        for (size_t i = 0; i < MaxSlots; ++i) {
            free_stack_[i] = static_cast<uint16_t>(MaxSlots - 1 - i);
        }
        free_top_ = MaxSlots;
    }

    ~UringZcSlabTable() noexcept { clear(); }

    bool has_free_slot() const noexcept { return free_top_ > 0; }
    size_t inflight_count() const noexcept { return MaxSlots - free_top_; }

    static bool is_zc_user_data(uint64_t ud) noexcept {
        return (ud & 0xFFFF'0000'0000'0000ULL) == kZcTagPrefix;
    }

    static uint16_t decode_slot(uint64_t ud) noexcept {
        return static_cast<uint16_t>(ud & 0xFFFFu);
    }

    // Reserves a ZC slot, pinning `[slabs, slabs + count)` and returning the
    // tagged `user_data` to attach to the `IORING_OP_SENDMSG_ZC` SQE.
    bool acquire(const RefWireSlabHandle* slabs, size_t count,
                 uint64_t& out_user_data) noexcept {
        if (free_top_ == 0 || count == 0 || count > MaxSlabsPerOp) {
            return false;
        }
        const uint16_t idx = free_stack_[--free_top_];
        Slot& s = slots_[idx];
        s.active = true;
        s.awaiting_notif = false;
        s.count = static_cast<uint16_t>(count);
        ++s.gen;
        if (s.gen == 0) s.gen = 1;
        for (size_t i = 0; i < count; ++i) {
            s.slabs[i] = slabs[i];
        }
        out_user_data = kZcTagPrefix |
                        (static_cast<uint64_t>(s.gen) << 16) |
                        static_cast<uint64_t>(idx);
        return true;
    }

    // Handles a CQE whose `is_zc_user_data(cqe.user_data)` is true.
    // Returns `true` if this was the primary send completion (`cqe.res` holds
    // bytes sent or `-errno`), or `false` if this was the asynchronous
    // `IORING_CQE_F_NOTIF` page-release notification.
    bool on_cqe(const uring_abi::Cqe& cqe) noexcept {
        const uint16_t idx = decode_slot(cqe.user_data);
        const uint32_t gen =
            static_cast<uint32_t>((cqe.user_data >> 16) & 0xFFFF'FFFFu);
        if (idx >= MaxSlots) return false;
        Slot& s = slots_[idx];
        if (!s.active || s.gen != gen) return false;

        if ((cqe.flags & uring_abi::kCqeFNotif) != 0) {
            release_slot(idx);
            return false;
        }
        if ((cqe.flags & uring_abi::kCqeFMore) != 0) {
            // Primary send succeeded and kernel/NIC still holds DMA refs to
            // `s.slabs`; keep them pinned until `IORING_CQE_F_NOTIF` arrives!
            s.awaiting_notif = true;
        } else {
            // Either error or kernel copied inline: no `F_NOTIF` will follow.
            release_slot(idx);
        }
        return true;
    }

    void release_by_user_data(uint64_t ud) noexcept {
        if (!is_zc_user_data(ud)) return;
        const uint16_t idx = decode_slot(ud);
        const uint32_t gen =
            static_cast<uint32_t>((ud >> 16) & 0xFFFF'FFFFu);
        if (idx < MaxSlots && slots_[idx].active && slots_[idx].gen == gen) {
            release_slot(idx);
        }
    }

    void clear() noexcept {
        for (uint16_t i = 0; i < MaxSlots; ++i) {
            if (slots_[i].active) {
                release_slot(i);
            }
        }
    }

private:
    struct Slot {
        uint32_t gen{1};
        uint16_t count{0};
        bool active{false};
        bool awaiting_notif{false};
        RefWireSlabHandle slabs[MaxSlabsPerOp]{};
    };

    void release_slot(uint16_t idx) noexcept {
        Slot& s = slots_[idx];
        for (uint16_t i = 0; i < s.count; ++i) {
            s.slabs[i].reset();
        }
        s.count = 0;
        s.active = false;
        s.awaiting_notif = false;
        free_stack_[free_top_++] = idx;
    }

    Slot slots_[MaxSlots]{};
    uint16_t free_stack_[MaxSlots]{};
    size_t free_top_{0};
};

// ---------------- Linux Raw-Syscall Backend (`#ifdef __linux__`) ------------

#if KERLICO_HAS_LINUX_IO_URING
class LinuxSyscallUringBackend {
public:
    ~LinuxSyscallUringBackend() noexcept { shutdown(); }

    bool init(uint32_t entries, uring_abi::RingView& out_view,
              bool single_issuer = true) noexcept {
        shutdown();
        if (const char* no_uring = std::getenv("KERLICO_NO_URING");
            no_uring != nullptr && no_uring[0] == '1') {
            return false;
        }
        if (entries < 8) entries = 8;

        struct io_uring_params p;
        int fd = -1;
        // Linux 6.1+ SINGLE_ISSUER | DEFER_TASKRUN defers all softirq task_work
        // until this thread's io_uring_enter(GETEVENTS), eliminating cross-core
        // IPIs and task_work cacheline bounce on dedicated reactor shards.
        const uint32_t flag_trials[4] = {
            uring_abi::kSetupSingleIssuer | uring_abi::kSetupDeferTaskrun,
            uring_abi::kSetupSingleIssuer | uring_abi::kSetupCoopTaskrun,
            uring_abi::kSetupCoopTaskrun,
            0u,
        };
        for (size_t ti = (single_issuer ? 0u : 2u); ti < 4u; ++ti) {
            std::memset(&p, 0, sizeof(p));
            p.flags = flag_trials[ti];
            fd = sys_io_uring_setup(entries, &p);
            if (fd >= 0) break;
            if (errno != EINVAL) {
                return false;
            }
        }
        if (fd < 0) return false;
        ring_fd_ = fd;

        size_t sq_sz =
            p.sq_off.array + static_cast<size_t>(p.sq_entries) * sizeof(uint32_t);
        size_t cq_sz =
            p.cq_off.cqes +
            static_cast<size_t>(p.cq_entries) * sizeof(uring_abi::Cqe);
        single_mmap_ = (p.features & uring_abi::kFeatSingleMmap) != 0;
        if (single_mmap_) {
            sq_sz = std::max(sq_sz, cq_sz);
            cq_sz = sq_sz;
        }

        sq_ring_ptr_ = ::mmap(nullptr, sq_sz, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_POPULATE, ring_fd_,
                              static_cast<off_t>(uring_abi::kOffSqRing));
        if (sq_ring_ptr_ == MAP_FAILED) {
            sq_ring_ptr_ = nullptr;
            shutdown();
            return false;
        }
        sq_ring_sz_ = sq_sz;

        if (single_mmap_) {
            cq_ring_ptr_ = sq_ring_ptr_;
            cq_ring_sz_ = 0;
        } else {
            cq_ring_ptr_ = ::mmap(nullptr, cq_sz, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_POPULATE, ring_fd_,
                                  static_cast<off_t>(uring_abi::kOffCqRing));
            if (cq_ring_ptr_ == MAP_FAILED) {
                cq_ring_ptr_ = nullptr;
                shutdown();
                return false;
            }
            cq_ring_sz_ = cq_sz;
        }

        const size_t sqes_bytes =
            static_cast<size_t>(p.sq_entries) * sizeof(uring_abi::Sqe);
        sqes_ptr_ = ::mmap(nullptr, sqes_bytes, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_POPULATE, ring_fd_,
                           static_cast<off_t>(uring_abi::kOffSqes));
        if (sqes_ptr_ == MAP_FAILED) {
            sqes_ptr_ = nullptr;
            shutdown();
            return false;
        }
        sqes_sz_ = sqes_bytes;

        auto* sqb = static_cast<uint8_t*>(sq_ring_ptr_);
        auto* cqb = static_cast<uint8_t*>(cq_ring_ptr_);
        out_view.sq_head = reinterpret_cast<uint32_t*>(sqb + p.sq_off.head);
        out_view.sq_tail = reinterpret_cast<uint32_t*>(sqb + p.sq_off.tail);
        out_view.sq_mask =
            reinterpret_cast<uint32_t*>(sqb + p.sq_off.ring_mask);
        out_view.sq_entries =
            reinterpret_cast<uint32_t*>(sqb + p.sq_off.ring_entries);
        out_view.sq_flags = reinterpret_cast<uint32_t*>(sqb + p.sq_off.flags);
        out_view.sq_array = reinterpret_cast<uint32_t*>(sqb + p.sq_off.array);
        out_view.sqes = static_cast<uring_abi::Sqe*>(sqes_ptr_);

        out_view.cq_head = reinterpret_cast<uint32_t*>(cqb + p.cq_off.head);
        out_view.cq_tail = reinterpret_cast<uint32_t*>(cqb + p.cq_off.tail);
        out_view.cq_mask =
            reinterpret_cast<uint32_t*>(cqb + p.cq_off.ring_mask);
        out_view.cq_entries =
            reinterpret_cast<uint32_t*>(cqb + p.cq_off.ring_entries);
        out_view.cqes = reinterpret_cast<uring_abi::Cqe*>(cqb + p.cq_off.cqes);
        out_view.features = p.features;
        return true;
    }

    void shutdown() noexcept {
        if (ring_fd_ >= 0 && pbuf_ready_) {
            uring_abi::UringBufReg reg{};
            reg.bgid = pbuf_bgid_;
            (void)sys_io_uring_register(ring_fd_, uring_abi::kUnregPbufRing,
                                        &reg, 1u);
            pbuf_ready_ = false;
        }
        // Close ring_fd_ before unmapping shared SQ/CQ/SQE and provided-buffer
        // pages so in-flight kernel operations finish accessing user mappings.
        if (ring_fd_ >= 0) {
            (void)::close(ring_fd_);
            ring_fd_ = -1;
        }
        if (sqes_ptr_ != nullptr) {
            (void)::munmap(sqes_ptr_, sqes_sz_);
            sqes_ptr_ = nullptr;
            sqes_sz_ = 0;
        }
        if (!single_mmap_ && cq_ring_ptr_ != nullptr) {
            (void)::munmap(cq_ring_ptr_, cq_ring_sz_);
            cq_ring_ptr_ = nullptr;
            cq_ring_sz_ = 0;
        }
        if (sq_ring_ptr_ != nullptr) {
            (void)::munmap(sq_ring_ptr_, sq_ring_sz_);
            sq_ring_ptr_ = nullptr;
            cq_ring_ptr_ = nullptr;
            sq_ring_sz_ = 0;
        }
        if (pbuf_ring_ != nullptr) {
            (void)::munmap(pbuf_ring_, pbuf_ring_sz_);
            pbuf_ring_ = nullptr;
            pbuf_ring_sz_ = 0;
        }
        if (pbuf_slab_ != nullptr) {
            (void)::munmap(pbuf_slab_, pbuf_slab_sz_);
            pbuf_slab_ = nullptr;
            pbuf_slab_sz_ = 0;
        }
        pbuf_count_ = 0;
        pbuf_mask_ = 0;
        pbuf_headroom_ = 0;
        pbuf_data_len_ = 0;
        pbuf_stride_ = 0;
        pbuf_tail_ = 0;
        pbuf_dirty_ = false;
        fixed_files_ready_ = false;
        fixed_cap_ = 0;
        fixed_free_top_ = 0;
        single_mmap_ = false;
    }

    bool init_fixed_files(uint32_t capacity) noexcept {
        if (ring_fd_ < 0 || fixed_files_ready_) return fixed_files_ready_;
        if (capacity > kMaxFixedFiles) capacity = kMaxFixedFiles;
        if (capacity == 0) return false;
        int sparse[kMaxFixedFiles];
        for (uint32_t i = 0; i < capacity; ++i) sparse[i] = -1;
        if (sys_io_uring_register(ring_fd_, uring_abi::kRegFiles, sparse,
                                  capacity) < 0) {
            return false;
        }
        fixed_cap_ = capacity;
        fixed_free_top_ = capacity;
        for (uint32_t i = 0; i < capacity; ++i) {
            fixed_free_[i] = capacity - 1u - i;
        }
        fixed_files_ready_ = true;
        return true;
    }

    int register_fixed_fd(int raw_fd) noexcept {
        if (!fixed_files_ready_ || raw_fd < 0 || fixed_free_top_ == 0) return -1;
        const uint32_t idx = fixed_free_[--fixed_free_top_];
        int fds[1] = {raw_fd};
        uring_abi::UringFilesUpdate upd{
            idx, 0u, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fds))};
        if (sys_io_uring_register(ring_fd_, uring_abi::kRegFilesUpdate, &upd,
                                  1u) < 0) {
            fixed_free_[fixed_free_top_++] = idx;
            return -1;
        }
        return static_cast<int>(idx);
    }

    void unregister_fixed_fd(int fixed_idx) noexcept {
        if (!fixed_files_ready_ || fixed_idx < 0 ||
            static_cast<uint32_t>(fixed_idx) >= fixed_cap_) {
            return;
        }
        int fds[1] = {-1};
        uring_abi::UringFilesUpdate upd{
            static_cast<uint32_t>(fixed_idx), 0u,
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fds))};
        (void)sys_io_uring_register(ring_fd_, uring_abi::kRegFilesUpdate, &upd,
                                    1u);
        fixed_free_[fixed_free_top_++] = static_cast<uint32_t>(fixed_idx);
    }

    bool init_pbuf_ring(uint32_t count, uint32_t headroom, uint32_t data_len,
                        uint32_t tailroom, uint16_t bgid = 0) noexcept {
        if (ring_fd_ < 0 || pbuf_ready_ || count == 0 ||
            (count & (count - 1u)) != 0u || data_len == 0) {
            return false;
        }
        const size_t page_sz = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
        const size_t raw_ring_sz =
            static_cast<size_t>(count) * sizeof(uring_abi::UringBuf);
        const size_t ring_sz = ((raw_ring_sz + page_sz - 1u) / page_sz) * page_sz;
        void* rmem = ::mmap(nullptr, ring_sz, PROT_READ | PROT_WRITE,
                            MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (rmem == MAP_FAILED) return false;

        const uint32_t stride =
            ((headroom + data_len + tailroom + 63u) & ~63u);
        const size_t raw_slab_sz = static_cast<size_t>(count) * stride;
        const size_t slab_sz = ((raw_slab_sz + page_sz - 1u) / page_sz) * page_sz;
        void* smem = ::mmap(nullptr, slab_sz, PROT_READ | PROT_WRITE,
                            MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (smem == MAP_FAILED) {
            (void)::munmap(rmem, ring_sz);
            return false;
        }

        uring_abi::UringBufReg reg{};
        reg.ring_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(rmem));
        reg.ring_entries = count;
        reg.bgid = bgid;
        reg.flags = 0;
        if (sys_io_uring_register(ring_fd_, uring_abi::kRegPbufRing, &reg,
                                  1u) < 0) {
            (void)::munmap(smem, slab_sz);
            (void)::munmap(rmem, ring_sz);
            return false;
        }

        pbuf_ring_ = static_cast<uring_abi::UringBufRing*>(rmem);
        pbuf_ring_sz_ = ring_sz;
        pbuf_slab_ = static_cast<uint8_t*>(smem);
        pbuf_slab_sz_ = slab_sz;
        pbuf_count_ = count;
        pbuf_mask_ = count - 1u;
        pbuf_headroom_ = headroom;
        pbuf_data_len_ = data_len;
        pbuf_stride_ = stride;
        pbuf_bgid_ = bgid;
        pbuf_tail_ = 0;
        pbuf_ready_ = true;
        for (uint16_t bid = 0; bid < static_cast<uint16_t>(count); ++bid) {
            recycle_pbuf(bid);
        }
        commit_pbuf_tail();
        return true;
    }

    bool pbuf_ready() const noexcept { return pbuf_ready_; }
    uint16_t pbuf_bgid() const noexcept { return pbuf_bgid_; }

    uint8_t* pbuf_data(uint16_t bid) noexcept {
        return pbuf_slab_ + static_cast<size_t>(bid) * pbuf_stride_ +
               pbuf_headroom_;
    }

    void recycle_pbuf(uint16_t bid) noexcept {
        if (!pbuf_ready_ || bid >= pbuf_count_) return;
        uring_abi::UringBuf& b = pbuf_ring_->bufs[pbuf_tail_ & pbuf_mask_];
        // NEVER overwrite `b.resv` because `bufs[0].resv` overlays `ring->tail`!
        b.addr = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(pbuf_data(bid)));
        b.len = pbuf_data_len_;
        b.bid = bid;
        ++pbuf_tail_;
        pbuf_dirty_ = true;
    }

    void commit_pbuf_tail() noexcept {
        if (!pbuf_dirty_ || !pbuf_ready_) return;
        __atomic_store_n(&pbuf_ring_->tail, pbuf_tail_, __ATOMIC_RELEASE);
        pbuf_dirty_ = false;
    }

    int enter(uint32_t to_submit, uint32_t min_complete, uint32_t flags,
              const void* arg, size_t argsz) noexcept {
        const bool submit_only =
            to_submit > 0 && (flags & uring_abi::kEnterGetevents) == 0u;
        if (!submit_only) {
            commit_pbuf_tail();
        }
        int rc = 0;
        do {
            rc = sys_io_uring_enter(ring_fd_, to_submit, min_complete, flags,
                                    arg, argsz);
        } while (rc < 0 && errno == EINTR);
        if (submit_only) {
            commit_pbuf_tail();
        }
        return rc;
    }

private:
    static constexpr uint32_t kMaxFixedFiles = 512u;

    static int sys_io_uring_setup(uint32_t entries,
                                  struct io_uring_params* p) noexcept {
#ifdef __NR_io_uring_setup
        return static_cast<int>(::syscall(__NR_io_uring_setup, entries, p));
#else
        return static_cast<int>(::syscall(425, entries, p));
#endif
    }

    static int sys_io_uring_enter(int fd, uint32_t to_submit,
                                  uint32_t min_complete, uint32_t flags,
                                  const void* arg, size_t argsz) noexcept {
#ifdef __NR_io_uring_enter
        return static_cast<int>(::syscall(__NR_io_uring_enter, fd, to_submit,
                                          min_complete, flags, arg, argsz));
#else
        return static_cast<int>(
            ::syscall(426, fd, to_submit, min_complete, flags, arg, argsz));
#endif
    }

    static int sys_io_uring_register(int fd, uint32_t opcode, const void* arg,
                                     uint32_t nr_args) noexcept {
#ifdef __NR_io_uring_register
        return static_cast<int>(
            ::syscall(__NR_io_uring_register, fd, opcode, arg, nr_args));
#else
        return static_cast<int>(::syscall(427, fd, opcode, arg, nr_args));
#endif
    }

    int ring_fd_{-1};
    void* sq_ring_ptr_{nullptr};
    size_t sq_ring_sz_{0};
    void* cq_ring_ptr_{nullptr};
    size_t cq_ring_sz_{0};
    void* sqes_ptr_{nullptr};
    size_t sqes_sz_{0};
    bool single_mmap_{false};

    bool fixed_files_ready_{false};
    uint32_t fixed_cap_{0};
    uint32_t fixed_free_[kMaxFixedFiles]{};
    uint32_t fixed_free_top_{0};

    bool pbuf_ready_{false};
    bool pbuf_dirty_{false};
    uring_abi::UringBufRing* pbuf_ring_{nullptr};
    size_t pbuf_ring_sz_{0};
    uint8_t* pbuf_slab_{nullptr};
    size_t pbuf_slab_sz_{0};
    uint32_t pbuf_count_{0};
    uint32_t pbuf_mask_{0};
    uint32_t pbuf_headroom_{0};
    uint32_t pbuf_data_len_{0};
    uint32_t pbuf_stride_{0};
    uint16_t pbuf_bgid_{0};
    uint16_t pbuf_tail_{0};
};
#endif

// ---------------- Portable In-Memory POSIX Simulation Backend ---------------
//
// Drives the EXACT same `RingView` SQ/CQ shared-memory pointers against real
// POSIX sockets/pipes so all ring wrap-around math, batch READV/WRITEV/SENDMSG,
// `POLL_ADD`/`POLL_REMOVE`, and two-phase `SENDMSG_ZC` (`F_MORE` + `F_NOTIF`)
// state transitions can be verified under ASan + UBSan on any POSIX OS.

class PosixSimUringBackend {
public:
    bool force_init_fail{false};
    bool fail_sendmsg_zc{false};
    bool defer_zc_notif{false};

    ~PosixSimUringBackend() noexcept { shutdown(); }

    bool init(uint32_t entries, uring_abi::RingView& out_view,
              bool /*single_issuer*/ = true) noexcept {
        shutdown();
        if (force_init_fail) {
            errno = ENOSYS;
            return false;
        }
        uint32_t pow2 = 8;
        while (pow2 < entries) pow2 <<= 1u;
        sq_cap_ = pow2;
        cq_cap_ = pow2 * 2u;
        sq_mask_ = sq_cap_ - 1u;
        cq_mask_ = cq_cap_ - 1u;
        sq_head_ = 0;
        sq_tail_ = 0;
        sq_flags_ = 0;
        cq_head_ = 0;
        cq_tail_ = 0;

        sq_array_.assign(sq_cap_, 0);
        sqes_.resize(sq_cap_);
        cqes_.resize(cq_cap_);
        active_polls_.clear();
        deferred_notifs_.clear();

        out_view.sq_head = &sq_head_;
        out_view.sq_tail = &sq_tail_;
        out_view.sq_mask = &sq_mask_;
        out_view.sq_entries = &sq_cap_;
        out_view.sq_flags = &sq_flags_;
        out_view.sq_array = sq_array_.data();
        out_view.sqes = sqes_.data();

        out_view.cq_head = &cq_head_;
        out_view.cq_tail = &cq_tail_;
        out_view.cq_mask = &cq_mask_;
        out_view.cq_entries = &cq_cap_;
        out_view.cqes = cqes_.data();
        out_view.features =
            uring_abi::kFeatSingleMmap | uring_abi::kFeatExtArg;
        return true;
    }

    void shutdown() noexcept {
        sq_array_.clear();
        sqes_.clear();
        cqes_.clear();
        active_polls_.clear();
        deferred_notifs_.clear();
    }

    bool init_fixed_files(uint32_t) noexcept { return false; }
    int register_fixed_fd(int) noexcept { return -1; }
    void unregister_fixed_fd(int) noexcept {}
    bool init_pbuf_ring(uint32_t, uint32_t, uint32_t, uint32_t,
                        uint16_t = 0) noexcept {
        return false;
    }
    bool pbuf_ready() const noexcept { return false; }
    uint16_t pbuf_bgid() const noexcept { return 0; }
    uint8_t* pbuf_data(uint16_t) noexcept { return nullptr; }
    void recycle_pbuf(uint16_t) noexcept {}
    void commit_pbuf_tail() noexcept {}

    void flush_deferred_zc_notifs() noexcept {
        for (uint64_t ud : deferred_notifs_) {
            push_cqe(ud, 0, uring_abi::kCqeFNotif);
        }
        deferred_notifs_.clear();
    }

    int enter(uint32_t to_submit, uint32_t min_complete, uint32_t flags,
              const void* arg, size_t /*argsz*/) noexcept {
        uint32_t submitted = 0;
        uint32_t head = __atomic_load_n(&sq_head_, __ATOMIC_ACQUIRE);
        const uint32_t tail = __atomic_load_n(&sq_tail_, __ATOMIC_ACQUIRE);
        while (head != tail && submitted < to_submit) {
            const uint32_t slot = sq_array_[head & sq_mask_] & sq_mask_;
            const uring_abi::Sqe sqe = sqes_[slot];
            ++head;
            ++submitted;
            execute_sqe(sqe);
        }
        __atomic_store_n(&sq_head_, head, __ATOMIC_RELEASE);

        if ((flags & uring_abi::kEnterGetevents) != 0 && min_complete > 0) {
            int timeout_ms = -1;
            if ((flags & uring_abi::kEnterExtArg) != 0 && arg != nullptr) {
                const auto* ga =
                    static_cast<const uring_abi::GeteventsArg*>(arg);
                if (ga->ts != 0) {
                    const auto* kts =
                        reinterpret_cast<const uring_abi::KernelTimespec64*>(
                            static_cast<uintptr_t>(ga->ts));
                    const int64_t ns =
                        kts->tv_sec * 1'000'000'000LL + kts->tv_nsec;
                    timeout_ms = (ns <= 0)
                                     ? 0
                                     : static_cast<int>(
                                           (ns + 999'999LL) / 1'000'000LL);
                }
            }
            if (cqe_ready_count() < min_complete && !active_polls_.empty()) {
                service_polls(timeout_ms);
            }
        }
        return static_cast<int>(submitted);
    }

private:
    struct PollReg {
        int fd{-1};
        short events{0};
        uint64_t user_data{0};
        bool multi{false};
    };

    uint32_t cqe_ready_count() const noexcept {
        return __atomic_load_n(&cq_tail_, __ATOMIC_ACQUIRE) -
               __atomic_load_n(&cq_head_, __ATOMIC_ACQUIRE);
    }

    void push_cqe(uint64_t user_data, int32_t res, uint32_t flags = 0) noexcept {
        const uint32_t tail = __atomic_load_n(&cq_tail_, __ATOMIC_RELAXED);
        const uint32_t head = __atomic_load_n(&cq_head_, __ATOMIC_ACQUIRE);
        if (tail - head >= cq_cap_) return;
        cqes_[tail & cq_mask_] = uring_abi::Cqe{user_data, res, flags};
        __atomic_store_n(&cq_tail_, tail + 1u, __ATOMIC_RELEASE);
    }

    void service_polls(int timeout_ms) noexcept {
        std::vector<struct pollfd> pfds;
        pfds.reserve(active_polls_.size());
        for (const auto& pr : active_polls_) {
            pfds.push_back(pollfd{pr.fd, pr.events, 0});
        }
        const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()),
                              timeout_ms);
        if (rc <= 0) return;
        size_t wi = 0;
        for (size_t i = 0; i < active_polls_.size(); ++i) {
            if (pfds[i].revents != 0) {
                const uint32_t cflags =
                    active_polls_[i].multi ? uring_abi::kCqeFMore : 0u;
                push_cqe(active_polls_[i].user_data, pfds[i].revents, cflags);
                if (active_polls_[i].multi) {
                    active_polls_[wi++] = active_polls_[i];
                }
            } else {
                active_polls_[wi++] = active_polls_[i];
            }
        }
        active_polls_.resize(wi);
    }

    void execute_sqe(const uring_abi::Sqe& sqe) noexcept {
        int send_fl = static_cast<int>(sqe.op_flags);
#ifdef MSG_NOSIGNAL
        send_fl |= MSG_NOSIGNAL;
#endif
        switch (sqe.opcode) {
            case uring_abi::kOpNop:
                push_cqe(sqe.user_data, 0);
                break;
            case uring_abi::kOpRead: {
                ssize_t n = ::read(
                    sqe.fd,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(sqe.addr)),
                    sqe.len);
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpWrite: {
                ssize_t n = ::write(
                    sqe.fd,
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    sqe.len);
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpReadv: {
                ssize_t n = ::readv(
                    sqe.fd,
                    reinterpret_cast<const struct iovec*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    static_cast<int>(sqe.len));
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpWritev: {
                ssize_t n = ::writev(
                    sqe.fd,
                    reinterpret_cast<const struct iovec*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    static_cast<int>(sqe.len));
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpRecv: {
                ssize_t n = ::recv(
                    sqe.fd,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(sqe.addr)),
                    sqe.len, static_cast<int>(sqe.op_flags));
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpRecvmsg: {
                ssize_t n = ::recvmsg(
                    sqe.fd,
                    reinterpret_cast<struct msghdr*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    static_cast<int>(sqe.op_flags));
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpSend: {
                ssize_t n = ::send(
                    sqe.fd,
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    sqe.len, send_fl);
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpSendmsg: {
                ssize_t n = ::sendmsg(
                    sqe.fd,
                    reinterpret_cast<const struct msghdr*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    send_fl);
                push_cqe(sqe.user_data,
                         (n >= 0) ? static_cast<int32_t>(n) : -errno);
                break;
            }
            case uring_abi::kOpSendmsgZc: {
                if (fail_sendmsg_zc) {
                    push_cqe(sqe.user_data, -EOPNOTSUPP, 0);
                    break;
                }
                ssize_t n = ::sendmsg(
                    sqe.fd,
                    reinterpret_cast<const struct msghdr*>(
                        static_cast<uintptr_t>(sqe.addr)),
                    send_fl);
                if (n < 0) {
                    push_cqe(sqe.user_data, -errno, 0);
                } else {
                    push_cqe(sqe.user_data, static_cast<int32_t>(n),
                             uring_abi::kCqeFMore);
                    if (defer_zc_notif) {
                        deferred_notifs_.push_back(sqe.user_data);
                    } else {
                        push_cqe(sqe.user_data, 0, uring_abi::kCqeFNotif);
                    }
                }
                break;
            }
            case uring_abi::kOpPollAdd: {
                active_polls_.push_back(PollReg{
                    sqe.fd, static_cast<short>(sqe.op_flags), sqe.user_data,
                    (sqe.len & uring_abi::kPollAddMulti) != 0});
                break;
            }
            case uring_abi::kOpPollRemove: {
                const uint64_t target_ud = sqe.addr;
                auto it = std::find_if(
                    active_polls_.begin(), active_polls_.end(),
                    [&](const PollReg& r) { return r.user_data == target_ud; });
                if (it != active_polls_.end()) {
                    active_polls_.erase(it);
                    push_cqe(sqe.user_data, 0);
                } else {
                    push_cqe(sqe.user_data, -ENOENT);
                }
                break;
            }
            default:
                push_cqe(sqe.user_data, -EINVAL);
                break;
        }
    }

    uint32_t sq_head_{0};
    uint32_t sq_tail_{0};
    uint32_t sq_mask_{0};
    uint32_t sq_cap_{0};
    uint32_t sq_flags_{0};
    uint32_t cq_head_{0};
    uint32_t cq_tail_{0};
    uint32_t cq_mask_{0};
    uint32_t cq_cap_{0};
    std::vector<uint32_t> sq_array_;
    std::vector<uring_abi::Sqe> sqes_;
    std::vector<uring_abi::Cqe> cqes_;
    std::vector<PollReg> active_polls_;
    std::vector<uint64_t> deferred_notifs_;
};

// ---------------- High-Performance Single-Issuer IoUringEngine --------------

template <typename Backend>
class IoUringEngine {
public:
    IoUringEngine() noexcept = default;
    ~IoUringEngine() noexcept { shutdown(); }

    IoUringEngine(const IoUringEngine&) = delete;
    IoUringEngine& operator=(const IoUringEngine&) = delete;

    Backend& backend() noexcept { return backend_; }

    bool init(uint32_t entries = 256, bool single_issuer = true) noexcept {
        shutdown();
        if (!backend_.init(entries, view_, single_issuer)) {
            view_ = {};
            ready_ = false;
            return false;
        }
        unflushed_head_ = __atomic_load_n(view_.sq_tail, __ATOMIC_RELAXED);
        unflushed_tail_ = unflushed_head_;
        zc_supported_ = true;
        poll_multi_supported_ = true;
        recv_multi_supported_ = true;
        ready_ = true;
        return true;
    }

    void shutdown() noexcept {
        if (ready_) {
            backend_.shutdown();
            view_ = {};
            unflushed_head_ = 0;
            unflushed_tail_ = 0;
            ready_ = false;
        }
    }

    bool available() const noexcept { return ready_; }
    bool sendmsg_zc_supported() const noexcept { return zc_supported_; }
    void disable_sendmsg_zc() noexcept { zc_supported_ = false; }
    bool poll_multi_supported() const noexcept { return poll_multi_supported_; }
    void disable_poll_multi() noexcept { poll_multi_supported_ = false; }
    bool recv_multi_supported() const noexcept { return recv_multi_supported_; }
    void disable_recv_multi() noexcept { recv_multi_supported_ = false; }

    bool init_fixed_files(uint32_t cap = 512) noexcept {
        return ready_ && backend_.init_fixed_files(cap);
    }
    int register_fixed_fd(int raw_fd) noexcept {
        return ready_ ? backend_.register_fixed_fd(raw_fd) : -1;
    }
    void unregister_fixed_fd(int fixed_idx) noexcept {
        if (ready_) backend_.unregister_fixed_fd(fixed_idx);
    }
    bool init_pbuf_ring(uint32_t count, uint32_t headroom, uint32_t data_len,
                        uint32_t tailroom, uint16_t bgid = 0) noexcept {
        return ready_ &&
               backend_.init_pbuf_ring(count, headroom, data_len, tailroom, bgid);
    }
    bool pbuf_ready() const noexcept {
        return ready_ && recv_multi_supported_ && backend_.pbuf_ready();
    }
    uint8_t* pbuf_data(uint16_t bid) noexcept { return backend_.pbuf_data(bid); }
    void recycle_pbuf(uint16_t bid) noexcept { backend_.recycle_pbuf(bid); }
    void commit_pbuf_tail() noexcept { backend_.commit_pbuf_tail(); }

    uint32_t sq_capacity() const noexcept {
        return ready_ ? *view_.sq_entries : 0u;
    }

    uint32_t pending_sqes() const noexcept {
        return unflushed_tail_ - unflushed_head_;
    }

    // Acquires an SQE slot in user-space memory (0 syscalls); automatically
    // flushes pending SQEs to the kernel if the SQ ring is currently full.
    uring_abi::Sqe* get_sqe() noexcept {
        if (!ready_) return nullptr;
        const uint32_t cap = *view_.sq_entries;
        uint32_t khead = __atomic_load_n(view_.sq_head, __ATOMIC_ACQUIRE);
        if (unflushed_tail_ - khead >= cap) {
            if (submit() < 0) return nullptr;
            khead = __atomic_load_n(view_.sq_head, __ATOMIC_ACQUIRE);
            if (unflushed_tail_ - khead >= cap) return nullptr;
        }
        const uint32_t mask = *view_.sq_mask;
        const uint32_t slot = unflushed_tail_ & mask;
        ++unflushed_tail_;
        uring_abi::Sqe* sqe = &view_.sqes[slot];
        std::memset(sqe, 0, sizeof(*sqe));
        return sqe;
    }

    bool prep_read(int fd, void* buf, uint32_t len, uint64_t user_data,
                   uint64_t offset = UINT64_MAX) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpRead;
        s->fd = fd;
        s->off = offset;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buf));
        s->len = len;
        s->user_data = user_data;
        return true;
    }

    bool prep_readv(int fd, const struct iovec* iov, uint32_t iovcnt,
                    uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpReadv;
        s->fd = fd;
        s->off = UINT64_MAX;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(iov));
        s->len = iovcnt;
        s->user_data = user_data;
        return true;
    }

    bool prep_writev(int fd, const struct iovec* iov, uint32_t iovcnt,
                     uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpWritev;
        s->fd = fd;
        s->off = UINT64_MAX;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(iov));
        s->len = iovcnt;
        s->user_data = user_data;
        return true;
    }

    bool prep_recv(int fd, void* buf, uint32_t len, int msg_flags,
                   uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpRecv;
        s->fd = fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buf));
        s->len = len;
        s->op_flags = static_cast<uint32_t>(msg_flags);
        s->user_data = user_data;
        return true;
    }

    bool prep_recvmsg(int fd, struct msghdr* msg, int msg_flags,
                      uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpRecvmsg;
        s->fd = fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(msg));
        s->len = 1;
        s->op_flags = static_cast<uint32_t>(msg_flags);
        s->user_data = user_data;
        return true;
    }

    bool prep_send(int fd, const void* buf, uint32_t len, int msg_flags,
                   uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpSend;
        s->fd = fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buf));
        s->len = len;
        s->op_flags = static_cast<uint32_t>(msg_flags);
        s->user_data = user_data;
        return true;
    }

    bool prep_sendmsg(int fd, const struct msghdr* msg, int msg_flags,
                      uint64_t user_data, bool zero_copy = false) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = (zero_copy && zc_supported_) ? uring_abi::kOpSendmsgZc
                                                 : uring_abi::kOpSendmsg;
        s->fd = fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(msg));
        s->len = 1;
        s->op_flags = static_cast<uint32_t>(msg_flags);
        s->user_data = user_data;
        return true;
    }

    bool prep_poll_add(int fd, uint32_t poll_mask,
                       uint64_t user_data, bool multishot = false) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpPollAdd;
        s->fd = fd;
        s->op_flags = poll_mask;
        s->len = (multishot && poll_multi_supported_) ? uring_abi::kPollAddMulti : 0u;
        s->user_data = user_data;
        return true;
    }

    bool prep_poll_remove(uint64_t target_user_data,
                          uint64_t req_user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpPollRemove;
        s->fd = -1;
        s->addr = target_user_data;
        s->user_data = req_user_data;
        return true;
    }

    bool prep_poll_add_fixed(int fd, int fixed_idx, uint32_t poll_mask,
                             uint64_t user_data, bool multishot = false) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpPollAdd;
        s->flags = (fixed_idx >= 0) ? uring_abi::kSqeFixedFile : 0u;
        s->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        s->op_flags = poll_mask;
        s->len = (multishot && poll_multi_supported_) ? uring_abi::kPollAddMulti
                                                      : 0u;
        s->user_data = user_data;
        return true;
    }

    bool prep_cancel_ud(uint64_t target_user_data,
                        uint64_t req_user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpAsyncCancel;
        s->addr = target_user_data;
        s->user_data = req_user_data;
        return true;
    }

    bool prep_recv_multishot(int fd, int fixed_idx, uint64_t user_data) noexcept {
        if (!pbuf_ready()) return false;
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpRecv;
        s->flags = static_cast<uint8_t>(
            uring_abi::kSqeBufferSelect |
            ((fixed_idx >= 0) ? uring_abi::kSqeFixedFile : 0u));
        s->ioprio = static_cast<uint16_t>(uring_abi::kRecvMultishot |
                                          uring_abi::kRecvSendPollFirst);
        s->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        s->addr = 0;
        s->len = 0;
        s->buf_index = backend_.pbuf_bgid();
        s->user_data = user_data;
        return true;
    }

    bool prep_recvmsg_multishot(int fd, int fixed_idx,
                                const struct msghdr* tpl_msg,
                                uint64_t user_data) noexcept {
        if (!pbuf_ready() || !tpl_msg) return false;
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpRecvmsg;
        s->flags = static_cast<uint8_t>(
            uring_abi::kSqeBufferSelect |
            ((fixed_idx >= 0) ? uring_abi::kSqeFixedFile : 0u));
        s->ioprio = static_cast<uint16_t>(uring_abi::kRecvMultishot |
                                          uring_abi::kRecvSendPollFirst);
        s->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tpl_msg));
        s->len = 1;
        s->buf_index = backend_.pbuf_bgid();
        s->user_data = user_data;
        return true;
    }

    bool prep_writev_fixed(int fd, int fixed_idx, const struct iovec* iov,
                           uint32_t iovcnt, uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpWritev;
        s->flags = (fixed_idx >= 0) ? uring_abi::kSqeFixedFile : 0u;
        s->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        s->off = UINT64_MAX;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(iov));
        s->len = iovcnt;
        s->user_data = user_data;
        return true;
    }

    bool prep_send_fixed(int fd, int fixed_idx, const void* buf, uint32_t len,
                         int msg_flags, uint64_t user_data) noexcept {
        uring_abi::Sqe* s = get_sqe();
        if (!s) return false;
        s->opcode = uring_abi::kOpSend;
        s->flags = (fixed_idx >= 0) ? uring_abi::kSqeFixedFile : 0u;
        s->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        s->addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buf));
        s->len = len;
        s->op_flags = static_cast<uint32_t>(msg_flags);
        s->user_data = user_data;
        return true;
    }

    int submit() noexcept {
        if (!ready_) return -EBADF;
        const uint32_t to_sub = publish_sq_locked();
        if (to_sub == 0) return 0;
        return backend_.enter(to_sub, 0, 0, nullptr, 0);
    }

    // Submits all queued SQEs and waits for at least 1 CQE (or `wait_ns`
    // timeout; `wait_ns < 0` waits indefinitely, `wait_ns == 0` polls non-blocking).
    int submit_and_wait_ns(int64_t wait_ns) noexcept {
        if (!ready_) return -EBADF;
        if (cqe_ready()) {
            const uint32_t to_sub = publish_sq_locked();
            return (to_sub > 0) ? backend_.enter(to_sub, 0, 0, nullptr, 0) : 0;
        }
        if (wait_ns == 0) {
            const uint32_t to_sub = publish_sq_locked();
            return backend_.enter(to_sub, 0, uring_abi::kEnterGetevents,
                                  nullptr, 0);
        }
        if (wait_ns < 0) {
            const uint32_t to_sub = publish_sq_locked();
            return backend_.enter(to_sub, 1, uring_abi::kEnterGetevents,
                                  nullptr, 0);
        }
        if ((view_.features & uring_abi::kFeatExtArg) != 0) {
            uring_abi::KernelTimespec64 kts{
                wait_ns / 1'000'000'000LL,
                static_cast<long long>(wait_ns % 1'000'000'000LL)};
            uring_abi::GeteventsArg ga{};
            ga.ts = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&kts));
            const uint32_t to_sub = publish_sq_locked();
            return backend_.enter(
                to_sub, 1,
                uring_abi::kEnterGetevents | uring_abi::kEnterExtArg, &ga,
                sizeof(ga));
        }

        // Fallback for Linux 5.4..5.10 without `IORING_FEAT_EXT_ARG`.
        timeout_kts_.tv_sec = wait_ns / 1'000'000'000LL;
        timeout_kts_.tv_nsec =
            static_cast<long long>(wait_ns % 1'000'000'000LL);
        if (uring_abi::Sqe* tsqe = get_sqe()) {
            tsqe->opcode = uring_abi::kOpTimeout;
            tsqe->fd = -1;
            tsqe->addr = static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(&timeout_kts_));
            tsqe->len = 1;
            tsqe->off = 1;
            tsqe->user_data = uring_abi::kInternalTimeoutUserData;
        }
        const uint32_t to_sub = publish_sq_locked();
        return backend_.enter(to_sub, 1, uring_abi::kEnterGetevents, nullptr,
                              0);
    }

    // Submits all queued SQEs and blocks until `expected` non-notification
    // primary CQEs have been processed by `on_primary_cqe(const Cqe&)`.
    // Any interleaved `UringZcSlabTable` notifications are routed to `on_other_cqe`.
    template <typename PrimaryPredFn, typename PrimaryHandleFn,
              typename OtherHandleFn>
    bool submit_and_drain_matching(size_t expected, PrimaryPredFn&& is_target,
                                   PrimaryHandleFn&& on_target,
                                   OtherHandleFn&& on_other) noexcept {
        if (!ready_) return false;
        uint32_t to_sub = publish_sq_locked();
        size_t got = 0;
        while (got < expected) {
            for_each_cqe([&](const uring_abi::Cqe& cqe) noexcept {
                if (is_target(cqe)) {
                    on_target(cqe);
                    ++got;
                } else {
                    on_other(cqe);
                }
            });
            if (got >= expected) break;
            const uint32_t need = static_cast<uint32_t>(expected - got);
            const int rc = backend_.enter(to_sub, need,
                                          uring_abi::kEnterGetevents, nullptr,
                                          0);
            to_sub = 0;
            if (rc < 0 && errno != ETIME) {
                return false;
            }
        }
        return true;
    }

    bool cqe_ready() const noexcept {
        if (!ready_) return false;
        return __atomic_load_n(view_.cq_tail, __ATOMIC_ACQUIRE) !=
               __atomic_load_n(view_.cq_head, __ATOMIC_RELAXED);
    }

    template <typename Fn>
    size_t for_each_cqe(Fn&& fn) noexcept {
        if (!ready_) return 0;
        uint32_t head = __atomic_load_n(view_.cq_head, __ATOMIC_RELAXED);
        const uint32_t tail = __atomic_load_n(view_.cq_tail, __ATOMIC_ACQUIRE);
        if (head == tail) return 0;
        const uint32_t mask = *view_.cq_mask;
        size_t count = 0;
        while (head != tail) {
            const uring_abi::Cqe cqe = view_.cqes[head & mask];
            ++head;
            if (cqe.user_data == uring_abi::kInternalTimeoutUserData) {
                continue;
            }
            ++count;
            fn(cqe);
        }
        __atomic_store_n(view_.cq_head, head, __ATOMIC_RELEASE);
        if (pending_sqes() > 0) {
            (void)submit();
        }
        backend_.commit_pbuf_tail();
        return count;
    }

    bool pop_cqe(uring_abi::Cqe& out) noexcept {
        if (!ready_) return false;
        uint32_t head = __atomic_load_n(view_.cq_head, __ATOMIC_RELAXED);
        const uint32_t tail = __atomic_load_n(view_.cq_tail, __ATOMIC_ACQUIRE);
        while (head != tail) {
            out = view_.cqes[head & *view_.cq_mask];
            ++head;
            __atomic_store_n(view_.cq_head, head, __ATOMIC_RELEASE);
            if (out.user_data == uring_abi::kInternalTimeoutUserData) {
                continue;
            }
            return true;
        }
        return false;
    }

private:
    uint32_t publish_sq_locked() noexcept {
        const uint32_t count = unflushed_tail_ - unflushed_head_;
        if (count == 0) return 0;
        const uint32_t mask = *view_.sq_mask;
        uint32_t ktail = __atomic_load_n(view_.sq_tail, __ATOMIC_RELAXED);
        for (uint32_t it = unflushed_head_; it != unflushed_tail_;
             ++it, ++ktail) {
            view_.sq_array[ktail & mask] = it & mask;
        }
        __atomic_store_n(view_.sq_tail, ktail, __ATOMIC_RELEASE);
        unflushed_head_ = unflushed_tail_;
        return count;
    }

    Backend backend_{};
    uring_abi::RingView view_{};
    uring_abi::KernelTimespec64 timeout_kts_{};
    uint32_t unflushed_head_{0};
    uint32_t unflushed_tail_{0};
    bool ready_{false};
    bool zc_supported_{true};
    bool poll_multi_supported_{true};
    bool recv_multi_supported_{true};
};

#if KERLICO_HAS_LINUX_IO_URING
using LinuxIoUring = IoUringEngine<LinuxSyscallUringBackend>;
#endif
using SimIoUring = IoUringEngine<PosixSimUringBackend>;

}  // namespace kerlico::mieru
