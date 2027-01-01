#pragma once

/// Self-contained 64-bit fixed-point user-space BBRv3 congestion controller,
/// Kathleen Nichols O(1) 3-slot windowed max filter, ACK-aggregation estimator,
/// high-loss inflight_hi envelope, and packet pacer for Mieru UDP sessions.
///
/// Operates purely in user space (independent of VPS kernel TCP_CONGESTION /
/// sysctl configuration) so lossy cross-border UDP links sustain bottleneck
/// bandwidth without CUBIC-style halving on random loss, while bounding
/// standing queue buildup on shallow-buffer routers.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace kerlico::mieru {

// Kathleen Nichols' O(1) 3-sample windowed max filter (Linux lib/win_minmax.c).
class WindowedMaxFilter {
public:
    void reset() noexcept { s_[0] = s_[1] = s_[2] = Sample{}; }

    uint64_t get() const noexcept { return s_[0].val; }
    bool valid() const noexcept { return s_[0].valid; }

    void update(uint64_t win_len, uint64_t round_now, uint64_t meas) noexcept {
        const Sample sample{round_now, meas, true};
        if (!s_[0].valid || meas >= s_[0].val ||
            round_now - s_[2].time > win_len) {
            s_[0] = s_[1] = s_[2] = sample;
            return;
        }
        if (meas >= s_[1].val) {
            s_[1] = s_[2] = sample;
        } else if (meas >= s_[2].val) {
            s_[2] = sample;
        }

        const uint64_t dt1 = round_now - s_[0].time;
        if (dt1 > win_len) {
            s_[0] = s_[1];
            s_[1] = s_[2];
            s_[2] = sample;
            if (round_now - s_[0].time > win_len) {
                s_[0] = s_[1];
                s_[1] = s_[2];
            }
            return;
        }
        if (s_[1].time == s_[0].time && dt1 > win_len / 4) {
            s_[2] = s_[1] = sample;
            return;
        }
        if (s_[2].time == s_[1].time && round_now - s_[1].time > win_len / 2) {
            s_[2] = sample;
        }
    }

private:
    struct Sample {
        uint64_t time{0};
        uint64_t val{0};
        bool valid{false};
    };
    Sample s_[3]{};
};

class UdpBbr {
public:
    enum class State : uint8_t {
        Startup = 0,
        Drain = 1,
        ProbeBW = 2,
        ProbeRTT = 3,
    };

    struct SendStamp {
        uint64_t delivered_bytes{0};
        std::chrono::steady_clock::time_point delivered_time{};
        std::chrono::steady_clock::time_point sent_at{};
        bool is_app_limited{false};
    };

    // Fixed-point gain scale = 1024 (2^10) for branchless integer arithmetic.
    static constexpr uint64_t kGainScale = 1024;
    static constexpr uint64_t kStartupGainFp = 2954;   // 2.885 * 1024
    static constexpr uint64_t kDrainGainFp = 355;      // (1 / 2.885) * 1024
    static constexpr uint64_t kCwndGainFp = 2048;      // 2.0 * 1024
    static constexpr uint64_t kPacingMarginPermille = 990; // 0.99

    static constexpr double kStartupGain = 2.885;
    static constexpr double kDrainGain = 1.0 / 2.885;
    static constexpr double kCwndGain = 2.0;
    static constexpr size_t kMinCwndSegs = 4;
    static constexpr size_t kInitialCwndSegs = 32;
    static constexpr size_t kMaxCwndSegs = 4096;
    static constexpr uint64_t kBwWindowRounds = 10;

    static constexpr uint64_t kMinPacingBpsU64 = 64ULL * 1024ULL;
    static constexpr uint64_t kInitialPacingBpsU64 = 4ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t kMaxPacingBpsU64 = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    static constexpr double kMinPacingBps = static_cast<double>(kMinPacingBpsU64);
    static constexpr double kInitialPacingBps = static_cast<double>(kInitialPacingBpsU64);
    static constexpr double kMaxPacingBps = static_cast<double>(kMaxPacingBpsU64);

    static constexpr auto kMinRttExpiry = std::chrono::seconds(10);
    static constexpr auto kProbeRttDuration = std::chrono::milliseconds(200);
    static constexpr auto kMaxPacingLead = std::chrono::milliseconds(50);

    explicit UdpBbr(size_t mss = 1280) noexcept
        : mss_(std::max<size_t>(512, mss)) {}

    void set_mss(size_t mss) noexcept {
        mss_ = std::max<size_t>(512, mss);
    }

    State state() const noexcept { return state_; }
    uint64_t round_count() const noexcept { return round_count_; }
    bool has_bandwidth_sample() const noexcept { return max_bw_.valid(); }
    bool has_min_rtt() const noexcept { return has_min_rtt_; }
    int64_t min_rtt_us() const noexcept { return min_rtt_us_; }
    size_t extra_acked_bytes() const noexcept {
        return std::max(extra_acked_[0], extra_acked_[1]);
    }
    size_t inflight_hi_bytes() const noexcept { return inflight_hi_; }

    uint64_t btl_bw_bps_u64() const noexcept {
        if (!max_bw_.valid()) return kInitialPacingBpsU64;
        uint64_t bw = max_bw_.get();
        return (bw > 0) ? std::clamp(bw, kMinPacingBpsU64, kMaxPacingBpsU64)
                        : kInitialPacingBpsU64;
    }

    double btl_bw_bps() const noexcept {
        return static_cast<double>(btl_bw_bps_u64());
    }

    uint64_t pacing_gain_fp() const noexcept {
        // BBRv3 ProbeBW cycle gains: UP (1.25), DOWN (0.90), CRUISE x6 (1.0)
        static constexpr uint64_t kProbeGainsFp[8] = {
            1280, 922, 1024, 1024, 1024, 1024, 1024, 1024
        };
        switch (state_) {
            case State::Startup:
                return kStartupGainFp;
            case State::Drain:
                return kDrainGainFp;
            case State::ProbeBW:
                return kProbeGainsFp[cycle_index_ & 7u];
            case State::ProbeRTT:
                return kGainScale;
        }
        return kGainScale;
    }

    double pacing_gain() const noexcept {
        return static_cast<double>(pacing_gain_fp()) / static_cast<double>(kGainScale);
    }

    uint64_t pacing_rate_bps_u64() const noexcept {
        // Use 128-bit intermediate to avoid any uint64 overflow at multi-Gbps rates.
        const unsigned __int128 num =
            static_cast<unsigned __int128>(btl_bw_bps_u64()) *
            pacing_gain_fp() * kPacingMarginPermille;
        const uint64_t rate = static_cast<uint64_t>(num / (kGainScale * 1000ULL));
        return std::clamp(rate, kMinPacingBpsU64, kMaxPacingBpsU64);
    }

    double pacing_rate_bps() const noexcept {
        return static_cast<double>(pacing_rate_bps_u64());
    }

    size_t bdp_bytes() const noexcept {
        if (!max_bw_.valid() || !has_min_rtt_) return kInitialCwndSegs * mss_;
        const unsigned __int128 prod =
            static_cast<unsigned __int128>(btl_bw_bps_u64()) *
            static_cast<uint64_t>(std::max<int64_t>(0, min_rtt_us_));
        const uint64_t bdp = static_cast<uint64_t>(prod / 1'000'000ULL);
        const uint64_t max_bytes =
            static_cast<uint64_t>(kMaxCwndSegs) * static_cast<uint64_t>(mss_);
        return static_cast<size_t>(std::min(bdp, max_bytes));
    }

    size_t cwnd_bytes() const noexcept {
        const size_t min_bytes = kMinCwndSegs * mss_;
        if (state_ == State::ProbeRTT || consec_timeouts_ >= 4) {
            return min_bytes;
        }
        if (!max_bw_.valid() || !has_min_rtt_) {
            return kInitialCwndSegs * mss_;
        }
        const size_t bdp = bdp_bytes();
        const size_t max_bytes = kMaxCwndSegs * mss_;
        // BBRv3 target cwnd = cwnd_gain * BDP + min(extra_acked, 1.5 * BDP),
        // bounded by high-loss envelope `inflight_hi_` when active.
        size_t target = static_cast<size_t>(
            (static_cast<uint64_t>(bdp) * kCwndGainFp) / kGainScale);
        const size_t aggr_bonus = std::min(extra_acked_bytes(), bdp + bdp / 2);
        target = std::min(max_bytes, target + aggr_bonus);
        if (inflight_hi_ < max_bytes) {
            // Apply BBRv3 0.85 headroom below inflight_hi when not probing UP.
            size_t cap = inflight_hi_;
            if (state_ != State::ProbeBW || (cycle_index_ & 7u) != 0) {
                const size_t headroom = static_cast<size_t>(
                    (static_cast<uint64_t>(inflight_hi_) * 85ULL) / 100ULL);
                cap = std::max(bdp + 2 * mss_, headroom);
            }
            target = std::min(target, cap);
        }
        return std::clamp(target, min_bytes, max_bytes);
    }

    size_t cwnd_segments() const noexcept {
        return std::clamp(cwnd_bytes() / mss_, kMinCwndSegs, kMaxCwndSegs);
    }

    // Computes RACK-TLP Probe Timeout (PTO) in microseconds for tail loss probing.
    int64_t tlp_pto_us(int64_t srtt_us, int64_t rttvar_us,
                       bool single_inflight) const noexcept {
        const int64_t base = std::clamp<int64_t>(
            (srtt_us > 0) ? srtt_us : min_rtt_us_, 0, 10'000'000);
        const int64_t var = std::clamp<int64_t>(rttvar_us, 0, 10'000'000);
        int64_t pto = (base * 3) / 2;
        if (single_inflight) {
            pto = std::max(pto, base + 2 * var + 2'000);
        } else {
            pto += 1'000;
        }
        return std::clamp<int64_t>(pto, 12'000, 200'000);
    }

    SendStamp on_send(std::chrono::steady_clock::time_point now,
                      size_t inflight_bytes, size_t wire_bytes = 0) noexcept {
        if (delivered_time_ == std::chrono::steady_clock::time_point{}) {
            delivered_time_ = now;
        }
        round_sent_bytes_ += (wire_bytes > 0) ? wire_bytes : mss_;
        SendStamp stamp;
        stamp.delivered_bytes = delivered_bytes_;
        stamp.delivered_time = delivered_time_;
        stamp.sent_at = now;
        stamp.is_app_limited = (inflight_bytes < cwnd_bytes() / 2);
        return stamp;
    }

    std::chrono::steady_clock::time_point peek_next_send_time() const noexcept {
        return next_send_time_;
    }

    std::chrono::steady_clock::time_point reserve_pacing_slot(
        std::chrono::steady_clock::time_point now, size_t wire_bytes) noexcept {
        if (next_send_time_ < now) {
            next_send_time_ = now;
        }
        const auto send_at = std::min(next_send_time_, now + kMaxPacingLead);
        const uint64_t rate = pacing_rate_bps_u64();
        const unsigned __int128 raw_us =
            (static_cast<unsigned __int128>(wire_bytes) * 1'000'000ULL) / rate;
        const int64_t spacing_us = static_cast<int64_t>(
            std::min<unsigned __int128>(raw_us, 1'000'000ULL));
        next_send_time_ = std::min(
            send_at + std::chrono::microseconds(spacing_us),
            now + kMaxPacingLead);
        return send_at;
    }

    void on_ack(std::chrono::steady_clock::time_point now, size_t acked_bytes,
                const SendStamp& latest_stamp, int64_t sample_rtt_us,
                size_t inflight_bytes) noexcept {
        if (acked_bytes == 0) return;
        consec_timeouts_ = 0;

        update_ack_aggregation(now, acked_bytes);

        delivered_bytes_ += acked_bytes;
        delivered_time_ = now;

        bool round_start = false;
        if (latest_stamp.delivered_bytes >= next_round_delivered_) {
            evaluate_round_loss_envelope(inflight_bytes + acked_bytes);
            ++round_count_;
            next_round_delivered_ = delivered_bytes_;
            round_sent_bytes_ = 0;
            round_lost_bytes_ = 0;
            round_start = true;
        }

        // Fixed-point BBR delivery-rate estimator.
        const uint64_t delta_bytes =
            (delivered_bytes_ > latest_stamp.delivered_bytes)
                ? (delivered_bytes_ - latest_stamp.delivered_bytes)
                : 0ULL;
        int64_t ack_elapsed_us = 0;
        if (latest_stamp.delivered_time != std::chrono::steady_clock::time_point{}) {
            ack_elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                 now - latest_stamp.delivered_time)
                                 .count();
        }
        int64_t send_elapsed_us = 0;
        if (latest_stamp.sent_at != std::chrono::steady_clock::time_point{}) {
            send_elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                  now - latest_stamp.sent_at)
                                  .count();
        }
        const int64_t interval_us =
            std::max<int64_t>({ack_elapsed_us, send_elapsed_us, 100});
        if (delta_bytes > 0) {
            const unsigned __int128 num =
                static_cast<unsigned __int128>(delta_bytes) * 1'000'000ULL;
            uint64_t rate_bps =
                static_cast<uint64_t>(num / static_cast<uint64_t>(interval_us));
            rate_bps = std::clamp(rate_bps, kMinPacingBpsU64, kMaxPacingBpsU64);
            if (!latest_stamp.is_app_limited || !max_bw_.valid() ||
                rate_bps >= btl_bw_bps_u64()) {
                max_bw_.update(kBwWindowRounds, round_count_, rate_bps);
            }
        }

        // BBRv3 ProbeBW_UP inflight_hi exponential probing when pipeline fills ceiling.
        if (inflight_hi_ < kMaxCwndSegs * mss_ && state_ == State::ProbeBW &&
            (cycle_index_ & 7u) == 0 &&
            static_cast<uint64_t>(inflight_bytes + acked_bytes) * 10ULL >=
                static_cast<uint64_t>(inflight_hi_) * 9ULL) {
            inflight_hi_ = std::min(kMaxCwndSegs * mss_,
                                    inflight_hi_ + probe_up_cnt_ * mss_);
            if (probe_up_cnt_ < 64) probe_up_cnt_ <<= 1;
        }

        // Update windowed min_rtt (10s expiry). Negative sample_rtt_us indicates
        // an acknowledgment without a fresh RTT measurement (Karn's rule);
        // 0 us sub-microsecond loopback samples clamp to the 500 us floor.
        const bool rtt_expired = has_min_rtt_ && (now - min_rtt_stamp_ >= kMinRttExpiry);
        if (sample_rtt_us >= 0) {
            const int64_t clamped_rtt =
                std::clamp<int64_t>(sample_rtt_us, 500, 10'000'000);
            if (!has_min_rtt_ || clamped_rtt <= min_rtt_us_ || rtt_expired) {
                min_rtt_us_ = clamped_rtt;
                min_rtt_stamp_ = now;
                has_min_rtt_ = true;
            }
        }

        // BBRv3 state machine transitions.
        if (state_ == State::Startup) {
            if (round_start) {
                const uint64_t bw = btl_bw_bps_u64();
                if (bw * 4 >= full_bw_ * 5) {  // bw >= full_bw * 1.25
                    full_bw_ = bw;
                    full_bw_count_ = 0;
                } else {
                    ++full_bw_count_;
                    if (full_bw_count_ >= 3) {
                        state_ = State::Drain;
                        drain_rounds_ = 0;
                    }
                }
            }
        } else if (state_ == State::Drain) {
            if (round_start) ++drain_rounds_;
            if (inflight_bytes <= bdp_bytes() || drain_rounds_ >= 2) {
                state_ = State::ProbeBW;
                cycle_index_ = 2;  // Enter CRUISE first after draining queue
                cycle_stamp_ = now;
            }
        } else if (state_ == State::ProbeBW) {
            const auto phase_dur = std::max(
                std::chrono::microseconds(has_min_rtt_ ? min_rtt_us_ : 20'000),
                std::chrono::microseconds(10'000));
            if (now - cycle_stamp_ >= phase_dur) {
                cycle_index_ = (cycle_index_ + 1) & 7u;
                cycle_stamp_ = now;
                if (cycle_index_ == 0) probe_up_cnt_ = 1;
            }
        } else if (state_ == State::ProbeRTT) {
            if (now >= probe_rtt_done_stamp_) {
                min_rtt_stamp_ = now;
                state_ = State::ProbeBW;
                cycle_index_ = 0;
                probe_up_cnt_ = 1;
                cycle_stamp_ = now;
            }
        }

        if (state_ == State::ProbeBW && rtt_expired) {
            state_ = State::ProbeRTT;
            probe_rtt_done_stamp_ = now + kProbeRttDuration;
        }
    }

    // Random / isolated loss MUST NOT halve cwnd or btl_bw; BBRv3 only updates
    // `inflight_hi_` at round boundaries when sustained loss rate > 5% with full pipe.
    void on_loss(size_t lost_wire_bytes = 0) noexcept {
        if (lost_wire_bytes > 0) {
            round_lost_bytes_ += lost_wire_bytes;
        }
    }

    void on_timeout() noexcept {
        if (consec_timeouts_ < 255) ++consec_timeouts_;
    }

private:
    void update_ack_aggregation(std::chrono::steady_clock::time_point now,
                                size_t acked_bytes) noexcept {
        if (!max_bw_.valid()) return;
        if (ack_epoch_time_ == std::chrono::steady_clock::time_point{}) {
            ack_epoch_time_ = now;
            ack_epoch_acked_ = acked_bytes;
            return;
        }
        const int64_t dt_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                  now - ack_epoch_time_)
                                  .count();
        if (dt_us <= 0) {
            ack_epoch_acked_ += acked_bytes;
        } else {
            const uint64_t expected = static_cast<uint64_t>(
                (static_cast<unsigned __int128>(btl_bw_bps_u64()) *
                 static_cast<uint64_t>(dt_us)) /
                1'000'000ULL);
            if (ack_epoch_acked_ <= expected) {
                ack_epoch_time_ = now;
                ack_epoch_acked_ = acked_bytes;
                return;
            }
            ack_epoch_acked_ += acked_bytes;
            const size_t extra = static_cast<size_t>(ack_epoch_acked_ - expected);
            if (round_count_ - extra_acked_round_ >= 4) {
                extra_acked_idx_ ^= 1u;
                extra_acked_[extra_acked_idx_] = 0;
                extra_acked_round_ = round_count_;
            }
            if (extra > extra_acked_[extra_acked_idx_]) {
                extra_acked_[extra_acked_idx_] = extra;
            }
        }
    }

    void evaluate_round_loss_envelope(size_t sample_inflight) noexcept {
        if (round_lost_bytes_ == 0 || round_sent_bytes_ < 16 * mss_) return;
        // Tolerate up to 5% random cross-border loss without touching inflight_hi.
        if (round_lost_bytes_ > round_sent_bytes_ / 20ULL &&
            sample_inflight > bdp_bytes() + 4 * mss_) {
            const size_t floor_hi = std::max(kMinCwndSegs * mss_, (bdp_bytes() * 6) / 5);
            const size_t reduced = static_cast<size_t>(
                (static_cast<uint64_t>(sample_inflight) * 85ULL) / 100ULL);
            inflight_hi_ = std::max(floor_hi, reduced);
            probe_up_cnt_ = 1;
        }
    }

    size_t mss_{1280};
    State state_{State::Startup};
    uint64_t delivered_bytes_{0};
    std::chrono::steady_clock::time_point delivered_time_{};
    uint64_t round_count_{0};
    uint64_t next_round_delivered_{0};

    WindowedMaxFilter max_bw_{};
    uint64_t full_bw_{0};
    uint8_t full_bw_count_{0};
    uint8_t drain_rounds_{0};

    // BBRv3 ACK aggregation & shallow-buffer loss headroom state.
    std::chrono::steady_clock::time_point ack_epoch_time_{};
    uint64_t ack_epoch_acked_{0};
    uint64_t extra_acked_round_{0};
    size_t extra_acked_[2]{0, 0};
    uint8_t extra_acked_idx_{0};

    uint64_t round_sent_bytes_{0};
    uint64_t round_lost_bytes_{0};
    size_t inflight_hi_{SIZE_MAX};
    size_t probe_up_cnt_{1};

    bool has_min_rtt_{false};
    int64_t min_rtt_us_{20'000};
    std::chrono::steady_clock::time_point min_rtt_stamp_{};

    uint8_t cycle_index_{0};
    std::chrono::steady_clock::time_point cycle_stamp_{};
    std::chrono::steady_clock::time_point probe_rtt_done_stamp_{};

    std::chrono::steady_clock::time_point next_send_time_{};
    uint8_t consec_timeouts_{0};
};

}  // namespace kerlico::mieru
