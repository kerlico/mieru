#pragma once

/// Self-contained user-space BBR congestion controller and packet pacer for
/// Mieru UDP sessions. Operates purely in user space (independent of VPS
/// kernel TCP_CONGESTION / sysctl configuration) so lossy cross-border UDP
/// links sustain bottleneck bandwidth without CUBIC-style halving on loss.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace kerlico::mieru {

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

    static constexpr double kStartupGain = 2.885;
    static constexpr double kDrainGain = 1.0 / 2.885;
    static constexpr double kCwndGain = 2.0;
    static constexpr size_t kMinCwndSegs = 4;
    static constexpr size_t kInitialCwndSegs = 32;
    static constexpr size_t kMaxCwndSegs = 4096;
    static constexpr size_t kBwWindowRounds = 10;
    static constexpr double kMinPacingBps = 64.0 * 1024.0;             // 64 KiB/s floor
    static constexpr double kInitialPacingBps = 4.0 * 1024.0 * 1024.0; // 4 MiB/s startup
    static constexpr double kMaxPacingBps = 2.0 * 1024.0 * 1024.0 * 1024.0;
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
    bool has_bandwidth_sample() const noexcept { return has_bw_; }
    bool has_min_rtt() const noexcept { return has_min_rtt_; }
    int64_t min_rtt_us() const noexcept { return min_rtt_us_; }

    double btl_bw_bps() const noexcept {
        if (!has_bw_) return kInitialPacingBps;
        double best = 0.0;
        for (const auto& entry : bw_window_) {
            if (entry.valid && (round_count_ - entry.round) <= kBwWindowRounds) {
                if (entry.bps > best) best = entry.bps;
            }
        }
        return (best > 0.0) ? std::clamp(best, kMinPacingBps, kMaxPacingBps)
                            : kInitialPacingBps;
    }

    double pacing_gain() const noexcept {
        static constexpr double kProbeGains[8] = {1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0};
        switch (state_) {
            case State::Startup:
                return kStartupGain;
            case State::Drain:
                return kDrainGain;
            case State::ProbeBW:
                return kProbeGains[cycle_index_ & 7u];
            case State::ProbeRTT:
                return 1.0;
        }
        return 1.0;
    }

    double pacing_rate_bps() const noexcept {
        double rate = btl_bw_bps() * pacing_gain() * 0.99;
        return std::clamp(rate, kMinPacingBps, kMaxPacingBps);
    }

    size_t bdp_bytes() const noexcept {
        if (!has_bw_ || !has_min_rtt_) return kInitialCwndSegs * mss_;
        double bdp = btl_bw_bps() * (static_cast<double>(min_rtt_us_) / 1'000'000.0);
        double max_bytes = static_cast<double>(kMaxCwndSegs) * static_cast<double>(mss_);
        if (bdp > max_bytes) bdp = max_bytes;
        if (bdp < 0.0) bdp = 0.0;
        return static_cast<size_t>(bdp);
    }

    size_t cwnd_bytes() const noexcept {
        if (state_ == State::ProbeRTT || consec_timeouts_ >= 4) {
            return kMinCwndSegs * mss_;
        }
        if (!has_bw_ || !has_min_rtt_) {
            return kInitialCwndSegs * mss_;
        }
        double target = static_cast<double>(bdp_bytes()) * kCwndGain;
        size_t min_bytes = kMinCwndSegs * mss_;
        size_t max_bytes = kMaxCwndSegs * mss_;
        if (target < static_cast<double>(min_bytes)) return min_bytes;
        if (target > static_cast<double>(max_bytes)) return max_bytes;
        return static_cast<size_t>(target);
    }

    size_t cwnd_segments() const noexcept {
        return std::clamp(cwnd_bytes() / mss_, kMinCwndSegs, kMaxCwndSegs);
    }

    // Called when transmitting a fresh data segment; returns metadata to store
    // on the Flight for accurate delivery-rate measurement upon ACK.
    SendStamp on_send(std::chrono::steady_clock::time_point now, size_t inflight_bytes) noexcept {
        if (delivered_time_ == std::chrono::steady_clock::time_point{}) {
            delivered_time_ = now;
        }
        SendStamp stamp;
        stamp.delivered_bytes = delivered_bytes_;
        stamp.delivered_time = delivered_time_;
        stamp.sent_at = now;
        stamp.is_app_limited = (inflight_bytes < cwnd_bytes() / 2);
        return stamp;
    }

    // Reserves the next paced send timestamp for a data packet of `wire_bytes`.
    // Control packets (ACK, Open, Close) and retransmissions should NOT be paced.
    std::chrono::steady_clock::time_point reserve_pacing_slot(
        std::chrono::steady_clock::time_point now, size_t wire_bytes) noexcept {
        if (next_send_time_ < now) {
            next_send_time_ = now;
        }
        const auto send_at = std::min(next_send_time_, now + kMaxPacingLead);
        const double rate = pacing_rate_bps();
        const int64_t spacing_us =
            static_cast<int64_t>((static_cast<double>(wire_bytes) * 1'000'000.0) / rate);
        next_send_time_ =
            std::min(send_at + std::chrono::microseconds(std::max<int64_t>(0, spacing_us)),
                     now + kMaxPacingLead);
        return send_at;
    }

    // Updates BBR delivery rate, min_rtt, and state machine when cumulative ACKs
    // acknowledge `acked_bytes` up to `latest_stamp`.
    void on_ack(std::chrono::steady_clock::time_point now, size_t acked_bytes,
                const SendStamp& latest_stamp, int64_t sample_rtt_us,
                size_t inflight_bytes) noexcept {
        if (acked_bytes == 0) return;
        consec_timeouts_ = 0;

        delivered_bytes_ += acked_bytes;
        delivered_time_ = now;

        bool round_start = false;
        if (latest_stamp.delivered_bytes >= next_round_delivered_) {
            ++round_count_;
            next_round_delivered_ = delivered_bytes_;
            round_start = true;
        }

        // Delivery-rate sample (BBRv1/v2 delivery-rate estimator).
        const uint64_t delta_bytes = delivered_bytes_ - latest_stamp.delivered_bytes;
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
        int64_t interval_us = std::max<int64_t>({ack_elapsed_us, send_elapsed_us, 100});
        if (delta_bytes > 0) {
            double rate_bps =
                (static_cast<double>(delta_bytes) * 1'000'000.0) / static_cast<double>(interval_us);
            rate_bps = std::clamp(rate_bps, kMinPacingBps, kMaxPacingBps);
            if (!latest_stamp.is_app_limited || !has_bw_ || rate_bps >= btl_bw_bps()) {
                record_bw_sample(rate_bps);
            }
        }

        // Update windowed min_rtt (10s expiry).
        bool rtt_expired = has_min_rtt_ && (now - min_rtt_stamp_ >= kMinRttExpiry);
        if (sample_rtt_us > 0) {
            int64_t clamped_rtt = std::clamp<int64_t>(sample_rtt_us, 500, 10'000'000);
            if (!has_min_rtt_ || clamped_rtt <= min_rtt_us_ || rtt_expired) {
                min_rtt_us_ = clamped_rtt;
                min_rtt_stamp_ = now;
                has_min_rtt_ = true;
            }
        }

        // Update BBR state machine.
        if (state_ == State::Startup) {
            if (round_start) {
                double bw = btl_bw_bps();
                if (bw >= full_bw_ * 1.25) {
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
                cycle_index_ = 0;
                cycle_stamp_ = now;
            }
        } else if (state_ == State::ProbeBW) {
            auto phase_dur = std::max(
                std::chrono::microseconds(has_min_rtt_ ? min_rtt_us_ : 20'000),
                std::chrono::microseconds(10'000));
            if (now - cycle_stamp_ >= phase_dur) {
                cycle_index_ = (cycle_index_ + 1) & 7u;
                cycle_stamp_ = now;
            }
        } else if (state_ == State::ProbeRTT) {
            if (now >= probe_rtt_done_stamp_) {
                min_rtt_stamp_ = now;
                state_ = State::ProbeBW;
                cycle_index_ = 0;
                cycle_stamp_ = now;
            }
        }

        // Enter ProbeRTT when min_rtt expires (only after leaving Startup).
        if (state_ == State::ProbeBW && rtt_expired) {
            state_ = State::ProbeRTT;
            probe_rtt_done_stamp_ = now + kProbeRttDuration;
        }
    }

    // Packet loss (early retransmit): BBR deliberately does NOT halve cwnd or
    // btl_bw so random/cross-border loss does not collapse throughput.
    void on_loss() noexcept {}

    // RTO timeout: do not halve cwnd on transient timeouts; only clamp to
    // kMinCwndSegs if 4+ consecutive timeouts occur without any ACK progress.
    void on_timeout() noexcept {
        if (consec_timeouts_ < 255) ++consec_timeouts_;
    }

private:
    struct BwEntry {
        uint64_t round{0};
        double bps{0.0};
        bool valid{false};
    };

    void record_bw_sample(double bps) noexcept {
        has_bw_ = true;
        // Replace existing entry for the same round if higher, else overwrite
        // the oldest / expired slot in our fixed 10-round window.
        size_t victim = 0;
        uint64_t oldest_round = UINT64_MAX;
        for (size_t i = 0; i < bw_window_.size(); ++i) {
            auto& e = bw_window_[i];
            if (e.valid && e.round == round_count_) {
                if (bps > e.bps) e.bps = bps;
                return;
            }
            if (!e.valid || (round_count_ - e.round) > kBwWindowRounds) {
                e = BwEntry{round_count_, bps, true};
                return;
            }
            if (e.round < oldest_round) {
                oldest_round = e.round;
                victim = i;
            }
        }
        bw_window_[victim] = BwEntry{round_count_, bps, true};
    }

    size_t mss_{1280};
    State state_{State::Startup};
    uint64_t delivered_bytes_{0};
    std::chrono::steady_clock::time_point delivered_time_{};
    uint64_t round_count_{0};
    uint64_t next_round_delivered_{0};

    bool has_bw_{false};
    std::array<BwEntry, kBwWindowRounds> bw_window_{};
    double full_bw_{0.0};
    uint8_t full_bw_count_{0};
    uint8_t drain_rounds_{0};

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
