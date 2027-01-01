#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "link.hpp"

#include <poll.h>
#include <unistd.h>

namespace kerlico::mieru_internal {

MieruLink::SendStatus MieruLink::send_udp_batch(
    const MieruSession& sess,
    const std::shared_ptr<const WindowKeyEntry>& tx_ke_in,
    const UdpSegmentSpec* specs, size_t count) {
    if (count == 0) return SendStatus::Ok;
    if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
        return SendStatus::Fatal;
    }
    const auto& tx_ke = tx_ke_in ? tx_ke_in : sess.key_entry();
    if (!tx_ke) return SendStatus::Fatal;

    // Fast reactor-local slab path for single control/ACK packets emitted
    // directly from `udp_reactor_loop()`. Pure-metadata packets (ACKs / close)
    // stage lazily and seal via 8/4-way SIMD in `flush_reactor_tx_queue()`.
    if (count == 1 && tls_active_udp_reactor_ == this &&
        !reactor_tx_slab_.empty() && specs[0].le.mode == 0) {
        const UdpSegmentSpec& sp = specs[0];
        const size_t total =
            m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN + sp.pad.prefix_len +
            (sp.payload_len > 0 ? (sp.payload_len + m::TAG_LEN) : 0) +
            sp.pad.suffix_len;
        if (total <= kReactorTxSlotBytes) {
            if (reactor_tx_count_ >= kUdpIoBatchSize) {
                flush_reactor_tx_queue();
            }
            if (sp.payload_len == 0) {
                QueuedUdpDatagram& q = reactor_tx_meta_[reactor_tx_count_++];
                q.peer = sess.peer();
                q.len = total;
                q.deferred_ack = true;
                q.ack_sess = sess.shared_from_this();
                q.ack_ke = tx_ke;
                std::memcpy(q.meta32, sp.meta32, m::METADATA_LEN);
                q.pad = sp.pad;
                if (reactor_tx_count_ >= kUdpIoBatchSize) {
                    flush_reactor_tx_queue();
                }
                return SendStatus::Ok;
            }
            uint8_t nonce[m::NONCE_LEN];
            m::csprng_bytes(nonce, sizeof(nonce));
            shape_udp_nonce(nonce);
            sess.user_hint().apply(nonce);
            m::PacketSubkeyAead pkt_aead(tx_ke->key, nonce);
            uint8_t* p =
                reactor_tx_slab_.data() + reactor_tx_count_ * kReactorTxSlotBytes;
            std::memcpy(p, nonce, m::NONCE_LEN);
            p += m::NONCE_LEN;
            if (!pkt_aead.seal_to(sp.meta32, m::METADATA_LEN, p)) {
                return SendStatus::Fatal;
            }
            p += m::METADATA_LEN + m::TAG_LEN;
            if (sp.pad.prefix_len > 0) {
                std::memcpy(p, sp.pad.prefix, sp.pad.prefix_len);
                p += sp.pad.prefix_len;
            }
            if (!pkt_aead.seal_to(sp.payload, sp.payload_len, p)) {
                return SendStatus::Fatal;
            }
            p += sp.payload_len + m::TAG_LEN;
            if (sp.pad.suffix_len > 0) {
                std::memcpy(p, sp.pad.suffix, sp.pad.suffix_len);
            }
            QueuedUdpDatagram& q = reactor_tx_meta_[reactor_tx_count_++];
            q.peer = sess.peer();
            q.len = total;
            q.deferred_ack = false;
            if (reactor_tx_count_ >= kUdpIoBatchSize) {
                flush_reactor_tx_queue();
            }
            return SendStatus::Ok;
        }
    }

    size_t offset = 0;
    while (offset < count) {
        const size_t batch = std::min(kMaxUdpTxBatch, count - offset);
        UdpTxBatchSlot* slot = acquire_udp_tx_slot();
        if (!slot) return SendStatus::Fatal;

        slot->peer = sess.peer();
        slot->count = batch;
        slot->next = nullptr;

        alignas(16) uint8_t nonces[kMaxUdpTxBatch][m::NONCE_LEN];
        alignas(16) uint8_t nonces16[kMaxUdpTxBatch][16];
        alignas(16) uint8_t subkeys[kMaxUdpTxBatch][m::KEY_LEN];
        m::csprng_bytes(&nonces[0][0], batch * m::NONCE_LEN);
        for (size_t j = 0; j < batch; ++j) {
            shape_udp_nonce(nonces[j]);
        }

        sess.user_hint().apply_batch(nonces, batch, nonces16);

        const uint8_t* mkey = tx_ke->key;
        alignas(16) uint8_t pre_sealed_meta[kMaxUdpTxBatch][m::METADATA_LEN + m::TAG_LEN];
        size_t meta_sealed_cnt = 0;
        if (batch == 8) {
            m::hchacha20_subkey_batch8(mkey, nonces16, subkeys);
            alignas(16) uint8_t pm8[8][m::METADATA_LEN];
            for (size_t j = 0; j < 8; ++j) {
                std::memcpy(pm8[j], specs[offset + j].meta32, m::METADATA_LEN);
            }
            m::chacha20_poly1305_seal_meta32_batch8(
                subkeys, nonces, pm8, pre_sealed_meta);
            meta_sealed_cnt = 8;
        } else {
            if (batch >= 4) {
                m::hchacha20_subkey_batch4(mkey, nonces16, subkeys);
                alignas(16) uint8_t pm4[4][m::METADATA_LEN];
                for (size_t j = 0; j < 4; ++j) {
                    std::memcpy(pm4[j], specs[offset + j].meta32,
                                m::METADATA_LEN);
                }
                m::chacha20_poly1305_seal_meta32_batch4(
                    &subkeys[0], &nonces[0], pm4, &pre_sealed_meta[0]);
                meta_sealed_cnt = 4;
            }
            const size_t rem = batch - meta_sealed_cnt;
            if (rem > 0) {
                alignas(16) uint8_t n16_tail[4][16];
                alignas(16) uint8_t nonces_tail[4][m::NONCE_LEN];
                alignas(16) uint8_t sub_tail[4][m::KEY_LEN];
                alignas(16) uint8_t pm4_tail[4][m::METADATA_LEN];
                alignas(16) uint8_t sealed4_tail[4][m::METADATA_LEN + m::TAG_LEN];
                for (size_t j = 0; j < 4; ++j) {
                    const size_t src_j =
                        (j < rem) ? (meta_sealed_cnt + j) : meta_sealed_cnt;
                    std::memcpy(n16_tail[j], nonces16[src_j], 16);
                    std::memcpy(nonces_tail[j], nonces[src_j], m::NONCE_LEN);
                    std::memcpy(pm4_tail[j], specs[offset + src_j].meta32,
                                m::METADATA_LEN);
                }
                m::hchacha20_subkey_batch4(mkey, n16_tail, sub_tail);
                m::chacha20_poly1305_seal_meta32_batch4(
                    sub_tail, nonces_tail, pm4_tail, sealed4_tail);
                for (size_t j = 0; j < rem; ++j) {
                    std::memcpy(subkeys[meta_sealed_cnt + j], sub_tail[j],
                                m::KEY_LEN);
                    std::memcpy(pre_sealed_meta[meta_sealed_cnt + j],
                                sealed4_tail[j],
                                m::METADATA_LEN + m::TAG_LEN);
                }
                meta_sealed_cnt = batch;
            }
        }

        // The retransmission window retains a reference to each sealed slab.
        bool seal_ok = true;
        for (size_t i = 0; i < batch; ++i) {
            const UdpSegmentSpec& sp = specs[offset + i];
            const size_t wire_pay =
                (sp.le.mode != 0) ? sp.le.encoded_len : sp.payload_len;
            const size_t total =
                m::NONCE_LEN + m::METADATA_LEN + m::TAG_LEN +
                sp.pad.prefix_len +
                (sp.payload_len > 0 ? (wire_pay + m::TAG_LEN) : 0) +
                sp.pad.suffix_len;
            if (total > m::RefWireSlab::kMaxWireBytes) [[unlikely]] {
                seal_ok = false;
                break;
            }

            m::RefWireSlabHandle sh = sp.slab;
            if (!sh) {
                m::acquire_wire_slabs(wire_slab_pool_, &sh, 1);
            }
            m::RefWireSlab* ws = sh.get();
            uint8_t* p = ws->wire;
            std::memcpy(p, nonces[i], m::NONCE_LEN);
            p += m::NONCE_LEN;

            m::PacketSubkeyAead pkt_aead(
                m::PacketSubkeyAead::PrecomputedSubkeyTag{}, subkeys[i],
                nonces[i]);
            if (i < meta_sealed_cnt) {
                std::memcpy(p, pre_sealed_meta[i],
                            m::METADATA_LEN + m::TAG_LEN);
            } else {
                if (!pkt_aead.seal_to(sp.meta32, m::METADATA_LEN, p)) {
                    seal_ok = false;
                    break;
                }
            }
            p += m::METADATA_LEN + m::TAG_LEN;
            if (sp.pad.prefix_len > 0) {
                std::memcpy(p, sp.pad.prefix, sp.pad.prefix_len);
                p += sp.pad.prefix_len;
            }
            ws->enc_payload_offset =
                static_cast<uint16_t>(p - ws->wire);
            ws->payload_len =
                static_cast<uint16_t>((sp.le.mode != 0) ? 0 : sp.payload_len);
            if (sp.payload_len > 0) {
                if (sp.le.mode != 0) {
                    uint8_t ctmp[2048];
                    uint8_t tag[m::TAG_LEN];
                    if (sp.payload_len > sizeof(ctmp) ||
                        !pkt_aead.seal_scatter(sp.payload, sp.payload_len,
                                               ctmp, tag) ||
                        !m::low_entropy_encode_to(
                            ctmp, sp.payload_len, sp.le.mode, sp.le.mask,
                            sp.le.rot, sp.le.pad_bit, p,
                            sp.le.encoded_len)) {
                        seal_ok = false;
                        break;
                    }
                    p += sp.le.encoded_len;
                    std::memcpy(p, tag, m::TAG_LEN);
                    p += m::TAG_LEN;
                } else {
                    if (!pkt_aead.seal_to(sp.payload, sp.payload_len, p)) {
                        seal_ok = false;
                        break;
                    }
                    p += sp.payload_len + m::TAG_LEN;
                }
            }
            if (sp.pad.suffix_len > 0) {
                std::memcpy(p, sp.pad.suffix, sp.pad.suffix_len);
            }
            ws->wire_len = static_cast<uint16_t>(total);
            ws->sealed_ready.store(true, std::memory_order_release);
            slot->slabs[i] = std::move(sh);
        }

        if (!seal_ok) {
            for (size_t i = 0; i < batch; ++i) slot->slabs[i].reset();
            recycle_udp_tx_slots(slot, slot);
            return SendStatus::Fatal;
        }

        const SendStatus st = submit_or_drain_udp_slot(slot);
        if (st == SendStatus::Fatal) return SendStatus::Fatal;
        offset += batch;
    }
    return SendStatus::Ok;
}

MieruLink::UdpTxBatchSlot* MieruLink::acquire_udp_tx_slot() {
    std::unique_lock<std::mutex> lock(udp_combine_mu_);
    for (;;) {
        if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
            return nullptr;
        }
        if (udp_free_head_ != nullptr) {
            UdpTxBatchSlot* s = udp_free_head_;
            udp_free_head_ = s->next;
            s->next = nullptr;
            return s;
        }
        if (udp_slot_arena_.size() < kMaxPooledUdpBatches) {
            auto owned = std::make_unique<UdpTxBatchSlot>();
            UdpTxBatchSlot* raw = owned.get();
            udp_slot_arena_.push_back(std::move(owned));
            return raw;
        }
        ++udp_slot_waiters_;
        udp_slot_cv_.wait(lock, [&] {
            return udp_free_head_ != nullptr || !is_alive() ||
                   udp_tx_fatal_.load(std::memory_order_relaxed);
        });
        --udp_slot_waiters_;
    }
}

void MieruLink::recycle_udp_tx_slots(UdpTxBatchSlot* head, UdpTxBatchSlot* tail) noexcept {
    if (!head) return;
    std::lock_guard<std::mutex> lock(udp_combine_mu_);
    tail->next = udp_free_head_;
    udp_free_head_ = head;
    if (udp_slot_waiters_ > 0) {
        udp_slot_cv_.notify_all();
    }
}

MieruLink::SendStatus MieruLink::submit_or_drain_udp_slot(UdpTxBatchSlot* slot) noexcept {
    {
        std::lock_guard<std::mutex> lock(udp_combine_mu_);
        if (!is_alive() || udp_tx_fatal_.load(std::memory_order_relaxed)) {
            for (size_t i = 0; i < slot->count; ++i) slot->slabs[i].reset();
            slot->count = 0;
            slot->next = udp_free_head_;
            udp_free_head_ = slot;
            if (udp_slot_waiters_ > 0) udp_slot_cv_.notify_all();
            return SendStatus::Fatal;
        }
        slot->next = nullptr;
        if (udp_q_tail_) {
            udp_q_tail_->next = slot;
            udp_q_tail_ = slot;
        } else {
            udp_q_head_ = udp_q_tail_ = slot;
        }
        if (udp_combiner_busy_) {
            return SendStatus::Ok;
        }
        udp_combiner_busy_ = true;
    }

    // Single active UDP combiner: drains all queued batches with ZERO
    // multi-thread kernel `so_lock` contention.
    SendStatus status = SendStatus::Ok;
    for (;;) {
        UdpTxBatchSlot* list = nullptr;
        {
            std::lock_guard<std::mutex> lock(udp_combine_mu_);
            if (!udp_q_head_) {
                udp_combiner_busy_ = false;
                break;
            }
            list = udp_q_head_;
            udp_q_head_ = udp_q_tail_ = nullptr;
        }

        {
            std::lock_guard<std::mutex> slock(udp_socket_send_mu_);
            const int fd = fd_.load(std::memory_order_acquire);
            if (fd < 0 || !is_alive()) {
                status = SendStatus::Fatal;
            } else {
#ifdef __linux__
            if (role_ == Role::Server) {
                static std::atomic<bool> g_linux_udp_gso_ok{true};
                struct FlatPkt {
                    PeerKey peer;
                    uint8_t* ptr;
                    uint16_t len;
                    const m::RefWireSlabHandle* slab_ref;
                };
                std::array<FlatPkt, kUdpIoBatchSize> pkts{};
                std::array<sockaddr_storage, kUdpIoBatchSize> addrs{};
                std::array<struct iovec, kUdpIoBatchSize> iovs{};
                std::array<struct mmsghdr, kUdpIoBatchSize> msgs{};
                size_t pcnt = 0;

#if KERLICO_HAS_LINUX_IO_URING
                if (!udp_tx_uring_probed_) {
                    udp_tx_uring_probed_ = true;
                    // Multiple threads take turns acting as the mutex-serialized
                    // flat combiner under `udp_socket_send_mu_`, so disable
                    // `IORING_SETUP_SINGLE_ISSUER` while keeping `COOP_TASKRUN`.
                    (void)udp_tx_uring_.init(256, /*single_issuer=*/false);
                }
#endif

                auto flush_flat_linux = [&]() {
                    if (pcnt == 0) return;
#if KERLICO_HAS_LINUX_IO_URING
                    if (pcnt >= 12 && udp_tx_uring_.available()) {
                        m::uring_abi::Cqe notif_cqe;
                        while (udp_tx_uring_.pop_cqe(notif_cqe)) {
                            if (m::UringZcSlabTable<64, 48>::is_zc_user_data(
                                    notif_cqe.user_data)) {
                                (void)udp_zc_slabs_.on_cqe(notif_cqe);
                            }
                        }

                        static constexpr uint64_t kNormTag =
                            0x5554'0000'0000'0000ULL;
                        static constexpr size_t kCmsgSp =
                            CMSG_SPACE(sizeof(uint16_t));
                        struct UringMsgDesc {
                            size_t pkt_start;
                            size_t pkt_run;
                            uint64_t user_data;
                            bool is_gso;
                            bool is_zc;
                            int32_t res;
                        };
                        struct msghdr uhdrs[kUdpIoBatchSize];
                        alignas(cmsghdr) uint8_t
                            ucbufs[kUdpIoBatchSize][kCmsgSp];
                        UringMsgDesc udescs[kUdpIoBatchSize];
                        size_t ucnt = 0;
                        size_t queued_sqes = 0;
                        size_t u_idx = 0;
                        const bool try_gso = g_linux_udp_gso_ok.load(
                            std::memory_order_relaxed);

                        while (u_idx < pcnt) {
                            const uint16_t gso_sz = pkts[u_idx].len;
                            size_t run = 1;
                            size_t total_b = gso_sz;
                            if (try_gso && gso_sz >= 256) {
                                while (u_idx + run < pcnt && run < 44 &&
                                       pkts[u_idx + run].peer ==
                                           pkts[u_idx].peer &&
                                       pkts[u_idx + run].len <= gso_sz &&
                                       total_b + pkts[u_idx + run].len <=
                                           61440) {
                                    const uint16_t cl =
                                        pkts[u_idx + run].len;
                                    total_b += cl;
                                    ++run;
                                    if (cl < gso_sz) break;
                                }
                            }

                            socklen_t peer_len = 0;
                            pkts[u_idx].peer.to_sockaddr(addrs[ucnt],
                                                         peer_len);
                            for (size_t k = 0; k < run; ++k) {
                                iovs[u_idx + k].iov_base =
                                    pkts[u_idx + k].ptr;
                                iovs[u_idx + k].iov_len =
                                    pkts[u_idx + k].len;
                            }

                            struct msghdr& mh = uhdrs[ucnt];
                            std::memset(&mh, 0, sizeof(mh));
                            mh.msg_name = &addrs[ucnt];
                            mh.msg_namelen = peer_len;
                            mh.msg_iov = &iovs[u_idx];
                            mh.msg_iovlen = run;

                            UringMsgDesc& d = udescs[ucnt];
                            d.pkt_start = u_idx;
                            d.pkt_run = run;
                            d.user_data = 0;
                            d.is_gso = (run >= 2 && gso_sz >= 256);
                            d.is_zc = false;
                            d.res = -EIO;
                            if (d.is_gso) {
                                std::memset(ucbufs[ucnt], 0, kCmsgSp);
                                mh.msg_control = ucbufs[ucnt];
                                mh.msg_controllen = kCmsgSp;
                                struct cmsghdr* cm = CMSG_FIRSTHDR(&mh);
                                cm->cmsg_level = SOL_UDP;
                                cm->cmsg_type = UDP_SEGMENT;
                                cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                                std::memcpy(CMSG_DATA(cm), &gso_sz,
                                            sizeof(uint16_t));
                            }

                            // Pin `RefWireSlabHandle`s for `IORING_OP_SENDMSG_ZC`
                            // DMA zero-copy on >= 16 KiB super-datagrams.
                            if (d.is_gso && total_b >= 16384 &&
                                udp_tx_uring_.sendmsg_zc_supported() &&
                                udp_zc_slabs_.has_free_slot()) {
                                m::RefWireSlabHandle pin[48];
                                for (size_t k = 0; k < run; ++k) {
                                    pin[k] = *pkts[u_idx + k].slab_ref;
                                }
                                if (udp_zc_slabs_.acquire(pin, run,
                                                          d.user_data)) {
                                    d.is_zc = true;
                                }
                            }
                            if (!d.is_zc) {
                                d.user_data = kNormTag | ucnt;
                            }
                            if (udp_tx_uring_.prep_sendmsg(
                                    fd, &mh, send_flags_nowait(), d.user_data,
                                    d.is_zc)) {
                                ++queued_sqes;
                            } else if (d.is_zc) {
                                udp_zc_slabs_.release_by_user_data(d.user_data);
                                d.is_zc = false;
                            }
                            ++ucnt;
                            u_idx += run;
                        }

                        const bool ok_drain =
                            udp_tx_uring_.submit_and_drain_matching(
                                queued_sqes,
                                [&](const m::uring_abi::Cqe& c) noexcept {
                                    if (m::UringZcSlabTable<
                                            64, 48>::is_zc_user_data(
                                            c.user_data)) {
                                        return udp_zc_slabs_.on_cqe(c);
                                    }
                                    return (c.user_data &
                                            0xFFFF'0000'0000'0000ULL) ==
                                           kNormTag;
                                },
                                [&](const m::uring_abi::Cqe& c) noexcept {
                                    for (size_t m = 0; m < ucnt; ++m) {
                                        if (udescs[m].user_data ==
                                            c.user_data) {
                                            udescs[m].res = c.res;
                                            break;
                                        }
                                    }
                                },
                                [&](const m::uring_abi::Cqe&) noexcept {});

                        if (ok_drain) {
                            for (size_t m = 0; m < ucnt; ++m) {
                                const auto& d = udescs[m];
                                if (d.res >= 0) continue;
                                if (d.is_zc &&
                                    (d.res == -EOPNOTSUPP ||
                                     d.res == -ENOSYS ||
                                     d.res == -EINVAL ||
                                     d.res == -EBADR)) {
                                    udp_tx_uring_.disable_sendmsg_zc();
                                    if (::sendmsg(fd, &uhdrs[m],
                                                  send_flags()) >= 0) {
                                        continue;
                                    }
                                }
                                if (d.is_gso &&
                                    (d.res == -EIO || d.res == -EINVAL ||
                                     d.res == -ENOPROTOOPT ||
                                     d.res == -EMSGSIZE)) {
                                    g_linux_udp_gso_ok.store(
                                        false, std::memory_order_relaxed);
                                    for (size_t k = 0; k < d.pkt_run; ++k) {
                                        const auto& pk =
                                            pkts[d.pkt_start + k];
                                        sockaddr_storage fss{};
                                        socklen_t flen = 0;
                                        pk.peer.to_sockaddr(fss, flen);
                                        (void)::sendto(
                                            fd, pk.ptr, pk.len,
                                            send_flags(),
                                            reinterpret_cast<
                                                const sockaddr*>(&fss),
                                            flen);
                                    }
                                }
                                if (!d.is_gso && d.res == -EIO) {
                                    (void)::sendmsg(fd, &uhdrs[m],
                                                    send_flags());
                                }
                            }
                            pcnt = 0;
                            return;
                        }
                        udp_zc_slabs_.clear();
                    }
#endif
                    size_t idx = 0;
                    if (g_linux_udp_gso_ok.load(std::memory_order_relaxed)) {
                        while (idx < pcnt) {
                            const uint16_t gso_sz = pkts[idx].len;
                            size_t run = 1;
                            size_t total_b = gso_sz;
                            while (idx + run < pcnt && run < 44 &&
                                   pkts[idx + run].peer == pkts[idx].peer &&
                                   pkts[idx + run].len <= gso_sz &&
                                   total_b + pkts[idx + run].len <= 61440) {
                                const uint16_t cur_l = pkts[idx + run].len;
                                total_b += cur_l;
                                ++run;
                                if (cur_l < gso_sz) break;
                            }
                            if (run < 2 || gso_sz < 256) break;

                            sockaddr_storage peer_ss{};
                            socklen_t peer_len = 0;
                            pkts[idx].peer.to_sockaddr(peer_ss, peer_len);
                            for (size_t k = 0; k < run; ++k) {
                                iovs[k].iov_base = pkts[idx + k].ptr;
                                iovs[k].iov_len = pkts[idx + k].len;
                            }
                            alignas(cmsghdr) uint8_t cbuf[CMSG_SPACE(sizeof(uint16_t))]{};
                            struct msghdr gmsg{};
                            gmsg.msg_name = &peer_ss;
                            gmsg.msg_namelen = peer_len;
                            gmsg.msg_iov = iovs.data();
                            gmsg.msg_iovlen = run;
                            gmsg.msg_control = cbuf;
                            gmsg.msg_controllen = sizeof(cbuf);
                            struct cmsghdr* cm = CMSG_FIRSTHDR(&gmsg);
                            cm->cmsg_level = SOL_UDP;
                            cm->cmsg_type = UDP_SEGMENT;
                            cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                            std::memcpy(CMSG_DATA(cm), &gso_sz, sizeof(uint16_t));

                            ssize_t sn = 0;
                            do {
                                sn = ::sendmsg(fd, &gmsg, send_flags());
                            } while (sn < 0 && errno == EINTR);
                            if (sn >= 0) {
                                idx += run;
                                continue;
                            }
                            if (errno == EIO || errno == EINVAL ||
                                errno == ENOPROTOOPT || errno == EMSGSIZE) {
                                g_linux_udp_gso_ok.store(
                                    false, std::memory_order_relaxed);
                            }
                            break;
                        }
                    }

                    if (idx < pcnt) {
                        const unsigned mcnt =
                            static_cast<unsigned>(pcnt - idx);
                        for (unsigned k = 0; k < mcnt; ++k) {
                            socklen_t peer_len = 0;
                            pkts[idx + k].peer.to_sockaddr(addrs[k], peer_len);
                            iovs[k].iov_base = pkts[idx + k].ptr;
                            iovs[k].iov_len = pkts[idx + k].len;
                            msgs[k].msg_hdr = {};
                            msgs[k].msg_hdr.msg_name = &addrs[k];
                            msgs[k].msg_hdr.msg_namelen = peer_len;
                            msgs[k].msg_hdr.msg_iov = &iovs[k];
                            msgs[k].msg_hdr.msg_iovlen = 1;
                        }
                        int sent = 0;
                        do {
                            sent = ::sendmmsg(fd, msgs.data(), mcnt,
                                              send_flags());
                        } while (sent < 0 && errno == EINTR);
                        for (unsigned k =
                                 (sent > 0 ? static_cast<unsigned>(sent) : 0u);
                             k < mcnt; ++k) {
                            (void)::sendto(
                                fd, iovs[k].iov_base, iovs[k].iov_len,
                                send_flags(),
                                reinterpret_cast<const sockaddr*>(&addrs[k]),
                                msgs[k].msg_hdr.msg_namelen);
                        }
                    }
                    pcnt = 0;
                };

                for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
                    for (size_t i = 0; i < it->count; ++i) {
                        if (pcnt >= kUdpIoBatchSize) flush_flat_linux();
                        m::RefWireSlab* ws = it->slabs[i].get();
                        pkts[pcnt] = FlatPkt{it->peer, ws->wire,
                                             ws->wire_len, &it->slabs[i]};
                        ++pcnt;
                    }
                }
                flush_flat_linux();
            } else
#endif
            {
                PeerKey cached_peer{};
                bool has_cached_sa = false;
                sockaddr_storage cached_ss{};
                socklen_t cached_ss_len = 0;
                for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
                    if (role_ != Role::Client) {
                        if (!has_cached_sa || !(it->peer == cached_peer)) {
                            cached_peer = it->peer;
                            it->peer.to_sockaddr(cached_ss, cached_ss_len);
                            has_cached_sa = true;
                        }
                    }
                    for (size_t i = 0; i < it->count; ++i) {
                        const m::RefWireSlab* ws = it->slabs[i].get();
                        const uint8_t* ptr = ws->wire;
                        const size_t len = ws->wire_len;
                        ssize_t n = 0;
                        if (role_ == Role::Client) {
                            do {
                                n = ::send(fd, ptr, len, send_flags());
                            } while (n < 0 && errno == EINTR);
                            if (n < 0 && errno != EAGAIN &&
                                errno != EWOULDBLOCK && errno != ENOBUFS) {
                                udp_tx_fatal_.store(true, std::memory_order_relaxed);
                                status = SendStatus::Fatal;
                                break;
                            }
                        } else {
                            do {
                                n = ::sendto(
                                    fd, ptr, len, send_flags(),
                                    reinterpret_cast<const sockaddr*>(&cached_ss),
                                    cached_ss_len);
                            } while (n < 0 && errno == EINTR);
                        }
                    }
                    if (status == SendStatus::Fatal) break;
                }
            }
            }
        }

        UdpTxBatchSlot* tail = list;
        for (UdpTxBatchSlot* it = list; it != nullptr; it = it->next) {
            for (size_t i = 0; i < it->count; ++i) {
                it->slabs[i].reset();
            }
            it->count = 0;
            if (it->next == nullptr) tail = it;
        }
        recycle_udp_tx_slots(list, tail);
        if (status == SendStatus::Fatal && role_ == Role::Client) {
            // Connected client UDP `::send()` consumed SO_ERROR (e.g. ICMP
            // ECONNREFUSED); immediately close the dead link so any sibling
            // thread waiting in `wait_open_response` wakes in <1ms.
            close_link();
        }
    }
    return status;
}

void MieruLink::materialize_deferred_reactor_acks(size_t cnt_sz) noexcept {
    uint8_t ack_indices[kUdpIoBatchSize];
    size_t ack_cnt = 0;
    for (size_t i = 0; i < cnt_sz; ++i) {
        if (reactor_tx_meta_[i].deferred_ack &&
            reactor_tx_meta_[i].ack_sess) {
            ack_indices[ack_cnt++] = static_cast<uint8_t>(i);
        }
    }
    if (ack_cnt == 0) return;

    alignas(16) uint8_t nonces[kUdpIoBatchSize][m::NONCE_LEN];
    alignas(16) uint8_t nonces16[kUdpIoBatchSize][16];
    m::csprng_bytes(&nonces[0][0], ack_cnt * m::NONCE_LEN);
    for (size_t i = 0; i < ack_cnt; ++i) {
        shape_udp_nonce(nonces[i]);
    }

    // Deferred ACKs can share a batch across ports when the key and user hint match.
    bool done[kUdpIoBatchSize]{};
    const uint64_t ack_now_sec = unix_now();
    for (size_t a = 0; a < ack_cnt; ++a) {
        if (done[a]) continue;
        QueuedUdpDatagram& ref_q = reactor_tx_meta_[ack_indices[a]];
        const MieruSession* ref_s = ref_q.ack_sess.get();
        if (!ref_q.ack_ke) {
            ref_q.ack_ke = ref_s->current_tx_key_entry(ack_now_sec);
        }
        const WindowKeyEntry* ref_ke = ref_q.ack_ke.get();
        const uint8_t* mkey = ref_ke->key;

        uint8_t grp_pos[kUdpIoBatchSize];
        size_t gcnt = 0;
        grp_pos[gcnt++] = static_cast<uint8_t>(a);
        done[a] = true;
        for (size_t b = a + 1; b < ack_cnt; ++b) {
            if (done[b]) continue;
            QueuedUdpDatagram& cand_q = reactor_tx_meta_[ack_indices[b]];
            const MieruSession* cand_s = cand_q.ack_sess.get();
            if (!cand_q.ack_ke) {
                cand_q.ack_ke = cand_s->current_tx_key_entry(ack_now_sec);
            }
            if (cand_q.ack_ke.get() == ref_ke &&
                cand_s->username() == ref_s->username()) {
                grp_pos[gcnt++] = static_cast<uint8_t>(b);
                done[b] = true;
            }
        }

        alignas(16) uint8_t g_nonces[kUdpIoBatchSize][m::NONCE_LEN];
        alignas(16) uint8_t g_n16[kUdpIoBatchSize][16];
        for (size_t j = 0; j < gcnt; ++j) {
            std::memcpy(g_nonces[j], nonces[grp_pos[j]], m::NONCE_LEN);
        }
        ref_s->user_hint().apply_batch(g_nonces, gcnt, g_n16);

        size_t k = 0;
        auto emit_ack_slot = [&](size_t j,
                                 const uint8_t sealed_m[m::METADATA_LEN + m::TAG_LEN]) noexcept {
            const size_t slot_i = ack_indices[grp_pos[j]];
            QueuedUdpDatagram& q = reactor_tx_meta_[slot_i];
            uint8_t* p =
                reactor_tx_slab_.data() + slot_i * kReactorTxSlotBytes;
            std::memcpy(p, g_nonces[j], m::NONCE_LEN);
            p += m::NONCE_LEN;
            std::memcpy(p, sealed_m, m::METADATA_LEN + m::TAG_LEN);
            p += m::METADATA_LEN + m::TAG_LEN;
            if (q.pad.prefix_len > 0) {
                std::memcpy(p, q.pad.prefix, q.pad.prefix_len);
                p += q.pad.prefix_len;
            }
            if (q.pad.suffix_len > 0) {
                std::memcpy(p, q.pad.suffix, q.pad.suffix_len);
            }
            q.deferred_ack = false;
            q.ack_sess.reset();
            q.ack_ke.reset();
        };

        while (k + 8 <= gcnt) {
            alignas(16) uint8_t sub8[8][m::KEY_LEN];
            alignas(16) uint8_t pm8[8][m::METADATA_LEN];
            alignas(16) uint8_t sm8[8][m::METADATA_LEN + m::TAG_LEN];
            m::hchacha20_subkey_batch8(mkey, &g_n16[k], sub8);
            for (size_t j = 0; j < 8; ++j) {
                std::memcpy(
                    pm8[j],
                    reactor_tx_meta_[ack_indices[grp_pos[k + j]]].meta32,
                    m::METADATA_LEN);
            }
            m::chacha20_poly1305_seal_meta32_batch8(sub8, &g_nonces[k], pm8,
                                                    sm8);
            for (size_t j = 0; j < 8; ++j) emit_ack_slot(k + j, sm8[j]);
            k += 8;
        }
        if (k + 4 <= gcnt) {
            alignas(16) uint8_t sub4[4][m::KEY_LEN];
            alignas(16) uint8_t pm4[4][m::METADATA_LEN];
            alignas(16) uint8_t sm4[4][m::METADATA_LEN + m::TAG_LEN];
            m::hchacha20_subkey_batch4(mkey, &g_n16[k], sub4);
            for (size_t j = 0; j < 4; ++j) {
                std::memcpy(
                    pm4[j],
                    reactor_tx_meta_[ack_indices[grp_pos[k + j]]].meta32,
                    m::METADATA_LEN);
            }
            m::chacha20_poly1305_seal_meta32_batch4(sub4, &g_nonces[k], pm4,
                                                    sm4);
            for (size_t j = 0; j < 4; ++j) emit_ack_slot(k + j, sm4[j]);
            k += 4;
        }
        if (k < gcnt) {
            const size_t rem = gcnt - k;
            alignas(16) uint8_t n16_t[4][16];
            alignas(16) uint8_t non_t[4][m::NONCE_LEN];
            alignas(16) uint8_t sub_t[4][m::KEY_LEN];
            alignas(16) uint8_t pm_t[4][m::METADATA_LEN];
            alignas(16) uint8_t sm_t[4][m::METADATA_LEN + m::TAG_LEN];
            for (size_t j = 0; j < 4; ++j) {
                const size_t src = k + ((j < rem) ? j : 0);
                std::memcpy(n16_t[j], g_n16[src], 16);
                std::memcpy(non_t[j], g_nonces[src], m::NONCE_LEN);
                std::memcpy(
                    pm_t[j],
                    reactor_tx_meta_[ack_indices[grp_pos[src]]].meta32,
                    m::METADATA_LEN);
            }
            m::hchacha20_subkey_batch4(mkey, n16_t, sub_t);
            m::chacha20_poly1305_seal_meta32_batch4(sub_t, non_t, pm_t,
                                                    sm_t);
            for (size_t j = 0; j < rem; ++j) emit_ack_slot(k + j, sm_t[j]);
        }
    }
    (void)nonces16;
}

#if defined(__linux__) && KERLICO_HAS_LINUX_IO_URING
void MieruLink::flush_uplinks_and_reactor_tx_uring(
    m::LinuxIoUring& ring, MieruSession** raw_sessions,
    size_t sess_cnt,
    m::SmallVec<m::uring_abi::Cqe, 32>* deferred_other) noexcept {
    if (!ring.available()) {
        for (size_t i = 0; i < sess_cnt; ++i) {
            raw_sessions[i]->flush_adopted_uplink(false);
        }
        flush_reactor_tx_queue();
        return;
    }

    // Deduplicate sessions and lock rx_mu_ in address order across all batches.
    MieruSession* uniq[kUdpIoBatchSize];
    size_t ucnt = 0;
    for (size_t i = 0; i < sess_cnt && ucnt < kUdpIoBatchSize; ++i) {
        if (raw_sessions[i] && !raw_sessions[i]->is_closed()) {
            uniq[ucnt++] = raw_sessions[i];
        }
    }
    std::sort(uniq, uniq + ucnt, std::less<MieruSession*>{});
    ucnt = static_cast<size_t>(std::unique(uniq, uniq + ucnt) - uniq);

    if (ucnt < 2 || ucnt + reactor_tx_count_ < 4) {
        for (size_t i = 0; i < ucnt; ++i) {
            uniq[i]->flush_adopted_uplink(false);
        }
        flush_reactor_tx_queue();
        return;
    }

    static constexpr uint64_t kUpTag = 0x5550'0000'0000'0000ULL;
    static constexpr uint64_t kAckTag = 0x414B'0000'0000'0000ULL;

    std::mutex* rx_mus[kUdpIoBatchSize];
    struct iovec up_iovs[kUdpIoBatchSize][2];
    struct msghdr up_mhs[kUdpIoBatchSize]{};
    int32_t up_res[kUdpIoBatchSize];
    bool up_submitted[kUdpIoBatchSize];
    size_t total_sqes = 0;

    for (size_t i = 0; i < ucnt; ++i) {
        up_submitted[i] = false;
        rx_mus[i] = &uniq[i]->rx_mutex_for_batch();
        rx_mus[i]->lock();
        uint32_t iovcnt = 0;
        const int afd =
            uniq[i]->prepare_adopted_uplink_uring_rx_locked(up_iovs[i],
                                                            iovcnt);
        if (afd >= 0 && iovcnt > 0) {
            up_mhs[i].msg_iov = up_iovs[i];
            up_mhs[i].msg_iovlen = iovcnt;
            if (ring.prep_sendmsg(afd, &up_mhs[i], send_flags_nowait(),
                                  kUpTag | i)) {
                up_submitted[i] = true;
                up_res[i] = -EIO;
                ++total_sqes;
            }
        }
    }

    const size_t ack_cnt = reactor_tx_count_;
    sockaddr_storage ack_addrs[kUdpIoBatchSize];
    struct iovec ack_iovs[kUdpIoBatchSize];
    struct msghdr ack_hdrs[kUdpIoBatchSize];
    bool locked_udp_tx = false;
    if (ack_cnt > 0) {
        reactor_tx_count_ = 0;
        if (is_alive() && fd_.load(std::memory_order_acquire) >= 0) {
            materialize_deferred_reactor_acks(ack_cnt);
            udp_socket_send_mu_.lock();
            locked_udp_tx = true;
            const int cfd = fd_.load(std::memory_order_acquire);
            for (size_t a = 0; is_alive() && cfd >= 0 && a < ack_cnt; ++a) {
                ack_iovs[a].iov_base =
                    reactor_tx_slab_.data() + a * kReactorTxSlotBytes;
                ack_iovs[a].iov_len = reactor_tx_meta_[a].len;
                if (role_ == Role::Client) {
                    if (ring.prep_send(cfd, ack_iovs[a].iov_base,
                                       static_cast<uint32_t>(
                                           ack_iovs[a].iov_len),
                                       send_flags_nowait(), kAckTag | a)) {
                        ++total_sqes;
                    }
                } else {
                    socklen_t alen = 0;
                    reactor_tx_meta_[a].peer.to_sockaddr(ack_addrs[a],
                                                         alen);
                    ack_hdrs[a].msg_name = &ack_addrs[a];
                    ack_hdrs[a].msg_namelen = alen;
                    ack_hdrs[a].msg_iov = &ack_iovs[a];
                    ack_hdrs[a].msg_iovlen = 1;
                    ack_hdrs[a].msg_control = nullptr;
                    ack_hdrs[a].msg_controllen = 0;
                    ack_hdrs[a].msg_flags = 0;
                    if (ring.prep_sendmsg(cfd, &ack_hdrs[a],
                                          send_flags_nowait(),
                                          kAckTag | a, false)) {
                        ++total_sqes;
                    }
                }
            }
        } else {
            for (size_t a = 0; a < ack_cnt; ++a) {
                reactor_tx_meta_[a].deferred_ack = false;
                reactor_tx_meta_[a].ack_sess.reset();
                reactor_tx_meta_[a].ack_ke.reset();
            }
        }
    }

    if (total_sqes > 0) {
        (void)ring.submit_and_drain_matching(
            total_sqes,
            [&](const m::uring_abi::Cqe& c) noexcept {
                const uint64_t hi = c.user_data & 0xFFFF'0000'0000'0000ULL;
                return hi == kUpTag || hi == kAckTag;
            },
            [&](const m::uring_abi::Cqe& c) noexcept {
                if ((c.user_data & 0xFFFF'0000'0000'0000ULL) == kUpTag) {
                    const size_t idx =
                        static_cast<size_t>(c.user_data & 0xFFu);
                    if (idx < ucnt) up_res[idx] = c.res;
                }
            },
            [&](const m::uring_abi::Cqe& c) noexcept {
                if (deferred_other) deferred_other->push_back(c);
            });
    }
    if (locked_udp_tx) udp_socket_send_mu_.unlock();

    m::SmallVec<MieruSession*, 16> win_update_sessions;
    m::SmallVec<AdoptedTargetCallbacks, 8> close_cbs;
    for (size_t i = 0; i < ucnt; ++i) {
        bool need_win_up = false;
        AdoptedTargetCallbacks cb{};
        if (up_submitted[i]) {
            uniq[i]->commit_adopted_uplink_uring_rx_locked(
                up_res[i], need_win_up, cb);
        }
        rx_mus[i]->unlock();
        if (need_win_up) win_update_sessions.push_back(uniq[i]);
        if (cb.on_session_closed) close_cbs.push_back(cb);
    }
    for (size_t i = 0; i < win_update_sessions.size(); ++i) {
        (void)win_update_sessions[i]->send_ack();
    }
    for (size_t i = 0; i < close_cbs.size(); ++i) {
        close_cbs[i].on_session_closed(close_cbs[i].shard,
                                       close_cbs[i].entry_id);
    }
    if (reactor_tx_count_ > 0) {
        flush_reactor_tx_queue();
    }
}
#endif

void MieruLink::flush_reactor_tx_queue() noexcept {
    if (reactor_tx_count_ == 0) return;
    const size_t cnt_sz = reactor_tx_count_;
    reactor_tx_count_ = 0;
    if (!is_alive() || fd_.load(std::memory_order_acquire) < 0) {
        for (size_t i = 0; i < cnt_sz; ++i) {
            reactor_tx_meta_[i].deferred_ack = false;
            reactor_tx_meta_[i].ack_sess.reset();
            reactor_tx_meta_[i].ack_ke.reset();
        }
        return;
    }
    materialize_deferred_reactor_acks(cnt_sz);
    std::lock_guard<std::mutex> slock(udp_socket_send_mu_);
    const int fd = fd_.load(std::memory_order_acquire);
    if (!is_alive() || fd < 0) return;
#ifdef __linux__
    if (role_ == Role::Server && cnt_sz > 1) {
        std::array<sockaddr_storage, kUdpIoBatchSize> addrs{};
        std::array<struct iovec, kUdpIoBatchSize> iovs{};
        std::array<struct mmsghdr, kUdpIoBatchSize> msgs{};
        const unsigned cnt =
            static_cast<unsigned>(std::min(cnt_sz, kUdpIoBatchSize));
        for (unsigned i = 0; i < cnt; ++i) {
            socklen_t alen = 0;
            reactor_tx_meta_[i].peer.to_sockaddr(addrs[i], alen);
            iovs[i].iov_base =
                reactor_tx_slab_.data() + i * kReactorTxSlotBytes;
            iovs[i].iov_len = reactor_tx_meta_[i].len;
            msgs[i].msg_hdr.msg_name = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = alen;
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        int sent = 0;
        do {
            sent = ::sendmmsg(fd, msgs.data(), cnt, send_flags());
        } while (sent < 0 && errno == EINTR);
        for (unsigned i = (sent > 0 ? static_cast<unsigned>(sent) : 0u);
             i < cnt; ++i) {
            socklen_t alen = msgs[i].msg_hdr.msg_namelen;
            (void)::sendto(
                fd, reactor_tx_slab_.data() + i * kReactorTxSlotBytes,
                reactor_tx_meta_[i].len, send_flags(),
                reinterpret_cast<const sockaddr*>(&addrs[i]), alen);
        }
        return;
    }
#endif
    PeerKey cached_peer{};
    bool has_cached_sa = false;
    sockaddr_storage cached_ss{};
    socklen_t cached_ss_len = 0;
    for (size_t i = 0; i < cnt_sz; ++i) {
        const uint8_t* ptr =
            reactor_tx_slab_.data() + i * kReactorTxSlotBytes;
        const size_t len = reactor_tx_meta_[i].len;
        if (role_ == Role::Client) {
            ssize_t n = 0;
            do {
                n = ::send(fd, ptr, len, send_flags());
            } while (n < 0 && errno == EINTR);
        } else {
            if (!has_cached_sa || !(reactor_tx_meta_[i].peer == cached_peer)) {
                cached_peer = reactor_tx_meta_[i].peer;
                cached_peer.to_sockaddr(cached_ss, cached_ss_len);
                has_cached_sa = true;
            }
            ssize_t n = 0;
            do {
                n = ::sendto(fd, ptr, len, send_flags(),
                             reinterpret_cast<const sockaddr*>(&cached_ss),
                             cached_ss_len);
            } while (n < 0 && errno == EINTR);
        }
    }
}

}  // namespace kerlico::mieru_internal
