// Bounded per-flow QUIC Initial buffering & cached UDP route helpers for TUN UDP.
export module cli.tun_udp_quic;
import std;
import capy;
import corosio;
import cli.tun_fakeip;
import net.udp_dial;
import relay;
import rules;
import sniff.udp_quic;
import udp;
import udp.route;

export namespace cli::tun_enabled {
    struct UdpOverrideMapping {
        net::UdpEndpoint dial{};
        net::UdpEndpoint client{};
    };

    inline auto same_udp_endpoint(net::UdpEndpoint const& a, net::UdpEndpoint const& b) noexcept -> bool {
        if (a.family != b.family || a.port != b.port) return false;
        auto const n = a.family == 6 ? std::size_t{16} : std::size_t{4};
        return std::ranges::equal(std::span(a.address).first(n), std::span(b.address).first(n));
    }

    struct CachedUdpRoute {
        net::UdpEndpoint target{};
        rules::IngressMetadata ingress{};
        rules::RouteMode mode = rules::RouteMode::rule;
        std::size_t global_outbound = 0, outbound = 0;
        std::uint64_t generation = 0;
        bool valid = false;
        std::vector<UdpOverrideMapping> overrides{};
        auto matches(net::UdpEndpoint const& ep, rules::IngressMetadata const& in,
            rules::RouteMode m, std::size_t g, std::uint64_t gen = 0) const noexcept -> bool {
            return valid && generation == gen && same_udp_endpoint(target, ep) && ingress == in && mode == m && global_outbound == g;
        }
        auto set_route(net::UdpEndpoint const& ep, rules::IngressMetadata const& in,
            rules::RouteMode m, std::size_t g, std::size_t out, std::uint64_t gen = 0) noexcept -> void {
            target = ep; ingress = in; mode = m; global_outbound = g; outbound = out; generation = gen; valid = true;
        }
        auto record_override(net::UdpEndpoint const& dial, net::UdpEndpoint const& client) -> void {
            if (same_udp_endpoint(dial, client)) {
                if (!overrides.empty())
                    std::erase_if(overrides, [&](auto const& e) noexcept { return same_udp_endpoint(e.dial, dial); });
                return;
            }
            for (auto& e : overrides) {
                if (same_udp_endpoint(e.dial, dial)) { e.client = client; return; }
            }
            if (overrides.size() >= 64) overrides.erase(overrides.begin());
            overrides.push_back({dial, client});
        }
        [[nodiscard]] auto translate_reply_source(net::UdpEndpoint const& src) const noexcept -> net::UdpEndpoint {
            for (auto it = overrides.rbegin(); it != overrides.rend(); ++it) {
                if (same_udp_endpoint(it->dial, src)) return it->client;
            }
            return src;
        }
    };

    struct UdpQuicFlowKey {
        bool ipv6 = false;
        std::array<std::uint8_t, 16> src_ip{};
        std::uint16_t src_port = 0;
        std::array<std::uint8_t, 16> dst_ip{};
        std::uint16_t dst_port = 0;
        auto operator==(UdpQuicFlowKey const&) const noexcept -> bool = default;
    };

    struct UdpDatagramRef {
        std::uint64_t token = 0;
        std::span<std::uint8_t const> payload;
        std::span<std::uint8_t const> raw_packet;
        bool fragmented = false;
        std::uint8_t dscp = 0;
        std::chrono::steady_clock::time_point received{};
        rules::IngressMetadata ingress{};
    };

    struct PendingQuicDatagram {
        std::uint64_t token = 0;
        std::vector<std::uint8_t> payload;
        std::vector<std::uint8_t> raw_prefix;
        bool fragmented = false;
        std::uint8_t dscp = 0;
        std::chrono::steady_clock::time_point received{};
        rules::IngressMetadata ingress{};

        [[nodiscard]] auto as_ref() const noexcept -> UdpDatagramRef {
            return {token, payload, raw_prefix, fragmented, dscp, received, ingress};
        }
    };

    struct PendingQuicFlow {
        UdpQuicFlowKey key{};
        udp::FlowId flow = 0;
        std::unique_ptr<sniff::QuicProbe> probe;
        std::chrono::steady_clock::time_point deadline{};
        std::size_t buffered_bytes = 0;
        std::size_t max_packets = 16;
        std::size_t max_bytes = 256 * 1024;
        std::vector<PendingQuicDatagram> packets;
    };

    class TunUdpQuicPending {
        std::vector<PendingQuicFlow> flows_;
    public:
        using Clock = std::chrono::steady_clock;
        static constexpr std::size_t kMaxPendingFlows = 64;
        static constexpr std::size_t kMaxPendingPackets = 16;
        static constexpr std::size_t kMaxPendingBytes = 256 * 1024;
        static constexpr std::size_t kMaxRawPrefixBytes = 1280;

        bool wake_armed = false;
        Clock::time_point wake_at{};
        std::uint64_t wake_gen = 0;

        [[nodiscard]] auto empty() const noexcept -> bool { return flows_.empty(); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return flows_.size(); }
        [[nodiscard]] auto full(std::size_t max_flows = 0) const noexcept -> bool {
            return max_flows != 0 && flows_.size() >= max_flows;
        }

        [[nodiscard]] auto find(UdpQuicFlowKey const& key) noexcept -> PendingQuicFlow* {
            for (auto& f : flows_) {
                if (f.key == key) return &f;
            }
            return nullptr;
        }

        [[nodiscard]] auto take(UdpQuicFlowKey const& key) -> std::optional<PendingQuicFlow> {
            for (std::size_t i = 0; i < flows_.size(); ++i) {
                if (flows_[i].key == key) {
                    PendingQuicFlow out = std::move(flows_[i]);
                    if (i + 1 != flows_.size()) flows_[i] = std::move(flows_.back());
                    flows_.pop_back();
                    return out;
                }
            }
            return std::nullopt;
        }

        [[nodiscard]] auto insert(PendingQuicFlow flow, std::size_t max_flows = 0) -> bool {
            if (max_flows != 0 && flows_.size() >= max_flows) return false;
            flows_.push_back(std::move(flow));
            return true;
        }

        [[nodiscard]] auto earliest_deadline() const noexcept -> std::optional<Clock::time_point> {
            if (flows_.empty()) return std::nullopt;
            Clock::time_point best = flows_.front().deadline;
            for (std::size_t i = 1; i < flows_.size(); ++i) {
                if (flows_[i].deadline < best) best = flows_[i].deadline;
            }
            return best;
        }

        [[nodiscard]] auto take_expired(Clock::time_point now) -> std::vector<PendingQuicFlow> {
            std::vector<PendingQuicFlow> out;
            for (std::size_t i = 0; i < flows_.size();) {
                if (now >= flows_[i].deadline) {
                    out.push_back(std::move(flows_[i]));
                    if (i + 1 != flows_.size()) flows_[i] = std::move(flows_.back());
                    flows_.pop_back();
                } else {
                    ++i;
                }
            }
            return out;
        }

        auto clear() noexcept -> void {
            flows_.clear();
            wake_armed = false;
        }

        [[nodiscard]] static auto make_datagram(UdpDatagramRef const& ref) -> PendingQuicDatagram {
            PendingQuicDatagram d{};
            d.token = ref.token;
            d.payload.assign(ref.payload.begin(), ref.payload.end());
            if (!ref.fragmented && !ref.raw_packet.empty()) {
                auto n = std::min(ref.raw_packet.size(), kMaxRawPrefixBytes);
                d.raw_prefix.assign(ref.raw_packet.begin(), ref.raw_packet.begin() + static_cast<std::ptrdiff_t>(n));
            }
            d.fragmented = ref.fragmented;
            d.dscp = ref.dscp;
            d.received = ref.received;
            d.ingress = ref.ingress;
            return d;
        }
    };

    struct TunUdpQuicOps {
        using Clock = std::chrono::steady_clock;

        static auto is_send_in_progress(udp::RoutedError const& err) noexcept -> bool {
            if (auto const* be = std::get_if<udp::BridgeError>(&err))
                if (auto const* ue = std::get_if<udp::Error>(be))
                    return *ue == udp::Error::send_in_progress;
            return false;
        }

        template<class Host>
        static auto wake_after(Host& h, Clock::time_point dl, std::uint64_t g) -> capy::task<> {
            (void)co_await corosio::delay(dl);
            if (h.stop_flag.load(std::memory_order_acquire)) co_return;
            if (h.udp_quic_pending.wake_gen == g) {
                h.udp_quic_pending.wake_armed = false;
                h.notify_tx();
            }
        }

        template<class Host>
        static auto arm_wake(Host& host) -> void {
            auto next = host.udp_quic_pending.earliest_deadline();
            if (!next) return;
            if (host.udp_quic_pending.wake_armed && *next >= host.udp_quic_pending.wake_at) return;
            host.udp_quic_pending.wake_armed = true;
            host.udp_quic_pending.wake_at = *next;
            auto gen = ++host.udp_quic_pending.wake_gen;
            capy::run_async(host.routing.executor_context().get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                wake_after(host, *next, gen));
        }

        template<class Host>
        static auto try_defer(Host& host, UdpQuicFlowKey const& key, udp::FlowId flow,
            UdpDatagramRef const& first, std::unique_ptr<sniff::QuicProbe>& probe,
            std::chrono::milliseconds waiting_timeout, Clock::time_point deadline,
            std::uint32_t max_packets = TunUdpQuicPending::kMaxPendingPackets,
            std::uint32_t max_crypto_bytes = sniff::kDefaultSniffMaxCryptoBytes,
            std::uint32_t max_flows = 0) -> bool {
            auto max_idle = host.cfg.udp_idle_ms > 50 ? host.cfg.udp_idle_ms - 50 : std::uint64_t{0};
            auto sniff_to = std::min(waiting_timeout, std::chrono::milliseconds(max_idle));
            auto sniff_dl = std::min(deadline, first.received + sniff_to);
            auto const byte_cap = max_crypto_bytes
                ? std::max<std::size_t>(TunUdpQuicPending::kMaxPendingBytes, std::size_t(max_crypto_bytes) * 4)
                : std::size_t{0};
            if (host.udp_quic_pending.full(max_flows) || (byte_cap != 0 && first.payload.size() > byte_cap) ||
                sniff_to.count() <= 0 || Clock::now() >= sniff_dl)
                return false;
            PendingQuicFlow pf{};
            pf.key = key;
            pf.flow = flow;
            pf.probe = std::move(probe);
            pf.deadline = sniff_dl;
            pf.buffered_bytes = first.payload.size();
            pf.max_packets = max_packets;
            pf.max_bytes = byte_cap;
            pf.packets.reserve(max_packets ? std::min<std::size_t>(max_packets, 16) : 16);
            pf.packets.push_back(TunUdpQuicPending::make_datagram(first));
            if (!host.udp_quic_pending.insert(std::move(pf), max_flows)) return false;
            arm_wake(host);
            return true;
        }

        template<class Host, class Replay>
        static auto finalize(Host& host, PendingQuicFlow& pending, sniff::QuicProbeResult const& quic,
            std::uint64_t now, Replay&& replay) -> void {
            std::array<UdpDatagramRef, TunUdpQuicPending::kMaxPendingPackets> stack_refs{};
            std::vector<UdpDatagramRef> heap_refs;
            std::span<UdpDatagramRef const> span;
            if (pending.packets.size() <= stack_refs.size()) {
                for (std::size_t i = 0; i < pending.packets.size(); ++i) stack_refs[i] = pending.packets[i].as_ref();
                span = std::span(stack_refs).first(pending.packets.size());
            } else {
                heap_refs.reserve(pending.packets.size());
                for (auto const& p : pending.packets) heap_refs.push_back(p.as_ref());
                span = heap_refs;
            }
            replay(host, pending.key.ipv6, pending.flow, pending.key, span, now, quic);
        }

        template<class Host, class Replay>
        static auto sweep(Host& host, std::uint64_t now, Replay&& replay) -> bool {
            if (host.udp_quic_pending.empty()) return false;
            auto expired = host.udp_quic_pending.take_expired(Clock::now());
            sniff::QuicProbeResult const timed_out{};
            for (auto& pending : expired) finalize(host, pending, timed_out, now, replay);
            if (!host.udp_quic_pending.empty()) arm_wake(host);
            return !expired.empty();
        }

        template<class Host, class Replay>
        static auto handle_send_in_progress(Host& host, UdpQuicFlowKey const& key, std::span<std::uint8_t const> payload,
            std::span<std::uint8_t const> raw_pkt, bool fragmented, std::uint8_t dscp, std::uint64_t now,
            std::optional<sniff::QuicProbeResult>& retry_quic, Replay&& replay) -> bool {
            net::UdpEndpoint source{static_cast<std::uint8_t>(key.ipv6 ? 6 : 4), key.src_ip, key.src_port};
            if (auto* found = host.udp_quic_pending.find(key)) {
                auto received = Clock::now();
                if (received >= found->deadline) {
                    auto pending = *host.udp_quic_pending.take(key);
                    sniff::QuicProbeResult const timed_out{};
                    finalize(host, pending, timed_out, now, replay);
                    if (!host.udp_quic_pending.empty()) arm_wake(host);
                    return true;
                }
                auto res = found->probe->feed(payload);
                bool const pkt_ok = found->max_packets == 0 || found->packets.size() < found->max_packets;
                bool const bytes_ok = found->max_bytes == 0 || found->buffered_bytes + payload.size() <= found->max_bytes;
                if (pkt_ok && bytes_ok) {
                    auto ingress = host.routing.transparent_metadata(source, dscp);
                    found->packets.push_back(TunUdpQuicPending::make_datagram({0, payload, raw_pkt, fragmented, dscp, received, ingress}));
                    found->buffered_bytes += payload.size();
                    bool const pkt_full = found->max_packets != 0 && found->packets.size() >= found->max_packets;
                    bool const bytes_full = found->max_bytes != 0 && found->buffered_bytes >= found->max_bytes;
                    if (res.status == sniff::QuicProbeStatus::matched || res.status == sniff::QuicProbeStatus::unknown ||
                        pkt_full || bytes_full) {
                        auto pending = *host.udp_quic_pending.take(key);
                        auto final_res = res.status == sniff::QuicProbeStatus::matched ? std::move(res) : sniff::QuicProbeResult{};
                        finalize(host, pending, final_res, now, replay);
                        if (!host.udp_quic_pending.empty()) arm_wake(host);
                    }
                    return false;
                }
                auto pending = *host.udp_quic_pending.take(key);
                auto final_res = res.status == sniff::QuicProbeStatus::matched ? std::move(res) : sniff::QuicProbeResult{};
                finalize(host, pending, final_res, now, replay);
                if (!host.udp_quic_pending.empty()) arm_wake(host);
                retry_quic = std::move(final_res);
                return true;
            }
#ifdef NEXUS_ENABLE_FAKEIP
            if (host.routing.protects_fakeip(std::span(key.dst_ip).first(key.ipv6 ? 16 : 4))) {
                net::UdpEndpoint alias{static_cast<std::uint8_t>(key.ipv6 ? 6 : 4), key.dst_ip, key.dst_port};
                auto& aliases = key.ipv6 ? host.udp6_aliases : host.udp4_aliases;
                (void)TunFakeIpOps::try_enqueue_pending_udp_alias(host, aliases, alias, source, payload);
            }
#endif
            return false;
        }
    };
}
