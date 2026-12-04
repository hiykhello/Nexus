// Snell v6 inbound relay (shaping modes, constant-time multi-user table, replay protection, TCP reuse, UDP).
module relay;
import std;
import config;
import snell.record;
import snell.packet;
import snell.replay;
import snell.tls_obfs;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_server;
import relay.stream_relay;
import net.datagram_frame;
import net.stream_datagrams;
import rules;
import capy;
import corosio;
import :snell_common;

namespace relay::snell_detail {
    auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                   std::optional<std::size_t> replay_cap = std::nullopt)
        -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string>;

    namespace {
        struct V6Profile {
            snell::v6::ServerOwner<0> owner;
            V6Profile(snell::v6::ServerCredential cred, std::uint32_t window,
                      std::shared_ptr<snell::ReplayCache<0>> replay,
                      std::shared_ptr<snell::ReplayCache<0>> ping_replay)
                : owner(std::move(cred), std::chrono::seconds(window), std::move(replay), std::move(ping_replay)) {}
        };

        struct V6Stream {
            snell::v6::ServerStream<corosio::tcp_socket> stream;
            V6Stream(corosio::tcp_socket& s, snell::v6::RecordReader r, snell::v6::RecordWriter w, snell::Bytes early)
                : stream(s, std::move(r), std::move(w), std::move(early)) {}
            auto read(std::span<std::uint8_t> b) { return stream.read(b, Clock::now() + 300s); }
            auto send(std::span<std::uint8_t const> b) { return stream.send(b, Clock::now() + 300s); }
            auto close_output() { return stream.close_output(Clock::now() + 300s); }
            auto cancel() noexcept -> void { stream.cancel(); }
        };

        class V6PacketBridge {
            snell::v6::AsyncPacket<corosio::tcp_socket> packets_;
            capy::async_mutex send_lock_;
            net::DatagramDecoder input_{net::DatagramFraming{}};
            snell::Bytes output_;
            std::size_t offset_ = 0;
        public:
            V6PacketBridge(corosio::tcp_socket& s, snell::v6::RecordReader r, snell::v6::RecordWriter w)
                : packets_(s, std::move(r), std::move(w), false) {}
            auto cancel() noexcept -> void { packets_.cancel(); }
            auto read(std::span<std::uint8_t> data, Clock::time_point deadline)
                -> capy::task<std::expected<std::size_t, std::string>> {
                if (data.empty()) co_return std::unexpected("empty Snell v6 packet buffer");
                if (offset_ == output_.size()) {
                    auto packet = co_await packets_.receive(deadline);
                    if (!packet) co_return std::unexpected("Snell v6 packet receive failed");
                    auto frame = snell_packet_to_frame(*packet, true);
                    if (!frame) { cancel(); co_return std::unexpected(frame.error()); }
                    output_ = std::move(*frame);
                    offset_ = 0;
                }
                auto n = std::min(data.size(), output_.size() - offset_);
                std::ranges::copy(std::span(output_).subspan(offset_, n), data.begin());
                offset_ += n;
                co_return n;
            }
            auto send(std::span<std::uint8_t const> wire, Clock::time_point deadline) -> capy::task<bool> {
                auto [ec, lock] = co_await send_lock_.scoped_lock();
                if (ec) co_return false;
                auto packet = snell_frame_to_packet(input_, wire, false);
                if (!packet) { cancel(); co_return false; }
                auto result = co_await packets_.send(*packet, deadline);
                co_return bool(result);
            }
        };

        auto admit_v6_user(Session& session, V6Profile const& profile, std::optional<std::size_t> index) -> bool {
            if (!index) return true;
            auto const* table = profile.owner.credential().users();
            if (!table) return true;
            auto name = table->user_name(*index);
            return name.empty() || session.admit_principal(name);
        }

        auto serve_v6(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                      V6Profile& profile) -> capy::task<> {
            auto fail = [&] { session.close(); session.done = true; };
            auto deadline = session.started + 10s;
            auto start = co_await profile.owner.start(session.client, deadline);
            if (!start || session.closed) { fail(); co_return; }
            auto request = std::move(start->request);
            auto early = std::move(start->early);
            std::optional<std::size_t> initial_user = start->user_index;
            if (!admit_v6_user(session, profile, initial_user)) { fail(); co_return; }
            std::optional<snell::v6::RecordReader> reader(std::move(start->reader));
            std::optional<snell::v6::RecordWriter> writer;

            auto send_error = [&](std::uint8_t code, std::string_view msg) -> capy::task<> {
                if (session.closed) co_return;
                auto err_dl = Clock::now() + 2s;
                session.handshake_deadline = std::max(session.handshake_deadline, err_dl + 300ms);
                bool sent = false;
                if (!writer) sent = bool(co_await profile.owner.reply_error(session.client, code, msg, err_dl));
                else sent = bool(co_await profile.owner.reply_error_reuse(session.client, *writer, code, msg, err_dl));
                if (!sent || session.closed) co_return;
                co_await snell_drain_after_error(session);
            };

            for (;;) {
                if (request.command == 0) {
                    static constexpr std::array<std::uint8_t, 1> pong{0x01};
                    if (!writer) (void)co_await profile.owner.reply_pong(session.client, deadline);
                    else (void)co_await snell::v6::send_stream(session.client, *writer, pong, deadline);
                    fail();
                    co_return;
                }
                if (request.command == 1 || request.command == 5) {
                    auto destination = snell_target_request(request.host, request.port);
                    if (!destination) { co_await send_error(1, "invalid target"); fail(); co_return; }
                    auto dialed = co_await snell_dial_target(session, context, policy, *destination, early, deadline);
                    if (!dialed.ok || session.closed) {
                        if (!session.closed && !dialed.reject_drop) co_await send_error(dialed.error_code, "dial failed");
                        fail();
                        co_return;
                    }
                    if (!writer) {
                        auto initial = co_await profile.owner.reply_tunnel(session.client, {}, deadline);
                        if (!initial || session.closed) { fail(); co_return; }
                        writer.emplace(std::move(*initial));
                    } else if (!co_await profile.owner.reply_tunnel_reuse(session.client, *writer, {}, deadline) || session.closed) {
                        fail();
                        co_return;
                    }
                    V6Stream incoming(session.client, std::move(*reader), std::move(*writer), std::move(early));
                    reader.reset();
                    writer.reset();
                    session.relaying = true;
                    session.touched = Clock::now();
                    try {
                        (void)co_await capy::when_all(
                            stream_relay::direction(session, stream_relay::upload(session, incoming)),
                            stream_relay::direction(session, stream_relay::download(session, incoming)));
                    } catch (...) {
                        fail();
                        throw;
                    }
                    session.end_traffic();
                    if (request.command != 5 || session.closed) { fail(); co_return; }
                    auto reusable = incoming.stream.finish();
                    if (!reusable) { fail(); co_return; }
                    reader.emplace(std::move(reusable->first));
                    writer.emplace(std::move(reusable->second));
                    session.target.close();
                    session.tunnel = {};
#ifdef NEXUS_ENABLE_FAKEIP
                    session.fakeip_target.reset();
#endif
                    session.touched = Clock::now();
                    auto next = co_await profile.owner.next_request(session.client, *reader, Clock::now() + 300s);
                    if (!next || session.closed) { fail(); co_return; }
                    if (profile.owner.credential().is_multi_user()) {
                        if (!next->user_index) { fail(); co_return; }
                        if (initial_user && *initial_user != *next->user_index) { fail(); co_return; }
                        if (!initial_user) {
                            initial_user = next->user_index;
                            if (!admit_v6_user(session, profile, initial_user)) { fail(); co_return; }
                        }
                    }
                    request = std::move(next->request);
                    early = std::move(next->early);
                    session.started = Clock::now();
                    session.handshake_deadline = session.started + 10s;
                    session.relaying = false;
                    deadline = session.handshake_deadline;
                    continue;
                }
                if (request.command == 6) {
                    if (!early.empty()) { fail(); co_return; }
                    if (!writer) {
                        auto initial = co_await profile.owner.reply_tunnel(session.client, {}, deadline);
                        if (!initial || session.closed) { fail(); co_return; }
                        writer.emplace(std::move(*initial));
                    } else if (!co_await profile.owner.reply_tunnel_reuse(session.client, *writer, {}, deadline) || session.closed) {
                        fail();
                        co_return;
                    }
                    V6PacketBridge incoming(session.client, std::move(*reader), std::move(*writer));
                    session.relaying = true;
                    session.touched = Clock::now();
                    session.begin_traffic(TrafficProtocol::snell_udp, 0);
                    session.select_traffic_path(ConnectPath::datagrams);
                    auto resolver = [&](std::string name, std::uint16_t port, Clock::time_point limit) {
                        return resolve_udp_domain(session, context, std::move(name), port, limit);
                    };
                    auto source = source_endpoint(
                        session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
                    auto router = session.ordered_tcp
                        ? ordered_datagram_router(session, context, source) : net::stream_datagrams::OrderedRouter{};
                    net::stream_datagrams::Server state(
                        session, context, incoming, policy, resolver,
                        net::DatagramFraming{}, net::ProxyAddress{}, source, std::move(router));
                    try {
                        (void)co_await capy::when_all(net::stream_datagrams::tasks(state));
                    } catch (...) {
                        fail();
                        state.cancel();
                        throw;
                    }
                    fail();
                    co_return;
                }
                fail();
                co_return;
            }
        }
    }

    auto make_snell_v6_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        if (effective_obfs(cfg.obfs_mode, cfg.http_obfs) != snell::ObfsMode::none)
            return std::unexpected("Snell v6 inbound does not support obfs options");
        if (!cfg.replay_window_seconds || cfg.replay_window_seconds > 86400)
            return std::unexpected("invalid Snell replay window");
        if (cfg.replay_cache_capacity && ((*cfg.replay_cache_capacity > 0 && *cfg.replay_cache_capacity < 16) ||
            *cfg.replay_cache_capacity > snell::ReplayCache<0>::kUnlimitedDynamicCap))
            return std::unexpected("invalid Snell replay cache capacity");
        if (!registry) return std::unexpected("Snell replay registry is required");
        auto cred = load_v6_server_credential(cfg);
        if (!cred) return std::unexpected(cred.error());
        auto caches = acquire_snell_replay_pair(*registry, cred->psk(), cfg.replay_window_seconds, cfg.replay_cache_capacity);
        if (!caches) return std::unexpected(caches.error());
        auto profile = std::make_unique<V6Profile>(
            std::move(*cred), cfg.replay_window_seconds, std::move(caches->first), std::move(caches->second));
        return InboundFactory{[profile = std::move(profile)](
                                  Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve_v6(session, context, policy, *profile);
        }};
    }
}
