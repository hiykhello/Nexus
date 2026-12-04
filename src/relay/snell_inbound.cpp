// Snell v5 inbound relay (none/http/tls obfs, single-user & multi-user table, TCP reuse, UDP)
// plus shared replay registry and version dispatch to Snell v6 inbound.
module relay;
import std;
import config;
import crypto;
import snell.record;
import snell.cipher;
import snell.owner;
import snell.replay;
import snell.tls_obfs;
import snell.server_reply;
import snell.server_stream;
import snell.async_record;
import snell.async_packet;
import snell.packet;
import relay.stream_relay;
import net.datagram_frame;
import net.stream_datagrams;
import rules;
import capy;
import corosio;
import :snell_common;

namespace relay {
    struct SnellReplayRegistry {
        using CachePair = std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>;
        struct Entry {
            std::shared_ptr<snell::ReplayCache<0>> replay;
            std::shared_ptr<snell::ReplayCache<0>> ping_replay;
            std::uint32_t window;
            std::size_t cap;
            snell::Bytes psk;
            Entry(snell::View key, std::uint32_t seconds, std::size_t main_cap, std::size_t ping_cap)
                : replay(std::make_shared<snell::ReplayCache<0>>(main_cap)),
                  ping_replay(std::make_shared<snell::ReplayCache<0>>(ping_cap)),
                  window(seconds), cap(main_cap), psk(key.begin(), key.end()) {}
            ~Entry() { crypto::cleanse(psk); }
        };
        std::mutex mutex;
        std::vector<std::unique_ptr<Entry>> entries;
        auto acquire_caches(snell::View key, std::uint32_t window,
                            std::optional<std::size_t> replay_cap = std::nullopt) -> std::expected<CachePair, std::string> {
            std::size_t main_cap = snell::ReplayCache<0>::kDefaultDynamicCap;
            std::size_t ping_cap = 65536;
            if (replay_cap) {
                main_cap = *replay_cap == 0 ? 0
                    : std::clamp<std::size_t>(*replay_cap, 16, snell::ReplayCache<0>::kUnlimitedDynamicCap);
                ping_cap = main_cap == 0 ? 0 : std::clamp<std::size_t>(main_cap / 4, 16, main_cap);
            }
            std::lock_guard lock(mutex);
            auto const now = std::chrono::steady_clock::now();
            std::erase_if(entries, [now](std::unique_ptr<Entry> const& e) {
                return e->replay.use_count() == 1 && e->ping_replay.use_count() == 1 &&
                    e->replay->prune_and_empty(now) && e->ping_replay->prune_and_empty(now);
            });
            for (auto const& entry : entries) {
                if (crypto::constant_time_equal(entry->psk, key)) {
                    if (entry->window != window || entry->cap != main_cap)
                        return std::unexpected("Snell listeners sharing a PSK require the same replay window and capacity");
                    return CachePair{entry->replay, entry->ping_replay};
                }
            }
            auto entry = std::make_unique<Entry>(key, window, main_cap, ping_cap);
            CachePair pair{entry->replay, entry->ping_replay};
            entries.push_back(std::move(entry));
            return pair;
        }
        auto acquire(snell::View key, std::uint32_t window, std::optional<std::size_t> replay_cap = std::nullopt)
            -> std::expected<std::shared_ptr<snell::ReplayCache<0>>, std::string> {
            auto pair = acquire_caches(key, window, replay_cap);
            if (!pair) return std::unexpected(pair.error());
            return std::move(pair->first);
        }
    };

    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
        return std::make_shared<SnellReplayRegistry>();
    }

    namespace snell_detail {
        auto acquire_snell_replay(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                  std::optional<std::size_t> replay_cap)
            -> std::expected<std::shared_ptr<snell::ReplayCache<0>>, std::string> {
            return registry.acquire(key, window, replay_cap);
        }
        auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                       std::optional<std::size_t> replay_cap)
            -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string> {
            return registry.acquire_caches(key, window, replay_cap);
        }
    }

    namespace {
        using namespace std::chrono_literals;
        using namespace snell_detail;
        using Socket = SnellObfsSocket<corosio::tcp_socket>;

        struct Profile {
            snell::ServerOwner<0> owner;
            snell::ObfsMode obfs_mode;
            std::vector<std::string> user_names;
            Profile(snell::Credential c, std::uint32_t window,
                    std::shared_ptr<snell::ReplayCache<0>> replay,
                    std::shared_ptr<snell::ReplayCache<0>> ping_replay,
                    snell::ObfsMode obfs, std::vector<std::string> names)
                : owner(std::move(c), std::chrono::seconds(window), std::move(replay), std::move(ping_replay)),
                  obfs_mode(obfs), user_names(std::move(names)) {}
        };

        struct Stream {
            snell::ServerStream<Socket> stream;
            Stream(Socket& s, snell::Record<snell::Cipher> r, snell::Record<snell::Cipher> w, snell::Bytes early)
                : stream(s, std::move(r), std::move(w), std::move(early)) {}
            auto read(std::span<std::uint8_t> b) { return stream.read(b, Clock::now() + 300s); }
            auto send(std::span<std::uint8_t const> b) { return stream.send(b, Clock::now() + 300s); }
            auto close_output() { return stream.close_output(Clock::now() + 300s); }
            auto cancel() noexcept -> void { stream.cancel(); }
        };

        class PacketBridge {
            snell::AsyncRecord<Socket, snell::Cipher> records_;
            snell::AsyncPacket<decltype(records_)> packets_;
            capy::async_mutex send_lock_;
            net::DatagramDecoder input_{net::DatagramFraming{}};
            std::optional<snell::Packet> early_;
            snell::Bytes output_;
            std::size_t offset_ = 0;
        public:
            PacketBridge(Socket& s, snell::Record<snell::Cipher> r, snell::Record<snell::Cipher> w,
                         std::optional<snell::Packet> early)
                : records_(s, std::move(r), std::move(w)), packets_(records_, false), early_(std::move(early)) {}
            auto cancel() noexcept -> void { packets_.cancel(); }
            auto read(std::span<std::uint8_t> data, Clock::time_point deadline)
                -> capy::task<std::expected<std::size_t, std::string>> {
                if (data.empty()) co_return std::unexpected("empty Snell packet buffer");
                if (offset_ == output_.size()) {
                    std::optional<snell::Packet> packet;
                    if (early_) {
                        packet = std::move(early_);
                        early_.reset();
                    } else {
                        auto value = co_await packets_.receive(deadline);
                        if (!value) co_return std::unexpected("Snell packet receive failed");
                        packet = std::move(*value);
                    }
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
                auto result = co_await packets_.send(*packet, {}, deadline);
                co_return bool(result);
            }
        };

        auto admit_user(Session& session, Profile const& profile, std::optional<std::size_t> index) -> bool {
            if (!index || *index >= profile.user_names.size()) return true;
            auto const& name = profile.user_names[*index];
            return name.empty() || session.admit_principal(name);
        }

        auto serve(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                   Profile& profile) -> capy::task<> {
            auto fail = [&] { session.close(); session.done = true; };
            auto deadline = session.started + 10s;
            Socket socket(session.client, profile.obfs_mode, true);
            auto start = co_await profile.owner.start(socket, deadline);
            if (!start || session.closed) { fail(); co_return; }
            auto request = std::move(start->request);
            auto early = std::move(start->early);
            std::optional<std::size_t> initial_user = start->user_index;
            if (!admit_user(session, profile, initial_user)) { fail(); co_return; }
            std::optional<snell::Record<snell::Cipher>> reader(std::move(start->reader)), writer;

            auto send_error = [&](std::uint8_t code, std::string_view msg) -> capy::task<> {
                if (session.closed) co_return;
                auto err_dl = Clock::now() + 2s;
                session.handshake_deadline = std::max(session.handshake_deadline, err_dl + 300ms);
                bool sent = false;
                if (!writer) sent = bool(co_await snell::server_error_reply(socket, profile.owner.psk(), code, msg, err_dl));
                else sent = bool(co_await snell::send_record(socket, *writer, snell::encode_error_reply(code, msg), {}, err_dl));
                if (!sent || session.closed) co_return;
                co_await snell_drain_after_error(session);
            };

            for (;;) {
                if (request.command == 0) {
                    static constexpr std::array<std::uint8_t, 1> pong{1};
                    if (!writer) (void)co_await snell::server_initial_reply(socket, profile.owner.psk(), pong, deadline);
                    else (void)co_await snell::send_record(socket, *writer, pong, {}, deadline);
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
                        auto initial = co_await snell::server_reply(socket, profile.owner.psk(), deadline);
                        if (!initial || session.closed) { fail(); co_return; }
                        writer.emplace(std::move(*initial));
                    } else {
                        snell::Bytes ack{0};
                        if (!co_await snell::send_record(socket, *writer, ack, {}, deadline) || session.closed) {
                            fail();
                            co_return;
                        }
                    }
                    Stream incoming(socket, std::move(*reader), std::move(*writer), std::move(early));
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
                    auto next = co_await snell::receive_record(socket, *reader, Clock::now() + 300s);
                    if (!next || next->empty() || session.closed) { fail(); co_return; }
                    struct ErasePlain { snell::Bytes& bytes; ~ErasePlain() { crypto::cleanse(bytes); } } erase_plain{*next};
                    auto parsed = snell::parse_request(*next);
                    if (!parsed) { fail(); co_return; }
                    struct EraseIdentity { snell::Request& req; ~EraseIdentity() { crypto::cleanse(req.client_id); } } erase_id{parsed->request};
                    if (profile.owner.is_multi_user()) {
                        auto matched = profile.owner.authenticate(parsed->request);
                        if (!matched) { fail(); co_return; }
                        if (initial_user && *initial_user != matched->index) { fail(); co_return; }
                        if (!initial_user) {
                            initial_user = matched->index;
                            if (!admit_user(session, profile, initial_user)) { fail(); co_return; }
                        }
                    } else if (!profile.owner.accepts(parsed->request)) {
                        fail();
                        co_return;
                    }
                    early.assign(next->begin() + static_cast<std::ptrdiff_t>(parsed->consumed), next->end());
                    crypto::cleanse(parsed->request.client_id);
                    parsed->request.client_id.clear();
                    request = std::move(parsed->request);
                    session.started = Clock::now();
                    session.handshake_deadline = session.started + 10s;
                    session.relaying = false;
                    deadline = session.handshake_deadline;
                    continue;
                }
                if (request.command == 6) {
                    std::optional<snell::Packet> pending;
                    if (!early.empty()) {
                        auto p = snell::parse_packet(early, true);
                        if (!p) { fail(); co_return; }
                        pending = std::move(*p);
                    }
                    if (!writer) {
                        auto initial = co_await snell::server_reply(socket, profile.owner.psk(), deadline);
                        if (!initial || session.closed) { fail(); co_return; }
                        writer.emplace(std::move(*initial));
                    } else {
                        snell::Bytes ack{0};
                        if (!co_await snell::send_record(socket, *writer, ack, {}, deadline) || session.closed) {
                            fail();
                            co_return;
                        }
                    }
                    PacketBridge incoming(socket, std::move(*reader), std::move(*writer), std::move(pending));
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

    auto make_snell_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        if (!cfg.replay_window_seconds || cfg.replay_window_seconds > 86400)
            return std::unexpected("invalid Snell replay window");
        if (cfg.replay_cache_capacity && ((*cfg.replay_cache_capacity > 0 && *cfg.replay_cache_capacity < 16) ||
            *cfg.replay_cache_capacity > snell::ReplayCache<0>::kUnlimitedDynamicCap))
            return std::unexpected("invalid Snell replay cache capacity");
        if (!registry) return std::unexpected("Snell replay registry is required");
        if (cfg.version == 6) return snell_detail::make_snell_v6_inbound_factory(cfg, std::move(registry));
        if (cfg.version != 5) return std::unexpected("unsupported Snell inbound version (expected 5 or 6)");
        auto obfs = snell_detail::effective_obfs(cfg.obfs_mode, cfg.http_obfs);
        auto credential = snell_detail::load_v5_server_credential(cfg);
        if (!credential) return std::unexpected(credential.error());
        auto caches = registry->acquire_caches(credential->psk(), cfg.replay_window_seconds, cfg.replay_cache_capacity);
        if (!caches) return std::unexpected(caches.error());
        std::vector<std::string> names;
        names.reserve(cfg.users.size());
        for (auto const& u : cfg.users) names.push_back(u.name);
        auto profile = std::make_unique<Profile>(
            std::move(*credential), cfg.replay_window_seconds,
            std::move(caches->first), std::move(caches->second), obfs, std::move(names));
        return InboundFactory{[profile = std::move(profile)](
                                  Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve(session, context, policy, *profile);
        }};
    }

    auto make_snell_inbound_factory(
        std::string_view psk, std::optional<std::string_view> user, std::uint32_t window,
        std::shared_ptr<SnellReplayRegistry> registry, bool http_obfs) -> std::expected<InboundFactory, std::string> {
        config::SnellInbound cfg{};
        cfg.psk_file = std::string(psk);
        cfg.version = 5;
        cfg.http_obfs = http_obfs;
        cfg.obfs_mode = http_obfs ? config::SnellObfsMode::http : config::SnellObfsMode::none;
        if (user) cfg.user_file = std::string(*user);
        cfg.replay_window_seconds = window;
        return make_snell_inbound_factory(cfg, std::move(registry));
    }
}
