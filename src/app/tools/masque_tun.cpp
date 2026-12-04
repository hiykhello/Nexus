// Cross-platform CONNECT-IP client system TUN host powered by EndpointSystemTunDevice.
module;
#include <boost/capy/ex/async_event.hpp>
module cli.masque_tun;
import std;
import config;
import cli.masque_tun_policy;
import hysteria2.transport_options;
import masque.client_session;
import masque.connect_ip;
import masque.ip_control;
import masque.ip_packet;
import net.packet_stream_socket;
import net.udp_socket;
import relay;
import quic.ech_config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import platform.socket_options;
import tls.fingerprint;
import capy;
import corosio;

namespace cli::tun_enabled {
    namespace {
        namespace io = ::corosio;
        namespace capy = ::capy;
        using Clock = std::chrono::steady_clock;

        template<class Client>
        struct LinkState {
            Client& client;
            masque::ConnectIpScope const& scope;
            relay::TrafficRegistration& traffic;
            std::optional<masque_tun::SnapshotResult> snap;
            Clock::time_point next_mtu_report{};
            std::array<std::uint8_t, 1280> mtu_report{};
            std::size_t mtu_report_size = 0;

            auto permits(std::span<std::uint8_t const> bytes, bool inbound) const noexcept -> bool {
                if (!snap || bytes.size() > snap->config.mtu) return false;
                auto pkt = masque::inspect_ip_packet(bytes);
                return pkt && masque_tun::permitted(*pkt, *snap, client.advertised_routes(), scope, inbound);
            }
        };
    }

    struct MasqueTunHost::Impl {
        config::TunInbound options;
        config::MasqueOutbound outbound;
        std::optional<std::string> lower_host;
        std::optional<std::string> config_error;
        bool on_demand = false;
        std::chrono::seconds on_demand_idle_timeout{0};
        std::vector<std::string> static_local_addresses;
        std::vector<packet::TunCidr> static_addresses;
        std::unique_ptr<masque::ClientProfile> profile;
        std::optional<quic::EchConfig> ech;
        masque::ConnectIpScope scope;
        std::vector<packet::TunCidr> routes;
        std::array<packet::TunCidr, 2> outer_hosts{};
        std::size_t outer_count = 0;
        io::endpoint peer;
        io::io_context* active_context = nullptr;
        std::shared_ptr<relay::Server> accounting_owner;
        std::unique_ptr<relay::Server> routing;
        std::jthread worker;
        mutable std::mutex mutex;
        std::condition_variable stop_cv;
        std::optional<std::string> error;
        std::string live_device_name;
        std::atomic_bool stopped{false}, failed{false};

        [[nodiscard]] auto use_detour() const noexcept -> bool {
            return outbound.detour_index && *outbound.detour_index >= 2;
        }

        auto fail(std::string reason) -> void {
            {
                std::lock_guard lock(mutex);
                if (!error) error = std::move(reason);
                failed.store(true, std::memory_order_release);
            }
            stop_cv.notify_all();
        }

        auto prepare() -> std::expected<void, std::string> {
            if (config_error) return std::unexpected(*config_error);
            if (outbound.detour_index && *outbound.detour_index == 1)
                return std::unexpected("CONNECT-IP TUN cannot detour via block");
            if (outbound.detour && !outbound.detour->empty() && *outbound.detour != "direct" && !use_detour())
                return std::unexpected("CONNECT-IP TUN detour '" + *outbound.detour + "' could not be resolved");
            if (use_detour() && !lower_host)
                return std::unexpected("CONNECT-IP TUN detour requires lower-hop host resolution");
            auto outer = platform::parse_ip_address(outbound.host);
            if (!outer) return std::unexpected("CONNECT-IP TUN requires a numeric server host");
            outer_hosts[0] = packet::TunCidr{static_cast<std::uint8_t>(outer->size == 4 ? 4 : 6), outer->bytes, static_cast<std::uint8_t>(outer->size == 4 ? 32 : 128)};
            outer_count = 1;
            if (use_detour()) {
                auto lower = platform::parse_ip_address(*lower_host);
                if (!lower) return std::unexpected("CONNECT-IP TUN lower-hop detour requires a numeric server host");
                outer_hosts[1] = packet::TunCidr{static_cast<std::uint8_t>(lower->size == 4 ? 4 : 6), lower->bytes, static_cast<std::uint8_t>(lower->size == 4 ? 32 : 128)};
                outer_count = 2;
            }
            if (options.mtu < 1280 || options.mtu > 1500) return std::unexpected("CONNECT-IP TUN MTU must be 1280..1500");
            if (outbound.ech.dns) return std::unexpected("CONNECT-IP TUN ECH DNS discovery is unsupported");
            if (!outbound.ech.config_file.empty()) {
                auto parsed_ech = quic::read_ech_config(outbound.ech.config_file);
                if (!parsed_ech) return std::unexpected("CONNECT-IP TUN ECH config: " + parsed_ech.error());
                auto origin = outbound.server_name.empty() ? std::string_view(outbound.authority) : std::string_view(outbound.server_name);
                if (!origin.empty() && parsed_ech->public_name == origin) return std::unexpected("CONNECT-IP TUN ECH public name matches the origin");
                ech.emplace(std::move(*parsed_ech));
            }
            auto parsed_static = masque_tun::parse_static_addresses(static_local_addresses, std::span(outer_hosts).first(outer_count));
            if (!parsed_static) return std::unexpected(parsed_static.error());
            static_addresses = std::move(*parsed_static);
            if (outbound.path.starts_with("/.well-known/masque/ip/")) {
                auto parsed = masque::parse_default_ip_path(outbound.path);
                if (!parsed || parsed->kind == masque::IpTargetKind::hostname)
                    return std::unexpected("CONNECT-IP TUN default path requires a wildcard or numeric target");
                scope = std::move(*parsed);
            }
            for (auto const& text : options.route_includes) {
                auto route = masque_tun::parse_route(text);
                if (!route || std::ranges::any_of(std::span(outer_hosts).first(outer_count), [&](auto const& h) { return masque_tun::route_contains(*route, h); }))
                    return std::unexpected("CONNECT-IP TUN route is invalid or includes an outer server");
                routes.push_back(*route);
            }
            if (outer->size == 4) { io::ipv4_address::bytes_type b{}; std::ranges::copy(outer->view(), b.begin()); peer = {io::ipv4_address(b), outbound.port}; }
            else peer = {io::ipv6_address(outer->bytes), outbound.port};
            if (options.socket_mark) outbound.tcp_options.binding.routing_mark = options.socket_mark;
            auto fp = tls::parse_fingerprint(config::tls_fingerprint_name(outbound.fingerprint));
            if (!fp) return std::unexpected("CONNECT-IP TUN TLS fingerprint is invalid");
            hysteria2::TransportOptions transport{std::chrono::milliseconds(outbound.handshake_timeout_ms), std::chrono::milliseconds(outbound.idle_timeout_ms), outbound.native_bytes};
            transport.max_udp_payload_size = std::min<std::size_t>(1452, options.mtu + 64);
            auto group = outbound.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
            auto loaded = masque::ClientProfile::load(outbound.server_name, outbound.ca_file, outbound.authority, outbound.bearer_file,
                group, outbound.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, transport, *fp,
                outbound.certificate_sha256, outbound.remote_public_key_spki);
            if (!loaded) return std::unexpected(loaded.error());
            profile = std::move(*loaded);
            return {};
        }

        template<class Client>
        auto bridge(io::io_context& context, Client& client, relay::Server& server, Clock::time_point deadline) -> capy::task<capy::results<>> {
            std::unique_ptr<packet::EndpointTunPort> tun_port;
            masque_tun::TunWatcher watcher;
            relay::TrafficRegistration traffic;
            LinkState<Client> link{client, scope, traffic};
            std::vector<std::uint8_t> scratch(65536), pending_tun_rx, pending_tun_tx;

            struct Cleanup {
                Impl& owner; Client& client; masque_tun::TunWatcher& watcher; std::unique_ptr<packet::EndpointTunPort>& tun;
                ~Cleanup() {
                    watcher.stop();
                    if (tun) {
                        bool ok = tun->healthy(); tun->close(); ok = ok && tun->drained();
                        if (!ok) owner.fail("CONNECT-IP TUN removal could not be verified");
                    }
                    { std::lock_guard lk(owner.mutex); owner.live_device_name.clear(); }
                    client.request_stop();
                }
            } cleanup{*this, client, watcher, tun_port};

            if (!co_await client.connect_ip(outbound.path, deadline, options.mtu + 16, outbound.protocol, outbound.connect_headers))
                co_return capy::results<>{};
            traffic = server.track_traffic(relay::TrafficProtocol::masque_ip, relay::ConnectPath::tunnel, {}, outbound.port, true);
            if (!client.address_epoch()) {
                auto need_req = [&](unsigned ver) {
                    return std::ranges::any_of(routes, [&](auto const& r) { return r.family == ver; }) &&
                        std::ranges::none_of(static_addresses, [&](auto const& s) { return s.family == ver; });
                };
                if ((need_req(4) || need_req(6)) && !client.request_addresses(need_req(4), need_req(6))) co_return capy::results<>{};
            }

            auto is_again = [](std::error_code ec) noexcept {
                return ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                       ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory ||
                       ec == std::errc::interrupted;
            };
            std::pair<std::uint64_t, std::uint64_t> epoch{};
            unsigned burst = 0;
            while (!stopped.load(std::memory_order_acquire) && client.ready() && !traffic.close_requested()) {
                auto control = std::pair{client.address_epoch(), client.route_epoch()};
                if (control != epoch) {
                    epoch = control; link.mtu_report_size = 0; pending_tun_rx.clear(); pending_tun_tx.clear();
                    client.discard_ip_datagrams(true);
                    auto merged = masque_tun::merge_static_addresses(client.assigned_addresses(), static_addresses);
                    if (merged.empty()) {
                        watcher.stop();
                        if (tun_port) {
                            bool ok = tun_port->healthy(); tun_port->close(); ok = ok && tun_port->drained();
                            tun_port.reset();
                            if (!ok) { fail("CONNECT-IP TUN removal could not be verified"); break; }
                        }
                        { std::lock_guard lk(mutex); live_device_name.clear(); }
                        link.snap.reset();
                    } else {
                        auto next = masque_tun::snapshot(options.interface_name, options.mtu, merged, client.advertised_routes(),
                            routes, std::span(outer_hosts).first(outer_count), scope);
                        if (!next || std::ranges::any_of(next->addresses, [&](auto const& a) {
                                return std::ranges::any_of(std::span(outer_hosts).first(outer_count), [&](auto const& h) { return a.family == h.family && a.address == h.address; });
                            })) {
                            fail("CONNECT-IP TUN control snapshot is invalid or exceeds capacity"); break;
                        }
                        if (!tun_port && !next->addresses.empty()) {
                            auto opened = packet::EndpointSystemTunDevice::open(next->config);
                            if (!opened) { fail(opened.error()); break; }
                            tun_port = std::move(*opened);
                            { std::lock_guard lk(mutex); live_device_name = std::string(tun_port->device_name()); }
                            watcher.start(context, *tun_port); link.snap = std::move(*next);
                        } else if (tun_port && (!link.snap || next->config != link.snap->config)) {
                            watcher.stop();
                            auto updated = tun_port->reconfigure(next->config);
                            if (!updated) { fail(updated.error()); break; }
                            { std::lock_guard lk(mutex); live_device_name = std::string(tun_port->device_name()); }
                            watcher.start(context, *tun_port); link.snap = std::move(*next);
                        }
                    }
                }
                if (!tun_port && Clock::now() >= deadline) break;

                bool moved = false;
                if (tun_port) {
                    if (link.mtu_report_size && client.send(std::span(link.mtu_report).first(link.mtu_report_size))) { link.mtu_report_size = 0; moved = true; }
                    if (!pending_tun_tx.empty()) {
                        if (client.send(pending_tun_tx)) { traffic.count(true, pending_tun_tx.size(), true); pending_tun_tx.clear(); moved = true; }
                    }
                    if (pending_tun_tx.empty()) {
                        for (unsigned i = 0; i < 16; ++i) {
                            auto rd = tun_port->read_packet(scratch);
                            if (!rd) { if (is_again(rd.error())) break; fail("CONNECT-IP TUN read failed: " + rd.error().message()); co_return capy::results<>{}; }
                            if (!*rd) break;
                            auto pkt = std::span<std::uint8_t const>(scratch).first(**rd);
                            if (!link.permits(pkt, false)) continue;
                            if (client.send(pkt)) { traffic.count(true, pkt.size(), true); moved = true; }
                            else { pending_tun_tx.assign(pkt.begin(), pkt.end()); moved = false; break; }
                        }
                    }
                    if (!pending_tun_rx.empty()) {
                        auto wr = tun_port->write_packet(pending_tun_rx);
                        if (wr) { traffic.count(false, pending_tun_rx.size(), true); pending_tun_rx.clear(); moved = true; }
                        else if (!is_again(wr.error())) { fail("CONNECT-IP TUN write failed: " + wr.error().message()); co_return capy::results<>{}; }
                    }
                    if (pending_tun_rx.empty()) {
                        for (unsigned i = 0; i < 16; ++i) {
                            auto pkt = client.try_receive(); if (!pkt) break;
                            moved = true;
                            if (link.permits(*pkt, true)) {
                                auto wr = tun_port->write_packet(*pkt);
                                if (wr) traffic.count(false, pkt->size(), true);
                                else if (is_again(wr.error())) { pending_tun_rx = std::move(*pkt); break; }
                                else { fail("CONNECT-IP TUN write failed: " + wr.error().message()); co_return capy::results<>{}; }
                            } else if (link.snap && pkt->size() > link.snap->config.mtu && !link.mtu_report_size && Clock::now() >= link.next_mtu_report) {
                                if (auto view = masque::inspect_ip_packet(*pkt); view && masque_tun::permitted(*view, *link.snap, client.advertised_routes(), scope, true)) {
                                    auto err_pkt = masque_tun::packet_too_big(*view, link.snap->config.mtu, link.mtu_report);
                                    if (!err_pkt.empty()) { if (!client.send(err_pkt)) link.mtu_report_size = err_pkt.size(); link.next_mtu_report = Clock::now() + std::chrono::milliseconds(100); }
                                }
                            }
                        }
                    }
                }
                watcher.wake->set_paused(!pending_tun_tx.empty());
                if (moved && ++burst < 4) continue;
                burst = 0;
                if (moved) {
                    co_await masque_tun::DeferOnExecutor{};
                    continue;
                }
                client.rx_event().clear(); watcher.wake->ev.clear();
                if ((pending_tun_tx.empty() && watcher.wake->pending.exchange(false, std::memory_order_acq_rel)) ||
                    std::pair{client.address_epoch(), client.route_epoch()} != epoch) continue;
                auto next_dl = !tun_port ? deadline : ((!pending_tun_rx.empty() || !pending_tun_tx.empty()) ? Clock::now() + std::chrono::milliseconds(5) : Clock::now() + std::chrono::milliseconds(250));
                co_await masque_tun::await_bridge_events(client.rx_event(), (tun_port && pending_tun_tx.empty()) ? &watcher : nullptr, next_dl);
                if (stopped.load(std::memory_order_acquire)) break;
            }
            co_return capy::results<>{};
        }

        template<class Client>
        auto drive(io::io_context& context, Client& client, relay::Server& server, Clock::time_point deadline) -> capy::task<> {
            struct Finish { Client& client; ~Finish() { client.finish(); } } finish{client};
            (void)co_await capy::when_all(client.run(), bridge(context, client, server, deadline));
        }

        auto drive_direct(io::io_context& context, relay::Server& server, Clock::time_point deadline) -> capy::task<> {
            auto binding = outbound.tcp_options.binding;
            if (!binding.network) {
                masque::Client<> client(context, *profile);
                if (client.start(peer, &binding, ech ? &*ech : nullptr, std::chrono::seconds(10), deadline))
                    co_await drive(context, client, server, deadline);
                co_return;
            }
            auto paths = (*binding.network)(peer.is_v6());
            binding.network.reset();
            auto stop = co_await capy::this_coro::stop_token;
            for (std::size_t idx = 0; idx < paths.indices.size(); ++idx) {
                auto now = Clock::now();
                if (stop.stop_requested() || now >= deadline) co_return;
                auto attempt = idx + 1 < paths.indices.size() ? std::min(deadline, now + paths.fallback_delay) : deadline;
                binding.interface_index = paths.indices[idx];
                masque::Client<> client(context, *profile);
                std::error_code error;
                if (!client.start(peer, &binding, ech ? &*ech : nullptr, std::chrono::seconds(10), attempt, &error)) {
                    if (platform::network::retry_interface_error(error)) continue;
                    co_return;
                }
                struct Finish { masque::Client<>& client; ~Finish() { client.finish(); } } finish{client};
                bool retry = false;
                auto authorize = [&]() -> capy::task<capy::results<>> {
                    auto ready = co_await client.wait_http_ready(attempt, stop);
                    if (ready) co_return co_await bridge(context, client, server, deadline);
                    retry = !stop.stop_requested() && client.retryable_http_handshake(attempt);
                    client.request_stop();
                    co_return capy::results<>{};
                };
                (void)co_await capy::when_all(client.run(), authorize());
                if (!retry) co_return;
            }
        }

        auto drive_detour(relay::Server& server, Clock::time_point deadline) -> capy::task<> {
            auto quota = server.acquire_session();
            if (!quota) co_return;
            auto& context = server.executor_context();
            net::UdpEndpoint transport_peer;
            relay::Session session(context);
            session.physical_peer = &transport_peer;
            server.attach_session(session, std::move(*quota));
            auto tunnel = server.open_packet_tunnel(session, *outbound.detour_index);
            if (!tunnel) co_return;
            struct Cancel { relay::PacketTunnel& tunnel; ~Cancel() { tunnel.cancel(); } } cancel{*tunnel};
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback canceled(stop, [&]() noexcept { tunnel->cancel(); });
            if (stop.stop_requested()) co_return;
            auto connected = co_await tunnel->connect_until(net::packet_peer_address(peer), deadline);
            if (connected != relay::PacketConnectResult::connected || stop.stop_requested()) co_return;
            if (!transport_peer.port) { fail("CONNECT-IP TUN could not identify physical detour peer"); co_return; }
            auto address = transport_peer.address;
            auto family = transport_peer.family;
            if (family == 6 && address[10] == 255 && address[11] == 255 &&
                std::ranges::all_of(std::span(address).first<10>(), [](auto b) { return b == 0; })) {
                address = {address[12], address[13], address[14], address[15]};
                family = 4;
            }
            packet::TunCidr outer{family, address, static_cast<std::uint8_t>(family == 4 ? 32 : 128)};
            if (std::ranges::any_of(routes, [&](auto const& r) { return masque_tun::route_contains(r, outer); })) {
                fail("CONNECT-IP TUN route includes the connected physical detour peer");
                co_return;
            }
            outer_hosts[1] = outer;
            outer_count = 2;
            masque::Client<net::PacketStreamSocket<relay::PacketTunnel>> client(context, *profile);
            if (!client.socket().attach(*tunnel, tunnel->transport(), peer)) co_return;
            auto prepared = co_await client.socket().prepare(deadline);
            if (!prepared || stop.stop_requested()) co_return;
            if (client.start(peer, nullptr, ech ? &*ech : nullptr, std::chrono::seconds(10)))
                co_await drive(context, client, server, deadline);
        }

        auto run(relay::Server& server) -> void {
            bool const detoured = use_detour();
            std::optional<io::io_context> direct;
            if (!detoured) direct.emplace();
            auto& context = detoured ? server.executor_context() : *direct;
            struct ClearContext {
                Impl& owner;
                ~ClearContext() { std::lock_guard lk(owner.mutex); owner.active_context = nullptr; }
            } clear_ctx{*this};
            { std::lock_guard lk(mutex); active_context = &context; }
            auto backoff = std::chrono::milliseconds(100);
            while (!stopped.load(std::memory_order_acquire) && !failed.load(std::memory_order_acquire)) {
                bool done = false;
                std::stop_source cancel;
                auto deadline = Clock::now() + std::chrono::milliseconds(outbound.connect_timeout_ms);
                capy::run_async(context.get_executor(), cancel.get_token(),
                    [&]() noexcept { done = true; context.stop(); },
                    [&](std::exception_ptr) noexcept { done = true; context.stop(); })
                    (detoured ? drive_detour(server, deadline) : drive_direct(context, server, deadline));
                while (!done) {
                    context.restart();
                    bool stop_now = false;
                    { std::lock_guard lk(mutex); stop_now = stopped.load(std::memory_order_relaxed); }
                    if (stop_now) cancel.request_stop();
                    context.run();
                }
                if (stopped.load(std::memory_order_acquire) || failed.load(std::memory_order_acquire)) break;
                auto retry_at = Clock::now() + backoff;
                {
                    std::unique_lock lk(mutex);
                    stop_cv.wait_until(lk, retry_at, [this] {
                        return stopped.load(std::memory_order_acquire) || failed.load(std::memory_order_acquire);
                    });
                }
                backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
            }
        }
    };

    MasqueTunHost::MasqueTunHost(config::TunInbound options, config::MasqueOutbound outbound, std::optional<std::string> lower_host)
        : impl_(new Impl{std::move(options), std::move(outbound), std::move(lower_host)}) {}

    MasqueTunHost::MasqueTunHost(config::MasqueClientEndpoint const& ep, std::optional<std::string> lower_host) {
        config::TunInbound tun{};
        tun.interface_name = ep.l3.interface_name.empty() ? "masque0" : ep.l3.interface_name;
        tun.mtu = ep.l3.mtu;
        tun.route_includes = ep.advertise_routes;
        tun.socket_mark = ep.tcp_options.binding.routing_mark;
        config::MasqueOutbound out{};
        out.host = ep.host; out.port = ep.port; out.authority = ep.authority;
        out.bearer_file = ep.bearer_file; out.server_name = ep.server_name; out.ca_file = ep.ca_file;
        out.key_exchange = ep.key_exchange; out.fingerprint = ep.fingerprint;
        out.handshake_timeout_ms = ep.handshake_timeout_ms; out.idle_timeout_ms = ep.idle_timeout_ms;
        out.native_bytes = ep.native_bytes; out.bootstrap_resolver = ep.bootstrap_resolver;
        out.bootstrap_index = ep.bootstrap_index; out.detour = ep.detour; out.detour_index = ep.detour_index;
        out.connect_timeout_ms = ep.connect_timeout_ms; out.tcp_options = ep.tcp_options; out.ech = ep.ech;
        out.certificate_sha256 = ep.certificate_sha256; out.remote_public_key_spki = ep.remote_public_key_spki;
        out.connect_ip = true; out.path = ep.path; out.mtu = ep.l3.mtu;
        out.protocol = ep.protocol; out.connect_headers = ep.headers;
        std::optional<std::string> err;
        if (ep.l3.on_demand)
            err = "MASQUE CONNECT-IP system TUN does not support on-demand mode";
        else if (ep.version != 1 && ep.version != 2 && ep.version != 3)
            err = "MASQUE client endpoint version must be 1, 2, or 3";
        else if (ep.version != 3 && ep.disable_version_fallback)
            err = "MASQUE client endpoint HTTP/" + std::to_string(ep.version) + " is unsupported when disable-version-fallback is enabled";
        else if (ep.bearer_file.empty() && !ep.basic_username.empty())
            err = "MASQUE client endpoint HTTP/3 CONNECT-IP requires bearer-file authentication";
        std::vector<std::string> local_addrs = ep.local_addresses;
        auto has_fam = [&](std::uint8_t fam) {
            return std::ranges::any_of(local_addrs, [&](auto const& s) {
                auto slash = s.find('/');
                auto ip = platform::parse_ip_address(std::string_view(s).substr(0, slash));
                return ip && ip->size == (fam == 4 ? 4u : 16u);
            });
        };
        if (ep.local_v4 && !has_fam(4)) {
            if (auto ip = platform::format_ip_address(*ep.local_v4)) local_addrs.push_back(*ip + "/32");
        }
        if (ep.local_v6 && !has_fam(6)) {
            if (auto ip = platform::format_ip_address(*ep.local_v6)) local_addrs.push_back(*ip + "/128");
        }
        impl_.reset(new Impl{std::move(tun), std::move(out), std::move(lower_host), std::move(err),
                             ep.l3.on_demand, std::chrono::seconds(ep.l3.idle_timeout_s), std::move(local_addrs)});
    }
    MasqueTunHost::~MasqueTunHost() { stop(); }
    auto MasqueTunHost::start(relay::Server& server) -> std::expected<std::string, std::string> {
        auto ready = impl_->prepare();
        if (!ready) return std::unexpected(ready.error());
        if (impl_->use_detour()) {
            auto prepared = server.prepare_routing(1);
            if (!prepared) return std::unexpected("cannot prepare CONNECT-IP TUN outbound: " + prepared.error().message());
            auto active = server.activate_context();
            if (!active) return std::unexpected("cannot activate CONNECT-IP TUN outbound: " + active.error().message());
        }
        impl_->worker = std::jthread([owner = impl_.get(), &server] {
            try { owner->run(server); } catch (...) { owner->fail("CONNECT-IP TUN worker failed"); }
        });
        return impl_->options.interface_name;
    }
    auto MasqueTunHost::start(std::shared_ptr<relay::Server> accounting) -> std::expected<std::string, std::string> {
        auto ready = impl_->prepare();
        if (!ready) return std::unexpected(ready.error());
        if (!accounting) {
            auto created = relay::Server::create_routing_only();
            if (!created) return std::unexpected("cannot create CONNECT-IP TUN accounting context");
            accounting = std::shared_ptr<relay::Server>(std::move(*created));
        }
        impl_->accounting_owner = std::move(accounting);
        relay::Server* target = impl_->accounting_owner.get();
        if (impl_->use_detour()) {
            auto created = relay::Server::create_routing_only();
            if (!created) return std::unexpected("cannot create CONNECT-IP TUN routing context");
            (*created)->inherit_routing(*impl_->accounting_owner, 0, 1, std::nullopt, true);
            auto prepared = (*created)->prepare_routing(1);
            if (!prepared) return std::unexpected("cannot prepare CONNECT-IP TUN outbound: " + prepared.error().message());
            auto active = (*created)->activate_context();
            if (!active) return std::unexpected("cannot activate CONNECT-IP TUN outbound: " + active.error().message());
            impl_->routing = std::move(*created);
            target = impl_->routing.get();
        }
        impl_->worker = std::jthread([owner = impl_.get(), target] {
            try { owner->run(*target); } catch (...) { owner->fail("CONNECT-IP TUN worker failed"); }
        });
        return impl_->options.interface_name;
    }
    auto MasqueTunHost::healthy() const noexcept -> bool { return !impl_->failed.load(std::memory_order_acquire); }
    auto MasqueTunHost::device_name() const -> std::string { std::lock_guard lk(impl_->mutex); return impl_->live_device_name; }
    auto MasqueTunHost::failure() const -> std::optional<std::string> { std::lock_guard lk(impl_->mutex); return impl_->error; }
    auto MasqueTunHost::stop() noexcept -> void {
        { std::lock_guard lk(impl_->mutex); impl_->stopped.store(true, std::memory_order_release); if (impl_->active_context) impl_->active_context->stop(); }
        impl_->stop_cv.notify_all();
        if (impl_->worker.joinable()) impl_->worker.join();
        if (impl_->routing) { impl_->routing->stop(); impl_->routing.reset(); }
        impl_->accounting_owner.reset();
    }
}
