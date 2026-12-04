// Tailscale DERP relay, MapResponse sink, and TS2021 /machine/set-dns runner helpers.
export module cli.tailscale_relay_runner;
import std;
import capy;
import corosio;
import crypto;
import cli.tailscale_bootstrap;
import cli.tailscale_endpoint;
import cli.tailscale_mesh_link;
import cli.tailscale_registry;
import packet.endpoint_tun;
import platform.ip_address;
import platform.socket_options;
import tailscale.cert_client;
import tailscale.control;
import tailscale.derp_connection;
import tailscale.derp_selector;
import tailscale.map_session;
import tailscale.wireguard_routes;
import tailscale.wireguard_tun;
import tls.connector;
import tls.profiles;

export namespace cli::tailscale_endpoint::runner_detail {
    namespace io = ::corosio;
    namespace capy = ::capy;
    namespace cc = tailscale::cert_client;
    namespace ds = tailscale::derp_selector;
    namespace noise = tailscale::control;
    using Clock = std::chrono::steady_clock;
    using bootstrap_detail::DynamicResolver;
    using bootstrap_detail::to_corosio_endpoint;
    using Connector = tls::detail::PhysicalConnector<DynamicResolver, tls::ClientProfile>;
    using Relay = tailscale::derp::Connection<Connector>;
    using Device = tailscale::wireguard_tun::Device;

    struct PreparedRelay {
        RelayConfig const* config;
        tls::ClientProfile tls;
    };

    inline auto same_dynamic_target(std::optional<ds::DerpTarget> const& a, std::optional<ds::DerpTarget> const& b) noexcept -> bool {
        if (a.has_value() != b.has_value()) return false;
        if (!a) return true;
        return a->region_id == b->region_id && a->node_name == b->node_name && a->host_name == b->host_name &&
               a->port == b->port && a->ipv4 == b->ipv4 && a->ipv6 == b->ipv6 &&
               a->tls_server_name == b->tls_server_name && a->tls_cert_sha256 == b->tls_cert_sha256;
    }

    struct DeferOnExecutor {
        capy::continuation cont{};
        auto await_ready() const noexcept -> bool { return false; }
        template<class Ctx>
        auto await_suspend(std::coroutine_handle<> h, Ctx const* ctx) noexcept -> std::coroutine_handle<> {
            cont.h = h;
            ctx->executor.post(cont);
            return std::noop_coroutine();
        }
        auto await_resume() const noexcept -> void {}
    };

    struct Dns01WakeBridge : WakeBridge, std::enable_shared_from_this<Dns01WakeBridge> {
        std::mutex mu;
        std::condition_variable cv;
        std::atomic<bool> alive{false};
        io::io_context* ctx = nullptr;
        capy::async_event* ev = nullptr;
        std::size_t in_flight_posts = 0;
        bool wake_scheduled = false;

        auto attach(io::io_context& context, capy::async_event& event) noexcept -> void {
            std::lock_guard lk(mu);
            ctx = &context; ev = &event; wake_scheduled = false;
            alive.store(true, std::memory_order_release);
        }
        auto detach() noexcept -> void {
            std::unique_lock lk(mu);
            alive.store(false, std::memory_order_release);
            cv.wait(lk, [this] { return in_flight_posts == 0; });
            ctx = nullptr; ev = nullptr; wake_scheduled = false;
        }
        auto notify() noexcept -> void override {
            if (!alive.load(std::memory_order_acquire)) return;
            io::io_context* target_ctx = nullptr;
            {
                std::lock_guard lk(mu);
                if (!alive.load(std::memory_order_relaxed) || !ctx || !ev || wake_scheduled) return;
                wake_scheduled = true; ++in_flight_posts; target_ctx = ctx;
            }
            struct PostDone {
                std::shared_ptr<Dns01WakeBridge> br;
                ~PostDone() {
                    if (!br) return;
                    std::lock_guard lk(br->mu);
                    if (br->in_flight_posts > 0 && --br->in_flight_posts == 0) br->cv.notify_all();
                }
            };
            auto self = shared_from_this();
            PostDone done_guard{self};
            try {
                capy::run_async(target_ctx->get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                    [](std::shared_ptr<Dns01WakeBridge> br) -> capy::task<> {
                        co_await DeferOnExecutor{};
                        capy::async_event* target_ev = nullptr;
                        {
                            std::lock_guard inner_lk(br->mu);
                            br->wake_scheduled = false;
                            if (br->alive.load(std::memory_order_acquire) && br->ev) target_ev = br->ev;
                        }
                        if (target_ev) target_ev->set();
                        co_return;
                    }(std::move(self)));
            } catch (...) { std::lock_guard lk(mu); wake_scheduled = false; }
        }
    };

    struct RelayState {
        Config const& config;
        Device& device;
        io::io_context& context;
        std::span<PreparedRelay const> relays;
        crypto::X25519Private const& node_identity;
        std::shared_ptr<EndpointServices> services;
        ds::DerpMapSelector selector{};
        PreparedRelay const* selected_static = nullptr;
        std::optional<ds::DerpTarget> selected_dynamic;
        Relay* active_relay = nullptr;
        bool& fatal;
        std::uint64_t derp_map_generation = 0, synced_tun_ver = 0;
        std::uint16_t pinned_exit_derp_region = 0;
        bool userspace = false;
        capy::async_event tx_wake, sel_wake, stop_wake, probe_wake;
        RelayState(Config const& cfg, Device& dev, io::io_context& ctx, std::span<PreparedRelay const> rel,
                   crypto::X25519Private const& nid, std::shared_ptr<EndpointServices> svc, bool& fat)
            : config(cfg), device(dev), context(ctx), relays(rel), node_identity(nid), services(std::move(svc)), fatal(fat) {}
        auto wake_all() noexcept -> void { sel_wake.set(); stop_wake.set(); tx_wake.set(); probe_wake.set(); }
        auto pick_dynamic_relay() -> std::optional<ds::DerpTarget> {
            if (pinned_exit_derp_region != 0)
                if (auto p = selector.select_for_region(pinned_exit_derp_region)) return p;
            return selector.select_home();
        }
    };

    inline auto sync_system_dns_tun_state(RelayState& relay, bool force = false) -> bool {
        if (!relay.services || relay.userspace) return true;
        auto [ver, applied] = relay.device.applied_tun_snapshot();
        if (!force && ver == relay.synced_tun_ver) return true;
        relay.synced_tun_ver = ver;
        auto dev = relay.device.device_name();
        if (!applied || dev.empty()) { relay.services->set_system_tun_state(false, {}, {}, {}); return true; }
        auto plan = packet::build_endpoint_tun_route_plan(*applied);
        if (!plan) { relay.services->set_system_tun_state(false, {}, {}, {}); return false; }
        auto active_ex = relay.device.applied_tun_excludes();
        std::vector<packet::TunCidr> ex;
        if (active_ex) ex = std::move(*active_ex);
        else { ex = std::move(plan->excludes); ex.insert(ex.end(), plan->optional_excludes.begin(), plan->optional_excludes.end()); }
        relay.services->set_system_tun_state(true, std::move(dev), std::move(plan->routes), std::move(ex));
        return true;
    }

    struct MapSink {
        RelayState& relay; std::uint16_t port; UserspaceLink* userspace; bool ready = false;
        auto select_static(tailscale::map_session::State const& state) const -> PreparedRelay const* {
            if (relay.config.relay) return &relay.relays.front();
            auto authorized = [&](PreparedRelay const& entry) {
                auto const& policy = *entry.config;
                return std::ranges::any_of(state.derp_nodes(), [&](auto const& node) {
                    if (node.region != policy.region || node.port != policy.port || node.host != policy.server_name) return false;
                    if (!policy.server) return true;
                    auto const& text = policy.server->family == 4 ? node.ipv4 : node.ipv6;
                    if (text.empty()) return true;
                    auto address = platform::parse_ip_address(text);
                    return address && address->size == (policy.server->family == 4 ? 4 : 16) && address->bytes == policy.server->address;
                });
            };
            if (relay.pinned_exit_derp_region != 0)
                if (auto f = std::ranges::find_if(relay.relays, [&](auto const& e) { return e.config->region == relay.pinned_exit_derp_region && authorized(e); });
                    f != relay.relays.end()) return &*f;
            auto preferred = state.self()->home_derp;
            auto found = std::ranges::find_if(relay.relays, [&](auto const& entry) { return entry.config->region == preferred && authorized(entry); });
            if (found == relay.relays.end()) found = std::ranges::find_if(relay.relays, [&](auto const& entry) {
                return std::ranges::any_of(state.peers(), [&](auto const& peer) { return peer.machine_authorized && !peer.expired && peer.home_derp == entry.config->region; }) && authorized(entry);
            });
            return found == relay.relays.end() ? nullptr : &*found;
        }
        auto set_static_relay(PreparedRelay const* next) noexcept -> void {
            if (relay.selected_static == next) return;
            relay.selected_static = next; if (relay.active_relay) relay.active_relay->cancel();
            relay.device.relay_ready(false);
            auto region = relay.selected_static ? relay.selected_static->config->region : std::uint16_t{0};
            relay.device.select_relay(region); if (relay.services) relay.services->set_home_derp(region);
            relay.stop_wake.set(); relay.sel_wake.set();
        }
        auto set_dynamic_relay(std::optional<ds::DerpTarget> next) noexcept -> void {
            if (same_dynamic_target(relay.selected_dynamic, next)) return;
            relay.selected_dynamic = std::move(next); if (relay.active_relay) relay.active_relay->cancel();
            relay.device.relay_ready(false);
            auto region = relay.selected_dynamic ? relay.selected_dynamic->region_id : std::uint16_t{0};
            relay.device.select_relay(region); if (relay.services) relay.services->set_home_derp(region);
            relay.stop_wake.set(); relay.sel_wake.set();
        }
        auto install(tailscale::map_session::State const& state) -> bool {
            if (!state.self()) return false;
            std::uint16_t exit_derp = 0;
            if (!relay.config.exit_node_name.empty()) {
                tailscale::wireguard_routes::Policy ep_pol{.exit_node_name = relay.config.exit_node_name};
                for (auto const& p : state.peers()) {
                    if (p.machine_authorized && !p.expired && p.offers_exit_node() && p.home_derp > 0 && p.home_derp <= 65535 &&
                        tailscale::wireguard_routes::detail::matches_exit_node(p, ep_pol) &&
                        (p.endpoints.empty() || (relay.config.discover_paths && !relay.device.has_verified_path(p.key)))) {
                        exit_derp = static_cast<std::uint16_t>(p.home_derp); break;
                    }
                }
            }
            relay.pinned_exit_derp_region = exit_derp;
            PreparedRelay const* next_static = nullptr; std::optional<ds::DerpTarget> next_dynamic;
            bool map_changed = false; std::uint16_t next_region = 0;
            if (!relay.relays.empty()) {
                next_static = select_static(state);
                next_region = next_static ? next_static->config->region : std::uint16_t{0};
            } else {
                map_changed = state.sync_derp_selector(relay.selector);
                if (map_changed) ++relay.derp_map_generation;
                next_dynamic = relay.pick_dynamic_relay();
                if (!next_dynamic) for (auto const& peer : state.peers()) {
                    if (!peer.machine_authorized || peer.expired || !peer.home_derp || peer.home_derp > 65535) continue;
                    next_dynamic = relay.selector.select_for_region(static_cast<std::uint16_t>(peer.home_derp));
                    if (next_dynamic) break;
                }
                next_region = next_dynamic ? next_dynamic->region_id : std::uint16_t{0};
            }
            relay.device.select_relay(next_region);
            if (!relay.device.install(state)) { std::cerr << "Tailscale endpoint: could not install authorized WireGuard routes\n"; return false; }
            if (!userspace) {
                (void)sync_system_dns_tun_state(relay);
                if (!relay.device.flush_tun_sync() || !sync_system_dns_tun_state(relay, true)) {
                    if (relay.services) relay.services->set_system_tun_state(false, {}, {}, {});
                    return false;
                }
            }
            if (relay.services) relay.services->sync_state(state);
            if (!relay.relays.empty()) set_static_relay(next_static);
            else { set_dynamic_relay(std::move(next_dynamic)); if (map_changed) { relay.probe_wake.set(); relay.sel_wake.set(); } }
            if (userspace) userspace->synchronize(relay.device);
            if (!ready) { std::cout << "Tailscale endpoint \"" << relay.config.name << "\" ready: device=" << relay.config.interface << " port=" << port << '\n' << std::flush; ready = true; }
            return true;
        }

        auto revoke() noexcept -> void {
            set_static_relay(nullptr); set_dynamic_relay(std::nullopt);
            relay.selector.clear(); relay.device.revoke(); relay.synced_tun_ver = 0;
            if (relay.services) relay.services->revoke_state();
            if (userspace) userspace->withdraw();
            ready = false;
        }
    };

    inline auto run_relay_read(RelayState& st, Relay& conn) -> capy::task<capy::results<>> {
        while (auto packet = co_await conn.receive(Clock::now() + std::chrono::seconds(110))) {
            if (!st.device.deliver_relay(packet->peer, packet->bytes)) { st.fatal = true; break; }
        }
        conn.cancel();
        st.stop_wake.set();
        st.tx_wake.set();
        co_return capy::results<>{};
    }

    template<class StoppingFn>
    auto run_relay_write(RelayState& st, Relay& conn, StoppingFn stopping) -> capy::task<capy::results<>> {
        auto limits = conn.settings();
        if (!limits) co_return capy::results<>{};
        auto burst = static_cast<double>(limits->burst ? limits->burst : limits->bytes_per_second);
        double tokens = burst;
        auto last = Clock::now();
        std::optional<Device::RelayPacket> pending;
        st.device.set_relay_wake([](void* c) noexcept { static_cast<capy::async_event*>(c)->set(); }, &st.tx_wake);
        while (conn.settings() && !stopping()) {
            st.tx_wake.clear();
            if (stopping() || !conn.settings()) break;
            if (pending && !st.device.valid_relay_packet(*pending)) pending.reset();
            if (!pending) pending = st.device.next_relay_packet();
            auto now = Clock::now();
            if (limits->bytes_per_second) {
                tokens = std::min(burst, tokens + std::chrono::duration<double>(now - last).count() * limits->bytes_per_second);
                last = now;
            }
            if (pending) {
                auto size = pending->bytes.size() + 37;
                if (!limits->bytes_per_second || size <= tokens) {
                    if (!co_await conn.send(pending->peer, pending->bytes, now + std::chrono::seconds(5))) break;
                    if (limits->bytes_per_second) tokens -= size;
                    pending.reset();
                    continue;
                }
                if (size > burst) { pending.reset(); continue; }
                auto wait_ns = std::max(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::duration<double>((size - tokens) / limits->bytes_per_second)), std::chrono::nanoseconds(100000));
                auto [error] = co_await io::timeout(st.stop_wake.wait(), now + wait_ns);
                if (stopping() || !conn.settings() || !error || !capy::is_timeout(error)) break;
                continue;
            }
            auto [error] = co_await st.tx_wake.wait();
            if (error) break;
        }
        st.device.set_relay_wake(nullptr, nullptr);
        conn.cancel();
        st.stop_wake.set();
        co_return capy::results<>{};
    }

    inline auto protect_and_filter_endpoints(RelayState& st, std::vector<io::endpoint>& eps) -> bool {
        for (auto const& ep : eps)
            if (!st.device.add_protected_endpoint(bootstrap_detail::from_corosio_endpoint(ep), true)) return false;
        if (!sync_system_dns_tun_state(st)) return false;
        if (st.userspace) return !eps.empty();
        auto applied = st.device.applied_tun_config();
        if (!applied) return !eps.empty();
        auto plan = packet::build_endpoint_tun_route_plan(*applied);
        if (!plan) return false;
        auto active_ex = st.device.applied_tun_excludes();
        auto const& ex = active_ex ? *active_ex : plan->excludes;
        std::erase_if(eps, [&](io::endpoint const& ep) {
            auto ue = bootstrap_detail::from_corosio_endpoint(ep);
            packet::TunCidr host{ue.family, ue.address, static_cast<std::uint8_t>(ue.family == 6 ? 128 : 32)};
            return std::ranges::any_of(plan->routes, [&](auto const& r) { return packet::tun_cidr_covers(r, host); }) &&
                   std::ranges::none_of(ex, [&](auto const& e) { return packet::tun_cidr_covers(e, host); });
        });
        return !eps.empty();
    }

    template<class StoppingFn>
    auto run_relay_probe(RelayState& st, bool& finished, StoppingFn stopping) -> capy::task<capy::results<>> {
        if (!st.relays.empty()) co_return capy::results<>{};
        while (!finished && !st.fatal && !stopping()) {
            st.probe_wake.clear();
            if (st.selector.probe_targets().size() >= 2) {
                co_await bootstrap_detail::probe_derp_stun(
                    st.context, st.selector, st.config.bootstrap_server, st.config.bootstrap_dns,
                    finished, Clock::now() + std::chrono::seconds(2),
                    [&st](io::endpoint const& ep) -> bool { std::vector<io::endpoint> one{ep}; return protect_and_filter_endpoints(st, one); });
                if (auto best = st.pick_dynamic_relay(); best && !same_dynamic_target(st.selected_dynamic, best)) {
                    st.selected_dynamic = std::move(best); st.device.select_relay(st.selected_dynamic->region_id);
                    if (st.services) st.services->set_home_derp(st.selected_dynamic->region_id);
                    if (st.active_relay) st.active_relay->cancel();
                    st.stop_wake.set(); st.sel_wake.set();
                }
            }
            auto [ec] = co_await io::timeout(st.probe_wake.wait(), Clock::now() + std::chrono::seconds(60));
            if (stopping() || (ec && finished)) break;
        }
        co_return capy::results<>{};
    }

    template<class StoppingFn>
    auto run_relay_loop(RelayState& st, bool& finished, StoppingFn stopping) -> capy::task<capy::results<>> {
        auto tls_backoff = std::chrono::milliseconds(250);
        std::size_t consecutive_tls_failures = 0; std::uint64_t seen_map_gen = st.derp_map_generation;
        while (!finished && !st.fatal && !stopping()) {
            st.sel_wake.clear();
            if (st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); }
            if (!st.relays.empty()) {
                auto selected = st.selected_static;
                if (!selected) {
                    auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + std::chrono::milliseconds(250));
                    if (stopping() || (error && finished)) break;
                    continue;
                }
                auto const& opt = *selected->config;
                DynamicResolver rr{&st.context, opt.server ? std::optional(to_corosio_endpoint(*opt.server)) : std::nullopt,
                                   opt.host, opt.port, st.config.bootstrap_server, st.config.bootstrap_dns,
                                   [&st](std::vector<io::endpoint>& eps) -> bool { return protect_and_filter_endpoints(st, eps); }};
                std::vector<io::endpoint> static_eps;
                if (rr.static_ep) static_eps.push_back(*rr.static_ep);
                if (!rr.static_ep || protect_and_filter_endpoints(st, static_eps)) {
                    platform::TcpSocketOptions binding;
                    Relay conn(opt.authority, st.node_identity, opt.pin, st.context, std::move(rr), selected->tls, binding);
                    struct Clear { RelayState& s; ~Clear() { s.active_relay = nullptr; s.device.relay_ready(false); } } clear{st};
                    st.active_relay = &conn;
                    if (co_await conn.start(Clock::now() + std::chrono::seconds(10)) && !finished && !stopping() && st.selected_static == selected) {
                        st.stop_wake.clear(); st.device.relay_ready(true);
                        (void)co_await capy::when_all(run_relay_read(st, conn), run_relay_write(st, conn, stopping));
                    }
                    st.device.relay_ready(false);
                }
                auto retry = Clock::now() + std::chrono::seconds(1);
                while (!finished && !st.fatal && selected == st.selected_static && !stopping() && Clock::now() < retry) {
                    st.sel_wake.clear(); (void)co_await io::timeout(st.sel_wake.wait(), retry);
                }
                continue;
            }
            auto target = st.selected_dynamic;
            if (!target) {
                auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + std::chrono::milliseconds(250));
                if (stopping() || (error && finished)) break;
                continue;
            }
            auto derp_tls = bootstrap_detail::build_derp_tls_profile(*target, st.config.ca_file);
            if (!derp_tls) {
                st.selector.record_failure(target->region_id, target->node_name);
                auto next = st.pick_dynamic_relay();
                bool const changed = next && !same_dynamic_target(next, target);
                st.selected_dynamic = std::move(next); ++consecutive_tls_failures;
                auto const max_immediate = std::max<std::size_t>(1, st.selector.probe_targets().size());
                if (!changed || !st.selected_dynamic || consecutive_tls_failures >= max_immediate) {
                    if (st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); continue; }
                    auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + tls_backoff);
                    if (stopping() || (error && finished)) break;
                    if (!error || st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); }
                    else tls_backoff = std::min(tls_backoff * 2, std::chrono::milliseconds(5000));
                }
                continue;
            }
            consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250);
            auto rr = bootstrap_detail::make_derp_resolver(st.context, *target, st.config.bootstrap_server, st.config.bootstrap_dns);
            rr.on_resolved = [&st](std::vector<io::endpoint>& eps) -> bool { return protect_and_filter_endpoints(st, eps); };
            std::vector<io::endpoint> static_eps;
            if (rr.static_ep) static_eps.push_back(*rr.static_ep);
            bool const protected_ok = !rr.static_ep || protect_and_filter_endpoints(st, static_eps);
            bool relay_started = false;
            if (protected_ok) {
                platform::TcpSocketOptions binding;
                Relay conn(target->authority, st.node_identity, std::nullopt, st.context, std::move(rr), *derp_tls, binding);
                struct Clear { RelayState& s; ~Clear() { s.active_relay = nullptr; s.device.relay_ready(false); } } clear{st};
                st.active_relay = &conn; auto t0 = Clock::now();
                if (co_await conn.start(t0 + std::chrono::seconds(10)) && !finished && !stopping() && same_dynamic_target(st.selected_dynamic, target)) {
                    relay_started = true;
                    auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t0);
                    st.selector.record_probe_rtt(target->region_id, target->node_name, std::max(rtt, std::chrono::microseconds(1)));
                    st.selector.record_success(target->region_id, target->node_name);
                    st.stop_wake.clear(); st.device.relay_ready(true);
                    (void)co_await capy::when_all(run_relay_read(st, conn), run_relay_write(st, conn, stopping));
                }
            }
            if (!relay_started && !finished && !stopping()) {
                st.selector.record_failure(target->region_id, target->node_name);
                if (auto next = st.pick_dynamic_relay(); next && !same_dynamic_target(st.selected_dynamic, next)) {
                    st.selected_dynamic = std::move(next); st.device.select_relay(st.selected_dynamic->region_id);
                    if (st.services) st.services->set_home_derp(st.selected_dynamic->region_id);
                    continue;
                }
            }
            st.device.relay_ready(false);
            auto retry = Clock::now() + std::chrono::seconds(1);
            while (!finished && !st.fatal && same_dynamic_target(st.selected_dynamic, target) &&
                   st.derp_map_generation == seen_map_gen && !stopping() && Clock::now() < retry) {
                st.sel_wake.clear();
                if (st.derp_map_generation != seen_map_gen) break;
                (void)co_await io::timeout(st.sel_wake.wait(), retry);
            }
        }
        co_return capy::results<>{};
    }

    template<class Connection, class StoppingFn>
    auto run_cert_dns_loop(Connection& connection, io::io_context& context, std::string_view authority,
                           noise::NodePublic const& node, std::shared_ptr<EndpointServices> const& services,
                           std::shared_ptr<Dns01WakeBridge> const& bridge, capy::async_event& wake,
                           bool& finished, bool& fatal, StoppingFn stopping) -> capy::task<capy::results<>> {
        if (!services || !bridge) co_return capy::results<>{};
        bridge->attach(context, wake); services->attach_dns01_wake(bridge);
        struct Detach { std::shared_ptr<EndpointServices> const& svc; std::shared_ptr<Dns01WakeBridge> const& br; ~Detach() { svc->attach_dns01_wake({}); br->detach(); } } detach{services, bridge};
        while (!finished && !fatal && !stopping()) {
            wake.clear();
            while (auto req = services->pop_set_dns()) {
                auto* ch = connection.channel();
                if (!ch || finished || stopping()) { if (req->done) req->done(std::unexpected(cc::Failure{cc::Error::transport})); break; }
                auto prepared = services->cert_coordinator()->prepare_dns01_request(req->domain, req->txt_value, node);
                if (!prepared) { if (req->done) req->done(std::unexpected(prepared.error())); continue; }
                auto res = co_await cc::post_set_dns(*ch, authority, *prepared, req->deadline);
                if (req->done) req->done(std::move(res));
            }
            if (finished || fatal || stopping()) break;
            auto [ec] = co_await io::timeout(wake.wait(), Clock::now() + std::chrono::milliseconds(500));
            if (stopping() || (ec && finished)) break;
        }
        co_return capy::results<>{};
    }
}
