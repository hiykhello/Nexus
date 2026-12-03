module;
#if defined(__linux__)
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <boost/corosio/posix_stream_descriptor.hpp>
#include <boost/corosio/wait_type.hpp>
#endif
module cli.tailscale_endpoint;
import std;
import containers.inplace_vector;
import cli.tailscale_bootstrap;
import cli.tailscale_identity;
import cli.tailscale_mesh_link;
import cli.tailscale_registry;
import cli.tailscale_relay_runner;
import crypto;
import relay.endpoints.process_signals;
import http2.client_channel;
import memory.budget;
import tailscale.control;
import tailscale.control_application;
import tailscale.control_connection;
import tailscale.control_key_fetch;
import tailscale.control_messages;
import tailscale.wireguard_tun;
import tls.connector;
import tls.profiles;
import platform.ip_address;
import platform.socket_options;
import platform.netlink_abi;
import rulefile;
import relay;
import proxy.v4;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace {
        namespace io = ::corosio;
        namespace capy = ::capy;
        namespace app = tailscale::control_application;
        namespace ckf = tailscale::control_key_fetch;
        namespace cm = tailscale::control_messages;
        namespace noise = tailscale::control;
        using Clock = app::Clock;
        using bootstrap_detail::DynamicResolver;
        using bootstrap_detail::to_corosio_endpoint;
        using runner_detail::Dns01WakeBridge;
        using runner_detail::MapSink;
        using runner_detail::PreparedRelay;
        using runner_detail::RelayState;
        using Connector = tls::detail::PhysicalConnector<DynamicResolver, tls::ClientProfile>;
        using Connection = tailscale::control_connection::Connection<Connector, 4>;
        using Device = tailscale::wireguard_tun::Device;

        auto parse_prefixes(std::span<std::string const> cidrs) -> std::vector<cm::Prefix> {
            std::vector<cm::Prefix> out;
            for (auto const& c : cidrs) {
                auto slash = c.find('/');
                if (slash == std::string::npos) continue;
                auto ip = platform::parse_ip_address(std::string_view(c).substr(0, slash));
                unsigned bits = 0; auto ps = std::string_view(c).substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (!ip || ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) continue;
                std::size_t full = bits / 8u, rem = bits % 8u;
                bool clean = rem == 0 || (ip->bytes[full] & static_cast<std::uint8_t>((1u << (8u - rem)) - 1u)) == 0;
                for (std::size_t i = full + (rem != 0 ? 1u : 0u); clean && i < ip->size; ++i) clean = ip->bytes[i] == 0;
                if (clean) out.push_back({ip->bytes, static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), static_cast<std::uint8_t>(bits)});
            }
            return out;
        }

        struct Runtime {
            Config const& config;
            tls::ClientProfile const& tls_profile;
            noise::MachinePrivate const& machine;
            noise::NodePublic node;
            std::optional<noise::ControlPublic> static_pin;
            ckf::ParsedControlUrl parsed_url;
            Device& device;
            std::string_view auth_key;
            net::UdpEndpoint bound;
            std::span<PreparedRelay const> relays;
            crypto::X25519Private const& node_identity;
            std::stop_token shutdown;
            UserspaceLink* userspace;
            std::shared_ptr<EndpointServices> services;
            io::io_context context;
            Connection* active = nullptr;
            bool registered = false, done = false, fatal = false;
            RelayState relay_state;
            capy::async_event cert_dns_wake;
            std::shared_ptr<Dns01WakeBridge> dns01_bridge = std::make_shared<Dns01WakeBridge>();

            Runtime(Config const& cfg, tls::ClientProfile const& tls_prof, noise::MachinePrivate const& mach,
                    noise::NodePublic nd, std::optional<noise::ControlPublic> pin, ckf::ParsedControlUrl url,
                    Device& dev, std::string_view auth, net::UdpEndpoint bnd, std::span<PreparedRelay const> rel,
                    crypto::X25519Private const& nid, std::stop_token st, UserspaceLink* us,
                    std::shared_ptr<EndpointServices> svc)
                : config(cfg), tls_profile(tls_prof), machine(mach), node(nd), static_pin(pin),
                  parsed_url(std::move(url)), device(dev), auth_key(auth), bound(bnd), relays(rel),
                  node_identity(nid), shutdown(std::move(st)), userspace(us), services(std::move(svc)),
                  relay_state(config, device, context, relays, node_identity, services, fatal) {}
#if defined(__linux__)
            int pkt_ep_ = -1, pkt_wake_rd_ = -1, pkt_wake_wr_ = -1;
            std::array<int, 2> pkt_watched_{-1, -1};
            std::optional<io::posix_stream_descriptor> pkt_desc_;
            auto init_pkt_wait() noexcept -> void {
                if (pkt_ep_ >= 0) return;
                pkt_ep_ = ::epoll_create1(EPOLL_CLOEXEC);
                int pfds[2]{-1, -1};
                if (pkt_ep_ >= 0 && ::pipe2(pfds, O_NONBLOCK | O_CLOEXEC) == 0) {
                    pkt_wake_rd_ = pfds[0]; pkt_wake_wr_ = pfds[1];
                    epoll_event ev{.events = EPOLLIN, .data = {.fd = pkt_wake_rd_}};
                    if (::epoll_ctl(pkt_ep_, EPOLL_CTL_ADD, pkt_wake_rd_, &ev) != 0) {
                        ::close(pkt_wake_rd_); ::close(pkt_wake_wr_); pkt_wake_rd_ = pkt_wake_wr_ = -1;
                    }
                }
                if (pkt_ep_ >= 0) {
                    pkt_desc_.emplace(context);
                    if (pkt_desc_->assign(pkt_ep_)) { pkt_desc_.reset(); ::close(pkt_ep_); pkt_ep_ = -1; }
                }
            }
            auto notify_pkt() const noexcept -> void {
                if (pkt_wake_wr_ >= 0) { char b = 1; (void)::write(pkt_wake_wr_, &b, 1); }
            }
            auto wait_pkt(std::array<int, 2> fds, Clock::time_point until) -> capy::task<bool> {
                init_pkt_wait();
                if (!pkt_desc_) { auto [e] = co_await io::delay(std::chrono::milliseconds(5)); co_return !e; }
                for (std::size_t i = 0; i < 2; ++i) {
                    if (fds[i] != pkt_watched_[i]) {
                        if (pkt_watched_[i] >= 0) (void)::epoll_ctl(pkt_ep_, EPOLL_CTL_DEL, pkt_watched_[i], nullptr);
                        pkt_watched_[i] = -1;
                        if (fds[i] >= 0) {
                            epoll_event ev{.events = EPOLLIN, .data = {.fd = fds[i]}};
                            if (::epoll_ctl(pkt_ep_, EPOLL_CTL_ADD, fds[i], &ev) == 0) pkt_watched_[i] = fds[i];
                        }
                    }
                }
                (void)co_await io::timeout(pkt_desc_->wait(io::wait_type::read), until);
                if (pkt_wake_rd_ >= 0) { char buf[64]; while (::read(pkt_wake_rd_, buf, sizeof(buf)) > 0) {} }
                co_return true;
            }
#endif
            ~Runtime() {
                if (services) services->attach_dns01_wake({});
                if (dns01_bridge) dns01_bridge->detach();
#if defined(__linux__)
                if (userspace) userspace->set_wake(nullptr, nullptr);
                if (pkt_desc_) { pkt_desc_->close(); pkt_desc_.reset(); }
                if (pkt_wake_rd_ >= 0) ::close(pkt_wake_rd_);
                if (pkt_wake_wr_ >= 0) ::close(pkt_wake_wr_);
#endif
            }
            auto stopping() const noexcept -> bool {
                return shutdown.stop_requested() || (!userspace && ::endpoint::process::StopRequested{}());
            }

            auto make_control_resolver() -> DynamicResolver {
                DynamicResolver r;
                r.context = &context;
                r.host = config.control_host.empty() ? parsed_url.host : config.control_host;
                r.port = config.control_port ? config.control_port : parsed_url.port;
                r.bootstrap_server = config.bootstrap_server;
                r.custom_lookup = config.bootstrap_dns;
                if (config.control) r.static_ep = to_corosio_endpoint(*config.control);
                return r;
            }

            auto advertised(std::optional<net::UdpEndpoint> mapping) const -> containers::inplace_vector<cm::Endpoint, 2> {
                auto is_routable = [](net::UdpEndpoint const& ep) noexcept {
                    std::size_t w = ep.family == 4 ? 4u : ep.family == 6 ? 16u : 0u;
                    return w != 0 && ep.port != 0 &&
                        std::ranges::any_of(std::span(ep.address).first(w), [](auto b) { return b != 0; });
                };
                containers::inplace_vector<cm::Endpoint, 2> endpoints;
                if (is_routable(bound)) endpoints.push_back({bound.address, bound.family, bound.port});
                if (mapping && is_routable(*mapping) && (!is_routable(bound) || *mapping != bound))
                    endpoints.push_back({mapping->address, mapping->family, mapping->port});
                return endpoints;
            }

            auto effective_authority() const noexcept -> std::string_view {
                return config.authority.empty() ? std::string_view(parsed_url.authority) : std::string_view(config.authority);
            }

            auto consume(Connection& connection, std::shared_ptr<memory::Budget> const& budget,
                         Clock::time_point deadline, std::uint64_t generation, bool& finished) -> capy::task<capy::results<>> {
                struct Done {
                    Runtime& r; bool& flag;
                    ~Done() {
                        flag = true;
                        if (r.relay_state.active_relay) r.relay_state.active_relay->cancel();
                        r.relay_state.wake_all();
                        r.cert_dns_wake.set();
                    }
                } completion{*this, finished};
                MapSink sink{relay_state, bound.port, userspace};
                auto endpoints = advertised(device.mapping());
                auto adv = parse_prefixes(config.advertise_routes);
                app::Options options{effective_authority(), {node, auth_key, config.name, "linux", "Nexus", config.ephemeral, adv}, endpoints, generation};
                options.registered = &registered;
                options.disco = device.discovery_key();
                if (auto result = co_await app::run(*connection.channel(), options, sink, budget, deadline); !result) {
                    if (result.error() == app::Error::register_denied) {
                        std::cerr << "Tailscale endpoint: Control registration failed or was denied\n"; fatal = true;
                    } else if (result.error() == app::Error::map_policy) {
                        std::cerr << "Tailscale endpoint: Control Map update could not be authorized\n"; fatal = true;
                    }
                }
                co_return capy::results<>{};
            }

            auto packets(Connection& connection, bool& finished) -> capy::task<capy::results<>> {
                auto published = device.mapping();
                struct ClearWake { UserspaceLink* link = nullptr; ~ClearWake() { if (link) link->set_wake(nullptr, nullptr); } } clear_wake;
                if (userspace) {
                    userspace->synchronize(device);
#if defined(__linux__)
                    init_pkt_wait(); clear_wake.link = userspace;
                    userspace->set_wake([](void* c) noexcept { static_cast<Runtime*>(c)->notify_pkt(); }, this);
#endif
                }
                while (!finished && !stopping()) {
                    if (!device.poll()) { fatal = true; connection.cancel(); break; }
                    if (userspace) userspace->synchronize(device);
                    if (auto mapping = device.mapping(); mapping != published) {
                        auto endpoints = advertised(mapping);
                        if (!co_await app::update_endpoints(*connection.channel(), effective_authority(), node, endpoints,
                                device.discovery_key(), Clock::now() + std::chrono::seconds(5))) {
                            connection.cancel(); break;
                        }
                        published = mapping;
                    }
                    auto wait_for = device.has_active_peers() ? std::chrono::milliseconds(50) : std::chrono::milliseconds(250);
#if defined(__linux__)
                    if (!co_await wait_pkt(device.watch_fds(), Clock::now() + wait_for)) break;
#else
                    if (auto [error] = co_await io::delay(wait_for); error) break;
#endif
                }
                co_return capy::results<>{};
            }

            auto attempt(std::uint64_t generation) -> capy::task<> {
                struct Complete {
                    Runtime& r;
                    ~Complete() {
                        r.active = nullptr;
                        if (r.services) r.services->set_control_connected(false);
                        r.done = true; r.context.stop();
                    }
                } complete{*this};
                auto deadline = Clock::now() + std::chrono::seconds(10);
                platform::TcpSocketOptions binding;
                std::optional<noise::ControlPublic> control_pin = static_pin;
                if (!control_pin) {
                    Connector key_conn(context, make_control_resolver(), tls_profile, binding);
                    auto fetched = co_await ckf::fetch_control_key(key_conn, parsed_url, deadline);
                    if (!fetched || stopping()) co_return;
                    if (!machine.agree(fetched->public_key)) {
                        std::cerr << "Tailscale endpoint: invalid control public key from /key\n";
                        fatal = true; co_return;
                    }
                    control_pin = fetched->public_key;
                    if (services) services->set_control_key_discovered(true);
                }
                auto budget = std::make_shared<memory::Budget>(16u << 20);
                http2::ClientLimits limits; limits.shared_bytes = budget->limit();
                auto connection = std::make_unique<Connection>(machine, *control_pin, budget, 131072, context,
                    make_control_resolver(), tls_profile, binding);
                struct ClearActive { Runtime& r; ~ClearActive() { r.active = nullptr; } } clear{*this};
                active = connection.get();
                if (stopping()) co_return;
                std::vector<std::uint8_t> early(65536);
                if (!co_await connection->start(effective_authority(), early, deadline, limits, true)) co_return;
                if (services) services->set_control_connected(true);
                bool finished = false;
                auto stop_fn = [this]() noexcept { return stopping(); };
                (void)co_await capy::when_all(
                    connection->run(),
                    consume(*connection, budget, deadline, generation, finished),
                    packets(*connection, finished),
                    runner_detail::run_relay_loop(relay_state, finished, stop_fn),
                    runner_detail::run_relay_probe(relay_state, finished, stop_fn),
                    runner_detail::run_cert_dns_loop(*connection, context, effective_authority(), node, services,
                                                     dns01_bridge, cert_dns_wake, finished, fatal, stop_fn));
                connection->cancel();
                if (!connection->drained()) fatal = true;
            }

            auto run() -> bool {
                std::mutex stop_mu;
                std::stop_callback on_stop(shutdown, [&]() noexcept { std::lock_guard lk(stop_mu); context.stop(); });
                std::optional<io::local_stream_socket> sig_rd, sig_wr;
                std::optional<::endpoint::process::WakeRegistration> sig_reg;
                std::stop_source sig_stop; bool sig_waiting = false, sig_armed = false;
                struct SigGuard {
                    io::io_context& ctx; std::optional<::endpoint::process::WakeRegistration>& reg;
                    std::optional<io::local_stream_socket>& rd, &wr; std::stop_source& stop; bool& waiting;
                    ~SigGuard() {
                        { ::endpoint::process::SignalMask m; reg.reset(); }
                        stop.request_stop(); if (rd) rd->cancel();
                        while (waiting) { ctx.restart(); if (!ctx.run_one()) break; }
                        rd.reset(); wr.reset();
                    }
                } sig_guard{context, sig_reg, sig_rd, sig_wr, sig_stop, sig_waiting};
                if (!userspace) {
                    auto done_sig = [&]() noexcept { sig_waiting = false; context.stop(); };
                    if (::endpoint::process::SignalMask mask; mask.active()) {
                        sig_rd.emplace(context); sig_wr.emplace(context);
                        if (!io::connect_pair(*sig_rd, *sig_wr) && (sig_reg.emplace(sig_wr->native_handle()), sig_reg->active())) {
                            capy::run_async(context.get_executor(), done_sig, [done_sig](std::exception_ptr) noexcept { done_sig(); })(
                                [](io::local_stream_socket& rd) -> capy::task<> { std::array<char, 1> b{}; (void)co_await rd.read_some(capy::mutable_buffer(b.data(), 1)); }(*sig_rd));
                            sig_waiting = sig_armed = true;
                        } else { sig_reg.reset(); sig_rd.reset(); sig_wr.reset(); }
                    }
                    if (!sig_armed) {
                        capy::run_async(context.get_executor(), sig_stop.get_token(), done_sig, [done_sig](std::exception_ptr) noexcept { done_sig(); })(
                            [](Runtime const& r) -> capy::task<> { while (!r.stopping()) if (auto [ec] = co_await io::delay(std::chrono::milliseconds(100)); ec) co_return; }(*this));
                        sig_waiting = true;
                    }
                }
                auto drive_until = [&](bool const& flag, auto&& on_cancel) {
                    while (!flag) {
                        context.restart(); bool stop_now = false; { std::lock_guard lk(stop_mu); stop_now = stopping(); }
                        if (stop_now) on_cancel();
                        context.run();
                    }
                };
                auto retry = std::chrono::milliseconds(250);
                for (std::uint64_t generation = 1; !fatal && generation && !stopping(); ++generation) {
                    done = false;
                    capy::run_async(context.get_executor(), []() noexcept {},
                        [this](std::exception_ptr) noexcept { fatal = true; done = true; context.stop(); })(attempt(generation));
                    drive_until(done, [&] {
                        if (active) active->cancel(); if (relay_state.active_relay) relay_state.active_relay->cancel();
                        relay_state.wake_all(); cert_dns_wake.set();
#if defined(__linux__)
                        notify_pkt(); if (pkt_desc_) pkt_desc_->cancel();
#endif
                    });
                    device.revoke(); if (services) services->revoke_state();
                    if (userspace) userspace->synchronize(device);
                    if (!fatal && !stopping()) {
                        bool waited = false; std::stop_source wait_stop; auto done_wait = [&]() noexcept { waited = true; context.stop(); };
                        capy::run_async(context.get_executor(), wait_stop.get_token(), done_wait, [done_wait](std::exception_ptr) noexcept { done_wait(); })(
                            [](Clock::duration d) -> capy::task<> { (void)co_await io::delay(d); }(retry));
                        drive_until(waited, [&] { wait_stop.request_stop(); });
                    }
                    retry = std::min(retry * 2, std::chrono::milliseconds(3000));
                }
                return !fatal && device.healthy();
            }
        };

        auto run_impl(Config const& config, bool check, std::stop_token stop, UserspaceLink* userspace,
                      std::shared_ptr<EndpointServices> services) -> int {
            auto reject = [](std::string_view reason) { std::cerr << "Tailscale endpoint: " << reason << '\n'; return 1; };
            if (userspace && config.system)
                return reject("system TUN mode is not supported by userspace Tailscale host");
            auto parsed_url = ckf::parse_control_url(config.control_url, config.control_url.starts_with("http://"));
            if (!parsed_url) return reject("invalid control-url");
            std::string auth;
            if (!config.auth_key_file.empty()) {
                auto loaded = rulefile::read_password_file(config.auth_key_file);
                if (!loaded) return reject(loaded.error());
                auth = std::move(*loaded);
                if (auth.empty() || auth.size() > 4096) return reject("invalid auth-key length");
            }
            struct Wipe { std::string& v; ~Wipe() { if (!v.empty()) crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(v.data()), v.size())); } } wipe{auth};
            constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
            auto sni = config.server_name.empty() ? std::string_view(parsed_url->host) : std::string_view(config.server_name);
            auto tls_profile = tls::ClientProfile::load(sni, config.ca_file, 0x001d, false, alpn);
            if (!tls_profile) return reject(tls_profile.error());
            std::vector<PreparedRelay> relays;
            auto relay_options = config.relay ? std::span(&*config.relay, 1) : std::span<RelayConfig const>(config.relay_candidates);
            for (auto const& relay : relay_options) {
                auto rsni = relay.server_name.empty() ? std::string_view(relay.host) : std::string_view(relay.server_name);
                auto rca = relay.ca_file.empty() ? std::string_view(config.ca_file) : std::string_view(relay.ca_file);
                auto profile = tls::ClientProfile::load(rsni, rca, 0x001d, false, alpn);
                if (!profile) return reject(profile.error());
                relays.push_back({&relay, std::move(*profile)});
            }
            auto keys = tailscale_identity::load(config.state_dir, config.ephemeral, check);
            if (!keys) return reject(keys.error());
            std::optional<noise::ControlPublic> static_pin;
            if (config.pin) {
                auto parsed_pin = noise::ControlPublic::from_bytes(*config.pin);
                if (!parsed_pin) return reject("invalid control pin");
                static_pin = *parsed_pin;
            }
            if (check) { std::cout << "Tailscale endpoint configuration valid\n"; return 0; }
            auto machine = noise::MachinePrivate::from_bytes(keys->machine.view()); keys->machine.clear();
            auto node = noise::NodePrivate::from_bytes(keys->node.view());
            if (!machine || !node) return reject("invalid identity keys");
            if (static_pin && !machine->agree(*static_pin)) return reject("invalid identity or control pin");
            auto public_node = node->public_key();
            if (!public_node) return reject("cannot derive node identity");
            auto node_identity = crypto::X25519Private::from_bytes(keys->node.view());
            if (!node_identity) return reject("invalid DERP node key");
            std::vector<net::UdpEndpoint> protected_endpoints{config.listen};
            if (config.control) protected_endpoints.push_back(*config.control);
            if (config.stun_server) protected_endpoints.push_back(*config.stun_server);
            for (auto const& relay : relay_options) {
                if (relay.pin && !node_identity->agree(*relay.pin)) return reject("invalid DERP server pin");
                if (relay.server) protected_endpoints.push_back(*relay.server);
            }
            auto adv = parse_prefixes(config.advertise_routes);
            tailscale::wireguard_tun::Options dev_opts{userspace ? std::string_view{} : config.interface, config.listen,
                protected_endpoints, config.mtu, config.accept_routes, 0, config.discover_paths, config.stun_server};
            dev_opts.exit_node_name = config.exit_node_name; dev_opts.exit_node_allow_lan_access = config.exit_node_allow_lan_access;
            dev_opts.advertise_routes = adv;
            auto device = std::make_unique<Device>(keys->node.view(), dev_opts);
            keys->node.clear();
            if (!device->open()) return reject(std::format("cannot bind Tailscale UDP listener on port {}", config.listen.port));
            auto bound = device->local_endpoint();
            if (!bound) return reject("cannot inspect UDP listener");
            EndpointRegistry::Registration local_reg;
            if (!services) {
                auto tag = config.tag.empty() ? config.name : config.tag;
                services = std::make_shared<EndpointServices>(tag, config.state_dir);
                local_reg = EndpointRegistry::instance().register_endpoint(tag, services);
            }
            Runtime runtime{config, *tls_profile, *machine, *public_node, static_pin, *parsed_url, *device, auth,
                            *bound, relays, *node_identity, stop, userspace, services};
            runtime.relay_state.selector.set_options({.allow_insecure_for_tests = config.allow_insecure_derp_for_tests});
            if (!runtime.run()) return reject("control or data plane failed");
            return !userspace && ::endpoint::process::requested_signal == platform::netlink_abi::SIGHUP ? reject("SIGHUP reload is unsupported") : 0;
        }
    }

    auto run(Config const& config, bool check, bool) -> int { return run_impl(config, check, {}, nullptr, {}); }

    auto make_userspace(Config config) -> relay::MeshLink {
        auto tag = config.tag.empty() ? config.name : config.tag;
        auto services = std::make_shared<EndpointServices>(tag, config.state_dir);
        auto reg = std::make_shared<EndpointRegistry::Registration>(
            EndpointRegistry::instance().register_endpoint(tag, services, config.config_generation));
        return pro::make_proxy_shared<relay::MeshLinkFacade, OutboundLink>(
            [config = std::move(config), services = std::move(services), reg = std::move(reg)](
                std::stop_token stop, UserspaceLink& link) mutable {
                return run_impl(config, false, stop, &link, services);
            });
    }
}
