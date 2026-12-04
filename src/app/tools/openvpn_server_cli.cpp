// Enabled CLI runtime for EndpointKind::openvpn_server backed by relay::endpoints::OpenVpnServerHost.
module;
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/io_context.hpp>

module cli.openvpn_server;
import std;
import capy;
import config;
import cli.openvpn_server_tun;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.ip_address;
import relay;
import relay.endpoints.openvpn_server;

namespace cli {
    namespace {
        using namespace openvpn_server_detail;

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

        auto same_bind_tuple(config::OpenVpnServerEndpoint const& a,
                             config::OpenVpnServerEndpoint const& b) noexcept -> bool {
            return a.listen_port != 0 && a.listen_port == b.listen_port && a.transport == b.transport &&
                   a.listen_ipv6 == b.listen_ipv6 && a.listen_address == b.listen_address &&
                   a.listen_host == b.listen_host;
        }

        struct EndpointEntry {
            std::string name;
            config::OpenVpnServerEndpoint cfg;
            logging::Runtime const* logs = nullptr;
            std::shared_ptr<OpenVpnServerPacketHooks> hooks;
            std::vector<std::array<std::uint8_t, 4>> server_v4;
            std::unique_ptr<corosio::io_context> io;
            std::shared_ptr<relay::endpoints::OpenVpnServerHost> host;
            std::shared_ptr<OpenVpnServerTunBridge> tun_bridge;
            std::thread worker;
            std::atomic<std::uint16_t> bound_port{0};
            std::atomic<bool> stopping{false};
            std::atomic<bool> drain_posted{false};
            std::atomic<bool> exited{true};
            std::atomic<bool> failed{false};
            std::atomic<bool> tun_drain_failed{false};

            ~EndpointEntry() { stop(); }

            auto begin_drain() noexcept -> void {
                stopping.store(true, std::memory_order_release);
                if (!host || !io) {
                    exited.store(true, std::memory_order_release);
                    return;
                }
                if (drain_posted.exchange(true, std::memory_order_acq_rel)) return;
                if (!worker.joinable()) {
                    host->stop();
                    return;
                }
                try {
                    capy::run_async(io->get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                        [](std::shared_ptr<relay::endpoints::OpenVpnServerHost> h) -> capy::task<> {
                            co_await DeferOnExecutor{};
                            if (h) h->stop();
                            co_return;
                        }(host));
                } catch (...) {
                    // Never invoke host->stop() off-executor while worker is running;
                    // stop io_context thread-safely so stop() joins worker first.
                    io->stop();
                }
            }

            [[nodiscard]] auto is_quiesced() const noexcept -> bool {
                return exited.load(std::memory_order_acquire) && (!host || host->quiesced()) &&
                    !failed.load(std::memory_order_acquire) && !tun_drain_failed.load(std::memory_order_acquire) &&
                    (!tun_bridge || tun_bridge->healthy());
            }

            [[nodiscard]] auto is_drained() const noexcept -> bool {
                return is_quiesced() && (!tun_bridge || tun_bridge->drained());
            }

            auto stop() noexcept -> void {
                if (tun_bridge) tun_bridge->stop_reader();
                begin_drain();
                if (worker.joinable()) worker.join();
                if (host) {
                    host->stop();
                    if (io && !host->quiesced()) { try { io->restart(); (void)io->run(); } catch (...) {} }
                    host.reset();
                }
                if (tun_bridge) {
                    tun_bridge->close();
                    if (!tun_bridge->healthy() || !tun_bridge->drained()) { tun_drain_failed.store(true, std::memory_order_release); failed.store(true, std::memory_order_release); }
                    tun_bridge.reset();
                }
                io.reset();
                bound_port.store(0, std::memory_order_release);
                exited.store(true, std::memory_order_release);
                drain_posted.store(false, std::memory_order_release);
            }
        };

        auto make_entry(std::string_view name, config::OpenVpnServerEndpoint const& ep,
                        logging::Runtime const* logs, std::shared_ptr<OpenVpnServerPacketHooks> hooks)
            -> std::unique_ptr<EndpointEntry> {
            auto entry = std::make_unique<EndpointEntry>();
            entry->name.assign(name);
            entry->cfg = ep;
            entry->logs = logs;
            entry->hooks = std::move(hooks);
            entry->server_v4 = parse_server_ipv4_addrs(ep.addresses);
            return entry;
        }

        auto start_entry(EndpointEntry& entry, bool start_paused = false) -> std::expected<std::uint16_t, std::string> {
            auto io_res = relay::make_shared_io_context();
            if (!io_res) return std::unexpected("OpenVPN server io_context: " + io_res.error().message());
            entry.io = std::move(*io_res);
            entry.stopping.store(false, std::memory_order_release);
            entry.drain_posted.store(false, std::memory_order_release);
            entry.failed.store(false, std::memory_order_release);

            auto weak_holder = std::make_shared<std::weak_ptr<relay::endpoints::OpenVpnServerHost>>();
            auto weak_tun = std::make_shared<std::weak_ptr<OpenVpnServerTunBridge>>();
            auto src_guard = std::make_shared<PeerSourceGuard>(parse_server_pools(entry.cfg.addresses));
            relay::endpoints::OpenVpnServerCallbacks cbs{};
            cbs.issue_auth_token = true;
            cbs.start_paused = start_paused;
            cbs.on_client_connected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
                if (hooks) hooks->clients_connected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "OpenVPN server '{}' peer {} connected", name, pid);
            };
            cbs.on_client_disconnected = [hooks = entry.hooks, logs = entry.logs, name = entry.name, src_guard](
                std::uint32_t pid) {
                src_guard->release(pid);
                if (hooks) hooks->clients_disconnected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "OpenVPN server '{}' peer {} disconnected", name, pid);
            };
            cbs.on_client_ip = [weak_holder, weak_tun, hooks = entry.hooks, srv_v4 = entry.server_v4, src_guard](
                std::uint32_t pid, std::span<std::uint8_t const> pkt) {
                if (!src_guard->allow_packet(pid, pkt)) {
                    if (hooks) hooks->packets_dropped_invalid.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (hooks) hooks->packets_in.fetch_add(1, std::memory_order_relaxed);
                auto host = weak_holder->lock();
                if (!host) return;
                auto reply_fn = [&](std::span<std::uint8_t const> reply) -> bool {
                    bool ok = host->send_ip_to_peer(pid, reply);
                    if (ok && hooks) hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return ok;
                };
                if (hooks) {
                    std::lock_guard lk(hooks->mu);
                    if (hooks->on_packet && hooks->on_packet(pid, pkt, reply_fn)) return;
                }
                if (host->send_ip_packet(pkt)) {
                    if (hooks) {
                        hooks->packets_peer_routed.fetch_add(1, std::memory_order_relaxed);
                        hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    }
                    return;
                }
                if (auto tun = weak_tun->lock()) {
                    if (tun->write_from_peer(pkt) && hooks) hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (auto icmp = try_icmpv4_echo_reply(pkt, srv_v4)) {
                    if (reply_fn(*icmp) && hooks) hooks->packets_icmp_replied.fetch_add(1, std::memory_order_relaxed);
                }
            };
            auto created = relay::endpoints::OpenVpnServerHost::create(*entry.io, entry.cfg, std::move(cbs));
            if (!created) { entry.stop(); return std::unexpected("OpenVPN server '" + entry.name + "': " + created.error()); }
            entry.host = std::move(*created); *weak_holder = entry.host;
            auto port = entry.host->start();
            if (!port) { entry.stop(); return std::unexpected("OpenVPN server '" + entry.name + "': " + port.error()); }
            entry.bound_port.store(*port, std::memory_order_release);
            if (entry.cfg.l3.system) {
                auto tun_bridge = std::make_shared<OpenVpnServerTunBridge>();
                if (auto ok = tun_bridge->start(entry.cfg, *entry.host); !ok) {
                    if (!tun_bridge->drained()) entry.tun_drain_failed.store(true, std::memory_order_release);
                    entry.stop();
                    return std::unexpected("OpenVPN server '" + entry.name + "' system TUN: " + ok.error());
                }
                entry.tun_bridge = std::move(tun_bridge); *weak_tun = entry.tun_bridge;
            }
            entry.exited.store(false, std::memory_order_release);
            try {
                entry.worker = std::thread([e = &entry]() noexcept {
                    try { (void)e->io->run(); } catch (...) { e->failed.store(true, std::memory_order_release); }
                    if (!e->stopping.load(std::memory_order_acquire) && e->host && !e->host->running())
                        e->failed.store(true, std::memory_order_release);
                    e->exited.store(true, std::memory_order_release);
                });
            } catch (std::exception const& ex) {
                entry.exited.store(true, std::memory_order_release);
                entry.stop();
                return std::unexpected("OpenVPN server '" + entry.name + "' thread startup failed: " + ex.what());
            }
            return *port;
        }
    }

    struct OpenVpnServerRuntime::Impl {
        std::vector<std::shared_ptr<EndpointEntry>> entries;
        bool started = false;
        std::atomic_bool cleanup_failed{false};
        auto rollback_entries(std::vector<std::shared_ptr<EndpointEntry>>& staged,
                              std::vector<std::size_t>& paused) noexcept -> void {
            for (auto& e : staged) if (e && std::ranges::none_of(entries, [&](auto const& x) { return x.get() == e.get(); })) {
                e->stop();
                if (!e->is_drained()) cleanup_failed.store(true, std::memory_order_release);
            }
            staged.clear();
            for (auto j : paused) if (j < entries.size() && entries[j]) {
                bool ok = false; try { ok = start_entry(*entries[j], false).has_value(); } catch (...) {}
                if (!ok) { entries[j]->failed.store(true, std::memory_order_release); cleanup_failed.store(true, std::memory_order_release); }
            }
            paused.clear();
        }
    };

    struct OpenVpnServerRuntime::StagedReload::Impl {
        std::weak_ptr<OpenVpnServerRuntime::Impl> owner;
        std::vector<std::shared_ptr<EndpointEntry>> entries;
        std::vector<std::size_t> paused_indices;
        bool unchanged = false, committed = false;
        ~Impl() {
            if (!committed && !unchanged) {
                if (auto ow = owner.lock()) ow->rollback_entries(entries, paused_indices);
                else { for (auto& e : entries) if (e) e->stop(); entries.clear(); }
            }
        }
    };

    OpenVpnServerRuntime::StagedReload::StagedReload() : impl(std::make_unique<Impl>()) {}
    OpenVpnServerRuntime::StagedReload::~StagedReload() = default;
    OpenVpnServerRuntime::StagedReload::StagedReload(StagedReload&&) noexcept = default;
    auto OpenVpnServerRuntime::StagedReload::operator=(StagedReload&&) noexcept -> StagedReload& = default;
    OpenVpnServerRuntime::OpenVpnServerRuntime() : impl_(std::make_shared<Impl>()) {}
    OpenVpnServerRuntime::~OpenVpnServerRuntime() { stop(); }
    OpenVpnServerRuntime::OpenVpnServerRuntime(OpenVpnServerRuntime&&) noexcept = default;
    auto OpenVpnServerRuntime::operator=(OpenVpnServerRuntime&&) noexcept -> OpenVpnServerRuntime& = default;

    auto OpenVpnServerRuntime::configure_endpoint(std::string_view name, config::OpenVpnServerEndpoint const& ep,
                                                  logging::Runtime const* logs,
                                                  std::shared_ptr<OpenVpnServerPacketHooks> hooks)
        -> std::expected<std::size_t, std::string> {
#ifdef NEXUS_CLIENT_ONLY
        (void)name; (void)ep; (void)logs; (void)hooks;
        return std::unexpected("OpenVPN server endpoint is unavailable in client-only build");
#else
        if (!impl_) impl_ = std::make_shared<Impl>();
        if (impl_->started) return std::unexpected("stop OpenVPN server endpoints before reconfiguring");
        if (auto ok = validate_endpoint_spec(name, ep); !ok) return std::unexpected(std::move(ok.error()));
        auto idx = impl_->entries.size();
        impl_->entries.push_back(make_entry(name, ep, logs, std::move(hooks)));
        return idx;
#endif
    }

    auto OpenVpnServerRuntime::configure_all(config::Config const& cfg, logging::Runtime const* logs)
        -> std::expected<void, std::string> {
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind != config::EndpointKind::openvpn_server) continue;
            auto const& srv = std::get<config::OpenVpnServerEndpoint>(ep.config);
            if (auto ok = configure_endpoint(ep.name, srv, logs); !ok) return std::unexpected(std::move(ok.error()));
        }
        return {};
    }

    auto OpenVpnServerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> {
        std::vector<std::uint16_t> ports;
        if (!impl_ || impl_->entries.empty()) return ports;
        if (impl_->started) return std::unexpected("OpenVPN server endpoints already started");
        ports.reserve(impl_->entries.size());
        for (auto& ptr : impl_->entries) {
            auto port = start_entry(*ptr);
            if (!port) { stop(); return std::unexpected(std::move(port.error())); }
            ports.push_back(*port);
        }
        impl_->started = true;
        return ports;
    }

    auto OpenVpnServerRuntime::validate_reload(config::Config const& cfg, bool force_restart) const
        -> std::expected<void, std::string> {
        std::vector<std::pair<std::string, config::OpenVpnServerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::openvpn_server) {
                auto const& spec = std::get<config::OpenVpnServerEndpoint>(ep.config);
                if (auto ok = validate_endpoint_spec(ep.name, spec); !ok) return ok;
                next.emplace_back(ep.name, spec);
            }
        }
        if (!force_restart && impl_ && next.size() == impl_->entries.size()) {
            bool unchanged = true;
            for (std::size_t i = 0; i < next.size(); ++i) {
                if (next[i].first != impl_->entries[i]->name || !same_endpoint(next[i].second, impl_->entries[i]->cfg)) {
                    unchanged = false; break;
                }
            }
            if (unchanged) return {};
        }
        if (!next.empty()) {
            auto probe_io = relay::make_shared_io_context();
            if (!probe_io) return std::unexpected("OpenVPN server reload io_context: " + probe_io.error().message());
            for (auto const& [name, spec] : next) {
                auto check = relay::endpoints::OpenVpnServerHost::create(**probe_io, spec);
                if (!check) return std::unexpected("OpenVPN server '" + name + "': " + check.error());
            }
        }
        return {};
    }

    auto OpenVpnServerRuntime::prepare_reload(config::Config const& cfg, logging::Runtime const* logs,
                                              bool force_restart) -> std::expected<StagedReload, std::string> {
        if (!impl_) impl_ = std::make_shared<Impl>();
        StagedReload staged;
        staged.impl->owner = impl_;
        std::vector<std::pair<std::string, config::OpenVpnServerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::openvpn_server) {
                auto const& spec = std::get<config::OpenVpnServerEndpoint>(ep.config);
                if (auto ok = validate_endpoint_spec(ep.name, spec); !ok) return std::unexpected(std::move(ok.error()));
                next.emplace_back(ep.name, spec);
            }
        }
        if (!force_restart && next.size() == impl_->entries.size()) {
            bool unchanged = true;
            for (std::size_t i = 0; i < next.size(); ++i) {
                if (next[i].first != impl_->entries[i]->name || !same_endpoint(next[i].second, impl_->entries[i]->cfg)) {
                    unchanged = false; break;
                }
            }
            if (unchanged) { staged.impl->unchanged = true; return staged; }
        }
        if (auto ok = validate_reload(cfg, true); !ok) return std::unexpected(std::move(ok.error()));
        staged.impl->entries.reserve(next.size());
        std::vector<std::size_t> colliding_next, colliding_old;
        auto contains_ptr = [](auto const& vec, EndpointEntry const* p) {
            return std::ranges::any_of(vec, [p](auto const& x) { return x.get() == p; });
        };
        for (std::size_t i = 0; i < next.size(); ++i) {
            std::shared_ptr<EndpointEntry> reused_entry;
            if (!force_restart && impl_->started) {
                for (auto const& old : impl_->entries) {
                    if (old && !contains_ptr(staged.impl->entries, old.get()) && old->name == next[i].first &&
                        same_endpoint(next[i].second, old->cfg) && !old->failed.load(std::memory_order_acquire) &&
                        !old->exited.load(std::memory_order_acquire) && old->bound_port.load(std::memory_order_acquire) != 0) {
                        reused_entry = old; break;
                    }
                }
            }
            if (reused_entry) { staged.impl->entries.push_back(std::move(reused_entry)); continue; }
            auto entry = std::shared_ptr<EndpointEntry>(make_entry(next[i].first, next[i].second, logs, {}));
            bool collides = false;
            if (impl_->started) {
                for (std::size_t j = 0; j < impl_->entries.size(); ++j) {
                    if (impl_->entries[j] && same_bind_tuple(next[i].second, impl_->entries[j]->cfg)) {
                        collides = true;
                        if (!std::ranges::contains(colliding_old, j)) colliding_old.push_back(j);
                    }
                }
            }
            staged.impl->entries.push_back(std::move(entry));
            if (collides) colliding_next.push_back(i);
        }
        for (std::size_t i = 0; i < staged.impl->entries.size(); ++i) {
            if (contains_ptr(impl_->entries, staged.impl->entries[i].get()) || std::ranges::contains(colliding_next, i)) continue;
            if (auto port = start_entry(*staged.impl->entries[i], true); !port) return std::unexpected(std::move(port.error()));
        }
        if (!colliding_next.empty()) {
            for (auto j : colliding_old) if (impl_->entries[j]) {
                impl_->entries[j]->stop();
                if (!impl_->entries[j]->is_drained()) {
                    impl_->cleanup_failed.store(true, std::memory_order_release);
                    rollback_reload(std::move(staged));
                    return std::unexpected("failed to cleanly tear down previous OpenVPN server TUN");
                }
                staged.impl->paused_indices.push_back(j);
            }
            for (auto i : colliding_next) {
                if (auto port = start_entry(*staged.impl->entries[i], true); !port) {
                    auto err = std::move(port.error()); rollback_reload(std::move(staged)); return std::unexpected(std::move(err));
                }
            }
        }
        return staged;
    }

    auto OpenVpnServerRuntime::commit_reload(StagedReload&& staged) noexcept -> void {
        if (!impl_ || !staged.impl || staged.impl->unchanged || staged.impl->committed) return;
        for (auto& e : staged.impl->entries) if (e && e->host) e->host->set_admitting(true);
        auto prev = std::move(impl_->entries); impl_->entries = std::move(staged.impl->entries);
        impl_->started = !impl_->entries.empty(); staged.impl->committed = true;
        for (auto& e : prev) if (e && std::ranges::none_of(impl_->entries, [&](auto const& x) { return x.get() == e.get(); })) {
            e->stop();
            if (!e->is_drained()) impl_->cleanup_failed.store(true, std::memory_order_release);
        }
    }

    auto OpenVpnServerRuntime::rollback_reload(StagedReload&& staged) noexcept -> void {
        if (!impl_ || !staged.impl || staged.impl->unchanged || staged.impl->committed) return;
        impl_->rollback_entries(staged.impl->entries, staged.impl->paused_indices);
        staged.impl->committed = true;
    }

    auto OpenVpnServerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs, bool force_restart) -> std::expected<void, std::string> {
        auto staged = prepare_reload(cfg, logs, force_restart);
        if (!staged) return std::unexpected(std::move(staged.error()));
        commit_reload(std::move(*staged));
        if (impl_ && impl_->cleanup_failed.load(std::memory_order_acquire))
            return std::unexpected("failed to cleanly tear down superseded OpenVPN server TUN");
        return {};
    }

    auto OpenVpnServerRuntime::endpoint_count() const noexcept -> std::size_t { return impl_ ? impl_->entries.size() : 0; }
    auto OpenVpnServerRuntime::bound_port(std::size_t index) const noexcept -> std::uint16_t { return (impl_ && index < impl_->entries.size()) ? impl_->entries[index]->bound_port.load(std::memory_order_acquire) : 0; }
    auto OpenVpnServerRuntime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (!impl_ || index >= impl_->entries.size() || !impl_->entries[index]) return false;
        auto const& e = *impl_->entries[index];
        return impl_->started && !e.failed.load(std::memory_order_acquire) && (!e.tun_bridge || e.tun_bridge->healthy()) &&
               !e.exited.load(std::memory_order_acquire) && e.bound_port.load(std::memory_order_acquire) != 0;
    }
    auto OpenVpnServerRuntime::device_name(std::size_t index) const -> std::string {
        if (!impl_ || index >= impl_->entries.size() || !impl_->entries[index]) return {};
        auto const& e = *impl_->entries[index];
        if (e.tun_bridge) if (auto dn = e.tun_bridge->device_name(); !dn.empty()) return std::string(dn);
        return e.cfg.l3.interface_name;
    }
    auto OpenVpnServerRuntime::stats(std::size_t index) const -> OpenVpnServerRuntimeStats {
        if (!impl_ || index >= impl_->entries.size() || !impl_->entries[index]->host) return {};
        auto s = impl_->entries[index]->host->stats();
        return {s.active_clients, s.handshakes_completed, s.rekeys_completed, s.mtls_verified_clients, s.exit_notifies_received, s.data_rx_packets, s.data_tx_packets};
    }
    auto OpenVpnServerRuntime::inject_ip_packet(std::size_t index, std::span<std::uint8_t const> ip_packet) -> bool {
        if (!impl_ || index >= impl_->entries.size() || ip_packet.empty()) return false;
        auto& e = *impl_->entries[index];
        if (!e.host || !e.io || e.stopping.load(std::memory_order_acquire)) return false;
        if (!e.worker.joinable() || std::this_thread::get_id() == e.worker.get_id()) {
            bool ok = e.host->send_ip_packet(ip_packet);
            if (ok && e.hooks) e.hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
            return ok;
        }
        auto prom = std::make_shared<std::promise<bool>>();
        auto fut = prom->get_future();
        std::vector<std::uint8_t> copy(ip_packet.begin(), ip_packet.end());
        try {
            capy::run_async(e.io->get_executor(), []() noexcept {},
                [prom](std::exception_ptr) noexcept { try { prom->set_value(false); } catch (...) {} })(
                [](std::shared_ptr<relay::endpoints::OpenVpnServerHost> h, std::shared_ptr<OpenVpnServerPacketHooks> hk,
                   std::vector<std::uint8_t> pkt, std::shared_ptr<std::promise<bool>> p) -> capy::task<> {
                    bool ok = h && h->send_ip_packet(pkt);
                    if (ok && hk) hk->packets_out.fetch_add(1, std::memory_order_relaxed);
                    p->set_value(ok); co_return;
                }(e.host, e.hooks, std::move(copy), prom));
        } catch (...) { return false; }
        return fut.wait_for(std::chrono::seconds(2)) == std::future_status::ready && fut.get();
    }
    auto OpenVpnServerRuntime::stop() noexcept -> void { if (impl_) { for (auto& e : impl_->entries) if (e) e->stop(); impl_->started = false; } }
    auto OpenVpnServerRuntime::begin_drain() noexcept -> void { if (impl_) for (auto& e : impl_->entries) if (e) e->begin_drain(); }
    auto OpenVpnServerRuntime::drained() const noexcept -> bool {
        return !impl_ || (!impl_->cleanup_failed.load(std::memory_order_acquire) &&
            std::ranges::all_of(impl_->entries, [](auto const& e) { return !e || e->is_quiesced(); }));
    }
    auto OpenVpnServerRuntime::healthy() const noexcept -> bool {
        return !impl_ || (!impl_->cleanup_failed.load(std::memory_order_acquire) &&
            std::ranges::all_of(impl_->entries, [](auto const& e) {
                return !e || (!e->failed.load(std::memory_order_acquire) && (!e->tun_bridge || e->tun_bridge->healthy()));
            }));
    }
    auto OpenVpnServerRuntime::failure() const -> std::optional<std::string> { return healthy() ? std::nullopt : std::optional<std::string>{"OpenVPN server endpoint worker failed"}; }
}
