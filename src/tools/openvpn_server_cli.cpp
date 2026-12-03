// Enabled CLI runtime for EndpointKind::openvpn_server backed by relay::endpoints::OpenVpnServerHost.
module;
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/io_context.hpp>

module cli.openvpn_server;
import std;
import capy;
import config;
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

        struct EndpointEntry {
            std::string name;
            config::OpenVpnServerEndpoint cfg;
            logging::Runtime const* logs = nullptr;
            std::shared_ptr<OpenVpnServerPacketHooks> hooks;
            std::vector<std::array<std::uint8_t, 4>> server_v4;
            std::unique_ptr<corosio::io_context> io;
            std::shared_ptr<relay::endpoints::OpenVpnServerHost> host;
            std::thread worker;
            std::atomic<std::uint16_t> bound_port{0};
            std::atomic<bool> stopping{false};
            std::atomic<bool> drain_posted{false};
            std::atomic<bool> exited{true};
            std::atomic<bool> failed{false};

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
                            if (h) h->stop();
                            co_return;
                        }(host));
                } catch (...) {
                    host->stop();
                }
            }

            [[nodiscard]] auto is_drained() const noexcept -> bool {
                return exited.load(std::memory_order_acquire) && (!host || host->quiesced());
            }

            auto stop() noexcept -> void {
                begin_drain();
                if (worker.joinable()) worker.join();
                if (host) {
                    host->stop();
                    if (io && !host->quiesced()) {
                        try {
                            io->restart();
                            (void)io->run();
                        } catch (...) {}
                    }
                    host.reset();
                }
                io.reset();
                bound_port.store(0, std::memory_order_release);
                exited.store(true, std::memory_order_release);
                drain_posted.store(false, std::memory_order_release);
            }
        };
    }

    struct OpenVpnServerRuntime::Impl {
        std::vector<std::unique_ptr<EndpointEntry>> entries;
        bool started = false;
    };

    OpenVpnServerRuntime::OpenVpnServerRuntime() : impl_(std::make_unique<Impl>()) {}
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
        if (!impl_) impl_ = std::make_unique<Impl>();
        if (impl_->started)
            return std::unexpected("stop OpenVPN server endpoints before reconfiguring");
        if (auto ok = validate_endpoint_spec(name, ep); !ok) return std::unexpected(std::move(ok.error()));
        auto entry = std::make_unique<EndpointEntry>();
        entry->name.assign(name);
        entry->cfg = ep;
        entry->logs = logs;
        entry->hooks = std::move(hooks);
        entry->server_v4 = parse_server_ipv4_addrs(ep.addresses);
        auto idx = impl_->entries.size();
        impl_->entries.push_back(std::move(entry));
        return idx;
#endif
    }

    auto OpenVpnServerRuntime::configure_all(config::Config const& cfg, logging::Runtime const* logs)
        -> std::expected<void, std::string> {
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind != config::EndpointKind::openvpn_server) continue;
            auto const& srv = std::get<config::OpenVpnServerEndpoint>(ep.config);
            if (auto ok = configure_endpoint(ep.name, srv, logs); !ok)
                return std::unexpected(std::move(ok.error()));
        }
        return {};
    }

    auto OpenVpnServerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> {
        std::vector<std::uint16_t> ports;
        if (!impl_ || impl_->entries.empty()) return ports;
        if (impl_->started) return std::unexpected("OpenVPN server endpoints already started");
        ports.reserve(impl_->entries.size());

        for (auto& ptr : impl_->entries) {
            auto& entry = *ptr;
            auto io_res = relay::make_shared_io_context();
            if (!io_res) {
                stop();
                return std::unexpected("OpenVPN server io_context: " + io_res.error().message());
            }
            entry.io = std::move(*io_res);
            entry.stopping.store(false, std::memory_order_release);
            entry.drain_posted.store(false, std::memory_order_release);
            entry.failed.store(false, std::memory_order_release);

            auto weak_holder = std::make_shared<std::weak_ptr<relay::endpoints::OpenVpnServerHost>>();
            auto src_guard = std::make_shared<PeerSourceGuard>(parse_server_pools(entry.cfg.addresses));
            relay::endpoints::OpenVpnServerCallbacks cbs{};
            cbs.issue_auth_token = true;
            cbs.on_client_connected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
                if (hooks) hooks->clients_connected.fetch_add(1, std::memory_order_relaxed);
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "OpenVPN server '{}' peer {} connected", name, pid);
                }
            };
            cbs.on_client_disconnected = [hooks = entry.hooks, logs = entry.logs, name = entry.name, src_guard](
                std::uint32_t pid) {
                src_guard->release(pid);
                if (hooks) hooks->clients_disconnected.fetch_add(1, std::memory_order_relaxed);
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "OpenVPN server '{}' peer {} disconnected", name, pid);
                }
            };
            cbs.on_client_ip = [weak_holder, hooks = entry.hooks, srv_v4 = entry.server_v4, src_guard](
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
                if (auto icmp = try_icmpv4_echo_reply(pkt, srv_v4)) {
                    if (reply_fn(*icmp) && hooks)
                        hooks->packets_icmp_replied.fetch_add(1, std::memory_order_relaxed);
                }
            };

            auto created = relay::endpoints::OpenVpnServerHost::create(*entry.io, entry.cfg, std::move(cbs));
            if (!created) {
                stop();
                return std::unexpected("OpenVPN server '" + entry.name + "': " + created.error());
            }
            entry.host = std::move(*created);
            *weak_holder = entry.host;

            auto port = entry.host->start();
            if (!port) {
                stop();
                return std::unexpected("OpenVPN server '" + entry.name + "': " + port.error());
            }
            entry.bound_port.store(*port, std::memory_order_release);
            entry.exited.store(false, std::memory_order_release);
            try {
                entry.worker = std::thread([e = &entry]() noexcept {
                    try {
                        (void)e->io->run();
                    } catch (...) {
                        e->failed.store(true, std::memory_order_release);
                    }
                    if (!e->stopping.load(std::memory_order_acquire) && e->host && !e->host->running())
                        e->failed.store(true, std::memory_order_release);
                    e->exited.store(true, std::memory_order_release);
                });
            } catch (std::exception const& ex) {
                entry.exited.store(true, std::memory_order_release);
                stop();
                return std::unexpected("OpenVPN server '" + entry.name + "' thread startup failed: " + ex.what());
            }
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

    auto OpenVpnServerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs,
                                      bool force_restart) -> std::expected<void, std::string> {
        if (!impl_) impl_ = std::make_unique<Impl>();
        std::vector<std::pair<std::string, config::OpenVpnServerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::openvpn_server)
                next.emplace_back(ep.name, std::get<config::OpenVpnServerEndpoint>(ep.config));
        }
        if (!force_restart && next.size() == impl_->entries.size()) {
            bool unchanged = true;
            for (std::size_t i = 0; i < next.size(); ++i) {
                if (next[i].first != impl_->entries[i]->name || !same_endpoint(next[i].second, impl_->entries[i]->cfg)) {
                    unchanged = false; break;
                }
            }
            if (unchanged) return {};
        }
        if (auto ok = validate_reload(cfg, true); !ok) return ok;
        struct SavedSpec {
            std::string name;
            config::OpenVpnServerEndpoint cfg;
            logging::Runtime const* logs = nullptr;
            std::shared_ptr<OpenVpnServerPacketHooks> hooks;
        };
        bool const was_started = impl_->started;
        std::vector<SavedSpec> prev;
        prev.reserve(impl_->entries.size());
        for (auto const& e : impl_->entries) prev.push_back({e->name, e->cfg, e->logs, e->hooks});
        auto restore_prev = [&](std::string err) -> std::expected<void, std::string> {
            stop();
            impl_->entries.clear();
            for (auto const& p : prev) (void)configure_endpoint(p.name, p.cfg, p.logs, p.hooks);
            if (was_started && !prev.empty()) {
                if (auto restarted = start(); !restarted)
                    return std::unexpected(err + " (rollback restart failed: " + restarted.error() + ")");
            }
            return std::unexpected(std::move(err));
        };
        stop();
        impl_->entries.clear();
        for (auto const& [name, spec] : next) {
            if (auto ok = configure_endpoint(name, spec, logs); !ok) return restore_prev(std::move(ok.error()));
        }
        if (auto started = start(); !started) return restore_prev(std::move(started.error()));
        return {};
    }

    auto OpenVpnServerRuntime::endpoint_count() const noexcept -> std::size_t {
        return impl_ ? impl_->entries.size() : 0;
    }

    auto OpenVpnServerRuntime::bound_port(std::size_t index) const noexcept -> std::uint16_t {
        return (impl_ && index < impl_->entries.size())
                   ? impl_->entries[index]->bound_port.load(std::memory_order_acquire)
                   : 0;
    }

    auto OpenVpnServerRuntime::stats(std::size_t index) const -> OpenVpnServerRuntimeStats {
        if (!impl_ || index >= impl_->entries.size() || !impl_->entries[index]->host) return {};
        auto s = impl_->entries[index]->host->stats();
        return {s.active_clients, s.handshakes_completed, s.rekeys_completed, s.mtls_verified_clients,
                s.exit_notifies_received, s.data_rx_packets, s.data_tx_packets};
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
                [](std::shared_ptr<relay::endpoints::OpenVpnServerHost> h,
                   std::shared_ptr<OpenVpnServerPacketHooks> hk,
                   std::vector<std::uint8_t> pkt,
                   std::shared_ptr<std::promise<bool>> p) -> capy::task<> {
                    bool ok = h && h->send_ip_packet(pkt);
                    if (ok && hk) hk->packets_out.fetch_add(1, std::memory_order_relaxed);
                    p->set_value(ok);
                    co_return;
                }(e.host, e.hooks, std::move(copy), prom));
        } catch (...) {
            return false;
        }
        if (fut.wait_for(std::chrono::seconds(2)) != std::future_status::ready) return false;
        return fut.get();
    }

    auto OpenVpnServerRuntime::healthy() const noexcept -> bool {
        if (!impl_) return true;
        return std::ranges::all_of(impl_->entries, [](auto const& e) {
            return !e || !e->failed.load(std::memory_order_acquire);
        });
    }

    auto OpenVpnServerRuntime::failure() const -> std::optional<std::string> {
        return healthy() ? std::nullopt : std::optional<std::string>{"OpenVPN server endpoint worker failed"};
    }

    auto OpenVpnServerRuntime::begin_drain() noexcept -> void {
        if (!impl_) return;
        for (auto& e : impl_->entries) if (e) e->begin_drain();
    }

    auto OpenVpnServerRuntime::drained() const noexcept -> bool {
        if (!impl_) return true;
        return std::ranges::all_of(impl_->entries, [](auto const& e) { return !e || e->is_drained(); });
    }

    auto OpenVpnServerRuntime::stop() noexcept -> void {
        if (!impl_) return;
        for (auto& e : impl_->entries) if (e) e->stop();
        impl_->started = false;
    }
}
