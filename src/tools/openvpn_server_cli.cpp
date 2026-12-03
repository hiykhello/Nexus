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
        auto same_l3(config::EndpointL3Options const& a, config::EndpointL3Options const& b) noexcept -> bool {
            return a.system == b.system && a.interface_name == b.interface_name && a.mtu == b.mtu &&
                   a.udp_mapping == b.udp_mapping && a.udp_filtering == b.udp_filtering &&
                   a.udp_nat_max == b.udp_nat_max && a.udp_timeout_ms == b.udp_timeout_ms &&
                   a.on_demand == b.on_demand && a.idle_timeout_s == b.idle_timeout_s;
        }

        auto same_push(config::OpenVpnServerPush const& a, config::OpenVpnServerPush const& b) noexcept -> bool {
            return a.routes == b.routes && a.dns == b.dns && a.search_domains == b.search_domains &&
                   a.redirect_gateway == b.redirect_gateway && a.ping_s == b.ping_s &&
                   a.ping_restart_s == b.ping_restart_s;
        }

        auto same_endpoint(config::OpenVpnServerEndpoint const& a,
                           config::OpenVpnServerEndpoint const& b) noexcept -> bool {
            return same_l3(a.l3, b.l3) && a.listen_host == b.listen_host &&
                   a.listen_address == b.listen_address && a.listen_ipv6 == b.listen_ipv6 &&
                   a.listen_port == b.listen_port && a.transport == b.transport &&
                   a.max_clients == b.max_clients && a.addresses == b.addresses && a.users == b.users &&
                   a.certificate_file == b.certificate_file && a.private_key_file == b.private_key_file &&
                   a.certificate_provider == b.certificate_provider && a.client_ca_file == b.client_ca_file &&
                   a.verify_client_certificate == b.verify_client_certificate &&
                   a.static_key_file == b.static_key_file && a.tls_auth_mode == b.tls_auth_mode &&
                   a.key_direction == b.key_direction && a.tls_auth_sha1 == b.tls_auth_sha1 &&
                   a.data_ciphers == b.data_ciphers && same_push(a.push, b.push) &&
                   a.reneg_sec == b.reneg_sec && a.mss_fix == b.mss_fix;
        }

        auto parse_server_ipv4_addrs(std::span<std::string const> cidrs)
            -> std::vector<std::array<std::uint8_t, 4>> {
            std::vector<std::array<std::uint8_t, 4>> out;
            for (auto const& text : cidrs) {
                auto slash = text.find('/');
                auto ip = platform::parse_ip_address(slash == std::string::npos ? std::string_view(text)
                                                                                 : std::string_view(text).substr(0, slash));
                if (ip && ip->size == 4) {
                    std::array<std::uint8_t, 4> b{};
                    std::copy_n(ip->bytes.begin(), 4, b.begin());
                    out.push_back(b);
                }
            }
            return out;
        }

        auto ip_checksum(std::span<std::uint8_t const> data) noexcept -> std::uint16_t {
            std::uint32_t sum = 0;
            for (std::size_t i = 0; i + 1 < data.size(); i += 2)
                sum += static_cast<std::uint32_t>((data[i] << 8u) | data[i + 1]);
            if (data.size() & 1u) sum += static_cast<std::uint32_t>(data.back() << 8u);
            while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
            return static_cast<std::uint16_t>(~sum);
        }

        auto try_icmpv4_echo_reply(std::span<std::uint8_t const> pkt,
                                   std::span<std::array<std::uint8_t, 4> const> server_v4)
            -> std::optional<std::vector<std::uint8_t>> {
            if (pkt.size() < 28 || (pkt[0] >> 4u) != 4) return std::nullopt;
            std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            if (ihl < 20 || pkt.size() < ihl + 8 || pkt[9] != 1) return std::nullopt;
            if (pkt[ihl] != 8 || pkt[ihl + 1] != 0) return std::nullopt;
            bool for_server = std::ranges::any_of(server_v4, [&](auto const& s) {
                return std::ranges::equal(s, pkt.subspan(16, 4));
            });
            if (!for_server) return std::nullopt;
            std::vector<std::uint8_t> reply(pkt.begin(), pkt.end());
            for (std::size_t i = 0; i < 4; ++i) std::swap(reply[12 + i], reply[16 + i]);
            reply[8] = 64;
            reply[10] = reply[11] = 0;
            auto hsum = ip_checksum(std::span(reply).first(ihl));
            reply[10] = static_cast<std::uint8_t>(hsum >> 8u);
            reply[11] = static_cast<std::uint8_t>(hsum & 0xffu);
            reply[ihl] = 0;
            reply[ihl + 2] = reply[ihl + 3] = 0;
            auto isum = ip_checksum(std::span(reply).subspan(ihl));
            reply[ihl + 2] = static_cast<std::uint8_t>(isum >> 8u);
            reply[ihl + 3] = static_cast<std::uint8_t>(isum & 0xffu);
            return reply;
        }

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
            cbs.on_client_disconnected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid) {
                if (hooks) hooks->clients_disconnected.fetch_add(1, std::memory_order_relaxed);
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "OpenVPN server '{}' peer {} disconnected", name, pid);
                }
            };
            cbs.on_client_ip = [weak_holder, hooks = entry.hooks, srv_v4 = entry.server_v4](
                std::uint32_t pid, std::span<std::uint8_t const> pkt) {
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
                if (next[i].first != impl_->entries[i]->name ||
                    !same_endpoint(next[i].second, impl_->entries[i]->cfg)) {
                    unchanged = false;
                    break;
                }
            }
            if (unchanged) return {};
        }
        // Pre-validate candidate OpenVPN server configs before tearing down live listeners.
        if (!next.empty()) {
            auto probe_io = relay::make_shared_io_context();
            if (!probe_io) return std::unexpected("OpenVPN server reload io_context: " + probe_io.error().message());
            for (auto const& [name, spec] : next) {
                auto check = relay::endpoints::OpenVpnServerHost::create(**probe_io, spec);
                if (!check) return std::unexpected("OpenVPN server '" + name + "': " + check.error());
            }
        }
        stop();
        impl_->entries.clear();
        for (auto const& [name, spec] : next) {
            if (auto ok = configure_endpoint(name, spec, logs); !ok) return std::unexpected(std::move(ok.error()));
        }
        if (auto started = start(); !started) return std::unexpected(std::move(started.error()));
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
