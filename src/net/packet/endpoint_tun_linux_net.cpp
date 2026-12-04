// Linux netlink-backed EndpointSystemTunDevice implementation with underlay bypass routes.
module;
#include <cerrno>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

module packet.endpoint_tun;
import std;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import packet.tun_linux;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_network_records;
import packet.tun_network_requests;
import packet.tun_network_view;

namespace packet::endpoint_tun_detail {
    namespace {
        using Clock = std::chrono::steady_clock;
        namespace abi = platform::netlink_abi;
        namespace nl = platform::netlink;
        using RouteRec = tun_network_detail::GatewayRouteRecord;

        auto to_linux_network(TunRoutePlan const& plan) -> std::expected<TunNetworkOptions, std::string> {
            TunNetworkOptions out{.mtu = plan.mtu, .allow_more_specific_other_iface = true};
            for (auto const& a : plan.addresses) {
                if (out.address_count >= out.addresses.size())
                    return std::unexpected("endpoint TUN exceeds Linux address limit (16)");
                out.addresses[out.address_count++] = TunAddress{a.family, a.address, a.prefix};
            }
            for (auto const& r : plan.routes) {
                if (out.route_count >= out.routes.size())
                    return std::unexpected("endpoint TUN exceeds Linux route limit (64)");
                out.routes[out.route_count++] = TunAddress{r.family, r.address, r.prefix};
            }
            if (!tun_network_detail::validate(out))
                return std::unexpected("endpoint TUN network configuration rejected by Linux validator");
            return out;
        }

        auto describe_failure(TunNetworkFailure const& f) -> std::string {
            std::string msg = "Linux endpoint TUN failure (stage=" +
                std::to_string(static_cast<int>(f.stage)) + ", code=" +
                std::to_string(static_cast<int>(f.code)) + ")";
            if (f.system) msg += ": " + f.system.message();
            return msg;
        }

        auto open_nl_socket(nl::Socket<>& sock) -> std::expected<void, std::string> {
            if (auto r = sock.open(); !r) return std::unexpected("cannot open netlink socket for endpoint bypass");
            return {};
        }

        auto make_bypass_record(TunCidr const& exc, RouteRec const& egress) -> RouteRec {
            RouteRec rec{};
            rec.destination = {exc.family, exc.address, exc.prefix};
            rec.table = abi::RT_TABLE_MAIN;
            rec.index = egress.index;
            rec.priority = 100;
            rec.protocol = abi::RTPROT_BOOT;
            rec.scope = egress.gateway ? static_cast<std::uint8_t>(abi::RT_SCOPE_UNIVERSE)
                                       : static_cast<std::uint8_t>(abi::RT_SCOPE_LINK);
            rec.type = abi::RTN_UNICAST;
            rec.gateway = egress.gateway;
            return rec;
        }

        auto find_default_egress(nl::Socket<>& sock, std::int32_t tun_ifindex, std::uint8_t family,
                                 Clock::time_point dl) -> std::expected<std::optional<RouteRec>, std::string> {
            tun_network_detail::View view(sock, 0, dl);
            std::optional<RouteRec> best;
            auto res = view.template routes<RouteRec>(family, [&](RouteRec const& r) -> std::expected<void, nl::Failure> {
                if (r.table == abi::RT_TABLE_MAIN && r.type == abi::RTN_UNICAST &&
                    r.destination.prefix == 0 && r.index != 0 && r.index != static_cast<std::uint32_t>(tun_ifindex)) {
                    if (!best || r.priority < best->priority) best = r;
                }
                return {};
            });
            if (!res) return std::unexpected("failed to inspect underlay default route");
            return best;
        }

        auto resolve_destination_egress(nl::Socket<>& sock, TunCidr const& exc, std::int32_t tun_ifindex,
                                        Clock::time_point dl) -> std::expected<std::optional<RouteRec>, std::string> {
            abi::rtmsg header{};
            header.rtm_family = exc.family == 6 ? abi::AF_INET6 : abi::AF_INET;
            header.rtm_dst_len = exc.prefix;
            nl::Request req(abi::RTM_GETROUTE, abi::NLM_F_REQUEST, header);
            req.append(abi::RTA_DST, std::span(exc.address).first(exc.family == 6 ? std::size_t{16} : std::size_t{4}));
            std::optional<RouteRec> exact;
            auto qres = sock.query(std::move(req), dl, [&](nl::Message msg) -> std::expected<void, nl::Failure> {
                if (msg.header.nlmsg_type != abi::RTM_NEWROUTE) return {};
                auto parsed = tun_network_detail::parse_route<RouteRec>(msg);
                if (!parsed) return {};
                if (parsed->index != 0 && parsed->index != static_cast<std::uint32_t>(tun_ifindex) && !exact)
                    exact = *parsed;
                return {};
            });
            if (qres && exact) return exact;
            auto fallback = find_default_egress(sock, tun_ifindex, exc.family, dl);
            if (!fallback) return std::unexpected(fallback.error());
            return *fallback;
        }

        struct BypassRefEntry {
            RouteRec route;
            std::size_t refs = 0;
            bool owned = false;
        };
        auto bypass_registry() -> std::pair<std::mutex, std::vector<BypassRefEntry>>& {
            static std::pair<std::mutex, std::vector<BypassRefEntry>> reg;
            return reg;
        }

        auto route_matches_egress(nl::Socket<>& sock, RouteRec const& r, Clock::time_point dl) noexcept -> std::optional<bool> {
            tun_network_detail::View view(sock, 0, dl);
            bool matched = false;
            auto res = view.template routes<RouteRec>(r.destination.family, [&](RouteRec const& g) -> std::expected<void, nl::Failure> {
                if (g.table == r.table && g.destination == r.destination && g.priority == r.priority &&
                    g.index == r.index && g.gateway == r.gateway)
                    matched = true;
                return {};
            });
            if (!res) return std::nullopt;
            return matched;
        }

        auto release_bypass_locked(nl::Socket<>& sock, std::vector<BypassRefEntry>& entries,
                                   std::vector<RouteRec>& routes, Clock::time_point dl) -> void {
            for (auto it = routes.begin(); it != routes.end();) {
                auto eit = std::ranges::find(entries, *it, &BypassRefEntry::route);
                if (eit == entries.end()) { it = routes.erase(it); continue; }
                if (eit->refs > 1) { --eit->refs; it = routes.erase(it); continue; }
                if (!eit->owned) { entries.erase(eit); it = routes.erase(it); continue; }
                auto ack = sock.acknowledge(tun_network_detail::route_record_request<true>(*it, false), dl);
                if (ack || (!ack && ack.error().system == std::errc::no_such_process) ||
                    route_matches_egress(sock, *it, dl) == false) {
                    entries.erase(eit);
                    it = routes.erase(it);
                } else { ++it; }
            }
        }

        auto release_bypass_shared(nl::Socket<>& sock, std::vector<RouteRec>& routes, Clock::time_point dl) -> void {
            auto& [mu, entries] = bypass_registry();
            std::lock_guard lk(mu);
            release_bypass_locked(sock, entries, routes, dl);
        }

        auto cleanup_orphan_bypasses(nl::Socket<>& sock, std::vector<RouteRec>& orphans, Clock::time_point dl) -> void {
            for (auto it = orphans.begin(); it != orphans.end();) {
                auto ack = sock.acknowledge(tun_network_detail::route_record_request<true>(*it, false), dl);
                if (ack || (!ack && ack.error().system == std::errc::no_such_process) ||
                    route_matches_egress(sock, *it, dl) == false)
                    it = orphans.erase(it);
                else ++it;
            }
        }

        auto remove_bypass_routes(std::vector<RouteRec>& routes, std::vector<RouteRec>& orphans, Clock::time_point dl) noexcept -> bool {
            if (routes.empty() && orphans.empty()) return true;
            nl::Socket<> sock;
            if (!sock.open()) return false;
            if (!routes.empty()) release_bypass_shared(sock, routes, dl);
            if (!orphans.empty()) cleanup_orphan_bypasses(sock, orphans, dl);
            return routes.empty() && orphans.empty();
        }

        auto plan_bypass_routes(TunRoutePlan const& plan, std::int32_t tun_ifindex, Clock::time_point dl)
            -> std::expected<std::vector<RouteRec>, std::string> {
            auto reqs = required_tun_excludes(plan);
            auto opt_reqs = required_tun_optional_excludes(plan);
            std::vector<RouteRec> desired;
            if (reqs.empty() && opt_reqs.empty()) return desired;
            nl::Socket<> sock;
            if (auto r = open_nl_socket(sock); !r) return std::unexpected(r.error());
            desired.reserve(reqs.size() + opt_reqs.size());
            for (auto const& exc : reqs) {
                auto egress = resolve_destination_egress(sock, exc, tun_ifindex, dl);
                if (!egress) return std::unexpected(egress.error());
                if (!*egress) return std::unexpected("no physical underlay egress route for endpoint exclusion");
                desired.push_back(make_bypass_record(exc, **egress));
            }
            for (auto const& exc : opt_reqs) {
                auto egress = resolve_destination_egress(sock, exc, tun_ifindex, dl);
                if (!egress) return std::unexpected(egress.error());
                if (*egress) desired.push_back(make_bypass_record(exc, **egress));
            }
            return desired;
        }

        auto add_bypass_delta(nl::Socket<>& sock, std::vector<RouteRec> const& desired,
                              std::vector<RouteRec> const& existing, std::vector<RouteRec>& added,
                              std::vector<RouteRec>& orphans, Clock::time_point dl) -> std::expected<void, std::string> {
            added.reserve(desired.size());
            auto& [mu, entries] = bypass_registry();
            std::optional<std::string> fail_msg;
            std::lock_guard lk(mu);
            for (auto const& r : desired) {
                if (std::ranges::contains(existing, r)) continue;
                if (auto eit = std::ranges::find(entries, r, &BypassRefEntry::route); eit != entries.end()) {
                    if (route_matches_egress(sock, r, dl) == true) { ++eit->refs; added.push_back(r); continue; }
                    auto reack = sock.acknowledge(tun_network_detail::route_record_request<true>(r, true), dl);
                    if (reack || (reack.error().system == std::errc::file_exists && route_matches_egress(sock, r, dl) == true)) {
                        if (reack) eit->owned = true;
                        ++eit->refs; added.push_back(r); continue;
                    }
                    fail_msg = "stale Linux underlay bypass route could not be verified or reinstalled";
                    break;
                }
                auto ack = sock.acknowledge(tun_network_detail::route_record_request<true>(r, true), dl);
                if (!ack) {
                    if (ack.error().system == std::errc::file_exists && route_matches_egress(sock, r, dl) == true) {
                        entries.push_back({r, 1, false}); added.push_back(r); continue;
                    }
                    if (ack.error().system != std::errc::file_exists && ack.error().may_have_changed && !ack.error().rejected) {
                        auto del = sock.acknowledge(tun_network_detail::route_record_request<true>(r, false), Clock::now() + std::chrono::seconds(1));
                        if (!del && del.error().system != std::errc::no_such_process && route_matches_egress(sock, r, dl) != false)
                            orphans.push_back(r);
                    }
                    fail_msg = ack.error().system == std::errc::file_exists
                        ? "conflicting existing route blocks Linux underlay bypass route"
                        : "failed to install Linux underlay bypass route";
                    break;
                }
                entries.push_back({r, 1, true}); added.push_back(r);
            }
            if (fail_msg) {
                release_bypass_locked(sock, entries, added, Clock::now() + std::chrono::seconds(1));
                return std::unexpected(std::move(*fail_msg));
            }
            return {};
        }

        class LinuxEndpointTunBackend final : public EndpointSystemTunDevice::Backend {
            std::optional<LinuxTun> tun_;
            std::optional<TunNetworkLease<>> lease_;
            std::vector<RouteRec> bypass_routes_, orphan_bypasses_;
            std::string dev_name_;
            int wake_fd_ = -1;
            std::atomic<int> raw_fd_{-1};
            std::atomic_bool closed_{false};
            std::mutex fd_mu_;
            std::condition_variable fd_cv_;
            std::uint32_t io_inflight_ = 0;
            bool fd_closing_ = false, failed_ = false, lease_drained_ = true;

            struct IoGuard {
                LinuxEndpointTunBackend* self = nullptr;
                int fd = -1;
                bool ok() const noexcept { return fd >= 0; }
                ~IoGuard() {
                    if (!self) return;
                    std::lock_guard lk(self->fd_mu_);
                    if (--self->io_inflight_ == 0) self->fd_cv_.notify_all();
                }
            };
            auto acquire_io_fd() noexcept -> IoGuard {
                std::lock_guard lk(fd_mu_);
                int fd = raw_fd_.load(std::memory_order_acquire);
                if (closed_.load(std::memory_order_acquire) || fd_closing_ || fd < 0) return {};
                ++io_inflight_;
                return {this, fd};
            }
            auto wake_locked() noexcept -> void {
                if (wake_fd_ < 0) return;
                std::uint64_t one = 1;
                ssize_t rc = 0;
                do { rc = ::write(wake_fd_, &one, sizeof(one)); } while (rc < 0 && errno == EINTR);
            }
            template <class Fn>
            auto pause_waiters_and_run(Fn&& fn) -> void {
                {
                    std::unique_lock lk(fd_mu_);
                    fd_closing_ = true;
                    wake_locked();
                    fd_cv_.wait(lk, [&] { return io_inflight_ == 0; });
                }
                fn();
                if (!closed_.load(std::memory_order_acquire)) { std::lock_guard lk(fd_mu_); fd_closing_ = false; }
            }

        public:
            LinuxEndpointTunBackend() = default;
            ~LinuxEndpointTunBackend() override {
                close();
                if (!bypass_routes_.empty() || !orphan_bypasses_.empty())
                    (void)remove_bypass_routes(bypass_routes_, orphan_bypasses_, Clock::now() + std::chrono::seconds(1));
            }

            auto init_and_start(EndpointTunConfig const& cfg, TunRoutePlan const& plan, TunNetworkOptions const& opts)
                -> std::expected<void, std::string> {
                wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (wake_fd_ < 0) return std::unexpected("cannot create Linux TUN wake eventfd");
                auto tun = LinuxTun::create(cfg.interface_name);
                if (!tun) return std::unexpected("cannot create Linux TUN device '" + cfg.interface_name + "'");
                tun_.emplace(std::move(*tun));
                dev_name_ = std::string(tun_->name());
                auto const apply = Clock::now() + std::chrono::milliseconds(750);
                auto desired = plan_bypass_routes(plan, 0, apply);
                if (!desired) return std::unexpected(desired.error());
                if (!desired->empty()) {
                    nl::Socket<> sock;
                    if (auto o = open_nl_socket(sock); !o) return std::unexpected(o.error());
                    std::vector<RouteRec> added, orphans;
                    if (auto a = add_bypass_delta(sock, *desired, bypass_routes_, added, orphans, apply); !a) {
                        if (!added.empty() || !orphans.empty()) {
                            bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end());
                            orphan_bypasses_.insert(orphan_bypasses_.end(), orphans.begin(), orphans.end());
                            failed_ = true;
                        }
                        return std::unexpected(a.error());
                    }
                    bypass_routes_ = std::move(added);
                }
                auto token = tun_->claim_network();
                if (!token) {
                    (void)remove_bypass_routes(bypass_routes_, orphan_bypasses_, Clock::now() + std::chrono::seconds(2));
                    return std::unexpected("cannot claim Linux TUN network ownership");
                }
                if (auto placed = TunNetworkLease<>::emplace_into(lease_, std::move(*token), opts); !placed) {
                    (void)remove_bypass_routes(bypass_routes_, orphan_bypasses_, Clock::now() + std::chrono::seconds(2));
                    return std::unexpected(describe_failure(placed.error()));
                }
                if (auto started = lease_->start(Clock::now() + std::chrono::milliseconds(750),
                                                 Clock::now() + std::chrono::milliseconds(1750)); !started) {
                    (void)remove_bypass_routes(bypass_routes_, orphan_bypasses_, Clock::now() + std::chrono::seconds(2));
                    lease_.reset();
                    return std::unexpected(describe_failure(started.error()));
                }
                lease_drained_ = false;
                raw_fd_.store(lease_->native_handle(), std::memory_order_release);
                return {};
            }

            auto read_packet(std::span<std::uint8_t> out)
                -> std::expected<std::optional<std::size_t>, std::error_code> override {
                auto g = acquire_io_fd();
                if (!g.ok()) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                ssize_t n = 0;
                do { n = ::read(g.fd, out.data(), out.size()); } while (n < 0 && errno == EINTR);
                if (n > 0) return std::optional<std::size_t>{static_cast<std::size_t>(n)};
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return std::optional<std::size_t>{};
                if (n == 0) return std::unexpected(std::make_error_code(std::errc::broken_pipe));
                return std::unexpected(std::error_code{errno, std::generic_category()});
            }

            auto write_packet(std::span<std::uint8_t const> ip_packet)
                -> std::expected<void, std::error_code> override {
                auto g = acquire_io_fd();
                if (!g.ok()) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                if (ip_packet.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                ssize_t n = 0;
                do { n = ::write(g.fd, ip_packet.data(), ip_packet.size()); } while (n < 0 && errno == EINTR);
                if (n == static_cast<ssize_t>(ip_packet.size())) return {};
                if (n < 0) return std::unexpected(std::error_code{errno, std::generic_category()});
                return std::unexpected(std::make_error_code(std::errc::io_error));
            }

            auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult override {
                int fd = -1, wake_r = -1;
                {
                    std::lock_guard lk(fd_mu_);
                    if (closed_.load(std::memory_order_acquire) || fd_closing_)
                        return closed_.load(std::memory_order_acquire) ? EndpointTunWaitResult::error : EndpointTunWaitResult::woken;
                    fd = raw_fd_.load(std::memory_order_acquire); wake_r = wake_fd_;
                    if (fd < 0) return EndpointTunWaitResult::error;
                    ++io_inflight_;
                }
                IoGuard guard{this, fd};
                std::array<pollfd, 2> fds{pollfd{fd, POLLIN, 0}, pollfd{wake_r, POLLIN, 0}};
                nfds_t const nfds = wake_r >= 0 ? 2 : 1;
                int const ms = timeout.count() > std::numeric_limits<int>::max()
                    ? std::numeric_limits<int>::max()
                    : static_cast<int>(std::max<std::chrono::milliseconds::rep>(0, timeout.count()));
                int rc = 0;
                do { rc = ::poll(fds.data(), nfds, ms); } while (rc < 0 && errno == EINTR);
                if (rc < 0) return EndpointTunWaitResult::error;
                if (rc == 0) return EndpointTunWaitResult::timeout;
                if (nfds == 2 && (fds[1].revents & POLLIN)) {
                    std::uint64_t val = 0; while (::read(wake_r, &val, sizeof(val)) > 0) {}
                    if (fds[0].revents & POLLIN) return EndpointTunWaitResult::readable;
                    return EndpointTunWaitResult::woken;
                }
                if (fds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) return EndpointTunWaitResult::error;
                return (fds[0].revents & POLLIN) ? EndpointTunWaitResult::readable : EndpointTunWaitResult::timeout;
            }

            auto wake() noexcept -> void override { std::lock_guard lk(fd_mu_); wake_locked(); }

            auto reconfigure(EndpointTunConfig const&, TunRoutePlan const& plan)
                -> std::expected<void, std::string> override {
                if (!lease_ || closed_.load(std::memory_order_acquire))
                    return std::unexpected("Linux endpoint TUN is closed");
                auto next = to_linux_network(plan);
                if (!next) return std::unexpected(next.error());
                auto const apply = Clock::now() + std::chrono::milliseconds(750);
                auto desired = plan_bypass_routes(plan, lease_->status().ifindex, apply);
                if (!desired) return std::unexpected(desired.error());
                nl::Socket<> sock;
                std::vector<RouteRec> added, orphans;
                if (!desired->empty() || !bypass_routes_.empty()) {
                    if (auto o = open_nl_socket(sock); !o) return std::unexpected(o.error());
                    if (auto a = add_bypass_delta(sock, *desired, bypass_routes_, added, orphans, apply); !a) {
                        if (!added.empty() || !orphans.empty()) {
                            bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end());
                            orphan_bypasses_.insert(orphan_bypasses_.end(), orphans.begin(), orphans.end());
                            failed_ = true;
                        }
                        return std::unexpected(a.error());
                    }
                }
                if (*next != lease_->network_options()) {
                    std::expected<void, TunNetworkFailure> res; int post_fd = -1;
                    pause_waiters_and_run([&]() {
                        res = lease_->replace(*next, apply, apply + std::chrono::seconds(1));
                        post_fd = (!res && lease_->status().stopped) ? -1 : lease_->native_handle();
                        raw_fd_.store(post_fd, std::memory_order_release);
                    });
                    if (!res) {
                        if (!added.empty()) {
                            release_bypass_shared(sock, added, Clock::now() + std::chrono::seconds(1));
                            if (!added.empty()) { bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end()); failed_ = true; }
                        }
                        if (post_fd < 0) failed_ = true;
                        return std::unexpected(describe_failure(res.error()));
                    }
                }
                std::vector<RouteRec> obsolete;
                for (auto const& r : bypass_routes_) if (!std::ranges::contains(*desired, r)) obsolete.push_back(r);
                if (!obsolete.empty()) release_bypass_shared(sock, obsolete, Clock::now() + std::chrono::seconds(1));
                std::vector<RouteRec> remaining_active;
                remaining_active.reserve(bypass_routes_.size() + added.size());
                for (auto const& r : bypass_routes_) if (std::ranges::contains(*desired, r)) remaining_active.push_back(r);
                remaining_active.insert(remaining_active.end(), added.begin(), added.end());
                remaining_active.insert(remaining_active.end(), obsolete.begin(), obsolete.end());
                bypass_routes_ = std::move(remaining_active);
                if (!obsolete.empty()) { failed_ = true; return std::unexpected("failed to remove obsolete Linux underlay bypass route"); }
                return {};
            }

            auto native_fd() const noexcept -> int override { return raw_fd_.load(std::memory_order_acquire); }
            auto device_name() const noexcept -> std::string_view override { return dev_name_; }
            auto healthy() const noexcept -> bool override { return !failed_ && !closed_.load(std::memory_order_acquire); }
            auto drained() const noexcept -> bool override {
                return bypass_routes_.empty() && orphan_bypasses_.empty() && !lease_ && lease_drained_;
            }

            auto close() noexcept -> void override {
                if (closed_.exchange(true, std::memory_order_acq_rel)) return;
                int doomed_wake = -1;
                pause_waiters_and_run([&]() {
                    raw_fd_.store(-1, std::memory_order_release);
                    { std::lock_guard lk(fd_mu_); doomed_wake = std::exchange(wake_fd_, -1); }
                    if (lease_) {
                        auto report = lease_->stop(Clock::now() + std::chrono::seconds(2));
                        lease_drained_ = (report.total == 0 && lease_->drained());
                        if (!lease_drained_) failed_ = true;
                        lease_.reset();
                    } else lease_drained_ = true;
                });
                if (!remove_bypass_routes(bypass_routes_, orphan_bypasses_, Clock::now() + std::chrono::seconds(2)))
                    failed_ = true;
                tun_.reset();
                if (doomed_wake >= 0) (void)::close(doomed_wake);
            }
        };
    }

    auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan)
        -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string> {
#if defined(__ANDROID__) || defined(NEXUS_ANDROID_SIDECAR)
        (void)cfg; (void)plan;
        return std::unexpected("endpoint system #true TUN requires host VpnService on Android");
#else
        auto opts = to_linux_network(plan);
        if (!opts) return std::unexpected(opts.error());
        auto backend = std::make_unique<LinuxEndpointTunBackend>();
        if (auto started = backend->init_and_start(cfg, plan, *opts); !started) {
            backend->close();
            return std::unexpected(started.error());
        }
        return backend;
#endif
    }
}
