// Linux netlink-backed EndpointSystemTunDevice implementation with underlay bypass routes.
module;
#include <cerrno>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

module packet.endpoint_tun;
import std;
import platform.netlink_abi;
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
            TunNetworkOptions out{.mtu = plan.mtu};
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

        auto open_nl_socket() -> std::expected<nl::Socket<>, std::string> {
            nl::Socket<> sock;
            if (auto r = sock.open(); !r) return std::unexpected("cannot open netlink socket for endpoint bypass");
            return sock;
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

        auto remove_bypass_routes(std::vector<RouteRec>& routes, Clock::time_point dl) noexcept -> void {
            if (routes.empty()) return;
            auto sock = open_nl_socket();
            if (!sock) { routes.clear(); return; }
            for (auto const& r : routes)
                (void)sock->acknowledge(tun_network_detail::route_record_request<true>(r, false), dl);
            routes.clear();
        }

        auto sync_bypass_routes(std::vector<RouteRec>& installed, TunRoutePlan const& plan,
                                std::int32_t tun_ifindex, Clock::time_point dl) -> std::expected<void, std::string> {
            auto reqs = required_tun_excludes(plan);
            if (reqs.empty()) {
                remove_bypass_routes(installed, dl);
                return {};
            }
            auto sock = open_nl_socket();
            if (!sock) return std::unexpected(sock.error());
            std::array<std::optional<RouteRec>, 2> egress;
            std::array<bool, 2> looked_up{};
            std::vector<RouteRec> desired;
            for (auto const& exc : reqs) {
                std::size_t fi = exc.family == 6 ? 1u : 0u;
                if (!looked_up[fi]) {
                    looked_up[fi] = true;
                    auto found = find_default_egress(*sock, tun_ifindex, exc.family, dl);
                    if (!found) return std::unexpected(found.error());
                    egress[fi] = *found;
                }
                if (!egress[fi]) continue;
                desired.push_back(RouteRec{
                    .destination = {exc.family, exc.address, exc.prefix},
                    .table = abi::RT_TABLE_MAIN, .index = egress[fi]->index, .priority = 100,
                    .protocol = abi::RTPROT_BOOT,
                    .scope = egress[fi]->gateway ? static_cast<std::uint8_t>(abi::RT_SCOPE_UNIVERSE)
                                                 : static_cast<std::uint8_t>(abi::RT_SCOPE_LINK),
                    .type = abi::RTN_UNICAST, .gateway = egress[fi]->gateway,
                });
            }
            for (auto it = installed.begin(); it != installed.end();) {
                if (!std::ranges::contains(desired, *it)) {
                    (void)sock->acknowledge(tun_network_detail::route_record_request<true>(*it, false), dl);
                    it = installed.erase(it);
                } else ++it;
            }
            std::vector<RouteRec> added;
            for (auto const& r : desired) {
                if (std::ranges::contains(installed, r)) continue;
                auto ack = sock->acknowledge(tun_network_detail::route_record_request<true>(r, true), dl);
                if (!ack) {
                    if (ack.error().system == std::errc::file_exists) continue;
                    for (auto const& a : added)
                        (void)sock->acknowledge(tun_network_detail::route_record_request<true>(a, false), dl);
                    return std::unexpected("failed to install Linux underlay bypass route");
                }
                added.push_back(r);
            }
            installed.insert(installed.end(), added.begin(), added.end());
            return {};
        }

        class LinuxEndpointTunBackend final : public EndpointSystemTunDevice::Backend {
            std::optional<LinuxTun> tun_;
            std::optional<TunNetworkLease<>> lease_;
            std::vector<RouteRec> bypass_routes_;
            std::string dev_name_;
            int wake_fd_ = -1;
            int raw_fd_ = -1;
            std::atomic_bool closed_{false};
            bool failed_ = false;

        public:
            LinuxEndpointTunBackend(LinuxTun tun, TunNetworkLease<> lease, std::vector<RouteRec> bypass,
                                    std::string dev_name, int wake_fd) noexcept
                : tun_(std::move(tun)), lease_(std::move(lease)), bypass_routes_(std::move(bypass)),
                  dev_name_(std::move(dev_name)), wake_fd_(wake_fd), raw_fd_(lease_->native_handle()) {}

            ~LinuxEndpointTunBackend() override { close(); }

            auto read_packet(std::span<std::uint8_t> out)
                -> std::expected<std::optional<std::size_t>, std::error_code> override {
                if (closed_.load(std::memory_order_acquire) || raw_fd_ < 0)
                    return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                ssize_t n = 0;
                do { n = ::read(raw_fd_, out.data(), out.size()); } while (n < 0 && errno == EINTR);
                if (n > 0) return std::optional<std::size_t>{static_cast<std::size_t>(n)};
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return std::optional<std::size_t>{};
                if (n == 0) return std::unexpected(std::make_error_code(std::errc::broken_pipe));
                return std::unexpected(std::error_code{errno, std::generic_category()});
            }

            auto write_packet(std::span<std::uint8_t const> ip_packet)
                -> std::expected<void, std::error_code> override {
                if (closed_.load(std::memory_order_acquire) || raw_fd_ < 0)
                    return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                if (ip_packet.empty())
                    return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                ssize_t n = 0;
                do { n = ::write(raw_fd_, ip_packet.data(), ip_packet.size()); } while (n < 0 && errno == EINTR);
                if (n == static_cast<ssize_t>(ip_packet.size())) return {};
                if (n < 0) return std::unexpected(std::error_code{errno, std::generic_category()});
                return std::unexpected(std::make_error_code(std::errc::io_error));
            }

            auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult override {
                if (closed_.load(std::memory_order_acquire) || raw_fd_ < 0) return EndpointTunWaitResult::error;
                std::array<pollfd, 2> fds{pollfd{raw_fd_, POLLIN, 0}, pollfd{wake_fd_, POLLIN, 0}};
                nfds_t const nfds = wake_fd_ >= 0 ? 2 : 1;
                int const ms = timeout.count() > std::numeric_limits<int>::max()
                    ? std::numeric_limits<int>::max()
                    : static_cast<int>(std::max<std::chrono::milliseconds::rep>(0, timeout.count()));
                int rc = 0;
                do { rc = ::poll(fds.data(), nfds, ms); } while (rc < 0 && errno == EINTR);
                if (rc < 0) return EndpointTunWaitResult::error;
                if (rc == 0) return EndpointTunWaitResult::timeout;
                if (nfds == 2 && (fds[1].revents & POLLIN)) {
                    std::uint64_t val = 0;
                    while (::read(wake_fd_, &val, sizeof(val)) > 0) {}
                    if (fds[0].revents & POLLIN) return EndpointTunWaitResult::readable;
                    return EndpointTunWaitResult::woken;
                }
                if (fds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) return EndpointTunWaitResult::error;
                return (fds[0].revents & POLLIN) ? EndpointTunWaitResult::readable : EndpointTunWaitResult::timeout;
            }

            auto wake() noexcept -> void override {
                if (wake_fd_ < 0) return;
                std::uint64_t one = 1;
                ssize_t rc = 0;
                do { rc = ::write(wake_fd_, &one, sizeof(one)); } while (rc < 0 && errno == EINTR);
            }

            auto reconfigure(EndpointTunConfig const&, TunRoutePlan const& plan)
                -> std::expected<void, std::string> override {
                if (!lease_ || closed_.load(std::memory_order_acquire))
                    return std::unexpected("Linux endpoint TUN is closed");
                auto next = to_linux_network(plan);
                if (!next) return std::unexpected(next.error());
                auto const apply = Clock::now() + std::chrono::milliseconds(750);
                if (auto bp = sync_bypass_routes(bypass_routes_, plan, lease_->status().ifindex, apply); !bp) {
                    failed_ = true;
                    return std::unexpected(bp.error());
                }
                if (*next != lease_->network_options()) {
                    auto res = lease_->replace(*next, apply, apply + std::chrono::seconds(1));
                    if (!res) {
                        failed_ = true;
                        return std::unexpected(describe_failure(res.error()));
                    }
                    raw_fd_ = lease_->native_handle();
                }
                return {};
            }

            auto native_fd() const noexcept -> int override { return raw_fd_; }
            auto device_name() const noexcept -> std::string_view override { return dev_name_; }
            auto healthy() const noexcept -> bool override { return !failed_ && !closed_.load(std::memory_order_acquire); }

            auto close() noexcept -> void override {
                if (closed_.exchange(true, std::memory_order_acq_rel)) return;
                wake();
                raw_fd_ = -1;
                auto const dl = Clock::now() + std::chrono::seconds(2);
                if (lease_) {
                    auto report = lease_->stop(dl);
                    if (report.total || !lease_->drained()) failed_ = true;
                    lease_.reset();
                }
                remove_bypass_routes(bypass_routes_, dl);
                tun_.reset();
                if (wake_fd_ >= 0) { (void)::close(wake_fd_); wake_fd_ = -1; }
            }
        };
    }

    auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan)
        -> std::expected<std::unique_ptr<EndpointSystemTunDevice::Backend>, std::string> {
        auto opts = to_linux_network(plan);
        if (!opts) return std::unexpected(opts.error());
        int wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_fd < 0) return std::unexpected("cannot create Linux TUN wake eventfd");
        auto close_wake = [&]() noexcept {
            if (wake_fd >= 0) { (void)::close(wake_fd); wake_fd = -1; }
        };
        auto tun = LinuxTun::create(cfg.interface_name);
        if (!tun) {
            close_wake();
            return std::unexpected("cannot create Linux TUN device '" + cfg.interface_name + "'");
        }
        std::string dev_name(tun->name());
        std::vector<RouteRec> bypass;
        auto const apply = Clock::now() + std::chrono::milliseconds(750);
        if (auto bp = sync_bypass_routes(bypass, plan, 0, apply); !bp) {
            close_wake();
            return std::unexpected(bp.error());
        }
        auto token = tun->claim_network();
        if (!token) {
            remove_bypass_routes(bypass, Clock::now() + std::chrono::seconds(2));
            close_wake();
            return std::unexpected("cannot claim Linux TUN network ownership");
        }
        std::optional<TunNetworkLease<>> lease;
        auto placed = TunNetworkLease<>::emplace_into(lease, std::move(*token), *opts);
        if (!placed) {
            remove_bypass_routes(bypass, Clock::now() + std::chrono::seconds(2));
            close_wake();
            return std::unexpected(describe_failure(placed.error()));
        }
        auto started = lease->start(Clock::now() + std::chrono::milliseconds(750),
                                    Clock::now() + std::chrono::milliseconds(1750));
        if (!started) {
            remove_bypass_routes(bypass, Clock::now() + std::chrono::seconds(2));
            close_wake();
            return std::unexpected(describe_failure(started.error()));
        }
        return std::make_unique<LinuxEndpointTunBackend>(
            std::move(*tun), std::move(*lease), std::move(bypass), std::move(dev_name), wake_fd);
    }
}
