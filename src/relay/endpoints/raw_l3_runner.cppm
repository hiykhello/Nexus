// Shared executor/detour/reconnect runner and address helpers for raw L3 system TUN endpoints.
module;
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/when_all.hpp>
#include <boost/corosio/delay.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>

export module relay:raw_l3_runner;
import std;
import capy;
import corosio;
import net.udp_socket;
import platform.ip_address;
import platform.socket_options;
import :server_interface;
import :session_interface;
import :types;
import :raw_l3_host;

export namespace relay::raw_l3_detail {
    namespace io = ::corosio;
    using Clock = std::chrono::steady_clock;

    inline auto format_ip_cidr(std::uint8_t fam, std::span<std::uint8_t const> bytes, std::uint8_t prefix) -> std::string {
        auto ip = platform::IpAddress::from_bytes(bytes.first(fam == 4 ? 4u : 16u));
        return ip ? ip->to_string() + "/" + std::to_string(prefix) : std::string{};
    }

    inline auto udp_host_cidr(net::UdpEndpoint const& ep) -> std::string {
        if (ep.family == 4) return format_ip_cidr(4, ep.address, 32);
        if (ep.family == 6) {
            if (ep.address[10] == 255 && ep.address[11] == 255 &&
                std::ranges::all_of(std::span(ep.address).first<10>(), [](auto b) { return b == 0; }))
                return format_ip_cidr(4, std::span(ep.address).subspan(12, 4), 32);
            return format_ip_cidr(6, ep.address, 128);
        }
        return {};
    }

    inline auto corosio_host_cidr(io::endpoint const& ep) -> std::string {
        if (ep.is_v4()) {
            auto b = ep.v4_address().to_bytes();
            return format_ip_cidr(4, b, 32);
        }
        auto b = ep.v6_address().to_bytes();
        if (b[10] == 255 && b[11] == 255 && std::ranges::all_of(std::span(b).first<10>(), [](auto x) { return x == 0; }))
            return format_ip_cidr(4, std::span(b).subspan(12, 4), 32);
        return format_ip_cidr(6, b, 128);
    }

    inline auto format_l3_addresses(std::string& ipv4_cidr, std::string& ipv6_cidr,
                                    bool has_v4, std::array<std::uint8_t, 4> const& v4,
                                    bool has_v6, std::array<std::uint8_t, 16> const& v6) -> void {
        if (has_v4) ipv4_cidr = format_ip_cidr(4, v4, 32);
        if (has_v6) ipv6_cidr = format_ip_cidr(6, v6, 128);
    }

    inline auto extract_cstp_split_routes(std::string_view raw_hdrs, endpoints::RawIpNetworkSpec& spec) -> void {
        auto trim = [](std::string_view s) {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
            return s;
        };
        auto ieq = [](std::string_view a, std::string_view b) noexcept {
            return a.size() == b.size() && std::ranges::equal(a, b, [](unsigned char x, unsigned char y) {
                return (x >= 'A' && x <= 'Z' ? x + 32 : x) == (y >= 'A' && y <= 'Z' ? y + 32 : y);
            });
        };
        auto parse_net_mask = [&](std::string_view val) -> std::string {
            val = trim(val);
            if (val.contains('/')) {
                auto slash = val.find('/');
                if (platform::parse_ip_address(val.substr(0, slash))) return std::string(val);
                return {};
            }
            auto slash = val.find('/');
            (void)slash;
            return {};
        };
        std::size_t pos = 0;
        while (pos < raw_hdrs.size()) {
            auto nl = raw_hdrs.find('\n', pos);
            auto line = raw_hdrs.substr(pos, nl == raw_hdrs.npos ? raw_hdrs.size() - pos : nl - pos);
            pos = nl == raw_hdrs.npos ? raw_hdrs.size() : nl + 1;
            auto col = line.find(':');
            if (col == line.npos) continue;
            auto k = trim(line.substr(0, col));
            auto v = trim(line.substr(col + 1));
            if (ieq(k, "x-cstp-split-include")) {
                if (auto cidr = parse_net_mask(v); !cidr.empty()) spec.include_routes.push_back(std::move(cidr));
            } else if (ieq(k, "x-cstp-split-exclude")) {
                if (auto cidr = parse_net_mask(v); !cidr.empty()) spec.exclude_routes.push_back(std::move(cidr));
            }
        }
    }

    template<class Profile, class Host, class NetSeedFn>
    class RawL3SessionImpl final : public endpoints::RawL3Session {
        std::shared_ptr<Profile> profile_;
        endpoints::RawL3Callbacks callbacks_;
        platform::SocketBinding default_binding_;
        std::uint32_t connect_timeout_ms_ = 10000;
        NetSeedFn net_seed_;

        std::shared_ptr<Server> endpoint_server_;
        std::unique_ptr<Server> routing_;
        std::unique_ptr<io::io_context> owned_io_;
        io::io_context* ctx_ = nullptr;
        std::jthread worker_;
        std::optional<std::size_t> detour_index_;

        mutable std::mutex mu_;
        std::shared_ptr<Host> active_host_;
        std::deque<std::vector<std::uint8_t>> tx_q_;
        capy::async_event tx_wake_;
        std::stop_source stop_src_;
        std::atomic_bool stopped_{false};
        std::atomic_bool drained_{true};
        std::atomic_bool failed_{false};
        std::optional<std::string> err_;

        auto tx_loop(Host* host, capy::async_event& done_ev) -> capy::task<> {
            (void)done_ev;
            while (!stopped_.load(std::memory_order_acquire) && !host->stopped) {
                tx_wake_.clear();
                std::deque<std::vector<std::uint8_t>> batch;
                {
                    std::lock_guard lk(mu_);
                    batch.swap(tx_q_);
                }
                if (batch.empty()) {
                    auto [ec] = co_await tx_wake_.wait();
                    if (ec) break;
                    continue;
                }
                for (auto const& pkt : batch) (void)Host::send_ip(host, pkt);
            }
            co_return;
        }

        auto run_on_context() -> void {
            struct DrainGuard {
                RawL3SessionImpl& self;
                ~DrainGuard() { self.drained_.store(true, std::memory_order_release); }
            } drain_guard{*this};

            auto backoff = std::chrono::milliseconds(250);
            while (!stopped_.load(std::memory_order_acquire) && !stop_src_.stop_requested()) {
                TunnelFactory const* lower = nullptr;
                std::unique_ptr<Session> sess = std::make_unique<Session>(*ctx_);
                std::optional<SessionQuota::Lease> lease;
                Server* srv = routing_ ? routing_.get() : endpoint_server_.get();
                if (srv) {
                    lease = srv->acquire_session();
                    if (lease) srv->attach_session(*sess, std::move(*lease));
                    if (detour_index_ && sess->tunnel_factories && *detour_index_ < sess->tunnel_factories->size())
                        lower = &(*sess->tunnel_factories)[*detour_index_];
                }
                auto host = profile_->get_host(*ctx_, default_binding_, lower);
                if (!host) {
                    failed_.store(true, std::memory_order_release);
                    { std::lock_guard lk(mu_); err_ = "cannot allocate protocol host"; }
                    if (callbacks_.on_health) callbacks_.on_health(false, "allocation failed");
                    break;
                }
                host->raw_l3 = callbacks_;
                { std::lock_guard lk(mu_); active_host_ = host; tx_q_.clear(); }

                bool done = false;
                auto attempt_task = [&]() -> capy::task<> {
                    DnsSlot dns{};
                    auto dl = Clock::now() + std::chrono::milliseconds(connect_timeout_ms_);
                    if (co_await host->ensure_started(*sess, dns, dl)) {
                        net_seed_(*host);
                        if (callbacks_.on_health) callbacks_.on_health(true, "connected");
                        backoff = std::chrono::milliseconds(250);
                        capy::async_event tx_done;
                        auto monitor = [&]() -> capy::task<> {
                            while (!stopped_.load(std::memory_order_acquire) && !host->stopped && host->loop_active) {
                                auto [ec] = co_await io::delay(std::chrono::milliseconds(250));
                                if (ec) break;
                            }
                            host->stop();
                            tx_wake_.set();
                            co_return;
                        };
                        (void)co_await capy::when_all(tx_loop(host.get(), tx_done), monitor());
                    }
                    host->stop();
                    while (host->loop_active || host->connecting) {
                        auto [ec] = co_await io::delay(std::chrono::milliseconds(20));
                        if (ec) break;
                    }
                };
                capy::run_async(ctx_->get_executor(), stop_src_.get_token(),
                    [&]() noexcept { done = true; ctx_->stop(); },
                    [&](std::exception_ptr) noexcept { done = true; ctx_->stop(); })(attempt_task());
                while (!done) { ctx_->restart(); ctx_->run(); }
                { std::lock_guard lk(mu_); active_host_.reset(); }
                if (stopped_.load(std::memory_order_acquire) || stop_src_.stop_requested()) break;
                if (callbacks_.on_health) callbacks_.on_health(false, "reconnecting");
                bool waited = false;
                auto delay_done = [&]() noexcept { waited = true; ctx_->stop(); };
                capy::run_async(ctx_->get_executor(), stop_src_.get_token(), delay_done,
                    [&](std::exception_ptr) noexcept { delay_done(); })(
                    [backoff]() -> capy::task<> { (void)co_await io::delay(backoff); co_return; }());
                while (!waited) { ctx_->restart(); ctx_->run(); }
                backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
            }
        }

    public:
        RawL3SessionImpl(std::shared_ptr<Profile> profile, endpoints::RawL3Callbacks callbacks,
                         platform::SocketBinding binding, std::uint32_t timeout_ms, NetSeedFn seed)
            : profile_(std::move(profile)), callbacks_(std::move(callbacks)),
              default_binding_(std::move(binding)), connect_timeout_ms_(timeout_ms), net_seed_(std::move(seed)) {}

        ~RawL3SessionImpl() override { stop(); }

        auto start(std::shared_ptr<Server> endpoint_server, std::optional<std::size_t> detour_idx)
            -> std::expected<void, std::string> override {
            endpoint_server_ = std::move(endpoint_server);
            detour_index_ = detour_idx;
            if (endpoint_server_) {
                auto created = Server::create_routing_only();
                if (!created) return std::unexpected("cannot create system TUN routing context");
                (*created)->inherit_routing(*endpoint_server_, 0, 1, std::nullopt, true);
                if (auto p = (*created)->prepare_routing(1); !p)
                    return std::unexpected("system TUN routing prepare failed: " + p.error().message());
                if (auto a = (*created)->activate_context(); !a)
                    return std::unexpected("system TUN routing activate failed: " + a.error().message());
                routing_ = std::move(*created);
                ctx_ = &routing_->executor_context();
            } else {
                if (detour_idx && *detour_idx >= 2)
                    return std::unexpected("detoured system TUN requires endpoint routing server");
                auto io_res = make_shared_io_context();
                if (!io_res) return std::unexpected("system TUN io_context: " + io_res.error().message());
                owned_io_ = std::move(*io_res);
                ctx_ = owned_io_.get();
            }
            stopped_.store(false, std::memory_order_release);
            drained_.store(false, std::memory_order_release);
            worker_ = std::jthread([this](std::stop_token) { run_on_context(); });
            return {};
        }

        auto send_ip(std::span<std::uint8_t const> pkt) -> bool override {
            if (stopped_.load(std::memory_order_acquire) || pkt.empty()) return false;
            {
                std::lock_guard lk(mu_);
                if (!active_host_ || tx_q_.size() >= 512) return false;
                tx_q_.emplace_back(pkt.begin(), pkt.end());
            }
            tx_wake_.set();
            return true;
        }

        auto stop() noexcept -> void override {
            if (stopped_.exchange(true, std::memory_order_acq_rel)) {
                if (worker_.joinable()) worker_.join();
                return;
            }
            stop_src_.request_stop();
            tx_wake_.set();
            {
                std::lock_guard lk(mu_);
                if (active_host_) active_host_->stop();
            }
            if (routing_) routing_->stop();
            if (owned_io_) owned_io_->stop();
            if (worker_.joinable()) worker_.join();
            routing_.reset();
            owned_io_.reset();
            ctx_ = nullptr;
        }

        [[nodiscard]] auto drained() const noexcept -> bool override { return drained_.load(std::memory_order_acquire); }
        [[nodiscard]] auto healthy() const noexcept -> bool override { return !failed_.load(std::memory_order_acquire); }
        [[nodiscard]] auto failure() const -> std::optional<std::string> override {
            std::lock_guard lk(mu_);
            return err_;
        }
    };
}
