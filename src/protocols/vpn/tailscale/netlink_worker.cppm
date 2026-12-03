// Cross-platform background OS TUN owner/configurator for Tailscale WireGuard devices.
export module tailscale.netlink_worker;
import std;
import packet.endpoint_tun;
import tailscale.wireguard_routes;

export namespace tailscale::wireguard_tun_detail {
    class NetlinkWorker {
        enum class Op { none, apply, revoke };
        std::string interface_;
        mutable std::mutex mutex_, io_mutex_;
        std::condition_variable cv_;
        std::thread worker_;
        std::unique_ptr<packet::EndpointTunPort> port_;
        std::uint64_t desired_gen_ = 0, completed_gen_ = 0;
        Op desired_op_ = Op::none;
        packet::EndpointTunConfig desired_config_{};
        wireguard_routes::RouteNetwork desired_network_{};
        std::optional<packet::EndpointTunConfig> applied_config_;
        std::optional<wireguard_routes::RouteNetwork> applied_network_;
        void (*notify_cb_)(void*) noexcept = nullptr;
        void* notify_ctx_ = nullptr;
        bool need_revoke_ = false, busy_ = false, failed_ = false, shutdown_ = false;

        auto wake_notify() noexcept -> void {
            if (notify_cb_) notify_cb_(notify_ctx_);
        }
        auto stop_port() noexcept -> void {
            std::unique_ptr<packet::EndpointTunPort> doomed;
            { std::lock_guard io_lk(io_mutex_); doomed = std::move(port_); }
            if (doomed) doomed->close();
        }
        auto apply_port(packet::EndpointTunConfig const& cfg) -> bool {
            std::unique_ptr<packet::EndpointTunPort> existing;
            { std::lock_guard io_lk(io_mutex_); existing = std::move(port_); }
            if (existing) {
                if (cfg == existing->applied_config()) {
                    std::lock_guard io_lk(io_mutex_);
                    port_ = std::move(existing);
                    return true;
                }
                auto rec = existing->reconfigure(cfg);
                if (rec) {
                    std::lock_guard io_lk(io_mutex_);
                    port_ = std::move(existing);
                    return true;
                }
                existing->close();
                return false;
            }
            auto opened = packet::EndpointSystemTunDevice::open(cfg);
            if (!opened) return false;
            { std::lock_guard io_lk(io_mutex_); port_ = std::move(*opened); }
            return true;
        }
        auto run() noexcept -> void {
            std::unique_lock lock(mutex_);
            for (;;) {
                cv_.wait(lock, [&] { return shutdown_ || need_revoke_ || desired_gen_ != completed_gen_; });
                if (need_revoke_ || shutdown_) {
                    auto gen = desired_gen_; bool ending = shutdown_;
                    need_revoke_ = false; busy_ = true; applied_network_.reset(); applied_config_.reset();
                    lock.unlock();
                    stop_port();
                    lock.lock();
                    if (desired_op_ == Op::revoke && desired_gen_ == gen) { completed_gen_ = gen; busy_ = false; wake_notify(); }
                    if (ending && !need_revoke_) { busy_ = false; break; }
                    continue;
                }
                if (failed_) { completed_gen_ = desired_gen_; busy_ = false; wake_notify(); continue; }
                if (desired_gen_ == completed_gen_) continue;
                auto gen = desired_gen_; auto op = desired_op_;
                auto cfg = desired_config_; auto net = desired_network_;
                busy_ = true;
                lock.unlock();
                bool ok = op == Op::apply ? apply_port(cfg) : (stop_port(), true);
                lock.lock();
                if (!ok) {
                    failed_ = true; applied_network_.reset(); applied_config_.reset();
                    completed_gen_ = desired_gen_; busy_ = false; wake_notify();
                } else if (desired_gen_ == gen && !need_revoke_ && !shutdown_) {
                    if (op == Op::apply) { applied_config_ = cfg; applied_network_ = net; }
                    else { applied_config_.reset(); applied_network_.reset(); }
                    completed_gen_ = gen; busy_ = false; wake_notify();
                }
            }
        }
        auto ensure_started() noexcept -> bool {
            if (worker_.joinable()) return true;
            try { worker_ = std::thread([this] { run(); }); return true; }
            catch (...) { std::lock_guard lock(mutex_); failed_ = true; return false; }
        }
    public:
        explicit NetlinkWorker(std::string_view iface) : interface_(iface) {}
        ~NetlinkWorker() { shutdown_and_join(); }

        auto set_notify_cb(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            std::lock_guard lock(mutex_);
            notify_cb_ = fn; notify_ctx_ = ctx;
        }
        auto request_apply(wireguard_routes::Plan const& plan) -> bool {
            if (!ensure_started()) return false;
            auto cfg = wireguard_routes::to_endpoint_tun_config(interface_, plan);
            {
                std::lock_guard lock(mutex_);
                if (failed_) return false;
                desired_op_ = Op::apply; desired_config_ = std::move(cfg); desired_network_ = plan.network;
                ++desired_gen_; busy_ = true;
            }
            cv_.notify_one();
            return true;
        }
        auto request_revoke() noexcept -> void {
            if (!worker_.joinable()) return;
            { std::lock_guard lock(mutex_); need_revoke_ = true; desired_op_ = Op::revoke; ++desired_gen_; busy_ = true; }
            cv_.notify_one();
        }
        auto shutdown_and_join() noexcept -> void {
            if (worker_.joinable()) {
                { std::lock_guard lock(mutex_); shutdown_ = true; need_revoke_ = true; desired_op_ = Op::revoke; ++desired_gen_; }
                cv_.notify_one();
                worker_.join();
            }
            stop_port();
        }
        struct Sync {
            bool failed = false, ready = false;
            std::optional<wireguard_routes::RouteNetwork> network;
        };
        auto sync() noexcept -> Sync {
            std::lock_guard lock(mutex_);
            Sync out{.failed = failed_};
            bool port_ok = false;
            { std::lock_guard io_lk(io_mutex_); port_ok = port_ && port_->healthy(); }
            if (!failed_ && !busy_ && completed_gen_ == desired_gen_ && desired_op_ == Op::apply && port_ok) {
                out.ready = true; out.network = applied_network_;
            }
            return out;
        }
        auto read_packet(std::span<std::uint8_t> out) -> std::expected<std::optional<std::size_t>, std::error_code> {
            std::lock_guard io_lk(io_mutex_);
            if (!port_) return std::optional<std::size_t>{};
            return port_->read_packet(out);
        }
        auto write_packet(std::span<std::uint8_t const> pkt) -> std::expected<void, std::error_code> {
            std::lock_guard io_lk(io_mutex_);
            if (!port_) return {};
            return port_->write_packet(pkt);
        }
        auto native_fd() const noexcept -> int {
            std::lock_guard io_lk(io_mutex_);
            return port_ ? port_->native_fd() : -1;
        }
        auto device_name() const -> std::string {
            std::lock_guard io_lk(io_mutex_);
            return port_ ? std::string(port_->device_name()) : std::string{};
        }
        auto failed() const noexcept -> bool { std::lock_guard lock(mutex_); return failed_; }
        auto pending() const noexcept -> bool { std::lock_guard lock(mutex_); return busy_ || desired_gen_ != completed_gen_; }
    };
}
