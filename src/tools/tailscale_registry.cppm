// Thread-safe per-tag registry exposing live Tailscale DNS, CertCoordinator, and /machine/set-dns hooks.
export module cli.tailscale_registry;
import std;
import functional;
import tailscale.cert_client;
import tailscale.dns_transport;
import tailscale.map_session;

export namespace cli::tailscale_endpoint {
    namespace cert_client = tailscale::cert_client;
    namespace dns_transport = tailscale::dns_transport;

    struct PendingSetDns {
        using Clock = std::chrono::steady_clock;
        std::string domain;
        std::string txt_value;
        Clock::time_point deadline{};
        functional::move_only_function<void(std::expected<void, cert_client::Failure>)> done;
    };

    class EndpointServices {
        using Clock = std::chrono::steady_clock;
        std::string tag_;
        std::shared_ptr<dns_transport::TailscaleDnsEngine> dns_;
        std::shared_ptr<cert_client::CertCoordinator> cert_;
        std::atomic<std::uint16_t> home_derp_{0};
        std::atomic<bool> key_discovered_{false};
        std::atomic<bool> control_connected_{false};

        mutable std::mutex dns01_mu_;
        std::deque<PendingSetDns> dns01_queue_;
        void (*wake_fn_)(void*) noexcept = nullptr;
        void* wake_ctx_ = nullptr;
        bool accepting_dns01_ = false;
        static constexpr std::size_t kMaxPendingDns01 = 32;

    public:
        explicit EndpointServices(std::string tag)
            : tag_(std::move(tag)),
              dns_(std::make_shared<dns_transport::TailscaleDnsEngine>()),
              cert_(std::make_shared<cert_client::CertCoordinator>()) {}

        ~EndpointServices() { fail_pending_set_dns(cert_client::Failure{cert_client::Error::transport}); }
        EndpointServices(EndpointServices const&) = delete;
        auto operator=(EndpointServices const&) -> EndpointServices& = delete;

        [[nodiscard]] auto tag() const noexcept -> std::string_view { return tag_; }
        [[nodiscard]] auto dns_engine() const noexcept -> std::shared_ptr<dns_transport::TailscaleDnsEngine> { return dns_; }
        [[nodiscard]] auto cert_coordinator() const noexcept -> std::shared_ptr<cert_client::CertCoordinator> { return cert_; }

        auto set_home_derp(std::uint16_t region) noexcept -> void { home_derp_.store(region, std::memory_order_release); }
        [[nodiscard]] auto home_derp() const noexcept -> std::uint16_t { return home_derp_.load(std::memory_order_acquire); }

        auto set_control_key_discovered(bool v) noexcept -> void { key_discovered_.store(v, std::memory_order_release); }
        [[nodiscard]] auto control_key_discovered() const noexcept -> bool { return key_discovered_.load(std::memory_order_acquire); }

        auto set_control_connected(bool v) noexcept -> void { control_connected_.store(v, std::memory_order_release); }
        [[nodiscard]] auto control_connected() const noexcept -> bool { return control_connected_.load(std::memory_order_acquire); }

        auto sync_state(tailscale::map_session::State const& state) -> void {
            (void)dns_->sync_from_state(state);
            (void)cert_->sync_from_state(state);
        }

        auto revoke_state() noexcept -> void {
            dns_->clear();
            cert_->clear();
            home_derp_.store(0, std::memory_order_release);
        }

        auto attach_dns01_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            std::lock_guard lock(dns01_mu_);
            wake_fn_ = fn;
            wake_ctx_ = ctx;
            accepting_dns01_ = fn != nullptr;
            if (accepting_dns01_ && !dns01_queue_.empty()) wake_fn_(wake_ctx_);
        }

        auto submit_set_dns(std::string domain, std::string txt_value, Clock::time_point deadline,
                            functional::move_only_function<void(std::expected<void, cert_client::Failure>)> done) -> void {
            void (*fn)(void*) noexcept = nullptr;
            void* ctx = nullptr;
            {
                std::lock_guard lock(dns01_mu_);
                if (dns01_queue_.size() >= kMaxPendingDns01) {
                    if (done) done(std::unexpected(cert_client::Failure{cert_client::Error::transport}));
                    return;
                }
                dns01_queue_.push_back(PendingSetDns{std::move(domain), std::move(txt_value), deadline, std::move(done)});
                if (accepting_dns01_) { fn = wake_fn_; ctx = wake_ctx_; }
            }
            if (fn) fn(ctx);
        }

        [[nodiscard]] auto pop_set_dns() -> std::optional<PendingSetDns> {
            std::lock_guard lock(dns01_mu_);
            if (dns01_queue_.empty()) return std::nullopt;
            auto item = std::move(dns01_queue_.front());
            dns01_queue_.pop_front();
            return item;
        }

        auto fail_pending_set_dns(cert_client::Failure failure) noexcept -> void {
            std::deque<PendingSetDns> dropped;
            {
                std::lock_guard lock(dns01_mu_);
                accepting_dns01_ = false;
                wake_fn_ = nullptr;
                wake_ctx_ = nullptr;
                dropped.swap(dns01_queue_);
            }
            for (auto& item : dropped) {
                if (item.done) {
                    try { item.done(std::unexpected(failure)); } catch (...) {}
                }
            }
        }
    };

    class EndpointRegistry {
        mutable std::mutex mutex_;
        std::unordered_map<std::string, std::shared_ptr<EndpointServices>> entries_;

        auto unregister(std::string const& tag, std::shared_ptr<EndpointServices> const& expected) noexcept -> void {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it != entries_.end() && it->second == expected) entries_.erase(it);
        }

    public:
        class Registration {
            EndpointRegistry* registry_ = nullptr;
            std::string tag_;
            std::shared_ptr<EndpointServices> services_;
        public:
            Registration() = default;
            Registration(EndpointRegistry* reg, std::string tag, std::shared_ptr<EndpointServices> svc) noexcept
                : registry_(reg), tag_(std::move(tag)), services_(std::move(svc)) {}
            Registration(Registration&& other) noexcept
                : registry_(std::exchange(other.registry_, nullptr)),
                  tag_(std::move(other.tag_)),
                  services_(std::move(other.services_)) {}
            auto operator=(Registration&& other) noexcept -> Registration& {
                if (this != &other) {
                    reset();
                    registry_ = std::exchange(other.registry_, nullptr);
                    tag_ = std::move(other.tag_);
                    services_ = std::move(other.services_);
                }
                return *this;
            }
            Registration(Registration const&) = delete;
            auto operator=(Registration const&) -> Registration& = delete;
            ~Registration() { reset(); }

            auto reset() noexcept -> void {
                if (registry_ && services_) registry_->unregister(tag_, services_);
                registry_ = nullptr;
                services_.reset();
            }
            [[nodiscard]] auto services() const noexcept -> std::shared_ptr<EndpointServices> const& { return services_; }
        };

        static auto instance() -> EndpointRegistry& {
            static EndpointRegistry registry;
            return registry;
        }

        [[nodiscard]] auto register_endpoint(std::string tag, std::shared_ptr<EndpointServices> services) -> Registration {
            if (!services || tag.empty()) return {};
            {
                std::lock_guard lock(mutex_);
                entries_[tag] = services;
            }
            return Registration{this, std::move(tag), std::move(services)};
        }

        [[nodiscard]] auto find(std::string_view tag) const -> std::shared_ptr<EndpointServices> {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(std::string(tag));
            return it == entries_.end() ? nullptr : it->second;
        }

        [[nodiscard]] auto snapshot_all() const -> std::vector<std::shared_ptr<EndpointServices>> {
            std::lock_guard lock(mutex_);
            std::vector<std::shared_ptr<EndpointServices>> out;
            out.reserve(entries_.size());
            for (auto const& [k, v] : entries_) if (v) out.push_back(v);
            return out;
        }
    };
}
