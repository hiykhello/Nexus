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

    struct WakeBridge {
        virtual ~WakeBridge() = default;
        virtual auto notify() noexcept -> void = 0;
    };

    class EndpointServices {
        using Clock = std::chrono::steady_clock;
        std::string tag_;
        std::string state_dir_;
        std::shared_ptr<dns_transport::TailscaleDnsEngine> dns_;
        std::shared_ptr<cert_client::CertCoordinator> cert_;
        std::atomic<std::uint16_t> home_derp_{0};
        std::atomic<bool> key_discovered_{false};
        std::atomic<bool> control_connected_{false};

        mutable std::mutex dns01_mu_;
        std::deque<PendingSetDns> dns01_queue_;
        std::shared_ptr<WakeBridge> wake_bridge_;
        bool accepting_dns01_ = false;
        static constexpr std::size_t kMaxPendingDns01 = 32;

    public:
        explicit EndpointServices(std::string tag, std::string state_dir = {})
            : tag_(std::move(tag)),
              state_dir_(std::move(state_dir)),
              dns_(std::make_shared<dns_transport::TailscaleDnsEngine>()),
              cert_(std::make_shared<cert_client::CertCoordinator>()) {}

        ~EndpointServices() { fail_pending_set_dns(cert_client::Failure{cert_client::Error::transport}); }
        EndpointServices(EndpointServices const&) = delete;
        auto operator=(EndpointServices const&) -> EndpointServices& = delete;

        [[nodiscard]] auto tag() const noexcept -> std::string_view { return tag_; }
        [[nodiscard]] auto state_dir() const noexcept -> std::string_view { return state_dir_; }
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

        auto attach_dns01_wake(std::shared_ptr<WakeBridge> bridge) noexcept -> void {
            std::shared_ptr<WakeBridge> wake_now;
            {
                std::lock_guard lock(dns01_mu_);
                wake_bridge_ = std::move(bridge);
                accepting_dns01_ = wake_bridge_ != nullptr;
                if (accepting_dns01_ && !dns01_queue_.empty()) wake_now = wake_bridge_;
            }
            if (wake_now) wake_now->notify();
        }

        auto submit_set_dns(std::string domain, std::string txt_value, Clock::time_point deadline,
                            functional::move_only_function<void(std::expected<void, cert_client::Failure>)> done) -> void {
            std::shared_ptr<WakeBridge> wake_now;
            {
                std::lock_guard lock(dns01_mu_);
                if (dns01_queue_.size() >= kMaxPendingDns01) {
                    if (done) done(std::unexpected(cert_client::Failure{cert_client::Error::transport}));
                    return;
                }
                dns01_queue_.push_back(PendingSetDns{std::move(domain), std::move(txt_value), deadline, std::move(done)});
                if (accepting_dns01_) wake_now = wake_bridge_;
            }
            if (wake_now) wake_now->notify();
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
                wake_bridge_.reset();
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
        struct Slot {
            std::uint64_t generation = 0;
            std::shared_ptr<EndpointServices> services;
        };
        struct StagedSlot {
            std::string tag;
            std::uint64_t generation = 0;
            std::weak_ptr<EndpointServices> services;
        };

        mutable std::mutex mutex_;
        std::uint64_t next_generation_ = 1;
        std::uint64_t next_staging_tx_ = 1;
        std::unordered_map<std::string, Slot> entries_;
        std::unordered_map<std::uint64_t, std::vector<StagedSlot>> staged_;

        static auto current_staging_tx() noexcept -> std::uint64_t& {
            thread_local std::uint64_t tx = 0;
            return tx;
        }

        auto begin_staging() -> std::uint64_t {
            std::lock_guard lock(mutex_);
            auto tx = next_staging_tx_++;
            staged_.try_emplace(tx);
            return tx;
        }

        auto commit_staging(std::uint64_t tx) -> void {
            std::lock_guard lock(mutex_);
            auto it = staged_.find(tx);
            if (it == staged_.end()) return;
            for (auto const& item : it->second) {
                if (auto svc = item.services.lock()) {
                    entries_[item.tag] = Slot{item.generation, std::move(svc)};
                }
            }
            staged_.erase(it);
        }

        auto abort_staging(std::uint64_t tx) noexcept -> void {
            std::lock_guard lock(mutex_);
            staged_.erase(tx);
        }

        auto unregister(std::string const& tag, std::uint64_t generation) noexcept -> void {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it != entries_.end() && it->second.generation == generation) entries_.erase(it);
        }

    public:
        class ScopedStaging {
            EndpointRegistry* registry_ = nullptr;
            std::uint64_t tx_ = 0;
            std::uint64_t prev_tx_ = 0;
            bool committed_ = false;
        public:
            explicit ScopedStaging(EndpointRegistry& reg = EndpointRegistry::instance())
                : registry_(&reg), tx_(reg.begin_staging()), prev_tx_(current_staging_tx()) {
                current_staging_tx() = tx_;
            }
            ScopedStaging(ScopedStaging const&) = delete;
            auto operator=(ScopedStaging const&) -> ScopedStaging& = delete;
            ~ScopedStaging() {
                if (!registry_) return;
                if (current_staging_tx() == tx_) current_staging_tx() = prev_tx_;
                if (!committed_) registry_->abort_staging(tx_);
            }
            auto commit() -> void {
                if (!registry_ || committed_) return;
                committed_ = true;
                if (current_staging_tx() == tx_) current_staging_tx() = prev_tx_;
                registry_->commit_staging(tx_);
            }
        };

        class Registration {
            EndpointRegistry* registry_ = nullptr;
            std::string tag_;
            std::uint64_t generation_ = 0;
            std::shared_ptr<EndpointServices> services_;
        public:
            Registration() = default;
            Registration(EndpointRegistry* reg, std::string tag, std::uint64_t generation,
                         std::shared_ptr<EndpointServices> svc) noexcept
                : registry_(reg), tag_(std::move(tag)), generation_(generation), services_(std::move(svc)) {}
            Registration(Registration&& other) noexcept
                : registry_(std::exchange(other.registry_, nullptr)),
                  tag_(std::move(other.tag_)),
                  generation_(std::exchange(other.generation_, 0)),
                  services_(std::move(other.services_)) {}
            auto operator=(Registration&& other) noexcept -> Registration& {
                if (this != &other) {
                    reset();
                    registry_ = std::exchange(other.registry_, nullptr);
                    tag_ = std::move(other.tag_);
                    generation_ = std::exchange(other.generation_, 0);
                    services_ = std::move(other.services_);
                }
                return *this;
            }
            Registration(Registration const&) = delete;
            auto operator=(Registration const&) -> Registration& = delete;
            ~Registration() { reset(); }

            auto reset() noexcept -> void {
                if (registry_ && generation_ != 0) registry_->unregister(tag_, generation_);
                registry_ = nullptr;
                generation_ = 0;
                services_.reset();
            }
            [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
            [[nodiscard]] auto services() const noexcept -> std::shared_ptr<EndpointServices> const& { return services_; }
        };

        static auto instance() -> EndpointRegistry& {
            static EndpointRegistry registry;
            return registry;
        }

        [[nodiscard]] auto register_endpoint(std::string tag, std::shared_ptr<EndpointServices> services) -> Registration {
            if (!services || tag.empty()) return {};
            std::uint64_t gen = 0;
            auto const active_tx = current_staging_tx();
            {
                std::lock_guard lock(mutex_);
                gen = next_generation_++;
                if (active_tx != 0) {
                    if (auto it = staged_.find(active_tx); it != staged_.end()) {
                        it->second.push_back(StagedSlot{tag, gen, services});
                        return Registration{this, std::move(tag), gen, std::move(services)};
                    }
                }
                entries_[tag] = Slot{gen, services};
            }
            return Registration{this, std::move(tag), gen, std::move(services)};
        }

        [[nodiscard]] auto find(std::string_view tag) const -> std::shared_ptr<EndpointServices> {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(std::string(tag));
            return it == entries_.end() ? nullptr : it->second.services;
        }

        [[nodiscard]] auto find_generation(std::string_view tag) const -> std::uint64_t {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(std::string(tag));
            return it == entries_.end() ? 0 : it->second.generation;
        }

        [[nodiscard]] auto snapshot_all() const -> std::vector<std::shared_ptr<EndpointServices>> {
            std::lock_guard lock(mutex_);
            std::vector<std::shared_ptr<EndpointServices>> out;
            out.reserve(entries_.size());
            for (auto const& [k, v] : entries_) if (v.services) out.push_back(v.services);
            return out;
        }
    };
}
