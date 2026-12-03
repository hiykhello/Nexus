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

    namespace registry_epoch_detail {
        inline auto metadata_epoch_counter() noexcept -> std::atomic<std::uint64_t>& {
            static std::atomic<std::uint64_t> counter{1};
            return counter;
        }
        inline auto metadata_change_hook() noexcept -> std::atomic<void(*)() noexcept>& {
            static std::atomic<void(*)() noexcept> fn{nullptr};
            return fn;
        }
        inline auto bump_metadata_epoch_only() noexcept -> void {
            metadata_epoch_counter().fetch_add(1, std::memory_order_release);
        }
        inline auto notify_metadata_change() noexcept -> void {
            if (auto* fn = metadata_change_hook().load(std::memory_order_acquire)) fn();
        }
        inline auto bump_metadata_epoch() noexcept -> void {
            bump_metadata_epoch_only();
            notify_metadata_change();
        }
    }

    inline auto set_metadata_change_hook(void(*fn)() noexcept) noexcept -> void {
        registry_epoch_detail::metadata_change_hook().store(fn, std::memory_order_release);
    }

    class EndpointServices {
        using Clock = std::chrono::steady_clock;
        std::string tag_;
        std::string state_dir_;
        std::shared_ptr<dns_transport::TailscaleDnsEngine> dns_;
        std::shared_ptr<cert_client::CertCoordinator> cert_;
        std::atomic<std::uint16_t> home_derp_{0};
        std::atomic<bool> key_discovered_{false};
        std::atomic<bool> control_connected_{false};

        mutable std::mutex dns_meta_mu_;
        std::vector<std::string> last_dns_servers_;
        std::vector<std::string> last_dns_search_;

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
            bool const ready = dns_->ready();
            auto servers = ready ? dns_->server_addresses() : std::vector<std::string>{};
            auto search = ready ? dns_->search_domains() : std::vector<std::string>{};
            bool changed = false;
            {
                std::lock_guard lk(dns_meta_mu_);
                if (servers != last_dns_servers_ || search != last_dns_search_) {
                    last_dns_servers_ = std::move(servers);
                    last_dns_search_ = std::move(search);
                    registry_epoch_detail::bump_metadata_epoch_only();
                    changed = true;
                }
            }
            if (changed) registry_epoch_detail::notify_metadata_change();
        }

        auto revoke_state() noexcept -> void {
            dns_->clear();
            cert_->clear();
            home_derp_.store(0, std::memory_order_release);
            bool changed = false;
            {
                std::lock_guard lk(dns_meta_mu_);
                if (!last_dns_servers_.empty() || !last_dns_search_.empty()) {
                    last_dns_servers_.clear();
                    last_dns_search_.clear();
                    registry_epoch_detail::bump_metadata_epoch_only();
                    changed = true;
                }
            }
            if (changed) registry_epoch_detail::notify_metadata_change();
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
        struct ConfigGenKey {
            std::string tag;
            std::uint64_t config_generation = 0;
            auto operator<=>(ConfigGenKey const&) const = default;
        };
        struct WeakSlot {
            std::uint64_t generation = 0;
            std::weak_ptr<EndpointServices> services;
        };
        using EntryMap = std::map<std::string, Slot, std::less<>>;
        struct StagedTx {
            std::vector<StagedSlot> slots;
            EntryMap prepared_nodes;
            bool prepared = false;
        };

        mutable std::mutex mutex_;
        std::uint64_t next_generation_ = 1;
        std::uint64_t next_staging_tx_ = 1;
        EntryMap entries_;
        std::map<ConfigGenKey, WeakSlot> by_config_gen_;
        std::map<std::uint64_t, StagedTx> staged_;

        static auto current_staging_tx() noexcept -> std::uint64_t& {
            thread_local std::uint64_t tx = 0;
            return tx;
        }

        static auto current_bypass_depth() noexcept -> std::uint32_t& {
            thread_local std::uint32_t depth = 0;
            return depth;
        }

        auto begin_staging() -> std::uint64_t {
            std::lock_guard lock(mutex_);
            auto tx = next_staging_tx_++;
            staged_.try_emplace(tx);
            return tx;
        }

        auto prepare_staging_commit(std::uint64_t tx) -> std::expected<void, std::string> {
            try {
                std::lock_guard lock(mutex_);
                auto it = staged_.find(tx);
                if (it == staged_.end()) return {};
                EntryMap next_nodes;
                for (auto const& item : it->second.slots) {
                    if (auto svc = item.services.lock())
                        next_nodes.insert_or_assign(item.tag, Slot{item.generation, std::move(svc)});
                }
                it->second.prepared_nodes = std::move(next_nodes);
                it->second.prepared = true;
                return {};
            } catch (std::bad_alloc const&) {
                return std::unexpected("out of memory preparing Tailscale registry commit");
            }
        }

        auto commit_prepared_staging(std::uint64_t tx) noexcept -> void {
            bool committed = false;
            {
                std::lock_guard lock(mutex_);
                auto it = staged_.find(tx);
                if (it == staged_.end()) return;
                auto& nodes = it->second.prepared_nodes;
                while (!nodes.empty()) {
                    auto node = nodes.extract(nodes.begin());
                    if (auto existing = entries_.find(node.key()); existing != entries_.end()) {
                        existing->second = std::move(node.mapped());
                    } else {
                        entries_.insert(std::move(node));
                    }
                }
                staged_.erase(it);
                registry_epoch_detail::bump_metadata_epoch_only();
                committed = true;
            }
            if (committed) registry_epoch_detail::notify_metadata_change();
        }

        auto abort_staging(std::uint64_t tx) noexcept -> void {
            std::lock_guard lock(mutex_);
            staged_.erase(tx);
        }

        auto unregister_alias(std::string const& tag, std::uint64_t generation, std::uint64_t config_generation) noexcept -> void {
            if (config_generation == 0) return;
            std::lock_guard lock(mutex_);
            auto cit = by_config_gen_.find(ConfigGenKey{tag, config_generation});
            if (cit != by_config_gen_.end() && cit->second.generation == generation) by_config_gen_.erase(cit);
        }

        auto unregister(std::string const& tag, std::uint64_t generation, std::uint64_t config_generation) noexcept -> void {
            bool changed = false;
            {
                std::lock_guard lock(mutex_);
                auto it = entries_.find(tag);
                if (it != entries_.end() && it->second.generation == generation) {
                    entries_.erase(it);
                    changed = true;
                }
                if (config_generation != 0) {
                    auto cit = by_config_gen_.find(ConfigGenKey{tag, config_generation});
                    if (cit != by_config_gen_.end() && cit->second.generation == generation) {
                        by_config_gen_.erase(cit);
                        changed = true;
                    }
                }
                if (changed) registry_epoch_detail::bump_metadata_epoch_only();
            }
            if (changed) registry_epoch_detail::notify_metadata_change();
        }

    public:
        class ScopedBypass {
        public:
            ScopedBypass() noexcept { ++current_bypass_depth(); }
            ~ScopedBypass() { if (current_bypass_depth() > 0) --current_bypass_depth(); }
            ScopedBypass(ScopedBypass const&) = delete;
            auto operator=(ScopedBypass const&) -> ScopedBypass& = delete;
        };

        class ScopedStaging {
            EndpointRegistry* registry_ = nullptr;
            std::uint64_t tx_ = 0;
            std::uint64_t prev_tx_ = 0;
            bool prepared_ = false;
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
            [[nodiscard]] auto prepare_commit() -> std::expected<void, std::string> {
                if (!registry_ || committed_) return {};
                auto r = registry_->prepare_staging_commit(tx_);
                if (r) prepared_ = true;
                return r;
            }
            auto commit_prepared() noexcept -> void {
                if (!registry_ || committed_) return;
                if (current_staging_tx() == tx_) current_staging_tx() = prev_tx_;
                registry_->commit_prepared_staging(tx_);
                committed_ = true;
            }
            auto commit() -> void {
                if (!registry_ || committed_) return;
                if (!prepared_) {
                    auto r = prepare_commit();
                    if (!r) throw std::bad_alloc();
                }
                commit_prepared();
            }
        };

        class Registration {
            EndpointRegistry* registry_ = nullptr;
            std::string tag_;
            std::uint64_t generation_ = 0;
            std::uint64_t config_generation_ = 0;
            bool alias_only_ = false;
            std::shared_ptr<EndpointServices> services_;
        public:
            Registration() = default;
            Registration(EndpointRegistry* reg, std::string tag, std::uint64_t generation,
                         std::shared_ptr<EndpointServices> svc, std::uint64_t config_generation = 0,
                         bool alias_only = false) noexcept
                : registry_(reg), tag_(std::move(tag)), generation_(generation),
                  config_generation_(config_generation), alias_only_(alias_only), services_(std::move(svc)) {}
            Registration(Registration&& o) noexcept
                : registry_(std::exchange(o.registry_, nullptr)), tag_(std::move(o.tag_)),
                  generation_(std::exchange(o.generation_, 0)), config_generation_(std::exchange(o.config_generation_, 0)),
                  alias_only_(std::exchange(o.alias_only_, false)), services_(std::move(o.services_)) {}
            auto operator=(Registration&& o) noexcept -> Registration& {
                if (this != &o) {
                    reset(); registry_ = std::exchange(o.registry_, nullptr); tag_ = std::move(o.tag_);
                    generation_ = std::exchange(o.generation_, 0); config_generation_ = std::exchange(o.config_generation_, 0);
                    alias_only_ = std::exchange(o.alias_only_, false); services_ = std::move(o.services_);
                }
                return *this;
            }
            Registration(Registration const&) = delete;
            auto operator=(Registration const&) -> Registration& = delete;
            ~Registration() { reset(); }

            auto reset() noexcept -> void {
                if (registry_ && generation_ != 0) {
                    if (alias_only_) registry_->unregister_alias(tag_, generation_, config_generation_);
                    else registry_->unregister(tag_, generation_, config_generation_);
                }
                registry_ = nullptr; generation_ = 0; config_generation_ = 0; alias_only_ = false; services_.reset();
            }
            [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
            [[nodiscard]] auto config_generation() const noexcept -> std::uint64_t { return config_generation_; }
            [[nodiscard]] auto services() const noexcept -> std::shared_ptr<EndpointServices> const& { return services_; }
        };

        static auto instance() -> EndpointRegistry& {
            static EndpointRegistry registry;
            return registry;
        }

        [[nodiscard]] static auto metadata_epoch() noexcept -> std::uint64_t {
            return registry_epoch_detail::metadata_epoch_counter().load(std::memory_order_acquire);
        }

        [[nodiscard]] auto register_endpoint(std::string tag, std::shared_ptr<EndpointServices> services,
                                             std::uint64_t config_generation = 0) -> Registration {
            if (!services || tag.empty() || current_bypass_depth() > 0) return {};
            std::uint64_t gen = 0;
            auto const active_tx = current_staging_tx();
            bool notify = false;
            {
                std::lock_guard lock(mutex_);
                gen = next_generation_++;
                if (config_generation != 0)
                    by_config_gen_.insert_or_assign(ConfigGenKey{tag, config_generation}, WeakSlot{gen, services});
                if (active_tx != 0) {
                    if (auto it = staged_.find(active_tx); it != staged_.end()) {
                        it->second.slots.push_back(StagedSlot{tag, gen, services});
                        return Registration{this, std::move(tag), gen, std::move(services), config_generation};
                    }
                }
                entries_.insert_or_assign(tag, Slot{gen, services});
                registry_epoch_detail::bump_metadata_epoch_only();
                notify = true;
            }
            if (notify) registry_epoch_detail::notify_metadata_change();
            return Registration{this, std::move(tag), gen, std::move(services), config_generation};
        }

        [[nodiscard]] auto alias_generation(std::string tag, std::uint64_t next_config_generation) -> Registration {
            if (tag.empty() || next_config_generation == 0 || current_bypass_depth() > 0) return {};
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it == entries_.end() || !it->second.services) return {};
            by_config_gen_.insert_or_assign(
                ConfigGenKey{tag, next_config_generation},
                WeakSlot{it->second.generation, it->second.services});
            return Registration{this, std::move(tag), it->second.generation, it->second.services, next_config_generation, true};
        }

        [[nodiscard]] auto find_slot(std::string_view tag) const -> std::optional<Slot> {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it == entries_.end()) return std::nullopt;
            return it->second;
        }

        template<class Fn>
        auto with_authorized_slot(std::string_view tag, std::uint64_t expected_generation, Fn&& fn) const
            -> std::invoke_result_t<Fn, std::uint64_t, std::shared_ptr<EndpointServices> const&> {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it == entries_.end() || !it->second.services)
                return std::unexpected("Tailscale endpoint '" + std::string(tag) + "' is not active");
            if (expected_generation != 0 && it->second.generation != expected_generation)
                return std::unexpected("Tailscale endpoint '" + std::string(tag) + "' generation changed");
            return std::forward<Fn>(fn)(it->second.generation, it->second.services);
        }

        [[nodiscard]] auto find(std::string_view tag, std::uint64_t config_generation = 0) const
            -> std::shared_ptr<EndpointServices> {
            std::lock_guard lock(mutex_);
            if (config_generation != 0) {
                auto it = by_config_gen_.find(ConfigGenKey{std::string(tag), config_generation});
                return it == by_config_gen_.end() ? nullptr : it->second.services.lock();
            }
            auto it = entries_.find(tag);
            return it == entries_.end() ? nullptr : it->second.services;
        }

        [[nodiscard]] auto find_generation(std::string_view tag) const -> std::uint64_t {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            return it == entries_.end() ? 0 : it->second.generation;
        }

        [[nodiscard]] auto snapshot_all(std::uint64_t config_generation = 0) const
            -> std::vector<std::shared_ptr<EndpointServices>> {
            std::lock_guard lock(mutex_);
            std::vector<std::shared_ptr<EndpointServices>> out;
            if (config_generation != 0) {
                for (auto const& [k, v] : by_config_gen_) {
                    if (k.config_generation != config_generation) continue;
                    if (auto svc = v.services.lock()) out.push_back(std::move(svc));
                }
                return out;
            }
            out.reserve(entries_.size());
            for (auto const& [k, v] : entries_) if (v.services) out.push_back(v.services);
            return out;
        }
    };
}
