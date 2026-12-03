export module cli.masque_enabled;
import std;
import config;
import relay;
import masque.config;
import masque.ip_server;
import masque.listener;
import tls.ech_server;
import tls.server_credential;
import cli.cert_reloader;
import cli.masque_ip_server;
import logging.cli;
import dns.local_config;
import capy;
import corosio;

export namespace cli::masque_enabled {
    // A listener worker owns its io_context; immutable credentials and target
    // policy outlive every worker and are erased only after all joins.
    class Runtime {
        struct WakeState : std::enable_shared_from_this<WakeState> {
            capy::async_event ev;
            std::mutex mu;
            corosio::io_context* ctx = nullptr;
            std::atomic_bool pending{false};
            bool open=true;
            auto notify() noexcept -> void {
                corosio::io_context* target = nullptr;
                {
                    std::lock_guard lock(mu);
                    if(!open || !ctx || pending.exchange(true,std::memory_order_acq_rel)) return;
                    target = ctx;
                }
                std::weak_ptr<WakeState> weak = weak_from_this();
                try {
                    capy::run_async(target->get_executor(),[] {},[](std::exception_ptr) noexcept {})(
                        [](std::weak_ptr<WakeState> w) -> capy::task<> {
                            if(auto st = w.lock()) { st->pending.exchange(false,std::memory_order_acq_rel); st->ev.set(); }
                            co_return;
                        }(std::move(weak)));
                } catch(...) {pending.store(false,std::memory_order_release);}
            }
        };
        struct Worker {
            relay::Server& accounting;
            relay::Server routing{relay::RoutingOnly{}};
            masque::IpServerPort* ip_port = nullptr;
            masque::Listener<> listener;
            std::shared_ptr<WakeState> wake=std::make_shared<WakeState>();
            std::atomic_bool probe_pending{false},exited{false};
            static auto on_ip_wake(void* p) noexcept -> void { static_cast<WakeState*>(p)->notify(); }
            static auto inherit_context(relay::Server& routing,relay::Server& parent,std::size_t index,std::size_t count)
                -> corosio::io_context& {
                routing.inherit_routing(parent,index,count,std::nullopt,true);
                return routing.executor_context();
            }
            Worker(relay::Server& parent,std::size_t index,std::size_t count,masque::HostConfig const& config,
                tls::ServerCredential const* credential,std::shared_ptr<tls::AtomicServerCredential> atomic_credential,
                masque::IpServerPort* ip,std::shared_ptr<tls::EchServerKeys const> ech_keys)
                :accounting(parent),ip_port(ip),
                 listener(inherit_context(routing,parent,index,count),config,credential,std::move(atomic_credential),
                     dns::system_local_snapshots(),ip,&parent,std::move(ech_keys)) {
                { std::lock_guard lk(wake->mu); wake->ctx = &routing.executor_context(); }
                listener.set_wake(&wake->ev);
                if(ip_port && *ip_port) (*ip_port)->set_wake(&Worker::on_ip_wake, wake.get());
            }
            auto post_wake() noexcept -> void;
            auto try_queue_probe(std::shared_ptr<relay::OutboundProbe> const&) -> bool;
            auto close_wake() noexcept -> void;
            ~Worker();
        };
        struct Profile {
            std::optional<tls::ServerCredential> credential;
            std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
            std::shared_ptr<tls::EchServerKeys const> ech_keys;
            masque::HostConfig config;
            masque::IpServerPort ip;
            std::array<std::uint8_t,16> address{};bool ipv6=false;
            std::uint16_t listen_port=0, bound_port=0;
            std::string endpoint_name;
            std::shared_ptr<relay::Server> accounting_owner;
            std::unique_ptr<relay::Server> endpoint_server;
            std::vector<std::unique_ptr<Worker>> workers;
            std::vector<std::thread> threads;
            std::mutex probe_mu;
            std::atomic_bool stopped{false},failed{false};
            Profile(std::optional<tls::ServerCredential> key,std::shared_ptr<tls::AtomicServerCredential> atomic_key,
                std::shared_ptr<tls::EchServerKeys const> ech,masque::HostConfig value)
                :credential(std::move(key)),atomic_credential(std::move(atomic_key)),ech_keys(std::move(ech)),config(std::move(value)) {}
        };
        std::vector<std::unique_ptr<Profile>> profiles_;
        std::vector<std::unique_ptr<Profile>> endpoint_profiles_;
        static auto loop(Profile&,Worker&) noexcept -> void;
        static auto start_profile(Profile&,relay::Server&,std::uint16_t,unsigned) -> std::expected<std::uint16_t,std::string>;
        static auto stop_profile(Profile&) noexcept -> void;
    public:
        explicit Runtime(bool) noexcept {}
        Runtime(Runtime const&)=delete;auto operator=(Runtime const&) -> Runtime& = delete;
        ~Runtime(){stop();}
        auto resize(std::size_t count) -> void {profiles_.resize(count);}
        auto configure(std::size_t,config::InboundConfig const&,std::shared_ptr<void> const& acme_credential={},
            cli::CertReloaderHub* cert_reloaders=nullptr,logging::Runtime const* logs=nullptr) -> std::expected<void,std::string>;
        auto configure_endpoint(std::string_view name,config::MasqueServerEndpoint const& ep,
            std::shared_ptr<void> const& acme_credential={},cli::CertReloaderHub* cert_reloaders=nullptr,
            logging::Runtime const* logs=nullptr,std::shared_ptr<MasqueUserspacePortHooks> hooks={})
            -> std::expected<std::size_t,std::string>;
        auto start(std::size_t,relay::Server&,std::uint16_t,unsigned) -> std::expected<std::uint16_t,std::string>;
        auto start_endpoints(std::shared_ptr<relay::Server>,unsigned) -> std::expected<std::vector<std::uint16_t>,std::string>;
        [[nodiscard]] auto has_endpoints() const noexcept -> bool {return !endpoint_profiles_.empty();}
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t {return endpoint_profiles_.size();}
        [[nodiscard]] auto endpoint_bound_port(std::size_t idx) const noexcept -> std::uint16_t {
            return idx<endpoint_profiles_.size() && endpoint_profiles_[idx] ? endpoint_profiles_[idx]->bound_port : 0;
        }
        [[nodiscard]] auto endpoint_device_name(std::size_t idx) const -> std::string {
            return (idx<endpoint_profiles_.size() && endpoint_profiles_[idx] && endpoint_profiles_[idx]->ip)
                ? endpoint_profiles_[idx]->ip->device_name() : std::string{};
        }
        [[nodiscard]] auto endpoint_healthy(std::size_t idx) const noexcept -> bool {
            return idx<endpoint_profiles_.size() && endpoint_profiles_[idx] &&
                !endpoint_profiles_[idx]->failed.load(std::memory_order_acquire) &&
                !endpoint_profiles_[idx]->stopped.load(std::memory_order_acquire) &&
                endpoint_profiles_[idx]->bound_port != 0;
        }
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) -> bool;
        auto healthy() const noexcept -> bool {
            auto ok=[](auto const& p){return !p || !p->failed.load(std::memory_order_acquire);};
            return std::ranges::all_of(profiles_,ok) && std::ranges::all_of(endpoint_profiles_,ok);
        }
        auto failure() const -> std::optional<std::string> {return healthy() ? std::nullopt : std::optional<std::string>{"MASQUE listener worker failed"};}
        auto stop() noexcept -> void {
            for(auto& p:endpoint_profiles_)if(p)stop_profile(*p);
            for(auto& p:profiles_)if(p)stop_profile(*p);
        }
    };
}
