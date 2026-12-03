export module cli.udp_enabled;
import std;
import config;
import corosio;
import cli.dns_transports;
export import cli.udp;
import rules;
import crypto;
import relay;
import ss_udp.shared_coordinator;

export namespace cli {
    class ShadowsocksUdpRuntime {
        std::shared_ptr<shadowsocks::detail::UdpListenerIngress> ingress_;
        std::uint64_t generation_ = 0;
        std::optional<relay::DnsRouting> dns_;
        struct SecretKey {
            std::array<std::uint8_t, 32> bytes{};
            ~SecretKey() { crypto::cleanse(bytes); }
        };
        struct ListenerKeys {
            SecretKey primary;
            struct User { std::string name; SecretKey secret; };
            std::vector<User> users;
        };
        std::vector<std::unique_ptr<ListenerKeys>> keys_;
        std::shared_ptr<relay::ShadowsocksUserDirectory> dynamic_users_;
        struct UndrainedNode {
            UndrainedNode* next = nullptr;
            std::shared_ptr<UdpBorrowedOwners> owners;
            std::unique_ptr<corosio::io_context> legacy_io;
            std::unique_ptr<relay::SharedDnsGeneration> legacy_dns;
            std::vector<std::unique_ptr<relay::Server>> legacy_servers;
            std::shared_ptr<shadowsocks::detail::UdpListenerIngress> ingress;
            std::optional<relay::DnsRouting> dns;
            std::shared_ptr<relay::ShadowsocksUserDirectory> dynamic_users;
            std::unique_ptr<relay::Server> routing;
            std::unique_ptr<relay::udp_runtime::CoordinatorUdpInbounds> inbounds;
        };
        std::shared_ptr<UdpBorrowedOwners> borrowed_owners_;
        std::unique_ptr<UndrainedNode> retention_slot_;
        std::unique_ptr<relay::Server> routing_;
        std::unique_ptr<relay::udp_runtime::CoordinatorUdpInbounds> inbounds_;
        std::unique_ptr<relay::SharedDnsGeneration> retained_dns_;
        std::unique_ptr<corosio::io_context> retained_io_;
        std::vector<std::unique_ptr<relay::Server>> retained_servers_;
        bool routing_active_ = false;
        bool shared_context_ = false;
    public:
        ShadowsocksUdpRuntime() = default;
        ShadowsocksUdpRuntime(ShadowsocksUdpRuntime const&) = delete;
        auto operator=(ShadowsocksUdpRuntime const&) -> ShadowsocksUdpRuntime& = delete;
        ~ShadowsocksUdpRuntime();
        auto set_dynamic_users(std::shared_ptr<relay::ShadowsocksUserDirectory> users) noexcept -> void {
            dynamic_users_ = std::move(users);
        }
        auto stage_admission(ShadowsocksUdpRuntime const* previous, std::uint64_t generation) -> void {
            ingress_ = previous && previous->ingress_ ? previous->ingress_ :
                std::make_shared<shadowsocks::detail::UdpListenerIngress>();
            generation_ = generation;
        }
        auto publish_admission() noexcept -> void {
            if (ingress_) ingress_->publish(generation_);
        }
        [[nodiscard]] auto has_listeners() const noexcept -> bool { return inbounds_ != nullptr; }
        [[nodiscard]] auto uses_shared_context() const noexcept -> bool { return shared_context_; }
        [[nodiscard]] auto idle() const noexcept -> bool { return !inbounds_ || inbounds_->idle(); }
        [[nodiscard]] auto drained() const noexcept -> bool { return !inbounds_ || inbounds_->drained(); }
        auto resize(std::size_t count, bool has_shadowsocks) -> void;
        auto remember(std::size_t index, std::span<std::uint8_t const> bytes,
            std::span<relay::ShadowsocksUserKey const> users) -> void;
        [[nodiscard]] auto configure(config::Config const&, std::span<rules::ProgramRule const> = {},
            relay::Server* = nullptr, std::span<relay::Server* const> = {},
            std::span<DnsProtection const> = {}) -> std::expected<void, std::string>;
        [[nodiscard]] auto bind_shared_dns(relay::SharedDnsGeneration&, std::size_t, std::size_t) -> bool;
        [[nodiscard]] auto start() -> std::expected<void, std::string>;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto failed() const noexcept -> bool;
        [[nodiscard]] auto wait(std::chrono::milliseconds) const noexcept -> std::chrono::milliseconds;
        auto poll(std::chrono::milliseconds = std::chrono::milliseconds(1)) -> void;
        [[nodiscard]] auto stop() noexcept -> bool;
        auto attach_borrowed_owners(std::shared_ptr<UdpBorrowedOwners> owners) noexcept -> void;
        auto retain_borrowed_owners(std::unique_ptr<relay::SharedDnsGeneration> dns_gen,
            std::unique_ptr<corosio::io_context> shared_io,
            std::vector<std::unique_ptr<relay::Server>> servers = {}) noexcept -> void;
    };
}
