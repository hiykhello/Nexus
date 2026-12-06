export module relay.tuic_host;
import std;
export import :hooks;
import relay;
import tuic.wire;
import tuic.application;
import tuic.transport_options;
import tuic.server;
import tls.ech_server;
import tls.server_credential;
import quic.cid_registry;
import net.udp_socket;
import capy;
import corosio;

export namespace relay {
    class TuicHost {
        struct Worker {
            Server routing{RoutingOnly{}};
            tuic_detail::TuicHooks hooks;
            tuic_detail::TuicHooks::Listener listener;
            std::shared_ptr<capy::BoundWake<corosio::io_context>> wake = std::make_shared<capy::BoundWake<corosio::io_context>>();
            std::stop_source stop_tasks;
            std::atomic_bool probe_pending{false}, exited{false};
            std::unique_ptr<std::uint8_t[]> udp_rx_slab;
            bool listener_launched = false, listener_done = false;

            Worker(Server& parent, std::size_t idx, std::size_t count, tls::ServerCredential const* cred,
                   std::shared_ptr<tls::AtomicServerCredential> atomic_cred,
                   std::vector<tuic::UserCredential> const& users, tuic::ClientTransportOptions opts,
                   std::shared_ptr<tls::EchServerKeys const> ech_keys
#ifdef NEXUS_QUIC_RESUMPTION
                   , std::shared_ptr<tuic_detail::TuicHooks::Listener::TicketStore> shared_tickets
#endif
                   );
            auto post_wake() noexcept -> void;
            auto try_queue_probe(std::shared_ptr<OutboundProbe> const& probe) -> bool;
            auto close_wake() noexcept -> void;
            auto begin_stop() noexcept -> void;
            ~Worker();
        };

        Server& parent_;
        tls::ServerCredential const* credential_ = nullptr;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_{};
        std::shared_ptr<tls::EchServerKeys const> ech_keys_{};
        std::vector<tuic::UserCredential> users_;
        tuic::ClientTransportOptions options_;
#ifdef NEXUS_QUIC_RESUMPTION
        std::shared_ptr<tuic_detail::TuicHooks::Listener::TicketStore> shared_tickets_;
#endif
        std::vector<std::unique_ptr<Worker>> workers_;
        std::vector<std::thread> threads_;
        std::mutex probe_mu_;
        std::atomic_bool stop_flag_{false}, failed_flag_{false};

        static auto handle_stream(Worker& w, quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress target) -> capy::task<>;
        static auto forward_downlink(Worker& w, tuic_detail::TuicHooks::UdpEntry& entry, net::UdpEndpoint const& peer,
            std::span<std::uint8_t const> payload, tuic_detail::Clock::time_point now) noexcept -> bool;
        static auto udp_writer(Worker& w, std::shared_ptr<tuic_detail::TuicHooks::UdpEntry> entry) -> capy::task<>;
        static auto udp_reader(Worker& w, std::shared_ptr<tuic_detail::TuicHooks::UdpEntry> entry, std::size_t fam) -> capy::task<>;
        static auto launch_pending(Worker& w) noexcept -> void;
        auto maintain_worker(Worker& w) -> capy::task<>;
        auto pump_worker(Worker& w) noexcept -> void;
    public:
        TuicHost(Server& routing_source, tls::ServerCredential const& credential,
                 std::vector<tuic::UserCredential> users, tuic::ClientTransportOptions options,
                 std::shared_ptr<tls::EchServerKeys const> ech_keys = {});
        TuicHost(Server& routing_source, std::shared_ptr<tls::AtomicServerCredential> atomic_credential,
                 std::vector<tuic::UserCredential> users, tuic::ClientTransportOptions options,
                 std::shared_ptr<tls::EchServerKeys const> ech_keys = {});
        ~TuicHost();
        TuicHost(TuicHost const&) = delete;
        auto operator=(TuicHost const&) -> TuicHost& = delete;

        [[nodiscard]] auto start(corosio::endpoint listen_ep, unsigned workers)
            -> std::expected<std::uint16_t, std::string>;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto queue_outbound_probe(std::shared_ptr<OutboundProbe>) -> bool;
        auto stop() noexcept -> void;
    };
}
