export module quic.resumption;
export import quic.client_resumption;
export import quic.tls_server;
export import tls.psk_server_policy;
export import tls.server_credential;
import std;

export namespace quic {
    template<class Store,class Clock> class ResumingTlsServer;
    template<class Store=tls::ServerTicketStore<>,class Clock=tls::PskSteadyClock>
    class ServerResumptionSetup {
        friend class ResumingTlsServer<Store,Clock>;
        tls::ServerCredential const& credential_;
        std::string_view alpn_;
        tls::PskServerPolicy<Store,Clock> recovery_;
        ServerResumptionSetup(tls::ServerCredential const& credential,std::string_view alpn,tls::PskServerPolicy<Store,Clock>&& recovery) noexcept
            : credential_(credential),alpn_(alpn),recovery_(std::move(recovery)) {}
    public:
        ServerResumptionSetup(ServerResumptionSetup const&)=delete;
        auto operator=(ServerResumptionSetup const&) -> ServerResumptionSetup& = delete;
        ServerResumptionSetup(ServerResumptionSetup&&) noexcept = default;
        [[nodiscard]] static auto create(tls::ServerCredential const& credential,std::string_view alpn,Store& store,
            std::span<std::uint8_t const> application_scope={}) -> std::expected<ServerResumptionSetup,tls::PskError> {
            if (alpn.empty() || alpn.size()>255)return std::unexpected(tls::PskError::invalid_input);
            auto scope=detail::resumption_scope(application_scope);if (!scope)return std::unexpected(scope.error());
            auto binding=tls::make_server_ticket_binding(credential,std::span(reinterpret_cast<std::uint8_t const*>(alpn.data()),alpn.size()),*scope);
            if (!binding)return std::unexpected(binding.error());
            return ServerResumptionSetup(credential,alpn,tls::PskServerPolicy<Store,Clock>(store,std::move(*binding)));
        }
    };
    template<class Store=tls::ServerTicketStore<>,class Clock=tls::PskSteadyClock>
    class ResumingTlsServer : public TlsServer {
        tls::PskServerPolicy<Store,Clock> recovery_;
    public:
        explicit ResumingTlsServer(ServerResumptionSetup<Store,Clock>&& setup)
            : TlsServer(setup.credential_,setup.alpn_),recovery_(std::move(setup.recovery_)) {}
        [[gnu::always_inline]] auto resumption_policy() noexcept -> tls::PskServerPolicy<Store,Clock>& {return recovery_;}
        [[nodiscard]] auto resumed() const noexcept -> bool {return TlsServer::complete() && recovery_.selected();}
        auto cancel() noexcept -> void {TlsServer::cancel(recovery_);}
        [[nodiscard]] auto take_issuer() -> std::expected<tls::ServerTicketIssuer<Store,Clock>,tls::PskError> {
            if (!TlsServer::complete())return std::unexpected(tls::PskError::invalid_state);return recovery_.take_issuer();
        }
    };
}
