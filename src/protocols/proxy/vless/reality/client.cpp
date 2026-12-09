module reality.client;
import std;

namespace reality {
    namespace {
        struct CertificatePolicy {
            AuthKey key;
            std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify;
            auto bind_hellos(std::span<std::uint8_t const> client_hello, std::span<std::uint8_t const> server_hello) &&
                -> tls::CertificateVerifier {
                if (!mldsa65_verify) {
                    return [k=std::move(key)](std::span<std::span<std::uint8_t const> const> chain) -> bool {
                        return !chain.empty() && k.verify_certificate(chain.front()).has_value();
                    };
                }
                crypto::Bytes ch(client_hello.begin(), client_hello.end());
                crypto::Bytes sh(server_hello.begin(), server_hello.end());
                return [k=std::move(key), pk=std::move(mldsa65_verify), ch=std::move(ch), sh=std::move(sh)](
                    std::span<std::span<std::uint8_t const> const> chain) -> bool {
                    return !chain.empty() && k.verify_certificate_mldsa65(chain.front(), *pk, ch, sh).has_value();
                };
            }
        };
        static_assert(tls::PendingCertificateVerifier::stores_inline<CertificatePolicy>);

        // Called synchronously while the driver still owns its initial share.
        struct ClientHelloAuthenticator {
            std::span<std::uint8_t const> server_public;
            Identity identity;
            std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify;
            auto operator()(std::span<std::uint8_t const> wire,crypto::X25519Private const& share) const
                -> std::expected<tls::ClientHelloAuthentication,tls::ClientHelloDriverError> {
                auto sealed=seal_client_hello(wire,share,server_public,identity);
                if (!sealed || sealed->wire.size()<71) return std::unexpected(tls::ClientHelloDriverError::crypto_error);
                tls::ClientHelloAuthentication result;
                result.session_id_size=32;
                std::copy_n(sealed->wire.begin()+39,32,result.session_id.begin());
                result.verifier=CertificatePolicy{std::move(sealed->key),mldsa65_verify};
                return result;
            }
        };
    }
    auto authenticate_client_hello(tls::ClientHelloDriver& driver,
        std::span<std::uint8_t const> server_public,Identity identity,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify) -> std::expected<void,tls::ClientHelloDriverError> {
        return driver.authenticate_first(ClientHelloAuthenticator{server_public,identity,std::move(mldsa65_verify)});
    }
    auto create_client_session(tls::ClientHello hello,std::span<std::uint8_t const> server_public,
        Identity identity,std::uint16_t initial_group,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify)
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError> {
        return create_client_session(std::move(hello),std::span<std::uint16_t const>(&initial_group,1),
            server_public,identity,std::move(mldsa65_verify));
    }
    auto create_client_session(tls::ClientHello hello,std::span<std::uint16_t const> groups,std::span<std::uint8_t const> server_public,
        Identity identity,std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify)
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError> {
        if (groups.empty() || groups.size()>5) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (!std::ranges::any_of(groups,[](std::uint16_t g) { return g==0x001d || g==0x11ec; }))
            return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (server_public.size()!=32) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (!crypto::random_bytes(hello.random)) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        hello.session_id.assign(32,0);
        auto driver=tls::ClientHelloDriver::create(std::move(hello),groups);
        if (!driver || !authenticate_client_hello(*driver,server_public,identity,std::move(mldsa65_verify)))
            return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        return tls::ClientSessionHandshake::create_authenticated(std::move(*driver));
    }
}
