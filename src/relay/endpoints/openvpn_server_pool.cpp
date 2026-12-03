// OpenVPN server credential, CA, key, user, and pool loader.
module relay.endpoints.openvpn_server_pool;
import std;
import config.endpoint_types;
import crypto;
import rulefile;
import tls.profiles;
import tls.mtls;
import tls.certificate_trust;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.tls_crypt;

namespace relay::endpoints::ovpn_srv_detail {
    namespace {
        auto trim_crlf(std::string& s) noexcept -> void {
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        }

        auto to_ovpn_cipher(config::OpenVpnCipher c) noexcept -> openvpn::Cipher {
            switch (c) {
            case config::OpenVpnCipher::aes_128_gcm: return openvpn::Cipher::aes_128_gcm;
            case config::OpenVpnCipher::chacha20_poly1305: return openvpn::Cipher::chacha20_poly1305;
            case config::OpenVpnCipher::aes_256_gcm: return openvpn::Cipher::aes_256_gcm;
            }
            return openvpn::Cipher::aes_256_gcm;
        }
    }

    auto load_server_shared_config(config::OpenVpnServerEndpoint cfg, bool issue_auth_token)
        -> std::expected<std::pair<ServerSharedConfig, IpLeasePool>, std::string> {
        if (cfg.certificate_file.empty() || cfg.private_key_file.empty())
            return std::unexpected("OpenVPN server requires certificate_file and private_key_file");
        auto server_cred = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
        if (!server_cred) return std::unexpected("OpenVPN server TLS credential: " + server_cred.error());

        tls::ServerClientAuthConfig client_auth{};
        if (cfg.verify_client_certificate == config::ClientCertVerify::require)
            client_auth.mode = tls::ClientCertMode::require;
        else if (cfg.verify_client_certificate == config::ClientCertVerify::optional)
            client_auth.mode = tls::ClientCertMode::optional;
        else
            client_auth.mode = tls::ClientCertMode::none;
        if (client_auth.enabled()) {
            if (cfg.client_ca_file.empty())
                return std::unexpected("OpenVPN server verify-client-certificate requires client-ca-file");
            auto ca = tls::load_shared_trust_bundle(cfg.client_ca_file);
            if (!ca) return std::unexpected("OpenVPN server cannot load client-ca-file");
            client_auth.client_ca_anchors = std::move(*ca);
            client_auth.advertise_ca_names = true;
            if (!client_auth.valid()) return std::unexpected("invalid OpenVPN server client TLS auth configuration");
        }

        std::optional<std::array<std::uint8_t, 256>> static_key;
        std::optional<openvpn::TlsCryptV2ServerKey> v2_key;
        if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) {
            if (!cfg.static_key_file) return std::unexpected("OpenVPN server tls-crypt-v2 requires static-key-file");
            auto f = rulefile::read_private_file(*cfg.static_key_file);
            if (!f) return std::unexpected("OpenVPN server tls-crypt-v2 key: " + f.error());
            auto parsed = openvpn::parse_tls_crypt_v2_server_key(std::string_view(f->bytes().data(), f->bytes().size()));
            if (!parsed) return std::unexpected("OpenVPN server tls-crypt-v2 key: " + parsed.error());
            v2_key.emplace(std::move(*parsed));
        } else if (cfg.tls_auth_mode != config::OpenVpnTlsAuthMode::none) {
            if (!cfg.static_key_file) return std::unexpected("OpenVPN server tls-auth-mode requires static-key-file");
            auto f = rulefile::read_private_file(*cfg.static_key_file);
            if (!f) return std::unexpected("OpenVPN server static-key-file: " + f.error());
            auto parsed = openvpn::parse_static_key_v1(std::string_view(f->bytes().data(), f->bytes().size()));
            if (!parsed) return std::unexpected("OpenVPN server static-key-file: " + parsed.error());
            struct KeyWipe { std::array<std::uint8_t, 256>& k; ~KeyWipe() { crypto::cleanse(k); } } wipe{*parsed};
            static_key = *parsed;
        }

        std::vector<ServerUser> users;
        users.reserve(cfg.users.size());
        for (auto const& [uname, pfile] : cfg.users) {
            auto f = rulefile::read_password_file(pfile);
            if (!f) return std::unexpected("OpenVPN server user password-file: " + f.error());
            std::string pw = std::move(*f);
            trim_crlf(pw);
            users.emplace_back(uname, std::move(pw));
        }

        IpLeasePool pool;
        if (auto ok = pool.init(cfg.addresses, cfg.max_clients); !ok) return std::unexpected(ok.error());

        std::vector<openvpn::Cipher> ciphers;
        if (cfg.data_ciphers.empty()) ciphers = openvpn::default_data_ciphers();
        else for (auto c : cfg.data_ciphers) {
            auto oc = to_ovpn_cipher(c);
            if (!std::ranges::contains(ciphers, oc)) ciphers.push_back(oc);
        }

        std::vector<openvpn::RouteV4> r4;
        std::vector<openvpn::RouteV6> r6;
        for (auto const& rc : cfg.push.routes) {
            if (!parse_route_cidr(rc, r4, r6)) return std::unexpected("invalid OpenVPN server push route: " + rc);
        }

        std::uint16_t const mss_cap = cfg.mss_fix == 0 ? 0u
            : (cfg.mss_fix > 576 ? static_cast<std::uint16_t>(cfg.mss_fix - 40u) : std::uint16_t{536});
        ServerSharedConfig shared(std::move(*server_cred));
        shared.cfg = std::move(cfg);
        shared.client_auth = std::move(client_auth);
        shared.static_key = std::move(static_key);
        shared.v2_server_key = std::move(v2_key);
        shared.users = std::move(users);
        shared.data_ciphers = std::move(ciphers);
        shared.push_routes_v4 = std::move(r4);
        shared.push_routes_v6 = std::move(r6);
        shared.mss_v4_cap = mss_cap;
        shared.issue_auth_token = issue_auth_token;
        return std::pair{std::move(shared), std::move(pool)};
    }
}
