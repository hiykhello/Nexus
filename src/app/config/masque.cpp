module;
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
module config;
import std;
import encoding.base64;
import config.kdl_common;
import glaze;
namespace config {
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t,4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t,16>>;
    namespace {
        auto parse_ip_tun(kdl::Node const& node) -> std::expected<MasqueIpInbound,std::string> {
            if(node.tag || !node.arguments.empty() || !node.properties.empty())return kdl::error("invalid MASQUE connect-ip block");
            MasqueIpInbound options;
            for(auto const& field:node.children) {
                auto value=kdl::scalar(field);
                if(!value || value->empty() || value->size()>64)return kdl::error("invalid MASQUE connect-ip field");
                if(field.name=="interface-name" && options.interface.empty())options.interface=*value;
                else if(field.name=="local-address" && options.local_addresses.size()<2)options.local_addresses.push_back(*value);
                else if(field.name=="client-address" && options.client_addresses.size()<2)options.client_addresses.push_back(*value);
                else if(field.name=="allow-ip" && options.allowed_routes.size()<16)options.allowed_routes.push_back(*value);
                else return kdl::error("invalid or duplicate MASQUE connect-ip field: "+field.name);
            }
            if(options.interface.empty() || options.local_addresses.empty() ||
               options.local_addresses.size()!=options.client_addresses.size() || options.allowed_routes.empty())
                return kdl::error("MASQUE connect-ip requires interface-name, paired local-address/client-address and allow-ip");
            return options;
        }
    }
    auto parse_masque_inbound(kdl::Node const& node) -> std::expected<InboundConfig,std::string> {
        using namespace config::kdl;
        auto tag=argument(node),type=text_property(node,"type");
        if(!tag || !valid_name(*tag) || node.properties.size()!=1 || !type || *type!="masque")return error("invalid MASQUE inbound");
        InboundConfig result{*tag,0,Inbound::masque};MasqueInbound config;
        bool listen=false,auth=false,tls=false,policy=false,authority=false,dns_timeout=false,native=false;
        for(auto const& child:node.children) {
            if(child.name=="listen") {
                auto host=text_property(child,"host");auto value=property(child,"port");auto port=value ? integer(*value) : std::nullopt;
                if(listen || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size()!=2 || !host || !port || !*port || *port>65535)return error("invalid MASQUE listen");
                if(auto ip=dns_ipv4(*host))std::ranges::copy(*ip,config.listen_address.begin());
                else if(auto ip=dns_ipv6(*host)){config.listen_address=*ip;result.listen_ipv6=true;}
                else return error("MASQUE listen requires numeric IP without zone");
                config.listen_host=*host;result.port=*port;listen=true;
            } else if(child.name=="authority") {
                auto value=scalar(child);if(authority || !value || !endpoint_name(*value) || std::ranges::any_of(*value,[](unsigned char c){return c=='/' || c=='?' || c=='#' || c=='@' || c=='\\';}))return error("invalid MASQUE authority");
                config.authority=*value;authority=true;
            } else if(child.name=="authentication") {
                if(auth || child.tag || !child.arguments.empty() || !child.properties.empty() || child.children.size()!=1 || child.children[0].name!="bearer-file")return error("MASQUE requires one bearer-file");
                auto file=scalar(child.children[0]);if(!file || !absolute_path(*file))return error("MASQUE bearer-file must be absolute");config.bearer_file=*file;auth=true;
            } else if(child.name=="tls") {
                if(tls || child.tag || !child.arguments.empty() || !child.properties.empty())return error("invalid MASQUE TLS");
                for(auto const& field:child.children) {
                    auto file=scalar(field);if(!file || !absolute_path(*file))return error("MASQUE TLS file must be absolute");
                    if(field.name=="certificate-file" && config.certificate_file.empty())config.certificate_file=*file;
                    else if(field.name=="private-key-file" && config.private_key_file.empty())config.private_key_file=*file;
                    else return error("unsupported or duplicate MASQUE TLS field");
                }
                if(config.certificate_file.empty() || config.private_key_file.empty())return error("MASQUE TLS requires certificate and key");tls=true;
            } else if(child.name=="connect-ip") {
                if(config.ip)return error("duplicate MASQUE connect-ip block");
                auto options=parse_ip_tun(child);if(!options)return std::unexpected(options.error());
                config.ip=std::move(*options);
            } else if(child.name=="allow") {
                if(child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size()!=3 || config.destinations.size()>=256)return error("invalid MASQUE destination allow rule");
                auto cidr=text_property(child,"cidr");auto first=property(child,"first-port"),last=property(child,"last-port");
                auto low=first ? integer(*first) : std::nullopt,high=last ? integer(*last) : std::nullopt;
                if(!cidr || !low || !high || !*low || *low>*high || *high>65535)return error("invalid MASQUE destination ports");
                auto slash=cidr->find('/');if(slash==std::string::npos)return error("MASQUE allow requires CIDR");
                auto text=std::string_view(*cidr).substr(0,slash),bits=std::string_view(*cidr).substr(slash+1);unsigned prefix=0;
                auto [end,ec]=std::from_chars(bits.data(),bits.data()+bits.size(),prefix);
                if(bits.empty() || ec!=std::errc{} || end!=bits.data()+bits.size())return error("invalid MASQUE CIDR prefix");
                MasqueDestination rule;
                if(auto ip=dns_ipv4(text)){rule.family=4;std::ranges::copy(*ip,rule.network.begin());}
                else if(auto ip=dns_ipv6(text)){rule.family=6;rule.network=*ip;}
                else return error("invalid MASQUE CIDR address");
                if(prefix>(rule.family==4 ? 32u : 128u))return error("invalid MASQUE CIDR prefix");
                for(unsigned bit=prefix;bit<(rule.family==4 ? 32u : 128u);++bit)if(rule.network[bit/8]&(0x80u>>(bit%8)))return error("MASQUE CIDR has host bits");
                rule.prefix=prefix;rule.first_port=*low;rule.last_port=*high;config.destinations.push_back(rule);policy=true;
            } else if(child.name=="dns-timeout-ms") {
                auto value=integer(child);if(dns_timeout || !value || !*value || *value>60000)return error("invalid MASQUE DNS timeout");config.dns_timeout_ms=*value;dns_timeout=true;
            } else if(child.name=="native-bytes") {
                auto value=integer(child);if(native || !value || *value<65536 || *value>1024ull*1024*1024)return error("invalid MASQUE native budget");config.native_bytes=*value;native=true;
            } else return error("unsupported MASQUE inbound field: "+child.name);
        }
        if(!listen || !auth || !tls || !authority || (!policy && !config.ip))
            return error("MASQUE requires listen, authority, authentication, TLS and an allow rule or connect-ip");
        result.masque=std::move(config);return result;
    }

    namespace {
        auto valid_masque_rsa_spki(EVP_PKEY const* key) -> bool {
            auto const* rsa = EVP_PKEY_get0_RSA(key);
            auto const* n = rsa ? RSA_get0_n(rsa) : nullptr;
            auto const* e = rsa ? RSA_get0_e(rsa) : nullptr;
            if (!n || !e) return false;
            auto n_bits = BN_num_bits(n);
            auto e_bits = BN_num_bits(e);
            if (n_bits < 2048 || n_bits > 8192 || e_bits < 17 || e_bits > 33) return false;
            if (!BN_is_odd(n) || !BN_is_odd(e)) return false;
            for (unsigned d = 3; d < 1000; d += 2) {
                bool prime = true;
                for (unsigned f = 3; f * f <= d; f += 2) {
                    if (d % f == 0) { prime = false; break; }
                }
                if (prime && BN_mod_word(n, d) == 0) return false;
            }
            std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> g(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> r(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> q(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> next(BN_new(), BN_free);
            if (!ctx || !g || !r || !q || !next) return false;
            if (BN_gcd(g.get(), n, e, ctx.get()) != 1 || !BN_is_one(g.get())) return false;
            int is_prime = 0;
            if (BN_primality_test(&is_prime, n, 16, ctx.get(), 0, nullptr) != 1 || is_prime != 0) return false;
            if (!BN_one(r.get()) || !BN_lshift(r.get(), r.get(), (n_bits + 1) / 2)) return false;
            for (int iter = 0; iter < 64; ++iter) {
                if (BN_div(q.get(), nullptr, n, r.get(), ctx.get()) != 1) return false;
                if (BN_add(next.get(), r.get(), q.get()) != 1 || !BN_rshift1(next.get(), next.get())) return false;
                if (BN_cmp(next.get(), r.get()) >= 0) break;
                if (!BN_copy(r.get(), next.get())) return false;
            }
            if (BN_sqr(q.get(), r.get(), ctx.get()) != 1) return false;
            return BN_cmp(q.get(), n) != 0;
        }

        auto valid_masque_ed25519_spki(EVP_PKEY const* key) -> bool {
            std::array<std::uint8_t, 32> raw{};
            std::size_t len = raw.size();
            if (EVP_PKEY_get_raw_public_key(key, raw.data(), &len) != 1 || len != raw.size()) return false;
            raw[31] &= 0x7fu;
            if (raw[31] == 0x7fu && raw[0] >= 0xedu &&
                std::ranges::all_of(std::span(raw).subspan(1, 30), [](auto b) { return b == 0xffu; }))
                return false;
            static constexpr std::array<std::array<std::uint8_t, 32>, 5> kLowOrderY{{
                {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
                {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
                {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
                 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
                {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
                 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
            }};
            for (auto const& bad : kLowOrderY) if (raw == bad) return false;
            static constexpr std::array<std::uint8_t, 32> kEdP{
                0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed};
            static constexpr std::array<std::uint8_t, 32> kEdD{
                0x52, 0x03, 0x6c, 0xee, 0x2b, 0x6f, 0xfe, 0x73, 0x8c, 0xc7, 0x40, 0x79, 0x77, 0x79, 0xe8, 0x98,
                0x00, 0x70, 0x0a, 0x4d, 0x41, 0x41, 0xd8, 0xab, 0x75, 0xeb, 0x4d, 0xca, 0x13, 0x59, 0x78, 0xa3};
            static constexpr std::array<std::uint8_t, 32> kEdExp{
                0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf6};
            std::array<std::uint8_t, 32> y_be{};
            for (std::size_t i = 0; i < 32; ++i) y_be[i] = raw[31 - i];
            std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> p(BN_bin2bn(kEdP.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> d(BN_bin2bn(kEdD.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> exp(BN_bin2bn(kEdExp.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> y(BN_bin2bn(y_be.data(), 32, nullptr), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> y2(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> u(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> v(BN_new(), BN_free);
            std::unique_ptr<BIGNUM, decltype(&BN_free)> uv(BN_new(), BN_free);
            if (!ctx || !p || !d || !exp || !y || !y2 || !u || !v || !uv) return false;
            return BN_mod_sqr(y2.get(), y.get(), p.get(), ctx.get()) == 1 &&
                BN_mod_sub(u.get(), y2.get(), BN_value_one(), p.get(), ctx.get()) == 1 &&
                BN_mod_mul(v.get(), d.get(), y2.get(), p.get(), ctx.get()) == 1 &&
                BN_mod_add(v.get(), v.get(), BN_value_one(), p.get(), ctx.get()) == 1 &&
                BN_mod_mul(uv.get(), u.get(), v.get(), p.get(), ctx.get()) == 1 &&
                BN_mod_exp(uv.get(), uv.get(), exp.get(), p.get(), ctx.get()) == 1 &&
                BN_is_one(uv.get()) == 1;
        }

        auto valid_masque_mldsa_spki(EVP_PKEY const* key, std::size_t expected_len) -> bool {
            std::size_t len = 0;
            if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1 || len != expected_len || len <= 32) return false;
            std::vector<std::uint8_t> raw(len);
            if (EVP_PKEY_get_raw_public_key(key, raw.data(), &len) != 1 || len != expected_len) return false;
            auto t1 = std::span<std::uint8_t const>(raw).subspan(32);
            if (t1.empty() || t1.size() % 320 != 0) return false;
            for (std::size_t off = 0; off < t1.size(); off += 320) {
                auto poly = t1.subspan(off, 320);
                bool has_mid = false;
                for (std::size_t j = 0; j < 320; j += 5) {
                    std::uint16_t c0 = static_cast<std::uint16_t>((poly[j] | (unsigned(poly[j + 1]) << 8)) & 0x3ffu);
                    std::uint16_t c1 = static_cast<std::uint16_t>(((poly[j + 1] >> 2) | (unsigned(poly[j + 2]) << 6)) & 0x3ffu);
                    std::uint16_t c2 = static_cast<std::uint16_t>(((poly[j + 2] >> 4) | (unsigned(poly[j + 3]) << 4)) & 0x3ffu);
                    std::uint16_t c3 = static_cast<std::uint16_t>(((poly[j + 3] >> 6) | (unsigned(poly[j + 4]) << 2)) & 0x3ffu);
                    if ((c0 >= 64 && c0 <= 959) || (c1 >= 64 && c1 <= 959) ||
                        (c2 >= 64 && c2 <= 959) || (c3 >= 64 && c3 <= 959)) { has_mid = true; break; }
                }
                if (!has_mid) return false;
            }
            return true;
        }
    }

    auto parse_masque_spki_der(std::string_view input) -> std::expected<std::vector<std::uint8_t>, std::string> {
        using namespace config::kdl;
        constexpr std::size_t max_spki_bytes = 16384;
        constexpr std::string_view begin = "-----BEGIN PUBLIC KEY-----";
        constexpr std::string_view end = "-----END PUBLIC KEY-----";
        if (input.empty() || input.size() > max_spki_bytes || input.find('\0') != std::string_view::npos)
            return error("invalid remote-public-key size or encoding");
        auto is_ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!input.empty() && is_ws(input.front())) input.remove_prefix(1);
        while (!input.empty() && is_ws(input.back())) input.remove_suffix(1);
        if (input.empty()) return error("empty remote-public-key");
        std::vector<std::uint8_t> der;
        if (input.find("-----") != std::string_view::npos) {
            if (!input.starts_with(begin)) return error("remote-public-key PEM must be PUBLIC KEY");
            auto end_pos = input.find(end, begin.size());
            if (end_pos == std::string_view::npos || end_pos + end.size() != input.size())
                return error("invalid remote-public-key PEM framing");
            auto body = input.substr(begin.size(), end_pos - begin.size());
            while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) body.remove_prefix(1);
            if (body.empty() || (body.front() != '\n' && body.front() != '\r') ||
                (body.back() != '\n' && body.back() != '\r'))
                return error("invalid remote-public-key PEM line breaks");
            std::string compact;
            compact.reserve(body.size());
            for (char c : body) if (!is_ws(c)) compact.push_back(c);
            if (!encoding::decode_base64_strict(compact, der)) return error("invalid remote-public-key PEM base64");
        } else if (!encoding::decode_base64_strict(input, der)) {
            return error("invalid remote-public-key base64");
        }
        if (der.empty() || der.size() > max_spki_bytes) return error("invalid remote-public-key DER size");
        struct ClearErrors {
            ClearErrors() noexcept { ERR_clear_error(); }
            ~ClearErrors() { ERR_clear_error(); }
        } clear_errors;
        CBS spki_cbs;
        CBS_init(&spki_cbs, der.data(), der.size());
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
            EVP_parse_public_key(&spki_cbs), EVP_PKEY_free);
        if (!key || CBS_len(&spki_cbs) != 0) return error("invalid remote-public-key SPKI DER");
        bool supported = false;
        switch (EVP_PKEY_id(key.get())) {
        case EVP_PKEY_RSA: supported = valid_masque_rsa_spki(key.get()); break;
        case EVP_PKEY_EC: {
            auto const* ec = EVP_PKEY_get0_EC_KEY(key.get());
            auto const* group = ec ? EC_KEY_get0_group(ec) : nullptr;
            auto const* point = ec ? EC_KEY_get0_public_key(ec) : nullptr;
            auto nid = group ? EC_GROUP_get_curve_name(group) : NID_undef;
            supported = group && point &&
                (nid == NID_X9_62_prime256v1 || nid == NID_secp384r1 || nid == NID_secp521r1) &&
                !EC_POINT_is_at_infinity(group, point) && EC_POINT_is_on_curve(group, point, nullptr) == 1;
            break;
        }
        case EVP_PKEY_ED25519: supported = valid_masque_ed25519_spki(key.get()); break;
        case EVP_PKEY_ML_DSA_44: supported = valid_masque_mldsa_spki(key.get(), 1312); break;
        case EVP_PKEY_ML_DSA_65: supported = valid_masque_mldsa_spki(key.get(), 1952); break;
        case EVP_PKEY_ML_DSA_87: supported = valid_masque_mldsa_spki(key.get(), 2592); break;
        default: break;
        }
        if (!supported) return error("unsupported, weak, or degenerate remote-public-key");
        bssl::ScopedCBB cbb;
        std::array<std::uint8_t, 4096> stack_buf{};
        if (der.size() <= stack_buf.size()) {
            if (!CBB_init_fixed(cbb.get(), stack_buf.data(), der.size()))
                return error("failed to marshal remote-public-key SPKI DER");
            if (!EVP_marshal_public_key(cbb.get(), key.get()) || !CBB_flush(cbb.get()) ||
                CBB_len(cbb.get()) != der.size() ||
                CRYPTO_memcmp(stack_buf.data(), der.data(), der.size()) != 0)
                return error("non-canonical remote-public-key SPKI DER");
            return der;
        }
        if (!CBB_init(cbb.get(), der.size())) return error("failed to marshal remote-public-key SPKI DER");
        std::uint8_t* reencoded = nullptr;
        std::size_t reencoded_len = 0;
        bool const marshaled = EVP_marshal_public_key(cbb.get(), key.get()) && CBB_finish(cbb.get(), &reencoded, &reencoded_len);
        std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> guard(reencoded, OPENSSL_free);
        if (!marshaled || !reencoded || reencoded_len != der.size() ||
            CRYPTO_memcmp(reencoded, der.data(), der.size()) != 0)
            return error("non-canonical remote-public-key SPKI DER");
        return der;
    }
}
