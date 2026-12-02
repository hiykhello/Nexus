import std;
import tls.certificate_trust;
import tls.client_handshake_io;
import tls.hello;
import vless.client_profile;
import config;
import httpupgrade;

int main(int argc,char** argv) {
    namespace t=tls;
    if(argc==4 && std::string_view(argv[1])=="--vless-host") {
        config::VlessOutbound config{"127.0.0.1",443,argv[2],"::1",argv[3]};
        config.transport.emplace();
        auto profile=vless::detail::ClientProfile::load(config);
        if(!profile || !profile->transport || profile->transport->host()!="[::1]")return 22;
        config.transport->host="example.test";
        profile=vless::detail::ClientProfile::load(config);
        if(!profile || !profile->transport || profile->transport->host()!="example.test")return 23;
        return 0;
    }
    if(argc!=1)return 21;
    auto dummy_anchors=t::make_shared_trust_anchors({{1}});
    for(auto name:{"127.0.0.1","2001:db8::1","server.example"}) {
        vless::detail::ClientProfile profile{"localhost",443,{},name,dummy_anchors,config::TlsKeyExchange::x25519,{}};
        auto io=profile.handshake(0,1000,0);if(!io)return 6;
        auto record=io->pending_output();if(record.size()<9)return 7;
        auto parsed=t::ClientHello::parse(record.subspan(9));if(!parsed)return 8;
        bool sni=std::ranges::any_of(parsed->extensions,[](auto const& extension){return extension.type==0;});
        if(sni!=(std::string_view(name)=="server.example"))return 9;
        if(!sni){profile.reality.emplace();if(profile.handshake(0,1000,0))return 10;if(profile.validate())return 11;}
    }
    // Reality zero-keygen validation: reject low-order X25519 keys, accept valid key without keygen.
    {
        vless::detail::ClientProfile bad_zero{"localhost",443,{},"server.example",{},config::TlsKeyExchange::x25519,config::VlessOutbound::Reality{}};
        if (bad_zero.validate()) return 12;
        config::VlessOutbound::Reality low1{}; low1.public_key[0]=1;
        vless::detail::ClientProfile bad_one{"localhost",443,{},"server.example",{},config::TlsKeyExchange::x25519,low1};
        if (bad_one.validate()) return 13;
        config::VlessOutbound::Reality good{}; good.public_key[0]=9; good.public_key[1]=42;
        vless::detail::ClientProfile ok_real{"localhost",443,{},"server.example",{},config::TlsKeyExchange::x25519_mlkem768,good};
        ok_real.fingerprint=config::TlsFingerprint::chrome;
        if (!ok_real.validate()) return 14;
        vless::detail::ClientProfile bad_tls12{"localhost",443,{},"server.example",dummy_anchors,config::TlsKeyExchange::x25519_mlkem768,{}};
        bad_tls12.fingerprint=config::TlsFingerprint::tls12;
        if (bad_tls12.validate()) return 15;
    }
    // 2,000 VLESS ClientProfile::load calls share one TrustAnchors instance and perform zero keygen.
    if (std::filesystem::exists("/etc/ssl/certs/ca-certificates.crt")) {
        auto uuid_path = std::filesystem::temp_directory_path() /
            ("nexus_vless_uuid_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        {
            std::ofstream out(uuid_path, std::ios::binary | std::ios::trunc);
            out << "11111111-2222-4333-8444-555555555555\n";
        }
        std::filesystem::permissions(uuid_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace);
        struct Cleanup {
            std::filesystem::path p;
            ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
        } cleanup{uuid_path};
        config::VlessOutbound cfg{"127.0.0.1", 443, uuid_path.string(), "vless.example", "/etc/ssl/certs/ca-certificates.crt"};
        cfg.key_exchange = config::TlsKeyExchange::x25519_mlkem768;
        cfg.fingerprint = config::TlsFingerprint::chrome;
        auto first = vless::detail::ClientProfile::load(cfg);
        if (!first || !first->anchors) { if (!first) std::cerr << "vless load failed: " << first.error() << "\n"; return 16; }
        auto const* shared_ptr = first->anchors.get();
        auto t0 = std::chrono::steady_clock::now();
        std::vector<vless::detail::ClientProfile> all;
        all.reserve(2000);
        for (int i = 0; i < 2000; ++i) {
            auto p = vless::detail::ClientProfile::load(cfg);
            if (!p || p->anchors.get() != shared_ptr) return 17;
            all.push_back(std::move(*p));
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        std::cout << "2000 VLESS profiles loaded in " << ms << " ms\n";
    }
    return 0;
}
