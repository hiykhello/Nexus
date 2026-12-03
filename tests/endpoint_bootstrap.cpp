import std;
import config;
import relay.endpoints.wireguard_spec;
import relay.endpoints.credentials;
import relay.endpoints.process_signals;
import relay.endpoints.bootstrap;
import corosio;
import net.udp_socket;
auto main(int argc,char**argv) -> int {
    if(argc!=5)return 2;
    if(std::string_view(argv[2])=="uring" && !corosio::has_uring)return 77;
    auto input=std::ifstream(argv[1]);std::string text((std::istreambuf_iterator<char>(input)),{});
    auto doc=config::parse_kdl(text);if(!doc || doc->endpoints.empty() || doc->endpoints[0].kind!=config::EndpointKind::wireguard){std::cerr<<(doc ? "missing wireguard endpoint" : doc.error())<<'\n';return 1;}
    auto wg=endpoint::from_config(std::get<config::WireGuardEndpoint>(doc->endpoints[0].config),doc->endpoints[0].name);if(!wg){std::cerr<<wg.error()<<'\n';return 1;}
    endpoint::process::Signals signals;if(!signals.install())return 1;
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(std::stoul(argv[3]));
    auto material=endpoint::prepare_credentials(*wg,deadline);
    if(!material){std::cerr<<material.error()<<'\n';return 1;}
    auto resolved=endpoint::bootstrap(*wg,*material,deadline,signals,std::string_view(argv[2])=="uring");
    if(!resolved){std::cerr<<resolved.error()<<'\n';return signals.requested() ? 3:1;}
    for(std::size_t i=0;i<material->count;++i) {
        if(!material->peers[i].selected)return 1;
        auto const& value=*material->peers[i].selected;
        std::cout<<static_cast<unsigned>(value.family)<<' ';
        for(auto byte:value.address)std::cout<<std::hex<<static_cast<unsigned>(byte)<<'.';
        std::cout<<'\n';
    }
    if(std::string_view(argv[4])=="race") {
        std::cout<<"resolved"<<std::endl;
        std::string barrier;std::getline(std::cin,barrier);
        return signals.requested() ? 0:5;
    }
    // Verify the original process handler remains installed after bootstrap.
    if(std::string_view(argv[4])=="raise") {
        std::raise(15);
        if(!signals.requested())return 4;
    }
    return 0;
}
