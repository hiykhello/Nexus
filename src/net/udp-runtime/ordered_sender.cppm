export module ss_udp.ordered_sender;
import std;
import rules;
import relay;
import ss_udp.listener;

export namespace relay::udp_runtime {
    auto make_ordered_udp_sender(Server&,std::shared_ptr<rules::RouteProgram const>,std::size_t,bool,std::chrono::milliseconds,
        std::uint32_t sniff_max_packets=16,std::uint32_t sniff_max_bytes=65535,std::uint32_t sniff_max_flows=0)
        -> shadowsocks::detail::UdpOrderedRouting;
}
