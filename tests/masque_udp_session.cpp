import std;
import masque.capsule;
import masque.udp_session;
import masque.ip_control;
import quic.varint;
namespace m=masque;
namespace q=quic;
static_assert(sizeof(m::UdpCapsules<65527>) < 1024, "UdpCapsules must allocate payload lazily, not inline 64 KiB");
static_assert(sizeof(m::IpControlCapsules<16384>) < 1024, "IpControlCapsules must allocate body lazily, not inline 16 KiB");
auto main() -> int {
    m::UdpRequests<2> requests;
    auto first=requests.open(0,true);if(!first || requests.can_send(*first) || requests.can_receive(*first))return 1;
    requests.receive_close(*first);if(requests.approve(*first) || !requests.close(*first))return 2;
    auto next=requests.open(4,true);if(!next || requests.approve(*first) || !requests.approve(*next) || !requests.can_send(*next) || !requests.can_receive(*next))return 3;
    requests.send_close(*next);if(requests.can_send(*next) || !requests.can_receive(*next))return 4;
    requests.receive_close(*next);if(requests.can_receive(*next) || !requests.close(*next))return 5;
    auto reused=requests.open(4,true);if(!reused || *reused==*next || requests.approve(*next) || !requests.close(*reused))return 6;
    std::vector<std::uint8_t> wire{0,4,0,1,2,3, 0x21,2,8,9, 0,2,2,42};
    for(std::size_t chunk=1;chunk<=wire.size();++chunk) {
        m::UdpCapsules<16> parser;std::vector<std::vector<std::uint8_t>> received;
        auto emit=[&](auto bytes){received.emplace_back(bytes.begin(),bytes.end());};
        for(std::size_t offset=0;offset<wire.size();) {
            auto n=std::min(chunk,wire.size()-offset);
            auto result=parser.feed(std::span(wire).subspan(offset,n),emit);
            if(result==m::UdpInput::malformed || result==m::UdpInput::too_large)return 7;
            offset+=n;
        }
        if(parser.finish(emit)==m::UdpInput::malformed || received.size()!=1 || received[0]!=std::vector<std::uint8_t>{1,2,3})return 8;
        if(parser.feed({},emit)!=m::UdpInput::closed)return 9;
    }
    auto ignore=[](auto){};
    {m::UdpCapsules<8> parser;std::array<std::uint8_t,2> empty{0,0};if(parser.feed(empty,ignore)!=m::UdpInput::malformed)return 10;}
    {m::UdpCapsules<8> parser;std::array<std::uint8_t,3> truncated{0,2,0};(void)parser.feed(truncated,ignore);if(parser.finish(ignore)!=m::UdpInput::malformed)return 11;}
    {m::UdpCapsules<8> parser;std::vector<std::uint8_t> oversized{0};q::append_varint(oversized,65529);oversized.push_back(0);if(parser.feed(oversized,ignore)!=m::UdpInput::too_large || parser.feed({},ignore)!=m::UdpInput::too_large || parser.finish(ignore)!=m::UdpInput::too_large)return 12;}
    {m::UdpCapsules<8> parser;std::vector<std::uint8_t> unknown{0};q::append_varint(unknown,65529);unknown.push_back(2);if(parser.feed(unknown,ignore)==m::UdpInput::too_large)return 13;}
    // Verify lazy growth across 1024 -> 4096 -> 16384 for UdpCapsules and IpControlCapsules.
    {
        m::UdpCapsules<65527> parser;
        std::vector<std::uint8_t> big_payload(9000);
        for(std::size_t i=0;i<big_payload.size();++i) big_payload[i]=static_cast<std::uint8_t>(i*13u+5u);
        std::vector<std::uint8_t> cap;
        q::append_varint(cap,m::datagram_capsule_type);
        q::append_varint(cap,big_payload.size()+1);
        cap.push_back(0);
        cap.insert(cap.end(),big_payload.begin(),big_payload.end());
        std::vector<std::vector<std::uint8_t>> got;
        for(std::size_t off=0;off<cap.size();off+=333) {
            auto n=std::min<std::size_t>(333,cap.size()-off);
            auto st=parser.feed(std::span(cap).subspan(off,n),[&](auto b){got.emplace_back(b.begin(),b.end());});
            if(st==m::UdpInput::malformed || st==m::UdpInput::too_large) return 14;
        }
        if(got.size()!=1 || got[0]!=big_payload) return 15;
    }
    {
        m::IpControlCapsules<16384> ctrl(true);
        std::vector<std::uint8_t> body(5000);
        for(std::size_t i=0;i<body.size();++i) body[i]=static_cast<std::uint8_t>(i*7u+1u);
        std::vector<std::uint8_t> wire;
        // Unknown capsule skipped without allocation, followed by 5000-byte ADDRESS_ASSIGN growing 0 -> 256 -> 8192.
        q::append_varint(wire,0x29); q::append_varint(wire,64); wire.insert(wire.end(),64,0xaa);
        q::append_varint(wire,m::address_assign_capsule); q::append_varint(wire,body.size());
        wire.insert(wire.end(),body.begin(),body.end());
        std::vector<std::uint8_t> received;
        std::size_t off=0;
        while(off<wire.size()) {
            auto r=ctrl.feed(std::span(wire).subspan(off,std::min<std::size_t>(512,wire.size()-off)));
            off+=r.consumed;
            if(r.event==m::IpCapsuleEvent::complete) {
                if(r.type!=m::address_assign_capsule) return 16;
                received.assign(r.body.begin(),r.body.end());
            } else if(r.event!=m::IpCapsuleEvent::need_more) return 17;
        }
        if(received!=body) return 18;
    }
    std::println("CONNECT-UDP authorization lifetime, lazy Capsule growth, and boundaries passed");
}
