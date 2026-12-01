import std;
import shadowsocks.udp_sessions;
import shadowsocks.udp_packet;
import shadowsocks.udp_replay;
namespace s=shadowsocks;
using namespace std::chrono_literals;
int main() {
    std::array<std::uint8_t,16> key{}; std::iota(key.begin(),key.end(),0);
    s::UdpPeer first{4,{127,0,0,1},1000}, second{4,{127,0,0,1},2000};
    auto t=std::chrono::steady_clock::time_point{};
    s::UdpPacket packet{{0,1,2,3,4,5,6,7},0,1000,{}, {1,127,0,0,1,0,80},{1}};
    {
        s::UdpServerSessions clock(1);
        if (!clock.expire(t,1000) || !clock.expire(t+1s,1001) ||
            clock.expire(t+1s,1000).error()!=s::UdpSessionError::time_reversed) return 71;
    }
    auto wire=[&] { return *s::encode_udp_packet(key,s::UdpDirection::client,packet,{}); };
    auto original=wire();
    s::UdpServerSessions sessions(1);
    auto accepted=sessions.receive(key,original,first,t,1000);
    if (!accepted || !accepted->new_session || accepted->source!=first || sessions.peer(packet.session_id)!=first || sessions.size()!=1) return 1;
    auto first_accepted=*accepted;
    s::UdpServerSessions other_owner(1);
    auto other_accepted=other_owner.receive(key,original,first,t,1000);
    if (!other_accepted || !sessions.current(*accepted) || !other_owner.current(*other_accepted) ||
        sessions.current(*other_accepted) || other_owner.current(*accepted)) return 53;
    if (sessions.receive(key,original,second,t+1s,1001).error()!=s::UdpSessionError::duplicate || sessions.peer(packet.session_id)!=first) return 2;
    packet.packet_id=1; packet.timestamp=1001; auto next=wire();
    auto forged=next; forged.back()^=1;
    if (sessions.receive(key,forged,second,t+1s,1001).error()!=s::UdpSessionError::packet || sessions.peer(packet.session_id)!=first) return 3;
    accepted=sessions.receive(key,next,second,t+1s,1001);
    if (!accepted || accepted->new_session || accepted->source!=second || first_accepted.source!=first ||
        sessions.peer(packet.session_id)!=second) return 4;
    packet.packet_id=5000; packet.timestamp=1001; auto forged_high=wire(); forged_high.back()^=1;
    if (sessions.receive(key,forged_high,first,t+1s,1001).error()!=s::UdpSessionError::packet) return 14;
    packet.packet_id=2; auto lower=wire();
    if (!sessions.receive(key,lower,second,t+1s,1001)) return 15;
    packet.session_id[0]=8; packet.packet_id=0; auto other=wire();
    if (sessions.receive(key,other,first,t+1s,1001).error()!=s::UdpSessionError::full) return 5;
    auto expired=sessions.expire(t+62s,1062);
    if (!expired || !expired->empty() || sessions.size()!=1) return 6;
    if (sessions.expire(t+63s,1001).error()!=s::UdpSessionError::time_reversed || sessions.size()!=1) return 7;
    expired=sessions.expire(t+63s,1063);
    if (!expired || expired->size()!=1 || (*expired)[0][0]!=0 || sessions.size()!=0) return 8;
    packet.timestamp=1063; other=wire();
    if (!sessions.receive(key,other,first,t+63s,1063) || sessions.size()!=1) return 9;
    packet.packet_id=2000; packet.timestamp=1064;
    auto high=wire();
    if (!sessions.receive(key,high,second,t+64s,1064)) return 10;
    packet.packet_id=0; auto old=wire();
    if (sessions.receive(key,old,first,t+64s,1064).error()!=s::UdpSessionError::too_old || sessions.peer(packet.session_id)!=second) return 11;
    auto badpeer=first; badpeer.address[5]=1;
    if (sessions.receive(key,high,badpeer,t+64s,1064).error()!=s::UdpSessionError::invalid_peer) return 12;
    if (sessions.expire(t+63s,1064).error()!=s::UdpSessionError::time_reversed) return 13;
    // Separate response lifecycle: rebinding, nonce consumption on failure,
    // outbound activity and new server ID after session expiry.
    s::UdpServerSessions replies(2);
    packet.session_id={0,1,2,3,4,5,6,7}; packet.packet_id=0; packet.timestamp=2000;
    auto request=wire();
    if (!replies.receive(key,request,first,t,2000)) return 16;
    auto make_reply=[&](auto now, std::uint64_t wall, auto const& address) {
        return replies.response(key,packet.session_id,address,packet.payload,{},now,wall);
    };
    auto one=make_reply(t+1s,2001,packet.address);
    if (!one || one->peer!=first) return 17;
    auto decoded=s::decode_udp_packet(key,s::UdpDirection::server,one->wire,2001,packet.session_id);
    if (!decoded || decoded->packet_id!=0 || decoded->session_id==packet.session_id || decoded->payload!=packet.payload) return 18;
    auto server_id=decoded->session_id;
    auto client_id=packet.session_id;
    packet.session_id=server_id; packet.packet_id=0; packet.timestamp=2001;
    if (replies.receive(key,wire(),first,t+1s,2001).error()!=s::UdpSessionError::session_id_conflict) return 69;
    packet.session_id=client_id;
    packet.packet_id=1; packet.timestamp=2002;
    if (!replies.receive(key,wire(),second,t+2s,2002)) return 19;
    std::vector<std::uint8_t> bad_address{0};
    if (make_reply(t+3s,2003,bad_address).error()!=s::UdpSessionError::packet) return 20;
    auto two=make_reply(t+4s,2004,packet.address);
    if (!two || two->peer!=second) return 21;
    decoded=s::decode_udp_packet(key,s::UdpDirection::server,two->wire,2004,packet.session_id);
    if (!decoded || decoded->packet_id!=2 || decoded->session_id!=server_id) return 22;
    auto active=replies.expire(t+65s,2065);
    if (!active || !active->empty()) return 23;
    active=replies.expire(t+66s,2066);
    if (!active || active->size()!=1) return 24;
    packet.session_id=server_id; packet.packet_id=0; packet.timestamp=2066;
    if (replies.receive(key,wire(),first,t+66s,2066).error()!=s::UdpSessionError::session_id_conflict) return 70;
    packet.session_id=client_id;
    if (make_reply(t+66s,2066,packet.address).error()!=s::UdpSessionError::missing) return 25;
    packet.packet_id=0; packet.timestamp=2066;
    if (!replies.receive(key,wire(),first,t+66s,2066)) return 26;
    auto three=make_reply(t+66s,2066,packet.address);
    if (!three) return 27;
    decoded=s::decode_udp_packet(key,s::UdpDirection::server,three->wire,2066,packet.session_id);
    if (!decoded || decoded->packet_id!=0 || decoded->session_id==server_id) return 28;
    // A failed authentication cannot bind the owner; after binding, even a
    // fully authenticated packet under another key cannot change its state.
    s::UdpServerSessions keys(2);
    std::array<std::uint8_t,16> other_key{}; other_key.fill(0xa5);
    packet.packet_id=0; packet.timestamp=3000; packet.session_id={1,1,1,1,1,1,1,1};
    auto first_wire=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{});
    auto corrupt=first_wire; corrupt.back()^=1;
    if (keys.receive(key,corrupt,first,t,3000).error()!=s::UdpSessionError::packet) return 29;
    auto other_wire=*s::encode_udp_packet(other_key,s::UdpDirection::client,packet,{});
    if (!keys.receive(other_key,other_wire,first,t,3000)) return 30;
    packet.packet_id=1; auto changed=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{});
    if (keys.receive(key,changed,second,t+1s,3001).error()!=s::UdpSessionError::key_mismatch || keys.peer(packet.session_id)!=first) return 31;
    if (keys.response(key,packet.session_id,packet.address,packet.payload,{},t+1s,3001).error()!=s::UdpSessionError::key_mismatch) return 32;
    auto valid_other=*s::encode_udp_packet(other_key,s::UdpDirection::client,packet,{});
    if (!keys.receive(other_key,valid_other,second,t+1s,3001) || keys.peer(packet.session_id)!=second) return 33;

    std::println("SS-2022 UDP server sessions passed");
}
