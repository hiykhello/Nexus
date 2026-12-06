import std;
import http2.client;
import http2.server_streams;
import nghttp2;
namespace h=http2;
namespace c = ::nghttp2;
struct Peer {
    std::vector<std::int32_t> opened;
    std::map<std::int32_t,h::StreamTicket> tickets;
    std::map<std::int32_t,std::vector<std::uint8_t>> request;
    struct PendingBody { std::vector<std::uint8_t> data; std::size_t offset = 0; };
    std::map<std::int32_t,PendingBody> pending_bodies;
    std::unique_ptr<h::ServerStreams> server;
    Peer(std::optional<std::uint32_t> max_streams = {}) {
        h::ClientLimits limits;
        limits.stream_window = 65535;
        limits.shared_bytes = 32 * 1024 * 1024;
        limits.library_bytes = 8 * 1024 * 1024;
        limits.max_body_chunk = 16384;
        limits.max_concurrent_streams = max_streams;
        auto result = h::ServerStreams::create(limits);
        if (!result) std::abort();
        server = std::move(*result);
    }
    auto drain_incoming() -> void {
        while (auto ticket = server->accept()) {
            opened.push_back(ticket->id);
            tickets.emplace(ticket->id, *ticket);
        }
        std::array<std::uint8_t, 4096> buf{};
        for (auto it = tickets.begin(); it != tickets.end();) {
            auto ticket = it->second;
            auto info = server->inspect(ticket);
            if (!info) { it = tickets.erase(it); continue; }
            for (;;) {
                auto got = server->pull(ticket, buf);
                if (!got || !*got || **got == 0) break;
                auto& dst = request[ticket.id];
                dst.insert(dst.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(**got));
            }
            if (auto pit = pending_bodies.find(ticket.id); pit != pending_bodies.end()) {
                auto consumed = server->tx_consumed(ticket);
                if (consumed && *consumed) {
                    auto& pb = pit->second;
                    auto rem = pb.data.size() - pb.offset;
                    auto chunk = std::min<std::size_t>(rem, 16384);
                    bool end = (pb.offset + chunk == pb.data.size());
                    auto ok = server->provide(ticket, {std::span(pb.data).subspan(pb.offset, chunk), end});
                    if (ok && *ok) {
                        pb.offset += chunk;
                        if (end) pending_bodies.erase(pit);
                    }
                }
            }
            ++it;
        }
    }
    auto respond_empty(std::int32_t id, unsigned status) -> bool {
        auto it = tickets.find(id);
        if (it == tickets.end()) return false;
        auto code = std::to_string(status);
        std::array<h::FieldView, 1> hdrs{{{":status", code}}};
        return server->respond(it->second, hdrs, true).has_value();
    }
    auto respond_body(std::int32_t id, unsigned status, std::span<std::byte const> body) -> bool {
        auto it = tickets.find(id);
        if (it == tickets.end()) return false;
        auto code = std::to_string(status);
        std::array<h::FieldView, 1> hdrs{{{":status", code}}};
        if (!server->respond(it->second, hdrs, false)) return false;
        std::vector<std::uint8_t> bytes(body.size());
        std::transform(body.begin(), body.end(), bytes.begin(), [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
        pending_bodies[id] = PendingBody{std::move(bytes), 0};
        drain_incoming();
        return true;
    }
};
static auto fields(std::string_view path="/machine/register",std::string_view method="POST") -> std::array<h::FieldView,5> {
    return {{{":method",method},{":scheme","https"},{":authority","control.example"},{":path",path},{"content-type","application/json"}}};
}
static auto require(bool condition,unsigned line) -> void { if (!condition) { std::println("HTTP2 client failed at {}",line); std::exit(1); } }
template<class Client> auto pump(Client& client,Peer& peer) -> std::size_t {
    std::array<std::uint8_t,137> wire{}; std::size_t total=0;
    for (unsigned turn=0;turn<100000;++turn) {
        peer.drain_incoming();
        std::size_t moved=0;
        for (unsigned pass=0;pass<2;++pass) {
            std::size_t count=0;
            if (pass) { auto result=peer.server->output(wire); require(result.has_value(),__LINE__); count=*result; }
            else { auto result=client.output(wire); require(result.has_value(),__LINE__); count=*result; }
            if (!count) continue;
            moved+=count;
            for (std::size_t offset=0;offset<count;) {
                auto part=std::min(std::size_t{7},count-offset);
                std::size_t accepted=0;
                if (pass) { auto result=client.receive(std::span(wire).subspan(offset,part)); require(result.has_value(),__LINE__); accepted=*result; }
                else { auto result=peer.server->receive(std::span(wire).subspan(offset,part)); require(result.has_value(),__LINE__); accepted=*result; }
                require(accepted && accepted<=part,__LINE__); offset+=accepted;
            }
            peer.drain_incoming();
        }
        total+=moved;
        if (!moved) return total;
    }
    require(false,__LINE__); return 0;
}
template<class Client> auto take(Client& client,h::StreamTicket ticket,std::uint8_t expected) -> std::size_t {
    auto bytes=client.peek(ticket); require(bytes.has_value(),__LINE__);
    require(std::ranges::all_of(*bytes,[expected](auto value) { return value==expected; }),__LINE__);
    auto size=bytes->size(); require(client.consume(ticket,size).has_value(),__LINE__); return size;
}
auto concurrent() -> void {
    h::ClientLimits limits; limits.stream_window=4096;
    auto made=h::Client::create(limits); require(made.has_value(),__LINE__); auto& client=**made; Peer peer;
    std::array<std::uint8_t,3> json{'{','}','\n'};
    auto map=client.submit(fields("/machine/map"),{json,true});
    auto registration=client.submit(fields(),{json,true});
    auto update=client.submit(fields("/machine/update"),{{},false});
    require(map && registration && update && map->id==1 && registration->id==3 && update->id==5,__LINE__);
    pump(client,peer); require(peer.opened.size()==3,__LINE__);
    require(client.tx_consumed(*map)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    require(client.provide(*update,{json,true})==std::expected<bool,h::ClientFailure>{true},__LINE__);
    pump(client,peer); require(peer.request[5]==std::vector<std::uint8_t>(json.begin(),json.end()),__LINE__);
    std::vector<std::byte> body(180000,std::byte{73}); std::array<std::byte,5> short_body{};
    require(peer.respond_body(map->id,200,body),__LINE__);
    require(peer.respond_body(registration->id,200,short_body),__LINE__);
    require(peer.respond_empty(update->id,204),__LINE__);
    pump(client,peer);
    auto response=client.response(*registration); require(response && response->status==200 && response->remote_end && response->closed,__LINE__);
    require(client.peek(*map) && client.peek(*map)->size()>0 && !client.response(*map)->remote_end,__LINE__);
    require(take(client,*registration,0)==5 && client.release(*registration)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    require(!client.response(*registration),__LINE__);
    auto renewed=client.submit(fields("/machine/register"),{json,true}); require(renewed && renewed->slot==registration->slot && renewed->generation>registration->generation,__LINE__);
    pump(client,peer); require(peer.respond_empty(renewed->id,200),__LINE__); pump(client,peer);
    require(client.response(*renewed)->remote_end,__LINE__);
    std::size_t received=0;
    for (unsigned turn=0;turn<1000;++turn) {
        received+=take(client,*map,73); pump(client,peer);
        if (client.response(*map)->remote_end && client.peek(*map)->empty()) break;
    }
    require(received==body.size() && client.response(*map)->closed,__LINE__);
    require(client.release(*map)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    require(client.release(*update)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    require(client.release(*renewed)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    std::println("HTTP2 client simultaneous Map/register/update, independent manual credit and slot reuse passed");
}
auto cancel_and_credit() -> void {
    h::ClientLimits limits; limits.stream_window=4096;
    auto made=h::Client::create(limits); require(made.has_value(),__LINE__); auto& client=**made; Peer peer;
    auto canceled=client.submit(fields(),{{},false}); require(canceled.has_value(),__LINE__);
    require(client.release(*canceled)==std::expected<bool,h::ClientFailure>{false},__LINE__);
    require(client.tx_consumed(*canceled)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    pump(client,peer); require(peer.opened.empty(),__LINE__);
    require(client.release(*canceled)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    auto map=client.submit(fields("/map")),other=client.submit(fields("/register")); require(map && other,__LINE__);
    pump(client,peer);
    std::vector<std::byte> body(200000,std::byte{7});
    require(peer.respond_body(map->id,200,body),__LINE__); pump(client,peer);
    require(!client.peek(*map)->empty(),__LINE__);
    require(client.reset(*map).has_value(),__LINE__); require(!*client.release(*map),__LINE__); pump(client,peer);
    require(client.response(*map)->failure && client.release(*map)==std::expected<bool,h::ClientFailure>{true},__LINE__);
    require(peer.respond_body(other->id,200,body),__LINE__); pump(client,peer);
    std::size_t total=0;
    for (unsigned turn=0;turn<1000;++turn) {
        total+=take(client,*other,7); pump(client,peer);
        if (client.response(*other)->remote_end && client.peek(*other)->empty()) break;
    }
    require(total==body.size() && client.response(*other)->closed,__LINE__);
    std::println("HTTP2 client pending-request cancellation and RST unread DATA credit preserve sibling progress");
}
auto shutdown() -> void {
    auto made=h::Client::create(); require(made.has_value(),__LINE__); auto& client=**made; Peer peer;
    auto first=client.submit(fields()),second=client.submit(fields()); require(first && second,__LINE__);
    pump(client,peer); require(peer.server->start_shutdown().has_value(),__LINE__); pump(client,peer);
    require(client.goaway() && !client.submit(fields()),__LINE__);
    require(peer.server->finish_shutdown().has_value(),__LINE__); pump(client,peer);
    require(client.goaway()->last_id==second->id,__LINE__);
    require(peer.respond_empty(first->id,200) && peer.respond_empty(second->id,200),__LINE__); pump(client,peer);
    require(client.response(*first)->closed && client.response(*second)->closed && client.goaway()->last_id==second->id,__LINE__);
    std::println("HTTP2 client GOAWAY rejects new streams while accepted streams drain");
}
auto high_concurrency_burst() -> void {
    h::ClientLimits limits;
    limits.stream_window = 65535;
    limits.shared_bytes = 32 * 1024 * 1024;
    limits.library_bytes = 8 * 1024 * 1024;
    auto made = h::Client::create(limits);
    require(made.has_value(), __LINE__);
    auto& client = **made;
    Peer peer(std::nullopt); // default 250 concurrent streams on server
    pump(client, peer);
    constexpr std::size_t kBurst = 128;
    std::vector<h::StreamTicket> tickets;
    tickets.reserve(kBurst);
    for (std::size_t i = 0; i < kBurst; ++i) {
        auto t = client.submit(fields("/burst"));
        require(t.has_value(), __LINE__);
        tickets.push_back(*t);
    }
    pump(client, peer);
    require(peer.opened.size() == kBurst, __LINE__);
    for (auto t : tickets) require(peer.respond_empty(t.id, 200), __LINE__);
    pump(client, peer);
    for (auto t : tickets) {
        require(client.response(t) && client.response(t)->closed, __LINE__);
        require(client.release(t) == std::expected<bool, h::ClientFailure>{true}, __LINE__);
    }
    auto after = client.submit(fields("/after-shrink"));
    require(after && after->slot == 0 && after->generation > 1, __LINE__);
    pump(client, peer);
    require(peer.respond_empty(after->id, 200), __LINE__);
    pump(client, peer);
    require(client.release(*after) == std::expected<bool, h::ClientFailure>{true}, __LINE__);
    std::println("HTTP2 dynamic 128-stream concurrent burst + shrink-after-burst passed");
}
auto main() -> int { concurrent(); cancel_and_credit(); shutdown(); high_concurrency_burst(); }
