import std;
import snell.record;
import snell.kdf;
import snell.cipher;
import snell.async_record;
import snell.owner;
import snell.client_start;
import snell.client_owner;
import snell.server_reply;
import config;
import relay;
import rules;
import capy;
import corosio;
namespace s=snell;namespace io = ::corosio;
using namespace std::chrono_literals;
struct Socket {
    capy::async_event wait_cancel;s::Bytes input,output;std::size_t offset=0;bool canceled=false,block=false,waiting=false;
    explicit Socket(io::io_context&){}
    auto cancel() noexcept ->void {canceled=true;wait_cancel.set();}
    auto read_some(capy::mutable_buffer b)->capy::task<capy::results<std::size_t>> {
        auto n=std::min(b.size(),input.size()-offset);if(n)std::memcpy(b.data(),input.data()+offset,n);offset+=n;
        co_return capy::results<std::size_t>{std::error_code{},n};
    }
    auto write_some(capy::const_buffer b)->capy::task<capy::results<std::size_t>> {
        if(block){waiting=true;auto [ec]=co_await wait_cancel.wait();waiting=false;
            if(ec || canceled)co_return capy::results<std::size_t>{ec ? ec : std::make_error_code(std::errc::operation_canceled),0};}
        auto const* p=static_cast<std::uint8_t const*>(b.data());
        output.insert(output.end(),p,p+b.size());
        co_return capy::results<std::size_t>{std::error_code{},b.size()};
    }
};
using Token=s::ClientReuse<Socket>;using Stream=s::ClientStream<Socket>;
static auto reply(Socket& socket,s::View psk)->bool {
    std::array<std::uint8_t,16> salt{};auto key=s::Key::derive(psk,salt);if(!key)return false;
    s::Record<s::Cipher> writer{s::Cipher(std::move(*key))};std::array<std::uint8_t,2> first{0,'x'};
    auto data=writer.encode(first,{}),eof=writer.encode({},{});if(!data||!eof)return false;
    socket.input.assign(salt.begin(),salt.end());socket.input.insert(socket.input.end(),data->begin(),data->end());socket.input.insert(socket.input.end(),eof->begin(),eof->end());return true;
}
static auto complete(Socket& socket,s::ClientOwner const& owner)->capy::task<std::optional<Token>> {
    auto deadline=std::chrono::steady_clock::now()+2s;auto writer=co_await owner.start(socket,s::Request{5,{},"example.org",443},{},deadline);if(!writer)co_return std::nullopt;
    Stream stream(socket,owner,std::move(*writer));std::array<std::uint8_t,1> out{};
    if(!co_await stream.close_output(deadline))co_return std::nullopt;
    auto first=co_await stream.read(out,deadline);if(!first||*first!=1||out[0]!='x')co_return std::nullopt;
    auto eof=co_await stream.read(out,deadline);if(!eof||*eof)co_return std::nullopt;co_return stream.finish();
}
auto verify(io::io_context& context,bool& success)->capy::task<> {
    std::string psk="nexus-snell-test";auto bytes=s::Bytes(psk.begin(),psk.end());
    auto make_owner=[&](){return s::Credential::create(bytes,std::nullopt);};
    auto credential=make_owner(),other_credential=make_owner();if(!credential||!other_credential)co_return;
    s::ClientOwner owner(std::move(*credential)),other(std::move(*other_credential));auto deadline=std::chrono::steady_clock::now()+2s;
    {
        Socket first(context),second(context);if(!reply(first,bytes)||!reply(second,bytes))co_return;
        auto one=co_await complete(first,owner);auto two=co_await complete(second,owner);if(!one||!two)co_return;
        *one=std::move(*one);if(first.canceled||second.canceled||!one->can_resume(first,owner))co_return;
        *one=std::move(*two);if(!first.canceled||second.canceled||!one->can_resume(second,owner)||two->can_resume(second,owner))co_return;
        *two=std::move(*one);one.reset();if(second.canceled||!two->can_resume(second,owner))co_return;
        two.reset();if(!second.canceled)co_return;
    }
    {
        Socket socket(context);if(!reply(socket,bytes))co_return;auto token=co_await complete(socket,owner);if(!token)co_return;
        {auto abandoned=owner.resume_start(socket,std::move(*token),s::Request{5,{},"example.org",443},deadline);}
        token.reset();if(!socket.canceled)co_return;
    }
    for(bool wrong_owner:{false,true}){
        Socket socket(context),wrong_socket(context);if(!reply(socket,bytes))co_return;auto token=co_await complete(socket,owner);if(!token)co_return;
        auto& selected=wrong_owner?socket:wrong_socket;auto& chosen=wrong_owner?other:owner;
        auto result=co_await chosen.resume_start(selected,std::move(*token),s::Request{5,{},"example.org",443},deadline);token.reset();
        if(result||result.error()!=s::IoError::state||!socket.canceled||wrong_socket.canceled)co_return;
    }
    {
        Socket socket(context);if(!reply(socket,bytes))co_return;auto token=co_await complete(socket,owner);if(!token)co_return;
        auto result=co_await owner.resume_start(socket,std::move(*token),s::Request{5,{},"example.org",443},deadline);token.reset();if(!result||socket.canceled)co_return;
        {auto abandoned=std::move(*result);}if(!socket.canceled)co_return;
    }
    {
        Socket socket(context);if(!reply(socket,bytes))co_return;auto token=co_await complete(socket,owner);if(!token)co_return;
        std::unique_ptr<Stream> stream;
        {auto result=co_await owner.resume_start(socket,std::move(*token),s::Request{5,{},"example.org",443},deadline);token.reset();if(!result)co_return;
            stream=Stream::resume(socket,owner,std::move(*result));}
        if(!stream||socket.canceled)co_return;
        stream->cancel();if(!socket.canceled)co_return;
    }
    {
        Socket socket(context);if(!reply(socket,bytes))co_return;auto token=co_await complete(socket,owner);if(!token)co_return;socket.block=true;
        std::stop_source stop;bool done=false,failed=false;
        capy::run_async(context.get_executor(),stop.get_token(),[&](auto){done=true;},[&](std::exception_ptr){failed=true;done=true;})(
            owner.resume_start(socket,std::move(*token),s::Request{5,{},"example.org",443},deadline));token.reset();
        (void)co_await io::delay(20ms);bool suspended=socket.waiting&&!socket.canceled;stop.request_stop();
        for(int i=0;i<100&&!done;++i)(void)co_await io::delay(5ms);
        if(!done){socket.cancel();for(int i=0;i<100&&!done;++i)(void)co_await io::delay(5ms);}
        if(!done||failed||!suspended||!socket.canceled)co_return;
    }
    {
        // Initial dial error reply (0x02) surfaces as RemoteError on ClientStream.
        Socket server_sock(context), client_sock(context);
        auto sw = co_await s::server_error_reply(server_sock, bytes, 5, "connection refused", deadline);
        if (!sw) co_return;
        client_sock.input = server_sock.output;
        auto cw = co_await owner.start(client_sock, s::Request{5, {}, "bad.example", 443}, {}, deadline);
        if (!cw) co_return;
        Stream stream(client_sock, owner, std::move(*cw));
        std::array<std::uint8_t, 8> buf{};
        auto r = co_await stream.read(buf, deadline);
        if (r || !stream.reply_error() || !std::holds_alternative<s::RemoteError>(*stream.reply_error())) co_return;
        auto const& re = std::get<s::RemoteError>(*stream.reply_error());
        if (re.code != 5 || re.message != "connection refused") co_return;
    }
    {
        // Reused connection dial error reply (0x02) surfaces as RemoteError on resumed ClientStream.
        Socket server_sock(context), client_sock(context);
        auto sw = co_await s::server_reply(server_sock, bytes, deadline);
        if (!sw || !co_await s::send_record(server_sock, *sw, s::Bytes{'x'}, {}, deadline) ||
            !co_await s::send_record(server_sock, *sw, {}, {}, deadline) || !sw->resume()) co_return;
        auto err_payload = s::encode_error_reply(4, "host unreachable");
        if (!co_await s::send_record(server_sock, *sw, err_payload, {}, deadline)) co_return;
        client_sock.input = server_sock.output;
        auto token = co_await complete(client_sock, owner);
        if (!token) co_return;
        auto resumed = co_await owner.resume_start(client_sock, std::move(*token), s::Request{5, {}, "bad2.example", 443}, deadline);
        token.reset();
        if (!resumed) co_return;
        auto stream = Stream::resume(client_sock, owner, std::move(*resumed));
        if (!stream) co_return;
        std::array<std::uint8_t, 8> buf{};
        auto r = co_await stream->read(buf, deadline);
        if (r || !stream->reply_error() || !std::holds_alternative<s::RemoteError>(*stream->reply_error())) co_return;
        auto const& re = std::get<s::RemoteError>(*stream->reply_error());
        if (re.code != 4 || re.message != "host unreachable") co_return;
    }
    success=true;
}

auto test_snell_inbound_errors(bool uring) -> bool {
    // Real loopback Snell inbound: dial timeout delivers encrypted 0x02 RemoteError, and reject-drop closes silently.
    std::string const psk = "0123456789abcdef0123456789abcdef";
    s::Bytes key(psk.begin(), psk.end());
    auto cred = s::Credential::create(key, {});
    if (!cred) return false;
    s::ClientOwner owner(std::move(*cred));
    auto psk_path = std::filesystem::temp_directory_path() /
        ("nexus-snell-psk-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct RemoveFile { std::filesystem::path p; ~RemoveFile() { std::error_code ec; std::filesystem::remove(p, ec); } } rm{psk_path};
    { std::ofstream out(psk_path, std::ios::binary); out << psk; }
    std::filesystem::permissions(psk_path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);

    auto io_ctx = io::make_io_context(uring);
    auto srv = relay::Server::create_shared(io_ctx);
    if (!srv) return false;
    relay::DnsRouting dns_cfg{};
    dns_cfg.servers.push_back(relay::DnsServer{}); // port=0 enables local resolver so IP literal 127.0.0.1 resolves immediately
    if (!(*srv)->set_dns_routing(std::move(dns_cfg))) return false;
    auto reg = relay::create_snell_replay_registry();
    config::SnellInbound snell_in{};
    snell_in.psk_file = psk_path.string();
    snell_in.version = 5;
    snell_in.replay_window_seconds = 60;
    if (!(*srv)->prepare_snell_inbound(snell_in, reg)) return false;

    io::tcp_acceptor silent_acc(io_ctx);
    if (silent_acc.open() || silent_acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || silent_acc.listen()) return false;
    auto const silent_port = silent_acc.local_endpoint().port();

    config::TcpProxyOutbound slow_socks{};
    slow_socks.protocol = config::TcpProxyProtocol::socks5;
    slow_socks.host = "127.0.0.1";
    slow_socks.port = silent_port;
    slow_socks.connect_timeout_ms = 120;
    auto ob_idx = (*srv)->add_tcp_proxy(slow_socks);
    if (!ob_idx) return false;
    std::array<rules::ProgramRule, 2> prules{{
        rules::ProgramRule{rules::RuleSet{{rules::Rule{"ip-cidr", "192.0.2.2/32", {}}}, 2},
            rules::ProgramAction{.kind = rules::ProgramActionKind::reject, .reject_method = rules::RejectMethod::drop, .reject_no_drop = false}},
        rules::ProgramRule{rules::RuleSet{{rules::Rule{"ip-cidr", "192.0.2.1/32", {}}}, 2},
            rules::ProgramAction{.kind = rules::ProgramActionKind::route, .outbound = *ob_idx, .connect_timeout_ms = 120}},
    }};
    if (!(*srv)->set_ordered_tcp(prules, 0, 50, true, false)) return false;
    auto listen_port = (*srv)->start(0, relay::Inbound::snell, 1, false, std::array<std::uint8_t, 16>{127, 0, 0, 1});
    if (!listen_port) return false;
    struct StopServer { relay::Server* s; ~StopServer() { if (s) s->stop(); } } stop_srv{srv->get()};

    bool silent_done = false, silent_accepted = false, client_done = false, ok = false;
    auto hold_silent = [&]() -> capy::task<> {
        io::tcp_socket sock(io_ctx);
        auto [aec] = co_await io::timeout(silent_acc.accept(sock), std::chrono::steady_clock::now() + 2s);
        if (!aec) {
            silent_accepted = true;
            // Keep reading and staying silent until the client closes or 500ms elapses, so the 120ms dial timeout truly fires.
            auto hold_until = std::chrono::steady_clock::now() + 500ms;
            std::array<std::uint8_t, 64> drain{};
            while (std::chrono::steady_clock::now() < hold_until) {
                auto [rec, rn] = co_await io::timeout(sock.read_some(capy::mutable_buffer(drain.data(), drain.size())), hold_until);
                if (rec || rn == 0) break;
            }
            sock.close();
        }
        silent_done = true;
    };
    auto run_clients = [&]() -> capy::task<> {
        // (a) Dial timeout -> real encrypted 0x02 RemoteError reaches Snell client AFTER the 120ms dial deadline (not instant EOF)!
        {
            io::tcp_socket cli(io_ctx);
            if (cli.open()) co_return;
            auto started = std::chrono::steady_clock::now();
            auto dl = started + 3s;
            auto [cec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), *listen_port)), dl);
            if (cec) co_return;
            auto cw = co_await owner.start(cli, s::Request{5, {}, "192.0.2.1", 443}, {}, dl);
            if (!cw) co_return;
            s::ClientStream<io::tcp_socket> cs(cli, owner, std::move(*cw));
            std::array<std::uint8_t, 16> rx{};
            auto rd = co_await cs.read(rx, dl);
            auto elapsed = std::chrono::steady_clock::now() - started;
            cli.close();
            if (rd || elapsed < 100ms || !cs.reply_error() || !std::holds_alternative<s::RemoteError>(*cs.reply_error())) co_return;
        }
        // (b) Reject-drop -> server closes silently without emitting any encrypted 0x02 error reply!
        {
            io::tcp_socket cli(io_ctx);
            if (cli.open()) co_return;
            auto started = std::chrono::steady_clock::now();
            auto dl = started + 3s;
            auto [cec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), *listen_port)), dl);
            if (cec) co_return;
            auto cw = co_await owner.start(cli, s::Request{5, {}, "192.0.2.2", 443}, {}, dl);
            if (!cw) co_return;
            std::array<std::uint8_t, 32> raw{};
            auto [rec, rn] = co_await io::timeout(cli.read_some(capy::mutable_buffer(raw.data(), raw.size())), dl);
            cli.close();
            if (rn != 0 || !rec || (std::chrono::steady_clock::now() - started) > 2s) co_return;
        }
        ok = true;
    };
    capy::run_async(io_ctx.get_executor(), [&] { silent_done = true; }, [&](std::exception_ptr) { silent_done = true; })(hold_silent());
    capy::run_async(io_ctx.get_executor(), [&] { client_done = true; silent_acc.close(); },
        [&](std::exception_ptr) { client_done = true; silent_acc.close(); })(run_clients());
    for (int i = 0; i < 400 && (!client_done || !silent_done); ++i)
        (void)io_ctx.run_for(10ms);
    if (!silent_done) { silent_acc.close(); for (int i = 0; i < 50 && !silent_done; ++i) (void)io_ctx.run_for(10ms); }
    return client_done && silent_done && silent_accepted && ok;
}

int main(int argc,char** argv){bool uring=argc>1&&std::string_view(argv[1])=="uring";if(uring&&!io::has_uring)return 77;
    auto context=io::make_io_context(uring);bool success=false,done=false;
    capy::run_async(context.get_executor(),[&]{done=true;},[&](std::exception_ptr){done=true;})(verify(context,success));
    context.run_for(4s);if(!done||!success)return 1;
    if(!test_snell_inbound_errors(uring))return 1;
    std::println("Snell reuse token ownership and cancellation passed");return 0;}
