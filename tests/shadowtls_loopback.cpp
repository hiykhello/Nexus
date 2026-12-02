#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/when_all.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
import std;
import crypto;
import shadowtls.v3;
import shadowtls.stream;
import tls.profiles;
import tls.fingerprint;
import tls.hello;
import tls.server_hello;
import tls.handshake;
import tls.server_keys;
import tls.server_flight;
import tls.server_credential;
import tls.server_handshake_io;
import tls.corosio_server_handshake;
import tls.client_handshake_io;
import tls.corosio_client;
import capy;
import corosio;

namespace io = ::corosio;
namespace stls = shadowtls;
using Clock = std::chrono::steady_clock;

namespace {
    struct TempCertDir {
        std::filesystem::path dir;
        std::string cert_file;
        std::string key_file;
        TempCertDir(std::filesystem::path d, std::string c, std::string k)
            : dir(std::move(d)), cert_file(std::move(c)), key_file(std::move(k)) {}
        TempCertDir(TempCertDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert_file(std::move(o.cert_file)), key_file(std::move(o.key_file)) {}
        TempCertDir& operator=(TempCertDir&&) = delete;
        ~TempCertDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp_cert() -> std::optional<TempCertDir> {
        auto dir = std::filesystem::temp_directory_path() /
                   ("nexus-stls-loopback-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempCertDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key_file, out.cert_file);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        return out;
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto read_bytes(std::string const& path) -> ::crypto::Bytes {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }
}

auto main() -> int {
    auto tmp = make_temp_cert();
    if (!tmp) return 1;
    auto cert = read_bytes(tmp->cert_file);
    auto key = read_bytes(tmp->key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert, key);
    ::crypto::cleanse(key);
    if (!cred) return 2;

    io::io_context ctx;
    io::tcp_acceptor cover_acc(ctx), stls_acc(ctx);
    if (cover_acc.open() || cover_acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || cover_acc.listen())
        return 3;
    if (stls_acc.open() || stls_acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || stls_acc.listen())
        return 4;
    auto cover_port = cover_acc.local_endpoint().port();
    auto stls_port = stls_acc.local_endpoint().port();

    auto serve_cover = [&]() -> capy::task<> {
        for (int i = 0; i < 2; ++i) {
            auto [ec, sock] = co_await cover_acc.accept();
            if (ec) co_return;
            auto copy = cred->clone();
            if (!copy) co_return;
            auto hs = tls::ServerHandshakeIo::create(std::move(*copy), now_ms(), now_ms() + 5000);
            if (!hs) co_return;
            auto res = co_await tls::detail::server_handshake(sock, *hs);
            if (res) {
                std::array<std::uint8_t, 64> hold{};
                (void)co_await io::timeout(sock.read_some(capy::mutable_buffer(hold.data(), hold.size())), Clock::now() + std::chrono::milliseconds(50));
            }
            sock.close();
        }
    };

    auto serve_stls = [&]() -> capy::task<> {
        std::array<std::string, 1> passwords{"shadowtls-secret"};
        std::array<std::string_view, 1> pass_views{passwords[0]};
        for (int i = 0; i < 2; ++i) {
            auto [ec, client] = co_await stls_acc.accept();
            if (ec) co_return;
            auto deadline = Clock::now() + std::chrono::seconds(5);
            stls::TlsRecordReader reader;
            std::array<std::uint8_t, 16640> rx{};
            std::vector<std::uint8_t> first_rec, leftover;
            while (first_rec.empty()) {
                auto [rec_ec, n] = co_await io::timeout(client.read_some(capy::mutable_buffer(rx.data(), rx.size())), deadline);
                if (rec_ec || !n) break;
                auto step = reader.feed(std::span(rx).first(n));
                if (step.status == stls::RecordStatus::complete) {
                    first_rec.assign(step.record.begin(), step.record.end());
                    leftover.assign(rx.begin() + static_cast<std::ptrdiff_t>(step.consumed), rx.begin() + static_cast<std::ptrdiff_t>(n));
                    reader.consume();
                } else if (step.status != stls::RecordStatus::incomplete) break;
            }
            io::tcp_socket hs_sock(ctx);
            bool connected = !first_rec.empty() && !hs_sock.open();
            if (connected) {
                auto [hs_ec] = co_await io::timeout(hs_sock.connect(io::endpoint(io::ipv4_address::loopback(), cover_port)), deadline);
                connected = !hs_ec;
            }
            if (!connected) {
                client.close();
                continue;
            }
            auto matched = stls::verify_client_hello(first_rec, pass_views);
            if (!matched) {
                co_await stls::relay_plain_tls(client, hs_sock, first_rec, leftover, deadline);
                hs_sock.close();
                client.close();
                continue;
            }
            auto session = co_await stls::handshake_server(client, hs_sock, passwords, first_rec, leftover, *matched, deadline, true);
            hs_sock.close();
            if (session) {
                stls::VerifiedSocket<io::tcp_socket> vs(client, std::move(session->stream),
                                                        std::move(session->unread_wire), std::move(session->initial_payload));
                std::array<std::uint8_t, 256> buf{};
                for (;;) {
                    auto got = co_await vs.read(buf, deadline);
                    if (!got || !*got) break;
                    if (!co_await vs.send(std::span(buf).first(*got), deadline)) break;
                }
                (void)co_await vs.close_output(deadline);
            }
            client.close();
        }
    };

    int result = 0;
    bool completed = false;
    auto run_clients = [&]() -> capy::task<> {
        auto deadline = Clock::now() + std::chrono::seconds(5);
        auto vtime = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        constexpr std::array<std::string_view, 1> alpn{"h2"};
        auto prof = tls::ClientProfile::load("localhost", tmp->cert_file, 0x001d, false, alpn);
        if (!prof) { result = 10; co_return; }

        // 1. Authenticated ShadowTLS v3 client with uTLS Chrome preset
        {
            io::tcp_socket cli(ctx);
            if (cli.open()) { result = 11; co_return; }
            auto [ec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), stls_port)), deadline);
            if (ec) { result = 12; co_return; }
            auto hs = co_await stls::handshake_client(cli, *prof, tls::Fingerprint::chrome, "shadowtls-secret", deadline, vtime, true);
            if (!hs) { std::println("stls client hs err: {}", hs.error()); result = 13; co_return; }
            stls::VerifiedSocket<io::tcp_socket> vs(cli, std::move(hs->stream), std::move(hs->unread_wire));
            std::string_view msg = "hello-shadowtls-v3";
            if (!co_await vs.send(as_u8(msg), deadline)) { result = 14; co_return; }
            std::array<std::uint8_t, 64> rx{};
            auto got = co_await vs.read(rx, deadline);
            if (!got || std::string_view(reinterpret_cast<char const*>(rx.data()), *got) != msg) {
                result = 15; co_return;
            }
            (void)co_await vs.close_output(deadline);
            auto eof = co_await vs.read(rx, deadline);
            if (!eof || *eof != 0) { result = 16; co_return; }
            cli.close();
        }

        // 2. Unauthenticated plain TLS 1.3 client fallback to handshake cover server
        {
            io::tcp_socket cli(ctx);
            if (cli.open()) { result = 17; co_return; }
            auto [ec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), stls_port)), deadline);
            if (ec) { result = 18; co_return; }
            auto hello = tls::make_fingerprint_hello(std::string_view("localhost"), alpn,
                tls::make_profile_fingerprint_config(tls::Fingerprint::firefox, 0x001d, false, tls::HandshakeTransport::tcp));
            if (!hello) { result = 19; co_return; }
            std::string_view host = "localhost";
            auto cs = tls::ClientSessionHandshake::create(
                std::move(hello->hello), hello->initial_groups(), prof->anchors, tls::PeerNameKind::dns,
                as_u8(host), vtime);
            if (!cs) { result = 20; co_return; }
            auto cio = tls::ClientHandshakeIo::create(std::move(*cs), now_ms(), now_ms() + 5000);
            if (!cio) { result = 21; co_return; }
            auto res = co_await tls::detail::corosio_handshake(cli, *cio);
            if (!res) { result = 22; co_return; }
            cli.close();
        }
        cover_acc.close();
        stls_acc.close();

        // Helper: build a stamped ShadowTLS v3 ClientHello TLS record and a minimal TLS 1.3 ServerHello/HRR record.
        auto make_stamped_ch = [](std::string_view pass, std::uint8_t seed) {
            std::vector<std::uint8_t> body{stls::tls_handshake_client_hello, 0, 0, 0, 0x03, 0x03};
            for (std::uint8_t i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(seed + i));
            body.push_back(32); body.resize(body.size() + 32, 0);
            body.insert(body.end(), {0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00});
            std::size_t hs_len = body.size() - 4;
            body[1] = static_cast<std::uint8_t>(hs_len >> 16); body[2] = static_cast<std::uint8_t>(hs_len >> 8); body[3] = static_cast<std::uint8_t>(hs_len);
            std::array<std::uint8_t, 28> r28{};
            for (std::uint8_t i = 0; i < 28; ++i) r28[i] = static_cast<std::uint8_t>(seed + 1 + i);
            (void)stls::stamp_client_hello_session_id(pass, body, r28);
            std::vector<std::uint8_t> rec{stls::tls_record_handshake, 0x03, 0x01,
                static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
            rec.insert(rec.end(), body.begin(), body.end());
            return rec;
        };
        auto make_sh13 = [](std::span<std::uint8_t const, 32> rnd) {
            std::vector<std::uint8_t> rec{stls::tls_record_handshake, 0x03, 0x03, 0x00, 90,
                stls::tls_handshake_server_hello, 0x00, 0x00, 86, 0x03, 0x03};
            rec.insert(rec.end(), rnd.begin(), rnd.end());
            rec.insert(rec.end(), {0x00, 0x13, 0x01, 0x00, 0x00, 46, 0x00, 43, 0x00, 0x02, 0x03, 0x04,
                0x00, 51, 0x00, 36, 0x00, 0x1d, 0x00, 32});
            rec.resize(rec.size() + 32, 0x42);
            return rec;
        };
        auto send_all = [](io::tcp_socket& sock, std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            std::size_t off = 0;
            while (off < bytes.size()) {
                auto [ec, wn] = co_await sock.write_some(capy::const_buffer(bytes.data() + off, bytes.size() - off));
                if (ec || !wn) co_return false;
                off += wn;
            }
            co_return true;
        };

        // 3. Handshake server malformed record after ServerHello aborts handshake_server even while client holds open.
        {
            io::tcp_acceptor bad_cover(ctx), bad_stls(ctx);
            if (bad_cover.open() || bad_cover.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || bad_cover.listen() ||
                bad_stls.open() || bad_stls.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || bad_stls.listen()) {
                result = 23; co_return;
            }
            auto bc_port = bad_cover.local_endpoint().port();
            auto bs_port = bad_stls.local_endpoint().port();
            auto t0 = Clock::now();
            bool server_aborted_malformed = false;
            std::array<std::uint8_t, 32> sr{};
            for (std::uint8_t i = 0; i < 32; ++i) sr[i] = static_cast<std::uint8_t>(0x30 + i);
            auto run_bad_cover = [&]() -> capy::task<capy::results<>> {
                auto [ec, sock] = co_await bad_cover.accept();
                if (ec) co_return capy::results<>{};
                std::array<std::uint8_t, 2048> rx{};
                (void)co_await io::timeout(sock.read_some(capy::mutable_buffer(rx.data(), rx.size())), Clock::now() + std::chrono::seconds(2));
                auto resp = make_sh13(sr);
                resp.insert(resp.end(), {stls::tls_record_application_data, 0x03, 0x03, 0x7f, 0xff, 0x00});
                (void)co_await send_all(sock, resp);
                std::array<std::uint8_t, 16> hold{};
                (void)co_await io::timeout(sock.read_some(capy::mutable_buffer(hold.data(), hold.size())), Clock::now() + std::chrono::seconds(2));
                sock.close();
                co_return capy::results<>{};
            };
            auto run_bad_stls = [&]() -> capy::task<capy::results<>> {
                std::array<std::string, 1> pw{"shadowtls-secret"};
                std::array<std::string_view, 1> pwv{pw[0]};
                auto [ec, client] = co_await bad_stls.accept();
                if (ec) co_return capy::results<>{};
                auto dl = Clock::now() + std::chrono::seconds(5);
                stls::TlsRecordReader reader;
                std::array<std::uint8_t, 4096> rx{};
                std::vector<std::uint8_t> first_rec, leftover;
                while (first_rec.empty()) {
                    auto [rec_ec, n] = co_await io::timeout(client.read_some(capy::mutable_buffer(rx.data(), rx.size())), dl);
                    if (rec_ec || !n) break;
                    auto step = reader.feed(std::span(rx).first(n));
                    if (step.status == stls::RecordStatus::complete) {
                        first_rec.assign(step.record.begin(), step.record.end());
                        leftover.assign(rx.begin() + static_cast<std::ptrdiff_t>(step.consumed), rx.begin() + static_cast<std::ptrdiff_t>(n));
                        reader.consume();
                    } else if (step.status != stls::RecordStatus::incomplete) break;
                }
                io::tcp_socket hs_sock(ctx);
                if (!first_rec.empty() && !hs_sock.open()) {
                    auto [hec] = co_await io::timeout(hs_sock.connect(io::endpoint(io::ipv4_address::loopback(), bc_port)), dl);
                    auto matched = !hec ? stls::verify_client_hello(first_rec, pwv) : std::nullopt;
                    if (matched) {
                        auto sess = co_await stls::handshake_server(client, hs_sock, pw, first_rec, leftover, *matched, dl, true);
                        auto elapsed = Clock::now() - t0;
                        server_aborted_malformed = !sess && sess.error().find("malformed") != std::string::npos &&
                                                   elapsed < std::chrono::milliseconds(1500);
                    }
                }
                hs_sock.close();
                client.close();
                co_return capy::results<>{};
            };
            // Authenticated raw peer sends valid stamped CH and HOLDS OPEN (never EOFs first).
            auto run_bad_client = [&]() -> capy::task<capy::results<>> {
                io::tcp_socket cli(ctx);
                if (cli.open()) co_return capy::results<>{};
                auto dl = Clock::now() + std::chrono::seconds(3);
                auto [ec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), bs_port)), dl);
                if (!ec && co_await send_all(cli, make_stamped_ch("shadowtls-secret", 0x10))) {
                    std::array<std::uint8_t, 512> sink{};
                    for (;;) {
                        auto [rec_ec, rn] = co_await io::timeout(cli.read_some(capy::mutable_buffer(sink.data(), sink.size())), dl);
                        if (rec_ec || !rn) break;
                    }
                }
                cli.close();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(run_bad_cover(), run_bad_stls(), run_bad_client());
            bad_cover.close();
            bad_stls.close();
            if (!server_aborted_malformed) { result = 24; co_return; }
        }

        // 4. Production HRR loopback: cover server forces secp256r1 retry via real RFC 8446 HRR,
        //    real stls::handshake_client sends ClientHello2, and real stls::handshake_server completes cutover.
        {
            io::tcp_acceptor hrr_cover(ctx), hrr_stls(ctx);
            if (hrr_cover.open() || hrr_cover.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || hrr_cover.listen() ||
                hrr_stls.open() || hrr_stls.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || hrr_stls.listen()) {
                result = 25; co_return;
            }
            auto hc_port = hrr_cover.local_endpoint().port();
            auto hs_port = hrr_stls.local_endpoint().port();
            static constexpr std::array<std::uint8_t, 32> kHrr{
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
            };
            auto wrap_hs_rec = [](std::span<std::uint8_t const> hs_body) {
                std::vector<std::uint8_t> rec{stls::tls_record_handshake, 0x03, 0x03,
                    static_cast<std::uint8_t>(hs_body.size() >> 8), static_cast<std::uint8_t>(hs_body.size())};
                rec.insert(rec.end(), hs_body.begin(), hs_body.end());
                return rec;
            };
            bool hrr_echo_ok = false, cover_saw_ch2 = false;
            auto run_hrr_cover = [&]() -> capy::task<capy::results<>> {
                auto [ec, sock] = co_await hrr_cover.accept();
                if (ec) co_return capy::results<>{};
                auto dl = Clock::now() + std::chrono::seconds(4);
                stls::TlsRecordReader rd;
                std::vector<std::uint8_t> rx_buf;
                std::size_t rx_pos = 0;
                auto read_hs_rec = [&]() -> capy::task<std::vector<std::uint8_t>> {
                    for (;;) {
                        while (rx_pos < rx_buf.size()) {
                            auto step = rd.feed(std::span(rx_buf).subspan(rx_pos));
                            rx_pos += step.consumed;
                            if (step.status == stls::RecordStatus::complete) {
                                std::vector<std::uint8_t> rec(step.record.begin(), step.record.end());
                                rd.consume();
                                if (rec[0] == stls::tls_record_handshake) co_return rec;
                                continue;
                            }
                            if (step.status != stls::RecordStatus::incomplete) co_return {};
                        }
                        rx_buf.resize(4096); rx_pos = 0;
                        auto [rec_ec, n] = co_await io::timeout(sock.read_some(capy::mutable_buffer(rx_buf.data(), rx_buf.size())), dl);
                        if (rec_ec || !n) co_return {};
                        rx_buf.resize(n);
                    }
                };
                auto ch1_rec = co_await read_hs_rec();
                if (ch1_rec.size() > 9) {
                    auto ch1_hs = std::span(ch1_rec).subspan(stls::tls_header_size);
                    auto ch1 = tls::ClientHello::parse(ch1_hs.subspan(4), 65535);
                    if (ch1) {
                        tls::ServerHello retry{};
                        retry.random = kHrr;
                        retry.session_id_echo = ch1->session_id;
                        retry.cipher_suite = 0x1301;
                        retry.extensions = {{43, {3, 4}}, {51, {0x00, 0x17}}}; // force secp256r1 retry
                        auto retry_enc = retry.encode();
                        auto retry_hs = retry_enc ? tls::HandshakeDecoder::encode(2, *retry_enc, 65535) : std::unexpected(tls::HandshakeError::invalid_state);
                        if (retry_hs && co_await send_all(sock, wrap_hs_rec(*retry_hs))) {
                            auto ch2_rec = co_await read_hs_rec();
                            if (ch2_rec.size() > 9 && ch2_rec[stls::tls_header_size] == stls::tls_handshake_client_hello) {
                                cover_saw_ch2 = true;
                                auto ch2_hs = std::span(ch2_rec).subspan(stls::tls_header_size);
                                auto secrets = tls::make_server_secrets(ch2_hs, cred->signature_schemes(), ch1_hs, *retry_hs,
                                    tls::PeerSignaturePolicy::require_offered, {}, tls::HandshakeTransport::tcp);
                                auto keys = secrets ? tls::server_record_keys(std::move(*secrets)) : std::unexpected(secrets.error());
                                if (keys) {
                                    auto sh2_hs = keys->server_hello;
                                    auto flight = tls::ServerFlight::create(std::move(*keys), *cred, as_u8("h2"));
                                    if (flight && co_await send_all(sock, wrap_hs_rec(sh2_hs))) {
                                        for (auto const& enc_rec : flight->records())
                                            if (!co_await send_all(sock, enc_rec)) break;
                                    }
                                }
                            }
                        }
                    }
                }
                std::array<std::uint8_t, 64> hold{};
                (void)co_await io::timeout(sock.read_some(capy::mutable_buffer(hold.data(), hold.size())), Clock::now() + std::chrono::milliseconds(300));
                sock.close();
                co_return capy::results<>{};
            };
            auto run_hrr_stls = [&]() -> capy::task<capy::results<>> {
                std::array<std::string, 1> pw{"shadowtls-secret"};
                std::array<std::string_view, 1> pwv{pw[0]};
                auto [ec, client] = co_await hrr_stls.accept();
                if (ec) co_return capy::results<>{};
                auto dl = Clock::now() + std::chrono::seconds(4);
                stls::TlsRecordReader reader;
                std::array<std::uint8_t, 4096> rx{};
                std::vector<std::uint8_t> first_rec, leftover;
                while (first_rec.empty()) {
                    auto [rec_ec, n] = co_await io::timeout(client.read_some(capy::mutable_buffer(rx.data(), rx.size())), dl);
                    if (rec_ec || !n) break;
                    auto step = reader.feed(std::span(rx).first(n));
                    if (step.status == stls::RecordStatus::complete) {
                        first_rec.assign(step.record.begin(), step.record.end());
                        leftover.assign(rx.begin() + static_cast<std::ptrdiff_t>(step.consumed), rx.begin() + static_cast<std::ptrdiff_t>(n));
                        reader.consume();
                    } else if (step.status != stls::RecordStatus::incomplete) break;
                }
                io::tcp_socket hs_sock(ctx);
                if (!first_rec.empty() && !hs_sock.open()) {
                    auto [hec] = co_await io::timeout(hs_sock.connect(io::endpoint(io::ipv4_address::loopback(), hc_port)), dl);
                    auto matched = !hec ? stls::verify_client_hello(first_rec, pwv) : std::nullopt;
                    if (matched) {
                        auto sess = co_await stls::handshake_server(client, hs_sock, pw, first_rec, leftover, *matched, dl, true);
                        hs_sock.close();
                        if (sess) {
                            stls::VerifiedSocket<io::tcp_socket> vs(client, std::move(sess->stream),
                                std::move(sess->unread_wire), std::move(sess->initial_payload));
                            std::array<std::uint8_t, 64> buf{};
                            auto got = co_await vs.read(buf, dl);
                            if (got && *got) (void)co_await vs.send(std::span(buf).first(*got), dl);
                            (void)co_await vs.close_output(dl);
                        }
                    }
                }
                hs_sock.close();
                client.close();
                co_return capy::results<>{};
            };
            auto run_hrr_client = [&]() -> capy::task<capy::results<>> {
                io::tcp_socket cli(ctx);
                if (cli.open()) co_return capy::results<>{};
                auto dl = Clock::now() + std::chrono::seconds(4);
                auto [ec] = co_await io::timeout(cli.connect(io::endpoint(io::ipv4_address::loopback(), hs_port)), dl);
                if (!ec) {
                    auto hs = co_await stls::handshake_client(cli, *prof, tls::Fingerprint::chrome, "shadowtls-secret", dl, vtime, true);
                    if (hs) {
                        stls::VerifiedSocket<io::tcp_socket> vs(cli, std::move(hs->stream), std::move(hs->unread_wire));
                        std::string_view ping = "hrr-prod-ok";
                        if (co_await vs.send(as_u8(ping), dl)) {
                            std::array<std::uint8_t, 32> reply{};
                            auto got = co_await vs.read(reply, dl);
                            hrr_echo_ok = got && std::string_view(reinterpret_cast<char const*>(reply.data()), *got) == ping;
                        }
                        (void)co_await vs.close_output(dl);
                    }
                }
                cli.close();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(run_hrr_cover(), run_hrr_stls(), run_hrr_client());
            hrr_cover.close();
            hrr_stls.close();
            if (!cover_saw_ch2 || !hrr_echo_ok) { result = 26; co_return; }
        }
        completed = true;
    };

    capy::run_async(ctx.get_executor())(serve_cover());
    capy::run_async(ctx.get_executor())(serve_stls());
    capy::run_async(ctx.get_executor())(run_clients());
    ctx.run_for(std::chrono::seconds(8));
    if (result != 0) return result;
    if (!completed) return 27;
    std::println("ShadowTLS v3 loopback (uTLS Chrome VerifiedSocket echo + plain TLS passthrough fallback) passed");
}
