import std;
import snell.record;
import snell.tls_obfs;
import capy;
import corosio;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto from_hex(std::string_view hex) -> snell::Bytes {
        auto nibble = [](char c) -> std::uint8_t {
            if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
            return 0;
        };
        snell::Bytes out;
        out.reserve(hex.size() / 2);
        for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
            out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
        }
        return out;
    }

    auto to_bytes(std::string_view s) -> snell::Bytes {
        return snell::Bytes(s.begin(), s.end());
    }

    struct FakeSocket {
        capy::async_event wait_cancel;
        snell::Bytes input, output;
        std::size_t read_offset = 0;
        std::size_t read_chunk = 5;
        std::size_t write_chunk = 11;
        std::size_t writes = 0, reads = 0;
        std::size_t fail_write = 0, block_write = 0, block_read = 0;
        bool canceled = false;

        auto cancel() noexcept -> void { canceled = true; wait_cancel.set(); }

        auto read_some(capy::mutable_buffer buf) -> capy::task<capy::results<std::size_t>> {
            ++reads;
            if (block_read && reads == block_read) {
                auto [ec] = co_await wait_cancel.wait();
                co_return capy::results<std::size_t>{
                    ec ? ec : std::make_error_code(std::errc::operation_canceled), 0};
            }
            if (canceled) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
            auto const n = std::min({read_chunk, buf.size(), input.size() - read_offset});
            if (n) std::memcpy(buf.data(), input.data() + read_offset, n);
            read_offset += n;
            co_return capy::results<std::size_t>{std::error_code{}, n};
        }

        auto write_some(capy::const_buffer buf) -> capy::task<capy::results<std::size_t>> {
            ++writes;
            if (block_write && writes == block_write) {
                auto [ec] = co_await wait_cancel.wait();
                co_return capy::results<std::size_t>{
                    ec ? ec : std::make_error_code(std::errc::operation_canceled), 0};
            }
            if (fail_write && writes == fail_write)
                co_return capy::results<std::size_t>{std::make_error_code(std::errc::io_error), 0};
            if (canceled) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
            auto const n = std::min(write_chunk, buf.size());
            auto const* p = static_cast<std::uint8_t const*>(buf.data());
            output.insert(output.end(), p, p + n);
            co_return capy::results<std::size_t>{std::error_code{}, n};
        }
    };

    auto read_all_obfs(snell::TlsObfs<FakeSocket>& obfs, std::size_t chunk_size)
        -> capy::task<std::expected<snell::Bytes, std::error_code>> {
        snell::Bytes got;
        snell::Bytes buf(chunk_size);
        for (;;) {
            auto [ec, n] = co_await obfs.read_some(capy::mutable_buffer(buf.data(), buf.size()));
            if (capy::is_eof(ec) || (!ec && n == 0)) co_return got;
            if (ec) co_return std::unexpected(ec);
            got.insert(got.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
        }
    }

    auto verify(bool& ok) -> capy::task<> {
        ok = false;

        // 1. Mode parsing.
        if (snell::parse_obfs_mode("") != snell::ObfsMode::none) co_return;
        if (snell::parse_obfs_mode("NONE") != snell::ObfsMode::none) co_return;
        if (snell::parse_obfs_mode("Http") != snell::ObfsMode::http) co_return;
        if (snell::parse_obfs_mode("TLS") != snell::ObfsMode::tls) co_return;
        if (snell::parse_obfs_mode("bogus").has_value()) co_return;
        if (snell::obfs_mode_name(snell::ObfsMode::tls) != "tls") co_return;

        // 2. Wire layout checks (ClientHello + ServerHello offsets matching Surge / sing-snell).
        {
            auto ch = snell::build_tls_obfs_client_hello("cdn.example.net", to_bytes("HELLO"));
            if (!ch || ch->size() != 0xd9 + 15 + 5) co_return;
            if ((*ch)[0] != 0x16 || (*ch)[1] != 0x03 || (*ch)[2] != 0x01) co_return;
            auto const ticket_len = (static_cast<unsigned>((*ch)[0x8c]) << 8) | (*ch)[0x8d];
            if (ticket_len != 5) co_return;
            if (std::string_view(reinterpret_cast<char const*>(ch->data() + 0x8e), 5) != "HELLO") co_return;

            auto sh = snell::build_tls_obfs_server_hello(to_bytes("REPLY"));
            if (!sh || sh->size() != 0x6b + 5) co_return;
            if ((*sh)[0] != 0x16 || (*sh)[1] != 0x03 || (*sh)[2] != 0x01) co_return;
            auto const srv_len = (static_cast<unsigned>((*sh)[0x69]) << 8) | (*sh)[0x6a];
            if (srv_len != 5) co_return;
            if (std::string_view(reinterpret_cast<char const*>(sh->data() + 0x6b), 5) != "REPLY") co_return;
        }

        // 3. Real sing-snell ObfsModeTLS golden vectors (client->server & server->client).
        {
            constexpr std::string_view go_client_hex =
                "16030100f9010000f503036b10a9b2b771fc8aea493397477a889fc97b5cf81d"
                "c17c3820f68e79f62bb5af20d2b5dd0206366fe68de5aa46752974aeaee3f42f"
                "b406f800e6c6b2f34a50071d0038c02cc030009fcca9cca8ccaac02bc02f009e"
                "c024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c"
                "0035002f00ff010000740023001646495253545f544c535f4f4246535f504159"
                "4c4f414400000014001200000f63646e2e6578616d706c652e6e6574000b0004"
                "03010002000a000a0008001d001700190018000d0020001e0601060206030501"
                "0502050304010402040303010302030302010202020300160000001700001703"
                "03000d5345434f4e445f5245434f5244";
            FakeSocket srv_sock;
            srv_sock.input = from_hex(go_client_hex);
            srv_sock.read_chunk = 3;
            snell::TlsObfs srv(srv_sock, true, true);
            auto decoded = co_await read_all_obfs(srv, 7);
            if (!decoded || *decoded != to_bytes("FIRST_TLS_OBFS_PAYLOADSECOND_RECORD")) co_return;

            constexpr std::string_view go_server_hex =
                "160301005b0200005703036b10a9b24ebc55815352426c3627acfbe99ef5890e"
                "f4ae4ded9f66b5a9d8af9220f328fb81c4a6072c537ff5b6c93324023424b143"
                "33df1f89cac42ecc03b4d9d1cca8000000ff0100010000170000000b00020100"
                "14030300010116030300155345525645525f544c535f4f4246535f5245504c59"
                "170303000b5345525645525f4d4f5245";
            FakeSocket cli_sock;
            cli_sock.input = from_hex(go_server_hex);
            cli_sock.read_chunk = 4;
            snell::TlsObfs cli(cli_sock, true, false);
            auto reply = co_await read_all_obfs(cli, 5);
            if (!reply || *reply != to_bytes("SERVER_TLS_OBFS_REPLYSERVER_MORE")) co_return;
        }

        // 4. Passthrough mode when disabled.
        {
            FakeSocket s;
            s.input = to_bytes("raw-bytes");
            snell::TlsObfs obfs(s, false, false);
            std::array<std::uint8_t, 9> out{};
            auto [ec1, n1] = co_await obfs.read_some(capy::mutable_buffer(out.data(), 4));
            if (ec1 || n1 != 4) co_return;
            auto [ec2, n2] = co_await obfs.write_some(capy::const_buffer("abc", 3));
            if (ec2 || n2 != 3 || s.output != to_bytes("abc")) co_return;
        }

        // 5. Full client <-> server round-trip with payloads > 0x400 and > 0x4000 bytes (multi-record split).
        {
            snell::Bytes c2s_plain(20000);
            for (std::size_t i = 0; i < c2s_plain.size(); ++i)
                c2s_plain[i] = static_cast<std::uint8_t>((i * 37u + 13u) & 0xffu);
            snell::Bytes s2c_plain(21000);
            for (std::size_t i = 0; i < s2c_plain.size(); ++i)
                s2c_plain[i] = static_cast<std::uint8_t>((i * 53u + 7u) & 0xffu);

            FakeSocket c_sock;
            c_sock.write_chunk = 97;
            snell::TlsObfs client(c_sock, true, false, "edge.example.org");
            auto [ec1, w1] = co_await client.write_some(capy::const_buffer(c2s_plain.data(), 2500));
            if (ec1 || w1 != 2500) co_return;
            auto [ec2, w2] = co_await client.write_some(capy::const_buffer(c2s_plain.data() + 2500, c2s_plain.size() - 2500));
            if (ec2 || w2 != c2s_plain.size() - 2500) co_return;

            FakeSocket s_sock;
            s_sock.input = std::move(c_sock.output);
            s_sock.read_chunk = 113;
            s_sock.write_chunk = 89;
            snell::TlsObfs server(s_sock, true, true);
            auto srv_got = co_await read_all_obfs(server, 257);
            if (!srv_got || *srv_got != c2s_plain) co_return;

            auto [ec3, w3] = co_await server.write_some(capy::const_buffer(s2c_plain.data(), s2c_plain.size()));
            if (ec3 || w3 != s2c_plain.size()) co_return;

            c_sock.input = std::move(s_sock.output);
            c_sock.read_offset = 0;
            c_sock.read_chunk = 131;
            auto cli_got = co_await read_all_obfs(client, 311);
            if (!cli_got || *cli_got != s2c_plain) co_return;
        }

        // 6. Truncated ClientHello, write error, and timeout cancellation.
        {
            FakeSocket s;
            s.input = snell::Bytes(50, 0x16);
            snell::TlsObfs srv(s, true, true);
            std::array<std::uint8_t, 8> out{};
            auto [ec, n] = co_await srv.read_some(capy::mutable_buffer(out.data(), out.size()));
            if (!ec || n != 0 || !s.canceled) co_return;
        }
        {
            FakeSocket s;
            s.fail_write = 2;
            snell::TlsObfs cli(s, true, false);
            auto [ec, n] = co_await cli.write_some(capy::const_buffer("hello-world", 11));
            if (!ec || n != 0 || !s.canceled) co_return;
        }
        {
            FakeSocket s;
            s.block_write = 2;
            snell::TlsObfs cli(s, true, false);
            auto op = cli.write_some(capy::const_buffer("hello-world", 11));
            auto [ec, n] = co_await io::timeout(std::move(op), std::chrono::steady_clock::now() + 40ms);
            if (!capy::is_timeout(ec) || n != 0 || !s.canceled) co_return;
        }

        // 7. L2: Strict outer TLS record/handshake framing validation rejects malformed frames.
        {
            auto expect_read_fail = [](snell::Bytes wire, bool server_role) -> capy::task<bool> {
                FakeSocket s;
                s.input = std::move(wire);
                s.read_chunk = 32;
                snell::TlsObfs obfs(s, true, server_role);
                auto res = co_await read_all_obfs(obfs, 64);
                co_return !res.has_value() && s.canceled;
            };

            auto base_ch = snell::build_tls_obfs_client_hello("cdn.example.net", to_bytes("HELLO"));
            if (!base_ch) co_return;
            // Bad record type, bad record version, mismatched hs_len, zero ticket payload, bad SNI length.
            auto bad_ch_ct = *base_ch; bad_ch_ct[0] = 0x17;
            if (!co_await expect_read_fail(std::move(bad_ch_ct), true)) co_return;
            auto bad_ch_ver = *base_ch; bad_ch_ver[1] = 0x02;
            if (!co_await expect_read_fail(std::move(bad_ch_ver), true)) co_return;
            auto bad_ch_len = *base_ch; bad_ch_len[4] ^= 0x01;
            if (!co_await expect_read_fail(std::move(bad_ch_len), true)) co_return;
            auto bad_ch_sni = *base_ch; bad_ch_sni[0x8e + 5 + 8] ^= 0x01; // corrupt SNI host_len
            if (!co_await expect_read_fail(std::move(bad_ch_sni), true)) co_return;

            // Bad app-data record after valid ClientHello: wrong content type, zero length, >0x4000 length.
            {
                auto bad_app_ct = *base_ch;
                bad_app_ct.insert(bad_app_ct.end(), {0x16, 0x03, 0x03, 0x00, 0x02, 'O', 'K'});
                if (!co_await expect_read_fail(std::move(bad_app_ct), true)) co_return;
                auto bad_app_zero = *base_ch;
                bad_app_zero.insert(bad_app_zero.end(), {0x17, 0x03, 0x03, 0x00, 0x00});
                if (!co_await expect_read_fail(std::move(bad_app_zero), true)) co_return;
                auto bad_app_big = *base_ch;
                bad_app_big.insert(bad_app_big.end(), {0x17, 0x03, 0x03, 0x40, 0x01, 0x00});
                if (!co_await expect_read_fail(std::move(bad_app_big), true)) co_return;
            }

            // ServerHello framing checks (client reading): bad type, bad CCS marker, zero payload.
            auto base_sh = snell::build_tls_obfs_server_hello(to_bytes("REPLY"));
            if (!base_sh) co_return;
            auto bad_sh_ct = *base_sh; bad_sh_ct[0] = 0x15;
            if (!co_await expect_read_fail(std::move(bad_sh_ct), false)) co_return;
            auto bad_sh_ccs = *base_sh; bad_sh_ccs[96] = 0x17;
            if (!co_await expect_read_fail(std::move(bad_sh_ccs), false)) co_return;
            auto bad_sh_zero = *base_sh; bad_sh_zero[105] = 0; bad_sh_zero[106] = 0;
            if (!co_await expect_read_fail(std::move(bad_sh_zero), false)) co_return;
        }

        // 8. R2 L-3: Outer TLS ClientHello must be completely validated BEFORE exposing ANY inner payload bytes.
        {
            auto expect_zero_bytes_exposed = [](snell::Bytes wire) -> capy::task<bool> {
                FakeSocket s;
                s.input = std::move(wire);
                s.read_chunk = 7;
                snell::TlsObfs srv(s, true, true);
                std::array<std::uint8_t, 32> buf{};
                auto [ec, n] = co_await srv.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                co_return static_cast<bool>(ec) && n == 0 && s.canceled;
            };
            auto base_ch = snell::build_tls_obfs_client_hello("cdn.example.net", to_bytes("SECRET_INNER_BYTES"));
            if (!base_ch) co_return;
            // Truncate right after payload (missing SNI + trailer) -> 0 bytes returned!
            auto trunc_after_payload = snell::Bytes(base_ch->begin(), base_ch->begin() + 0x8e + 18);
            if (!co_await expect_zero_bytes_exposed(std::move(trunc_after_payload))) co_return;
            // Truncate in the middle of the extension trailer -> 0 bytes returned!
            auto trunc_trailer = snell::Bytes(base_ch->begin(), base_ch->end() - 4);
            if (!co_await expect_zero_bytes_exposed(std::move(trunc_trailer))) co_return;
            // Corrupt SNI header host_len -> 0 bytes returned on FIRST read_some!
            auto bad_sni = *base_ch;
            bad_sni[0x8e + 18 + 8] ^= 0x01;
            if (!co_await expect_zero_bytes_exposed(std::move(bad_sni))) co_return;
            // Corrupt SNI host byte with NUL -> 0 bytes returned!
            auto bad_host = *base_ch;
            bad_host[0x8e + 18 + 9] = 0x00;
            if (!co_await expect_zero_bytes_exposed(std::move(bad_host))) co_return;
            // Corrupt extension trailer byte -> 0 bytes returned!
            auto bad_trailer = *base_ch;
            bad_trailer.back() ^= 0xff;
            if (!co_await expect_zero_bytes_exposed(std::move(bad_trailer))) co_return;
        }

        ok = true;
    }
}

int main() {
    auto ctx = io::make_io_context(false);
    bool ok = false, done = false;
    capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; }, [&](std::exception_ptr) noexcept { done = true; })(verify(ok));
    (void)ctx.run_for(5s);
    if (!done || !ok) return 1;
    std::println("Snell TLS obfs wire compatibility, fragmentation, multi-record, and fault tests passed");
    return 0;
}
