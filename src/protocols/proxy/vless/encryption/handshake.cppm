export module vless.encryption_handshake;
import std;
import capy;
import corosio;
import crypto;
import crypto.mlkem;
import tls.application_io;
import tls.corosio_application;
export import vless.encryption_session;

export namespace vless::encryption {
    namespace detail {
        inline auto sleep_ms(std::chrono::milliseconds delay,
            tls::detail::ApplicationDeadline deadline) -> capy::task<bool> {
            if (delay.count() <= 0) co_return true;
            auto now = std::chrono::steady_clock::now();
            if (deadline && now >= *deadline) co_return false;
            auto wait_for = std::chrono::duration_cast<std::chrono::nanoseconds>(delay);
            if (deadline) {
                auto rem = *deadline - now;
                if (rem < wait_for) wait_for = rem;
            }
            auto [ec] = co_await corosio::delay(wait_for);
            if (deadline && std::chrono::steady_clock::now() >= *deadline) co_return false;
            co_return !ec;
        }

        template<class Lower>
        auto write_fragmented_hello(Lower& lower, std::span<std::uint8_t const> wire,
            std::vector<std::size_t>& lens, std::span<std::chrono::milliseconds const> gaps,
            tls::detail::ApplicationDeadline deadline) -> capy::task<bool> {
            std::size_t off = 0;
            for (std::size_t i = 0; i < lens.size(); ++i) {
                auto const len = lens[i];
                if (len > 0) {
                    if (off + len > wire.size()) co_return false;
                    if (!co_await lower.send(wire.subspan(off, len), deadline)) co_return false;
                    off += len;
                }
                if (i < gaps.size() && gaps[i].count() > 0) {
                    if (!co_await sleep_ms(gaps[i], deadline)) co_return false;
                }
            }
            if (off < wire.size()) {
                if (!co_await lower.send(wire.subspan(off), deadline)) co_return false;
            }
            co_return true;
        }
    }

    template<class Lower>
    auto client_handshake(std::shared_ptr<ClientContext> const& ctx, Lower& lower,
        tls::detail::ApplicationDeadline deadline = {}, corosio::io_context* = nullptr,
        bool use_aes = true) -> capy::task<std::expected<EncryptedStream<Lower>, std::string>> {
        if (!ctx) co_return std::unexpected("uninitialized VLESS encryption client context");
        auto const iv_and_relays_len = 16u + ctx->relays_wire_len();
        constexpr std::size_t kPfsKexLen = 18u + 1184u + 32u + 16u;
        auto pad = create_padding(ctx->padding());

        std::vector<std::uint8_t> client_hello(iv_and_relays_len + kPfsKexLen + pad.total_length, 0);
        auto iv = std::span(client_hello).first(16);
        if (!crypto::random_bytes(iv)) co_return std::unexpected("random bytes failed");

        std::array<std::uint8_t, 32> nfs_key{};
        struct Wipe32 { std::array<std::uint8_t, 32>& k; ~Wipe32() { crypto::cleanse(k); } } wipe_nfs{nfs_key};
        std::optional<Aes256Ctr> last_ctr;
        auto relays = std::span(client_hello).subspan(16, ctx->relays_wire_len());
        auto const relay_defs = ctx->relays();
        for (std::size_t j = 0; j < relay_defs.size(); ++j) {
            auto const& rk = relay_defs[j];
            std::size_t index = 32;
            if (!rk.is_mlkem) {
                auto eph = crypto::X25519Private::generate();
                if (!eph) co_return std::unexpected("X25519 keygen failed");
                auto pub = eph->public_key();
                auto shared = eph->agree(rk.pub_bytes);
                if (!pub || !shared) co_return std::unexpected("X25519 agreement failed");
                std::ranges::copy(*pub, relays.begin());
                std::ranges::copy(shared->view(), nfs_key.begin());
            } else {
                auto encap = crypto::mlkem768_encapsulate(rk.pub_bytes);
                if (!encap) co_return std::unexpected("ML-KEM-768 encapsulation failed");
                std::ranges::copy(encap->ciphertext, relays.begin());
                std::ranges::copy(encap->secret.view(), nfs_key.begin());
                index = 1088;
            }
            if (ctx->xor_mode() != XorMode::native) {
                auto ctr = Aes256Ctr::create(rk.pub_bytes, iv);
                if (!ctr) co_return std::unexpected("AES-CTR init failed");
                ctr->xor_in_place(relays.first(index));
            }
            if (last_ctr) last_ctr->xor_in_place(relays.first(32));
            if (j + 1 == relay_defs.size()) break;
            last_ctr = Aes256Ctr::create(nfs_key, iv);
            if (!last_ctr) co_return std::unexpected("AES-CTR relay init failed");
            auto next_hash = relays.subspan(index, 32);
            std::ranges::copy(relay_defs[j + 1].hash32, next_hash.begin());
            last_ctr->xor_in_place(next_hash);
            relays = relays.subspan(index + 32);
        }

        VlessAead nfs_aead;
        if (!nfs_aead.reset(iv, nfs_key, use_aes)) co_return std::unexpected("AEAD init failed");

        // 0-RTT path when a valid ticket is cached.
        if (auto cached = ctx->acquire_ticket()) {
            std::array<std::uint8_t, 96> united_key{};
            struct Wipe96 { std::array<std::uint8_t, 96>& k; ~Wipe96() { crypto::cleanse(k); } } wipe_u{united_key};
            std::ranges::copy(cached->pfs_key, united_key.begin());
            std::ranges::copy(nfs_key, united_key.begin() + 64);

            auto len_enc = encode_length(32);
            if (!nfs_aead.seal_to(std::span(client_hello).subspan(iv_and_relays_len, 18), len_enc) ||
                !nfs_aead.seal_to(std::span(client_hello).subspan(iv_and_relays_len + 18, 32), cached->ticket))
                co_return std::unexpected("0-RTT ticket seal failed");

            std::vector<std::uint8_t> pre_write(
                client_hello.begin(), client_hello.begin() + static_cast<std::ptrdiff_t>(iv_and_relays_len + 18 + 32));
            auto write_aead = std::make_unique<VlessAead>();
            auto enc_ticket = std::span(pre_write).subspan(iv_and_relays_len + 18, 32);
            if (!write_aead->reset(enc_ticket, united_key, use_aes))
                co_return std::unexpected("0-RTT AEAD init failed");

            std::optional<XorWireState> xor_wire;
            if (ctx->xor_mode() == XorMode::random) {
                auto out_ctr = Aes256Ctr::create(united_key, iv);
                if (!out_ctr) co_return std::unexpected("0-RTT XorConn init failed");
                xor_wire.emplace(XorWireState{
                    .out_ctr = std::move(*out_ctr), .in_ctr = std::nullopt,
                    .out_skip = pre_write.size(), .in_skip = 16
                });
            }
            co_return EncryptedStream<Lower>(
                lower, united_key, use_aes, std::move(write_aead), nullptr,
                std::move(pre_write), 0, std::move(xor_wire), ctx);
        }

        // 1-RTT path: ephemeral ML-KEM-768 + X25519 PFS handshake.
        auto pfs_slice = std::span(client_hello).subspan(iv_and_relays_len, kPfsKexLen);
        auto pfs_len_enc = encode_length(kPfsKexLen - 18u);
        if (!nfs_aead.seal_to(pfs_slice.first(18), pfs_len_enc))
            co_return std::unexpected("PFS length seal failed");

        auto mlkem_priv = crypto::Mlkem768Private::generate();
        auto x25519_priv = crypto::X25519Private::generate();
        if (!mlkem_priv || !x25519_priv) co_return std::unexpected("PFS keygen failed");
        auto mlkem_ek = mlkem_priv->public_key();
        auto x25519_pub = x25519_priv->public_key();
        if (!mlkem_ek || !x25519_pub) co_return std::unexpected("PFS public key failed");

        std::array<std::uint8_t, 1184 + 32> pfs_pub{};
        std::ranges::copy(*mlkem_ek, pfs_pub.begin());
        std::ranges::copy(*x25519_pub, pfs_pub.begin() + 1184);
        if (!nfs_aead.seal_to(pfs_slice.subspan(18), pfs_pub))
            co_return std::unexpected("PFS public key seal failed");

        auto pad_slice = std::span(client_hello).subspan(iv_and_relays_len + kPfsKexLen, pad.total_length);
        auto pad_len_enc = encode_length(pad.total_length - 18u);
        if (!nfs_aead.seal_to(pad_slice.first(18), pad_len_enc))
            co_return std::unexpected("padding length seal failed");
        std::vector<std::uint8_t> pad_zeros(pad.total_length - 34u, 0);
        if (!nfs_aead.seal_to(pad_slice.subspan(18), pad_zeros))
            co_return std::unexpected("padding body seal failed");

        if (!pad.lens.empty()) pad.lens[0] += iv_and_relays_len + kPfsKexLen;
        if (!co_await detail::write_fragmented_hello(lower, client_hello, pad.lens, pad.gaps, deadline))
            co_return std::unexpected("VLESS encryption ClientHello write failed");

        std::array<std::uint8_t, 1088 + 32 + 16> srv_pfs_enc{};
        if (!co_await detail::read_exact_raw(lower, srv_pfs_enc, deadline))
            co_return std::unexpected("VLESS encryption ServerHello read failed");
        std::array<std::uint8_t, 1088 + 32> srv_pfs_plain{};
        auto opened_pfs = nfs_aead.open_to(srv_pfs_plain, srv_pfs_enc, {}, kMaxNonce);
        if (!opened_pfs || *opened_pfs != srv_pfs_plain.size())
            co_return std::unexpected("VLESS encryption ServerHello authentication failed");

        auto mlkem_ss = mlkem_priv->decapsulate(std::span(srv_pfs_plain).first(1088));
        auto x25519_ss = x25519_priv->agree(std::span(srv_pfs_plain).subspan(1088, 32));
        if (!mlkem_ss || !x25519_ss) co_return std::unexpected("VLESS encryption PFS agreement failed");

        std::array<std::uint8_t, 64> pfs_key{};
        std::array<std::uint8_t, 96> united_key{};
        struct WipeKeys {
            std::array<std::uint8_t, 64>& p;
            std::array<std::uint8_t, 96>& u;
            ~WipeKeys() { crypto::cleanse(p); crypto::cleanse(u); }
        } wipe_keys{pfs_key, united_key};
        std::ranges::copy(mlkem_ss->view(), pfs_key.begin());
        std::ranges::copy(x25519_ss->view(), pfs_key.begin() + 32);
        std::ranges::copy(pfs_key, united_key.begin());
        std::ranges::copy(nfs_key, united_key.begin() + 64);

        auto write_aead = std::make_unique<VlessAead>();
        auto read_aead = std::make_unique<VlessAead>();
        if (!write_aead->reset(pfs_pub, united_key, use_aes) ||
            !read_aead->reset(srv_pfs_plain, united_key, use_aes))
            co_return std::unexpected("VLESS encryption session AEAD init failed");

        std::array<std::uint8_t, 32> enc_ticket{};
        std::array<std::uint8_t, 16> ticket{};
        if (!co_await detail::read_exact_raw(lower, enc_ticket, deadline))
            co_return std::unexpected("VLESS encryption ticket read failed");
        auto opened_ticket = read_aead->open_to(ticket, enc_ticket);
        if (!opened_ticket || *opened_ticket != 16)
            co_return std::unexpected("VLESS encryption ticket open failed");
        auto const seconds = static_cast<std::uint16_t>(decode_length(ticket));
        if (ctx->zero_rtt() && seconds > 0) ctx->store_ticket(pfs_key, ticket, seconds);

        std::array<std::uint8_t, 18> enc_pad_len{};
        std::array<std::uint8_t, 2> pad_len_bytes{};
        if (!co_await detail::read_exact_raw(lower, enc_pad_len, deadline))
            co_return std::unexpected("VLESS encryption server padding length read failed");
        if (!read_aead->open_to(pad_len_bytes, enc_pad_len))
            co_return std::unexpected("VLESS encryption server padding length open failed");
        auto const peer_padding_len = decode_length(pad_len_bytes);

        std::optional<XorWireState> xor_wire;
        if (ctx->xor_mode() == XorMode::random) {
            auto out_ctr = Aes256Ctr::create(united_key, iv);
            auto in_ctr = Aes256Ctr::create(united_key, ticket);
            if (!out_ctr || !in_ctr) co_return std::unexpected("1-RTT XorConn init failed");
            xor_wire.emplace(XorWireState{
                .out_ctr = std::move(*out_ctr), .in_ctr = std::move(*in_ctr),
                .out_skip = 0, .in_skip = peer_padding_len
            });
        }
        co_return EncryptedStream<Lower>(
            lower, united_key, use_aes, std::move(write_aead), std::move(read_aead),
            {}, peer_padding_len, std::move(xor_wire), nullptr);
    }

    template<class Lower>
    auto server_handshake(std::shared_ptr<ServerContext> const& ctx, Lower& lower,
        tls::detail::ApplicationDeadline deadline = {}, corosio::io_context* = nullptr)
        -> capy::task<std::expected<EncryptedStream<Lower>, std::string>> {
        if (!ctx) co_return std::unexpected("uninitialized VLESS decryption server context");
        std::vector<std::uint8_t> iv_and_relays(16u + ctx->relays_wire_len());
        if (!co_await detail::read_exact_raw(lower, iv_and_relays, deadline))
            co_return std::unexpected("VLESS decryption ClientHello read failed");

        auto iv = std::span(iv_and_relays).first(16);
        auto relays = std::span(iv_and_relays).subspan(16);
        std::array<std::uint8_t, 32> nfs_key{};
        struct Wipe32 { std::array<std::uint8_t, 32>& k; ~Wipe32() { crypto::cleanse(k); } } wipe_nfs{nfs_key};
        std::optional<Aes256Ctr> last_ctr;
        auto const relay_defs = ctx->relays();
        for (std::size_t j = 0; j < relay_defs.size(); ++j) {
            auto const& rs = relay_defs[j];
            if (last_ctr) last_ctr->xor_in_place(relays.first(32));
            std::size_t const index = rs.is_mlkem ? 1088u : 32u;
            if (ctx->xor_mode() != XorMode::native) {
                auto ctr = Aes256Ctr::create(rs.pub_bytes, iv);
                if (!ctr) co_return std::unexpected("AES-CTR init failed");
                ctr->xor_in_place(relays.first(index));
            }
            if (!rs.is_mlkem) {
                if ((relays[31] & 0x80u) != 0)
                    co_return std::unexpected("invalid X25519 relay public key MSB");
                auto shared = rs.x25519->agree(relays.first(32));
                if (!shared) co_return std::unexpected("X25519 relay agreement failed");
                std::ranges::copy(shared->view(), nfs_key.begin());
            } else {
                auto secret = rs.mlkem->decapsulate(relays.first(1088));
                if (!secret) co_return std::unexpected("ML-KEM-768 relay decapsulation failed");
                std::ranges::copy(secret->view(), nfs_key.begin());
            }
            if (j + 1 == relay_defs.size()) break;
            relays = relays.subspan(index);
            last_ctr = Aes256Ctr::create(nfs_key, iv);
            if (!last_ctr) co_return std::unexpected("AES-CTR relay init failed");
            last_ctr->xor_in_place(relays.first(32));
            if (!crypto::constant_time_equal(relays.first(32), relay_defs[j + 1].hash32))
                co_return std::unexpected("VLESS decryption relay hash mismatch");
            relays = relays.subspan(32);
        }

        std::array<std::uint8_t, 18> enc_len{};
        if (!co_await detail::read_exact_raw(lower, enc_len, deadline))
            co_return std::unexpected("VLESS decryption length read failed");
        std::array<std::uint8_t, 2> dec_len{};
        bool use_aes = true;
        VlessAead nfs_aead;
        if (!nfs_aead.reset(iv, nfs_key, use_aes) || !nfs_aead.open_to(dec_len, enc_len)) {
            use_aes = !use_aes;
            if (!nfs_aead.reset(iv, nfs_key, use_aes) || !nfs_aead.open_to(dec_len, enc_len))
                co_return std::unexpected("VLESS decryption ClientHello authentication failed");
        }
        auto const length = decode_length(dec_len);

        // 0-RTT path.
        if (length == 32) {
            if (!ctx->zero_rtt_allowed()) co_return std::unexpected("VLESS 0-RTT is disabled");
            std::array<std::uint8_t, 32> enc_ticket{};
            std::array<std::uint8_t, 16> ticket{};
            if (!co_await detail::read_exact_raw(lower, enc_ticket, deadline))
                co_return std::unexpected("VLESS 0-RTT ticket read failed");
            if (!nfs_aead.open_to(ticket, enc_ticket))
                co_return std::unexpected("VLESS 0-RTT ticket open failed");
            std::array<std::uint8_t, 64> pfs_key{};
            struct Wipe64 { std::array<std::uint8_t, 64>& k; ~Wipe64() { crypto::cleanse(k); } } wipe_pfs{pfs_key};
            auto status = ctx->consume_ticket(ticket, nfs_key, pfs_key);
            if (status == ServerContext::TicketStatus::expired) {
                std::vector<std::uint8_t> noise(static_cast<std::size_t>(rand_between(1279, 2279)));
                do { (void)crypto::random_bytes(noise); } while (decode_header(noise).has_value());
                (void)co_await lower.send(noise, deadline);
                co_return std::unexpected("VLESS 0-RTT ticket expired");
            }
            if (status == ServerContext::TicketStatus::replay)
                co_return std::unexpected("VLESS 0-RTT replay detected");

            std::array<std::uint8_t, 96> united_key{};
            struct Wipe96 { std::array<std::uint8_t, 96>& k; ~Wipe96() { crypto::cleanse(k); } } wipe_u{united_key};
            std::ranges::copy(pfs_key, united_key.begin());
            std::ranges::copy(nfs_key, united_key.begin() + 64);

            std::vector<std::uint8_t> pre_write(16);
            if (!crypto::random_bytes(pre_write)) co_return std::unexpected("random bytes failed");
            auto write_aead = std::make_unique<VlessAead>();
            auto read_aead = std::make_unique<VlessAead>();
            if (!write_aead->reset(pre_write, united_key, use_aes) ||
                !read_aead->reset(enc_ticket, united_key, use_aes))
                co_return std::unexpected("VLESS 0-RTT AEAD init failed");

            std::optional<XorWireState> xor_wire;
            if (ctx->xor_mode() == XorMode::random) {
                auto out_ctr = Aes256Ctr::create(united_key, pre_write);
                auto in_ctr = Aes256Ctr::create(united_key, iv);
                if (!out_ctr || !in_ctr) co_return std::unexpected("0-RTT XorConn init failed");
                xor_wire.emplace(XorWireState{
                    .out_ctr = std::move(*out_ctr), .in_ctr = std::move(*in_ctr),
                    .out_skip = 16, .in_skip = 0
                });
            }
            co_return EncryptedStream<Lower>(
                lower, united_key, use_aes, std::move(write_aead), std::move(read_aead),
                std::move(pre_write), 0, std::move(xor_wire), nullptr);
        }

        // 1-RTT path.
        if (length < 1184u + 32u + 16u || length > 4096u)
            co_return std::unexpected("VLESS decryption invalid PFS length");
        std::vector<std::uint8_t> enc_pfs(length);
        if (!co_await detail::read_exact_raw(lower, enc_pfs, deadline))
            co_return std::unexpected("VLESS decryption PFS read failed");
        std::vector<std::uint8_t> cli_pfs(length - kTagBytes);
        if (!nfs_aead.open_to(cli_pfs, enc_pfs))
            co_return std::unexpected("VLESS decryption PFS open failed");

        auto encap = crypto::mlkem768_encapsulate(std::span(cli_pfs).first(1184));
        auto srv_x = crypto::X25519Private::generate();
        if (!encap || !srv_x) co_return std::unexpected("VLESS server PFS keygen failed");
        auto srv_x_pub = srv_x->public_key();
        auto x_ss = srv_x->agree(std::span(cli_pfs).subspan(1184, 32));
        if (!srv_x_pub || !x_ss) co_return std::unexpected("VLESS server PFS agreement failed");

        std::array<std::uint8_t, 64> pfs_key{};
        std::array<std::uint8_t, 96> united_key{};
        struct WipeKeys {
            std::array<std::uint8_t, 64>& p;
            std::array<std::uint8_t, 96>& u;
            ~WipeKeys() { crypto::cleanse(p); crypto::cleanse(u); }
        } wipe_keys{pfs_key, united_key};
        std::ranges::copy(encap->secret.view(), pfs_key.begin());
        std::ranges::copy(x_ss->view(), pfs_key.begin() + 32);
        std::ranges::copy(pfs_key, united_key.begin());
        std::ranges::copy(nfs_key, united_key.begin() + 64);

        std::array<std::uint8_t, 1088 + 32> srv_pfs_pub{};
        std::ranges::copy(encap->ciphertext, srv_pfs_pub.begin());
        std::ranges::copy(*srv_x_pub, srv_pfs_pub.begin() + 1088);

        auto write_aead = std::make_unique<VlessAead>();
        auto read_aead = std::make_unique<VlessAead>();
        if (!write_aead->reset(srv_pfs_pub, united_key, use_aes) ||
            !read_aead->reset(std::span(cli_pfs).first(1184 + 32), united_key, use_aes))
            co_return std::unexpected("VLESS server session AEAD init failed");

        auto ticket = ctx->issue_ticket(pfs_key);
        constexpr std::size_t kSrvPfsLen = 1088u + 32u + 16u;
        constexpr std::size_t kSrvTicketLen = 32u;
        auto pad = create_padding(ctx->padding());
        std::vector<std::uint8_t> server_hello(kSrvPfsLen + kSrvTicketLen + pad.total_length, 0);
        if (!nfs_aead.seal_to(std::span(server_hello).first(kSrvPfsLen), srv_pfs_pub, {}, kMaxNonce) ||
            !write_aead->seal_to(std::span(server_hello).subspan(kSrvPfsLen, kSrvTicketLen), ticket))
            co_return std::unexpected("VLESS ServerHello seal failed");

        auto pad_slice = std::span(server_hello).subspan(kSrvPfsLen + kSrvTicketLen, pad.total_length);
        auto pad_len_enc = encode_length(pad.total_length - 18u);
        std::vector<std::uint8_t> pad_zeros(pad.total_length - 34u, 0);
        if (!write_aead->seal_to(pad_slice.first(18), pad_len_enc) ||
            !write_aead->seal_to(pad_slice.subspan(18), pad_zeros))
            co_return std::unexpected("VLESS ServerHello padding seal failed");

        if (!pad.lens.empty()) pad.lens[0] += kSrvPfsLen + kSrvTicketLen;
        if (!co_await detail::write_fragmented_hello(lower, server_hello, pad.lens, pad.gaps, deadline))
            co_return std::unexpected("VLESS ServerHello write failed");

        // Consume client's encrypted padding.
        if (!co_await detail::read_exact_raw(lower, enc_len, deadline) || !nfs_aead.open_to(dec_len, enc_len))
            co_return std::unexpected("VLESS client padding length failed");
        auto const cli_pad_len = decode_length(dec_len);
        if (cli_pad_len < kTagBytes) co_return std::unexpected("VLESS client padding too short");
        std::vector<std::uint8_t> cli_pad(cli_pad_len);
        if (!co_await detail::read_exact_raw(lower, cli_pad, deadline) ||
            !nfs_aead.open_to(std::span(cli_pad).first(cli_pad_len - kTagBytes), cli_pad))
            co_return std::unexpected("VLESS client padding open failed");

        std::optional<XorWireState> xor_wire;
        if (ctx->xor_mode() == XorMode::random) {
            auto out_ctr = Aes256Ctr::create(united_key, ticket);
            auto in_ctr = Aes256Ctr::create(united_key, iv);
            if (!out_ctr || !in_ctr) co_return std::unexpected("1-RTT server XorConn init failed");
            xor_wire.emplace(XorWireState{
                .out_ctr = std::move(*out_ctr), .in_ctr = std::move(*in_ctr),
                .out_skip = 0, .in_skip = 0
            });
        }
        co_return EncryptedStream<Lower>(
            lower, united_key, use_aes, std::move(write_aead), std::move(read_aead),
            {}, 0, std::move(xor_wire), nullptr);
    }
}
