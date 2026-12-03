module snell.tls_obfs;
import std;
import crypto;
import snell.record;

namespace snell {
    namespace {
        constexpr std::size_t client_hello_overhead = 0xd9;
        constexpr std::size_t client_record_overhead = 0xd4;
        constexpr std::size_t client_handshake_overhead = 0xd0;
        constexpr std::size_t client_extensions_overhead = 0x4f;
        constexpr std::size_t max_tls_obfs_host_len = 0xffff - client_record_overhead - tls_obfs_client_hello_payload_len;

        constexpr std::array<std::uint8_t, 56> client_cipher_suites = {
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
            0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
            0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
            0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        };

        constexpr std::array<std::uint8_t, tls_obfs_client_hello_trailer_len> client_hello_trailer = {
            0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02,
            0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
            0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01,
            0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02,
            0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
            0x00, 0x16, 0x00, 0x00,
            0x00, 0x17, 0x00, 0x00,
        };

        constexpr std::array<std::uint8_t, 29> server_hello_suffix = {
            0xcc, 0xa8, 0x00,
            0x00, 0x00,
            0xff, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x17, 0x00, 0x00,
            0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
            0x16, 0x03, 0x03,
        };

        auto append_be16(Bytes& out, std::uint16_t value) -> void {
            out.push_back(static_cast<std::uint8_t>(value >> 8));
            out.push_back(static_cast<std::uint8_t>(value & 0xff));
        }

        auto append_be32(Bytes& out, std::uint32_t value) -> void {
            out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
            out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
            out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
            out.push_back(static_cast<std::uint8_t>(value & 0xff));
        }

        auto current_unix_u32() noexcept -> std::uint32_t {
            auto const now = std::chrono::system_clock::now().time_since_epoch();
            auto const secs = std::chrono::duration_cast<std::chrono::seconds>(now).count();
            return static_cast<std::uint32_t>(secs);
        }

        auto ascii_lower_equal(std::string_view input, std::string_view target) noexcept -> bool {
            if (input.size() != target.size()) return false;
            for (std::size_t i = 0; i < input.size(); ++i) {
                auto ch = static_cast<unsigned char>(input[i]);
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<unsigned char>(ch - 'A' + 'a');
                if (ch != static_cast<unsigned char>(target[i])) return false;
            }
            return true;
        }
    }

    auto parse_obfs_mode(std::string_view name) noexcept -> std::expected<ObfsMode, Error> {
        if (name.empty() || ascii_lower_equal(name, "none")) return ObfsMode::none;
        if (ascii_lower_equal(name, "http")) return ObfsMode::http;
        if (ascii_lower_equal(name, "tls")) return ObfsMode::tls;
        return std::unexpected(Error::invalid_request);
    }

    auto obfs_mode_name(ObfsMode mode) noexcept -> std::string_view {
        switch (mode) {
            case ObfsMode::none: return "none";
            case ObfsMode::http: return "http";
            case ObfsMode::tls: return "tls";
        }
        return "none";
    }

    auto validate_tls_obfs_client_hello_trailer(View trailer) noexcept -> bool {
        return trailer.size() == tls_obfs_client_hello_trailer_len &&
               std::ranges::equal(trailer, client_hello_trailer);
    }

    auto append_tls_obfs_records(Bytes& out, View payload) -> void {
        while (!payload.empty()) {
            auto const chunk = std::min(payload.size(), tls_obfs_record_payload_len);
            out.push_back(0x17);
            out.push_back(0x03);
            out.push_back(0x03);
            append_be16(out, static_cast<std::uint16_t>(chunk));
            out.insert(out.end(), payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(chunk));
            payload = payload.subspan(chunk);
        }
    }

    auto build_tls_obfs_client_hello(std::string_view host, View payload) -> std::optional<Bytes> {
        if (host.empty()) host = default_tls_obfs_host;
        if (host.size() > max_tls_obfs_host_len) return std::nullopt;
        auto const first_len = std::min(payload.size(), tls_obfs_client_hello_payload_len);
        auto const first = payload.first(first_len);
        auto const rest = payload.subspan(first_len);

        std::array<std::uint8_t, 28> random_tail{};
        std::array<std::uint8_t, 32> session_id{};
        if (!crypto::random_bytes(random_tail) || !crypto::random_bytes(session_id)) return std::nullopt;

        auto const extra_records = rest.empty()
            ? std::size_t{0}
            : (rest.size() + tls_obfs_record_payload_len - 1) / tls_obfs_record_payload_len;
        Bytes out;
        out.reserve(client_hello_overhead + host.size() + payload.size() + extra_records * tls_obfs_record_header_len);

        out.insert(out.end(), {0x16, 0x03, 0x01});
        append_be16(out, static_cast<std::uint16_t>(client_record_overhead + host.size() + first_len));
        out.insert(out.end(), {0x01, 0x00});
        append_be16(out, static_cast<std::uint16_t>(client_handshake_overhead + host.size() + first_len));
        out.insert(out.end(), {0x03, 0x03});
        append_be32(out, current_unix_u32());
        out.insert(out.end(), random_tail.begin(), random_tail.end());
        out.push_back(0x20);
        out.insert(out.end(), session_id.begin(), session_id.end());
        append_be16(out, 0x0038);
        out.insert(out.end(), client_cipher_suites.begin(), client_cipher_suites.end());
        out.insert(out.end(), {0x01, 0x00});
        append_be16(out, static_cast<std::uint16_t>(client_extensions_overhead + host.size() + first_len));
        append_be16(out, 0x0023);
        append_be16(out, static_cast<std::uint16_t>(first_len));
        out.insert(out.end(), first.begin(), first.end());
        append_be16(out, 0x0000);
        append_be16(out, static_cast<std::uint16_t>(host.size() + 5));
        append_be16(out, static_cast<std::uint16_t>(host.size() + 3));
        out.push_back(0x00);
        append_be16(out, static_cast<std::uint16_t>(host.size()));
        for (char ch : host) out.push_back(static_cast<std::uint8_t>(ch));
        out.insert(out.end(), client_hello_trailer.begin(), client_hello_trailer.end());
        append_tls_obfs_records(out, rest);
        return out;
    }

    auto build_tls_obfs_server_hello(View payload) -> std::optional<Bytes> {
        auto const first_len = std::min(payload.size(), tls_obfs_record_payload_len);
        auto const first = payload.first(first_len);
        auto const rest = payload.subspan(first_len);

        std::array<std::uint8_t, 28> random_tail{};
        std::array<std::uint8_t, 32> session_id{};
        if (!crypto::random_bytes(random_tail) || !crypto::random_bytes(session_id)) return std::nullopt;

        auto const extra_records = rest.empty()
            ? std::size_t{0}
            : (rest.size() + tls_obfs_record_payload_len - 1) / tls_obfs_record_payload_len;
        Bytes out;
        out.reserve(tls_obfs_server_hello_payload_offset + payload.size() + extra_records * tls_obfs_record_header_len);

        out.insert(out.end(), {0x16, 0x03, 0x01});
        append_be16(out, 91);
        out.insert(out.end(), {0x02, 0x00, 0x00, 0x57, 0x03, 0x03});
        append_be32(out, current_unix_u32());
        out.insert(out.end(), random_tail.begin(), random_tail.end());
        out.push_back(0x20);
        out.insert(out.end(), session_id.begin(), session_id.end());
        out.insert(out.end(), server_hello_suffix.begin(), server_hello_suffix.end());
        append_be16(out, static_cast<std::uint16_t>(first_len));
        out.insert(out.end(), first.begin(), first.end());
        append_tls_obfs_records(out, rest);
        return out;
    }
}
