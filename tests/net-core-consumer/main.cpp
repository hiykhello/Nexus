import std;
import sniff.tls;
import quic.http3_client;
import quic.transport_options;
import dns.fakeip_registry;
import dns.fakeip_request;
import rules;

namespace {
    // Custom application-owned request type proving dns.fakeip_request is
    // decoupled from socks5 / protocols.
    struct AppRequest {
        enum class Status : std::uint8_t { pending, accepted };
        Status status = Status::accepted;
        std::uint8_t address_type = 1;
        std::array<std::uint8_t, 255> address{};
        std::uint8_t address_length = 4;
        std::uint16_t port = 443;
    };
}

auto main() -> int {
    // 1. Verify net-core TLS sniffer + generic QUIC/HTTP3 options.
    sniff::TlsSniffer sniffer{};
    std::array<std::uint8_t, 6> not_tls{0x47, 0x45, 0x54, 0x20, 0x2f, 0x20};
    std::array<std::uint8_t, 256> scratch{};
    if (sniffer.feed(not_tls, scratch).status != sniff::TlsStatus::not_tls) return 1;

    quic::TransportOptions opts{};
    opts.handshake_timeout = std::chrono::milliseconds(3000);
    if (!opts.valid()) return 2;

    // 2. Verify dns.fakeip_request with a custom non-SOCKS5 request type.
    dns::FakeIpRegistry registry(16);
    AppRequest req{};
    req.address[0] = 93;
    req.address[1] = 184;
    req.address[2] = 216;
    req.address[3] = 34;
    auto translated = dns::translate_fakeip_request(registry, req, 1, std::chrono::steady_clock::now());
    if (!translated || translated->target != nullptr || translated->request.address_type != 1) return 3;

    // 3. Verify policy rule engine compiles and works standalone.
    if (!rules::valid_domain("example.com") || rules::valid_domain("invalid domain")) return 4;

    std::println("net-core + dns + policy standalone consumer ok");
    return 0;
}
