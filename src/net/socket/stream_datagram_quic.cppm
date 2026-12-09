// QUIC Initial stream inspection helper for stream datagram routing.
export module net.stream_datagram_quic;
import std;
import capy;
import corosio;
import sniff.udp_quic;

export namespace net::stream_datagrams {
    using Clock = std::chrono::steady_clock;
    namespace capy = ::capy;
    namespace io = ::corosio;

    // The upload task may append to pending, while this serialized process
    // task inspects it. It never removes entries during this wait. The fixed
    // lookahead bound preserves the queue's existing byte/count budgets.
    template<class State>
    auto inspect_quic(State& state, typename State::Packet& packet, Clock::time_point deadline,
        std::uint32_t max_packets = 16, std::uint32_t max_bytes = sniff::kDefaultSniffMaxCryptoBytes)
        -> capy::task<sniff::QuicProbeResult> {
        using namespace std::chrono_literals;
        if (state.session.closed || state.canceled || Clock::now() >= packet.deadline) {
            packet.quic = sniff::QuicProbeResult{};
            co_return *packet.quic;
        }
        if (packet.quic) co_return *packet.quic;
        auto& classification = packet.quic.emplace();
        deadline = std::min(deadline, packet.deadline);
        auto probe = sniff::make_quic_probe(max_bytes);
        if (!probe) co_return classification;
        auto result = probe->feed(packet.payload);
        if (result.status == sniff::QuicProbeStatus::matched) {
            if (Clock::now() < deadline) classification = std::move(result);
            co_return classification;
        }
        if (result.status != sniff::QuicProbeStatus::waiting) co_return classification;
        std::vector<std::size_t> members;
        members.reserve(max_packets ? std::min<std::size_t>(max_packets, 64) : 16);
        std::size_t index = 0;
        auto const lookahead_cap = max_packets ? std::size_t(max_packets) : std::numeric_limits<std::size_t>::max();
        while (!state.session.closed && !state.canceled && Clock::now() < deadline && index < lookahead_cap) {
            if (std::ranges::any_of(members, [&](auto member) {
                return Clock::now() >= state.pending[member].deadline;
            })) break;
            if (index >= state.pending.size()) {
                auto [error] = co_await io::delay(1ms);
                if (error) state.session.close();
                continue;
            }
            auto& next = state.pending[index];
            if (Clock::now() < next.deadline && next.destination == packet.destination) {
                auto observed = probe->feed(next.payload);
                if (observed.status == sniff::QuicProbeStatus::waiting ||
                    observed.status == sniff::QuicProbeStatus::matched ||
                    observed.status == sniff::QuicProbeStatus::unknown)
                    members.push_back(index);
                if (observed.status == sniff::QuicProbeStatus::matched) {
                    classification = std::move(observed);
                    break;
                }
                if (observed.status == sniff::QuicProbeStatus::unknown) break;
            }
            ++index;
        }
        if (state.session.closed || state.canceled || Clock::now() >= deadline ||
            std::ranges::any_of(members, [&](auto member) {
                return Clock::now() >= state.pending[member].deadline;
            }))
            classification = {};
        for (auto member : members) {
            state.pending[member].quic = classification;
        }
        co_return classification;
    }
}
