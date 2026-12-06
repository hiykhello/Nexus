// Non-Linux ready-only burst drain helper for Shadowsocks UDP listener receive.
export module ss_udp.receive_drain;
import std;
import shadowsocks.udp_dispatch;
import ss_udp.listener_ingress;

export namespace shadowsocks::detail {
    class ReadyDatagramDrainer {
    public:
        template<class OnDatagram>
        [[nodiscard]] auto drain(std::uintptr_t handle, std::span<std::uint8_t> buffer,
            std::stop_source const& cancellation, OnDatagram&& on_datagram) -> bool {
            // Ready-only burst drain (up to 16 already-queued datagrams per wakeup).
            for (unsigned burst = 0; burst < 16 && !cancellation.stop_requested(); ++burst) {
                auto packet = UdpListenerIngress::read(handle, buffer);
                if (!packet) return false;
                if (!*packet) break;
                auto const& datagram = **packet;
                on_datagram(std::span<std::uint8_t const>(buffer).first(datagram.size), datagram.source);
            }
            return true;
        }
    };
}
