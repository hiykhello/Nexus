// Linux recvmmsg batch drain helper for Shadowsocks UDP listener receive.
export module ss_udp.receive_drain;
import std;
import platform.udp_batch;
import shadowsocks.udp_dispatch;
import ss_udp.listener_ingress;

export namespace shadowsocks::detail {
    class ReadyDatagramDrainer {
        std::vector<std::uint8_t> batch_slab_;
    public:
        template<class OnDatagram>
        [[nodiscard]] auto drain(std::uintptr_t handle, std::span<std::uint8_t>,
            std::stop_source const& cancellation, OnDatagram&& on_datagram) -> bool {
            if (batch_slab_.empty()) batch_slab_.resize(8 * 65536);
            std::array<platform::UdpRecvSlot, 8> slots{};
            std::array<std::optional<UdpListenerIngress::Datagram>, 8> dgs{};
            for (std::size_t i = 0; i < 8; ++i) {
                slots[i].data = batch_slab_.data() + i * 65536;
                slots[i].capacity = 65536;
            }
            int const fd = static_cast<int>(handle);
            for (unsigned round = 0; round < 4 && !cancellation.stop_requested(); ++round) {
                auto got = UdpListenerIngress::read_batch(fd, slots, dgs);
                if (!got) return false;
                if (*got == 0) break;
                for (std::size_t i = 0; i < *got && !cancellation.stop_requested(); ++i) {
                    if (!dgs[i]) continue;
                    on_datagram(std::span<std::uint8_t const>(slots[i].data, dgs[i]->size), dgs[i]->source);
                }
                if (*got < slots.size()) break;
            }
            return true;
        }
    };
}
