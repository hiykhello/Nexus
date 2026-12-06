module;
#include <proxy/proxy_macros.h>

export module masque.ip_server;
import std;
import containers.inplace_vector;
import proxy.v4;
import masque.connect_ip;
import masque.ip_control;
import masque.ip_receiver;

export namespace masque {
    inline constexpr std::size_t ip_server_mtu = 1280;
    enum class IpServerWrite { sent, blocked, failed };

    PRO_DEF_MEM_DISPATCH(IpServerOpen, open);
    PRO_DEF_MEM_DISPATCH(IpServerClose, close);
    PRO_DEF_MEM_DISPATCH(IpServerHealthy, healthy);
    PRO_DEF_MEM_DISPATCH(IpServerRead, read);
    PRO_DEF_MEM_DISPATCH(IpServerWriteDispatch, write);
    PRO_DEF_MEM_DISPATCH(IpServerAddresses, addresses);
    PRO_DEF_MEM_DISPATCH(IpServerRoutes, routes);
    PRO_DEF_MEM_DISPATCH(IpServerDeviceName, device_name);
    PRO_DEF_MEM_DISPATCH(IpServerSetWake, set_wake);

    // The listener owns the port. At most one authenticated CONNECT-IP
    // request can acquire it, and only that request can send or receive.
    struct IpServerPortFacade : pro::facade_builder
        ::add_convention<IpServerOpen, bool() noexcept>
        ::add_convention<IpServerClose, void() noexcept>
        ::add_convention<IpServerHealthy, bool() const noexcept>
        ::add_convention<IpServerRead, std::optional<std::size_t>(std::span<std::uint8_t>) noexcept>
        ::add_convention<IpServerWriteDispatch, IpServerWrite(std::span<std::uint8_t const>) noexcept>
        ::add_convention<IpServerAddresses, std::span<AddressEntry const>() const noexcept>
        ::add_convention<IpServerRoutes, std::span<RouteEntry const>() const noexcept>
        ::add_convention<IpServerDeviceName, std::string() const>
        ::add_convention<IpServerSetWake, void(void(*)(void*) noexcept, void*) noexcept>
        ::build {};

    using IpServerPort = pro::proxy<IpServerPortFacade>;

    class IpServerStream {
        using Packet = containers::inplace_vector<std::uint8_t, ip_server_mtu>;
        struct ReceiverSink {
            IpServerStream& owner;
            auto assigned(std::span<AddressEntry const> entries) noexcept -> bool;
            auto routes(std::span<RouteEntry const> entries) noexcept -> bool;
            auto requested(std::span<AddressEntry const> entries) noexcept -> bool;
            auto packet(std::span<std::uint8_t const> bytes) noexcept -> void;
        };

        static constexpr std::size_t max_configured_addresses = 2;
        IpServerPort& port_;
        ConnectIpScope scope_;
        ReceiverSink sink_;
        IpReceiver<ReceiverSink, ip_server_mtu + 16, 2, 16, 8> incoming_;
        std::array<AddressEntry, 8> assignments_{};
        std::size_t assignment_count_ = 0;
        std::array<RouteEntry, 16> routes_{};
        std::size_t route_count_ = 0;
        containers::inplace_vector<Packet, 8> ingress_;
        std::size_t uploaded_ = 0;
        bool open_ = false, failed_ = false, assignments_pending_ = false, routes_pending_ = false, withdrawing_ = false;

        auto active() const noexcept -> bool { return open_ && !failed_; }
        auto permits(std::span<std::uint8_t const> bytes, bool client_to_tun) const noexcept -> bool;
        auto permits_datagram(std::span<std::uint8_t const> bytes) const noexcept -> bool;
        auto on_assigned(std::span<AddressEntry const> entries) noexcept -> bool;
        auto on_routes(std::span<RouteEntry const> entries) noexcept -> bool;
        auto on_requested(std::span<AddressEntry const> entries) noexcept -> bool;
        auto on_packet(std::span<std::uint8_t const> bytes) noexcept -> void;

    public:
        IpServerStream(IpServerPort&, ConnectIpScope);
        IpServerStream(IpServerStream const&) = delete;
        auto operator=(IpServerStream const&) -> IpServerStream& = delete;
        ~IpServerStream();
        auto start() noexcept -> bool;
        auto stop() noexcept -> void;
        auto withdraw() noexcept -> void;
        auto failed() const noexcept -> bool;
        auto feed(std::span<std::uint8_t const>) noexcept -> bool;
        auto datagram(std::span<std::uint8_t const>) noexcept -> bool;
        auto poll() noexcept -> bool;
        auto take_uploaded() noexcept -> std::size_t;
        auto output(std::span<std::uint8_t>, std::size_t* payload_size = nullptr) -> std::size_t;
    };
}
