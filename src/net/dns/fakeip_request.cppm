export module dns.fakeip_request;
import std;
import dns.fakeip_registry;
import dns.fakeip_target;
import dns.fakeip_shared;

export namespace dns {
    template<class Request>
    concept FakeIpAddressRequest = requires(Request r, Request const cr) {
        { cr.status == decltype(cr.status)::accepted } -> std::convertible_to<bool>;
        { cr.port } -> std::convertible_to<std::uint16_t>;
        { cr.address_type } -> std::convertible_to<std::uint8_t>;
        { cr.address_length } -> std::convertible_to<std::uint8_t>;
        { cr.address.data() } -> std::convertible_to<std::uint8_t const*>;
        { cr.address.size() } -> std::convertible_to<std::size_t>;
        r.address_type = std::uint8_t{3};
        r.address_length = std::uint8_t{0};
        r.address.fill(0);
    };

    template<FakeIpAddressRequest Request>
    struct FakeIpRequest {
        Request request;
        // Null for an ordinary destination. Registry must outlive this handle;
        // release after all connection activity, on the registry executor.
        std::unique_ptr<FakeIpTarget> target;
    };

    template<FakeIpAddressRequest Request>
    struct SharedFakeIpRequest {
        Request request;
        std::unique_ptr<FakeIpShared::Target> target;
    };

    [[nodiscard]] auto acquire_fakeip_target(FakeIpRegistry& registry, std::span<std::uint8_t const> address,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<std::unique_ptr<FakeIpTarget>, FakeIpRegistryError>;

    [[nodiscard]] auto acquire_fakeip_target(FakeIpShared& registry, std::span<std::uint8_t const> address,
        std::uint64_t view) -> std::expected<std::unique_ptr<FakeIpShared::Target>, FakeIpRegistryError>;

    namespace detail {
        template<class Result, FakeIpAddressRequest Request, class Acquire>
        auto translate_request(Request const& request, Acquire acquire)
            -> std::expected<Result, FakeIpRegistryError> {
            if (request.status != decltype(request.status)::accepted || request.port == 0)
                return std::unexpected(FakeIpRegistryError::invalid);
            if (request.address_type == 3 && request.address_length > 0)
                return Result{request, {}};
            if ((request.address_type != 1 || request.address_length != 4) &&
                (request.address_type != 4 || request.address_length != 16))
                return std::unexpected(FakeIpRegistryError::invalid);
            auto target = acquire(std::span(request.address).first(request.address_length));
            if (!target) return std::unexpected(target.error());
            if (!*target) return Result{request, {}};
            auto const& domain = (*target)->mapping().domain;
            if (domain.size() > request.address.size())
                return std::unexpected(FakeIpRegistryError::invalid);
            auto converted = request;
            converted.address_type = 3;
            converted.address_length = static_cast<std::uint8_t>(domain.size());
            converted.address.fill(0);
            std::ranges::copy(domain, converted.address.begin());
            return Result{converted, std::move(*target)};
        }
    }

    // Converts IPv4 and IPv4-mapped IPv6 FakeIPs to their domain before route
    // preflight and resolution. Ordinary addresses and domains pass through.
    template<FakeIpAddressRequest Request>
    [[nodiscard]] auto translate_fakeip_request(FakeIpRegistry& registry, Request const& request,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<FakeIpRequest<Request>, FakeIpRegistryError> {
        return detail::translate_request<FakeIpRequest<Request>>(request,
            [&](std::span<std::uint8_t const> address) {
                return acquire_fakeip_target(registry, address, view, now);
            });
    }

    template<FakeIpAddressRequest Request>
    [[nodiscard]] auto translate_fakeip_request(FakeIpShared& registry, Request const& request,
        std::uint64_t view) -> std::expected<SharedFakeIpRequest<Request>, FakeIpRegistryError> {
        return detail::translate_request<SharedFakeIpRequest<Request>>(request,
            [&](std::span<std::uint8_t const> address) {
                return acquire_fakeip_target(registry, address, view);
            });
    }

    // Reject every resolved address in a registered FakeIP range, including
    // mapped IPv4, before it is considered for a network connection.
    [[nodiscard]] auto validate_fakeip_resolution(FakeIpRegistry const& registry,
        std::span<std::uint8_t const> address) -> std::expected<void, FakeIpRegistryError>;
    [[nodiscard]] auto validate_fakeip_resolution(FakeIpShared const& registry,
        std::span<std::uint8_t const> address) -> std::expected<void, FakeIpRegistryError>;
}
