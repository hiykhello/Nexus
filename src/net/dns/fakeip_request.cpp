module dns.fakeip_request;
import std;
import dns.fakeip;
import dns.fakeip_registry;
import dns.fakeip_target;
import dns.fakeip_shared;

namespace dns {
    auto acquire_fakeip_target(FakeIpRegistry& registry, std::span<std::uint8_t const> address,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<std::unique_ptr<FakeIpTarget>, FakeIpRegistryError> {
        auto key = fakeip_ipv4_key(address);
        if (!key) return std::unique_ptr<FakeIpTarget>{};
        return registry.acquire(*key, view, now);
    }

    auto acquire_fakeip_target(FakeIpShared& registry, std::span<std::uint8_t const> address,
        std::uint64_t view) -> std::expected<std::unique_ptr<FakeIpShared::Target>, FakeIpRegistryError> {
        if (!registry.sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
        return registry.acquire(address, view);
    }

    auto validate_fakeip_resolution(FakeIpRegistry const& registry, std::span<std::uint8_t const> address)
        -> std::expected<void, FakeIpRegistryError> {
        if (address.size() != 4 && address.size() != 16) return std::unexpected(FakeIpRegistryError::invalid);
        auto key = fakeip_ipv4_key(address);
        if (key && registry.contains(*key)) return std::unexpected(FakeIpRegistryError::unknown);
        return {};
    }

    auto validate_fakeip_resolution(FakeIpShared const& registry, std::span<std::uint8_t const> address)
        -> std::expected<void, FakeIpRegistryError> {
        auto inside = registry.contains(address);
        if (!inside) return std::unexpected(inside.error());
        if (*inside) return std::unexpected(FakeIpRegistryError::unknown);
        return {};
    }
}
