export module state.fakeip_types;
import std;
export import state.core;

export namespace state {
    enum class CrashMode { range_reserve, per_mapping };

    struct FakeIpScope {
        std::uint32_t first, last, alloc_first, alloc_last;
        // Additional pool identity (including the IPv6 CIDR), canonical exclusions
        // are numeric inclusive ranges ordered by starting address.
        Fingerprint identity{};
        std::vector<std::pair<std::uint32_t, std::uint32_t>> exclude_cidrs;
    };

    struct FakeIpRow {
        std::uint32_t address;
        std::uint64_t view;
        std::string domain;
    };

    struct FakeIpMeta {
        std::array<std::byte, 16> owner{};
        std::uint64_t reserved = 0, generation = 1;
    };

    struct FakeIpReplay {
        std::vector<FakeIpRow> rows;
        std::size_t wal_bytes = 0;
    };
}
