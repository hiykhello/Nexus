// Regression test for R2B1-M8: TunDefaultPolicy rollback retains ownership and succeeds cleanly
// when rebuilding the optional route_index_ hash map throws std::bad_alloc after exact kernel restore.
import std;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import platform.routing_rule;
import packet.tun_linux;
import packet.tun_network_types;
import packet.tun_network_records;
import packet.tun_network_view;
import packet.tun_network;
import packet.tun_default_policy;
import test.lease_support;

namespace {
    namespace p = ::packet;
    namespace a = ::platform::netlink_abi;
    namespace n = ::platform::netlink;
    namespace r = ::platform::routing;
    namespace d = ::packet::tun_network_detail;
    namespace t = test::lease;

    std::atomic<bool> g_fail_alloc{false};
    std::atomic<unsigned> g_oom_hits{0};

    auto alloc_impl(std::size_t size, std::size_t alignment = 0) -> void* {
        if (g_fail_alloc.load(std::memory_order_acquire)) {
            g_oom_hits.fetch_add(1, std::memory_order_acq_rel);
            throw std::bad_alloc{};
        }
        auto count = std::max<std::size_t>(size, 1);
        auto* ptr = alignment
            ? std::aligned_alloc(alignment, ((count + alignment - 1) / alignment) * alignment)
            : std::malloc(count);
        if (!ptr) throw std::bad_alloc{};
        return ptr;
    }
}

auto operator new(std::size_t size) -> void* { return alloc_impl(size); }
auto operator new[](std::size_t size) -> void* { return alloc_impl(size); }
auto operator new(std::size_t size, std::align_val_t al) -> void* { return alloc_impl(size, static_cast<std::size_t>(al)); }
auto operator new[](std::size_t size, std::align_val_t al) -> void* { return alloc_impl(size, static_cast<std::size_t>(al)); }
auto operator delete(void* ptr) noexcept -> void { std::free(ptr); }
auto operator delete[](void* ptr) noexcept -> void { std::free(ptr); }
auto operator delete(void* ptr, std::size_t) noexcept -> void { std::free(ptr); }
auto operator delete[](void* ptr, std::size_t) noexcept -> void { std::free(ptr); }
auto operator delete(void* ptr, std::align_val_t) noexcept -> void { std::free(ptr); }
auto operator delete[](void* ptr, std::align_val_t) noexcept -> void { std::free(ptr); }
auto operator delete(void* ptr, std::size_t, std::align_val_t) noexcept -> void { std::free(ptr); }
auto operator delete[](void* ptr, std::size_t, std::align_val_t) noexcept -> void { std::free(ptr); }

namespace {
    struct RollbackOomHooks : n::NoHooks {
        static inline bool armed = false;
        static inline bool failed_once = false;
        static inline unsigned update_mutations = 0;
        static inline unsigned rollback_dumps = 0;

        static auto before_send(std::span<std::uint8_t const>, bool mutation) noexcept -> std::error_code {
            if (!armed) return {};
            if (mutation) {
                ++update_mutations;
                // Fail the 2nd batch mutation inside update_routes so rollback() runs after 1 route was added.
                if (!failed_once && update_mutations == 2) {
                    failed_once = true;
                    return std::make_error_code(std::errc::permission_denied);
                }
            } else if (failed_once) {
                ++rollback_dumps;
            }
            return {};
        }

        static auto after_receive(std::span<std::uint8_t> bytes, bool mutation) noexcept -> n::ReceiveFault {
            // Rollback performs 2 route-table dumps (pre-restore v4+v6 = 2, post-restore verification v4+v6 = 4).
            // Linux netlink delivers NLMSG_DONE (type 3) in its own final packet AFTER all route records have been
            // parsed into `verified`. Arm OOM on that NLMSG_DONE so the very next heap allocation is rebuild_route_index()!
            if (armed && failed_once && !mutation && rollback_dumps >= 4 && bytes.size() >= 6) {
                std::uint16_t nltype = 0;
                std::memcpy(&nltype, bytes.data() + 4, sizeof(nltype));
                if (nltype == a::NLMSG_DONE) g_fail_alloc.store(true, std::memory_order_release);
            }
            return n::ReceiveFault::none;
        }
    };

    auto prefix4(std::uint8_t a0, std::uint8_t a1, std::uint8_t a2, std::uint8_t a3, std::uint8_t pfx) -> p::TunAddress {
        p::TunAddress addr{};
        addr.family = 4; addr.prefix = pfx;
        addr.bytes[0] = a0; addr.bytes[1] = a1; addr.bytes[2] = a2; addr.bytes[3] = a3;
        return addr;
    }

    auto clean(n::Socket<>& control) -> bool {
        bool empty = true;
        for (std::uint8_t family : {4, 6}) {
            t::require(control.dump(a::RTM_GETRULE, d::native_family(family), t::deadline(),
                [&](n::Message msg) -> std::expected<void, n::Failure> {
                    auto parsed = r::parse_rule(msg);
                    if (!parsed) return std::unexpected(parsed.error());
                    if ((parsed->priority >= 10000 && parsed->priority <= 10005) ||
                        parsed->table == 60000 || parsed->table == 60001 || parsed->table == 60002) empty = false;
                    return {};
                }).has_value());
            t::require(d::View(control, 0, t::deadline()).template routes<d::GatewayRouteRecord>(family,
                [&](auto const& route) -> std::expected<void, n::Failure> {
                    if (route.table == 60000 || route.table == 60001 || route.table == 60002) empty = false;
                    return {};
                }).has_value());
        }
        return empty;
    }
}

auto main(int argc, char** argv) -> int {
    try {
        t::isolation(argc, argv);
        auto settings = t::options();
        settings.route_count = 0;
        auto device = p::LinuxTun::create("nx-rboom");
        t::require(device.has_value());
        auto lease = p::TunNetworkLease<>::create(*device, settings);
        t::require(lease.has_value() && lease->start(t::deadline()).has_value());

        p::TunDefaultOptions opts{};
        opts.dynamic_route_table = true;
        std::array<p::TunAddress, 2> initial_inc{prefix4(10, 80, 0, 0, 24), prefix4(10, 81, 0, 0, 24)};
        p::TunDefaultPolicy<RollbackOomHooks> policy;
        t::require(policy.start(*lease, opts, t::deadline(), t::deadline(), {}, {}, initial_inc).has_value());

        // Trigger update_routes failure + rollback + OOM on rollback's rebuild_route_index().
        std::array<p::TunAddress, 2> next_inc{prefix4(10, 82, 0, 0, 24), prefix4(10, 83, 0, 0, 24)};
        RollbackOomHooks::armed = true;
        auto upd = policy.update_routes({}, next_inc, t::deadline(), t::deadline());
        g_fail_alloc.store(false, std::memory_order_release);
        RollbackOomHooks::armed = false;

        // OOM MUST have fired inside rollback's rebuild_route_index(), yet rollback must STILL report
        // clean restoration (original netlink error, NOT drift/uncertain, NOT throwing bad_alloc).
        t::require(RollbackOomHooks::failed_once);
        t::require(g_oom_hits.load(std::memory_order_acquire) >= 1);
        t::require(!upd.has_value() && upd.error().code == p::TunPolicyError::netlink);
        t::require(policy.check().has_value());

        // Subsequent update_routes must succeed even starting from route_index_valid_ == false (linear scan fallback).
        t::require(policy.update_routes({}, next_inc, t::deadline(), t::deadline()).has_value());
        t::require(policy.check().has_value());

        // Stop must remove every owned route/rule cleanly with zero preserved and zero uncertain.
        auto report = policy.stop(t::deadline());
        t::require(!report.uncertain && !report.preserved && policy.drained());
        n::Socket<> control;
        t::require(control.open().has_value() && clean(control));
        auto cleanup = lease->stop(t::deadline());
        t::require(!cleanup.total && lease->drained());
        std::println("tun_rollback_oom_unit: ALL PASSED (oom_hits={}, rollback retained ownership & recovered cleanly)",
                     g_oom_hits.load(std::memory_order_acquire));
    } catch (int code) {
        g_fail_alloc.store(false, std::memory_order_release);
        return code;
    }
    return 0;
}
