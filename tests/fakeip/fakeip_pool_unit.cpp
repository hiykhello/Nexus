import std;
import dns.fakeip;
import dns.fakeip_registry;
import dns.fakeip_shared;
import dns.message;
import dns.message_fakeip;

namespace {
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    auto check(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto case_and_view_isolation() -> void {
        constexpr std::uint32_t base = 0xc6120000u;
        auto pool = dns::FakeIpPool::create(base, base + 7, 10s, 0s);
        check(pool.has_value(), "create pool");
        auto t0 = Clock::now();
        auto a = (*pool)->publish("Example.COM.", 1, t0);
        check(a.has_value(), "publish first");
        auto a_hit = (*pool)->publish("example.com", 1, t0 + 1s);
        check(a_hit && *a_hit == *a, "case-insensitive & trailing-dot O(1) hit");
        auto b = (*pool)->publish("example.com", 2, t0 + 1s);
        check(b && b->address != a->address, "distinct views allocate distinct FakeIPs");
        auto b_hit = (*pool)->publish("EXAMPLE.COM", 2, t0 + 2s);
        check(b_hit && *b_hit == *b, "view 2 O(1) hit");
        auto invalid = (*pool)->publish("bad_domain..test", 1, t0 + 2s);
        check(!invalid && invalid.error() == dns::FakeIpError::invalid_name, "invalid name rejected");
    }

    auto eviction_and_backward_shift_invariants() -> void {
        constexpr std::uint32_t base = 0xc6120100u;
        auto pool_exp = dns::FakeIpPool::create(base, base + 15, 1s, 0s);
        check(pool_exp.has_value(), "create eviction pool");
        auto& pool = **pool_exp;
        auto t = Clock::now();
        std::vector<dns::FakeIpLease> initial;
        for (int i = 0; i < 16; ++i) {
            auto lease = pool.publish("d" + std::to_string(i) + ".test", 7, t);
            check(lease.has_value(), "fill slot");
            initial.push_back(*lease);
        }
        auto full = pool.publish("overflow.test", 7, t);
        check(!full && full.error() == dns::FakeIpError::full, "full pool rejects new domain");
        check(pool.pin(initial[3], t).has_value(), "pin d3.test");

        // Advance past ttl+grace so 15 unpinned slots become reusable and get evicted.
        t += 2s;
        std::vector<dns::FakeIpLease> replaced;
        for (int i = 0; i < 15; ++i) {
            auto lease = pool.publish("n" + std::to_string(i) + ".test", 7, t);
            check(lease.has_value(), "evict unpinned slot");
            check(lease->address != initial[3].address, "pinned slot not evicted");
            replaced.push_back(*lease);
        }
        // Pinned entry and all 15 replacements must still hit in O(1) forward index.
        auto d3_hit = pool.publish("D3.TEST.", 7, t);
        check(d3_hit && *d3_hit == initial[3], "pinned slot survives backward-shift erasures");
        for (int i = 0; i < 15; ++i) {
            auto hit = pool.publish("n" + std::to_string(i) + ".test", 7, t);
            check(hit && *hit == replaced[i], "replacement hits forward index");
            auto rev = pool.lookup(replaced[i].address, t);
            check(rev && *rev && (*rev)->domain == "n" + std::to_string(i) + ".test", "reverse matches forward");
        }
        // Unpin d3, advance time, and verify evicted d0 gets a new generation.
        check(pool.unpin(initial[3], t).has_value(), "unpin d3");
        t += 2s;
        auto d0_reborn = pool.publish("d0.test", 7, t);
        check(d0_reborn && d0_reborn->generation > initial[0].generation, "evicted domain removed from forward index");

        // Heavy churn on a small pool (8 slots, 200 rounds) to stress linear-probe backward shift.
        auto small_exp = dns::FakeIpPool::create(0xc6120200u, 0xc6120207u, 1s, 0s);
        check(small_exp.has_value(), "create small churn pool");
        auto& small = **small_exp;
        std::array<std::string, 8> live_names{};
        std::array<dns::FakeIpLease, 8> live_leases{};
        for (int round = 0; round < 200; ++round) {
            t += 2s;
            for (int i = 0; i < 8; ++i) {
                auto name = "r" + std::to_string(round) + "-s" + std::to_string(i) + ".churn.test";
                auto lease = small.publish(name, static_cast<std::uint64_t>(round % 3), t);
                check(lease.has_value(), "churn publish");
                live_names[i] = name;
                live_leases[i] = *lease;
            }
            for (int i = 0; i < 8; ++i) {
                auto hit = small.publish(live_names[i], static_cast<std::uint64_t>(round % 3), t);
                check(hit && *hit == live_leases[i], "churn forward hit invariant");
            }
        }
    }

    auto restore_sync() -> void {
        constexpr std::uint32_t base = 0xc6120300u;
        auto pool_exp = dns::FakeIpPool::create(base, base + 3, 1s, 0s);
        check(pool_exp.has_value(), "create restore pool");
        auto& pool = **pool_exp;
        check(pool.restore(base + 2, 5, "restored.test"), "restore mapping");
        check(!pool.restore(base + 2, 5, "dup.test"), "reject duplicate restore slot");
        check(!pool.restore(base + 3, 5, "RESTORED.TEST"), "reject duplicate (view, domain) restore");
        auto t = Clock::now();
        auto new_after_restore = pool.publish("after-restore.test", 5, t);
        auto hit = pool.publish("RESTORED.TEST.", 5, t);
        check(hit && hit->address == base + 2 && hit->generation == 1, "restored mapping indexed for O(1) hit");
        check(new_after_restore && new_after_restore->generation != hit->generation, "post-restore publish generation avoids collision");
        t += 2s;
        for (int i = 0; i < 4; ++i) {
            auto lease = pool.publish("fresh" + std::to_string(i) + ".test", 5, t);
            check(lease.has_value(), "evict restored mapping after expiry");
        }
        t += 2s;
        auto republished = pool.publish("restored.test", 5, t);
        check(republished && republished->generation > 1, "evicted restored mapping cleanly cleared from index");
    }

    auto non_ula_discard_and_ptr_reverse() -> void {
        constexpr std::uint32_t base = 0xc6120000u; // 198.18.0.0/29
        dns::FakeIpIpv6Range discard{{0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 64}; // 100::/64
        std::array<std::uint8_t, 16> in_discard{0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc6, 0x12, 0x00, 0x01};
        std::array<std::uint8_t, 16> out_discard{0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc6, 0x12, 0x00, 0x01};
        check(discard.contains(in_discard), "100::/64 contains 100::c612:1");
        check(!discard.contains(out_discard), "100::/64 rejects 101::c612:1");

        // PTR parser checks (case-insensitive, optional trailing dot, strict labels)
        auto p4 = dns::parse_fakeip_ptr_address("1.0.18.198.IN-ADDR.ARPA.");
        check(p4 && p4->size == 4 && p4->bytes[0] == 198 && p4->bytes[1] == 18 && p4->bytes[2] == 0 && p4->bytes[3] == 1, "parse IPv4 PTR");
        check(!dns::parse_fakeip_ptr_address("01.0.18.198.in-addr.arpa"), "reject leading zero in IPv4 PTR");
        check(!dns::parse_fakeip_ptr_address("256.0.18.198.in-addr.arpa"), "reject >255 octet in IPv4 PTR");
        auto p6 = dns::parse_fakeip_ptr_address("1.0.0.0.2.1.6.C.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.ip6.arpa");
        check(p6 && p6->size == 16 && std::ranges::equal(p6->bytes, in_discard), "parse IPv6 100::c612:1 PTR");
        check(!dns::parse_fakeip_ptr_address("1.0.ip6.arpa"), "reject short IPv6 PTR");

        dns::FakeIpShared shared(4, {}, discard);
        check(shared.add(base, base + 7, base + 1, base + 6, 30s, 5s).has_value(), "add shared pool");
        check(shared.seal().has_value(), "seal shared pool");
        auto a_q = dns::make_query(0x1111, {"origin.test", 1});
        check(a_q.has_value(), "build A query");
        auto a_resp = shared.respond(base, *a_q, 1, false);
        check(a_resp.has_value(), "publish origin.test in view 1");
        check((*a_resp)->finish(true).has_value(), "finish publication");

        auto check_ptr_hit = [&](std::string_view ptr_name, std::string_view expected_domain) {
            dns::QueryMessage q{0x2222, 0x0100, {std::string(ptr_name), 12, 1}, {}};
            auto res = dns::fakeip_ptr_response(shared, q, 1);
            check(res.has_value() && res->has_value(), "FakeIP PTR returns synthetic reply");
            auto parsed = dns::parse_response(**res, q.id, q.question);
            check(parsed && parsed->rcode == 0 && parsed->records.size() == 1, "FakeIP PTR NOERROR with 1 answer");
            auto const& rr = parsed->records[0];
            check(rr.type == 12 && rr.klass == 1 && rr.ttl == 30, "FakeIP PTR RR type/class/ttl");
            auto expected_wire = dns::make_query(0, {std::string(expected_domain), 1});
            check(expected_wire && expected_wire->size() >= 16, "encode expected PTR target");
            dns::Bytes expected_rdata(expected_wire->begin() + 12, expected_wire->end() - 4);
            dns::Bytes actual_rdata(parsed->wire.begin() + rr.data_offset, parsed->wire.begin() + rr.data_offset + rr.data_length);
            check(actual_rdata == expected_rdata, "FakeIP PTR RDATA matches mapped domain");
        };
        check_ptr_hit("1.0.18.198.in-addr.arpa", "origin.test");
        check_ptr_hit("1.0.0.0.2.1.6.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.ip6.arpa", "origin.test");

        auto check_ptr_nxdomain = [&](std::string_view ptr_name, std::uint64_t view) {
            dns::QueryMessage q{0x3333, 0x0100, {std::string(ptr_name), 12, 1}, {}};
            auto res = dns::fakeip_ptr_response(shared, q, view);
            check(res.has_value() && res->has_value(), "unmapped FakeIP PTR returns synthetic reply");
            auto parsed = dns::parse_response(**res, q.id, q.question);
            check(parsed && parsed->rcode == 3 && parsed->records.empty(), "unmapped FakeIP PTR returns NXDOMAIN");
        };
        check_ptr_nxdomain("7.0.18.198.in-addr.arpa", 1); // reserved broadcast inside 198.18.0.0/29
        check_ptr_nxdomain("2.0.18.198.in-addr.arpa", 1); // unallocated inside pool
        check_ptr_nxdomain("1.0.18.198.in-addr.arpa", 2); // wrong view
        check_ptr_nxdomain("f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.ip6.arpa", 1); // unmapped in 100::/64
        check_ptr_nxdomain("1.0.0.0.2.1.6.c.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.ip6.arpa", 1); // non-zero middle bits in 100::/64

        // Non-FakeIP PTR queries pass through (std::nullopt) to normal upstream routing.
        dns::QueryMessage ext4{0x4444, 0x0100, {"8.8.8.8.in-addr.arpa", 12, 1}, {}};
        check(!dns::fakeip_ptr_response(shared, ext4, 1).has_value(), "external IPv4 PTR passes through");
        dns::QueryMessage ext6{0x4445, 0x0100, {"8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.1.0.0.2.ip6.arpa", 12, 1}, {}};
        check(!dns::fakeip_ptr_response(shared, ext6, 1).has_value(), "external IPv6 PTR passes through");
        dns::QueryMessage non_ptr{0x4446, 0x0100, {"1.0.18.198.in-addr.arpa", 1, 1}, {}};
        check(!dns::fakeip_ptr_response(shared, non_ptr, 1).has_value(), "non-PTR query passes through");
    }

    auto sparse_slash8_and_flush_reclaim() -> void {
        constexpr std::uint32_t base = 0x0a000000u;
        constexpr std::uint32_t last = 0x0affffffu;
        auto pool_exp = dns::FakeIpPool::create(base, last, 60s, 5s);
        check(pool_exp.has_value(), "create /8 FakeIpPool (16,777,216 addrs)");
        auto& pool = **pool_exp;
        check(pool.first_address() == base && pool.last_address() == last, "/8 pool bounds preserved");
        auto t = Clock::now();
        std::vector<dns::FakeIpLease> leases;
        leases.reserve(1000);
        for (int i = 0; i < 1000; ++i) {
            auto l = pool.publish("s8-" + std::to_string(i) + ".example.test", 1, t);
            check(l.has_value(), "publish /8 entry");
            leases.push_back(*l);
        }
        for (int i = 0; i < 1000; ++i) {
            auto hit = pool.publish("s8-" + std::to_string(i) + ".example.test", 1, t);
            check(hit && *hit == leases[i], "/8 forward hit matches");
            auto rev = pool.lookup(leases[i].address, t);
            check(rev && *rev && (*rev)->domain == "s8-" + std::to_string(i) + ".example.test", "/8 reverse lookup matches");
        }
        check(pool.pin(leases[10], t).has_value() && pool.pin(leases[20], t).has_value(), "pin 2 /8 entries");
        check(pool.flush_unpinned() == 998, "flush_unpinned evicts 998 and preserves 2 pinned");
        for (int i = 0; i < 500; ++i) {
            auto l = pool.publish("freelist-" + std::to_string(i) + ".example.test", 1, t);
            check(l.has_value(), "reuse freelist in /8 pool");
        }
        check(pool.unpin(leases[10], t).has_value() && pool.unpin(leases[20], t).has_value(), "unpin 2 /8 entries");
        check(pool.flush_unpinned() == 502, "flush_unpinned reclaims all 502 remaining entries");
        auto first_again = pool.publish("after-full-flush.example.test", 1, t);
        check(first_again && first_again->address == base, "after full flush, sparse pool restarts cleanly at first_address");
        check(pool.flush_unpinned() == 1, "clear before 10k sparse test");
        for (int i = 0; i < 10000; ++i) {
            auto l = pool.publish("scale-" + std::to_string(i) + ".example.test", 1, t);
            check(l.has_value(), "10k sparse insert");
        }
        check(pool.lookup(base + 9999, t).has_value(), "10k sparse reverse lookup");
        auto dur_exp = dns::FakeIpPool::create(0xc6120400u, 0xc6120403u, 1s, 0s);
        check(dur_exp.has_value(), "create durable pool");
        std::uint32_t fixed_ip = 0xc6120401u;
        (*dur_exp)->attach(&fixed_ip, [](void* ctx, std::string_view, std::uint64_t) -> std::optional<std::uint32_t> {
            return *static_cast<std::uint32_t*>(ctx);
        });
        auto d1 = (*dur_exp)->publish("dur.test", 1, t);
        check(d1.has_value() && (*dur_exp)->flush_unpinned() == 1, "durable publish and flush");
        auto d2 = (*dur_exp)->publish("dur.test", 1, t);
        check(d2 && d2->generation > d1->generation, "durable post-flush generation increments");
        auto pin_d2 = (*dur_exp)->pin(*d2, t);
        auto unpin_d1 = (*dur_exp)->unpin(*d1, t);
        check(pin_d2.has_value() && !unpin_d1 && unpin_d1.error() == dns::FakeIpError::stale, "stale durable lease rejected");
    }
}

int main() {
    case_and_view_isolation();
    eviction_and_backward_shift_invariants();
    restore_sync();
    non_ula_discard_and_ptr_reverse();
    sparse_slash8_and_flush_reclaim();
    std::cout << "PASS FakeIpPool O(1) forward hash index, backward-shift eviction, view isolation, restore sync, 100::/64, PTR reverse, and sparse /8\n";
}
