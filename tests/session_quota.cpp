import std;
import relay.session_quota;
using relay::SessionQuota;

namespace {
    auto test_sharded_stress() -> bool {
        // 8 threads x 50k ops on sharded fast-path (limit = 128 >= 64).
        constexpr std::size_t kLimit = 128;
        constexpr int kThreads = 8;
        constexpr int kIters = 50000;
        SessionQuota quota(kLimit);
        std::atomic<std::size_t> inside{0}, peak{0}, acquired{0};
        std::barrier sync(kThreads);
        std::vector<std::thread> threads;
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&] {
                sync.arrive_and_wait();
                for (int i = 0; i < kIters; ++i) {
                    auto lease = quota.try_acquire();
                    if (!lease) continue;
                    acquired.fetch_add(1, std::memory_order_relaxed);
                    auto cur = inside.fetch_add(1, std::memory_order_relaxed) + 1;
                    auto old = peak.load(std::memory_order_relaxed);
                    while (old < cur && !peak.compare_exchange_weak(old, cur, std::memory_order_relaxed)) {}
                    inside.fetch_sub(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto& th : threads) th.join();
        if (acquired.load() != static_cast<std::size_t>(kThreads * kIters)) return false;
        if (peak.load() > kLimit || inside.load() != 0 || quota.used() != 0) return false;
        return true;
    }

    auto test_exact_limit_steal() -> bool {
        constexpr std::size_t kLimit = 128;
        constexpr int kThreads = 8;
        SessionQuota quota(kLimit);

        // Warm shards across all 8 threads so tokens sit in per-shard local_free caches.
        {
            std::barrier sync(kThreads);
            std::vector<std::thread> warmers;
            for (int t = 0; t < kThreads; ++t) {
                warmers.emplace_back([&] {
                    sync.arrive_and_wait();
                    std::vector<SessionQuota::Lease> held;
                    for (int i = 0; i < 16; ++i) {
                        if (auto l = quota.try_acquire()) held.push_back(std::move(*l));
                    }
                });
            }
            for (auto& th : warmers) th.join();
        }
        if (quota.used() != 0) return false;

        // Now saturate exact limit from a SINGLE thread (must steal cached tokens from other shards!).
        std::vector<SessionQuota::Lease> single;
        single.reserve(kLimit);
        for (std::size_t i = 0; i < kLimit; ++i) {
            auto l = quota.try_acquire();
            if (!l) return false;
            single.push_back(std::move(*l));
        }
        if (quota.try_acquire() || quota.used() != kLimit) return false;
        single.erase(single.begin() + static_cast<std::ptrdiff_t>(kLimit / 2), single.end());
        if (quota.used() != kLimit / 2) return false;
        for (std::size_t i = 0; i < kLimit / 2; ++i) {
            auto l = quota.try_acquire();
            if (!l) return false;
            single.push_back(std::move(*l));
        }
        if (quota.try_acquire() || quota.used() != kLimit) return false;
        single.clear();
        if (quota.used() != 0) return false;

        // Concurrent saturation across 8 threads racing to grab kLimit + 64 total leases.
        std::atomic<std::size_t> total_held{0};
        std::vector<std::vector<SessionQuota::Lease>> per_thread(kThreads);
        std::barrier sync(kThreads);
        std::vector<std::thread> threads;
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                sync.arrive_and_wait();
                for (int i = 0; i < 32; ++i) {
                    if (auto l = quota.try_acquire()) {
                        per_thread[t].push_back(std::move(*l));
                        total_held.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }
        for (auto& th : threads) th.join();
        if (total_held.load() != kLimit || quota.used() != kLimit || quota.try_acquire()) return false;
        per_thread.clear();
        return quota.used() == 0;
    }

    auto test_with_limit_transitions() -> bool {
        // 1. Shrink from sharded limit (256) to smaller limit (60 < 64) and (80 >= 64) with warm shards.
        SessionQuota big(256);
        std::vector<SessionQuota::Lease> held;
        for (int i = 0; i < 100; ++i) {
            auto l = big.try_acquire();
            if (!l) return false;
            held.push_back(std::move(*l));
        }
        held.erase(held.begin() + 50, held.end()); // leaves 50 cached in shard local_free, actual used == 50
        if (big.used() != 50) return false;

        auto shrunk = big.with_limit(60);
        if (shrunk.used() != 50) return false;
        std::vector<SessionQuota::Lease> extra;
        for (int i = 0; i < 10; ++i) {
            auto l = shrunk.try_acquire();
            if (!l) return false;
            extra.push_back(std::move(*l));
        }
        if (shrunk.try_acquire() || shrunk.used() != 60) return false;

        // Tiny limit below current used() must fail until used drops below 20.
        auto tiny = big.with_limit(20);
        if (tiny.try_acquire()) return false;
        held.clear();
        extra.clear();
        if (big.used() != 0 || tiny.used() != 0) return false;
        for (int i = 0; i < 20; ++i) {
            auto l = tiny.try_acquire();
            if (!l) return false;
            extra.push_back(std::move(*l));
        }
        if (tiny.try_acquire() || tiny.used() != 20) return false;
        extra.clear();

        // 2. PrincipalBudget pattern: SessionQuota(0).with_limit(128) keeps sharding active.
        SessionQuota zero_base(0);
        auto promoted = zero_base.with_limit(128);
        auto same_reload = zero_base.with_limit(128);
        if (zero_base.try_acquire()) return false;
        std::vector<SessionQuota::Lease> pheld;
        for (int i = 0; i < 128; ++i) {
            auto l = (i & 1) ? promoted.try_acquire() : same_reload.try_acquire();
            if (!l) return false;
            pheld.push_back(std::move(*l));
        }
        if (promoted.try_acquire() || same_reload.try_acquire() || promoted.used() != 128) return false;
        pheld.clear();
        return promoted.used() == 0;
    }

    auto test_owner_destroyed_while_leases_live() -> bool {
        // Hammer the exact race between final owner destruction (closing + draining shards)
        // and concurrent Lease::release() / Lease::try_acquire() across 8 threads.
        constexpr int kRounds = 400;
        constexpr int kThreads = 8;
        for (int r = 0; r < kRounds; ++r) {
            auto owner = std::make_optional<SessionQuota>(128);
            std::vector<std::vector<SessionQuota::Lease>> leases(kThreads);
            std::barrier acquired_barrier(kThreads + 1);
            std::barrier release_barrier(kThreads + 1);
            std::atomic<bool> ok{true};
            std::vector<std::thread> threads;
            for (int t = 0; t < kThreads; ++t) {
                threads.emplace_back([&, t] {
                    // Acquire 8 and release 4 to warm shard caches, keeping 4 live leases per thread.
                    for (int i = 0; i < 8; ++i) {
                        if (auto l = owner->try_acquire()) leases[t].push_back(std::move(*l));
                        else ok.store(false, std::memory_order_relaxed);
                    }
                    if (leases[t].size() > 4) leases[t].erase(leases[t].begin() + 4, leases[t].end());
                    acquired_barrier.arrive_and_wait();
                    release_barrier.arrive_and_wait();
                    // Race against owner.reset() on main thread: acquire a child from a surviving lease,
                    // then release all leases!
                    if (!leases[t].empty()) {
                        auto child = leases[t].front().try_acquire();
                        child.reset();
                    }
                    leases[t].clear();
                });
            }
            acquired_barrier.arrive_and_wait();
            release_barrier.arrive_and_wait();
            owner.reset(); // Destroys the final SessionQuota owner concurrently with worker Lease ops!
            for (auto& th : threads) th.join();
            if (!ok.load()) return false;
        }
        return true;
    }

    auto test_concurrent_with_limit_and_exact_cap() -> bool {
        // 1. Cold-shard exact-cap saturation: 8 threads racing for exact cap=128 with zero
        //    false rejections (no unpublished batch over-reservation).
        constexpr std::size_t kCap = 128;
        constexpr int kThreads = 8;
        for (int r = 0; r < 100; ++r) {
            SessionQuota quota(kCap);
            std::atomic<std::size_t> grabbed{0};
            std::vector<std::vector<SessionQuota::Lease>> per_thread(kThreads);
            std::barrier gate(kThreads);
            std::vector<std::thread> threads;
            for (int t = 0; t < kThreads; ++t) {
                threads.emplace_back([&, t] {
                    gate.arrive_and_wait();
                    for (int i = 0; i < 32; ++i) {
                        if (auto l = quota.try_acquire()) {
                            per_thread[t].push_back(std::move(*l));
                            grabbed.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& th : threads) th.join();
            if (grabbed.load() != kCap || quota.used() != kCap || quota.try_acquire()) return false;
            per_thread.clear();
            if (quota.used() != 0) return false;
        }

        // 2. Concurrent with_limit() callers racing while shards hold cached free tokens:
        //    no caller may return before drained tokens are subtracted from global counts.
        for (int r = 0; r < 200; ++r) {
            SessionQuota big(256);
            std::vector<SessionQuota::Lease> baseline;
            {
                // Warm 8 shards so ~64 free tokens sit cached across shards while 60 remain live.
                std::barrier warm_gate(kThreads);
                std::vector<std::vector<SessionQuota::Lease>> live(kThreads);
                std::vector<std::thread> warmers;
                for (int t = 0; t < kThreads; ++t) {
                    warmers.emplace_back([&, t] {
                        warm_gate.arrive_and_wait();
                        for (int i = 0; i < 16; ++i) {
                            if (auto l = big.try_acquire()) live[t].push_back(std::move(*l));
                        }
                        if (live[t].size() > 8) live[t].erase(live[t].begin() + 8, live[t].end());
                    });
                }
                for (auto& th : warmers) th.join();
                for (auto& vec : live) {
                    for (auto& l : vec) {
                        if (baseline.size() < 60) baseline.push_back(std::move(l));
                    }
                }
            }
            if (baseline.size() != 60 || big.used() != 60) return false;

            std::atomic<std::size_t> added{0};
            std::vector<std::vector<SessionQuota::Lease>> extra(kThreads);
            std::barrier race_gate(kThreads);
            std::vector<std::thread> racers;
            for (int t = 0; t < kThreads; ++t) {
                racers.emplace_back([&, t] {
                    race_gate.arrive_and_wait();
                    auto shrunk = big.with_limit(80);
                    for (int i = 0; i < 10; ++i) {
                        if (auto l = shrunk.try_acquire()) {
                            extra[t].push_back(std::move(*l));
                            added.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& th : racers) th.join();
            if (added.load() != 20 || big.used() != 80 || big.with_limit(80).try_acquire()) return false;
            extra.clear();
            baseline.clear();
            if (big.used() != 0) return false;
        }
        return true;
    }

    // B-M15: Concurrent acquire() racing against disable_sharding() (triggered by with_limit)
    // must reload counts whenever disable_state transitions and never falsely reject below cap.
    auto test_disable_sharding_concurrent_acquire() -> bool {
        constexpr int kThreads = 8;
        for (int r = 0; r < 200; ++r) {
            SessionQuota quota(128);
            std::vector<SessionQuota::Lease> baseline;
            {
                std::barrier warm_gate(kThreads);
                std::vector<std::vector<SessionQuota::Lease>> live(kThreads);
                std::vector<std::thread> warmers;
                for (int t = 0; t < kThreads; ++t) {
                    warmers.emplace_back([&, t] {
                        warm_gate.arrive_and_wait();
                        for (int i = 0; i < 16; ++i) {
                            if (auto l = quota.try_acquire()) live[t].push_back(std::move(*l));
                        }
                        if (live[t].size() > 8) live[t].erase(live[t].begin() + 8, live[t].end());
                    });
                }
                for (auto& th : warmers) th.join();
                for (auto& vec : live) {
                    for (auto& l : vec) {
                        if (baseline.size() < 64) baseline.push_back(std::move(l));
                    }
                }
            }
            if (baseline.size() != 64 || quota.used() != 64) return false;

            std::atomic<bool> ok{true};
            std::vector<std::vector<SessionQuota::Lease>> grabbed(kThreads);
            std::barrier race_gate(kThreads + 1);
            std::vector<std::thread> acquirers;
            for (int t = 0; t < kThreads; ++t) {
                acquirers.emplace_back([&, t] {
                    race_gate.arrive_and_wait();
                    // Each of 8 threads needs 4 leases = 32 total -> 64 + 32 = 96 <= 128 cap.
                    // Must NEVER spuriously fail while sharding is being disabled concurrently.
                    for (int i = 0; i < 4; ++i) {
                        auto l = quota.try_acquire();
                        if (!l) { ok.store(false, std::memory_order_relaxed); break; }
                        grabbed[t].push_back(std::move(*l));
                    }
                });
            }
            std::thread drainer([&] {
                race_gate.arrive_and_wait();
                auto shrunk = quota.with_limit(96);
                (void)shrunk;
            });
            for (auto& th : acquirers) th.join();
            drainer.join();
            if (!ok.load() || quota.used() != 96) return false;
            grabbed.clear();
            baseline.clear();
            if (quota.used() != 0) return false;
        }
        return true;
    }
}

auto main() -> int {
    SessionQuota quota(7);
    std::atomic<unsigned> inside=0, peak=0, acquired=0;
    std::barrier sync(16);
    std::vector<std::thread> threads;
    for (int i=0;i<16;++i) threads.emplace_back([&] {
        sync.arrive_and_wait();
        for (int n=0;n<4000;++n) {
            auto lease=quota.try_acquire();
            if (!lease) { std::this_thread::yield(); continue; }
            ++acquired;
            auto current=inside.fetch_add(1)+1;
            auto old=peak.load();
            while (old<current && !peak.compare_exchange_weak(old,current)) {}
            std::this_thread::yield();
            --inside;
        }
    });
    for (auto& thread : threads) thread.join();
    if (!acquired || peak>7 || inside || quota.used()) return 1;
    auto first=quota.try_acquire();
    auto second=quota.try_acquire();
    if (!first || !second || quota.used()!=2) return 2;
    *first=std::move(*second);
    if (quota.used()!=1) return 3;
    first.reset(); second.reset();
    if (quota.used()) return 4;
    SessionQuota zero(0);
    if (zero.try_acquire()) return 5;
    std::optional<SessionQuota::Lease> survives;
    { SessionQuota temporary(1); survives=temporary.try_acquire(); }
    survives.reset();
    SessionQuota shared(3);
    auto transport=shared.try_acquire();
    auto child=transport->try_acquire();
    auto grandchild=child->try_acquire();
    if (!transport || !child || !grandchild || transport->try_acquire() || shared.try_acquire() || shared.used()!=3) return 6;
    transport.reset();
    if (shared.used()!=2) return 7;
    auto sibling=child->try_acquire();
    if (!sibling || shared.used()!=3 || grandchild->try_acquire()) return 8;
    child.reset(); grandchild.reset(); sibling.reset();
    if (shared.used()) return 9;
    if (!test_sharded_stress()) return 10;
    if (!test_exact_limit_steal()) return 11;
    if (!test_with_limit_transitions()) return 12;
    if (!test_owner_destroyed_while_leases_live()) return 13;
    if (!test_concurrent_with_limit_and_exact_cap()) return 14;
    if (!test_disable_sharding_concurrent_acquire()) return 15;
    std::println("concurrent session quota, sharded fast-path, with_limit, and lease lifetime passed");
}
