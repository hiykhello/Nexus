import std;
import containers.swiss_group;
import containers.flat_hash_map;
import containers.flat_id_map;
import containers.cache_index;
import containers.lru_slab;
import utility;

namespace {
    std::atomic<std::size_t> g_alloc_count{0};
    std::atomic<std::size_t> g_dealloc_count{0};
    std::atomic<bool> g_deny_alloc{false};

    auto alloc_bytes(std::size_t size, std::size_t align) -> void* {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
        if (g_deny_alloc.load(std::memory_order_relaxed)) throw std::bad_alloc{};
        auto const a = std::max(align, alignof(std::max_align_t));
        auto const n = ((std::max<std::size_t>(size, 1) + a - 1) / a) * a;
        if (auto* p = std::aligned_alloc(a, n)) return p;
        throw std::bad_alloc{};
    }
}

void* operator new(std::size_t size) { return alloc_bytes(size, alignof(std::max_align_t)); }
void* operator new[](std::size_t size) { return alloc_bytes(size, alignof(std::max_align_t)); }
void* operator new(std::size_t size, std::align_val_t al) { return alloc_bytes(size, static_cast<std::size_t>(al)); }
void* operator new[](std::size_t size, std::align_val_t al) { return alloc_bytes(size, static_cast<std::size_t>(al)); }
void operator delete(void* p) noexcept { if (p) { g_dealloc_count.fetch_add(1, std::memory_order_relaxed); std::free(p); } }
void operator delete[](void* p) noexcept { if (p) { g_dealloc_count.fetch_add(1, std::memory_order_relaxed); std::free(p); } }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete[](p); }
void operator delete(void* p, std::align_val_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::align_val_t) noexcept { ::operator delete[](p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { ::operator delete[](p); }

namespace {
    unsigned g_failures = 0;

    auto check(bool ok, std::string_view label) -> void {
        if (!ok) { ++g_failures; std::cerr << "FAIL [containers_swiss]: " << label << '\n'; }
    }

    struct Tracked {
        inline static std::int64_t live = 0, dtors = 0;
        std::int64_t val = 0;
        bool alive = true;
        Tracked() noexcept { ++live; }
        explicit Tracked(std::int64_t v) noexcept : val(v) { ++live; }
        Tracked(Tracked const& o) noexcept : val(o.val) { ++live; }
        Tracked(Tracked&& o) noexcept : val(std::exchange(o.val, -999999)) { ++live; }
        auto operator=(Tracked const& o) noexcept -> Tracked& { val = o.val; return *this; }
        auto operator=(Tracked&& o) noexcept -> Tracked& { if (this != &o) val = std::exchange(o.val, -999999); return *this; }
        ~Tracked() noexcept { if (!alive) ++g_failures; alive = false; --live; ++dtors; }
    };

    struct MoveOnlyTracked {
        inline static std::int64_t live = 0;
        std::int64_t val = 0;
        bool alive = true;
        explicit MoveOnlyTracked(std::int64_t v = 0) noexcept : val(v) { ++live; }
        MoveOnlyTracked(MoveOnlyTracked const&) = delete;
        auto operator=(MoveOnlyTracked const&) -> MoveOnlyTracked& = delete;
        MoveOnlyTracked(MoveOnlyTracked&& o) noexcept : val(std::exchange(o.val, -1)) { ++live; }
        auto operator=(MoveOnlyTracked&& o) noexcept -> MoveOnlyTracked& { if (this != &o) val = std::exchange(o.val, -1); return *this; }
        ~MoveOnlyTracked() noexcept { if (!alive) ++g_failures; alive = false; --live; }
    };

    struct ConstantAvalanchingHash {
        using is_avalanching = void;
        auto operator()(std::uint64_t) const noexcept -> std::size_t { return 0x55u; }
    };
    struct SameH2Hash {
        using is_avalanching = void;
        auto operator()(std::uint64_t k) const noexcept -> std::size_t { return static_cast<std::size_t>((k << 7) | 0x2au); }
    };

    auto test_hashes_and_group() -> void {
        // Test fast_hash_bytes & utility::TransparentStringHash across lengths 0..128
        utility::TransparentStringHash th;
        std::string prev;
        std::uint64_t prev_h = containers::fast_hash_bytes(std::string_view{});
        check(th(std::string_view{}) == static_cast<std::size_t>(prev_h), "empty hash matches");
        for (std::size_t len = 1; len <= 128; ++len) {
            std::string s(len, static_cast<char>('a' + (len % 26)));
            s.back() = static_cast<char>('0' + (len % 10));
            auto h_sv = containers::fast_hash_bytes(std::string_view(s));
            auto h_sp = containers::fast_hash_bytes(std::span<std::uint8_t const>{
                reinterpret_cast<std::uint8_t const*>(s.data()), s.size()});
            check(h_sv == h_sp, "fast_hash_bytes sv == span");
            check(th(s) == static_cast<std::size_t>(h_sv), "TransparentStringHash(string) == fast_hash_bytes");
            check(th(std::string_view(s)) == th(s.c_str()), "TransparentStringHash(sv) == (c_str)");
            if (len > 1) check(h_sv != prev_h, "distinct lengths hash differently");
            prev_h = h_sv;
        }
        // Single-bit flip sensitivity
        std::string a = "subdomain.example.org/path/to/resource/0123456789";
        std::string b = a;
        b[25] ^= 1;
        check(containers::fast_hash_bytes(a) != containers::fast_hash_bytes(b), "single-bit flip changes hash");
    }

    auto test_flat_hash_map_scale_and_zero_alloc() -> void {
        // 1. Dynamic growth past 10,000 entries (12,000) from empty default state, proving zero hard cap.
        Tracked::live = 0;
        {
            containers::FlatHashMap<std::uint64_t, Tracked> m;
            check(m.empty() && m.size() == 0 && m.capacity() == 0, "FlatHashMap starts empty zero-alloc");
            for (std::uint64_t i = 0; i < 12000; ++i) {
                auto [it, ins] = m.try_emplace(i, static_cast<std::int64_t>(i * 3 + 7));
                if (!ins || it->first != i || it->second.val != static_cast<std::int64_t>(i * 3 + 7)) {
                    check(false, "FlatHashMap 12k try_emplace");
                    break;
                }
            }
            check(m.size() == 12000 && m.capacity() >= 16384, "FlatHashMap grew past 10k dynamically");
            check(Tracked::live == 12000, "FlatHashMap exact live Tracked count at 12k");
            std::size_t seen = 0;
            for (auto const& [k, v] : m) {
                if (v.val != static_cast<std::int64_t>(k * 3 + 7)) { check(false, "FlatHashMap iter value"); break; }
                ++seen;
            }
            check(seen == 12000, "FlatHashMap iteration visits all 12k elements");
            // Erase half while iterating
            for (auto it = m.begin(); it != m.end();) {
                if ((it->first & 1u) == 0) it = m.erase(it);
                else ++it;
            }
            check(m.size() == 6000 && Tracked::live == 6000, "FlatHashMap erase(it) destroys exact half");
            for (std::uint64_t i = 0; i < 12000; ++i) {
                auto it = m.find(i);
                bool want = (i & 1u) != 0;
                if ((it != m.end()) != want) { check(false, "FlatHashMap post-erase membership"); break; }
            }
            // Copy & move semantics + swap
            auto copy = m;
            check(copy.size() == 6000 && Tracked::live == 12000, "FlatHashMap copy ctor live count");
            auto moved = std::move(copy);
            check(copy.empty() && copy.capacity() == 0 && moved.size() == 6000 && Tracked::live == 12000,
                  "FlatHashMap move ctor steals without leaks");
            containers::FlatHashMap<std::uint64_t, Tracked> assigned;
            assigned.insert_or_assign(999999ull, Tracked{42});
            assigned = std::move(moved);
            check(assigned.size() == 6000 && moved.empty() && Tracked::live == 12000, "FlatHashMap move assign");
            assigned.clear();
            check(assigned.empty() && Tracked::live == 6000, "FlatHashMap clear destroys all");
        }
        check(Tracked::live == 0, "FlatHashMap zero Tracked leaks on scope exit");

        // 2. Zero per-node heap allocations: reserve(12000) == 1 alloc; insert/lookup/erase == 0 allocs.
        {
            containers::FlatHashMap<std::uint64_t, std::uint64_t> m;
            auto const a0 = g_alloc_count.load(std::memory_order_relaxed);
            m.reserve(12000);
            auto const a1 = g_alloc_count.load(std::memory_order_relaxed);
            check(a1 - a0 == 1, "FlatHashMap reserve(12000) uses exactly 1 contiguous allocation");

            g_deny_alloc.store(true, std::memory_order_relaxed);
            bool zero_alloc_ok = true;
            try {
                for (std::uint64_t i = 0; i < 12000; ++i) {
                    auto [it, ins] = m.emplace(i, i ^ 0xabcdefull);
                    if (!ins) zero_alloc_ok = false;
                }
                for (std::uint64_t i = 0; i < 12000; ++i) {
                    auto it = m.find(i);
                    if (it == m.end() || it->second != (i ^ 0xabcdefull)) zero_alloc_ok = false;
                }
                for (std::uint64_t i = 0; i < 6000; ++i)
                    if (m.erase(i) != 1) zero_alloc_ok = false;
                for (std::uint64_t i = 0; i < 6000; ++i)
                    m.insert_or_assign(i, i + 1);
            } catch (...) {
                zero_alloc_ok = false;
            }
            g_deny_alloc.store(false, std::memory_order_relaxed);
            check(zero_alloc_ok && m.size() == 12000, "FlatHashMap zero per-node heap allocs across 12k ops");
        }
    }

    auto test_flat_hash_map_collisions_churn_and_transparent() -> void {
        // 1. 100% hash collisions (identical h1 & h2 across 250 keys) + same-h2 collisions.
        MoveOnlyTracked::live = 0;
        {
            containers::FlatHashMap<std::uint64_t, MoveOnlyTracked, ConstantAvalanchingHash> cm;
            for (std::uint64_t i = 0; i < 250; ++i) {
                auto [it, ins] = cm.try_emplace(i, static_cast<std::int64_t>(i));
                if (!ins || it->second.val != static_cast<std::int64_t>(i)) {
                    check(false, "FlatHashMap constant-hash insert"); break;
                }
            }
            check(cm.size() == 250 && MoveOnlyTracked::live == 250, "FlatHashMap 250 identical hashes");
            for (std::uint64_t i = 0; i < 250; i += 2) check(cm.erase(i) == 1, "FlatHashMap collision erase");
            for (std::uint64_t i = 0; i < 250; ++i) {
                auto it = cm.find(i);
                bool want = (i & 1u) != 0;
                if ((it != cm.end()) != want) { check(false, "FlatHashMap collision lookup after erase"); break; }
            }
            // Re-insert colliding keys to force tombstone reuse & drop_deletes_without_resize under 100% collision
            for (std::uint64_t round = 1; round <= 10; ++round) {
                for (std::uint64_t i = 0; i < 120; ++i) {
                    auto k = round * 1000 + i;
                    cm.try_emplace(k, static_cast<std::int64_t>(k));
                }
                for (std::uint64_t i = 0; i < 120; ++i) cm.erase(round * 1000 + i);
            }
            check(cm.size() == 125 && MoveOnlyTracked::live == 125, "FlatHashMap collision churn intact");

            containers::FlatHashMap<std::uint64_t, int, SameH2Hash> h2m;
            for (std::uint64_t i = 0; i < 2000; ++i) h2m[i] = static_cast<int>(i);
            for (std::uint64_t i = 0; i < 1000; ++i) h2m.erase(i * 2);
            check(h2m.size() == 1000 && h2m.contains(1999) && !h2m.contains(1998), "FlatHashMap SameH2Hash");
        }
        check(MoveOnlyTracked::live == 0, "FlatHashMap MoveOnlyTracked zero leaks");

        // 2. Heavy tombstone churn & in-place drop_deletes_without_resize (capacity must NOT grow unboundedly!).
        Tracked::live = 0;
        {
            containers::FlatHashMap<std::uint64_t, Tracked> m;
            for (std::uint64_t i = 0; i < 1500; ++i) m.try_emplace(i, static_cast<std::int64_t>(i));
            auto const cap_before = m.capacity();
            std::uint64_t next_key = 1500;
            std::uint64_t oldest_live = 0;
            for (int round = 0; round < 30; ++round) {
                for (int j = 0; j < 750; ++j) m.erase(oldest_live++);
                for (int j = 0; j < 750; ++j) {
                    auto k = next_key++;
                    m.try_emplace(k, static_cast<std::int64_t>(k));
                }
            }
            check(m.size() == 1500 && Tracked::live == 1500, "FlatHashMap churn size & live count");
            check(m.capacity() <= cap_before * 2, "FlatHashMap tombstone churn reuses table via drop_deletes");
            for (std::uint64_t k = oldest_live; k < next_key; ++k) {
                auto it = m.find(k);
                if (it == m.end() || it->second.val != static_cast<std::int64_t>(k)) {
                    check(false, "FlatHashMap churn key missing"); break;
                }
            }
        }
        check(Tracked::live == 0, "FlatHashMap churn zero leaks");

        // 3. Transparent std::string_view lookup / contains / count / erase / existing try_emplace with ZERO allocs!
        auto test_transparent_map = [](auto& sm, std::string_view tag) {
            std::vector<std::string> keys;
            for (int i = 0; i < 200; ++i)
                keys.push_back(std::format("long-non-sso-transparent-lookup-key-number-{:04d}-payload", i));
            for (int i = 0; i < 200; ++i) sm.try_emplace(keys[i], i * 10);

            g_deny_alloc.store(true, std::memory_order_relaxed);
            bool zero_alloc_ok = true;
            try {
                for (int i = 0; i < 200; ++i) {
                    std::string_view sv(keys[i]);
                    auto it = sm.find(sv);
                    if (it == sm.end() || it->second != i * 10) zero_alloc_ok = false;
                    if (!sm.contains(sv) || sm.count(sv) != 1) zero_alloc_ok = false;
                    // Existing key try_emplace(string_view) must NOT allocate std::string!
                    auto [hit, ins] = sm.try_emplace(sv, -1);
                    if (ins || hit->second != i * 10) zero_alloc_ok = false;
                    // Existing key insert_or_assign(string_view) updates in-place with zero allocs!
                    auto [upd, ins2] = sm.insert_or_assign(sv, i * 10 + 1);
                    if (ins2 || upd->second != i * 10 + 1) zero_alloc_ok = false;
                }
                if (sm.contains(std::string_view("long-non-sso-absent-key-that-definitely-exceeds-sso-buffer")))
                    zero_alloc_ok = false;
                for (int i = 0; i < 100; ++i) {
                    if (sm.erase(std::string_view(keys[i])) != 1) zero_alloc_ok = false;
                }
            } catch (...) {
                zero_alloc_ok = false;
            }
            g_deny_alloc.store(false, std::memory_order_relaxed);
            check(zero_alloc_ok && sm.size() == 100, tag);
        };
        containers::FlatHashMap<std::string, int, containers::FlatStringHash, std::equal_to<>> sm1;
        test_transparent_map(sm1, "FlatHashMap<FlatStringHash> transparent zero-alloc");
        containers::FlatHashMap<std::string, int, utility::TransparentStringHash, std::equal_to<>> sm2;
        test_transparent_map(sm2, "FlatHashMap<TransparentStringHash> transparent zero-alloc");
    }

    auto test_swiss_slot_index_and_flat_id_map() -> void {
        // 1. SwissSlotIndex: >10k dynamic growth, collisions, tombstone drop reuse, move semantics.
        {
            std::vector<std::uint64_t> hashes(12000);
            containers::SwissSlotIndex idx;
            auto slot_hash = [&](std::uint32_t s) noexcept { return hashes[s]; };
            for (std::uint32_t i = 0; i < 12000; ++i) {
                hashes[i] = containers::fast_hash_u64(i + 1);
                idx.insert(hashes[i], i, slot_hash);
            }
            check(idx.size() == 12000 && idx.capacity() >= 16384, "SwissSlotIndex grew past 10k");
            for (std::uint32_t i = 0; i < 12000; ++i) {
                auto hit = idx.find(hashes[i], [&](std::uint32_t s) noexcept { return s == i; });
                if (!hit || *hit != i) { check(false, "SwissSlotIndex 12k find"); break; }
            }
            // Heavy tombstone churn: fill to 85% (1750/2048) so groups fill, erase 1000, churn 20 rounds ->
            // drop_deletes_without_resize keeps capacity flat (2048) with ZERO heap allocations!
            containers::SwissSlotIndex churn;
            std::vector<std::uint64_t> ch_hash(25000);
            auto ch_fn = [&](std::uint32_t s) noexcept { return ch_hash[s]; };
            for (std::uint32_t i = 0; i < 1750; ++i) {
                ch_hash[i] = (i % 16 == 0) ? 0x9999ull : containers::fast_hash_u64(i);
                churn.insert(ch_hash[i], i, ch_fn);
            }
            auto const base_cap = churn.capacity();
            auto const rehashes_before = churn.rehash_count();
            std::uint32_t oldest = 0, next = 1750;
            g_deny_alloc.store(true, std::memory_order_relaxed);
            bool churn_zero_alloc = true;
            try {
                for (int j = 0; j < 1000; ++j) { if (!churn.erase(ch_hash[oldest], oldest)) churn_zero_alloc = false; ++oldest; }
                for (int r = 0; r < 20; ++r) {
                    for (int j = 0; j < 400; ++j) {
                        ch_hash[next] = (next % 16 == 0) ? 0x9999ull : containers::fast_hash_u64(next);
                        churn.insert(ch_hash[next], next, ch_fn);
                        ++next;
                    }
                    for (int j = 0; j < 400; ++j) { if (!churn.erase(ch_hash[oldest], oldest)) churn_zero_alloc = false; ++oldest; }
                }
            } catch (...) { churn_zero_alloc = false; }
            g_deny_alloc.store(false, std::memory_order_relaxed);
            check(churn_zero_alloc && churn.size() == 750 && churn.capacity() == base_cap && churn.rehash_count() > rehashes_before,
                  "SwissSlotIndex tombstone churn triggers zero-alloc in-place drop without cap growth");
            for (std::uint32_t k = oldest; k < next; ++k) {
                auto hit = churn.find(ch_hash[k], [&](std::uint32_t s) noexcept { return s == k; });
                if (!hit || *hit != k) { check(false, "SwissSlotIndex post-churn find"); break; }
            }
            auto moved = std::move(churn);
            check(churn.empty() && churn.capacity() == 0 && moved.size() == 750, "SwissSlotIndex move");
            moved.clear();
            check(moved.empty() && moved.capacity() > 0, "SwissSlotIndex clear retains cap");
            moved.reset();
            check(moved.capacity() == 0, "SwissSlotIndex reset releases cap");
        }

        // 2. FlatIdMap: >10k growth, zero per-node allocs after reserve, tombstone churn, move-only destructors.
        MoveOnlyTracked::live = 0;
        {
            containers::FlatIdMap<std::uint64_t, MoveOnlyTracked> fm;
            for (std::uint64_t i = 0; i < 12000; ++i) {
                auto [it, ins] = fm.try_emplace(i * 17 + 3, static_cast<std::int64_t>(i));
                if (!ins || it->second.val != static_cast<std::int64_t>(i)) { check(false, "FlatIdMap 12k"); break; }
            }
            check(fm.size() == 12000 && fm.capacity() >= 16384 && MoveOnlyTracked::live == 12000,
                  "FlatIdMap grew past 10k with exact live count");
            // Erase half via erase(it)
            for (auto it = fm.begin(); it != fm.end();) {
                if ((it->second.val & 1) == 0) it = fm.erase(it);
                else ++it;
            }
            check(fm.size() == 6000 && MoveOnlyTracked::live == 6000, "FlatIdMap erase(it) dense swap-pop");
            // Heavy churn preserving bounded capacity
            auto const cap0 = fm.capacity();
            std::uint64_t next_id = 1000000;
            for (int r = 0; r < 10; ++r) {
                for (int j = 0; j < 2000; ++j) {
                    auto id = next_id++;
                    fm.emplace(id, static_cast<std::int64_t>(id));
                    fm.erase(id);
                }
            }
            check(fm.size() == 6000 && fm.capacity() <= cap0 * 2 && MoveOnlyTracked::live == 6000,
                  "FlatIdMap tombstone churn bounded");
            auto fm2 = std::move(fm);
            check(fm.empty() && fm.capacity() == 0 && fm2.size() == 6000 && MoveOnlyTracked::live == 6000, "FlatIdMap move");
        }
        check(MoveOnlyTracked::live == 0, "FlatIdMap MoveOnlyTracked zero leaks");

        // Zero per-node allocs on FlatIdMap after reserve
        {
            containers::FlatIdMap<std::uint64_t, std::uint64_t> fm;
            fm.reserve(10500);
            g_deny_alloc.store(true, std::memory_order_relaxed);
            bool ok = true;
            try {
                for (std::uint64_t i = 0; i < 10500; ++i) fm.emplace(i, i * 2);
                for (std::uint64_t i = 0; i < 10500; ++i) {
                    auto it = fm.find(i);
                    if (it == fm.end() || it->second != i * 2) ok = false;
                }
                for (std::uint64_t i = 0; i < 5000; ++i) fm.erase(i);
            } catch (...) { ok = false; }
            g_deny_alloc.store(false, std::memory_order_relaxed);
            check(ok && fm.size() == 5500, "FlatIdMap zero per-node allocs after reserve");
        }
    }

    auto test_clock_lru_and_slab() -> void {
        struct CacheEntry {
            std::uint64_t key = 0;
            Tracked payload{};
            bool expired = false;
        };

        // 1. ClockTable: >10k entries, second-chance touch, expired priority, erase_if, high collisions, move.
        Tracked::live = 0;
        {
            containers::ClockTable<CacheEntry> ct(10500);
            for (std::uint64_t i = 0; i < 10500; ++i) {
                auto h = (i < 64) ? 0x1234ull : static_cast<std::size_t>(containers::fast_hash_u64(i));
                ct.upsert(h, [&](CacheEntry const& e) { return e.key == i; },
                          CacheEntry{i, Tracked{static_cast<std::int64_t>(i)}, i == 3},
                          [](CacheEntry const&) { return false; });
            }
            check(ct.size() == 10500 && Tracked::live == 10500, "ClockTable holds 10.5k entries");
            // Touch keys 0,1,2 so key 3 (expired) or key 4 gets evicted before 0,1,2
            for (std::uint64_t k : {0ull, 1ull, 2ull}) {
                auto idx = ct.find(0x1234ull, [&](CacheEntry const& e) { return e.key == k; });
                check(idx.has_value(), "ClockTable colliding key found");
                if (idx) ct.touch(*idx);
            }
            ct.upsert(static_cast<std::size_t>(containers::fast_hash_u64(999999ull)),
                      [](CacheEntry const& e) { return e.key == 999999ull; },
                      CacheEntry{999999ull, Tracked{999999}, false},
                      [](CacheEntry const& e) { return e.expired; });
            check(ct.size() == 10500 && Tracked::live == 10500, "ClockTable eviction preserves size & live count");
            check(ct.find(0x1234ull, [](CacheEntry const& e) { return e.key == 0; }).has_value(), "ClockTable touched survived");
            check(!ct.find(0x1234ull, [](CacheEntry const& e) { return e.key == 3; }).has_value(), "ClockTable expired evicted");
            ct.erase_if([](CacheEntry const& e) { return (e.key & 1u) == 0; });
            check(ct.size() == static_cast<std::size_t>(Tracked::live), "ClockTable erase_if exact live count");
            auto ct2 = std::move(ct);
            check(ct.empty() && ct.capacity() == 0 && ct2.size() == static_cast<std::size_t>(Tracked::live), "ClockTable move");
            containers::ClockTable<CacheEntry> lazy_big(1u << 20);
            for (std::uint64_t i = 0; i < 100; ++i)
                lazy_big.upsert(containers::fast_hash_u64(i), [&](CacheEntry const& e) { return e.key == i; },
                    CacheEntry{i, Tracked{static_cast<std::int64_t>(i)}, false}, [](CacheEntry const&) { return false; });
            if (auto p = lazy_big.find(containers::fast_hash_u64(42), [](CacheEntry const& e) { return e.key == 42; })) { lazy_big.touch(*p); lazy_big.erase(*p); }
            check(lazy_big.size() == 99 && lazy_big.capacity() == (1u << 20), "lazy 1M ClockTable works with tiny footprint");
            lazy_big.clear();
        }
        check(Tracked::live == 0, "ClockTable zero leaks");

        // 2. IntrusiveLruTable: >10k growth, LRU promote/evict order, high-collision churn, move.
        Tracked::live = 0;
        {
            containers::IntrusiveLruTable<CacheEntry> lru;
            for (std::uint64_t i = 0; i < 11000; ++i) {
                auto h = (i < 64) ? 0x7777ull : static_cast<std::size_t>(containers::fast_hash_u64(i));
                lru.insert_front(h, CacheEntry{i, Tracked{static_cast<std::int64_t>(i)}, false});
            }
            check(lru.size() == 11000 && Tracked::live == 11000, "IntrusiveLruTable grew past 10k");
            auto tail0 = lru.lru();
            check(tail0 && lru.at(*tail0).key == 0, "IntrusiveLruTable initial LRU is key 0");
            lru.promote(*tail0);
            auto tail1 = lru.lru();
            check(tail1 && lru.at(*tail1).key == 1, "IntrusiveLruTable after promoting 0, LRU is key 1");
            for (int i = 0; i < 2000; ++i) {
                auto v = lru.lru();
                check(v.has_value(), "IntrusiveLruTable lru present");
                if (v) lru.erase(*v);
            }
            check(lru.size() == 9000 && Tracked::live == 9000, "IntrusiveLruTable erase 2k exact live count");
            auto lru2 = std::move(lru);
            check(lru.empty() && lru2.size() == 9000 && Tracked::live == 9000, "IntrusiveLruTable move");
        }
        check(Tracked::live == 0, "IntrusiveLruTable zero leaks");

        // 3. LruSlab: >10k growth, pointer stability, rekey_lru, collisions, move, zero leaks.
        Tracked::live = 0;
        {
            containers::LruSlab<std::uint64_t, Tracked> slab(11000);
            Tracked* first_ptr = nullptr;
            for (std::uint64_t i = 0; i < 11000; ++i) {
                auto idx = slab.emplace(i, Tracked{static_cast<std::int64_t>(i)});
                if (!idx) { check(false, "LruSlab 11k emplace"); break; }
                if (i == 0) first_ptr = &slab.slot_value(*idx);
            }
            check(slab.size() == 11000 && Tracked::live == 11000, "LruSlab grew past 10k");
            check(slab.find(0ull) == first_ptr && first_ptr->val == 0, "LruSlab pointer stability past 10k");
            auto* lru_ptr = &slab.slot_value(*slab.lru_index());
            auto rk = slab.rekey_lru(555555ull, [](std::uint32_t, std::uint64_t const&, Tracked&) {});
            check(rk && &slab.slot_value(*rk) == lru_ptr && slab.find(555555ull) == lru_ptr,
                  "LruSlab rekey_lru preserves address");
            auto slab2 = std::move(slab);
            check(slab.empty() && slab2.size() == 11000 && Tracked::live == 11000, "LruSlab move");
        }
        check(Tracked::live == 0, "LruSlab zero leaks");
    }
}

auto main() -> int {
    test_hashes_and_group();
    test_flat_hash_map_scale_and_zero_alloc();
    test_flat_hash_map_collisions_churn_and_transparent();
    test_swiss_slot_index_and_flat_id_map();
    test_clock_lru_and_slab();
    std::array<std::uint8_t, 16> z_probe{};
    constexpr std::uint64_t kS1 = 0xe7037ed1a0b428dbull;
    std::memcpy(z_probe.data(), &kS1, 8);
    if (containers::fast_hash_bytes(z_probe) == 0) { ++g_failures; std::cerr << "FAIL fast_hash_bytes zero collapse\n"; }
    try { (void)containers::SwissSlotIndex::min_capacity_for(std::numeric_limits<std::size_t>::max()); ++g_failures; }
    catch (std::bad_array_new_length const&) {}
    check(containers::SwissSlotIndex::min_capacity_for(14) == 16 && containers::SwissSlotIndex::min_capacity_for(containers::SwissSlotIndex::max_load(containers::SwissSlotIndex::kMaxCap)) == containers::SwissSlotIndex::kMaxCap, "SwissSlotIndex exact boundary");
    if (g_failures != 0) {
        std::cerr << "containers_swiss_unit: " << g_failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
