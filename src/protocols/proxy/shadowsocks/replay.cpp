module shadowsocks.replay;
import std;
import platform.wall_clock;
namespace shadowsocks {
    namespace {
        auto hash_salt(std::span<std::uint8_t const> salt) noexcept -> std::uint32_t {
            std::uint64_t h = 0x9e3779b97f4a7c15ull ^ static_cast<std::uint64_t>(salt.size());
            std::uint64_t w0 = 0, w1 = 0;
            std::memcpy(&w0, salt.data(), 8);
            std::memcpy(&w1, salt.data() + 8, 8);
            h ^= w0; h *= 0xbf58476d1ce4e5b9ull;
            h ^= w1; h *= 0x94d049bb133111ebull;
            if (salt.size() == 32) {
                std::uint64_t w2 = 0, w3 = 0;
                std::memcpy(&w2, salt.data() + 16, 8);
                std::memcpy(&w3, salt.data() + 24, 8);
                h ^= w2; h *= 0xbf58476d1ce4e5b9ull;
                h ^= w3; h *= 0x94d049bb133111ebull;
            }
            h ^= h >> 32;
            return static_cast<std::uint32_t>(h);
        }
    }

    auto ReplayTable::Shard::expire_locked(std::chrono::steady_clock::time_point now) noexcept -> std::size_t {
        if (last_admitted && now < *last_admitted) {
            now = *last_admitted;
        } else if (!last_admitted || now > *last_admitted) {
            last_admitted = now;
            last_admitted_ticks.store(now.time_since_epoch().count(), std::memory_order_release);
        }
        if (!count) return 0;
        std::size_t expired = 0;
        auto const rmask = ring.size() - 1;
        auto const bmask = buckets.size() - 1;
        while (count && now - ring[head].admitted >= std::chrono::seconds(62)) {
            auto const target = static_cast<std::uint32_t>(head + 1);
            std::size_t pos = ring[head].hash & bmask;
            while (buckets[pos] != target) pos = (pos + 1) & bmask;
            std::size_t hole = pos;
            std::size_t cur = (hole + 1) & bmask;
            while (buckets[cur] != 0) {
                auto const eidx = buckets[cur] - 1;
                std::size_t const ideal = ring[eidx].hash & bmask;
                if (((hole - ideal) & bmask) < ((cur - ideal) & bmask)) {
                    buckets[hole] = buckets[cur];
                    hole = cur;
                }
                cur = (cur + 1) & bmask;
            }
            buckets[hole] = 0;
            head = (head + 1) & rmask;
            --count;
            ++expired;
        }
        if (expired) {
            oldest_ns.store(count ? ring[head].admitted.time_since_epoch().count() : kEmptyTs, std::memory_order_release);
        }
        return expired;
    }

    auto ReplayTable::Shard::contains_locked(Salt const& key, std::uint32_t hash) const noexcept -> bool {
        if (!count) return false;
        auto const bmask = buckets.size() - 1;
        std::size_t pos = hash & bmask;
        while (buckets[pos] != 0) {
            auto const& e = ring[buckets[pos] - 1];
            if (e.hash == hash && e.salt == key) return true;
            pos = (pos + 1) & bmask;
        }
        return false;
    }

    auto ReplayTable::Shard::grow_locked() -> void {
        std::size_t const new_cap = ring.empty() ? std::size_t{8} : ring.size() * 2;
        std::vector<Entry> new_ring(new_cap);
        if (count) {
            auto const old_mask = ring.size() - 1;
            for (std::size_t i = 0; i < count; ++i)
                new_ring[i] = ring[(head + i) & old_mask];
        }
        std::vector<std::uint32_t> new_buckets(new_cap * 2, 0u);
        auto const bmask = new_buckets.size() - 1;
        for (std::size_t i = 0; i < count; ++i) {
            std::size_t pos = new_ring[i].hash & bmask;
            while (new_buckets[pos] != 0) pos = (pos + 1) & bmask;
            new_buckets[pos] = static_cast<std::uint32_t>(i + 1);
        }
        ring = std::move(new_ring);
        buckets = std::move(new_buckets);
        head = 0;
    }

    auto ReplayTable::Shard::insert_locked(Salt const& key, std::uint32_t hash, std::chrono::steady_clock::time_point admitted) -> void {
        if (count == ring.size()) grow_locked();
        auto const ts = last_admitted && admitted < *last_admitted ? *last_admitted : admitted;
        last_admitted = ts;
        last_admitted_ticks.store(ts.time_since_epoch().count(), std::memory_order_release);
        auto const rmask = ring.size() - 1;
        auto const idx = (head + count) & rmask;
        ring[idx] = Entry{key, ts, hash};
        auto const bmask = buckets.size() - 1;
        std::size_t pos = hash & bmask;
        while (buckets[pos] != 0) pos = (pos + 1) & bmask;
        buckets[pos] = static_cast<std::uint32_t>(idx + 1);
        ++count;
        if (count == 1) oldest_ns.store(ts.time_since_epoch().count(), std::memory_order_release);
    }

    auto ReplayTable::fold_fast_hwm_locked() const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
        auto latest = last_;
        if (published_gen_ != 0) {
            auto const cur = fast_clock_.hwm.load(std::memory_order_acquire);
            if ((cur >> 32) == published_gen_) {
                auto const hi_ticks = published_min_ticks_ + static_cast<std::int64_t>(cur & 0xffffffffull);
                auto const tp = std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(hi_ticks));
                if (!latest || tp > *latest) latest = tp;
            }
        }
        return latest;
    }

    auto ReplayTable::publish_fast_clock_locked(std::chrono::steady_clock::time_point now, std::uint64_t wall_seconds) noexcept -> void {
        auto const min_ticks = now.time_since_epoch().count();
        auto const wall_delta = wall_seconds - anchor_wall_;
        std::int64_t valid_until = min_ticks;
        if (wall_delta <= 1'000'000'000ull) {
            auto const span = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::seconds(wall_delta + 2)).count();
            auto const anchor_ticks = anchor_mono_.time_since_epoch().count();
            if (anchor_ticks <= std::numeric_limits<std::int64_t>::max() - span) {
                valid_until = anchor_ticks + span;
            }
        }
        if (valid_until <= min_ticks) {
            invalidate_fast_clock_locked();
            return;
        }
        auto const window = static_cast<std::uint64_t>(valid_until) - static_cast<std::uint64_t>(min_ticks);
        if (window > 0xffffffffull) {
            valid_until = static_cast<std::int64_t>(static_cast<std::uint64_t>(min_ticks) + 0xffffffffull);
        }
        if (++next_gen_ == 0) next_gen_ = 1u;
        auto const next_gen = next_gen_;
        published_gen_ = next_gen;
        published_min_ticks_ = min_ticks;
        auto const s = fast_clock_.seq.load(std::memory_order_relaxed);
        fast_clock_.seq.store(s + 1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        fast_clock_.wall_sec.store(wall_seconds, std::memory_order_relaxed);
        fast_clock_.min_mono_ticks.store(min_ticks, std::memory_order_relaxed);
        fast_clock_.valid_until_ticks.store(valid_until, std::memory_order_relaxed);
        fast_clock_.gen.store(next_gen, std::memory_order_relaxed);
        fast_clock_.hwm.store(static_cast<std::uint64_t>(next_gen) << 32, std::memory_order_release);
        fast_clock_.seq.store(s + 2, std::memory_order_release);
    }

    auto ReplayTable::invalidate_fast_clock_locked() noexcept -> void {
        if (published_gen_ == 0) return;
        auto const prev = fast_clock_.hwm.exchange(0, std::memory_order_acq_rel);
        if ((prev >> 32) == published_gen_) {
            auto const hi_ticks = published_min_ticks_ + static_cast<std::int64_t>(prev & 0xffffffffull);
            auto const tp = std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(hi_ticks));
            if (!last_ || tp > *last_) last_ = tp;
        }
        published_gen_ = 0;
        auto const s = fast_clock_.seq.load(std::memory_order_relaxed);
        if (s == 0) return;
        fast_clock_.seq.store(s + 1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        fast_clock_.gen.store(0, std::memory_order_relaxed);
        fast_clock_.min_mono_ticks.store(std::numeric_limits<std::int64_t>::max(), std::memory_order_relaxed);
        fast_clock_.valid_until_ticks.store(std::numeric_limits<std::int64_t>::min(), std::memory_order_relaxed);
        fast_clock_.seq.store(s + 2, std::memory_order_release);
    }

    auto ReplayTable::try_fast_clock(std::chrono::steady_clock::time_point now, std::uint64_t wall_seconds) const noexcept -> bool {
        auto const s1 = fast_clock_.seq.load(std::memory_order_acquire);
        if (s1 == 0 || (s1 & 1u) != 0) return false;
        auto const w = fast_clock_.wall_sec.load(std::memory_order_relaxed);
        auto const lo = fast_clock_.min_mono_ticks.load(std::memory_order_relaxed);
        auto const hi = fast_clock_.valid_until_ticks.load(std::memory_order_relaxed);
        auto const gen = fast_clock_.gen.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        auto const s2 = fast_clock_.seq.load(std::memory_order_relaxed);
        if (s1 != s2 || gen == 0) return false;
        auto const now_ticks = now.time_since_epoch().count();
        if (wall_seconds != w || now_ticks < lo || now_ticks >= hi) return false;
        auto const offset = static_cast<std::uint64_t>(now_ticks) - static_cast<std::uint64_t>(lo);
        if (offset > 0xffffffffull) return false;
        auto const target = (static_cast<std::uint64_t>(gen) << 32) | offset;
        auto cur = fast_clock_.hwm.load(std::memory_order_acquire);
        for (;;) {
            if ((cur >> 32) != gen) return false;
            auto const cur_off = cur & 0xffffffffull;
            if (offset < cur_off) return false;
            if (offset == cur_off) return true;
            if (fast_clock_.hwm.compare_exchange_weak(cur, target, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
    }

    auto ReplayTable::try_fast_clock_current(std::chrono::steady_clock::time_point& now, std::uint64_t wall_seconds) const noexcept -> bool {
        auto const s1 = fast_clock_.seq.load(std::memory_order_acquire);
        if (s1 == 0 || (s1 & 1u) != 0) return false;
        auto const w = fast_clock_.wall_sec.load(std::memory_order_relaxed);
        auto const lo = fast_clock_.min_mono_ticks.load(std::memory_order_relaxed);
        auto const hi = fast_clock_.valid_until_ticks.load(std::memory_order_relaxed);
        auto const gen = fast_clock_.gen.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        auto const s2 = fast_clock_.seq.load(std::memory_order_relaxed);
        if (s1 != s2 || gen == 0) return false;
        auto const now_ticks = now.time_since_epoch().count();
        if (wall_seconds != w || now_ticks < lo || now_ticks >= hi) return false;
        auto const offset = static_cast<std::uint64_t>(now_ticks) - static_cast<std::uint64_t>(lo);
        if (offset > 0xffffffffull) return false;
        auto cur = fast_clock_.hwm.load(std::memory_order_acquire);
        if ((cur >> 32) != gen) return false;
        auto const cur_off = cur & 0xffffffffull;
        if (offset <= cur_off) {
            // Another worker already sampled slightly later on the monotonic clock;
            // clamp upward instead of invalidating the shared fast-clock window.
            now = std::chrono::steady_clock::time_point(
                std::chrono::steady_clock::duration(lo + static_cast<std::int64_t>(cur_off)));
            return true;
        }
        constexpr std::uint64_t kHwmAdvanceStrideNs = 250'000ull;
        if (offset - cur_off < kHwmAdvanceStrideNs) return true;
        auto const target = (static_cast<std::uint64_t>(gen) << 32) | offset;
        if (fast_clock_.hwm.compare_exchange_strong(cur, target, std::memory_order_acq_rel, std::memory_order_acquire))
            return true;
        if ((cur >> 32) != gen) return false;
        auto const latest_off = cur & 0xffffffffull;
        if (offset < latest_off) {
            now = std::chrono::steady_clock::time_point(
                std::chrono::steady_clock::duration(lo + static_cast<std::int64_t>(latest_off)));
        }
        return true;
    }

    auto ReplayTable::check_clock_locked(std::chrono::steady_clock::time_point now, std::uint64_t wall_seconds)
        -> std::expected<void,ReplayError> {
        if (auto current_last = fold_fast_hwm_locked(); current_last && now < *current_last)
            return std::unexpected(ReplayError::time_reversed);
        invalidate_fast_clock_locked();
        if (last_ && now < *last_) return std::unexpected(ReplayError::time_reversed);
        if (last_) {
            auto elapsed=std::chrono::duration_cast<std::chrono::seconds>(now-anchor_mono_).count();
            bool regressed = wall_seconds < anchor_wall_;
            std::uint64_t wall_delta = regressed ? 0 : (wall_seconds - anchor_wall_);
            auto elapsed_seconds = static_cast<std::uint64_t>(elapsed);
            // One second accounts for the phase of the whole-second wall clock.
            regressed = regressed || (elapsed_seconds > wall_delta && elapsed_seconds - wall_delta > 1);
            if (regressed) {
                if (!recovery_anchor_) {
                    recovery_anchor_ = {now, wall_seconds};
                    return std::unexpected(ReplayError::time_reversed);
                }
                auto rec_mono = std::chrono::duration_cast<std::chrono::seconds>(now - recovery_anchor_->first).count();
                if (rec_mono < 0 || wall_seconds < recovery_anchor_->second) {
                    recovery_anchor_ = {now, wall_seconds};
                    return std::unexpected(ReplayError::time_reversed);
                }
                auto rec_mono_u = static_cast<std::uint64_t>(rec_mono);
                auto rec_wall = wall_seconds - recovery_anchor_->second;
                if (rec_mono_u > rec_wall && rec_mono_u - rec_wall > 1) {
                    recovery_anchor_ = {now, wall_seconds};
                    return std::unexpected(ReplayError::time_reversed);
                }
                if (rec_mono_u < 62 || rec_wall < 62 || wall_seconds < anchor_wall_ || wall_seconds - anchor_wall_ < 62)
                    return std::unexpected(ReplayError::time_reversed);
                anchor_wall_ = wall_seconds;
                anchor_mono_ = now;
                recovery_anchor_.reset();
            } else {
                recovery_anchor_.reset();
                if (wall_delta > elapsed_seconds) { anchor_wall_ = wall_seconds; anchor_mono_ = now; }
            }
        } else { anchor_wall_=wall_seconds; anchor_mono_=now; recovery_anchor_.reset(); }
        last_=now;
        publish_fast_clock_locked(now, wall_seconds);
        return {};
    }

    auto ReplayTable::sweep_expired(std::chrono::steady_clock::time_point now, bool drain_reserved) const noexcept -> void {
        if (drain_reserved) {
            std::lock_guard lock(clock_mutex_);
            if (auto hwm = fold_fast_hwm_locked(); hwm && *hwm > now) now = *hwm;
        }
        for (auto const& shard : shards_) {
            auto const ticks = shard.last_admitted_ticks.load(std::memory_order_acquire);
            if (ticks != kEmptyLastTs) {
                auto const tp = std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(ticks));
                if (tp > now) now = tp;
            }
        }
        auto const cutoff_ns = (now - std::chrono::seconds(62)).time_since_epoch().count();
        for (auto& shard : shards_) {
            // When draining reserved capacity on a full table, acquire every shard lock
            // unconditionally so an in-flight batch refill cannot be skipped by an unlocked hint.
            if (!drain_reserved && shard.oldest_ns.load(std::memory_order_acquire) > cutoff_ns) continue;
            std::lock_guard lock(shard.mutex);
            std::size_t freed = shard.expire_locked(now);
            if (drain_reserved && shard.local_reserved) {
                freed += std::exchange(shard.local_reserved, 0);
                shard.reserved_count.store(0, std::memory_order_release);
            }
            if (freed) total_size_.fetch_sub(freed, std::memory_order_acq_rel);
        }
    }

    auto ReplayTable::insert_salt(std::span<std::uint8_t const> salt, std::chrono::steady_clock::time_point now)
        -> std::expected<void,ReplayError> {
        Salt key{};
        std::memcpy(key.bytes.data(), salt.data(), salt.size());
        key.size = static_cast<std::uint8_t>(salt.size());
        auto const hash = hash_salt(salt);
        auto& shard = shards_[salt[0] & (kShards - 1)];
        auto const use_batch = capacity_ >= kBatchThreshold;
        auto try_reserve = [&](bool allow_batch) noexcept -> std::size_t {
            auto cur = total_size_.load(std::memory_order_acquire);
            while (cur < capacity_) {
                auto const avail = capacity_ - cur;
                std::size_t const want = (allow_batch && avail >= kShards * 2)
                    ? std::clamp<std::size_t>(avail / kShards, std::size_t{1}, kBatchSize)
                    : std::size_t{1};
                if (total_size_.compare_exchange_weak(cur, cur + want, std::memory_order_acq_rel, std::memory_order_acquire))
                    return want;
            }
            return 0;
        };
        struct DrainGuard {
            std::atomic<std::uint32_t>& active;
            bool held = false;
            auto enter() noexcept -> void {
                if (!held) { active.fetch_add(1, std::memory_order_acq_rel); held = true; }
            }
            ~DrainGuard() noexcept {
                if (held) active.fetch_sub(1, std::memory_order_release);
            }
        } drain_guard{draining_};
        for (int pass = 0; pass < 3; ++pass) {
            {
                std::lock_guard lock(shard.mutex);
                if (shard.last_admitted && now < *shard.last_admitted) now = *shard.last_admitted;
                bool const batch_ok = use_batch && draining_.load(std::memory_order_acquire) == 0;
                if (auto expired = shard.expire_locked(now)) {
                    if (batch_ok) {
                        shard.local_reserved += expired;
                        if (shard.local_reserved > kMaxLocalReserved) {
                            auto const excess = shard.local_reserved - kMaxLocalReserved;
                            shard.local_reserved = kMaxLocalReserved;
                            total_size_.fetch_sub(excess, std::memory_order_acq_rel);
                        }
                        shard.reserved_count.store(shard.local_reserved, std::memory_order_release);
                    } else {
                        total_size_.fetch_sub(expired, std::memory_order_acq_rel);
                    }
                }
                if (shard.contains_locked(key, hash)) return std::unexpected(ReplayError::duplicate);
                if (shard.local_reserved > 0) {
                    --shard.local_reserved;
                    shard.reserved_count.store(shard.local_reserved, std::memory_order_release);
                    try { shard.insert_locked(key, hash, now); }
                    catch (...) {
                        total_size_.fetch_sub(1, std::memory_order_acq_rel);
                        throw;
                    }
                    return {};
                }
                if (auto got = try_reserve(batch_ok && pass == 0); got > 0) {
                    if (got > 1) {
                        shard.local_reserved += got - 1;
                        shard.reserved_count.store(shard.local_reserved, std::memory_order_release);
                    }
                    try { shard.insert_locked(key, hash, now); }
                    catch (...) { total_size_.fetch_sub(1, std::memory_order_acq_rel); throw; }
                    return {};
                }
            }
            if (pass < 2 && capacity_ > 0) {
                drain_guard.enter();
                {
                    std::lock_guard lock(clock_mutex_);
                    if (auto hwm = fold_fast_hwm_locked(); hwm && *hwm > now) now = *hwm;
                }
                for (auto const& s : shards_) {
                    auto const ticks = s.last_admitted_ticks.load(std::memory_order_acquire);
                    if (ticks != kEmptyLastTs) {
                        auto const tp = std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(ticks));
                        if (tp > now) now = tp;
                    }
                }
                sweep_expired(now, true);
            } else {
                break;
            }
        }
        return std::unexpected(ReplayError::full);
    }

    auto ReplayTable::admit(std::span<std::uint8_t const> salt, std::chrono::steady_clock::time_point now, std::uint64_t wall_seconds)
        -> std::expected<void,ReplayError> {
        if (salt.size()!=16 && salt.size()!=32) return std::unexpected(ReplayError::invalid_salt);
        if (!try_fast_clock(now, wall_seconds)) {
            std::lock_guard lock(clock_mutex_);
            if (auto ok = check_clock_locked(now, wall_seconds); !ok) return ok;
        }
        return insert_salt(salt, now);
    }

    auto ReplayTable::admit_current(std::span<std::uint8_t const> salt, std::uint64_t timestamp)
        -> std::expected<void,ReplayError> {
        if (salt.size()!=16 && salt.size()!=32) return std::unexpected(ReplayError::invalid_salt);
        auto now = std::chrono::steady_clock::now();
        auto wall = platform::calibrated_wall_seconds();
        if (wall < 0) return std::unexpected(ReplayError::time_reversed);
        auto seconds = static_cast<std::uint64_t>(wall);
        if ((timestamp > seconds ? timestamp - seconds : seconds - timestamp) > 30)
            return std::unexpected(ReplayError::invalid_timestamp);
        if (!try_fast_clock_current(now, seconds)) {
            std::lock_guard lock(clock_mutex_);
            // Close the lock-free fast-clock window BEFORE resampling so no concurrent
            // try_fast_clock() can advance hwm past our fresh monotonic sample.
            invalidate_fast_clock_locked();
            now = std::chrono::steady_clock::now();
            wall = platform::calibrated_wall_seconds();
            if (wall < 0) return std::unexpected(ReplayError::time_reversed);
            seconds = static_cast<std::uint64_t>(wall);
            if ((timestamp > seconds ? timestamp - seconds : seconds - timestamp) > 30)
                return std::unexpected(ReplayError::invalid_timestamp);
            if (auto ok = check_clock_locked(now, seconds); !ok) return ok;
        }
        return insert_salt(salt, now);
    }

    auto ReplayTable::size() const -> std::size_t {
        std::optional<std::chrono::steady_clock::time_point> latest;
        {
            std::lock_guard lock(clock_mutex_);
            latest = fold_fast_hwm_locked();
        }
        for (auto const& shard : shards_) {
            auto const ticks = shard.last_admitted_ticks.load(std::memory_order_acquire);
            if (ticks != kEmptyLastTs) {
                auto const tp = std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(ticks));
                if (!latest || tp > *latest) latest = tp;
            }
        }
        if (latest) sweep_expired(*latest, false);
        auto const total = total_size_.load(std::memory_order_acquire);
        std::size_t reserved = 0;
        for (auto const& shard : shards_) reserved += shard.reserved_count.load(std::memory_order_acquire);
        return total > reserved ? (total - reserved) : std::size_t{0};
    }
}
