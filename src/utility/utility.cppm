module;
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

export module utility;
import std;

export namespace utility {
    inline auto secure_zero(void* ptr, std::size_t size) noexcept -> void {
        if (!ptr || size == 0) return;
        volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
        for (std::size_t i = 0; i < size; ++i) p[i] = 0;
#if defined(_MSC_VER) && !defined(__clang__)
        _ReadWriteBarrier();
#else
        asm volatile("" : : "r"(ptr) : "memory");
#endif
    }

    template<class T, std::size_t Extent>
    inline auto secure_zero(std::span<T, Extent> buffer) noexcept -> void {
        if (!buffer.empty()) secure_zero(buffer.data(), buffer.size_bytes());
    }

#if defined(__cpp_lib_atomic_shared_ptr) && __cpp_lib_atomic_shared_ptr >= 201711L
    template<class T>
    class atomic_shared_ptr {
        std::atomic<std::shared_ptr<T>> value_{};
        std::atomic<std::uint64_t> version_{0};
    public:
        constexpr atomic_shared_ptr() noexcept = default;
        atomic_shared_ptr(std::shared_ptr<T> desired) noexcept
            : version_(desired ? 1 : 0) {
            value_.store(std::move(desired), std::memory_order_relaxed);
        }
        atomic_shared_ptr(atomic_shared_ptr const&) = delete;
        auto operator=(atomic_shared_ptr const&) -> atomic_shared_ptr& = delete;

        [[nodiscard]] auto version(std::memory_order order = std::memory_order_acquire) const noexcept -> std::uint64_t {
            return version_.load(order);
        }
        [[nodiscard]] auto load(std::memory_order order = std::memory_order_seq_cst) const noexcept -> std::shared_ptr<T> {
            return value_.load(order);
        }
        auto store(std::shared_ptr<T> desired, std::memory_order order = std::memory_order_seq_cst) noexcept -> void {
            value_.store(std::move(desired), order);
            version_.fetch_add(1, std::memory_order_release);
        }
        [[nodiscard]] auto exchange(std::shared_ptr<T> desired,
                                    std::memory_order order = std::memory_order_seq_cst) noexcept -> std::shared_ptr<T> {
            auto old = value_.exchange(std::move(desired), order);
            version_.fetch_add(1, std::memory_order_release);
            return old;
        }
        auto compare_exchange_strong(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                     std::memory_order success = std::memory_order_seq_cst,
                                     std::memory_order failure = std::memory_order_seq_cst) noexcept -> bool {
            if (value_.compare_exchange_strong(expected, std::move(desired), success, failure)) {
                version_.fetch_add(1, std::memory_order_release);
                return true;
            }
            return false;
        }
        auto compare_exchange_weak(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                   std::memory_order success = std::memory_order_seq_cst,
                                   std::memory_order failure = std::memory_order_seq_cst) noexcept -> bool {
            if (value_.compare_exchange_weak(expected, std::move(desired), success, failure)) {
                version_.fetch_add(1, std::memory_order_release);
                return true;
            }
            return false;
        }
    };
#else
    template<class T>
    class atomic_shared_ptr {
        mutable std::atomic_flag lock_{};
        std::shared_ptr<T> value_{};
        std::atomic<std::uint64_t> version_{0};

        static auto cpu_pause() noexcept -> void {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
            __builtin_ia32_pause();
#elif defined(__aarch64__)
            asm volatile("yield" ::: "memory");
#endif
        }
        auto acquire() const noexcept -> void {
            unsigned spins = 0;
            while (lock_.test_and_set(std::memory_order_acquire)) {
                while (lock_.test(std::memory_order_relaxed)) {
                    if (++spins < 32) cpu_pause();
                    else { std::this_thread::yield(); spins = 0; }
                }
            }
        }
        auto release() const noexcept -> void {
            lock_.clear(std::memory_order_release);
        }
        [[nodiscard]] static auto same_ptr(std::shared_ptr<T> const& a, std::shared_ptr<T> const& b) noexcept -> bool {
            return a.get() == b.get() && !a.owner_before(b) && !b.owner_before(a);
        }

    public:
        constexpr atomic_shared_ptr() noexcept = default;
        atomic_shared_ptr(std::shared_ptr<T> desired) noexcept
            : value_(std::move(desired)), version_(value_ ? 1 : 0) {}
        atomic_shared_ptr(atomic_shared_ptr const&) = delete;
        auto operator=(atomic_shared_ptr const&) -> atomic_shared_ptr& = delete;

        [[nodiscard]] auto version(std::memory_order order = std::memory_order_acquire) const noexcept -> std::uint64_t {
            return version_.load(order);
        }
        [[nodiscard]] auto load(std::memory_order = std::memory_order_seq_cst) const noexcept -> std::shared_ptr<T> {
            acquire();
            auto copy = value_;
            release();
            return copy;
        }
        auto store(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept -> void {
            acquire();
            auto old = std::exchange(value_, std::move(desired));
            version_.fetch_add(1, std::memory_order_release);
            release();
        }
        [[nodiscard]] auto exchange(std::shared_ptr<T> desired,
                                    std::memory_order = std::memory_order_seq_cst) noexcept -> std::shared_ptr<T> {
            acquire();
            auto old = std::exchange(value_, std::move(desired));
            version_.fetch_add(1, std::memory_order_release);
            release();
            return old;
        }
        auto compare_exchange_strong(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                     std::memory_order = std::memory_order_seq_cst,
                                     std::memory_order = std::memory_order_seq_cst) noexcept -> bool {
            std::shared_ptr<T> dropped;
            acquire();
            if (same_ptr(value_, expected)) {
                dropped = std::exchange(value_, std::move(desired));
                version_.fetch_add(1, std::memory_order_release);
                release();
                return true;
            }
            dropped = value_;
            release();
            expected = std::move(dropped);
            return false;
        }
        auto compare_exchange_weak(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                   std::memory_order success = std::memory_order_seq_cst,
                                   std::memory_order failure = std::memory_order_seq_cst) noexcept -> bool {
            return compare_exchange_strong(expected, std::move(desired), success, failure);
        }
    };
#endif

    template<class Fn>
    class scope_exit {
        Fn fn_;
        bool active_ = true;
    public:
        template<class F>
            requires (!std::same_as<std::remove_cvref_t<F>, scope_exit>) && std::constructible_from<Fn, F>
        constexpr explicit scope_exit(F&& fn) noexcept(std::is_nothrow_constructible_v<Fn, F>)
            : fn_(std::forward<F>(fn)) {}
        constexpr scope_exit(scope_exit&& other) noexcept(std::is_nothrow_move_constructible_v<Fn>)
            : fn_(std::move(other.fn_)), active_(std::exchange(other.active_, false)) {}
        scope_exit(scope_exit const&) = delete;
        auto operator=(scope_exit const&) -> scope_exit& = delete;
        auto operator=(scope_exit&&) -> scope_exit& = delete;
        constexpr ~scope_exit() noexcept {
            if (active_) fn_();
        }
        constexpr auto release() noexcept -> void { active_ = false; }
    };
    template<class F>
    scope_exit(F) -> scope_exit<std::decay_t<F>>;

    struct TransparentStringHash {
        using is_transparent = void;
        using is_avalanching = void;

        [[nodiscard]] static auto mul_mix64(std::uint64_t a, std::uint64_t b) noexcept -> std::uint64_t {
#if defined(__SIZEOF_INT128__)
            __extension__ unsigned __int128 r = static_cast<unsigned __int128>(a) * b;
            return static_cast<std::uint64_t>(r) ^ static_cast<std::uint64_t>(r >> 64);
#else
            a = (a ^ (a >> 30)) * 0xbf58476d1ce4e5b9ull;
            b = (b ^ (b >> 27)) * 0x94d049bb133111ebull;
            auto const x = a ^ b;
            return x ^ (x >> 31);
#endif
        }

        [[nodiscard]] static auto hash_bytes(std::string_view sv) noexcept -> std::size_t {
            constexpr std::uint64_t kS0 = 0xa0761d6478bd642full;
            constexpr std::uint64_t kS1 = 0xe7037ed1a0b428dbull;
            constexpr std::uint64_t kS2 = 0x8ebc6af09c88c6e3ull;
            auto const* p = reinterpret_cast<std::uint8_t const*>(sv.data());
            std::size_t const n = sv.size();
            std::uint64_t seed = kS0 ^ static_cast<std::uint64_t>(n), a = 0, b = 0;
            auto read8 = [](std::uint8_t const* q) noexcept { std::uint64_t v = 0; std::memcpy(&v, q, 8); return v; };
            auto read4 = [](std::uint8_t const* q) noexcept { std::uint32_t v = 0; std::memcpy(&v, q, 4); return v; };
            if (n <= 16) {
                if (n >= 8) { a = read8(p); b = read8(p + n - 8); }
                else if (n >= 4) { a = read4(p); b = read4(p + n - 4); }
                else if (n > 0) {
                    a = (static_cast<std::uint64_t>(p[0]) << 16) |
                        (static_cast<std::uint64_t>(p[n >> 1]) << 8) | static_cast<std::uint64_t>(p[n - 1]);
                }
            } else {
                auto const* cur = p;
                for (std::size_t rem = n; rem > 16; cur += 16, rem -= 16)
                    seed = mul_mix64(read8(cur) ^ kS1, read8(cur + 8) ^ seed);
                a = read8(p + n - 16);
                b = read8(p + n - 8);
            }
            return static_cast<std::size_t>(
                mul_mix64(kS1 ^ static_cast<std::uint64_t>(n), mul_mix64(a ^ kS1, b ^ seed ^ kS2)));
        }

        [[nodiscard]] auto operator()(std::string_view sv) const noexcept -> std::size_t { return hash_bytes(sv); }
        [[nodiscard]] auto operator()(std::string const& s) const noexcept -> std::size_t { return hash_bytes(s); }
        [[nodiscard]] auto operator()(char const* s) const noexcept -> std::size_t { return hash_bytes(s); }
    };

    template<class Key, class Value>
    class FlatMap {
    public:
        using value_type = std::pair<Key, Value>;
        using iterator = typename std::vector<value_type>::iterator;
        using const_iterator = typename std::vector<value_type>::const_iterator;
    private:
        std::vector<value_type> entries_;
    public:
        auto reserve(std::size_t n) -> void { entries_.reserve(n); }
        [[nodiscard]] auto empty() const noexcept -> bool { return entries_.empty(); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }
        auto begin() noexcept -> iterator { return entries_.begin(); }
        auto end() noexcept -> iterator { return entries_.end(); }
        auto begin() const noexcept -> const_iterator { return entries_.begin(); }
        auto end() const noexcept -> const_iterator { return entries_.end(); }
        auto find(Key const& key) noexcept -> iterator {
            auto it = std::ranges::lower_bound(entries_, key, {}, &value_type::first);
            return it != entries_.end() && it->first == key ? it : entries_.end();
        }
        auto find(Key const& key) const noexcept -> const_iterator {
            auto it = std::ranges::lower_bound(entries_, key, {}, &value_type::first);
            return it != entries_.end() && it->first == key ? it : entries_.end();
        }
        template<class... Args>
        auto try_emplace(Key const& key, Args&&... args) -> std::pair<iterator, bool> {
            if (entries_.empty() || entries_.back().first < key) {
                entries_.emplace_back(std::piecewise_construct, std::forward_as_tuple(key),
                                      std::forward_as_tuple(std::forward<Args>(args)...));
                return {std::prev(entries_.end()), true};
            }
            auto it = std::ranges::lower_bound(entries_, key, {}, &value_type::first);
            if (it != entries_.end() && it->first == key) return {it, false};
            return {entries_.emplace(it, std::piecewise_construct, std::forward_as_tuple(key),
                                     std::forward_as_tuple(std::forward<Args>(args)...)), true};
        }
        auto erase(iterator it) noexcept(std::is_nothrow_move_assignable_v<value_type>) -> iterator {
            return entries_.erase(it);
        }
        auto erase(Key const& key) noexcept(std::is_nothrow_move_assignable_v<value_type>) -> std::size_t {
            auto it = find(key);
            if (it == entries_.end()) return 0;
            entries_.erase(it);
            return 1;
        }
        auto clear() noexcept -> void { entries_.clear(); }
    };
}
