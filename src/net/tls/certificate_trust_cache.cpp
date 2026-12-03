module;
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif
#endif

module tls.certificate_trust;
import crypto;
import std;

namespace tls {
    namespace {
        struct StatKey {
            std::uint64_t dev = 0;
            std::uint64_t ino = 0;
            std::uint64_t size = 0;
            std::int64_t mtime_sec = 0;
            std::int64_t mtime_nsec = 0;
            std::int64_t ctime_sec = 0;
            std::int64_t ctime_nsec = 0;
            auto operator==(StatKey const&) const -> bool = default;
        };

        struct StatKeyHash {
            auto operator()(StatKey const& k) const noexcept -> std::size_t {
                std::size_t h = std::hash<std::uint64_t>{}(k.dev);
                auto mix = [&](std::uint64_t v) noexcept {
                    h ^= std::hash<std::uint64_t>{}(v) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
                };
                mix(k.ino);
                mix(k.size);
                mix(static_cast<std::uint64_t>(k.mtime_sec));
                mix(static_cast<std::uint64_t>(k.mtime_nsec));
                mix(static_cast<std::uint64_t>(k.ctime_sec));
                mix(static_cast<std::uint64_t>(k.ctime_nsec));
                return h;
            }
        };

        struct DigestHash {
            auto operator()(std::array<std::uint8_t, 32> const& d) const noexcept -> std::size_t {
                std::size_t v = 0;
                std::memcpy(&v, d.data(), sizeof(v));
                return v;
            }
        };

        struct StatEntry {
            std::weak_ptr<TrustAnchors const> anchors;
            std::array<std::uint8_t, 32> sha256{};
            bool had_duplicates = false;
        };

        struct ContentEntry {
            std::weak_ptr<TrustAnchors const> anchors;
            bool had_duplicates = false;
        };

        struct TrustBundleCache {
            static constexpr std::size_t kPinnedSlots = 4;
            std::mutex mutex;
            std::unordered_map<StatKey, StatEntry, StatKeyHash> by_stat;
            std::unordered_map<std::array<std::uint8_t, 32>, ContentEntry, DigestHash> by_content;
            std::array<SharedTrustAnchors, kPinnedSlots> recent_pins{};
            SharedTrustAnchors os_system_pin;

            auto pin_recent(SharedTrustAnchors const& value) noexcept -> void {
                if (!value) return;
                std::size_t pos = kPinnedSlots - 1;
                for (std::size_t i = 0; i < kPinnedSlots; ++i) {
                    if (recent_pins[i].get() == value.get()) { pos = i; break; }
                }
                for (std::size_t i = pos; i > 0; --i) recent_pins[i] = std::move(recent_pins[i - 1]);
                recent_pins[0] = value;
            }

            auto prune_if_needed() -> void {
                if (by_stat.size() > 64) std::erase_if(by_stat, [](auto const& kv) { return kv.second.anchors.expired(); });
                if (by_content.size() > 64) std::erase_if(by_content, [](auto const& kv) { return kv.second.anchors.expired(); });
            }
        };

        auto trust_cache() -> TrustBundleCache& {
            static TrustBundleCache cache;
            return cache;
        }

#ifndef _WIN32
        auto read_regular_fd(int fd) -> std::expected<std::string, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304;
            std::string bytes;
            std::array<char, 8192> chunk{};
            while (true) {
                auto n = ::read(fd, chunk.data(), chunk.size());
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return std::unexpected(TrustBundleError::io_error);
                if (!n) break;
                if (static_cast<std::size_t>(n) > max_bytes - bytes.size())
                    return std::unexpected(TrustBundleError::limit_exceeded);
                bytes.append(chunk.data(), static_cast<std::size_t>(n));
            }
            return bytes;
        }

        auto stat_key_from(struct stat const& st) noexcept -> StatKey {
            StatKey key{};
            key.dev = static_cast<std::uint64_t>(st.st_dev);
            key.ino = static_cast<std::uint64_t>(st.st_ino);
            key.size = static_cast<std::uint64_t>(st.st_size);
#if defined(__APPLE__)
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtimespec.tv_sec);
            key.mtime_nsec = static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctimespec.tv_sec);
            key.ctime_nsec = static_cast<std::int64_t>(st.st_ctimespec.tv_nsec);
#else
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec);
            key.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctim.tv_sec);
            key.ctime_nsec = static_cast<std::int64_t>(st.st_ctim.tv_nsec);
#endif
            return key;
        }

        auto is_small_and_recent(StatKey const& key) noexcept -> bool {
            if (key.size > 16384) return false;
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto diff = [](std::int64_t a, std::int64_t b) noexcept -> std::int64_t {
                return a >= b ? (a - b) : (b - a);
            };
            return diff(now_sec, key.mtime_sec) <= 2 || diff(now_sec, key.ctime_sec) <= 2;
        }

        auto load_shared_file(std::string_view path, bool skip_duplicates)
            -> std::expected<SharedTrustAnchors, TrustBundleError> {
            if (path.empty() || path.find('\0') != std::string_view::npos)
                return std::unexpected(TrustBundleError::invalid_input);
            std::string name(path);
            int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) return std::unexpected(TrustBundleError::io_error);
            struct Fd { int value; ~Fd() { ::close(value); } } guard{fd};
            struct stat st{};
            if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
                return std::unexpected(TrustBundleError::io_error);
            auto const skey = stat_key_from(st);
            auto& cache = trust_cache();

            SharedTrustAnchors stat_hit;
            std::array<std::uint8_t, 32> stat_sha256{};
            bool stat_matched = false;
            {
                std::lock_guard lock(cache.mutex);
                if (auto it = cache.by_stat.find(skey); it != cache.by_stat.end()) {
                    if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) {
                        stat_hit = std::move(locked);
                        stat_sha256 = it->second.sha256;
                        stat_matched = true;
                        cache.pin_recent(stat_hit);
                    }
                }
            }
            if (stat_matched && !is_small_and_recent(skey)) return stat_hit;

            auto bytes = read_regular_fd(fd);
            if (!bytes) return std::unexpected(bytes.error());
            auto digest = crypto::digest(crypto::Hash::sha256,
                std::span(reinterpret_cast<std::uint8_t const*>(bytes->data()), bytes->size()));
            if (!digest || digest->size() != 32) return std::unexpected(TrustBundleError::io_error);
            std::array<std::uint8_t, 32> sha256{};
            std::ranges::copy(*digest, sha256.begin());
            if (stat_matched && sha256 == stat_sha256) return stat_hit;

            {
                std::lock_guard lock(cache.mutex);
                if (auto it = cache.by_content.find(sha256); it != cache.by_content.end()) {
                    if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) {
                        cache.by_stat[skey] = StatEntry{locked, sha256, it->second.had_duplicates};
                        cache.pin_recent(locked);
                        cache.prune_if_needed();
                        return locked;
                    }
                }
            }

            auto parsed = detail::parse_trust_bundle_raw(*bytes, skip_duplicates);
            if (!parsed) return std::unexpected(parsed.error());
            auto created = make_shared_trust_anchors(std::move(parsed->certificates));
            bool const had_dups = parsed->had_duplicates;

            std::lock_guard lock(cache.mutex);
            if (auto it = cache.by_content.find(sha256); it != cache.by_content.end()) {
                if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) {
                    cache.by_stat[skey] = StatEntry{locked, sha256, it->second.had_duplicates};
                    cache.pin_recent(locked);
                    cache.prune_if_needed();
                    return locked;
                }
            }
            cache.by_content[sha256] = ContentEntry{created, had_dups};
            cache.by_stat[skey] = StatEntry{created, sha256, had_dups};
            cache.pin_recent(created);
            cache.prune_if_needed();
            return created;
        }
#else
        auto load_shared_file(std::string_view path, bool) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            if (path.empty() || path.find('\0') != std::string_view::npos)
                return std::unexpected(TrustBundleError::invalid_input);
            return std::unexpected(TrustBundleError::io_error);
        }
#endif
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        return load_shared_file(path, false);
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
#ifdef _WIN32
        auto& cache = trust_cache();
        {
            std::lock_guard lock(cache.mutex);
            if (cache.os_system_pin) return cache.os_system_pin;
        }
        auto raw = detail::load_os_system_trust_bundle_raw();
        if (!raw) return std::unexpected(raw.error());
        auto created = make_shared_trust_anchors(std::move(*raw));
        std::lock_guard lock(cache.mutex);
        if (!cache.os_system_pin) cache.os_system_pin = std::move(created);
        return cache.os_system_pin;
#elif defined(__APPLE__)
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/') {
            if (auto loaded = load_shared_file(env, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        }
#if TARGET_OS_OSX
        {
            auto& cache = trust_cache();
            {
                std::lock_guard lock(cache.mutex);
                if (cache.os_system_pin) return cache.os_system_pin;
            }
            if (auto raw = detail::load_os_system_trust_bundle_raw(); raw && !raw->empty()) {
                auto created = make_shared_trust_anchors(std::move(*raw));
                std::lock_guard lock(cache.mutex);
                if (!cache.os_system_pin) cache.os_system_pin = std::move(created);
                return cache.os_system_pin;
            }
        }
#endif
        if (auto loaded = load_shared_file("/etc/ssl/cert.pem", true); loaded && !(*loaded)->certificates.empty()) return loaded;
        return std::unexpected(TrustBundleError::io_error);
#else
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/') {
            if (auto loaded = load_shared_file(env, true)) return loaded;
        }
        constexpr std::array<std::string_view, 5> kCandidates{
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        };
        for (auto path : kCandidates) {
            if (auto loaded = load_shared_file(path, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        }
        return std::unexpected(TrustBundleError::io_error);
#endif
    }

    auto load_trust_bundle(std::string_view path) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_trust_bundle(path);
        if (!loaded) return std::unexpected(loaded.error());
        return (*loaded)->certificates;
    }

    auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_system_trust_bundle();
        if (!loaded) return std::unexpected(loaded.error());
        return (*loaded)->certificates;
    }
}
