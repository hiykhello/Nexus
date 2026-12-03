module;
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif

module tls.certificate_trust;
import crypto;
import platform.ip_address;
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
    }

    namespace detail {
        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
#if defined(__APPLE__) && TARGET_OS_OSX
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            struct CfDeleter {
                auto operator()(CFTypeRef ref) const noexcept -> void { if (ref) CFRelease(ref); }
            };
            using CfArray = std::unique_ptr<std::remove_pointer_t<CFArrayRef>, CfDeleter>;
            using CfData = std::unique_ptr<std::remove_pointer_t<CFDataRef>, CfDeleter>;
            using CfDict = std::unique_ptr<std::remove_pointer_t<CFDictionaryRef>, CfDeleter>;
            enum class TrustDecision : std::uint8_t { none, trusted, denied, restricted };
            auto domain_decision = [](SecCertificateRef cert, SecTrustSettingsDomain domain) noexcept -> TrustDecision {
                CFArrayRef raw_settings = nullptr;
                if (SecTrustSettingsCopyTrustSettings(cert, domain, &raw_settings) != errSecSuccess || !raw_settings)
                    return TrustDecision::none;
                CfArray settings(raw_settings);
                auto const count = CFArrayGetCount(settings.get());
                if (count == 0) return TrustDecision::trusted;
                bool trusted = false;
                for (CFIndex i = 0; i < count; ++i) {
                    auto const* entry = CFArrayGetValueAtIndex(settings.get(), i);
                    if (!entry || CFGetTypeID(entry) != CFDictionaryGetTypeID()) continue;
                    auto dict = static_cast<CFDictionaryRef>(entry);
                    if (CFDictionaryGetValue(dict, kSecTrustSettingsPolicyString) != nullptr ||
                        CFDictionaryGetValue(dict, kSecTrustSettingsAllowedError) != nullptr)
                        continue;
                    if (auto const* policy_val = CFDictionaryGetValue(dict, kSecTrustSettingsPolicy)) {
                        if (CFGetTypeID(policy_val) != SecPolicyGetTypeID()) continue;
                        auto policy = static_cast<SecPolicyRef>(const_cast<void*>(policy_val));
                        CfDict props(SecPolicyCopyProperties(policy));
                        if (!props || CFDictionaryGetValue(props.get(), kSecPolicyName) != nullptr) continue;
                        if (auto const* client = CFDictionaryGetValue(props.get(), kSecPolicyClient); client && CFEqual(client, kCFBooleanTrue)) continue;
                        auto const* oid = CFDictionaryGetValue(props.get(), kSecPolicyOid);
                        if (!oid || !CFEqual(oid, kSecPolicyAppleSSL)) continue;
                    }
                    auto const* val = CFDictionaryGetValue(dict, kSecTrustSettingsResult);
                    if (!val) {
                        trusted = true;
                        continue;
                    }
                    if (CFGetTypeID(val) != CFNumberGetTypeID()) continue;
                    std::int32_t res = 0;
                    if (!CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt32Type, &res) || res < 0) continue;
                    auto const ures = static_cast<std::uint32_t>(res);
                    if (ures == kSecTrustSettingsResultDeny) return TrustDecision::denied;
                    if (ures == kSecTrustSettingsResultTrustRoot || ures == kSecTrustSettingsResultTrustAsRoot)
                        trusted = true;
                }
                return trusted ? TrustDecision::trusted : TrustDecision::restricted;
            };
            std::vector<std::vector<std::uint8_t>> result;
            std::size_t total = 0;
            auto append_cert = [&](SecCertificateRef cert) {
                if (!cert || result.size() >= max_count) return;
                CfData data(SecCertificateCopyData(cert));
                if (!data) return;
                auto const len = CFDataGetLength(data.get());
                auto const* ptr = reinterpret_cast<std::uint8_t const*>(CFDataGetBytePtr(data.get()));
                if (!ptr || len <= 0 || static_cast<std::size_t>(len) > max_bytes - total) return;
                std::vector<std::uint8_t> der(ptr, ptr + static_cast<std::size_t>(len));
                if (std::ranges::find(result, der) == result.end()) {
                    total += der.size();
                    result.push_back(std::move(der));
                }
            };
            auto as_cert = [](void const* item) noexcept -> SecCertificateRef {
                if (!item || CFGetTypeID(item) != SecCertificateGetTypeID()) return nullptr;
                return static_cast<SecCertificateRef>(const_cast<void*>(item));
            };
            for (SecTrustSettingsDomain domain : {kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin}) {
                CFArrayRef raw_certs = nullptr;
                if (SecTrustSettingsCopyCertificates(domain, &raw_certs) != errSecSuccess || !raw_certs) continue;
                CfArray certs(raw_certs);
                auto const count = CFArrayGetCount(certs.get());
                for (CFIndex i = 0; i < count; ++i) {
                    auto cert = as_cert(CFArrayGetValueAtIndex(certs.get(), i));
                    if (!cert) continue;
                    if (domain == kSecTrustSettingsDomainAdmin &&
                        domain_decision(cert, kSecTrustSettingsDomainUser) == TrustDecision::denied) continue;
                    if (domain_decision(cert, domain) == TrustDecision::trusted) append_cert(cert);
                }
            }
            CFArrayRef raw_anchors = nullptr;
            if (SecTrustCopyAnchorCertificates(&raw_anchors) == errSecSuccess && raw_anchors) {
                CfArray anchors(raw_anchors);
                auto const count = CFArrayGetCount(anchors.get());
                for (CFIndex i = 0; i < count; ++i) {
                    auto cert = as_cert(CFArrayGetValueAtIndex(anchors.get(), i));
                    if (!cert) continue;
                    auto const user = domain_decision(cert, kSecTrustSettingsDomainUser);
                    if (user == TrustDecision::denied) continue;
                    if (user == TrustDecision::trusted) { append_cert(cert); continue; }
                    auto const admin = domain_decision(cert, kSecTrustSettingsDomainAdmin);
                    if (admin == TrustDecision::denied) continue;
                    if (admin == TrustDecision::trusted) { append_cert(cert); continue; }
                    auto const sys = domain_decision(cert, kSecTrustSettingsDomainSystem);
                    if (sys == TrustDecision::denied || sys == TrustDecision::restricted) continue;
                    append_cert(cert);
                }
            }
            if (!result.empty()) return result;
#endif
            return std::unexpected(TrustBundleError::io_error);
        }

        auto verify_server_certificate_chain_os(
            std::span<std::span<std::uint8_t const> const> chain,
            PeerNameKind kind, std::span<std::uint8_t const> name, std::int64_t now)
            -> std::expected<void, CertificateTrustError> {
#if defined(__APPLE__) && !TARGET_OS_OSX
            struct CfRefDeleter { auto operator()(CFTypeRef r) const noexcept -> void { if (r) CFRelease(r); } };
            using CfRef = std::unique_ptr<void const, CfRefDeleter>;
            std::string host_s;
            if (kind == PeerNameKind::dns) host_s.assign(reinterpret_cast<char const*>(name.data()), name.size());
            else if (kind == PeerNameKind::ip && name.size() == 4) { std::array<std::uint8_t, 4> a{}; std::copy_n(name.data(), 4, a.begin()); host_s = platform::format_ipv4(a); }
            else if (kind == PeerNameKind::ip && name.size() == 16) { std::array<std::uint8_t, 16> a{}; std::copy_n(name.data(), 16, a.begin()); host_s = platform::format_ipv6(a); }
            else return std::unexpected(CertificateTrustError::invalid_input);
            CFMutableArrayRef raw_certs = CFArrayCreateMutable(kCFAllocatorDefault, static_cast<CFIndex>(chain.size()), &kCFTypeArrayCallBacks);
            if (!raw_certs) return std::unexpected(CertificateTrustError::crypto_error);
            CfRef certs_ref(raw_certs);
            for (auto der : chain) {
                CfRef data(CFDataCreate(kCFAllocatorDefault, der.data(), static_cast<CFIndex>(der.size())));
                if (!data) return std::unexpected(CertificateTrustError::crypto_error);
                CfRef sec_cert(SecCertificateCreateWithData(kCFAllocatorDefault, static_cast<CFDataRef>(data.get())));
                if (!sec_cert) return std::unexpected(CertificateTrustError::invalid_certificate);
                CFArrayAppendValue(raw_certs, sec_cert.get());
            }
            CfRef cf_host(CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<UInt8 const*>(host_s.data()), static_cast<CFIndex>(host_s.size()), kCFStringEncodingUTF8, false));
            CfRef policy(cf_host ? SecPolicyCreateSSL(true, static_cast<CFStringRef>(cf_host.get())) : nullptr);
            SecTrustRef raw_trust = nullptr;
            if (!policy || SecTrustCreateWithCertificates(raw_certs, policy.get(), &raw_trust) != errSecSuccess || !raw_trust)
                return std::unexpected(CertificateTrustError::crypto_error);
            CfRef trust_ref(raw_trust);
            CfRef verify_date(CFDateCreate(kCFAllocatorDefault, static_cast<CFAbsoluteTime>(now) - 978307200.0));
            if (verify_date) (void)SecTrustSetVerifyDate(raw_trust, static_cast<CFDateRef>(verify_date.get()));
            CFErrorRef eval_err = nullptr;
            bool ok = SecTrustEvaluateWithError(raw_trust, &eval_err);
            if (eval_err) CFRelease(eval_err);
            return ok ? std::expected<void, CertificateTrustError>{} : std::unexpected(CertificateTrustError::verification_failed);
#else
            (void)chain; (void)kind; (void)name; (void)now;
            return std::unexpected(CertificateTrustError::verification_failed);
#endif
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> { return load_shared_file(path, false); }

    namespace {
        auto load_shared_cert_dir(std::string_view dir) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
            std::error_code ec;
            if (dir.empty() || !std::filesystem::is_directory(std::filesystem::path(dir), ec))
                return std::unexpected(TrustBundleError::io_error);
            std::vector<std::vector<std::uint8_t>> result;
            std::size_t total = 0, files_scanned = 0;
            for (std::filesystem::directory_iterator it(std::filesystem::path(dir), ec), end_it; !ec && it != end_it && files_scanned < 2048 && result.size() < max_count; it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                ++files_scanned;
                std::string fname = it->path().string();
                int fd = ::open(fname.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
                if (fd < 0) continue;
                struct Fd { int v; ~Fd() { ::close(v); } } guard{fd};
                struct stat st{};
                if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) continue;
                auto bytes = read_regular_fd(fd);
                if (!bytes) continue;
                std::string_view sv(*bytes);
                for (std::size_t bpos = 0; !sv.empty() && result.size() < max_count; sv.remove_prefix(bpos)) {
                    bpos = sv.find(begin);
                    if (bpos == std::string_view::npos) break;
                    auto epos = sv.find(end, bpos + begin.size());
                    if (epos == std::string_view::npos) break;
                    if (auto parsed = detail::parse_trust_bundle_raw(sv.substr(bpos, epos + end.size() - bpos), true)) {
                        for (auto& der : parsed->certificates) {
                            if (result.size() >= max_count || der.size() > max_bytes - total) break;
                            if (std::ranges::find(result, der) == result.end()) { total += der.size(); result.push_back(std::move(der)); }
                        }
                    }
                    bpos = epos + end.size();
                }
            }
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return make_shared_trust_anchors(std::move(result));
        }
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
#if defined(__APPLE__)
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true); loaded && !(*loaded)->certificates.empty()) return loaded;
#if TARGET_OS_OSX
        {
            auto& cache = trust_cache();
            { std::lock_guard lock(cache.mutex); if (cache.os_system_pin) return cache.os_system_pin; }
            if (auto raw = detail::load_os_system_trust_bundle_raw(); raw && !raw->empty()) {
                auto created = make_shared_trust_anchors(std::move(*raw));
                std::lock_guard lock(cache.mutex);
                if (!cache.os_system_pin) cache.os_system_pin = std::move(created);
                return cache.os_system_pin;
            }
        }
#endif
        if (auto loaded = load_shared_file("/etc/ssl/cert.pem", true); loaded && !(*loaded)->certificates.empty()) return loaded;
#if !TARGET_OS_OSX
        auto& cache = trust_cache();
        std::lock_guard lock(cache.mutex);
        if (!cache.os_system_pin) cache.os_system_pin = detail::make_os_delegated_trust_anchors();
        return cache.os_system_pin;
#else
        return std::unexpected(TrustBundleError::io_error);
#endif
#else
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true)) return loaded;
        auto load_dirs = [&]() -> std::expected<SharedTrustAnchors, TrustBundleError> {
            auto& cache = trust_cache();
            { std::lock_guard lock(cache.mutex); if (cache.os_system_pin) return cache.os_system_pin; }
            auto try_dir = [&](std::string_view d) -> std::optional<SharedTrustAnchors> {
                auto loaded = load_shared_cert_dir(d);
                if (!loaded) return std::nullopt;
                std::lock_guard lock(cache.mutex);
                if (!cache.os_system_pin) cache.os_system_pin = *loaded;
                return cache.os_system_pin;
            };
            if (char const* env_dir = std::getenv("SSL_CERT_DIR"); env_dir && env_dir[0] == '/')
                if (auto hit = try_dir(env_dir)) return *hit;
            for (std::string_view d : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"})
                if (auto hit = try_dir(d)) return *hit;
            return std::unexpected(TrustBundleError::io_error);
        };
#if defined(__ANDROID__) || defined(NEXUS_ANDROID_SIDECAR)
        if (auto loaded = load_dirs()) return loaded;
#endif
        for (std::string_view path : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"}) {
            if (auto loaded = load_shared_file(path, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        }
#if !defined(__ANDROID__) && !defined(NEXUS_ANDROID_SIDECAR)
        if (auto loaded = load_dirs()) return loaded;
#endif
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
        if ((*loaded)->certificates.empty()) return std::unexpected(TrustBundleError::io_error);
        return (*loaded)->certificates;
    }
}
