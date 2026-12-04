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
            std::uint64_t dev = 0, ino = 0, size = 0;
            std::int64_t mtime_sec = 0, mtime_nsec = 0, ctime_sec = 0, ctime_nsec = 0;
            auto operator<=>(StatKey const&) const = default;
            auto operator==(StatKey const&) const -> bool = default;
        };
        struct StatKeyHash {
            auto operator()(StatKey const& k) const noexcept -> std::size_t {
                std::size_t h = std::hash<std::uint64_t>{}(k.dev);
                auto mix = [&](std::uint64_t v) noexcept { h ^= std::hash<std::uint64_t>{}(v) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2); };
                mix(k.ino); mix(k.size); mix(static_cast<std::uint64_t>(k.mtime_sec)); mix(static_cast<std::uint64_t>(k.mtime_nsec)); mix(static_cast<std::uint64_t>(k.ctime_sec)); mix(static_cast<std::uint64_t>(k.ctime_nsec));
                return h;
            }
        };
        struct DigestHash { auto operator()(std::array<std::uint8_t, 32> const& d) const noexcept -> std::size_t { std::size_t v = 0; std::memcpy(&v, d.data(), sizeof(v)); return v; } };
        struct StatEntry { std::weak_ptr<TrustAnchors const> anchors; std::array<std::uint8_t, 32> sha256{}; bool had_duplicates = false; };
        struct ContentEntry { std::weak_ptr<TrustAnchors const> anchors; bool had_duplicates = false; };
        struct DirCacheStamp {
            std::string dir, rem_dir; StatKey dir_st{}, rem_st{}; bool has_dir = false, has_rem = false, has_recent = false;
            std::array<std::uint8_t, 32> entries_sha{};
            auto operator==(DirCacheStamp const&) const -> bool = default;
        };
        struct TrustBundleCache {
            static constexpr std::size_t kPinnedSlots = 4;
            std::mutex mutex;
            std::unordered_map<StatKey, StatEntry, StatKeyHash> by_stat;
            std::unordered_map<std::array<std::uint8_t, 32>, ContentEntry, DigestHash> by_content;
            std::array<SharedTrustAnchors, kPinnedSlots> recent_pins{};
            SharedTrustAnchors os_system_pin;
            DirCacheStamp os_dir_stamp{};
            auto pin_recent(SharedTrustAnchors const& value) noexcept -> void {
                if (!value) return;
                std::size_t pos = kPinnedSlots - 1;
                for (std::size_t i = 0; i < kPinnedSlots; ++i) if (recent_pins[i].get() == value.get()) { pos = i; break; }
                for (std::size_t i = pos; i > 0; --i) recent_pins[i] = std::move(recent_pins[i - 1]);
                recent_pins[0] = value;
            }
            auto prune_if_needed() -> void {
                if (by_stat.size() > 64) std::erase_if(by_stat, [](auto const& kv) { return kv.second.anchors.expired(); });
                if (by_content.size() > 64) std::erase_if(by_content, [](auto const& kv) { return kv.second.anchors.expired(); });
            }
        };
        auto trust_cache() -> TrustBundleCache& { static TrustBundleCache cache; return cache; }
        auto read_regular_fd(int fd) -> std::expected<std::string, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304;
            std::string bytes; std::array<char, 8192> chunk{};
            while (true) {
                auto n = ::read(fd, chunk.data(), chunk.size());
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return std::unexpected(TrustBundleError::io_error);
                if (!n) break;
                if (static_cast<std::size_t>(n) > max_bytes - bytes.size()) return std::unexpected(TrustBundleError::limit_exceeded);
                bytes.append(chunk.data(), static_cast<std::size_t>(n));
            }
            return bytes;
        }
        auto stat_key_from(struct stat const& st) noexcept -> StatKey {
            StatKey key{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_size)};
#if defined(__APPLE__)
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtimespec.tv_sec); key.mtime_nsec = static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctimespec.tv_sec); key.ctime_nsec = static_cast<std::int64_t>(st.st_ctimespec.tv_nsec);
#else
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec); key.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctim.tv_sec); key.ctime_nsec = static_cast<std::int64_t>(st.st_ctim.tv_nsec);
#endif
            return key;
        }
        auto is_small_and_recent(StatKey const& key, bool ignore_size = false) noexcept -> bool {
            if (!ignore_size && key.size > 16384) return false;
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            auto diff = [](std::int64_t a, std::int64_t b) noexcept -> std::int64_t { return a >= b ? (a - b) : (b - a); };
            return diff(now_sec, key.mtime_sec) <= 2 || diff(now_sec, key.ctime_sec) <= 2;
        }
        auto load_shared_file(std::string_view path, bool skip_duplicates) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            if (path.empty() || path.find('\0') != std::string_view::npos) return std::unexpected(TrustBundleError::invalid_input);
            std::string name(path); int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) return std::unexpected(TrustBundleError::io_error);
            struct Fd { int value; ~Fd() { ::close(value); } } guard{fd};
            struct stat st{}; if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return std::unexpected(TrustBundleError::io_error);
            auto const skey = stat_key_from(st); auto& cache = trust_cache();
            SharedTrustAnchors stat_hit; std::array<std::uint8_t, 32> stat_sha256{}; bool stat_matched = false;
            { std::lock_guard lock(cache.mutex);
              if (auto it = cache.by_stat.find(skey); it != cache.by_stat.end())
                  if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) { stat_hit = std::move(locked); stat_sha256 = it->second.sha256; stat_matched = true; cache.pin_recent(stat_hit); } }
            if (stat_matched && !is_small_and_recent(skey)) return stat_hit;
            auto bytes = read_regular_fd(fd); if (!bytes) return std::unexpected(bytes.error());
            auto digest = crypto::digest(crypto::Hash::sha256, std::span(reinterpret_cast<std::uint8_t const*>(bytes->data()), bytes->size()));
            if (!digest || digest->size() != 32) return std::unexpected(TrustBundleError::io_error);
            std::array<std::uint8_t, 32> sha256{}; std::ranges::copy(*digest, sha256.begin());
            if (stat_matched && sha256 == stat_sha256) return stat_hit;
            auto lookup_content = [&]() -> SharedTrustAnchors {
                if (auto it = cache.by_content.find(sha256); it != cache.by_content.end())
                    if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) { cache.by_stat[skey] = StatEntry{locked, sha256, it->second.had_duplicates}; cache.pin_recent(locked); cache.prune_if_needed(); return locked; }
                return {};
            };
            { std::lock_guard lock(cache.mutex); if (auto hit = lookup_content()) return hit; }
            auto parsed = detail::parse_trust_bundle_raw(*bytes, skip_duplicates); if (!parsed) return std::unexpected(parsed.error());
            auto created = make_shared_trust_anchors(std::move(parsed->certificates)); bool const had_dups = parsed->had_duplicates;
            std::lock_guard lock(cache.mutex);
            if (auto hit = lookup_content()) return hit;
            cache.by_content[sha256] = ContentEntry{created, had_dups}; cache.by_stat[skey] = StatEntry{created, sha256, had_dups}; cache.pin_recent(created); cache.prune_if_needed(); return created;
        }
    }

    namespace detail {
#if defined(__APPLE__)
        struct CfRefDeleter { auto operator()(CFTypeRef r) const noexcept -> void { if (r) CFRelease(r); } };
        using CfRef = std::unique_ptr<void const, CfRefDeleter>;
        using CfArray = std::unique_ptr<std::remove_pointer_t<CFArrayRef>, CfRefDeleter>;
        using CfData = std::unique_ptr<std::remove_pointer_t<CFDataRef>, CfRefDeleter>;
        using CfDict = std::unique_ptr<std::remove_pointer_t<CFDictionaryRef>, CfRefDeleter>;
#endif
        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
#if defined(__APPLE__) && TARGET_OS_OSX
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            enum class TrustDecision : std::uint8_t { none, trusted, denied, restricted };
            auto domain_decision = [](SecCertificateRef cert, SecTrustSettingsDomain domain) noexcept -> TrustDecision {
                CFArrayRef raw_settings = nullptr;
                if (SecTrustSettingsCopyTrustSettings(cert, domain, &raw_settings) != errSecSuccess || !raw_settings) return TrustDecision::none;
                CfArray settings(raw_settings); auto const count = CFArrayGetCount(settings.get());
                if (count == 0) return TrustDecision::trusted;
                bool trusted = false;
                for (CFIndex i = 0; i < count; ++i) {
                    auto const* entry = CFArrayGetValueAtIndex(settings.get(), i);
                    if (!entry || CFGetTypeID(entry) != CFDictionaryGetTypeID()) continue;
                    auto dict = static_cast<CFDictionaryRef>(entry); bool policy_matches_ssl = true, policy_scoped = false;
                    if (auto const* policy_val = CFDictionaryGetValue(dict, kSecTrustSettingsPolicy)) {
                        if (CFGetTypeID(policy_val) != SecPolicyGetTypeID()) continue;
                        CfDict props(SecPolicyCopyProperties(static_cast<SecPolicyRef>(const_cast<void*>(policy_val)))); if (!props) continue;
                        if (CFDictionaryGetValue(props.get(), kSecPolicyName) != nullptr) policy_scoped = true;
                        if (auto const* client = CFDictionaryGetValue(props.get(), kSecPolicyClient); client && CFEqual(client, kCFBooleanTrue)) policy_scoped = true;
                        auto const* oid = CFDictionaryGetValue(props.get(), kSecPolicyOid);
                        if (!oid || !CFEqual(oid, kSecPolicyAppleSSL)) policy_matches_ssl = false;
                    }
                    if (!policy_matches_ssl) continue;
                    auto const* val = CFDictionaryGetValue(dict, kSecTrustSettingsResult);
                    if (val) {
                        if (CFGetTypeID(val) != CFNumberGetTypeID()) continue;
                        std::int32_t res = 0; if (!CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt32Type, &res) || res < 0) continue;
                        if (static_cast<std::uint32_t>(res) == kSecTrustSettingsResultDeny) return TrustDecision::denied;
                    }
                    if (policy_scoped || CFDictionaryGetValue(dict, kSecTrustSettingsPolicyString) != nullptr ||
                        CFDictionaryGetValue(dict, kSecTrustSettingsAllowedError) != nullptr ||
                        CFDictionaryGetValue(dict, kSecTrustSettingsApplication) != nullptr ||
                        CFDictionaryGetValue(dict, kSecTrustSettingsKeyUsage) != nullptr) continue;
                    if (!val) { trusted = true; continue; }
                    std::int32_t res = 0; if (!CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt32Type, &res) || res < 0) continue;
                    if (auto ures = static_cast<std::uint32_t>(res); ures == kSecTrustSettingsResultTrustRoot || ures == kSecTrustSettingsResultTrustAsRoot) trusted = true;
                }
                return trusted ? TrustDecision::trusted : TrustDecision::restricted;
            };
            std::vector<std::vector<std::uint8_t>> result; std::size_t total = 0;
            auto append_cert = [&](SecCertificateRef cert) {
                if (!cert || result.size() >= max_count) return;
                CfData data(SecCertificateCopyData(cert)); if (!data) return;
                auto const len = CFDataGetLength(data.get()); auto const* ptr = reinterpret_cast<std::uint8_t const*>(CFDataGetBytePtr(data.get()));
                if (!ptr || len <= 0 || static_cast<std::size_t>(len) > max_bytes - total) return;
                std::vector<std::uint8_t> der(ptr, ptr + static_cast<std::size_t>(len));
                if (std::ranges::find(result, der) == result.end()) { total += der.size(); result.push_back(std::move(der)); }
            };
            auto as_cert = [](void const* item) noexcept -> SecCertificateRef { return (item && CFGetTypeID(item) == SecCertificateGetTypeID()) ? static_cast<SecCertificateRef>(const_cast<void*>(item)) : nullptr; };
            for (SecTrustSettingsDomain domain : {kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin}) {
                CFArrayRef raw_certs = nullptr; if (SecTrustSettingsCopyCertificates(domain, &raw_certs) != errSecSuccess || !raw_certs) continue;
                CfArray certs(raw_certs);
                for (CFIndex i = 0, count = CFArrayGetCount(certs.get()); i < count; ++i) {
                    auto cert = as_cert(CFArrayGetValueAtIndex(certs.get(), i)); if (!cert) continue;
                    if (domain == kSecTrustSettingsDomainAdmin && domain_decision(cert, kSecTrustSettingsDomainUser) == TrustDecision::denied) continue;
                    if (domain_decision(cert, domain) == TrustDecision::trusted) append_cert(cert);
                }
            }
            CFArrayRef raw_anchors = nullptr;
            if (SecTrustCopyAnchorCertificates(&raw_anchors) == errSecSuccess && raw_anchors) {
                CfArray anchors(raw_anchors);
                for (CFIndex i = 0, count = CFArrayGetCount(anchors.get()); i < count; ++i) {
                    auto cert = as_cert(CFArrayGetValueAtIndex(anchors.get(), i)); if (!cert) continue;
                    if (auto u = domain_decision(cert, kSecTrustSettingsDomainUser); u == TrustDecision::denied) continue; else if (u == TrustDecision::trusted) { append_cert(cert); continue; }
                    if (auto a = domain_decision(cert, kSecTrustSettingsDomainAdmin); a == TrustDecision::denied) continue; else if (a == TrustDecision::trusted) { append_cert(cert); continue; }
                    if (auto s = domain_decision(cert, kSecTrustSettingsDomainSystem); s == TrustDecision::denied || s == TrustDecision::restricted) continue;
                    append_cert(cert);
                }
            }
            if (!result.empty()) return result;
#endif
            return std::unexpected(TrustBundleError::io_error);
        }

        auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>> {
#if defined(__APPLE__) && TARGET_OS_OSX
            struct Entry { std::uint8_t tag = 0; std::array<std::uint8_t, 32> der_sha{}, set_sha{}; auto operator<=>(Entry const&) const = default; };
            auto feed_u32 = [](crypto::DigestContext& d, std::uint32_t v) -> bool { std::array<std::uint8_t, 4> b{static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)}; return d.update(b).has_value(); };
            auto cf_utf8 = [](CFStringRef s, std::string& out) -> bool {
                CfRef utf8(CFStringCreateExternalRepresentation(kCFAllocatorDefault, s, kCFStringEncodingUTF8, 0)); if (!utf8) return false;
                auto* cd = static_cast<CFDataRef>(utf8.get()); auto len = CFDataGetLength(cd); auto* ptr = CFDataGetBytePtr(cd);
                if (len < 0 || (!ptr && len > 0)) return false;
                out.assign(reinterpret_cast<char const*>(ptr), static_cast<std::size_t>(len)); return true;
            };
            auto feed_cf = [&](auto& self, crypto::DigestContext& d, CFTypeRef v, int depth = 0) -> bool {
                if (depth > 16) return false;
                std::uint8_t kind = v ? 1u : 0u; if (!d.update(std::span(&kind, 1))) return false;
                if (!v) return true;
                auto tid = CFGetTypeID(v); auto tag_u8 = [&](std::uint8_t t) { return d.update(std::span(&t, 1)).has_value(); };
                auto feed_bytes = [&](std::uint8_t t, void const* p, std::size_t n) { return tag_u8(t) && feed_u32(d, static_cast<std::uint32_t>(n)) && (!n || d.update(std::span<std::uint8_t const>(static_cast<std::uint8_t const*>(p), n)).has_value()); };
                if (tid == CFStringGetTypeID()) { std::string s; return cf_utf8(static_cast<CFStringRef>(v), s) && feed_bytes(1, s.data(), s.size()); }
                if (tid == CFDataGetTypeID()) { auto* cd = static_cast<CFDataRef>(v); auto n = CFDataGetLength(cd); auto* p = CFDataGetBytePtr(cd); return n >= 0 && (p || !n) && feed_bytes(2, p, static_cast<std::size_t>(n)); }
                if (tid == CFNumberGetTypeID()) {
                    auto num = static_cast<CFNumberRef>(v);
                    if (CFNumberIsFloatType(num)) { double f = 0; return CFNumberGetValue(num, kCFNumberFloat64Type, &f) && tag_u8(3) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&f), sizeof(f))).has_value(); }
                    std::int64_t n = 0; return CFNumberGetValue(num, kCFNumberSInt64Type, &n) && tag_u8(4) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&n), sizeof(n))).has_value();
                }
                if (tid == CFBooleanGetTypeID()) { std::uint8_t b = CFBooleanGetValue(static_cast<CFBooleanRef>(v)) ? 1u : 0u; return tag_u8(5) && d.update(std::span(&b, 1)).has_value(); }
                if (tid == CFDateGetTypeID()) { CFAbsoluteTime t = CFDateGetAbsoluteTime(static_cast<CFDateRef>(v)); return tag_u8(6) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&t), sizeof(t))).has_value(); }
                if (tid == CFArrayGetTypeID()) {
                    auto arr = static_cast<CFArrayRef>(v); auto n = CFArrayGetCount(arr);
                    if (n < 0 || !tag_u8(7) || !feed_u32(d, static_cast<std::uint32_t>(n))) return false;
                    for (CFIndex i = 0; i < n; ++i) if (!self(self, d, CFArrayGetValueAtIndex(arr, i), depth + 1)) return false;
                    return true;
                }
                if (tid == CFDictionaryGetTypeID()) {
                    auto dict = static_cast<CFDictionaryRef>(v); auto n = CFDictionaryGetCount(dict);
                    if (n < 0 || !tag_u8(8) || !feed_u32(d, static_cast<std::uint32_t>(n))) return false;
                    std::vector<void const*> ks(static_cast<std::size_t>(n)), vs(static_cast<std::size_t>(n));
                    if (n > 0) CFDictionaryGetKeysAndValues(dict, ks.data(), vs.data());
                    std::vector<std::pair<std::string, void const*>> items; items.reserve(static_cast<std::size_t>(n));
                    for (CFIndex i = 0; i < n; ++i) {
                        std::string k; if (!ks[i] || CFGetTypeID(ks[i]) != CFStringGetTypeID() || !cf_utf8(static_cast<CFStringRef>(ks[i]), k)) return false;
                        items.emplace_back(std::move(k), vs[i]);
                    }
                    std::ranges::sort(items, {}, &std::pair<std::string, void const*>::first);
                    for (auto const& [k, val] : items) if (!feed_u32(d, static_cast<std::uint32_t>(k.size())) || (!k.empty() && !d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(k.data()), k.size()))) || !self(self, d, val, depth + 1)) return false;
                    return true;
                }
                if (tid == SecPolicyGetTypeID()) { CfRef props(SecPolicyCopyProperties(static_cast<SecPolicyRef>(const_cast<void*>(v)))); return props && tag_u8(9) && self(self, d, props.get(), depth + 1); }
                return false;
            };
            auto settings_hash = [&](SecCertificateRef cert, SecTrustSettingsDomain dom, bool has_dom) -> std::optional<std::array<std::uint8_t, 32>> {
                auto ctx = crypto::DigestContext::create(crypto::Hash::sha256); if (!ctx) return std::nullopt;
                if (has_dom) {
                    CFArrayRef raw = nullptr; OSStatus st = SecTrustSettingsCopyTrustSettings(cert, dom, &raw); CfRef arr(raw);
                    if ((st != errSecSuccess && st != errSecItemNotFound && st != errSecNoTrustSettings) || (st == errSecSuccess && !raw)) return std::nullopt;
                    std::int64_t st_i = (st == errSecSuccess ? 1 : 0), cnt = (st == errSecSuccess) ? CFArrayGetCount(raw) : -1;
                    if (cnt < -1 || !ctx->update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&st_i), sizeof(st_i))) ||
                        !ctx->update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&cnt), sizeof(cnt)))) return std::nullopt;
                    for (CFIndex i = 0; i < cnt; ++i) { auto* it = CFArrayGetValueAtIndex(raw, i); if (!it || CFGetTypeID(it) != CFDictionaryGetTypeID() || !feed_cf(feed_cf, *ctx, it)) return std::nullopt; }
                }
                auto s = ctx->snapshot(); if (!s || s->size() != 32) return std::nullopt;
                std::array<std::uint8_t, 32> out{}; std::ranges::copy(*s, out.begin()); return out;
            };
            std::vector<Entry> entries;
            auto add_cert = [&](std::uint8_t tag, void const* item, SecTrustSettingsDomain dom, bool has_dom) -> bool {
                if (!item || CFGetTypeID(item) != SecCertificateGetTypeID()) return false;
                auto cert = static_cast<SecCertificateRef>(const_cast<void*>(item)); CfRef data(SecCertificateCopyData(cert)); if (!data) return false;
                auto* cd = static_cast<CFDataRef>(data.get()); auto len = CFDataGetLength(cd); auto* ptr = CFDataGetBytePtr(cd);
                if (!ptr || len <= 0 || static_cast<std::size_t>(len) > 1048576) return false;
                auto dh = crypto::digest(crypto::Hash::sha256, std::span<std::uint8_t const>(ptr, static_cast<std::size_t>(len)));
                auto sh = settings_hash(cert, dom, has_dom); if (!dh || dh->size() != 32 || !sh) return false;
                Entry e{tag, {}, *sh}; std::ranges::copy(*dh, e.der_sha.begin()); entries.push_back(e); return true;
            };
            CFArrayRef anchors_raw = nullptr; if (SecTrustCopyAnchorCertificates(&anchors_raw) != errSecSuccess || !anchors_raw) return std::nullopt;
            CfRef anchors_ref(anchors_raw);
            for (CFIndex i = 0, n = CFArrayGetCount(anchors_raw); i < n; ++i) if (!add_cert('A', CFArrayGetValueAtIndex(anchors_raw, i), kSecTrustSettingsDomainSystem, false)) return std::nullopt;
            for (auto [tag, dom] : std::array<std::pair<std::uint8_t, SecTrustSettingsDomain>, 3>{{{'U', kSecTrustSettingsDomainUser}, {'M', kSecTrustSettingsDomainAdmin}, {'S', kSecTrustSettingsDomainSystem}}}) {
                CFArrayRef certs_raw = nullptr;
                OSStatus st = SecTrustSettingsCopyCertificates(dom, &certs_raw);
                CfRef certs_ref(certs_raw);
                if (st == errSecNoTrustSettings) continue;
                if (st != errSecSuccess || !certs_raw) return std::nullopt;
                for (CFIndex i = 0, n = CFArrayGetCount(certs_raw); i < n; ++i)
                    if (!add_cert(tag, CFArrayGetValueAtIndex(certs_raw, i), dom, true)) return std::nullopt;
            }
            std::sort(entries.begin(), entries.end());
            auto out = crypto::DigestContext::create(crypto::Hash::sha256);
            constexpr std::array<std::uint8_t, 12> hdr{'n','x','-','m','a','c','-','t','r','s','t','2'};
            if (!out || !out->update(hdr)) return std::nullopt;
            for (auto const& e : entries) if (!out->update(std::span(&e.tag, 1)) || !out->update(e.der_sha) || !out->update(e.set_sha)) return std::nullopt;
            auto sum = out->snapshot();
            if (!sum || sum->size() != 32) return std::nullopt;
            std::array<std::uint8_t, 32> fp{}; std::ranges::copy(*sum, fp.begin()); return fp;
#else
            return std::nullopt;
#endif
        }

        auto verify_server_certificate_chain_os(std::span<std::span<std::uint8_t const> const> chain, PeerNameKind kind,
                                                std::span<std::uint8_t const> name, std::int64_t now)
            -> std::expected<std::vector<std::vector<std::uint8_t>>, CertificateTrustError> {
#if defined(__APPLE__)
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
            (void)SecTrustSetNetworkFetchAllowed(raw_trust, false);
            CfRef verify_date(CFDateCreate(kCFAllocatorDefault, static_cast<CFAbsoluteTime>(now) - 978307200.0));
            if (verify_date) (void)SecTrustSetVerifyDate(raw_trust, static_cast<CFDateRef>(verify_date.get()));
            CFErrorRef eval_err = nullptr;
            bool ok = SecTrustEvaluateWithError(raw_trust, &eval_err);
            if (eval_err) CFRelease(eval_err);
            if (!ok) return std::unexpected(CertificateTrustError::verification_failed);
            CfRef verified_chain(SecTrustCopyCertificateChain(raw_trust));
            if (!verified_chain) return std::unexpected(CertificateTrustError::crypto_error);
            auto chain_arr = static_cast<CFArrayRef>(verified_chain.get()); CFIndex const n = CFArrayGetCount(chain_arr);
            if (n <= 0 || n > 32) return std::unexpected(CertificateTrustError::verification_failed);
            std::vector<std::vector<std::uint8_t>> verified_ders; verified_ders.reserve(static_cast<std::size_t>(n));
            for (CFIndex i = 0; i < n; ++i) {
                auto const* item = CFArrayGetValueAtIndex(chain_arr, i); if (!item || CFGetTypeID(item) != SecCertificateGetTypeID()) return std::unexpected(CertificateTrustError::crypto_error);
                CfRef der_ref(SecCertificateCopyData(static_cast<SecCertificateRef>(const_cast<void*>(item)))); if (!der_ref) return std::unexpected(CertificateTrustError::crypto_error);
                auto cf_data = static_cast<CFDataRef>(der_ref.get()); auto const len = CFDataGetLength(cf_data); auto const* ptr = CFDataGetBytePtr(cf_data);
                if (!ptr || len <= 0 || static_cast<std::size_t>(len) > 1048576) return std::unexpected(CertificateTrustError::invalid_certificate);
                verified_ders.emplace_back(ptr, ptr + static_cast<std::size_t>(len));
            }
            return verified_ders;
#else
            (void)chain; (void)kind; (void)name; (void)now; return std::unexpected(CertificateTrustError::verification_failed);
#endif
        }
    }
    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> { return load_shared_file(path, false); }
    namespace {
        auto stat_dir_key(std::string_view dir, StatKey& out) noexcept -> bool { struct stat st{}; if (dir.empty() || ::stat(std::string(dir).c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false; out = stat_key_from(st); return true; }
        auto android_removed_certs_dir(std::string_view dir) -> std::string {
            if (dir != "/apex/com.android.conscrypt/cacerts" && dir != "/system/etc/security/cacerts") return {};
            std::string p = "/data/misc/user/" + std::to_string(static_cast<unsigned long>(::getuid() / 100000u)) + "/cacerts-removed", fb = "/data/misc/keychain/cacerts-removed";
            std::error_code ec; return (!std::filesystem::is_directory(p, ec) && std::filesystem::is_directory(fb, ec)) ? fb : p;
        }
        auto extract_certs_from_bytes(std::string_view sv, std::vector<std::vector<std::uint8_t>>& out, std::size_t& total, std::size_t max_count, std::size_t max_bytes, std::vector<std::vector<std::uint8_t>> const* blocked) -> void {
            constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
            for (std::size_t bpos = 0; !sv.empty() && out.size() < max_count; sv.remove_prefix(bpos)) {
                bpos = sv.find(begin); if (bpos == std::string_view::npos) break;
                auto epos = sv.find(end, bpos + begin.size()); if (epos == std::string_view::npos) break;
                if (auto parsed = detail::parse_trust_bundle_raw(sv.substr(bpos, epos + end.size() - bpos), true))
                    for (auto& der : parsed->certificates) {
                        if (out.size() >= max_count || der.size() > max_bytes - total) break;
                        if (blocked && std::ranges::find(*blocked, der) != blocked->end()) continue;
                        if (std::ranges::find(out, der) == out.end()) { total += der.size(); out.push_back(std::move(der)); }
                    }
                bpos = epos + end.size();
            }
        }
        auto read_dir_regular_file(std::filesystem::path const& p) -> std::optional<std::string> {
            int fd = ::open(p.string().c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); if (fd < 0) return std::nullopt;
            struct Fd { int v; ~Fd() { ::close(v); } } guard{fd};
            struct stat st{}; if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return std::nullopt;
            auto bytes = read_regular_fd(fd); return bytes ? std::optional(std::move(*bytes)) : std::nullopt;
        }
        auto load_shared_cert_dir(std::string_view dir, std::string_view removed_dir) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024; std::error_code ec;
            if (dir.empty() || !std::filesystem::is_directory(std::filesystem::path(dir), ec)) return std::unexpected(TrustBundleError::io_error);
            std::vector<std::string> removed_names; std::vector<std::vector<std::uint8_t>> removed_ders;
            if (!removed_dir.empty() && std::filesystem::is_directory(std::filesystem::path(removed_dir), ec)) {
                std::size_t rtotal = 0, rscanned = 0;
                for (std::filesystem::directory_iterator it(std::filesystem::path(removed_dir), ec), end_it; !ec && it != end_it && rscanned < 2048 && removed_ders.size() < max_count; it.increment(ec)) {
                    if (!it->is_regular_file(ec)) continue;
                    ++rscanned; removed_names.push_back(it->path().filename().string());
                    auto bytes = read_dir_regular_file(it->path()); if (!bytes || bytes->empty()) continue;
                    std::size_t before = removed_ders.size(); extract_certs_from_bytes(*bytes, removed_ders, rtotal, max_count, max_bytes, nullptr);
                    if (removed_ders.size() == before && bytes->size() <= 1048576 && bytes->size() <= max_bytes - rtotal) {
                        std::vector<std::uint8_t> raw(bytes->begin(), bytes->end());
                        if (std::ranges::find(removed_ders, raw) == removed_ders.end()) { rtotal += raw.size(); removed_ders.push_back(std::move(raw)); }
                    }
                }
            }
            std::vector<std::vector<std::uint8_t>> result; std::size_t total = 0, files_scanned = 0;
            for (std::filesystem::directory_iterator it(std::filesystem::path(dir), ec), end_it; !ec && it != end_it && files_scanned < 2048 && result.size() < max_count; it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                ++files_scanned; if (std::ranges::find(removed_names, it->path().filename().string()) != removed_names.end()) continue;
                if (auto bytes = read_dir_regular_file(it->path())) extract_certs_from_bytes(*bytes, result, total, max_count, max_bytes, &removed_ders);
            }
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return make_shared_trust_anchors(std::move(result));
        }
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
#if defined(__APPLE__)
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        auto& cache = trust_cache(); std::lock_guard lock(cache.mutex);
        if (!cache.os_system_pin) cache.os_system_pin = detail::make_os_delegated_trust_anchors();
        return cache.os_system_pin;
#else
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true)) return loaded;
        auto load_dirs = [&]() -> std::expected<SharedTrustAnchors, TrustBundleError> {
            struct EntryStamp { std::uint8_t tag; std::string name; StatKey st; auto operator<=>(EntryStamp const&) const = default; };
            auto make_stamp = [&](std::string_view d) {
                DirCacheStamp st{std::string(d), android_removed_certs_dir(d)};
                st.has_dir = stat_dir_key(st.dir, st.dir_st); st.has_rem = stat_dir_key(st.rem_dir, st.rem_st);
                if (!st.has_dir) return st;
                std::vector<EntryStamp> items;
                auto scan = [&](std::uint8_t tag, std::string_view p) {
                    if (p.empty()) return;
                    std::error_code ec; std::size_t n = 0;
                    for (std::filesystem::directory_iterator it(std::filesystem::path(p), ec), e; !ec && it != e && n < 2048; it.increment(ec)) {
                        if (!it->is_regular_file(ec)) continue;
                        ++n; struct stat fst{}; auto fp = it->path().string();
                        if (::stat(fp.c_str(), &fst) != 0) { st.has_recent = true; continue; }
                        if (!S_ISREG(fst.st_mode)) continue;
                        auto sk = stat_key_from(fst); if (is_small_and_recent(sk, true)) st.has_recent = true;
                        items.push_back({tag, it->path().filename().string(), sk});
                    }
                    if (ec || n >= 2048) st.has_recent = true;
                };
                scan('D', st.dir); if (st.has_rem) scan('R', st.rem_dir);
                std::sort(items.begin(), items.end());
                auto ctx = crypto::DigestContext::create(crypto::Hash::sha256);
                if (!ctx) { st.has_recent = true; return st; }
                for (auto const& it : items) {
                    auto len = static_cast<std::uint64_t>(it.name.size());
                    auto u8span = [](void const* p, std::size_t sz) { return std::span<std::uint8_t const>(static_cast<std::uint8_t const*>(p), sz); };
                    if (!ctx->update(std::span(&it.tag, 1)) || !ctx->update(u8span(&len, sizeof(len))) ||
                        (!it.name.empty() && !ctx->update(u8span(it.name.data(), it.name.size()))) ||
                        !ctx->update(u8span(&it.st, sizeof(it.st)))) { st.has_recent = true; return st; }
                }
                auto sum = ctx->snapshot();
                if (!sum || sum->size() != 32) st.has_recent = true; else std::ranges::copy(*sum, st.entries_sha.begin());
                return st;
            };
            auto try_dir = [&](std::string_view d) -> std::optional<SharedTrustAnchors> {
                auto stamp = make_stamp(d); if (!stamp.has_dir) return std::nullopt;
                auto& cache = trust_cache();
                if (!stamp.has_recent && !is_small_and_recent(stamp.dir_st, true) && (!stamp.has_rem || !is_small_and_recent(stamp.rem_st, true))) {
                    std::lock_guard lock(cache.mutex); if (cache.os_system_pin && cache.os_dir_stamp == stamp) return cache.os_system_pin;
                }
                auto loaded = load_shared_cert_dir(stamp.dir, stamp.rem_dir); if (!loaded) return std::nullopt;
                std::lock_guard lock(cache.mutex); cache.os_dir_stamp = std::move(stamp); cache.os_system_pin = *loaded; return cache.os_system_pin;
            };
            if (char const* env_dir = std::getenv("SSL_CERT_DIR"); env_dir && env_dir[0] == '/') if (auto hit = try_dir(env_dir)) return *hit;
            for (std::string_view d : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) if (auto hit = try_dir(d)) return *hit;
            return std::unexpected(TrustBundleError::io_error);
        };
#if defined(__ANDROID__) || defined(NEXUS_ANDROID_SIDECAR)
        if (auto loaded = load_dirs()) return loaded;
#endif
        for (std::string_view path : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"})
            if (auto loaded = load_shared_file(path, true); loaded && !(*loaded)->certificates.empty()) return loaded;
#if !defined(__ANDROID__) && !defined(NEXUS_ANDROID_SIDECAR)
        if (auto loaded = load_dirs()) return loaded;
#endif
        return std::unexpected(TrustBundleError::io_error);
#endif
    }
    auto load_trust_bundle(std::string_view path) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_trust_bundle(path);
        return loaded ? std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>((*loaded)->certificates) : std::unexpected(loaded.error());
    }
    auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_system_trust_bundle();
        if (!loaded) return std::unexpected(loaded.error());
        if (!(*loaded)->certificates.empty()) return (*loaded)->certificates;
#if defined(__APPLE__) && TARGET_OS_OSX
        return detail::load_os_system_trust_bundle_raw();
#else
        return std::unexpected(TrustBundleError::io_error);
#endif
    }
}
