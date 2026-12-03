module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#endif

module tls.certificate_trust;
import crypto;
import std;

namespace tls {
    namespace {
        struct WinStatKey {
            std::uint64_t vol = 0, ino = 0, size = 0, mtime = 0;
            auto operator==(WinStatKey const&) const -> bool = default;
        };

        struct WinStatKeyHash {
            auto operator()(WinStatKey const& k) const noexcept -> std::size_t {
                std::size_t h = std::hash<std::uint64_t>{}(k.vol);
                auto mix = [&](std::uint64_t v) noexcept {
                    h ^= std::hash<std::uint64_t>{}(v) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
                };
                mix(k.ino); mix(k.size); mix(k.mtime);
                return h;
            }
        };

        struct WinDigestHash {
            auto operator()(std::array<std::uint8_t, 32> const& d) const noexcept -> std::size_t {
                std::size_t v = 0;
                std::memcpy(&v, d.data(), sizeof(v));
                return v;
            }
        };

        struct WinStatEntry {
            std::weak_ptr<TrustAnchors const> anchors;
            std::array<std::uint8_t, 32> sha256{};
            bool had_duplicates = false;
        };

        struct WinContentEntry {
            std::weak_ptr<TrustAnchors const> anchors;
            bool had_duplicates = false;
        };

        struct WinTrustCache {
            static constexpr std::size_t kPinnedSlots = 4;
            std::mutex mutex;
            std::unordered_map<WinStatKey, WinStatEntry, WinStatKeyHash> by_stat;
            std::unordered_map<std::array<std::uint8_t, 32>, WinContentEntry, WinDigestHash> by_content;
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

        auto win_trust_cache() -> WinTrustCache& {
            static WinTrustCache cache;
            return cache;
        }

        struct StoreGuard {
            HCERTSTORE s = nullptr;
            ~StoreGuard() { if (s) ::CertCloseStore(s, 0); }
        };

        struct CtxGuard {
            PCCERT_CONTEXT c = nullptr;
            ~CtxGuard() { if (c) ::CertFreeCertificateContext(c); }
            auto reset(PCCERT_CONTEXT next) noexcept -> void {
                if (c) ::CertFreeCertificateContext(c);
                c = next;
            }
            auto release() noexcept -> PCCERT_CONTEXT { return std::exchange(c, nullptr); }
        };

        struct FileHandleGuard {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~FileHandleGuard() { if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h); }
        };

        auto cert_allows_server_auth(PCCERT_CONTEXT cert) -> bool {
            DWORD cb = 0;
            if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, nullptr, &cb)) {
                if (::GetLastError() == CRYPT_E_NOT_FOUND) return true;
                return false;
            }
            if (cb == 0) return true;
            std::vector<std::uint8_t> buf(cb);
            auto* usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(buf.data());
            if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, usage, &cb))
                return false;
            if (usage->cUsageIdentifier == 0) return false;
            for (DWORD i = 0; i < usage->cUsageIdentifier; ++i) {
                std::string_view oid = usage->rgpszUsageIdentifier[i] ? usage->rgpszUsageIdentifier[i] : "";
                if (oid == "1.3.6.1.5.5.7.3.1" || oid == "2.5.29.37.0") return true;
            }
            return false;
        }

        auto is_small_and_recent(WinStatKey const& key) noexcept -> bool {
            if (key.size > 16384) return false;
            constexpr std::uint64_t kEpochTicks = 116444736000000000ULL;
            if (key.mtime <= kEpochTicks) return false;
            auto mtime_sec = static_cast<std::int64_t>((key.mtime - kEpochTicks) / 10000000ULL);
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto diff = now_sec >= mtime_sec ? (now_sec - mtime_sec) : (mtime_sec - now_sec);
            return diff <= 2;
        }

        auto to_wide_utf8(std::string_view utf8, std::wstring& out) -> bool {
            if (utf8.empty() || utf8.find('\0') != std::string_view::npos) return false;
            int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (n <= 0) return false;
            out.resize(static_cast<std::size_t>(n));
            return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), n) == n;
        }
    }

    namespace detail {
        auto verify_server_certificate_chain_os(
            std::span<std::span<std::uint8_t const> const>, PeerNameKind, std::span<std::uint8_t const>, std::int64_t)
            -> std::expected<void, CertificateTrustError> {
            return std::unexpected(CertificateTrustError::verification_failed);
        }

        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            std::vector<std::vector<std::uint8_t>> disallowed;
            if (StoreGuard dstore{::CertOpenSystemStoreW(0, L"Disallowed")}; dstore.s) {
                CtxGuard dctx;
                while (true) {
                    dctx.reset(::CertEnumCertificatesInStore(dstore.s, dctx.release()));
                    if (!dctx.c) break;
                    if (!dctx.c->pbCertEncoded || !dctx.c->cbCertEncoded || dctx.c->cbCertEncoded > 1048576) continue;
                    disallowed.emplace_back(dctx.c->pbCertEncoded, dctx.c->pbCertEncoded + dctx.c->cbCertEncoded);
                }
            }
            StoreGuard store{::CertOpenSystemStoreW(0, L"ROOT")};
            if (!store.s) return std::unexpected(TrustBundleError::io_error);
            std::vector<std::vector<std::uint8_t>> result;
            std::size_t total = 0;
            CtxGuard ctx;
            while (true) {
                ctx.reset(::CertEnumCertificatesInStore(store.s, ctx.release()));
                if (!ctx.c) break;
                if (!ctx.c->pbCertEncoded || !ctx.c->cbCertEncoded) continue;
                if (!cert_allows_server_auth(ctx.c)) continue;
                if (result.size() >= max_count || ctx.c->cbCertEncoded > max_bytes - total) break;
                std::vector<std::uint8_t> der(ctx.c->pbCertEncoded, ctx.c->pbCertEncoded + ctx.c->cbCertEncoded);
                if (std::ranges::find(disallowed, der) != disallowed.end()) continue;
                if (std::ranges::find(result, der) == result.end()) {
                    total += der.size();
                    result.push_back(std::move(der));
                }
            }
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return result;
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        std::wstring wide;
        if (!to_wide_utf8(path, wide)) return std::unexpected(TrustBundleError::invalid_input);
        FileHandleGuard fh{::CreateFileW(wide.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (fh.h == INVALID_HANDLE_VALUE) return std::unexpected(TrustBundleError::io_error);
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(fh.h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
            return std::unexpected(TrustBundleError::io_error);
        auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        constexpr std::size_t max_bytes = 4194304;
        std::uint64_t const fsize = u64(info.nFileSizeHigh, info.nFileSizeLow);
        if (fsize > max_bytes) return std::unexpected(TrustBundleError::limit_exceeded);
        WinStatKey const skey{
            static_cast<std::uint64_t>(info.dwVolumeSerialNumber),
            u64(info.nFileIndexHigh, info.nFileIndexLow),
            fsize,
            u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime),
        };
        auto& cache = win_trust_cache();
        SharedTrustAnchors stat_hit;
        std::array<std::uint8_t, 32> stat_sha256{};
        bool stat_matched = false;
        {
            std::lock_guard lock(cache.mutex);
            if (auto it = cache.by_stat.find(skey); it != cache.by_stat.end()) {
                if (auto locked = it->second.anchors.lock(); locked && !it->second.had_duplicates) {
                    stat_hit = std::move(locked);
                    stat_sha256 = it->second.sha256;
                    stat_matched = true;
                    cache.pin_recent(stat_hit);
                }
            }
        }
        if (stat_matched && !is_small_and_recent(skey)) return stat_hit;
        std::string bytes;
        std::array<char, 8192> chunk{};
        DWORD got = 0;
        while (::ReadFile(fh.h, chunk.data(), static_cast<DWORD>(chunk.size()), &got, nullptr)) {
            if (got == 0) break;
            if (static_cast<std::size_t>(got) > max_bytes - bytes.size())
                return std::unexpected(TrustBundleError::limit_exceeded);
            bytes.append(chunk.data(), static_cast<std::size_t>(got));
        }
        auto digest = crypto::digest(crypto::Hash::sha256,
            std::span(reinterpret_cast<std::uint8_t const*>(bytes.data()), bytes.size()));
        if (!digest || digest->size() != 32) return std::unexpected(TrustBundleError::io_error);
        std::array<std::uint8_t, 32> sha256{};
        std::ranges::copy(*digest, sha256.begin());
        if (stat_matched && sha256 == stat_sha256) return stat_hit;
        {
            std::lock_guard lock(cache.mutex);
            if (auto it = cache.by_content.find(sha256); it != cache.by_content.end()) {
                if (auto locked = it->second.anchors.lock(); locked && !it->second.had_duplicates) {
                    cache.by_stat[skey] = WinStatEntry{locked, sha256, it->second.had_duplicates};
                    cache.pin_recent(locked);
                    cache.prune_if_needed();
                    return locked;
                }
            }
        }
        auto parsed = detail::parse_trust_bundle_raw(bytes, false);
        if (!parsed) return std::unexpected(parsed.error());
        auto created = make_shared_trust_anchors(std::move(parsed->certificates));
        std::lock_guard lock(cache.mutex);
        if (auto it = cache.by_content.find(sha256); it != cache.by_content.end()) {
            if (auto locked = it->second.anchors.lock(); locked && !it->second.had_duplicates) {
                cache.by_stat[skey] = WinStatEntry{locked, sha256, it->second.had_duplicates};
                cache.pin_recent(locked);
                cache.prune_if_needed();
                return locked;
            }
        }
        cache.by_content[sha256] = WinContentEntry{created, parsed->had_duplicates};
        cache.by_stat[skey] = WinStatEntry{created, sha256, parsed->had_duplicates};
        cache.pin_recent(created);
        cache.prune_if_needed();
        return created;
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
        auto& cache = win_trust_cache();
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
}
