module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#endif

module tls.certificate_trust;
import std;

namespace tls {
    namespace {
        struct WinTrustCache {
            std::mutex mutex;
            SharedTrustAnchors os_system_pin;
        };

        auto win_trust_cache() -> WinTrustCache& {
            static WinTrustCache cache;
            return cache;
        }
    }

    namespace detail {
        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            HCERTSTORE store = ::CertOpenSystemStoreW(0, L"ROOT");
            if (!store) return std::unexpected(TrustBundleError::io_error);
            std::vector<std::vector<std::uint8_t>> result;
            std::size_t total = 0;
            PCCERT_CONTEXT ctx = nullptr;
            while ((ctx = ::CertEnumCertificatesInStore(store, ctx)) != nullptr) {
                if (!ctx->pbCertEncoded || !ctx->cbCertEncoded) continue;
                if (result.size() >= max_count || ctx->cbCertEncoded > max_bytes - total) break;
                std::vector<std::uint8_t> der(ctx->pbCertEncoded, ctx->pbCertEncoded + ctx->cbCertEncoded);
                if (std::ranges::find(result, der) == result.end()) {
                    total += der.size();
                    result.push_back(std::move(der));
                }
            }
            ::CertCloseStore(store, 0);
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return result;
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        if (path.empty() || path.find('\0') != std::string_view::npos)
            return std::unexpected(TrustBundleError::invalid_input);
        return std::unexpected(TrustBundleError::io_error);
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
