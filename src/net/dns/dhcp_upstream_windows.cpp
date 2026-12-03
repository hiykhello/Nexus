module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <netioapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#endif

module dns.dhcp_upstream;
import std;

namespace dns {
    auto resolve_ipv6_scope_id(std::string_view scope) noexcept -> std::uint32_t {
        if (scope.empty() || scope.find('\0') != std::string_view::npos) return 0;
        std::uint32_t numeric = 0;
        auto [end, ec] = std::from_chars(scope.data(), scope.data() + scope.size(), numeric);
        if (ec == std::errc{} && end == scope.data() + scope.size()) return numeric;
        if (scope.size() >= 64) return 0;
        std::array<char, 64> name{};
        std::ranges::copy(scope, name.begin());
        return static_cast<std::uint32_t>(::if_nametoindex(name.data()));
    }
}

namespace dns::detail {
    auto read_stable_lease_file(std::filesystem::path const& file, std::size_t max_bytes,
        std::int64_t) -> StableLeaseFile {
        static std::atomic<std::int64_t> hw{std::numeric_limits<std::int64_t>::min()};
        auto file_now_seconds = [&]() noexcept -> std::int64_t {
            auto const raw = static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::filesystem::file_time_type::clock::now().time_since_epoch()).count());
            auto cur = hw.load(std::memory_order_relaxed);
            while (raw > cur && !hw.compare_exchange_weak(cur, raw, std::memory_order_relaxed)) {}
            return std::max(raw, cur);
        };

        StableLeaseFile out{};
        std::filesystem::file_time_type first_mt{};
        for (int attempt = 0; attempt < 2 && !out.stable; ++attempt) {
            std::error_code ec1, ec2, ecs1, ecs2;
            auto const mt1 = std::filesystem::last_write_time(file, ec1);
            auto const sz1 = std::filesystem::file_size(file, ecs1);
            std::ifstream in(file, std::ios::binary);
            if (!in) {
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            out.content.assign(max_bytes + 1, '\0');
            in.read(out.content.data(), static_cast<std::streamsize>(out.content.size()));
            auto const got = static_cast<std::size_t>(in.gcount());
            bool const ok_read = !in.bad();
            in.close();
            auto const mt2 = std::filesystem::last_write_time(file, ec2);
            auto const sz2 = std::filesystem::file_size(file, ecs2);
            if (got > max_bytes) { out.saw_retryable = true; break; }
            if (!ok_read || ec1 || ec2 || ecs1 || ecs2 || mt1 != mt2 || sz1 != sz2 || sz1 != got) {
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            auto const mt_s = static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(mt1.time_since_epoch()).count());
            auto const mt_us = static_cast<std::int64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(mt1.time_since_epoch()).count());
            if (got == 0) {
                auto const ns = file_now_seconds();
                auto const d = ns >= mt_s ? (ns - mt_s) : (mt_s - ns);
                if (d <= 2) out.saw_retryable = true;
                if (attempt == 0) { first_mt = mt1; std::this_thread::yield(); continue; }
                if (mt1 != first_mt) out.saw_retryable = true;
                break;
            }
            out.content.resize(got);
            out.has_mtime = true;
            out.mtime_s = mt_s;
            out.mtime_sub = mt_us;
            out.stable = true;
        }
        out.now_ref_s = file_now_seconds();
        return out;
    }
}
