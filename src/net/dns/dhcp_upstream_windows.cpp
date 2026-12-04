module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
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
        std::int64_t monotonic_utc_s) -> StableLeaseFile {
        StableLeaseFile out{};
        struct HandleGuard {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~HandleGuard() { if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h); }
        };
        struct WinSnap {
            std::uint64_t vol = 0, ino = 0, size = 0, mtime = 0, ctime = 0;
            auto operator==(WinSnap const&) const -> bool = default;
        };
        auto stat_handle = [](HANDLE h, WinSnap& out_s) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                return false;
            auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
                return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
            };
            out_s.vol = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
            out_s.ino = u64(info.nFileIndexHigh, info.nFileIndexLow);
            out_s.size = u64(info.nFileSizeHigh, info.nFileSizeLow);
            out_s.mtime = u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime);
            out_s.ctime = out_s.mtime;
            FILE_BASIC_INFO basic{};
            if (::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic)) && basic.ChangeTime.QuadPart > 0)
                out_s.ctime = static_cast<std::uint64_t>(basic.ChangeTime.QuadPart);
            return true;
        };
        auto ticks_to_unix = [](std::uint64_t ticks) noexcept -> std::pair<std::int64_t, std::int64_t> {
            constexpr std::uint64_t kEpochOffsetTicks = 116444736000000000ULL;
            if (ticks <= kEpochOffsetTicks) return {0, 0};
            std::uint64_t const rel = ticks - kEpochOffsetTicks;
            return {static_cast<std::int64_t>(rel / 10000000ULL),
                    static_cast<std::int64_t>((rel % 10000000ULL) * 100ULL)};
        };

        std::pair<std::int64_t, std::int64_t> first_mt{};
        for (int attempt = 0; attempt < 2 && !out.stable; ++attempt) {
            HandleGuard fh{::CreateFileW(file.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr)};
            if (fh.h == INVALID_HANDLE_VALUE) {
                DWORD const err = ::GetLastError();
                if (err == ERROR_ACCESS_DENIED || err == ERROR_PATH_NOT_FOUND || err == ERROR_BAD_NETPATH) break;
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            WinSnap s1{}, s2{};
            if (!stat_handle(fh.h, s1)) { out.saw_retryable = true; break; }
            if (s1.size > max_bytes) { out.saw_retryable = true; break; }
            out.content.assign(max_bytes + 1, '\0');
            std::size_t got = 0;
            bool ok_read = true;
            while (got < out.content.size()) {
                DWORD const cap = static_cast<DWORD>(std::min<std::size_t>(out.content.size() - got, 1u << 20));
                DWORD n = 0;
                if (!::ReadFile(fh.h, out.content.data() + got, cap, &n, nullptr)) { ok_read = false; break; }
                if (n == 0) break;
                got += static_cast<std::size_t>(n);
            }
            bool const s2_ok = stat_handle(fh.h, s2);
            if (got > max_bytes) { out.saw_retryable = true; break; }
            if (!ok_read || !s2_ok || !(s1 == s2) || s1.size != got) {
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            HandleGuard check_h{::CreateFileW(file.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr)};
            WinSnap s3{};
            if (check_h.h == INVALID_HANDLE_VALUE || !stat_handle(check_h.h, s3) || !(s1 == s3)) {
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            auto const mt = ticks_to_unix(s1.mtime);
            if (got == 0) {
                auto const d = monotonic_utc_s >= mt.first ? (monotonic_utc_s - mt.first) : (mt.first - monotonic_utc_s);
                if (d <= 2) out.saw_retryable = true;
                if (attempt == 0) { first_mt = mt; std::this_thread::yield(); continue; }
                if (mt != first_mt) out.saw_retryable = true;
                break;
            }
            out.content.resize(got);
            out.has_mtime = true;
            out.mtime_s = mt.first;
            out.mtime_sub = mt.second;
            out.stable = true;
        }
        out.now_ref_s = monotonic_utc_s;
        return out;
    }
}
