module;
#include <cerrno>
#include <fcntl.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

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
        auto stat_mt = [](auto const& s) noexcept -> std::pair<std::int64_t, std::int64_t> {
            if constexpr (requires { s.st_mtimespec.tv_sec; s.st_mtimespec.tv_nsec; }) {
                return {static_cast<std::int64_t>(s.st_mtimespec.tv_sec), static_cast<std::int64_t>(s.st_mtimespec.tv_nsec)};
            } else if constexpr (requires { s.st_mtim.tv_sec; s.st_mtim.tv_nsec; }) {
                return {static_cast<std::int64_t>(s.st_mtim.tv_sec), static_cast<std::int64_t>(s.st_mtim.tv_nsec)};
            } else {
                return {static_cast<std::int64_t>(s.st_mtime), 0};
            }
        };
        std::pair<std::int64_t, std::int64_t> first_m{};
        for (int attempt = 0; attempt < 2 && !out.stable; ++attempt) {
            int const fd = ::open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) {
                if (errno == ENOTDIR || errno == EACCES || errno == EPERM) break;
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            struct stat st1{}, st2{};
            out.content.assign(max_bytes + 1, '\0');
            std::size_t got = 0;
            if (::fstat(fd, &st1) != 0 || !S_ISREG(st1.st_mode)) {
                ::close(fd);
                out.saw_retryable = true;
                break;
            }
            bool ok_read = true;
            while (got < out.content.size()) {
                auto const r = ::read(fd, out.content.data() + got, out.content.size() - got);
                if (r < 0) { if (errno == EINTR) continue; ok_read = false; break; }
                if (r == 0) break;
                got += static_cast<std::size_t>(r);
            }
            bool const is_reg2 = ::fstat(fd, &st2) == 0 && S_ISREG(st2.st_mode);
            ::close(fd);
            if (got > max_bytes) { out.saw_retryable = true; break; }
            auto const m1 = stat_mt(st1);
            auto const m2 = stat_mt(st2);
            if (!ok_read || !is_reg2 || m1 != m2 || st1.st_size != st2.st_size || st1.st_size < 0 ||
                static_cast<std::uint64_t>(st1.st_size) != got) {
                out.saw_retryable = true;
                if (attempt == 0) std::this_thread::yield();
                continue;
            }
            if (got == 0) {
                auto const d = monotonic_utc_s >= m1.first ? (monotonic_utc_s - m1.first) : (m1.first - monotonic_utc_s);
                if (d <= 2) out.saw_retryable = true;
                if (attempt == 0) { first_m = m1; std::this_thread::yield(); continue; }
                if (m1 != first_m) out.saw_retryable = true;
                break;
            }
            out.content.resize(got);
            out.has_mtime = true;
            out.mtime_s = m1.first;
            out.mtime_sub = m1.second;
            out.stable = true;
        }
        out.now_ref_s = monotonic_utc_s;
        return out;
    }
}
