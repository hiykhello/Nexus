module;
#if defined(__APPLE__)
#include <mach/mach.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

module memory.watchdog;
import std;

namespace memory {
    namespace {
#if defined(__linux__)
        auto trim_crlf(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
            return sv;
        }

        auto read_text_small(char const* path, std::size_t max_bytes = 4096) noexcept -> std::optional<std::string> {
            std::FILE* fp = std::fopen(path, "r");
            if (!fp) return std::nullopt;
            std::string out;
            try {
                char buf[512];
                while (out.size() < max_bytes) {
                    auto want = std::min(sizeof(buf), max_bytes - out.size());
                    auto got = std::fread(buf, 1, want, fp);
                    if (got == 0) break;
                    out.append(buf, got);
                }
            } catch (...) {
                std::fclose(fp);
                return std::nullopt;
            }
            std::fclose(fp);
            return out;
        }

        auto read_u64_file(std::string const& path) noexcept -> std::optional<std::uint64_t> {
            std::FILE* fp = std::fopen(path.c_str(), "r");
            if (!fp) return std::nullopt;
            char buf[64]{};
            auto got = std::fread(buf, 1, sizeof(buf) - 1, fp);
            std::fclose(fp);
            if (got == 0) return std::nullopt;
            auto sv = trim_crlf(std::string_view(buf, got));
            if (sv.empty() || sv == "max") return std::nullopt;
            std::uint64_t value = 0;
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), value);
            if (ec != std::errc{} || ptr != sv.data() + sv.size()) return std::nullopt;
            return value;
        }
#endif
    }

    auto sample_process_rss_bytes() noexcept -> std::uint64_t {
#if defined(__APPLE__)
        task_vm_info_data_t info{};
        mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
        if (::task_info(mach_task_self(), TASK_VM_INFO, reinterpret_cast<task_info_t>(&info), &count) == KERN_SUCCESS)
            return static_cast<std::uint64_t>(info.phys_footprint ? info.phys_footprint : info.resident_size);
        return 0;
#elif defined(__linux__)
        std::uint64_t rss_bytes = 0;
        if (std::FILE* fp = std::fopen("/proc/self/statm", "r")) {
            unsigned long total = 0, resident = 0;
            if (std::fscanf(fp, "%lu %lu", &total, &resident) == 2) {
                long ps = ::sysconf(_SC_PAGESIZE);
                if (ps > 0) rss_bytes = static_cast<std::uint64_t>(resident) * static_cast<std::uint64_t>(ps);
            }
            std::fclose(fp);
        }
        return rss_bytes;
#else
        return 0;
#endif
    }

    auto sample_memory_usage() noexcept -> MemorySample {
        MemorySample sample{};
        sample.process_rss_bytes = sample_process_rss_bytes();
#if defined(__linux__)
        if (auto content = read_text_small("/proc/self/cgroup")) {
            try {
                if (auto rel = parse_cgroup_v2_path(*content); rel && *rel != "/") {
                    sample.cgroup_is_root = false;
                    std::string base = "/sys/fs/cgroup" + *rel;
                    if (auto cur = read_u64_file(base + "/memory.current"))
                        sample.cgroup_bytes = *cur;
                    if (auto lim = read_u64_file(base + "/memory.max"); lim && *lim > 0)
                        sample.cgroup_limit_bytes = *lim;
                }
            } catch (...) {}
        }
#endif
        return sample;
    }
}
