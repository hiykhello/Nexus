module;
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cerrno>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>

module platform.worker_affinity;
import std;

namespace platform {
    namespace {
        auto read_small_sysfs(char const* path) -> std::string {
            int const fd = ::open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return {};
            std::string out;
            char buf[512];
            constexpr std::size_t kMaxBytes = 4096;
            while (out.size() < kMaxBytes) {
                auto const want = std::min<std::size_t>(sizeof(buf), kMaxBytes - out.size());
                ssize_t const n = ::read(fd, buf, want);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    out.clear();
                    break;
                }
                if (n == 0) break;
                out.append(buf, static_cast<std::size_t>(n));
            }
            ::close(fd);
            return out;
        }

        auto parse_positive_uint(std::string_view text) noexcept -> std::optional<unsigned> {
            auto ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
            while (!text.empty() && ws(text.front())) text.remove_prefix(1);
            while (!text.empty() && ws(text.back())) text.remove_suffix(1);
            if (text.empty()) return std::nullopt;
            unsigned value = 0;
            auto const* end = text.data() + text.size();
            auto [ptr, ec] = std::from_chars(text.data(), end, value);
            if (ec != std::errc{} || ptr != end || value == 0) return std::nullopt;
            return value;
        }

        auto discover_arm_capacity_pcores() -> std::vector<unsigned> {
            DIR* dir = ::opendir("/sys/devices/system/cpu");
            if (!dir) return {};
            std::vector<std::pair<unsigned, unsigned>> caps;
            unsigned min_cap = std::numeric_limits<unsigned>::max();
            unsigned max_cap = 0;
            while (dirent* ent = ::readdir(dir)) {
                std::string_view name(ent->d_name);
                if (!name.starts_with("cpu") || name.size() <= 3) continue;
                auto cpu_suffix = name.substr(3);
                unsigned cpu_id = 0;
                auto const* end = cpu_suffix.data() + cpu_suffix.size();
                auto [ptr, ec] = std::from_chars(cpu_suffix.data(), end, cpu_id);
                if (ec != std::errc{} || ptr != end || cpu_id > 4095) continue;
                auto path = std::string("/sys/devices/system/cpu/") + std::string(name) + "/cpu_capacity";
                auto cap = parse_positive_uint(read_small_sysfs(path.c_str()));
                if (!cap) continue;
                min_cap = std::min(min_cap, *cap);
                max_cap = std::max(max_cap, *cap);
                caps.emplace_back(cpu_id, *cap);
            }
            ::closedir(dir);
            if (caps.size() < 2 || min_cap >= max_cap) return {};
            std::vector<unsigned> pcores;
            for (auto [cpu, cap] : caps) {
                if (cap == max_cap) pcores.push_back(cpu);
            }
            std::ranges::sort(pcores);
            return pcores;
        }

        struct HybridTopology {
            std::vector<unsigned> pcores;
            std::vector<unsigned> primary_siblings;
        };

        auto discover_hybrid_topology() -> HybridTopology {
            HybridTopology topo;
            // 1. Intel hybrid PMU sysfs interface (e.g. "0-11").
            topo.pcores = parse_cpu_list(read_small_sysfs("/sys/devices/cpu_core/cpus"));
            // 2. Fallback: ARM big.LITTLE cpu_capacity.
            if (topo.pcores.empty()) {
                topo.pcores = discover_arm_capacity_pcores();
            }
            topo.primary_siblings.reserve(topo.pcores.size());
            for (unsigned cpu : topo.pcores) {
                auto base = "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/topology/";
                auto sibs = parse_cpu_list(read_small_sysfs((base + "thread_siblings_list").c_str()));
                if (sibs.empty()) {
                    sibs = parse_cpu_list(read_small_sysfs((base + "core_cpus_list").c_str()));
                }
                topo.primary_siblings.push_back(sibs.empty() ? cpu : sibs.front());
            }
            return topo;
        }

        auto cached_hybrid_topology() -> HybridTopology const& {
            static HybridTopology const topo = discover_hybrid_topology();
            return topo;
        }
    }

    auto apply_worker_affinity(std::size_t worker_index, std::size_t worker_count) noexcept -> void {
        if (worker_count == 0) return;
        try {
            if (char const* disable = std::getenv("NEXUS_NO_WORKER_AFFINITY")) {
                std::string_view val(disable);
                if (val == "1" || val == "true") return;
            }

            cpu_set_t inherited;
            CPU_ZERO(&inherited);
            if (::sched_getaffinity(0, sizeof(inherited), &inherited) != 0) return;
            int const inherited_count = CPU_COUNT(&inherited);
            if (inherited_count <= 1) return;

            auto const& topo = cached_hybrid_topology();
            if (topo.pcores.empty()) return;

            std::vector<unsigned> allowed;
            std::vector<unsigned> allowed_primary;
            allowed.reserve(topo.pcores.size());
            allowed_primary.reserve(topo.pcores.size());
            cpu_set_t pcore_mask;
            CPU_ZERO(&pcore_mask);

            for (std::size_t i = 0; i < topo.pcores.size(); ++i) {
                unsigned const cpu = topo.pcores[i];
                if (cpu < static_cast<unsigned>(CPU_SETSIZE) && CPU_ISSET(static_cast<int>(cpu), &inherited)) {
                    allowed.push_back(cpu);
                    allowed_primary.push_back(topo.primary_siblings[i]);
                    CPU_SET(static_cast<int>(cpu), &pcore_mask);
                }
            }

            // Restrict only on hybrid topologies where P-cores are a strict subset of
            // inherited CPUs and we have at least one P-core per worker.
            if (allowed.empty() ||
                allowed.size() >= static_cast<std::size_t>(inherited_count) ||
                worker_count > allowed.size()) {
                return;
            }

            if (char const* strict = std::getenv("NEXUS_WORKER_PIN_STRICT");
                strict && std::string_view(strict) == "1") {
                auto ordered = order_physical_cores_first(allowed, allowed_primary);
                if (ordered.empty()) return;
                auto const salt = static_cast<std::size_t>(::getpid());
                auto const slot = ((salt * worker_count) + worker_index) % ordered.size();
                unsigned const target = ordered[slot];
                if (target < static_cast<unsigned>(CPU_SETSIZE)) {
                    cpu_set_t single;
                    CPU_ZERO(&single);
                    CPU_SET(static_cast<int>(target), &single);
                    (void)::sched_setaffinity(0, sizeof(single), &single);
                }
                return;
            }

            (void)::sched_setaffinity(0, sizeof(pcore_mask), &pcore_mask);
        } catch (...) {}
    }
}
