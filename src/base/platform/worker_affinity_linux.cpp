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
        struct ScopedFd {
            int fd = -1;
            explicit ScopedFd(int f) noexcept : fd(f) {}
            ~ScopedFd() noexcept { if (fd >= 0) ::close(fd); }
            ScopedFd(ScopedFd const&) = delete;
            auto operator=(ScopedFd const&) -> ScopedFd& = delete;
        };

        struct ScopedDir {
            DIR* dir = nullptr;
            explicit ScopedDir(DIR* d) noexcept : dir(d) {}
            ~ScopedDir() noexcept { if (dir) ::closedir(dir); }
            ScopedDir(ScopedDir const&) = delete;
            auto operator=(ScopedDir const&) -> ScopedDir& = delete;
        };

        struct CpuSet {
            cpu_set_t* ptr = nullptr;
            std::size_t size = 0;
            std::size_t ncpus = 0;
            bool dynamic = false;
            cpu_set_t stack{};

            CpuSet() noexcept { init_stack(); }
            explicit CpuSet(std::size_t count) noexcept {
                if (count <= static_cast<std::size_t>(CPU_SETSIZE)) init_stack();
                else (void)reset_dynamic(count);
            }
            ~CpuSet() noexcept { free_dynamic(); }
            CpuSet(CpuSet const&) = delete;
            auto operator=(CpuSet const&) -> CpuSet& = delete;

            auto init_stack() noexcept -> void {
                free_dynamic();
                ptr = &stack;
                size = sizeof(stack);
                ncpus = static_cast<std::size_t>(CPU_SETSIZE);
                dynamic = false;
                CPU_ZERO(&stack);
            }
            auto reset_dynamic(std::size_t count) noexcept -> bool {
                free_dynamic();
#if defined(CPU_ALLOC) && defined(CPU_ALLOC_SIZE) && defined(CPU_ZERO_S) && defined(CPU_FREE)
                ptr = CPU_ALLOC(count);
                if (!ptr) return false;
                size = CPU_ALLOC_SIZE(count);
                ncpus = count;
                dynamic = true;
                CPU_ZERO_S(size, ptr);
                return true;
#else
                (void)count;
                return false;
#endif
            }
            [[nodiscard]] auto valid() const noexcept -> bool { return ptr != nullptr; }
            [[nodiscard]] auto count() const noexcept -> int {
#if defined(CPU_COUNT_S)
                return dynamic ? CPU_COUNT_S(size, ptr) : CPU_COUNT(ptr);
#else
                return CPU_COUNT(ptr);
#endif
            }
            [[nodiscard]] auto is_set(unsigned cpu) const noexcept -> bool {
                if (!ptr || cpu >= ncpus) return false;
#if defined(CPU_ISSET_S)
                return dynamic ? (CPU_ISSET_S(static_cast<std::size_t>(cpu), size, ptr) != 0)
                               : (CPU_ISSET(static_cast<int>(cpu), ptr) != 0);
#else
                return CPU_ISSET(static_cast<int>(cpu), ptr) != 0;
#endif
            }
            auto set(unsigned cpu) noexcept -> void {
                if (!ptr || cpu >= ncpus) return;
#if defined(CPU_SET_S)
                if (dynamic) CPU_SET_S(static_cast<std::size_t>(cpu), size, ptr);
                else CPU_SET(static_cast<int>(cpu), ptr);
#else
                CPU_SET(static_cast<int>(cpu), ptr);
#endif
            }
        private:
            auto free_dynamic() noexcept -> void {
#if defined(CPU_FREE)
                if (dynamic && ptr) CPU_FREE(ptr);
#endif
                ptr = nullptr;
                size = 0;
                ncpus = 0;
                dynamic = false;
            }
        };

        auto get_thread_affinity(CpuSet& out) noexcept -> bool {
            out.init_stack();
            if (::sched_getaffinity(0, out.size, out.ptr) == 0) return true;
#if defined(CPU_ALLOC) && defined(CPU_ALLOC_SIZE) && defined(CPU_ZERO_S) && defined(CPU_FREE)
            if (errno == EINVAL) {
                for (std::size_t ncpus = 2048; ncpus <= 65536; ncpus *= 2) {
                    if (!out.reset_dynamic(ncpus)) return false;
                    if (::sched_getaffinity(0, out.size, out.ptr) == 0) return true;
                    if (errno != EINVAL) return false;
                }
            }
#endif
            return false;
        }

        auto read_small_sysfs(char const* path) -> std::string {
            ScopedFd guard{::open(path, O_RDONLY | O_CLOEXEC)};
            if (guard.fd < 0) return {};
            std::string out;
            char buf[512];
            constexpr std::size_t kMaxBytes = 65536;
            while (out.size() < kMaxBytes) {
                auto const want = std::min<std::size_t>(sizeof(buf), kMaxBytes - out.size());
                ssize_t const n = ::read(guard.fd, buf, want);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    out.clear();
                    break;
                }
                if (n == 0) break;
                out.append(buf, static_cast<std::size_t>(n));
            }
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
            ScopedDir guard{::opendir("/sys/devices/system/cpu")};
            if (!guard.dir) return {};
            std::vector<std::pair<unsigned, unsigned>> caps;
            unsigned min_cap = std::numeric_limits<unsigned>::max();
            unsigned max_cap = 0;
            while (dirent* ent = ::readdir(guard.dir)) {
                std::string_view name(ent->d_name);
                if (!name.starts_with("cpu") || name.size() <= 3) continue;
                auto cpu_suffix = name.substr(3);
                unsigned cpu_id = 0;
                auto const* end = cpu_suffix.data() + cpu_suffix.size();
                auto [ptr, ec] = std::from_chars(cpu_suffix.data(), end, cpu_id);
                if (ec != std::errc{} || ptr != end) continue;
                auto path = std::string("/sys/devices/system/cpu/") + std::string(name) + "/cpu_capacity";
                auto cap = parse_positive_uint(read_small_sysfs(path.c_str()));
                if (!cap) continue;
                min_cap = std::min(min_cap, *cap);
                max_cap = std::max(max_cap, *cap);
                caps.emplace_back(cpu_id, *cap);
            }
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

    auto detect_affinity_parallelism() noexcept -> unsigned {
        try {
            CpuSet inherited;
            if (!get_thread_affinity(inherited)) return 0;
            int const count = inherited.count();
            return count > 0 ? static_cast<unsigned>(count) : 0u;
        } catch (...) {
            return 0;
        }
    }

    auto detect_pcore_parallelism() noexcept -> unsigned {
        try {
            if (char const* disable = std::getenv("NEXUS_NO_WORKER_AFFINITY")) {
                std::string_view val(disable);
                if (val == "1" || val == "true") return 0;
            }
            CpuSet inherited;
            if (!get_thread_affinity(inherited)) return 0;
            int const inherited_count = inherited.count();
            if (inherited_count <= 1) return 0;
            auto const& topo = cached_hybrid_topology();
            if (topo.pcores.empty()) return 0;
            std::size_t allowed = 0;
            for (unsigned cpu : topo.pcores)
                if (inherited.is_set(cpu)) ++allowed;
            if (allowed == 0 || allowed >= static_cast<std::size_t>(inherited_count)) return 0;
            return static_cast<unsigned>(allowed);
        } catch (...) {
            return 0;
        }
    }

    auto apply_worker_affinity(std::size_t worker_index, std::size_t worker_count) noexcept -> void {
        if (worker_count == 0) return;
        try {
            if (char const* disable = std::getenv("NEXUS_NO_WORKER_AFFINITY")) {
                std::string_view val(disable);
                if (val == "1" || val == "true") return;
            }

            CpuSet inherited;
            if (!get_thread_affinity(inherited)) return;
            int const inherited_count = inherited.count();
            if (inherited_count <= 1) return;

            auto const& topo = cached_hybrid_topology();
            if (topo.pcores.empty()) return;

            std::vector<unsigned> allowed;
            std::vector<unsigned> allowed_primary;
            allowed.reserve(topo.pcores.size());
            allowed_primary.reserve(topo.pcores.size());
            CpuSet pcore_mask(inherited.ncpus);
            if (!pcore_mask.valid()) return;

            for (std::size_t i = 0; i < topo.pcores.size(); ++i) {
                unsigned const cpu = topo.pcores[i];
                if (inherited.is_set(cpu)) {
                    allowed.push_back(cpu);
                    allowed_primary.push_back(topo.primary_siblings[i]);
                    pcore_mask.set(cpu);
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
                auto const salt = static_cast<std::size_t>(::getpid());
                auto target = select_strict_cpu(allowed, allowed_primary, worker_index, worker_count, salt);
                if (target && *target < inherited.ncpus) {
                    CpuSet single(inherited.ncpus);
                    if (single.valid()) {
                        single.set(*target);
                        (void)::sched_setaffinity(0, single.size, single.ptr);
                    }
                }
                return;
            }

            (void)::sched_setaffinity(0, pcore_mask.size, pcore_mask.ptr);
        } catch (...) {}
    }
}
