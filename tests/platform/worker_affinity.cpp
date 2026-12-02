#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cstdlib>
#include <sched.h>
#endif

import std;
import platform.worker_affinity;

namespace {
    auto test_parse_cpu_list() -> bool {
        using platform::parse_cpu_list;
        if (parse_cpu_list("0") != std::vector<unsigned>{0}) return false;
        if (parse_cpu_list("7\n") != std::vector<unsigned>{7}) return false;
        if (parse_cpu_list("0-3\n") != std::vector<unsigned>{0, 1, 2, 3}) return false;
        if (parse_cpu_list("0,2,4-7,10") != std::vector<unsigned>{0, 2, 4, 5, 6, 7, 10}) return false;
        if (parse_cpu_list("4-6,2,5-7,0") != std::vector<unsigned>{0, 2, 4, 5, 6, 7}) return false;
        if (parse_cpu_list(" 0 - 2 , 5 \r\n") != std::vector<unsigned>{0, 1, 2, 5}) return false;

        // Large & sparse CPU IDs above 4095 (up to 65535) must be accepted for >1024-CPU kernels.
        if (parse_cpu_list("4096,8192-8195,65535") != std::vector<unsigned>{4096, 8192, 8193, 8194, 8195, 65535})
            return false;

        // Invalid / empty inputs must cleanly return empty.
        for (std::string_view bad : {
                 "", "   \n\t ", ",", "0,", ",1", "0,,2", "5-2", "0-1-2", "-1", "abc", "0-99999", "65536"}) {
            if (!parse_cpu_list(bad).empty()) return false;
        }
        return true;
    }

    auto test_physical_core_ordering() -> bool {
        using platform::order_physical_cores_first;
        // Intel adjacent SMT layout (6 P-cores x 2 threads = 0-11).
        std::vector<unsigned> const intel_cpus{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        std::vector<unsigned> const intel_primary{0, 0, 2, 2, 4, 4, 6, 6, 8, 8, 10, 10};
        std::vector<unsigned> const intel_expected{0, 2, 4, 6, 8, 10, 1, 3, 5, 7, 9, 11};
        if (order_physical_cores_first(intel_cpus, intel_primary) != intel_expected) return false;

        // Strided SMT layout ({0,4}, {1,5}, {2,6}, {3,7}).
        std::vector<unsigned> const strided_cpus{0, 1, 2, 3, 4, 5, 6, 7};
        std::vector<unsigned> const strided_primary{0, 1, 2, 3, 0, 1, 2, 3};
        if (order_physical_cores_first(strided_cpus, strided_primary) != strided_cpus) return false;

        // Partial taskset mask ({1,2,3,5} with cores {0:[1], 2:[2,3], 4:[5]}).
        std::vector<unsigned> const partial_cpus{1, 2, 3, 5};
        std::vector<unsigned> const partial_primary{0, 2, 2, 4};
        std::vector<unsigned> const partial_expected{1, 2, 5, 3};
        if (order_physical_cores_first(partial_cpus, partial_primary) != partial_expected) return false;

        // Strict pinning with PID salt must rotate physical-core groups BEFORE emitting SMT rounds,
        // so 2 or 3 workers on uneven mask {1,2,3,5} NEVER select SMT siblings {2,3} while a core is free.
        auto core_of = [](unsigned cpu) -> unsigned { return (cpu == 2 || cpu == 3) ? 2u : (cpu == 1 ? 0u : 4u); };
        for (std::size_t wc : {std::size_t{2}, std::size_t{3}}) {
            for (std::size_t salt = 0; salt < 32; ++salt) {
                std::vector<unsigned> cores;
                for (std::size_t w = 0; w < wc; ++w) {
                    auto picked = platform::select_strict_cpu(partial_cpus, partial_primary, w, wc, salt);
                    if (!picked) return false;
                    auto c = core_of(*picked);
                    if (std::ranges::contains(cores, c)) return false;
                    cores.push_back(c);
                }
            }
        }
        return true;
    }

#if defined(__linux__)
    auto mask_is_subset(cpu_set_t const& sub, cpu_set_t const& sup) noexcept -> bool {
        for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
            if (CPU_ISSET(cpu, &sub) && !CPU_ISSET(cpu, &sup)) return false;
        }
        return true;
    }

    auto mask_equal(cpu_set_t const& a, cpu_set_t const& b) noexcept -> bool {
        return CPU_EQUAL(&a, &b) != 0;
    }

    auto read_file_text(char const* path) -> std::string {
        std::ifstream f(path);
        if (!f) return {};
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto test_linux_affinity() -> bool {
        struct EnvGuard {
            char const* name;
            std::optional<std::string> prev;
            explicit EnvGuard(char const* n) : name(n) {
                if (char const* v = std::getenv(n)) prev = v;
            }
            ~EnvGuard() {
                if (prev) ::setenv(name, prev->c_str(), 1);
                else ::unsetenv(name);
            }
        };
        EnvGuard guard_no("NEXUS_NO_WORKER_AFFINITY");
        EnvGuard guard_strict("NEXUS_WORKER_PIN_STRICT");

        cpu_set_t inherited;
        CPU_ZERO(&inherited);
        if (::sched_getaffinity(0, sizeof(inherited), &inherited) != 0) return false;

        // 1. NEXUS_NO_WORKER_AFFINITY=1 and "true" must be strict no-ops.
        for (char const* disable_val : {"1", "true"}) {
            ::setenv("NEXUS_NO_WORKER_AFFINITY", disable_val, 1);
            ::unsetenv("NEXUS_WORKER_PIN_STRICT");
            bool ok = false;
            std::thread([&] {
                platform::apply_worker_affinity(0, 2);
                cpu_set_t after;
                CPU_ZERO(&after);
                ok = (::sched_getaffinity(0, sizeof(after), &after) == 0) && mask_equal(after, inherited);
            }).join();
            if (!ok) return false;
        }
        ::unsetenv("NEXUS_NO_WORKER_AFFINITY");

        // 2. worker_count == 0 or oversubscribed worker_count must leave affinity unchanged.
        for (std::size_t wc : {std::size_t{0}, std::size_t{CPU_SETSIZE + 1}}) {
            bool ok = false;
            std::thread([&] {
                platform::apply_worker_affinity(0, wc);
                cpu_set_t after;
                CPU_ZERO(&after);
                ok = (::sched_getaffinity(0, sizeof(after), &after) == 0) && mask_equal(after, inherited);
            }).join();
            if (!ok) return false;
        }

        // 3. Default P-core restriction must NEVER expand inherited affinity.
        cpu_set_t default_after;
        CPU_ZERO(&default_after);
        bool got_default = false;
        std::thread([&] {
            platform::apply_worker_affinity(0, 2);
            got_default = (::sched_getaffinity(0, sizeof(default_after), &default_after) == 0);
        }).join();
        if (!got_default || !mask_is_subset(default_after, inherited)) return false;

        // If host exposes Intel hybrid P-cores and inherited spans both P- and E-cores,
        // verify exact P-core subset restriction AND strict 1-to-1 pinning.
        auto intel_pcores = platform::parse_cpu_list(read_file_text("/sys/devices/cpu_core/cpus"));
        std::vector<unsigned> allowed_pcores;
        cpu_set_t expected_pcore_mask;
        CPU_ZERO(&expected_pcore_mask);
        for (unsigned cpu : intel_pcores) {
            if (cpu < static_cast<unsigned>(CPU_SETSIZE) && CPU_ISSET(static_cast<int>(cpu), &inherited)) {
                allowed_pcores.push_back(cpu);
                CPU_SET(static_cast<int>(cpu), &expected_pcore_mask);
            }
        }
        int const inh_count = CPU_COUNT(&inherited);
        if (!allowed_pcores.empty() && allowed_pcores.size() < static_cast<std::size_t>(inh_count) &&
            allowed_pcores.size() >= 2) {
            if (!mask_equal(default_after, expected_pcore_mask)) return false;

            // Strict 1-to-1 pinning: 2 workers must land on 2 distinct P-cores.
            ::setenv("NEXUS_WORKER_PIN_STRICT", "1", 1);
            std::array<int, 2> pinned{-1, -1};
            for (std::size_t i = 0; i < 2; ++i) {
                std::thread([&, i] {
                    platform::apply_worker_affinity(i, 2);
                    cpu_set_t after;
                    CPU_ZERO(&after);
                    if (::sched_getaffinity(0, sizeof(after), &after) == 0 && CPU_COUNT(&after) == 1 &&
                        mask_is_subset(after, expected_pcore_mask)) {
                        for (int c = 0; c < CPU_SETSIZE; ++c) {
                            if (CPU_ISSET(c, &after)) { pinned[i] = c; break; }
                        }
                    }
                }).join();
            }
            ::unsetenv("NEXUS_WORKER_PIN_STRICT");
            if (pinned[0] < 0 || pinned[1] < 0 || pinned[0] == pinned[1]) return false;

            // E-core-only inherited mask must NEVER be overridden or expanded.
            int ecore = -1;
            for (int c = 0; c < CPU_SETSIZE; ++c) {
                if (CPU_ISSET(c, &inherited) && !CPU_ISSET(c, &expected_pcore_mask)) { ecore = c; break; }
            }
            if (ecore >= 0) {
                bool ecore_ok = false;
                std::thread([&] {
                    cpu_set_t only_e;
                    CPU_ZERO(&only_e);
                    CPU_SET(ecore, &only_e);
                    if (::sched_setaffinity(0, sizeof(only_e), &only_e) != 0) { ecore_ok = true; return; }
                    platform::apply_worker_affinity(0, 1);
                    cpu_set_t after;
                    CPU_ZERO(&after);
                    ecore_ok = (::sched_getaffinity(0, sizeof(after), &after) == 0) && mask_equal(after, only_e);
                }).join();
                if (!ecore_ok) return false;
            }
        }
        return true;
    }
#endif
}

auto main() -> int {
    if (!test_parse_cpu_list()) return 1;
    if (!test_physical_core_ordering()) return 2;
#if defined(__linux__)
    if (!test_linux_affinity()) return 3;
#else
    platform::apply_worker_affinity(0, 4);
#endif
    std::println("worker affinity CPU parsing, physical-core ordering, and hybrid pinning passed");
}
