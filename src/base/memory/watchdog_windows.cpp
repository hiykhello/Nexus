module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "psapi.lib")
#endif

module memory.watchdog;
import std;

namespace memory {
    auto sample_process_rss_bytes() noexcept -> std::uint64_t {
        PROCESS_MEMORY_COUNTERS pmc{};
        if (::GetProcessMemoryInfo(::GetCurrentProcess(), &pmc, sizeof(pmc)))
            return static_cast<std::uint64_t>(pmc.WorkingSetSize);
        return 0;
    }

    auto sample_memory_usage() noexcept -> MemorySample {
        return MemorySample{.process_rss_bytes = sample_process_rss_bytes()};
    }
}
