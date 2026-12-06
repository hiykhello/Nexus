module memory.watchdog;
import std;

namespace memory {
    auto sample_process_rss_bytes() noexcept -> std::uint64_t {
        return 0;
    }

    auto sample_memory_usage() noexcept -> MemorySample {
        return MemorySample{};
    }
}
