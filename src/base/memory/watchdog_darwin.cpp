module;
#include <mach/mach.h>

module memory.watchdog;
import std;

namespace memory {
    auto sample_process_rss_bytes() noexcept -> std::uint64_t {
        task_vm_info_data_t info{};
        mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
        if (::task_info(mach_task_self(), TASK_VM_INFO, reinterpret_cast<task_info_t>(&info), &count) == KERN_SUCCESS)
            return static_cast<std::uint64_t>(info.phys_footprint ? info.phys_footprint : info.resident_size);
        return 0;
    }

    auto sample_memory_usage() noexcept -> MemorySample {
        return MemorySample{.process_rss_bytes = sample_process_rss_bytes()};
    }
}
