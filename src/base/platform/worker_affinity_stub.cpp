module platform.worker_affinity;
import std;

namespace platform {
    auto apply_worker_affinity(std::size_t, std::size_t) noexcept -> void {}
    auto detect_affinity_parallelism() noexcept -> unsigned { return 0; }
    auto detect_pcore_parallelism() noexcept -> unsigned { return 0; }
}
