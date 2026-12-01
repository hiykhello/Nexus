#include <mimalloc.h>

#if defined(__clang__)
#define NEXUS_MI_PREINIT_CONSTRUCTOR __attribute__((constructor(100), used))
#else
#define NEXUS_MI_PREINIT_CONSTRUCTOR __attribute__((constructor(101), used))
#endif

// Configure low-RSS allocator defaults strictly before mimalloc's own
// constructor(101) (_mi_auto_process_init) so _mi_os_init() disables THP for
// the process and the initial arena uses on-demand commit, while leaving
// purge_delay at its default so CPS workloads avoid immediate madvise syscalls.
// Using mi_option_set_default keeps options in MI_OPTION_PENDING so explicit
// MIMALLOC_ALLOW_THP / MIMALLOC_ARENA_EAGER_COMMIT env vars still override.
extern "C" NEXUS_MI_PREINIT_CONSTRUCTOR void nexus_mimalloc_configure_defaults() noexcept {
    mi_option_set_default(mi_option_allow_thp, 0);
    mi_option_set_default(mi_option_arena_eager_commit, 0);
}

// Explicitly anchors mimalloc's static allocator unit so LTO and --gc-sections
// never strip the global malloc/free/operator new override symbols.
extern "C" __attribute__((used)) int nexus_mimalloc_version_anchor() noexcept {
    return mi_version();
}
