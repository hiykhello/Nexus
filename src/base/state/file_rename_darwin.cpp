module;
#include <stdio.h>

module state.file;

namespace state::detail {
    auto rename_dir_noreplace_raw(NativeHandle dir, char const* from, char const* to) noexcept -> int {
        return ::renameatx_np(dir, from, dir, to, RENAME_EXCL);
    }
}
