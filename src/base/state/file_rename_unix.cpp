module;
#include <fcntl.h>
#include <stdio.h>

module state.file;

namespace state::detail {
    auto rename_dir_noreplace_raw(NativeHandle dir, char const* from, char const* to) noexcept -> int {
        return ::renameat2(dir, from, dir, to, RENAME_NOREPLACE);
    }
}
