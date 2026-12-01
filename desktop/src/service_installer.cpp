module desktop.service_installer;

import std;

namespace desktop {
    auto detect_wintun_dll(std::filesystem::path const& search_dir)
        -> std::optional<std::filesystem::path> {
        std::error_code ec;
        auto candidate = search_dir / "wintun.dll";
        if (std::filesystem::is_regular_file(candidate, ec)) return candidate;
        return std::nullopt;
    }
}
