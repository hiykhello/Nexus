// Bounded cross-platform Core CLI subprocess runner for desktop/src/workspace_composer.cpp.
#pragma once

namespace desktop::compose_detail {
    inline constexpr std::size_t kMaxComposeStdoutBytes = 16u * 1024u * 1024u;
    inline constexpr auto kComposeTimeout = std::chrono::seconds(15);

    inline auto path_to_utf8_cmp(std::filesystem::path const& p) -> std::string {
        auto u8 = p.u8string();
        return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
    }

    inline auto run_core_compose_proc(std::vector<std::string> const& args) -> std::tuple<bool, int, std::string> {
        auto r = os::run_capture_stdout_bounded(args, kMaxComposeStdoutBytes, kComposeTimeout, "Core workspace command timed out");
        return {r.launched, r.exit_code, std::move(r.output)};
    }
}
