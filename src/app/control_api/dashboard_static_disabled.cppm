export module control_api.dashboard_static;
import std;
import control_api.http_format;

export namespace control_api::http_detail {
    inline constexpr std::size_t kMaxDashboardFileBytes = 4 * 1024 * 1024;

    inline auto init_dashboard_root(std::string const& configured)
        -> std::expected<std::filesystem::path, std::string> {
        if (configured.empty()) return std::filesystem::path{};
        if (configured == "embedded")
            return std::unexpected("control dashboard-root=\"embedded\" is unavailable in this build");
        return std::unexpected("control web dashboard is unavailable in this build");
    }

    inline auto has_embedded_dashboard() noexcept -> bool { return false; }

    inline auto serve_embedded_dashboard_request(std::string_view, std::string_view,
        std::string_view = {}) -> std::string {
        return json_error(404, "Not Found", "not-found", "embedded dashboard is disabled in this build");
    }

    inline auto serve_dashboard_request(std::filesystem::path const&, std::string_view,
        std::string_view) -> std::string {
        return json_error(404, "Not Found", "not-found", "web dashboard is disabled in this build");
    }
}
