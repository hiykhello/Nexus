// Platform-split hardened secret file persistence & absolute path validation.
export module provider.secret_file;
import std;

export namespace provider {
    struct SecretFileWrite {
        std::string filename;
        std::string_view content;
        std::string display_path;
    };

    struct WriteSecretResult {
        bool created = false;
    };

    [[nodiscard]] constexpr auto is_posix_absolute_path(std::string_view path) noexcept -> bool {
        return !path.empty() && path.front() == '/' && path.find('\0') == std::string_view::npos;
    }

    [[nodiscard]] constexpr auto is_windows_absolute_path(std::string_view path) noexcept -> bool {
        if (path.empty() || path.find('\0') != std::string_view::npos) return false;
        auto is_alpha = [](char c) noexcept {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        auto is_sep = [](char c) noexcept { return c == '\\' || c == '/'; };
        // Drive-qualified absolute path: C:\... or C:/...
        if (path.size() >= 3u && is_alpha(path[0]) && path[1] == ':' && is_sep(path[2]))
            return true;
        // Extended-length Windows path: \\?\C:\... or \\?\UNC\server\share...
        if (path.starts_with("\\\\?\\")) {
            auto rest = path.substr(4u);
            if (rest.size() >= 3u && is_alpha(rest[0]) && rest[1] == ':' && is_sep(rest[2]))
                return true;
            if (rest.starts_with("UNC\\") || rest.starts_with("unc\\")) {
                auto unc = rest.substr(4u);
                auto slash = unc.find('\\');
                if (slash == std::string_view::npos || slash == 0u || slash + 1u >= unc.size())
                    return false;
                auto srv = unc.substr(0u, slash);
                auto rest2 = unc.substr(slash + 1u);
                auto share = rest2.substr(0u, rest2.find('\\'));
                return !srv.empty() && srv != "." && srv != ".." && !share.empty() && share != "." && share != "..";
            }
            return false;
        }
        // Standard UNC path: \\server\share... or //server/share...
        if (path.size() >= 5u && ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/'))) {
            char const sep = path[0];
            auto rest = path.substr(2u);
            auto next = rest.find(sep);
            if (next == std::string_view::npos || next == 0u || next + 1u >= rest.size())
                return false;
            auto srv = rest.substr(0u, next);
            if (srv == "." || srv == ".." || srv.find(sep == '\\' ? '/' : '\\') != std::string_view::npos)
                return false;
            auto after = rest.substr(next + 1u);
            auto share_end = after.find_first_of("\\/");
            auto share = share_end == std::string_view::npos ? after : after.substr(0u, share_end);
            return !share.empty() && share != "." && share != "..";
        }
        return false;
    }

    [[nodiscard]] auto is_host_absolute_path(std::string_view path) noexcept -> bool;

    [[nodiscard]] auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string>;

    [[nodiscard]] auto write_secret_file_memoized(
        std::filesystem::path const& dir,
        std::string_view filename,
        std::string_view content) -> std::expected<WriteSecretResult, std::string>;
}
