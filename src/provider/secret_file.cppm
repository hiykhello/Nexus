// Platform-split hardened secret file persistence & absolute path validation.
export module provider.secret_file;
import std;

export namespace provider {
    struct SecretFileWrite {
        std::string filename;
        std::string_view content;
        std::string display_path;
    };

    struct SecretFileIdentity {
        std::uint64_t dev = 0;
        std::uint64_t ino = 0;
        bool valid = false;
        auto operator==(SecretFileIdentity const&) const noexcept -> bool = default;
    };

    struct WriteSecretResult {
        bool created = false;
        SecretFileIdentity identity{};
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
            if (rest.size() >= 3u && is_alpha(rest[0]) && rest[1] == ':' && rest[2] == '\\')
                return true;
            if (rest.size() >= 4u &&
                (rest[0] == 'U' || rest[0] == 'u') &&
                (rest[1] == 'N' || rest[1] == 'n') &&
                (rest[2] == 'C' || rest[2] == 'c') && rest[3] == '\\') {
                auto unc = rest.substr(4u);
                auto slash = unc.find('\\');
                if (slash == std::string_view::npos || slash == 0u || slash + 1u >= unc.size())
                    return false;
                auto srv = unc.substr(0u, slash);
                if (srv.find('/') != std::string_view::npos || srv == "." || srv == "..")
                    return false;
                auto rest2 = unc.substr(slash + 1u);
                auto share = rest2.substr(0u, rest2.find('\\'));
                return !share.empty() && share != "." && share != ".." &&
                       share.find('/') == std::string_view::npos;
            }
            return false;
        }
        // Standard UNC path: \\server\share... or //server/share...
        if (path.size() >= 5u && ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/'))) {
            char const sep = path[0];
            char const other_sep = (sep == '\\') ? '/' : '\\';
            auto rest = path.substr(2u);
            auto next = rest.find(sep);
            if (next == std::string_view::npos || next == 0u || next + 1u >= rest.size())
                return false;
            auto srv = rest.substr(0u, next);
            if (srv == "." || srv == ".." || srv.find(other_sep) != std::string_view::npos)
                return false;
            auto after = rest.substr(next + 1u);
            auto share_end = after.find_first_of("\\/");
            auto share = share_end == std::string_view::npos ? after : after.substr(0u, share_end);
            return !share.empty() && share != "." && share != "..";
        }
        return false;
    }

    [[nodiscard]] constexpr auto is_portable_absolute_path(std::string_view path) noexcept -> bool {
        return is_posix_absolute_path(path) || is_windows_absolute_path(path);
    }

    [[nodiscard]] auto is_host_absolute_path(std::string_view path) noexcept -> bool;

    // Resolves a secrets_dir to an absolute path WITHOUT calling canonical/weakly_canonical
    // (preserving every original path component so symlink/reparse checks cannot be bypassed).
    [[nodiscard]] inline auto resolve_secrets_dir_lexical(std::filesystem::path const& raw)
        -> std::expected<std::filesystem::path, std::string> {
        if (raw.empty()) return std::unexpected("secrets-dir must not be empty");
        std::error_code ec;
        std::filesystem::path abs = raw.is_absolute() ? raw : (std::filesystem::current_path(ec) / raw);
        if (ec) return std::unexpected("cannot resolve secrets-dir: " + ec.message());
        for (auto const& comp : abs.relative_path()) {
            if (comp == "..")
                return std::unexpected("refusing parent traversal ('..') in secrets-dir: " + raw.string());
        }
        auto str = abs.string();
        if (!is_host_absolute_path(str))
            return std::unexpected("resolved secrets-dir is not host-absolute: " + str);
        return abs;
    }

    [[nodiscard]] auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string>;

    [[nodiscard]] auto write_secret_file_memoized(
        std::filesystem::path const& dir,
        std::string_view filename,
        std::string_view content) -> std::expected<WriteSecretResult, std::string>;

    [[nodiscard]] auto verify_secret_file_identity(
        std::filesystem::path const& dir,
        std::string_view filename,
        SecretFileIdentity const& expected) -> bool;

    [[nodiscard]] auto read_safe_secret_file(
        std::filesystem::path const& base_dir,
        std::filesystem::path const& rel_path,
        std::size_t max_bytes = 1024u * 1024u) -> std::expected<std::string, std::string>;

    auto remove_safe_secret_file(
        std::filesystem::path const& dir,
        std::string_view filename) noexcept -> bool;
}
