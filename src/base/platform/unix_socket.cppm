module;
#include <cerrno>
#include <cstddef>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

export module platform.unix_socket;
import std;
export import platform.unique_fd;

export namespace platform::unix_stream {
    struct Address { ::sockaddr_un value{}; ::socklen_t size = 0; };
    inline auto address(std::string_view path) noexcept -> std::optional<Address> {
        Address result;
        if (path.size() < 2 || path.size() >= sizeof(result.value.sun_path) ||
            (path.front() != '/' && path.front() != '@') || path.find('\0') != path.npos) return {};
        result.value.sun_family = AF_UNIX;
        std::ranges::copy(path, result.value.sun_path);
        if (path.front() == '@') result.value.sun_path[0] = '\0';
        result.size = static_cast<::socklen_t>(offsetof(::sockaddr_un, sun_path) + path.size() + (path.front() == '/'));
        return result;
    }

    using Fd = platform::UniqueFd;

    inline auto error() noexcept -> std::error_code { return {errno, std::generic_category()}; }

    struct ListenerPath {
        Fd directory;
        std::string name;
        struct stat bound{};
        bool owned = false;

        auto close() noexcept -> void;
        ~ListenerPath();
        auto bind(int descriptor, std::string_view path) -> std::error_code;
    };
}

namespace platform::unix_stream::detail {
    auto bind_abstract(int descriptor, Address const& endpoint) noexcept -> std::error_code;
    auto anchor_path(int dir_fd, std::string_view name, Address const& fallback) -> std::optional<Address>;
    auto open_probe_socket() noexcept -> Fd;
    auto stage_path(int sub_fd, std::string_view parent, std::string_view stage_name) -> std::optional<Address>;
}
