module;
#include <fcntl.h>
#include <sys/socket.h>

module platform.unix_socket;
import std;

namespace platform::unix_stream::detail {
    auto bind_abstract(int, Address const&) noexcept -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }

    auto anchor_path(int, std::string_view, Address const& fallback) -> std::optional<Address> {
        return fallback;
    }

    auto open_probe_socket() noexcept -> Fd {
        Fd probe(::socket(AF_UNIX, SOCK_STREAM, 0));
        if (probe) {
            (void)::fcntl(probe.get(), F_SETFL, O_NONBLOCK);
            (void)::fcntl(probe.get(), F_SETFD, FD_CLOEXEC);
        }
        return probe;
    }

    auto stage_path(int, std::string_view parent, std::string_view stage_name) -> std::optional<Address> {
        return address(std::format("{}/{}/s", parent, stage_name));
    }
}
