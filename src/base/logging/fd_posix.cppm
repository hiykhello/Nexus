export module logging.fd;
import std;
import logging.sink;
export import platform.unique_fd;

namespace logging {
    export using FileDescriptor = platform::UniqueFd;

    export auto system_error(int error) noexcept -> std::error_code {
        return {error, std::generic_category()};
    }

    export auto write_lines(int fd, std::span<SinkRecord const> lines) noexcept -> SinkResult;

    namespace detail {
        auto consume_pending_sigpipe() noexcept -> void;
    }
}
