module;
#include <coroutine>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>
#if defined(__linux__) && BOOST_COROSIO_HAVE_LIBURING
#include <cerrno>
#include <cstdlib>
#include <linux/io_uring.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

module corosio;
import capy;

namespace corosio {
    auto should_use_uring() noexcept -> bool {
#if defined(__linux__) && BOOST_COROSIO_HAVE_LIBURING
        static bool const enabled = []() noexcept -> bool {
            if (char const* env = std::getenv("NEXUS_IO_BACKEND"); env && env[0] != '\0') {
                std::string_view const mode(env);
                if (mode == "epoll") return false;
                if (mode == "io_uring" || mode == "uring") return true;
            }
#if defined(SYS_io_uring_setup)
            struct io_uring_params params{};
            long fd = -1;
            do {
                params = {};
                fd = ::syscall(SYS_io_uring_setup, 1u, &params);
            } while (fd < 0 && errno == EINTR);
            if (fd >= 0) {
                ::close(static_cast<int>(fd));
                return true;
            }
            int const err = errno;
            if (err == ENOSYS || err == EPERM || err == EACCES || err == EINVAL) return false;
            return true;
#else
            return false;
#endif
        }();
        return enabled;
#else
        return false;
#endif
    }

    auto runtime_backend_name() noexcept -> std::string_view {
#if defined(__APPLE__) || defined(__FreeBSD__)
        return "kqueue";
#elif defined(_WIN32)
        return "iocp";
#elif defined(__linux__)
        return should_use_uring() ? std::string_view("io_uring") : std::string_view("epoll");
#else
        return "unknown";
#endif
    }

    auto connect_candidates(tcp_socket& socket, std::vector<endpoint> endpoints)
        -> connect_task {
        auto result = co_await connect(socket, std::move(endpoints));
        // Keep the ownership contract stable for callers: a failed or
        // canceled candidate sequence never leaves its last socket open.
        if (std::get<0>(result)) socket.close();
        co_return result;
    }
}
