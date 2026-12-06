module;
#include <string_view>
#include <system_error>
#if BOOST_COROSIO_HAVE_LIBURING
#include <cerrno>
#include <cstdlib>
#include <linux/io_uring.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

module corosio;

namespace corosio {
    auto set_listener_address_reuse(tcp_acceptor& acc) noexcept -> std::error_code {
        return acc.set_option(socket_option::reuse_address(true));
    }

    auto should_use_uring() noexcept -> bool {
#if BOOST_COROSIO_HAVE_LIBURING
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
        return should_use_uring() ? std::string_view("io_uring") : std::string_view("epoll");
    }
}
