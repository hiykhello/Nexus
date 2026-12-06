module;
#include <cerrno>
#include <ctime>
#include <signal.h>

module logging.fd;

namespace logging::detail {
    auto consume_pending_sigpipe() noexcept -> void {
        sigset_t set{};
        sigemptyset(&set);
        sigaddset(&set, SIGPIPE);
        timespec now{};
        while (sigtimedwait(&set, nullptr, &now) < 0 && errno == EINTR) {}
    }
}
