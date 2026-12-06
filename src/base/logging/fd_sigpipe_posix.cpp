module;
#include <signal.h>

module logging.fd;

namespace logging::detail {
    auto consume_pending_sigpipe() noexcept -> void {
        sigset_t set{};
        sigemptyset(&set);
        sigaddset(&set, SIGPIPE);
        sigset_t pending{};
        if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
            int signo = 0;
            (void)sigwait(&set, &signo);
        }
    }
}
