module;
#include <fcntl.h>
#include <sys/eventfd.h>
#include <unistd.h>

module relay.endpoints.owner;
import std;
import relay.endpoints.process_signals;

namespace endpoint::owner_detail {
    auto open_eventfd() noexcept -> int {
        return ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    }

    SignalWakePipe::SignalWakePipe() noexcept {
        process::SignalMask mask;
        if (!mask.active()) return;
        int fds[2]{-1, -1};
        if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return;
        reg_.emplace(fds[1]);
        if (!reg_->active()) {
            reg_.reset();
            ::close(fds[0]);
            ::close(fds[1]);
            return;
        }
        rd_ = fds[0];
        wr_ = fds[1];
    }

    SignalWakePipe::~SignalWakePipe() {
        { process::SignalMask mask; reg_.reset(); }
        if (rd_ >= 0) ::close(rd_);
        if (wr_ >= 0) ::close(wr_);
    }

    auto SignalWakePipe::drain() const noexcept -> void {
        if (rd_ < 0) return;
        std::array<char, 64> buf{};
        while (::read(rd_, buf.data(), buf.size()) > 0) {}
    }
}
