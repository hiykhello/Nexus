module;
#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>

module cli.dir_watcher;
import std;

namespace cli {
    DirWatcher::~DirWatcher() { close(); }

    auto DirWatcher::open_for_files(std::span<std::string const> file_paths) -> bool {
        close();
        fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd_ < 0) return false;
        std::vector<std::string> dirs;
        dirs.reserve(file_paths.size());
        for (auto const& p : file_paths) {
            auto dir = std::filesystem::path(p).parent_path().string();
            if (dir.empty()) dir = ".";
            dirs.push_back(std::move(dir));
        }
        std::ranges::sort(dirs);
        dirs.erase(std::unique(dirs.begin(), dirs.end()), dirs.end());
        for (auto const& dir : dirs) {
            (void)::inotify_add_watch(fd_, dir.c_str(),
                IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB | IN_MODIFY);
        }
        return true;
    }

    auto DirWatcher::wait_and_drain(long long timeout_ms) noexcept -> bool {
        if (fd_ < 0) return false;
        auto const slice = std::min<long long>(timeout_ms, 200);
        pollfd pfd{fd_, POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(std::max<long long>(slice, 10))) > 0 && (pfd.revents & POLLIN)) {
            alignas(inotify_event) std::array<char, 2048> drain{};
            while (::read(fd_, drain.data(), drain.size()) > 0) {}
        }
        return true;
    }

    auto DirWatcher::close() noexcept -> void {
        if (fd_ >= 0) {
            ::close(std::exchange(fd_, -1));
        }
    }
}
