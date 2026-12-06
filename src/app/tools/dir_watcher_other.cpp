module cli.dir_watcher;
import std;

namespace cli {
    DirWatcher::~DirWatcher() = default;
    auto DirWatcher::open_for_files(std::span<std::string const>) -> bool { return false; }
    auto DirWatcher::wait_and_drain(long long) noexcept -> bool { return false; }
    auto DirWatcher::close() noexcept -> void {}
}
