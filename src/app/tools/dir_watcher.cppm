// Portable OS-dispatched directory change watcher (Linux inotify, no-op elsewhere).
export module cli.dir_watcher;
import std;

export namespace cli {
    class DirWatcher {
        int fd_ = -1;
    public:
        DirWatcher() noexcept = default;
        ~DirWatcher();
        DirWatcher(DirWatcher const&) = delete;
        auto operator=(DirWatcher const&) -> DirWatcher& = delete;
        DirWatcher(DirWatcher&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
        auto operator=(DirWatcher&& other) noexcept -> DirWatcher& {
            if (this != &other) {
                close();
                fd_ = std::exchange(other.fd_, -1);
            }
            return *this;
        }

        auto open_for_files(std::span<std::string const> file_paths) -> bool;
        [[nodiscard]] auto active() const noexcept -> bool { return fd_ >= 0; }
        auto wait_and_drain(long long timeout_ms) noexcept -> bool;
        auto close() noexcept -> void;
    };
}
