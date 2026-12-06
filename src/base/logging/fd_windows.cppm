export module logging.fd;
import std;
import logging.sink;

namespace logging {
    export class FileDescriptor {
        void* handle_;
    public:
        explicit FileDescriptor(void* handle = nullptr) noexcept : handle_(handle) {}
        FileDescriptor(FileDescriptor&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
        auto operator=(this FileDescriptor& self, FileDescriptor&& other) noexcept -> FileDescriptor& {
            std::swap(self.handle_, other.handle_);
            return self;
        }
        ~FileDescriptor();
        auto get(this FileDescriptor const& self) noexcept -> void* { return self.handle_; }
        auto release(this FileDescriptor& self) noexcept -> void* { return std::exchange(self.handle_, nullptr); }
        auto reset(this FileDescriptor& self, void* next = nullptr) noexcept -> void;
    };

    export auto system_error(int error) noexcept -> std::error_code {
        return {error, std::system_category()};
    }

    export auto write_lines(void* handle, std::span<SinkRecord const> lines) noexcept -> SinkResult;
}
