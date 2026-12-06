module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module logging.fd;
import std;
import logging.sink;

namespace logging {
    namespace {
        auto close_handle(void* h) noexcept -> void {
            if (h && h != INVALID_HANDLE_VALUE) ::CloseHandle(static_cast<HANDLE>(h));
        }

        auto write_all(void* handle, char const* data, std::size_t size) noexcept -> DWORD {
            HANDLE h = static_cast<HANDLE>(handle);
            while (size > 0) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(size, 1u << 20));
                DWORD wrote = 0;
                if (!::WriteFile(h, data, chunk, &wrote, nullptr)) return ::GetLastError();
                if (wrote == 0) return ERROR_WRITE_FAULT;
                data += wrote;
                size -= wrote;
            }
            return ERROR_SUCCESS;
        }
    }

    FileDescriptor::~FileDescriptor() { close_handle(handle_); }

    auto FileDescriptor::reset(this FileDescriptor& self, void* next) noexcept -> void {
        close_handle(std::exchange(self.handle_, next));
    }

    auto write_lines(void* handle, std::span<SinkRecord const> lines) noexcept -> SinkResult {
        for (auto const& record : lines) {
            if (record.line.empty()) continue;
            if (DWORD err = write_all(handle, record.line.data(), record.line.size()); err != ERROR_SUCCESS)
                return std::unexpected(system_error(static_cast<int>(err)));
        }
        return {};
    }
}
