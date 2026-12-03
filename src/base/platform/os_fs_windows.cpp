module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module platform.os_fs;
import std;

namespace platform {
    auto stat_file(std::string_view path, bool follow_links) noexcept -> OsFileStat {
        OsFileStat out{};
        if (path.empty() || path.find('\0') != std::string_view::npos) return out;
        std::string path_str;
        try { path_str.assign(path); } catch (...) { return out; }
        DWORD const flags = FILE_ATTRIBUTE_NORMAL | (follow_links ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
        HANDLE h = ::CreateFileA(path_str.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, flags, nullptr);
        if (h == INVALID_HANDLE_VALUE) return out;
        struct HandleGuard { HANDLE h; ~HandleGuard() { ::CloseHandle(h); } } g{h};
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h, &info)) return out;
        out.exists = true;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return out;
        if (!follow_links && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return out;
        auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        auto const mtime = static_cast<std::int64_t>(u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime));
        auto ctime = mtime;
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic)))
            ctime = static_cast<std::int64_t>(basic.ChangeTime.QuadPart);
        out.is_regular = true;
        out.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
        out.ino = u64(info.nFileIndexHigh, info.nFileIndexLow);
        out.size = u64(info.nFileSizeHigh, info.nFileSizeLow);
        out.mtime_sec = mtime;
        out.mtime_nsec = 0;
        out.ctime_sec = ctime;
        out.ctime_nsec = 0;
        return out;
    }

    auto ignore_sigpipe() noexcept -> bool { return true; }
    auto write_fd_signal_safe(int, std::uint8_t) noexcept -> void {}

    ProcessStopEvent::ProcessStopEvent() noexcept {
        try {
            auto name = L"Local\\nexus-stop-" + std::to_wstring(::GetCurrentProcessId());
            handle_ = ::CreateEventW(nullptr, TRUE, FALSE, name.c_str());
        } catch (...) {
            handle_ = nullptr;
        }
    }

    ProcessStopEvent::~ProcessStopEvent() {
        if (handle_) ::CloseHandle(static_cast<HANDLE>(handle_));
    }

    auto ProcessStopEvent::signaled() const noexcept -> bool {
        return handle_ && ::WaitForSingleObject(static_cast<HANDLE>(handle_), 0) == WAIT_OBJECT_0;
    }

    auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) return std::unexpected("cannot create directory: " + ec.message());
        std::filesystem::permissions(dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
        return {};
    }

    auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent, bool set_windows_owner_perms) -> std::expected<void, std::string> {
        if (canonicalize_parent && path.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(path.parent_path(), ec);
            if (ec) return std::unexpected("cannot create output directory: " + ec.message());
        }
        std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!out) return std::unexpected("cannot write file: " + path.string());
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.close();
        if (!out) return std::unexpected("failed flushing file: " + path.string());
        if (set_windows_owner_perms) {
            std::error_code ec;
            std::filesystem::permissions(path,
                std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                std::filesystem::perm_options::replace, ec);
        }
        return {};
    }

    auto sync_native_handle(std::uintptr_t handle) noexcept -> int {
        HANDLE h = reinterpret_cast<HANDLE>(handle);
        if (!h || h == INVALID_HANDLE_VALUE) {
            ::SetLastError(ERROR_INVALID_HANDLE);
            return -1;
        }
        if (::FlushFileBuffers(h)) return 0;
        DWORD const err = ::GetLastError();
        BY_HANDLE_FILE_INFORMATION info{};
        bool const is_dir = ::GetFileInformationByHandle(h, &info) != 0 &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (classify_windows_flush_result(false, is_dir, static_cast<std::uint32_t>(err))) return 0;
        ::SetLastError(err);
        return -1;
    }

    auto atomic_replace_path(std::filesystem::path const& source,
        std::filesystem::path const& destination) -> std::error_code {
        if (source.empty() || destination.empty()) return std::make_error_code(std::errc::invalid_argument);
        if (::MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return {};
        return {static_cast<int>(::GetLastError()), std::system_category()};
    }

    auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept
        -> std::expected<bool, std::error_code> {
        if (path.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        DWORD attrs = ::GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD err = ::GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return false;
            return std::unexpected(std::error_code{static_cast<int>(err), std::system_category()});
        }
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
}
