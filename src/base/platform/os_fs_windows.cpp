module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <cstddef>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

module platform.os_fs;
import std;

namespace platform {
    namespace {
        auto windows_owner_only_sd(PSECURITY_DESCRIPTOR& out_sd) noexcept -> bool {
            return ::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &out_sd, nullptr) != 0;
        }

        struct LocalFreeGuard { HLOCAL ptr = nullptr; ~LocalFreeGuard() { if (ptr) ::LocalFree(ptr); } };
        struct WinHandleGuard {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~WinHandleGuard() { if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h); }
            auto reset() noexcept -> void { if (h != INVALID_HANDLE_VALUE && h != nullptr) { ::CloseHandle(h); h = INVALID_HANDLE_VALUE; } }
        };

        auto has_reparse_ancestor(std::filesystem::path const& dir) noexcept -> bool {
            std::filesystem::path acc;
            for (auto const& part : dir) {
                acc /= part;
                if (acc.empty()) continue;
                auto const& s = acc.native();
                if (s.size() == 2 && s[1] == L':') continue;
                if (s == L"\\" || s == L"/" || s == L"\\\\" || s == L"\\\\?\\" || s == L"\\\\.\\") continue;
                DWORD const attrs = ::GetFileAttributesW(acc.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return true;
            }
            return false;
        }

        auto final_dir_path(HANDLE dir_h, std::filesystem::path& out) -> bool {
            DWORD len = ::GetFinalPathNameByHandleW(dir_h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            if (len == 0 || len > 32768) return false;
            std::wstring buf(len, L'\0');
            DWORD got = ::GetFinalPathNameByHandleW(dir_h, buf.data(), len, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            if (got == 0 || got >= len) return false;
            buf.resize(got);
            out = std::filesystem::path(std::move(buf));
            return true;
        }

        auto apply_owner_dacl_handle(HANDLE h) noexcept -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!windows_owner_only_sd(sd)) return false;
            LocalFreeGuard guard{sd};
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            if (!::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) return false;
            return ::SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        }

        auto copy_existing_dacl_to_handle(std::filesystem::path const& dst_path, std::filesystem::path const& pinned_parent, HANDLE dst_tmp_h) -> std::expected<void, std::string> {
            WinHandleGuard dst_h{::CreateFileW(dst_path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (dst_h.h == INVALID_HANDLE_VALUE) {
                if (::GetLastError() == ERROR_FILE_NOT_FOUND) return {};
                return std::unexpected("cannot inspect destination permissions: " + dst_path.string());
            }
            BY_HANDLE_FILE_INFORMATION dinfo{};
            std::filesystem::path dst_final;
            if (!::GetFileInformationByHandle(dst_h.h, &dinfo) ||
                (dinfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
                !final_dir_path(dst_h.h, dst_final) || dst_final.parent_path() != pinned_parent)
                return std::unexpected("unsafe destination file: " + dst_path.string());
            PACL existing_dacl = nullptr;
            PSECURITY_DESCRIPTOR raw_sd = nullptr;
            if (::GetSecurityInfo(dst_h.h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, &existing_dacl, nullptr, &raw_sd) != ERROR_SUCCESS || !raw_sd)
                return std::unexpected("cannot read destination ACL: " + dst_path.string());
            LocalFreeGuard sd_guard{raw_sd};
            SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
            DWORD rev = 0;
            SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION;
            if (::GetSecurityDescriptorControl(raw_sd, &ctrl, &rev)) {
                si |= (ctrl & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION;
            }
            if (::SetSecurityInfo(dst_tmp_h, SE_FILE_OBJECT, si, nullptr, nullptr, existing_dacl, nullptr) != ERROR_SUCCESS)
                return std::unexpected("cannot preserve destination ACL: " + dst_path.string());
            return {};
        }

        auto windows_ticks_to_unix(std::uint64_t ticks) noexcept -> std::pair<std::int64_t, std::int64_t> {
            constexpr std::uint64_t kEpochOffsetTicks = 116444736000000000ULL;
            if (ticks <= kEpochOffsetTicks) return {0, 0};
            std::uint64_t const rel = ticks - kEpochOffsetTicks;
            return {static_cast<std::int64_t>(rel / 10000000ULL),
                    static_cast<std::int64_t>((rel % 10000000ULL) * 100ULL)};
        }
    }

    auto is_absolute_path(std::string_view path) noexcept -> bool {
        if (path.empty() || path.find('\0') != std::string_view::npos) return false;
        auto is_alpha = [](char c) noexcept { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); };
        if (path.size() >= 3 && is_alpha(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) return true;
        if (path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\")) return true;
        return path.size() >= 5 && path[0] == '\\' && path[1] == '\\' && path[2] != '\\';
    }

    auto stat_file(std::string_view path, bool follow_links) noexcept -> OsFileStat {
        OsFileStat out{};
        if (path.empty() || path.find('\0') != std::string_view::npos) return out;
        std::string path_str;
        try { path_str.assign(path); } catch (...) { return out; }
        DWORD const flags = FILE_ATTRIBUTE_NORMAL | (follow_links ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
        WinHandleGuard g{::CreateFileA(path_str.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, flags, nullptr)};
        if (g.h == INVALID_HANDLE_VALUE) return out;
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(g.h, &info)) return out;
        out.exists = true;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return out;
        if (!follow_links && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return out;
        auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        auto const mt = windows_ticks_to_unix(u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime));
        auto ct = mt;
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(g.h, FileBasicInfo, &basic, sizeof(basic)) && basic.ChangeTime.QuadPart > 0)
            ct = windows_ticks_to_unix(static_cast<std::uint64_t>(basic.ChangeTime.QuadPart));
        out.is_regular = true;
        out.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
        out.ino = u64(info.nFileIndexHigh, info.nFileIndexLow);
        out.size = u64(info.nFileSizeHigh, info.nFileSizeLow);
        out.mtime_sec = mt.first; out.mtime_nsec = mt.second;
        out.ctime_sec = ct.first; out.ctime_nsec = ct.second;
        return out;
    }

    auto ignore_sigpipe() noexcept -> bool { return true; }
    auto write_fd_signal_safe(int, std::uint8_t) noexcept -> void {}

    ProcessStopEvent::ProcessStopEvent() noexcept {
        try {
            auto name = L"Local\\nexus-stop-" + std::to_wstring(::GetCurrentProcessId());
            handle_ = ::CreateEventW(nullptr, TRUE, FALSE, name.c_str());
        } catch (...) { handle_ = nullptr; }
    }
    ProcessStopEvent::~ProcessStopEvent() { if (handle_) ::CloseHandle(static_cast<HANDLE>(handle_)); }
    auto ProcessStopEvent::signaled() const noexcept -> bool {
        return handle_ && ::WaitForSingleObject(static_cast<HANDLE>(handle_), 0) == WAIT_OBJECT_0;
    }

    auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) return std::unexpected("cannot create directory: " + ec.message());
        if (has_reparse_ancestor(dir)) return std::unexpected("unsafe directory path: " + dir.string());
        WinHandleGuard dir_h{::CreateFileW(dir.c_str(), FILE_READ_ATTRIBUTES | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        BY_HANDLE_FILE_INFORMATION info{};
        if (dir_h.h == INVALID_HANDLE_VALUE || !::GetFileInformationByHandle(dir_h.h, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return std::unexpected("unsafe directory path: " + dir.string());
        if (!apply_owner_dacl_handle(dir_h.h))
            return std::unexpected("cannot set private ACL on directory: " + dir.string());
        return {};
    }

    auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent, bool set_windows_owner_perms) -> std::expected<void, std::string> {
        static std::atomic<std::uint64_t> seq{0};
        std::error_code ec;
        auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::current_path(ec);
        if (ec || parent.empty()) return std::unexpected("invalid file path: " + path.string());
        if (canonicalize_parent) {
            std::filesystem::create_directories(parent, ec);
            if (ec) return std::unexpected("cannot create output directory: " + ec.message());
            parent = std::filesystem::weakly_canonical(parent, ec);
            if (ec) return std::unexpected("cannot canonicalize output directory: " + ec.message());
        } else if (has_reparse_ancestor(parent)) {
            return std::unexpected("unsafe parent directory: " + parent.string());
        }
        WinHandleGuard dir_h{::CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        BY_HANDLE_FILE_INFORMATION pinfo{};
        std::filesystem::path pinned_parent;
        if (dir_h.h == INVALID_HANDLE_VALUE || !::GetFileInformationByHandle(dir_h.h, &pinfo) ||
            (pinfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (pinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !final_dir_path(dir_h.h, pinned_parent))
            return std::unexpected("unsafe parent directory: " + parent.string());
        auto const target_name = path.filename().native();
        auto const base = path.filename().string();
        if (base.empty() || base == "." || base == ".." || target_name.empty() ||
            target_name.find(L'\\') != std::wstring::npos || target_name.find(L'/') != std::wstring::npos)
            return std::unexpected("invalid file path: " + path.string());

        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES sa{};
        LocalFreeGuard sd_guard;
        LPSECURITY_ATTRIBUTES psa = nullptr;
        if (set_windows_owner_perms) {
            if (!windows_owner_only_sd(sd)) return std::unexpected("cannot allocate Windows owner security descriptor");
            sd_guard.ptr = sd;
            sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
            psa = &sa;
        }
        auto const tmp = pinned_parent / std::format(".{}.tmp.{}.{}", base, ::GetCurrentProcessId(), seq.fetch_add(1, std::memory_order_relaxed));
        auto const dst = pinned_parent / path.filename();
        WinHandleGuard h{::CreateFileW(tmp.c_str(), GENERIC_WRITE | WRITE_DAC | DELETE, 0, psa, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        if (h.h == INVALID_HANDLE_VALUE) return std::unexpected("cannot create temporary file: " + path.string());
        auto cleanup_tmp = [&]() noexcept {
            if (h.h != INVALID_HANDLE_VALUE && h.h != nullptr) {
                FILE_DISPOSITION_INFO disp{TRUE};
                (void)::SetFileInformationByHandle(h.h, FileDispositionInfo, &disp, sizeof(disp));
                h.reset();
            }
        };
        BY_HANDLE_FILE_INFORMATION tinfo{};
        std::filesystem::path tmp_final;
        if (!::GetFileInformationByHandle(h.h, &tinfo) || (tinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !final_dir_path(h.h, tmp_final) || tmp_final.parent_path() != pinned_parent) {
            cleanup_tmp();
            return std::unexpected("unsafe temporary file: " + path.string());
        }
        for (std::size_t off = 0; off < data.size();) {
            DWORD const chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 20));
            DWORD written = 0;
            if (!::WriteFile(h.h, data.data() + off, chunk, &written, nullptr) || written == 0) {
                cleanup_tmp();
                return std::unexpected("failed writing file: " + path.string());
            }
            off += static_cast<std::size_t>(written);
        }
        if (!::FlushFileBuffers(h.h)) {
            cleanup_tmp();
            return std::unexpected("failed flushing file: " + path.string());
        }
        if (set_windows_owner_perms) {
            if (!apply_owner_dacl_handle(h.h)) {
                cleanup_tmp();
                return std::unexpected("cannot apply private ACL to file: " + path.string());
            }
        } else if (auto preserved = copy_existing_dacl_to_handle(dst, pinned_parent, h.h); !preserved) {
            cleanup_tmp();
            return std::unexpected(preserved.error());
        }
        std::vector<std::byte> rename_buf(offsetof(FILE_RENAME_INFO, FileName) + (target_name.size() + 1) * sizeof(wchar_t), std::byte{0});
        auto* rinfo = reinterpret_cast<FILE_RENAME_INFO*>(rename_buf.data());
        rinfo->RootDirectory = nullptr;
        rinfo->FileNameLength = static_cast<DWORD>(target_name.size() * sizeof(wchar_t));
        std::ranges::copy(target_name, rinfo->FileName);
        DWORD const rename_bytes = static_cast<DWORD>(rename_buf.size());
        bool renamed = false;
#if defined(FILE_RENAME_FLAG_REPLACE_IF_EXISTS) && defined(FILE_RENAME_FLAG_POSIX_SEMANTICS)
        if constexpr (requires { FileRenameInfoEx; rinfo->Flags; }) {
            rinfo->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
            renamed = ::SetFileInformationByHandle(h.h, FileRenameInfoEx, rinfo, rename_bytes) != 0;
            if (!renamed) {
                DWORD const err = ::GetLastError();
                if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_SUPPORTED || err == ERROR_INVALID_FUNCTION) {
                    rinfo->Flags = 0;
                    rinfo->ReplaceIfExists = TRUE;
                    renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
                }
            }
        } else {
            rinfo->ReplaceIfExists = TRUE;
            renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
        }
#else
        rinfo->ReplaceIfExists = TRUE;
        renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
#endif
        if (!renamed) {
            cleanup_tmp();
            return std::unexpected("failed replacing file: " + path.string());
        }
        h.reset();
        return {};
    }

    auto sync_native_handle(std::uintptr_t handle) noexcept -> int {
        HANDLE h = reinterpret_cast<HANDLE>(handle);
        if (!h || h == INVALID_HANDLE_VALUE) { ::SetLastError(ERROR_INVALID_HANDLE); return -1; }
        if (::FlushFileBuffers(h)) return 0;
        DWORD const err = ::GetLastError();
        BY_HANDLE_FILE_INFORMATION info{};
        bool const is_dir = ::GetFileInformationByHandle(h, &info) != 0 && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (classify_windows_flush_result(false, is_dir, static_cast<std::uint32_t>(err))) return 0;
        ::SetLastError(err);
        return -1;
    }

    auto atomic_replace_path(std::filesystem::path const& source, std::filesystem::path const& destination) -> std::error_code {
        if (source.empty() || destination.empty()) return std::make_error_code(std::errc::invalid_argument);
        if (::MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return {};
        return {static_cast<int>(::GetLastError()), std::system_category()};
    }

    auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept -> std::expected<bool, std::error_code> {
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
