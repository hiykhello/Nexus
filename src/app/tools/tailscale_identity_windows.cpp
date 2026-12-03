module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module cli.tailscale_identity;
import std;
import crypto;

namespace cli::tailscale_identity {
    namespace {
        constexpr std::array<std::uint8_t, 8> magic{'N', 'X', 'T', 'A', 'I', 'L', 1, 0};
        using Record = std::array<std::uint8_t, 72>;

        struct WinHandle {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~WinHandle() { if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h); }
        };

        auto to_wide(std::wstring& out, std::string_view utf8) -> bool {
            if (utf8.empty()) return false;
            int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (n <= 0) return false;
            out.resize(static_cast<std::size_t>(n));
            return ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), n) == n;
        }

        auto load_record(std::wstring const& path, Record& record) -> std::expected<bool, std::string> {
            WinHandle f{::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (f.h == INVALID_HANDLE_VALUE) {
                if (::GetLastError() == ERROR_FILE_NOT_FOUND) return false;
                return std::unexpected("cannot open Tailscale identity");
            }
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(f.h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                info.nFileSizeHigh != 0 || info.nFileSizeLow != record.size())
                return std::unexpected("invalid Tailscale identity permissions or size");
            DWORD got = 0;
            if (!::ReadFile(f.h, record.data(), static_cast<DWORD>(record.size()), &got, nullptr) ||
                got != record.size() || !std::ranges::equal(std::span(record).first(magic.size()), magic))
                return std::unexpected("invalid Tailscale identity record");
            return true;
        }

        auto store_record(std::wstring const& dir, std::wstring const& final_path, Record const& record) -> bool {
            std::wstring tmp = dir + L"\\.identity-new";
            WinHandle f{::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
            if (f.h == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            bool ok = ::WriteFile(f.h, record.data(), static_cast<DWORD>(record.size()), &written, nullptr) &&
                written == record.size() && ::FlushFileBuffers(f.h);
            ::CloseHandle(std::exchange(f.h, INVALID_HANDLE_VALUE));
            if (ok && ::MoveFileExW(tmp.c_str(), final_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                return true;
            ::DeleteFileW(tmp.c_str());
            return false;
        }
    }

    Keys::Keys(Keys&& other) noexcept
        : machine(std::move(other.machine)), node(std::move(other.node)), handle(std::exchange(other.handle, -1)) {}
    Keys::~Keys() {
        if (handle != -1 && handle != 0) ::CloseHandle(reinterpret_cast<HANDLE>(handle));
    }

    auto load(std::string_view state_dir, bool ephemeral, bool check) -> std::expected<Keys, std::string> {
        Keys keys;
        Record record{};
        struct Wipe { Record& bytes; ~Wipe() { crypto::cleanse(bytes); } } wipe{record};
        bool existing = false;
        std::wstring dir_w, id_w;
        if (!ephemeral) {
            if (!to_wide(dir_w, state_dir)) return std::unexpected("invalid Tailscale state-dir");
            DWORD attrs = ::GetFileAttributesW(dir_w.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
                return std::unexpected("cannot open Tailscale state-dir");
            std::wstring lock_w = dir_w + L"\\.identity.lock";
            DWORD share = check ? (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) : 0;
            HANDLE lk = ::CreateFileW(lock_w.c_str(), GENERIC_READ | GENERIC_WRITE, share, nullptr,
                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (lk == INVALID_HANDLE_VALUE) return std::unexpected("Tailscale state-dir is locked");
            keys.handle = reinterpret_cast<std::intptr_t>(lk);
            id_w = dir_w + L"\\identity";
            auto loaded = load_record(id_w, record);
            if (!loaded) return std::unexpected(loaded.error());
            existing = *loaded;
        }
        if (!existing) {
            if (check) return keys;
            std::ranges::copy(magic, record.begin());
            if (!crypto::random_bytes(std::span(record).subspan(magic.size())))
                return std::unexpected("cannot generate Tailscale identity");
            if (!ephemeral && !store_record(dir_w, id_w, record))
                return std::unexpected("cannot persist Tailscale identity");
        }
        auto payload = std::span(record).subspan(magic.size());
        auto nonzero = [](auto bytes) { return std::ranges::any_of(bytes, [](auto byte) { return byte != 0; }); };
        if (!nonzero(payload.first(32)) || !nonzero(payload.last(32)) ||
            crypto::constant_time_equal(payload.first(32), payload.last(32)))
            return std::unexpected("invalid Tailscale identity keys");
        std::ranges::copy(payload.first(32), keys.machine.writable().begin());
        std::ranges::copy(payload.last(32), keys.node.writable().begin());
        return keys;
    }
}
