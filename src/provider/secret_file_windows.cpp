// Windows hardened secret file writer (CREATE_NEW, random temp name, owner-only DACL,
// FILE_FLAG_OPEN_REPARSE_POINT reparse rejection, atomic MoveFileExW replace).
module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

module provider.secret_file;
import std;
import crypto;
import encoding.hex;
import platform.os_fs;

namespace provider {
    namespace {
        struct WinHandle {
            HANDLE value = INVALID_HANDLE_VALUE;
            explicit WinHandle(HANDLE h = INVALID_HANDLE_VALUE) noexcept : value(h) {}
            WinHandle(WinHandle const&) = delete;
            auto operator=(WinHandle const&) -> WinHandle& = delete;
            ~WinHandle() { if (value != INVALID_HANDLE_VALUE && value != nullptr) ::CloseHandle(value); }
            auto close_checked() noexcept -> bool {
                HANDLE h = std::exchange(value, INVALID_HANDLE_VALUE);
                return h == INVALID_HANDLE_VALUE || h == nullptr || ::CloseHandle(h) != 0;
            }
        };

        struct LocalMemGuard {
            HLOCAL ptr = nullptr;
            explicit LocalMemGuard(HLOCAL p = nullptr) noexcept : ptr(p) {}
            LocalMemGuard(LocalMemGuard const&) = delete;
            auto operator=(LocalMemGuard const&) -> LocalMemGuard& = delete;
            ~LocalMemGuard() { if (ptr) ::LocalFree(ptr); }
        };

        struct OwnerSecurity {
            std::vector<std::byte> user_token_buf;
            PSID user_sid = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            OwnerSecurity() = default;
            OwnerSecurity(OwnerSecurity const&) = delete;
            auto operator=(OwnerSecurity const&) -> OwnerSecurity& = delete;
            OwnerSecurity(OwnerSecurity&& o) noexcept
                : user_token_buf(std::move(o.user_token_buf)),
                  user_sid(std::exchange(o.user_sid, nullptr)),
                  sd(std::exchange(o.sd, nullptr)) {}
            ~OwnerSecurity() { if (sd) ::LocalFree(sd); }
        };

        auto build_owner_security() -> std::expected<OwnerSecurity, std::string> {
            OwnerSecurity out{};
            HANDLE raw_tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok))
                return std::unexpected("cannot query process token for secret DACL");
            WinHandle tok(raw_tok);
            DWORD need = 0;
            (void)::GetTokenInformation(tok.value, TokenUser, nullptr, 0, &need);
            if (!need || need > 65536) return std::unexpected("invalid process token user size");
            out.user_token_buf.resize(need);
            if (!::GetTokenInformation(tok.value, TokenUser, out.user_token_buf.data(), need, &need))
                return std::unexpected("cannot read process token user SID");
            out.user_sid = reinterpret_cast<TOKEN_USER const*>(out.user_token_buf.data())->User.Sid;
            if (!out.user_sid || !::IsValidSid(out.user_sid))
                return std::unexpected("invalid process owner SID");

            LPWSTR sid_str = nullptr;
            if (!::ConvertSidToStringSidW(out.user_sid, &sid_str) || !sid_str)
                return std::unexpected("cannot format owner SID for secret DACL");
            LocalMemGuard sid_guard(sid_str);

            std::wstring sddl = L"D:P(A;;GA;;;";
            sddl.append(sid_str);
            sddl.push_back(L')');
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &out.sd, nullptr) || !out.sd) {
                return std::unexpected("cannot construct owner-only secret security descriptor");
            }
            return out;
        }

        auto is_regular_non_reparse(HANDLE h) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            return ::GetFileInformationByHandle(h, &info) != 0 &&
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
        }

        auto is_private_owned_handle(HANDLE h, PSID cur_user) noexcept -> bool {
            if (!is_regular_non_reparse(h) || !cur_user || !::IsValidSid(cur_user)) return false;
            PSID owner_sid = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &owner_sid, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS)
                return false;
            LocalMemGuard sd_guard(sd);
            if (!owner_sid || !::IsValidSid(owner_sid) || !::EqualSid(owner_sid, cur_user) || !dacl)
                return false;

            std::array<std::byte, SECURITY_MAX_SID_SIZE> sys_buf{}, adm_buf{};
            DWORD sys_sz = static_cast<DWORD>(sys_buf.size()), adm_sz = static_cast<DWORD>(adm_buf.size());
            bool has_sys = ::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_buf.data(), &sys_sz) != 0;
            bool has_adm = ::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_buf.data(), &adm_sz) != 0;
            ACL_SIZE_INFORMATION info{};
            if (!::GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) return false;
            for (DWORD i = 0; i < info.AceCount; ++i) {
                LPVOID raw_ace = nullptr;
                if (!::GetAce(dacl, i, &raw_ace) || !raw_ace) return false;
                auto const* hdr = static_cast<ACE_HEADER const*>(raw_ace);
                if (hdr->AceType == ACCESS_DENIED_ACE_TYPE || hdr->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE) continue;
                if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
                auto const* ace = static_cast<ACCESS_ALLOWED_ACE const*>(raw_ace);
                auto sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
                if (!sid || !::IsValidSid(sid)) return false;
                bool ok = ::EqualSid(sid, cur_user) ||
                          (has_sys && ::EqualSid(sid, sys_buf.data())) ||
                          (has_adm && ::EqualSid(sid, adm_buf.data()));
                if (!ok) return false;
            }
            return true;
        }

        auto ensure_safe_secrets_dir(std::filesystem::path const& dir, OwnerSecurity const& sec)
            -> std::expected<void, std::string> {
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            if (ec) return std::unexpected("cannot create secrets-dir: " + ec.message());
            if (auto sym = platform::is_reparse_or_symlink(dir); !sym || *sym)
                return std::unexpected("refusing to use reparse-point secrets-dir: " + dir.string());
            WinHandle dh(::CreateFileW(dir.c_str(), READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (dh.value == INVALID_HANDLE_VALUE)
                return std::unexpected("cannot open secrets-dir safely: " + dir.string());
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(dh.value, &info) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return std::unexpected("unsafe secrets-dir attributes: " + dir.string());
            PSID owner_sid = nullptr;
            PSECURITY_DESCRIPTOR cur_sd = nullptr;
            if (::GetSecurityInfo(dh.value, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                    &owner_sid, nullptr, nullptr, nullptr, &cur_sd) != ERROR_SUCCESS)
                return std::unexpected("cannot inspect secrets-dir owner: " + dir.string());
            LocalMemGuard sd_guard(cur_sd);
            if (!owner_sid || !::IsValidSid(owner_sid) || !::EqualSid(owner_sid, sec.user_sid))
                return std::unexpected("unsafe secrets-dir ownership: " + dir.string());
            BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
            PACL owner_dacl = nullptr;
            if (::GetSecurityDescriptorDacl(sec.sd, &dacl_present, &owner_dacl, &dacl_defaulted) &&
                dacl_present && owner_dacl) {
                if (::SetSecurityInfo(dh.value, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, owner_dacl, nullptr) != ERROR_SUCCESS)
                    return std::unexpected("cannot apply owner-only DACL to secrets-dir: " + dir.string());
            }
            return {};
        }

        auto make_unique_temp_path(std::filesystem::path const& dir, std::string_view base)
            -> std::expected<std::filesystem::path, std::string> {
            static std::atomic<std::uint64_t> seq{0};
            std::array<std::uint8_t, 12> rnd{};
            if (!crypto::random_bytes(rnd))
                return std::unexpected("random_bytes failed for secret temp filename");
            auto tmp_name = std::format(".{}.tmp.{}.{}.{}", base,
                static_cast<std::uint64_t>(::GetCurrentProcessId()),
                seq.fetch_add(1, std::memory_order_relaxed),
                encoding::hex_encode(rnd));
            return dir / std::filesystem::path(std::u8string_view(
                reinterpret_cast<char8_t const*>(tmp_name.data()), tmp_name.size()));
        }

        auto write_temp_secret_file(std::filesystem::path const& dir, std::string_view filename,
                                    std::string_view content, std::string_view display_path,
                                    OwnerSecurity const& sec) -> std::expected<std::filesystem::path, std::string> {
            auto tmp_r = make_unique_temp_path(dir, filename);
            if (!tmp_r) return std::unexpected(tmp_r.error());
            auto const& tmp = *tmp_r;
            SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sec.sd, FALSE};
            WinHandle file(::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (file.value == INVALID_HANDLE_VALUE)
                return std::unexpected("cannot create secret file: " + std::string(display_path));
            auto drop = [&] {
                file.close_checked();
                ::DeleteFileW(tmp.c_str());
            };
            if (!is_regular_non_reparse(file.value)) {
                drop();
                return std::unexpected("refusing to write reparse-point secret file: " + std::string(display_path));
            }
            std::size_t written = 0;
            while (written < content.size()) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - written, 0x7fffffff));
                DWORD n = 0;
                if (!::WriteFile(file.value, content.data() + written, chunk, &n, nullptr) || n == 0) {
                    drop();
                    return std::unexpected("cannot write secret file: " + std::string(display_path));
                }
                written += n;
            }
            if (platform::sync_native_handle(reinterpret_cast<std::uintptr_t>(file.value)) < 0) {
                drop();
                return std::unexpected("cannot flush secret file: " + std::string(display_path));
            }
            if (!file.close_checked()) {
                ::DeleteFileW(tmp.c_str());
                return std::unexpected("cannot close secret file: " + std::string(display_path));
            }
            return tmp;
        }

        auto check_target_not_reparse(std::filesystem::path const& final_p, std::string_view display_path)
            -> std::expected<bool, std::string> {
            DWORD attrs = ::GetFileAttributesW(final_p.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                DWORD err = ::GetLastError();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return false;
                return std::unexpected("cannot inspect secret target path: " + std::string(display_path));
            }
            if ((attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
                return std::unexpected("refusing to replace reparse-point or directory secret path: " + std::string(display_path));
            return true;
        }

        auto existing_secret_matches(std::filesystem::path const& full_path, std::string_view content,
                                     PSID cur_user) -> bool {
            if (auto sym = platform::is_reparse_or_symlink(full_path); !sym || *sym) return false;
            WinHandle in(::CreateFileW(full_path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (in.value == INVALID_HANDLE_VALUE) return false;
            if (!is_private_owned_handle(in.value, cur_user)) return false;
            LARGE_INTEGER sz{};
            if (!::GetFileSizeEx(in.value, &sz) || sz.QuadPart < 0 ||
                static_cast<std::uint64_t>(sz.QuadPart) != content.size())
                return false;
            std::string existing(content.size(), '\0');
            std::size_t off = 0;
            while (off < existing.size()) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(existing.size() - off, 0x7fffffff));
                DWORD n = 0;
                if (!::ReadFile(in.value, existing.data() + off, chunk, &n, nullptr) || n == 0) return false;
                off += n;
            }
            return existing == content;
        }
    }

    auto is_host_absolute_path(std::string_view path) noexcept -> bool {
        return is_windows_absolute_path(path) || is_posix_absolute_path(path);
    }

    auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string> {
        if (items.empty()) return {};
        auto sec_r = build_owner_security();
        if (!sec_r) return std::unexpected(sec_r.error());
        if (auto ok = ensure_safe_secrets_dir(dir, *sec_r); !ok) return ok;

        std::vector<std::pair<std::filesystem::path, std::filesystem::path>> temps;
        temps.reserve(items.size());
        auto cleanup_temps = [&](std::size_t from = 0) noexcept {
            for (std::size_t i = from; i < temps.size(); ++i) ::DeleteFileW(temps[i].first.c_str());
        };
        for (auto const& item : items) {
            if (item.filename.empty() || item.filename.contains('/') || item.filename.contains('\\') || item.filename.contains('\0')) {
                cleanup_temps();
                return std::unexpected("invalid secret filename: " + item.display_path);
            }
            auto final_p = dir / std::filesystem::path(std::u8string_view(
                reinterpret_cast<char8_t const*>(item.filename.data()), item.filename.size()));
            if (auto tgt = check_target_not_reparse(final_p, item.display_path); !tgt) {
                cleanup_temps();
                return std::unexpected(tgt.error());
            }
            auto tmp = write_temp_secret_file(dir, item.filename, item.content, item.display_path, *sec_r);
            if (!tmp) {
                cleanup_temps();
                return std::unexpected(tmp.error());
            }
            temps.emplace_back(std::move(*tmp), std::move(final_p));
        }
        for (std::size_t i = 0; i < temps.size(); ++i) {
            if (auto tgt = check_target_not_reparse(temps[i].second, items[i].display_path); !tgt) {
                cleanup_temps(i);
                return std::unexpected(tgt.error());
            }
            if (!::MoveFileExW(temps[i].first.c_str(), temps[i].second.c_str(),
                               MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                cleanup_temps(i);
                return std::unexpected("cannot install secret file: " + items[i].display_path);
            }
        }
        return {};
    }

    auto write_secret_file_memoized(
        std::filesystem::path const& dir,
        std::string_view filename,
        std::string_view content) -> std::expected<WriteSecretResult, std::string> {
        if (filename.empty() || filename.contains('/') || filename.contains('\\') || filename.contains('\0'))
            return std::unexpected("invalid secret filename");
        auto sec_r = build_owner_security();
        if (!sec_r) return std::unexpected(sec_r.error());
        if (auto ok = ensure_safe_secrets_dir(dir, *sec_r); !ok) return std::unexpected(ok.error());

        auto full_path = dir / std::filesystem::path(std::u8string_view(
            reinterpret_cast<char8_t const*>(filename.data()), filename.size()));
        auto display = full_path.string();
        if (existing_secret_matches(full_path, content, sec_r->user_sid))
            return WriteSecretResult{.created = false};

        auto existed_r = check_target_not_reparse(full_path, display);
        if (!existed_r) return std::unexpected(existed_r.error());
        auto tmp = write_temp_secret_file(dir, filename, content, display, *sec_r);
        if (!tmp) return std::unexpected(tmp.error());
        if (auto tgt = check_target_not_reparse(full_path, display); !tgt) {
            ::DeleteFileW(tmp->c_str());
            return std::unexpected(tgt.error());
        }
        if (!::MoveFileExW(tmp->c_str(), full_path.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            ::DeleteFileW(tmp->c_str());
            return std::unexpected("cannot install secret file: " + display);
        }
        return WriteSecretResult{.created = !*existed_r};
    }
}
