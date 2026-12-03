// POSIX hardened secret file writer (O_CREAT|O_EXCL 0600 + O_NOFOLLOW + atomic renameat).
module;
#include <cerrno>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

module provider.secret_file;
import std;
import crypto;
import encoding.hex;

namespace provider {
    namespace {
        struct FdGuard {
            int fd = -1;
            explicit FdGuard(int f = -1) noexcept : fd(f) {}
            FdGuard(FdGuard const&) = delete;
            auto operator=(FdGuard const&) -> FdGuard& = delete;
            ~FdGuard() { if (fd >= 0) ::close(fd); }
            auto close_checked() noexcept -> bool {
                int f = std::exchange(fd, -1);
                return f < 0 || ::close(f) == 0;
            }
        };

        auto open_safe_secrets_dir(std::filesystem::path const& dir) -> std::expected<int, std::string> {
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            if (ec) return std::unexpected("cannot create secrets-dir: " + ec.message());
            int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (dfd < 0) return std::unexpected("cannot open secrets-dir safely: " + dir.string());
            struct stat st{};
            if (::fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || ::fchmod(dfd, 0700) != 0) {
                ::close(dfd);
                return std::unexpected("unsafe secrets-dir ownership or permissions: " + dir.string());
            }
            return dfd;
        }

        auto make_unique_temp_name(std::string_view base) -> std::string {
            static std::atomic<std::uint64_t> seq{0};
            std::array<std::uint8_t, 8> rnd{};
            std::string suffix;
            if (crypto::random_bytes(rnd)) {
                suffix = encoding::hex_encode(rnd);
            } else {
                suffix = std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
            }
            return std::format(".{}.tmp.{}.{}.{}", base, ::getpid(),
                               seq.fetch_add(1, std::memory_order_relaxed), suffix);
        }

        auto write_temp_secret_at(int dfd, std::string_view filename, std::string_view content,
                                  std::string_view display_path) -> std::expected<std::string, std::string> {
            auto tmp = make_unique_temp_name(filename);
            int raw_fd = ::openat(dfd, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (raw_fd < 0) return std::unexpected("cannot create secret file: " + std::string(display_path));
            FdGuard fd(raw_fd);
            auto drop = [&] {
                fd.close_checked();
                (void)::unlinkat(dfd, tmp.c_str(), 0);
            };
            if (::fchmod(fd.fd, 0600) != 0) {
                drop();
                return std::unexpected("cannot chmod secret file: " + std::string(display_path));
            }
            for (std::size_t off = 0; off < content.size();) {
                auto n = ::write(fd.fd, content.data() + off, content.size() - off);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    drop();
                    return std::unexpected("cannot write secret file: " + std::string(display_path));
                }
                off += static_cast<std::size_t>(n);
            }
            if (!fd.close_checked()) {
                (void)::unlinkat(dfd, tmp.c_str(), 0);
                return std::unexpected("cannot close secret file: " + std::string(display_path));
            }
            return tmp;
        }

        auto existing_secret_matches(int dfd, std::string const& filename, std::string_view content) -> bool {
            int raw_fd = ::openat(dfd, filename.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (raw_fd < 0) return false;
            FdGuard fd(raw_fd);
            struct stat st{};
            if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
                (st.st_mode & 0777) != 0600 || static_cast<std::size_t>(st.st_size) != content.size())
                return false;
            std::string existing(content.size(), '\0');
            for (std::size_t off = 0; off < existing.size();) {
                auto n = ::read(fd.fd, existing.data() + off, existing.size() - off);
                if (n < 0) { if (errno == EINTR) continue; return false; }
                if (n == 0) return false;
                off += static_cast<std::size_t>(n);
            }
            return existing == content;
        }
    }

    auto is_host_absolute_path(std::string_view path) noexcept -> bool {
        return is_posix_absolute_path(path);
    }

    auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string> {
        if (items.empty()) return {};
        auto dfd_r = open_safe_secrets_dir(dir);
        if (!dfd_r) return std::unexpected(dfd_r.error());
        FdGuard dfd(*dfd_r);

        std::vector<std::pair<std::string, std::string>> temps;
        temps.reserve(items.size());
        auto cleanup_temps = [&](std::size_t from = 0) noexcept {
            for (std::size_t i = from; i < temps.size(); ++i)
                (void)::unlinkat(dfd.fd, temps[i].first.c_str(), 0);
        };
        for (auto const& item : items) {
            if (item.filename.empty() || item.filename.contains('/') || item.filename.contains('\0')) {
                cleanup_temps();
                return std::unexpected("invalid secret filename: " + item.display_path);
            }
            struct stat target_st{};
            if (::fstatat(dfd.fd, item.filename.c_str(), &target_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                !S_ISREG(target_st.st_mode)) {
                cleanup_temps();
                return std::unexpected("refusing to replace non-regular secret path: " + item.display_path);
            }
            auto tmp = write_temp_secret_at(dfd.fd, item.filename, item.content, item.display_path);
            if (!tmp) {
                cleanup_temps();
                return std::unexpected(tmp.error());
            }
            temps.emplace_back(std::move(*tmp), item.filename);
        }
        for (std::size_t i = 0; i < temps.size(); ++i) {
            if (::renameat(dfd.fd, temps[i].first.c_str(), dfd.fd, temps[i].second.c_str()) != 0) {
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
        if (filename.empty() || filename.contains('/') || filename.contains('\0'))
            return std::unexpected("invalid secret filename");
        auto dfd_r = open_safe_secrets_dir(dir);
        if (!dfd_r) return std::unexpected(dfd_r.error());
        FdGuard dfd(*dfd_r);

        std::string fname(filename);
        auto display = (dir / fname).string();
        if (existing_secret_matches(dfd.fd, fname, content))
            return WriteSecretResult{.created = false};

        struct stat st{};
        bool existed = false;
        if (::fstatat(dfd.fd, fname.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode))
                return std::unexpected("refusing to replace non-regular secret path: " + display);
            existed = true;
        }
        auto tmp = write_temp_secret_at(dfd.fd, fname, content, display);
        if (!tmp) return std::unexpected(tmp.error());
        if (::renameat(dfd.fd, tmp->c_str(), dfd.fd, fname.c_str()) != 0) {
            (void)::unlinkat(dfd.fd, tmp->c_str(), 0);
            return std::unexpected("cannot install secret file: " + display);
        }
        return WriteSecretResult{.created = !existed};
    }
}
