module;
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

module cli.local_control;
import std;
import cli.control_types;
import platform.unique_fd;

namespace cli {
    namespace {
        constexpr std::string_view version = "NEXUS/1";
        constexpr std::size_t max_request = 1024, max_reply = 65536;
        using ControlFd = platform::UniqueFd;

        auto socket_address(std::string_view path) -> std::optional<sockaddr_un> {
            sockaddr_un address{};
            if (!path.starts_with('/') || path.size() >= sizeof(address.sun_path) ||
                path.ends_with('/') || path.contains('\0')) return {};
            address.sun_family = AF_UNIX;
            std::ranges::copy(path, address.sun_path);
            return address;
        }

        auto socket_size(sockaddr_un const& address) noexcept -> socklen_t {
            return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) +
                std::char_traits<char>::length(address.sun_path) + 1);
        }

        auto system_error(std::string_view action) -> std::string {
            return std::string(action) + ": " + std::error_code(errno, std::generic_category()).message();
        }
    }

    LocalControl::LocalControl() noexcept = default;
    LocalControl::~LocalControl() { stop(); }

    auto LocalControl::start(std::string_view path, std::optional<std::uint32_t> read_uid)
        -> std::expected<void, std::string> {
        if (active_) return std::unexpected("control socket already started");
        struct Rollback {
            LocalControl& self;
            bool committed = false;
            ~Rollback() { if (!committed) self.stop(); }
        } rollback{*this};

        if (read_uid) {
            if (*read_uid == ::geteuid())
                return std::unexpected("control read-uid must differ from the process UID");
            std::ifstream sysctl("/proc/sys/kernel/overflowuid");
            uid_t overflow;
            if (!(sysctl >> overflow) || *read_uid == overflow || ::geteuid() == overflow)
                return std::unexpected("shared control socket requires unambiguous UIDs");
            reader_ = *read_uid;
        }
        auto address = socket_address(path);
        if (!address) return std::unexpected("control socket path must be an absolute Unix socket path");
        auto const slash = path.rfind('/');
        auto const parent = std::string(path.substr(0, slash == 0 ? 1 : slash));
        entry_ = path.substr(slash + 1);
        directory_ = ControlFd(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        struct stat base{};
        auto const disallowed = reader_ ? 022 : 077;
        if (!directory_ || ::fstat(directory_.get(), &base) < 0 || base.st_uid != ::geteuid() ||
            (base.st_mode & disallowed) != 0)
            return std::unexpected(reader_ ? "control socket directory must be owned by the process user and writable only by its owner" :
                "control socket directory must be owned by the process user and private");
        std::array<std::uint8_t, 16> random{};
        if (!control_detail::fill_control_random(random))
            return std::unexpected("cannot create control instance ID");
        instance_.clear();
        instance_.reserve(32);
        for (auto byte : random) std::format_to(std::back_inserter(instance_), "{:02x}", byte);
        peers_.reserve(32);
        listener_ = ControlFd(::socket(AF_UNIX, SOCK_STREAM, 0));
        if (listener_) {
            int const fl = ::fcntl(listener_.get(), F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(listener_.get(), F_SETFL, fl | O_NONBLOCK);
            (void)::fcntl(listener_.get(), F_SETFD, FD_CLOEXEC);
        }
        if (!listener_) return std::unexpected(system_error("control socket"));
        if (::bind(listener_.get(), reinterpret_cast<sockaddr const*>(&*address), socket_size(*address)) < 0)
            return std::unexpected(system_error("bind control socket"));
        struct stat info{};
        if (::fstatat(directory_.get(), entry_.c_str(), &info, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISSOCK(info.st_mode))
            return std::unexpected(system_error("inspect control socket"));
        device_ = static_cast<std::uint64_t>(info.st_dev);
        inode_ = static_cast<std::uint64_t>(info.st_ino);
        if (::fchmodat(directory_.get(), entry_.c_str(), reader_ ? 0666 : 0600, 0) < 0 ||
            ::listen(listener_.get(), 32) < 0)
            return std::unexpected(system_error("publish control socket"));
        active_ = true;
        rollback.committed = true;
        return {};
    }

    auto LocalControl::poll(ControlHandler handler) -> void {
        if (!active_) return;
        auto const now = Clock::now();
        for (unsigned attempt = 0; attempt < 32 && peers_.size() < 32; ++attempt) {
            ControlFd socket(::accept(listener_.get(), nullptr, nullptr));
            if (socket) {
                int const fl = ::fcntl(socket.get(), F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(socket.get(), F_SETFL, fl | O_NONBLOCK);
                (void)::fcntl(socket.get(), F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
                int one = 1;
                (void)::setsockopt(socket.get(), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            }
            if (!socket) break;
            auto uid = control_detail::control_peer_uid(socket.get());
            if (!uid || (*uid != static_cast<std::uint32_t>(::geteuid()) && uid != reader_)) {
                ++diagnostics_.unauthorized;
                continue;
            }
            ++diagnostics_.authorized;
            auto const role = *uid == static_cast<std::uint32_t>(::geteuid())
                ? ControlRole::administrator : ControlRole::reader;
            peers_.push_back(Peer{std::move(socket), now + std::chrono::seconds(2), role});
        }
        std::array<char, max_request> buffer;
        std::erase_if(peers_, [&](Peer& peer) {
            if (now >= peer.expiry) {
                ++diagnostics_.expired;
                return true;
            }
            auto build_response = [&](std::string_view req, bool oversized) -> std::string {
                try {
                    auto parsed = oversized ?
                        std::expected<std::string, std::string>(std::unexpected("request-too-large")) :
                        control_detail::dispatch_control_request(req, peer.role, handler);
                    auto response = parsed ? std::format("{} OK\n{}", version, *parsed) :
                        std::format("{} ERROR\n{}\n", version, parsed.error());
                    return response.size() > max_reply ? std::string("NEXUS/1 ERROR\nreply-too-large\n") : response;
                } catch (std::bad_alloc const&) {
                    return "NEXUS/1 ERROR\nresource-exhausted\n";
                } catch (std::system_error const&) {
                    return "NEXUS/1 ERROR\noperation-failed\n";
                }
            };
            if (!peer.writing) {
                for (;;) {
                    auto const n = ::recv(peer.fd.get(), buffer.data(), buffer.size(), 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
                        return true;
                    }
                    if (n == 0) {
                        if (peer.in.empty()) return true;
                        peer.out = build_response(peer.in, peer.in.size() > max_request);
                        peer.writing = true;
                        break;
                    }
                    auto const take = std::min<std::size_t>(static_cast<std::size_t>(n), (max_request + 1) - peer.in.size());
                    peer.in.append(buffer.data(), take);
                    if (peer.in.size() > max_request) {
                        peer.out = build_response({}, true);
                        peer.writing = true;
                        break;
                    }
                }
            }
#ifdef MSG_NOSIGNAL
            constexpr int kFlags = MSG_NOSIGNAL;
#else
            constexpr int kFlags = 0;
#endif
            while (peer.out_offset < peer.out.size()) {
                auto const w = ::send(peer.fd.get(), peer.out.data() + peer.out_offset,
                    peer.out.size() - peer.out_offset, kFlags);
                if (w > 0) { peer.out_offset += static_cast<std::size_t>(w); continue; }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return false;
                ++diagnostics_.reply_failed;
                return true;
            }
            return true;
        });
    }

    auto LocalControl::stop() noexcept -> void {
        struct stat current{};
        if (directory_ && inode_ && ::fstatat(directory_.get(), entry_.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(current.st_mode) && static_cast<std::uint64_t>(current.st_dev) == device_ &&
            static_cast<std::uint64_t>(current.st_ino) == inode_) {
            (void)::unlinkat(directory_.get(), entry_.c_str(), 0);
        }
        peers_.clear();
        listener_.reset();
        directory_.reset();
        entry_.clear();
        instance_.clear();
        diagnostics_ = {};
        device_ = 0;
        inode_ = 0;
        reader_.reset();
        active_ = false;
    }

    auto LocalControl::active() const noexcept -> bool { return active_; }
    auto LocalControl::listen_native_fd() const noexcept -> int {
        return active_ && listener_ ? listener_.get() : -1;
    }
    auto LocalControl::next_poll_delay() const noexcept -> std::optional<std::chrono::milliseconds> {
        return (active_ && !peers_.empty()) ? std::optional(std::chrono::milliseconds(5)) : std::nullopt;
    }
    auto LocalControl::instance() const noexcept -> std::string_view {
        return active_ ? std::string_view(instance_) : std::string_view{};
    }
    auto LocalControl::diagnostics() const noexcept -> ControlDiagnostics {
        return active_ ? diagnostics_ : ControlDiagnostics{};
    }

    namespace control_detail {
        auto send_control_once(std::string_view path, std::uint32_t owner_uid, std::span<std::string const> tokens)
            -> std::expected<std::string, std::pair<int, std::string>> {
            auto address = socket_address(path);
            if (!address) return std::unexpected(std::pair{2, std::string("invalid control socket path")});
            std::string request(version);
            for (std::size_t i = 0; i < tokens.size(); ++i) {
                auto const& argument = tokens[i];
                if (argument.empty() || request.size() + argument.size() + 1 > max_request)
                    return std::unexpected(std::pair{2, std::string("invalid control argument")});
                request += i == 0 ? ' ' : '\0';
                request += argument;
            }
            ControlFd socket(::socket(AF_UNIX, SOCK_STREAM, 0));
            if (socket) {
                (void)::fcntl(socket.get(), F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
                int one = 1;
                (void)::setsockopt(socket.get(), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            }
            timeval timeout{3, 0};
            if (!socket || ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::connect(socket.get(), reinterpret_cast<sockaddr const*>(&*address), socket_size(*address)) < 0)
                return std::unexpected(std::pair{1, system_error("connect control socket")});
            if (control_peer_uid(socket.get()) != owner_uid)
                return std::unexpected(std::pair{1, std::string("unexpected control server UID")});
#ifdef MSG_NOSIGNAL
            constexpr int kSendFlags = MSG_NOSIGNAL;
#else
            constexpr int kSendFlags = 0;
#endif
            std::size_t sent_total = 0;
            while (sent_total < request.size()) {
                auto const w = ::send(socket.get(), request.data() + sent_total, request.size() - sent_total, kSendFlags);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    return std::unexpected(std::pair{1, system_error("send control request")});
                }
                if (w == 0) return std::unexpected(std::pair{1, std::string("send control request: short write")});
                sent_total += static_cast<std::size_t>(w);
            }
            (void)::shutdown(socket.get(), SHUT_WR);
            std::string reply;
            std::array<char, 4096> chunk;
            for (;;) {
                auto const r = ::recv(socket.get(), chunk.data(), chunk.size(), 0);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
                }
                if (r == 0) break;
                if (static_cast<std::size_t>(r) > max_reply - reply.size())
                    return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
                reply.append(chunk.data(), static_cast<std::size_t>(r));
            }
            if (reply.empty())
                return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
            std::string_view const wire(reply);
            if (wire.starts_with("NEXUS/1 OK\n")) return std::string(wire.substr(11));
            if (wire.starts_with("NEXUS/1 ERROR\n")) return std::unexpected(std::pair{1, std::string(wire.substr(14))});
            return std::unexpected(std::pair{1, std::string("unsupported control reply")});
        }
    }
}
