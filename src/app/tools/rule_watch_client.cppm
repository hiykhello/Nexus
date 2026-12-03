// Signal handling & trust dependency tracking for rule watch clients.
module;
#include <cerrno>
#include <csignal>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

export module cli.rule_watch_client;
import std;
import capy;
import corosio;
import cli.dns_transports;
import cli.route_files;
import cli.rule_fetch_alternative;
import config;
import http.named_client;
import state.core;

export namespace cli::rule_fetch_detail {
    inline std::atomic<int> interrupted{0};
    inline std::atomic<int> watch_wake_wr{-1};
    inline std::atomic<std::uint32_t> watch_wake_inflight{0};
    static_assert(std::atomic<int>::is_always_lock_free);
    static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

    extern "C" inline void stop_rule_watch(int) {
        interrupted.store(1, std::memory_order_release);
#if !defined(_WIN32)
        int const saved_errno = errno;
        watch_wake_inflight.fetch_add(1, std::memory_order_seq_cst);
        int fd = watch_wake_wr.load(std::memory_order_seq_cst);
        if (fd >= 0) { char b = 1; (void)::write(fd, &b, 1); }
        watch_wake_inflight.fetch_sub(1, std::memory_order_seq_cst);
        errno = saved_errno;
#endif
    }

    struct Signals {
        using Handler = void (*)(int);
        int rd_ = -1, wr_ = -1;
        Handler interrupt = SIG_ERR;
        Handler terminate = SIG_ERR;
        Signals() noexcept {
#if !defined(_WIN32)
            int fds[2]{-1, -1};
#if defined(__linux__)
            if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0) {
#else
            if (::pipe(fds) == 0) {
                for (int fd : fds) {
                    int fl = ::fcntl(fd, F_GETFL, 0);
                    if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
                }
#endif
                rd_ = fds[0];
                wr_ = fds[1];
                watch_wake_wr.store(wr_, std::memory_order_seq_cst);
            }
#endif
            interrupt = std::signal(SIGINT, stop_rule_watch);
            terminate = std::signal(SIGTERM, stop_rule_watch);
        }
        ~Signals() {
            if (interrupt != SIG_ERR) std::signal(SIGINT, interrupt);
            if (terminate != SIG_ERR) std::signal(SIGTERM, terminate);
#if !defined(_WIN32)
            if (wr_ >= 0) {
                int expected = wr_;
                (void)watch_wake_wr.compare_exchange_strong(expected, -1, std::memory_order_seq_cst);
                while (watch_wake_inflight.load(std::memory_order_seq_cst) != 0)
                    std::this_thread::yield();
                ::close(wr_);
            }
            if (rd_ >= 0) ::close(rd_);
#endif
        }
        auto installed() const noexcept -> bool { return interrupt != SIG_ERR && terminate != SIG_ERR; }
        auto wake_fd() const noexcept -> int { return rd_; }
    };

    using FileIdentity = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::int64_t, std::int64_t, std::int64_t, std::int64_t>;
    using WatchDependencies = std::vector<FileIdentity>;

    struct WatchState {
        std::string config;
        std::optional<Alternative> alternative;
        std::optional<PublishedValidator> validator;
        std::optional<WatchDependencies> dependencies;
        std::unique_ptr<http::NamedHttpClient> client;
        int wake_fd = -1;
    };

    struct WatchSignalArm {
        corosio::io_context* ctx_ = nullptr;
#if !defined(_WIN32)
        std::optional<corosio::posix_stream_descriptor> desc_;
#endif
        std::stop_source arm_stop_;
        bool active_ = false;
        WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int wake_fd, bool watch_mode = false)
            : ctx_(&ctx) {
#if !defined(_WIN32)
            if (wake_fd >= 0) {
                int dup_fd = ::fcntl(wake_fd, F_DUPFD_CLOEXEC, 0);
                if (dup_fd >= 0) {
                    int fl = ::fcntl(dup_fd, F_GETFL, 0);
                    if (fl >= 0) (void)::fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
                    desc_.emplace(ctx);
                    if (!desc_->assign(dup_fd)) {
                        active_ = true;
                        auto waiter = [](corosio::posix_stream_descriptor& d, std::stop_source& s) -> capy::task<> {
                            (void)co_await d.wait(corosio::wait_type::read);
                            if (interrupted.load(std::memory_order_acquire)) s.request_stop();
                        };
                        capy::run_async(ctx.get_executor(),
                            [this]() noexcept { active_ = false; },
                            [this](std::exception_ptr) noexcept { active_ = false; })(waiter(*desc_, stop));
                        return;
                    }
                    ::close(dup_fd);
                    desc_.reset();
                }
            }
#else
            (void)wake_fd;
#endif
            if (!watch_mode) return;
            active_ = true;
            auto fallback = [](std::stop_source& s, std::stop_token tk) -> capy::task<> {
                while (!tk.stop_requested()) {
                    if (interrupted.load(std::memory_order_acquire)) { s.request_stop(); co_return; }
                    auto [ec] = co_await corosio::delay(std::chrono::milliseconds(50));
                    if (ec) co_return;
                }
            };
            capy::run_async(ctx.get_executor(), arm_stop_.get_token(),
                [this]() noexcept { active_ = false; },
                [this](std::exception_ptr) noexcept { active_ = false; })(fallback(stop, arm_stop_.get_token()));
        }
        auto disarm() noexcept -> void {
#if !defined(_WIN32)
            if (desc_) desc_->close();
#endif
            arm_stop_.request_stop();
        }
        ~WatchSignalArm() {
            disarm();
            while (active_ && ctx_) {
                if (ctx_->stopped()) ctx_->restart();
                if (!ctx_->poll() && !ctx_->run_one()) break;
            }
#if !defined(_WIN32)
            desc_.reset();
#endif
        }
    };

    inline auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
#if !defined(_WIN32)
        if (watch.client && watch.wake_fd >= 0) {
            int dup_fd = ::fcntl(watch.wake_fd, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                int fl = ::fcntl(dup_fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
                auto& ctx = watch.client->executor();
                corosio::posix_stream_descriptor desc(ctx);
                if (!desc.assign(dup_fd)) {
                    bool done = false;
                    auto waiter = [](corosio::posix_stream_descriptor& d,
                                     std::chrono::steady_clock::time_point dl) -> capy::task<> {
                        (void)co_await corosio::timeout(d.wait(corosio::wait_type::read), dl);
                    };
                    ctx.restart();
                    capy::run_async(ctx.get_executor(),
                        [&]() noexcept { done = true; ctx.stop(); },
                        [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(desc, next));
                    while (!done) {
                        if (ctx.stopped()) ctx.restart();
                        if (!ctx.run() && !ctx.stopped()) break;
                    }
                    return;
                }
                ::close(dup_fd);
            }
        }
        while (!interrupted.load(std::memory_order_acquire)) {
            auto now = std::chrono::steady_clock::now();
            if (now >= next) break;
            if (watch.wake_fd >= 0) {
                auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(next - now).count();
                int ms = static_cast<int>(std::clamp<long long>(rem, 1, 60000));
                pollfd pfd{watch.wake_fd, POLLIN, 0};
                (void)::poll(&pfd, 1, ms);
            } else {
                auto slice = std::min(next, now + std::chrono::milliseconds(50));
                std::mutex mu;
                std::condition_variable cv;
                std::unique_lock lk(mu);
                (void)cv.wait_until(lk, slice, [] { return interrupted.load(std::memory_order_acquire) != 0; });
            }
        }
#else
        while (!interrupted.load(std::memory_order_acquire)) {
            auto now = std::chrono::steady_clock::now();
            if (now >= next) break;
            auto slice = std::min(next, now + std::chrono::milliseconds(50));
            if (watch.client) {
                auto& ctx = watch.client->executor();
                bool done = false;
                auto waiter = [](std::chrono::steady_clock::time_point dl) -> capy::task<> {
                    (void)co_await corosio::delay(dl);
                };
                ctx.restart();
                capy::run_async(ctx.get_executor(),
                    [&]() noexcept { done = true; ctx.stop(); },
                    [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(slice));
                while (!done) {
                    if (ctx.stopped()) ctx.restart();
                    if (!ctx.run() && !ctx.stopped()) break;
                }
            } else {
                std::mutex mu;
                std::condition_variable cv;
                std::unique_lock lk(mu);
                (void)cv.wait_until(lk, slice, [] { return interrupted.load(std::memory_order_acquire) != 0; });
            }
        }
#endif
    }

    inline auto query_file_identity(char const* path, bool follow) -> std::optional<FileIdentity> {
        if (!path || !path[0]) return std::nullopt;
#if defined(_WIN32)
        DWORD flags = FILE_ATTRIBUTE_NORMAL | (follow ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
        HANDLE h = ::CreateFileA(path, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, flags, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::nullopt;
        struct HandleGuard { HANDLE h; ~HandleGuard() { ::CloseHandle(h); } } g{h};
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h, &info)) return std::nullopt;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return std::nullopt;
        if (!follow && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return std::nullopt;
        auto u64 = [](DWORD hi, DWORD lo) -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        auto mtime = static_cast<std::int64_t>(u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime));
        auto ctime = mtime;
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic)))
            ctime = static_cast<std::int64_t>(basic.ChangeTime.QuadPart);
        return FileIdentity{
            static_cast<std::uint64_t>(info.dwVolumeSerialNumber),
            u64(info.nFileIndexHigh, info.nFileIndexLow),
            u64(info.nFileSizeHigh, info.nFileSizeLow),
            mtime, 0, ctime, 0};
#else
        struct stat file{};
        auto status = follow ? ::stat(path, &file) : ::lstat(path, &file);
        if (status != 0 || !S_ISREG(file.st_mode)) return std::nullopt;
#if defined(__APPLE__)
        return FileIdentity{
            static_cast<std::uint64_t>(file.st_dev), static_cast<std::uint64_t>(file.st_ino),
            static_cast<std::uint64_t>(file.st_size),
            static_cast<std::int64_t>(file.st_mtimespec.tv_sec), static_cast<std::int64_t>(file.st_mtimespec.tv_nsec),
            static_cast<std::int64_t>(file.st_ctimespec.tv_sec), static_cast<std::int64_t>(file.st_ctimespec.tv_nsec)};
#else
        return FileIdentity{
            static_cast<std::uint64_t>(file.st_dev), static_cast<std::uint64_t>(file.st_ino),
            static_cast<std::uint64_t>(file.st_size),
            static_cast<std::int64_t>(file.st_mtim.tv_sec), static_cast<std::int64_t>(file.st_mtim.tv_nsec),
            static_cast<std::int64_t>(file.st_ctim.tv_sec), static_cast<std::int64_t>(file.st_ctim.tv_nsec)};
#endif
#endif
    }

    inline auto watch_dependencies(config::Config const& config, std::string_view name)
        -> std::optional<WatchDependencies> {
        using config::NamedHttpClient;
        auto selected = std::ranges::find(config.http_clients, name, &NamedHttpClient::name);
        // Proxied clients also own outbound credentials and state. Rebuild
        // those clients each refresh until their dependencies can be tracked.
        if (selected == config.http_clients.end() || selected->outbound_index || !config.dns ||
            cli::uses_proxy_dns(config.dns)) return {};

        WatchDependencies result;
        auto record = [&](char const* path, bool follow = true) {
            auto id = query_file_identity(path, follow);
            if (!id) return false;
            result.push_back(*id);
            return true;
        };
        if (!record(selected->ca_file.c_str()) ||
            (!selected->ech_config_file.empty() && !record(selected->ech_config_file.c_str(), false))) return {};
        bool local = false;
        for (auto const& server : config.dns->servers) {
            if (!server.hosts_file.empty() && !record(server.hosts_file.c_str())) return {};
            if (!server.upstream) local = true;
            else if (server.upstream->tls && !record(server.upstream->tls->ca_file.c_str())) return {};
        }
#if defined(_WIN32)
        if (local) return {};
#else
        if (local && (!record("/etc/resolv.conf") || !record("/etc/hosts"))) return {};
#endif
        return result;
    }

    inline auto pool_config_signature(config::Config const& config, std::string_view name) -> std::string {
        std::string raw = cli::http_client_signature(config, name);
        auto push = [&](std::string_view s) {
            raw += std::to_string(s.size());
            raw.push_back(':');
            raw.append(s);
            raw.push_back(';');
        };
        auto push_binding = [&](auto const& b) {
            push(b.interface_name()); push(b.network_namespace); push(b.protect_path);
            raw += std::format("bi={};mk={};ad={};", b.interface_index, b.routing_mark.value_or(0), int(b.auto_detect_interface));
            if (b.inet4_bind_address) raw.append(reinterpret_cast<char const*>(b.inet4_bind_address->data()), 4);
            if (b.inet6_bind_address) raw.append(reinterpret_cast<char const*>(b.inet6_bind_address->data()), 16);
        };
        std::string_view eff = name.empty() ? std::string_view(config.default_http_client) : name;
        if (auto it = std::ranges::find(config.http_clients, eff, &config::NamedHttpClient::name);
            it != config.http_clients.end()) {
            auto const& t = config.direct_tcp_options;
            raw += std::format("to={};dct={};tfo={};ka={};mp={};", it->timeout_ms, config.direct_connect_timeout_ms,
                t.tcp_fast_open.has_value() ? (*t.tcp_fast_open ? 2 : 1) : 0,
                t.keepalive.has_value() ? (*t.keepalive ? 2 : 1) : 0,
                t.multipath_tcp.has_value() ? (*t.multipath_tcp ? 2 : 1) : 0);
            push_binding(t.binding);
        }
        if (config.direct_network) {
            auto const& dn = *config.direct_network;
            raw += std::format("dn={}:{}:{}:{};", static_cast<unsigned>(dn.strategy),
                static_cast<unsigned>(dn.preferred), dn.fallback ? static_cast<int>(*dn.fallback) : -1,
                dn.fallback_delay.count());
            for (auto const& iface : dn.interfaces) {
                push(iface.name);
                raw += std::format("it={};", static_cast<unsigned>(iface.type));
            }
        }
        if (config.dns) {
            raw += std::format("ds={};df={};edns={};sn={};", static_cast<unsigned>(config.dns->strategy),
                config.dns->final, int(config.dns->edns), config.dns->servers.size());
            for (auto const& s : config.dns->servers) {
                raw += std::format("k={};", static_cast<unsigned>(s.kind));
                push(s.name); push(s.hosts_file); push(s.interface_name);
                if (s.upstream) {
                    auto const& u = *s.upstream;
                    raw += std::format("v6={};p={};t={};r={};", int(u.ipv6), u.port, int(u.tcp),
                        u.resolver ? static_cast<long long>(*u.resolver) : -1LL);
                    raw.append(reinterpret_cast<char const*>(u.address.data()), u.address.size());
                    push(u.host); push_binding(u.binding);
                    if (u.tls) {
                        raw += std::format("tr={};ed={};", static_cast<unsigned>(u.tls->transport), int(u.tls->early_data));
                        push(u.tls->server_name); push(u.tls->ca_file); push(u.tls->path);
                    }
                }
                for (auto const& h : s.hosts_entries) {
                    push(h.domain);
                    if (h.cname) push(*h.cname);
                    for (auto const& ip : h.addresses)
                        raw.append(reinterpret_cast<char const*>(ip.bytes.data()), ip.size);
                }
            }
        }
        auto fp = ::state::fingerprint(std::as_bytes(std::span(raw)));
        return std::string(reinterpret_cast<char const*>(fp.data()), fp.size());
    }

    // Bounded persistent NamedHttpClient pool owned via std::shared_ptr<void> on managers.
    class ManagedClientPool {
        struct Entry {
            std::string key;
            std::string config_sig;
            WatchDependencies deps;
            std::unique_ptr<http::NamedHttpClient> client;
            std::uint64_t seq = 0;
        };
        static constexpr std::size_t max_entries = 16;
        std::mutex mutex_;
        std::vector<Entry> entries_;
        std::uint64_t seq_ = 0;

        static auto make_key(std::string_view name, std::string_view authority) -> std::string {
            std::string key;
            key.reserve(name.size() + 1 + authority.size());
            key.append(name);
            key.push_back('\0');
            key.append(authority);
            return key;
        }
    public:
        struct Acquired {
            std::unique_ptr<http::NamedHttpClient> client;
            std::optional<WatchDependencies> deps;
            std::string config_sig;
        };
        auto acquire(config::Config const& config, std::string_view name, std::string_view authority)
            -> std::expected<Acquired, std::string> {
            auto deps = watch_dependencies(config, name);
            auto sig = deps ? pool_config_signature(config, name) : std::string{};
            if (deps) {
                auto key = make_key(name, authority);
                std::lock_guard lock(mutex_);
                auto it = std::ranges::find(entries_, key, &Entry::key);
                if (it != entries_.end()) {
                    if (it->config_sig == sig && it->deps == *deps && it->client) {
                        auto client = std::move(it->client);
                        entries_.erase(it);
                        return Acquired{std::move(client), std::move(deps), std::move(sig)};
                    }
                    entries_.erase(it);
                }
            }
            auto created = http::NamedHttpClient::create(config, name, authority);
            if (!created) return std::unexpected(std::move(created.error()));
            return Acquired{std::move(*created), std::move(deps), std::move(sig)};
        }
        auto release(std::string_view name, std::string_view authority, std::optional<WatchDependencies> deps,
            std::string config_sig, std::unique_ptr<http::NamedHttpClient> client) -> void {
            if (!deps || !client) return;
            auto key = make_key(name, authority);
            std::lock_guard lock(mutex_);
            if (auto it = std::ranges::find(entries_, key, &Entry::key); it != entries_.end()) {
                it->config_sig = std::move(config_sig);
                it->deps = std::move(*deps);
                it->client = std::move(client);
                it->seq = ++seq_;
                return;
            }
            if (entries_.size() >= max_entries) {
                auto oldest = std::ranges::min_element(entries_, {}, &Entry::seq);
                if (oldest != entries_.end()) entries_.erase(oldest);
            }
            entries_.push_back(Entry{std::move(key), std::move(config_sig), std::move(*deps), std::move(client), ++seq_});
        }
    };

    inline auto acquire_pooled_client(void* pool_ptr, config::Config const& config, std::string_view name,
        std::string_view authority) -> std::expected<ManagedClientPool::Acquired, std::string> {
        if (pool_ptr) return static_cast<ManagedClientPool*>(pool_ptr)->acquire(config, name, authority);
        auto created = http::NamedHttpClient::create(config, name, authority);
        if (!created) return std::unexpected(std::move(created.error()));
        return ManagedClientPool::Acquired{std::move(*created), std::nullopt, {}};
    }

    inline auto release_pooled_client(void* pool_ptr, std::string_view name, std::string_view authority,
        std::optional<WatchDependencies> deps, std::string config_sig,
        std::unique_ptr<http::NamedHttpClient> client) -> void {
        if (pool_ptr && deps && client)
            static_cast<ManagedClientPool*>(pool_ptr)->release(name, authority, std::move(deps), std::move(config_sig), std::move(client));
    }
}
