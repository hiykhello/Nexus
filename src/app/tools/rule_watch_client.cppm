// Signal handling & trust dependency tracking for rule watch clients.
export module cli.rule_watch_client;
import std;
import corosio;
import cli.dns_transports;
import cli.route_files;
import cli.rule_fetch_alternative;
import config;
import http.named_client;
import platform.os_fs;
import platform.platform_defaults;
import state.core;

export namespace cli::rule_fetch_detail {
    inline std::atomic<int> interrupted{0};
    inline std::atomic<int> watch_wake_wr{-1};
    inline std::atomic<std::uint32_t> watch_wake_inflight{0};
    static_assert(std::atomic<int>::is_always_lock_free);
    static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

    extern "C" inline void stop_rule_watch(int) {
        interrupted.store(1, std::memory_order_release);
        watch_wake_inflight.fetch_add(1, std::memory_order_seq_cst);
        platform::write_fd_signal_safe(watch_wake_wr.load(std::memory_order_seq_cst), 1);
        watch_wake_inflight.fetch_sub(1, std::memory_order_seq_cst);
    }

    struct Signals {
        using Handler = void (*)(int);
        int rd_ = -1, wr_ = -1;
        Handler interrupt = nullptr;
        Handler terminate = nullptr;
        Signals() noexcept;
        ~Signals();
        [[nodiscard]] auto installed() const noexcept -> bool;
        [[nodiscard]] auto wake_fd() const noexcept -> int { return rd_; }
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
        struct Impl;
        std::unique_ptr<Impl> impl_;
        WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int wake_fd, bool watch_mode = false);
        auto disarm() noexcept -> void;
        ~WatchSignalArm();
    };

    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void;

    inline auto query_file_identity(char const* path, bool follow) -> std::optional<FileIdentity> {
        if (!path || !path[0]) return std::nullopt;
        auto st = platform::stat_file(path, follow);
        if (!st.exists || !st.is_regular) return std::nullopt;
        return FileIdentity{st.dev, st.ino, st.size, st.mtime_sec, st.mtime_nsec, st.ctime_sec, st.ctime_nsec};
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
        if constexpr (platform::kIsWindows) {
            if (local) return {};
        } else {
            if (local && (!record("/etc/resolv.conf") || !record("/etc/hosts"))) return {};
        }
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
        if (config.proxy_groups.empty() && config.http_proxy_groups.empty()) {
            if (!config.udp_proxies.empty()) {
                for (auto const& g : config.udp_proxies) {
                    push(g.tag);
                    raw += std::format("um={};ui={};ur={};", static_cast<unsigned>(g.mode),
                        g.url_test_interval_ms, static_cast<unsigned>(g.url_test_retry));
                    for (auto const& ep : g.endpoints) {
                        push(ep.tag);
                        raw += std::format("un={};up={};", ep.name, ep.port);
                    }
                }
            }
            return raw;
        }
        raw += std::format("pg={};hg={};ug={};", config.proxy_groups.size(), config.http_proxy_groups.size(),
            config.udp_proxies.size());
        return raw;
    }
}
