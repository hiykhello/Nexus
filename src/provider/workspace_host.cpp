// Memoized secret writer, prev-gen-safe secret GC, group/custom emitters & canonical HostConfig inbounds.
module;
#if !defined(_WIN32)
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

module provider.workspace_compose;
import std;
import glaze;
import platform.ip_address;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto is_loopback_ip(platform::IpAddress const& ip) noexcept -> bool {
            return ip.size == 4
                ? (ip.bytes[0] == 127)
                : (std::ranges::all_of(std::span(ip.bytes).first(15), [](auto b) { return b == 0; }) && ip.bytes[15] == 1);
        }

#if !defined(_WIN32)
        auto existing_secret_matches(int dfd, std::string const& filename, std::string_view content) -> bool {
            int fd = ::openat(dfd, filename.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) return false;
            struct FdGuard { int f; ~FdGuard() { if (f >= 0) ::close(f); } } g{fd};
            struct stat st{};
            if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
                (st.st_mode & 0777) != 0600 || static_cast<std::size_t>(st.st_size) != content.size())
                return false;
            std::string existing(content.size(), '\0');
            for (std::size_t off = 0; off < existing.size();) {
                auto n = ::read(fd, existing.data() + off, existing.size() - off);
                if (n < 0) { if (errno == EINTR) continue; return false; }
                if (n == 0) return false;
                off += static_cast<std::size_t>(n);
            }
            return existing == content;
        }
#endif
    }

    auto ComposeContext::write_hashed_secret(std::string_view kind, std::string_view content, std::string_view ext)
        -> std::expected<std::string, std::string> {
        std::string hash = sha256_hex_16(content);
        std::string filename = sanitize_tag(kind, "sec") + "-" + hash + std::string(ext);
        if (auto it = secret_path_cache.find(filename); it != secret_path_cache.end()) {
            if (secret_file_set.insert(it->second).second) secret_files.push_back(it->second);
            return it->second;
        }
        if (opts.secrets_dir.empty()) {
            auto p = "/etc/nexus/secrets/" + filename;
            secret_path_cache.emplace(filename, p);
            return p;
        }
        std::error_code ec;
        if (!secrets_dir_ready) {
            cached_secrets_dir = std::filesystem::weakly_canonical(opts.secrets_dir, ec);
            if (ec) cached_secrets_dir = std::filesystem::absolute(opts.secrets_dir, ec);
            std::filesystem::create_directories(cached_secrets_dir, ec);
            if (ec) return std::unexpected("cannot create secrets-dir: " + ec.message());
            secrets_dir_ready = true;
        }
        auto const& dir = cached_secrets_dir;
        auto full_path = dir / filename;
        auto path_str = full_path.string();
#if !defined(_WIN32)
        int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0) return std::unexpected("cannot open secrets-dir safely: " + dir.string());
        struct DirFd { int fd; ~DirFd() { if (fd >= 0) ::close(fd); } } d{dfd};
        struct stat st{};
        if (::fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || ::fchmod(dfd, 0700) != 0)
            return std::unexpected("unsafe secrets-dir ownership or permissions: " + dir.string());

        // Memoized on-disk fast path: skip rewriting existing 0600 euid-owned file with matching content!
        if (existing_secret_matches(dfd, filename, content)) {
            secret_path_cache.emplace(filename, path_str);
            if (secret_file_set.insert(path_str).second) secret_files.push_back(path_str);
            return path_str;
        }

        bool existed = (::fstatat(dfd, filename.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0);
        static std::atomic<std::uint64_t> seq{0};
        auto tmp = std::format(".{}.tmp.{}.{}", filename, ::getpid(), seq.fetch_add(1, std::memory_order_relaxed));
        int fd = ::openat(dfd, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return std::unexpected("cannot create secret file: " + path_str);
        auto drop = [&] { ::close(fd); (void)::unlinkat(dfd, tmp.c_str(), 0); };
        if (::fchmod(fd, 0600) != 0) { drop(); return std::unexpected("cannot chmod secret file: " + path_str); }
        for (std::size_t off = 0; off < content.size();) {
            auto n = ::write(fd, content.data() + off, content.size() - off);
            if (n <= 0) { if (n < 0 && errno == EINTR) continue; drop(); return std::unexpected("cannot write secret file: " + path_str); }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0 || ::renameat(dfd, tmp.c_str(), dfd, filename.c_str()) != 0) {
            (void)::unlinkat(dfd, tmp.c_str(), 0);
            return std::unexpected("cannot install secret file: " + path_str);
        }
#else
        bool existed = std::filesystem::is_regular_file(full_path, ec) && !ec;
        if (existed) {
            std::ifstream in(full_path, std::ios::in | std::ios::binary);
            if (in) {
                std::string cur((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                if (cur == content) {
                    secret_path_cache.emplace(filename, path_str);
                    if (secret_file_set.insert(path_str).second) secret_files.push_back(path_str);
                    return path_str;
                }
            }
        }
        std::filesystem::permissions(dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
        std::ofstream out(full_path, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!out) return std::unexpected("cannot write secret file: " + path_str);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.close();
        if (!out) return std::unexpected("cannot flush secret file: " + path_str);
        std::filesystem::permissions(full_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                     std::filesystem::perm_options::replace, ec);
#endif
        if (!existed) created_secrets.push_back(path_str);
        secret_path_cache.emplace(filename, path_str);
        if (secret_file_set.insert(path_str).second) secret_files.push_back(path_str);
        return path_str;
    }

    auto emit_direct_and_block(ComposeContext& ctx, std::ostringstream& out) -> void {
        out << "  outbound \"direct\" type=\"direct\" {\n";
        if (ctx.host.platform == "android") {
            if (!ctx.host.android.protect_socket_path.empty())
                out << "    protect-path " << kdl_quote(ctx.host.android.protect_socket_path) << '\n';
        } else if (ctx.host.platform.starts_with("desktop-")) {
            if (!ctx.host.desktop.bind_interface.empty())
                out << "    bind-interface " << kdl_quote(ctx.host.desktop.bind_interface) << '\n';
            if (!ctx.host.desktop.inet4_bind_address.empty())
                out << "    inet4-bind-address " << kdl_quote(ctx.host.desktop.inet4_bind_address) << '\n';
            if (!ctx.host.desktop.inet6_bind_address.empty())
                out << "    inet6-bind-address " << kdl_quote(ctx.host.desktop.inet6_bind_address) << '\n';
        }
        out << "  }\n  outbound \"block\" type=\"block\"\n";
    }

    auto emit_custom_outbound(ComposeContext& ctx, std::string_view raw_kdl, std::string_view tag,
                              std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        std::string text(raw_kdl);
        auto replace_all = [](std::string& s, std::string_view from, std::string_view to) {
            for (std::size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size())
                s.replace(pos, from.size(), to);
        };
        replace_all(text, "{{tag}}", tag);
        replace_all(text, "{{detour}}", detour);
        auto doc = glaze::read_kdl<glaze::KdlDocument>(text);
        if (!doc || doc->size() != 1)
            return std::unexpected("custom_kdl must contain exactly one outbound node on " + std::string(tag));
        auto& node = doc->front();
        if (node.name != "outbound") {
            if (!std::ranges::any_of(node.properties, [](auto const& kv) { return kv.first == "type"; }))
                node.properties.push_back({"type", glaze::KdlValue{node.name, {}}});
            node.name = "outbound";
        }
        node.arguments = {glaze::KdlValue{std::string(tag), {}}};
        std::erase_if(node.children, [](auto const& c) {
            if (c.name == "display-name") return true;
            if (c.name != "detour" || c.arguments.size() != 1) return false;
            auto* s = std::get_if<std::string>(&c.arguments[0].data);
            return s && s->empty();
        });
        if (!display_name.empty()) {
            node.children.insert(node.children.begin(),
                glaze::KdlNode{.name = "display-name", .arguments = {glaze::KdlValue{std::string(display_name), {}}}});
        }
        for (auto const& c : node.children)
            if (c.name == "server")
                for (auto const& [k, v] : c.properties)
                    if (k == "host") if (auto* s = std::get_if<std::string>(&v.data)) ctx.note_protect_host(*s);
        if (!detour.empty() && !std::ranges::any_of(node.children, [](auto const& c) { return c.name == "detour"; }))
            node.children.push_back(glaze::KdlNode{.name = "detour", .arguments = {glaze::KdlValue{std::string(detour), {}}}});
        auto rendered = glaze::write_kdl(*doc);
        if (!rendered) return std::unexpected("failed to serialize custom_kdl on " + std::string(tag));
        return *rendered;
    }

    auto emit_group_outbound(WorkspaceGroup const& g, std::string_view tag,
                             std::vector<std::string> const& member_tags,
                             std::string_view selected_tag) -> std::string {
        auto mode = lower_ascii(g.mode);
        if (mode != "selector" && mode != "url-test" && mode != "fallback" && mode != "load-balance")
            mode = "selector";
        std::ostringstream os;
        os << "  outbound " << kdl_quote(tag) << " type=" << kdl_quote(mode) << " {\n";
        if (!g.name.empty()) os << "    display-name " << kdl_quote(g.name) << '\n';
        for (auto const& m : member_tags) os << "    member " << kdl_quote(m) << '\n';
        if (mode == "selector" && !member_tags.empty()) {
            std::string_view sel = (!selected_tag.empty() && std::ranges::contains(member_tags, std::string(selected_tag)))
                ? selected_tag : std::string_view(member_tags.front());
            os << "    selected " << kdl_quote(sel) << '\n';
        }
        if (mode == "url-test" || mode == "fallback" || mode == "load-balance") {
            auto url = g.probe.url.empty() ? std::string_view("https://www.gstatic.com/generate_204")
                                           : std::string_view(g.probe.url);
            if (url.starts_with("http://") || url.starts_with("https://")) {
                os << "    probe-url " << kdl_quote(url) << '\n';
                auto iv = std::clamp<std::uint32_t>(g.probe.interval_ms ? g.probe.interval_ms : 300000, 500, 3600000);
                os << "    probe-interval-ms " << iv << '\n';
                auto to = std::clamp<std::uint32_t>(g.probe.timeout_ms ? g.probe.timeout_ms : 5000, 100, 10000);
                os << "    probe-timeout-ms " << to << '\n';
                auto conc = std::clamp<std::uint16_t>(g.probe.concurrency ? g.probe.concurrency : 8, 1, 1024);
                os << "    probe-concurrency " << conc << '\n';
                auto idle = std::clamp<std::uint32_t>(g.probe.idle_timeout_ms ? g.probe.idle_timeout_ms : 300000, 0, 86400000);
                os << "    idle-timeout-ms " << idle << '\n';
                if (mode == "url-test")
                    os << "    tolerance-ms " << std::clamp<std::uint32_t>(g.probe.tolerance_ms, 0, 10000) << '\n';
            }
        }
        if (g.interrupt_exist_connections) os << "    interrupt-exist-connections #true\n";
        os << "  }\n";
        return os.str();
    }

    auto emit_host_header(ComposeContext const& ctx, std::ostringstream& out) -> void {
        auto const& h = ctx.host;
        out << "schema-version 1\nrole \"client\"\n";
        if (!h.workers_spec.empty()) {
            out << "workers " << kdl_quote(h.workers_spec);
            if (h.workers_max >= 1) out << " max=" << h.workers_max;
            out << '\n';
        } else if (h.workers >= 1) out << "workers " << h.workers << '\n';
        if (!h.ca_file.empty()) out << "certificate {\n  ca-file " << kdl_quote(h.ca_file) << "\n}\n";
        else if (!ctx.resolved_ca_file.empty()) out << "certificate {\n  store \"system\"\n}\n";
        bool has_state = (!h.state_dir.empty() && h.state_dir.starts_with('/')) ||
                         (!h.cache_dir.empty() && h.cache_dir.starts_with('/'));
        if (has_state) {
            out << "state {\n";
            if (!h.state_dir.empty() && h.state_dir.starts_with('/')) out << "  directory " << kdl_quote(h.state_dir) << '\n';
            if (!h.cache_dir.empty() && h.cache_dir.starts_with('/')) out << "  cache-directory " << kdl_quote(h.cache_dir) << '\n';
            out << "}\n";
        }
        if (!h.control_socket.empty() || !h.control_http_listen.empty()) {
            out << "control";
            if (!h.control_socket.empty()) out << " socket=" << kdl_quote(h.control_socket);
            if (!h.control_http_listen.empty()) out << " http-listen=" << kdl_quote(h.control_http_listen) << " metrics=#true";
            if (!h.control_bearer_file.empty() && !h.control_http_listen.empty())
                out << " bearer-token-file=" << kdl_quote(h.control_bearer_file);
            out << '\n';
        }
        auto lvl = lower_ascii(h.log_level);
        if (lvl != "trace" && lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" && lvl != "off") lvl = "info";
        out << "log {\n  level " << kdl_quote(lvl) << '\n';
        if (!h.log_file.empty() && h.log_file.starts_with('/')) out << "  sink \"file\" path=" << kdl_quote(h.log_file) << '\n';
        out << "}\n";
    }

    auto emit_host_inbounds(ComposeContext& ctx, std::ostringstream& out) -> std::expected<void, std::string> {
        auto const& h = ctx.host;
        std::ostringstream ins;
        std::size_t count = 0;
        auto emit_proxy_in = [&](std::string_view name, std::string_view proto_type, std::string_view spec,
                                 bool allow_lan_bind, std::string_view user, std::string_view pass,
                                 bool force_auth = false) -> std::expected<void, std::string> {
            auto hp = platform::split_host_port(spec, true);
            auto parsed_ip = hp ? platform::parse_ip_address(hp->host) : std::nullopt;
            if (!hp || !parsed_ip)
                return std::unexpected("invalid listen endpoint '" + std::string(spec) + "' for " + std::string(name));
            std::string eff_host(hp->host);
            bool non_loopback = !is_loopback_ip(*parsed_ip);
            if (allow_lan_bind && !non_loopback) {
                eff_host = (parsed_ip->size == 16) ? "::" : "0.0.0.0";
                non_loopback = true;
            }
            ins << "  inbound " << kdl_quote(name) << " type=" << kdl_quote(proto_type)
                << " {\n    listen host=" << kdl_quote(eff_host) << " port=" << hp->port << '\n';
            if (!user.empty() && !pass.empty() && (non_loopback || force_auth || name == "lan-in")) {
                auto pf = ctx.write_hashed_secret("in-pass", pass);
                if (!pf) return std::unexpected(pf.error());
                ins << "    authentication \"password\" username=" << kdl_quote(user) << " password-file=" << kdl_quote(*pf) << '\n';
            } else {
                ins << "    authentication \"none\"\n";
            }
            ins << "  }\n";
            ++count;
            return {};
        };

        // Canonical multi-inbound HostConfig.inbounds[] path (replaces Desktop brace-scanning overlay!)
        if (!h.inbounds.empty()) {
            bool is_linux = (h.platform == "desktop-linux");
            bool linux_strict = is_linux && std::ranges::any_of(h.inbounds, [](auto const& in) {
                return in.enabled && lower_ascii(in.type) == "tun" && in.strict_route;
            });
            std::unordered_set<std::string> seen_tags;
            for (std::size_t i = 0; i < h.inbounds.size(); ++i) {
                auto const& in = h.inbounds[i];
                if (!in.enabled) continue;
                auto tp = lower_ascii(in.type);
                if (tp == "socks") tp = "socks5";
                std::string tag = in.tag.empty() ? (tp + "-in-" + std::to_string(i)) : in.tag;
                if (!seen_tags.insert(tag).second) return std::unexpected("duplicate host inbound tag: " + tag);
                if (tp == "mixed" || tp == "http" || tp == "socks5") {
                    if (linux_strict) {
                        if (auto hp = platform::split_host_port(in.listen, true)) {
                            if (auto ip = platform::parse_ip_address(hp->host)) {
                                if (in.allow_lan || !is_loopback_ip(*ip)) {
                                    ctx.warnings.push_back("desktop-linux TUN strict-route permits only loopback coexisting listeners; non-loopback " + tag + " omitted");
                                    continue;
                                }
                            }
                        }
                    }
                    if (auto ok = emit_proxy_in(tag, tp, in.listen, in.allow_lan, in.username, in.password, !in.username.empty() && !in.password.empty()); !ok)
                        return ok;
                } else if (tp == "tun") {
                    auto mtu = std::clamp<std::uint16_t>(in.mtu ? in.mtu : 1500, 68, 65535);
                    ins << "  inbound " << kdl_quote(tag) << " type=\"tun\" {\n";
                    if (!in.device_mode.empty()) ins << "    device-mode " << kdl_quote(in.device_mode) << '\n';
                    if (!in.interface_name.empty()) ins << "    interface-name " << kdl_quote(in.interface_name) << '\n';
                    ins << "    mtu " << mtu << '\n';
                    if (!in.inet4_address.empty()) ins << "    inet4-address " << kdl_quote(in.inet4_address) << '\n';
                    if (!in.inet6_address.empty()) ins << "    inet6-address " << kdl_quote(in.inet6_address) << '\n';
                    bool auto_r = in.auto_route || (is_linux && in.strict_route);
                    if (auto_r) ins << "    auto-route #true\n";
                    if (is_linux && in.strict_route) ins << "    strict-route #true\n";
                    bool eim = in.endpoint_independent_nat.value_or(true);
                    if (ctx.fake_ip_active || !eim) ins << "    endpoint-independent-nat #false\n";
                    if (is_linux ? in.strict_route : auto_r) {
                        if (in.route_exclude_private) ins << "    route-exclude-private #true\n";
                        for (auto const& ex : in.route_exclude)
                            if ((ex.contains(':') && !in.inet6_address.empty()) || (!ex.contains(':') && !in.inet4_address.empty()))
                                ins << "    route-exclude " << kdl_quote(ex) << '\n';
                    }
                    ins << "  }\n";
                    ++count;
                } else {
                    return std::unexpected("unsupported host inbound type '" + in.type + "' on " + tag);
                }
            }
            if (count == 0) return std::unexpected("host configuration enables no inbounds");
            out << "inbounds {\n" << ins.str() << "}\n";
            return {};
        }

        // Legacy platform-specific HostConfig fallback
        if (h.platform == "android") {
            auto const& a = h.android;
            auto mode = lower_ascii(a.run_mode);
            if (mode.empty()) mode = "vpn";
            if (mode == "vpn") {
                auto mtu = std::clamp<std::uint16_t>(a.tun_mtu ? a.tun_mtu : 1500, 68, 65535);
                ins << "  inbound \"tun-in\" type=\"tun\" {\n    mtu " << mtu
                    << "\n    endpoint-independent-nat #false\n  }\n";
                ++count;
            }
            bool const any_local = a.enable_local_proxy || a.enable_http || a.enable_socks;
            if (a.enable_local_proxy || (mode == "proxy_only" && !any_local)) {
                auto listen = a.local_listen.empty() ? std::string_view("127.0.0.1:7890") : std::string_view(a.local_listen);
                if (auto ok = emit_proxy_in("local-mixed", "mixed", listen, a.allow_lan, a.lan_username, a.lan_password); !ok) return ok;
            }
            if (a.enable_http && !a.http_listen.empty())
                if (auto ok = emit_proxy_in("local-http", "http", a.http_listen, a.allow_lan, a.lan_username, a.lan_password); !ok) return ok;
            if (a.enable_socks && !a.socks_listen.empty())
                if (auto ok = emit_proxy_in("local-socks", "socks5", a.socks_listen, a.allow_lan, a.lan_username, a.lan_password); !ok) return ok;
        } else if (h.platform == "ios") {
            ins << "  inbound \"tun-in\" type=\"tun\" {\n    device-mode \"bridge\"\n"
                << "    mtu 1500\n    endpoint-independent-nat #false\n  }\n";
            ++count;
        } else {
            auto const& d = h.desktop;
            bool is_linux = (h.platform == "desktop-linux");
            bool linux_strict = is_linux && d.enable_tun && d.tun_strict_route;
            auto emit_desktop_in = [&](std::string_view name, std::string_view proto_type, std::string_view label,
                                       std::string_view spec, bool allow_lan_bind, std::string_view user, std::string_view pass)
                -> std::expected<void, std::string> {
                if (linux_strict) {
                    if (auto hp = platform::split_host_port(spec, true)) {
                        if (auto ip = platform::parse_ip_address(hp->host)) {
                            if (allow_lan_bind || !is_loopback_ip(*ip)) {
                                ctx.warnings.push_back("desktop-linux TUN strict-route permits only loopback coexisting listeners; non-loopback " +
                                                       std::string(label) + " omitted");
                                return {};
                            }
                        }
                    }
                }
                return emit_proxy_in(name, proto_type, spec, allow_lan_bind, user, pass);
            };
            if (d.enable_mixed && !d.mixed_listen.empty())
                if (auto ok = emit_desktop_in("mixed-in", "mixed", "mixed_listen", d.mixed_listen, d.allow_lan, d.lan_username, d.lan_password); !ok) return ok;
            if (d.enable_http && !d.http_listen.empty())
                if (auto ok = emit_desktop_in("http-in", "http", "http_listen", d.http_listen, d.allow_lan, d.lan_username, d.lan_password); !ok) return ok;
            if (d.enable_socks && !d.socks_listen.empty())
                if (auto ok = emit_desktop_in("socks-in", "socks5", "socks_listen", d.socks_listen, d.allow_lan, d.lan_username, d.lan_password); !ok) return ok;
            if (!d.enable_socks && !d.second_local_listen.empty())
                if (auto ok = emit_desktop_in("local-in-2", "mixed", "second_local_listen", d.second_local_listen, false, {}, {}); !ok) return ok;
            if (!d.lan_listen.empty())
                if (auto ok = emit_desktop_in("lan-in", "mixed", "lan_listen", d.lan_listen, false, d.lan_username, d.lan_password); !ok) return ok;
            if (d.enable_tun) {
                auto mtu = std::clamp<std::uint16_t>(d.tun_mtu ? d.tun_mtu : 1500, 68, 65535);
                ins << "  inbound \"tun-in\" type=\"tun\" {\n";
                if (!d.tun_interface_name.empty()) ins << "    interface-name " << kdl_quote(d.tun_interface_name) << '\n';
                ins << "    mtu " << mtu << '\n';
                if (!d.tun_inet4.empty()) ins << "    inet4-address " << kdl_quote(d.tun_inet4) << '\n';
                if (!d.tun_inet6.empty()) ins << "    inet6-address " << kdl_quote(d.tun_inet6) << '\n';
                bool auto_r = d.tun_auto_route || linux_strict;
                if (auto_r) ins << "    auto-route #true\n";
                if (linux_strict) ins << "    strict-route #true\n";
                if (ctx.fake_ip_active) ins << "    endpoint-independent-nat #false\n";
                if (is_linux ? linux_strict : auto_r) {
                    if (d.tun_route_exclude_private) ins << "    route-exclude-private #true\n";
                    for (auto const& ex : d.tun_route_exclude)
                        if ((ex.contains(':') && !d.tun_inet6.empty()) || (!ex.contains(':') && !d.tun_inet4.empty()))
                            ins << "    route-exclude " << kdl_quote(ex) << '\n';
                }
                ins << "  }\n";
                ++count;
            }
        }
        if (count == 0) return std::unexpected("host configuration enables no inbounds");
        out << "inbounds {\n" << ins.str() << "}\n";
        return {};
    }
}

namespace provider {
    using namespace ws_detail;

    auto gc_orphan_secrets(
        std::string_view secrets_dir,
        std::vector<std::string> const& active_secrets,
        std::vector<std::string> const& previous_generation_secrets,
        std::vector<std::string> const& extra_protected_kdl) -> SecretGcResult {
        SecretGcResult res{};
        if (secrets_dir.empty()) return res;
        std::error_code ec;
        auto dir = std::filesystem::weakly_canonical(secrets_dir, ec);
        if (ec) dir = std::filesystem::absolute(secrets_dir, ec);
        if (ec || !std::filesystem::is_directory(dir, ec)) return res;

        std::unordered_set<std::string> keep;
        auto add_keep = [&](std::vector<std::string> const& list) {
            for (auto const& p : list) {
                if (p.empty()) continue;
                std::error_code pec;
                auto canon = std::filesystem::weakly_canonical(p, pec);
                keep.insert(pec ? p : canon.string());
                keep.insert(std::filesystem::path(p).filename().string());
            }
        };
        add_keep(active_secrets);
        add_keep(previous_generation_secrets);

        for (auto const& ent : std::filesystem::directory_iterator(dir, ec)) {
            if (ec || !ent.is_regular_file(ec)) continue;
            auto fname = ent.path().filename().string();
            if (!fname.ends_with(".secret") && !fname.ends_with(".pem") && !fname.ends_with(".ech")) continue;
            ++res.scanned;
            auto full = ent.path().string();
            if (keep.contains(full) || keep.contains(fname)) continue;
            bool in_extra = std::ranges::any_of(extra_protected_kdl, [&](std::string const& k) { return k.contains(fname); });
            if (in_extra) continue;
            std::error_code rm_ec;
            if (std::filesystem::remove(ent.path(), rm_ec) && !rm_ec) {
                ++res.removed;
                res.removed_files.push_back(std::move(full));
            } else if (rm_ec) {
                res.errors.push_back("failed to remove orphan secret '" + full + "': " + rm_ec.message());
            }
        }
        return res;
    }
}
