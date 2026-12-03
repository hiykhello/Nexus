// Sandboxed raw_kdl --host-override AST validator/merger.
module provider.workspace_compose;
import std;
import config;
import glaze;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto is_forbidden_local_file_key(std::string_view key) noexcept -> bool {
            constexpr std::array<std::string_view, 30> kForbidden{
                "key-file", "private-key-file", "peer-public-key-file", "preshared-key-file",
                "password-file", "uuid-file", "psk-file", "bearer-file",
                "salamander-password-file", "ech-config-file", "ech-key-file",
                "cert-file", "certificate-file", "endpoint-file", "auth-file",
                "token-file", "bearer-token-file", "identity-key-file", "user-file",
                "ca-file", "probe-ca-file", "protect-path",
                "static-key-file", "client-cert-file", "client-key-file", "client-ca-file",
                "cookie-file", "token-secret-file", "auth-key-file", "state-dir"
            };
            return std::ranges::contains(kForbidden, key);
        }

        auto check_untrusted_node(glaze::KdlNode const& node, std::string_view parent_ctx)
            -> std::expected<void, std::string> {
            auto const& nm = node.name;
            if (is_forbidden_local_file_key(nm))
                return std::unexpected("sandbox rejected untrusted local host path directive: " + nm);
            for (auto const& [k, _] : node.properties) {
                if (is_forbidden_local_file_key(k))
                    return std::unexpected("sandbox rejected untrusted local host path property: " + k);
            }

            // rule-set / rulesets local path rejection
            bool in_ruleset = (parent_ctx == "rulesets" || nm == "rule-set" || parent_ctx == "rule-set");
            if (in_ruleset) {
                for (auto const& [k, v] : node.properties) {
                    if (k == "path")
                        return std::unexpected("sandbox rejected untrusted rule-set path= directive");
                    if (k == "type") {
                        if (auto* s = std::get_if<std::string>(&v.data); s && lower_ascii(*s) == "local")
                            return std::unexpected("sandbox rejected untrusted local rule-set type=\"local\"");
                    }
                }
                if (nm == "path")
                    return std::unexpected("sandbox rejected untrusted rule-set path directive");
            }

            // log file= / sink "file" / path= rejection
            if (nm == "log" || parent_ctx == "log") {
                for (auto const& [k, _] : node.properties) {
                    if (k == "file" || k == "path")
                        return std::unexpected("sandbox rejected untrusted log " + k + "= directive");
                }
                if (nm == "file" || nm == "path")
                    return std::unexpected("sandbox rejected untrusted log " + nm + " directive");
                if (nm == "sink" && !node.arguments.empty()) {
                    if (auto* s = std::get_if<std::string>(&node.arguments.front().data); s && lower_ascii(*s) == "file")
                        return std::unexpected("sandbox rejected untrusted log sink \"file\" directive");
                }
            }

            // control socket= rejection
            if (nm == "control" || parent_ctx == "control") {
                for (auto const& [k, _] : node.properties) {
                    if (k == "socket")
                        return std::unexpected("sandbox rejected untrusted control socket= directive");
                }
                if (nm == "socket")
                    return std::unexpected("sandbox rejected untrusted control socket directive");
            }

            // state directory / cache-directory rejection
            if (nm == "state" || parent_ctx == "state") {
                if (nm == "directory" || nm == "cache-directory")
                    return std::unexpected("sandbox rejected untrusted state " + nm + " directive");
                for (auto const& [k, _] : node.properties) {
                    if (k == "directory" || k == "cache-directory")
                        return std::unexpected("sandbox rejected untrusted state " + k + "= directive");
                }
            }

            // DNS hosts file= rejection
            if (parent_ctx == "servers" || nm == "server" || nm == "hosts") {
                for (auto const& [k, _] : node.properties) {
                    if (k == "file")
                        return std::unexpected("sandbox rejected untrusted hosts file= directive");
                }
            }

            // proxy-providers local file / path / cache-dir rejection
            if (nm == "proxy-providers" || parent_ctx == "proxy-providers") {
                if (nm == "file" || nm == "path" || nm == "cache-dir")
                    return std::unexpected("sandbox rejected untrusted proxy-providers " + nm + " directive");
                for (auto const& [k, v] : node.properties) {
                    if (k == "path" || k == "cache-dir")
                        return std::unexpected("sandbox rejected untrusted proxy-providers " + k + "= directive");
                    if (k == "type") {
                        if (auto* s = std::get_if<std::string>(&v.data); s && lower_ascii(*s) == "file")
                            return std::unexpected("sandbox rejected untrusted local file proxy-provider");
                    }
                }
            }

            std::string_view next_ctx = (nm == "rulesets" || nm == "rule-set" || nm == "log" || nm == "control" ||
                                         nm == "state" || nm == "servers" || nm == "proxy-providers")
                ? std::string_view(nm) : parent_ctx;
            for (auto const& ch : node.children) {
                if (auto ok = check_untrusted_node(ch, next_ctx); !ok) return ok;
            }
            return {};
        }
    }

    auto validate_untrusted_raw_kdl(std::string_view raw_kdl) -> std::expected<void, std::string> {
        if (raw_kdl.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("raw_kdl exceeds 8 MiB limit");
        auto doc = glaze::read_kdl<glaze::KdlDocument>(raw_kdl);
        if (!doc) return std::unexpected("raw_kdl has invalid KDL syntax");
        for (auto const& node : *doc) {
            if (auto ok = check_untrusted_node(node, {}); !ok) return ok;
        }
        return {};
    }

    auto compose_raw_kdl_with_host_override(ComposeContext& ctx, std::string_view raw_kdl,
                                            bool untrusted, bool override_dns)
        -> std::expected<std::string, std::string> {
        if (raw_kdl.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("raw_kdl exceeds 8 MiB limit");
        auto base_doc = glaze::read_kdl<glaze::KdlDocument>(raw_kdl);
        if (!base_doc) return std::unexpected("raw_kdl has invalid KDL syntax");

        if (untrusted) {
            for (auto const& node : *base_doc) {
                if (auto ok = check_untrusted_node(node, {}); !ok) return std::unexpected(ok.error());
            }
        }

        auto upsert = [&](std::string_view kdl_snippet, std::string_view name) {
            auto sub = glaze::read_kdl<glaze::KdlDocument>(kdl_snippet);
            if (!sub || sub->empty()) return;
            auto it = std::ranges::find(*base_doc, name, &glaze::KdlNode::name);
            if (it != base_doc->end()) {
                *it = std::move(sub->front());
                base_doc->erase(std::remove_if(std::next(it), base_doc->end(),
                    [&](auto const& n) { return n.name == name; }), base_doc->end());
            } else {
                base_doc->push_back(std::move(sub->front()));
            }
        };

        auto const& h = ctx.host;
        // 1. workers
        if (!h.workers_spec.empty()) {
            std::string w = "workers " + kdl_quote(h.workers_spec);
            if (h.workers_max >= 1) w += " max=" + std::to_string(h.workers_max);
            upsert(w + "\n", "workers");
        } else if (h.workers >= 1) {
            upsert("workers " + std::to_string(h.workers) + "\n", "workers");
        }
        // 2. certificate
        if (!h.ca_file.empty()) {
            upsert("certificate {\n  ca-file " + kdl_quote(h.ca_file) + "\n}\n", "certificate");
        } else if (!ctx.resolved_ca_file.empty()) {
            upsert("certificate {\n  store \"system\"\n}\n", "certificate");
        }
        // 3. control
        if (!h.control_socket.empty() || !h.control_http_listen.empty()) {
            std::string c = "control";
            if (!h.control_socket.empty()) c += " socket=" + kdl_quote(h.control_socket);
            if (!h.control_http_listen.empty()) c += " http-listen=" + kdl_quote(h.control_http_listen) + " metrics=#true";
            if (!h.control_bearer_file.empty() && !h.control_http_listen.empty())
                c += " bearer-token-file=" + kdl_quote(h.control_bearer_file);
            upsert(c + "\n", "control");
        }
        // 4. state
        if ((!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) || (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir))) {
            std::string s = "state {\n";
            if (!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) s += "  directory " + kdl_quote(h.state_dir) + "\n";
            if (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir)) s += "  cache-directory " + kdl_quote(h.cache_dir) + "\n";
            upsert(s + "}\n", "state");
        }
        // 5. log
        if (!h.log_level.empty() || !h.log_file.empty()) {
            auto lvl = lower_ascii(h.log_level);
            if (lvl != "trace" && lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" && lvl != "off") lvl = "info";
            std::string l = "log {\n  level " + kdl_quote(lvl) + "\n";
            if (!h.log_file.empty() && is_host_absolute_path(h.log_file)) l += "  sink \"file\" path=" + kdl_quote(h.log_file) + "\n";
            upsert(l + "}\n", "log");
        }
        // 6. optional dns override (must run BEFORE inbounds so ctx.fake_ip_active is accurate!)
        if (override_dns) {
            std::ostringstream dns_os;
            bool dns_remote = false;
            WorkspaceRoutingScheme empty_scheme{.id = "raw", .default_target = "direct"};
            if (auto ok = emit_dns_block(ctx, empty_scheme, "direct", dns_os, dns_remote); !ok)
                return std::unexpected(ok.error());
            if (!dns_os.str().empty()) upsert(dns_os.str(), "dns");
        }
        // 7. inbounds
        std::ostringstream in_os;
        if (auto ok = emit_host_inbounds(ctx, in_os); !ok) return std::unexpected(ok.error());
        upsert(in_os.str(), "inbounds");

        auto written = glaze::write_kdl(*base_doc);
        if (!written) return std::unexpected("failed to serialize host-overridden raw_kdl");
        return std::move(*written);
    }
}

namespace provider {
    using namespace ws_detail;

    auto compose_raw_kdl_override(std::string_view raw_kdl, std::string_view host_json,
                                  WorkspaceComposeOptions const& opts, std::string_view dns_workspace_json)
        -> WorkspaceComposeResult {
        WorkspaceComposeResult res{};
        if (host_json.size() > kMaxWorkspaceJsonBytes) { res.errors.push_back("host.json exceeds 8 MiB limit"); return res; }
        HostConfig host{.schema_version = 0};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(host, host_json)) {
            res.errors.push_back("invalid host.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, host_json));
            return res;
        }
        if (host.schema_version != 2) {
            res.errors.push_back(std::format(
                "unsupported host schema_version {} (only schema_version 2 is supported)", host.schema_version));
            return res;
        }
        if (!host.workers_spec.empty() && !config::validate_workers_spec(host.workers_spec)) {
            res.errors.push_back("invalid host workers_spec: " + host.workers_spec);
            return res;
        }
        Workspace ws{};
        if (!dns_workspace_json.empty()) {
            auto loaded = load_workspace_v2(dns_workspace_json);
            if (!loaded) { res.errors.push_back(loaded.error()); return res; }
            ws = std::move(*loaded);
        }
        ComposeContext ctx{ws, host, opts};
        ctx.resolved_ca_file = !host.ca_file.empty() ? host.ca_file : system_ca_path();
        auto fail = [&](std::string msg) {
            ctx.rollback_secrets();
            res.warnings = std::move(ctx.warnings);
            res.diagnostics = std::move(ctx.diagnostics);
            res.errors.push_back(std::move(msg));
            return res;
        };
        auto overridden = compose_raw_kdl_with_host_override(ctx, raw_kdl, opts.untrusted_raw_kdl, opts.override_dns);
        if (!overridden) return fail(overridden.error());
        if (overridden->size() > config::max_config_bytes)
            return fail("composed KDL exceeds 8 MiB max_config_bytes limit");
        auto validated = config::parse_kdl(*overridden);
        if (!validated) return fail("KDL validation failed: " + validated.error());
        res.ok = true;
        res.warnings = std::move(ctx.warnings);
        res.diagnostics = std::move(ctx.diagnostics);
        res.secret_files = std::move(ctx.secret_files);
        res.kdl = std::move(*overridden);
        return res;
    }
}
