// Sandboxed raw_kdl --host-override AST validator/merger & legacy v1 full_template overlay.
module provider.workspace_compose;
import std;
import config;
import glaze;
import platform.ip_address;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto is_forbidden_local_file_key(std::string_view key) noexcept -> bool {
            constexpr std::array<std::string_view, 22> kForbidden{
                "key-file", "private-key-file", "peer-public-key-file", "preshared-key-file",
                "password-file", "uuid-file", "psk-file", "bearer-file",
                "salamander-password-file", "ech-config-file", "ech-key-file",
                "cert-file", "certificate-file", "endpoint-file", "auth-file",
                "token-file", "bearer-token-file", "identity-key-file", "user-file",
                "ca-file", "probe-ca-file", "protect-path"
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

        auto outbound_tag_and_type(glaze::KdlNode const& n) -> std::pair<std::string, std::string> {
            if (n.name == "auto-detect-interface" || n.name == "interface" || n.name == "mark" ||
                n.name == "network-type" || n.name == "network-strategy") return {};
            std::string tag, type;
            if (!n.arguments.empty()) if (auto* s = std::get_if<std::string>(&n.arguments[0].data)) tag = *s;
            if (n.name == "outbound") {
                for (auto const& [k, v] : n.properties)
                    if (k == "type") if (auto* s = std::get_if<std::string>(&v.data)) type = *s;
            } else {
                type = n.name;
                if (tag.empty() && (n.name == "direct" || n.name == "block")) tag = n.name;
            }
            return {tag, type};
        }

        auto is_vless_xhttp_node(glaze::KdlNode const& ob, std::string_view type) -> bool {
            if (type != "vless") return false;
            for (auto const& c : ob.children)
                if (c.name == "transport" && !c.arguments.empty())
                    if (auto* s = std::get_if<std::string>(&c.arguments[0].data); s && *s == "xhttp") return true;
            return false;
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
        if ((!h.state_dir.empty() && h.state_dir.starts_with('/')) || (!h.cache_dir.empty() && h.cache_dir.starts_with('/'))) {
            std::string s = "state {\n";
            if (!h.state_dir.empty() && h.state_dir.starts_with('/')) s += "  directory " + kdl_quote(h.state_dir) + "\n";
            if (!h.cache_dir.empty() && h.cache_dir.starts_with('/')) s += "  cache-directory " + kdl_quote(h.cache_dir) + "\n";
            upsert(s + "}\n", "state");
        }
        // 5. log
        if (!h.log_level.empty() || !h.log_file.empty()) {
            auto lvl = lower_ascii(h.log_level);
            if (lvl != "trace" && lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" && lvl != "off") lvl = "info";
            std::string l = "log {\n  level " + kdl_quote(lvl) + "\n";
            if (!h.log_file.empty() && h.log_file.starts_with('/')) l += "  sink \"file\" path=" + kdl_quote(h.log_file) + "\n";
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

    auto apply_legacy_full_template(LegacyV1Template const& tmpl, std::string_view compiled_kdl)
        -> std::expected<std::string, std::string> {
        auto tdoc = glaze::read_kdl<glaze::KdlDocument>(tmpl.template_kdl);
        if (!tdoc) return std::unexpected("full_template.template_kdl has invalid KDL syntax");
        auto cdoc = glaze::read_kdl<glaze::KdlDocument>(compiled_kdl);
        if (!cdoc) return std::unexpected("internal error reading compiled KDL for template overlay");
        auto c_obs = std::ranges::find(*cdoc, std::string_view("outbounds"), &glaze::KdlNode::name);
        auto t_obs = std::ranges::find(*tdoc, std::string_view("outbounds"), &glaze::KdlNode::name);

        if (tmpl.append_proxies_only) {
            if (c_obs != cdoc->end()) {
                std::set<std::string> existing;
                if (t_obs != tdoc->end()) {
                    for (auto const& ch : t_obs->children)
                        if (auto [nm, _] = outbound_tag_and_type(ch); !nm.empty()) existing.insert(nm);
                    for (auto const& ch : c_obs->children)
                        if (auto [nm, _] = outbound_tag_and_type(ch); !nm.empty() && existing.insert(nm).second)
                            t_obs->children.push_back(ch);
                } else {
                    tdoc->push_back(*c_obs);
                }
            }
            auto out = glaze::write_kdl(*tdoc);
            return out ? std::expected<std::string, std::string>(std::move(*out))
                       : std::unexpected("failed to serialize template overlay");
        }

        std::set<std::string> template_tags;
        if (c_obs != cdoc->end()) {
            std::set<std::string> existing;
            for (auto const& ch : c_obs->children)
                if (auto [nm, _] = outbound_tag_and_type(ch); !nm.empty()) existing.insert(nm);
            auto import_ob = [&](glaze::KdlNode const& n) {
                auto [nm, _] = outbound_tag_and_type(n);
                if (!nm.empty() && existing.insert(nm).second) {
                    c_obs->children.push_back(n);
                    template_tags.insert(nm);
                }
            };
            if (t_obs != tdoc->end()) for (auto const& ch : t_obs->children) import_ob(ch);

            if (!tmpl.proxy_detour.empty()) {
                for (auto& ob : c_obs->children) {
                    auto [tag, type] = outbound_tag_and_type(ob);
                    if (tag.empty() || tag == tmpl.proxy_detour || template_tags.contains(tag)) continue;
                    if (type == "direct" || type == "block" || type == "selector" || type == "url-test" ||
                        type == "fallback" || type == "load-balance" || is_vless_xhttp_node(ob, type)) continue;
                    if (!std::ranges::any_of(ob.children, [](auto const& c) { return c.name == "detour"; })) {
                        std::erase_if(ob.children, [](auto const& c) {
                            return c.name == "bind-interface" || c.name == "inet4-bind-address" ||
                                   c.name == "inet6-bind-address" || c.name == "protect-path";
                        });
                        ob.children.push_back(glaze::KdlNode{.name = "detour", .arguments = {glaze::KdlValue{tmpl.proxy_detour, {}}}});
                    }
                }
            }
        }
        for (auto& n : *tdoc) {
            if (n.name == "routing" || n.name == "dns" || n.name == "http-clients") {
                auto it = std::ranges::find(*cdoc, n.name, &glaze::KdlNode::name);
                if (it != cdoc->end()) *it = std::move(n);
                else cdoc->push_back(std::move(n));
            }
        }
        auto out = glaze::write_kdl(*cdoc);
        return out ? std::expected<std::string, std::string>(std::move(*out))
                   : std::unexpected("failed to serialize template overlay");
    }
}

namespace provider {
    using namespace ws_detail;

    auto compose_raw_kdl_override(std::string_view raw_kdl, std::string_view host_json,
                                  WorkspaceComposeOptions const& opts, std::string_view dns_workspace_json)
        -> WorkspaceComposeResult {
        WorkspaceComposeResult res{};
        if (host_json.size() > kMaxWorkspaceJsonBytes) { res.errors.push_back("host.json exceeds 8 MiB limit"); return res; }
        HostConfig host{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(host, host_json)) {
            res.errors.push_back("invalid host.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, host_json));
            return res;
        }
        if (host.schema_version != 1 && host.schema_version != 2) { res.errors.push_back("unsupported host schema_version"); return res; }
        if (!host.workers_spec.empty() && !config::validate_workers_spec(host.workers_spec)) {
            res.errors.push_back("invalid host workers_spec: " + host.workers_spec);
            return res;
        }
        Workspace ws{};
        if (!dns_workspace_json.empty()) {
            auto loaded = load_and_upgrade_workspace(dns_workspace_json);
            if (!loaded) { res.errors.push_back(loaded.error()); return res; }
            ws = std::move(loaded->ws);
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
