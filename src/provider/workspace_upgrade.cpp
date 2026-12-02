// Transparent v1 -> v2 Workspace JSON loader & up-converter.
module provider.workspace_compose;
import std;
import glaze;
import :detail;

namespace provider::ws_detail {
    namespace {
        struct SchemaProbe { int schema_version = 1; };
        struct V1PolicyGroup {
            std::string strategy = "selector", dynamic_sub_id, include_regex, exclude_regex;
            std::vector<std::string> member_ids;
            std::string probe_url = "https://www.gstatic.com/generate_204";
            std::uint32_t probe_interval_ms = 300000, tolerance_ms = 50;
            bool interrupt_exist_connections = false;
        };
        struct V1ProxyChain { std::vector<std::string> hop_ids; };
        struct V1Profile {
            std::string id, remarks, subscription_id;
            bool is_from_sub = false;
            std::string kind = "node";
            WorkspaceNode node{};
            std::string custom_outbound_kdl, full_custom_kdl;
            V1PolicyGroup policy_group{};
            V1ProxyChain proxy_chain{};
        };
        struct V1Subscription {
            std::string id, remarks, url, user_agent, include_regex, exclude_regex, prev_profile_id, next_profile_id;
            std::vector<std::string> more_urls;
            bool enabled = true;
            std::uint32_t auto_update_minutes = 0;
            std::map<std::string, std::string> request_headers;
            std::int64_t updated_at_ms = 0;
            WorkspaceSubUsage usage{};
        };
        struct V1RoutingRule {
            std::string id;
            bool enabled = true, locked = false, tls_fragment = false;
            std::string scope = "both", target_type = "proxy", target_profile_id;
            std::vector<std::string> domains, ips, rule_sets, ports, networks, protocols, desktop_process, android_packages;
        };
        struct V1RoutingProfile {
            std::string id, name, domain_strategy = "as-is", default_outbound = "proxy";
            bool is_active = false, auto_detect_interface = false, find_process = false;
            std::vector<V1RoutingRule> rules;
        };
        struct V1SimpleDns {
            std::string bootstrap_dns, fake_ip_v4_pool = "198.18.0.0/16", fake_ip_v6_pool = "fc00::/18", strategy = "prefer_ipv4";
            std::vector<std::string> direct_dns, remote_dns, direct_expected_rule_sets;
            bool parallel_query = false, fake_ip_enabled = false, fake_ip_global = false, block_aaaa = false, block_svcb_https = false, use_system_hosts = false;
            std::uint32_t serve_stale_seconds = 0;
            std::map<std::string, std::variant<std::string, std::vector<std::string>>> hosts;
        };
        struct V1Dns { std::string mode = "simple", raw_kdl; V1SimpleDns simple{}; };
        struct V1Workspace {
            int schema_version = 1;
            std::int64_t revision = 0, updated_at_ms = 0;
            std::vector<V1Profile> profiles;
            std::vector<V1Subscription> subscriptions;
            std::vector<V1RoutingProfile> routing_profiles;
            V1Dns dns{};
            std::vector<WorkspaceRuleSetAsset> rule_set_assets;
            LegacyV1Template full_template{};
        };

        auto v1_node_is_xhttp(V1Profile const& p) noexcept -> bool {
            if (p.kind != "node") return false;
            auto pr = lower_ascii(p.node.protocol);
            auto tr = lower_ascii(p.node.transport.type);
            return pr == "vless" && (tr == "xhttp" || tr == "splithttp");
        }

        auto expand_v1_chain(
            std::unordered_map<std::string, V1Profile const*> const& by_id,
            std::vector<std::string> const& hop_ids,
            std::unordered_set<std::string>& visiting,
            std::vector<V1Profile const*>& flat_hops) -> std::expected<void, std::string> {
            if (hop_ids.empty()) return std::unexpected("proxy_chain has no hops");
            for (auto const& hid : hop_ids) {
                auto it = by_id.find(hid);
                if (it == by_id.end()) return std::unexpected("proxy_chain hop not found: " + hid);
                if (visiting.contains(hid)) return std::unexpected("proxy_chain cycle detected at: " + hid);
                auto const* hp = it->second;
                if (hp->kind == "full_custom_kdl")
                    return std::unexpected("proxy_chain cannot include full_custom_kdl hop: " + hid);
                if (v1_node_is_xhttp(*hp))
                    return std::unexpected("proxy_chain cannot include vless+xhttp hop: " + hid);
                if (hp->kind == "policy_group") {
                    auto strat = lower_ascii(hp->policy_group.strategy);
                    if (strat != "selector")
                        return std::unexpected("proxy_chain hop '" + hid + "' cannot target non-selector policy_group (" + hp->policy_group.strategy + ")");
                    return std::unexpected("proxy_chain hop '" + hid + "' targets policy_group; v2 detour_target requires leaf outbound");
                }
                if (hp->kind == "proxy_chain") {
                    visiting.insert(hid);
                    if (auto ok = expand_v1_chain(by_id, hp->proxy_chain.hop_ids, visiting, flat_hops); !ok) return ok;
                    visiting.erase(hid);
                } else if (hp->kind == "node" || hp->kind == "custom_outbound") {
                    flat_hops.push_back(hp);
                } else {
                    return std::unexpected("unsupported proxy_chain hop kind '" + hp->kind + "' on " + hid);
                }
            }
            return {};
        }

        auto make_outbound_from_v1(V1Profile const& p, std::string id, std::string name,
                                   std::string detour, std::unordered_set<std::string>& used_tags,
                                   std::int32_t sort_order) -> WorkspaceOutbound {
            WorkspaceOutbound ob{};
            ob.id = std::move(id);
            std::string tag = make_collision_free_tag("ob_", ob.id);
            for (unsigned n = 2; !used_tags.insert(tag).second; ++n)
                tag = make_collision_free_tag("ob_", ob.id + "#" + std::to_string(n));
            ob.tag = std::move(tag);
            ob.name = name.empty() ? ob.id : std::move(name);
            ob.subscription_id = p.subscription_id;
            ob.kind = (p.kind == "custom_outbound") ? "custom_kdl" : "protocol";
            if (ob.kind == "protocol") ob.node = p.node;
            else ob.custom_kdl = p.custom_outbound_kdl;
            ob.detour_target = std::move(detour);
            ob.sort_order = sort_order;
            return ob;
        }

        auto ensure_v2_tags(Workspace& ws) -> void {
            std::unordered_set<std::string> used{"direct", "block"};
            for (auto const& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId && !g.tag.empty()) used.insert(g.tag);
            }
            for (auto& ob : ws.outbounds) {
                if (ob.tag.empty() || !is_clean_tag(ob.tag) || ob.tag == "direct" || ob.tag == "block" ||
                    ob.tag == "proxy" || !used.insert(ob.tag).second) {
                    std::string base_id = ob.id.empty() ? ob.name : ob.id;
                    std::string cand = make_collision_free_tag("ob_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("ob_", base_id + "#" + std::to_string(n));
                    ob.tag = std::move(cand);
                }
            }
            for (auto& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId) {
                    g.tag = std::string(kCanonicalProxyGroupTag);
                    if (g.name.empty()) g.name = "Proxy";
                    used.insert(g.tag);
                    continue;
                }
                if (g.tag.empty() || !is_clean_tag(g.tag) || g.tag == "direct" || g.tag == "block" ||
                    g.tag == "proxy" || !used.insert(g.tag).second) {
                    std::string base_id = g.id.empty() ? g.name : g.id;
                    std::string cand = make_collision_free_tag("grp_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("grp_", base_id + "#" + std::to_string(n));
                    g.tag = std::move(cand);
                }
            }
        }
    }

    auto ensure_canonical_proxy_group(Workspace& ws) -> void {
        auto it = std::ranges::find(ws.groups, kCanonicalProxyGroupId, &WorkspaceGroup::id);
        if (it == ws.groups.end()) {
            WorkspaceGroup gp{};
            gp.id = std::string(kCanonicalProxyGroupId);
            gp.tag = std::string(kCanonicalProxyGroupTag);
            gp.name = "Proxy";
            gp.mode = "selector";
            gp.filters.push_back({.subscription_id = "*"});
            ws.groups.insert(ws.groups.begin(), std::move(gp));
        } else {
            it->tag = std::string(kCanonicalProxyGroupTag);
            if (it->name.empty()) it->name = "Proxy";
        }
    }

    auto load_and_upgrade_workspace(std::string_view workspace_json, std::string_view active_profile_id)
        -> std::expected<LoadedWorkspace, std::string> {
        if (workspace_json.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("workspace.json exceeds 8 MiB limit");
        SchemaProbe probe{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(probe, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
        if (probe.schema_version != 1 && probe.schema_version != 2)
            return std::unexpected("unsupported workspace schema_version");

        if (probe.schema_version == 2) {
            LoadedWorkspace out{};
            out.source_schema_version = 2;
            if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(out.ws, workspace_json))
                return std::unexpected("invalid workspace.json: " + format_json_error(
                    static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
            out.ws.schema_version = 2;
            ensure_v2_tags(out.ws);
            if (out.ws.groups.empty() && !out.ws.outbounds.empty()) ensure_canonical_proxy_group(out.ws);
            if (out.ws.routing_schemes.empty()) {
                out.ws.routing_schemes.push_back({.id = "rs_default", .name = "Default", .default_target = std::string(kCanonicalProxyGroupId)});
            }
            if (out.ws.active_routing_scheme_id.empty() && !out.ws.routing_schemes.empty())
                out.ws.active_routing_scheme_id = out.ws.routing_schemes.front().id;
            return out;
        }

        // Transparent v1 -> v2 up-converter (never bumps revision).
        V1Workspace v1{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(v1, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));

        LoadedWorkspace out{};
        out.source_schema_version = 1;
        auto& ws = out.ws;
        ws.schema_version = 2;
        ws.revision = v1.revision;
        ws.updated_at_ms = v1.updated_at_ms;
        ws.active_config_mode = "workspace";

        std::unordered_map<std::string, V1Profile const*> v1_by_id;
        std::unordered_set<std::string> used_ids;
        std::unordered_set<std::string> used_tags{"direct", "block", "proxy"};
        for (auto const& p : v1.profiles) {
            if (!p.id.empty()) { v1_by_id.emplace(p.id, &p); used_ids.insert(p.id); }
        }

        // 1. Subscriptions (+ prev/next detour lookup)
        std::unordered_map<std::string, V1Subscription const*> v1_sub_by_id;
        for (auto const& s : v1.subscriptions) {
            v1_sub_by_id.emplace(s.id, &s);
            WorkspaceSubscription sub{};
            sub.id = s.id;
            sub.name = !s.remarks.empty() ? s.remarks : s.id;
            sub.kind = "node_list";
            sub.full_config_mode = "imported_graph";
            sub.default_detour_target = s.prev_profile_id;
            sub.include_regex = s.include_regex;
            sub.exclude_regex = s.exclude_regex;
            sub.url = s.url;
            sub.more_urls = s.more_urls;
            sub.enabled = s.enabled;
            sub.auto_update_minutes = s.auto_update_minutes;
            sub.user_agent = s.user_agent;
            sub.request_headers = s.request_headers;
            sub.usage = s.usage;
            sub.updated_at_ms = s.updated_at_ms;
            ws.subscriptions.push_back(std::move(sub));
        }

        // 2. Migrate profiles -> outbounds / groups / raw_configs (with shared chain-hop cloning)
        auto alloc_clone_id = [&](std::string const& base) -> std::string {
            std::string cand = base;
            for (unsigned n = 2; !used_ids.insert(cand).second; ++n) cand = base + "_" + std::to_string(n);
            return cand;
        };
        std::int32_t ob_order = 0, grp_order = 1;
        for (auto const& p : v1.profiles) {
            if (p.id.empty()) continue;
            auto disp = !p.remarks.empty() ? p.remarks : p.id;
            if (p.kind == "node" || p.kind == "custom_outbound") {
                std::string prev_id, next_id;
                if (!p.subscription_id.empty()) {
                    if (auto sit = v1_sub_by_id.find(p.subscription_id); sit != v1_sub_by_id.end()) {
                        prev_id = sit->second->prev_profile_id;
                        next_id = sit->second->next_profile_id;
                    }
                }
                if (!next_id.empty()) {
                    auto nit = v1_by_id.find(next_id);
                    if (nit != v1_by_id.end() && (nit->second->kind == "node" || nit->second->kind == "custom_outbound")) {
                        // Clone inner node detouring through prev_id, then exit hop preserving p.id!
                        auto inner_id = alloc_clone_id(p.id + "_mid");
                        auto inner_ob = make_outbound_from_v1(p, inner_id, disp + " (hop)", prev_id, used_tags, ob_order++);
                        inner_ob.subscription_id.clear();
                        ws.outbounds.push_back(std::move(inner_ob));
                        auto exit_ob = make_outbound_from_v1(*nit->second, p.id, disp, inner_id, used_tags, ob_order++);
                        exit_ob.subscription_id = p.subscription_id;
                        ws.outbounds.push_back(std::move(exit_ob));
                        continue;
                    }
                }
                ws.outbounds.push_back(make_outbound_from_v1(p, p.id, disp, prev_id, used_tags, ob_order++));
            } else if (p.kind == "proxy_chain") {
                std::unordered_set<std::string> visiting{p.id};
                std::vector<V1Profile const*> flat_hops;
                auto ok = expand_v1_chain(v1_by_id, p.proxy_chain.hop_ids, visiting, flat_hops);
                bool has_dup = false;
                if (ok) {
                    for (std::size_t i = 0; i < flat_hops.size() && !has_dup; ++i)
                        for (std::size_t j = i + 1; j < flat_hops.size(); ++j)
                            if (flat_hops[i]->id == flat_hops[j]->id) { has_dup = true; break; }
                }
                if (!ok || flat_hops.empty() || has_dup) {
                    std::string err_msg = !ok ? ok.error() : (has_dup ? "proxy_chain contains duplicate/cyclic hop" : "proxy_chain resolved to zero hops");
                    out.v1_broken_chain_errors.emplace(p.id, err_msg);
                    out.warnings.push_back("v1 proxy_chain '" + p.id + "' marked detour_broken: " + err_msg);
                    WorkspaceOutbound broken{};
                    broken.id = p.id;
                    broken.tag = make_collision_free_tag("ob_", p.id);
                    used_tags.insert(broken.tag);
                    broken.name = disp;
                    broken.detour_broken = true;
                    broken.sort_order = ob_order++;
                    ws.outbounds.push_back(std::move(broken));
                    continue;
                }
                if (flat_hops.size() == 1) {
                    auto single = make_outbound_from_v1(*flat_hops[0], p.id, disp, {}, used_tags, ob_order++);
                    single.subscription_id = p.subscription_id;
                    ws.outbounds.push_back(std::move(single));
                } else {
                    std::string prev_hop_id = flat_hops[0]->id;
                    for (std::size_t i = 1; i + 1 < flat_hops.size(); ++i) {
                        auto hop_id = alloc_clone_id(p.id + "_h" + std::to_string(i));
                        auto hop_name = !flat_hops[i]->remarks.empty() ? flat_hops[i]->remarks : hop_id;
                        auto hop_ob = make_outbound_from_v1(*flat_hops[i], hop_id, hop_name, prev_hop_id, used_tags, ob_order++);
                        hop_ob.subscription_id.clear();
                        ws.outbounds.push_back(std::move(hop_ob));
                        prev_hop_id = hop_id;
                    }
                    // Final exit hop preserves chain's p.id so routes/groups/telemetry stay intact!
                    auto exit_ob = make_outbound_from_v1(*flat_hops.back(), p.id, disp, prev_hop_id, used_tags, ob_order++);
                    exit_ob.subscription_id = p.subscription_id;
                    ws.outbounds.push_back(std::move(exit_ob));
                }
            } else if (p.kind == "policy_group") {
                WorkspaceGroup g{};
                g.id = p.id;
                std::string tag = make_collision_free_tag("grp_", p.id);
                for (unsigned n = 2; !used_tags.insert(tag).second; ++n)
                    tag = make_collision_free_tag("grp_", p.id + "#" + std::to_string(n));
                g.tag = std::move(tag);
                g.name = disp;
                auto strat = lower_ascii(p.policy_group.strategy);
                g.mode = (strat == "url-test" || strat == "fallback" || strat == "load-balance") ? strat : "selector";
                g.static_members = p.policy_group.member_ids;
                if (!p.policy_group.dynamic_sub_id.empty()) {
                    g.filters.push_back({
                        .subscription_id = p.policy_group.dynamic_sub_id,
                        .include_regex = p.policy_group.include_regex,
                        .exclude_regex = p.policy_group.exclude_regex,
                    });
                }
                g.probe.url = p.policy_group.probe_url;
                g.probe.interval_ms = p.policy_group.probe_interval_ms ? p.policy_group.probe_interval_ms : 300000;
                g.probe.tolerance_ms = p.policy_group.tolerance_ms;
                g.probe.concurrency = 8;
                g.probe.idle_timeout_ms = 300000;
                g.interrupt_exist_connections = p.policy_group.interrupt_exist_connections;
                g.sort_order = grp_order++;
                ws.groups.push_back(std::move(g));
            } else if (p.kind == "full_custom_kdl") {
                ws.raw_configs.push_back({
                    .id = p.id, .name = disp, .subscription_id = p.subscription_id,
                    .untrusted = !p.subscription_id.empty(), .override_dns = false, .kdl = p.full_custom_kdl,
                });
                if (!active_profile_id.empty() && active_profile_id == p.id)
                    ws.active_config_mode = "raw_config:" + p.id;
            }
        }

        // 3. Seed canonical grp_proxy (tag="proxy", filters=[{subscription_id:"*"}])
        ensure_canonical_proxy_group(ws);
        if (!active_profile_id.empty() && ws.active_config_mode == "workspace") {
            auto& gp = ws.groups.front();
            auto git = std::ranges::find(ws.groups, active_profile_id, &WorkspaceGroup::id);
            if (git != ws.groups.end() && git->id != kCanonicalProxyGroupId) {
                gp.static_members.insert(gp.static_members.begin(), std::string(active_profile_id));
                gp.selected_target = std::string(active_profile_id);
            } else if (std::ranges::any_of(ws.outbounds, [&](auto const& o) { return o.id == active_profile_id; })) {
                gp.selected_target = std::string(active_profile_id);
            }
        } else if (!ws.outbounds.empty() && ws.active_config_mode == "workspace") {
            ws.groups.front().selected_target = ws.outbounds.front().id;
        }

        // 4. Migrate routing_profiles -> routing_schemes (drop unmodified global/direct presets; hoist host flags)
        std::string v1_active_rp_id;
        for (auto const& rp : v1.routing_profiles) {
            if (rp.is_active) {
                v1_active_rp_id = rp.id;
                if (rp.auto_detect_interface) out.host_auto_detect_interface = true;
                if (rp.find_process) out.host_find_process = true;
                break;
            }
        }
        auto is_unmodified_preset = [](V1RoutingProfile const& rp) {
            auto id_l = lower_ascii(rp.id);
            auto def_l = lower_ascii(rp.default_outbound);
            return rp.rules.empty() &&
                   ((id_l == "global" && (def_l == "proxy" || def_l.empty())) ||
                    (id_l == "direct" && def_l == "direct"));
        };
        std::size_t non_preset_count = 0;
        for (auto const& rp : v1.routing_profiles) if (!is_unmodified_preset(rp)) ++non_preset_count;
        for (auto const& rp : v1.routing_profiles) {
            if (non_preset_count > 0 && is_unmodified_preset(rp)) continue;
            WorkspaceRoutingScheme sc{};
            sc.id = rp.id.empty() ? "rs_default" : rp.id;
            sc.name = rp.name.empty() ? sc.id : rp.name;
            sc.domain_strategy = rp.domain_strategy.empty() ? "as-is" : rp.domain_strategy;
            sc.default_target = normalize_target_ref(rp.default_outbound.empty() ? "proxy" : rp.default_outbound);
            for (auto const& r : rp.rules) {
                WorkspaceRoutingRule nr{};
                nr.id = r.id; nr.enabled = r.enabled; nr.locked = r.locked; nr.scope = r.scope;
                auto tt = lower_ascii(r.target_type);
                if (tt == "direct") nr.target = "direct";
                else if (tt == "block") nr.target = "block";
                else if (tt == "profile_id" && !r.target_profile_id.empty()) nr.target = r.target_profile_id;
                else nr.target = std::string(kCanonicalProxyGroupId);
                nr.domains = r.domains; nr.ips = r.ips; nr.rule_sets = r.rule_sets;
                nr.ports = r.ports; nr.networks = r.networks; nr.protocols = r.protocols;
                nr.desktop_process = r.desktop_process; nr.android_packages = r.android_packages;
                nr.tls_fragment = r.tls_fragment;
                sc.rules.push_back(std::move(nr));
            }
            ws.routing_schemes.push_back(std::move(sc));
        }
        if (ws.routing_schemes.empty()) {
            ws.routing_schemes.push_back({.id = "rs_default", .name = "Default", .default_target = std::string(kCanonicalProxyGroupId)});
        }
        if (!v1_active_rp_id.empty() &&
            std::ranges::any_of(ws.routing_schemes, [&](auto const& s) { return s.id == v1_active_rp_id; }))
            ws.active_routing_scheme_id = v1_active_rp_id;
        else
            ws.active_routing_scheme_id = ws.routing_schemes.front().id;

        // 5. Migrate DNS (dropping 3 dead toggles with deprecation warnings) & rule_set_assets -> rule_sets
        ws.dns.mode = v1.dns.mode;
        ws.dns.raw_kdl = v1.dns.raw_kdl;
        auto const& sd1 = v1.dns.simple;
        if (sd1.parallel_query) out.warnings.push_back("deprecated v1 dns.simple.parallel_query dropped during v2 upgrade");
        if (!sd1.direct_expected_rule_sets.empty()) out.warnings.push_back("deprecated v1 dns.simple.direct_expected_rule_sets dropped during v2 upgrade");
        if (sd1.fake_ip_global) out.warnings.push_back("deprecated v1 dns.simple.fake_ip_global dropped during v2 upgrade");
        ws.dns.simple.bootstrap_dns = sd1.bootstrap_dns;
        ws.dns.simple.direct_dns = sd1.direct_dns;
        ws.dns.simple.remote_dns = sd1.remote_dns;
        ws.dns.simple.remote_detour_target = std::string(kCanonicalProxyGroupId);
        ws.dns.simple.fake_ip_enabled = sd1.fake_ip_enabled;
        ws.dns.simple.fake_ip_v4_pool = sd1.fake_ip_v4_pool;
        ws.dns.simple.fake_ip_v6_pool = sd1.fake_ip_v6_pool;
        ws.dns.simple.block_aaaa = sd1.block_aaaa;
        ws.dns.simple.block_svcb_https = sd1.block_svcb_https;
        ws.dns.simple.serve_stale_seconds = sd1.serve_stale_seconds;
        ws.dns.simple.use_system_hosts = sd1.use_system_hosts;
        ws.dns.simple.hosts = sd1.hosts;
        ws.dns.simple.strategy = sd1.strategy;
        ws.rule_sets = std::move(v1.rule_set_assets);

        // 6. Legacy full_template -> raw_configs entry + preserve overlay metadata for v1 compose compatibility
        if (v1.full_template.enabled && !trim(v1.full_template.template_kdl).empty()) {
            out.v1_template = v1.full_template;
            ws.raw_configs.push_back({
                .id = "raw_full_template", .name = "Legacy Template",
                .untrusted = false, .override_dns = false, .kdl = v1.full_template.template_kdl,
            });
        }
        return out;
    }
}

namespace provider {
    using namespace ws_detail;

    auto upgrade_workspace_json(std::string_view workspace_json, std::string_view active_profile_id)
        -> WorkspaceUpgradeResult {
        WorkspaceUpgradeResult res{};
        auto loaded = load_and_upgrade_workspace(workspace_json, active_profile_id);
        if (!loaded) {
            res.errors.push_back(loaded.error());
            return res;
        }
        auto encoded = glaze::write_json(loaded->ws);
        if (!encoded) {
            res.errors.push_back("failed to serialize upgraded Workspace v2 JSON");
            return res;
        }
        res.ok = true;
        res.source_schema_version = loaded->source_schema_version;
        res.host_auto_detect_interface = loaded->host_auto_detect_interface;
        res.host_find_process = loaded->host_find_process;
        res.warnings = std::move(loaded->warnings);
        res.workspace_json = std::move(*encoded);
        return res;
    }

    auto serialize_upgrade_result_json(WorkspaceUpgradeResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"source_schema_version\":"; out += std::to_string(r.source_schema_version);
        if (r.host_auto_detect_interface)
            out += std::string(",\"host_auto_detect_interface\":") + (*r.host_auto_detect_interface ? "true" : "false");
        if (r.host_find_process)
            out += std::string(",\"host_find_process\":") + (*r.host_find_process ? "true" : "false");
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += ",\"workspace_json\":"; out += json_quote(r.workspace_json);
        out += "}\n";
        return out;
    }
}
