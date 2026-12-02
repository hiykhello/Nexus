// Canonical Workspace v1 -> v2 up-converter shared by workspace_from_json and SQLite 1->2 migration.
// Matches Core src/provider/workspace_upgrade.cpp semantics byte-for-byte (never bumps revision).
#pragma once

#include "sha256_util.hpp"
#include "workspace_json_codec.hpp"

namespace desktop::ws_upgrade {
    struct V1PolicyGroup {
        std::string strategy = "selector", dynamic_sub_id, include_regex, exclude_regex;
        std::vector<std::string> member_ids;
        std::string probe_url = "https://www.gstatic.com/generate_204";
        std::int64_t probe_interval_ms = 300000, tolerance_ms = 50;
        bool interrupt_exist_connections = false;
    };

    struct V1Profile {
        std::string id, remarks, subscription_id, kind = "node";
        NodeConfig node{};
        std::string custom_outbound_kdl, full_custom_kdl;
        V1PolicyGroup policy_group{};
        std::vector<std::string> proxy_chain_hops;
        bool pinned = false;
    };

    struct V1Subscription {
        std::string id, remarks, url, user_agent, include_regex, exclude_regex, prev_profile_id, next_profile_id;
        std::vector<std::string> more_urls;
        bool enabled = true;
        std::int64_t auto_update_minutes = 0, updated_at_ms = 0;
        std::vector<std::pair<std::string, std::string>> request_headers;
        SubscriptionUsage usage{};
    };

    struct V1RoutingRule {
        std::string id, scope = "both", target_type = "proxy", target_profile_id;
        bool enabled = true, locked = false, tls_fragment = false;
        std::vector<std::string> domains, ips, rule_sets, ports, networks, protocols, desktop_process, android_packages;
    };

    struct V1RoutingProfile {
        std::string id, name, domain_strategy = "as-is", default_outbound = "proxy";
        bool is_active = false, auto_detect_interface = false, find_process = false;
        std::vector<V1RoutingRule> rules;
    };

    struct V1WorkspaceBundle {
        std::int64_t revision = 0, updated_at_ms = 0;
        std::string active_profile_id;
        std::vector<V1Profile> profiles;
        std::vector<V1Subscription> subscriptions;
        std::vector<V1RoutingProfile> routing_profiles;
        DnsConfig dns{};
        std::vector<RuleSetAsset> rule_set_assets;
        bool full_template_enabled = false;
        std::string full_template_kdl;
    };

    struct V1UpgradeResult {
        WorkspaceDocument doc{};
        std::optional<bool> host_auto_detect_interface;
        std::optional<bool> host_find_process;
        std::vector<std::string> warnings;
    };

    inline auto parse_v1_profile_json(JsonObject const& o) -> V1Profile {
        V1Profile p{};
        p.id = json_get_string(o, "id");
        p.remarks = json_get_string(o, "remarks");
        if (p.remarks.empty()) p.remarks = json_get_string(o, "name");
        p.subscription_id = json_get_string(o, "subscription_id");
        p.kind = json_get_string(o, "kind", "node");
        if (auto const* nv = json_find(o, "node"); nv && nv->is_object())
            p.node = ws_codec::node_from_json(std::get<JsonObject>(nv->data));
        p.custom_outbound_kdl = json_get_string(o, "custom_outbound_kdl");
        p.full_custom_kdl = json_get_string(o, "full_custom_kdl");
        if (auto const* gv = json_find(o, "policy_group"); gv && gv->is_object()) {
            auto const& go = std::get<JsonObject>(gv->data);
            p.policy_group.strategy = json_get_string(go, "strategy", "selector");
            p.policy_group.member_ids = json_get_string_vec(go, "member_ids");
            p.policy_group.dynamic_sub_id = json_get_string(go, "dynamic_sub_id");
            p.policy_group.include_regex = json_get_string(go, "include_regex");
            p.policy_group.exclude_regex = json_get_string(go, "exclude_regex");
            p.policy_group.probe_url = json_get_string(go, "probe_url", "https://www.gstatic.com/generate_204");
            p.policy_group.probe_interval_ms = json_get_i64(go, "probe_interval_ms", 300000);
            p.policy_group.tolerance_ms = json_get_i64(go, "tolerance_ms", 50);
            p.policy_group.interrupt_exist_connections = json_get_bool(go, "interrupt_exist_connections", false);
        }
        if (auto const* cv = json_find(o, "proxy_chain"); cv && cv->is_object()) {
            p.proxy_chain_hops = json_get_string_vec(std::get<JsonObject>(cv->data), "hop_ids");
        }
        return p;
    }

    inline auto parse_v1_sub_json(JsonObject const& o) -> V1Subscription {
        V1Subscription s{};
        s.id = json_get_string(o, "id");
        s.remarks = json_get_string(o, "remarks");
        if (s.remarks.empty()) s.remarks = json_get_string(o, "name");
        s.url = json_get_string(o, "url");
        s.more_urls = json_get_string_vec(o, "more_urls");
        s.enabled = json_get_bool(o, "enabled", true);
        s.auto_update_minutes = json_get_i64(o, "auto_update_minutes", 0);
        s.user_agent = json_get_string(o, "user_agent");
        s.request_headers = ws_codec::pairs_from_obj(o, "request_headers");
        s.include_regex = json_get_string(o, "include_regex");
        s.exclude_regex = json_get_string(o, "exclude_regex");
        s.prev_profile_id = json_get_string(o, "prev_profile_id");
        s.next_profile_id = json_get_string(o, "next_profile_id");
        s.updated_at_ms = json_get_i64(o, "updated_at_ms", 0);
        if (auto const* uv = json_find(o, "usage"); uv && uv->is_object()) {
            auto const& uo = std::get<JsonObject>(uv->data);
            s.usage.upload_bytes = json_get_i64(uo, "upload_bytes", 0);
            s.usage.download_bytes = json_get_i64(uo, "download_bytes", 0);
            s.usage.total_bytes = json_get_i64(uo, "total_bytes", 0);
            s.usage.expire_unix_sec = json_get_i64(uo, "expire_unix_sec", 0);
            s.usage.profile_title = json_get_string(uo, "profile_title");
            s.usage.web_page_url = json_get_string(uo, "web_page_url");
            s.usage.support_url = json_get_string(uo, "support_url");
        }
        return s;
    }

    inline auto parse_v1_routing_json(JsonObject const& o) -> V1RoutingProfile {
        V1RoutingProfile rp{};
        rp.id = json_get_string(o, "id");
        rp.name = json_get_string(o, "name");
        rp.is_active = json_get_bool(o, "is_active", false);
        rp.domain_strategy = json_get_string(o, "domain_strategy", "as-is");
        rp.default_outbound = json_get_string(o, "default_outbound");
        if (rp.default_outbound.empty()) rp.default_outbound = json_get_string(o, "default_action", "proxy");
        rp.auto_detect_interface = json_get_bool(o, "auto_detect_interface", false);
        rp.find_process = json_get_bool(o, "find_process", false);
        if (auto const* ra = json_find(o, "rules"); ra && ra->is_array()) {
            for (auto const& re : std::get<JsonArray>(ra->data)) {
                if (!re.is_object()) continue;
                auto const& ro = std::get<JsonObject>(re.data);
                rp.rules.push_back({
                    .id = json_get_string(ro, "id"),
                    .scope = json_get_string(ro, "scope", "both"),
                    .target_type = json_get_string(ro, "target_type", "proxy"),
                    .target_profile_id = json_get_string(ro, "target_profile_id"),
                    .enabled = json_get_bool(ro, "enabled", true),
                    .locked = json_get_bool(ro, "locked", false),
                    .tls_fragment = json_get_bool(ro, "tls_fragment", false),
                    .domains = json_get_string_vec(ro, "domains"),
                    .ips = json_get_string_vec(ro, "ips"),
                    .rule_sets = json_get_string_vec(ro, "rule_sets"),
                    .ports = json_get_string_vec(ro, "ports"),
                    .networks = json_get_string_vec(ro, "networks"),
                    .protocols = json_get_string_vec(ro, "protocols"),
                    .desktop_process = json_get_string_vec(ro, "desktop_process"),
                    .android_packages = json_get_string_vec(ro, "android_packages"),
                });
            }
        }
        return rp;
    }

    namespace detail {
        inline auto v1_node_is_xhttp(V1Profile const& p) noexcept -> bool {
            if (p.kind != "node") return false;
            auto pr = ws_hash::lower_ascii(p.node.protocol);
            auto tr = ws_hash::lower_ascii(p.node.transport.type);
            return pr == "vless" && (tr == "xhttp" || tr == "splithttp");
        }

        inline auto expand_v1_chain(
            std::unordered_map<std::string, V1Profile const*> const& by_id,
            std::vector<std::string> const& hop_ids,
            std::unordered_set<std::string>& visiting,
            std::vector<V1Profile const*>& flat_hops) -> std::expected<void, std::string> {
            if (hop_ids.empty()) return std::unexpected("proxy_chain has no hops");
            for (auto const& hid : hop_ids) {
                auto it = by_id.find(hid);
                if (it == by_id.end()) return std::unexpected("proxy_chain hop not found: " + hid);
                if (visiting.contains(hid)) return std::unexpected("proxy_chain cycle at: " + hid);
                auto const* hp = it->second;
                if (hp->kind == "full_custom_kdl" || hp->kind == "policy_group" || v1_node_is_xhttp(*hp)) {
                    return std::unexpected("unsupported proxy_chain hop: " + hid);
                }
                if (hp->kind == "proxy_chain") {
                    visiting.insert(hid);
                    if (auto ok = expand_v1_chain(by_id, hp->proxy_chain_hops, visiting, flat_hops); !ok) return ok;
                    visiting.erase(hid);
                } else if (hp->kind == "node" || hp->kind == "custom_outbound") {
                    flat_hops.push_back(hp);
                } else {
                    return std::unexpected("unsupported proxy_chain hop kind: " + hp->kind);
                }
            }
            return {};
        }

        inline auto make_ob_from_v1(V1Profile const& p, std::string id, std::string name, std::string detour,
                                    std::unordered_set<std::string>& used_tags, std::int64_t sort_order,
                                    bool pinned) -> OutboundItem {
            OutboundItem ob{};
            ob.id = std::move(id);
            std::string tag = ws_hash::make_collision_free_tag("ob_", ob.id);
            for (unsigned n = 2; !used_tags.insert(tag).second; ++n)
                tag = ws_hash::make_collision_free_tag("ob_", ob.id + "#" + std::to_string(n));
            ob.tag = std::move(tag);
            ob.name = name.empty() ? ob.id : std::move(name);
            ob.subscription_id = p.subscription_id;
            ob.kind = (p.kind == "custom_outbound") ? "custom_kdl" : "protocol";
            if (ob.kind == "protocol") ob.node = p.node;
            else ob.custom_kdl = p.custom_outbound_kdl;
            ob.detour_target = std::move(detour);
            ob.pinned = pinned;
            ob.sort_order = sort_order;
            return ob;
        }
    }

    inline auto upgrade_v1_bundle_to_v2(V1WorkspaceBundle const& v1) -> V1UpgradeResult {
        V1UpgradeResult out{};
        auto& ws = out.doc;
        ws.schema_version = 2;
        ws.revision = v1.revision; // NEVER bump revision on schema migration!
        ws.updated_at_ms = v1.updated_at_ms;
        ws.active_config_mode = "workspace";

        std::unordered_map<std::string, V1Profile const*> v1_by_id;
        std::unordered_set<std::string> used_ids;
        std::unordered_set<std::string> used_tags{"direct", "block", "proxy"};
        for (auto const& p : v1.profiles) {
            if (!p.id.empty()) { v1_by_id.emplace(p.id, &p); used_ids.insert(p.id); }
        }

        std::unordered_map<std::string, V1Subscription const*> v1_sub_by_id;
        for (auto const& s : v1.subscriptions) {
            v1_sub_by_id.emplace(s.id, &s);
            ws.subscriptions.push_back({
                .id = s.id,
                .name = !s.remarks.empty() ? s.remarks : s.id,
                .kind = "node_list",
                .full_config_mode = "imported_graph",
                .default_detour_target = s.prev_profile_id,
                .include_regex = s.include_regex,
                .exclude_regex = s.exclude_regex,
                .url = s.url,
                .more_urls = s.more_urls,
                .enabled = s.enabled,
                .auto_update_minutes = s.auto_update_minutes,
                .user_agent = s.user_agent,
                .request_headers = s.request_headers,
                .usage = s.usage,
                .updated_at_ms = s.updated_at_ms,
            });
        }

        auto alloc_clone_id = [&](std::string const& base) -> std::string {
            std::string cand = base;
            for (unsigned n = 2; !used_ids.insert(cand).second; ++n) cand = base + "_" + std::to_string(n);
            return cand;
        };

        std::int64_t ob_order = 0, grp_order = 1;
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
                        auto inner_id = alloc_clone_id(p.id + "_mid");
                        auto inner_ob = detail::make_ob_from_v1(p, inner_id, disp + " (hop)", prev_id, used_tags, ob_order++, false);
                        inner_ob.subscription_id.clear();
                        ws.outbounds.push_back(std::move(inner_ob));
                        auto exit_ob = detail::make_ob_from_v1(*nit->second, p.id, disp, inner_id, used_tags, ob_order++, p.pinned);
                        exit_ob.subscription_id = p.subscription_id;
                        ws.outbounds.push_back(std::move(exit_ob));
                        continue;
                    }
                }
                ws.outbounds.push_back(detail::make_ob_from_v1(p, p.id, disp, prev_id, used_tags, ob_order++, p.pinned));
            } else if (p.kind == "proxy_chain") {
                std::unordered_set<std::string> visiting{p.id};
                std::vector<V1Profile const*> flat_hops;
                auto ok = detail::expand_v1_chain(v1_by_id, p.proxy_chain_hops, visiting, flat_hops);
                bool has_dup = false;
                if (ok) {
                    for (std::size_t i = 0; i < flat_hops.size() && !has_dup; ++i)
                        for (std::size_t j = i + 1; j < flat_hops.size(); ++j)
                            if (flat_hops[i]->id == flat_hops[j]->id) { has_dup = true; break; }
                }
                if (!ok || flat_hops.empty() || has_dup) {
                    out.warnings.push_back("v1 proxy_chain '" + p.id + "' marked detour_broken");
                    OutboundItem broken{};
                    broken.id = p.id;
                    broken.tag = ws_hash::make_collision_free_tag("ob_", p.id);
                    used_tags.insert(broken.tag);
                    broken.name = disp;
                    broken.detour_broken = true;
                    broken.pinned = p.pinned;
                    broken.sort_order = ob_order++;
                    ws.outbounds.push_back(std::move(broken));
                    continue;
                }
                if (flat_hops.size() == 1) {
                    auto single = detail::make_ob_from_v1(*flat_hops[0], p.id, disp, {}, used_tags, ob_order++, p.pinned);
                    single.subscription_id = p.subscription_id;
                    ws.outbounds.push_back(std::move(single));
                } else {
                    std::string prev_hop_id = flat_hops[0]->id;
                    for (std::size_t i = 1; i + 1 < flat_hops.size(); ++i) {
                        auto hop_id = alloc_clone_id(p.id + "_h" + std::to_string(i));
                        auto hop_name = !flat_hops[i]->remarks.empty() ? flat_hops[i]->remarks : hop_id;
                        auto hop_ob = detail::make_ob_from_v1(*flat_hops[i], hop_id, hop_name, prev_hop_id, used_tags, ob_order++, false);
                        hop_ob.subscription_id.clear();
                        ws.outbounds.push_back(std::move(hop_ob));
                        prev_hop_id = hop_id;
                    }
                    auto exit_ob = detail::make_ob_from_v1(*flat_hops.back(), p.id, disp, prev_hop_id, used_tags, ob_order++, p.pinned);
                    exit_ob.subscription_id = p.subscription_id;
                    ws.outbounds.push_back(std::move(exit_ob));
                }
            } else if (p.kind == "policy_group") {
                GroupItem g{};
                g.id = p.id;
                std::string tag = ws_hash::make_collision_free_tag("grp_", p.id);
                for (unsigned n = 2; !used_tags.insert(tag).second; ++n)
                    tag = ws_hash::make_collision_free_tag("grp_", p.id + "#" + std::to_string(n));
                g.tag = std::move(tag);
                g.name = disp;
                auto strat = ws_hash::lower_ascii(p.policy_group.strategy);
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
                g.interrupt_exist_connections = p.policy_group.interrupt_exist_connections;
                g.sort_order = grp_order++;
                ws.groups.push_back(std::move(g));
            } else if (p.kind == "full_custom_kdl") {
                ws.raw_configs.push_back({
                    .id = p.id, .name = disp, .subscription_id = p.subscription_id,
                    .untrusted = !p.subscription_id.empty(), .override_dns = false, .kdl = p.full_custom_kdl,
                });
                if (!v1.active_profile_id.empty() && v1.active_profile_id == p.id) {
                    ws.active_config_mode = "raw_config:" + p.id;
                }
            }
        }

        // Seed canonical grp_proxy (tag="proxy", filters=[{subscription_id:"*"}])
        GroupItem gp{};
        gp.id = std::string(kCanonicalProxyGroupId);
        gp.tag = std::string(kCanonicalProxyGroupTag);
        gp.name = "Proxy";
        gp.mode = "selector";
        gp.filters.push_back({.subscription_id = "*"});
        gp.sort_order = 0;
        if (!v1.active_profile_id.empty() && ws.active_config_mode == "workspace") {
            auto git = std::ranges::find(ws.groups, v1.active_profile_id, &GroupItem::id);
            if (git != ws.groups.end()) {
                gp.static_members.insert(gp.static_members.begin(), v1.active_profile_id);
                gp.selected_target = v1.active_profile_id;
            } else if (std::ranges::any_of(ws.outbounds, [&](auto const& o) { return o.id == v1.active_profile_id; })) {
                gp.selected_target = v1.active_profile_id;
            }
        } else if (!ws.outbounds.empty() && ws.active_config_mode == "workspace") {
            gp.selected_target = ws.outbounds.front().id;
        }
        ws.groups.insert(ws.groups.begin(), std::move(gp));

        // Migrate routing_profiles -> routing_schemes (drop unmodified global/direct presets; hoist host flags)
        std::string v1_active_rp_id;
        for (auto const& rp : v1.routing_profiles) {
            if (rp.is_active) {
                v1_active_rp_id = rp.id;
                if (rp.auto_detect_interface) out.host_auto_detect_interface = true;
                if (rp.find_process) out.host_find_process = true;
                break;
            }
        }
        if (!out.host_auto_detect_interface || !out.host_find_process) {
            for (auto const& rp : v1.routing_profiles) {
                if (!out.host_auto_detect_interface && rp.auto_detect_interface) out.host_auto_detect_interface = true;
                if (!out.host_find_process && rp.find_process) out.host_find_process = true;
            }
        }
        auto is_unmodified_preset = [](V1RoutingProfile const& rp) {
            auto id_l = ws_hash::lower_ascii(rp.id);
            auto def_l = ws_hash::lower_ascii(rp.default_outbound);
            return rp.rules.empty() &&
                   ((id_l == "global" && (def_l == "proxy" || def_l.empty())) ||
                    (id_l == "direct" && def_l == "direct"));
        };
        std::size_t non_preset_count = 0;
        for (auto const& rp : v1.routing_profiles) if (!is_unmodified_preset(rp)) ++non_preset_count;
        for (auto const& rp : v1.routing_profiles) {
            if (non_preset_count > 0 && is_unmodified_preset(rp)) continue;
            RoutingScheme sc{};
            sc.id = rp.id.empty() ? "rs_default" : rp.id;
            sc.name = rp.name.empty() ? sc.id : rp.name;
            sc.domain_strategy = rp.domain_strategy.empty() ? "as-is" : rp.domain_strategy;
            sc.default_target = ws_hash::normalize_target_ref(rp.default_outbound.empty() ? "proxy" : rp.default_outbound);
            for (auto const& r : rp.rules) {
                RoutingRule nr{};
                nr.id = r.id; nr.enabled = r.enabled; nr.locked = r.locked; nr.scope = r.scope;
                auto tt = ws_hash::lower_ascii(r.target_type);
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
            std::ranges::any_of(ws.routing_schemes, [&](auto const& s) { return s.id == v1_active_rp_id; })) {
            ws.active_routing_scheme_id = v1_active_rp_id;
        } else {
            ws.active_routing_scheme_id = ws.routing_schemes.front().id;
        }

        ws.dns = v1.dns;
        if (ws.dns.simple.remote_detour_target.empty()) ws.dns.simple.remote_detour_target = std::string(kCanonicalProxyGroupId);
        ws.rule_sets = v1.rule_set_assets;

        if (v1.full_template_enabled && !ws_hash::trim_ascii(v1.full_template_kdl).empty()) {
            ws.raw_configs.push_back({
                .id = "raw_full_template", .name = "Legacy Template",
                .untrusted = false, .override_dns = false, .kdl = v1.full_template_kdl,
            });
            if (ws.active_config_mode == "workspace") ws.active_config_mode = "raw_config:raw_full_template";
        }
        return out;
    }

    inline auto upgrade_v1_json_object_to_v2(JsonObject const& root, std::string_view active_profile_id = {}) -> V1UpgradeResult {
        V1WorkspaceBundle v1{};
        v1.revision = json_get_i64(root, "revision", 0);
        v1.updated_at_ms = json_get_i64(root, "updated_at_ms", 0);
        v1.active_profile_id = std::string(active_profile_id);
        if (auto const* arr = json_find(root, "profiles"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) v1.profiles.push_back(parse_v1_profile_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "subscriptions"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) v1.subscriptions.push_back(parse_v1_sub_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "routing_profiles"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) v1.routing_profiles.push_back(parse_v1_routing_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* dv = json_find(root, "dns"); dv && dv->is_object()) {
            v1.dns = ws_codec::dns_from_json(std::get<JsonObject>(dv->data));
        }
        if (auto const* arr = json_find(root, "rule_set_assets"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) v1.rule_set_assets.push_back(ws_codec::rule_set_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* ft = json_find(root, "full_template"); ft && ft->is_object()) {
            auto const& fo = std::get<JsonObject>(ft->data);
            v1.full_template_enabled = json_get_bool(fo, "enabled", false);
            v1.full_template_kdl = json_get_string(fo, "template_kdl");
        }
        return upgrade_v1_bundle_to_v2(v1);
    }
}
