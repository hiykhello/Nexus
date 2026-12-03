// Workspace v2 Proxies, Outbounds, Groups, Subscriptions, and Routing Schemes UI callbacks.
#pragma once

#include "workspace_profile_ops.hpp"
#include "workspace_ovpn_ops.hpp"

namespace desktop_ui_helpers {
    inline auto bind_profile_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        bind_ovpn_import_callbacks(ctx);

        ws.on_select_proxy_rail([&ctx](slint::SharedString kind_s, slint::SharedString id_s) {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_proxy_rail_kind(kind_s);
            g.set_proxy_rail_id(id_s);
            if (std::string_view(kind_s) == "group") {
                if (auto const* wg = desktop::find_group(ctx.doc, std::string_view(id_s))) {
                    ctx.ui.set_selected_group(slint::SharedString(wg->tag));
                    if (ctx.supervisor.running() && ctx.cached_groups && ctx.member_models) {
                        push_group_snapshot_to_ui(
                            ctx.ui, *ctx.cached_groups, *ctx.cached_groups, wg->tag, *ctx.member_models,
                            std::string_view(ctx.ui.get_member_filter()),
                            std::string_view(ctx.ui.get_member_sort()), ctx.pinned_members);
                    } else {
                        sync_offline_group_members_to_ui(ctx, wg->id);
                    }
                }
            }
            sync_workspace_to_ui(ctx);
        });

        ws.on_set_dash_sub_filter([&ctx](slint::SharedString sub) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_dash_sub_tab(sub);
            sync_workspace_to_ui(ctx);
        });
        ws.on_set_outbound_search([&ctx](slint::SharedString q) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_outbound_search(q);
            sync_workspace_to_ui(ctx);
        });
        ws.on_cycle_outbound_sort([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string cur(g.get_outbound_sort());
            g.set_outbound_sort(slint::SharedString(cur == "default" ? "latency" : cur == "latency" ? "name" : "default"));
            sync_workspace_to_ui(ctx);
        });

        // 1ms live PUT /v1/groups/{tag} hot-switch on BOTH TUN and Non-TUN!
        ws.on_select_outbound([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            auto const* ob = desktop::find_outbound(ctx.doc, id);
            if (!ob) return;
            if (!ctx.db->update_group_selected_target("grp_proxy", ob->id).has_value()) {
                auto msg = storage_error_text(ctx);
                ctx.ui.set_diagnostic_ok(false); ctx.ui.set_diagnostic_message(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            set_canonical_proxy_selected(ctx.doc, ob->id);
            ctx.telemetry.active_profile_id = ob->id;
            ctx.ui.set_active_profile(slint::SharedString(ob->name.empty() ? ob->id : ob->name));
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();

            auto live_tag = desktop::resolve_live_switch_tag(ctx.doc, ob->id);
            auto decision = desktop::decide_live_group_switch(
                ctx.supervisor.running(), ctx.running_selector_tag, ctx.running_selector_members, live_tag);
            if (decision.can_live_switch) {
                ctx.rate_tracker.mark_onset(ob->name.empty() ? ob->id : ob->name);
                ctx.worker.post([&ctx, decision, label = ob->name.empty() ? ob->id : ob->name, en] {
                    bool ok = ctx.http_ctrl.select_group(decision.selector_tag, decision.target_tag).ok;
                    std::optional<std::vector<desktop::OutboundGroupSnapshot>> fresh;
                    if (ok) {
                        if (auto gr = ctx.http_ctrl.groups(); gr.ok) fresh = desktop::parse_outbounds_json(gr.body);
                    }
                    auto msg = ok ? (tr(en, "已切换: ", "Switched: ") + label) : tr(en, "切换失败", "Switch failed");
                    on_ui_thread(ctx.weak_ui, [&ctx, ok, fresh = std::move(fresh), msg = std::move(msg)](auto& s) mutable {
                        if (fresh && ctx.cached_groups && ctx.member_models) {
                            push_group_snapshot_to_ui(*s, *ctx.cached_groups, std::move(*fresh),
                                std::string(s->get_selected_group()), *ctx.member_models,
                                std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), ctx.pinned_members);
                        }
                        push_toast(*s, msg, ok ? "success" : "error");
                        if (ctx.sync_tray) ctx.sync_tray();
                    });
                });
                return;
            }
            recompose_active_workspace(ctx, ob->id);
        });

        ws.on_toggle_pin_outbound([&ctx](slint::SharedString id_s) {
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            for (auto& ob : ctx.doc.outbounds) {
                if (ob.id == id) {
                    if (!ctx.db->set_outbound_pinned(ob.id, !ob.pinned).has_value()) {
                        push_toast(ctx.ui, storage_error_text(ctx), "error");
                        return;
                    }
                    ob.pinned = !ob.pinned;
                    sync_workspace_to_ui(ctx);
                    break;
                }
            }
        });

        ws.on_delete_outbound([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.outbounds, [&](auto const& o) { return o.id == id; });
            desktop::ensure_workspace_v2_invariants(next_doc);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            std::unordered_set<std::string> live;
            for (auto const& o : ctx.doc.outbounds) live.insert(o.id);
            (void)desktop::prune_telemetry_entries(ctx.telemetry, live);
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            push_toast(ctx.ui, tr(en, "已删除节点", "Outbound deleted"), "info");
            recompose_active_workspace(ctx);
        });

        ws.on_request_new_outbound([&ctx] { cancel_in_flight_ovpn_import(ctx); reset_editor_for_new_outbound(ctx); });
        ws.on_request_edit_outbound([&ctx](slint::SharedString id) { cancel_in_flight_ovpn_import(ctx); populate_editor_for_outbound(ctx, std::string_view(id)); });
        ws.on_request_new_group([&ctx] { cancel_in_flight_ovpn_import(ctx); reset_editor_for_new_group(ctx); });
        ws.on_request_edit_group([&ctx](slint::SharedString id) { cancel_in_flight_ovpn_import(ctx); populate_editor_for_group(ctx, std::string_view(id)); });

        ws.on_save_group_draft([&ctx](nexus_ui::PolicyGroupDraft d) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto members = split_csv_trim(std::string_view(d.member_ids_csv));
            auto dyn_sub = std::string(trim_ascii_ws(std::string_view(d.dynamic_sub_id)));
            auto inc = std::string(trim_ascii_ws(std::string_view(d.include_regex)));
            auto exc = std::string(trim_ascii_ws(std::string_view(d.exclude_regex)));
            if (members.empty() && dyn_sub.empty() && inc.empty() && exc.empty()) {
                push_toast(ctx.ui, tr(en, "需至少一个成员或规则", "Add member or filter"), "error");
                return;
            }
            auto next_doc = ctx.doc;
            std::string edit_id(trim_ascii_ws(std::string_view(d.edit_id)));
            std::string name(trim_ascii_ws(std::string_view(d.remarks)));
            if (name.empty()) name = "Group-" + std::to_string(next_doc.groups.size() + 1);
            desktop::GroupItem g{};
            g.name = name;
            g.mode = std::string(trim_ascii_ws(std::string_view(d.strategy)));
            if (g.mode.empty()) g.mode = "selector";
            g.static_members = std::move(members);
            if (!dyn_sub.empty() || !inc.empty() || !exc.empty()) {
                g.filters.push_back({dyn_sub.empty() ? "*" : dyn_sub, inc, exc});
            }
            g.probe.url = std::string(trim_ascii_ws(std::string_view(d.probe_url)));
            if (g.probe.url.empty()) g.probe.url = "https://www.gstatic.com/generate_204";
            g.probe.interval_ms = std::max<std::int64_t>(5000, parse_positive_i64_prefix(std::string_view(d.probe_interval_ms)));
            g.probe.tolerance_ms = std::max<std::int64_t>(0, parse_positive_i64_prefix(std::string_view(d.tolerance_ms)));
            g.interrupt_exist_connections = d.interrupt_exist;

            bool updated = false;
            if (!edit_id.empty()) {
                for (auto& existing : next_doc.groups) {
                    if (existing.id != edit_id) continue;
                    g.id = existing.id;
                    g.tag = existing.tag.empty() ? desktop::make_group_tag(existing.id) : existing.tag;
                    g.selected_target = existing.selected_target;
                    g.subscription_id = existing.subscription_id;
                    existing = std::move(g);
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                std::unordered_set<std::string> ids;
                for (auto const& x : next_doc.groups) ids.insert(x.id);
                auto base = "grp-" + desktop::sanitize_workspace_id(name);
                g.id = base;
                for (int n = 2; ids.contains(g.id); ++n) g.id = base + "-" + std::to_string(n);
                g.tag = desktop::make_group_tag(g.id);
                next_doc.groups.push_back(std::move(g));
            }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            ctx.ui.set_outbound_modal_open(false);
            push_toast(ctx.ui, tr(en, "已保存策略组: ", "Saved group: ") + name, "success");
            recompose_active_workspace(ctx);
        });

        ws.on_delete_group([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            if (id == "grp_proxy") return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.groups, [&](auto const& g) { return g.id == id && g.tag != "proxy"; });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            auto const& ws_g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (std::string_view(ws_g.get_proxy_rail_id()) == id) ws_g.set_proxy_rail_id(slint::SharedString("grp_proxy"));
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, tr(en, "已删除策略组", "Group deleted"), "info");
            recompose_active_workspace(ctx);
        });

        ws.on_import_clipboard_uris([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto clip = read_text_from_clipboard();
            auto sv = trim_ascii_ws(clip);
            if (sv.empty()) { push_toast(ctx.ui, tr(en, "剪贴板为空", "Clipboard empty"), "warn"); return; }
            if (sv.starts_with("nexus://")) { import_share_bundle_async(ctx, std::string(sv)); return; }
            if (desktop::looks_like_ovpn_config(sv)) { import_ovpn_content_async(ctx, std::string(sv), "clipboard"); return; }
            auto next_doc = ctx.doc;
            if (sv.starts_with("https://") || sv.starts_with("http://")) {
                auto res = upsert_subscription_v2(next_doc, "", "", "node_list", "imported_graph", sv, 0, "", "", "", "");
                if (!res) { push_toast(ctx.ui, res.error(), "error"); return; }
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                refresh_subscription_async(ctx, res->id);
                return;
            }
            auto lines = decode_subscription_lines(sv);
            std::unordered_set<std::string> ids;
            for (auto const& o : next_doc.outbounds) ids.insert(o.id);
            std::size_t added = 0;
            std::string last_id;
            for (auto const& ln : lines) {
                auto built = build_outbound_from_share_uri(ln, "manual", ids, next_doc.outbounds.size());
                if (!built) continue;
                ids.insert(built->id);
                last_id = built->id;
                next_doc.outbounds.push_back(std::move(*built));
                ++added;
            }
            if (added == 0) { push_toast(ctx.ui, tr(en, "无有效分享链接", "No valid URIs"), "error"); return; }
            if (active_proxy_selected_id(next_doc).empty()) set_canonical_proxy_selected(next_doc, last_id);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            push_toast(ctx.ui, std::format("{} ({})", tr(en, "已导入节点", "Imported"), added), "success");
            recompose_active_workspace(ctx, last_id);
        });

        // Subscriptions CRUD
        ws.on_start_new_subscription([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_edit_sub_id(slint::SharedString(""));
            g.set_sub_name(slint::SharedString(""));
            g.set_sub_kind(slint::SharedString("node_list"));
            g.set_sub_full_mode(slint::SharedString("imported_graph"));
            g.set_sub_url(slint::SharedString(""));
            g.set_sub_detour_id(slint::SharedString(""));
            g.set_sub_detour_name(slint::SharedString(""));
            g.set_sub_auto_min(slint::SharedString("0"));
            g.set_sub_include_regex(slint::SharedString(""));
            g.set_sub_exclude_regex(slint::SharedString(""));
            g.set_sub_user_agent(slint::SharedString(""));
            g.set_sub_editor_open(true);
        });

        ws.on_start_edit_subscription([&ctx](slint::SharedString sid) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            for (auto const& s : ctx.doc.subscriptions) {
                if (s.id != std::string_view(sid)) continue;
                g.set_edit_sub_id(slint::SharedString(s.id));
                g.set_sub_name(slint::SharedString(s.name));
                g.set_sub_kind(slint::SharedString(s.kind.empty() ? "node_list" : s.kind));
                g.set_sub_full_mode(slint::SharedString(s.full_config_mode.empty() ? "imported_graph" : s.full_config_mode));
                g.set_sub_url(slint::SharedString(s.url));
                g.set_sub_detour_id(slint::SharedString(s.default_detour_target));
                g.set_sub_detour_name(slint::SharedString(
                    s.default_detour_target.empty() ? "" : desktop::resolve_display_name(ctx.doc, s.default_detour_target, en)));
                g.set_sub_auto_min(slint::SharedString(std::to_string(s.auto_update_minutes)));
                g.set_sub_include_regex(slint::SharedString(s.include_regex));
                g.set_sub_exclude_regex(slint::SharedString(s.exclude_regex));
                g.set_sub_user_agent(slint::SharedString(s.user_agent));
                g.set_sub_editor_open(true);
                break;
            }
        });

        ws.on_save_subscription([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_doc = ctx.doc;
            auto res = upsert_subscription_v2(
                next_doc, std::string_view(g.get_edit_sub_id()), std::string_view(g.get_sub_name()),
                std::string_view(g.get_sub_kind()), std::string_view(g.get_sub_full_mode()),
                std::string_view(g.get_sub_url()), parse_positive_i64_prefix(std::string_view(g.get_sub_auto_min())),
                std::string_view(g.get_sub_include_regex()), std::string_view(g.get_sub_exclude_regex()),
                std::string_view(g.get_sub_user_agent()), std::string_view(g.get_sub_detour_id()));
            if (!res) { push_toast(ctx.ui, res.error(), "error"); return; }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            g.set_sub_editor_open(false);
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, (res->updated ? tr(en, "已更新订阅: ", "Updated: ") : tr(en, "已添加订阅: ", "Added: ")) + res->name, "success");
            if (!res->updated && res->is_remote) refresh_subscription_async(ctx, res->id);
            else recompose_active_workspace(ctx);
        });

        ws.on_refresh_subscription([&ctx](slint::SharedString sub_id) {
            refresh_subscription_async(ctx, std::string(trim_ascii_ws(std::string_view(sub_id))));
        });

        ws.on_delete_subscription([&ctx](slint::SharedString sid) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            auto moved = delete_subscription_safe(next_doc, std::string(sid));
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, moved > 0
                ? std::format("{} ({})", tr(en, "已删除订阅", "Subscription deleted"), moved)
                : tr(en, "已删除订阅", "Subscription deleted"), "info");
            recompose_active_workspace(ctx);
        });

        // Routing Schemes (selecting a scheme resets Mode -> Rule and triggers 1ms POST /v1/reload!)
        ws.on_select_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx)) return;
            std::string const id(rid);
            if (!desktop::find_routing_scheme(ctx.doc, id)) return;
            auto next_doc = ctx.doc;
            next_doc.active_routing_scheme_id = id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, /*reset_mode_rule=*/true);
        });

        ws.on_create_routing_scheme([&ctx](slint::SharedString name_s) {
            if (!require_writable_db(ctx)) return;
            std::string name(trim_ascii_ws(std::string_view(name_s)));
            if (name.empty()) return;
            auto next_doc = ctx.doc;
            auto id = "rs-" + desktop::sanitize_workspace_id(name) + "-" + std::to_string(next_doc.routing_schemes.size() + 1);
            next_doc.routing_schemes.push_back({.id = id, .name = name, .domain_strategy = "as-is", .default_target = "grp_proxy"});
            next_doc.active_routing_scheme_id = id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_duplicate_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx)) return;
            auto const* src = desktop::find_routing_scheme(ctx.doc, std::string_view(rid));
            if (!src) return;
            auto next_doc = ctx.doc;
            desktop::RoutingScheme copy = *src;
            copy.id = "rs-" + desktop::sanitize_workspace_id(src->name) + "-" + std::to_string(next_doc.routing_schemes.size() + 1);
            copy.name = src->name + " Copy";
            copy.source_subscription_id.clear();
            next_doc.routing_schemes.push_back(std::move(copy));
            next_doc.active_routing_scheme_id = next_doc.routing_schemes.back().id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_delete_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx) || ctx.doc.routing_schemes.size() <= 1) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.routing_schemes, [&](auto const& rs) { return rs.id == std::string_view(rid); });
            desktop::ensure_workspace_v2_invariants(next_doc);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_save_routing_scheme_meta([&ctx] {
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                rs.domain_strategy = std::string(g.get_routing_domain_strategy());
                rs.default_target = std::string(g.get_routing_default_target());
                if (rs.default_target.empty()) rs.default_target = "grp_proxy";
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_add_routing_rule([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto tokens = split_csv_trim(std::string_view(g.get_rule_match_input()));
            auto procs = split_csv_trim(std::string_view(g.get_rule_desktop_process()));
            if (tokens.empty() && procs.empty()) {
                push_toast(ctx.ui, tr(en, "请输入匹配条件", "Match required"), "error");
                return;
            }
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                desktop::RoutingRule r{};
                r.id = "r-" + std::to_string(rs.rules.size() + 1);
                r.scope = std::string(g.get_rule_scope());
                r.target = std::string(g.get_rule_target());
                if (r.target.empty()) r.target = "grp_proxy";
                for (auto const& tok : tokens) {
                    if (tok.starts_with('@') && tok.size() > 1) r.rule_sets.push_back(tok.substr(1));
                    else if (is_ip_or_cidr_rule_token(tok)) r.ips.push_back(tok);
                    else r.domains.push_back(tok);
                }
                r.desktop_process = std::move(procs);
                r.tls_fragment = g.get_rule_tls_fragment();
                rs.rules.push_back(std::move(r));
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                g.set_rule_match_input(slint::SharedString(""));
                g.set_rule_desktop_process(slint::SharedString(""));
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_toggle_routing_rule([&ctx](slint::SharedString rid_s, bool en_flag) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                for (auto& r : rs.rules) if (r.id == std::string_view(rid_s) && !r.locked) { r.enabled = en_flag; break; }
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_delete_routing_rule([&ctx](slint::SharedString rid_s) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                std::erase_if(rs.rules, [&](auto const& r) { return r.id == std::string_view(rid_s) && !r.locked; });
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_add_rule_set([&ctx] {
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string tag(trim_ascii_ws(std::string_view(g.get_rs_tag())));
            std::string src(trim_ascii_ws(std::string_view(g.get_rs_source())));
            std::string loc(trim_ascii_ws(std::string_view(g.get_rs_locator())));
            if (tag.empty() || loc.empty()) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.rule_sets, [&](auto const& a) { return a.tag == tag; });
            next_doc.rule_sets.push_back({
                .tag = tag, .source_type = src == "local" ? "local" : "remote",
                .format = std::string(trim_ascii_ws(std::string_view(g.get_rs_format()))),
                .path = src == "local" ? loc : std::string{},
                .url = src == "local" ? std::string{} : loc,
                .update_interval_ms = parse_positive_i64_prefix(std::string_view(g.get_rs_update_min())) * 60000LL,
            });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            g.set_rs_tag(slint::SharedString(""));
            g.set_rs_locator(slint::SharedString(""));
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_delete_rule_set([&ctx](slint::SharedString tag_s) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.rule_sets, [&](auto const& a) { return a.tag == std::string_view(tag_s); });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });
    }
}
