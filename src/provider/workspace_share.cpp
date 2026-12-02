// Portable nexus://share/v1/<base64url> Workspace v2 DAG bundle export & import (v1 + v2 import).
module provider.workspace_compose;
import std;
import crypto;
import encoding.base64;
import encoding.hex;
import glaze;
import :detail;

namespace provider {
    using namespace ws_detail;

    namespace {
        constexpr std::string_view kSharePrefix = "nexus://share/v1/";
        constexpr std::size_t kMaxBundleBytes = 256u * 1024u;

        struct ShareBundleProbe { int schema_version = 1; std::string kind; };
        struct ShareBundleV2 {
            int schema_version = 2;
            std::string kind = "bundle";
            std::vector<WorkspaceOutbound> outbounds;
            std::vector<WorkspaceGroup> groups;
            std::vector<std::string> root_ids;
        };
        struct ShareBundleV2Read {
            int schema_version = 2;
            std::string kind = "bundle";
            std::vector<WorkspaceOutbound> outbounds;
            std::vector<WorkspaceGroup> groups;
            std::vector<WorkspaceRawConfig> raw_configs;
            std::vector<std::string> root_ids;
        };
        struct V1SharePolicyGroup {
            std::string strategy = "selector", dynamic_sub_id, include_regex, exclude_regex;
            std::vector<std::string> member_ids;
            std::string probe_url = "https://www.gstatic.com/generate_204";
            std::uint32_t probe_interval_ms = 300000, tolerance_ms = 50;
            bool interrupt_exist_connections = false;
        };
        struct V1ShareProxyChain { std::vector<std::string> hop_ids; };
        struct V1ShareProfile {
            std::string id, remarks, subscription_id, kind = "node", custom_outbound_kdl, full_custom_kdl;
            bool is_from_sub = false;
            WorkspaceNode node{};
            V1SharePolicyGroup policy_group{};
            V1ShareProxyChain proxy_chain{};
        };
        struct ShareBundleV1 { int schema_version = 1; std::string kind = "bundle"; std::vector<V1ShareProfile> profiles; std::vector<std::string> root_ids; };
        struct V1TempWorkspace { int schema_version = 1; std::vector<V1ShareProfile> profiles; };

        auto url_b64_digit(char c) noexcept -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '-') return 62;
            if (c == '_') return 63;
            return -1;
        }

        auto decode_base64url_unpadded(std::string_view in) -> std::optional<std::string> {
            if (in.empty() || (in.size() % 4u) == 1u) return std::nullopt;
            std::string out;
            out.reserve((in.size() / 4u) * 3u + 3u);
            std::size_t i = 0;
            while (i + 4u <= in.size()) {
                int a = url_b64_digit(in[i]), b = url_b64_digit(in[i + 1]);
                int c = url_b64_digit(in[i + 2]), d = url_b64_digit(in[i + 3]);
                if (a < 0 || b < 0 || c < 0 || d < 0) return std::nullopt;
                out.push_back(static_cast<char>((a << 2) | (b >> 4)));
                out.push_back(static_cast<char>(((b & 15) << 4) | (c >> 2)));
                out.push_back(static_cast<char>(((c & 3) << 6) | d));
                i += 4u;
            }
            std::size_t rem = in.size() - i;
            if (rem == 2u) {
                int a = url_b64_digit(in[i]), b = url_b64_digit(in[i + 1]);
                if (a < 0 || b < 0 || (b & 15) != 0) return std::nullopt;
                out.push_back(static_cast<char>((a << 2) | (b >> 4)));
            } else if (rem == 3u) {
                int a = url_b64_digit(in[i]), b = url_b64_digit(in[i + 1]), c = url_b64_digit(in[i + 2]);
                if (a < 0 || b < 0 || c < 0 || (c & 3) != 0) return std::nullopt;
                out.push_back(static_cast<char>((a << 2) | (b >> 4)));
                out.push_back(static_cast<char>(((b & 15) << 4) | (c >> 2)));
            }
            return out;
        }

        auto is_v1_shareable_kind(std::string_view k) noexcept -> bool {
            return k == "node" || k == "custom_outbound" || k == "policy_group" || k == "proxy_chain";
        }

        auto check_v1_bundle_dag(
            std::map<std::string, V1ShareProfile const*, std::less<>> const& by_id,
            std::string const& id,
            std::set<std::string>& visiting,
            std::set<std::string>& visited) -> std::expected<void, std::string> {
            auto it = by_id.find(id);
            if (it == by_id.end()) return std::unexpected("referenced profile not found: " + id);
            auto const& p = *it->second;
            if (p.kind == "full_custom_kdl" || !trim(p.full_custom_kdl).empty())
                return std::unexpected("full_custom_kdl profiles are forbidden in nexus:// share bundles: " + id);
            if (!is_v1_shareable_kind(p.kind))
                return std::unexpected("unsupported profile kind '" + p.kind + "' on " + id);
            if (visited.contains(id)) return {};
            if (!visiting.insert(id).second) return std::unexpected("profile dependency cycle detected at: " + id);
            if (p.kind == "proxy_chain") {
                if (p.proxy_chain.hop_ids.empty()) return std::unexpected("proxy_chain has no hops: " + id);
                std::set<std::string> seen_hops;
                for (auto const& hid : p.proxy_chain.hop_ids) {
                    if (!seen_hops.insert(hid).second) return std::unexpected("proxy_chain contains duplicate hop: " + hid);
                    if (auto ok = check_v1_bundle_dag(by_id, hid, visiting, visited); !ok) return ok;
                }
            } else if (p.kind == "policy_group") {
                for (auto const& mid : p.policy_group.member_ids)
                    if (auto ok = check_v1_bundle_dag(by_id, mid, visiting, visited); !ok) return ok;
            }
            visiting.erase(id);
            visited.insert(id);
            return {};
        }

        auto check_v2_dag(
            std::unordered_map<std::string, WorkspaceOutbound const*> const& ob_by_id,
            std::unordered_map<std::string, WorkspaceGroup const*> const& grp_by_id,
            std::unordered_set<std::string> const& raw_ids,
            std::map<std::string, std::string> const& broken_v1,
            std::string const& id,
            std::unordered_set<std::string>& visiting,
            std::unordered_set<std::string>& visited,
            std::vector<std::string>* ob_order,
            std::vector<std::string>* grp_order) -> std::expected<void, std::string> {
            if (auto bit = broken_v1.find(id); bit != broken_v1.end()) return std::unexpected(bit->second);
            if (raw_ids.contains(id))
                return std::unexpected("raw_configs are forbidden in nexus:// share bundles: " + id);
            if (visited.contains(id)) return {};
            if (!visiting.insert(id).second)
                return std::unexpected("dependency cycle detected at: " + id);

            if (auto oit = ob_by_id.find(id); oit != ob_by_id.end()) {
                auto const& o = *oit->second;
                if (o.detour_broken) return std::unexpected("cannot share outbound with broken detour: " + id);
                auto k = lower_ascii(o.kind);
                if (k != "protocol" && k != "custom_kdl")
                    return std::unexpected("unsupported outbound kind '" + o.kind + "' on " + id);
                auto dt = trim(o.detour_target);
                if (!dt.empty() && lower_ascii(dt) != "direct") {
                    auto norm = normalize_target_ref(dt);
                    if (!ob_by_id.contains(norm))
                        return std::unexpected("outbound '" + id + "' detour_target must reference a leaf outbound in bundle: " + norm);
                    if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids, broken_v1, norm, visiting, visited, ob_order, grp_order); !ok)
                        return ok;
                }
                visiting.erase(id);
                visited.insert(id);
                if (ob_order) ob_order->push_back(id);
                return {};
            }
            if (auto git = grp_by_id.find(id); git != grp_by_id.end()) {
                auto const& g = *git->second;
                for (auto const& m : g.static_members) {
                    auto norm = normalize_target_ref(m);
                    if (norm == "direct" || norm == "block") continue;
                    if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids, broken_v1, norm, visiting, visited, ob_order, grp_order); !ok)
                        return ok;
                }
                visiting.erase(id);
                visited.insert(id);
                if (grp_order) grp_order->push_back(id);
                return {};
            }
            return std::unexpected("referenced target not found: " + id);
        }

        auto merge_v2_entities_into_workspace(
            Workspace& ws,
            std::vector<WorkspaceOutbound> const& in_obs,
            std::vector<WorkspaceGroup> const& in_grps,
            std::vector<std::string> const& root_ids,
            std::string_view target_sub_id,
            WorkspaceShareImportResult& res) -> bool {
            std::unordered_set<std::string> used_ids{"direct", "block", std::string(kCanonicalProxyGroupId)};
            std::unordered_set<std::string> used_tags{"direct", "block", "proxy"};
            for (auto const& o : ws.outbounds) { used_ids.insert(o.id); used_tags.insert(o.tag); }
            for (auto const& g : ws.groups) { used_ids.insert(g.id); used_tags.insert(g.tag); }

            std::unordered_map<std::string, std::string> remap;
            for (auto const& o : in_obs) {
                auto nid = make_fresh_v2_id("ob_", used_ids);
                if (!nid) { res.errors.push_back(nid.error()); return false; }
                used_tags.insert(*nid);
                remap.emplace(o.id, std::move(*nid));
            }
            for (auto const& g : in_grps) {
                auto nid = make_fresh_v2_id("grp_", used_ids);
                if (!nid) { res.errors.push_back(nid.error()); return false; }
                used_tags.insert(*nid);
                remap.emplace(g.id, std::move(*nid));
            }

            std::int32_t next_ob_order = static_cast<std::int32_t>(ws.outbounds.size());
            for (auto o : in_obs) {
                auto nid = remap.at(o.id);
                o.id = nid;
                o.tag = nid;
                if (o.name.empty()) o.name = nid;
                o.subscription_id.clear();
                o.detour_broken = false;
                if (!o.detour_target.empty()) {
                    auto norm = normalize_target_ref(o.detour_target);
                    if (norm == "direct") o.detour_target = "direct";
                    else if (auto it = remap.find(norm); it != remap.end()) o.detour_target = it->second;
                    else o.detour_target.clear();
                }
                o.sort_order = next_ob_order++;
                ws.outbounds.push_back(std::move(o));
            }
            std::int32_t next_grp_order = static_cast<std::int32_t>(ws.groups.size());
            for (auto g : in_grps) {
                auto nid = remap.at(g.id);
                g.id = nid;
                g.tag = nid;
                if (g.name.empty()) g.name = nid;
                g.subscription_id.clear();
                g.source_name.clear();
                std::vector<std::string> remapped_m;
                for (auto const& m : g.static_members) {
                    auto norm = normalize_target_ref(m);
                    if (norm == "direct" || norm == "block") remapped_m.push_back(norm);
                    else if (auto it = remap.find(norm); it != remap.end()) remapped_m.push_back(it->second);
                }
                g.static_members = std::move(remapped_m);
                if (!g.selected_target.empty()) {
                    auto norm = normalize_target_ref(g.selected_target);
                    if (norm == "direct" || norm == "block") g.selected_target = norm;
                    else if (auto it = remap.find(norm); it != remap.end()) g.selected_target = it->second;
                    else g.selected_target.clear();
                }
                for (auto& f : g.filters) {
                    if (f.subscription_id == "self") {
                        if (!target_sub_id.empty()) f.subscription_id = std::string(target_sub_id);
                        else {
                            f.subscription_id.clear();
                            res.warnings.push_back("cleared filter subscription_id 'self' on imported group: no subscription_id provided");
                        }
                    } else if (!f.subscription_id.empty() && f.subscription_id != "*" && f.subscription_id != "manual") {
                        f.subscription_id.clear();
                        res.warnings.push_back("cleared non-self subscription_id on imported group filter");
                    }
                }
                g.sort_order = next_grp_order++;
                ws.groups.push_back(std::move(g));
            }

            std::unordered_set<std::string> seen_out;
            for (auto const& rid : root_ids) {
                if (auto it = remap.find(rid); it != remap.end() && seen_out.insert(it->second).second)
                    res.imported_ids.push_back(it->second);
            }
            for (auto const& o : in_obs)
                if (seen_out.insert(remap.at(o.id)).second) res.imported_ids.push_back(remap.at(o.id));
            for (auto const& g : in_grps)
                if (seen_out.insert(remap.at(g.id)).second) res.imported_ids.push_back(remap.at(g.id));
            return true;
        }
    }

    auto export_workspace_share(
        std::string_view workspace_json,
        std::vector<std::string> const& target_ids) -> WorkspaceShareExportResult {
        WorkspaceShareExportResult res{};
        if (target_ids.empty()) { res.errors.push_back("at least one --id is required for export-share"); return res; }
        auto loaded = load_and_upgrade_workspace(workspace_json);
        if (!loaded) { res.errors.push_back(loaded.error()); return res; }
        auto const& ws = loaded->ws;

        std::unordered_map<std::string, WorkspaceOutbound const*> ob_by_id;
        std::unordered_map<std::string, WorkspaceGroup const*> grp_by_id;
        std::unordered_set<std::string> raw_ids;
        for (auto const& o : ws.outbounds) if (!o.id.empty()) ob_by_id.emplace(o.id, &o);
        for (auto const& g : ws.groups) if (!g.id.empty()) grp_by_id.emplace(g.id, &g);
        for (auto const& r : ws.raw_configs) if (!r.id.empty()) raw_ids.insert(r.id);

        std::unordered_set<std::string> visiting, visited;
        std::vector<std::string> ob_order, grp_order;
        for (auto const& id : target_ids) {
            if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids, loaded->v1_broken_chain_errors,
                                       id, visiting, visited, &ob_order, &grp_order); !ok) {
                res.errors.push_back(ok.error());
                return res;
            }
        }

        std::unordered_map<std::string, std::string> remap;
        for (std::size_t i = 0; i < ob_order.size(); ++i) remap.emplace(ob_order[i], "o" + std::to_string(i + 1));
        for (std::size_t i = 0; i < grp_order.size(); ++i) remap.emplace(grp_order[i], "g" + std::to_string(i + 1));

        ShareBundleV2 bundle{};
        bundle.outbounds.reserve(ob_order.size());
        for (auto const& orig : ob_order) {
            WorkspaceOutbound o = *ob_by_id.at(orig);
            o.id = remap.at(orig);
            o.tag = o.id;
            o.subscription_id.clear();
            o.detour_broken = false;
            if (!o.detour_target.empty()) {
                auto norm = normalize_target_ref(o.detour_target);
                o.detour_target = (norm == "direct") ? "direct" : remap.at(norm);
            }
            bundle.outbounds.push_back(std::move(o));
        }
        bundle.groups.reserve(grp_order.size());
        for (auto const& orig : grp_order) {
            WorkspaceGroup g = *grp_by_id.at(orig);
            g.id = remap.at(orig);
            g.tag = g.id;
            g.subscription_id.clear();
            g.source_name.clear();
            for (auto& m : g.static_members) {
                auto norm = normalize_target_ref(m);
                m = (norm == "direct" || norm == "block") ? norm : remap.at(norm);
            }
            if (!g.selected_target.empty()) {
                auto norm = normalize_target_ref(g.selected_target);
                if (norm == "direct" || norm == "block") g.selected_target = norm;
                else if (auto it = remap.find(norm); it != remap.end()) g.selected_target = it->second;
                else g.selected_target.clear();
            }
            for (auto& f : g.filters) {
                if (!f.subscription_id.empty() && f.subscription_id != "*" && f.subscription_id != "manual")
                    f.subscription_id = "self";
            }
            bundle.groups.push_back(std::move(g));
        }
        std::unordered_set<std::string> seen_roots;
        for (auto const& id : target_ids) {
            auto const& mapped = remap.at(id);
            if (seen_roots.insert(mapped).second) bundle.root_ids.push_back(mapped);
        }

        auto encoded = glaze::write_json(bundle);
        if (!encoded) { res.errors.push_back("failed to serialize share bundle JSON"); return res; }
        if (encoded->size() > kMaxBundleBytes) { res.errors.push_back("share bundle exceeds 256 KiB limit"); return res; }
        auto bytes = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(encoded->data()), encoded->size());
        res.uri = std::string(kSharePrefix) + encoding::encode_base64url(bytes, false);
        res.exported_count = bundle.outbounds.size() + bundle.groups.size();
        res.ok = true;
        return res;
    }

    auto import_workspace_share(
        std::string_view workspace_json,
        std::string_view share_uri,
        std::string_view target_subscription_id) -> WorkspaceShareImportResult {
        WorkspaceShareImportResult res{};
        auto loaded = load_and_upgrade_workspace(workspace_json);
        if (!loaded) { res.errors.push_back(loaded.error()); return res; }
        auto& ws = loaded->ws;

        auto uri = trim(share_uri);
        if (!uri.starts_with(kSharePrefix)) { res.errors.push_back("share URI must start with nexus://share/v1/"); return res; }
        auto payload_b64 = uri.substr(kSharePrefix.size());
        constexpr std::size_t kMaxB64Len = ((kMaxBundleBytes + 2u) / 3u) * 4u;
        if (payload_b64.empty() || payload_b64.size() > kMaxB64Len) {
            res.errors.push_back("share bundle payload is empty or exceeds 256 KiB limit"); return res;
        }
        auto decoded = decode_base64url_unpadded(payload_b64);
        if (!decoded) { res.errors.push_back("invalid base64url encoding in share URI"); return res; }
        if (decoded->size() > kMaxBundleBytes) { res.errors.push_back("decoded share bundle exceeds 256 KiB limit"); return res; }
        if (!is_valid_utf8(*decoded)) { res.errors.push_back("share bundle is not valid UTF-8"); return res; }

        ShareBundleProbe probe{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(probe, *decoded)) {
            res.errors.push_back("invalid share bundle JSON: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, *decoded));
            return res;
        }
        if (probe.kind != "bundle" || (probe.schema_version != 1 && probe.schema_version != 2)) {
            res.errors.push_back("invalid share bundle schema_version or kind"); return res;
        }

        if (probe.schema_version == 2) {
            ShareBundleV2Read b2{};
            if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(b2, *decoded)) {
                res.errors.push_back("invalid v2 share bundle JSON: " + format_json_error(
                    static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, *decoded));
                return res;
            }
            if (!b2.raw_configs.empty()) {
                res.errors.push_back("raw_configs are forbidden in nexus:// share bundles"); return res;
            }
            if (b2.outbounds.empty() && b2.groups.empty()) {
                res.errors.push_back("v2 share bundle contains no outbounds or groups"); return res;
            }
            std::unordered_map<std::string, WorkspaceOutbound const*> ob_by_id;
            std::unordered_map<std::string, WorkspaceGroup const*> grp_by_id;
            std::unordered_set<std::string> all_ids;
            for (auto const& o : b2.outbounds) {
                if (o.id.empty() || o.id == "direct" || o.id == "block" || !all_ids.insert(o.id).second) {
                    res.errors.push_back("v2 share bundle has missing or duplicate outbound id"); return res;
                }
                ob_by_id.emplace(o.id, &o);
            }
            for (auto const& g : b2.groups) {
                if (g.id.empty() || g.id == "direct" || g.id == "block" || !all_ids.insert(g.id).second) {
                    res.errors.push_back("v2 share bundle has missing or duplicate group id"); return res;
                }
                grp_by_id.emplace(g.id, &g);
            }
            std::unordered_set<std::string> visiting, visited, empty_raw;
            std::map<std::string, std::string> empty_broken;
            for (auto const& o : b2.outbounds)
                if (auto ok = check_v2_dag(ob_by_id, grp_by_id, empty_raw, empty_broken, o.id, visiting, visited, nullptr, nullptr); !ok) {
                    res.errors.push_back(ok.error()); return res;
                }
            for (auto const& g : b2.groups)
                if (auto ok = check_v2_dag(ob_by_id, grp_by_id, empty_raw, empty_broken, g.id, visiting, visited, nullptr, nullptr); !ok) {
                    res.errors.push_back(ok.error()); return res;
                }
            if (!merge_v2_entities_into_workspace(ws, b2.outbounds, b2.groups, b2.root_ids, target_subscription_id, res))
                return res;
        } else {
            ShareBundleV1 b1{};
            if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(b1, *decoded)) {
                res.errors.push_back("invalid v1 share bundle JSON: " + format_json_error(
                    static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, *decoded));
                return res;
            }
            if (b1.profiles.empty()) { res.errors.push_back("v1 share bundle has empty profiles"); return res; }
            std::map<std::string, V1ShareProfile const*, std::less<>> by_id;
            for (auto const& p : b1.profiles) {
                if (p.id.empty() || !by_id.emplace(p.id, &p).second) {
                    res.errors.push_back("share bundle contains missing or duplicate profile id"); return res;
                }
                if (p.kind == "full_custom_kdl" || !trim(p.full_custom_kdl).empty()) {
                    res.errors.push_back("full_custom_kdl profiles are forbidden in nexus:// share bundles: " + p.id); return res;
                }
                if (!is_v1_shareable_kind(p.kind)) {
                    res.errors.push_back("unsupported profile kind '" + p.kind + "' in share bundle"); return res;
                }
            }
            std::set<std::string> visiting, visited;
            for (auto const& p : b1.profiles)
                if (auto ok = check_v1_bundle_dag(by_id, p.id, visiting, visited); !ok) { res.errors.push_back(ok.error()); return res; }
            V1TempWorkspace tmp_ws{.schema_version = 1, .profiles = b1.profiles};
            auto tmp_json = glaze::write_json(tmp_ws);
            if (!tmp_json) { res.errors.push_back("failed to upgrade v1 share bundle"); return res; }
            auto up = load_and_upgrade_workspace(*tmp_json);
            if (!up) { res.errors.push_back(up.error()); return res; }
            if (!up->v1_broken_chain_errors.empty()) {
                res.errors.push_back(up->v1_broken_chain_errors.begin()->second); return res;
            }
            std::vector<WorkspaceGroup> imported_grps;
            for (auto const& g : up->ws.groups) if (g.id != kCanonicalProxyGroupId) imported_grps.push_back(g);
            if (!merge_v2_entities_into_workspace(ws, up->ws.outbounds, imported_grps, b1.root_ids, target_subscription_id, res))
                return res;
        }

        ws.schema_version = 2;
        if (ws.groups.empty() && !ws.outbounds.empty()) ensure_canonical_proxy_group(ws);
        auto out_json = glaze::write_json(ws);
        if (!out_json) { res.errors.push_back("failed to serialize updated workspace.json"); return res; }
        res.workspace_json = std::move(*out_json);
        res.ok = true;
        return res;
    }

    auto serialize_share_export_result_json(WorkspaceShareExportResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"uri\":"; out += json_quote(r.uri);
        out += ",\"exported_count\":"; out += std::to_string(r.exported_count);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += "}\n";
        return out;
    }

    auto serialize_share_import_result_json(WorkspaceShareImportResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"imported_ids\":"; append_json_string_array(out, r.imported_ids);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += ",\"workspace_json\":"; out += json_quote(r.workspace_json);
        out += "}\n";
        return out;
    }
}
