module;

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

module desktop.workspace_store;

import std;
import desktop.mini_json;
import desktop.workspace_models;

#include "workspace_v1_upgrade.hpp"

namespace desktop {
    namespace {
        auto write_file_atomic_ws(std::filesystem::path const& path, std::string_view content) -> bool {
            std::error_code ec;
            if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
#ifdef _WIN32
            static std::atomic<std::uint64_t> seq{0};
            auto tmp = path;
            tmp += std::format(".tmp.{}.{}", ::GetCurrentProcessId(), seq.fetch_add(1, std::memory_order_relaxed));
            {
                std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
                if (!out) return false;
                out.write(content.data(), static_cast<std::streamsize>(content.size()));
                if (!out.good()) { out.close(); std::filesystem::remove(tmp, ec); return false; }
            }
            if (!::MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                std::filesystem::remove(tmp, ec);
                return false;
            }
            return true;
#else
            static std::atomic<std::uint64_t> seq{0};
            auto tmp = path.parent_path() /
                std::format(".{}.tmp.{}.{}", path.filename().string(), ::getpid(),
                            seq.fetch_add(1, std::memory_order_relaxed));
            int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0) return false;
            if (::fchmod(fd, 0600) != 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
            std::size_t off = 0;
            while (off < content.size()) {
                auto n = ::write(fd, content.data() + off, content.size() - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
                off += static_cast<std::size_t>(n);
            }
            bool closed = (::close(fd) == 0);
            if (!closed || std::rename(tmp.c_str(), path.c_str()) != 0) { ::unlink(tmp.c_str()); return false; }
            return true;
#endif
        }
    }

    auto make_outbound_tag(std::string_view id) -> std::string {
        return ws_hash::make_collision_free_tag("ob_", id);
    }

    auto make_group_tag(std::string_view id) -> std::string {
        if (id == kCanonicalProxyGroupId) return std::string(kCanonicalProxyGroupTag);
        return ws_hash::make_collision_free_tag("grp_", id);
    }

    auto ensure_workspace_v2_invariants(WorkspaceDocument& doc) -> void {
        doc.schema_version = 2;
        if (doc.active_config_mode.empty()) doc.active_config_mode = "workspace";

        // Ensure canonical grp_proxy exists at index 0
        auto gp_it = std::ranges::find(doc.groups, kCanonicalProxyGroupId, &GroupItem::id);
        if (gp_it == doc.groups.end()) {
            GroupItem gp{};
            gp.id = std::string(kCanonicalProxyGroupId);
            gp.tag = std::string(kCanonicalProxyGroupTag);
            gp.name = "Proxy";
            gp.mode = "selector";
            gp.filters.push_back({.subscription_id = "*"});
            if (!doc.outbounds.empty()) gp.selected_target = doc.outbounds.front().id;
            doc.groups.insert(doc.groups.begin(), std::move(gp));
        } else {
            gp_it->tag = std::string(kCanonicalProxyGroupTag);
            if (gp_it->name.empty()) gp_it->name = "Proxy";
        }

        // Enforce collision-free immutable tags
        std::unordered_set<std::string> used{"direct", "block", std::string(kCanonicalProxyGroupTag)};
        for (auto& ob : doc.outbounds) {
            if (ob.name.empty()) ob.name = ob.id;
            if (ob.tag.empty() || !ws_hash::is_clean_tag(ob.tag) || ob.tag == "direct" || ob.tag == "block" ||
                ob.tag == "proxy" || !used.insert(ob.tag).second) {
                std::string base = ob.id.empty() ? ob.name : ob.id;
                std::string cand = ws_hash::make_collision_free_tag("ob_", base);
                for (unsigned n = 2; !used.insert(cand).second; ++n)
                    cand = ws_hash::make_collision_free_tag("ob_", base + "#" + std::to_string(n));
                ob.tag = std::move(cand);
            }
        }
        for (auto& g : doc.groups) {
            if (g.id == kCanonicalProxyGroupId) {
                g.tag = std::string(kCanonicalProxyGroupTag);
                continue;
            }
            if (g.name.empty()) g.name = g.id;
            if (g.tag.empty() || !ws_hash::is_clean_tag(g.tag) || g.tag == "direct" || g.tag == "block" ||
                g.tag == "proxy" || !used.insert(g.tag).second) {
                std::string base = g.id.empty() ? g.name : g.id;
                std::string cand = ws_hash::make_collision_free_tag("grp_", base);
                for (unsigned n = 2; !used.insert(cand).second; ++n)
                    cand = ws_hash::make_collision_free_tag("grp_", base + "#" + std::to_string(n));
                g.tag = std::move(cand);
            }
        }

        // Ensure at least one routing scheme and valid active_routing_scheme_id
        if (doc.routing_schemes.empty()) {
            doc.routing_schemes.push_back({
                .id = "rs_default",
                .name = "Default",
                .domain_strategy = "as-is",
                .default_target = std::string(kCanonicalProxyGroupId),
            });
        }
        bool has_active_rs = !doc.active_routing_scheme_id.empty() &&
            std::ranges::any_of(doc.routing_schemes, [&](auto const& s) { return s.id == doc.active_routing_scheme_id; });
        if (!has_active_rs) doc.active_routing_scheme_id = doc.routing_schemes.front().id;

        if (doc.dns.simple.remote_detour_target.empty()) {
            doc.dns.simple.remote_detour_target = std::string(kCanonicalProxyGroupId);
        }
        // Reset dangling raw_config active mode back to workspace
        if (doc.active_config_mode.starts_with("raw_config:")) {
            auto rid = std::string_view(doc.active_config_mode).substr(11);
            if (!std::ranges::any_of(doc.raw_configs, [&](auto const& rc) { return rc.id == rid; })) {
                doc.active_config_mode = "workspace";
            }
        }
    }

    auto make_default_workspace() -> WorkspaceDocument {
        WorkspaceDocument doc{};
        doc.schema_version = 2;
        doc.active_config_mode = "workspace";
        doc.active_routing_scheme_id = "rs_default";
        doc.groups.push_back({
            .id = std::string(kCanonicalProxyGroupId),
            .tag = std::string(kCanonicalProxyGroupTag),
            .name = "Proxy",
            .mode = "selector",
            .filters = {{.subscription_id = "*"}},
            .sort_order = 0,
        });
        doc.routing_schemes.push_back({
            .id = "rs_default",
            .name = "Default",
            .domain_strategy = "as-is",
            .default_target = std::string(kCanonicalProxyGroupId),
            .rules = {{
                .id = "rule-lan-direct",
                .enabled = true,
                .locked = true,
                .scope = "routing_only",
                .target = "direct",
                .ips = {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"},
            }},
        });
        return doc;
    }

    auto workspace_to_json(WorkspaceDocument const& doc) -> std::string {
        return json_stringify(ws_codec::workspace_v2_to_json_value(doc), true);
    }

    auto workspace_from_json(std::string_view text, std::string_view active_profile_id)
        -> std::expected<WorkspaceDocument, std::string> {
        auto parsed = json_parse(text);
        if (!parsed) return std::unexpected(parsed.error());
        if (!parsed->is_object()) return std::unexpected("workspace.json root must be an object");
        auto const& root = std::get<JsonObject>(parsed->data);
        auto const ver = json_get_i64(root, "schema_version", 2);
        if (ver != 1 && ver != 2) return std::unexpected("unsupported workspace schema_version");

        WorkspaceDocument doc{};
        if (ver == 1) {
            doc = ws_upgrade::upgrade_v1_json_object_to_v2(root, active_profile_id).doc;
        } else {
            doc = ws_codec::workspace_v2_from_json_object(root);
        }
        ensure_workspace_v2_invariants(doc);
        return doc;
    }

    auto load_workspace(std::filesystem::path const& path) -> std::expected<WorkspaceDocument, std::string> {
        std::ifstream in(path, std::ios::binary);
        if (!in) return std::unexpected("cannot open workspace.json");
        std::ostringstream ss;
        ss << in.rdbuf();
        return workspace_from_json(ss.str());
    }

    auto save_workspace_atomic(std::filesystem::path const& path, WorkspaceDocument const& doc) -> bool {
        return write_file_atomic_ws(path, workspace_to_json(doc));
    }

    auto is_safe_subscription_link(std::string_view url) noexcept -> bool {
        if (url.empty() || url.size() > 4096) return false;
        for (unsigned char c : url) {
            if (c < 0x21 || c == 0x7F) return false;
        }
        auto lower_prefix = url.substr(0, std::min<std::size_t>(url.size(), 8));
        std::string lp;
        for (char c : lower_prefix) lp.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        return lp.starts_with("https://") || lp.starts_with("http://") ||
               lp.starts_with("tg://") || lp.starts_with("mailto:");
    }

    auto sanitize_workspace_id(std::string_view raw) -> std::string {
        std::string out;
        for (unsigned char c : raw) {
            if (std::isalnum(c) || c == '-' || c == '_') out.push_back(static_cast<char>(std::tolower(c)));
            else if (c == ' ' || c == '.' || c == '/') out.push_back('-');
        }
        while (!out.empty() && out.front() == '-') out.erase(out.begin());
        while (!out.empty() && out.back() == '-') out.pop_back();
        if (out.empty()) out = "item";
        if (out.size() > 48) out.resize(48);
        return out;
    }

    auto is_raw_config_mode(WorkspaceDocument const& doc) noexcept -> bool {
        return doc.active_config_mode.starts_with("raw_config:") && doc.active_config_mode.size() > 11;
    }

    auto active_raw_config_id(WorkspaceDocument const& doc) noexcept -> std::string_view {
        return is_raw_config_mode(doc) ? std::string_view(doc.active_config_mode).substr(11) : std::string_view{};
    }

    auto find_outbound(WorkspaceDocument const& doc, std::string_view id_or_tag) -> OutboundItem const* {
        for (auto const& ob : doc.outbounds) {
            if (ob.id == id_or_tag || (!ob.tag.empty() && ob.tag == id_or_tag)) return &ob;
        }
        return nullptr;
    }

    auto find_group(WorkspaceDocument const& doc, std::string_view id_or_tag) -> GroupItem const* {
        for (auto const& g : doc.groups) {
            if (g.id == id_or_tag || (!g.tag.empty() && g.tag == id_or_tag)) return &g;
        }
        return nullptr;
    }

    auto find_routing_scheme(WorkspaceDocument const& doc, std::string_view id) -> RoutingScheme const* {
        for (auto const& rs : doc.routing_schemes) {
            if (rs.id == id) return &rs;
        }
        return nullptr;
    }

    auto active_routing_scheme(WorkspaceDocument const& doc) -> RoutingScheme const* {
        if (auto const* rs = find_routing_scheme(doc, doc.active_routing_scheme_id)) return rs;
        return doc.routing_schemes.empty() ? nullptr : &doc.routing_schemes.front();
    }

    auto active_raw_config(WorkspaceDocument const& doc) -> RawConfigItem const* {
        auto rid = active_raw_config_id(doc);
        if (rid.empty()) return nullptr;
        for (auto const& rc : doc.raw_configs) {
            if (rc.id == rid) return &rc;
        }
        return nullptr;
    }

    auto canonical_proxy_group(WorkspaceDocument const& doc) -> GroupItem const* {
        if (auto const* g = find_group(doc, kCanonicalProxyGroupId)) return g;
        return doc.groups.empty() ? nullptr : &doc.groups.front();
    }

    auto resolve_display_name(WorkspaceDocument const& doc, std::string_view ref_or_tag, bool is_en) -> std::string {
        if (ref_or_tag.empty()) return {};
        auto l = ws_hash::lower_ascii(ref_or_tag);
        if (l == "direct") return is_en ? "Direct" : "直连";
        if (l == "block" || l == "reject") return is_en ? "Block" : "拦截";
        if (auto const* g = find_group(doc, ref_or_tag)) return g->name.empty() ? g->id : g->name;
        if (auto const* ob = find_outbound(doc, ref_or_tag)) return ob->name.empty() ? ob->id : ob->name;
        return std::string(ref_or_tag);
    }

    auto resolve_target_tag(WorkspaceDocument const& doc, std::string_view ref) -> std::string {
        if (ref.empty()) return {};
        auto l = ws_hash::lower_ascii(ref);
        if (l == "direct" || l == "block" || l == "proxy") return l;
        if (auto const* g = find_group(doc, ref)) return g->tag.empty() ? make_group_tag(g->id) : g->tag;
        if (auto const* ob = find_outbound(doc, ref)) return ob->tag.empty() ? make_outbound_tag(ob->id) : ob->tag;
        return std::string(ref);
    }

    auto resolve_target_id_by_tag(WorkspaceDocument const& doc, std::string_view tag) -> std::string {
        if (tag.empty()) return {};
        auto l = ws_hash::lower_ascii(tag);
        if (l == "direct" || l == "block") return l;
        if (l == "proxy") return std::string(kCanonicalProxyGroupId);
        if (auto const* g = find_group(doc, tag)) return g->id;
        if (auto const* ob = find_outbound(doc, tag)) return ob->id;
        return std::string(tag);
    }
}
