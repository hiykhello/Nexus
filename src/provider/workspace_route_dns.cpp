// Stage 4b: Routing Schemes v2 emission, quarantine policy & stable http-clients across schemes.
module provider.workspace_compose;
import std;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto emit_or_group(std::ostringstream& os, std::vector<std::string> const& lines, std::string_view ind = "      ") -> void {
            if (lines.empty()) return;
            if (lines.size() == 1) { os << ind << lines.front() << '\n'; return; }
            os << ind << "or {\n";
            for (auto const& l : lines) os << ind << "  " << l << '\n';
            os << ind << "}\n";
        }

        auto all_inbounds_udp_capable(HostConfig const& h) -> bool {
            return std::ranges::none_of(h.inbounds, [](auto const& in) {
                return in.enabled && lower_ascii(in.type) == "http";
            });
        }

        auto append_ip_preds(std::vector<std::string> const& ips, std::string_view cidr_kw,
                             std::string_view priv_kw, std::vector<std::string>& dst) -> void {
            for (auto const& raw_ip : ips) {
                auto t = lower_ascii(trim(raw_ip));
                if (t == "private" || t == "geoip:private") dst.push_back(std::string(priv_kw) + " #true");
                else if (t.contains('/')) dst.push_back(std::string(cidr_kw) + " " + kdl_quote(t));
                else if (auto parsed = platform::parse_ip_address(t))
                    dst.push_back(std::string(cidr_kw) + " " + kdl_quote(t + (parsed->size == 4 ? "/32" : "/128")));
            }
        }

        auto append_port_preds(std::vector<std::string> const& ports, std::string_view port_kw,
                               std::string_view range_kw, std::vector<std::string>& dst) -> void {
            for (auto const& p : ports) {
                auto t = trim(p);
                if (t.contains('-') || t.contains(':')) {
                    std::string rng(t);
                    std::ranges::replace(rng, ':', '-');
                    dst.push_back(std::string(range_kw) + " " + kdl_quote(rng));
                } else {
                    unsigned pv = 0;
                    auto [e, ec] = std::from_chars(t.data(), t.data() + t.size(), pv);
                    if (!t.empty() && ec == std::errc{} && e == t.data() + t.size() && pv >= 1 && pv <= 65535)
                        dst.push_back(std::string(port_kw) + " " + std::to_string(pv));
                }
            }
        }
    }

    auto emit_routing_and_dns(ComposeContext& ctx, WorkspaceRoutingScheme const& scheme,
                              std::ostringstream& routing_out, std::ostringstream& dns_out,
                              std::ostringstream& http_clients_out) -> std::expected<void, std::string> {
        bool is_desktop = ctx.host.platform.starts_with("desktop-");
        bool is_android = (ctx.host.platform == "android");

        // 1. Resolve scheme.default_target (never silently leak missing target to direct!)
        auto norm_def = normalize_target_ref(scheme.default_target);
        bool def_block = false;
        std::string resolved_default;
        if (norm_def == "direct") {
            resolved_default = "direct";
        } else if (norm_def == "block") {
            resolved_default = "direct";
            def_block = true;
            ctx.warnings.push_back("routing default_target=block compiled via catch-all reject rule");
        } else if (auto t = ctx.resolve_target_tag(norm_def); !t.empty() && t != "block") {
            resolved_default = std::move(t);
        } else if (auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId); !pt.empty() && pt != "block") {
            resolved_default = std::move(pt);
            ctx.add_diagnostic("default_target_fallback", scheme.id,
                "routing scheme '" + scheme.id + "' default_target '" + scheme.default_target + "' unavailable; fell back to grp_proxy");
        } else {
            resolved_default = "direct";
            def_block = true;
            ctx.add_diagnostic("default_target_fallback", scheme.id,
                "routing scheme '" + scheme.id + "' default_target '" + scheme.default_target + "' unavailable and grp_proxy empty; fell back to block");
        }

        // 2. Emit DNS first so fake_ip_active & direct_dns_primary are known
        bool dns_has_remote = false, route_has_remote = false;
        if (auto ok = emit_dns_block(ctx, scheme, resolved_default, dns_out, dns_has_remote); !ok) return ok;

        // 3. Wire route-mode global to active scheme's default_target (or grp_proxy if default is direct/block)
        std::string global_target;
        if (!def_block && resolved_default != "direct") global_target = resolved_default;
        else if (auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId); !pt.empty() && pt != "block") global_target = std::move(pt);
        else if (!ctx.emitted_outbound_tags.empty()) global_target = ctx.emitted_outbound_tags.front();
        else global_target = "direct";

        std::set<std::string> ref_route_sets;
        std::ostringstream rules_os;
        rules_os << "    - \"sniff\"\n";
        if (ctx.dns_emitted && all_inbounds_udp_capable(ctx.host))
            rules_os << "    - action=\"hijack-dns\" {\n      or {\n        protocol \"dns\"\n        port 53\n      }\n    }\n";
        rules_os << "    - \"route-mode\" \"direct\" to=\"direct\"\n    - \"route-mode\" \"global\" to=" << kdl_quote(global_target) << '\n';
        auto ds = lower_ascii(scheme.domain_strategy);
        bool resolve_emitted = false;
        if (ctx.dns_emitted && ds == "ip-on-demand") { rules_os << "    - \"resolve\"\n"; resolve_emitted = true; }

        for (auto const& r : scheme.rules) {
            if (!r.enabled) continue;
            if (auto sc = lower_ascii(r.scope); sc != "both" && sc != "routing_only") continue;
            auto target_tag = r.target_missing ? std::string{} : ctx.resolve_target_tag(r.target);
            if (target_tag.empty()) {
                ctx.quarantined_rule_ids.push_back(r.id);
                ctx.add_diagnostic("rule_quarantined", r.id,
                    "routing rule '" + r.id + "' quarantined: target '" + r.target + "' missing or empty");
                continue;
            }
            std::vector<std::string> dom_p, ip_p, sip_p, rs_p, port_p, sport_p, net_p, proto_p, proc_p, pkg_p;
            for (auto const& d : r.domains) if (auto a = parse_domain_expr(d)) dom_p.push_back(a->kind + " " + kdl_quote(a->value));
            append_ip_preds(r.ips, "ip-cidr", "ip-is-private", ip_p);
            append_ip_preds(r.source_ips, "source-ip-cidr", "source-ip-is-private", sip_p);
            for (auto const& rs : r.rule_sets) {
                auto it = ctx.asset_by_tag.find(rs);
                std::string why;
                if (it == ctx.asset_by_tag.end()) ctx.warnings.push_back("routing rule skipped unknown rule-set: " + rs);
                else if (!valid_ruleset_asset(ctx, *it->second, false, why)) ctx.warnings.push_back("routing rule skipped invalid rule-set '" + rs + "': " + why);
                else { ref_route_sets.insert(rs); rs_p.push_back("rule-set " + kdl_quote(rs)); }
            }
            append_port_preds(r.ports, "port", "port-range", port_p);
            append_port_preds(r.source_ports, "source-port", "source-port-range", sport_p);
            for (auto const& net : r.networks) if (auto ln = lower_ascii(trim(net)); ln == "tcp" || ln == "udp") net_p.push_back("network " + kdl_quote(ln));
            for (auto const& pr : r.protocols) {
                auto lp = lower_ascii(trim(pr));
                if (lp == "http" || lp == "tls" || lp == "tls-ech" || lp == "dns" || lp == "ssh" ||
                    lp == "stun" || lp == "quic" || lp == "bittorrent" || lp == "dtls" || lp == "rdp" || lp == "ntp")
                    proto_p.push_back("protocol " + kdl_quote(lp));
            }
            if (is_desktop) for (auto const& proc : r.desktop_process) if (auto tp = trim(proc); !tp.empty())
                proc_p.push_back((is_host_absolute_path(tp) ? "process-path " : "process-name ") + kdl_quote(tp));
            if (is_android) for (auto const& pkg : r.android_packages) if (auto tp = trim(pkg); !tp.empty())
                pkg_p.push_back("package-name " + kdl_quote(tp));
            if (dom_p.empty() && ip_p.empty() && sip_p.empty() && rs_p.empty() && port_p.empty() &&
                sport_p.empty() && net_p.empty() && proto_p.empty() && proc_p.empty() && pkg_p.empty()) continue;

            if (ctx.dns_emitted && ds == "ip-if-non-match" && !resolve_emitted && (!ip_p.empty() || !rs_p.empty())) {
                rules_os << "    - \"resolve\" route-only=#true\n";
                resolve_emitted = true;
            }
            rules_os << "    -";
            if (target_tag == "block") rules_os << " action=\"reject\"";
            else { rules_os << " to=" << kdl_quote(target_tag); if (r.tls_fragment) rules_os << " tls-record-fragment=#true"; }
            rules_os << " {\n";
            std::vector<std::vector<std::string> const*> active_grps;
            for (auto const* grp : {&dom_p, &ip_p, &sip_p, &rs_p, &port_p, &sport_p, &net_p, &proto_p, &proc_p, &pkg_p})
                if (!grp->empty()) active_grps.push_back(grp);
            if (r.invert) {
                rules_os << "      not {\n";
                if (active_grps.size() > 1) {
                    rules_os << "        and {\n";
                    for (auto const* grp : active_grps) emit_or_group(rules_os, *grp, "          ");
                    rules_os << "        }\n";
                } else {
                    emit_or_group(rules_os, *active_grps.front(), "        ");
                }
                rules_os << "      }\n";
            } else {
                for (auto const* grp : active_grps) emit_or_group(rules_os, *grp);
            }
            rules_os << "    }\n";
        }
        if (def_block) rules_os << "    - action=\"reject\" {\n      or {\n        network \"tcp\"\n        network \"udp\"\n      }\n    }\n";

        routing_out << "routing {\n";
        if (ctx.eff_find_process) routing_out << "  find-process #true\n";
        if (!ref_route_sets.empty()) {
            routing_out << "  rulesets {\n";
            for (auto const& rs_tag : ref_route_sets)
                if (auto it = ctx.asset_by_tag.find(rs_tag); it != ctx.asset_by_tag.end()) emit_ruleset_decl(routing_out, *it->second, false, route_has_remote);
            routing_out << "  }\n";
        }
        routing_out << "  rules sniff-timeout-ms=300 unknown=\"skip\" udp=#true {\n" << rules_os.str() << "  }\n  final " << kdl_quote(resolved_default) << "\n}\n";

        // Stable http-clients {} whenever ANY workspace rule_sets[] asset is remote or http_clients[] is configured.
        std::vector<std::pair<std::string, std::string>> resolved_clients; // {tag, outbound}
        std::unordered_set<std::string> configured_hc_tags;
        for (auto const& hc : ctx.ws.http_clients) {
            auto tag = sanitize_tag(hc.tag, {});
            if (tag.empty() || !configured_hc_tags.insert(tag).second)
                return std::unexpected("invalid or duplicate workspace http_client tag '" + hc.tag + "'");
            std::string ob = "direct";
            auto dt = trim(hc.detour_target);
            if (!dt.empty() && lower_ascii(dt) != "direct") {
                ob = ctx.resolve_target_tag(dt);
                if (ob.empty())
                    return std::unexpected("http-client '" + hc.tag + "' detour_target '" + hc.detour_target + "' cannot be resolved");
                if (ob == "block" || ctx.non_manual_group_tags.contains(ob))
                    return std::unexpected("http-client '" + hc.tag + "' detour_target '" + ob + "' must be 'direct', a leaf outbound, or a manual selector group");
            }
            resolved_clients.emplace_back(std::move(tag), std::move(ob));
        }
        bool need_builtin_ruleset_http = false;
        for (auto const& a : ctx.ws.rule_sets) {
            if (lower_ascii(a.source_type) != "remote" || !a.url.starts_with("https://")) continue;
            if (a.http_client.empty()) {
                if (ctx.ws.default_http_client.empty()) need_builtin_ruleset_http = true;
            } else {
                auto htag = sanitize_tag(a.http_client, {});
                if (htag.empty())
                    return std::unexpected("remote rule-set '" + a.tag + "' has invalid http_client '" + a.http_client + "'");
                if (htag == "ruleset-http") need_builtin_ruleset_http = true;
                else if (!configured_hc_tags.contains(htag))
                    return std::unexpected("remote rule-set '" + a.tag + "' references undefined http_client '" + a.http_client + "'");
            }
        }
        std::string default_hc;
        if (!ctx.ws.default_http_client.empty()) {
            default_hc = sanitize_tag(ctx.ws.default_http_client, {});
            if (default_hc.empty() || (default_hc != "ruleset-http" && !configured_hc_tags.contains(default_hc)))
                return std::unexpected("default_http_client references undefined http_client '" + ctx.ws.default_http_client + "'");
            if (default_hc == "ruleset-http") need_builtin_ruleset_http = true;
        }
        if (need_builtin_ruleset_http && !configured_hc_tags.contains("ruleset-http"))
            resolved_clients.insert(resolved_clients.begin(), {"ruleset-http", "direct"});
        if (default_hc.empty() && !resolved_clients.empty())
            default_hc = configured_hc_tags.contains("ruleset-http") || need_builtin_ruleset_http
                ? std::string("ruleset-http") : resolved_clients.front().first;

        bool emit_http_clients = (ctx.any_workspace_remote_ruleset || route_has_remote || dns_has_remote || !resolved_clients.empty());
        if (emit_http_clients && ctx.dns_emitted && !ctx.resolved_ca_file.empty() && !ctx.direct_dns_primary.empty()) {
            if (resolved_clients.empty()) {
                resolved_clients.emplace_back("ruleset-http", "direct");
                default_hc = "ruleset-http";
            }
            http_clients_out << "http-clients {\n";
            if (!default_hc.empty()) http_clients_out << "  default " << kdl_quote(default_hc) << '\n';
            for (auto const& [hc_tag, hc_ob] : resolved_clients) {
                http_clients_out << "  " << kdl_quote(hc_tag) << " {\n    outbound " << kdl_quote(hc_ob)
                                 << "\n    domain-resolver " << kdl_quote(ctx.direct_dns_primary)
                                 << "\n    ca-file " << kdl_quote(ctx.resolved_ca_file) << "\n  }\n";
            }
            http_clients_out << "}\n";
        }
        return {};
    }
}
