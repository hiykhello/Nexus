// Modern sing-box v1.15 route.rule_set + action-based route.rules parser and parse_subscription entrypoint.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto parse_interval_clamped(std::string_view s, std::int64_t lo_ms, std::int64_t hi_ms,
                                    std::uint32_t fallback_ms) -> std::uint32_t {
            s = trim(s);
            if (s.empty()) return fallback_ms;
            std::int64_t num = 0;
            auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), num);
            if (ec != std::errc{} || num <= 0) return fallback_ms;
            auto unit = lower_ascii(trim(s.substr(static_cast<std::size_t>(ptr - s.data()))));
            std::int64_t mult = 1000;
            if (unit == "ms") mult = 1;
            else if (unit == "s" || unit == "sec" || unit.empty()) mult = 1000;
            else if (unit == "m" || unit == "min") mult = 60000;
            else if (unit == "h" || unit == "hr") mult = 3600000;
            else if (unit == "d") mult = 86400000;
            if (num >= hi_ms / mult) return static_cast<std::uint32_t>(hi_ms);
            return static_cast<std::uint32_t>(std::clamp<std::int64_t>(num * mult, lo_ms, hi_ms));
        }

        auto normalize_sb_target(std::string_view raw, std::set<std::string> const& direct_aliases)
            -> std::pair<std::string, std::string> {
            auto clean = clean_display_name(raw);
            auto l = lower_ascii(clean);
            if (l == "direct" || direct_aliases.contains(clean) || direct_aliases.contains(sanitize_tag(clean, {})))
                return {"direct", "direct"};
            if (l == "block" || l == "reject") return {"block", "block"};
            return {clean.empty() ? std::string("direct") : clean, clean.empty() ? std::string("direct") : clean};
        }

        auto collect_kv_ctx_predicate(JsonVal const& v, std::string_view kdl_key, char sep, bool lower_key,
                                      std::vector<ParsedRulePredicate>& preds) -> std::expected<void, std::string> {
            if (v.kind == JsonVal::Kind::null_v) return {};
            std::vector<std::string> vals;
            auto push_v = [&](std::string s) {
                s = std::string(trim(s));
                if (!s.empty() && !std::ranges::contains(vals, s)) vals.push_back(std::move(s));
            };
            if (v.kind == JsonVal::Kind::obj_v) {
                for (auto const& [srv, entry] : v.obj) {
                    auto tag = lower_key ? lower_ascii(trim(srv)) : sanitize_tag(srv, {});
                    auto add = [&](std::string val) {
                        val = std::string(trim(val));
                        if (!val.empty()) push_v(tag.empty() ? std::move(val) : (tag + sep + val));
                    };
                    if (entry.kind == JsonVal::Kind::arr_v) for (auto const& el : entry.arr) add(el.as_str());
                    else add(entry.as_str());
                }
            } else if (v.kind == JsonVal::Kind::arr_v) {
                for (auto const& el : v.arr) push_v(el.as_str());
            } else push_v(v.as_str());
            if (vals.empty())
                return std::unexpected("route.rules[]: empty or invalid value for predicate '" + std::string(kdl_key) + "'");
            preds.push_back({std::string(kdl_key), std::move(vals)});
            return {};
        }

        auto is_rule_meta_key(std::string_view k, bool is_sub) noexcept -> bool {
            if (k == "invert") return true;
            if (is_sub) return false;
            constexpr std::array<std::string_view, 24> kMeta{
                "action", "outbound", "type", "mode", "rules", "method", "no_drop",
                "override_address", "override_port", "udp_timeout", "udp_disable_domain_unmapping",
                "tls_fragment", "tls_record_fragment", "fallback_delay", "connect_timeout",
                "sniffer", "timeout", "override_destination", "strategy", "server",
                "disable_cache", "rewrite_ttl", "client_subnet", "rule_set_ip_cidr_match_source"
            };
            return std::ranges::contains(kMeta, k);
        }

        auto map_list_predicate_key(std::string_view k) noexcept -> std::string_view {
            constexpr std::array<std::pair<std::string_view, std::string_view>, 31> kMap{{
                {"inbound", "inbound"}, {"auth_user", "auth-user"}, {"client", "client"}, {"domain", "domain"},
                {"domain_suffix", "domain-suffix"}, {"domain_keyword", "domain-keyword"}, {"domain_regex", "domain-regex"},
                {"ip_cidr", "ip-cidr"}, {"source_ip_cidr", "source-ip-cidr"}, {"ip_version", "ip-version"},
                {"port", "port"}, {"port_range", "port-range"}, {"source_port", "source-port"},
                {"source_port_range", "source-port-range"}, {"protocol", "protocol"}, {"process_name", "process-name"},
                {"process_path", "process-path"}, {"process_path_regex", "process-path-regex"},
                {"package_name", "package-name"}, {"package_name_regex", "package-name-regex"},
                {"network", "network"}, {"network_type", "network-type"}, {"wifi_ssid", "wifi-ssid"},
                {"wifi_bssid", "wifi-bssid"}, {"default_interface_address", "default-interface-address"},
                {"user", "source-user"}, {"user_id", "source-uid"}, {"source_mac_address", "source-mac"},
                {"dscp", "dscp"}, {"clash_mode", "route-mode"}, {"rule_set", "rule-set"}
            }};
            for (auto const& [sb, kdl] : kMap) if (sb == k) return kdl;
            return {};
        }

        auto map_bool_predicate_key(std::string_view k) noexcept -> std::string_view {
            constexpr std::array<std::pair<std::string_view, std::string_view>, 8> kMap{{
                {"ip_is_private", "ip-is-private"}, {"source_ip_is_private", "source-ip-is-private"},
                {"ip_is_cgnat", "ip-is-cgnat"}, {"source_ip_is_cgnat", "source-ip-is-cgnat"},
                {"ip_accept_any", "ip-accept-any"}, {"source_ip_accept_any", "source-ip-accept-any"},
                {"network_is_expensive", "network-is-expensive"}, {"network_is_constrained", "network-is-constrained"}
            }};
            for (auto const& [sb, kdl] : kMap) if (sb == k) return kdl;
            return {};
        }

        auto collect_rule_predicates(JsonVal const& r, std::vector<ParsedRulePredicate>& preds, bool is_sub)
            -> std::expected<void, std::string> {
            for (auto const& [k, v] : r.obj) {
                if (is_rule_meta_key(k, is_sub) || v.kind == JsonVal::Kind::null_v) continue;
                if (auto kk = map_list_predicate_key(k); !kk.empty()) {
                    std::vector<std::string> vals;
                    auto push_val = [&](std::string s) {
                        s = std::string(trim(s));
                        if (s.empty()) return;
                        if (kk == "network" || kk == "protocol" || kk == "network-type" || kk == "route-mode") s = lower_ascii(s);
                        else if (kk == "inbound" || kk == "rule-set") s = sanitize_tag(s, {});
                        else if (kk == "port-range" || kk == "source-port-range") {
                            std::ranges::replace(s, ':', '-');
                            if (s.starts_with('-')) s.insert(0, "1");
                            if (s.ends_with('-')) s += "65535";
                        }
                        if (!s.empty() && !std::ranges::contains(vals, s)) vals.push_back(std::move(s));
                    };
                    if (v.kind == JsonVal::Kind::arr_v) for (auto const& el : v.arr) push_val(el.as_str());
                    else push_val(v.as_str());
                    if (vals.empty()) return std::unexpected("route.rules[]: empty or invalid value for predicate '" + k + "'");
                    preds.push_back({std::string(kk), std::move(vals)});
                } else if (auto bk = map_bool_predicate_key(k); !bk.empty()) {
                    if (v.kind != JsonVal::Kind::bool_v) return std::unexpected("route.rules[]: predicate '" + k + "' must be a boolean");
                    if (v.bval) preds.push_back({std::string(bk), {"true"}});
                } else if (k == "dns_server_address" || k == "dns_search_domain" || k == "network_interface_address") {
                    auto kdl_k = (k == "dns_server_address") ? "dns-server-address"
                               : (k == "dns_search_domain" ? "dns-search-domain" : "network-interface-address");
                    bool net_if = (k == "network_interface_address");
                    if (auto ok = collect_kv_ctx_predicate(v, kdl_k, net_if ? ':' : '=', net_if, preds); !ok) return ok;
                } else {
                    return std::unexpected("route.rules[]: unsupported sing-box rule predicate '" + k + "'");
                }
            }
            return {};
        }

        auto parse_rule_action_options(JsonVal const& r, ParsedRule& pr) -> void {
            if (auto* m = r.get("method"); m && !m->as_str().empty()) pr.reject_method = lower_ascii(m->as_str());
            if (auto* nd = r.get("no_drop")) pr.reject_no_drop = nd->as_bool(false);
            if (auto* oa = r.get("override_address"); oa && !oa->as_str().empty()) pr.override_address = oa->as_str();
            if (auto* op = r.get("override_port"); op && op->as_int() && *op->as_int() > 0 && *op->as_int() <= 65535)
                pr.override_port = static_cast<std::uint16_t>(*op->as_int());
            if (auto* ut = r.get("udp_timeout"); ut && !ut->as_str().empty())
                pr.udp_timeout_ms = parse_interval_clamped(ut->as_str(), 1000, 3600000, 0);
            if (auto* ud = r.get("udp_disable_domain_unmapping")) pr.udp_disable_domain_unmapping = ud->as_bool(false);
            if ((r.get("tls_fragment") && r.get("tls_fragment")->as_bool(false)) ||
                (r.get("tls_record_fragment") && r.get("tls_record_fragment")->as_bool(false)))
                pr.tls_record_fragment = true;
            if (auto* fd = r.get("fallback_delay"); fd && fd->kind == JsonVal::Kind::str_v && !fd->sval.empty())
                pr.fallback_delay = fd->sval;
            if (auto* ct = r.get("connect_timeout"); ct && !ct->as_str().empty())
                pr.connect_timeout_ms = parse_interval_clamped(ct->as_str(), 1, 3600000, 0);
            if (auto* sn = r.get("sniffer")) {
                if (sn->kind == JsonVal::Kind::arr_v) {
                    for (auto const& el : sn->arr) {
                        auto s = lower_ascii(trim(el.as_str()));
                        if (!s.empty()) { if (!pr.sniffer.empty()) pr.sniffer.push_back(','); pr.sniffer += s; }
                    }
                } else pr.sniffer = lower_ascii(trim(sn->as_str()));
            }
            if (auto* to = r.get("timeout"); to && !to->as_str().empty())
                pr.sniff_timeout_ms = parse_interval_clamped(to->as_str(), 1, 10000, 0);
            if (auto* od = r.get("override_destination")) pr.sniff_override_destination = od->as_bool(false);
            if (auto* st = r.get("strategy"); st && !st->as_str().empty()) pr.resolve_strategy = lower_ascii(st->as_str());
            if (auto* sv = r.get("server"); sv && !sv->as_str().empty()) pr.resolve_server = sanitize_tag(sv->as_str(), {});
            if (auto* dc = r.get("disable_cache")) pr.resolve_disable_cache = dc->as_bool(false);
            if (auto* rt = r.get("rewrite_ttl"); rt && rt->as_int() && *rt->as_int() >= 0)
                pr.resolve_rewrite_ttl = static_cast<std::uint32_t>(*rt->as_int());
            if (auto* cs = r.get("client_subnet"); cs && !cs->as_str().empty()) pr.resolve_client_subnet = cs->as_str();
            if (auto* ms = r.get("rule_set_ip_cidr_match_source")) pr.ip_cidr_match_source = ms->as_bool(false);
        }
    }

    auto parse_duration_ms(std::string_view s) -> std::uint32_t {
        return parse_interval_clamped(s, 500, 3600000, 300000);
    }

    auto parse_singbox_route(JsonVal const& route, ParsedDocument& doc) -> std::expected<void, std::string> {
        if (auto* fn = route.get("final"); fn && !fn->as_str().empty()) {
            auto [tgt, tgt_raw] = normalize_sb_target(fn->as_str(), doc.direct_aliases);
            doc.default_outbound = std::move(tgt);
            doc.default_outbound_raw = std::move(tgt_raw);
        }
        if (auto* dhc = route.get("default_http_client"); dhc && !dhc->as_str().empty())
            doc.default_http_client = sanitize_tag(dhc->as_str(), {});
        if (auto* ddr = route.get("default_domain_resolver")) {
            if (ddr->kind == JsonVal::Kind::str_v) doc.default_domain_resolver = sanitize_tag(ddr->sval, {});
            else if (ddr->kind == JsonVal::Kind::obj_v && ddr->get("server"))
                doc.default_domain_resolver = sanitize_tag(ddr->get("server")->as_str(), {});
        }
        if (auto* rsets = route.get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
            for (auto const& item : rsets->arr) {
                if (item.kind != JsonVal::Kind::obj_v) continue;
                auto tag = sanitize_tag(item.get("tag") ? item.get("tag")->as_str() : std::string{}, {});
                if (tag.empty()) continue;
                ParsedRuleSet rs{.tag = std::move(tag)};
                auto t = lower_ascii(item.get("type") ? item.get("type")->as_str() : std::string("remote"));
                rs.source_type = (t == "local" || t == "inline") ? t : "remote";
                auto fmt = lower_ascii(item.get("format") ? item.get("format")->as_str() : std::string("binary"));
                rs.format = (fmt == "binary") ? "srs" : (fmt == "source" ? "json" : fmt);
                if (auto* u = item.get("url")) rs.url = std::string(trim(u->as_str()));
                if (auto* p = item.get("path")) rs.path = std::string(trim(p->as_str()));
                if (auto* hc = item.get("http_client")) rs.http_client = sanitize_tag(hc->as_str(), {});
                if (auto* ui = item.get("update_interval")) {
                    if (ui->kind == JsonVal::Kind::int_v) {
                        auto sec = ui->ival;
                        auto ms = sec <= 0 ? std::int64_t{60000} : (sec >= 86400 ? std::int64_t{86400000} : sec * 1000);
                        rs.update_interval_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(ms, 1000, 86400000));
                    } else {
                        rs.update_interval_ms = parse_interval_clamped(ui->as_str(), 1000, 86400000, 3600000);
                    }
                }
                doc.rule_sets.push_back(std::move(rs));
            }
        }
        if (auto* rules = route.get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
            for (auto const& r : rules->arr) {
                if (r.kind != JsonVal::Kind::obj_v) continue;
                auto out = r.get("outbound") ? r.get("outbound")->as_str() : std::string{};
                auto act = r.get("action") ? lower_ascii(r.get("action")->as_str()) : std::string{};
                if (act.empty()) act = out.empty() ? std::string{} : std::string("route");
                if (act != "route" && act != "route-options" && act != "bypass" && act != "reject" &&
                    act != "hijack-dns" && act != "sniff" && act != "resolve") {
                    if (!act.empty()) doc.warnings.push_back("skipped unsupported sing-box route action '" + act + "'");
                    continue;
                }
                if (act == "route" && out.empty()) continue;
                std::string target, target_raw;
                if (act == "reject") { target = "block"; target_raw = "block"; }
                else if (!out.empty()) { std::tie(target, target_raw) = normalize_sb_target(out, doc.direct_aliases); }
                bool inv = r.get("invert") && r.get("invert")->as_bool();

                auto make_rule = [&](std::vector<ParsedRulePredicate> preds, bool rule_inv) -> ParsedRule {
                    ParsedRule pr{};
                    pr.action = act;
                    pr.target = target;
                    pr.target_raw = target_raw;
                    pr.invert = rule_inv;
                    parse_rule_action_options(r, pr);
                    if (preds.size() == 1 && preds[0].values.size() == 1) {
                        pr.kind = preds[0].kind;
                        pr.value = preds[0].values[0];
                    } else if (!preds.empty()) {
                        pr.kind = "and";
                    }
                    pr.predicates = std::move(preds);
                    return pr;
                };

                std::vector<ParsedRulePredicate> preds;
                auto rtype = r.get("type") ? lower_ascii(r.get("type")->as_str()) : std::string{};
                if (rtype == "logical") {
                    auto mode = lower_ascii(r.get("mode") ? r.get("mode")->as_str() : std::string("and"));
                    auto const* subs = r.get("rules");
                    if (mode == "and" && subs && subs->kind == JsonVal::Kind::arr_v && !subs->arr.empty()) {
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v || (sub.get("invert") && sub.get("invert")->as_bool()))
                                return std::unexpected("route.rules[]: unsupported nested or inverted logical 'and' sub-rule");
                            if (auto ok = collect_rule_predicates(sub, preds, true); !ok) return std::unexpected(ok.error());
                        }
                        if (preds.empty()) return std::unexpected("route.rules[]: logical 'and' rule has no predicates");
                    } else if (mode == "or" && subs && subs->kind == JsonVal::Kind::arr_v && !subs->arr.empty() && !inv) {
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v)
                                return std::unexpected("route.rules[]: logical 'or' sub-rule must be an object");
                            std::vector<ParsedRulePredicate> sp;
                            if (auto ok = collect_rule_predicates(sub, sp, true); !ok) return std::unexpected(ok.error());
                            if (sp.empty()) return std::unexpected("route.rules[]: logical 'or' sub-rule has no predicates");
                            doc.rules.push_back(make_rule(std::move(sp), sub.get("invert") && sub.get("invert")->as_bool()));
                        }
                        continue;
                    } else {
                        return std::unexpected("route.rules[]: unsupported logical sing-box route rule (mode='" + mode + "')");
                    }
                } else {
                    if (!rtype.empty() && rtype != "default")
                        return std::unexpected("route.rules[]: unsupported sing-box rule type '" + rtype + "'");
                    if (auto ok = collect_rule_predicates(r, preds, false); !ok) return std::unexpected(ok.error());
                }
                if (inv && preds.empty())
                    return std::unexpected("route.rules[]: inverted rule requires at least one predicate");
                if (preds.empty() && act == "route") continue;
                doc.rules.push_back(make_rule(std::move(preds), inv));
            }
        }
        return {};
    }
}

namespace provider {
    auto parse_subscription(std::string_view body, ProviderFormat fmt, bool allow_external_files)
        -> std::expected<ParsedDocument, std::string> {
        if (body.size() >= 3 && body.substr(0, 3) == "\xef\xbb\xbf") body.remove_prefix(3);
        body = detail::trim(body);
        if (body.empty()) return std::unexpected("empty subscription input");
        if (fmt == ProviderFormat::ovpn) return detail::parse_ovpn_document(body, allow_external_files);
        if (fmt == ProviderFormat::uri_list) return detail::parse_uri_list(body, false);
        if (fmt == ProviderFormat::clash_yaml) return detail::parse_clash_yaml(body);
        if (fmt == ProviderFormat::singbox_json || fmt == ProviderFormat::sip008_json)
            return detail::parse_singbox_or_sip008(body, fmt);
        if (fmt == ProviderFormat::base64_uri) {
            auto dec = detail::base64_decode(body);
            if (!dec) return std::unexpected("invalid base64 subscription payload");
            return detail::parse_uri_list(*dec, true);
        }
        if (body.starts_with('{') || body.starts_with('['))
            return detail::parse_singbox_or_sip008(body, ProviderFormat::auto_detect);
        auto looks_clash_yaml = [](std::string_view sv) {
            return sv.starts_with("proxies:") || sv.starts_with("proxy-groups:") || sv.starts_with("mixed-port:") ||
                   sv.contains("\nproxies:") || sv.contains("\nproxy-groups:");
        };
        if (looks_clash_yaml(body)) return detail::parse_clash_yaml(body);
        if (detail::looks_like_ovpn(body)) return detail::parse_ovpn_document(body, allow_external_files);
        if (body.contains("://")) return detail::parse_uri_list(body, false);
        if (auto dec = detail::base64_decode(body)) {
            auto dec_sv = detail::trim(*dec);
            if (dec_sv.starts_with('{') || dec_sv.starts_with('['))
                return detail::parse_singbox_or_sip008(dec_sv, ProviderFormat::auto_detect);
            if (looks_clash_yaml(dec_sv)) return detail::parse_clash_yaml(dec_sv);
            if (detail::looks_like_ovpn(dec_sv)) return detail::parse_ovpn_document(dec_sv, allow_external_files);
            if (dec_sv.contains("://")) return detail::parse_uri_list(dec_sv, true);
        }
        return std::unexpected("unrecognized subscription or configuration format");
    }
}

namespace provider::detail {
    auto emit_converted_routing_kdl(std::ostringstream& out, ParsedDocument& doc,
        std::set<std::string> const& valid_tags,
        std::unordered_map<std::string, std::string> const& name_to_tag,
        std::set<std::string> const& dns_server_tags,
        std::set<std::string> const& http_client_tags,
        std::string const& default_http_client,
        std::string const& def_out, bool def_block) -> void {
        auto resolve_tgt = [&](std::string const& raw) -> std::string {
            if (valid_tags.contains(raw)) return raw;
            if (auto it = name_to_tag.find(raw); it != name_to_tag.end() && valid_tags.contains(it->second))
                return it->second;
            return {};
        };
        auto is_supported_rs_fmt = [](std::string_view fmt) noexcept {
            return fmt == "kdl" || fmt == "beve" || fmt == "srs" || fmt == "nxmm" || fmt == "json" ||
                   fmt == "domain-list" || fmt == "ipcidr-list" || fmt == "classical" || fmt == "adguard";
        };
        std::set<std::string> valid_rsets;
        std::map<std::string, ParsedRuleSet const*> rset_by_tag;
        for (auto const& rs : doc.rule_sets) {
            if (!is_supported_rs_fmt(rs.format)) continue;
            bool ok_local = (rs.source_type == "local" && !rs.path.empty());
            std::string hc = !rs.http_client.empty() ? rs.http_client : default_http_client;
            bool ok_remote = (rs.source_type == "remote" && rs.url.starts_with("https://") &&
                              !hc.empty() && http_client_tags.contains(hc));
            if (ok_local || ok_remote) { valid_rsets.insert(rs.tag); rset_by_tag.emplace(rs.tag, &rs); }
        }
        std::set<std::string> used_rsets;
        auto format_atom = [&](std::string_view kind, std::string_view value) -> std::optional<std::string> {
            if (kind == "rule-set") {
                if (!valid_rsets.contains(std::string(value))) return std::nullopt;
                used_rsets.insert(std::string(value));
                return "rule-set " + kdl_escape(value);
            }
            if (doc.detected_format == ProviderFormat::clash_yaml && kind == "geoip") {
                if (lower_ascii(value) == "private") return std::string("ip-is-private #true");
                return std::nullopt;
            }
            if (kind == "geoip" || kind == "geosite") return std::nullopt;
            if (kind == "ip-is-private" || kind == "source-ip-is-private" ||
                kind == "ip-is-cgnat" || kind == "source-ip-is-cgnat" ||
                kind == "ip-accept-any" || kind == "source-ip-accept-any" ||
                kind == "network-is-expensive" || kind == "network-is-constrained")
                return std::string(kind) + (value == "false" ? " #false" : " #true");
            if ((kind == "port" || kind == "source-port" || kind == "ip-version" ||
                 kind == "source-uid" || kind == "dscp") && !value.empty() &&
                std::ranges::all_of(value, [](unsigned char c) { return std::isdigit(c); }))
                return std::string(kind) + " " + std::string(value);
            auto v = (kind == "network" || kind == "protocol") ? lower_ascii(value) : std::string(value);
            return std::string(kind) + " " + kdl_escape(v);
        };
        std::ostringstream rules_os;
        bool any_rule = false;
        for (auto const& r : doc.rules) {
            std::string act = r.action.empty() ? std::string("route") : r.action;
            std::string target;
            if (act == "route" || (act == "bypass" && !r.target.empty())) {
                target = resolve_tgt(r.target);
                if (target.empty()) continue;
                if (act == "route" && target == "block") act = "reject";
            }
            std::vector<std::vector<std::string>> groups;
            bool skip_rule = false;
            auto const& preds = r.predicates;
            if (preds.empty() && !r.kind.empty()) {
                if (auto atom = format_atom(r.kind, r.value)) groups.push_back({std::move(*atom)});
                else { doc.warnings.push_back("skipped " + r.kind + " routing rule '" + r.value + "'"); continue; }
            } else {
                for (auto const& p : preds) {
                    std::vector<std::string> alts;
                    for (auto const& v : p.values) if (auto atom = format_atom(p.kind, v)) alts.push_back(std::move(*atom));
                    if (alts.empty()) { doc.warnings.push_back("skipped " + p.kind + " routing rule"); skip_rule = true; break; }
                    groups.push_back(std::move(alts));
                }
            }
            if (skip_rule) continue;
            if (act == "route-options" && r.override_address.empty() && !r.override_port && !r.udp_timeout_ms &&
                !r.udp_disable_domain_unmapping && !r.tls_record_fragment && r.fallback_delay.empty() && !r.connect_timeout_ms)
                continue;
            if (groups.empty() && act == "route") continue;

            any_rule = true;
            rules_os << "    - action=" << kdl_escape(act);
            if ((act == "route" || act == "bypass") && !target.empty() && target != "block")
                rules_os << " outbound=" << kdl_escape(target);
            if (act == "reject") {
                if (r.reject_method == "drop" || r.reject_method == "default")
                    rules_os << " method=" << kdl_escape(r.reject_method);
                if (r.reject_no_drop) rules_os << " no-drop=#true";
            }
            if (act == "route" || act == "route-options" || act == "bypass") {
                if (!r.override_address.empty()) rules_os << " override-address=" << kdl_escape(r.override_address);
                if (r.override_port) rules_os << " override-port=" << r.override_port;
                if (r.udp_timeout_ms >= 1000) rules_os << " udp-timeout-ms=" << r.udp_timeout_ms;
                if (r.udp_disable_domain_unmapping) rules_os << " udp-disable-domain-unmapping=#true";
                if (r.tls_record_fragment) rules_os << " tls-record-fragment=#true";
                if (!r.fallback_delay.empty()) rules_os << " fallback-delay=" << kdl_escape(r.fallback_delay);
                if (r.connect_timeout_ms > 0) rules_os << " connect-timeout-ms=" << r.connect_timeout_ms;
            }
            if (act == "sniff") {
                if (!r.sniffer.empty()) rules_os << " sniffer=" << kdl_escape(r.sniffer);
                if (r.sniff_timeout_ms > 0) rules_os << " sniff-timeout-ms=" << r.sniff_timeout_ms;
                if (r.sniff_override_destination) rules_os << " override-destination=#true";
            }
            if (act == "resolve") {
                if (!r.resolve_strategy.empty()) rules_os << " strategy=" << kdl_escape(r.resolve_strategy);
                if (!r.resolve_server.empty() && dns_server_tags.contains(r.resolve_server))
                    rules_os << " server=" << kdl_escape(r.resolve_server);
                if (r.resolve_disable_cache) rules_os << " disable-cache=#true";
                if (r.resolve_rewrite_ttl > 0) rules_os << " rewrite-ttl=" << r.resolve_rewrite_ttl;
                if (!r.resolve_client_subnet.empty()) rules_os << " client-subnet=" << kdl_escape(r.resolve_client_subnet);
            }
            if (groups.empty()) { rules_os << '\n'; continue; }
            rules_os << " {\n";
            auto emit_groups = [&](std::string_view ind) {
                for (auto const& alts : groups) {
                    if (alts.size() == 1) rules_os << ind << alts.front() << '\n';
                    else {
                        rules_os << ind << "or {\n";
                        for (auto const& a : alts) rules_os << ind << "  " << a << '\n';
                        rules_os << ind << "}\n";
                    }
                }
            };
            if (r.invert) {
                rules_os << "      not {\n";
                if (groups.size() > 1) { rules_os << "        and {\n"; emit_groups("          "); rules_os << "        }\n"; }
                else emit_groups("        ");
                rules_os << "      }\n";
            } else if (groups.size() > 1) {
                rules_os << "      and {\n"; emit_groups("        "); rules_os << "      }\n";
            } else {
                emit_groups("      ");
            }
            rules_os << "    }\n";
        }
        if (def_block) {
            any_rule = true;
            rules_os << "    - action=\"reject\" {\n      or {\n        network \"tcp\"\n        network \"udp\"\n      }\n    }\n";
        }
        out << "routing {\n";
        if (!used_rsets.empty()) {
            out << "  rulesets {\n";
            for (auto const& tag : used_rsets) {
                auto const& rs = *rset_by_tag.at(tag);
                if (rs.source_type == "local") {
                    out << "    " << kdl_escape(rs.tag) << " type=\"local\" path=" << kdl_escape(rs.path)
                        << " format=" << kdl_escape(rs.format) << '\n';
                } else {
                    out << "    " << kdl_escape(rs.tag) << " type=\"remote\" url=" << kdl_escape(rs.url)
                        << " format=" << kdl_escape(rs.format);
                    std::string hc = (!rs.http_client.empty() && http_client_tags.contains(rs.http_client))
                        ? rs.http_client : default_http_client;
                    if (!hc.empty()) out << " http-client=" << kdl_escape(hc);
                    if (rs.update_interval_ms >= 1000 && rs.update_interval_ms <= 86400000)
                        out << " update-interval-ms=" << rs.update_interval_ms;
                    out << '\n';
                }
            }
            out << "  }\n";
        }
        out << "  final " << kdl_escape(def_out) << '\n';
        if (any_rule) out << "  rules {\n" << rules_os.str() << "  }\n";
        out << "}\n";
    }
}
