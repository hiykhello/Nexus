// Sing-Box route.rule_set + compound AND route.rules parser and parse_subscription entrypoint.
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

        auto normalize_sb_target(std::string_view raw) -> std::pair<std::string, std::string> {
            auto clean = clean_display_name(raw);
            auto l = lower_ascii(clean);
            if (l == "direct") return {"direct", "direct"};
            if (l == "block" || l == "reject") return {"block", "block"};
            return {clean.empty() ? std::string("direct") : clean, clean.empty() ? std::string("direct") : clean};
        }

        auto collect_rule_predicates(JsonVal const& r, std::vector<ParsedRulePredicate>& preds) -> void {
            constexpr std::array<std::string_view, 19> kFields{
                "domain", "domain_suffix", "domain_keyword", "domain_regex",
                "ip_cidr", "source_ip_cidr", "port", "port_range",
                "source_port", "source_port_range", "protocol",
                "process_name", "process_path", "process_path_regex",
                "package_name", "network", "rule_set", "geoip", "geosite"
            };
            for (auto k : kFields) {
                auto const* v = r.get(k);
                if (!v || v->kind == JsonVal::Kind::null_v) continue;
                std::string kk(k);
                std::ranges::replace(kk, '_', '-');
                std::vector<std::string> vals;
                auto push_val = [&](std::string s) {
                    s = std::string(trim(s));
                    if (s.empty()) return;
                    if (kk == "geoip" || kk == "geosite" || kk == "network" || kk == "protocol")
                        s = lower_ascii(s);
                    if (!std::ranges::contains(vals, s)) vals.push_back(std::move(s));
                };
                if (v->kind == JsonVal::Kind::arr_v) {
                    for (auto const& el : v->arr) push_val(el.as_str());
                } else {
                    push_val(v->as_str());
                }
                if (!vals.empty()) preds.push_back({std::move(kk), std::move(vals)});
            }
            if (auto* priv = r.get("ip_is_private"); priv && priv->as_bool(false))
                preds.push_back({"ip-is-private", {"true"}});
            if (auto* spriv = r.get("source_ip_is_private"); spriv && spriv->as_bool(false))
                preds.push_back({"source-ip-is-private", {"true"}});
        }
    }

    auto parse_duration_ms(std::string_view s) -> std::uint32_t {
        return parse_interval_clamped(s, 500, 3600000, 300000);
    }

    auto parse_singbox_route(JsonVal const& route, ParsedDocument& doc) -> void {
        if (auto* fn = route.get("final"); fn && !fn->as_str().empty()) {
            auto [tgt, tgt_raw] = normalize_sb_target(fn->as_str());
            doc.default_outbound = std::move(tgt);
            doc.default_outbound_raw = std::move(tgt_raw);
        }
        if (auto* rsets = route.get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
            for (auto const& item : rsets->arr) {
                if (item.kind != JsonVal::Kind::obj_v) continue;
                auto raw_tag = item.get("tag") ? item.get("tag")->as_str() : std::string{};
                auto tag = sanitize_tag(raw_tag, {});
                if (tag.empty()) continue;
                ParsedRuleSet rs{};
                rs.tag = std::move(tag);
                auto t = lower_ascii(item.get("type") ? item.get("type")->as_str() : std::string("remote"));
                rs.source_type = (t == "local" || t == "inline") ? t : "remote";
                auto fmt = lower_ascii(item.get("format") ? item.get("format")->as_str() : std::string("binary"));
                if (fmt == "binary") rs.format = "srs";
                else if (fmt == "source") rs.format = "json";
                else rs.format = fmt;
                if (auto* u = item.get("url")) rs.url = std::string(trim(u->as_str()));
                if (auto* p = item.get("path")) rs.path = std::string(trim(p->as_str()));
                if (auto* dd = item.get("download_detour")) rs.download_detour = clean_display_name(dd->as_str());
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
                if (act == "reject") out = "block";
                if (out.empty()) continue;
                auto [target, target_raw] = normalize_sb_target(out);
                bool inv = r.get("invert") && r.get("invert")->as_bool();

                std::vector<ParsedRulePredicate> preds;
                if (auto* rt = r.get("type"); rt && lower_ascii(rt->as_str()) == "logical") {
                    auto mode = lower_ascii(r.get("mode") ? r.get("mode")->as_str() : std::string("and"));
                    auto const* subs = r.get("rules");
                    if (mode == "and" && subs && subs->kind == JsonVal::Kind::arr_v) {
                        bool ok_flat = true;
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v || (sub.get("invert") && sub.get("invert")->as_bool())) {
                                ok_flat = false;
                                break;
                            }
                            collect_rule_predicates(sub, preds);
                        }
                        if (!ok_flat) {
                            preds.clear();
                            doc.warnings.push_back("skipped unsupported nested logical sing-box route rule");
                            continue;
                        }
                    } else if (mode == "or" && subs && subs->kind == JsonVal::Kind::arr_v && !inv) {
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v) continue;
                            std::vector<ParsedRulePredicate> sp;
                            collect_rule_predicates(sub, sp);
                            if (sp.empty()) continue;
                            bool sub_inv = sub.get("invert") && sub.get("invert")->as_bool();
                            ParsedRule pr{};
                            pr.target = target;
                            pr.target_raw = target_raw;
                            pr.invert = sub_inv;
                            if (sp.size() == 1 && sp[0].values.size() == 1) {
                                pr.kind = sp[0].kind;
                                pr.value = sp[0].values[0];
                            } else {
                                pr.kind = "and";
                            }
                            pr.predicates = std::move(sp);
                            doc.rules.push_back(std::move(pr));
                        }
                        continue;
                    } else {
                        doc.warnings.push_back("skipped unsupported logical sing-box route rule");
                        continue;
                    }
                } else {
                    collect_rule_predicates(r, preds);
                }
                if (preds.empty()) continue;
                ParsedRule pr{};
                pr.target = std::move(target);
                pr.target_raw = std::move(target_raw);
                pr.invert = inv;
                if (preds.size() == 1 && preds[0].values.size() == 1) {
                    pr.kind = preds[0].kind;
                    pr.value = preds[0].values[0];
                } else {
                    pr.kind = "and";
                }
                pr.predicates = std::move(preds);
                doc.rules.push_back(std::move(pr));
            }
        }
    }
}

namespace provider {
    auto parse_subscription(std::string_view body, ProviderFormat fmt)
        -> std::expected<ParsedDocument, std::string> {
        if (body.size() >= 3 && body.substr(0, 3) == "\xef\xbb\xbf") body.remove_prefix(3);
        body = detail::trim(body);
        if (body.empty()) return std::unexpected("empty subscription input");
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
        if (body.contains("://")) return detail::parse_uri_list(body, false);
        if (auto dec = detail::base64_decode(body)) {
            auto dec_sv = detail::trim(*dec);
            if (dec_sv.starts_with('{') || dec_sv.starts_with('['))
                return detail::parse_singbox_or_sip008(dec_sv, ProviderFormat::auto_detect);
            if (looks_clash_yaml(dec_sv)) return detail::parse_clash_yaml(dec_sv);
            if (dec_sv.contains("://")) return detail::parse_uri_list(dec_sv, true);
        }
        return std::unexpected("unrecognized subscription or configuration format");
    }
}

namespace provider::detail {
    auto emit_converted_routing_kdl(std::ostringstream& out, ParsedDocument& doc,
        std::set<std::string> const& valid_tags,
        std::unordered_map<std::string, std::string> const& name_to_tag,
        std::string const& def_out, bool def_block) -> void {
        auto resolve_tgt = [&](std::string const& raw) -> std::string {
            if (valid_tags.contains(raw)) return raw;
            if (auto it = name_to_tag.find(raw); it != name_to_tag.end() && valid_tags.contains(it->second))
                return it->second;
            return {};
        };
        auto format_atom = [&](std::string_view kind, std::string_view value) -> std::optional<std::string> {
            if (kind == "rule-set" || kind == "geosite") return std::nullopt;
            if (kind == "geoip") {
                if (lower_ascii(value) == "private") return std::string("ip-is-private #true");
                return std::nullopt;
            }
            if (kind == "ip-is-private" || kind == "source-ip-is-private")
                return std::string(kind) + " #true";
            if ((kind == "port" || kind == "source-port") && !value.empty() &&
                std::ranges::all_of(value, [](unsigned char c) { return std::isdigit(c); }))
                return std::string(kind) + " " + std::string(value);
            auto v = (kind == "network" || kind == "protocol") ? lower_ascii(value) : std::string(value);
            return std::string(kind) + " " + kdl_escape(v);
        };
        std::ostringstream rules_os;
        bool any_rule = false;
        for (auto const& r : doc.rules) {
            auto target = resolve_tgt(r.target);
            if (target.empty()) continue;
            std::vector<ParsedRulePredicate> const& preds = r.predicates;
            if (preds.empty()) {
                auto atom = format_atom(r.kind, r.value);
                if (!atom) {
                    doc.warnings.push_back("skipped " + r.kind + " routing rule '" + r.value + "' (no local rule-set block emitted)");
                    continue;
                }
                any_rule = true;
                rules_os << "    -";
                if (target == "block") rules_os << " action=\"reject\"";
                else rules_os << " to=" << kdl_escape(target);
                rules_os << " {\n";
                if (r.invert) rules_os << "      not {\n        " << *atom << "\n      }\n";
                else rules_os << "      " << *atom << "\n";
                rules_os << "    }\n";
                continue;
            }
            std::vector<std::vector<std::string>> groups;
            bool skip_rule = false;
            for (auto const& p : preds) {
                std::vector<std::string> alts;
                for (auto const& v : p.values) {
                    if (auto atom = format_atom(p.kind, v)) alts.push_back(std::move(*atom));
                }
                if (alts.empty()) {
                    doc.warnings.push_back("skipped " + p.kind + " routing rule (no local rule-set block emitted)");
                    skip_rule = true;
                    break;
                }
                groups.push_back(std::move(alts));
            }
            if (skip_rule || groups.empty()) continue;
            any_rule = true;
            rules_os << "    -";
            if (target == "block") rules_os << " action=\"reject\"";
            else rules_os << " to=" << kdl_escape(target);
            rules_os << " {\n";
            auto emit_groups = [&](std::string_view ind) {
                for (auto const& alts : groups) {
                    if (alts.size() == 1) {
                        rules_os << ind << alts.front() << '\n';
                    } else {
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
        out << "routing {\n  final " << kdl_escape(def_out) << '\n';
        if (any_rule) out << "  rules {\n" << rules_os.str() << "  }\n";
        out << "}\n";
    }
}
