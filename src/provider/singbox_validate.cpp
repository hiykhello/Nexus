// Strict rejection & migration diagnostics for deprecated sing-box v1.6-v1.15 fields.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto check_tls_deprecated(JsonVal const* tls, std::string_view ctx) -> std::expected<void, std::string> {
            if (!tls || tls->kind != JsonVal::Kind::obj_v) return {};
            if (tls->get("acme"))
                return std::unexpected(std::string(ctx) + ": deprecated inline 'tls.acme' is removed; use top-level 'certificate_providers'");
            if (auto* ech = tls->get("ech"); ech && ech->kind == JsonVal::Kind::obj_v) {
                if (ech->get("pq_signature_schemes_enabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.pq_signature_schemes_enabled' was removed in sing-box v1.13");
                if (ech->get("dynamic_record_sizing_disabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.dynamic_record_sizing_disabled' was removed in sing-box v1.13");
            }
            return {};
        }

        auto check_numeric_fallback_delay(JsonVal const& obj, std::string_view ctx) -> std::expected<void, std::string> {
            if (auto* fd = obj.get("fallback_delay");
                fd && (fd->kind == JsonVal::Kind::int_v || fd->kind == JsonVal::Kind::dbl_v)) {
                return std::unexpected(std::string(ctx) +
                    ": deprecated numeric 'fallback_delay' is removed in sing-box v1.17; use a duration string (e.g. \"300ms\")");
            }
            return {};
        }

        auto check_route_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("geoip"))
                return std::unexpected("route.rules[]: deprecated 'geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("geosite"))
                return std::unexpected("route.rules[]: deprecated 'geosite' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("source_geoip"))
                return std::unexpected("route.rules[]: deprecated 'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return std::unexpected("route.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return std::unexpected("route.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (auto ok = check_numeric_fallback_delay(r, "route.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_route_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_dns_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("outbound"))
                return std::unexpected("dns.rules[]: deprecated 'outbound' was removed in sing-box v1.14; use 'route.default_domain_resolver' or outbound 'domain_resolver'");
            if (r.get("geoip") || r.get("geosite") || r.get("source_geoip"))
                return std::unexpected("dns.rules[]: deprecated 'geoip'/'geosite'/'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return std::unexpected("dns.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return std::unexpected("dns.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (r.get("strategy"))
                return std::unexpected("dns.rules[]: deprecated DNS rule 'strategy' is scheduled for removal in sing-box v1.16");
            bool has_resp_match = r.get("match_response") && r.get("match_response")->as_bool(false);
            if ((r.get("ip_cidr") || r.get("ip_is_private")) && !has_resp_match)
                return std::unexpected("dns.rules[]: deprecated DNS 'ip_cidr'/'ip_is_private' without 'match_response: true' is scheduled for removal in sing-box v1.16");
            if (auto ok = check_numeric_fallback_delay(r, "dns.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_dns_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_inbounds_deprecated(JsonVal const& ins) -> std::expected<void, std::string> {
            for (auto const& in : ins.arr) {
                if (in.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(in.get("type") ? in.get("type")->as_str() : std::string{});
                std::string ctx = "inbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                for (std::string_view k : {"sniff", "sniff_override_destination", "sniff_timeout",
                                           "domain_strategy", "udp_disable_domain_unmapping"}) {
                    if (in.get(k))
                        return std::unexpected(ctx + ": deprecated inbound field '" + std::string(k) +
                            "' was removed in sing-box v1.13; use route.rules[].action (sniff/resolve/route-options)");
                }
                if (in.get("proxy_protocol") || in.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol'/'proxy_protocol_accept_no_header' was removed in sing-box v1.6");
                if (auto ok = check_tls_deprecated(in.get("tls"), ctx); !ok) return ok;
                if (type == "tun") {
                    if (in.get("stack"))
                        return std::unexpected("inbounds[tun]: deprecated 'stack' is scheduled for removal in sing-box v1.17; Nexus uses its built-in TCP/IP stack");
                    if (in.get("gso"))
                        return std::unexpected("inbounds[tun]: deprecated 'gso' was removed in sing-box v1.13");
                    if (in.get("endpoint_independent_nat"))
                        return std::unexpected("inbounds[tun]: deprecated 'endpoint_independent_nat' was removed in sing-box v1.13; use 'udp-mapping' and 'udp-filtering'");
                    for (auto const& [k, _] : in.obj) {
                        if (k.starts_with("inet4_") || k.starts_with("inet6_"))
                            return std::unexpected("inbounds[tun]: deprecated split-stack field '" + k +
                                "' was removed in sing-box v1.10; use unified 'address'/'route_address'/'route_exclude_address'");
                    }
                }
            }
            return {};
        }

        auto check_outbounds_deprecated(JsonVal const& obs) -> std::expected<void, std::string> {
            for (auto const& ob : obs.arr) {
                if (ob.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(ob.get("type") ? ob.get("type")->as_str() : std::string{});
                std::string ctx = "outbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                if (type == "wireguard")
                    return std::unexpected("outbounds[wireguard]: deprecated WireGuard outbound was removed in sing-box v1.13; move to top-level endpoints[]");
                if (type == "block")
                    return std::unexpected("outbounds[block]: deprecated 'block' outbound was removed in sing-box v1.13; use route.rules[].action=\"reject\"");
                if (type == "dns")
                    return std::unexpected("outbounds[dns]: deprecated 'dns' outbound was removed in sing-box v1.13; use route.rules[].action=\"hijack-dns\"");
                if (type == "shadowsocksr" || type == "ssr")
                    return std::unexpected("outbounds[shadowsocksr]: excluded legacy protocol 'shadowsocksr' was removed in sing-box v1.6");
                if (type == "vmess")
                    return std::unexpected("outbounds[vmess]: excluded legacy protocol 'vmess' is not supported by Nexus");
                if (type == "hysteria")
                    return std::unexpected("outbounds[hysteria]: excluded legacy Hysteria v1 is not supported; use 'hysteria2'");
                if (type == "direct") {
                    if (ob.get("override_address") || ob.get("override_port"))
                        return std::unexpected("outbounds[direct]: deprecated 'override_address'/'override_port' was removed in sing-box v1.13; use route.rules[].action=\"route-options\"");
                    if (ob.get("proxy_protocol"))
                        return std::unexpected("outbounds[direct]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                }
                if (ob.get("proxy_protocol") || ob.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (ob.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (auto ok = check_numeric_fallback_delay(ob, ctx); !ok) return ok;
                for (std::string_view hk : {"recv_window_conn", "recv_window", "max_conn_client", "disable_mtu_discovery"}) {
                    if (ob.get(hk))
                        return std::unexpected(ctx + ": deprecated legacy Hysteria field '" + std::string(hk) + "' was removed in sing-box v1.14");
                }
                if (auto ok = check_tls_deprecated(ob.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_dns_deprecated(JsonVal const& dns) -> std::expected<void, std::string> {
            if (dns.kind != JsonVal::Kind::obj_v) return {};
            if (dns.get("independent_cache"))
                return std::unexpected("dns.independent_cache: deprecated field is scheduled for removal in sing-box v1.16");
            if (dns.get("fakeip"))
                return std::unexpected("dns.fakeip: deprecated top-level fakeip block was removed in sing-box v1.14; use dns.servers[] with type=\"fakeip\"");
            if (auto* srvs = dns.get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                for (auto const& s : srvs->arr) {
                    if (s.kind != JsonVal::Kind::obj_v) continue;
                    for (std::string_view lk : {"address", "address_resolver", "address_strategy", "address_fallback_delay"}) {
                        if (s.get(lk))
                            return std::unexpected("dns.servers[]: deprecated legacy field '" + std::string(lk) +
                                "' was removed in sing-box v1.14; use explicit 'type' and 'server'");
                    }
                    if (!s.get("type") || s.get("type")->as_str().empty())
                        return std::unexpected("dns.servers[]: missing required modern 'type' field (legacy implicit server format removed in sing-box v1.14)");
                    if (s.get("domain_strategy"))
                        return std::unexpected("dns.servers[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                    if (auto ok = check_numeric_fallback_delay(s, "dns.servers[]"); !ok) return ok;
                    if (auto ok = check_tls_deprecated(s.get("tls"), "dns.servers[]"); !ok) return ok;
                }
            }
            if (auto* rules = dns.get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_dns_rule_deprecated(r); !ok) return ok;
            }
            return {};
        }

        auto check_http_clients_deprecated(JsonVal const& hcs) -> std::expected<void, std::string> {
            for (auto const& hc : hcs.arr) {
                if (hc.kind != JsonVal::Kind::obj_v) continue;
                auto tag = hc.get("tag") ? hc.get("tag")->as_str() : std::string{};
                std::string ctx = tag.empty() ? std::string("http_clients[]") : ("http_clients[" + tag + "]");
                if (hc.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (hc.get("proxy_protocol") || hc.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(hc, ctx); !ok) return ok;
                if (auto ok = check_tls_deprecated(hc.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_experimental_deprecated(JsonVal const& exp) -> std::expected<void, std::string> {
            if (exp.kind != JsonVal::Kind::obj_v) return {};
            if (auto* cf = exp.get("cache_file"); cf && cf->kind == JsonVal::Kind::obj_v) {
                if (cf->get("store_rdrc") || cf->get("rdrc_timeout"))
                    return std::unexpected("experimental.cache_file: deprecated 'store_rdrc'/'rdrc_timeout' is scheduled for removal in sing-box v1.16; use 'store_dns'");
            }
            if (auto* ca = exp.get("clash_api"); ca && ca->kind == JsonVal::Kind::obj_v) {
                for (std::string_view ck : {"cache_file", "cache_id", "store_mode", "store_selected", "store_fakeip"}) {
                    if (ca->get(ck))
                        return std::unexpected("experimental.clash_api: deprecated '" + std::string(ck) +
                            "' was removed in sing-box v1.10; use 'experimental.cache_file'");
                }
            }
            return {};
        }
    }

    auto validate_singbox_deprecated(JsonVal const& root) -> std::expected<void, std::string> {
        if (auto* ins = root.get("inbounds"); ins && ins->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_inbounds_deprecated(*ins); !ok) return ok;
        if (auto* obs = root.get("outbounds"); obs && obs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_outbounds_deprecated(*obs); !ok) return ok;
        if (auto* eps = root.get("endpoints"); eps && eps->kind == JsonVal::Kind::arr_v) {
            for (auto const& ep : eps->arr) {
                if (ep.kind != JsonVal::Kind::obj_v) continue;
                if (ep.get("domain_strategy"))
                    return std::unexpected("endpoints[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (ep.get("proxy_protocol") || ep.get("proxy_protocol_accept_no_header"))
                    return std::unexpected("endpoints[]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(ep, "endpoints[]"); !ok) return ok;
                if (auto ok = check_tls_deprecated(ep.get("tls"), "endpoints[]"); !ok) return ok;
            }
        }
        if (auto* hcs = root.get("http_clients"); hcs && hcs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_http_clients_deprecated(*hcs); !ok) return ok;
        if (auto* route = root.get("route"); route && route->kind == JsonVal::Kind::obj_v) {
            if (route->get("geoip") || route->get("geosite"))
                return std::unexpected("route: deprecated 'route.geoip'/'route.geosite' was removed in sing-box v1.12; use 'route.rule_set'");
            if (auto* rsets = route->get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
                for (auto const& rs : rsets->arr) {
                    if (rs.kind == JsonVal::Kind::obj_v && rs.get("download_detour"))
                        return std::unexpected("route.rule_set[]: deprecated 'download_detour' is scheduled for removal in sing-box v1.16; use 'http_client' with top-level 'http_clients'");
                }
            }
            if (auto* rules = route->get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_route_rule_deprecated(r); !ok) return ok;
            }
        }
        if (auto* dns = root.get("dns"))
            if (auto ok = check_dns_deprecated(*dns); !ok) return ok;
        if (auto* exp = root.get("experimental"))
            if (auto ok = check_experimental_deprecated(*exp); !ok) return ok;
        return {};
    }
}
