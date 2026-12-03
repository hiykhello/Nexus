module;
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <netioapi.h>
#pragma comment(lib, "iphlpapi.lib")
#else
#include <cerrno>
#include <fcntl.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
module dns.dhcp_upstream;
import std;
import containers.inplace_vector;
import platform.ip_address;

namespace dns {
    namespace {
        auto trim(std::string_view s) noexcept -> std::string_view {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == ';')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == ';')) s.remove_suffix(1);
            return s;
        }

        auto unquote(std::string_view s) noexcept -> std::string_view {
            s = trim(s); if (s.size() >= 2 && s.front() == '"' && s.back() == '"') { s.remove_prefix(1); s.remove_suffix(1); } return s;
        }
        auto is_all_digits(std::string_view s) noexcept -> bool { return !s.empty() && std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; }); }
        auto fnv1a_mix(std::uint64_t& h, std::string_view sv) noexcept -> void { for (unsigned char c : sv) { h ^= c; h *= 1099511628211ull; } h ^= 0xffu; h *= 1099511628211ull; }
        auto match_kw(std::string_view line, std::string_view kw) noexcept -> std::optional<std::string_view> {
            return (line.size() > kw.size() && line.starts_with(kw) && (line[kw.size()] == ' ' || line[kw.size()] == '\t')) ? std::optional(trim(line.substr(kw.size() + 1))) : std::nullopt;
        }
        auto strip_comment(std::string_view s) noexcept -> std::string_view { return trim(s.substr(0, s.find('#'))); }

        auto parse_dhclient_utc(std::string_view s) noexcept -> std::optional<std::int64_t> {
            s = strip_comment(s);
            if (auto ep_sv = match_kw(s, "epoch"); ep_sv || is_all_digits(s)) {
                auto const tok = ep_sv ? *ep_sv : s;
                std::int64_t ep = 0;
                auto [end, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), ep);
                return (ec == std::errc{} && end == tok.data() + tok.size() && ep >= 0) ? std::optional(ep) : std::nullopt;
            }
            if (s.size() < 21 || s[0] < '0' || s[0] > '6' || (s[1] != ' ' && s[1] != '\t')) return std::nullopt;
            s = trim(s.substr(2));
            auto d_sep = s.find_first_of(" \t");
            if (d_sep != 10 || s[4] != '/' || s[7] != '/') return std::nullopt;
            auto time_sv = trim(s.substr(d_sep + 1));
            if (time_sv.size() != 8 || time_sv[2] != ':' || time_sv[5] != ':') return std::nullopt;
            auto parse_u = [](std::string_view p) noexcept -> std::optional<int> {
                int v = 0; auto [end, ec] = std::from_chars(p.data(), p.data() + p.size(), v);
                return (ec == std::errc{} && end == p.data() + p.size()) ? std::optional(v) : std::nullopt;
            };
            auto y = parse_u(s.substr(0, 4)), m = parse_u(s.substr(5, 2)), d = parse_u(s.substr(8, 2));
            auto hh = parse_u(time_sv.substr(0, 2)), mm = parse_u(time_sv.substr(3, 2)), ss = parse_u(time_sv.substr(6, 2));
            if (!y || !m || !d || !hh || !mm || !ss) return std::nullopt;
            if (*y < 1970 || *y > 9999 || *m < 1 || *m > 12 || *hh < 0 || *hh > 23 || *mm < 0 || *mm > 59 || *ss < 0 || *ss > 60)
                return std::nullopt;
            bool leap = (*y % 4 == 0 && (*y % 100 != 0 || *y % 400 == 0));
            constexpr std::array<int, 12> mdays{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
            int max_d = mdays[static_cast<std::size_t>(*m - 1)] + (*m == 2 && leap ? 1 : 0);
            if (*d < 1 || *d > max_d) return std::nullopt;
            std::int64_t yr = *y - (*m <= 2 ? 1 : 0), era = (yr >= 0 ? yr : yr - 399) / 400, yoe = yr - era * 400;
            std::int64_t doy = (153 * (*m + (*m > 2 ? -3 : 9)) + 2) / 5 + *d - 1;
            std::int64_t days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
            return days * 86400 + static_cast<std::int64_t>(*hh) * 3600 + static_cast<std::int64_t>(*mm) * 60 + std::min(*ss, 59);
        }

        template<class C, class D> auto monotonic_now() noexcept -> std::int64_t {
            static std::atomic<std::int64_t> hw{std::numeric_limits<std::int64_t>::min()};
            auto raw = static_cast<std::int64_t>(std::chrono::duration_cast<D>(C::now().time_since_epoch()).count());
            auto cur = hw.load(std::memory_order_relaxed);
            while (raw > cur && !hw.compare_exchange_weak(cur, raw, std::memory_order_relaxed)) {}
            return std::max(raw, cur);
        }
        auto monotonic_utc_seconds() noexcept -> std::int64_t { return std::max<std::int64_t>(0, monotonic_now<std::chrono::system_clock, std::chrono::seconds>()); }

        auto append_unique(containers::inplace_vector<DhcpServerEntry, 8>& out, platform::IpAddress addr,
            std::uint32_t ttl, std::string_view scope = {}, bool explicit_ttl = false, std::uint64_t stamp = 0,
            std::optional<std::int64_t> expire_epoch = {}, bool unlimited = false) -> void {
            std::string_view effective_scope = (addr.size == 16) ? scope : std::string_view{};
            for (auto& e : out) {
                if (e.address.size == addr.size && std::ranges::equal(e.address.view(), addr.view()) &&
                    e.scope == effective_scope) {
                    bool const better = (unlimited && !e.lease_unlimited) ||
                        (!e.lease_unlimited && ((expire_epoch && e.expire_epoch_seconds && *expire_epoch > *e.expire_epoch_seconds) ||
                                                (!(expire_epoch && e.expire_epoch_seconds) && ttl > e.lease_ttl_seconds)));
                    if (better) e = DhcpServerEntry{addr, ttl, std::string(effective_scope), explicit_ttl, stamp, expire_epoch, unlimited};
                    return;
                }
            }
            (void)out.try_emplace_back(DhcpServerEntry{addr, ttl, std::string(effective_scope), explicit_ttl, stamp, expire_epoch, unlimited});
        }

        auto parse_token_addresses(std::string_view list_text, std::uint32_t ttl,
            containers::inplace_vector<DhcpServerEntry, 8>& out) -> void {
            while (!list_text.empty()) {
                auto sep = list_text.find_first_of(", \t");
                auto tok = trim(sep == std::string_view::npos ? list_text : list_text.substr(0, sep));
                if (!tok.empty()) {
                    std::string_view zone;
                    if (auto pct = tok.find('%'); pct != std::string_view::npos) {
                        zone = tok.substr(pct + 1);
                        tok = tok.substr(0, pct);
                    }
                    if (auto ip = platform::parse_ip_address(tok)) {
                        append_unique(out, *ip, ttl, ip->size == 16 ? zone : std::string_view{});
                    }
                }
                if (sep == std::string_view::npos) break;
                list_text.remove_prefix(sep + 1);
            }
        }

        auto effective_entry_scope(DhcpServerEntry const& entry, std::string_view fallback_scope) noexcept -> std::string_view {
            if (entry.address.size != 16) return {};
            if (!entry.scope.empty()) return entry.scope;
            return is_ipv6_link_local(entry.address) ? fallback_scope : std::string_view{};
        }

        auto parse_lease_text_impl(std::string_view text, std::string_view interface_filter,
            bool allow_untagged_flat, std::string_view fallback_scope = {},
            std::optional<std::int64_t> filter_now_utc = std::nullopt,
            std::optional<std::int64_t> file_age_s = std::nullopt,
            bool* saw_matching_lease = nullptr, bool* saw_truncated = nullptr)
            -> containers::inplace_vector<DhcpServerEntry, 8> {
            containers::inplace_vector<DhcpServerEntry, 8> out, flat_servers;
            struct BlockEntry { std::string iface; bool ipv6 = false; containers::inplace_vector<DhcpServerEntry, 8> servers; };
            std::vector<BlockEntry> latest_blocks;
            std::size_t block_depth = 0, pos = 0;
            bool block_ipv6 = false, block_explicit_ttl = false, flat_explicit_ttl = false, flat_invalid_ttl = false, flat_zero_ttl = false, block_expire_never = false, saw_flat_lease = false, block_iface_complete = false;
            std::string block_iface, flat_iface, block_starts, block_fixed;
            containers::inplace_vector<DhcpServerEntry, 8> block_servers;
            std::uint32_t block_ttl = 3600, flat_ttl = 3600;
            std::optional<std::int64_t> block_expire_epoch, block_starts_epoch, block_v6_expire;
            auto commit_block = [&] {
                if (!block_servers.empty()) {
                    if (!block_expire_never && !block_expire_epoch) {
                        if (block_v6_expire) block_expire_epoch = *block_v6_expire;
                        else if (block_starts_epoch && block_explicit_ttl) {
                            auto const max_s = std::numeric_limits<std::int64_t>::max() - static_cast<std::int64_t>(block_ttl);
                            block_expire_epoch = (*block_starts_epoch > max_s) ? std::numeric_limits<std::int64_t>::max() : (*block_starts_epoch + static_cast<std::int64_t>(block_ttl));
                        }
                    }
                    std::uint64_t bh = 14695981039346656037ull;
                    fnv1a_mix(bh, block_ipv6 ? "6" : "4"); fnv1a_mix(bh, block_iface); fnv1a_mix(bh, block_starts); fnv1a_mix(bh, block_fixed);
                    if (block_expire_epoch) { auto ex = std::to_string(*block_expire_epoch); fnv1a_mix(bh, ex); }
                    else if (block_expire_never) fnv1a_mix(bh, "never");
                    auto ttl_s = std::to_string(block_ttl); fnv1a_mix(bh, ttl_s);
                    for (auto const& e : block_servers) { auto v = e.address.view(); fnv1a_mix(bh, std::string_view(reinterpret_cast<char const*>(v.data()), v.size())); }
                    bh |= 1ull;
                    for (auto& e : block_servers) {
                        e.lease_ttl_seconds = block_ttl; e.has_explicit_ttl = block_explicit_ttl; e.lease_stamp = bh;
                        e.expire_epoch_seconds = block_expire_never ? std::nullopt : block_expire_epoch;
                        e.lease_unlimited = block_expire_never;
                    }
                }
                auto it = std::ranges::find_if(latest_blocks, [&](BlockEntry const& entry) { return entry.iface == block_iface && entry.ipv6 == block_ipv6; });
                if (it != latest_blocks.end()) it->servers = block_servers;
                else latest_blocks.push_back({block_iface, block_ipv6, block_servers});
                block_depth = 0; block_ipv6 = false; block_iface_complete = false;
                block_iface.clear(); block_starts.clear(); block_fixed.clear(); block_servers.clear();
                block_ttl = 3600; block_explicit_ttl = false; block_expire_never = false;
                block_expire_epoch.reset(); block_starts_epoch.reset(); block_v6_expire.reset();
            };
            auto update_depth = [&](std::string_view sv) {
                bool q = false, esc = false;
                for (char c : sv) {
                    if (esc) { esc = false; continue; }
                    if (q) { if (c == '\\') esc = true; else if (c == '"') q = false; continue; }
                    if (c == '"') q = true;
                    else if (c == '{') ++block_depth;
                    else if (c == '}' && block_depth > 0) --block_depth;
                }
            };
            while (pos < text.size()) {
                auto nl = text.find('\n', pos);
                auto raw_line = nl == std::string_view::npos ? text.substr(pos) : text.substr(pos, nl - pos);
                pos = (nl == std::string_view::npos) ? text.size() : (nl + 1);
                bool in_q = false, esc = false;
                for (std::size_t i = 0; i < raw_line.size(); ++i) {
                    if (esc) { esc = false; continue; }
                    if (in_q) { if (raw_line[i] == '\\') esc = true; else if (raw_line[i] == '"') in_q = false; continue; }
                    if (raw_line[i] == '"') in_q = true;
                    else if (raw_line[i] == '#') { raw_line = raw_line.substr(0, i); break; }
                }
                while (!raw_line.empty() && (raw_line.back() == ' ' || raw_line.back() == '\t' || raw_line.back() == '\r')) raw_line.remove_suffix(1);
                bool const line_has_semi = !in_q && !raw_line.empty() && raw_line.back() == ';';
                auto line = trim(raw_line);
                if (line.empty()) continue;
                if (block_depth == 0 && (line.starts_with("lease {") || line == "lease{" || line.starts_with("lease6 {") || line == "lease6{")) {
                    block_ipv6 = line.starts_with("lease6"); block_iface.clear(); block_iface_complete = false; block_servers.clear();
                    update_depth(line); if (block_depth == 0) commit_block();
                    continue;
                }
                if (block_depth > 0) {
                    if (auto v = match_kw(line, "interface")) { block_iface = std::string(unquote(*v)); block_iface_complete = line_has_semi; }
                    else if (auto v = match_kw(line, "fixed-address")) block_fixed = std::string(*v);
                    else if (auto v = match_kw(line, "starts")) { auto sv = strip_comment(*v); block_starts = std::string(sv); block_starts_epoch = parse_dhclient_utc(sv); }
                    else if (line == "expire" || match_kw(line, "expire")) {
                        auto v = match_kw(line, "expire") ? strip_comment(*match_kw(line, "expire")) : std::string_view{};
                        if (v == "never" && line_has_semi) { block_expire_never = true; block_expire_epoch.reset(); }
                        else if (auto ep = parse_dhclient_utc(v)) { block_expire_epoch = *ep; block_expire_never = false; }
                        else { block_expire_epoch = 0; block_expire_never = false; }
                    } else if (auto v = match_kw(line, "option domain-name-servers")) { block_servers.clear(); parse_token_addresses(*v, block_ttl, block_servers); }
                    else if (auto v = match_kw(line, "option dhcp6.name-servers")) { block_servers.clear(); parse_token_addresses(*v, block_ttl, block_servers); }
                    else if (auto v = match_kw(line, "max-life")) {
                        std::uint32_t sec = 0; auto sv = strip_comment(*v);
                        if (auto [p, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), sec); ec == std::errc{} && p == sv.data() + sv.size()) {
                            block_ttl = block_explicit_ttl ? std::max(block_ttl, sec) : sec; block_explicit_ttl = true;
                            if (block_starts_epoch) {
                                auto const max_s = std::numeric_limits<std::int64_t>::max() - static_cast<std::int64_t>(sec);
                                auto const exp = (*block_starts_epoch > max_s) ? std::numeric_limits<std::int64_t>::max() : (*block_starts_epoch + static_cast<std::int64_t>(sec));
                                block_v6_expire = block_v6_expire ? std::max(*block_v6_expire, exp) : exp;
                            } else if (sec == 0) block_v6_expire = block_v6_expire.value_or(0);
                        }
                    } else if (auto v = match_kw(line, "option dhcp-lease-time") ? match_kw(line, "option dhcp-lease-time") : match_kw(line, "option dhcp6.info-refresh-time")) {
                        std::uint32_t sec = 0; auto sv = strip_comment(*v);
                        if (auto [p, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), sec); ec == std::errc{} && p == sv.data() + sv.size() && sec > 0) {
                            block_ttl = sec; block_explicit_ttl = true;
                        }
                    }
                    update_depth(line); if (block_depth == 0) commit_block();
                    continue;
                }
                if (line.starts_with("INTERFACE=")) { flat_iface = std::string(unquote(line.substr(10))); saw_flat_lease = true; }
                else if (line.starts_with("ADDRESS=")) { saw_flat_lease = true; }
                else if (line.starts_with("option domain-name-servers ")) parse_token_addresses(line.substr(27), flat_ttl, flat_servers);
                else if (line.starts_with("option dhcp6.name-servers ")) parse_token_addresses(line.substr(26), flat_ttl, flat_servers);
                else if (line.starts_with("DNS=")) { saw_flat_lease = true; parse_token_addresses(line.substr(4), flat_ttl, flat_servers); }
                else if (line.starts_with("nameserver ")) parse_token_addresses(line.substr(11), flat_ttl, flat_servers);
                else if (line.starts_with("LIFETIME_SEC=")) {
                    saw_flat_lease = true; std::uint32_t sec = 0; auto v = line.substr(13);
                    auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), sec);
                    if (ec == std::errc{} && p == v.data() + v.size()) { flat_invalid_ttl = false; flat_zero_ttl = (sec == 0); if (sec > 0) { flat_ttl = sec; flat_explicit_ttl = true; } }
                    else flat_invalid_ttl = true;
                } else if (saw_flat_lease && nl == std::string_view::npos && line.find('=') == std::string_view::npos) flat_invalid_ttl = true;
            }
            std::string_view const trunc_iface = block_iface_complete ? std::string_view(block_iface) : std::string_view{};
            bool const truncated_match = block_depth > 0 && (interface_filter.empty() || trunc_iface.empty() || trunc_iface == interface_filter);
            if (truncated_match && saw_truncated) *saw_truncated = true;
            bool const shared_mtime = latest_blocks.size() > 1 || block_depth > 0 || (!latest_blocks.empty() && !flat_servers.empty());
            for (auto const& entry : latest_blocks) {
                if (!interface_filter.empty() && entry.iface != interface_filter) continue;
                if (block_depth > 0 && entry.ipv6 == block_ipv6 && (trunc_iface.empty() || entry.iface == trunc_iface)) continue;
                if (saw_matching_lease && !truncated_match) *saw_matching_lease = true;
                std::string_view block_scope = !entry.iface.empty() ? std::string_view(entry.iface) : (!interface_filter.empty() ? interface_filter : fallback_scope);
                for (auto const& e : entry.servers) {
                    std::uint32_t ttl = e.lease_ttl_seconds; bool unlim = e.lease_unlimited;
                    if (filter_now_utc && e.expire_epoch_seconds) {
                        if (*filter_now_utc >= *e.expire_epoch_seconds) continue;
                        ttl = static_cast<std::uint32_t>(std::clamp<std::int64_t>(*e.expire_epoch_seconds - *filter_now_utc, 1, std::numeric_limits<std::uint32_t>::max()));
                        unlim = false;
                    } else if (file_age_s && !e.lease_unlimited && !e.expire_epoch_seconds) {
                        if (shared_mtime || *file_age_s >= static_cast<std::int64_t>(ttl)) continue;
                        ttl -= static_cast<std::uint32_t>(*file_age_s); unlim = false;
                    }
                    append_unique(out, e.address, ttl, effective_entry_scope(e, block_scope), e.has_explicit_ttl, e.lease_stamp, e.expire_epoch_seconds, unlim);
                }
            }
            bool flat_ok = interface_filter.empty() || (!flat_iface.empty() ? flat_iface == interface_filter : allow_untagged_flat);
            bool const flat_bounded = flat_explicit_ttl || saw_flat_lease;
            if (flat_ok && flat_invalid_ttl && saw_truncated) *saw_truncated = true;
            if (flat_ok && saw_flat_lease && !flat_invalid_ttl && saw_matching_lease) *saw_matching_lease = true;
            if (flat_ok && !flat_invalid_ttl && !flat_zero_ttl && !(file_age_s && flat_bounded && (shared_mtime || *file_age_s >= static_cast<std::int64_t>(flat_ttl)))) {
                std::string_view flat_scope = !flat_iface.empty() ? std::string_view(flat_iface) : (!interface_filter.empty() ? interface_filter : fallback_scope);
                std::uint32_t const f_ttl = (file_age_s && flat_bounded) ? (flat_ttl - static_cast<std::uint32_t>(*file_age_s)) : flat_ttl;
                std::uint64_t flat_stamp = 0;
                if (flat_bounded && !flat_servers.empty()) {
                    flat_stamp = 14695981039346656037ull; fnv1a_mix(flat_stamp, "flat"); fnv1a_mix(flat_stamp, flat_iface);
                    auto ts = std::to_string(flat_ttl); fnv1a_mix(flat_stamp, ts);
                    for (auto const& e : flat_servers) { auto v = e.address.view(); fnv1a_mix(flat_stamp, std::string_view(reinterpret_cast<char const*>(v.data()), v.size())); }
                    flat_stamp |= 1ull;
                }
                for (auto const& e : flat_servers) append_unique(out, e.address, f_ttl, effective_entry_scope(e, flat_scope), flat_explicit_ttl, flat_stamp, {}, false);
            }
            return out;
        }
    }

    auto is_ipv6_link_local(platform::IpAddress const& addr) noexcept -> bool { return addr.size == 16 && addr.bytes[0] == 0xfeu && (addr.bytes[1] & 0xc0u) == 0x80u; }
    auto resolve_ipv6_scope_id(std::string_view scope) noexcept -> std::uint32_t {
        if (scope.empty() || scope.find('\0') != std::string_view::npos) return 0;
        std::uint32_t numeric = 0; auto [end, ec] = std::from_chars(scope.data(), scope.data() + scope.size(), numeric);
        if (ec == std::errc{} && end == scope.data() + scope.size()) return numeric;
        if (scope.size() >= 64) return 0;
        std::array<char, 64> name{}; std::ranges::copy(scope, name.begin()); return static_cast<std::uint32_t>(::if_nametoindex(name.data()));
    }
    namespace {
        auto track_stamp_deadline(DhcpRetentionState& state, std::uint64_t stamp, std::chrono::steady_clock::time_point deadline) -> std::chrono::steady_clock::time_point {
            if (stamp == 0) return deadline;
            auto [it, inserted] = state.stamp_deadlines.try_emplace(stamp, deadline);
            if (!inserted) { it->second = std::min(it->second, deadline); return it->second; }
            state.stamp_order.push_back(stamp);
            while (state.stamp_order.size() > 1024) { state.stamp_deadlines.erase(state.stamp_order.front()); state.stamp_order.pop_front(); }
            return deadline;
        }
    }

    auto prune_dhcp_retention(DhcpRetentionState& state, std::chrono::steady_clock::time_point now) -> void {
        state.max_observed_utc = std::max(state.max_observed_utc, monotonic_utc_seconds());
        std::erase_if(state.active, [&](DhcpRetentionEntry const& entry) {
            if (!entry.unlimited && now >= entry.expires_at) return true;
            return entry.server.expire_epoch_seconds && *entry.server.expire_epoch_seconds <= state.max_observed_utc;
        });
    }

    auto reconcile_dhcp_retention(DhcpRetentionState& state, std::span<DhcpServerEntry const> discovered,
        std::chrono::steady_clock::time_point now, bool authoritative_empty, bool partial_failure) -> void {
        prune_dhcp_retention(state, now);
        std::vector<DhcpRetentionEntry> next;
        next.reserve(discovered.size() + (partial_failure ? state.active.size() : 0));
        for (auto const& entry : discovered) {
            if (entry.lease_unlimited) { next.push_back({entry, {}, true}); continue; }
            auto ttl_s = entry.lease_ttl_seconds == 0 ? std::uint32_t{3600} : entry.lease_ttl_seconds;
            if (entry.expire_epoch_seconds) {
                if (*entry.expire_epoch_seconds <= state.max_observed_utc) continue;
                auto const rem = *entry.expire_epoch_seconds - state.max_observed_utc;
                ttl_s = std::min(ttl_s, static_cast<std::uint32_t>(std::clamp<std::int64_t>(rem, 1, std::numeric_limits<std::uint32_t>::max())));
            }
            auto const effective = track_stamp_deadline(state, entry.lease_stamp, now + std::chrono::seconds(ttl_s));
            if (now >= effective) continue;
            next.push_back({entry, effective, false});
        }
        auto const grace = now + std::chrono::seconds(3600);
        auto cap_grace = [&](DhcpRetentionEntry& item) { if (item.unlimited || item.expires_at > grace) { item.unlimited = false; item.expires_at = grace; } };
        if (!next.empty()) {
            if (partial_failure) {
                for (auto item : state.active) {
                    bool const present = std::ranges::any_of(next, [&](DhcpRetentionEntry const& n) {
                        return n.server.address.size == item.server.address.size &&
                               std::ranges::equal(n.server.address.view(), item.server.address.view()) &&
                               n.server.scope == item.server.scope;
                    });
                    if (!present && next.size() < 8) { cap_grace(item); next.push_back(std::move(item)); }
                }
            }
            state.active = std::move(next); return;
        }
        if ((discovered.empty() && !authoritative_empty) || partial_failure) { for (auto& entry : state.active) cap_grace(entry); return; }
        state.active.clear();
    }

    auto parse_dhcp_option6(std::span<std::uint8_t const> bytes, std::uint32_t lease_ttl_seconds)
        -> containers::inplace_vector<DhcpServerEntry, 8> {
        containers::inplace_vector<DhcpServerEntry, 8> out;
        if (bytes.size() < 4 || (bytes.size() % 4) != 0) return out;
        for (std::size_t off = 0; off < bytes.size(); off += 4) {
            platform::IpAddress ip{.size = 4};
            std::copy_n(bytes.begin() + off, 4, ip.bytes.begin());
            append_unique(out, ip, lease_ttl_seconds);
        }
        return out;
    }

    auto parse_dhcp_lease_text(std::string_view text, std::string_view interface_filter)
        -> containers::inplace_vector<DhcpServerEntry, 8> {
        return parse_lease_text_impl(text, interface_filter, interface_filter.empty(), interface_filter);
    }

    auto discover_dhcp_dns_servers(std::span<std::string_view const> candidate_paths, std::string_view interface_filter,
        bool* authoritative_empty, bool* partial_failure)
        -> containers::inplace_vector<DhcpServerEntry, 8> {
        static constexpr std::array<std::string_view, 4> kDefaults{
            "/run/systemd/netif/leases", "/var/lib/dhcp/dhclient.leases", "/var/lib/dhcp/dhclient6.leases", "/etc/resolv.conf",
        };
        static constexpr std::size_t kMaxLeaseFiles = 64, kMaxLeaseFileBytes = 1024 * 1024;
        bool const using_defaults = candidate_paths.empty();
        auto paths = using_defaults ? std::span<std::string_view const>(kDefaults) : candidate_paths;
        std::string idx_name;
        if (!interface_filter.empty()) { if (auto idx = resolve_ipv6_scope_id(interface_filter); idx != 0) idx_name = std::to_string(idx); }
        containers::inplace_vector<DhcpServerEntry, 8> out;
        bool saw_matching_lease = false, had_transient_error = false;
        for (auto raw_path : paths) {
            if (using_defaults && raw_path == "/etc/resolv.conf" && (!out.empty() || saw_matching_lease || had_transient_error || !interface_filter.empty()))
                continue;
            std::filesystem::path p(raw_path); std::error_code ec;
            auto merge_file = [&](std::filesystem::path const& file, bool allow_untagged_flat, std::string_view fallback_scope) {
                std::string content; bool has_mtime = false, stable = false, saw_retryable = false;
                std::int64_t mtime_s = 0, mtime_sub = 0, now_ref_s = 0;
#if !defined(_WIN32)
                auto stat_mt = [](struct stat const& s) noexcept -> std::pair<std::int64_t, std::int64_t> {
#if defined(__APPLE__)
                    return {static_cast<std::int64_t>(s.st_mtimespec.tv_sec), static_cast<std::int64_t>(s.st_mtimespec.tv_nsec)};
#else
                    return {static_cast<std::int64_t>(s.st_mtim.tv_sec), static_cast<std::int64_t>(s.st_mtim.tv_nsec)};
#endif
                };
                std::pair<std::int64_t, std::int64_t> first_m{};
                for (int attempt = 0; attempt < 2 && !stable; ++attempt) {
                    int fd = ::open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
                    if (fd < 0) { if (errno == ENOTDIR || errno == EACCES || errno == EPERM) break; saw_retryable = true; if (attempt == 0) std::this_thread::yield(); continue; }
                    struct stat st1{}, st2{}; content.assign(kMaxLeaseFileBytes + 1, '\0'); std::size_t got = 0;
                    if (::fstat(fd, &st1) != 0 || !S_ISREG(st1.st_mode)) { ::close(fd); saw_retryable = true; break; }
                    bool ok_read = true;
                    while (got < content.size()) {
                        auto r = ::read(fd, content.data() + got, content.size() - got);
                        if (r < 0) { if (errno == EINTR) continue; ok_read = false; break; }
                        if (r == 0) break; got += static_cast<std::size_t>(r);
                    }
                    bool is_reg2 = ::fstat(fd, &st2) == 0 && S_ISREG(st2.st_mode); ::close(fd);
                    if (got > kMaxLeaseFileBytes) { saw_retryable = true; break; }
                    auto m1 = stat_mt(st1), m2 = stat_mt(st2);
                    if (!ok_read || !is_reg2 || m1 != m2 || st1.st_size != st2.st_size || st1.st_size < 0 || static_cast<std::uint64_t>(st1.st_size) != got) {
                        saw_retryable = true; if (attempt == 0) std::this_thread::yield(); continue;
                    }
                    if (got == 0) {
                        auto ns = monotonic_utc_seconds(); auto d = ns >= m1.first ? (ns - m1.first) : (m1.first - ns);
                        if (d <= 2) saw_retryable = true;
                        if (attempt == 0) { first_m = m1; std::this_thread::yield(); continue; }
                        if (m1 != first_m) saw_retryable = true;
                        break;
                    }
                    content.resize(got); has_mtime = true; mtime_s = m1.first; mtime_sub = m1.second; stable = true;
                }
                if (!stable) { if (saw_retryable) had_transient_error = true; return; }
                now_ref_s = monotonic_utc_seconds();
#else
                std::filesystem::file_time_type first_mt{};
                for (int attempt = 0; attempt < 2 && !stable; ++attempt) {
                    std::error_code ec1, ec2, ecs1, ecs2;
                    auto mt1 = std::filesystem::last_write_time(file, ec1); auto sz1 = std::filesystem::file_size(file, ecs1);
                    std::ifstream in(file, std::ios::binary);
                    if (!in) { saw_retryable = true; if (attempt == 0) std::this_thread::yield(); continue; }
                    content.assign(kMaxLeaseFileBytes + 1, '\0');
                    in.read(content.data(), static_cast<std::streamsize>(content.size()));
                    auto got = static_cast<std::size_t>(in.gcount()); bool ok_read = !in.bad(); in.close();
                    auto mt2 = std::filesystem::last_write_time(file, ec2); auto sz2 = std::filesystem::file_size(file, ecs2);
                    if (got > kMaxLeaseFileBytes) { saw_retryable = true; break; }
                    if (!ok_read || ec1 || ec2 || ecs1 || ecs2 || mt1 != mt2 || sz1 != sz2 || sz1 != got) {
                        saw_retryable = true; if (attempt == 0) std::this_thread::yield(); continue;
                    }
                    auto mt_s = static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::seconds>(mt1.time_since_epoch()).count());
                    auto mt_us = static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::microseconds>(mt1.time_since_epoch()).count());
                    if (got == 0) {
                        auto ns = monotonic_now<std::filesystem::file_time_type::clock, std::chrono::seconds>();
                        auto d = ns >= mt_s ? (ns - mt_s) : (mt_s - ns);
                        if (d <= 2) saw_retryable = true;
                        if (attempt == 0) { first_mt = mt1; std::this_thread::yield(); continue; }
                        if (mt1 != first_mt) saw_retryable = true;
                        break;
                    }
                    content.resize(got); has_mtime = true; mtime_s = mt_s; mtime_sub = mt_us; stable = true;
                }
                if (!stable) { if (saw_retryable) had_transient_error = true; return; }
                now_ref_s = monotonic_now<std::filesystem::file_time_type::clock, std::chrono::seconds>();
#endif
                auto const now_utc = monotonic_utc_seconds();
                std::uint64_t file_stamp = 0;
                if (has_mtime) {
                    file_stamp = 14695981039346656037ull;
                    auto pstr = file.string(), ms = std::to_string(mtime_s), msub = std::to_string(mtime_sub);
                    fnv1a_mix(file_stamp, pstr); fnv1a_mix(file_stamp, ms); fnv1a_mix(file_stamp, msub); file_stamp |= 1ull;
                }
                std::optional<std::int64_t> file_age_s;
                if (has_mtime) file_age_s = now_ref_s > mtime_s ? (now_ref_s - mtime_s) : 0;
                for (auto const& e : parse_lease_text_impl(content, interface_filter, allow_untagged_flat, fallback_scope, now_utc, file_age_s, &saw_matching_lease, &had_transient_error)) {
                    std::uint64_t entry_stamp = e.lease_stamp;
                    if (!e.lease_unlimited && !e.expire_epoch_seconds && (e.has_explicit_ttl || e.lease_stamp != 0) && has_mtime) entry_stamp = entry_stamp ? ((entry_stamp ^ file_stamp) | 1ull) : file_stamp;
                    append_unique(out, e.address, e.lease_ttl_seconds, e.scope, e.has_explicit_ttl, entry_stamp, e.expire_epoch_seconds, e.lease_unlimited);
                }
            };
            if (std::filesystem::is_directory(p, ec)) {
                std::size_t scanned = 0; std::error_code dit_ec;
                for (std::filesystem::directory_iterator it(p, dit_ec), end; !dit_ec && it != end; it.increment(dit_ec)) {
                    auto const& ent = *it; if (scanned >= kMaxLeaseFiles) break;
                    if (!ent.is_regular_file(ec)) continue;
                    auto fname = ent.path().filename().string();
                    if (!interface_filter.empty()) {
                        bool name_match = (fname == interface_filter) || (!idx_name.empty() && fname == idx_name);
                        if (!name_match && is_all_digits(fname)) continue;
                        ++scanned; merge_file(ent.path(), name_match, interface_filter);
                    } else {
                        ++scanned;
                        std::string_view dir_scope = (is_all_digits(fname) || resolve_ipv6_scope_id(fname) != 0) ? std::string_view(fname) : std::string_view{};
                        merge_file(ent.path(), true, dir_scope);
                    }
                }
            } else if (std::filesystem::is_regular_file(p, ec)) {
                auto fname = p.filename().string();
                merge_file(p, interface_filter.empty() || fname == interface_filter || (!idx_name.empty() && fname == idx_name), interface_filter);
            }
        }
        if (authoritative_empty) *authoritative_empty = out.empty() && saw_matching_lease && !had_transient_error;
        if (partial_failure) *partial_failure = had_transient_error;
        return out;
    }
}
