module;
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#endif

module packet.tun_network_windows;
import std;

namespace packet {
    auto plan_windows_tun_network(TunRoutePlanInput const& input)
        -> std::expected<TunRoutePlan, std::string> {
        return plan_cross_platform_tun_routes(input);
    }

#if defined(_WIN32)
    namespace {
        using InitUnicastFn = decltype(&::InitializeUnicastIpAddressEntry);
        using CreateUnicastFn = decltype(&::CreateUnicastIpAddressEntry);
        using GetUnicastFn = decltype(&::GetUnicastIpAddressEntry);
        using DeleteUnicastFn = decltype(&::DeleteUnicastIpAddressEntry);
        using InitForwardFn = decltype(&::InitializeIpForwardEntry);
        using CreateForwardFn = decltype(&::CreateIpForwardEntry2);
        using GetForwardFn = decltype(&::GetIpForwardEntry2);
        using DeleteForwardFn = decltype(&::DeleteIpForwardEntry2);
        using GetBestRoute2Fn = decltype(&::GetBestRoute2);
        using GetBestInterfaceExFn = DWORD(WINAPI*)(struct sockaddr*, PDWORD);
        using GetIpForwardTable2Fn = decltype(&::GetIpForwardTable2);
        using FreeMibTableFn = decltype(&::FreeMibTable);
        using InitIpIfaceFn = decltype(&::InitializeIpInterfaceEntry);
        using GetIpIfaceFn = decltype(&::GetIpInterfaceEntry);
        using SetIpIfaceFn = decltype(&::SetIpInterfaceEntry);

        static_assert(std::is_invocable_v<InitIpIfaceFn, PMIB_IPINTERFACE_ROW>,
            "InitializeIpInterfaceEntry must take a single PMIB_IPINTERFACE_ROW argument");
        static_assert(!std::is_invocable_v<InitIpIfaceFn, ADDRESS_FAMILY, PMIB_IPINTERFACE_ROW>,
            "InitializeIpInterfaceEntry does not take an ADDRESS_FAMILY parameter");

        struct ResolvedExclude {
            NET_LUID luid{};
            SOCKADDR_INET next_hop{};
        };

        auto to_sockaddr_inet(TunCidr const& cidr, SOCKADDR_INET& dst) noexcept -> void {
            std::memset(&dst, 0, sizeof(dst));
            if (cidr.family == 4) {
                dst.si_family = AF_INET;
                std::memcpy(&dst.Ipv4.sin_addr, cidr.address.data(), 4);
            } else {
                dst.si_family = AF_INET6;
                std::memcpy(&dst.Ipv6.sin6_addr, cidr.address.data(), 16);
            }
        }
        struct SavedIfaceState {
            bool valid = false;
            MIB_IPINTERFACE_ROW row{};
        };

        struct ForwardRecord {
            MIB_IPFORWARD_ROW2 row{};
            bool is_capture = false;
        };

        auto same_sockaddr_inet(SOCKADDR_INET const& a, SOCKADDR_INET const& b) noexcept -> bool {
            if (a.si_family != b.si_family) return false;
            if (a.si_family == AF_INET) return std::memcmp(&a.Ipv4.sin_addr, &b.Ipv4.sin_addr, 4) == 0;
            if (a.si_family == AF_INET6) return std::memcmp(&a.Ipv6.sin6_addr, &b.Ipv6.sin6_addr, 16) == 0;
            return true;
        }
        struct WindowsBypassEntry {
            MIB_IPFORWARD_ROW2 row{};
            std::size_t refs = 0;
            bool owned = false;
        };
        auto windows_bypass_registry() -> std::pair<std::mutex, std::vector<WindowsBypassEntry>>& {
            static std::pair<std::mutex, std::vector<WindowsBypassEntry>> reg;
            return reg;
        }
        auto active_windows_tun_luids() -> std::pair<std::mutex, std::vector<std::uint64_t>>& {
            static std::pair<std::mutex, std::vector<std::uint64_t>> reg;
            return reg;
        }
        auto is_windows_tun_luid(std::uint64_t luid, std::uint64_t self_luid) noexcept -> bool {
            if (!luid || luid == self_luid) return true;
            auto& [mu, list] = active_windows_tun_luids();
            std::lock_guard lk(mu);
            return std::ranges::contains(list, luid);
        }
        auto win_prefix_covers(IP_ADDRESS_PREFIX const& pfx, TunCidr const& exc) noexcept -> bool {
            if (pfx.PrefixLength > exc.prefix) return false;
            if (exc.family == 4 && pfx.Prefix.si_family == AF_INET) {
                std::array<std::uint8_t, 16> a{};
                std::memcpy(a.data(), &pfx.Prefix.Ipv4.sin_addr, 4);
                return tun_cidr_covers({4, a, static_cast<std::uint8_t>(pfx.PrefixLength)}, exc);
            }
            if (exc.family == 6 && pfx.Prefix.si_family == AF_INET6) {
                std::array<std::uint8_t, 16> a{};
                std::memcpy(a.data(), &pfx.Prefix.Ipv6.sin6_addr, 16);
                return tun_cidr_covers({6, a, static_cast<std::uint8_t>(pfx.PrefixLength)}, exc);
            }
            return false;
        }
        auto same_bypass_row(MIB_IPFORWARD_ROW2 const& a, MIB_IPFORWARD_ROW2 const& b) noexcept -> bool {
            return a.InterfaceLuid.Value == b.InterfaceLuid.Value &&
                a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
                same_sockaddr_inet(a.DestinationPrefix.Prefix, b.DestinationPrefix.Prefix) &&
                same_sockaddr_inet(a.NextHop, b.NextHop);
        }
        auto is_win_unreachable(DWORD err) noexcept -> bool {
            return err == ERROR_NOT_FOUND || err == ERROR_NETWORK_UNREACHABLE || err == ERROR_HOST_UNREACHABLE ||
                err == WSAENETUNREACH || err == WSAENETDOWN || err == WSAEHOSTUNREACH;
        }
        auto query_win_physical_egress(TunCidr const& exc, std::uint64_t tun_luid, InitForwardFn init_f,
                                       GetBestInterfaceExFn get_best_if, GetBestRoute2Fn get_best,
                                       GetIpForwardTable2Fn get_fwd_table, FreeMibTableFn free_mib) noexcept
            -> std::expected<std::optional<ResolvedExclude>, DWORD> {
            if (!init_f || (!get_best && (!get_fwd_table || !free_mib)))
                return std::unexpected(DWORD{ERROR_CALL_NOT_IMPLEMENTED});
            SOCKADDR_INET dst{}, best_src{};
            to_sockaddr_inet(exc, dst);
            if (get_best_if && get_best) {
                DWORD best_idx = 0;
                DWORD gst = get_best_if(reinterpret_cast<struct sockaddr*>(&dst), &best_idx);
                if (gst == NO_ERROR && best_idx != 0) {
                    MIB_IPFORWARD_ROW2 best{}; init_f(&best);
                    auto st = get_best(nullptr, best_idx, nullptr, &dst, 0, &best, &best_src);
                    if (st == NO_ERROR && !is_windows_tun_luid(best.InterfaceLuid.Value, tun_luid))
                        return std::optional<ResolvedExclude>{ResolvedExclude{best.InterfaceLuid, best.NextHop}};
                    if (st != NO_ERROR && !is_win_unreachable(st)) return std::unexpected(st);
                } else if (gst != NO_ERROR && !is_win_unreachable(gst)) return std::unexpected(gst);
            }
            if (!get_fwd_table || !free_mib) return std::optional<ResolvedExclude>{std::nullopt};
            PMIB_IPFORWARD_TABLE2 tbl = nullptr;
            auto tst = get_fwd_table(exc.family == 6 ? AF_INET6 : AF_INET, &tbl);
            if (tst != NO_ERROR || !tbl) return std::unexpected(tst ? tst : DWORD{ERROR_NOT_FOUND});
            struct TblGuard { PMIB_IPFORWARD_TABLE2 p; FreeMibTableFn fn; ~TblGuard() { if (p && fn) fn(p); } } tguard{tbl, free_mib};
            std::optional<MIB_IPFORWARD_ROW2> chosen;
            for (ULONG i = 0; i < tbl->NumEntries; ++i) {
                auto const& r = tbl->Table[i];
                if (r.Loopback || is_windows_tun_luid(r.InterfaceLuid.Value, tun_luid) || !win_prefix_covers(r.DestinationPrefix, exc)) continue;
                if (!chosen || r.DestinationPrefix.PrefixLength > chosen->DestinationPrefix.PrefixLength ||
                    (r.DestinationPrefix.PrefixLength == chosen->DestinationPrefix.PrefixLength && r.Metric < chosen->Metric)) chosen = r;
            }
            if (!chosen) return std::optional<ResolvedExclude>{std::nullopt};
            return std::optional<ResolvedExclude>{ResolvedExclude{chosen->InterfaceLuid, chosen->NextHop}};
        }
    }

    struct WindowsTunNetwork::Impl {
        HMODULE iphlp = nullptr;
        std::vector<MIB_UNICASTIPADDRESS_ROW> addresses;
        std::vector<ForwardRecord> routes;
        std::array<SavedIfaceState, 2> saved_iface{};
        InitIpIfaceFn init_if = nullptr;
        GetIpIfaceFn get_if = nullptr;
        SetIpIfaceFn set_if = nullptr;
        DeleteUnicastFn del_unicast = nullptr;
        DeleteForwardFn del_forward = nullptr;
        std::uint64_t adapter_luid = 0;
        bool active = false, registered_luid = false, final_dropped = false, leak_observed = false;

        ~Impl() { shutdown(true); }
        auto shutdown(bool final_destroy = false) noexcept -> void {
            auto drop_bypass_refs = [&] {
                if (final_dropped) return;
                final_dropped = true;
                auto& [mu, entries] = windows_bypass_registry();
                std::lock_guard lk(mu);
                for (auto it = routes.begin(); it != routes.end();) {
                    if (it->is_capture) { ++it; continue; }
                    if (auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, it->row); });
                        eit != entries.end()) {
                        if (eit->refs > 1) --eit->refs;
                        else if (!eit->owned) entries.erase(eit);
                        else { eit->refs = 0; leak_observed = true; }
                    }
                    it = routes.erase(it);
                }
            };
            if (del_forward) {
                for (auto it = routes.end(); it != routes.begin();) {
                    --it;
                    if (!it->is_capture) continue;
                    auto st = del_forward(&it->row);
                    if (st == NO_ERROR || st == ERROR_NOT_FOUND) it = routes.erase(it);
                }
                if (std::ranges::none_of(routes, [](auto const& r) { return r.is_capture; })) {
                    auto& [mu, entries] = windows_bypass_registry();
                    std::lock_guard lk(mu);
                    for (auto it = routes.end(); it != routes.begin();) {
                        --it;
                        auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, it->row); });
                        if (eit == entries.end()) { it = routes.erase(it); continue; }
                        if (eit->refs > 1) { --eit->refs; it = routes.erase(it); continue; }
                        if (!eit->owned) { entries.erase(eit); it = routes.erase(it); continue; }
                        auto st = del_forward(&it->row);
                        if (st == NO_ERROR || st == ERROR_NOT_FOUND) { entries.erase(eit); it = routes.erase(it); }
                        else if (final_destroy && !final_dropped) { eit->refs = 0; leak_observed = true; it = routes.erase(it); }
                    }
                    if (final_destroy) final_dropped = true;
                } else if (final_destroy) {
                    drop_bypass_refs();
                }
            } else if (final_destroy) {
                drop_bypass_refs();
            }
            if (registered_luid && std::ranges::none_of(routes, [](auto const& r) { return r.is_capture; })) {
                auto& [mu, list] = active_windows_tun_luids();
                std::lock_guard lk(mu); std::erase(list, adapter_luid); registered_luid = false;
            }
            if (del_unicast) {
                for (auto it = addresses.end(); it != addresses.begin();) {
                    --it;
                    auto st = del_unicast(&*it);
                    if (st == NO_ERROR || st == ERROR_NOT_FOUND) it = addresses.erase(it);
                }
            }
            if (set_if && adapter_luid != 0) {
                for (auto& s : saved_iface) {
                    if (!s.valid) continue;
                    auto st = set_if(&s.row);
                    if (st == NO_ERROR || st == ERROR_NOT_FOUND || st == ERROR_DEV_NOT_EXIST) {
                        s.valid = false;
                    } else if (st == ERROR_INVALID_PARAMETER && init_if && get_if) {
                        MIB_IPINTERFACE_ROW probe{};
                        init_if(&probe); probe.Family = s.row.Family; probe.InterfaceLuid.Value = adapter_luid;
                        auto gst = get_if(&probe);
                        if (gst == ERROR_NOT_FOUND || gst == ERROR_DEV_NOT_EXIST) s.valid = false;
                    }
                }
            }
            bool const clean = addresses.empty() && routes.empty() &&
                std::ranges::none_of(saved_iface, [](auto const& s) { return s.valid; });
            if ((final_destroy || clean) && iphlp) {
                ::FreeLibrary(iphlp);
                iphlp = nullptr;
                init_if = nullptr; get_if = nullptr; set_if = nullptr;
                del_unicast = nullptr; del_forward = nullptr;
            }
            active = false;
        }
    };

    WindowsTunNetwork::WindowsTunNetwork() : impl_(std::make_unique<Impl>()) {}
    WindowsTunNetwork::~WindowsTunNetwork() { stop(); }
    WindowsTunNetwork::WindowsTunNetwork(WindowsTunNetwork&&) noexcept = default;
    auto WindowsTunNetwork::operator=(WindowsTunNetwork&& other) noexcept -> WindowsTunNetwork& {
        if (this != &other) { stop(); impl_ = std::move(other.impl_); }
        return *this;
    }

    auto WindowsTunNetwork::start(std::uint64_t adapter_luid, TunRoutePlan const& plan)
        -> std::expected<void, std::error_code> {
        stop();
        if (!drained()) return std::unexpected(std::make_error_code(std::errc::device_or_resource_busy));
        if (!adapter_luid) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        HMODULE iphlp = impl_ ? impl_->iphlp : nullptr;
        if (!iphlp) iphlp = ::LoadLibraryExW(L"iphlpapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!iphlp) return std::unexpected(std::error_code{static_cast<int>(::GetLastError()), std::system_category()});
        if (!impl_) impl_ = std::make_unique<Impl>();
        impl_->iphlp = iphlp;
        impl_->adapter_luid = adapter_luid;
        {
            auto& [mu, list] = active_windows_tun_luids();
            std::lock_guard lk(mu);
            if (!std::ranges::contains(list, adapter_luid)) list.push_back(adapter_luid);
            impl_->registered_luid = true;
        }

        auto init_u = reinterpret_cast<InitUnicastFn>(::GetProcAddress(iphlp, "InitializeUnicastIpAddressEntry"));
        auto add_u = reinterpret_cast<CreateUnicastFn>(::GetProcAddress(iphlp, "CreateUnicastIpAddressEntry"));
        auto get_u = reinterpret_cast<GetUnicastFn>(::GetProcAddress(iphlp, "GetUnicastIpAddressEntry"));
        impl_->del_unicast = reinterpret_cast<DeleteUnicastFn>(::GetProcAddress(iphlp, "DeleteUnicastIpAddressEntry"));
        auto init_f = reinterpret_cast<InitForwardFn>(::GetProcAddress(iphlp, "InitializeIpForwardEntry"));
        auto add_f = reinterpret_cast<CreateForwardFn>(::GetProcAddress(iphlp, "CreateIpForwardEntry2"));
        auto get_f = reinterpret_cast<GetForwardFn>(::GetProcAddress(iphlp, "GetIpForwardEntry2"));
        impl_->del_forward = reinterpret_cast<DeleteForwardFn>(::GetProcAddress(iphlp, "DeleteIpForwardEntry2"));
        auto get_best = reinterpret_cast<GetBestRoute2Fn>(::GetProcAddress(iphlp, "GetBestRoute2"));
        auto get_best_if = reinterpret_cast<GetBestInterfaceExFn>(::GetProcAddress(iphlp, "GetBestInterfaceEx"));
        auto get_fwd_table = reinterpret_cast<GetIpForwardTable2Fn>(::GetProcAddress(iphlp, "GetIpForwardTable2"));
        auto free_mib = reinterpret_cast<FreeMibTableFn>(::GetProcAddress(iphlp, "FreeMibTable"));
        auto init_if = reinterpret_cast<InitIpIfaceFn>(::GetProcAddress(iphlp, "InitializeIpInterfaceEntry"));
        auto get_if = reinterpret_cast<GetIpIfaceFn>(::GetProcAddress(iphlp, "GetIpInterfaceEntry"));
        auto set_if = reinterpret_cast<SetIpIfaceFn>(::GetProcAddress(iphlp, "SetIpInterfaceEntry"));
        impl_->init_if = init_if;
        impl_->get_if = get_if;
        impl_->set_if = set_if;
        if (!init_u || !add_u || !get_u || !impl_->del_unicast || !init_f || !add_f || !get_f || !impl_->del_forward ||
            !init_if || !get_if || !set_if) {
            stop();
            return std::unexpected(std::make_error_code(std::errc::function_not_supported));
        }
        auto req_excludes = required_tun_excludes(plan);
        auto opt_excludes = required_tun_optional_excludes(plan);
        impl_->addresses.reserve(plan.addresses.size());
        impl_->routes.reserve(req_excludes.size() + opt_excludes.size() + plan.routes.size());

        auto resolve_exclude = [&](TunCidr const& exc) -> std::expected<ResolvedExclude, std::error_code> {
            auto r = query_win_physical_egress(exc, adapter_luid, init_f, get_best_if, get_best, get_fwd_table, free_mib);
            if (!r) {
                if (r.error() == ERROR_CALL_NOT_IMPLEMENTED) return std::unexpected(std::make_error_code(std::errc::function_not_supported));
                return std::unexpected(std::error_code{static_cast<int>(r.error()), std::system_category()});
            }
            if (!*r) return std::unexpected(std::make_error_code(std::errc::network_unreachable));
            return **r;
        };
        auto configure_interface = [&]() -> std::error_code {
            bool const need_v4 = std::ranges::any_of(plan.addresses, [](auto const& a) { return a.family == 4; }) ||
                std::ranges::any_of(plan.routes, [](auto const& r) { return r.family == 4; });
            bool const need_v6 = std::ranges::any_of(plan.addresses, [](auto const& a) { return a.family == 6; }) ||
                std::ranges::any_of(plan.routes, [](auto const& r) { return r.family == 6; });
            for (std::size_t idx = 0; idx < 2; ++idx) {
                ADDRESS_FAMILY const fam = idx == 0 ? AF_INET : AF_INET6;
                bool const required = idx == 0 ? need_v4 : need_v6;
                MIB_IPINTERFACE_ROW ifrow{};
                init_if(&ifrow);
                ifrow.Family = fam;
                ifrow.InterfaceLuid.Value = adapter_luid;
                auto gst = get_if(&ifrow);
                if (gst != NO_ERROR) {
                    if (required) return {static_cast<int>(gst), std::system_category()};
                    continue;
                }
                impl_->saved_iface[idx] = {true, ifrow};
                ifrow.NlMtu = plan.mtu;
                ifrow.UseAutomaticMetric = FALSE;
                ifrow.Metric = 0;
                if (fam == AF_INET) ifrow.SitePrefixLength = 0;
                auto sst = set_if(&ifrow);
                if (sst != NO_ERROR && required) return {static_cast<int>(sst), std::system_category()};
            }
            for (auto const& addr : plan.addresses) {
                MIB_UNICASTIPADDRESS_ROW row{};
                init_u(&row);
                row.InterfaceLuid.Value = adapter_luid;
                row.OnLinkPrefixLength = addr.prefix;
                row.DadState = IpDadStatePreferred;
                to_sockaddr_inet(addr, row.Address);
                auto st = add_u(&row);
                if (st == NO_ERROR) impl_->addresses.push_back(row);
                else if (st == ERROR_OBJECT_ALREADY_EXISTS) {
                    MIB_UNICASTIPADDRESS_ROW existing = row;
                    if (get_u(&existing) != NO_ERROR || existing.InterfaceLuid.Value != adapter_luid ||
                        existing.OnLinkPrefixLength != addr.prefix)
                        return {static_cast<int>(st), std::system_category()};
                } else return {static_cast<int>(st), std::system_category()};
            }
            return {};
        };
        auto install_exclude = [&](TunCidr const& exc, ResolvedExclude const& gw) -> std::error_code {
            MIB_IPFORWARD_ROW2 row{};
            init_f(&row);
            row.InterfaceLuid = gw.luid;
            row.NextHop = gw.next_hop;
            to_sockaddr_inet(exc, row.DestinationPrefix.Prefix);
            row.DestinationPrefix.PrefixLength = exc.prefix;
            row.Metric = 0;
            auto matches_existing = [&] {
                MIB_IPFORWARD_ROW2 existing = row;
                return get_f(&existing) == NO_ERROR && existing.InterfaceLuid.Value == row.InterfaceLuid.Value &&
                    same_sockaddr_inet(existing.NextHop, row.NextHop);
            };
            auto& [mu, entries] = windows_bypass_registry();
            std::lock_guard lk(mu);
            entries.reserve(entries.size() + 1);
            impl_->routes.reserve(impl_->routes.size() + 1);
            if (auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, row); });
                eit != entries.end()) {
                if (!matches_existing()) {
                    auto st = add_f(&row);
                    if (st == NO_ERROR) eit->owned = true;
                    else if (st != ERROR_OBJECT_ALREADY_EXISTS || !matches_existing())
                        return {static_cast<int>(st), std::system_category()};
                }
                ++eit->refs; impl_->routes.push_back({row, false}); return {};
            }
            auto st = add_f(&row);
            if (st == NO_ERROR) { entries.push_back({row, 1, true}); impl_->routes.push_back({row, false}); }
            else if (st == ERROR_OBJECT_ALREADY_EXISTS && matches_existing()) {
                entries.push_back({row, 1, false}); impl_->routes.push_back({row, false});
            } else return {static_cast<int>(st), std::system_category()};
            return {};
        };
        auto install_capture = [&](TunCidr const& rt) -> std::error_code {
            impl_->routes.reserve(impl_->routes.size() + 1);
            MIB_IPFORWARD_ROW2 row{};
            init_f(&row);
            row.InterfaceLuid.Value = adapter_luid;
            row.NextHop.si_family = (rt.family == 6) ? AF_INET6 : AF_INET;
            to_sockaddr_inet(rt, row.DestinationPrefix.Prefix);
            row.DestinationPrefix.PrefixLength = rt.prefix;
            row.Metric = 0;
            auto st = add_f(&row);
            if (st == NO_ERROR) impl_->routes.push_back({row, true});
            else if (st == ERROR_OBJECT_ALREADY_EXISTS) {
                MIB_IPFORWARD_ROW2 existing = row;
                if (get_f(&existing) != NO_ERROR || existing.InterfaceLuid.Value != adapter_luid ||
                    !same_sockaddr_inet(existing.NextHop, row.NextHop))
                    return {static_cast<int>(st), std::system_category()};
            } else return {static_cast<int>(st), std::system_category()};
            return {};
        };
        auto applied = apply_tun_route_plan(
            plan, resolve_exclude, configure_interface, install_exclude, install_capture, [&]() noexcept { stop(); });
        if (!applied) return std::unexpected(applied.error());
        impl_->active = true;
        return {};
    }

    auto WindowsTunNetwork::stop() noexcept -> void {
        if (impl_) impl_->shutdown();
    }
    auto WindowsTunNetwork::close_final() noexcept -> bool {
        if (impl_) impl_->shutdown(true);
        return drained();
    }

    auto WindowsTunNetwork::active() const noexcept -> bool {
        return impl_ && impl_->active;
    }

    auto WindowsTunNetwork::drained() const noexcept -> bool {
        return !impl_ || (!impl_->leak_observed && impl_->routes.empty() && impl_->addresses.empty() &&
            std::ranges::none_of(impl_->saved_iface, [](auto const& s) { return s.valid; }));
    }
    auto WindowsTunNetwork::active_excludes() const -> std::vector<TunCidr> {
        std::vector<TunCidr> out;
        if (!impl_) return out;
        for (auto const& r : impl_->routes) {
            if (r.is_capture) continue;
            auto const& pfx = r.row.DestinationPrefix;
            if (pfx.Prefix.si_family == AF_INET) {
                std::array<std::uint8_t, 16> a{};
                std::memcpy(a.data(), &pfx.Prefix.Ipv4.sin_addr, 4);
                out.push_back({4, a, static_cast<std::uint8_t>(pfx.PrefixLength)});
            } else if (pfx.Prefix.si_family == AF_INET6) {
                std::array<std::uint8_t, 16> a{};
                std::memcpy(a.data(), &pfx.Prefix.Ipv6.sin6_addr, 16);
                out.push_back({6, a, static_cast<std::uint8_t>(pfx.PrefixLength)});
            }
        }
        return out;
    }
    auto has_windows_physical_underlay_route(std::uint8_t family, std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool> {
        if (family != 4 && family != 6) return std::nullopt;
        HMODULE iphlp = ::LoadLibraryExW(L"iphlpapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!iphlp) return std::nullopt;
        struct FreeMod { HMODULE h; ~FreeMod() { if (h) ::FreeLibrary(h); } } mod{iphlp};
        auto init_f = reinterpret_cast<InitForwardFn>(::GetProcAddress(iphlp, "InitializeIpForwardEntry"));
        auto get_best = reinterpret_cast<GetBestRoute2Fn>(::GetProcAddress(iphlp, "GetBestRoute2"));
        auto get_best_if = reinterpret_cast<GetBestInterfaceExFn>(::GetProcAddress(iphlp, "GetBestInterfaceEx"));
        auto get_fwd_table = reinterpret_cast<GetIpForwardTable2Fn>(::GetProcAddress(iphlp, "GetIpForwardTable2"));
        auto free_mib = reinterpret_cast<FreeMibTableFn>(::GetProcAddress(iphlp, "FreeMibTable"));
        TunCidr exc{family, address, static_cast<std::uint8_t>(family == 6 ? 128 : 32)};
        auto r = query_win_physical_egress(exc, 0, init_f, get_best_if, get_best, get_fwd_table, free_mib);
        return r ? std::optional<bool>(r->has_value()) : std::nullopt;
    }
#else
    struct WindowsTunNetwork::Impl { bool active = false; };
    WindowsTunNetwork::WindowsTunNetwork() : impl_(std::make_unique<Impl>()) {}
    WindowsTunNetwork::~WindowsTunNetwork() = default;
    WindowsTunNetwork::WindowsTunNetwork(WindowsTunNetwork&&) noexcept = default;
    auto WindowsTunNetwork::operator=(WindowsTunNetwork&&) noexcept -> WindowsTunNetwork& = default;
    auto WindowsTunNetwork::start(std::uint64_t, TunRoutePlan const&)
        -> std::expected<void, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto WindowsTunNetwork::stop() noexcept -> void { if (impl_) impl_->active = false; }
    auto WindowsTunNetwork::close_final() noexcept -> bool { return true; }
    auto WindowsTunNetwork::active() const noexcept -> bool { return impl_ && impl_->active; }
    auto WindowsTunNetwork::drained() const noexcept -> bool { return true; }
    auto WindowsTunNetwork::active_excludes() const -> std::vector<TunCidr> { return {}; }
    auto has_windows_physical_underlay_route(std::uint8_t, std::array<std::uint8_t, 16> const&) noexcept -> std::optional<bool> { return std::nullopt; }
#endif
}
