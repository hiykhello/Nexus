module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

module packet.tun_network_windows;
import std;

namespace packet {
    struct WindowsTunNetworkHelper {
        using RawFn = WindowsTunNetwork::RawFn;
        using RawUnicastRow = WindowsTunNetwork::RawUnicastRow;
        using ForwardRecord = WindowsTunNetwork::ForwardRecord;
        using SavedIfaceState = WindowsTunNetwork::SavedIfaceState;
        static_assert(std::is_trivially_copyable_v<MIB_UNICASTIPADDRESS_ROW>);
        static_assert(std::is_trivially_copyable_v<MIB_IPFORWARD_ROW2>);
        static_assert(std::is_trivially_copyable_v<MIB_IPINTERFACE_ROW>);
        static_assert(sizeof(MIB_UNICASTIPADDRESS_ROW) <= sizeof(RawUnicastRow::bytes) &&
                      alignof(MIB_UNICASTIPADDRESS_ROW) <= alignof(RawUnicastRow));
        static_assert(sizeof(MIB_IPFORWARD_ROW2) <= sizeof(ForwardRecord::row) &&
                      alignof(MIB_IPFORWARD_ROW2) <= alignof(ForwardRecord));
        static_assert(sizeof(MIB_IPINTERFACE_ROW) <= sizeof(SavedIfaceState::row) &&
                      alignof(MIB_IPINTERFACE_ROW) <= alignof(SavedIfaceState));
    };

    namespace {
        using RawFn = WindowsTunNetworkHelper::RawFn;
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

        template <class Fn> auto as_fn(RawFn fn) noexcept -> Fn { return reinterpret_cast<Fn>(fn); }
        template <class Fn> auto to_raw_fn(Fn fn) noexcept -> RawFn { return reinterpret_cast<RawFn>(fn); }
        template <class T, std::size_t N> auto load_row(std::array<std::uint8_t, N> const& src) noexcept -> T {
            static_assert(std::is_trivially_copyable_v<T> && sizeof(T) <= N);
            T dst{}; std::memcpy(&dst, src.data(), sizeof(T)); return dst;
        }
        template <std::size_t N, class T> auto store_row(T const& src) noexcept -> std::array<std::uint8_t, N> {
            static_assert(std::is_trivially_copyable_v<T> && sizeof(T) <= N);
            std::array<std::uint8_t, N> dst{}; std::memcpy(dst.data(), &src, sizeof(T)); return dst;
        }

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

    WindowsTunNetwork::WindowsTunNetwork() = default;
    WindowsTunNetwork::~WindowsTunNetwork() { shutdown(true); }
    WindowsTunNetwork::WindowsTunNetwork(WindowsTunNetwork&& other) noexcept
        : iphlp_(std::exchange(other.iphlp_, nullptr)), addresses_(std::exchange(other.addresses_, {})),
          routes_(std::exchange(other.routes_, {})), saved_iface_(std::exchange(other.saved_iface_, {})),
          init_if_(std::exchange(other.init_if_, nullptr)), get_if_(std::exchange(other.get_if_, nullptr)),
          set_if_(std::exchange(other.set_if_, nullptr)), del_unicast_(std::exchange(other.del_unicast_, nullptr)),
          del_forward_(std::exchange(other.del_forward_, nullptr)), adapter_luid_(std::exchange(other.adapter_luid_, 0)),
          active_(std::exchange(other.active_, false)), registered_luid_(std::exchange(other.registered_luid_, false)),
          final_dropped_(std::exchange(other.final_dropped_, false)), leak_observed_(std::exchange(other.leak_observed_, false)) {}
    auto WindowsTunNetwork::operator=(WindowsTunNetwork&& other) noexcept -> WindowsTunNetwork& {
        if (this != &other) {
            shutdown(true);
            iphlp_ = std::exchange(other.iphlp_, nullptr); addresses_ = std::exchange(other.addresses_, {});
            routes_ = std::exchange(other.routes_, {}); saved_iface_ = std::exchange(other.saved_iface_, {});
            init_if_ = std::exchange(other.init_if_, nullptr); get_if_ = std::exchange(other.get_if_, nullptr);
            set_if_ = std::exchange(other.set_if_, nullptr); del_unicast_ = std::exchange(other.del_unicast_, nullptr);
            del_forward_ = std::exchange(other.del_forward_, nullptr); adapter_luid_ = std::exchange(other.adapter_luid_, 0);
            active_ = std::exchange(other.active_, false); registered_luid_ = std::exchange(other.registered_luid_, false);
            final_dropped_ = std::exchange(other.final_dropped_, false); leak_observed_ = std::exchange(other.leak_observed_, false);
        }
        return *this;
    }

    auto WindowsTunNetwork::shutdown(bool final_destroy) noexcept -> void {
        auto del_forward = as_fn<DeleteForwardFn>(del_forward_);
        auto del_unicast = as_fn<DeleteUnicastFn>(del_unicast_);
        auto init_if = as_fn<InitIpIfaceFn>(init_if_);
        auto get_if = as_fn<GetIpIfaceFn>(get_if_);
        auto set_if = as_fn<SetIpIfaceFn>(set_if_);
        auto drop_bypass_refs = [&] {
            if (final_dropped_) return;
            final_dropped_ = true;
            auto& [mu, entries] = windows_bypass_registry();
            std::lock_guard lk(mu);
            for (auto it = routes_.begin(); it != routes_.end();) {
                if (it->is_capture) { ++it; continue; }
                auto row = load_row<MIB_IPFORWARD_ROW2>(it->row);
                if (auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, row); });
                    eit != entries.end()) {
                    if (eit->refs > 1) --eit->refs;
                    else if (!eit->owned) entries.erase(eit);
                    else { eit->refs = 0; leak_observed_ = true; }
                }
                it = routes_.erase(it);
            }
        };
        if (del_forward) {
            for (auto it = routes_.end(); it != routes_.begin();) {
                --it;
                if (!it->is_capture) continue;
                auto row = load_row<MIB_IPFORWARD_ROW2>(it->row);
                auto st = del_forward(&row);
                if (st == NO_ERROR || st == ERROR_NOT_FOUND) it = routes_.erase(it);
            }
            if (std::ranges::none_of(routes_, [](auto const& r) { return r.is_capture; })) {
                auto& [mu, entries] = windows_bypass_registry();
                std::lock_guard lk(mu);
                for (auto it = routes_.end(); it != routes_.begin();) {
                    --it;
                    auto row = load_row<MIB_IPFORWARD_ROW2>(it->row);
                    auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, row); });
                    if (eit == entries.end()) { it = routes_.erase(it); continue; }
                    if (eit->refs > 1) { --eit->refs; it = routes_.erase(it); continue; }
                    if (!eit->owned) { entries.erase(eit); it = routes_.erase(it); continue; }
                    auto st = del_forward(&row);
                    if (st == NO_ERROR || st == ERROR_NOT_FOUND) { entries.erase(eit); it = routes_.erase(it); }
                    else if (final_destroy && !final_dropped_) { eit->refs = 0; leak_observed_ = true; it = routes_.erase(it); }
                }
                if (final_destroy) final_dropped_ = true;
            } else if (final_destroy) {
                drop_bypass_refs();
            }
        } else if (final_destroy) {
            drop_bypass_refs();
        }
        if (registered_luid_ && std::ranges::none_of(routes_, [](auto const& r) { return r.is_capture; })) {
            auto& [mu, list] = active_windows_tun_luids();
            std::lock_guard lk(mu); std::erase(list, adapter_luid_); registered_luid_ = false;
        }
        if (del_unicast) {
            for (auto it = addresses_.end(); it != addresses_.begin();) {
                --it;
                auto row = load_row<MIB_UNICASTIPADDRESS_ROW>(it->bytes);
                auto st = del_unicast(&row);
                if (st == NO_ERROR || st == ERROR_NOT_FOUND) it = addresses_.erase(it);
            }
        }
        if (set_if && adapter_luid_ != 0) {
            for (auto& s : saved_iface_) {
                if (!s.valid) continue;
                auto row = load_row<MIB_IPINTERFACE_ROW>(s.row);
                auto st = set_if(&row);
                if (st == NO_ERROR || st == ERROR_NOT_FOUND || st == ERROR_DEV_NOT_EXIST) {
                    s.valid = false;
                } else if (st == ERROR_INVALID_PARAMETER && init_if && get_if) {
                    MIB_IPINTERFACE_ROW probe{};
                    init_if(&probe); probe.Family = row.Family; probe.InterfaceLuid.Value = adapter_luid_;
                    auto gst = get_if(&probe);
                    if (gst == ERROR_NOT_FOUND || gst == ERROR_DEV_NOT_EXIST) s.valid = false;
                }
            }
        }
        bool const clean = addresses_.empty() && routes_.empty() &&
            std::ranges::none_of(saved_iface_, [](auto const& s) { return s.valid; });
        if ((final_destroy || clean) && iphlp_) {
            ::FreeLibrary(static_cast<HMODULE>(iphlp_));
            iphlp_ = nullptr;
            init_if_ = nullptr; get_if_ = nullptr; set_if_ = nullptr;
            del_unicast_ = nullptr; del_forward_ = nullptr;
        }
        active_ = false;
    }

    auto WindowsTunNetwork::start(std::uint64_t adapter_luid, TunRoutePlan const& plan)
        -> std::expected<void, std::error_code> {
        stop();
        if (!drained()) return std::unexpected(std::make_error_code(std::errc::device_or_resource_busy));
        if (!adapter_luid) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        HMODULE iphlp = static_cast<HMODULE>(iphlp_);
        if (!iphlp) iphlp = ::LoadLibraryExW(L"iphlpapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!iphlp) return std::unexpected(std::error_code{static_cast<int>(::GetLastError()), std::system_category()});
        final_dropped_ = false;
        iphlp_ = static_cast<void*>(iphlp);
        adapter_luid_ = adapter_luid;
        {
            auto& [mu, list] = active_windows_tun_luids();
            std::lock_guard lk(mu);
            if (!std::ranges::contains(list, adapter_luid)) list.push_back(adapter_luid);
            registered_luid_ = true;
        }

        auto init_u = reinterpret_cast<InitUnicastFn>(::GetProcAddress(iphlp, "InitializeUnicastIpAddressEntry"));
        auto add_u = reinterpret_cast<CreateUnicastFn>(::GetProcAddress(iphlp, "CreateUnicastIpAddressEntry"));
        auto get_u = reinterpret_cast<GetUnicastFn>(::GetProcAddress(iphlp, "GetUnicastIpAddressEntry"));
        auto del_u = reinterpret_cast<DeleteUnicastFn>(::GetProcAddress(iphlp, "DeleteUnicastIpAddressEntry"));
        auto init_f = reinterpret_cast<InitForwardFn>(::GetProcAddress(iphlp, "InitializeIpForwardEntry"));
        auto add_f = reinterpret_cast<CreateForwardFn>(::GetProcAddress(iphlp, "CreateIpForwardEntry2"));
        auto get_f = reinterpret_cast<GetForwardFn>(::GetProcAddress(iphlp, "GetIpForwardEntry2"));
        auto del_f = reinterpret_cast<DeleteForwardFn>(::GetProcAddress(iphlp, "DeleteIpForwardEntry2"));
        auto get_best = reinterpret_cast<GetBestRoute2Fn>(::GetProcAddress(iphlp, "GetBestRoute2"));
        auto get_best_if = reinterpret_cast<GetBestInterfaceExFn>(::GetProcAddress(iphlp, "GetBestInterfaceEx"));
        auto get_fwd_table = reinterpret_cast<GetIpForwardTable2Fn>(::GetProcAddress(iphlp, "GetIpForwardTable2"));
        auto free_mib = reinterpret_cast<FreeMibTableFn>(::GetProcAddress(iphlp, "FreeMibTable"));
        auto init_if = reinterpret_cast<InitIpIfaceFn>(::GetProcAddress(iphlp, "InitializeIpInterfaceEntry"));
        auto get_if = reinterpret_cast<GetIpIfaceFn>(::GetProcAddress(iphlp, "GetIpInterfaceEntry"));
        auto set_if = reinterpret_cast<SetIpIfaceFn>(::GetProcAddress(iphlp, "SetIpInterfaceEntry"));
        del_unicast_ = to_raw_fn(del_u);
        del_forward_ = to_raw_fn(del_f);
        init_if_ = to_raw_fn(init_if);
        get_if_ = to_raw_fn(get_if);
        set_if_ = to_raw_fn(set_if);
        if (!init_u || !add_u || !get_u || !del_u || !init_f || !add_f || !get_f || !del_f ||
            !init_if || !get_if || !set_if) {
            stop();
            return std::unexpected(std::make_error_code(std::errc::function_not_supported));
        }
        auto req_excludes = required_tun_excludes(plan);
        auto opt_excludes = required_tun_optional_excludes(plan);
        addresses_.reserve(plan.addresses.size());
        routes_.reserve(req_excludes.size() + opt_excludes.size() + plan.routes.size());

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
                saved_iface_[idx] = {store_row<256>(ifrow), true};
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
                if (st == NO_ERROR) addresses_.push_back({store_row<128>(row)});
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
            routes_.reserve(routes_.size() + 1);
            if (auto eit = std::ranges::find_if(entries, [&](auto const& e) { return same_bypass_row(e.row, row); });
                eit != entries.end()) {
                if (!matches_existing()) {
                    auto st = add_f(&row);
                    if (st == NO_ERROR) eit->owned = true;
                    else if (st != ERROR_OBJECT_ALREADY_EXISTS || !matches_existing())
                        return {static_cast<int>(st), std::system_category()};
                }
                ++eit->refs; routes_.push_back({store_row<192>(row), false}); return {};
            }
            auto st = add_f(&row);
            if (st == NO_ERROR) { entries.push_back({row, 1, true}); routes_.push_back({store_row<192>(row), false}); }
            else if (st == ERROR_OBJECT_ALREADY_EXISTS && matches_existing()) {
                entries.push_back({row, 1, false}); routes_.push_back({store_row<192>(row), false});
            } else return {static_cast<int>(st), std::system_category()};
            return {};
        };
        auto install_capture = [&](TunCidr const& rt) -> std::error_code {
            routes_.reserve(routes_.size() + 1);
            MIB_IPFORWARD_ROW2 row{};
            init_f(&row);
            row.InterfaceLuid.Value = adapter_luid;
            row.NextHop.si_family = (rt.family == 6) ? AF_INET6 : AF_INET;
            to_sockaddr_inet(rt, row.DestinationPrefix.Prefix);
            row.DestinationPrefix.PrefixLength = rt.prefix;
            row.Metric = 0;
            auto st = add_f(&row);
            if (st == NO_ERROR) routes_.push_back({store_row<192>(row), true});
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
        active_ = true;
        return {};
    }

    auto WindowsTunNetwork::stop() noexcept -> void { shutdown(false); }
    auto WindowsTunNetwork::close_final() noexcept -> bool { shutdown(true); return drained(); }
    auto WindowsTunNetwork::active() const noexcept -> bool { return active_; }
    auto WindowsTunNetwork::drained() const noexcept -> bool {
        return !leak_observed_ && routes_.empty() && addresses_.empty() &&
            std::ranges::none_of(saved_iface_, [](auto const& s) { return s.valid; });
    }
    auto WindowsTunNetwork::active_excludes() const -> std::vector<TunCidr> {
        std::vector<TunCidr> out;
        for (auto const& r : routes_) {
            if (r.is_capture) continue;
            auto row = load_row<MIB_IPFORWARD_ROW2>(r.row);
            auto const& pfx = row.DestinationPrefix;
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
}
