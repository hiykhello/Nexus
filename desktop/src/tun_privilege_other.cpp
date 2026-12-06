module;

#include <unistd.h>

module desktop.tun_privilege;

import std;

namespace desktop {
    namespace {
        auto tr_msg(bool is_en, std::string_view zh, std::string_view en) -> std::string {
            return std::string(is_en ? en : zh);
        }
    }

    auto probe_tun_privilege(std::filesystem::path const&) -> TunPrivilegeProbe {
        TunPrivilegeProbe out{};
        if (::geteuid() == 0) {
            out.status = TunPrivilegeStatus::ready_root_or_admin;
            out.detail = "Root privileges active";
            return out;
        }
        out.status = TunPrivilegeStatus::unavailable;
        out.detail = "TUN requires elevated privileges on this platform";
        return out;
    }

    auto grant_persistent_tun_privilege(
        std::filesystem::path const&, bool is_en,
        std::filesystem::path const&, std::filesystem::path const&) -> ElevationResult {
        return {false, false, tr_msg(is_en, "当前平台暂不支持持久授权", "Persistent authorization unsupported on this platform")};
    }

    auto revoke_persistent_tun_privilege(std::filesystem::path const&, bool is_en) -> ElevationResult {
        return {false, false, tr_msg(is_en, "当前平台不支持撤销持久授权", "Revocation unsupported on this platform")};
    }
}
