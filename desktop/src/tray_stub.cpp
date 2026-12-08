module desktop.tray_controller;

import std;

namespace desktop::detail {
    struct NativeTraySession {};

    auto NativeTrayDeleter::operator()(NativeTraySession* p) const noexcept -> void { delete p; }

    auto create_platform_tray(NativeTrayHost) -> NativeTrayHandle { return nullptr; }
    auto platform_tray_active(NativeTraySession const&) noexcept -> bool { return false; }
    auto platform_tray_notify_snapshot(NativeTraySession&) -> void {}
    auto platform_tray_show_notification(NativeTraySession&, TrayNotification const&, TrayState) -> bool { return false; }
    auto platform_tray_stop(NativeTraySession&) noexcept -> void {}

    auto send_platform_fallback_notification(TrayNotification const&, TrayState) -> bool {
        return false;
    }
}
