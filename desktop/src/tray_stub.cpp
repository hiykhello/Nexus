module desktop.tray_controller;

import std;

namespace desktop::detail {
    auto create_platform_tray(NativeTrayHost) -> std::unique_ptr<NativeTrayBackend> {
        return nullptr;
    }

    auto send_platform_fallback_notification(TrayNotification const&, TrayState) -> bool {
        return false;
    }
}
