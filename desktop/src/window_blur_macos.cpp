module desktop.window_blur;

import std;

namespace desktop {
    auto WindowBlurController::release_lib() noexcept -> void { detach(); }

    auto WindowBlurController::move_from(WindowBlurController&& other) noexcept -> void {
        is_active_ = std::exchange(other.is_active_, false);
        backend_ = std::move(other.backend_);
        other.backend_.clear();
        has_synced_ = std::exchange(other.has_synced_, false);
        last_enabled_ = std::exchange(other.last_enabled_, false);
        last_dark_ = std::exchange(other.last_dark_, false);
        last_w_ = std::exchange(other.last_w_, 0);
        last_h_ = std::exchange(other.last_h_, 0);
    }

    WindowBlurController::~WindowBlurController() { release_lib(); }

    WindowBlurController::WindowBlurController(WindowBlurController&& other) noexcept {
        move_from(std::move(other));
    }

    auto WindowBlurController::operator=(WindowBlurController&& other) noexcept -> WindowBlurController& {
        if (this != &other) {
            release_lib();
            move_from(std::move(other));
        }
        return *this;
    }

    auto WindowBlurController::attach_wayland(void*, void*) -> bool { detach(); return false; }
    auto WindowBlurController::attach_win32(void*) -> bool { detach(); return false; }
    auto WindowBlurController::sync(bool, int, int, bool) -> void {}

    auto WindowBlurController::detach() -> void {
        is_active_ = false;
        has_synced_ = false;
        backend_.clear();
    }
}
