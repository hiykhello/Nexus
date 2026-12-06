module;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module desktop.single_instance;

import std;

namespace desktop {
    auto SingleInstanceGuard::reset() noexcept -> void {
        if (handle_ != 0) {
            ::CloseHandle(reinterpret_cast<HANDLE>(handle_));
            handle_ = 0;
        }
    }

    SingleInstanceGuard::~SingleInstanceGuard() { reset(); }

    SingleInstanceGuard::SingleInstanceGuard(SingleInstanceGuard&& other) noexcept
        : handle_(std::exchange(other.handle_, 0)) {}

    auto SingleInstanceGuard::operator=(SingleInstanceGuard&& other) noexcept -> SingleInstanceGuard& {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, 0);
        }
        return *this;
    }

    auto SingleInstanceGuard::acquire(std::string const& app_id, std::function<void()> on_wakeup)
        -> std::unique_ptr<SingleInstanceGuard> {
        (void)on_wakeup;
        std::wstring name = L"Local\\" + std::wstring(app_id.begin(), app_id.end());
        HANDLE h = ::CreateMutexW(nullptr, FALSE, name.c_str());
        if (!h) return nullptr;
        if (::GetLastError() == ERROR_ALREADY_EXISTS) {
            ::CloseHandle(h);
            return nullptr;
        }
        std::unique_ptr<SingleInstanceGuard> guard(new SingleInstanceGuard());
        guard->handle_ = reinterpret_cast<std::uintptr_t>(h);
        return guard;
    }
}
