export module platform.platform_defaults:host;
import std;

export namespace platform {
    [[nodiscard]] constexpr auto is_windows_host() noexcept -> bool { return false; }
    inline constexpr bool kIsWindows = is_windows_host();
    [[nodiscard]] constexpr auto host_os_name() noexcept -> std::string_view { return "android"; }
}
