export module desktop.service_installer;
import std;

export namespace desktop {
    [[nodiscard]] auto detect_wintun_dll(std::filesystem::path const& search_dir)
        -> std::optional<std::filesystem::path>;
}
