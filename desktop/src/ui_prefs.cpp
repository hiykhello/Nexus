module;
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif
module desktop.ui_prefs;

import std;
import desktop.mini_json;

namespace desktop {
    namespace {
        auto trim_str(std::string_view sv) -> std::string_view {
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
            return sv;
        }

        auto normalize_locale_tag(std::string_view raw) -> std::string {
            auto dot = raw.find('.');
            if (dot != std::string_view::npos) raw = raw.substr(0, dot);
            auto at = raw.find('@');
            if (at != std::string_view::npos) raw = raw.substr(0, at);
            std::string low;
            for (unsigned char ch : trim_str(raw)) {
                low.push_back(ch == '_' ? '-' : static_cast<char>(std::tolower(ch)));
            }
            if (low.starts_with("en")) return "en-US";
            if (low.starts_with("zh")) return "zh-CN";
            return "en-US";
        }

        auto normalize_theme_pref(std::string_view raw) -> std::string {
            if (raw == "obsidian" || raw == "paper" || raw == "amber") return std::string(raw);
            return "system";
        }
    }

    auto detect_system_locale() -> std::string {
#ifdef _WIN32
        wchar_t buf[LOCALE_NAME_MAX_LENGTH]{};
        if (::GetUserDefaultLocaleName(buf, LOCALE_NAME_MAX_LENGTH) > 0) {
            int len = ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
            if (len > 1) {
                std::string utf8(static_cast<std::size_t>(len - 1), '\0');
                ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, utf8.data(), len - 1, nullptr, nullptr);
                return normalize_locale_tag(utf8);
            }
        }
        return "en-US";
#else
        for (char const* var : {"LC_ALL", "LC_MESSAGES", "LANG"}) {
            if (char const* v = std::getenv(var); v && *v && std::string_view(v) != "C" && std::string_view(v) != "POSIX") {
                return normalize_locale_tag(v);
            }
        }
        return "en-US";
#endif
    }

    auto ui_prefs_to_json(UiPrefs const& prefs) -> std::string {
        std::string_view click_action = (prefs.tray_click_action == "toggle" ||
            prefs.tray_click_action == "show" || prefs.tray_click_action == "toggle_proxy")
            ? std::string_view(prefs.tray_click_action) : std::string_view("toggle");
        JsonObject root{
            {"theme", normalize_theme_pref(prefs.theme_preference)},
            {"accent", prefs.accent_preset},
            {"window_opacity", static_cast<double>(std::clamp(prefs.window_opacity, 0.40f, 1.0f))},
            {"blur_enabled", prefs.blur_enabled},
            {"language", prefs.language},
            {"outbound_mode", prefs.outbound_mode},
            {"sidebar_width", static_cast<double>(std::clamp(prefs.sidebar_width, 148.0f, 240.0f))},
            {"sidebar_collapsed", prefs.sidebar_collapsed},
            {"close_to_tray", prefs.close_to_tray},
            {"start_minimized", prefs.start_minimized},
            {"tray_show_nodes", prefs.tray_show_nodes},
            {"tray_show_speed", prefs.tray_show_speed},
            {"tray_click_action", std::string(click_action)},
            {"tun_elevate_persistent", prefs.tun_elevate_persistent},
        };
        return json_stringify(JsonValue(std::move(root)), false);
    }

    auto ui_prefs_from_json(std::string_view text) -> std::expected<UiPrefs, std::string> {
        auto parsed = json_parse(text);
        if (!parsed) return std::unexpected(parsed.error());
        if (!parsed->is_object()) return std::unexpected("ui_prefs JSON must be an object");
        auto const& o = std::get<JsonObject>(parsed->data);
        auto get_f = [&](std::string_view k, float fb, float lo, float hi) -> float {
            if (auto const* v = json_find(o, k)) {
                double d = fb;
                if (std::holds_alternative<double>(v->data)) d = std::get<double>(v->data);
                else if (std::holds_alternative<std::int64_t>(v->data)) d = static_cast<double>(std::get<std::int64_t>(v->data));
                if (std::isfinite(d)) return std::clamp(static_cast<float>(d), lo, hi);
            }
            return fb;
        };
        UiPrefs p{};
        auto th = json_get_string(o, "theme", "system");
        p.theme_preference = normalize_theme_pref(th);
        auto ac = json_get_string(o, "accent", "ocean");
        if (ac == "ocean" || ac == "emerald" || ac == "violet" || ac == "amber" || ac == "rose") p.accent_preset = std::move(ac);
        p.window_opacity = get_f("window_opacity", p.window_opacity, 0.40f, 1.0f);
        p.blur_enabled = json_get_bool(o, "blur_enabled", p.blur_enabled);
        auto lg = json_get_string(o, "language", "system");
        if (lg == "system" || lg == "zh-cn" || lg == "en-us") p.language = std::move(lg);
        auto om = json_get_string(o, "outbound_mode", "rule");
        if (om == "rule" || om == "global" || om == "direct") p.outbound_mode = std::move(om);
        p.sidebar_width = get_f("sidebar_width", p.sidebar_width, 148.0f, 240.0f);
        p.sidebar_collapsed = json_get_bool(o, "sidebar_collapsed", p.sidebar_collapsed);
        p.close_to_tray = json_get_bool(o, "close_to_tray", p.close_to_tray);
        p.start_minimized = json_get_bool(o, "start_minimized", p.start_minimized);
        p.tray_show_nodes = json_get_bool(o, "tray_show_nodes", p.tray_show_nodes);
        p.tray_show_speed = json_get_bool(o, "tray_show_speed", p.tray_show_speed);
        auto tc = json_get_string(o, "tray_click_action", "toggle");
        p.tray_click_action = (tc == "toggle" || tc == "show" || tc == "toggle_proxy") ? std::move(tc) : std::string("toggle");
        p.tun_elevate_persistent = json_get_bool(o, "tun_elevate_persistent", p.tun_elevate_persistent);
        return p;
    }
}
