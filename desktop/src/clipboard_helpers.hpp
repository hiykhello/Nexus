// Cross-platform clipboard read/write helpers included by desktop/src/main_helpers.hpp.
#pragma once

namespace desktop_ui_helpers {
    inline auto copy_text_to_clipboard(std::string const& text) -> bool {
        return desktop::os::copy_text_to_clipboard(text);
    }

    inline auto read_text_from_clipboard() -> std::string {
        return desktop::os::read_text_from_clipboard();
    }
}
