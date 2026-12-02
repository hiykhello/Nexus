#include "regex_filter.hpp"

#include <regex>

namespace desktop {
    struct CompiledFilterPattern {
        std::regex re;

        explicit CompiledFilterPattern(std::string const& pattern)
            : re(pattern, std::regex::ECMAScript | std::regex::icase) {}
    };

    FilterMatcher::FilterMatcher(std::string const& pattern) noexcept {
        if (pattern.empty()) return;
        try {
            impl = new CompiledFilterPattern(pattern);
        } catch (...) {
            impl = nullptr;
        }
    }

    FilterMatcher::~FilterMatcher() {
        delete impl;
    }

    auto FilterMatcher::matches(std::string const& text) const noexcept -> bool {
        if (!impl) return false;
        try {
            return std::regex_search(text, impl->re);
        } catch (...) {
            return false;
        }
    }
}
