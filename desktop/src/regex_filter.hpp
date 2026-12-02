#pragma once

#include <string>

namespace desktop {
    struct CompiledFilterPattern;

    // Out-of-line ECMAScript case-insensitive regex matcher compiled without `import std;`
    // to avoid GCC 15's libstdc++ <regex> friend-visibility bug across the `std` module BMI.
    struct FilterMatcher {
        CompiledFilterPattern* impl = nullptr;

        explicit FilterMatcher(std::string const& pattern) noexcept;
        ~FilterMatcher();

        FilterMatcher(FilterMatcher const&) = delete;
        auto operator=(FilterMatcher const&) -> FilterMatcher& = delete;

        [[nodiscard]] auto valid() const noexcept -> bool { return impl != nullptr; }
        [[nodiscard]] auto matches(std::string const& text) const noexcept -> bool;
    };
}
