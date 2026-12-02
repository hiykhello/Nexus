export module platform.worker_affinity;
import std;

export namespace platform {
    // Parse Linux kernel CPU list strings such as "0-11" or "0,2,4-7,10\n".
    // Returns a sorted, deduplicated vector of CPU IDs, or empty on empty/malformed input.
    [[nodiscard]] inline auto parse_cpu_list(std::string_view text) -> std::vector<unsigned> {
        constexpr unsigned kMaxCpuId = 4095;
        auto trim = [](std::string_view s) noexcept -> std::string_view {
            auto ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
            while (!s.empty() && ws(s.front())) s.remove_prefix(1);
            while (!s.empty() && ws(s.back())) s.remove_suffix(1);
            return s;
        };
        auto parse_u32 = [](std::string_view token) noexcept -> std::optional<unsigned> {
            if (token.empty()) return std::nullopt;
            unsigned value = 0;
            auto const* begin = token.data();
            auto const* end = token.data() + token.size();
            auto [ptr, ec] = std::from_chars(begin, end, value);
            if (ec != std::errc{} || ptr != end) return std::nullopt;
            return value;
        };

        text = trim(text);
        if (text.empty()) return {};

        std::vector<unsigned> out;
        std::size_t pos = 0;
        while (pos <= text.size()) {
            auto const comma = text.find(',', pos);
            auto const token = trim(comma == std::string_view::npos
                ? text.substr(pos)
                : text.substr(pos, comma - pos));
            if (token.empty()) return {};

            auto const dash = token.find('-');
            if (dash == std::string_view::npos) {
                auto cpu = parse_u32(token);
                if (!cpu || *cpu > kMaxCpuId) return {};
                out.push_back(*cpu);
            } else {
                if (token.find('-', dash + 1) != std::string_view::npos) return {};
                auto lo = parse_u32(trim(token.substr(0, dash)));
                auto hi = parse_u32(trim(token.substr(dash + 1)));
                if (!lo || !hi || *lo > *hi || *hi > kMaxCpuId) return {};
                out.reserve(out.size() + static_cast<std::size_t>(*hi - *lo + 1));
                for (unsigned cpu = *lo; cpu <= *hi; ++cpu) out.push_back(cpu);
            }
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
        std::ranges::sort(out);
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    }

    // Order CPUs physical-core-first given a parallel primary-sibling ID for each CPU
    // (e.g. lowest CPU ID in each CPU's SMT thread_siblings_list).
    // Round 0 yields the first logical CPU of every physical core; Round 1 yields the
    // second SMT sibling of every physical core, etc.
    [[nodiscard]] inline auto order_physical_cores_first(
        std::span<unsigned const> cpus,
        std::span<unsigned const> primary_siblings) -> std::vector<unsigned> {
        if (cpus.empty()) return {};
        if (primary_siblings.size() != cpus.size()) {
            return {cpus.begin(), cpus.end()};
        }
        struct Group {
            unsigned primary;
            std::vector<unsigned> members;
        };
        std::vector<Group> groups;
        for (std::size_t i = 0; i < cpus.size(); ++i) {
            unsigned const cpu = cpus[i];
            unsigned const key = primary_siblings[i];
            auto it = std::ranges::find(groups, key, &Group::primary);
            if (it == groups.end()) {
                groups.push_back({key, {cpu}});
            } else {
                it->members.push_back(cpu);
            }
        }
        std::ranges::sort(groups, {}, &Group::primary);
        std::size_t max_depth = 0;
        for (auto& g : groups) {
            std::ranges::sort(g.members);
            max_depth = std::max(max_depth, g.members.size());
        }
        std::vector<unsigned> ordered;
        ordered.reserve(cpus.size());
        for (std::size_t depth = 0; depth < max_depth; ++depth) {
            for (auto const& g : groups) {
                if (depth < g.members.size()) ordered.push_back(g.members[depth]);
            }
        }
        return ordered;
    }

#if defined(__linux__)
    auto apply_worker_affinity(std::size_t worker_index, std::size_t worker_count) noexcept -> void;
#else
    inline auto apply_worker_affinity(std::size_t, std::size_t) noexcept -> void {}
#endif
}
