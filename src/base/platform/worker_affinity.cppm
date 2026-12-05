export module platform.worker_affinity;
import std;

export namespace platform {
    // Parse Linux kernel CPU list strings such as "0-11" or "0,2,4-7,10\n".
    // Returns a sorted, deduplicated vector of CPU IDs, or empty on empty/malformed input.
    [[nodiscard]] inline auto parse_cpu_list(std::string_view text, unsigned max_cpu_id = 65535) -> std::vector<unsigned> {
        constexpr std::size_t kMaxEntries = 65536;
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
                if (!cpu || *cpu > max_cpu_id || out.size() >= kMaxEntries) return {};
                out.push_back(*cpu);
            } else {
                if (token.find('-', dash + 1) != std::string_view::npos) return {};
                auto lo = parse_u32(trim(token.substr(0, dash)));
                auto hi = parse_u32(trim(token.substr(dash + 1)));
                if (!lo || !hi || *lo > *hi || *hi > max_cpu_id) return {};
                auto const span = static_cast<std::uint64_t>(*hi) - static_cast<std::uint64_t>(*lo) + 1u;
                if (span > kMaxEntries - out.size()) return {};
                out.reserve(out.size() + static_cast<std::size_t>(span));
                for (unsigned cpu = *lo;; ++cpu) {
                    out.push_back(cpu);
                    if (cpu == *hi) break;
                }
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
    // second SMT sibling of every physical core, etc. Optional core_rotation rotates
    // physical-core groups before emitting SMT rounds so strict pinning never picks a
    // secondary sibling while another physical core remains available.
    [[nodiscard]] inline auto order_physical_cores_first(
        std::span<unsigned const> cpus,
        std::span<unsigned const> primary_siblings,
        std::size_t core_rotation = 0) -> std::vector<unsigned> {
        if (cpus.empty()) return {};
        if (primary_siblings.size() != cpus.size()) {
            std::vector<unsigned> fallback(cpus.begin(), cpus.end());
            auto const shift = core_rotation % fallback.size();
            std::rotate(fallback.begin(), fallback.begin() + static_cast<std::ptrdiff_t>(shift), fallback.end());
            return fallback;
        }
        struct Group {
            unsigned primary;
            std::vector<unsigned> members;
        };
        std::vector<Group> groups;
        for (std::size_t i = 0; i < cpus.size(); ++i) {
            unsigned const cpu = cpus[i];
            unsigned const key = primary_siblings[i];
            auto it = std::ranges::find(groups, key, [](auto const& x) noexcept { return x.primary; });
            if (it == groups.end()) {
                groups.push_back({key, {cpu}});
            } else {
                it->members.push_back(cpu);
            }
        }
        std::ranges::sort(groups, {}, [](auto const& x) noexcept { return x.primary; });
        std::size_t max_depth = 0;
        for (auto& g : groups) {
            std::ranges::sort(g.members);
            max_depth = std::max(max_depth, g.members.size());
        }
        if (core_rotation && !groups.empty()) {
            auto const shift = core_rotation % groups.size();
            std::rotate(groups.begin(), groups.begin() + static_cast<std::ptrdiff_t>(shift), groups.end());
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

    [[nodiscard]] inline auto select_strict_cpu(
        std::span<unsigned const> allowed,
        std::span<unsigned const> allowed_primary,
        std::size_t worker_index,
        std::size_t worker_count,
        std::size_t salt) -> std::optional<unsigned> {
        auto ordered = order_physical_cores_first(allowed, allowed_primary, salt * worker_count);
        if (ordered.empty()) return std::nullopt;
        return ordered[worker_index % ordered.size()];
    }

#if defined(__linux__)
    auto apply_worker_affinity(std::size_t worker_index, std::size_t worker_count) noexcept -> void;
    // Returns the count of inherited P-cores on hybrid Linux CPUs (0 on homogeneous CPUs).
    [[nodiscard]] auto detect_pcore_parallelism() noexcept -> unsigned;
#else
    inline auto apply_worker_affinity(std::size_t, std::size_t) noexcept -> void {}
    [[nodiscard]] inline auto detect_pcore_parallelism() noexcept -> unsigned { return 0; }
#endif
}
