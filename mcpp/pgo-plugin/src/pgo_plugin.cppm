export module nexus.mplugin.pgo;

import std;
import mcpp;

export namespace nexus::mplugin::pgo {

struct Options {
    bool link = false;
    bool warn_non_clang = false;
};

inline auto normalize_slashes(std::string_view raw) -> std::string {
    std::string out(raw);
    for (char& c : out) {
        if (c == '\\') c = '/';
    }
    return out;
}

inline auto apply(Options const& opts = {}) -> int {
    mcpp::rerun_if_env_changed("NEXUS_PGO_GENERATE");
    mcpp::rerun_if_env_changed("NEXUS_PGO_USE");

    std::string_view gen = mcpp::env_or("NEXUS_PGO_GENERATE");
    std::string_view use = mcpp::env_or("NEXUS_PGO_USE");
    if (gen.empty() && use.empty()) return 0;

    if (!gen.empty() && !use.empty()) {
        std::println("nexus.mplugin.pgo: NEXUS_PGO_GENERATE and NEXUS_PGO_USE are mutually exclusive");
        return 1;
    }

    std::string_view cc = mcpp::compiler();
    if (!cc.empty() && cc != "clang") {
        if (opts.warn_non_clang) {
            mcpp::warning("NEXUS_PGO_* flags require a clang toolchain; skipping PGO instrumentation");
        }
        return 0;
    }

    if (!gen.empty()) {
        std::string const flag = "-fprofile-generate=" + normalize_slashes(gen);
        mcpp::cxxflag(flag.c_str());
        mcpp::cxxflag("-fprofile-update=atomic");
        mcpp::cflag(flag.c_str());
        mcpp::cflag("-fprofile-update=atomic");
        if (opts.link) mcpp::link_flag(flag.c_str());
        return 0;
    }

    std::string const flag = "-fprofile-use=" + normalize_slashes(use);
    mcpp::cxxflag(flag.c_str());
    mcpp::cxxflag("-Wno-profile-instr-out-of-date");
    mcpp::cxxflag("-Wno-profile-instr-unprofiled");
    mcpp::cflag(flag.c_str());
    mcpp::cflag("-Wno-profile-instr-out-of-date");
    mcpp::cflag("-Wno-profile-instr-unprofiled");
    if (opts.link) mcpp::link_flag(flag.c_str());
    return 0;
}

}  // namespace nexus::mplugin::pgo
