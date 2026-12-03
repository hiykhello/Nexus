// Pure (Slint-free) RAII temp-file / staging-dir guards, import cancellation token, and KDL staging retention helpers.
#pragma once

namespace desktop_ui_helpers {
    inline auto wipe_and_remove_private_file(std::filesystem::path const& path) noexcept -> void {
        if (path.empty()) return;
        try {
            std::error_code ec;
            auto st = std::filesystem::symlink_status(path, ec);
            if (!ec && std::filesystem::is_regular_file(st) && !std::filesystem::is_symlink(st)) {
                auto sz = std::filesystem::file_size(path, ec);
                if (!ec && sz > 0 && sz <= 16ULL * 1024ULL * 1024ULL) {
                    if (std::ofstream out(path, std::ios::binary | std::ios::in | std::ios::out); out) {
                        std::string zeros(static_cast<std::size_t>(std::min<std::uintmax_t>(sz, 4096)), '\0');
                        for (std::uintmax_t rem = sz; rem > 0;) {
                            auto chunk = static_cast<std::streamsize>(std::min<std::uintmax_t>(rem, zeros.size()));
                            out.write(zeros.data(), chunk);
                            rem -= static_cast<std::uintmax_t>(chunk);
                        }
                        out.flush();
                    }
                }
            }
            std::filesystem::remove(path, ec);
        } catch (...) {
        }
    }

    // Owns a temporary file ONLY after exclusive private creation (O_EXCL / CREATE_NEW) succeeds.
    // Cleanup never touches or deletes a path that creation refused to create.
    struct ScopedTempFile {
        std::filesystem::path path;
        bool ok = false;

        ScopedTempFile() = default;
        ScopedTempFile(ScopedTempFile const&) = delete;
        auto operator=(ScopedTempFile const&) -> ScopedTempFile& = delete;
        ScopedTempFile(ScopedTempFile&& o) noexcept
            : path(std::move(o.path)), ok(std::exchange(o.ok, false)) {
            o.path.clear();
        }
        auto operator=(ScopedTempFile&& o) noexcept -> ScopedTempFile& {
            if (this != &o) {
                wipe_and_remove();
                path = std::move(o.path);
                ok = std::exchange(o.ok, false);
                o.path.clear();
            }
            return *this;
        }
        ~ScopedTempFile() { wipe_and_remove(); }

        [[nodiscard]] auto create_private_exclusive(std::filesystem::path candidate, std::string_view content) -> bool {
            wipe_and_remove();
            if (candidate.empty()) return false;
            if (!desktop::write_private_file_exclusive(candidate, content)) return false;
            path = std::move(candidate);
            ok = true;
            return true;
        }

        auto wipe_and_remove() noexcept -> void {
            if (!ok || path.empty()) {
                path.clear();
                ok = false;
                return;
            }
            wipe_and_remove_private_file(path);
            path.clear();
            ok = false;
        }
    };

    struct ScopedPrivateDir {
        std::filesystem::path path;
        bool committed = false;

        ScopedPrivateDir() = default;
        explicit ScopedPrivateDir(std::filesystem::path p) : path(std::move(p)) {}
        ScopedPrivateDir(ScopedPrivateDir const&) = delete;
        auto operator=(ScopedPrivateDir const&) -> ScopedPrivateDir& = delete;
        ~ScopedPrivateDir() { cleanup(); }

        auto commit() noexcept -> void { committed = true; }
        auto cleanup() noexcept -> void {
            if (committed || path.empty()) return;
            desktop::wipe_and_remove_private_dir(path);
            path.clear();
        }
    };

    // Monotonically increasing cancellation generation for async UI imports (invalidated on modal dismissal/tab switch).
    struct ImportCancellationToken {
        std::atomic<std::uint64_t> generation{0};

        [[nodiscard]] auto begin() noexcept -> std::uint64_t {
            return generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        }

        auto invalidate() noexcept -> std::uint64_t {
            return generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        }

        [[nodiscard]] auto is_current(std::uint64_t token) const noexcept -> bool {
            return token != 0 && generation.load(std::memory_order_acquire) == token;
        }
    };

    inline auto append_utf8_scalar(std::string& out, char32_t cp) -> void {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    inline auto extract_kdl_quoted_strings(std::string_view kdl) -> std::vector<std::string> {
        std::vector<std::string> out;
        std::size_t i = 0;
        while (i < kdl.size()) {
            if (kdl[i] == '/' && i + 1 < kdl.size() && kdl[i + 1] == '/') {
                auto nl = kdl.find('\n', i + 2);
                i = (nl == std::string_view::npos) ? kdl.size() : (nl + 1);
                continue;
            }
            if (kdl[i] == '#' && i + 1 < kdl.size()) {
                std::size_t hashes = 0;
                while (i + hashes < kdl.size() && kdl[i + hashes] == '#') ++hashes;
                if (i + hashes < kdl.size() && kdl[i + hashes] == '"') {
                    std::size_t start = i + hashes + 1;
                    std::string end_delim(1, '"');
                    end_delim.append(hashes, '#');
                    auto end_pos = kdl.find(end_delim, start);
                    if (end_pos == std::string_view::npos) break;
                    out.emplace_back(kdl.substr(start, end_pos - start));
                    i = end_pos + end_delim.size();
                    continue;
                }
            }
            if (kdl[i] != '"') {
                ++i;
                continue;
            }
            ++i;
            std::string val;
            bool closed = false;
            while (i < kdl.size()) {
                char c = kdl[i++];
                if (c == '"') {
                    closed = true;
                    break;
                }
                if (c != '\\') {
                    val.push_back(c);
                    continue;
                }
                if (i >= kdl.size()) break;
                char esc = kdl[i++];
                switch (esc) {
                case '\\': val.push_back('\\'); break;
                case '"': val.push_back('"'); break;
                case '/': val.push_back('/'); break;
                case 'n': val.push_back('\n'); break;
                case 'r': val.push_back('\r'); break;
                case 't': val.push_back('\t'); break;
                case 'b': val.push_back('\b'); break;
                case 'f': val.push_back('\f'); break;
                case 'u':
                    if (i < kdl.size() && kdl[i] == '{') {
                        auto close = kdl.find('}', i + 1);
                        if (close != std::string_view::npos && close > i + 1 && close - (i + 1) <= 6) {
                            std::uint32_t cp = 0;
                            auto hex = kdl.substr(i + 1, close - (i + 1));
                            auto [p, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), cp, 16);
                            if (ec == std::errc{} && p == hex.data() + hex.size() && cp <= 0x10FFFFu) {
                                append_utf8_scalar(val, static_cast<char32_t>(cp));
                            }
                            i = close + 1;
                        }
                    }
                    break;
                default:
                    val.push_back(esc);
                    break;
                }
            }
            if (closed) out.push_back(std::move(val));
        }
        return out;
    }

    inline auto path_from_utf8_sv(std::string_view sv) -> std::filesystem::path {
        return std::filesystem::path(std::u8string_view(
            reinterpret_cast<char8_t const*>(sv.data()), sv.size()));
    }

    inline auto paths_refer_to_same_file(std::filesystem::path const& staged_file, std::filesystem::path const& candidate) -> bool {
        std::error_code ec;
        if (std::filesystem::equivalent(staged_file, candidate, ec) && !ec) return true;
        ec.clear();
        auto a = std::filesystem::weakly_canonical(staged_file, ec);
        if (ec) return false;
        auto b = std::filesystem::weakly_canonical(candidate, ec);
        return !ec && a == b;
    }

    // Retains staged files ONLY when committed custom_kdl outbounds reference paths inside staged.path.
    // Deletes the entire staging directory for structured-only (kind == "protocol") or unreferenced commits,
    // and prunes any unreferenced sibling files in mixed commits. Returns true iff staged directory is retained.
    inline auto finalize_ovpn_staging_dir(
        ScopedPrivateDir& staged,
        std::span<desktop::OutboundItem const> committed_items) -> bool {
        if (staged.path.empty()) return false;

        std::vector<std::filesystem::path> kdl_paths;
        for (auto const& ob : committed_items) {
            if (ob.kind != "custom_kdl" || ob.custom_kdl.empty()) continue;
            for (auto const& literal : extract_kdl_quoted_strings(ob.custom_kdl)) {
                if (literal.empty() || literal.find('\0') != std::string::npos) continue;
                if (!literal.contains('/') && !literal.contains('\\')) continue;
                kdl_paths.push_back(path_from_utf8_sv(literal));
            }
        }
        if (kdl_paths.empty()) {
            staged.cleanup();
            return false;
        }

        std::error_code ec;
        auto dir_st = std::filesystem::symlink_status(staged.path, ec);
        if (ec || !std::filesystem::is_directory(dir_st) || std::filesystem::is_symlink(dir_st)) {
            staged.cleanup();
            return false;
        }

        std::vector<std::filesystem::path> staged_files;
        std::vector<std::filesystem::path> subdirs;
        for (auto const& entry : std::filesystem::recursive_directory_iterator(staged.path, ec)) {
            if (ec) break;
            std::error_code sec;
            auto est = std::filesystem::symlink_status(entry.path(), sec);
            if (sec || std::filesystem::is_symlink(est)) continue;
            if (std::filesystem::is_regular_file(est)) staged_files.push_back(entry.path());
            else if (std::filesystem::is_directory(est)) subdirs.push_back(entry.path());
        }

        std::vector<std::filesystem::path> unreferenced;
        std::size_t referenced_count = 0;
        for (auto const& f : staged_files) {
            bool used = std::ranges::any_of(kdl_paths, [&](auto const& cand) {
                return paths_refer_to_same_file(f, cand);
            });
            if (used) ++referenced_count;
            else unreferenced.push_back(f);
        }

        if (referenced_count == 0) {
            staged.cleanup();
            return false;
        }

        for (auto const& u : unreferenced) wipe_and_remove_private_file(u);
        std::ranges::sort(subdirs, [](auto const& a, auto const& b) { return a.native().size() > b.native().size(); });
        for (auto const& d : subdirs) {
            std::error_code rec;
            if (std::filesystem::is_empty(d, rec) && !rec) std::filesystem::remove(d, rec);
        }
        staged.commit();
        return true;
    }
}
