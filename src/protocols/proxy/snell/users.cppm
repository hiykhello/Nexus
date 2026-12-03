export module snell.users;
import std;
import crypto;
import snell.record;

export namespace snell {
    struct SnellUser {
        std::string name;
        Bytes userkey;
    };

    struct UserMatch {
        std::size_t index = 0;
        std::string_view name;
    };

    enum class UserTableError {
        no_users,
        empty_userkey,
        userkey_too_long,
        duplicate_userkey,
    };

    // Constant-time multi-user credential table for Snell v5/v6 servers.
    // Each userkey is stored length-prefixed and zero-padded to 256 bytes so
    // lookups compare fixed-size buffers across every entry without early exit.
    class UserTable {
        struct Entry {
            std::string name;
            std::array<std::uint8_t, 256> padded{};
            Entry() = default;
            ~Entry() { crypto::cleanse(padded); }
            Entry(Entry const&) = delete;
            auto operator=(Entry const&) -> Entry& = delete;
            Entry(Entry&& other) noexcept : name(std::move(other.name)), padded(other.padded) {
                crypto::cleanse(other.padded);
            }
            auto operator=(Entry&& other) noexcept -> Entry& {
                if (this != &other) {
                    crypto::cleanse(padded);
                    name = std::move(other.name);
                    padded = other.padded;
                    crypto::cleanse(other.padded);
                }
                return *this;
            }
        };

        std::vector<Entry> entries_;
        explicit UserTable(std::vector<Entry> entries) noexcept : entries_(std::move(entries)) {}

    public:
        UserTable() = default;
        ~UserTable() = default;
        UserTable(UserTable const&) = delete;
        auto operator=(UserTable const&) -> UserTable& = delete;
        UserTable(UserTable&&) noexcept = default;
        auto operator=(UserTable&&) noexcept -> UserTable& = default;

        [[nodiscard]] static auto create(std::span<SnellUser const> users)
            -> std::expected<UserTable, UserTableError> {
            if (users.empty()) return std::unexpected(UserTableError::no_users);
            std::vector<Entry> entries;
            entries.reserve(users.size());
            for (auto const& user : users) {
                if (user.userkey.empty()) return std::unexpected(UserTableError::empty_userkey);
                if (user.userkey.size() > 255) return std::unexpected(UserTableError::userkey_too_long);
                Entry entry;
                entry.name = user.name;
                entry.padded[0] = static_cast<std::uint8_t>(user.userkey.size());
                std::ranges::copy(user.userkey, entry.padded.begin() + 1);
                for (auto const& existing : entries) {
                    if (crypto::constant_time_equal(existing.padded, entry.padded))
                        return std::unexpected(UserTableError::duplicate_userkey);
                }
                entries.push_back(std::move(entry));
            }
            return UserTable(std::move(entries));
        }

        [[nodiscard]] static auto create_owning(std::vector<SnellUser> users)
            -> std::expected<UserTable, UserTableError> {
            struct CleanseInput {
                std::vector<SnellUser>& list;
                ~CleanseInput() {
                    for (auto& user : list) crypto::cleanse(user.userkey);
                }
            } cleanse{users};
            return create(std::span<SnellUser const>(users));
        }

        [[nodiscard]] auto empty() const noexcept -> bool { return entries_.empty(); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }

        [[nodiscard]] auto user_name(std::size_t index) const noexcept -> std::string_view {
            return index < entries_.size() ? std::string_view(entries_[index].name) : std::string_view{};
        }

        [[nodiscard]] auto authenticate(View candidate) const noexcept -> std::optional<UserMatch> {
            if (entries_.empty() || candidate.size() > 255) return std::nullopt;
            std::array<std::uint8_t, 256> probe{};
            struct CleanseProbe {
                std::array<std::uint8_t, 256>& buffer;
                ~CleanseProbe() { crypto::cleanse(buffer); }
            } cleanse{probe};
            probe[0] = static_cast<std::uint8_t>(candidate.size());
            std::ranges::copy(candidate, probe.begin() + 1);

            std::size_t matched_index = 0;
            std::size_t found = 0;
            for (std::size_t i = 0; i < entries_.size(); ++i) {
                std::size_t const eq = crypto::constant_time_equal(entries_[i].padded, probe) ? 1u : 0u;
                std::size_t const mask = std::size_t{0} - eq;
                found |= eq;
                matched_index = (matched_index & ~mask) | (i & mask);
            }
            if (!found) return std::nullopt;
            return UserMatch{matched_index, entries_[matched_index].name};
        }
    };
}
