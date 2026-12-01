module desktop.telemetry_store;

import std;

namespace desktop {
    auto prune_telemetry_entries(TelemetryStoreData& data, std::unordered_set<std::string> const& live_profile_ids) -> std::size_t {
        std::size_t before = data.entries.size();
        std::erase_if(data.entries, [&](ProfileTelemetryEntry const& e) {
            return !live_profile_ids.contains(e.profile_id);
        });
        if (!data.active_profile_id.empty() && !live_profile_ids.contains(data.active_profile_id)) {
            data.active_profile_id.clear();
        }
        return before - data.entries.size();
    }
}
