#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
import std;
import state;
import state.maintenance;

using namespace std::chrono_literals;

namespace {
    namespace fs = std::filesystem;
    using state::CommitState;
    using state::Stage;
    const state::SnapshotSpec spec{"value.state", ".value.next"};

    auto check(bool condition, std::string_view what) -> void {
        if (!condition) {
            std::cerr << "FAIL " << what << '\n';
            std::exit(1);
        }
    }

    class Temporary {
        fs::path path_;
    public:
        Temporary() {
            char path[] = "/tmp/nexus-state-unit.XXXXXX";
            auto created = ::mkdtemp(path);
            check(created != nullptr, "create temporary state directory");
            path_ = created;
        }
        ~Temporary() {
            std::error_code ignored;
            fs::remove_all(path_, ignored);
        }
        auto path(this Temporary const& self) -> fs::path const& { return self.path_; }
    };

    auto bytes(std::string_view text) -> state::Bytes {
        auto view = std::as_bytes(std::span(text));
        return {view.begin(), view.end()};
    }

    auto instance(fs::path const& path) -> state::InstanceLock {
        auto opened = state::InstanceLock::open(path);
        check(opened.has_value(), "open instance");
        return std::move(*opened);
    }

    auto revision(std::string_view value) -> std::uint64_t {
        std::uint64_t number;
        auto result = std::from_chars(value.data(), value.data() + value.size(), number);
        check(result.ec == std::errc{} && result.ptr == value.end(), "revision is numeric");
        return number;
    }

    auto envelope() -> void {
        auto payload = bytes("payload");
        state::EnvelopeHeader header{.payload_bytes=7, .revision=0x0123456789abcdef, .clear_epoch=99};
        state::Fingerprint fingerprint{std::byte{0x42}};
        auto encoded = state::encode_header(header, payload, fingerprint);
        check(encoded && encoded->size() == 72 &&
              (*encoded)[6] == static_cast<std::byte>(state::current_schema_version) &&
              (*encoded)[8] == std::byte{1} && (*encoded)[16] == std::byte{7} &&
              (*encoded)[24] == std::byte{0xef} && (*encoded)[31] == std::byte{1} &&
              (*encoded)[32] == std::byte{99}, "fixed 72-byte little endian header");
        auto decoded = state::decode_header(*encoded, {});
        check(decoded && decoded->payload_bytes == 7 && decoded->revision == header.revision &&
              decoded->clear_epoch == 99 && state::verify_payload(*encoded, *decoded, payload, fingerprint),
              "verify BLAKE3 envelope");
        auto corrupted = *encoded;
        corrupted[28] ^= std::byte{1};
        auto changed = state::decode_header(corrupted, {});
        check(changed && !state::verify_payload(corrupted, *changed, payload, fingerprint),
              "metadata covered by BLAKE3");
        check(!state::verify_payload(*encoded, *decoded, payload), "semantic fingerprint participates in hash");

        // Streaming PayloadVerifier: chunked valid, tampered byte, truncated, overflow.
        auto v_ok = state::PayloadVerifier::begin(*encoded, *decoded, fingerprint);
        check(v_ok.has_value(), "begin streaming PayloadVerifier");
        if (v_ok) {
            v_ok->update(std::span(payload).first(3));
            v_ok->update(std::span(payload).subspan(3));
            check(v_ok->finish().has_value(), "streaming PayloadVerifier matches split chunks");
        }
        auto v_short = state::PayloadVerifier::begin(*encoded, *decoded, fingerprint);
        if (v_short) {
            v_short->update(std::span(payload).first(6));
            auto sr = v_short->finish();
            check(!sr && sr.error().stage == Stage::format, "streaming PayloadVerifier rejects truncated stream");
        }
        auto v_over = state::PayloadVerifier::begin(*encoded, *decoded, fingerprint);
        if (v_over) {
            v_over->update(payload);
            v_over->update(std::span(payload).first(1));
            auto ov = v_over->finish();
            check(!ov && ov.error().stage == Stage::format, "streaming PayloadVerifier rejects overflowing stream");
        }

        auto tampered = payload;
        tampered.back() ^= std::byte{1};
        auto v_bad = state::PayloadVerifier::begin(*encoded, *decoded, fingerprint);
        if (v_bad) {
            v_bad->update(tampered);
            auto br = v_bad->finish();
            check(!br && br.error().stage == Stage::checksum, "streaming PayloadVerifier detects checksum mismatch");
        }
        auto mismatch = state::verify_payload(*encoded, *decoded, tampered, fingerprint);
        check(!mismatch && mismatch.error().stage == Stage::checksum, "payload tampering detected");
        (*encoded)[6] = static_cast<std::byte>(state::current_schema_version + 1);
        auto unknown = state::decode_header(*encoded, {});
        check(!unknown && unknown.error().stage == Stage::version, "unknown version reported explicitly");
        (*encoded)[6] = static_cast<std::byte>(state::current_schema_version);
        for (std::size_t r = 10; r < 16; ++r) {
            auto bad_res = *encoded;
            bad_res[r] = std::byte{1};
            check(!state::decode_header(bad_res, {}), "nonzero reserved header byte rejected");
        }
        // 64-bit payload_bytes > UINT32_MAX decodes cleanly with matching max_payload.
        auto wide = *encoded;
        std::uint64_t big_sz = (1ull << 32) + 77ull;
        for (std::size_t i = 0; i < 8; ++i) wide[16 + i] = static_cast<std::byte>((big_sz >> (i * 8)) & 0xffu);
        auto big_dec = state::decode_header(wide, {.max_payload = big_sz});
        check(big_dec && big_dec->payload_bytes == big_sz, "64-bit payload_bytes > UINT32_MAX decoded");
    }

    auto locks() -> void {
        Temporary root;
        auto path = root.path() / "instance";
        fs::create_directory(path);
        fs::permissions(path, fs::perms::owner_all);
        {
            auto first = instance(path);
            auto second = state::InstanceLock::open(path);
            check(!second && second.error().stage == Stage::lock, "second owner cannot lock");
        }
        auto lock = path / "instance.lock";
        check(fs::exists(lock) && fs::status(lock).permissions() ==
              (fs::perms::owner_read | fs::perms::owner_write), "stable lock remains private");
        auto link = root.path() / "alias";
        fs::create_directory_symlink(path, link);
        check(!state::InstanceLock::open(link / "."), "reject symlink in directory path");
        fs::permissions(path, fs::perms::owner_all | fs::perms::group_read);
        check(!state::InstanceLock::open(path), "reject directory mode other than 0700");
        fs::permissions(path, fs::perms::owner_all);
        auto alias = root.path() / "lock-link";
        fs::create_hard_link(lock, alias);
        check(!state::InstanceLock::open(path), "reject lock with more than one link");
        fs::remove(alias);
        fs::rename(lock, alias);
        fs::create_symlink(alias, lock);
        check(!state::InstanceLock::open(path), "reject symlink at lock filename");
    }

    auto snapshot() -> void {
        Temporary root;
        auto locked = instance(root.path());
        auto empty = state::load_snapshot(locked, spec);
        check(empty && !*empty, "missing snapshot is optional");
        auto committed = state::commit_snapshot(locked, spec, 1, 3, bytes("initial"));
        check(committed && committed->state == CommitState::committed && !committed->error, "initial durable commit");
        auto loaded = state::load_snapshot(locked, spec);
        check(loaded && *loaded && (**loaded).header.revision == 1 && (**loaded).header.clear_epoch == 3 &&
              (**loaded).payload == bytes("initial"), "load envelope round trip");
        auto repeated = state::commit_snapshot(locked, spec, 1, 3, bytes("duplicate revision"));
        check(!repeated && repeated.error().stage == Stage::revision, "reject nonincreasing revision");
        auto stale = state::commit_snapshot(locked, spec, 2, 2, bytes("lower epoch"));
        check(!stale && stale.error().stage == Stage::stale_epoch, "on-disk epoch cannot regress");
        auto alias = root.path() / "alias";
        fs::create_hard_link(root.path() / spec.name, alias);
        auto linked = state::load_snapshot(locked, spec);
        check(!linked && linked.error().stage == Stage::open, "snapshot rejects multiple hardlinks");
        fs::remove(alias);
        fs::create_directory(root.path() / spec.staging_name);
        auto cleanup = state::commit_snapshot(locked, spec, 2, 3, bytes("next"));
        check(!cleanup && cleanup.error().stage == Stage::remove_stage && cleanup.error().os.value() != 0 &&
              !cleanup.error().replaced, "report actual unlink failure before replacing current file");
        fs::remove(root.path() / spec.staging_name);

        auto current = root.path() / spec.name;
        {
            std::fstream corrupt(current, std::ios::binary | std::ios::in | std::ios::out);
            corrupt.seekp(state::header_bytes);
            corrupt.put('X');
        }
        auto preserved = state::load_snapshot(locked, spec);
        check(!preserved && preserved.error().stage == Stage::checksum && fs::exists(current),
              "preserve damaged authority file by default");
        check(!state::commit_snapshot(locked, spec, 2, 4, bytes("new")), "damaged authority cannot be overwritten");
        auto isolated = state::load_snapshot(locked, spec, state::DamagePolicy::isolate);
        check(!isolated && isolated.error().stage == Stage::checksum && isolated.error().replaced &&
              !fs::exists(current), "explicitly isolate damaged file but keep failure visible");
        check(std::ranges::any_of(fs::directory_iterator(root.path()), [&](auto const& entry) {
            return entry.path().filename().string().starts_with(spec.name + ".corrupt.");
        }), "retain quarantined bytes");
        auto newer = spec;
        newer.envelope.schema_version = state::current_schema_version + 1;
        check(state::commit_snapshot(locked, newer, 3, 4, bytes("v2")).has_value(), "write new schema fixture");
        auto old = state::load_snapshot(locked, spec, state::DamagePolicy::isolate);
        check(!old && old.error().stage == Stage::version && !old.error().replaced && fs::exists(current),
              "preserve unknown authority schema even with isolation requested");
        auto cache = spec;
        cache.name = "cache";
        cache.envelope.tier = state::Tier::cache;
        newer = cache;
        newer.envelope.schema_version = state::current_schema_version + 1;
        check(state::commit_snapshot(locked, newer, 1, 0, bytes("cache-v2")).has_value(), "write cache schema fixture");
        auto old_cache = state::load_snapshot(locked, cache, state::DamagePolicy::isolate);
        check(!old_cache && old_cache.error().stage == Stage::version && old_cache.error().replaced &&
              !fs::exists(root.path() / cache.name), "isolate unknown cache schema for cold start");

        // Confirm legacy NXSEL1 payload is rejected even inside a valid NXST01 envelope, while NXSEL2 succeeds.
        const state::SnapshotSpec sel_spec{"selectors.state", ".selectors.next",
            {.max_payload = 16u * 1024u * 1024u, .fingerprint = {std::byte{'S'}, std::byte{'E'}, std::byte{'L'}}}};
        check(state::commit_snapshot(locked, sel_spec, 1, 0, bytes(std::string_view("NXSEL1\x01\x06manual\x06direct", 21))).has_value(),
              "write NXST01-wrapped legacy NXSEL1 fixture");
        check(state::inspect_selectors(root.path()).health == "damaged",
              "inspect_selectors explicitly rejects NXST01-wrapped legacy NXSEL1");
        check(state::commit_snapshot(locked, sel_spec, 2, 0, bytes(std::string_view("NXSEL2\x01\x00\x06manual\x06direct", 22))).has_value(),
              "write NXST01-wrapped NXSEL2 fixture");
        auto sel_info = state::inspect_selectors(root.path());
        check(sel_info.health == "ok" && sel_info.entries == 1,
              "inspect_selectors accepts NXST01-wrapped NXSEL2 with exact entry count");
    }
}

auto main(int argc, char** argv) -> int {
    if (argc == 1) {
        envelope();
        locks();
        snapshot();
        std::println("PASS envelope, instance locks, durable snapshots, isolation and unlink errors");
        return 0;
    }
    check(argc >= 3, "expected mode and directory");
    auto mode = std::string_view(argv[1]);
    auto path = fs::path(argv[2]);
    auto locked = instance(path);
    if (mode == "write") {
        check(argc == 5, "write requires revision and value");
        auto result = state::commit_snapshot(locked, spec, revision(argv[3]), 0, bytes(argv[4]));
        if (!result) {
            auto const& error = result.error();
            std::println("{} os={} preceding={} prior-os={} replaced={}", state::describe(error.stage), error.os.value(),
                error.preceding ? state::describe(*error.preceding) : "-", error.preceding_os.value(), error.replaced);
            return 3;
        }
        auto durable = result->state == CommitState::committed;
        if (!durable)
            check(result->error && result->error->replaced && result->error->stage == Stage::sync_directory,
                  "uncertain receipt describes visible replacement");
        std::println("{}", durable ? "committed" : "uncertain");
        return 0;
    }
    auto result = state::load_snapshot(locked, spec,
        mode == "isolate" ? state::DamagePolicy::isolate : state::DamagePolicy::preserve);
    if (!result) {
        auto const& error = result.error();
        std::println("{} os={} preceding={} replaced={}", state::describe(error.stage), error.os.value(),
            error.preceding ? state::describe(*error.preceding) : "-", error.replaced);
        return 3;
    }
    check(result->has_value(), "snapshot exists");
    auto const& snapshot = **result;
    auto text = std::string_view(reinterpret_cast<char const*>(snapshot.payload.data()), snapshot.payload.size());
    std::println("{} {}", snapshot.header.revision, text);
    return 0;
}
