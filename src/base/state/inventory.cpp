module state.maintenance;
import std;
import functional;
import state.dns_cache;
import state.fakeip_disk;
import state.file;
import state.ruleset_storage;
import state.serde;
import state.snapshot;

namespace state {
    namespace {
        constexpr Magic fake_magic{'N','X','F','P','0','1'};

        auto begin(std::filesystem::path const& path,std::string_view version)
            -> std::pair<Inventory,std::optional<File>> {
            Inventory result{.version=version};
            if (path.empty()) return {Inventory{.version="-",.health="disabled"},std::optional<File>{}};
            auto directory=open_private_directory(path);
            if (!directory) {
                if (directory.error().os!=std::errc::no_such_file_or_directory) result.health="unreadable";
                return {result,std::optional<File>{}};
            }
            return {result,std::optional<File>(std::move(*directory))};
        }

        auto stat_files(NativeHandle directory,Inventory& info,functional::function_ref<bool(std::string_view)> match) -> bool {
            auto files=directory_entries(directory,match);
            if (!files) {info.health="unreadable";return false;}
            if (files->empty()) return false;
            info.health="ok";
            for (auto const& file:*files) {
                info.bytes+=file.size;
                if (!file.private_file) info.health="damaged";
            }
            return info.health=="ok";
        }
    }

    auto inspect_selectors(std::filesystem::path const& path) -> Inventory {
        auto [info,folder]=begin(path,"NXST01");
        if (!folder || !stat_files(folder->get(),info,[](auto name){return name=="selectors.state";})) return info;
        auto snapshot=inspect_snapshot(folder->get(),{"selectors.state",".selectors.next",
            {.max_payload=16u*1024u*1024u,.fingerprint={std::byte{'S'},std::byte{'E'},std::byte{'L'}}}});
        if (!snapshot || !*snapshot || (**snapshot).payload.size()<8) {info.health="damaged";return info;}
        auto const& p=(**snapshot).payload;
        constexpr std::string_view magic{"NXSEL2"};
        auto hdr=std::string_view(reinterpret_cast<char const*>(p.data()),6);
        if (hdr!=magic) {info.health="damaged";return info;}
        info.entries=static_cast<unsigned>(std::to_integer<unsigned>(p[6]) |
            (std::to_integer<unsigned>(p[7]) << 8));
        return info;
    }

    auto inspect_route_mode(std::filesystem::path const& path) -> Inventory {
        auto [info,folder]=begin(path,"NXST01");
        if (!folder || !stat_files(folder->get(),info,[](auto name){return name=="route-mode.state";})) return info;
        auto snapshot=inspect_snapshot(folder->get(),{"route-mode.state",".route-mode.next",
            {.max_payload=263,.fingerprint={std::byte{'R'},std::byte{'M'},std::byte{'D'}}}});
        if (!snapshot || !*snapshot || (**snapshot).payload.size()<8) {info.health="damaged";return info;}
        auto const& p=(**snapshot).payload;
        constexpr std::string_view magic{"NXMOD1"};
        auto hdr=std::string_view(reinterpret_cast<char const*>(p.data()),6);
        auto mode=std::to_integer<unsigned>(p[6]);
        auto len=std::to_integer<unsigned>(p[7]);
        auto tail=std::string_view(reinterpret_cast<char const*>(p.data()+8),p.size()-8);
        if (hdr!=magic || mode>2 || p.size()!=8+len || tail.contains('\0')) {info.health="damaged";return info;}
        info.entries=1;
        return info;
    }

    auto inspect_fakeip(std::filesystem::path const& path) -> Inventory {
        auto [info,folder]=begin(path,"NXFP01");
        if (!folder) return info;
        auto dir=folder->get();
        if (!stat_files(dir,info,[](auto name) {
            return name=="fakeip.meta" || name=="fakeip.wal" || name=="fakeip.ckpt";
        })) return info;
        auto meta=inspect_snapshot(dir,{"fakeip.meta",".meta.next",
            {.magic=fake_magic,.tier=Tier::lease,.max_payload=4096}});
        if (!meta || !*meta || (**meta).payload.size()<74) {info.health="damaged";return info;}
        auto owner=std::span((**meta).payload).last(24).first(16);
        auto checkpoint=inspect_snapshot_header(dir,{"fakeip.ckpt",".ckpt.next",{.magic=fake_magic,
            .tier=Tier::lease,.max_payload=fakeip_max_pool_size*267ull+8ull,.fingerprint=fingerprint(owner)}});
        if (!checkpoint) {info.health="damaged";return info;}
        if (*checkpoint) info.entries=(*checkpoint)->revision;

        auto wal=open_dir_read(dir,"fakeip.wal",true,Stage::open);
        if (!wal) {if (wal.error().os!=std::errc::no_such_file_or_directory) info.health=wal.error().os==std::errc::permission_denied ? "damaged" : "unreadable";return info;}
        auto wal_sz=handle_size(wal->get(),Stage::read);
        if (!wal_sz) {info.health="unreadable";return info;}
        auto spec=EnvelopeSpec{.magic=fake_magic,.tier=Tier::lease,.max_payload=267,.fingerprint=fingerprint(owner)};
        for (std::uint64_t offset=0;*wal_sz>=header_bytes && offset<=*wal_sz-header_bytes;) {
            EncodedHeader header;
            auto got_h=read_handle_at(wal->get(),offset,header,Stage::read);
            if (!got_h || *got_h!=header.size()) {
                info.health="unreadable";break;
            }
            auto decoded=decode_header(header,spec);
            if (!decoded) {info.health="damaged";break;}
            offset+=header.size();
            if (decoded->payload_bytes>*wal_sz-offset) break;
            std::array<std::byte,267> bytes;
            auto payload=std::span(bytes).first(decoded->payload_bytes);
            auto got_p=read_handle_at(wal->get(),offset,payload,Stage::read);
            if (!got_p || *got_p!=payload.size() ||
                !verify_payload(header,*decoded,payload,spec.fingerprint)) {info.health="damaged";break;}
            info.entries=std::max(info.entries,decoded->revision);
            offset+=decoded->payload_bytes;
        }
        return info;
    }

    auto inspect_dns(std::filesystem::path const& root) -> Inventory {
        auto [info,folder]=begin(root.empty() ? root : root/"dns","NXDN04");
        if (!folder) return info;
        auto dir=folder->get();
        auto entries=directory_entries(dir,[](auto name){return name=="epoch.state" || dns_shard_fingerprint(name).has_value();});
        if (!entries) {info.health="unreadable";return info;}
        std::uint64_t active_epoch=0;
        if (auto it=std::ranges::find(*entries,std::string_view("epoch.state"),&DirectoryEntry::name); it!=entries->end()) {
            info.bytes+=it->size;
            if (!it->private_file) info.health="damaged";
            auto ep=inspect_snapshot_header(dir,{"epoch.state",".epoch.next",
                {.magic=dns_cache_magic,.tier=Tier::cache,.max_payload=0,.fingerprint={std::byte{'E'}}}});
            if (!ep) {
                auto const st=ep.error().stage;
                auto const os=ep.error().os;
                bool dmg=st==Stage::format || st==Stage::version || st==Stage::checksum ||
                    (st==Stage::open && (os==std::errc::permission_denied || os==std::errc::too_many_symbolic_link_levels));
                if (dmg || info.health!="damaged") info.health=dmg ? "damaged" : "unreadable";
                return info;
            }
            if (*ep) {
                if (!(*ep)->clear_epoch || (*ep)->clear_epoch!=(*ep)->revision) {info.health="damaged";return info;}
                active_epoch=(*ep)->clear_epoch;
                if (info.health=="missing") info.health="ok";
            }
        }
        for (auto const& item:*entries) {
            if (item.name=="epoch.state") continue;
            info.bytes+=item.size;
            if (!item.private_file) info.health="damaged";
            auto view=*dns_shard_fingerprint(item.name);
            auto data=inspect_snapshot(dir,{item.name,".inspect.next",{.magic=dns_cache_magic,.tier=Tier::cache,
                .max_payload=dns_shard_payload,.fingerprint=view}});
            if (!data || !*data || (**data).payload.size()<dns_shard_prefix_bytes) {info.health="damaged";continue;}
            if ((**data).header.clear_epoch!=active_epoch) continue;
            Reader reader{(**data).payload};
            auto count=reader.number(4);
            if (count>dns_shard_max_rows_for((**data).payload.size())) {info.health="damaged";continue;}
            info.entries+=count;
            if (info.health=="missing") info.health="ok";
        }
        return info;
    }

    auto inspect_rules(std::filesystem::path const& root) -> Inventory {
        auto [info,folder]=begin(root.empty() ? root : root/"rulesets","NXRS02");
        if (!folder) return info;
        auto dir=folder->get();
        if (!stat_files(dir,info,[](auto name){return name=="index.state" || (name.size()==69 && name.ends_with(".blob"));}))
            return info;
        auto count=inspect_rulesets(dir);
        if (!count || !*count) info.health="damaged";
        else info.entries=**count;
        return info;
    }
}
