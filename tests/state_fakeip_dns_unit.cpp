#include <cstdlib>
#include <unistd.h>
import std;
import state;
import state.maintenance;

using namespace std::chrono_literals;

namespace {
    namespace fs=std::filesystem;

    auto check(bool condition,std::string_view message) -> void {
        if (condition) return;
        std::cerr << "FAIL " << message << '\n';
        std::exit(1);
    }

    struct Directory {
        fs::path path;
        Directory() {
            char name[]="/tmp/nexus-92c-unit.XXXXXX";
            auto* created=::mkdtemp(name);
            check(created!=nullptr,"private temporary state");
            path=created;
        }
        ~Directory() {std::error_code ignored;fs::remove_all(path,ignored);}
    };

    auto name(unsigned index) -> std::string {
        return std::format("{}.{}.{}.{}.test",index,std::string(63,'a'),std::string(63,'b'),std::string(63,'c'));
    }

    auto fakeip() -> void {
        Directory root;
        state::FakeIpScope pool{0xC6120000,0xC612FFFF,0xC6120001,0xC612FFFE};
        pool.exclude_cidrs={{pool.first,pool.first},{pool.last,pool.last},{pool.alloc_first+3,pool.alloc_first+3}};
        auto opened=state::FakeIpStore::open(root.path,pool,state::CrashMode::range_reserve);
        check(opened.has_value(),"open range store");
        auto device=std::move(*opened);
        constexpr unsigned count=8200;
        for (unsigned i=0;i<count;++i) {
            auto text=name(i);
            auto limit=std::chrono::steady_clock::now()+3s;
            for (;;) {
                auto assigned=device->assign(text,2);
                if (assigned) {
                    check(*assigned==pool.alloc_first+i+(i>=3),"monotonic allocation skips exclusions");
                    break;
                }
                check(assigned.error().stage==state::Stage::capacity && std::chrono::steady_clock::now()<limit,
                      "bounded WAL queue continues after worker progress");
                std::this_thread::sleep_for(1ms);
            }
        }
        device.reset();
        check(fs::exists(root.path/"fakeip/fakeip.ckpt"),"checkpoint written at threshold");
        auto wal=root.path/"fakeip/fakeip.wal";
        check(fs::file_size(wal)<2*1024*1024,"WAL truncated after checkpoint");
        {
            std::ofstream tail(wal,std::ios::app|std::ios::binary);
            tail << "NXFP01";
        }
        opened=state::FakeIpStore::open(root.path,pool,state::CrashMode::per_mapping);
        check(opened.has_value(),"checkpoint plus partial WAL tail recovery");
        device=std::move(*opened);
        unsigned recovered=0;
        check(device->visit_recovered([&](auto const&) {++recovered;return true;}) && recovered==count,
            "all complete records replayed");
        check(device->assign(name(0),2)==pool.alloc_first,"forward bijection survives recovery");
        auto next=device->assign(name(0),3);
        check(next && *next==pool.alloc_first+8448,"skip pre-reserved highwater and isolate views");
        device.reset();
        opened=state::FakeIpStore::open(root.path,pool,state::CrashMode::per_mapping);
        check(opened && (*opened)->assign(name(0),3)==*next,"per-mapping result is durable");
        opened->reset();
        pool.identity[0]=std::byte{1};
        auto alien=state::FakeIpStore::open(root.path,pool,state::CrashMode::range_reserve);
        check(!alien && alien.error().stage==state::Stage::format,"refuse mismatched pool identity");
        std::cout << "PASS FakeIP exclusions, both modes, WAL compaction/truncation and owner-bound replay\n";
    }

    auto fakeip_sso_wal_uaf_regression() -> void {
        constexpr unsigned n_short=5000;
        state::FakeIpScope scope{0xC6100000u,0xC613FFFFu,0xC6100001u,0xC613FFFEu};
        // 1) WAL-only > 4096 rows with short SSO domains (forces result.rows reallocations during replay).
        {
            Directory root;
            std::vector<std::uint32_t> expected;
            expected.reserve(n_short);
            {
                auto opened=state::FakeIpStore::open(root.path,scope,state::CrashMode::range_reserve,64u*1024u*1024u);
                check(opened.has_value(),"open WAL-only SSO store");
                auto& store=**opened;
                for (unsigned i=0;i<n_short;++i) {
                    auto dom=std::format("a{}.t",i);
                    auto deadline=std::chrono::steady_clock::now()+5s;
                    for (;;) {
                        auto r=store.assign(dom,1);
                        if (r) { expected.push_back(*r); break; }
                        check(r.error().stage==state::Stage::capacity && std::chrono::steady_clock::now()<deadline,"WAL SSO assign");
                        std::this_thread::sleep_for(1ms);
                    }
                }
                check(store.flush().has_value() && store.stop().has_value(),"flush/stop WAL-only SSO store");
            }
            auto reopened=state::FakeIpStore::open(root.path,scope,state::CrashMode::range_reserve,64u*1024u*1024u);
            check(reopened.has_value(),"reopen WAL-only >4096 SSO store");
            unsigned recovered=0;
            check((*reopened)->visit_recovered([&](state::FakeIpRow const& row) {
                return row.address==expected[recovered++] && row.domain==std::format("a{}.t",recovered-1);
            }) && recovered==n_short,"WAL-only >4096 SSO rows recovered");
            for (unsigned i=0;i<n_short;++i)
                check((*reopened)->assign(std::format("a{}.t",i),1)==expected[i],"WAL-only SSO forward hit");
        }
        // 2) Compacted checkpoint + trailing WAL > 4096 rows with short SSO domains.
        {
            Directory root;
            std::vector<std::uint32_t> expected;
            expected.reserve(n_short);
            {
                auto opened=state::FakeIpStore::open(root.path,scope,state::CrashMode::range_reserve,64u*1024u);
                check(opened.has_value(),"open compacted SSO store");
                auto& store=**opened;
                for (unsigned i=0;i<n_short;++i) {
                    auto dom=std::format("b{}.t",i);
                    auto deadline=std::chrono::steady_clock::now()+5s;
                    for (;;) {
                        auto r=store.assign(dom,1);
                        if (r) { expected.push_back(*r); break; }
                        check(r.error().stage==state::Stage::capacity && std::chrono::steady_clock::now()<deadline,"compacted SSO assign");
                        std::this_thread::sleep_for(1ms);
                    }
                }
                check(store.flush().has_value() && store.stop().has_value(),"flush/stop compacted SSO store");
                auto stopped = store.assign("after-stop.t", 1);
                check(!stopped && stopped.error().stage == state::Stage::worker, "assign after stop fails closed");
            }
            auto reopened=state::FakeIpStore::open(root.path,scope,state::CrashMode::range_reserve,64u*1024u);
            check(reopened.has_value(),"reopen compacted + WAL >4096 SSO store");
            unsigned recovered=0;
            check((*reopened)->visit_recovered([&](auto const&) { ++recovered; return true; }) && recovered==n_short,
                  "compacted + WAL SSO rows recovered");
            for (unsigned i=0;i<n_short;++i)
                check((*reopened)->assign(std::format("b{}.t",i),1)==expected[i],"compacted SSO forward hit");
        }
        std::cout << "PASS FakeIP WAL & checkpoint >4096 SSO replay without UAF\n";
    }

    auto dns_cache() -> void {
        Directory root;
        state::DnsCache cache(root.path,4096);
        state::Fingerprint one{std::byte{1}},two{std::byte{2}},three{std::byte{3}};
        state::Bytes body(1500,std::byte{7});
        auto before=cache.lookup(one);
        check(before && !before->payload,"empty cache");
        check(cache.store(one,before->epoch,body).has_value() && cache.store(two,before->epoch,body).has_value(),
            "durable independent views");
        check(cache.lookup(one)->payload==body && cache.lookup(two)->payload==body,"restore each view");
        check(cache.store(three,before->epoch,body).has_value() && !cache.lookup(two)->payload,
            "disk byte limit evicts a view");
        check(cache.clear().has_value(),"persist clear barrier");
        auto stale=cache.store(one,before->epoch,body);
        check(!stale && stale.error().stage==state::Stage::stale_epoch,"old generation cannot republish");
        state::DnsCache reopened(root.path,4096);
        auto after=reopened.lookup(one);
        check(after && !after->payload && after->epoch>before->epoch,"clear survives restart");
        check(reopened.store(one,after->epoch,body).has_value(),"new epoch can populate");
        Directory big_root;
        state::DnsCache big_cache(big_root.path,2u*1024u*1024u);
        auto big_init=big_cache.lookup(one);
        state::Bytes big_body(1536u*1024u,std::byte{0x42});
        check(big_init && big_cache.store(one,big_init->epoch,big_body).has_value(),"store 1.5 MiB shard > old 1 MiB cap");
        auto big_got=big_cache.lookup(one);
        check(big_got && big_got->payload==big_body,"restore 1.5 MiB shard");
        Directory legacy_root;
        {
            state::DnsCache seed_dns(legacy_root.path,4096);
            check(seed_dns.clear().has_value(),"seed legacy dns epoch dir");
            std::ofstream bad_ep(legacy_root.path/"dns"/"epoch.state",std::ios::binary|std::ios::trunc);
            std::string junk(64,'X'); bad_ep.write(junk.data(),64);
        }
        state::DnsCache legacy_dns(legacy_root.path,4096);
        auto leg_lu=legacy_dns.lookup(one);
        check(leg_lu && !leg_lu->payload && legacy_dns.store(one,leg_lu->epoch,body).has_value() &&
              legacy_dns.clear().has_value(),"DnsCache recovers from corrupt/legacy epoch.state");
        {
            Directory rec_root;
            state::DnsCache rec(rec_root.path, 4096);
            auto rec0 = rec.lookup(one);
            check(rec0 && rec.store(one, rec0->epoch, body).has_value() && rec.clear().has_value(), "seed clear ep 1");
            auto rec1 = rec.lookup(one);
            check(rec1 && rec.store(two, rec1->epoch, body).has_value(), "store shard at ep 1");
            {
                std::ofstream bad_ep(rec_root.path/"dns"/"epoch.state",std::ios::binary|std::ios::trunc);
                std::string junk(64,'Z'); bad_ep.write(junk.data(),64);
            }
            auto inv_bad = state::inspect_dns(rec_root.path);
            check(inv_bad.health == "damaged" && inv_bad.bytes > 64, "inspect_dns flags corrupt epoch.state and includes shard bytes");
            auto rec2 = rec.lookup(one);
            check(rec2 && !rec.lookup(two)->payload, "recovery sweeps old shards");
            check(rec.store(two, rec2->epoch, body).has_value(), "store after recovery succeeds");
            fs::remove(rec_root.path/"dns"/"epoch.state");
            auto inv_miss = state::inspect_dns(rec_root.path);
            check(inv_miss.health == "ok" && inv_miss.entries == 0 && inv_miss.bytes > 0, "inspect_dns reports ok/0 entries for stale shard when epoch absent");
            auto rec3 = rec.lookup(one);
            check(rec3 && rec3->epoch == 0 && rec.store(two, 0, body).has_value(), "store with missing epoch after prior epoch>0");
            fs::create_symlink(rec_root.path/"dns"/"missing-target", rec_root.path/"dns"/"epoch.state");
            auto rec4 = rec.lookup(one);
            check(rec4 && rec4->epoch > 0 && rec.store(two, rec4->epoch, body).has_value(), "symlink epoch.state recovers atomically");
        }
        std::cout << "PASS NXDN04 independent views, byte budget, persisted clear and stale-writer rejection\n";
    }
}

int main() {
    fakeip();
    fakeip_sso_wal_uaf_regression();
    dns_cache();
}
