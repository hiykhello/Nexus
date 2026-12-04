module state.fakeip;
import std;
import crypto;
import functional;
import state.fakeip_disk;
import state.lock;
import state.file;

namespace state {
    namespace {
        struct StableRowStore {
            static constexpr std::size_t kChunk=256;
            std::vector<std::unique_ptr<std::array<FakeIpRow,kChunk>>> chunks_;
            std::size_t size_=0;

            [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
            [[nodiscard]] auto operator[](std::size_t idx) const noexcept -> FakeIpRow const& {
                return (*chunks_[idx/kChunk])[idx%kChunk];
            }
            [[nodiscard]] auto ptr(std::size_t idx) const noexcept -> FakeIpRow const* {
                return &(*chunks_[idx/kChunk])[idx%kChunk];
            }
            auto reserve(std::size_t n) -> void { chunks_.reserve((n+kChunk-1)/kChunk); }
            auto push_back(FakeIpRow&& row) -> std::uint32_t {
                if (size_>=std::numeric_limits<std::uint32_t>::max()) throw std::bad_alloc{};
                auto pos=size_%kChunk;
                if (pos==0) {
                    auto block=std::make_unique<std::array<FakeIpRow,kChunk>>();
                    if (chunks_.size()==chunks_.capacity())
                        chunks_.reserve(std::max<std::size_t>(16,chunks_.capacity()*2));
                    chunks_.push_back(std::move(block));
                }
                (*chunks_[size_/kChunk])[pos]=std::move(row);
                return static_cast<std::uint32_t>(size_++);
            }
            auto pop_to(std::size_t new_size) noexcept -> void {
                while (size_>new_size) {
                    --size_;
                    (*chunks_[size_/kChunk])[size_%kChunk]={};
                }
                auto need_chunks=(size_+kChunk-1)/kChunk;
                while (chunks_.size()>need_chunks) chunks_.pop_back();
            }
        };

        struct ForwardIndex {
            static constexpr std::uint32_t kEmpty=std::numeric_limits<std::uint32_t>::max();
            std::vector<std::uint32_t> slots_;
            std::size_t count_=0;
            std::array<std::uint8_t,16> hash_key_{};

            ForwardIndex() noexcept {
                if (!crypto::random_bytes(hash_key_)) {
                    auto mix64=[](std::uint64_t x) noexcept {
                        x=(x^(x>>30))*0xbf58476d1ce4e5b9ull;
                        x=(x^(x>>27))*0x94d049bb133111ebull;
                        return x^(x>>31);
                    };
                    auto t=static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                    std::uint64_t k[2]{mix64(t^reinterpret_cast<std::uintptr_t>(this)),mix64(t^0x9e3779b97f4a7c15ull)};
                    std::memcpy(hash_key_.data(),k,16);
                }
            }
            ~ForwardIndex() { crypto::cleanse(hash_key_); }
            ForwardIndex(ForwardIndex const&)=delete;
            auto operator=(ForwardIndex const&) -> ForwardIndex& = delete;

            [[nodiscard]] auto hash_key(std::uint64_t view, std::string_view domain) const noexcept -> std::size_t {
                auto load64=[](void const* p) noexcept -> std::uint64_t {
                    std::uint64_t v=0; std::memcpy(&v,p,8); return v;
                };
                auto const k0=load64(hash_key_.data()), k1=load64(hash_key_.data()+8);
                auto v0=k0^0x736f6d6570736575ull, v1=k1^0x646f72616e646f6dull;
                auto v2=k0^0x6c7967656e657261ull, v3=k1^0x7465646279746573ull;
                auto round=[&] noexcept {
                    v0+=v1; v1=std::rotl(v1,13); v1^=v0; v0=std::rotl(v0,32);
                    v2+=v3; v3=std::rotl(v3,16); v3^=v2;
                    v0+=v3; v3=std::rotl(v3,21); v3^=v0;
                    v2+=v1; v1=std::rotl(v1,17); v1^=v2; v2=std::rotl(v2,32);
                };
                auto mix=[&](std::uint64_t m) noexcept { v3^=m; round(); round(); v0^=m; };
                mix(view);
                std::size_t off=0;
                for (; off+8<=domain.size(); off+=8) mix(load64(domain.data()+off));
                std::uint64_t tail=static_cast<std::uint64_t>(domain.size()&0xffu)<<56;
                for (std::size_t i=0; off+i<domain.size(); ++i)
                    tail|=static_cast<std::uint64_t>(static_cast<unsigned char>(domain[off+i]))<<(i*8);
                mix(tail);
                v2^=0xff; round(); round(); round(); round();
                return static_cast<std::size_t>(v0^v1^v2^v3);
            }

            [[nodiscard]] auto find(StableRowStore const& rows, std::uint64_t view, std::string_view domain) const noexcept
                -> std::optional<std::uint32_t> {
                if (slots_.empty()) return std::nullopt;
                auto const mask=slots_.size()-1;
                auto slot=hash_key(view,domain)&mask;
                for (;;) {
                    auto idx=slots_[slot];
                    if (idx==kEmpty) return std::nullopt;
                    auto const& r=rows[idx];
                    if (r.view==view && r.domain==domain) return idx;
                    slot=(slot+1)&mask;
                }
            }

            auto rehash(StableRowStore const& rows, std::size_t new_cap) -> void {
                std::vector<std::uint32_t> next(new_cap,kEmpty);
                auto const mask=new_cap-1;
                for (auto idx:slots_) {
                    if (idx==kEmpty) continue;
                    auto const& r=rows[idx];
                    auto slot=hash_key(r.view,r.domain)&mask;
                    while (next[slot]!=kEmpty) slot=(slot+1)&mask;
                    next[slot]=idx;
                }
                slots_.swap(next);
            }

            auto reserve(StableRowStore const& rows, std::size_t expected) -> void {
                if (!expected) return;
                auto needed=std::bit_ceil(std::max<std::size_t>(64,(expected*10+6)/7));
                if (needed>slots_.size()) rehash(rows,needed);
            }

            auto insert(StableRowStore const& rows, std::uint32_t idx) -> void {
                if (slots_.empty() || (count_+1)*10>=slots_.size()*7)
                    rehash(rows,std::max<std::size_t>(64,slots_.size()*2));
                auto const& r=rows[idx];
                auto const mask=slots_.size()-1;
                auto slot=hash_key(r.view,r.domain)&mask;
                while (slots_[slot]!=kEmpty) {
                    if (slots_[slot]==idx) return;
                    slot=(slot+1)&mask;
                }
                slots_[slot]=idx;
                ++count_;
            }

            auto erase_index(StableRowStore const& rows, std::uint32_t idx) noexcept -> void {
                if (slots_.empty()) return;
                auto const& r=rows[idx];
                auto const mask=slots_.size()-1;
                auto slot=hash_key(r.view,r.domain)&mask;
                while (slots_[slot]!=kEmpty && slots_[slot]!=idx) slot=(slot+1)&mask;
                if (slots_[slot]==kEmpty) return;
                auto hole=slot;
                for (;;) {
                    slot=(slot+1)&mask;
                    auto moved=slots_[slot];
                    if (moved==kEmpty) { slots_[hole]=kEmpty; --count_; return; }
                    auto const& mr=rows[moved];
                    auto home=hash_key(mr.view,mr.domain)&mask;
                    if (((hole-home)&mask)<((slot-home)&mask)) {
                        slots_[hole]=moved;
                        hole=slot;
                    }
                }
            }
        };
    }

    struct FakeIpStore::Impl {
        InstanceLock directory;
        FakeIpScope scope;
        FakeIpMeta meta;
        FakeIpMeta const wal_identity;
        CrashMode mode;
        File wal;
        StableRowStore rows_;
        std::size_t persisted_count=0, flushing_count=0, pending_count=0;
        std::size_t wal_bytes;
        std::size_t wal_limit;
        std::uint64_t pool_capacity;
        std::uint64_t cursor;
        ForwardIndex forward;
        std::mutex mutex;
        std::condition_variable changed, flushed;
        std::vector<FakeIpRow const*> batch_ptrs, all_ptrs;
        std::optional<StateError> failed;
        bool stopping=false, started=false, flushing=false, flush_requested=false, worker_running=false;
        std::thread worker;

        Impl(InstanceLock locked, FakeIpScope spec, FakeIpMeta header, CrashMode crash, File file, FakeIpReplay replay,
             std::size_t wal_threshold)
            : directory(std::move(locked)),scope(std::move(spec)),meta(header),wal_identity(header),mode(crash),
              wal(std::move(file)),wal_bytes(replay.wal_bytes),
              wal_limit(wal_threshold),pool_capacity(std::uint64_t(scope.alloc_last)-scope.alloc_first+1),
              cursor(meta.reserved) {
            if (!replay.rows.empty()) {
                rows_.reserve(replay.rows.size());
                forward.reserve(rows_,replay.rows.size());
                for (auto& row:replay.rows) {
                    auto idx=rows_.push_back(std::move(row));
                    forward.insert(rows_,idx);
                }
                persisted_count=rows_.size();
                cursor=std::max(cursor,std::uint64_t(rows_[persisted_count-1].address)-scope.alloc_first+1);
            }
            batch_ptrs.reserve(128);
        }

        ~Impl() { stop_worker(); }

        auto stop_worker() noexcept -> std::optional<StateError> {
            std::thread to_join;
            {
                std::lock_guard lock(mutex);
                stopping=true;
                to_join=std::move(worker);
            }
            changed.notify_all();
            flushed.notify_all();
            if (to_join.joinable()) to_join.join();
            std::lock_guard lock(mutex);
            return failed;
        }

        auto append_and_sync_batch(std::size_t base_seq, std::span<FakeIpRow const* const> ptrs, bool& synced)
            -> std::expected<void,StateError> {
            synced=false;
            for (std::size_t i=0;i<ptrs.size();++i) {
                auto result=append_fakeip(wal.get(),wal_identity,base_seq+i+1,*ptrs[i]);
                if (!result) return std::unexpected(result.error());
                wal_bytes+=*result;
            }
            if (auto ok=sync_handle(wal.get(),Stage::sync_stage); !ok) return std::unexpected(ok.error());
            synced=true;
            return {};
        }

        auto rollback_unpersisted_locked() noexcept -> void {
            while (rows_.size()>persisted_count) {
                auto idx=static_cast<std::uint32_t>(rows_.size()-1);
                forward.erase_index(rows_,idx);
                rows_.pop_to(idx);
            }
            flushing_count=0;
            pending_count=0;
        }

        auto drive() -> void {
            std::unique_lock lock(mutex);
            struct ExitGuard {
                Impl& self; std::unique_lock<std::mutex>& lk;
                ~ExitGuard() {
                    if (!lk.owns_lock()) lk.lock();
                    self.flushing=false; self.worker_running=false; self.flushed.notify_all();
                }
            } on_exit{*this,lock};
            auto run_compact=[&]() -> std::optional<StateError> {
                try {
                    all_ptrs.clear(); all_ptrs.reserve(persisted_count);
                    for (std::size_t i=0;i<persisted_count;++i) all_ptrs.push_back(rows_.ptr(i));
                } catch (std::bad_alloc const&) { return StateError{Stage::capacity}; }
                lock.unlock();
                auto compacted=std::expected<void,StateError>(std::unexpected(StateError{Stage::capacity}));
                try { compacted=compact_fakeip(directory,wal_identity,wal.get(),all_ptrs,pool_capacity); }
                catch (std::bad_alloc const&) {}
                lock.lock();
                if (!compacted) return compacted.error();
                wal_bytes=0;
                return std::nullopt;
            };
            while (!failed) {
                changed.wait(lock,[&]{return stopping || flush_requested || pending_count>0;});
                if (pending_count==0) {
                    flush_requested=false; flushing=false; flushed.notify_all();
                    if (stopping) return;
                    continue;
                }
                changed.wait_for(lock,std::chrono::milliseconds(250),[&]{return stopping || flush_requested || pending_count>=64;});
                flush_requested=false;
                flushing=true;
                std::optional<StateError> error;
                if (persisted_count>0 && wal_bytes>=wal_limit) error=run_compact();
                bool batch_synced=false;
                if (!error) {
                    auto const batch_start=persisted_count;
                    auto const batch_len=pending_count;
                    try {
                        batch_ptrs.clear(); batch_ptrs.reserve(batch_len);
                        for (std::size_t i=0;i<batch_len;++i) batch_ptrs.push_back(rows_.ptr(batch_start+i));
                    } catch (std::bad_alloc const&) {
                        rollback_unpersisted_locked();
                        failed=StateError{Stage::capacity}; batch_ptrs.clear(); return;
                    }
                    flushing_count=batch_len; pending_count=0; lock.unlock();
                    try { if (auto r=append_and_sync_batch(batch_start,batch_ptrs,batch_synced); !r) error=r.error(); }
                    catch (std::bad_alloc const&) { error=StateError{Stage::capacity}; }
                    lock.lock();
                    if (batch_synced) { persisted_count+=flushing_count; flushing_count=0; }
                    if (batch_synced && !error && wal_bytes>=wal_limit) error=run_compact();
                }
                flushing=false;
                if (error) { rollback_unpersisted_locked(); failed=*error; }
                batch_ptrs.clear(); all_ptrs.clear(); all_ptrs.shrink_to_fit();
                flushed.notify_all();
            }
        }
    };

    FakeIpStore::FakeIpStore(std::unique_ptr<Impl> owner) noexcept : owner_(std::move(owner)) {}
    FakeIpStore::~FakeIpStore()=default;

    auto FakeIpStore::wal_limit() const noexcept -> std::size_t { return owner_ ? owner_->wal_limit : 0; }

    auto FakeIpStore::open(std::filesystem::path const& root, FakeIpScope scope, CrashMode mode,
                           std::optional<std::size_t> wal_limit)
        -> std::expected<std::unique_ptr<FakeIpStore>,StateError> {
        if (scope.first>scope.alloc_first || scope.alloc_first>scope.alloc_last || scope.alloc_last>scope.last ||
            std::uint64_t(scope.last)-scope.first>=fakeip_max_pool_size || scope.exclude_cidrs.size()>256)
            return std::unexpected(StateError{Stage::validate});
        std::ranges::sort(scope.exclude_cidrs);
        for (std::size_t i=0;i<scope.exclude_cidrs.size();++i) {
            auto [first,last]=scope.exclude_cidrs[i];
            if (first<scope.first || last>scope.last || first>last || (i && scope.exclude_cidrs[i-1].second>=first))
                return std::unexpected(StateError{Stage::validate});
        }
        auto cidr_cap=std::uint64_t(scope.last)-scope.first+1;
        auto effective_wal_limit=fakeip_wal_threshold(cidr_cap,wal_limit);
        auto lock=InstanceLock::open_child(root,"fakeip");
        if (!lock) return std::unexpected(lock.error());
        auto meta=fakeip_meta(*lock,scope);
        if (!meta) return std::unexpected(meta.error());
        auto wal=open_dir_append(lock->directory(),"fakeip.wal",Stage::open);
        if (!wal) return std::unexpected(wal.error());
        auto replay=replay_fakeip(*lock,scope,*meta,wal->get(),effective_wal_limit);
        if (!replay) return std::unexpected(replay.error());

        auto owner=std::make_unique<Impl>(std::move(*lock),std::move(scope),*meta,mode,std::move(*wal),std::move(*replay),effective_wal_limit);
        return std::unique_ptr<FakeIpStore>(new FakeIpStore(std::move(owner)));
    }

    auto FakeIpStore::visit_recovered(functional::function_ref<bool(FakeIpRow const&)> visit) const -> bool {
        std::lock_guard lock(owner_->mutex);
        if (owner_->started) return false;
        for (std::size_t i=0;i<owner_->persisted_count;++i)
            if (!visit(owner_->rows_[i])) return false;
        return true;
    }

    auto FakeIpStore::assign(std::string_view canonical, std::uint64_t view)
        -> std::expected<std::uint32_t,StateError> {
        auto& owner=*owner_;
        std::lock_guard lock(owner.mutex);
        if (owner.failed) return std::unexpected(*owner.failed);
        if (owner.stopping) return std::unexpected(StateError{Stage::worker});
        owner.started=true;
        if (!valid_fakeip_name(canonical)) return std::unexpected(StateError{Stage::validate});
        if (auto existing=owner.forward.find(owner.rows_,view,canonical))
            return owner.rows_[*existing].address;
        auto capacity=std::uint64_t(owner.scope.alloc_last)-owner.scope.alloc_first+1;
        if (owner.cursor<capacity) {
            auto address=static_cast<std::uint32_t>(owner.scope.alloc_first+owner.cursor);
            auto it=std::ranges::lower_bound(owner.scope.exclude_cidrs,address,{},&std::pair<std::uint32_t,std::uint32_t>::second);
            while (it!=owner.scope.exclude_cidrs.end() && owner.cursor<capacity) {
                auto cur_addr=owner.scope.alloc_first+owner.cursor;
                if (cur_addr<it->first) break;
                owner.cursor=std::uint64_t(it->second)-owner.scope.alloc_first+1;
                ++it;
            }
        }
        if (owner.cursor>=capacity || owner.pending_count>=fakeip_pending_cap)
            return std::unexpected(StateError{Stage::capacity});
        if (owner.mode==CrashMode::range_reserve && owner.cursor>=owner.meta.reserved) {
            auto previous_meta=owner.meta;
            owner.meta.reserved=std::min(capacity,owner.cursor+fakeip_range);
            ++owner.meta.generation;
            auto reserved=save_fakeip_meta(owner.directory,owner.scope,owner.meta);
            if (!reserved) {
                owner.meta=previous_meta;
                owner.failed=reserved.error();
                return std::unexpected(*owner.failed);
            }
        }
        auto address=static_cast<std::uint32_t>(owner.scope.alloc_first+owner.cursor);
        std::uint32_t row_idx=0;
        try {
            row_idx=owner.rows_.push_back(FakeIpRow{address,view,std::string(canonical)});
            owner.forward.insert(owner.rows_,row_idx);
        } catch (std::bad_alloc const&) {
            if (owner.rows_.size()>owner.persisted_count+owner.flushing_count+owner.pending_count)
                owner.rows_.pop_to(owner.persisted_count+owner.flushing_count+owner.pending_count);
            return std::unexpected(StateError{Stage::capacity});
        }
        if (owner.mode==CrashMode::per_mapping) {
            bool synced=false;
            auto compact_now=[&]() -> bool {
                owner.all_ptrs.clear();
                owner.all_ptrs.reserve(owner.persisted_count);
                for (std::size_t i=0;i<owner.persisted_count;++i) owner.all_ptrs.push_back(owner.rows_.ptr(i));
                auto compacted=compact_fakeip(owner.directory,owner.wal_identity,owner.wal.get(),owner.all_ptrs,owner.pool_capacity);
                owner.all_ptrs.clear(); owner.all_ptrs.shrink_to_fit();
                if (compacted) { owner.wal_bytes=0; return true; }
                owner.failed=compacted.error(); return false;
            };
            try {
                if (owner.persisted_count>0 && owner.wal_bytes>=owner.wal_limit && !compact_now()) {
                    owner.forward.erase_index(owner.rows_,row_idx);
                    owner.rows_.pop_to(row_idx);
                    return std::unexpected(*owner.failed);
                }
                FakeIpRow const* ptr=owner.rows_.ptr(row_idx);
                auto saved=owner.append_and_sync_batch(owner.persisted_count,std::span(&ptr,1),synced);
                if (synced) {
                    ++owner.persisted_count;
                    if (owner.wal_bytes>=owner.wal_limit) (void)compact_now();
                } else {
                    owner.failed=saved.error();
                }
            } catch (std::bad_alloc const&) {
                owner.all_ptrs.clear(); owner.all_ptrs.shrink_to_fit();
                owner.failed=StateError{Stage::capacity};
            }
            if (owner.failed) {
                if (!synced) {
                    owner.forward.erase_index(owner.rows_,row_idx);
                    owner.rows_.pop_to(row_idx);
                }
                return std::unexpected(*owner.failed);
            }
        } else {
            if (!owner.worker_running) {
                owner.worker_running=true;
                try {owner.worker=std::thread([&owner]{owner.drive();});}
                catch (std::system_error const& error) {
                    owner.worker_running=false;
                    owner.forward.erase_index(owner.rows_,row_idx);
                    owner.rows_.pop_to(row_idx);
                    return std::unexpected(StateError{Stage::worker,error.code()});
                }
            }
            ++owner.pending_count;
            owner.changed.notify_one();
        }
        ++owner.cursor;
        return address;
    }

    auto FakeIpStore::flush() -> std::expected<void,StateError> {
        if (!owner_) return {};
        auto& owner=*owner_;
        std::unique_lock lock(owner.mutex);
        if (owner.failed) return std::unexpected(*owner.failed);
        if ((owner.pending_count==0 && !owner.flushing) || !owner.worker_running) return {};
        owner.flush_requested=true;
        owner.changed.notify_one();
        owner.flushed.wait(lock,[&]{
            return owner.failed.has_value() || (!owner.flushing && owner.pending_count==0) || !owner.worker_running;
        });
        if (owner.failed) return std::unexpected(*owner.failed);
        return {};
    }

    auto FakeIpStore::stop() -> std::expected<void,StateError> {
        if (!owner_) return {};
        if (auto err=owner_->stop_worker()) return std::unexpected(*err);
        return {};
    }
}
