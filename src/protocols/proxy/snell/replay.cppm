export module snell.replay;
import std;
import crypto;
export namespace snell {
    // Lazy hash+min-heap replay cache per credential epoch. Capacity == 0 grows
    // dynamically with 0 upfront allocation; Capacity > 0 bounds active salts
    // and returns Result::full once filled.
    template<std::size_t Capacity = 0> class ReplayCache {
        static_assert(Capacity < std::numeric_limits<std::uint32_t>::max()/2);
        using Clock=std::chrono::steady_clock;using Index=std::uint32_t;
        static constexpr Index none=std::numeric_limits<Index>::max();
        struct Entry {std::array<std::uint8_t,16> salt{};Clock::time_point expires{};Index next=none,previous=none,bucket=none;};
        std::vector<Entry> entries_;std::vector<Index> heads_;std::vector<Index> heap_;
        Index free_=none;std::size_t max_cap_ = Capacity > 0 ? Capacity : 262144;std::array<std::uint8_t,16> hash_key_{};std::mutex lock_;
        auto init_hash_key() noexcept -> void {
            if (!crypto::random_bytes(hash_key_)) {
                auto mix64 = [](std::uint64_t x) noexcept {
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                    return x ^ (x >> 31);
                };
                auto t = static_cast<std::uint64_t>(Clock::now().time_since_epoch().count());
                std::uint64_t k[2]{mix64(t ^ reinterpret_cast<std::uintptr_t>(this)), mix64(t ^ 0x9e3779b97f4a7c15ull)};
                std::memcpy(hash_key_.data(), k, 16);
            }
        }
        auto hash(std::span<std::uint8_t const,16> salt,std::size_t mask) const noexcept ->std::size_t {
            auto load64 = [](std::uint8_t const* p) noexcept -> std::uint64_t {
                std::uint64_t v = 0; std::memcpy(&v, p, 8); return v;
            };
            auto k0 = load64(hash_key_.data()), k1 = load64(hash_key_.data() + 8);
            auto v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL;
            auto v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
            auto round = [&] noexcept {
                v0 += v1; v1 = std::rotl(v1, 13); v1 ^= v0; v0 = std::rotl(v0, 32);
                v2 += v3; v3 = std::rotl(v3, 16); v3 ^= v2;
                v0 += v3; v3 = std::rotl(v3, 21); v3 ^= v0;
                v2 += v1; v1 = std::rotl(v1, 17); v1 ^= v2; v2 = std::rotl(v2, 32);
            };
            auto mix = [&](std::uint64_t m) noexcept { v3 ^= m; round(); round(); v0 ^= m; };
            mix(load64(salt.data())); mix(load64(salt.data() + 8)); mix(std::uint64_t{16} << 56);
            v2 ^= 0xff; round(); round(); round(); round();
            return static_cast<std::size_t>(v0 ^ v1 ^ v2 ^ v3) & mask;
        }
        auto less(Index a,Index b) const noexcept ->bool {return entries_[a].expires<entries_[b].expires;}
        auto push(Index index) noexcept ->void {
            auto pos=heap_.size();heap_.push_back(index);
            while(pos){auto parent=(pos-1)/2;if(!less(index,heap_[parent]))break;heap_[pos]=heap_[parent];pos=parent;}heap_[pos]=index;
        }
        auto pop() noexcept ->Index {
            auto first=heap_[0],last=heap_.back();heap_.pop_back();if(heap_.empty())return first;std::size_t pos=0;
            while(pos*2+1<heap_.size()){auto child=pos*2+1;if(child+1<heap_.size()&&less(heap_[child+1],heap_[child]))++child;if(!less(heap_[child],last))break;heap_[pos]=heap_[child];pos=child;}heap_[pos]=last;return first;
        }
        auto release(Index index) noexcept ->void {
            auto& entry=entries_[index];if(entry.previous==none)heads_[entry.bucket]=entry.next;else entries_[entry.previous].next=entry.next;
            if(entry.next!=none)entries_[entry.next].previous=entry.previous;entry.bucket=none;entry.previous=none;entry.next=free_;free_=index;
        }
        auto rehash(std::size_t new_buckets) ->void {
            std::vector<Index> next_heads(new_buckets,none);auto const mask=new_buckets-1;
            for(Index idx:heap_){auto& e=entries_[idx];auto b=static_cast<Index>(hash(e.salt,mask));e.bucket=b;e.previous=none;e.next=next_heads[b];if(e.next!=none)entries_[e.next].previous=idx;next_heads[b]=idx;}
            heads_.swap(next_heads);
        }
    public:
        static constexpr std::size_t kDefaultDynamicCap = 262144;
        static constexpr std::size_t kUnlimitedDynamicCap = std::numeric_limits<Index>::max() / 2;
        enum class Result { accepted,replay,full,invalid_lifetime };
        ReplayCache() { init_hash_key(); }
        explicit ReplayCache(std::size_t dynamic_cap)
            : max_cap_(Capacity > 0 ? Capacity
                : (dynamic_cap == 0 ? kUnlimitedDynamicCap : std::clamp<std::size_t>(dynamic_cap, 16, kUnlimitedDynamicCap))) {
            init_hash_key();
        }
        ~ReplayCache() { crypto::cleanse(hash_key_); }
        [[nodiscard]] auto capacity_limit() const noexcept -> std::size_t { return max_cap_; }
        ReplayCache(ReplayCache const&)=delete;auto operator=(ReplayCache const&) -> ReplayCache& =delete;
        [[nodiscard]] auto publish(std::span<std::uint8_t const,16> salt,Clock::time_point now,Clock::duration lifetime)->Result {
            if(lifetime<=Clock::duration::zero() || now>Clock::time_point::max()-lifetime)return Result::invalid_lifetime;
            std::lock_guard guard(lock_);while(!heap_.empty()&&entries_[heap_[0]].expires<=now)release(pop());
            if(!heads_.empty()){auto bucket=static_cast<Index>(hash(salt,heads_.size()-1));for(auto i=heads_[bucket];i!=none;i=entries_[i].next)if(std::ranges::equal(entries_[i].salt,salt))return Result::replay;}
            if(heap_.size()>=max_cap_)return Result::full;
            try{
                if(heads_.empty()||(heap_.size()+1)*2>heads_.size()){
                    std::size_t next_b=heads_.empty()?std::bit_ceil(std::min<std::size_t>(std::max<std::size_t>(max_cap_*2,16),64)):heads_.size()*2;
                    if(next_b>heads_.size())rehash(next_b);
                }
                auto grow=[&](auto& v){
                    if(v.size()==v.capacity()){
                        auto tgt=std::min<std::size_t>(max_cap_,std::max<std::size_t>(v.capacity()*2,64));
                        v.reserve(tgt<=v.size() ? v.size()+1 : tgt);
                    }
                };
                grow(heap_);if(free_==none)grow(entries_);
            }catch(std::bad_alloc const&){return Result::full;}
            Index index=free_;
            if(index!=none){free_=entries_[index].next;}else{index=static_cast<Index>(entries_.size());entries_.emplace_back();}
            auto bucket=static_cast<Index>(hash(salt,heads_.size()-1));
            auto& entry=entries_[index];
            std::ranges::copy(salt,entry.salt.begin());entry.expires=now+lifetime;entry.bucket=bucket;entry.previous=none;entry.next=heads_[bucket];
            if(entry.next!=none)entries_[entry.next].previous=index;heads_[bucket]=index;push(index);return Result::accepted;
        }
        [[nodiscard]] auto prune_and_empty(Clock::time_point now) noexcept ->bool {
            std::lock_guard guard(lock_);
            while(!heap_.empty()&&entries_[heap_[0]].expires<=now)release(pop());
            if(!heap_.empty())return false;
            std::vector<Entry>{}.swap(entries_);std::vector<Index>{}.swap(heads_);std::vector<Index>{}.swap(heap_);free_=none;
            return true;
        }
    };
}
