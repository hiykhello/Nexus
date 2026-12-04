export module snell.replay;
import std;
import containers.swiss_group;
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
        Index free_=none;std::mutex lock_;
        static auto hash(std::span<std::uint8_t const,16> salt,std::size_t mask) noexcept ->std::size_t {
            return static_cast<std::size_t>(containers::fast_hash_bytes(salt))&mask;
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
        enum class Result { accepted,replay,full,invalid_lifetime };
        ReplayCache()=default;
        ReplayCache(ReplayCache const&)=delete;auto operator=(ReplayCache const&) -> ReplayCache& =delete;
        [[nodiscard]] auto publish(std::span<std::uint8_t const,16> salt,Clock::time_point now,Clock::duration lifetime)->Result {
            if(lifetime<=Clock::duration::zero() || now>Clock::time_point::max()-lifetime)return Result::invalid_lifetime;
            std::lock_guard guard(lock_);while(!heap_.empty()&&entries_[heap_[0]].expires<=now)release(pop());
            if(!heads_.empty()){auto bucket=static_cast<Index>(hash(salt,heads_.size()-1));for(auto i=heads_[bucket];i!=none;i=entries_[i].next)if(std::ranges::equal(entries_[i].salt,salt))return Result::replay;}
            if constexpr(Capacity>0){if(heap_.size()>=Capacity)return Result::full;}
            else{if(heap_.size()>=std::numeric_limits<Index>::max()/2)return Result::full;}
            try{
                if(heads_.empty()||(heap_.size()+1)*2>heads_.size()){
                    std::size_t next_b=heads_.empty()?(Capacity>0?std::bit_ceil(std::min<std::size_t>(std::max<std::size_t>(Capacity*2,16),64)):64):heads_.size()*2;
                    if(next_b>heads_.size())rehash(next_b);
                }
                heap_.reserve(heap_.size()+1);
                if(free_==none)entries_.reserve(entries_.size()+1);
            }catch(std::bad_alloc const&){return Result::full;}
            Index index=free_;
            if(index!=none){free_=entries_[index].next;}else{index=static_cast<Index>(entries_.size());entries_.emplace_back();}
            auto bucket=static_cast<Index>(hash(salt,heads_.size()-1));
            auto& entry=entries_[index];
            std::ranges::copy(salt,entry.salt.begin());entry.expires=now+lifetime;entry.bucket=bucket;entry.previous=none;entry.next=heads_[bucket];
            if(entry.next!=none)entries_[entry.next].previous=index;heads_[bucket]=index;push(index);return Result::accepted;
        }
    };
}
