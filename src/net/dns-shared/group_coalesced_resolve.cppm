// Coordinated DNS coalesced resolver composition module.
export module dns.group_coalesced_resolve;
import std;
import capy;
import corosio;
import dns.cache;
import dns.corosio_cached;
import dns.message;
export import dns.group_flight_operation;

export namespace dns_shared {
    template<class Cache>
    class CoalescedCachedResolver {
        using Clock = std::chrono::steady_clock;
        Cache& cache_;
        typename Cache::Reader* reader_;
        FlightGroup& group_;
        FlightOwner<Cache>& owner_;
        FlightOperation<Cache> flight_;
        io::io_context& context_;
        std::optional<d::detail::AddressResolver> direct_;
        bool coordinated_refresh_ = false, started_ = false, canceled_ = false;
        static auto now_ms() noexcept -> std::uint64_t {
            auto value = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
            return value < 0 ? 0 : static_cast<std::uint64_t>(value);
        }
        static auto from_ms(std::uint64_t value) noexcept -> Clock::time_point {
            auto maximum = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::duration::max()).count();
            if (value > static_cast<std::uint64_t>(maximum)) return Clock::time_point::max();
            return Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::milliseconds(value)));
        }
    public:
        CoalescedCachedResolver(io::io_context& context, Cache& cache, typename Cache::Reader* reader,
                                FlightGroup& group, FlightOwner<Cache>& owner, bool coordinated_refresh = false)
            : cache_(cache), reader_(reader), group_(group), owner_(owner), flight_(group, owner),
              context_(context), coordinated_refresh_(coordinated_refresh) {}
        CoalescedCachedResolver(CoalescedCachedResolver const&) = delete;
        auto cancel() noexcept -> void {
            canceled_ = true;
            flight_.cancel();
            if (direct_) direct_->cancel();
        }
        [[nodiscard]] auto try_resolve_cached(FlightGroup::Key const& key, Clock::time_point deadline)
            -> std::optional<FlightGroup::Result> {
            using Error = d::detail::ResolveError;
            if (key.subnet && !d::valid_client_subnet(*key.subnet)) return std::unexpected(Error::state);
            if (canceled_) return std::unexpected(Error::canceled);
            auto const tp = Clock::now();
            if (tp >= deadline) return std::unexpected(Error::timeout);
            if (!key.use_cache) return std::nullopt;
            auto const ms_val = std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
            auto const now = ms_val < 0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms_val);
            auto cached = reader_ ? cache_.lookup_fresh(key.cache, now, *reader_) : cache_.lookup_fresh(key.cache, now);
            if (!cached && cached.error() == d::CacheError::reader_required) return std::unexpected(Error::state);
            if (cached && *cached) {
                auto& entry = **cached;
                if (entry.answer) return std::move(*entry.answer);
                if (entry.negative) return std::unexpected(*entry.negative == d::NegativeKind::name_not_found ?
                    Error::name_not_found : Error::no_data);
            }
            if (coordinated_refresh_) {
                auto stale = reader_ ? cache_.lookup_stale(key.cache, now, *reader_) : cache_.lookup_stale(key.cache, now);
                if (stale && *stale) {
                    try {
                        (void)owner_.start_refresh(key);
                    } catch (...) {}
                    return std::move((**stale).answer);
                }
            }
            return std::nullopt;
        }
        auto resolve(FlightGroup::Key key, Clock::time_point deadline) -> capy::task<FlightGroup::Result> {
            using Error = d::detail::ResolveError;
            if (started_) co_return std::unexpected(Error::state);
            started_ = true;
            if (auto hit = try_resolve_cached(key, deadline)) co_return std::move(*hit);
            if (!key.use_cache) {
                if (!owner_.available()) co_return std::unexpected(Error::canceled);
                auto lease = group_.try_direct();
                if (!lease) co_return std::unexpected(Error::limit);
                direct_.emplace(context_, key.tcp, key.edns, key.subnet, key.protection.get());
                auto answer = co_await direct_->resolve_random(key.upstream, {key.cache.name, key.cache.type}, deadline);
                if (canceled_) co_return std::unexpected(Error::canceled);
                co_return answer;
            }
            auto recheck = [this](FlightGroup::Key const& joined) -> std::optional<FlightGroup::Rechecked> {
                auto cached = reader_ ? cache_.lookup_fresh(joined.cache, now_ms(), *reader_) : cache_.lookup_fresh(joined.cache, now_ms());
                if (!cached && cached.error() == d::CacheError::reader_required)
                    return FlightGroup::Rechecked{std::unexpected(Error::state), {}};
                if (cached && *cached) {
                    auto& entry = **cached;
                    auto expires = from_ms(entry.expires);
                    if (entry.answer) return FlightGroup::Rechecked{std::move(*entry.answer), expires};
                    if (entry.negative) return FlightGroup::Rechecked{std::unexpected(*entry.negative == d::NegativeKind::name_not_found ?
                        Error::name_not_found : Error::no_data), expires};
                    return FlightGroup::Rechecked{std::unexpected(Error::state), {}};
                }
                return {};
            };
            co_return co_await flight_.resolve(std::move(key), deadline, recheck);
        }
    };

    template<class Cache>
    class CoalescedDualResolver {
        using Clock = std::chrono::steady_clock;
        io::io_context& context_;
        Cache& cache_;
        typename Cache::Reader* reader_;
        FlightGroup& group_;
        FlightOwner<Cache>& owner_;
        std::array<std::optional<CoalescedCachedResolver<Cache>>, 2> active_;
        d::detail::AddressStrategy strategy_;
        bool tcp_, edns_, coordinated_refresh_, started_ = false, canceled_ = false;
        std::optional<d::ClientSubnet> subnet_;
        d::detail::FamilyCachePolicy disable_cache_;
        std::shared_ptr<d::detail::ProtectedQuery const> protection_;
    public:
        CoalescedDualResolver(io::io_context& context, Cache& cache, typename Cache::Reader* reader,
                              FlightGroup& group, FlightOwner<Cache>& owner, d::detail::AddressStrategy strategy,
                              bool tcp = false, bool disable_cache = false, bool edns = false,
                              bool coordinated_refresh = false,
                              std::optional<d::detail::FamilyCachePolicy> cache_policy = {}, std::optional<d::ClientSubnet> subnet = {},
                              std::shared_ptr<d::detail::ProtectedQuery const> protection = {})
            : context_(context), cache_(cache), reader_(reader), group_(group), owner_(owner),
              strategy_(strategy), tcp_(tcp), edns_(edns), coordinated_refresh_(coordinated_refresh), subnet_(subnet),
              disable_cache_(cache_policy.value_or(d::detail::FamilyCachePolicy{disable_cache, disable_cache})),
              protection_(std::move(protection)) {}
        CoalescedDualResolver(CoalescedDualResolver const&) = delete;
        auto cancel() noexcept -> void { canceled_ = true; for (auto& slot : active_) if (slot) slot->cancel(); }
    private:
        auto try_lookup_one(io::endpoint upstream, std::uint64_t view, std::string_view name, std::uint16_t type,
            std::uint64_t now) -> std::optional<FlightGroup::Result> {
            using Error = d::detail::ResolveError;
            if (subnet_ && !d::valid_client_subnet(*subnet_)) return std::unexpected(Error::state);
            if (disable_cache_[type == 1 ? 0 : 1]) return std::nullopt;
            d::CacheKey ck{view, std::string(name), type};
            auto cached = reader_ ? cache_.lookup_fresh(ck, now, *reader_) : cache_.lookup_fresh(ck, now);
            if (!cached && cached.error() == d::CacheError::reader_required) return std::unexpected(Error::state);
            if (cached && *cached) {
                auto& entry = **cached;
                if (entry.answer) return std::move(*entry.answer);
                if (entry.negative) return std::unexpected(*entry.negative == d::NegativeKind::name_not_found ?
                    Error::name_not_found : Error::no_data);
            }
            if (coordinated_refresh_) {
                auto stale = reader_ ? cache_.lookup_stale(ck, now, *reader_) : cache_.lookup_stale(ck, now);
                if (stale && *stale) {
                    try {
                        FlightGroup::Key key{std::move(ck), upstream, tcp_, edns_, true};
                        key.subnet = subnet_;
                        key.protection = protection_;
                        (void)owner_.start_refresh(std::move(key));
                    } catch (...) {}
                    return std::move((**stale).answer);
                }
            }
            return std::nullopt;
        }
    public:
        [[nodiscard]] auto try_resolve_cached(io::endpoint upstream, std::uint64_t view, std::string_view name,
            Clock::time_point deadline) -> std::optional<std::expected<std::vector<d::Address>, d::detail::ResolveError>> {
            using Error = d::detail::ResolveError;
            if (started_ || canceled_) return std::nullopt;
            if (subnet_ && !d::valid_client_subnet(*subnet_)) return std::unexpected(Error::state);
            auto const tp = Clock::now();
            if (tp >= deadline) return std::unexpected(Error::timeout);
            auto const ms_val = std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
            auto const now = ms_val < 0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms_val);
            d::detail::AddressAnswers<false> answers;
            auto types = d::detail::address_types(strategy_);
            auto count = d::detail::address_type_count(strategy_);
            for (unsigned i = 0; i < count; ++i) {
                auto hit = try_lookup_one(upstream, view, name, types[i], now);
                if (!hit) return std::nullopt;
                auto added = answers.add(std::move(*hit));
                if (!added) return std::unexpected(added.error());
            }
            return answers.finish();
        }
        template<bool Full>
        auto resolve_impl(io::endpoint upstream, std::uint64_t view, std::string name, Clock::time_point deadline)
            -> capy::task<std::expected<d::detail::AddressResult<Full>, d::detail::ResolveError>> {
            using Error = d::detail::ResolveError;
            if (started_) co_return std::unexpected(Error::state);
            started_ = true;
            if (canceled_) co_return std::unexpected(Error::canceled);
            if (subnet_ && !d::valid_client_subnet(*subnet_)) co_return std::unexpected(Error::state);
            auto const tp = Clock::now();
            if (tp >= deadline) co_return std::unexpected(Error::timeout);
            d::detail::AddressAnswers<Full> answers;
            auto types = d::detail::address_types(strategy_);
            auto count = d::detail::address_type_count(strategy_);
            auto const now_ms = [&] {
                auto const ms = std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
                return ms < 0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms);
            }();
            std::array<std::optional<FlightGroup::Result>, 2> results;
            for (unsigned i = 0; i < count; ++i)
                results[i] = try_lookup_one(upstream, view, name, types[i], now_ms);
            auto run_slot = [&](unsigned idx) -> capy::task<capy::results<FlightGroup::Result>> {
                active_[idx].emplace(context_, cache_, reader_, group_, owner_, coordinated_refresh_);
                FlightGroup::Key key{{view, name, types[idx]}, upstream, tcp_, edns_, !disable_cache_[types[idx] == 1 ? 0 : 1]};
                key.subnet = subnet_;
                key.protection = protection_;
                auto res = co_await active_[idx]->resolve(std::move(key), deadline);
                active_[idx].reset();
                co_return capy::results<FlightGroup::Result>{std::error_code{}, std::move(res)};
            };
            if (count == 2 && !results[0] && !results[1]) {
                auto [ec, r0, r1] = co_await capy::when_all(run_slot(0), run_slot(1));
                (void)ec;
                results[0] = std::move(r0);
                results[1] = std::move(r1);
            } else {
                for (unsigned i = 0; i < count; ++i) {
                    if (results[i]) continue;
                    if (Clock::now() >= deadline) co_return std::unexpected(Error::timeout);
                    auto [ec, r] = co_await run_slot(i);
                    (void)ec;
                    results[i] = std::move(r);
                }
            }
            if (canceled_) co_return std::unexpected(Error::canceled);
            for (unsigned i = 0; i < count; ++i) {
                auto added = answers.add(std::move(*results[i]));
                if (!added) co_return std::unexpected(added.error());
            }
            auto result = answers.finish();
            if (!result) co_return std::unexpected(result.error());
            co_return result;
        }
        auto resolve(io::endpoint upstream, std::uint64_t view, std::string name, Clock::time_point deadline)
            -> capy::task<std::expected<std::vector<d::Address>, d::detail::ResolveError>> {
            return resolve_impl<false>(upstream, view, std::move(name), deadline);
        }
        auto resolve_answer(io::endpoint upstream, std::uint64_t view, std::string name, Clock::time_point deadline)
            -> capy::task<std::expected<d::AddressAnswer, d::detail::ResolveError>> {
            return resolve_impl<true>(upstream, view, std::move(name), deadline);
        }
    };
}
