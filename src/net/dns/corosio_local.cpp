module dns.corosio_local;
import std;
import capy;
import corosio;

namespace dns::detail {
    template<bool Full>
    auto DirectLocalLookup::resolve_impl(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string name,
        std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<AddressResult<Full>,ResolveError>> {
        if (canceled_) co_return std::unexpected(ResolveError::canceled);
        AddressAnswers<Full> answers;
        auto types=address_types(strategy);
        auto count=address_type_count(strategy);
        if (binding_.configured()) bound_.emplace(make_bound_query(binding_,tcp));
        else bound_.reset();
        for (unsigned i=0;i<count;++i) {
            if (canceled_) co_return std::unexpected(ResolveError::canceled);
            if (std::chrono::steady_clock::now()>=deadline) co_return std::unexpected(ResolveError::timeout);
            active_.emplace(context_,tcp,false,subnet_,bound_ ? &*bound_ : nullptr);
            auto result=co_await active_->resolve_random(endpoint,{name,types[i]},deadline);
            active_.reset();
            if (canceled_) co_return std::unexpected(ResolveError::canceled);
            auto added=answers.add(std::move(result));
            if (!added) co_return std::unexpected(added.error());
        }
        co_return answers.finish();
    }
    auto DirectLocalLookup::resolve(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string const& name,
        std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<std::vector<Address>,ResolveError>> {
        return resolve_impl<false>(endpoint,tcp,strategy,name,deadline);
    }
    auto DirectLocalLookup::resolve_answer(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string const& name,
        std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
        return resolve_impl<true>(endpoint,tcp,strategy,name,deadline);
    }
    auto DirectLocalResolver::resolve(std::string input,std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<std::vector<Address>,ResolveError>> {
        return resolver_.resolve(std::move(input),deadline);
    }
    auto DirectLocalResolver::resolve_answer(std::string input,std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
        return resolver_.resolve_answer(std::move(input),deadline);
    }
}
