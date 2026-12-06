module dns.input_budget;
import std;

namespace dns {
    auto InputBudget::acquire(std::size_t bytes) noexcept -> std::optional<Lease> {
        auto used=used_.load(std::memory_order_relaxed);
        for(;;) {
            if(bytes>limit_ || used>limit_-bytes)return {};
            if(used_.compare_exchange_weak(used,used+bytes,std::memory_order_acquire,std::memory_order_relaxed))
                return Lease(*this,bytes);
        }
    }
    auto default_input_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_listener_query_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_message_override_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_upstream_receive_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_serial_response_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_message_race_result_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
    auto default_address_race_result_budget() noexcept -> InputBudget& {
        static InputBudget budget(32*1024*1024);
        return budget;
    }
}
