module;
#include <boost/capy/buffers.hpp>
#include <boost/capy/cond.hpp>
#include <boost/capy/coro_chain.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/when_all.hpp>
#include <boost/capy/when_any.hpp>
#include <boost/capy/ex/root_promise_base.hpp>
#include <boost/capy/ex/run.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/ex/execution_context.hpp>
#include <boost/capy/ex/async_waker.hpp>
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/ex/this_coro.hpp>
#include <boost/capy/ex/async_mutex.hpp>

export module capy;
export import coro.quitter;
export using std::is_error_condition_enum;
export namespace boost::capy { using ::boost::capy::make_error_condition; }
export namespace capy {
    namespace this_coro { using ::boost::capy::this_coro::stop_token; }
    using ::boost::capy::await_context;
    using ::boost::capy::execution_context;
    using ::boost::capy::const_buffer;
    using ::boost::capy::mutable_buffer;
    using ::boost::capy::frame_cb;
    using ::boost::capy::work_node;
    using ::boost::capy::chain_state;
    using ::boost::capy::coro_chain;
    using ::boost::capy::chain_queue;
    using ::boost::capy::work_item;
    using ::boost::capy::work_queue;
    using ::boost::capy::root_promise_base;
    using ::boost::capy::task;
    using ::coro::quitter;
    using ::boost::capy::when_all;
    using ::boost::capy::when_any;
    using ::boost::capy::results;
    using ::boost::capy::cond;
    using ::boost::capy::make_error_condition;
    using ::boost::capy::run;
    using ::boost::capy::run_async;
    using ::boost::capy::async_waker;
    using ::boost::capy::async_event;
    using ::boost::capy::async_mutex;
    using ::boost::capy::get_current_frame_allocator;
    using ::boost::capy::set_current_frame_allocator;
    inline auto is_timeout(std::error_code const& error) -> bool {
        return error == ::boost::capy::make_error_condition(::boost::capy::cond::timeout);
    }
    inline auto is_eof(std::error_code const& error) -> bool {
        return error == ::boost::capy::make_error_condition(::boost::capy::cond::eof);
    }

    struct YieldToExecutor {
        auto await_ready() const noexcept -> bool { return false; }
        auto await_suspend(std::coroutine_handle<> h, await_context const* ctx) const noexcept
            -> std::coroutine_handle<> {
            ctx->executor.post(ctx->park(h));
            return std::noop_coroutine();
        }
        auto await_resume() const noexcept -> void {}
    };

    [[nodiscard]] inline constexpr auto yield_to_executor() noexcept -> YieldToExecutor {
        return {};
    }
}
