module;
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/tcp_socket.hpp>

module relay;
import std;
import functional;
import corosio;
import :tcp_listener_helpers;

namespace relay {
    using namespace tcp_listener_detail;
    using namespace std::chrono_literals;

    auto TcpAdmission::attach(std::uint64_t gen, Server* srv, bool threaded) -> void {
        std::lock_guard lock(mutex);
        std::erase_if(entries, [srv](Entry const& e) { return e.server == srv; });
        entries.push_back({gen, srv, threaded});
    }
    auto TcpAdmission::detach(Server* srv) noexcept -> void {
        std::lock_guard lock(mutex);
        std::erase_if(entries, [srv](Entry const& e) { return e.server == srv; });
    }
    auto TcpAdmission::publish(std::uint64_t next, functional::function_ref<void() noexcept> prepare) -> bool {
        std::vector<Entry> retire_local, retire_threaded;
        {
            std::lock_guard lock(mutex);
            if (next <= generation.load(std::memory_order_relaxed)) return false;
            auto it = std::remove_if(entries.begin(), entries.end(), [&](Entry const& e) {
                if (e.generation >= next) return false;
                (e.threaded ? retire_threaded : retire_local).push_back(e);
                return true;
            });
            entries.erase(it, entries.end());
        }
        for (auto const& e : retire_local) e.server->retire_acceptor();
        if (!retire_threaded.empty()) {
            struct Quiesce {
                std::mutex m; std::condition_variable cv; std::size_t pending = 0;
                auto done() noexcept -> void { std::lock_guard lk(m); if (pending && --pending == 0) cv.notify_one(); }
                static auto retire_task(Server* srv, std::shared_ptr<Quiesce> st) -> capy::task<> { srv->retire_acceptor(); st->done(); co_return; }
            };
            auto state = std::make_shared<Quiesce>();
            state->pending = retire_threaded.size();
            for (auto const& e : retire_threaded) {
                capy::run_async(e.server->context.get_executor(), [] {}, [state](std::exception_ptr) noexcept { state->done(); })(Quiesce::retire_task(e.server, state));
            }
            std::unique_lock lk(state->m);
            state->cv.wait_for(lk, 500ms, [&] { return state->pending == 0; });
        }
        std::lock_guard lock(mutex);
        if (next <= generation.load(std::memory_order_relaxed)) return false;
        prepare();
        generation.store(next, std::memory_order_release);
        return true;
    }

    namespace {
        struct HandoffPendingGuard {
            std::atomic<std::size_t>* counter = nullptr;
            HandoffPendingGuard() noexcept = default;
            explicit HandoffPendingGuard(std::atomic<std::size_t>& c) noexcept : counter(&c) {
                counter->fetch_add(1, std::memory_order_acq_rel);
            }
            HandoffPendingGuard(HandoffPendingGuard const&) = delete;
            auto operator=(HandoffPendingGuard const&) -> HandoffPendingGuard& = delete;
            HandoffPendingGuard(HandoffPendingGuard&& other) noexcept
                : counter(std::exchange(other.counter, nullptr)) {}
            auto operator=(HandoffPendingGuard&& other) noexcept -> HandoffPendingGuard& {
                if (this != &other) { release(); counter = std::exchange(other.counter, nullptr); }
                return *this;
            }
            ~HandoffPendingGuard() { release(); }
            auto release() noexcept -> void {
                if (auto* c = std::exchange(counter, nullptr)) c->fetch_sub(1, std::memory_order_acq_rel);
            }
        };
    }

    auto Server::use_single_acceptor_handoff(unsigned count) const noexcept -> bool {
#if defined(_WIN32)
        return count > 1;
#else
        return count > 1 && force_single_acceptor_handoff;
#endif
    }

    auto Server::worker_session_counts_for_test() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> counts;
        counts.reserve(workers.size());
        for (auto const& w : workers) counts.push_back(w->dispatched_sessions.load(std::memory_order_relaxed));
        return counts;
    }

    auto Server::start_handoff_worker(io::endpoint bound_ep, Inbound inbound,
        std::shared_ptr<TcpAdmission> gate, std::uint64_t generation) -> std::expected<void, std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (auto active = activate_context(); !active) return std::unexpected(active.error());
        admission = std::move(gate);
        listener_generation = generation;
        if (admission) admission->attach(listener_generation, this, true);
        inbound_type = inbound;
        bound_listener = bound_ep;
        running = true;
        accepting = false;
        sessions.reserve(64);
        return {};
    }

    auto Server::accept_handed_off(NativeSocketHandle& fd) -> void {
        if (!running || handoff_closed.load(std::memory_order_acquire) ||
            drain_requested.load(std::memory_order_acquire) ||
            (admission && admission->generation.load(std::memory_order_acquire) != listener_generation))
            return;
        io::tcp_socket sock(context);
        if (auto err = sock.assign(fd); err) return;
        fd = kInvalidSocket;
        dispatch_accepted(std::move(sock));
    }

    auto Server::route_accepted(io::tcp_socket&& accepted) -> void {
        if (handoff_targets.size() <= 1) {
            dispatch_accepted(std::move(accepted));
            return;
        }
        auto const idx = handoff_rr++ % handoff_targets.size();
        if (idx == 0) {
            dispatch_accepted(std::move(accepted));
            return;
        }
        auto* target = handoff_targets[idx];
        if (!target || target->handoff_closed.load(std::memory_order_acquire) ||
            target->drain_requested.load(std::memory_order_acquire))
            return;
        auto [rel_err, raw_fd] = accepted.release();
        if (rel_err || !is_valid_native_socket(raw_fd)) return;
        AdoptedNativeSocket owned(raw_fd);
        HandoffPendingGuard guard(target->pending_handoffs);
        struct HandoffTask {
            static auto run(Server* dst, AdoptedNativeSocket sock, HandoffPendingGuard g) -> capy::task<> {
                (void)g;
                if (dst) dst->accept_handed_off(sock.handle_ref());
                co_return;
            }
        };
        try {
            capy::run_async(target->context.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                HandoffTask::run(target, std::move(owned), std::move(guard)));
        } catch (...) {
        }
    }
}
