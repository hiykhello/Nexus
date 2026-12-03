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
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/tcp_socket.hpp>

module relay;
import std;
import functional;
import corosio;
import :tcp_listener_helpers;

namespace relay {
    using namespace tcp_listener_detail;
    using namespace std::chrono_literals;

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

    auto Server::begin_quiesce_for_publish(
        functional::move_only_function<void(bool, NativeSocketHandle) noexcept> on_done) noexcept -> void {
        accepting = false;
        staged_listener.close();
        if (!listener || !listener->is_open()) {
            if (on_done) on_done(true, kInvalidSocket);
            return;
        }
#if defined(_WIN32)
        if (accept_task_active) {
            retire_for_publish = true;
            retire_done = std::move(on_done);
            listener->cancel();
            return;
        }
        bool ok = dissociate_native_socket(listener->native_handle());
        NativeSocketHandle released = kInvalidSocket;
        if (ok) {
            auto [ec, fd] = listener->release();
            if (!ec && is_valid_native_socket(fd)) released = fd;
            else ok = false;
        }
        if (on_done) on_done(ok, released);
#else
        auto [ec, fd] = listener->release();
        bool const ok = !ec && is_valid_native_socket(fd);
        if (on_done) on_done(ok, ok ? fd : kInvalidSocket);
#endif
    }

    auto Server::finish_retire_for_publish() noexcept -> void {
        retire_for_publish = false;
        staged_listener.close();
        bool ok = true;
        NativeSocketHandle released = kInvalidSocket;
        if (listener && listener->is_open()) {
#if defined(_WIN32)
            ok = dissociate_native_socket(listener->native_handle());
            if (ok) {
                auto [ec, fd] = listener->release();
                if (!ec && is_valid_native_socket(fd)) released = fd;
                else ok = false;
            }
#else
            auto [ec, fd] = listener->release();
            if (!ec && is_valid_native_socket(fd)) released = fd;
            else ok = false;
#endif
        }
        if (auto cb = std::exchange(retire_done, nullptr)) cb(ok, released);
        else close_native_socket(released);
    }

    auto Server::adopt_staged_listener() noexcept -> bool {
        if (listener && listener->is_open()) return true;
        if (!staged_listener.valid()) return running;
        if (!accepting || !listener) return false;
        auto fd = staged_listener.release();
        if (auto error = listener->assign(fd)) {
            staged_listener = RetainedListener(fd);
            return false;
        }
        return true;
    }

    auto Server::revert_adopted_listener() noexcept -> void {
        if (!listener || !listener->is_open()) return;
#if defined(_WIN32)
        (void)dissociate_native_socket(listener->native_handle());
#endif
        auto [ec, fd] = listener->release();
        if (!ec && is_valid_native_socket(fd)) staged_listener = RetainedListener(fd);
    }

    auto Server::rearm_after_failed_publish(NativeSocketHandle raw_fd) noexcept -> void {
        AdoptedNativeSocket owned(raw_fd);
        retire_for_publish = false;
        retire_done = nullptr;
        if (!running || !listener) return;
        if (admission && admission->generation.load(std::memory_order_acquire) != listener_generation) return;
        if (!listener->is_open() && owned.valid()) {
            if (auto ec = listener->assign(owned.handle_ref())) return;
            (void)owned.release();
        }
        if (!listener->is_open()) return;
        accepting = true;
        if (accept_task_active) { accept_rearmed = true; return; }
        try { launch_accept_loop(); } catch (...) { accepting = false; }
    }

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
        std::vector<Entry> retire, adopt;
        {
            std::lock_guard lock(mutex);
            if (next <= generation.load(std::memory_order_relaxed)) return false;
            auto it = std::remove_if(entries.begin(), entries.end(), [&](Entry const& e) {
                if (e.generation < next) { retire.push_back(e); return true; }
                if (e.generation == next) adopt.push_back(e);
                return false;
            });
            entries.erase(it, entries.end());
        }

        struct QuiesceState {
            static auto post_worker(Server* dst, functional::move_only_function<void() noexcept> fn) noexcept -> bool {
                if (!dst) return false;
                std::unique_lock lk(dst->handoff_mutex);
                if (dst->handoff_closed.load(std::memory_order_acquire)) return false;
                HandoffPendingGuard guard(dst->pending_handoffs);
                struct Task {
                    static auto run(functional::move_only_function<void() noexcept> f, HandoffPendingGuard g) -> capy::task<> {
                        (void)g; f(); co_return;
                    }
                };
                try {
                    capy::run_async(dst->context.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                        Task::run(std::move(fn), std::move(guard)));
                    return true;
                } catch (...) { return false; }
            }
            std::mutex m; std::condition_variable cv;
            std::size_t pending = 0; bool all_ok = true; bool canceled = false; bool rollback_dispatched = false;
            std::vector<std::pair<Server*, AdoptedNativeSocket>> released;
            auto finish_one(Server* srv, bool ok, Server::NativeSocketHandle fd, bool dec) noexcept -> void {
                AdoptedNativeSocket owned(fd);
                bool rearm_late = false;
                {
                    std::lock_guard lk(m);
                    if (!ok) all_ok = false;
                    if (rollback_dispatched) {
                        rearm_late = true;
                    } else if (owned.valid()) {
                        try { released.emplace_back(srv, std::move(owned)); } catch (...) { all_ok = false; }
                    }
                    if (dec && pending && --pending == 0) cv.notify_one();
                }
                if (rearm_late && srv && (owned.valid() || (srv->running && srv->listener && srv->listener->is_open()))) {
                    try {
                        auto shared_fd = std::make_shared<AdoptedNativeSocket>(std::move(owned));
                        (void)post_worker(srv, [srv, shared_fd]() noexcept {
                            srv->rearm_after_failed_publish(shared_fd->release());
                        });
                    } catch (...) {}
                }
            }
        };
        auto qstate = std::make_shared<QuiesceState>();
        qstate->released.reserve(retire.size());

        std::vector<Entry> retire_threaded;
        for (auto const& e : retire) {
            if (e.threaded) { retire_threaded.push_back(e); continue; }
            auto local_done = std::make_shared<bool>(false);
            e.server->begin_quiesce_for_publish([qstate, local_done, srv = e.server](bool ok, Server::NativeSocketHandle fd) noexcept {
                qstate->finish_one(srv, ok, fd, false);
                *local_done = true;
            });
#if defined(_WIN32)
            auto const deadline = Clock::now() + 500ms;
            while ((!*local_done || e.server->accept_task_active) && Clock::now() < deadline) {
                e.server->context.restart();
                if (!e.server->context.poll_one()) {
                    auto const now = Clock::now(); if (now >= deadline) break;
                    e.server->context.restart(); (void)e.server->context.run_one_until(std::min(now + 10ms, deadline));
                }
            }
            if (!*local_done || e.server->accept_task_active) {
                if (!*local_done) {
                    e.server->retire_done = nullptr;
                    e.server->retire_for_publish = false;
                }
                std::lock_guard lk(qstate->m); qstate->all_ok = false;
            }
#endif
        }
        if (!retire_threaded.empty()) {
            { std::lock_guard lk(qstate->m); qstate->pending = retire_threaded.size(); }
            for (auto const& e : retire_threaded) {
                if (!QuiesceState::post_worker(e.server, [srv = e.server, qstate]() noexcept {
                        {
                            std::lock_guard lk(qstate->m);
                            if (qstate->canceled) {
                                if (qstate->pending && --qstate->pending == 0) qstate->cv.notify_one();
                                return;
                            }
                        }
                        srv->begin_quiesce_for_publish([srv, qstate](bool ok, Server::NativeSocketHandle fd) noexcept {
                            qstate->finish_one(srv, ok, fd, true);
                        });
                    })) {
                    qstate->finish_one(e.server, true, Server::kInvalidSocket, true);
                }
            }
            std::unique_lock lk(qstate->m);
            if (!qstate->cv.wait_for(lk, 500ms, [&] { return qstate->pending == 0; })) {
                qstate->canceled = true; qstate->all_ok = false;
            }
        }

        bool phase_ok = false;
        { std::lock_guard lk(qstate->m); phase_ok = qstate->all_ok; }

        // Adopt replacement listeners BEFORE committing generation so any Windows IOCP
        // assign() failure leaves the prior generation intact and rejects publish().
        std::vector<Entry> adopted;
        if (phase_ok) {
            for (auto const& e : adopt) {
                bool ok = false;
                if (!e.threaded) {
                    ok = e.server->adopt_staged_listener();
                } else {
                    struct AdoptSync { std::mutex m; std::condition_variable cv; bool done = false, ok = false; };
                    auto st = std::make_shared<AdoptSync>();
                    if (QuiesceState::post_worker(e.server, [srv = e.server, st]() noexcept {
                            bool const res = srv->adopt_staged_listener();
                            std::lock_guard lk(st->m); st->ok = res; st->done = true; st->cv.notify_one();
                        })) {
                        std::unique_lock lk(st->m);
                        ok = st->cv.wait_for(lk, 500ms, [&] { return st->done; }) && st->ok;
                    }
                }
                if (!ok) { phase_ok = false; break; }
                adopted.push_back(e);
            }
        }

        if (phase_ok) {
            std::lock_guard lock(mutex);
            if (next > generation.load(std::memory_order_relaxed)) {
                prepare();
                generation.store(next, std::memory_order_release);
                return true;
            }
        }

        // Rollback: release any adopted replacement listeners and re-arm retired acceptors.
        for (auto const& e : adopted) {
            if (!e.threaded) { e.server->revert_adopted_listener(); continue; }
            struct Sync { std::mutex m; std::condition_variable cv; bool done = false; };
            auto st = std::make_shared<Sync>();
            if (QuiesceState::post_worker(e.server, [srv = e.server, st]() noexcept {
                    srv->revert_adopted_listener();
                    std::lock_guard lk(st->m); st->done = true; st->cv.notify_one();
                })) {
                std::unique_lock lk(st->m);
                st->cv.wait_for(lk, 500ms, [&] { return st->done; });
            }
        }
        {
            std::lock_guard lock(mutex);
            for (auto const& e : retire) {
                if (!e.server->handoff_closed.load(std::memory_order_acquire)) {
                    std::erase_if(entries, [&](Entry const& x) { return x.server == e.server; });
                    entries.push_back(e);
                }
            }
        }
        std::vector<std::pair<Server*, AdoptedNativeSocket>> to_restore;
        {
            std::lock_guard lk(qstate->m);
            qstate->canceled = true;
            qstate->rollback_dispatched = true;
            to_restore.swap(qstate->released);
        }
        for (auto const& e : retire) {
            AdoptedNativeSocket fd;
            for (auto& [srv, sock] : to_restore) {
                if (srv == e.server && sock.valid()) { fd = std::move(sock); break; }
            }
            if (!e.threaded) { e.server->rearm_after_failed_publish(fd.release()); continue; }
            struct Sync { std::mutex m; std::condition_variable cv; bool done = false; };
            auto st = std::make_shared<Sync>();
            auto shared_fd = std::make_shared<AdoptedNativeSocket>(std::move(fd));
            if (QuiesceState::post_worker(e.server, [srv = e.server, shared_fd, st]() noexcept {
                    srv->rearm_after_failed_publish(shared_fd->release());
                    std::lock_guard lk(st->m); st->done = true; st->cv.notify_one();
                })) {
                std::unique_lock lk(st->m);
                st->cv.wait_for(lk, 500ms, [&] { return st->done; });
            }
        }
        return false;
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

    auto Server::accept_handed_off(NativeSocketHandle& fd, SessionQuota::Lease&& lease) -> void {
        if (!running || shedding_memory() || handoff_closed.load(std::memory_order_acquire) ||
            drain_requested.load(std::memory_order_acquire) ||
            (admission && admission->generation.load(std::memory_order_acquire) != listener_generation))
            return;
        io::tcp_socket sock(context);
        if (auto err = sock.assign(fd); err) return;
        fd = kInvalidSocket;
        dispatch_accepted(std::move(sock), std::move(lease));
    }

    auto Server::route_accepted(io::tcp_socket&& accepted) -> void {
        if (shedding_memory()) return;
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
        if (!target || target->shedding_memory() ||
            target->handoff_closed.load(std::memory_order_acquire) ||
            target->drain_requested.load(std::memory_order_acquire))
            return;
        auto lease = quota.try_acquire();
        if (!lease) return;
#if defined(_WIN32)
        if (!dissociate_native_socket(accepted.native_handle())) {
            dispatch_accepted(std::move(accepted), std::move(lease));
            return;
        }
#endif
        auto [rel_err, raw_fd] = accepted.release();
        if (rel_err || !is_valid_native_socket(raw_fd)) return;
        AdoptedNativeSocket owned(raw_fd);
        std::unique_lock lk(target->handoff_mutex);
        if (target->handoff_closed.load(std::memory_order_acquire) ||
            target->drain_requested.load(std::memory_order_acquire))
            return;
        HandoffPendingGuard guard(target->pending_handoffs);
        struct HandoffTask {
            static auto run(Server* dst, AdoptedNativeSocket sock, SessionQuota::Lease l, HandoffPendingGuard g) -> capy::task<> {
                (void)g;
                if (dst) dst->accept_handed_off(sock.handle_ref(), std::move(l));
                co_return;
            }
        };
        try {
            capy::run_async(target->context.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                HandoffTask::run(target, std::move(owned), std::move(*lease), std::move(guard)));
        } catch (...) {
        }
    }
}
