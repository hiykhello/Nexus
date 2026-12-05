// Thread-per-core SharedWorkerPool and Server pooled-worker lifecycle implementation.
module;
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/delay.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/endpoint.hpp>

module relay;
import std;
import capy;
import corosio;
import functional;
import dns.tls_query;
import platform.worker_affinity;
import :tcp_listener_helpers;

namespace relay {
    using namespace tcp_listener_detail;
    using namespace std::chrono_literals;

    struct SharedWorkerPool::Impl {
        struct Entry {
            Server* parent = nullptr;
            Server* worker = nullptr;
            bool failed_reported = false;
        };
        struct CmdNode {
            functional::function_ref<void()> fn;
            std::mutex mu;
            std::condition_variable cv;
            bool done = false;
            std::exception_ptr ex;
            CmdNode* next = nullptr;
            explicit CmdNode(functional::function_ref<void()> f) noexcept : fn(f) {}
        };
        struct Slot {
            std::unique_ptr<io::io_context> io;
            dns::TlsQueryMaintenance dns_maint;
            std::vector<Entry> servers;
            std::mutex ctrl_mu;
            std::condition_variable ctrl_cv;
            CmdNode* cmd_head = nullptr;
            CmdNode* cmd_tail = nullptr;
            std::atomic_bool has_cmds{false};
            std::atomic_bool stop_requested{false};
            std::atomic_bool exited{false};
            std::thread thread;
        };
        std::vector<std::unique_ptr<Slot>> slots;
        bool started = false;

        static auto run_cmd_list(CmdNode* head) noexcept -> void {
            while (head) {
                auto* cur = head;
                head = cur->next;
                cur->next = nullptr;
                try { cur->fn(); } catch (...) { cur->ex = std::current_exception(); }
                {
                    std::lock_guard slk(cur->mu);
                    cur->done = true;
                    cur->cv.notify_one();
                }
            }
        }

        static auto drain_cmds(Slot& slot) noexcept -> void {
            if (!slot.has_cmds.load(std::memory_order_acquire)) return;
            CmdNode* list = nullptr;
            {
                std::lock_guard lk(slot.ctrl_mu);
                list = std::exchange(slot.cmd_head, nullptr);
                slot.cmd_tail = nullptr;
                slot.has_cmds.store(false, std::memory_order_release);
            }
            run_cmd_list(list);
        }

        static auto fail_all_attached(Slot& slot) noexcept -> void {
            for (auto& e : slot.servers) {
                if (e.parent && !e.failed_reported) {
                    e.failed_reported = true;
                    try { e.parent->record_failure({FailureKind::worker, {}}); } catch (...) {}
                    e.parent->failed = true;
                    e.parent->stopping = true;
                    e.parent->context.stop();
                }
            }
        }

        static auto run_slot_bounded(Slot& slot, std::chrono::milliseconds wait) -> void {
            struct Guard {
                io::io_context& ctx;
                std::stop_source stop{};
                bool armed = false, done = false;
                ~Guard() {
                    if (!armed || done) return;
                    stop.request_stop();
                    while (!done) {
                        ctx.restart();
                        try { if (!ctx.run_one()) break; } catch (...) {}
                    }
                }
            } guard{*slot.io};
            auto finish = [&]() noexcept { guard.done = true; slot.io->stop(); };
            capy::run_async(slot.io->get_executor(), guard.stop.get_token(), finish,
                [finish](std::exception_ptr) noexcept { finish(); })(
                [](std::chrono::milliseconds d) -> capy::task<> { (void)co_await io::delay(d); }(wait));
            guard.armed = true;
            slot.io->restart();
            if (slot.has_cmds.load(std::memory_order_seq_cst) ||
                slot.stop_requested.load(std::memory_order_seq_cst)) {
                guard.stop.request_stop();
                return;
            }
            (void)slot.io->run();
        }

        static auto run_slot(Slot& slot, std::size_t index, std::size_t count) noexcept -> void {
            platform::apply_worker_affinity(index, count);
            try {
                while (!slot.stop_requested.load(std::memory_order_acquire)) {
                    drain_cmds(slot);
                    if (slot.stop_requested.load(std::memory_order_acquire)) break;
                    if (slot.servers.empty()) {
                        std::unique_lock lk(slot.ctrl_mu);
                        slot.ctrl_cv.wait_for(lk, 50ms, [&] {
                            return slot.stop_requested.load(std::memory_order_acquire) || slot.cmd_head != nullptr;
                        });
                        continue;
                    }
                    auto wait = 200ms;
                    bool has_active = false;
                    for (auto& e : slot.servers) {
                        if (!e.worker || e.failed_reported) continue;
                        if (e.parent && e.parent->drain_requested.load(std::memory_order_acquire))
                            e.worker->begin_drain();
                        auto const cap = e.worker->prepare_poll();
                        if (e.worker->drain_requested.load(std::memory_order_relaxed)) {
                            wait = (e.worker->sessions.empty() && !e.worker->drained()) ? 0ms : std::min(wait, 20ms);
                        } else if (!e.worker->sessions.empty()) {
                            wait = std::min(wait, 100ms);
                        }
                        wait = std::min(wait, cap);
                        has_active = true;
                    }
                    if (!has_active) {
                        std::unique_lock lk(slot.ctrl_mu);
                        slot.ctrl_cv.wait_for(lk, 50ms, [&] {
                            return slot.stop_requested.load(std::memory_order_acquire) || slot.cmd_head != nullptr;
                        });
                        continue;
                    }
                    if (wait <= 0ms) {
                        slot.io->restart();
                        if (slot.has_cmds.load(std::memory_order_seq_cst) ||
                            slot.stop_requested.load(std::memory_order_seq_cst))
                            continue;
                        (void)slot.io->poll();
                    } else {
                        run_slot_bounded(slot, wait);
                    }
                    auto const now = Clock::now();
                    for (auto& e : slot.servers) {
                        if (!e.worker || e.failed_reported) continue;
                        e.worker->finish_poll(now, false);
                        if (!e.worker->running) {
                            e.failed_reported = true;
                            if (e.parent) {
                                e.parent->record_failure(e.worker->get_failure().value_or(RuntimeFailure{FailureKind::worker, {}}));
                                e.parent->failed = true;
                                e.parent->stopping = true;
                                e.parent->context.stop();
                            }
                        }
                    }
                    slot.dns_maint.poll(*slot.io, now);
                }
                drain_cmds(slot);
            } catch (...) {
                fail_all_attached(slot);
            }
            for (auto it = slot.servers.rbegin(); it != slot.servers.rend(); ++it) {
                if (it->worker && !it->worker->worker_stopped) it->worker->stop();
            }
            slot.servers.clear();
            CmdNode* tail = nullptr;
            {
                std::lock_guard lk(slot.ctrl_mu);
                slot.exited.store(true, std::memory_order_release);
                tail = std::exchange(slot.cmd_head, nullptr);
                slot.cmd_tail = nullptr;
                slot.has_cmds.store(false, std::memory_order_release);
            }
            run_cmd_list(tail);
            slot.ctrl_cv.notify_all();
        }
    };

    SharedWorkerPool::~SharedWorkerPool() noexcept {
        stop();
        delete impl_;
        impl_ = nullptr;
    }

    auto SharedWorkerPool::create(unsigned workers)
        -> std::expected<std::unique_ptr<SharedWorkerPool>, std::error_code> {
        if (!workers) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        try {
            auto impl = std::make_unique<Impl>();
            impl->slots.reserve(workers);
            for (unsigned i = 0; i < workers; ++i) {
                auto io = make_shared_io_context();
                if (!io) return std::unexpected(io.error());
                auto slot = std::make_unique<Impl::Slot>();
                slot->io = std::move(*io);
                impl->slots.push_back(std::move(slot));
            }
            return std::unique_ptr<SharedWorkerPool>(new SharedWorkerPool(impl.release()));
        } catch (std::system_error const& e) {
            return std::unexpected(e.code());
        } catch (std::bad_alloc const&) {
            return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
        }
    }

    auto SharedWorkerPool::worker_count() const noexcept -> unsigned {
        return impl_ ? static_cast<unsigned>(impl_->slots.size()) : 0u;
    }

    auto SharedWorkerPool::running() const noexcept -> bool {
        return impl_ && impl_->started;
    }

    auto SharedWorkerPool::context(std::size_t index) noexcept -> io::io_context& {
        return *impl_->slots[index]->io;
    }

    auto SharedWorkerPool::ensure_started() -> void {
        if (!impl_ || impl_->started) return;
        auto const count = impl_->slots.size();
        std::size_t launched = 0;
        try {
            for (std::size_t i = 0; i < count; ++i) {
                auto* slot = impl_->slots[i].get();
                slot->stop_requested.store(false, std::memory_order_relaxed);
                slot->exited.store(false, std::memory_order_relaxed);
                slot->thread = std::thread([slot, i, count] { Impl::run_slot(*slot, i, count); });
                ++launched;
            }
            impl_->started = true;
        } catch (...) {
            for (std::size_t i = 0; i < launched; ++i) {
                auto& s = *impl_->slots[i];
                {
                    std::lock_guard lk(s.ctrl_mu);
                    s.stop_requested.store(true, std::memory_order_seq_cst);
                }
                s.ctrl_cv.notify_all();
                s.io->stop();
            }
            for (std::size_t i = 0; i < launched; ++i) {
                if (impl_->slots[i]->thread.joinable()) impl_->slots[i]->thread.join();
            }
            throw;
        }
    }

    auto SharedWorkerPool::stop() noexcept -> void {
        if (!impl_ || !impl_->started) return;
        for (auto& sp : impl_->slots) {
            {
                std::lock_guard lk(sp->ctrl_mu);
                sp->stop_requested.store(true, std::memory_order_seq_cst);
            }
            sp->ctrl_cv.notify_all();
            sp->io->stop();
        }
        for (auto& sp : impl_->slots) {
            if (sp->thread.joinable()) sp->thread.join();
        }
        impl_->started = false;
    }

    auto SharedWorkerPool::exec_on_worker(std::size_t index, functional::function_ref<void()> fn) -> void {
        auto& slot = *impl_->slots[index];
        if (!impl_->started || !slot.thread.joinable() || std::this_thread::get_id() == slot.thread.get_id()) {
            fn();
            return;
        }
        Impl::CmdNode cmd{fn};
        {
            std::lock_guard lk(slot.ctrl_mu);
            if (slot.exited.load(std::memory_order_acquire)) {
                fn();
                return;
            }
            if (slot.cmd_tail) slot.cmd_tail->next = &cmd;
            else slot.cmd_head = &cmd;
            slot.cmd_tail = &cmd;
            slot.has_cmds.store(true, std::memory_order_seq_cst);
        }
        slot.ctrl_cv.notify_one();
        slot.io->stop();
        std::unique_lock slk(cmd.mu);
        cmd.cv.wait(slk, [&] { return cmd.done; });
        if (cmd.ex) std::rethrow_exception(cmd.ex);
    }

    auto SharedWorkerPool::attach_on_worker(std::size_t index, Server* parent, Server* worker) -> void {
        auto& servers = impl_->slots[index]->servers;
        servers.push_back({parent, worker, false});
    }

    auto SharedWorkerPool::detach_on_worker(std::size_t index, Server* worker) noexcept -> void {
        auto& servers = impl_->slots[index]->servers;
        std::erase_if(servers, [worker](Impl::Entry const& e) noexcept { return e.worker == worker; });
    }

    auto Server::stop_pooled_workers() noexcept -> void {
        auto& state = *this;
        if (!state.shared_pool) {
            state.workers.clear();
            state.pooled_workers = false;
            state.handoff_active = false;
            state.running = false;
            state.admission.reset();
            return;
        }
        auto stop_slot = [&](std::size_t idx) noexcept {
            if (idx >= state.workers.size() || !state.workers[idx]) return;
            auto owned = std::move(state.workers[idx]);
            auto* ptr = owned.get();
            try {
                state.shared_pool->exec_on_worker(idx, [&]() {
                    state.shared_pool->detach_on_worker(idx, ptr);
                    if (!ptr->worker_stopped) ptr->stop();
                    owned.reset();
                });
            } catch (...) {}
        };
        if (state.handoff_active && !state.workers.empty()) {
            state.workers[0]->worker_stop_requested.store(true, std::memory_order_release);
            stop_slot(0);
        }
        state.stopping.store(true, std::memory_order_release);
        for (std::size_t i = state.handoff_active ? 1u : 0u; i < state.workers.size(); ++i)
            stop_slot(i);
        state.workers.clear();
        state.pooled_workers = false;
        state.handoff_active = false;
        state.running = false;
        state.admission.reset();
    }

    auto Server::start_pooled_listeners(io::endpoint endpoint, Inbound inbound, unsigned count,
        Server const* previous, bool single_acceptor) -> std::expected<std::uint16_t, std::error_code> {
        auto& state = *this;
        state.stopping = false;
        state.failed = false;
        state.handoff_active = false;
        state.pooled_workers = true;
        auto bound = endpoint.port();
        auto start_worker = [&](Server& worker, bool reuse, NativeSocketHandle shared_fd) -> std::expected<std::uint16_t, std::error_code> {
            worker.admission = admission;
            worker.listener_generation = listener_generation;
            auto result = worker.start_one(endpoint, inbound, reuse, shared_fd, true);
            if (result && admission) {
                auto dup = duplicate_native_socket(worker.staged_listener.fd);
                if (!dup) return std::unexpected(dup.error());
                RetainedListener retained(*dup);
                retained_listeners.push_back(std::move(retained));
            }
            return result;
        };
        try {
            retained_listeners.reserve(single_acceptor ? 1u : count);
            for (unsigned i = 0; i < count; ++i) {
                std::unique_ptr<Server> worker;
                std::expected<std::uint16_t, std::error_code> wres = bound;
                state.shared_pool->exec_on_worker(i, [&] {
                    struct WorkerGuard {
                        std::unique_ptr<Server>& w;
                        bool committed = false;
                        ~WorkerGuard() noexcept {
                            if (!committed && w) {
                                if (!w->worker_stopped) w->stop();
                                w.reset();
                            }
                        }
                    } wg{worker};
                    worker = std::unique_ptr<Server>(new Server(state.shared_pool->context(i), WorkerContext{}));
                    worker->splice_max_idle_pipes = state.splice_pipes
                        ? std::clamp<std::size_t>(state.splice_pipes->limit() / count, 2, std::max<std::size_t>(16, state.splice_max_idle_pipes))
                        : state.splice_max_idle_pipes;
                    worker->inherit_routing(state, i, count);
                    if (single_acceptor && i > 0) {
                        if (auto r = worker->start_handoff_worker(endpoint, inbound, admission, listener_generation); !r) {
                            wres = std::unexpected(r.error());
                            return;
                        }
                    } else {
                        auto shared_fd = (previous && i < previous->retained_listeners.size()) ? previous->retained_listeners[i].fd : kInvalidSocket;
                        wres = start_worker(*worker, !single_acceptor, shared_fd);
                        if (!wres) return;
                    }
                    state.shared_pool->attach_on_worker(i, &state, worker.get());
                    wg.committed = true;
                });
                if (!wres) {
                    state.stop_pooled_workers();
                    retained_listeners.clear();
                    return std::unexpected(wres.error());
                }
                if (!(single_acceptor && i > 0)) {
                    bound = *wres;
                    endpoint = io::endpoint(endpoint.address(), bound);
                }
                state.workers.push_back(std::move(worker));
            }
            if (single_acceptor) {
                std::vector<Server*> targets;
                targets.reserve(state.workers.size());
                for (auto const& w : state.workers) targets.push_back(w.get());
                state.shared_pool->exec_on_worker(0, [&] {
                    state.workers[0]->handoff_targets = std::move(targets);
                });
                state.handoff_active = true;
            }
            state.bound_listener = endpoint;
            state.inbound_type = inbound;
            state.running = true;
            state.publish_detour(true);
            state.shared_pool->ensure_started();
        } catch (std::system_error const& error) {
            stop();
            return std::unexpected(error.code());
        } catch (...) {
            stop();
            throw;
        }
        return bound;
    }
}
