// Regression tests for R2B1-M9 (owned UDP shutdown drain limits) and R2B1-M6 (pointer-width ingress handles).
import std;
import capy;
import corosio;
import dns.cache;
import platform.socket_fast_io;
import relay;
import rules;
import ss_udp.inbounds;
import ss_udp.listener_ingress;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }

    auto test_owned_drain_bounded_on_blocking_work() -> void {
        // Phase 1: owned drain_udp_stop_context must NOT hang on a real corosio::io_context with an uncancelled 30s delay.
        io::io_context ctx;
        std::stop_source stop;
        bool timer_finished = false;
        auto waiter = [](bool& done) -> capy::task<> {
            (void)co_await io::delay(30s);
            done = true;
        };
        capy::run_async(ctx.get_executor(), stop.get_token())(waiter(timer_finished));

        auto const start = std::chrono::steady_clock::now();
        bool const ok = relay::udp_runtime::drain_udp_stop_context(ctx, true, []() noexcept { return false; }, 4, 6);
        auto const elapsed = std::chrono::steady_clock::now() - start;
        require(!ok, "owned drain returns false when uncancelled work exceeds deadline");
        require(elapsed < 1s, "owned drain returned within bounded deadline instead of blocking for 30s");
        require(!timer_finished, "uncancelled 30s delay did not fire");

        // Cancel and verify quiesce now succeeds immediately.
        stop.request_stop();
        auto quiesced = [&]() noexcept -> bool {
            try { ctx.restart(); return !ctx.poll_one() && ctx.stopped(); }
            catch (...) { return false; }
        };
        require(relay::udp_runtime::drain_udp_stop_context(ctx, true, quiesced, 4, 20),
                "owned drain quiesces cleanly once delay is cancelled");
        require(timer_finished, "cancelled delay coroutine completed");
    }

    auto test_owned_drain_bounded_on_spinning_work() -> void {
        // Wall-clock deadline must bound owned drain even when handlers keep firing every 1ms (resetting zero_progress).
        io::io_context ctx;
        std::stop_source stop;
        auto spin = []() -> capy::task<> {
            for (;;) {
                auto [ec] = co_await io::delay(1ms);
                if (ec) break;
            }
        };
        capy::run_async(ctx.get_executor(), stop.get_token())(spin());

        auto const start = std::chrono::steady_clock::now();
        bool const ok = relay::udp_runtime::drain_udp_stop_context(ctx, true, []() noexcept { return false; }, 4, 10);
        auto const elapsed = std::chrono::steady_clock::now() - start;
        require(!ok, "owned drain returns false on continuously spinning work past deadline");
        require(elapsed < 1s, "owned drain enforced wall-clock deadline despite continuous progress");

        stop.request_stop();
        ctx.restart();
        (void)ctx.run_for(500ms);
    }

    struct Phase2Hook {
        io::io_context* ctx = nullptr;
        std::stop_source stop;
        bool spawned = false;
    };
    inline Phase2Hook* g_phase2 = nullptr;

    struct StuckSetup : relay::udp_runtime::DefaultCacheSetup {
        [[nodiscard]] auto start(io::io_context& c, relay::DnsRouting const& cfg) -> std::error_code {
            if (g_phase2) g_phase2->ctx = &c;
            return DefaultCacheSetup::start(c, cfg);
        }
        auto stop_end() noexcept -> void {
            DefaultCacheSetup::stop_end();
            if (!g_phase2 || !g_phase2->ctx || g_phase2->spawned) return;
            g_phase2->spawned = true;
            auto hold = []() -> capy::task<> { (void)co_await io::delay(30s); };
            capy::run_async(g_phase2->ctx->get_executor(), g_phase2->stop.get_token())(hold());
        }
    };

    auto test_owned_inbounds_phase2_deadline() -> void {
        // Real BasicUdpInbounds with owned io_context and a stuck task posted into its context during stop_end().
        Phase2Hook hook;
        g_phase2 = &hook;
        struct Reset { ~Reset() { g_phase2 = nullptr; } } reset;

        relay::udp_runtime::BasicUdpInbounds<StuckSetup> inbounds;
        relay::DnsRouting dns_cfg;
        dns_cfg.servers.push_back({});
        require(!inbounds.start(dns_cfg), "BasicUdpInbounds owned start");

        auto const start = std::chrono::steady_clock::now();
        bool const stopped = inbounds.stop(4, 6);
        auto const elapsed = std::chrono::steady_clock::now() - start;
        require(!stopped, "BasicUdpInbounds owned Phase 2 returns false when post-stop_end work remains past deadline");
        require(elapsed < 1s, "BasicUdpInbounds owned Phase 2 did not block indefinitely on context.run()");
        hook.stop.request_stop();
        require(inbounds.stop(4, 20), "BasicUdpInbounds owned stop succeeds after stuck delay is cancelled");
    }

    auto test_ingress_pointer_width_handle() -> void {
        shadowsocks::detail::UdpListenerIngress ingress;
        auto const ep = io::endpoint(io::ipv4_address::loopback(), 12345);
        auto empty_dup = ingress.duplicate(ep, 2, false);
        require(empty_dup.has_value() && empty_dup->handle == platform::kInvalidSocketHandle,
                "empty ingress duplicate returns kInvalidSocketHandle");

        platform::SocketPeer local{4, {127, 0, 0, 1}, 0};
        auto bound = platform::open_bound_udp_socket_handle(local);
        require(bound.has_value() && bound->handle != platform::kInvalidSocketHandle, "open bound udp socket");
        struct Guard { std::uintptr_t h; ~Guard() { platform::close_unadopted_socket(h); } } g_orig{bound->handle};
        auto const bound_ep = io::endpoint(io::ipv4_address::loopback(), bound->local.port);
        int owner_tag = 0;
        ingress.add(bound_ep, 1, bound->handle, &owner_tag, 0, nullptr, nullptr, nullptr);
        auto dup = ingress.duplicate(bound_ep, 2, false);
        require(dup.has_value() && dup->handle != platform::kInvalidSocketHandle && dup->handle != bound->handle && dup->receive,
                "ingress duplicate returns distinct pointer-width socket handle");
        Guard g_dup{dup->handle};
        ingress.remove(&owner_tag);

        auto bad_read = shadowsocks::detail::UdpListenerIngress::read(platform::kInvalidSocketHandle, {});
        require(!bad_read.has_value(), "ingress read rejects kInvalidSocketHandle cleanly");
    }
}

auto main() -> int {
    test_owned_drain_bounded_on_blocking_work();
    test_owned_drain_bounded_on_spinning_work();
    test_owned_inbounds_phase2_deadline();
    test_ingress_pointer_width_handle();
    std::println("drain_limit: ALL PASSED");
    return 0;
}
