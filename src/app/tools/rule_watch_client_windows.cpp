module cli.rule_watch_client;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        while (!interrupted.load(std::memory_order_acquire)) {
            auto const now = std::chrono::steady_clock::now();
            if (now >= next) break;
            auto const slice = std::min(next, now + std::chrono::milliseconds(50));
            if (watch.client) {
                auto& ctx = watch.client->executor();
                bool done = false;
                auto waiter = [](std::chrono::steady_clock::time_point dl) -> capy::task<> {
                    (void)co_await corosio::delay(dl);
                };
                ctx.restart();
                capy::run_async(ctx.get_executor(),
                    [&]() noexcept { done = true; ctx.stop(); },
                    [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(slice));
                while (!done) {
                    if (ctx.stopped()) ctx.restart();
                    if (!ctx.run() && !ctx.stopped()) break;
                }
            } else {
                std::mutex mu;
                std::condition_variable cv;
                std::unique_lock lk(mu);
                (void)cv.wait_until(lk, slice, [] { return interrupted.load(std::memory_order_acquire) != 0; });
            }
        }
    }
}
