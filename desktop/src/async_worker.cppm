export module desktop.async_worker;

import std;

export namespace desktop {
    // Move-only nullary task wrapper (portable across libstdc++, MSVC STL, and libc++ 23).
    class AsyncTask {
        struct Concept {
            virtual ~Concept() = default;
            virtual auto invoke() -> void = 0;
        };
        template <typename F>
        struct Model final : Concept {
            F fn;
            explicit Model(F&& f) : fn(std::move(f)) {}
            auto invoke() -> void override { fn(); }
        };
        std::unique_ptr<Concept> impl_;
    public:
        AsyncTask() noexcept = default;
        AsyncTask(std::nullptr_t) noexcept {}
        AsyncTask(AsyncTask&&) noexcept = default;
        auto operator=(AsyncTask&&) noexcept -> AsyncTask& = default;
        AsyncTask(AsyncTask const&) = delete;
        auto operator=(AsyncTask const&) -> AsyncTask& = delete;

        template <typename F>
            requires (!std::same_as<std::remove_cvref_t<F>, AsyncTask> &&
                      !std::same_as<std::remove_cvref_t<F>, std::nullptr_t> &&
                      std::invocable<std::decay_t<F>&>)
        AsyncTask(F&& f) {
            using Fn = std::decay_t<F>;
            if constexpr (std::is_pointer_v<Fn>) {
                if (!f) return;
            } else if constexpr (requires (Fn const& g) { static_cast<bool>(g); }) {
                if (!f) return;
            }
            impl_ = std::make_unique<Model<Fn>>(Fn(std::forward<F>(f)));
        }

        explicit operator bool() const noexcept { return impl_ != nullptr; }
        auto operator()() -> void {
            if (impl_) impl_->invoke();
        }
    };

    // Serialized background worker offloading blocking IPC and child-process
    // operations away from the Slint UI event loop thread.
    class AsyncWorker {
        std::mutex mutex_;
        std::condition_variable_any cv_;
        std::deque<AsyncTask> queue_;
        bool stopping_ = false;
        std::jthread thread_;

        auto run(this AsyncWorker& self, std::stop_token st) -> void;
    public:
        AsyncWorker();
        ~AsyncWorker();
        AsyncWorker(AsyncWorker const&) = delete;
        auto operator=(AsyncWorker const&) -> AsyncWorker& = delete;

        auto post(this AsyncWorker& self, AsyncTask task) -> bool;
        auto stop(this AsyncWorker& self) -> void;
    };
}
