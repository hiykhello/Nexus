export module desktop.async_worker;

import std;

export namespace desktop {
    // Move-only nullary task wrapper with 48-byte SBO and zero virtual dispatch
    // (portable across libstdc++, MSVC STL, and libc++ 23).
    class AsyncTask {
        enum class Op : std::uint8_t { invoke, move, destroy };
        using OpsFn = auto (*)(Op, void*, void*) -> void;

        static constexpr std::size_t kInlineSize = 48;
        static constexpr std::size_t kInlineAlign = alignof(std::max_align_t);

        template <typename Fn>
        static constexpr bool kFitsInline =
            sizeof(Fn) <= kInlineSize &&
            alignof(Fn) <= kInlineAlign &&
            std::is_nothrow_move_constructible_v<Fn>;

        template <typename Fn>
        static auto inline_ops(Op op, void* dst, void* src) -> void {
            if (op == Op::invoke) {
                (*std::launder(static_cast<Fn*>(dst)))();
            } else if (op == Op::move) {
                auto* s = std::launder(static_cast<Fn*>(src));
                std::construct_at(static_cast<Fn*>(dst), std::move(*s));
                std::destroy_at(s);
            } else {
                std::destroy_at(std::launder(static_cast<Fn*>(dst)));
            }
        }

        template <typename Fn>
        static auto heap_ops(Op op, void* dst, void* src) -> void {
            if (op == Op::invoke) {
                (**std::launder(static_cast<Fn**>(dst)))();
            } else if (op == Op::move) {
                auto** s = std::launder(static_cast<Fn**>(src));
                std::construct_at(static_cast<Fn**>(dst), *s);
                *s = nullptr;
            } else {
                delete *std::launder(static_cast<Fn**>(dst));
            }
        }

        auto reset() noexcept -> void {
            if (auto fn = std::exchange(ops_, nullptr)) {
                fn(Op::destroy, storage_.data(), nullptr);
            }
        }

        alignas(kInlineAlign) std::array<std::byte, kInlineSize> storage_{};
        OpsFn ops_ = nullptr;
    public:
        AsyncTask() noexcept = default;
        AsyncTask(std::nullptr_t) noexcept {}
        ~AsyncTask() { reset(); }

        AsyncTask(AsyncTask&& other) noexcept : ops_(std::exchange(other.ops_, nullptr)) {
            if (ops_) ops_(Op::move, storage_.data(), other.storage_.data());
        }
        auto operator=(AsyncTask&& other) noexcept -> AsyncTask& {
            if (this != &other) {
                reset();
                ops_ = std::exchange(other.ops_, nullptr);
                if (ops_) ops_(Op::move, storage_.data(), other.storage_.data());
            }
            return *this;
        }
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
            }
            if constexpr (kFitsInline<Fn>) {
                std::construct_at(reinterpret_cast<Fn*>(storage_.data()), std::forward<F>(f));
                ops_ = &inline_ops<Fn>;
            } else {
                std::construct_at(reinterpret_cast<Fn**>(storage_.data()), new Fn(std::forward<F>(f)));
                ops_ = &heap_ops<Fn>;
            }
        }

        explicit operator bool() const noexcept { return ops_ != nullptr; }
        auto operator()() -> void {
            if (ops_) ops_(Op::invoke, storage_.data(), nullptr);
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
