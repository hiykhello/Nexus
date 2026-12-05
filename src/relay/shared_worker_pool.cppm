// Process-wide thread-per-core shared worker pool for ordinary TCP listeners.
export module relay:shared_worker_pool;
import std;
import corosio;
import functional;

export namespace relay {
    class Server;

    // Shares N pinned single-threaded io_contexts across all ordinary TCP listeners
    // so K listeners x N workers run on strictly N worker threads instead of K * N.
    class SharedWorkerPool {
        struct Impl;
        Impl* impl_ = nullptr;
        explicit SharedWorkerPool(Impl* impl) noexcept : impl_(impl) {}
    public:
        ~SharedWorkerPool() noexcept;
        SharedWorkerPool(SharedWorkerPool const&) = delete;
        auto operator=(SharedWorkerPool const&) -> SharedWorkerPool& = delete;

        [[nodiscard]] static auto create(unsigned workers)
            -> std::expected<std::unique_ptr<SharedWorkerPool>, std::error_code>;

        [[nodiscard]] auto worker_count() const noexcept -> unsigned;
        [[nodiscard]] auto running() const noexcept -> bool;
        [[nodiscard]] auto context(std::size_t index) noexcept -> corosio::io_context&;

        auto ensure_started() -> void;
        auto stop() noexcept -> void;

        // Executes fn synchronously on slot `index`'s thread (or inline before start).
        auto exec_on_worker(std::size_t index, functional::function_ref<void()> fn) -> void;
        // Must only be called from slot `index`'s owning thread (via exec_on_worker).
        auto attach_on_worker(std::size_t index, Server* parent, Server* worker) -> void;
        auto detach_on_worker(std::size_t index, Server* worker) noexcept -> void;
    };
}
