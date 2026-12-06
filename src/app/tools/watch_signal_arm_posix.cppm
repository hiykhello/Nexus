// POSIX signal wake arm for rule watch clients.
export module cli.watch_signal_arm;
import std;
import corosio;
import platform.os_fs;

export namespace cli::rule_fetch_detail {
    inline std::atomic<int> interrupted{0};
    inline std::atomic<int> watch_wake_wr{-1};
    inline std::atomic<std::uint32_t> watch_wake_inflight{0};
    static_assert(std::atomic<int>::is_always_lock_free);
    static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

    extern "C" inline void stop_rule_watch(int) {
        interrupted.store(1, std::memory_order_release);
        watch_wake_inflight.fetch_add(1, std::memory_order_seq_cst);
        platform::write_fd_signal_safe(watch_wake_wr.load(std::memory_order_seq_cst), 1);
        watch_wake_inflight.fetch_sub(1, std::memory_order_seq_cst);
    }

    struct Signals {
        using Handler = void (*)(int);
        int rd_ = -1, wr_ = -1;
        Handler interrupt = nullptr;
        Handler terminate = nullptr;
        Signals() noexcept;
        ~Signals();
        [[nodiscard]] auto installed() const noexcept -> bool;
        [[nodiscard]] auto wake_fd() const noexcept -> int { return rd_; }
    };

    class WatchSignalArm {
        corosio::io_context* ctx_ = nullptr;
        std::optional<corosio::posix_stream_descriptor> desc_;
        std::stop_source arm_stop_;
        bool active_ = false;
    public:
        WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, int wake_fd, bool watch_mode = false);
        WatchSignalArm(WatchSignalArm const&) = delete;
        auto operator=(WatchSignalArm const&) -> WatchSignalArm& = delete;
        auto disarm() noexcept -> void;
        ~WatchSignalArm();
    };
}
