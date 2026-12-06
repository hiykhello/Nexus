export module dns.message_udp_listener;
import std;
import dns.message;
import dns.message_program;
import dns.message_cache;
import dns.input_budget;
import dns.policy;
import capy;
import corosio;

export namespace dns {
    class MessageUdpListener {
        using Clock = std::chrono::steady_clock;
        struct Slot {
            struct Request {
                InputBudget::Lease lease;
                QueryMessage query;
                Request(InputBudget::Lease&& reservation, QueryMessage&& value) noexcept
                    : lease(std::move(reservation)), query(std::move(value)) {}
            };
            MessageRuleSnapshot snapshot;
            MessageProgram program;
            std::optional<Request> request;
            corosio::endpoint peer;
            std::array<std::uint8_t, 16> source{};
            std::uint8_t source_size = 0;
            bool active = true;
            Slot(corosio::io_context& context, std::span<policy::DnsRule const> rules,
                std::span<MessageUpstream const> upstreams, std::size_t fallback, QueryMessage query,
                InputBudget::Lease&& lease, corosio::endpoint endpoint, MessageCache* cache, bool disable_cache,
                MessageRuleSnapshot retained);
            auto finish() noexcept -> void { program.finish_send(); request.reset(); active = false; }
        };
        struct ErrorSlot {
            Bytes response;
            corosio::endpoint peer;
            bool active = true;
        };
        corosio::io_context& context_;
        corosio::udp_socket socket_;
        std::span<policy::DnsRule const> rules_;
        std::span<MessageUpstream const> upstreams_;
        std::size_t fallback_, limit_;
        std::chrono::milliseconds timeout_;
        MessageCache* cache_;
        bool disable_cache_;
        InputBudget& input_budget_;
        InputBudget& query_budget_;
        std::optional<InputBudget::Lease> input_;
        MessageRuleSource source_;
        std::vector<std::unique_ptr<Slot>> slots_;
        capy::async_mutex writer_;
        std::vector<std::unique_ptr<ErrorSlot>> errors_;
        std::stop_source receive_stop_;
        bool started_ = false, stopped_ = false, receiving_ = false;
        std::exception_ptr failure_;
        std::error_code io_failure_;
        std::uint64_t dropped_ = 0, send_failures_ = 0;
        auto reap() -> void;
        auto send_error(ErrorSlot& slot) -> capy::task<>;
        auto serve(Slot& slot) -> capy::task<>;
        auto receive(std::unique_ptr<std::uint8_t[]> storage, bool const* admitted) -> capy::task<>;
    public:
        MessageUdpListener(corosio::io_context& context, std::span<policy::DnsRule const> rules,
            std::span<MessageUpstream const> upstreams, std::size_t fallback, std::size_t limit,
            std::chrono::milliseconds timeout, MessageCache* cache = nullptr, bool disable_cache = false,
            InputBudget* input_budget = nullptr, InputBudget* query_budget = nullptr, MessageRuleSource source = {});
        ~MessageUdpListener();
        MessageUdpListener(MessageUdpListener const&) = delete;
        auto operator=(MessageUdpListener const&) -> MessageUdpListener& = delete;
        // A staged listener may bind and allocate before its owner opens admission.
        auto start(corosio::endpoint endpoint, bool const* admitted = nullptr) -> std::error_code;
        auto local_endpoint() const -> corosio::endpoint;
        auto begin_drain() noexcept -> void;
        auto stop() noexcept -> void;
        auto drained() noexcept -> bool;
        auto failure() const noexcept -> std::exception_ptr;
        auto io_failure() const noexcept -> std::error_code;
        auto healthy() const noexcept -> bool;
        auto dropped() const noexcept -> std::uint64_t;
        auto send_failures() const noexcept -> std::uint64_t;
    };
}
