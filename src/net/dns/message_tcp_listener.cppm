export module dns.message_tcp_listener;
import std;
import dns.message_tcp;
import dns.message_program;
import dns.message_cache;
import dns.input_budget;
import dns.policy;
import capy;
import corosio;

export namespace dns {
    class MessageTcpListener {
        using Clock = std::chrono::steady_clock;
        struct Slot {
            corosio::tcp_socket socket;
            MessageTcpConnection connection;
            std::array<std::uint8_t, 16> source{};
            std::uint8_t source_size = 0;
            std::uint16_t source_port = 0;
            bool active = true;
            Slot(corosio::tcp_socket peer, corosio::io_context& context, std::span<policy::DnsRule const> rules,
                std::span<MessageUpstream const> upstreams, std::size_t fallback, MessageCache* cache,
                bool disable_cache, InputBudget* input_budget, InputBudget* query_budget,
                MessageRuleSource const& rule_source);
            auto stop() noexcept -> void { connection.cancel(); socket.close(); }
        };
        corosio::io_context& context_;
        corosio::tcp_acceptor acceptor_;
        std::span<policy::DnsRule const> rules_;
        std::span<MessageUpstream const> upstreams_;
        std::size_t fallback_, limit_, max_requests_;
        MessageCache* cache_;
        bool disable_cache_;
        InputBudget* input_budget_;
        InputBudget* query_budget_;
        std::chrono::milliseconds timeout_;
        MessageRuleSource source_;
        std::vector<std::unique_ptr<Slot>> slots_;
        bool started_ = false, stopped_ = false, admitting_ = false, accepting_ = false;
        std::exception_ptr failure_;
        std::error_code io_failure_;
        auto reap() -> void;
        static auto serve(Slot& slot, std::chrono::milliseconds timeout, std::size_t requests) -> capy::task<>;
        auto accept_loop(bool const* admitted) -> capy::task<>;
    public:
        MessageTcpListener(corosio::io_context& context, std::span<policy::DnsRule const> rules,
            std::span<MessageUpstream const> upstreams, std::size_t fallback, std::size_t limit,
            std::chrono::milliseconds timeout, std::size_t max_requests, MessageCache* cache = nullptr,
            bool disable_cache = false, InputBudget* input_budget = nullptr, InputBudget* query_budget = nullptr,
            MessageRuleSource source = {});
        ~MessageTcpListener();
        MessageTcpListener(MessageTcpListener const&) = delete;
        auto operator=(MessageTcpListener const&) -> MessageTcpListener& = delete;
        // A staged listener may bind and allocate before its owner opens admission.
        auto start(corosio::endpoint endpoint, bool const* admitted = nullptr) -> std::error_code;
        auto local_endpoint() const -> corosio::endpoint;
        auto begin_drain() noexcept -> void;
        auto stop() noexcept -> void;
        auto drained() noexcept -> bool;
        auto failure() const noexcept -> std::exception_ptr;
        auto io_failure() const noexcept -> std::error_code;
        auto healthy() const noexcept -> bool;
    };
}
