// Snell v6 outbound relay (TCP, UDP, connection reuse pool, shaping modes, and detour chaining).
module relay;
import std;
import proxy.v4;
import config;
import snell.record;
import snell.async_record;
import snell.client_start;
import snell.client_pool;
import snell.packet;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_client;
import net.datagram_frame;
import net.stream_relay;
import net.tcp_fast_open_stream;
import net.unified_stream;
import capy;
import corosio;
import :snell_common;

namespace relay::snell_detail {
    namespace {
        struct SnellV6Worker;
        struct SnellV6Profile {
            SnellDialTarget target;
            snell::v6::ClientOwner owner;
            std::uint32_t timeout;
            TcpSocketOptions options;
            WorkerEpoch workers_epoch{};
            std::mutex mutex;
            std::vector<std::unique_ptr<SnellV6Worker>> physical;
            std::vector<std::unique_ptr<SnellV6Worker>> layered;
            std::vector<std::unique_ptr<SnellV6Worker>> fast;
            SnellV6Profile(std::string_view h, std::uint16_t p, snell::v6::ClientCredential cred,
                           std::optional<std::size_t> b, std::uint32_t t, TcpSocketOptions o);
            ~SnellV6Profile();
        };

        template<class Socket>
        class SnellV6Relay {
            Session& session_;
            Socket& socket_;
            SnellV6Profile const& profile_;
            bool local_;
            std::optional<snell::v6::ClientStream<Socket>> stream_;
            std::optional<snell::v6::AsyncPacket<Socket>> packets_;
            net::DatagramDecoder packet_input_{net::DatagramFraming{}};
            std::vector<std::uint8_t> packet_output_;
            std::size_t packet_offset_ = 0;
            bool upload_started_ = false, download_started_ = false;
        public:
            SnellV6Relay(Session& session, Socket& socket, SnellV6Profile const& profile, bool local)
                : session_(session), socket_(socket), profile_(profile), local_(local) {}
            auto cancel() noexcept -> void {
                if (stream_) stream_->cancel();
                else if (packets_) packets_->cancel();
                else socket_.cancel();
            }
            auto start(corosio::endpoint destination, Clock::time_point deadline, std::string_view domain = {})
                -> capy::task<TunnelConnectResult> {
                if ((domain.empty() && !valid_destination(destination)) || Clock::now() >= deadline)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                snell::Request request{5, {}, domain.empty() ? destination.address().to_string() : std::string(domain), destination.port()};
                auto writer = co_await profile_.owner.start(socket_, std::move(request), {}, deadline);
                if (session_.closed) { socket_.cancel(); co_return TunnelConnectResult::failed; }
                if (!writer) co_return writer.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                stream_.emplace(socket_, profile_.owner, std::move(*writer));
                co_return TunnelConnectResult::connected;
            }
            auto start_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                auto connected = co_await profile_.owner.open_udp(socket_, deadline);
                if (session_.closed) { socket_.cancel(); co_return TunnelConnectResult::failed; }
                if (!connected) {
                    auto const& e = connected.error();
                    co_return std::holds_alternative<snell::IoError>(e) && std::get<snell::IoError>(e) == snell::IoError::timeout
                        ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                packets_.emplace(socket_, std::move(connected->reader), std::move(connected->writer), true);
                co_return TunnelConnectResult::connected;
            }
            auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
                if (packets_) {
                    auto packet = snell_frame_to_packet(packet_input_, data, true);
                    if (!packet) { cancel(); co_return false; }
                    auto sent = co_await packets_->send(*packet, Clock::now() + 300s);
                    if (sent) session_.touched = Clock::now();
                    co_return bool(sent);
                }
                if (!stream_) co_return false;
                auto ok = co_await stream_->send(data, Clock::now() + 300s);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }
            auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
                if (packets_) {
                    if (data.empty()) co_return std::unexpected("empty Snell v6 packet output buffer");
                    if (packet_offset_ == packet_output_.size()) {
                        auto packet = co_await packets_->receive(Clock::now() + 300s);
                        if (!packet) co_return std::unexpected("Snell v6 packet read failed");
                        auto framed = snell_packet_to_frame(*packet, false);
                        if (!framed) { cancel(); co_return std::unexpected(framed.error()); }
                        packet_output_ = std::move(*framed);
                        packet_offset_ = 0;
                    }
                    auto n = std::min(data.size(), packet_output_.size() - packet_offset_);
                    std::ranges::copy(std::span(packet_output_).subspan(packet_offset_, n), data.begin());
                    packet_offset_ += n;
                    session_.touched = Clock::now();
                    co_return n;
                }
                if (!stream_) co_return std::unexpected("Snell v6 stream not started");
                auto const read_timeout = stream_->reply_pending()
                    ? std::chrono::milliseconds(profile_.timeout ? profile_.timeout : 10000u)
                    : std::chrono::milliseconds(300000);
                auto value = co_await stream_->read(data, Clock::now() + read_timeout);
                if (!value) {
                    auto const& remote = stream_->reply_error();
                    if (remote && std::holds_alternative<snell::RemoteError>(*remote)) {
                        auto const& error = std::get<snell::RemoteError>(*remote);
                        co_return std::unexpected("Snell remote error " + std::to_string(error.code) + ": " + error.message);
                    }
                    co_return std::unexpected("Snell v6 stream read failed");
                }
                if (*value) session_.touched = Clock::now();
                co_return *value;
            }
            auto close_output() -> capy::task<bool> {
                return !stream_ ? ([]() -> capy::task<bool> { co_return false; }())
                    : stream_->close_output(Clock::now() + 300s);
            }
            auto upload() -> capy::task<bool> {
                if (upload_started_ || !stream_) co_return false;
                upload_started_ = true;
                co_return co_await net::stream_relay::upload(net::ByteRelayAdapter{
                    session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()});
            }
            auto download() -> capy::task<bool> {
                if (download_started_ || !stream_) co_return false;
                download_started_ = true;
                co_return co_await net::stream_relay::download(net::ByteRelayAdapter{
                    session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()});
            }
        };

        class SnellV6DirectTunnel {
            using Socket = net::UnifiedStreamSocket;
            SnellMode mode_; Session& session_; corosio::io_context& context_; SnellV6Profile const& profile_;
            TcpSocketOptions options_; TunnelFactory const* detour_;
            DnsSlot dns_; std::unique_ptr<LowerConnector> lower_; std::unique_ptr<SnellLower> lower_stream_;
            std::unique_ptr<corosio::tcp_socket> tcp_; std::unique_ptr<net::FastOpenStream> fast_;
            Socket socket_; SnellV6Relay<Socket> relay_;
            std::stop_source stop_; bool local_, starting_ = false, connected_ = false;
        public:
            SnellV6DirectTunnel(SnellMode mode, Session& s, corosio::io_context& c, SnellV6Profile const& p, bool local,
                                TcpSocketOptions options, TunnelFactory const* detour = nullptr)
                : mode_(mode), session_(s), context_(c), profile_(p), options_(std::move(options)), detour_(detour),
                  relay_(s, socket_, p, local), local_(local) {}
            auto cancel() noexcept -> void {
                stop_.request_stop(); dns_.cancel(); relay_.cancel();
                if (lower_) lower_->cancel(); if (fast_) fast_->cancel(); if (tcp_) tcp_->cancel();
            }
            auto connect(corosio::endpoint target) -> capy::task<TunnelConnectResult> { return connect_until(target, session_.started + std::chrono::milliseconds(profile_.timeout)); }
            auto connect_until(corosio::endpoint target, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start(target, deadline, false); }
            auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) { return start(corosio::endpoint(corosio::ipv4_address{}, port), deadline, false, domain); }
            auto start(corosio::endpoint target, Clock::time_point deadline, bool packets, std::string_view domain = {}) -> capy::task<TunnelConnectResult> {
                if (starting_ || connected_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                starting_ = true;
                struct Guard { SnellV6DirectTunnel& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
                auto bound = co_await bind_snell_socket(mode_, session_, context_, profile_.target, options_, detour_, dns_, lower_, lower_stream_, tcp_, fast_, socket_, deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (bound != TunnelConnectResult::connected) co_return bound;
                TunnelConnectResult result = packets ? co_await relay_.start_packets(deadline) : co_await relay_.start(target, deadline, domain);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (result != TunnelConnectResult::connected) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : result;
                connected_ = true; guard.done = true; co_return result;
            }
            auto send(std::span<std::uint8_t const> b) { return relay_.send(b); }
            auto read(std::span<std::uint8_t> b) { return relay_.read(b); }
            auto close_output() { return relay_.close_output(); }
            auto upload() { return relay_.upload(); }
            auto download() { return relay_.download(); }
            auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start({}, deadline, true); }
            auto has_uot() const noexcept -> bool { return false; }
            auto has_xudp() const noexcept -> bool { return false; }
            auto connect_uot() -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_uot_until(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_xudp() -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_xudp_until(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
        };

        class SnellV6Node {
            using Socket = net::UnifiedStreamSocket;
            using Stream = snell::v6::ClientStream<Socket>;
            SnellMode mode_;
            Session state_; OutboundContext env_; SnellV6Profile const& profile_; TcpSocketOptions options_; TunnelFactory const* detour_;
            DnsSlot dns_; std::unique_ptr<LowerConnector> lower_; std::unique_ptr<SnellLower> lower_stream_;
            std::unique_ptr<corosio::tcp_socket> tcp_; std::unique_ptr<net::FastOpenStream> fast_;
            Socket socket_; std::unique_ptr<Stream> stream_;
            std::optional<snell::v6::ClientReuse<Socket>> reusable_;
            bool stopping_ = false, open_ = false;
        public:
            SnellV6Node(SnellMode mode, OutboundContext const& env, SnellV6Profile const& profile,
                        TcpSocketOptions options, TunnelFactory const* detour)
                : mode_(mode), state_(env.context), env_(env), profile_(profile), options_(std::move(options)), detour_(detour) {
                state_.dns = env.resolve_dns(); state_.local_dns = env.resolve_local_dns();
                state_.tunnel_factories = env.factories; state_.direct_tcp_options = env.direct_options;
            }
            ~SnellV6Node() { cancel(); }
            [[nodiscard]] auto stopping() const noexcept -> bool { return stopping_; }
            [[nodiscard]] auto reusable() const noexcept -> bool { return !stopping_ && open_ && reusable_.has_value() && !stream_; }
            auto cancel() noexcept -> void {
                if (stopping_) return; stopping_ = true; dns_.cancel();
                if (stream_) stream_->cancel(); reusable_.reset();
                socket_.cancel(); if (lower_) lower_->cancel(); if (fast_) fast_->cancel(); if (tcp_) tcp_->cancel();
                state_.close();
            }
            auto connect(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (stopping_ || Clock::now() >= deadline)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (open_) co_return TunnelConnectResult::connected;
                auto bound = co_await bind_snell_socket(mode_, state_, env_.context, profile_.target, options_, detour_,
                    dns_, lower_, lower_stream_, tcp_, fast_, socket_, deadline);
                if (stopping_ || state_.closed) co_return TunnelConnectResult::failed;
                if (bound != TunnelConnectResult::connected) co_return bound;
                open_ = true;
                co_return TunnelConnectResult::connected;
            }
            auto start(corosio::endpoint target, Clock::time_point deadline, std::string_view domain = {}) -> capy::task<TunnelConnectResult> {
                if (stopping_ || stream_ || (domain.empty() && !valid_destination(target))) co_return TunnelConnectResult::failed;
                auto connected = co_await connect(deadline); if (connected != TunnelConnectResult::connected) co_return connected;
                snell::Request request{5, {}, domain.empty() ? target.address().to_string() : std::string(domain), target.port()};
                if (reusable_) {
                    auto resumed = co_await profile_.owner.resume_start(socket_, std::move(*reusable_), std::move(request), {}, deadline);
                    reusable_.reset();
                    if (stopping_) co_return TunnelConnectResult::failed;
                    if (!resumed) co_return resumed.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    stream_ = Stream::resume(socket_, profile_.owner, std::move(*resumed));
                    if (!stream_) co_return TunnelConnectResult::failed;
                } else {
                    auto writer = co_await profile_.owner.start(socket_, std::move(request), {}, deadline);
                    if (stopping_) co_return TunnelConnectResult::failed;
                    if (!writer) co_return writer.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    stream_ = std::make_unique<Stream>(socket_, profile_.owner, std::move(*writer));
                }
                co_return TunnelConnectResult::connected;
            }
            auto finish() -> bool {
                if (stopping_ || !stream_) return false;
                auto completed = stream_->finish(); if (!completed) return false;
                stream_.reset(); reusable_.emplace(std::move(*completed)); return true;
            }
            auto stream() noexcept -> Stream* { return stream_.get(); }
        };

        struct SnellV6Worker {
            SnellMode mode; OutboundContext env; SnellV6Profile const& profile; TcpSocketOptions options; TunnelFactory const* detour;
            snell::ClientPool<SnellV6Node> pool;
            SnellV6Worker(SnellMode m, OutboundContext const& e, SnellV6Profile const& p, TcpSocketOptions o, TunnelFactory const* d)
                : mode(m), env(e), profile(p), options(std::move(o)), detour(d), pool(e.context) {}
            auto create() -> std::unique_ptr<SnellV6Node> { return std::make_unique<SnellV6Node>(mode, env, profile, options, detour); }
        };
        SnellV6Profile::SnellV6Profile(std::string_view h, std::uint16_t p, snell::v6::ClientCredential cred,
            std::optional<std::size_t> b, std::uint32_t t, TcpSocketOptions o)
            : target{std::string(h), p, b}, owner(std::move(cred)), timeout(t), options(o) {}
        SnellV6Profile::~SnellV6Profile() = default;

        auto v6_slots(SnellV6Profile& profile, SnellMode mode) noexcept -> auto& {
            if (mode == SnellMode::layered) return profile.layered;
            if (mode == SnellMode::fast_open) return profile.fast;
            return profile.physical;
        }
        auto v6_find(SnellV6Profile& profile, SnellMode mode, corosio::io_context& context) noexcept -> SnellV6Worker* {
            for (auto const& worker : v6_slots(profile, mode))
                if (worker && &worker->env.context == &context) return worker.get();
            return nullptr;
        }
        auto v6_find_cached(SnellV6Profile& profile, SnellMode mode, corosio::io_context& context) noexcept -> SnellV6Worker* {
            return cached_worker_ptr<SnellV6Worker, SnellMode>(profile.workers_epoch, profile.mutex, &context, mode, [&]() noexcept {
                return v6_find(profile, mode, context);
            });
        }
        auto v6_initialize(SnellV6Profile& profile, SnellMode mode, OutboundContext const& env,
                           TunnelFactory const* detour, bool direct) -> bool {
            std::lock_guard lock(profile.mutex);
            if (v6_find(profile, mode, env.context) || (direct && !env.direct_options)) return false;
            auto& slots = v6_slots(profile, mode);
            auto slot = std::ranges::find_if(slots, [](auto const& value) { return !value; });
            bool append = slot == slots.end();
            if (append) slots.reserve(slots.size() + 1);
            auto worker = std::make_unique<SnellV6Worker>(mode, env, profile, direct ? *env.direct_options : profile.options, detour);
            worker->pool.start();
            if (!append) *slot = std::move(worker); else slots.push_back(std::move(worker));
            profile.workers_epoch.bump();
            return true;
        }
        auto v6_stop(SnellV6Profile& profile, corosio::io_context& context) noexcept -> void {
            for (auto mode : {SnellMode::physical, SnellMode::layered, SnellMode::fast_open}) {
                SnellV6Worker* worker = nullptr;
                { std::lock_guard lock(profile.mutex); worker = v6_find(profile, mode, context); if (worker) profile.workers_epoch.bump(); }
                if (worker) worker->pool.stop();
            }
        }
        auto v6_finish(SnellV6Profile& profile, corosio::io_context& context) noexcept -> void {
            std::lock_guard lock(profile.mutex);
            for (auto mode : {SnellMode::physical, SnellMode::layered, SnellMode::fast_open})
                for (auto& worker : v6_slots(profile, mode))
                    if (worker && &worker->env.context == &context) {
                        if (!worker->pool.drained()) std::terminate();
                        worker.reset(); profile.workers_epoch.bump(); break;
                    }
        }

        class SnellV6PooledTunnel {
            using Worker = SnellV6Worker; using Node = SnellV6Node; using Pool = snell::ClientPool<Node>;
            Session& session_; Worker& worker_;
            bool local_, starting_ = false, ready_ = false, finished_ = false, upload_started_ = false, download_started_ = false;
            std::stop_source stop_; std::optional<typename Pool::Lease> lease_; pro::proxy<TunnelFacade> packet_tunnel_;
        public:
            SnellV6PooledTunnel(Session& session, Worker& worker, bool local) : session_(session), worker_(worker), local_(local) {}
            ~SnellV6PooledTunnel() { cancel(); }
            auto cancel() noexcept -> void {
                stop_.request_stop(); if (packet_tunnel_) packet_tunnel_->cancel();
                if (lease_ && !finished_) { auto node = lease_->hold(); finished_ = node->finish(); if (!finished_) node->cancel(); }
            }
            auto connect(corosio::endpoint ep) -> capy::task<TunnelConnectResult> { return connect_until(ep, session_.started + std::chrono::milliseconds(worker_.profile.timeout)); }
            auto connect_domain(std::string_view d, std::uint16_t p, Clock::time_point dl) { return connect_until(corosio::endpoint(corosio::ipv4_address{}, p), dl, d); }
            auto connect_until(corosio::endpoint endpoint, Clock::time_point deadline, std::string_view domain = {}) -> capy::task<TunnelConnectResult> {
                if (starting_ || ready_ || packet_tunnel_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                starting_ = true;
                struct Guard { SnellV6PooledTunnel& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
                auto lease = worker_.pool.take([this] { return worker_.create(); }); if (!lease) co_return TunnelConnectResult::failed;
                lease_.emplace(std::move(*lease));
                auto result = co_await lease_->node().start(endpoint, deadline, domain);
                if (stop_.stop_requested() || session_.closed || lease_->node().stopping()) co_return TunnelConnectResult::failed;
                if (result != TunnelConnectResult::connected) co_return result;
                ready_ = true; guard.done = true; co_return result;
            }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (starting_ || ready_ || packet_tunnel_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                starting_ = true;
                struct Guard { SnellV6PooledTunnel& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
                packet_tunnel_ = pro::make_proxy<TunnelFacade, SnellV6DirectTunnel>(worker_.mode, session_, worker_.env.context,
                    worker_.profile, local_, worker_.options, worker_.detour);
                auto result = co_await packet_tunnel_->connect_packets(deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (result == TunnelConnectResult::connected) { ready_ = true; guard.done = true; }
                co_return result;
            }
            auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
                if (packet_tunnel_) co_return co_await packet_tunnel_->send(data);
                if (!ready_ || stop_.stop_requested()) co_return false;
                auto result = co_await lease_->node().stream()->send(data, Clock::now() + 300s);
                if (result) session_.touched = Clock::now();
                co_return result;
            }
            auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
                if (packet_tunnel_) co_return co_await packet_tunnel_->read(data);
                if (!ready_ || stop_.stop_requested()) co_return std::unexpected("Snell v6 stream closed");
                auto* stream = lease_->node().stream();
                auto const read_timeout = stream->reply_pending()
                    ? std::chrono::milliseconds(worker_.profile.timeout ? worker_.profile.timeout : 10000u)
                    : std::chrono::milliseconds(300000);
                auto result = co_await stream->read(data, Clock::now() + read_timeout);
                if (!result) {
                    auto const& remote = stream->reply_error();
                    if (remote && std::holds_alternative<snell::RemoteError>(*remote)) {
                        auto const& error = std::get<snell::RemoteError>(*remote);
                        co_return std::unexpected("Snell remote error " + std::to_string(error.code) + ": " + error.message);
                    }
                    co_return std::unexpected("Snell v6 stream read failed");
                }
                if (*result) session_.touched = Clock::now();
                co_return *result;
            }
            auto close_output() -> capy::task<bool> {
                if (packet_tunnel_) co_return co_await packet_tunnel_->close_output();
                if (!ready_ || stop_.stop_requested()) co_return false;
                co_return co_await lease_->node().stream()->close_output(Clock::now() + 300s);
            }
            auto relay_dir(bool up) -> capy::task<bool> {
                if (packet_tunnel_) co_return co_await (up ? packet_tunnel_->upload() : packet_tunnel_->download());
                auto& flag = up ? upload_started_ : download_started_;
                if (!ready_ || flag) co_return false;
                flag = true;
                net::ByteRelayAdapter adapter{session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()};
                co_return co_await (up ? net::stream_relay::upload(std::move(adapter)) : net::stream_relay::download(std::move(adapter)));
            }
            auto upload() -> capy::task<bool> { return relay_dir(true); }
            auto download() -> capy::task<bool> { return relay_dir(false); }
            auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
            auto has_uot() const noexcept -> bool { return false; } auto has_xudp() const noexcept -> bool { return false; }
            auto connect_uot() -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_uot_until(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_xudp() -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto connect_xudp_until(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
        };
    }

    auto make_snell_v6_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        if (effective_obfs(cfg.obfs_mode, cfg.http_obfs) != snell::ObfsMode::none ||
            !cfg.obfs_host.empty() || !cfg.obfs_uri.empty())
            return std::unexpected("Snell v6 does not support obfs options");
        std::optional<std::string_view> user;
        if (cfg.user_file) user = *cfg.user_file;
        auto cred = load_v6_client_credential(cfg.psk_file, to_v6_mode(cfg.mode), user);
        if (!cred) return std::unexpected(cred.error());
        bool const fast_open = cfg.tcp_fast_open.value_or(false);
        bool const reuse = cfg.reuse;
        auto profile = std::make_unique<SnellV6Profile>(
            cfg.host, cfg.port, std::move(*cred), cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.tcp_options);
        auto* borrowed = profile.get();
        TunnelFactory factory{[profile = std::move(profile), fast_open, reuse](Session& s, corosio::io_context& c, bool local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            if (reuse) {
                if (auto w = v6_find_cached(*profile, SnellMode::fast_open, c)) return pro::make_proxy<TunnelFacade, SnellV6PooledTunnel>(s, *w, local);
                if (auto w = v6_find_cached(*profile, SnellMode::physical, c)) return pro::make_proxy<TunnelFacade, SnellV6PooledTunnel>(s, *w, local);
                return {};
            }
            auto mode = (inherited ? inherited->tcp_fast_open.value_or(false) : fast_open) ? SnellMode::fast_open : SnellMode::physical;
            return pro::make_proxy<TunnelFacade, SnellV6DirectTunnel>(mode, s, c, *profile, local, inherited ? *inherited : profile->options);
        }, cfg.connect_timeout_ms, [borrowed, reuse](Session& s, corosio::io_context& c, TunnelFactory const& detour, bool local) -> pro::proxy<TunnelFacade> {
            if (reuse) {
                auto w = v6_find_cached(*borrowed, SnellMode::layered, c);
                return w ? pro::make_proxy<TunnelFacade, SnellV6PooledTunnel>(s, *w, local) : pro::proxy<TunnelFacade>{};
            }
            return pro::make_proxy<TunnelFacade, SnellV6DirectTunnel>(SnellMode::layered, s, c, *borrowed, local, borrowed->options, &detour);
        }, std::nullopt, cfg.tcp_options.configured() || fast_open};
        if (reuse) {
            factory.start_context = [borrowed, fast_open](OutboundContext const& env, TunnelFactory const* detour, bool direct) {
                auto fast = direct && env.direct_options ? env.direct_options->tcp_fast_open.value_or(false) : fast_open;
                return detour ? v6_initialize(*borrowed, SnellMode::layered, env, detour, direct)
                    : v6_initialize(*borrowed, fast ? SnellMode::fast_open : SnellMode::physical, env, nullptr, direct);
            };
            factory.stop_context = [borrowed](corosio::io_context& c) noexcept { v6_stop(*borrowed, c); };
            factory.quiesced_context = [borrowed](corosio::io_context& c) noexcept {
                std::lock_guard lock(borrowed->mutex);
                return std::ranges::none_of(std::array{SnellMode::physical, SnellMode::layered, SnellMode::fast_open},
                    [&](auto m) { auto* w = v6_find(*borrowed, m, c); return w && !w->pool.drained(); });
            };
            factory.finish_context = [borrowed](corosio::io_context& c) noexcept { v6_finish(*borrowed, c); };
        }
        return factory;
    }
}
