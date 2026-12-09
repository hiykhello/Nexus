export module quic.http3_session;
import std;
import quic.connection;
import quic.http3;
import ngtcp2;
import nghttp3;

export namespace quic {
    // Pure HTTP/3-over-QUIC application session (RFC 9114) without proxy or
    // MASQUE extensions. Bridges ngtcp2 transport callbacks and nghttp3 stream
    // framing with deferred streaming body flow-control credit.
    template<class Tls, class Hooks>
    class Http3Session {
    public:
        using Transport = Connection<Tls, Http3Session>;
        using Http3Conn = Http3<Http3Session>;

    private:
        Tls& tls_;
        Hooks& hooks_;
        nghttp3::nghttp3_mem memory_;
        Transport* transport_ = nullptr;
        Http3Conn http3_{*this};
        std::uint64_t time_ = 0;
        std::uint64_t app_error_ = 0;
        bool stopping_ = false;
        bool joined_ = false;
        bool handshake_ = false;

        auto signal() noexcept -> void {
            static_assert(noexcept(hooks_.changed()));
            hooks_.changed();
        }

        auto credit(std::int64_t id, std::size_t size) -> int {
            auto error = ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport_->native(), id, size);
            if (!error) ngtcp2::ngtcp2_conn_extend_max_offset(transport_->native(), size);
            return error;
        }

        auto flush_aborts() -> int {
            while (auto abort = hooks_.peek_abort()) {
                if (http3_.active()) {
                    if (auto error = http3_.shutdown_read(abort->first)) return ngtcp2::err_callback_failure;
                    http3_.shutdown_write(abort->first);
                }
                if (auto error = ngtcp2::ngtcp2_conn_shutdown_stream(
                        transport_->native(), 0, abort->first, abort->second))
                    return error;
                hooks_.confirm_abort(abort->first);
            }
            return 0;
        }

    public:
        Http3Session(Tls& tls, Hooks& hooks, nghttp3::nghttp3_mem const& memory) noexcept
            : tls_(tls), hooks_(hooks), memory_(memory) {}
        Http3Session(Http3Session const&) = delete;
        auto operator=(Http3Session const&) -> Http3Session& = delete;

        auto attach(Transport& transport) noexcept -> void { transport_ = &transport; }
        auto h3() noexcept -> Http3Conn& { return http3_; }

        auto consume_body(std::int64_t id, std::size_t size) -> bool {
            return !stopping_ && transport_ && transport_->active() && !credit(id, size);
        }

        auto discard_body(std::size_t size) noexcept -> void {
            if (size && transport_ && transport_->active())
                ngtcp2::ngtcp2_conn_extend_max_offset(transport_->native(), size);
        }

        auto flush_pending() -> int {
            return stopping_ || !transport_ || !transport_->active() ? ngtcp2::err_callback_failure : flush_aborts();
        }

        auto time(std::uint64_t now) noexcept -> void { time_ = now; }
        [[nodiscard]] auto can_request() const noexcept -> bool { return handshake_ && http3_.active() && !stopping_; }
        [[nodiscard]] auto application_error() const noexcept -> std::uint64_t { return app_error_; }
        [[nodiscard]] auto stopping() const noexcept -> bool { return stopping_; }

        auto request_stop() noexcept -> void {
            if (std::exchange(stopping_, true)) return;
            http3_.stop();
            signal();
        }

        auto joined() noexcept -> void { joined_ = true; }
        auto drain() noexcept -> void { http3_.stop(); }
        [[nodiscard]] auto clean() const noexcept -> bool {
            return !http3_.native() && (!transport_ || !transport_->native());
        }

        auto closing(Http3Conn&, int) noexcept -> bool {
            stopping_ = true;
            signal();
            return joined_ && (!transport_ || !transport_->native());
        }
        auto connection_closed(Http3Conn&, int) noexcept -> void { hooks_.h3_closed(); }
        auto connection_closed(Transport&, int) noexcept -> void {
            stopping_ = true;
            tls_.cancel();
            hooks_.transport_closed();
            http3_.stop();
            signal();
        }

        auto handshake_complete(Transport& transport) -> int {
            using namespace ngtcp2;
            if (stopping_ || &transport != transport_ || !tls_.complete()) return err_callback_failure;
            auto* local = ngtcp2_conn_get_local_transport_params2(transport.native());
            if (!local || local->initial_max_streams_bidi > hooks_.stream_capacity()) return err_callback_failure;
            nghttp3::nghttp3_settings settings{};
            nghttp3::nghttp3_settings_default_versioned(nghttp3::settings_version, &settings);
            settings.h3_datagram = 0;
            settings.enable_connect_protocol = 0;
            settings.qpack_max_dtable_capacity = settings.qpack_encoder_max_dtable_capacity = 4096;
            settings.qpack_blocked_streams = hooks_.stream_capacity();
            if (http3_.start(false, settings, memory_)) return err_callback_failure;
            nghttp3::nghttp3_conn_set_max_concurrent_streams(http3_.native(), hooks_.stream_capacity());
            std::array<std::int64_t, 3> ids{};
            for (auto& id : ids)
                if (auto error = ngtcp2_conn_open_uni_stream(transport.native(), &id, nullptr)) return error;
            if (http3_.bind(ids[0], ids[1], ids[2])) return err_callback_failure;
            handshake_ = true;
            signal();
            return 0;
        }
        auto handshake_confirmed(Transport&) -> int { return 0; }

        auto stream_data(Transport&, std::uint32_t flags, std::int64_t id, std::uint64_t,
            std::span<std::uint8_t const> bytes, void*) -> int {
            if (stopping_ || !handshake_) return ngtcp2::err_callback_failure;
            auto result = http3_.read(id, bytes, flags & ngtcp2::stream_data_flag_fin, time_);
            if (!result) return ngtcp2::err_callback_failure;
            if (auto error = credit(id, *result)) return error;
            return flush_aborts();
        }
        auto stream_acked(Transport&, std::int64_t id, std::uint64_t, std::uint64_t size, void*) -> int {
            return http3_.active() && http3_.acknowledged(id, size) ? ngtcp2::err_callback_failure : 0;
        }
        auto stream_close(Transport&, std::uint32_t flags, std::int64_t id, std::uint64_t rx, std::uint64_t tx, void*) -> int {
            auto error = http3_.active() ? http3_.close_stream(flags, id, rx, tx) : 0;
            hooks_.closed(id, rx, tx);
            signal();
            return error ? ngtcp2::err_callback_failure : 0;
        }
        auto stream_reset(Transport&, std::int64_t id, std::uint64_t, std::uint64_t code, void*) -> int {
            hooks_.receive_closed(id, code);
            signal();
            if (http3_.active() && http3_.shutdown_read(id)) return ngtcp2::err_callback_failure;
            return flush_aborts();
        }
        auto stop_sending(Transport&, std::int64_t id, std::uint64_t code, void*) -> int {
            hooks_.send_closed(id, code);
            if (http3_.active()) http3_.shutdown_write(id);
            signal();
            return flush_aborts();
        }
        auto stream_limit(Transport&, std::int64_t id, std::uint64_t, void*) -> int {
            signal();
            return http3_.active() && http3_.unblock(id) ? ngtcp2::err_callback_failure : 0;
        }
        auto stream_limit(Transport&, bool, std::uint64_t) -> int { signal(); return 0; }
        auto datagram(Transport&, std::span<std::uint8_t const>) -> int { return 0; }
        auto add_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id,
            ngtcp2::ngtcp2_stateless_reset_token const& token) -> int {
            return hooks_.add_connection_id(id, token);
        }
        auto remove_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id) -> int {
            return hooks_.remove_connection_id(id);
        }

        auto begin_headers(Http3Conn&, std::int64_t id, bool trailer, void*) -> int {
            return hooks_.begin_headers(id, trailer);
        }
        auto header(Http3Conn&, std::int64_t id, std::int32_t, nghttp3::nghttp3_rcbuf* name,
            nghttp3::nghttp3_rcbuf* value, std::uint8_t, bool trailer, void*) -> int {
            return hooks_.header(id, name, value, trailer);
        }
        auto end_headers(Http3Conn&, std::int64_t id, bool fin, bool trailer, void*) -> int {
            return hooks_.end_headers(id, fin, trailer);
        }
        auto data(Http3Conn&, std::int64_t id, std::span<std::uint8_t const> bytes, void*) -> int {
            auto error = hooks_.data(id, bytes);
            if (error) return error;
            if (hooks_.defer_body_credit(id)) return 0;
            return credit(id, bytes.size()) ? nghttp3::err_callback_failure : 0;
        }
        auto deferred_consume(Http3Conn&, std::int64_t id, std::size_t count, void*) -> int {
            return credit(id, count) ? nghttp3::err_callback_failure : 0;
        }
        auto data_acked(Http3Conn&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto end_stream(Http3Conn&, std::int64_t id, void*) -> int { return hooks_.end_stream(id); }
        auto stream_closed(Http3Conn&, std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stop_sending(Http3Conn&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_read(transport_->native(), 0, id, code)
                ? nghttp3::err_callback_failure : 0;
        }
        auto reset_stream(Http3Conn&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_write(transport_->native(), 0, id, code)
                ? nghttp3::err_callback_failure : 0;
        }
        auto shutdown(Http3Conn&, std::int64_t id) -> int { return hooks_.shutdown(id); }
        auto settings(Http3Conn&, nghttp3::nghttp3_settings const&) -> int { signal(); return 0; }
        auto read_data(Http3Conn&, std::int64_t id, std::span<nghttp3::nghttp3_vec> output,
            std::uint32_t& flags, void*) -> nghttp3::nghttp3_ssize {
            return hooks_.read_data(id, output, flags);
        }

        auto output(std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path = nullptr)
            -> std::expected<std::size_t, int> {
            time_ = now;
            if (stopping_ || !transport_ || http3_.terminal_error())
                return std::unexpected(ngtcp2::err_callback_failure);
            if (http3_.active()) {
                auto limit = hooks_.stream_capacity() + 4;
                for (std::size_t step = 0; step < limit; ++step) {
                    std::array<nghttp3::nghttp3_vec, 16> vec{};
                    auto pending = http3_.write(vec);
                    if (!pending) return std::unexpected(ngtcp2::err_callback_failure);
                    if (pending->stream == -1) break;
                    std::array<ngtcp2::ngtcp2_vec, 16> data{};
                    for (std::size_t i = 0; i < pending->vectors; ++i)
                        data[i] = {vec[i].base, vec[i].len};
                    auto result = transport_->write_stream(
                        out, path, nullptr, pending->stream, std::span(data).first(pending->vectors), pending->fin, now);
                    if (!result) {
                        if (result.error() != ngtcp2::err_stream_data_blocked)
                            return std::unexpected(result.error());
                        http3_.block(pending->stream);
                        continue;
                    }
                    if (result->stream_bytes >= 0) {
                        if (http3_.accepted(pending->stream, static_cast<std::size_t>(result->stream_bytes)))
                            return std::unexpected(ngtcp2::err_callback_failure);
                    }
                    if (result->packet_bytes) return result->packet_bytes;
                    break;
                }
            }
            return transport_->write_packet(out, path, nullptr, now);
        }
    };
}
