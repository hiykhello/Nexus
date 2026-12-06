module shadowsocks.udp_client;
import std;
import crypto;

namespace shadowsocks {
    UdpClientSession::UdpClientSession(std::span<std::uint8_t const> key,
        std::array<std::uint8_t,8> client,std::size_t server_capacity,CipherMethod method)
        : client_(client),capacity_(server_capacity),method_(method) {
        if (psk_state_.reset(key,method) && method==CipherMethod::aes) {
            (void)psk_state_.init_session_aead(client_,tx_aead_);
        }
    }
    UdpClientSession::~UdpClientSession() {
        tx_aead_.clear();
        rx_aead_.clear();
        psk_state_.clear();
    }
    auto UdpClientSession::advance(Clock::time_point now,std::uint64_t wall) noexcept -> bool {
        if (clock_failed_) return false;
        if (last_) {
            if (now<*last_ || wall<last_wall_) { clock_failed_=true; return false; }
            auto elapsed=std::chrono::duration_cast<std::chrono::seconds>(now-anchor_mono_).count();
            auto seconds=static_cast<std::uint64_t>(elapsed);
            auto delta=wall-anchor_wall_;
            if (seconds>delta && seconds-delta>1) { clock_failed_=true; return false; }
            if (delta>seconds) { anchor_mono_=now; anchor_wall_=wall; }
        } else { anchor_mono_=now; anchor_wall_=wall; }
        last_=now; last_wall_=wall; return true;
    }
    auto UdpClientSession::request(std::span<std::uint8_t const> address,
        std::span<std::uint8_t const> payload,std::span<std::uint8_t const> padding,Clock::time_point now,std::uint64_t wall,
        std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<std::vector<std::uint8_t>,UdpClientError> {
        if (!psk_state_.valid()) return std::unexpected(UdpClientError::invalid_key);
        if (!advance(now,wall)) return std::unexpected(UdpClientError::time_reversed);
        if (exhausted_) return std::unexpected(UdpClientError::exhausted);
        auto id=next_;
        if (id==std::numeric_limits<std::uint64_t>::max()) exhausted_=true;
        else ++next_;
        UdpPacketView packet{client_,id,wall,{},address,payload};
        auto result=encode_udp_packet_view(psk_state_,UdpDirection::client,packet,padding,
            tx_aead_.valid() ? &tx_aead_ : nullptr,identities);
        if (!result) return std::unexpected(UdpClientError::packet);
        return std::move(*result);
    }
    auto UdpClientSession::receive(std::span<std::uint8_t const> wire,Clock::time_point now,std::uint64_t wall)
        -> std::expected<UdpPacket,UdpClientError> {
        if (!psk_state_.valid()) return std::unexpected(UdpClientError::invalid_key);
        if (!advance(now,wall)) return std::unexpected(UdpClientError::time_reversed);
        std::expected<UdpPacket,UdpPacketError> packet=std::unexpected(UdpPacketError::crypto);
        bool rx_cache_hit=false;
        if (method_==CipherMethod::chacha20) {
            packet=decode_udp_packet(psk_state_,UdpDirection::server,wire,wall,client_);
        } else {
            if (wire.size()<udp_cipher_overhead(CipherMethod::aes) || wire.size()>65535)
                return std::unexpected(UdpClientError::packet);
            std::array<std::uint8_t,16> header{};
            if (!psk_state_.decrypt_header(wire.first<16>(),header))
                return std::unexpected(UdpClientError::packet);
            std::array<std::uint8_t,8> sid{};
            std::memcpy(sid.data(),header.data(),8);
            rx_cache_hit=rx_aead_.valid() && rx_session_id_==sid;
            packet=decode_udp_aes_body_packet(psk_state_,header,wire.subspan(16),UdpDirection::server,wall,client_,
                rx_cache_hit ? &rx_aead_ : nullptr);
        }
        if (!packet) return std::unexpected(packet.error()==UdpPacketError::session_collision ?
            UdpClientError::session_conflict : UdpClientError::packet);
        auto const key=udp_detail::id_to_u64(packet->session_id);
        auto found=servers_.find(key);
        std::uint32_t idx=0;
        if (!found) {
            if (servers_.size()>=capacity_) return std::unexpected(UdpClientError::full);
            idx=servers_.emplace_front(key);
        } else {
            idx=*found;
        }
        switch (servers_.at(idx).commit(packet->packet_id)) {
            case UdpReplayResult::duplicate: return std::unexpected(UdpClientError::duplicate);
            case UdpReplayResult::too_old: return std::unexpected(UdpClientError::too_old);
            case UdpReplayResult::fresh:
                if (method_==CipherMethod::aes && !rx_cache_hit) {
                    if (psk_state_.init_session_aead(packet->session_id,rx_aead_))
                        rx_session_id_=packet->session_id;
                }
                return std::move(*packet);
        }
        std::unreachable();
    }
}
