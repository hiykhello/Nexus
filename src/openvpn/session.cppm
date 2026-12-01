export module openvpn.session;
import std;
export import openvpn.types;
export import openvpn.wire;
import crypto;
import crypto.aead_context;

export namespace openvpn {
    class DataChannel {
        Cipher cipher_{Cipher::aes_256_gcm};
        std::uint32_t peer_id_{0};
        std::uint8_t key_id_{0};
        std::array<std::uint8_t, 8> tx_iv_{};
        std::array<std::uint8_t, 8> rx_iv_{};
        crypto::AeadContext tx_aead_{};
        crypto::AeadContext rx_aead_{};
        ReplayWindow rx_replay_{};
        std::uint32_t tx_packet_id_{0};
        bool ready_{false};

    public:
        DataChannel() = default;
        ~DataChannel() { crypto::cleanse(tx_iv_); crypto::cleanse(rx_iv_); }
        DataChannel(DataChannel const&) = delete;
        auto operator=(DataChannel const&) -> DataChannel& = delete;

        [[nodiscard]] auto init(Cipher cipher, KeyMaterial const& keys,
                                std::uint32_t peer_id, std::uint8_t key_id = 0) -> std::expected<void, std::string>;
        [[nodiscard]] auto seal_data_v2(std::span<std::uint8_t const> plaintext)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto open_data_v2(std::span<std::uint8_t const> frame)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto ready() const noexcept -> bool { return ready_; }
    };
}
