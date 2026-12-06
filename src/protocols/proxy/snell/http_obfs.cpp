module snell.http_obfs;
import std;
import crypto;
import encoding.base64;

namespace snell {
    auto http_obfs_websocket_key() -> std::optional<std::string> {
        std::array<std::uint8_t,16> random{};
        if(!crypto::random_bytes(random))return {};
        return encoding::encode_base64(random);
    }
}
