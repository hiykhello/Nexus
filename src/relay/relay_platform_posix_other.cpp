module relay;
import platform.socket_options;
import :tcp_listener_helpers;

namespace relay {
    auto direct_wake_requires_eager_notify() noexcept -> bool {
        return true;
    }

    namespace tcp_listener_detail {
        auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void {
            if (is_valid_native_socket(h)) platform::tune_tcp_low_latency(h);
        }
    }
}
