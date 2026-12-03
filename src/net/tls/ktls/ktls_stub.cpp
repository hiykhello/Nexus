module tls.ktls;
import std;

namespace tls {
    auto parse_linux_kernel_release(std::string_view) noexcept -> KtlsKernelSupport { return {}; }
    auto probe_ktls_kernel_support() noexcept -> KtlsKernelSupport { return {}; }
    auto default_ktls_ops() noexcept -> KtlsOps { return {}; }
    auto encode_ktls_crypto_info(KtlsKeyMaterial const&) noexcept -> std::optional<KtlsCryptoBlob> { return std::nullopt; }
    auto probe_ktls_ulp(int, KtlsOps) noexcept -> KtlsStatus { return KtlsStatus::unavailable; }

    auto KtlsSession::install_raw(int, KtlsDirection, KtlsKeyMaterial const&) noexcept -> KtlsStatus {
        return KtlsStatus::unavailable;
    }
    auto KtlsSession::rotate_direction(int, KtlsDirection) -> KtlsStatus { return KtlsStatus::unavailable; }
    auto KtlsSession::handle_handshake(int, std::span<std::uint8_t const>) -> KtlsRecvResult {
        return {.kind = KtlsRecvKind::io_error};
    }
    auto KtlsSession::attach_ulp(int) noexcept -> KtlsStatus { return KtlsStatus::unavailable; }
    auto KtlsSession::install_tx(int, ApplicationRecords::KtlsDirectionHandoff&&) noexcept -> KtlsStatus {
        return KtlsStatus::unavailable;
    }
    auto KtlsSession::install_rx(int, ApplicationRecords::KtlsDirectionHandoff&&) noexcept -> KtlsStatus {
        return KtlsStatus::unavailable;
    }
    auto KtlsSession::offload(int, ApplicationIo&, bool, bool) noexcept -> KtlsStatus {
        return KtlsStatus::unavailable;
    }
    auto KtlsSession::send_application(int, std::span<std::uint8_t const>, int*) noexcept -> std::ptrdiff_t {
        return -1;
    }
    auto KtlsSession::send_close_notify(int) noexcept -> KtlsStatus { return KtlsStatus::unavailable; }
    auto KtlsSession::rekey_tx(int, bool) -> KtlsStatus { return KtlsStatus::unavailable; }
    auto KtlsSession::recv_record(int, std::span<std::uint8_t>) -> KtlsRecvResult {
        return {.kind = KtlsRecvKind::io_error};
    }
}
