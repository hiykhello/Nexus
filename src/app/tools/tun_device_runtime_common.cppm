// Shared non-platform TUN route plan parsing and pump failure classification helpers.
export module cli.tun_device_runtime_common;
import std;
import config;
import packet;
import packet.fd;
import packet.tun_network_plan;
import packet.tun_pump;
import platform.tun_bridge;

export namespace cli::tun_enabled {
    struct PumpStepSummary {
        bool input_delivered = false, output_delivered = false, fatal_error = false;
        std::string error_detail;
    };

    namespace detail {
        [[nodiscard]] inline auto parse_tun_route_input(config::TunInbound const& cfg)
            -> std::expected<packet::TunRoutePlanInput, std::string> {
            packet::TunRoutePlanInput in{
                .mtu = cfg.mtu, .auto_route = cfg.auto_route, .route_exclude_private = cfg.route_exclude_private};
            if (cfg.inet4_address) {
                auto p = packet::parse_tun_cidr(*cfg.inet4_address);
                if (!p || p->family != 4) return std::unexpected("invalid inet4-address");
                in.inet4 = *p;
            }
            if (cfg.inet6_address) {
                auto p = packet::parse_tun_cidr(*cfg.inet6_address);
                if (!p || p->family != 6) return std::unexpected("invalid inet6-address");
                in.inet6 = *p;
            }
            for (auto const& text : cfg.route_includes) {
                auto p = packet::parse_tun_cidr(text, true);
                if (!p) return std::unexpected("invalid TUN route-include: " + text);
                in.includes.push_back(*p);
            }
            for (auto const& text : cfg.route_excludes) {
                auto p = packet::parse_tun_cidr(text);
                if (!p) return std::unexpected("invalid TUN route-exclude: " + text);
                in.excludes.push_back(*p);
            }
            return in;
        }

        inline auto is_fatal_io_error(std::error_code ec) noexcept -> bool {
            return ec == std::errc::bad_file_descriptor || ec == std::errc::no_such_device ||
                   ec == std::errc::no_such_device_or_address || ec == std::errc::broken_pipe ||
                   ec == std::errc::io_error || ec == std::errc::not_connected ||
                   ec == std::errc::network_down || ec == std::errc::permission_denied;
        }

        template<class T> inline auto classify_tun_failure(T const& val, std::string& detail) -> bool {
            if constexpr (std::same_as<T, std::error_code>) {
                if (!is_fatal_io_error(val)) return false;
                detail = "TUN device I/O error: " + val.message();
                return true;
            } else if constexpr (std::same_as<T, platform::TunBridgeError>) {
                if (val == platform::TunBridgeError::closed) { detail = "TUN bridge closed"; return true; }
                return false;
            } else if constexpr (std::same_as<T, packet::FdError>) {
                if (val == packet::FdError::end_of_file || val == packet::FdError::invalid_fd) {
                    detail = "TUN device closed"; return true;
                }
                return false;
            } else if constexpr (std::same_as<T, packet::TunPumpError>) {
                if (val == packet::TunPumpError::invalid_device) { detail = "TUN device invalid"; return true; }
                return false;
            } else if constexpr (requires { std::visit([](auto const&) {}, val); }) {
                return std::visit([&](auto const& inner) { return classify_tun_failure(inner, detail); }, val);
            } else {
                return false;
            }
        }

        template<class Step> inline auto summarize_step(Step const& s) -> PumpStepSummary {
            PumpStepSummary out{s.input_delivered, s.output_delivered, false, {}};
            if (s.input_error && classify_tun_failure(*s.input_error, out.error_detail)) out.fatal_error = true;
            else if (s.output_error && classify_tun_failure(*s.output_error, out.error_detail)) out.fatal_error = true;
            return out;
        }
    }
}
