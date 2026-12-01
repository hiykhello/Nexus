// Quick-Settings Tile Bar & Outbound Mode UI callback bindings included by desktop/src/main.cpp.
#pragma once

namespace desktop_ui_helpers {
    inline auto bind_quick_control_callbacks(
        WorkspaceUiContext& ws_ctx,
        desktop::SystemProxyController& sys_proxy,
        std::function<void()> const& persist_prefs) -> void {
        auto& ui = ws_ctx.ui;

        ui.on_toggle_system_proxy([&ws_ctx, &sys_proxy](bool on) {
            auto& u = ws_ctx.ui;
            bool const en = is_en_ui(u);
            auto endpoint = on ? desktop::select_system_proxy_endpoint(read_inbounds_from_ui(u)) : std::nullopt;
            if (on && !endpoint) {
                u.set_system_proxy_enabled(false);
                push_toast(u, tr(en, "请先启用本地入站端口 (Mixed / HTTP / SOCKS5)", "Enable a local inbound port first"), "warn");
                if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                return;
            }
            bool const core_up = ws_ctx.supervisor.running();
            ws_ctx.worker.post([&ws_ctx, &sys_proxy, on, endpoint, en, core_up] {
                bool ok = on ? sys_proxy.enable(endpoint->first, endpoint->second) : sys_proxy.restore();
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, active = ok && on, on, ok, en, core_up, endpoint](auto& s) {
                    s->set_system_proxy_enabled(active);
                    if (!ok) {
                        push_toast(*s, tr(en, "设置系统代理失败", "Failed to update system proxy"), "error");
                    } else if (on && !core_up) {
                        push_toast(*s, tr(en, "系统代理已就绪，请启动核心以开始转发", "System proxy set; start Core to forward traffic"), "warn");
                    } else if (on && endpoint) {
                        push_toast(*s, tr(en, "已启用系统代理 → ", "System proxy → ")
                            + desktop::format_host_port(endpoint->first, std::to_string(endpoint->second)), "success");
                    } else {
                        push_toast(*s, tr(en, "已关闭系统代理", "System proxy disabled"), "info");
                    }
                    if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                });
            });
        });

        auto apply_host_inbound_update = [&ws_ctx](desktop::DesktopHostConfig prev_host, bool en) {
            if (!has_any_enabled_inbound(ws_ctx.host)) {
                ws_ctx.host = std::move(prev_host);
                sync_workspace_to_ui(ws_ctx);
                push_toast(ws_ctx.ui, tr(en, "请至少保留一个活动入站 (Mixed / HTTP / SOCKS5 / TUN)", "Keep at least one inbound enabled (Mixed / HTTP / SOCKS5 / TUN)"), "warn");
                if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                return;
            }
            auto notices = persist_workspace_and_host(ws_ctx, en);
            sync_workspace_to_ui(ws_ctx);
            ws_ctx.ui.global<nexus_ui::WorkspaceState>().set_host_strict_route_notice(
                slint::SharedString(notices.empty() ? "" : notices.front()));
            if (!notices.empty()) push_toast(ws_ctx.ui, notices.front(), "warn");
            if (!ws_ctx.doc.profiles.empty()) recompose_active_workspace(ws_ctx);
            sync_system_proxy_with_inbounds(ws_ctx, en);
            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
        };

        ui.on_toggle_mixed_port([&ws_ctx, apply_host_inbound_update](bool on) {
            auto prev = ws_ctx.host;
            ws_ctx.host.enable_mixed = on;
            if (on && ws_ctx.host.mixed_listen.empty()) ws_ctx.host.mixed_listen = "127.0.0.1:7890";
            apply_host_inbound_update(std::move(prev), is_en_ui(ws_ctx.ui));
        });

        ui.on_toggle_http_port([&ws_ctx, apply_host_inbound_update](bool on) {
            auto prev = ws_ctx.host;
            ws_ctx.host.enable_http = on;
            if (on && ws_ctx.host.http_listen.empty()) ws_ctx.host.http_listen = "127.0.0.1:10809";
            apply_host_inbound_update(std::move(prev), is_en_ui(ws_ctx.ui));
        });

        ui.on_toggle_socks_port([&ws_ctx, apply_host_inbound_update](bool on) {
            auto prev = ws_ctx.host;
            ws_ctx.host.enable_socks = on;
            ws_ctx.host.second_local_listen.clear();
            if (on && ws_ctx.host.socks_listen.empty()) ws_ctx.host.socks_listen = "127.0.0.1:10808";
            apply_host_inbound_update(std::move(prev), is_en_ui(ws_ctx.ui));
        });

        ui.on_toggle_lan_share([&ws_ctx, apply_host_inbound_update](bool on) {
            auto prev = ws_ctx.host;
            ws_ctx.host.allow_lan = on;
            if (!on) ws_ctx.host.lan_listen.clear();
            apply_host_inbound_update(std::move(prev), is_en_ui(ws_ctx.ui));
        });

        ui.on_switch_outbound_mode([&ws_ctx, persist_prefs](slint::SharedString mode) {
            bool const en = is_en_ui(ws_ctx.ui);
            auto prev_mode = ws_ctx.ui.get_outbound_mode();
            auto grp = std::string(ws_ctx.ui.get_selected_group());
            std::string m(mode);
            if (m != "rule" && m != "global" && m != "direct") return;
            ws_ctx.ui.set_outbound_mode(mode);
            ws_ctx.rate_tracker.mark_onset(
                m == "global" ? tr(en, "全局", "Global") : m == "direct" ? tr(en, "直连", "Direct") : tr(en, "规则", "Rule"));
            if (persist_prefs) persist_prefs();
            if (ws_ctx.supervisor.running()) {
                bool posted = ws_ctx.worker.post([&ws_ctx, persist_prefs, en, m, grp, prev_mode] {
                    auto reply = ws_ctx.http_ctrl.set_mode(m, grp);
                    on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, persist_prefs, ok = reply.ok, en, prev_mode, msg = std::move(reply.body)](auto& s) {
                        s->set_diagnostic_ok(ok);
                        if (!ok) {
                            s->set_outbound_mode(prev_mode);
                            if (persist_prefs) persist_prefs();
                            auto err = tr(en, "切换模式失败: ", "Mode switch failed: ") + msg;
                            s->set_diagnostic_message(slint::SharedString(err));
                            push_toast(*s, err, "error");
                        }
                        if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                    });
                });
                if (!posted) ws_ctx.ui.set_outbound_mode(prev_mode);
                return;
            }
            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
        });
    }

    inline auto restart_core_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::CoreSupervisor& supervisor,
        desktop::HttpControlClient& http_ctrl,
        std::function<void()> on_tray_sync,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::optional<std::chrono::steady_clock::time_point>& core_started_at,
        std::atomic<bool>& metrics_in_flight,
        std::atomic<bool>& lifecycle_busy,
        std::filesystem::path const& cfg_dir,
        std::filesystem::path const& config_path,
        bool prefer_persistent_tun,
        bool en) -> void {
        bool posted = worker.post([&, weak_ui, en, prefer_persistent_tun, on_tray_sync = std::move(on_tray_sync)]() mutable {
            bool running = supervisor.running();
            bool cancelled = false;
            std::optional<desktop::TunPrivilegeProbe> refreshed_probe;
            std::string summary, diag_err;
            auto cfg_text = read_file_text(config_path);
            if (cfg_text.empty()) {
                diag_err = tr(en, "运行配置为空，无法重启", "Runtime configuration missing");
                summary = diag_err;
            } else {
                desktop::CoreStartOptions start_opts{};
                bool elev_ok = true;
                if (config_has_tun_inbound(cfg_text)) {
                    desktop::TunPrivilegeProbe p{};
                    auto elev = resolve_tun_elevation_for_start(
                        supervisor.binary_path(), config_path, cfg_dir, prefer_persistent_tun, en, start_opts, p);
                    refreshed_probe = std::move(p);
                    if (!elev.ok) {
                        elev_ok = false;
                        cancelled = elev.cancelled;
                        diag_err = elev.message;
                        summary = elev.cancelled ? elev.message : (tr(en, "TUN 提权失败: ", "TUN elevation failed: ") + elev.message);
                    }
                }
                if (elev_ok) {
                    auto ctl = parse_control_config(cfg_text, cfg_dir);
                    supervisor.stop();
                    if (supervisor.start(config_path, start_opts)) {
                        running = true;
                        http_ctrl.set_endpoint(ctl.http_host, ctl.http_port);
                        http_ctrl.set_bearer_token(ctl.bearer_token);
                        summary = tr(en, "核心已重启，配置已生效", "Core restarted; changes active");
                    } else {
                        running = false;
                        cancelled = supervisor.last_start_cancelled();
                        diag_err = supervisor.last_error();
                        summary = tr(en, "重启核心失败: ", "Failed to restart Core: ") + diag_err;
                    }
                }
            }
            on_ui_thread(weak_ui, [&, weak_ui, running, cancelled, on_tray_sync = std::move(on_tray_sync),
                                   refreshed_probe = std::move(refreshed_probe),
                                   summary = std::move(summary), diag_err = std::move(diag_err)](auto& s) mutable {
                if (refreshed_probe) apply_tun_probe_to_ui(*s, *refreshed_probe);
                s->set_core_running(running);
                s->set_diagnostic_ok(diag_err.empty() || cancelled);
                s->set_diagnostic_message(slint::SharedString(cancelled ? "" : diag_err));
                if (running && diag_err.empty()) {
                    clear_runtime_health_ui(*s);
                    core_started_at = std::chrono::steady_clock::now();
                    rate_tracker.reset();
                    s->set_core_uptime(slint::SharedString("00:00:00"));
                    poll_telemetry_async(weak_ui, worker, http_ctrl, cached_groups, pinned_members, member_models, rate_tracker,
                                         metrics_in_flight, true, on_tray_sync);
                } else if (!running) {
                    core_started_at.reset();
                    rate_tracker.reset();
                    clear_telemetry_ui(*s);
                }
                s->set_core_toggling(false);
                push_toast(*s, summary, cancelled ? "warn" : !diag_err.empty() ? "error" : "success");
                if (on_tray_sync) on_tray_sync();
                lifecycle_busy.store(false, std::memory_order_release);
            });
        });
        if (!posted) {
            lifecycle_busy.store(false, std::memory_order_release);
            on_ui_thread(weak_ui, [](auto& s) { s->set_core_toggling(false); });
        }
    }
}
