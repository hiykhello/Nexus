// End-to-end Workspace v2 TUN elevation, core start/stop, and rollback orchestration.
#pragma once

namespace desktop_ui_helpers {
    inline auto probe_tun_privilege_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        std::filesystem::path binary_path) -> void {
        worker.post([weak_ui = std::move(weak_ui), binary_path = std::move(binary_path)]() mutable {
            auto probe = desktop::probe_tun_privilege(binary_path);
            on_ui_thread(weak_ui, [probe = std::move(probe)](auto& s) { apply_tun_probe_to_ui(*s, probe); });
        });
    }

    inline auto toggle_core_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::CoreSupervisor& supervisor,
        desktop::SystemProxyController& sys_proxy,
        desktop::HttpControlClient& http_ctrl,
        std::function<void()> on_tray_sync,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::optional<std::chrono::steady_clock::time_point>& core_started_at,
        std::atomic<bool>& metrics_in_flight,
        std::atomic<bool>& core_toggling,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& log_dir,
        std::filesystem::path const& config_path,
        std::string composed_text,
        bool prefer_persistent_tun,
        bool en,
        std::optional<std::pair<std::string, std::uint16_t>> sys_proxy_rebind = std::nullopt) -> void {
        bool posted = worker.post([&, weak_ui, data_dir, log_dir, config_path, en, prefer_persistent_tun,
                                   on_tray_sync = std::move(on_tray_sync),
                                   composed_text = std::move(composed_text),
                                   sys_proxy_rebind = std::move(sys_proxy_rebind)]() mutable {
            bool running = false, cancelled = false;
            std::optional<desktop::TunPrivilegeProbe> refreshed_probe;
            std::string summary, diag_err;
            if (supervisor.running()) {
                (void)sys_proxy.restore();
                supervisor.stop();
                diag_err = supervisor.last_error();
                summary = diag_err.empty() ? tr(en, "已断开", "Disconnected")
                                           : (tr(en, "停止警告: ", "Stop warning: ") + diag_err);
            } else {
                auto prep = prepare_config_before_start(data_dir, config_path, supervisor, std::move(composed_text), en);
                if (!prep.ok) {
                    diag_err = prep.error_message;
                    summary = tr(en, "配置无效: ", "Config invalid: ") + diag_err;
                } else {
                    http_ctrl.set_endpoint(prep.control.http_host, prep.control.http_port);
                    http_ctrl.set_bearer_token(prep.control.bearer_token);
                    desktop::CoreStartOptions start_opts{.data_dir = data_dir, .log_dir = log_dir};
                    bool elev_ok = true;
                    if (config_has_tun_inbound(prep.composed_text)) {
                        desktop::TunPrivilegeProbe p{};
                        auto elev = resolve_tun_elevation_for_start(
                            supervisor.binary_path(), config_path, data_dir, prefer_persistent_tun, en, start_opts, p);
                        start_opts.data_dir = data_dir;
                        start_opts.log_dir = log_dir;
                        refreshed_probe = std::move(p);
                        if (!elev.ok) {
                            elev_ok = false;
                            cancelled = elev.cancelled;
                            diag_err = elev.message;
                            summary = elev.cancelled ? elev.message : (tr(en, "TUN 提权失败: ", "TUN auth failed: ") + elev.message);
                        }
                    }
                    if (elev_ok) {
                        if (supervisor.start(config_path, start_opts)) {
                            running = true;
                            if (sys_proxy_rebind) (void)sys_proxy.enable(sys_proxy_rebind->first, sys_proxy_rebind->second);
                            summary = start_opts.elevate_session ? tr(en, "已连接 (TUN)", "Connected (TUN)")
                                    : start_opts.use_persistent_helper ? tr(en, "已连接 (TUN)", "Connected (TUN)")
                                                                       : tr(en, "已连接", "Connected");
                        } else {
                            cancelled = supervisor.last_start_cancelled();
                            diag_err = supervisor.last_error();
                            summary = cancelled ? tr(en, "已取消授权", "Auth cancelled")
                                : (diag_err.empty() ? tr(en, "启动失败", "Start failed")
                                                    : (tr(en, "启动失败: ", "Start failed: ") + diag_err));
                        }
                    }
                }
            }
            slint::invoke_from_event_loop([&, weak_ui, running, cancelled, on_tray_sync = std::move(on_tray_sync),
                                           refreshed_probe = std::move(refreshed_probe),
                                           summary = std::move(summary), diag_err = std::move(diag_err)]() mutable {
                if (auto strong = weak_ui.lock()) {
                    auto& s = **strong;
                    if (refreshed_probe) apply_tun_probe_to_ui(s, *refreshed_probe);
                    s.set_core_running(running);
                    s.set_diagnostic_ok(diag_err.empty() || cancelled);
                    s.set_diagnostic_message(slint::SharedString(cancelled ? "" : diag_err));
                    if (running) {
                        core_started_at = std::chrono::steady_clock::now();
                        rate_tracker.reset();
                        s.set_core_uptime(slint::SharedString("00:00:00"));
                        poll_telemetry_async(weak_ui, worker, http_ctrl, cached_groups, pinned_members, member_models, rate_tracker,
                                             metrics_in_flight, true, on_tray_sync);
                    } else {
                        core_started_at.reset();
                        rate_tracker.reset();
                        s.set_system_proxy_enabled(false);
                        clear_telemetry_ui(s);
                    }
                    s.set_core_toggling(false);
                    push_toast(s, summary, cancelled ? "warn" : !diag_err.empty() ? "error" : running ? "success" : "info");
                    if (on_tray_sync) on_tray_sync();
                }
                core_toggling.store(false, std::memory_order_release);
            });
        });
        if (!posted) {
            core_toggling.store(false, std::memory_order_release);
            on_ui_thread(weak_ui, [](auto& s) { s->set_core_toggling(false); });
        }
    }

    inline auto bind_tun_callbacks(WorkspaceUiContext& ws_ctx, std::function<void()> persist_prefs) -> void {
        probe_tun_privilege_async(ws_ctx.weak_ui, ws_ctx.worker, ws_ctx.supervisor.binary_path());

        ws_ctx.ui.on_tray_prefs_changed([&ws_ctx, persist_prefs = std::move(persist_prefs)] {
            if (persist_prefs) persist_prefs();
            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
        });

        ws_ctx.ui.on_toggle_tun([&ws_ctx](bool on) {
            if (!require_writable_db(ws_ctx)) {
                ws_ctx.ui.set_tun_enabled(!on);
                return;
            }
            if (ws_ctx.ui.global<nexus_ui::WorkspaceState>().get_sync_busy()) {
                ws_ctx.ui.set_tun_enabled(!on);
                bool const en_busy = is_en_ui(ws_ctx.ui);
                push_toast(ws_ctx.ui, tr(en_busy, "同步进行中，请稍候", "Sync in progress; retry shortly"), "warn");
                return;
            }
            if (ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) {
                ws_ctx.ui.set_tun_enabled(!on);
                return;
            }
            ws_ctx.host_transition_busy.store(true, std::memory_order_release);
            bool const en = is_en_ui(ws_ctx.ui);
            bool const prefer_persistent = ws_ctx.ui.get_tun_elevate_persistent();
            if (ensure_workspace_ready(ws_ctx.doc, ws_ctx.telemetry)) (void)persist_workspace_db(ws_ctx);
            auto prev_host = ws_ctx.host;
            auto next_host = ws_ctx.host;
            next_host.inbounds.clear();
            next_host.enable_tun = on;
            if (!on && !has_any_enabled_inbound(next_host)) {
                next_host.enable_mixed = true;
                if (next_host.mixed_listen.empty()) next_host.mixed_listen = "127.0.0.1:7890";
            }
            auto notices = desktop::normalize_desktop_host_config(next_host, en);
            auto doc_snap = ws_ctx.doc;
            auto active_id = resolve_effective_active_target(ws_ctx);
            auto prev_secrets = ws_ctx.last_secret_files;
            auto const data_dir = ws_ctx.paths.data_dir;
            auto const log_dir = ws_ctx.paths.log_dir;
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);

            bool posted = ws_ctx.worker.post([&ws_ctx, on, en, prefer_persistent, data_dir, log_dir,
                                              doc_snap = std::move(doc_snap), prev_host = std::move(prev_host),
                                              next_host = std::move(next_host),
                                              prev_secrets = std::move(prev_secrets), notices = std::move(notices),
                                              active_id = std::move(active_id)]() mutable {
                auto write_cfg_sv = [](std::filesystem::path const& p, std::string_view txt) {
                    return write_file_atomic(p, std::string(txt));
                };
                auto finish_err = [&](std::string msg, std::string tone, std::optional<desktop::TunPrivilegeProbe> probe = std::nullopt,
                                      std::optional<bool> core_running_override = std::nullopt) {
                    on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, on, msg = std::move(msg), tone = std::move(tone),
                                                  probe = std::move(probe), core_running_override](auto& s) {
                        if (probe) apply_tun_probe_to_ui(*s, *probe);
                        sync_workspace_to_ui(ws_ctx);
                        s->set_tun_enabled(!on);
                        if (core_running_override) {
                            s->set_core_running(*core_running_override);
                            if (*core_running_override) {
                                ws_ctx.core_started_at = std::chrono::steady_clock::now();
                                ws_ctx.rate_tracker.reset();
                                s->set_core_uptime(slint::SharedString("00:00:00"));
                            } else {
                                ws_ctx.core_started_at.reset();
                                ws_ctx.rate_tracker.reset();
                                clear_telemetry_ui(*s);
                            }
                        }
                        s->set_diagnostic_ok(tone == "warn" || tone == "info");
                        s->set_diagnostic_message(slint::SharedString(msg));
                        s->set_tun_privilege_busy(false);
                        s->set_core_toggling(false);
                        push_toast(*s, msg, tone);
                        if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                        ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                        release_host_transition(ws_ctx);
                    });
                };

                auto composed_exp = compose_workspace_v2(
                    data_dir, ws_ctx.supervisor.binary_path(), ws_ctx.secrets_dir, doc_snap, next_host, active_id, prev_secrets, en);
                if (!composed_exp) { finish_err(composed_exp.error(), "error"); return; }
                auto composed = std::move(*composed_exp);
                auto val = validate_draft_config(data_dir, ws_ctx.supervisor, composed.kdl, en);
                if (!val.ok) { finish_err(tr(en, "TUN 配置无效: ", "TUN config invalid: ") + val.message, "error"); return; }
                auto const prev_cfg = read_file_text(ws_ctx.config_path);

                if (on) {
                    desktop::CoreStartOptions start_opts{.data_dir = data_dir, .log_dir = log_dir};
                    desktop::TunPrivilegeProbe probe{};
                    auto elev = resolve_tun_elevation_for_start(
                        ws_ctx.supervisor.binary_path(), ws_ctx.config_path, data_dir, prefer_persistent, en, start_opts, probe);
                    start_opts.data_dir = data_dir;
                    start_opts.log_dir = log_dir;
                    if (!elev.ok) { finish_err(elev.message, elev.cancelled ? "warn" : "error", probe); return; }
                    // Persist host config to SQLite BEFORE writing runtime KDL & restarting Core (R2-M3).
                    if (!ws_ctx.db || !desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, next_host)) {
                        finish_err(tr(en, "保存宿主配置失败", "Failed to persist host config"), "error", probe);
                        return;
                    }
                    if (!write_file_atomic(ws_ctx.config_path, composed.kdl)) {
                        auto msg = tr(en, "保存配置失败", "Save failed");
                        TunRollbackResult rb{};
                        rb.host_restored = desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, prev_host);
                        append_tun_rollback_notice(msg, rb, en);
                        finish_err(std::move(msg), "error", probe);
                        return;
                    }
                    bool const was_running = ws_ctx.supervisor.running();
                    if (was_running) {
                        ws_ctx.supervisor.stop();
                        if (!ws_ctx.supervisor.start(ws_ctx.config_path, start_opts)) {
                            bool const cancelled = ws_ctx.supervisor.last_start_cancelled();
                            auto reason = cancelled ? tr(en, "已取消提权", "Auth cancelled")
                                : (tr(en, "TUN 启动失败: ", "TUN start failed: ") + ws_ctx.supervisor.last_error());
                            auto rb = rollback_tun_host_and_config(
                                ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv);
                            append_tun_rollback_notice(reason, rb, en);
                            desktop::CoreStartOptions rec{.data_dir = data_dir, .log_dir = log_dir};
                            bool recovered = rb.config_restored && ws_ctx.supervisor.start(ws_ctx.config_path, rec);
                            if (!recovered) {
                                reason += tr(en, "（恢复启动失败）", " (failed to restart previous core)");
                            }
                            bool const rb_ok = recovered && rb.host_restored && rb.config_restored;
                            finish_err(std::move(reason), (cancelled && rb_ok) ? "warn" : "error", probe, recovered);
                            return;
                        }
                        auto next_ctl = parse_control_config(composed.kdl, data_dir);
                        ws_ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                        ws_ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                    }
                    auto ok_msg = was_running ? tr(en, "TUN 已启用", "TUN enabled") : tr(en, "TUN 已保存", "TUN saved");
                    on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, composed = std::move(composed), next_host = std::move(next_host),
                                                  notices = std::move(notices), probe, was_running, ok_msg = std::move(ok_msg)](auto& s) mutable {
                        ws_ctx.host = std::move(next_host);
                        ws_ctx.running_selector_tag = composed.selector_tag;
                        ws_ctx.running_selector_members = std::move(composed.selector_members);
                        ws_ctx.last_secret_files = std::move(composed.secret_files);
                        apply_tun_probe_to_ui(*s, probe);
                        sync_workspace_to_ui(ws_ctx);
                        sync_system_proxy_with_inbounds(ws_ctx, is_en_ui(*s));
                        s->template global<nexus_ui::WorkspaceState>().set_host_notice(
                            slint::SharedString(notices.empty() ? "" : notices.front()));
                        if (was_running) {
                            s->set_core_running(true);
                            ws_ctx.core_started_at = std::chrono::steady_clock::now();
                            ws_ctx.rate_tracker.reset();
                            s->set_core_uptime(slint::SharedString("00:00:00"));
                        }
                        s->set_diagnostic_ok(true); s->set_diagnostic_message(slint::SharedString(ok_msg));
                        push_toast(*s, ok_msg, "success");
                        s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                        if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                        ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                        release_host_transition(ws_ctx);
                    });
                    return;
                }

                // Disabling TUN: persist host config to SQLite BEFORE writing runtime KDL & restarting/reloading Core (R2-M3).
                if (!ws_ctx.db || !desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, next_host)) {
                    finish_err(tr(en, "保存宿主配置失败", "Failed to persist host config"), "error");
                    return;
                }
                if (!write_file_atomic(ws_ctx.config_path, composed.kdl)) {
                    auto msg = tr(en, "保存配置失败", "Save failed");
                    TunRollbackResult rb{};
                    rb.host_restored = desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, prev_host);
                    append_tun_rollback_notice(msg, rb, en);
                    finish_err(std::move(msg), "error");
                    return;
                }
                bool running_after = ws_ctx.supervisor.running();
                bool op_ok = true, restarted = false;
                std::optional<desktop::ReloadResult> reload_res;
                std::string ok_msg;
                if (running_after) {
                    if (ws_ctx.supervisor.elevated_session() || ws_ctx.supervisor.using_persistent_helper()) {
                        restarted = true;
                        ws_ctx.supervisor.stop();
                        desktop::CoreStartOptions rec{.data_dir = data_dir, .log_dir = log_dir};
                        running_after = ws_ctx.supervisor.start(ws_ctx.config_path, rec);
                        op_ok = running_after;
                        ok_msg = running_after ? tr(en, "TUN 已关闭", "TUN disabled")
                            : (tr(en, "重启失败: ", "Restart failed: ") + ws_ctx.supervisor.last_error());
                    } else {
                        auto hr = ws_ctx.http_ctrl.reload();
                        auto rr = desktop::parse_reload_json(hr.body, hr.status_code);
                        op_ok = rr.ok || rr.restart_required;
                        ok_msg = rr.restart_required ? tr(en, "需重启核心", "Restart required")
                            : rr.ok ? tr(en, "TUN 已关闭", "TUN disabled")
                            : (tr(en, "重载失败: ", "Reload failed: ") + (rr.error.empty() ? hr.body : rr.error));
                        reload_res = std::move(rr);
                    }
                    if (!op_ok) {
                        // F1-M2: Hard disable failure -> restore previous host config, credentials, and runtime KDL cleanly.
                        auto rb = rollback_tun_host_and_config(
                            ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv);
                        append_tun_rollback_notice(ok_msg, rb, en);
                        auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                        if (restarted) {
                            finish_err(std::move(ok_msg), "error", probe, false);
                        } else {
                            finish_err(std::move(ok_msg), "error", probe);
                        }
                        return;
                    }
                    if (!reload_res || !reload_res->restart_required) {
                        auto next_ctl = parse_control_config(composed.kdl, data_dir);
                        ws_ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                        ws_ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                    }
                } else {
                    ok_msg = tr(en, "TUN 已关闭", "TUN disabled");
                }
                auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, composed = std::move(composed), next_host = std::move(next_host),
                                              notices = std::move(notices), probe, running_after,
                                              op_ok, restarted, reload_res = std::move(reload_res), ok_msg = std::move(ok_msg)](auto& s) mutable {
                    ws_ctx.host = std::move(next_host);
                    ws_ctx.running_selector_tag = composed.selector_tag;
                    ws_ctx.running_selector_members = std::move(composed.selector_members);
                    ws_ctx.last_secret_files = std::move(composed.secret_files);
                    apply_tun_probe_to_ui(*s, probe);
                    sync_workspace_to_ui(ws_ctx);
                    sync_system_proxy_with_inbounds(ws_ctx, is_en_ui(*s));
                    s->template global<nexus_ui::WorkspaceState>().set_host_notice(
                        slint::SharedString(notices.empty() ? "" : notices.front()));
                    s->set_core_running(running_after);
                    if (reload_res) apply_reload_status_to_ui(*s, *reload_res);
                    if (restarted) {
                        if (running_after) {
                            clear_runtime_health_ui(*s);
                            ws_ctx.core_started_at = std::chrono::steady_clock::now();
                            ws_ctx.rate_tracker.reset();
                            s->set_core_uptime(slint::SharedString("00:00:00"));
                        } else {
                            ws_ctx.core_started_at.reset();
                            ws_ctx.rate_tracker.reset();
                            clear_telemetry_ui(*s);
                        }
                    }
                    bool const need_rst = reload_res && reload_res->restart_required;
                    s->set_diagnostic_ok(op_ok); s->set_diagnostic_message(slint::SharedString(ok_msg));
                    push_toast(*s, ok_msg, need_rst ? "warn" : op_ok ? "info" : "error");
                    s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                    if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                    ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                    release_host_transition(ws_ctx);
                });
            });
            if (!posted) {
                ws_ctx.ui.set_tun_enabled(!on);
                ws_ctx.ui.set_tun_privilege_busy(false);
                ws_ctx.ui.set_core_toggling(false);
                ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                release_host_transition(ws_ctx);
            }
        });

        ws_ctx.ui.on_grant_tun_privilege([&ws_ctx] {
            if (ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
            bool const en = is_en_ui(ws_ctx.ui);
            auto const data_dir = ws_ctx.paths.data_dir;
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);
            bool posted = ws_ctx.worker.post([&ws_ctx, data_dir, en] {
                auto res = desktop::grant_persistent_tun_privilege(ws_ctx.supervisor.binary_path(), en, ws_ctx.config_path, data_dir);
                auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, res = std::move(res), probe = std::move(probe)](auto& s) {
                    apply_tun_probe_to_ui(*s, probe);
                    s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                    push_toast(*s, res.message, res.ok ? "success" : res.cancelled ? "warn" : "error");
                    ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                });
            });
            if (!posted) {
                ws_ctx.ui.set_tun_privilege_busy(false); ws_ctx.ui.set_core_toggling(false);
                ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
            }
        });

        ws_ctx.ui.on_revoke_tun_privilege([&ws_ctx] {
            if (ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
            bool const en = is_en_ui(ws_ctx.ui);
            bool const tun_active = ws_ctx.ui.get_tun_enabled();
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);
            bool posted = ws_ctx.worker.post([&ws_ctx, en, tun_active] {
                bool const stopped_helper = ws_ctx.supervisor.using_persistent_helper();
                if (stopped_helper) ws_ctx.supervisor.stop();
                auto res = desktop::revoke_persistent_tun_privilege(ws_ctx.supervisor.binary_path(), en);
                auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                bool const core_up = ws_ctx.supervisor.running();
                auto msg = (res.ok && stopped_helper) ? tr(en, "已撤销授权", "Grant revoked")
                    : (res.ok && core_up && tun_active) ? tr(en, "重启后生效", "Effective on restart")
                    : res.message;
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, stopped_helper, ok = res.ok, cancelled = res.cancelled,
                                              msg = std::move(msg), probe = std::move(probe)](auto& s) {
                    apply_tun_probe_to_ui(*s, probe);
                    if (stopped_helper) {
                        s->set_core_running(false);
                        ws_ctx.core_started_at.reset();
                        ws_ctx.rate_tracker.reset();
                        clear_telemetry_ui(*s);
                    }
                    s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                    push_toast(*s, msg, ok ? "success" : cancelled ? "warn" : "error");
                    if (stopped_helper && ws_ctx.sync_tray) ws_ctx.sync_tray();
                    ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
                });
            });
            if (!posted) {
                ws_ctx.ui.set_tun_privilege_busy(false); ws_ctx.ui.set_core_toggling(false);
                ws_ctx.lifecycle_busy.store(false, std::memory_order_release);
            }
        });
    }
}
