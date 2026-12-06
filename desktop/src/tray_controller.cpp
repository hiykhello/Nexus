module desktop.tray_controller;

import std;

namespace desktop {
    namespace {
        auto format_primary_header(TraySnapshot const& snap) -> std::string {
            std::string_view status = snap.is_en ? "Disconnected" : "未连接";
            if (snap.state == TrayState::running) status = snap.is_en ? "Connected" : "已连接";
            else if (snap.state == TrayState::tun_active) status = snap.is_en ? "TUN Active" : "TUN 运行中";
            else if (snap.state == TrayState::degraded) status = snap.is_en ? "Degraded" : "连接波动";

            auto line = std::format("Nexus · {}", status);
            if (snap.core_running && !snap.active_node.empty()) {
                line += snap.active_latency.empty()
                    ? std::format(" · {}", snap.active_node)
                    : std::format(" · {} ({})", snap.active_node, snap.active_latency);
            }
            return line;
        }

        auto format_speed_line(TraySnapshot const& snap) -> std::string {
            if (!snap.show_speed || !snap.core_running) return {};
            if (snap.download_rate.empty() && snap.upload_rate.empty()) return {};
            std::string_view dl = snap.download_rate.empty() ? std::string_view("0 B/s") : std::string_view(snap.download_rate);
            std::string_view ul = snap.upload_rate.empty() ? std::string_view("0 B/s") : std::string_view(snap.upload_rate);
            return std::format("↓ {} · ↑ {}", dl, ul);
        }
    }

    namespace detail {
        auto native_tray_disabled_by_env() noexcept -> bool {
            char const* raw = std::getenv("NEXUS_DISABLE_NATIVE_TRAY");
            if (!raw || !*raw) return false;
            std::string_view sv(raw);
            return sv == "1" || sv == "true" || sv == "TRUE" || sv == "yes" || sv == "YES";
        }

        // Renders an anti-aliased 32x32 Optical Precision prism badge in ARGB32 network byte order.
        auto render_prism_icon_argb32(TrayState state) -> std::array<std::uint8_t, 32 * 32 * 4> {
            struct Rgb { float r, g, b; };
            Rgb hi{148.f, 163.f, 184.f}, lo{71.f, 85.f, 105.f}; // Slate (offline)
            if (state == TrayState::running) { hi = {52.f, 211.f, 153.f}; lo = {5.f, 150.f, 105.f}; }
            else if (state == TrayState::tun_active) { hi = {56.f, 189.f, 248.f}; lo = {2.f, 132.f, 199.f}; }
            else if (state == TrayState::degraded) { hi = {251.f, 191.f, 36.f}; lo = {217.f, 119.f, 6.f}; }

            std::array<std::uint8_t, 32 * 32 * 4> buf{};
            auto u8 = [](float v) { return static_cast<std::uint8_t>(std::clamp(std::lround(v), 0l, 255l)); };
            for (int y = 0; y < 32; ++y) {
                for (int x = 0; x < 32; ++x) {
                    float const u = (static_cast<float>(x) + 0.5f) / 16.0f - 1.0f;
                    float const v = (static_cast<float>(y) + 0.5f) / 16.0f - 1.0f;
                    float const d = std::abs(u) + std::abs(v);
                    float const alpha = std::clamp((0.90f - d) * 14.0f, 0.0f, 1.0f);
                    if (alpha <= 0.004f) continue;
                    float const f = std::clamp(0.5f + (u + v) * 0.42f, 0.0f, 1.0f);
                    float const ring = std::clamp(1.0f - std::abs(d - 0.44f) * 16.0f, 0.0f, 1.0f);
                    float const core = (state != TrayState::offline) ? std::clamp((0.20f - d) * 16.0f, 0.0f, 1.0f) : 0.0f;
                    float const rim = std::clamp((d - 0.78f) * 12.0f, 0.0f, 1.0f) * 0.25f;
                    float const glow = std::clamp(ring * 0.85f + core * 0.95f + rim, 0.0f, 1.0f);
                    std::size_t const off = static_cast<std::size_t>((y * 32 + x) * 4);
                    buf[off + 0] = u8(alpha * 255.0f);
                    buf[off + 1] = u8((hi.r * (1.f - f) + lo.r * f) * (1.f - glow) + 255.f * glow);
                    buf[off + 2] = u8((hi.g * (1.f - f) + lo.g * f) * (1.f - glow) + 255.f * glow);
                    buf[off + 3] = u8((hi.b * (1.f - f) + lo.b * f) * (1.f - glow) + 255.f * glow);
                }
            }
            return buf;
        }

        // Builds a bottom-up 32x32 32-bpp BGRA + 1-bpp AND-mask DIB for Win32 CreateIconFromResourceEx.
        auto build_win32_icon_dib(TrayState state) -> std::array<std::uint8_t, 40 + 32 * 32 * 4 + 32 * 4> {
            auto const argb = render_prism_icon_argb32(state);
            std::array<std::uint8_t, 40 + 32 * 32 * 4 + 32 * 4> out{};
            auto put32 = [&](std::size_t off, std::uint32_t v) {
                out[off + 0] = static_cast<std::uint8_t>(v & 0xffu);
                out[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
                out[off + 2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
                out[off + 3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
            };
            auto put16 = [&](std::size_t off, std::uint16_t v) {
                out[off + 0] = static_cast<std::uint8_t>(v & 0xffu);
                out[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
            };
            put32(0, 40u);                           // biSize
            put32(4, 32u);                           // biWidth
            put32(8, 64u);                           // biHeight (2 * 32 for XOR + AND)
            put16(12, 1u);                           // biPlanes
            put16(14, 32u);                          // biBitCount
            put32(16, 0u);                           // biCompression (BI_RGB)
            put32(20, 32u * 32u * 4u + 32u * 4u);    // biSizeImage
            constexpr std::size_t kXorOff = 40;
            constexpr std::size_t kAndOff = 40 + 32 * 32 * 4;
            for (std::size_t y = 0; y < 32; ++y) {
                std::size_t const dst_y = 31 - y;
                for (std::size_t x = 0; x < 32; ++x) {
                    std::size_t const s = (y * 32 + x) * 4;
                    std::size_t const d = kXorOff + (dst_y * 32 + x) * 4;
                    out[d + 0] = argb[s + 3]; // B
                    out[d + 1] = argb[s + 2]; // G
                    out[d + 2] = argb[s + 1]; // R
                    out[d + 3] = argb[s + 0]; // A
                    if (argb[s + 0] == 0) {
                        out[kAndOff + dst_y * 4 + (x >> 3)] |= static_cast<std::uint8_t>(0x80u >> (x & 7u));
                    }
                }
            }
            return out;
        }

        auto escape_dbusmenu_label(std::string_view raw) -> std::string {
            std::string out;
            out.reserve(raw.size() + 4);
            for (char c : raw) {
                if (c == '_') out.append("__");
                else out.push_back(c);
            }
            return out;
        }

        auto find_menu_item(std::vector<TrayMenuItem> const& items, std::int32_t id) -> TrayMenuItem const* {
            for (auto const& it : items) {
                if (it.id == id) return &it;
                if (auto const* found = find_menu_item(it.children, id)) return found;
            }
            return nullptr;
        }

        auto flatten_menu_items(std::vector<TrayMenuItem> const& items, std::vector<TrayMenuItem const*>& out) -> void {
            for (auto const& it : items) {
                out.push_back(&it);
                flatten_menu_items(it.children, out);
            }
        }
    }

    auto format_tray_tooltip(TraySnapshot const& snap) -> std::string {
        auto tip = format_primary_header(snap);
        if (auto speed = format_speed_line(snap); !speed.empty()) {
            tip.push_back('\n');
            tip.append(speed);
        }
        return tip;
    }

    auto build_tray_menu(TraySnapshot const& snap) -> std::vector<TrayMenuItem> {
        using namespace detail;
        bool const en = snap.is_en;
        std::vector<TrayMenuItem> items;
        items.reserve(16);

        items.push_back({kMenuHeaderStatus, TrayMenuKind::header, format_primary_header(snap), false, false, {}});
        if (auto speed = format_speed_line(snap); !speed.empty()) {
            items.push_back({kMenuHeaderSpeed, TrayMenuKind::header, std::move(speed), false, false, {}});
        }

        items.push_back({kMenuToggleWindow, TrayMenuKind::action,
            snap.window_visible ? (en ? "Hide Window" : "隐藏主窗口") : (en ? "Show Window" : "显示主窗口"),
            true, false, {}});
        items.push_back({kMenuToggleCore, TrayMenuKind::action,
            snap.core_running ? (en ? "Disconnect" : "停止连接") : (en ? "Connect" : "一键连接"),
            true, false, {}});
        items.push_back({kMenuSep1, TrayMenuKind::separator, {}, false, false, {}});

        bool const online = snap.core_running;
        items.push_back({kMenuSystemProxy, TrayMenuKind::checkbox,
            en ? "System Proxy" : "系统代理", online, snap.system_proxy_enabled, {}});
        items.push_back({kMenuTun, TrayMenuKind::checkbox,
            en ? "TUN Mode" : "TUN 模式", online, snap.tun_enabled, {}});

        bool const is_global = snap.outbound_mode == "global";
        bool const is_direct = snap.outbound_mode == "direct";
        bool const is_rule = !is_global && !is_direct;
        items.push_back({kMenuModeSubmenu, TrayMenuKind::submenu, en ? "Routing Mode" : "分流模式", true, false, {
            {kMenuModeRule, TrayMenuKind::radio, en ? "Rule" : "规则", true, is_rule, {}},
            {kMenuModeGlobal, TrayMenuKind::radio, en ? "Global" : "全局", true, is_global, {}},
            {kMenuModeDirect, TrayMenuKind::radio, en ? "Direct" : "直连", true, is_direct, {}},
        }});

        if (snap.show_nodes && !snap.quick_nodes.empty()) {
            TrayMenuItem sub{kMenuNodesSubmenu, TrayMenuKind::submenu, en ? "Quick Nodes" : "快捷切换节点", online, false, {}};
            std::size_t const limit = std::min(snap.quick_nodes.size(), kMaxQuickNodes);
            sub.children.reserve(limit);
            for (std::size_t i = 0; i < limit; ++i) {
                auto const& node = snap.quick_nodes[i];
                std::string label = node.latency_label.empty()
                    ? node.name : std::format("{}  {}", node.name, node.latency_label);
                sub.children.push_back({kMenuNodeBase + static_cast<std::int32_t>(i),
                    TrayMenuKind::radio, std::move(label), online, node.active, {}});
            }
            items.push_back(std::move(sub));
        }

        if (snap.profiles.size() > 1) {
            TrayMenuItem sub{kMenuProfilesSubmenu, TrayMenuKind::submenu, en ? "Profiles" : "配置档案", true, false, {}};
            std::size_t const limit = std::min(snap.profiles.size(), kMaxProfiles);
            sub.children.reserve(limit);
            for (std::size_t i = 0; i < limit; ++i) {
                auto const& prof = snap.profiles[i];
                sub.children.push_back({kMenuProfileBase + static_cast<std::int32_t>(i),
                    TrayMenuKind::radio, prof.name.empty() ? prof.id : prof.name, true, prof.active, {}});
            }
            items.push_back(std::move(sub));
        }

        items.push_back({kMenuSep2, TrayMenuKind::separator, {}, false, false, {}});
        items.push_back({kMenuProbe, TrayMenuKind::action, en ? "Test Latency" : "立即测速", online, false, {}});
        items.push_back({kMenuFlushFakeIp, TrayMenuKind::action,
            en ? "Flush FakeIP" : "清空 FakeIP 映射", online, false, {}});
        items.push_back({kMenuClearDnsCache, TrayMenuKind::action,
            en ? "Clear DNS Cache" : "清空 DNS 缓存", online, false, {}});
        items.push_back({kMenuCopyProxy, TrayMenuKind::action,
            en ? "Copy Proxy Env" : "复制终端代理", !snap.proxy_export_cmd.empty(), false, {}});
        items.push_back({kMenuReload, TrayMenuKind::action, en ? "Reload Config" : "重载配置", online, false, {}});
        items.push_back({kMenuSep3, TrayMenuKind::separator, {}, false, false, {}});
        items.push_back({kMenuQuit, TrayMenuKind::action, en ? "Quit Nexus" : "退出 Nexus", true, false, {}});
        return items;
    }

    auto TrayController::dispatch_id_impl(std::int32_t id) -> bool {
        using namespace detail;
        if (stopped_.load(std::memory_order_acquire)) return false;

        TraySnapshot cur;
        {
            std::lock_guard lock(mutex_);
            cur = snap_;
        }

        switch (id) {
        case kMenuToggleWindow:
            if (callbacks_.on_toggle_window) callbacks_.on_toggle_window();
            else if (callbacks_.on_show) callbacks_.on_show();
            return true;
        case kMenuToggleCore:
            if (callbacks_.on_toggle_core) callbacks_.on_toggle_core();
            return true;
        case kMenuSystemProxy:
            if (!cur.core_running) return false;
            if (callbacks_.on_toggle_system_proxy) callbacks_.on_toggle_system_proxy(!cur.system_proxy_enabled);
            return true;
        case kMenuTun:
            if (!cur.core_running) return false;
            if (callbacks_.on_toggle_tun) callbacks_.on_toggle_tun(!cur.tun_enabled);
            return true;
        case kMenuModeRule:
            if (callbacks_.on_switch_mode) callbacks_.on_switch_mode("rule");
            return true;
        case kMenuModeGlobal:
            if (callbacks_.on_switch_mode) callbacks_.on_switch_mode("global");
            return true;
        case kMenuModeDirect:
            if (callbacks_.on_switch_mode) callbacks_.on_switch_mode("direct");
            return true;
        case kMenuProbe:
            if (!cur.core_running) return false;
            if (callbacks_.on_probe_active_group) callbacks_.on_probe_active_group();
            return true;
        case kMenuFlushFakeIp:
            if (!cur.core_running) return false;
            if (callbacks_.on_flush_fakeip) callbacks_.on_flush_fakeip();
            return true;
        case kMenuClearDnsCache:
            if (!cur.core_running) return false;
            if (callbacks_.on_clear_dns_cache) callbacks_.on_clear_dns_cache();
            return true;
        case kMenuCopyProxy:
            if (cur.proxy_export_cmd.empty()) return false;
            if (callbacks_.on_copy_proxy_env) callbacks_.on_copy_proxy_env();
            return true;
        case kMenuReload:
            if (!cur.core_running) return false;
            if (callbacks_.on_reload) callbacks_.on_reload();
            return true;
        case kMenuQuit:
            if (!quit_.exchange(true, std::memory_order_acq_rel) && callbacks_.on_quit) callbacks_.on_quit();
            return true;
        default:
            break;
        }

        if (id >= kMenuNodeBase && id < kMenuNodeBase + static_cast<std::int32_t>(kMaxQuickNodes)) {
            auto const idx = static_cast<std::size_t>(id - kMenuNodeBase);
            if (!cur.core_running || !cur.show_nodes || idx >= cur.quick_nodes.size()) return false;
            auto const& node = cur.quick_nodes[idx];
            std::string grp = node.group.empty() ? cur.active_group : node.group;
            if (callbacks_.on_select_node) callbacks_.on_select_node(std::move(grp), node.name);
            return true;
        }

        if (id >= kMenuProfileBase && id < kMenuProfileBase + static_cast<std::int32_t>(kMaxProfiles)) {
            auto const idx = static_cast<std::size_t>(id - kMenuProfileBase);
            if (cur.profiles.size() <= 1 || idx >= cur.profiles.size()) return false;
            if (callbacks_.on_activate_profile) callbacks_.on_activate_profile(cur.profiles[idx].id);
            return true;
        }
        return false;
    }

    auto TrayController::primary_click_impl() -> void {
        if (stopped_.load(std::memory_order_acquire)) return;
        std::string action;
        bool proxy_enabled = false, core_running = false;
        {
            std::lock_guard lock(mutex_);
            action = snap_.click_action;
            proxy_enabled = snap_.system_proxy_enabled;
            core_running = snap_.core_running;
        }
        if (action == "show") {
            if (callbacks_.on_show) callbacks_.on_show();
            else if (callbacks_.on_toggle_window) callbacks_.on_toggle_window();
        } else if (action == "toggle_proxy") {
            if (core_running && callbacks_.on_toggle_system_proxy) callbacks_.on_toggle_system_proxy(!proxy_enabled);
        } else {
            if (callbacks_.on_toggle_window) callbacks_.on_toggle_window();
            else if (callbacks_.on_show) callbacks_.on_show();
        }
    }

    auto TrayController::secondary_click_impl() -> void {
        if (stopped_.load(std::memory_order_acquire)) return;
        bool proxy_enabled = false, core_running = false;
        {
            std::lock_guard lock(mutex_);
            proxy_enabled = snap_.system_proxy_enabled;
            core_running = snap_.core_running;
        }
        if (core_running && callbacks_.on_toggle_system_proxy) callbacks_.on_toggle_system_proxy(!proxy_enabled);
    }

    auto TrayController::notify_impl(TrayNotification notif, bool only_if_hidden) -> bool {
        if (stopped_.load(std::memory_order_acquire)) return false;
        if (notif.title.empty() && notif.body.empty()) return false;
        TrayState icon_state = TrayState::offline;
        {
            std::lock_guard lock(mutex_);
            if (only_if_hidden && snap_.window_visible) return false;
            icon_state = snap_.state;
            last_notif_ = notif;
        }
        if (backend_) return backend_->show_notification(notif, icon_state);
        if (!detail::native_tray_disabled_by_env()) {
            return detail::send_platform_fallback_notification(notif, icon_state);
        }
        return false;
    }

    auto TrayController::make_host() -> detail::NativeTrayHost {
        return {
            .get_snapshot = [this] { std::lock_guard lock(mutex_); return snap_; },
            .get_menu = [this] {
                TraySnapshot copy;
                { std::lock_guard lock(mutex_); copy = snap_; }
                return build_tray_menu(copy);
            },
            .get_tooltip = [this] { std::lock_guard lock(mutex_); return tooltip_text_; },
            .dispatch_menu_id = [this](std::int32_t id) { return dispatch_id_impl(id); },
            .primary_click = [this] { primary_click_impl(); },
            .secondary_click = [this] { secondary_click_impl(); },
            .is_stopped = [this] { return stopped_.load(std::memory_order_acquire); },
        };
    }

    auto TrayController::start_native_backend() -> void {
        if (detail::native_tray_disabled_by_env()) return;
        backend_ = detail::create_platform_tray(make_host());
    }

    auto TrayController::stop_impl() noexcept -> void {
        if (stopped_.exchange(true, std::memory_order_seq_cst)) return;
        if (backend_) backend_->stop();
    }

    auto TrayController::transfer_from(TrayController&& other) noexcept -> void {
        auto old_other_backend = std::move(other.backend_);
        bool const had_backend = old_other_backend != nullptr;
        if (old_other_backend) {
            old_other_backend->stop();
            old_other_backend.reset();
        }
        bool was_stopped = true;
        {
            std::scoped_lock lk(mutex_, other.mutex_);
            callbacks_ = std::move(other.callbacks_);
            other.callbacks_ = {};
            state_.store(other.state_.exchange(TrayState::offline, std::memory_order_acq_rel), std::memory_order_release);
            quit_.store(other.quit_.exchange(false, std::memory_order_acq_rel), std::memory_order_release);
            was_stopped = other.stopped_.exchange(true, std::memory_order_acq_rel);
            stopped_.store(was_stopped, std::memory_order_release);
            snap_ = std::move(other.snap_);
            other.snap_ = {};
            tooltip_text_ = std::move(other.tooltip_text_);
            other.tooltip_text_.clear();
            last_notif_ = std::move(other.last_notif_);
            other.last_notif_.reset();
        }
        if (had_backend && !was_stopped) {
            try { start_native_backend(); } catch (...) {}
        }
    }

    TrayController::TrayController(TrayCallbacks callbacks) : callbacks_(std::move(callbacks)) {
        start_native_backend();
    }

    TrayController::~TrayController() { stop_impl(); }

    TrayController::TrayController(TrayController&& other) noexcept {
        transfer_from(std::move(other));
    }

    auto TrayController::operator=(TrayController&& other) noexcept -> TrayController& {
        if (this != &other) {
            if (backend_) { backend_->stop(); backend_.reset(); }
            transfer_from(std::move(other));
        }
        return *this;
    }

    auto TrayController::state(this TrayController const& self) noexcept -> TrayState { return self.state_.load(std::memory_order_acquire); }
    auto TrayController::tooltip(this TrayController const& self) -> std::string { std::lock_guard lk(self.mutex_); return self.tooltip_text_; }
    auto TrayController::quit_requested(this TrayController const& self) noexcept -> bool { return self.quit_.load(std::memory_order_acquire); }

    auto TrayController::update_snapshot(this TrayController& self, TraySnapshot snapshot) -> void {
        if (self.stopped_.load(std::memory_order_acquire)) return;
        auto tip = format_tray_tooltip(snapshot);
        self.state_.store(snapshot.state, std::memory_order_release);
        {
            std::lock_guard lk(self.mutex_);
            self.snap_ = std::move(snapshot);
            self.tooltip_text_ = std::move(tip);
        }
        if (self.backend_) self.backend_->notify_snapshot_changed();
    }

    auto TrayController::snapshot(this TrayController const& self) -> TraySnapshot { std::lock_guard lk(self.mutex_); return self.snap_; }
    auto TrayController::menu_items(this TrayController const& self) -> std::vector<TrayMenuItem> {
        TraySnapshot cur;
        { std::lock_guard lk(self.mutex_); cur = self.snap_; }
        return build_tray_menu(cur);
    }
    auto TrayController::dispatch_menu_id(this TrayController& self, std::int32_t id) -> bool { return self.dispatch_id_impl(id); }
    auto TrayController::trigger_primary_click(this TrayController& self) -> void { self.primary_click_impl(); }
    auto TrayController::trigger_secondary_click(this TrayController& self) -> void { self.secondary_click_impl(); }
    auto TrayController::native_backend_active(this TrayController const& self) noexcept -> bool { return self.backend_ && self.backend_->active(); }
    auto TrayController::notify(this TrayController& self, std::string title, std::string body, TrayNotificationUrgency urgency) -> bool {
        return self.notify_impl({std::move(title), std::move(body), urgency}, false);
    }
    auto TrayController::notify_if_hidden(this TrayController& self, std::string title, std::string body, TrayNotificationUrgency urgency) -> bool {
        return self.notify_impl({std::move(title), std::move(body), urgency}, true);
    }
    auto TrayController::last_notification(this TrayController const& self) -> std::optional<TrayNotification> {
        std::lock_guard lk(self.mutex_);
        return self.last_notif_;
    }
    auto TrayController::trigger_show(this TrayController& self) -> void {
        if (!self.stopped_.load(std::memory_order_acquire) && self.callbacks_.on_show) self.callbacks_.on_show();
    }
    auto TrayController::trigger_reload(this TrayController& self) -> void {
        if (!self.stopped_.load(std::memory_order_acquire) && self.callbacks_.on_reload) self.callbacks_.on_reload();
    }
    auto TrayController::trigger_quit(this TrayController& self) -> void {
        if (self.stopped_.load(std::memory_order_acquire)) return;
        if (!self.quit_.exchange(true, std::memory_order_acq_rel) && self.callbacks_.on_quit) self.callbacks_.on_quit();
    }
    auto TrayController::stop(this TrayController& self) noexcept -> void { self.stop_impl(); }
}
