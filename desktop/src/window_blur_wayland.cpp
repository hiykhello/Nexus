module;

#include <cstdint>
#include <cstring>
#include <dlfcn.h>

module desktop.window_blur;

import std;

namespace desktop {
    namespace wayland_abi {
        struct wl_interface;
        struct wl_message {
            char const* name;
            char const* signature;
            wl_interface const** types;
        };
        struct wl_interface {
            char const* name;
            int version;
            int method_count;
            wl_message const* methods;
            int event_count;
            wl_message const* events;
        };
        struct wl_registry_listener {
            void (*global)(void* data, void* registry, std::uint32_t name, char const* iface, std::uint32_t version);
            void (*global_remove)(void* data, void* registry, std::uint32_t name);
        };
        struct ext_mgr_listener {
            void (*capabilities)(void* data, void* mgr, std::uint32_t flags);
        };

        inline constexpr std::uint32_t kMarshalDestroy = 1u << 0;
        inline constexpr std::uint32_t kWlDisplayGetRegistry = 1;
        inline constexpr std::uint32_t kWlRegistryBind = 0;
        inline constexpr std::uint32_t kWlCompositorCreateRegion = 1;
        inline constexpr std::uint32_t kWlSurfaceSetOpaqueRegion = 4;
        inline constexpr std::uint32_t kWlRegionDestroy = 0;
        inline constexpr std::uint32_t kWlRegionAdd = 1;
        inline constexpr std::uint32_t kExtMgrDestroy = 0;
        inline constexpr std::uint32_t kExtMgrGetBackgroundEffect = 1;
        inline constexpr std::uint32_t kExtSurfDestroy = 0;
        inline constexpr std::uint32_t kExtSurfSetBlurRegion = 1;
        inline constexpr std::uint32_t kExtCapBlur = 1;
        inline constexpr std::uint32_t kKwinMgrCreate = 0;
        inline constexpr std::uint32_t kKwinMgrUnset = 1;
        inline constexpr std::uint32_t kKwinBlurCommit = 0;
        inline constexpr std::uint32_t kKwinBlurSetRegion = 1;
        inline constexpr std::uint32_t kKwinBlurRelease = 2;

        wl_interface const* kNullTypes[4] = {nullptr, nullptr, nullptr, nullptr};
        wl_message const kExtMgrRequests[2] = {{"destroy", "", kNullTypes}, {"get_background_effect", "no", kNullTypes}};
        wl_message const kExtMgrEvents[1] = {{"capabilities", "u", kNullTypes}};
        wl_interface const kExtMgrIface = {"ext_background_effect_manager_v1", 1, 2, kExtMgrRequests, 1, kExtMgrEvents};
        wl_message const kExtSurfRequests[2] = {{"destroy", "", kNullTypes}, {"set_blur_region", "?o", kNullTypes}};
        wl_interface const kExtSurfIface = {"ext_background_effect_surface_v1", 1, 2, kExtSurfRequests, 0, nullptr};

        wl_message const kKwinMgrRequests[2] = {{"create", "no", kNullTypes}, {"unset", "o", kNullTypes}};
        wl_interface const kKwinMgrIface = {"org_kde_kwin_blur_manager", 1, 2, kKwinMgrRequests, 0, nullptr};
        wl_message const kKwinBlurRequests[3] = {{"commit", "", kNullTypes}, {"set_region", "?o", kNullTypes}, {"release", "", kNullTypes}};
        wl_interface const kKwinBlurIface = {"org_kde_kwin_blur", 1, 3, kKwinBlurRequests, 0, nullptr};

        struct WaylandFns {
            void* (*create_queue)(void*) = nullptr;
            void (*destroy_queue)(void*) = nullptr;
            int (*roundtrip_queue)(void*, void*) = nullptr;
            int (*flush)(void*) = nullptr;
            void* (*create_wrapper)(void*) = nullptr;
            void (*destroy_wrapper)(void*) = nullptr;
            void (*destroy_proxy)(void*) = nullptr;
            std::uint32_t (*proxy_version)(void*) = nullptr;
            int (*add_listener)(void*, void (**)(void), void*) = nullptr;
            void* (*marshal_flags)(void*, std::uint32_t, wl_interface const*, std::uint32_t, std::uint32_t, ...) = nullptr;
            wl_interface const* registry_iface = nullptr;
            wl_interface const* compositor_iface = nullptr;
            wl_interface const* region_iface = nullptr;

            static auto from_table(std::array<void*, 13> const& t) noexcept -> WaylandFns {
                WaylandFns f{};
                f.create_queue = reinterpret_cast<decltype(f.create_queue)>(t[0]);
                f.destroy_queue = reinterpret_cast<decltype(f.destroy_queue)>(t[1]);
                f.roundtrip_queue = reinterpret_cast<decltype(f.roundtrip_queue)>(t[2]);
                f.flush = reinterpret_cast<decltype(f.flush)>(t[3]);
                f.create_wrapper = reinterpret_cast<decltype(f.create_wrapper)>(t[4]);
                f.destroy_wrapper = reinterpret_cast<decltype(f.destroy_wrapper)>(t[5]);
                f.destroy_proxy = reinterpret_cast<decltype(f.destroy_proxy)>(t[6]);
                f.proxy_version = reinterpret_cast<decltype(f.proxy_version)>(t[7]);
                f.add_listener = reinterpret_cast<decltype(f.add_listener)>(t[8]);
                f.marshal_flags = reinterpret_cast<decltype(f.marshal_flags)>(t[9]);
                f.registry_iface = static_cast<wl_interface const*>(t[10]);
                f.compositor_iface = static_cast<wl_interface const*>(t[11]);
                f.region_iface = static_cast<wl_interface const*>(t[12]);
                return f;
            }
        };

        auto ensure_loaded(void*& lib, bool& loaded, std::array<void*, 13>& table) -> bool {
            if (loaded) return true;
            lib = ::dlopen("libwayland-client.so.0", RTLD_LAZY | RTLD_NOLOAD);
            if (!lib) lib = ::dlopen("libwayland-client.so.0", RTLD_LAZY);
            if (!lib) return false;
            static constexpr std::array<char const*, 13> kNames{
                "wl_display_create_queue", "wl_event_queue_destroy", "wl_display_roundtrip_queue",
                "wl_display_flush", "wl_proxy_create_wrapper", "wl_proxy_wrapper_destroy",
                "wl_proxy_destroy", "wl_proxy_get_version", "wl_proxy_add_listener",
                "wl_proxy_marshal_flags", "wl_registry_interface", "wl_compositor_interface",
                "wl_region_interface",
            };
            bool ok = true;
            for (std::size_t i = 0; i < kNames.size(); ++i) {
                table[i] = ::dlsym(lib, kNames[i]);
                if (!table[i]) ok = false;
            }
            if (!ok) {
                table.fill(nullptr);
                ::dlclose(lib);
                lib = nullptr;
                return false;
            }
            loaded = true;
            return true;
        }

        struct AttachCtx {
            WaylandFns fns;
            void** compositor = nullptr;
            void** ext_mgr = nullptr;
            void** kwin_mgr = nullptr;
            std::uint32_t* ext_caps = nullptr;
        };

        auto on_global(void* data, void* reg, std::uint32_t name, char const* iface, std::uint32_t) -> void {
            auto* ctx = static_cast<AttachCtx*>(data);
            if (std::strcmp(iface, "wl_compositor") == 0 && !*ctx->compositor) {
                *ctx->compositor = ctx->fns.marshal_flags(reg, kWlRegistryBind,
                    ctx->fns.compositor_iface, 1, 0, name, ctx->fns.compositor_iface->name, 1u, nullptr);
            } else if (std::strcmp(iface, "ext_background_effect_manager_v1") == 0 && !*ctx->ext_mgr) {
                *ctx->ext_mgr = ctx->fns.marshal_flags(reg, kWlRegistryBind,
                    &kExtMgrIface, 1, 0, name, kExtMgrIface.name, 1u, nullptr);
            } else if (std::strcmp(iface, "org_kde_kwin_blur_manager") == 0 && !*ctx->kwin_mgr) {
                *ctx->kwin_mgr = ctx->fns.marshal_flags(reg, kWlRegistryBind,
                    &kKwinMgrIface, 1, 0, name, kKwinMgrIface.name, 1u, nullptr);
            }
        }

        auto on_global_remove(void*, void*, std::uint32_t) -> void {}

        auto on_ext_caps(void* data, void*, std::uint32_t flags) -> void {
            *static_cast<AttachCtx*>(data)->ext_caps = flags;
        }
    }

    auto WindowBlurController::release_lib() noexcept -> void {
        detach();
        if (lib_) {
            ::dlclose(lib_);
            lib_ = nullptr;
        }
        lib_loaded_ = false;
        sym_table_.fill(nullptr);
    }

    auto WindowBlurController::move_from(WindowBlurController&& other) noexcept -> void {
        is_active_ = std::exchange(other.is_active_, false);
        backend_ = std::move(other.backend_);
        other.backend_.clear();
        has_synced_ = std::exchange(other.has_synced_, false);
        last_enabled_ = std::exchange(other.last_enabled_, false);
        last_dark_ = std::exchange(other.last_dark_, false);
        last_w_ = std::exchange(other.last_w_, 0);
        last_h_ = std::exchange(other.last_h_, 0);
        lib_ = std::exchange(other.lib_, nullptr);
        primary_handle_ = std::exchange(other.primary_handle_, nullptr);
        secondary_handle_ = std::exchange(other.secondary_handle_, nullptr);
        aux_handle_ = std::exchange(other.aux_handle_, nullptr);
        display_wrapper_ = std::exchange(other.display_wrapper_, nullptr);
        registry_ = std::exchange(other.registry_, nullptr);
        compositor_ = std::exchange(other.compositor_, nullptr);
        ext_mgr_ = std::exchange(other.ext_mgr_, nullptr);
        ext_surf_ = std::exchange(other.ext_surf_, nullptr);
        kwin_mgr_ = std::exchange(other.kwin_mgr_, nullptr);
        kwin_blur_ = std::exchange(other.kwin_blur_, nullptr);
        ext_caps_ = std::exchange(other.ext_caps_, 0u);
        lib_loaded_ = std::exchange(other.lib_loaded_, false);
        sym_table_ = other.sym_table_;
        other.sym_table_.fill(nullptr);
    }

    WindowBlurController::~WindowBlurController() { release_lib(); }

    WindowBlurController::WindowBlurController(WindowBlurController&& other) noexcept {
        move_from(std::move(other));
    }

    auto WindowBlurController::operator=(WindowBlurController&& other) noexcept -> WindowBlurController& {
        if (this != &other) {
            release_lib();
            move_from(std::move(other));
        }
        return *this;
    }

    auto WindowBlurController::attach_wayland(void* wl_display_ptr, void* wl_surface_ptr) -> bool {
        detach();
        if (!wl_display_ptr || !wl_surface_ptr || !wayland_abi::ensure_loaded(lib_, lib_loaded_, sym_table_)) {
            return false;
        }
        auto const wl = wayland_abi::WaylandFns::from_table(sym_table_);
        primary_handle_ = wl_display_ptr;
        secondary_handle_ = wl_surface_ptr;
        // Dedicated event queue keeps protocol roundtrips isolated from winit's default queue.
        aux_handle_ = wl.create_queue(primary_handle_);
        if (!aux_handle_) return false;
        display_wrapper_ = wl.create_wrapper(primary_handle_);
        if (!display_wrapper_) { detach(); return false; }
        if (auto* set_q = reinterpret_cast<void (*)(void*, void*)>(::dlsym(lib_, "wl_proxy_set_queue"))) {
            set_q(display_wrapper_, aux_handle_);
        } else {
            detach();
            return false;
        }
        registry_ = wl.marshal_flags(display_wrapper_, wayland_abi::kWlDisplayGetRegistry,
            wl.registry_iface, wl.proxy_version(display_wrapper_), 0, nullptr);
        if (!registry_) { detach(); return false; }

        wayland_abi::AttachCtx ctx{wl, &compositor_, &ext_mgr_, &kwin_mgr_, &ext_caps_};
        static wayland_abi::wl_registry_listener const reg_listener{&wayland_abi::on_global, &wayland_abi::on_global_remove};
        wl.add_listener(registry_, reinterpret_cast<void (**)(void)>(const_cast<wayland_abi::wl_registry_listener*>(&reg_listener)), &ctx);
        if (wl.roundtrip_queue(primary_handle_, aux_handle_) < 0) { detach(); return false; }

        if (ext_mgr_) {
            static wayland_abi::ext_mgr_listener const caps_listener{&wayland_abi::on_ext_caps};
            wl.add_listener(ext_mgr_, reinterpret_cast<void (**)(void)>(const_cast<wayland_abi::ext_mgr_listener*>(&caps_listener)), &ctx);
            if (wl.roundtrip_queue(primary_handle_, aux_handle_) >= 0 && (ext_caps_ & wayland_abi::kExtCapBlur) != 0) {
                ext_surf_ = wl.marshal_flags(ext_mgr_, wayland_abi::kExtMgrGetBackgroundEffect,
                    &wayland_abi::kExtSurfIface, 1, 0, nullptr, secondary_handle_);
                if (ext_surf_) {
                    is_active_ = true;
                    backend_ = "Wayland Blur";
                    std::clog << "[nexus-desktop] native blur attached: " << backend_ << '\n';
                    return true;
                }
            }
        }
        if (kwin_mgr_) {
            is_active_ = true;
            backend_ = "KWin Blur";
            std::clog << "[nexus-desktop] native blur attached: " << backend_ << '\n';
            return true;
        }
        detach();
        return false;
    }

    auto WindowBlurController::attach_win32(void* hwnd_ptr) -> bool {
        detach();
        (void)hwnd_ptr;
        return false;
    }

    auto WindowBlurController::sync(bool enabled, int logical_width, int logical_height, bool dark_mode) -> void {
        if (!is_active_) return;
        int lw = std::max(1, logical_width), lh = std::max(1, logical_height);
        if (has_synced_ && enabled == last_enabled_ && (!enabled || (lw == last_w_ && lh == last_h_ && dark_mode == last_dark_))) {
            return;
        }
        has_synced_ = true;
        last_enabled_ = enabled;
        last_dark_ = dark_mode;
        last_w_ = lw;
        last_h_ = lh;

        auto const wl = wayland_abi::WaylandFns::from_table(sym_table_);
        if (ext_surf_) {
            void* region = nullptr;
            if (enabled && compositor_) {
                region = wl.marshal_flags(compositor_, wayland_abi::kWlCompositorCreateRegion,
                    wl.region_iface, wl.proxy_version(compositor_), 0, nullptr);
                if (region) wl.marshal_flags(region, wayland_abi::kWlRegionAdd, nullptr, wl.proxy_version(region), 0, 0, 0, lw, lh);
            }
            wl.marshal_flags(ext_surf_, wayland_abi::kExtSurfSetBlurRegion, nullptr, 1, 0, region);
            if (region) wl.marshal_flags(region, wayland_abi::kWlRegionDestroy, nullptr, wl.proxy_version(region), wayland_abi::kMarshalDestroy);
            if (enabled) wl.marshal_flags(secondary_handle_, wayland_abi::kWlSurfaceSetOpaqueRegion, nullptr, wl.proxy_version(secondary_handle_), 0, nullptr);
            wl.flush(primary_handle_);
        } else if (kwin_mgr_) {
            if (enabled) {
                if (!kwin_blur_) {
                    kwin_blur_ = wl.marshal_flags(kwin_mgr_, wayland_abi::kKwinMgrCreate, &wayland_abi::kKwinBlurIface, 1, 0, nullptr, secondary_handle_);
                }
                if (kwin_blur_) {
                    void* region = compositor_ ? wl.marshal_flags(compositor_, wayland_abi::kWlCompositorCreateRegion,
                        wl.region_iface, wl.proxy_version(compositor_), 0, nullptr) : nullptr;
                    if (region) wl.marshal_flags(region, wayland_abi::kWlRegionAdd, nullptr, wl.proxy_version(region), 0, 0, 0, lw, lh);
                    wl.marshal_flags(kwin_blur_, wayland_abi::kKwinBlurSetRegion, nullptr, 1, 0, region);
                    if (region) wl.marshal_flags(region, wayland_abi::kWlRegionDestroy, nullptr, wl.proxy_version(region), wayland_abi::kMarshalDestroy);
                    wl.marshal_flags(kwin_blur_, wayland_abi::kKwinBlurCommit, nullptr, 1, 0);
                }
            } else {
                wl.marshal_flags(kwin_mgr_, wayland_abi::kKwinMgrUnset, nullptr, 1, 0, secondary_handle_);
                if (kwin_blur_) {
                    wl.marshal_flags(kwin_blur_, wayland_abi::kKwinBlurRelease, nullptr, 1, wayland_abi::kMarshalDestroy);
                    kwin_blur_ = nullptr;
                }
            }
            wl.flush(primary_handle_);
        }
    }

    auto WindowBlurController::detach() -> void {
        if (lib_loaded_) {
            auto const wl = wayland_abi::WaylandFns::from_table(sym_table_);
            if (ext_surf_) { wl.marshal_flags(ext_surf_, wayland_abi::kExtSurfDestroy, nullptr, 1, wayland_abi::kMarshalDestroy); ext_surf_ = nullptr; }
            if (ext_mgr_) { wl.marshal_flags(ext_mgr_, wayland_abi::kExtMgrDestroy, nullptr, 1, wayland_abi::kMarshalDestroy); ext_mgr_ = nullptr; }
            if (kwin_blur_) { wl.marshal_flags(kwin_blur_, wayland_abi::kKwinBlurRelease, nullptr, 1, wayland_abi::kMarshalDestroy); kwin_blur_ = nullptr; }
            if (kwin_mgr_) { wl.destroy_proxy(kwin_mgr_); kwin_mgr_ = nullptr; }
            if (compositor_) { wl.destroy_proxy(compositor_); compositor_ = nullptr; }
            if (registry_) { wl.destroy_proxy(registry_); registry_ = nullptr; }
            if (display_wrapper_) { wl.destroy_wrapper(display_wrapper_); display_wrapper_ = nullptr; }
            if (aux_handle_) { wl.destroy_queue(aux_handle_); aux_handle_ = nullptr; }
            if (primary_handle_) wl.flush(primary_handle_);
        }
        primary_handle_ = nullptr;
        secondary_handle_ = nullptr;
        ext_caps_ = 0;
        is_active_ = false;
        has_synced_ = false;
        backend_.clear();
    }
}
