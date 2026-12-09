# Changelog

All notable changes to Nexus are documented in this file.

## [0.1.0] - Unreleased (Release Candidate)

### Core Architecture & Performance
- **C++26 Modular Zero-Overhead Architecture**: Clean 5-layer layout (`src/base/` → proxy-protocol-free Layer 2 `net-core`/`dns`/`rules`/`tun` → `protocols` → `relay` → `app`), built with `mcpp` + Clang `llvm@23.1.6` (`llvm@23.1.3` on macOS/iOS) + static `libc++` + `capy 0.2.22` / `corosio 0.3.23` / `BoringSSL 0.1.10`.
- **Dual Linux I/O Engine**: Native `io_uring` + `epoll` dual backend with runtime `NEXUS_IO_BACKEND=epoll` fallback, Linux `splice` + per-worker pipe pool, UDP GSO/GRO batch I/O, and static 32-byte `LowerOps` dispatch tables (16-byte non-owning handle pair in `UnifiedStreamSocket`; zero virtual inheritance, zero Pimpl `Impl`, zero OS `#if` in core logic).
- **Unbounded SBO Protocol Sniffing**: Inline small-buffer-optimized TLS ClientHello and QUIC Initial reassembly with configurable caps (defaults aligned with upstream limits; `0` removes upper cap).

### Protocols, Anti-Censorship & Post-Quantum Security
- **Post-Quantum TLS & VLESS**:
  - Default hybrid post-quantum `X25519MLKEM768` key exchange across modern uTLS browser fingerprints (`Chrome 158`, `Edge 158`, `Firefox 161`, `Safari 26.3`, `iOS 26.3`, `Android 16`).
  - **REALITY `ML-DSA-65`** post-quantum server signature verification (`mldsa65-verify` / `pqv`).
  - **VLESS Encryption** (`mlkem768x25519plus`, `0rtt`/`1rtt`, native/xorpub/random padding, supporting zero-TLS transport).
- **Orthogonal `FinalMask` Pipeline**:
  - TCP masks (`http` request/response header disguise, `raw` prefix/delimiter, `fragment` including `tlshello` record split) wired into VLESS, Trojan, and AnyTLS.
  - UDP masks (`salamander`, `dtls`, `srtp`, `utp`, `wechat-video`, `wireguard`, `dns`, `noise`) wired into TUIC v5 via zero-overhead `FinalMaskDatagramPort<Port>` preserving UDP GSO `output_batch` when empty.
- **Full Modern Proxy & L3 Endpoint Matrix**:
  - Proxies: VLESS (Vision/REALITY/XUDP/XHTTP/gRPC/WS/HTTPUpgrade), Trojan, AnyTLS, Shadowsocks-2022 (`ssmapi`), Hysteria 2, TUIC v5, NaiveProxy (H2/H3), Snell (outbound v4/v6, inbound v5/v6), ShadowTLS v3, SSHv2, SOCKS5, HTTP CONNECT, Tor, Reverse Tunnel, L3 Bridge.
  - Top-level L3 `endpoints` (userspace + `system #true` OS TUN on Linux/macOS/Windows): WireGuard, Tailscale (with multi-Home DERP jitter suppression via EWMA/min-delta/dwell + standalone `derp-server`), OpenVPN (`client`/`server` + `.ovpn` import), OpenConnect (CSTP/DTLS 1.2), and MASQUE (`CONNECT-IP` / `CONNECT-UDP`).
- **DNS, Routing & Operations**:
  - 13 DNS server types (`local`, `hosts`, UDP/TCP, DoT, DoH H1/H2, DoQ, DoH/3, DHCP, mDNS, Tailscale/OpenVPN/OpenConnect VPN DNS, FakeIP with atomic WAL & crash rollback, `predefined`).
  - ACME certificate automation with both `ES256` (P-256) and `ES384` (P-384) JWS/CSR rotation.
  - Apple NetworkExtension `sleep()`/`wake()` and Android Doze wake recovery hooks.

### Cross-Platform GUI Clients (V2 Sage-Neutral Daylight & Night Mist Dark)
- **Unified V2 Design System** across **Desktop (Slint 1.19.1)**, **Web (Lit + Vite 8, `<= 62 KiB gzip` C++26 `#embed`)**, **Apple (SwiftUI macOS/iOS)**, and **Android (Jetpack Compose)**:
  - Border-first layered Sage-Neutral (`#F5F6F5 / #FFFFFF / #F0F2F1 / #4F6F69`) and Night Mist Dark (`#111413 / #181C1B / #202524 / #6E9C93`) surfaces with WCAG 2.1 AA contrast.
  - Borderless scannable Connections table rows + 4-step vertical trace inspector (`Inbound → Protocol → Rule → Outbound`), high-density borderless structured Logs console with 2px left semantic accent bar & ring-buffer status footer, and 4-bar latency signal indicators on Outbound cards.
- **Workspace v2 & Node Editors**: Full URI / Clash YAML / sing-box JSON / Workspace v2 import, export, and structured GUI editing including REALITY `ML-DSA-65`, `VLESS Encryption`, and `FinalMask`.

### Verification & Packaging
- **Cross-Platform CI (8/8 Green)**: Linux static `musl` + `mimalloc` + `io_uring`/`epoll`, Linux Desktop GUI + dual `.deb`/`.rpm` + Arch split packages (`nexus` + `nexus-desktop`), Windows x64 Clang-MSVC, macOS arm64 + Swift 6 strict concurrency, Android APK & Unit Tests, Web Dashboard, and Repo Audits (`<= 500` lines/file).
- **Release Benchmarks & Interop**: Archived Nexus-only release baseline in `docs/operations/benchmarks.md`, two-process PQ/FinalMask E2E (`tests/vless_pq_finalmask_e2e.py`), adversarial malformed-frame fuzz regression (`tests/protocol/pq_finalmask_fuzz.cpp`), and live cross-implementation interop (`tests/interop_singbox_xray.py`).
