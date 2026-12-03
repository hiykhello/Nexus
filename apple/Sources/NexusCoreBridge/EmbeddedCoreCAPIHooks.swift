import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Resolves an exported C-ABI symbol from `include/nexus/core_c_api.h` linked into the current process.
public typealias EmbeddedCAPISymbolResolver = @Sendable (_ symbolName: String) -> UnsafeMutableRawPointer?

private final class RegisteredEmbeddedHooksBox: @unchecked Sendable {
    static let shared = RegisteredEmbeddedHooksBox()
    private let lock = NSLock()
    private var hooks: EmbeddedCoreHooks?

    func set(_ value: EmbeddedCoreHooks?) {
        lock.lock()
        defer { lock.unlock() }
        hooks = value
    }

    func get() -> EmbeddedCoreHooks? {
        lock.lock()
        defer { lock.unlock() }
        return hooks
    }
}

public extension EmbeddedCoreHooks {
    /// Registers an explicit embedded hook implementation (e.g. direct Swift/ObjC bridging in an iOS
    /// host app or Network Extension). Pass `nil` to clear and revert to `dlsym` C-ABI discovery.
    static func registerEmbeddedHooks(_ hooks: EmbeddedCoreHooks?) {
        RegisteredEmbeddedHooksBox.shared.set(hooks)
    }

    /// Default dynamic symbol resolver inspecting `RTLD_DEFAULT` for statically or dynamically linked
    /// `include/nexus/core_c_api.h` exports (`NEXUS_CORE_EXPORT`).
    static func defaultCAPISymbolResolver(_ symbolName: String) -> UnsafeMutableRawPointer? {
        #if canImport(Darwin)
        // On Darwin, RTLD_DEFAULT is ((void *)-2).
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        return symbolName.withCString { Darwin.dlsym(rtldDefault, $0) }
        #elseif canImport(Glibc)
        return symbolName.withCString { Glibc.dlsym(nil, $0) }
        #else
        _ = symbolName
        return nil
        #endif
    }

    /// Returns `true` when embedded compose hooks are registered or `nexus_core_compose_workspace`
    /// is linked into the current process.
    static func isEmbeddedCAPIAvailable(
        symbolResolver: EmbeddedCAPISymbolResolver = EmbeddedCoreHooks.defaultCAPISymbolResolver
    ) -> Bool {
        if let registered = RegisteredEmbeddedHooksBox.shared.get(), registered.composeWorkspace != nil {
            return true
        }
        return symbolResolver("nexus_core_compose_workspace") != nil
    }

    /// Production iOS / Network Extension embedded C-ABI `EmbeddedCoreHooks` binding all symbols in
    /// `include/nexus/core_c_api.h` (including `-4` buffer-sizing Workspace v2 compose, refresh,
    /// raw-KDL override, share, and sync APIs) without requiring a subprocess.
    static func embeddedCAPI(
        useRegisteredOverride: Bool = true,
        symbolResolver: @escaping EmbeddedCAPISymbolResolver = EmbeddedCoreHooks.defaultCAPISymbolResolver
    ) -> EmbeddedCoreHooks {
        if useRegisteredOverride, let registered = RegisteredEmbeddedHooksBox.shared.get() {
            return registered
        }

        typealias VersionFn = @convention(c) () -> UnsafePointer<CChar>?
        typealias RunArgsFn = @convention(c) (Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>?) -> Int32
        typealias CheckConfigFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
        typealias VoidFn = @convention(c) () -> Void
        typealias IsRunningFn = @convention(c) () -> Int32
        typealias RuntimeInfoFn = @convention(c) (UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?) -> Int32
        typealias ComposeWorkspaceFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias RefreshSubFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int64,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ComposeRawFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias TwoStrSizedFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ThreeStrSizedFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias FourStrSizedFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32

        return EmbeddedCoreHooks(
            version: {
                guard let sym = symbolResolver("nexus_core_version") else { return "" }
                let fn = unsafeBitCast(sym, to: VersionFn.self)
                guard let ptr = fn() else { return "" }
                return String(cString: ptr)
            },
            runArgs: { args in
                guard let sym = symbolResolver("nexus_core_run_args") else { return -1 }
                let fn = unsafeBitCast(sym, to: RunArgsFn.self)
                let duped: [UnsafeMutablePointer<CChar>?] = args.map { str in
                    let utf8 = Array(str.utf8CString)
                    let buf = UnsafeMutablePointer<CChar>.allocate(capacity: utf8.count)
                    buf.initialize(from: utf8, count: utf8.count)
                    return buf
                }
                defer {
                    for p in duped { p?.deallocate() }
                }
                return duped.withUnsafeBufferPointer { buf in
                    fn(Int32(args.count), buf.baseAddress)
                }
            },
            checkConfig: { configPath in
                guard let sym = symbolResolver("nexus_core_check_config") else { return -1 }
                let fn = unsafeBitCast(sym, to: CheckConfigFn.self)
                return configPath.withCString { fn($0) }
            },
            requestStop: {
                guard let sym = symbolResolver("nexus_core_request_stop") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            requestReload: {
                guard let sym = symbolResolver("nexus_core_request_reload") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            isRunning: {
                guard let sym = symbolResolver("nexus_core_is_running") else { return false }
                return unsafeBitCast(sym, to: IsRunningFn.self)() != 0
            },
            composeWorkspace: { wsJSON, hostJSON, secretsDir, activeProfileID in
                guard let sym = symbolResolver("nexus_core_compose_workspace") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_compose_workspace")
                }
                let fn = unsafeBitCast(sym, to: ComposeWorkspaceFn.self)
                return wsJSON.withCString { wsPtr in
                    hostJSON.withCString { hostPtr in
                        secretsDir.withCString { secPtr in
                            activeProfileID.withCString { activePtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_compose_workspace") { outB, outC, outL, errB, errC in
                                    fn(wsPtr, hostPtr, secPtr, activePtr, outB, outC, outL, errB, errC)
                                }
                            }
                        }
                    }
                }
            },
            refreshSubscription: { wsJSON, subID, payload, format, nowMs in
                guard let sym = symbolResolver("nexus_core_workspace_refresh_subscription") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_refresh_subscription")
                }
                let fn = unsafeBitCast(sym, to: RefreshSubFn.self)
                return wsJSON.withCString { wsPtr in
                    subID.withCString { subPtr in
                        payload.withCString { payPtr in
                            format.withCString { fmtPtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_workspace_refresh_subscription") { outB, outC, outL, errB, errC in
                                    fn(wsPtr, subPtr, payPtr, fmtPtr, nowMs, outB, outC, outL, errB, errC)
                                }
                            }
                        }
                    }
                }
            },
            composeRawKdlOverride: { rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns in
                guard let sym = symbolResolver("nexus_core_compose_raw_kdl_override") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_compose_raw_kdl_override")
                }
                let fn = unsafeBitCast(sym, to: ComposeRawFn.self)
                return rawKdl.withCString { rawPtr in
                    hostJSON.withCString { hostPtr in
                        secretsDir.withCString { secPtr in
                            wsJSON.withCString { wsPtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_compose_raw_kdl_override") { outB, outC, outL, errB, errC in
                                    fn(
                                        rawPtr, hostPtr, secPtr, wsPtr,
                                        untrusted ? 1 : 0, overrideDns ? 1 : 0,
                                        outB, outC, outL, errB, errC
                                    )
                                }
                            }
                        }
                    }
                }
            },
            exportShare: { wsJSON, entityIDs in
                guard let sym = symbolResolver("nexus_core_workspace_export_share") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_export_share")
                }
                let fn = unsafeBitCast(sym, to: TwoStrSizedFn.self)
                let csv = entityIDs.joined(separator: ",")
                return wsJSON.withCString { wsPtr in
                    csv.withCString { csvPtr in
                        Self.callSizedCAPI(symbolName: "nexus_core_workspace_export_share") { outB, outC, outL, errB, errC in
                            fn(wsPtr, csvPtr, outB, outC, outL, errB, errC)
                        }
                    }
                }
            },
            importShare: { wsJSON, uri, subID in
                guard let sym = symbolResolver("nexus_core_workspace_import_share") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_import_share")
                }
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return wsJSON.withCString { wsPtr in
                    uri.withCString { uriPtr in
                        subID.withCString { subPtr in
                            Self.callSizedCAPI(symbolName: "nexus_core_workspace_import_share") { outB, outC, outL, errB, errC in
                                fn(wsPtr, uriPtr, subPtr, outB, outC, outL, errB, errC)
                            }
                        }
                    }
                }
            },
            sealSync: { wsJSON, passphrase, deviceLabel, secretsDir in
                guard let sym = symbolResolver("nexus_core_workspace_seal_sync_v2") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_seal_sync_v2")
                }
                let fn = unsafeBitCast(sym, to: FourStrSizedFn.self)
                return wsJSON.withCString { wsPtr in
                    passphrase.withCString { passPtr in
                        deviceLabel.withCString { lblPtr in
                            secretsDir.withCString { secPtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_workspace_seal_sync_v2") { outB, outC, outL, errB, errC in
                                    fn(wsPtr, passPtr, lblPtr, secPtr, outB, outC, outL, errB, errC)
                                }
                            }
                        }
                    }
                }
            },
            openSync: { envJSON, passphrase, secretsDir in
                guard let sym = symbolResolver("nexus_core_workspace_open_sync_v2") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_open_sync_v2")
                }
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return envJSON.withCString { envPtr in
                    passphrase.withCString { passPtr in
                        secretsDir.withCString { secPtr in
                            Self.callSizedCAPI(symbolName: "nexus_core_workspace_open_sync_v2") { outB, outC, outL, errB, errC in
                                fn(envPtr, passPtr, secPtr, outB, outC, outL, errB, errC)
                            }
                        }
                    }
                }
            },
            runtimeInfoJSON: {
                guard let sym = symbolResolver("nexus_core_runtime_info_json") else { return nil }
                let fn = unsafeBitCast(sym, to: RuntimeInfoFn.self)
                var needed: Int = 0
                let rc1 = fn(nil, 0, &needed)
                guard rc1 == -4, needed > 0, needed < 4 * 1024 * 1024 else { return nil }
                var outBuf = [CChar](repeating: 0, count: needed + 1)
                var actual = needed
                let rc2 = outBuf.withUnsafeMutableBufferPointer { ptr in
                    fn(ptr.baseAddress, ptr.count, &actual)
                }
                guard rc2 == 0 else { return nil }
                return Self.decodeCString(outBuf, maxBytes: actual)
            }
        )
    }

    private static func callSizedCAPI(
        symbolName: String,
        _ invoke: (
            _ outBuf: UnsafeMutablePointer<CChar>?,
            _ outCap: Int,
            _ outLen: UnsafeMutablePointer<Int>,
            _ errBuf: UnsafeMutablePointer<CChar>,
            _ errCap: Int
        ) -> Int32
    ) -> (code: Int32, resultJSON: String, errorMessage: String) {
        var needed: Int = 0
        var errBuf = [CChar](repeating: 0, count: 1024)
        let rc1 = errBuf.withUnsafeMutableBufferPointer { errPtr in
            invoke(nil, 0, &needed, errPtr.baseAddress!, errPtr.count)
        }
        if rc1 == -4 {
            guard needed >= 0, needed < 32 * 1024 * 1024 else {
                return (-1, "", "Invalid buffer size from \(symbolName): \(needed)")
            }
            var outBuf = [CChar](repeating: 0, count: needed + 1)
            errBuf = [CChar](repeating: 0, count: 1024)
            var actual = needed
            let rc2 = outBuf.withUnsafeMutableBufferPointer { outPtr in
                errBuf.withUnsafeMutableBufferPointer { errPtr in
                    invoke(outPtr.baseAddress, outPtr.count, &actual, errPtr.baseAddress!, errPtr.count)
                }
            }
            return (rc2, decodeCString(outBuf, maxBytes: actual), decodeCString(errBuf))
        }
        return (rc1, "", decodeCString(errBuf))
    }

    private static func decodeCString(_ buf: [CChar], maxBytes: Int? = nil) -> String {
        let limit = maxBytes.map { max(0, min($0, buf.count)) } ?? buf.count
        let prefix = buf.prefix(limit).prefix { $0 != 0 }
        return String(decoding: prefix.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
