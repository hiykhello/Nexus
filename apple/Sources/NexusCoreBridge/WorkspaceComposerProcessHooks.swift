import Foundation
#if canImport(Darwin)
import Darwin
#endif

#if os(macOS)
private final class LockedPipeDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ value: Data) {
        lock.lock()
        defer { lock.unlock() }
        data = value
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}
#endif

public extension EmbeddedCoreHooks {
    /// Production macOS CLI-backed `EmbeddedCoreHooks` invoking the bundled/configured `nexus`
    /// binary for `workspace compose` (`--json-result`) using ephemeral `0700`/`0600` private
    /// staging files unconditionally deleted in `defer`. Secret GC is intentionally deferred until
    /// confirmed config publication/reload via `WorkspaceComposerBridge.commitAppliedSecretGeneration`.
    /// On iOS/non-macOS platforms, use `EmbeddedCoreHooks.embeddedCAPI()` instead.
    static func cliBacked(coreBinaryPath: String?) -> EmbeddedCoreHooks {
        #if os(macOS)
        let binaryPath = (coreBinaryPath ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return EmbeddedCoreHooks(
            version: {
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return "" }
                let out = runCoreProcess(executablePath: binaryPath, arguments: ["--version"])
                return out.code == 0 ? out.stdout.trimmingCharacters(in: .whitespacesAndNewlines) : ""
            },
            runArgs: { args in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return -1 }
                return runCoreProcess(executablePath: binaryPath, arguments: args).code
            },
            checkConfig: { configPath in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return -1 }
                return runCoreProcess(executablePath: binaryPath, arguments: ["check", "--config", configPath]).code
            },
            requestStop: {},
            requestReload: {},
            isRunning: { false },
            composeWorkspace: { wsJSON, hostJSON, secretsDir, activeProfileID in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    let hostURL = tmpDir.appendingPathComponent("host.json")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(hostJSON.utf8), to: hostURL)
                    var args = [
                        "workspace", "compose",
                        "--workspace", wsURL.path,
                        "--host", hostURL.path,
                        "--secrets-dir", secretsDir,
                        "--json-result",
                    ]
                    if !activeProfileID.isEmpty {
                        args.append(contentsOf: ["--active", activeProfileID])
                    }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            composeRawKdlOverride: { rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let rawURL = tmpDir.appendingPathComponent("raw.kdl")
                    let hostURL = tmpDir.appendingPathComponent("host.json")
                    try WorkspaceStore.atomicWrite0600(data: Data(rawKdl.utf8), to: rawURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(hostJSON.utf8), to: hostURL)
                    var args = [
                        "workspace", "compose",
                        "--host-override",
                        "--raw-kdl", rawURL.path,
                        "--host", hostURL.path,
                        "--json-result",
                    ]
                    if !secretsDir.isEmpty {
                        args.append(contentsOf: ["--secrets-dir", secretsDir])
                    }
                    if !wsJSON.isEmpty {
                        let wsURL = tmpDir.appendingPathComponent("workspace.json")
                        try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                        args.append(contentsOf: ["--workspace", wsURL.path])
                    }
                    if untrusted { args.append("--untrusted") }
                    if overrideDns { args.append("--override-dns") }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            }
        )
        #else
        _ = coreBinaryPath
        return EmbeddedCoreHooks(
            version: { "" },
            runArgs: { _ in -1 },
            checkConfig: { _ in -1 },
            requestStop: {},
            requestReload: {},
            isRunning: { false }
        )
        #endif
    }

    #if os(macOS)
    private static func withPrivateTempDirectory(
        _ body: (URL) throws -> (code: Int32, resultJSON: String, errorMessage: String)
    ) -> (code: Int32, resultJSON: String, errorMessage: String) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-compose-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            #if canImport(Darwin)
            _ = Darwin.chmod(dir.path, mode_t(0o700))
            #endif
        } catch {
            return (-1, "", error.localizedDescription)
        }
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            return try body(dir)
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }

    private static func runCoreProcess(
        executablePath: String,
        arguments: [String]
    ) -> (code: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do {
            try process.run()
        } catch {
            return (-1, "", error.localizedDescription)
        }
        let outBox = LockedPipeDataBox()
        let errBox = LockedPipeDataBox()
        let outHandle = outPipe.fileHandleForReading
        let errHandle = errPipe.fileHandleForReading
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInitiated)
        group.enter()
        queue.async {
            outBox.set(outHandle.readDataToEndOfFile())
            group.leave()
        }
        group.enter()
        queue.async {
            errBox.set(errHandle.readDataToEndOfFile())
            group.leave()
        }
        group.wait()
        process.waitUntilExit()
        return (
            process.terminationStatus,
            String(decoding: outBox.get(), as: UTF8.self),
            String(decoding: errBox.get(), as: UTF8.self)
        )
    }
    #endif
}
