import Foundation

internal enum StrictSchemaVersionScanner {
    /// Verifies that `data` is a JSON object whose top-level `"schema_version"` field is present
    /// and represented as an exact JSON integer literal equal to `expected` (rejecting absent,
    /// `null`, strings like `"2"`, booleans, or floats/exponents like `2.0` / `2e0`).
    static func validate(data: Data, expected: Int) throws {
        let bytes = Array(data)
        var i = 0

        func skipWS() {
            while i < bytes.count {
                let b = bytes[i]
                if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                    i += 1
                } else {
                    break
                }
            }
        }

        func readString() throws -> String {
            guard i < bytes.count, bytes[i] == 0x22 else {
                throw WorkspaceSchemaError.invalidJSON
            }
            i += 1
            var out = ""
            while i < bytes.count {
                let b = bytes[i]
                if b == 0x22 {
                    i += 1
                    return out
                }
                if b == 0x5C {
                    i += 1
                    guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                    let esc = bytes[i]
                    i += 1
                    switch esc {
                    case 0x22: out.append("\"")
                    case 0x5C: out.append("\\")
                    case 0x2F: out.append("/")
                    case 0x62: out.append("\u{0008}")
                    case 0x66: out.append("\u{000C}")
                    case 0x6E: out.append("\n")
                    case 0x72: out.append("\r")
                    case 0x74: out.append("\t")
                    case 0x75:
                        guard i + 4 <= bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                        let hex = String(decoding: bytes[i..<(i + 4)], as: UTF8.self)
                        i += 4
                        guard let scalarVal = UInt32(hex, radix: 16) else {
                            throw WorkspaceSchemaError.invalidJSON
                        }
                        if let scalar = UnicodeScalar(scalarVal) {
                            out.unicodeScalars.append(scalar)
                        }
                    default:
                        throw WorkspaceSchemaError.invalidJSON
                    }
                } else if b < 0x20 {
                    throw WorkspaceSchemaError.invalidJSON
                } else {
                    let start = i
                    i += 1
                    while i < bytes.count && (bytes[i] & 0xC0) == 0x80 {
                        i += 1
                    }
                    out.append(String(decoding: bytes[start..<i], as: UTF8.self))
                }
            }
            throw WorkspaceSchemaError.invalidJSON
        }

        func skipValue() throws {
            skipWS()
            guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
            let b = bytes[i]
            if b == 0x22 {
                _ = try readString()
                return
            }
            if b == 0x7B || b == 0x5B {
                var depth = 0
                while i < bytes.count {
                    let c = bytes[i]
                    if c == 0x22 {
                        _ = try readString()
                        continue
                    }
                    if c == 0x7B || c == 0x5B {
                        depth += 1
                    } else if c == 0x7D || c == 0x5D {
                        depth -= 1
                        if depth == 0 {
                            i += 1
                            return
                        }
                    }
                    i += 1
                }
                throw WorkspaceSchemaError.invalidJSON
            }
            let start = i
            while i < bytes.count {
                let c = bytes[i]
                if c == 0x2C || c == 0x7D || c == 0x5D || c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D {
                    break
                }
                i += 1
            }
            if i == start { throw WorkspaceSchemaError.invalidJSON }
        }

        skipWS()
        if i + 3 <= bytes.count && bytes[i] == 0xEF && bytes[i + 1] == 0xBB && bytes[i + 2] == 0xBF {
            i += 3
            skipWS()
        }
        guard i < bytes.count, bytes[i] == 0x7B else {
            throw WorkspaceSchemaError.invalidJSON
        }
        i += 1
        skipWS()
        if i < bytes.count && bytes[i] == 0x7D {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
        var foundVersion = false
        while i < bytes.count {
            skipWS()
            let key = try readString()
            skipWS()
            guard i < bytes.count, bytes[i] == 0x3A else {
                throw WorkspaceSchemaError.invalidJSON
            }
            i += 1
            skipWS()
            if key == "schema_version" {
                foundVersion = true
                guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
                let first = bytes[i]
                if first == 0x22 || first == 0x7B || first == 0x5B {
                    throw WorkspaceSchemaError.invalidSchemaVersionType
                }
                let tokenStart = i
                while i < bytes.count {
                    let c = bytes[i]
                    if c == 0x2C || c == 0x7D || c == 0x5D || c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D {
                        break
                    }
                    i += 1
                }
                let tokenBytes = Array(bytes[tokenStart..<i])
                let numBytes: ArraySlice<UInt8> = tokenBytes.first == 0x2D ? tokenBytes.dropFirst() : tokenBytes[...]
                guard !numBytes.isEmpty,
                      numBytes.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                      let parsed = Int(String(decoding: tokenBytes, as: UTF8.self))
                else {
                    throw WorkspaceSchemaError.invalidSchemaVersionType
                }
                guard parsed == expected else {
                    throw WorkspaceSchemaError.unsupportedSchemaVersion(parsed)
                }
            } else {
                try skipValue()
            }
            skipWS()
            guard i < bytes.count else { throw WorkspaceSchemaError.invalidJSON }
            if bytes[i] == 0x2C {
                i += 1
                continue
            }
            if bytes[i] == 0x7D {
                i += 1
                break
            }
            throw WorkspaceSchemaError.invalidJSON
        }
        guard foundVersion else {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
    }
}
