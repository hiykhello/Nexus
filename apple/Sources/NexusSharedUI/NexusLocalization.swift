#if canImport(SwiftUI)
import Foundation
import SwiftUI

private struct NexusLanguageEnvironmentKey: EnvironmentKey {
    static let defaultValue: Bool = false
}

public extension EnvironmentValues {
    /// Bilingual UI display flag (`true` = English, `false` = Simplified Chinese).
    /// Driven exclusively from SQLite `host_kv` (`LanguagePreferenceStore`, zero `UserDefaults`).
    var nexusIsEnglish: Bool {
        get { self[NexusLanguageEnvironmentKey.self] }
        set { self[NexusLanguageEnvironmentKey.self] = newValue }
    }
}

public extension View {
    func nexusLanguage(isEnglish: Bool) -> some View {
        environment(\.nexusIsEnglish, isEnglish)
    }
}

/// Concise bilingual selector helper for SwiftUI views.
@inlinable
public func nxL(_ zh: String, _ en: String, isEnglish: Bool) -> String {
    isEnglish ? en : zh
}
#endif
