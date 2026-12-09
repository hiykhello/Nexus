#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Severity formatting helper shared between `LogsPane` and `LogRowCard`.
internal enum LogSeverityFormatting {
    static func matchesFilter(_ rawLevel: String, filter: String) -> Bool {
        let lower = rawLevel.lowercased()
        switch filter {
        case "error": return lower == "error" || lower == "fatal"
        case "warn": return lower == "warn" || lower == "warning"
        default: return lower == filter
        }
    }

    static func shortBadge(_ rawLevel: String) -> String {
        switch rawLevel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "all": return "全部"
        case "off": return "OFF"
        case "fatal": return "FTL"
        case "error": return "ERR"
        case "warn", "warning": return "WRN"
        case "info": return "INF"
        case "debug": return "DBG"
        case "trace": return "TRC"
        default: return String(rawLevel.uppercased().prefix(3))
        }
    }
}

/// V2 high-density borderless structured monospace console row with a subtle `2pt` left semantic accent bar
/// and hairline bottom divider.
internal struct LogRowCard: View {
    let entry: LogRingEntry
    @State private var copied = false
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var severityLower: String { entry.level.lowercased() }
    private var isErrorSeverity: Bool { severityLower == "error" || severityLower == "fatal" }
    private var isWarnSeverity: Bool { severityLower == "warn" || severityLower == "warning" }
    private var isInfoSeverity: Bool { severityLower == "info" }

    var body: some View {
        let tint = theme.logLevelColor(entry.level)
        let badge = LogSeverityFormatting.shortBadge(entry.level)
        let increased = contrast == .increased
        let accentBarColor: Color = isErrorSeverity
            ? theme.danger
            : isWarnSeverity
                ? theme.warning
                : isInfoSeverity
                    ? theme.accentFill.opacity(theme.isDark ? 0.65 : 0.55)
                    : Color.clear

        HStack(alignment: .top, spacing: 8) {
            Text(badge)
                .font(.caption2.weight(.bold).monospaced())
                .foregroundStyle(tint)
                .frame(minWidth: 30)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(tint.opacity(theme.pillFillOpacity), in: RoundedRectangle(cornerRadius: 5, style: .continuous))

            Text("[\(entry.domain)]")
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
                .padding(.top, 2)

            Text(entry.message)
                .font(.caption.monospaced())
                .foregroundStyle(isErrorSeverity ? theme.danger : Color.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 2)

            Text("#\(entry.seq)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(theme.secondaryInk)
                .padding(.top, 2)

            Button {
                NexusByteFormat.copyToClipboard(formatLogsSnapshot([entry]))
                copied = true
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(copied ? theme.signalEmerald : theme.secondaryInk)
                    #if os(iOS)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
                    #else
                    .frame(width: 22, height: 22)
                    #endif
            }
            .buttonStyle(.plain)
            .nexusTooltip(copied ? "已复制" : "复制此条")
            .accessibilityLabel("复制日志")
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            copied = false
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(
            isErrorSeverity
                ? theme.danger.opacity(theme.isDark ? 0.10 : 0.06)
                : isWarnSeverity
                    ? theme.warning.opacity(theme.isDark ? 0.08 : 0.05)
                    : Color.clear
        )
        .overlay(alignment: .leading) {
            Rectangle()
                .fill(accentBarColor)
                .frame(width: 2)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(increased ? theme.strongBorder : theme.hairlineBorder)
                .frame(height: increased ? 1.0 : 0.75)
                .padding(.horizontal, 14)
        }
    }
}
#endif
