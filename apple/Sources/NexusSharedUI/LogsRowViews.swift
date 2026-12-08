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

/// Concentric `12pt` tonal log row card inside the `16pt` log container,
/// with capsule `ERR`/`WRN`/`INF`/`DBG`/`TRC` severity badge and zero left edge vertical bars.
internal struct LogRowCard: View {
    let entry: LogRingEntry
    @State private var copied = false
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var isErrorSeverity: Bool {
        let lower = entry.level.lowercased()
        return lower == "error" || lower == "fatal"
    }

    var body: some View {
        let tint = theme.logLevelColor(entry.level)
        let badge = LogSeverityFormatting.shortBadge(entry.level)
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased

        HStack(alignment: .top, spacing: 8) {
            Text(badge)
                .font(.caption2.weight(.bold).monospaced())
                .foregroundStyle(tint)
                .frame(minWidth: 30)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(tint.opacity(theme.pillFillOpacity), in: Capsule())

            Text(entry.domain)
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(theme.secondaryInk)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(theme.insetSurface, in: Capsule())
                .lineLimit(1)

            Text(entry.message)
                .font(.caption.monospaced())
                .foregroundStyle(Color.primary)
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
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            ZStack {
                shape.fill(theme.wellSurface)
                if isErrorSeverity {
                    shape.fill(theme.danger.opacity(theme.isDark ? 0.10 : 0.06))
                }
            }
        )
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }
}
#endif
