import PadVaultCore
import SwiftUI

struct ContentView: View {
    @Environment(AppState.self) private var state

    var body: some View {
        @Bindable var state = state
        NavigationSplitView {
            List(SidebarItem.allCases, selection: $state.selection) { item in
                Label(item.title, systemImage: item.symbol).tag(item)
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
        } detail: {
            VStack(spacing: 0) {
                if let session = state.session {
                    SessionBanner(session: session)
                    Divider()
                }
                Group {
                    switch state.selection ?? .create {
                    case .create: CreateVaultView()
                    case .unlock: UnlockView()
                    case .entropy: EntropySettingsView()
                    case .about: AboutView()
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .disabled(state.isBusy)
        }
        .overlay {
            if let activity = state.activity {
                ProgressPanel(activity: activity) { state.cancel() }
            }
        }
        .alert(item: $state.notice) { notice in
            Alert(title: Text(notice.title), message: Text(notice.message), dismissButton: .default(Text("OK")))
        }
        .onReceive(Timer.publish(every: 3, on: .main, in: .common).autoconnect()) { _ in
            if !state.isBusy { state.refreshSession() }
        }
    }
}

/// Modal progress with throughput and ETA — hardware TRNGs can be slow.
struct ProgressPanel: View {
    let activity: Activity
    let cancel: () -> Void

    var body: some View {
        ZStack {
            Color.black.opacity(0.35).ignoresSafeArea()
            VStack(alignment: .leading, spacing: 12) {
                Text(activity.title).font(.headline)
                Text(activity.update.phase).foregroundStyle(.secondary)
                if let fraction = activity.update.fraction {
                    ProgressView(value: fraction)
                } else {
                    ProgressView().progressViewStyle(.linear)
                }
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    Text(detail).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel, action: cancel)
                }
            }
            .padding(20)
            .frame(width: 440)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            .shadow(radius: 20)
        }
    }

    private var detail: String {
        let u = activity.update
        let done = Format.bytes(u.completed)
        let elapsed = Date().timeIntervalSince(activity.phaseStarted)
        let rate = elapsed > 0.5 ? Double(u.completed) / elapsed : 0
        var parts = [u.total > 0 ? "\(done) of \(Format.bytes(u.total))" : done]
        if rate > 0 { parts.append("\(Format.bytes(UInt64(rate)))/s") }
        if u.total > 0, rate > 0, u.completed < u.total {
            parts.append("ETA " + Format.duration(Double(u.total - u.completed) / rate))
        }
        return parts.joined(separator: " · ")
    }
}

enum Format {
    static func bytes(_ v: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: v), countStyle: .binary)
    }

    static func duration(_ seconds: Double) -> String {
        let f = DateComponentsFormatter()
        f.allowedUnits = seconds >= 3600 ? [.hour, .minute] : [.minute, .second]
        f.unitsStyle = .abbreviated
        return f.string(from: seconds) ?? "–"
    }
}

/// Inline warning row.
struct WarningText: View {
    let text: String
    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .font(.callout)
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
    }
}
