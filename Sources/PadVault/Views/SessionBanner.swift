import AppKit
import PadVaultCore
import SwiftUI

/// Always-visible banner while plaintext is mounted.
struct SessionBanner: View {
    @Environment(AppState.self) private var state
    let session: Session
    @ViewState private var showLock = false
    @ViewState private var confirmBurn = false

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "lock.open.fill")
                .font(.title2)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Unlocked Session — \(session.disk.volumeName)").font(.headline)
                TimelineView(.periodic(from: .now, by: 2)) { _ in
                    Text(usage).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button("Show in Finder") {
                NSWorkspace.shared.open(URL(fileURLWithPath: session.disk.mountPoint))
            }
            Button("Eject Without Saving (Burn Session)", role: .destructive) { confirmBurn = true }
            Button {
                showLock = true
            } label: {
                Label("Lock & Re-Key", systemImage: "lock.rotation")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.orange.opacity(0.12))
        .confirmationDialog("Burn this session?", isPresented: $confirmBurn) {
            Button("Burn Session", role: .destructive) { state.burn() }
        } message: {
            Text(
                "All changes made in \(session.disk.volumeName) are discarded and the RAM disk is zeroed and ejected. The vault and its current key stay valid."
            )
        }
        .sheet(isPresented: $showLock) {
            LockSheet(session: session)
        }
    }

    private var usage: String {
        guard let u = RAMDiskManager.usage(session.disk) else { return session.disk.mountPoint }
        return
            "RAM disk: \(Format.bytes(u.used)) used of \(Format.bytes(u.total)) · vault capacity \(Format.bytes(session.capacity)) · unlocked \(session.unlockedAt.formatted(date: .omitted, time: .shortened))"
    }
}

/// Chooses where the replacement key goes and shows erasure warnings.
struct LockSheet: View {
    @Environment(AppState.self) private var state
    @Environment(\.dismiss) private var dismiss
    let session: Session

    @ViewState private var keyURL: URL?
    @ViewState private var shareURLs: [URL?] = []
    @ViewState private var media: [String] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Lock & Re-Key").font(.title2.bold())
            Text(
                "PadVault will pack the RAM disk, generate a brand-new key from \(state.entropy.title), write a new vault, verify it, then overwrite and unlink the old key and zero + eject the RAM disk."
            )
            .fixedSize(horizontal: false, vertical: true)

            GroupBox("New key destination") {
                VStack(alignment: .leading) {
                    if session.keyInfo.isShares {
                        ForEach(shareURLs.indices, id: \.self) { i in
                            PathRow(label: "Share \(i + 1)", url: shareURLs[i], placeholder: "Choose folder") {
                                if let f = Pickers.folder("Folder for new share \(i + 1)") {
                                    shareURLs[i] = f.appendingPathComponent(
                                        session.vaultURL.deletingPathExtension().lastPathComponent
                                            + ".share-\(i + 1)-of-\(session.keyInfo.shareCount).key")
                                }
                            }
                        }
                    } else {
                        PathRow(label: "Key file", url: keyURL, placeholder: "Choose") {
                            keyURL =
                                Pickers.save(
                                    "Where should the new key be written?",
                                    name: keyURL?.lastPathComponent ?? "Vault.key", extension: "key") ?? keyURL
                        }
                    }
                }
                .padding(6)
            }

            EntropySummary()
            ForEach(media, id: \.self) { WarningText(text: $0) }

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button("Lock & Re-Key") {
                    guard let destination else { return }
                    dismiss()
                    state.lock(destination: destination)
                }
                .buttonStyle(.borderedProminent)
                .disabled(destination == nil)
            }
        }
        .padding(22)
        .frame(width: 620)
        .onAppear(perform: prefill)
    }

    private var destination: KeyDestination? {
        if session.keyInfo.isShares {
            let urls = shareURLs.compactMap { $0 }
            guard urls.count == session.keyInfo.shareCount else { return nil }
            return .shares(threshold: session.keyInfo.threshold, urls: urls)
        }
        return keyURL.map { .keyFile($0) }
    }

    private func prefill() {
        switch session.key {
        case let .keyFile(u):
            keyURL = u
        case let .shares(urls):
            // Put each new share where the old share with the same x lives.
            var slots = [URL?](repeating: nil, count: session.keyInfo.shareCount)
            for u in urls {
                if let h = try? KeyFileHeader.read(from: u), Int(h.x) >= 1, Int(h.x) <= slots.count { slots[Int(h.x) - 1] = u }
            }
            shareURLs = slots
        }
        media = session.key.files.compactMap { MediaInspector.inspect($0)?.erasureWarning }
        media = Array(Set(media))
    }
}
