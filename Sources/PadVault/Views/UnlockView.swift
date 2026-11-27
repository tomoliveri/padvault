import PadVaultCore
import SwiftUI

struct UnlockView: View {
    @Environment(AppState.self) private var state

    enum KeyMode: String, CaseIterable, Identifiable {
        case file = "Key file", shares = "Shamir shares"
        var id: String { rawValue }
    }

    @ViewState private var vaultURL: URL?
    @ViewState private var header: VaultHeader?
    @ViewState private var keyMode = KeyMode.file
    @ViewState private var keyURL: URL?
    @ViewState private var shareURLs: [URL] = []
    @ViewState private var workspaceMB = 256.0
    @ViewState private var problem: String?

    var body: some View {
        Form {
            Section("Vault") {
                PathRow(label: ".otp file", url: vaultURL, placeholder: "Choose an encrypted vault") {
                    if let u = Pickers.files("Choose the vault to unlock", extensions: ["otp"]).first {
                        vaultURL = u
                        inspect()
                    }
                }
                if let header {
                    LabeledContent("Capacity", value: Format.bytes(header.capacity))
                    LabeledContent("Key ID") { Text(header.keyID.short).font(.body.monospaced()) }
                }
            }

            Section("Key") {
                Picker("Key type", selection: $keyMode) {
                    ForEach(KeyMode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .onChange(of: keyMode) { inspect() }
                if keyMode == .file {
                    PathRow(label: ".key file", url: keyURL, placeholder: "Choose the matching key") {
                        keyURL = Pickers.files("Choose the key for this vault", extensions: ["key"]).first
                        inspect()
                    }
                } else {
                    LabeledContent("Shares") {
                        HStack {
                            Text(shareURLs.isEmpty ? "None selected" : shareURLs.map(\.lastPathComponent).joined(separator: ", "))
                                .lineLimit(2).foregroundStyle(shareURLs.isEmpty ? .secondary : .primary)
                            Spacer()
                            Button("Choose…") {
                                shareURLs = Pickers.files(
                                    "Select at least K shares (⌘-click for several)", extensions: ["key"], multiple: true)
                                inspect()
                            }
                        }
                    }
                }
                if let material, problem == nil, (try? material.inspect()) != nil {
                    Label("Key matches this vault", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                }
                if let problem { WarningText(text: problem) }
            }

            Section("RAM disk") {
                LabeledContent("Extra workspace") {
                    HStack {
                        Slider(value: $workspaceMB, in: 0...8192, step: 64)
                        Text("\(Int(workspaceMB)) MB").monospacedDigit().frame(width: 80, alignment: .trailing)
                    }
                }
                if let header {
                    LabeledContent(
                        "RAM disk size",
                        value: Format.bytes(
                            VaultService.ramDiskSize(
                                capacity: header.capacity,
                                workspace: UInt64(workspaceMB) << 20)))
                }
                Text(
                    "Decrypted files live only in a RAM-backed APFS volume. Spotlight and FSEvents logging are disabled on it. RAM is only allocated as it is used."
                )
                .font(.caption).foregroundStyle(.secondary)
            }

            Section {
                HStack {
                    Spacer()
                    Button("Unlock & Mount in RAM") { unlock() }
                        .buttonStyle(.borderedProminent)
                        .disabled(vaultURL == nil || material == nil || problem != nil || state.session != nil)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Unlock")
    }

    private var material: KeyMaterial? {
        switch keyMode {
        case .file: return keyURL.map { .keyFile($0) }
        case .shares: return shareURLs.isEmpty ? nil : .shares(shareURLs)
        }
    }

    private func inspect() {
        problem = nil
        header = nil
        guard let vaultURL else { return }
        do {
            let h = try OTPEngine(ledger: state.service.ledger).readHeader(vaultURL)
            header = h
            guard let material else { return }
            let info = try material.inspect()
            if info.keyID != h.keyID {
                problem = "This key (\(info.keyID.short)) does not belong to this vault (\(h.keyID.short))."
            } else if !info.hasEnoughShares {
                problem = "\(info.threshold) distinct shares are needed; \(Set(info.xs).count) selected."
            } else if info.padLength < OTPEngine.requiredPadLength(forCapacity: h.capacity) {
                problem = "Key is smaller than the vault."
            }
        } catch {
            problem = error.localizedDescription
        }
    }

    private func unlock() {
        guard let vaultURL, let material else { return }
        state.unlock(UnlockRequest(vaultURL: vaultURL, key: material, workspaceBytes: UInt64(workspaceMB) << 20))
    }
}
