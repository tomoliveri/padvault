import PadVaultCore
import SwiftUI

struct CreateVaultView: View {
    @Environment(AppState.self) private var state

    enum SourceMode: String, CaseIterable, Identifiable {
        case folder = "From a folder"
        case empty = "Empty vault"
        var id: String { rawValue }
    }

    enum Unit: String, CaseIterable, Identifiable {
        case mb = "MB", gb = "GB"
        var id: String { rawValue }
        var bytes: UInt64 { self == .mb ? 1 << 20 : 1 << 30 }
    }

    @ViewState private var mode = SourceMode.folder
    @ViewState private var sourceFolder: URL?
    @ViewState private var autoCapacity = true
    @ViewState private var capacityValue = 16.0
    @ViewState private var unit = Unit.mb
    @ViewState private var vaultURL: URL?
    @ViewState private var keyURL: URL?
    @ViewState private var useShamir = false
    @ViewState private var threshold = 2
    @ViewState private var shareCount = 3
    @ViewState private var shareFolders: [URL?] = Array(repeating: nil, count: 3)

    var body: some View {
        Form {
            Section("Contents") {
                Picker("Source", selection: $mode) {
                    ForEach(SourceMode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                if mode == .folder {
                    PathRow(label: "Folder", url: sourceFolder, placeholder: "Folder to pack into the vault") {
                        sourceFolder = Pickers.folder("Choose the folder to encrypt")
                    }
                    Toggle("Automatic capacity (size + 25% headroom)", isOn: $autoCapacity)
                    Text(
                        "The source folder is read in place. PadVault does not delete it — securely dispose of the plaintext original yourself."
                    )
                    .font(.caption).foregroundStyle(.secondary)
                }
                if mode == .empty || !autoCapacity {
                    LabeledContent("Capacity") {
                        HStack {
                            TextField("", value: $capacityValue, format: .number).frame(width: 90)
                            Picker("", selection: $unit) { ForEach(Unit.allCases) { Text($0.rawValue).tag($0) } }
                                .labelsHidden().frame(width: 80)
                            Spacer()
                        }
                    }
                    Text(
                        "Every vault is padded to its capacity, so the .otp size reveals only the capacity, not how much is stored. The key will be the same size."
                    )
                    .font(.caption).foregroundStyle(.secondary)
                }
            }

            Section("Encrypted vault (.otp)") {
                PathRow(label: "Save as", url: vaultURL, placeholder: "e.g. ~/Documents/Private.otp") {
                    vaultURL = Pickers.save("Where should the encrypted vault be saved?", name: "Vault.otp", extension: "otp")
                }
            }

            Section {
                Toggle("Split key into Shamir shares (K-of-N)", isOn: $useShamir.animation())
                if useShamir {
                    Stepper("Threshold K: \(threshold)", value: $threshold, in: 2...max(2, shareCount))
                    Stepper("Shares N: \(shareCount)", value: $shareCount, in: max(2, threshold)...16)
                        .onChange(of: shareCount) { _, n in
                            shareFolders = (0..<n).map { $0 < shareFolders.count ? shareFolders[$0] : nil }
                        }
                    ForEach(0..<shareCount, id: \.self) { i in
                        PathRow(
                            label: "Share \(i + 1)", url: shareFolders[i], placeholder: "Folder (ideally a separate USB drive)"
                        ) {
                            shareFolders[i] = Pickers.folder("Choose where share \(i + 1) of \(shareCount) is written")
                        }
                    }
                    Text(
                        "Any \(threshold) shares reconstruct the key; \(threshold - 1) reveal nothing. Splitting consumes \(threshold)× the key size in entropy."
                    )
                    .font(.caption).foregroundStyle(.secondary)
                } else {
                    PathRow(label: "Key file", url: keyURL, placeholder: "e.g. /Volumes/USBKEY/Private.key") {
                        keyURL = Pickers.save(
                            "Where should the key be saved? Use separate removable media.",
                            name: (vaultURL?.deletingPathExtension().lastPathComponent ?? "Vault") + ".key",
                            extension: "key")
                    }
                }
            } header: {
                Text("Key")
            }

            Section("Checks") {
                EntropySummary()
                ForEach(warnings, id: \.self) { WarningText(text: $0) }
                HStack {
                    Spacer()
                    Button("Create Vault") { create() }
                        .buttonStyle(.borderedProminent)
                        .disabled(request == nil)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Create Vault")
    }

    private var destination: KeyDestination? {
        if useShamir {
            let folders = shareFolders.compactMap { $0 }
            guard folders.count == shareCount, let vaultURL else { return nil }
            let base = vaultURL.deletingPathExtension().lastPathComponent
            return .shares(
                threshold: threshold,
                urls: folders.enumerated().map { i, f in
                    f.appendingPathComponent("\(base).share-\(i + 1)-of-\(shareCount).key")
                })
        }
        return keyURL.map { .keyFile($0) }
    }

    private var capacity: UInt64? {
        if mode == .folder && autoCapacity { return nil }
        return UInt64(max(1, capacityValue) * Double(unit.bytes))
    }

    private var request: CreateVaultRequest? {
        guard let vaultURL, let destination else { return nil }
        let contents: CreateVaultRequest.Contents
        switch mode {
        case .folder:
            guard let sourceFolder else { return nil }
            contents = .folder(sourceFolder)
        case .empty:
            contents = .empty
        }
        return CreateVaultRequest(
            contents: contents, capacity: capacity, vaultURL: vaultURL,
            keyDestination: destination, entropy: state.entropy)
    }

    private var warnings: [String] {
        var w: [String] = []
        if let vaultURL, let destination,
            destination.files.contains(where: { MediaInspector.sameVolume($0, vaultURL) })
        {
            w.append("A key would be stored on the same volume as the vault. Use separate removable media.")
        }
        if let sourceFolder, let vaultURL, vaultURL.path.hasPrefix(sourceFolder.path + "/") {
            w.append("The vault is inside the source folder.")
        }
        return w
    }

    private func create() {
        guard let request else { return }
        state.create(request)
    }
}

/// Shows the active entropy configuration and its security level.
struct EntropySummary: View {
    @Environment(AppState.self) private var state

    var body: some View {
        let resolved = state.entropy.resolved()
        LabeledContent("Entropy source") {
            HStack {
                Text(resolved.title)
                Button("Change…") { state.selection = .entropy }.buttonStyle(.link)
            }
        }
        if !resolved.isInformationTheoretic {
            WarningText(
                text:
                    "No physical entropy source: turn on the webcam source or connect a hardware TRNG. PadVault never makes keys from /dev/random alone."
            )
        } else if resolved.relyOnExperimental {
            Text(
                "Keys come from your Mac's own physical noise: webcam, microphone and CPU jitter, pooled, over a /dev/random safety net. The camera light and microphone indicator come on while the key is generated. Sources that are too weak are skipped and listed in the result."
            )
            .font(.caption).foregroundStyle(.secondary)
        } else if state.entropy.hardware == nil, let h = resolved.hardware {
            Label(
                "Using auto-detected \(h.profile == .oneRNGRaw ? "OneRNG (raw → extractor)" : "TRNG") at \(h.devicePath)",
                systemImage: "checkmark.seal.fill"
            )
            .foregroundStyle(.green)
        }
    }
}
