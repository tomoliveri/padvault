import AppKit
import PadVaultCore
import SwiftUI

struct EntropySettingsView: View {
    @Environment(AppState.self) private var state

    enum Mode: String, CaseIterable, Identifiable {
        case mixed = "Hardware TRNG ⊕ System (recommended)"
        case hardware = "Hardware TRNG only"
        case system = "System /dev/random only"
        var id: String { rawValue }
    }

    @ViewState private var mode = Mode.system
    @ViewState private var devicePath = ""
    @ViewState private var devices: [String] = []
    @ViewState private var reports: [EntropyReport] = []
    @ViewState private var testError: String?
    @ViewState private var testing = false

    var body: some View {
        Form {
            Section("Entropy source for new keys") {
                Picker("Source", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.radioGroup)
                if mode != .system {
                    LabeledContent("TRNG device") {
                        HStack {
                            Picker("", selection: $devicePath) {
                                Text("Choose…").tag("")
                                ForEach(devices, id: \.self) { Text($0).tag($0) }
                                if !devicePath.isEmpty && !devices.contains(devicePath) { Text(devicePath).tag(devicePath) }
                            }
                            .labelsHidden()
                            Button("Refresh") { devices = EntropyConfiguration.availableSerialDevices() }
                        }
                    }
                    TextField("Custom device path", text: $devicePath, prompt: Text("/dev/cu.usbmodem…"))
                }
                Text(explanation).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Apply") { apply() }.disabled(mode != .system && devicePath.isEmpty)
                }
            }

            Section("Self-test (1 MiB, discarded)") {
                HStack {
                    Button(testing ? "Testing…" : "Run Health Tests") { runTest() }.disabled(testing)
                    Spacer()
                }
                ForEach(reports, id: \.source) { r in
                    VStack(alignment: .leading, spacing: 4) {
                        Label(r.source, systemImage: r.passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(r.passed ? .green : .red)
                        Text(
                            String(
                                format:
                                    "χ² = %.1f (z = %+.2f)  ·  monobit z = %+.2f  ·  RCT cut-off %d  ·  APT cut-off %d/512  ·  %@/s",
                                r.chiSquare, r.chiSquareZ, r.monobitZ, r.repetitionCutoff, r.adaptiveProportionCutoff,
                                Format.bytes(UInt64(r.bytesPerSecond)))
                        )
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                if let testError { WarningText(text: testError) }
                Text(
                    "Health tests catch a stuck, disconnected or grossly biased source. No statistical test can prove bytes are truly random."
                )
                .font(.caption).foregroundStyle(.secondary)
            }

            Section("Key ledger") {
                LabeledContent("Entries", value: "\(state.service.ledger.entryCount)")
                LabeledContent("Location") {
                    HStack {
                        Text(state.service.ledger.url.path).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Button("Reveal") { NSWorkspace.shared.activateFileViewerSelecting([state.service.ledger.url]) }
                    }
                }
                Text(
                    "Every key ID ever used to encrypt is recorded here; PadVault refuses to encrypt with any of them again. It holds random IDs and dates only — no key material. Back it up; deleting it removes reuse protection."
                )
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Entropy & Ledger")
        .onAppear(perform: load)
    }

    private var explanation: String {
        switch mode {
        case .mixed:
            return
                "Each key byte is TRNG ⊕ /dev/random. If the TRNG is honest, keys are information-theoretically secure; if it is faulty or back-doored, they are still as strong as the kernel CSPRNG."
        case .hardware:
            return
                "Bytes come only from the USB TRNG (e.g. a TrueRNG-class device presenting /dev/cu.usbmodem*). It must output full-entropy (conditioned) bytes or the health tests will reject it. Throughput is typically 50–400 KB/s, so large vaults take hours."
        case .system:
            return
                "macOS /dev/random is a kernel CSPRNG seeded from hardware noise. Fast, but only computationally secure — if P = NP, its output may be predictable. Use for testing and low-stakes vaults."
        }
    }

    private func load() {
        devices = EntropyConfiguration.availableSerialDevices()
        switch state.entropy {
        case .system: mode = .system
        case let .hardware(p): mode = .hardware; devicePath = p
        case let .mixed(p): mode = .mixed; devicePath = p
        }
    }

    private func current() -> EntropyConfiguration {
        switch mode {
        case .system: return .system
        case .hardware: return .hardware(devicePath: devicePath)
        case .mixed: return .mixed(devicePath: devicePath)
        }
    }

    private func apply() { state.entropy = current() }

    private func runTest() {
        let config = current()
        testing = true
        testError = nil
        reports = []
        Task.detached {
            let result = Result { try config.selfTest() }
            await MainActor.run {
                testing = false
                switch result {
                case let .success(r): reports = r
                case let .failure(e): testError = e.localizedDescription
                }
            }
        }
    }
}
