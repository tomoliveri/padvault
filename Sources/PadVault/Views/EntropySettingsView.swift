import AppKit
import PadVaultCore
import SwiftUI

struct EntropySettingsView: View {
    @Environment(AppState.self) private var state

    @ViewState private var useHardware = false
    @ViewState private var devicePath = ""
    @ViewState private var profile = HardwareProfile.conditioned
    @ViewState private var useSystem = true
    @ViewState private var useWebcam = false
    @ViewState private var autoDetect = true
    @ViewState private var detected: [DetectedTRNG] = []
    @ViewState private var devices: [String] = []
    @ViewState private var reports: [EntropyReport] = []
    @ViewState private var testError: String?
    @ViewState private var testing = false

    var body: some View {
        Form {
            Section {
                Toggle("Auto-detect hardware TRNGs (OneRNG, TrueRNG)", isOn: $autoDetect)
                    .disabled(useHardware)
                if autoDetect && !useHardware {
                    if let d = detected.first {
                        Label("Detected \(d.model) at \(d.devicePath) → \(d.profile.title)", systemImage: "cpu")
                            .foregroundStyle(.green)
                    } else {
                        Text("No known TRNG connected. Plug one in and click Refresh.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Button("Refresh") { detected = TRNGDetector.detect() }
                }
                Toggle("Pin a specific TRNG device", isOn: $useHardware)
                if useHardware {
                    LabeledContent("Device") {
                        HStack {
                            Picker("", selection: $devicePath) {
                                Text("Choose…").tag("")
                                ForEach(devices, id: \.self) { Text($0).tag($0) }
                                if !devicePath.isEmpty && !devices.contains(devicePath) {
                                    Text(devicePath).tag(devicePath)
                                }
                            }
                            .labelsHidden()
                            Button("Refresh") { devices = EntropyConfiguration.availableSerialDevices() }
                        }
                    }
                    TextField("Custom device path", text: $devicePath, prompt: Text("/dev/cu.usbmodem…"))
                    Picker("Output type", selection: $profile) {
                        ForEach(HardwareProfile.allCases) { Text($0.title).tag($0) }
                    }
                    Text(profileExplanation).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Toggle("Webcam sensor noise (experimental)", isOn: $useWebcam)
                if useWebcam {
                    Text(
                        "Uses frame-to-frame sensor noise from the default camera. Frames are never stored, and nothing is hashed: the noise is measured, health-tested and run through a Toeplitz extractor. The camera light comes on while keys are generated. Point it at a dim, static scene (a blank wall). With the lens fully covered, many cameras clamp to black and give too little noise."
                    )
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }

                Toggle("System /dev/random (kernel CSPRNG)", isOn: $useSystem)
                Text(
                    "Fast, but only computationally secure: if P = NP its output may be predictable. Keep it on as a safety net. XORing it in never makes keys weaker."
                )
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                summary
                HStack {
                    Spacer()
                    Button("Restore Secure Defaults") {
                        state.entropy = .recommended
                        load()
                    }
                    Button("Apply") { state.entropy = current }.disabled(!current.isValid)
                }
            } header: {
                Text("Entropy sources for new keys (all enabled sources are XORed)")
            }

            Section("Self-test (1 MiB of output, discarded)") {
                HStack {
                    Button(testing ? "Testing…" : "Run Health Tests") { runTest() }
                        .disabled(testing || !current.isValid)
                    Spacer()
                }
                ForEach(reports, id: \.source) { ReportRow(report: $0) }
                if let testError { WarningText(text: testError) }
                Text(
                    "Health tests catch a stuck, disconnected or grossly biased source. Raw stages also check the measured min-entropy against what is credited. No statistical test can prove bytes are truly random."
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
                    "Every key ID ever used to encrypt is recorded here, and PadVault refuses to encrypt with any of them again. It holds random IDs and dates only, no key material. Back it up; deleting it removes reuse protection."
                )
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Entropy & Ledger")
        .onAppear(perform: load)
    }

    @ViewBuilder private var summary: some View {
        let c = current.resolved(detected: detected)
        if !c.isValid {
            WarningText(text: "Enable at least one source.")
        } else if !c.isInformationTheoretic {
            WarningText(
                text:
                    "No physical source available: PadVault will refuse to make keys unless you explicitly allow computational-only (/dev/random) keys."
            )
        } else if c.relyOnExperimental {
            WarningText(text: "The webcam is the only physical source. It's experimental, so prefer adding a hardware TRNG.")
        } else {
            Label(
                "Physical entropy source enabled: keys can be information-theoretically secure.",
                systemImage: "checkmark.seal.fill"
            )
            .foregroundStyle(.green)
        }
    }

    private var profileExplanation: String {
        switch profile {
        case .conditioned:
            return
                "For devices that output full-entropy bytes. Health-tested at 8 bits/byte. Note that the device's own conditioning may use a hash."
        case .oneRNGRaw:
            return
                "PadVault switches the OneRNG to raw avalanche noise (cmd4), skipping its CRC whitener, measures the entropy, and extracts with its own Toeplitz extractor. No hash anywhere."
        case .rawSerial:
            return
                "For other devices streaming raw noise as soon as they're opened. The entropy is measured (with a 2× safety margin, at most 2 bits/byte) and then extracted."
        }
    }

    private var current: EntropyConfiguration {
        EntropyConfiguration(
            hardware: useHardware ? .init(devicePath: devicePath, profile: profile) : nil,
            useSystem: useSystem, useWebcam: useWebcam, autoDetectHardware: autoDetect)
    }

    private func load() {
        devices = EntropyConfiguration.availableSerialDevices()
        detected = TRNGDetector.detect()
        let e = state.entropy
        autoDetect = e.autoDetectHardware
        useHardware = e.hardware != nil
        devicePath = e.hardware?.devicePath ?? ""
        profile = e.hardware?.profile ?? .conditioned
        useSystem = e.useSystem
        useWebcam = e.useWebcam
    }

    private func runTest() {
        let config = current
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

private struct ReportRow: View {
    let report: EntropyReport

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(report.source, systemImage: report.passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .foregroundStyle(report.passed ? .green : .red)
            Text(detail).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
        }
    }

    private var detail: String {
        let rate = Format.bytes(UInt64(report.bytesPerSecond))
        if report.isRawStage {
            return String(
                format: "raw · min-entropy ≈ %.2f bits/byte, credited %.2f · RCT %d · APT %d/512 · %@/s",
                report.minEntropyEstimate, report.assumedEntropy, report.repetitionCutoff,
                report.adaptiveProportionCutoff, rate)
        }
        return String(
            format: "χ² = %.1f (z = %+.2f) · monobit z = %+.2f · RCT %d · APT %d/512 · %@/s",
            report.chiSquare, report.chiSquareZ, report.monobitZ, report.repetitionCutoff,
            report.adaptiveProportionCutoff, rate)
    }
}
