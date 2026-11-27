import AppKit
import PadVaultCore
import SwiftUI

struct EntropySettingsView: View {
    @Environment(AppState.self) private var state

    @ViewState private var useHardware = false
    @ViewState private var devicePath = ""
    @ViewState private var profile = HardwareProfile.conditioned
    @ViewState private var useSystem = true
    @ViewState private var useWebcam = true
    @ViewState private var useMicrophone = true
    @ViewState private var useTimingJitter = true
    @ViewState private var skipped: [String] = []
    @ViewState private var cameraNames: [String] = []
    @ViewState private var audioNames: [String] = []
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

                Toggle("Cameras: every connected camera, including an iPhone", isOn: $useWebcam)
                if useWebcam {
                    Text(cameraNames.isEmpty ? "No camera detected." : "Detected: " + cameraNames.joined(separator: ", "))
                        .font(.caption)
                    Text(
                        "Frame-to-frame sensor noise (luma and colour) from each camera, each an independent source. PadVault picks the best format (up to 1080p, 10-bit if offered), skips 1.5 s of warm-up, locks exposure, removes brightness shifts, and never stores frames. Nothing is hashed. Camera lights come on while keys are generated. Dim, static scenes are noisiest. Tip: an iPhone near the Mac (Continuity Camera) adds a second camera."

                    )
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }

                Toggle("Microphones and audio inputs: every connected input", isOn: $useMicrophone)
                if useMicrophone {
                    Text(audioNames.isEmpty ? "No audio input detected." : "Detected: " + audioNames.joined(separator: ", "))
                        .font(.caption)
                    Text(
                        "The low bits of each input's converter noise, all channels at the native rate. Audio is never recorded or stored. A USB audio interface (24-bit, 96–192 kHz, input unplugged) is a fast, strong source. Inputs that gate silence are dropped automatically."

                    )
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Toggle("CPU timing jitter", isOn: $useTimingJitter)
                if useTimingJitter {
                    Text(
                        "Timing variation of a short memory walk, as in Linux's jitterentropy. Works on every Mac with no permission. Credited conservatively, since part of the variation is hard-to-model CPU state rather than pure physics."
                    )
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }

                Toggle("XOR in /dev/random as a safety net", isOn: $useSystem)
                Text(
                    "Never used on its own: macOS /dev/random is a kernel CSPRNG, only computationally secure. XORed underneath a physical source it can't weaken a key, but if that source's entropy is ever overestimated, it keeps the key from being guessable."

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

            Section("Self-test (128 KiB of output, discarded)") {
                HStack {
                    Button(testing ? "Testing…" : "Run Health Tests") { runTest() }
                        .disabled(testing || !current.isValid)
                    Spacer()
                }
                ForEach(reports, id: \.source) { ReportRow(report: $0) }
                ForEach(skipped, id: \.self) { WarningText(text: $0) }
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
        if !current.isValid {
            WarningText(
                text: "Enable a physical source (webcam or hardware TRNG). PadVault never makes keys from /dev/random alone.")
        } else if !c.isInformationTheoretic {
            WarningText(
                text:
                    "No hardware TRNG detected and the webcam is off: keys cannot be generated until a physical source is available."
            )
        } else if c.relyOnExperimental {
            Label(
                "Webcam noise is the physical source. Run the health test to check your camera gives enough noise.",
                systemImage: "camera.aperture"
            )
            .foregroundStyle(.secondary)
        } else {
            Label("Hardware TRNG in use: keys can be information-theoretically secure.", systemImage: "checkmark.seal.fill")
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
            useSystem: useSystem, useWebcam: useWebcam, useMicrophone: useMicrophone,
            useTimingJitter: useTimingJitter, autoDetectHardware: autoDetect)
    }

    private func load() {
        devices = EntropyConfiguration.availableSerialDevices()
        detected = TRNGDetector.detect()
        cameraNames = WebcamEntropySource.availableCameras().map(\.localizedName)
        audioNames = MicrophoneEntropySource.availableInputs().map(\.localizedName)
        let e = state.entropy
        autoDetect = e.autoDetectHardware
        useHardware = e.hardware != nil
        devicePath = e.hardware?.devicePath ?? ""
        profile = e.hardware?.profile ?? .conditioned
        useSystem = e.useSystem
        useWebcam = e.useWebcam
        useMicrophone = e.useMicrophone
        useTimingJitter = e.useTimingJitter
    }

    private func runTest() {
        let config = current
        testing = true
        testError = nil
        reports = []
        skipped = []
        Task.detached {
            let result = Result { try config.selfTest() }
            await MainActor.run {
                testing = false
                switch result {
                case let .success(r):
                    reports = r.reports
                    skipped = r.skipped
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
