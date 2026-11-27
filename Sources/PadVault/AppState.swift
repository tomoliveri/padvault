import AppKit
import Observation
import PadVaultCore

enum SidebarItem: String, Hashable, CaseIterable, Identifiable {
    case create, unlock, entropy, about
    var id: String { rawValue }

    var title: String {
        switch self {
        case .create: return "Create Vault"
        case .unlock: return "Unlock"
        case .entropy: return "Entropy & Ledger"
        case .about: return "Why PadVault?"
        }
    }

    var symbol: String {
        switch self {
        case .create: return "plus.rectangle.on.folder"
        case .unlock: return "lock.open"
        case .entropy: return "waveform.path.ecg"
        case .about: return "questionmark.circle"
        }
    }
}

struct Activity: Equatable {
    var title: String
    var update = ProgressUpdate(phase: "Starting", completed: 0, total: 0)
    var phaseStarted = Date()
}

struct Notice: Identifiable {
    let id = UUID()
    var title: String
    var message: String
    var isError: Bool
}

@MainActor
@Observable
final class AppState {
    var selection: SidebarItem? = .create
    var session: Session?
    var activity: Activity?
    var notice: Notice?
    var entropy: EntropyConfiguration {
        didSet { saveEntropy() }
    }

    @ObservationIgnored let service: VaultService
    @ObservationIgnored private var task: Task<Void, Never>?
    // v2: secure defaults (auto-detected TRNG ⊕ /dev/random). Older saved
    // settings are ignored so every install starts from the recommended configuration.
    @ObservationIgnored private let defaultsKey = "entropyConfiguration.v2"

    init() {
        do {
            service = try VaultService()
        } catch {
            // The ledger is the one-time enforcement point; refuse to run without it.
            let alert = NSAlert()
            alert.messageText = "PadVault cannot open its key ledger"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            exit(1)
        }
        if let data = UserDefaults.standard.data(forKey: defaultsKey),
            let saved = try? JSONDecoder().decode(EntropyConfiguration.self, from: data)
        {
            entropy = saved
        } else {
            entropy = .recommended
        }
        session = service.restoreSession()
    }

    private func saveEntropy() {
        if let data = try? JSONEncoder().encode(entropy) { UserDefaults.standard.set(data, forKey: defaultsKey) }
    }

    var isBusy: Bool { activity != nil }

    /// Runs blocking engine work off the main actor with live progress.
    func run<T: Sendable>(
        _ title: String,
        _ work: @escaping @Sendable (VaultService, @escaping ProgressHandler) throws -> T,
        onSuccess: @escaping @MainActor (T) -> Void
    ) {
        guard task == nil else { return }
        activity = Activity(title: title)
        let service = service
        // AppState lives for the whole app run; capturing it strongly is fine
        // (and, being @MainActor, it is Sendable).
        let progress: ProgressHandler = { update in
            Task { @MainActor in self.apply(update) }
        }
        task = Task.detached(priority: .userInitiated) {
            let result = Result { try work(service, progress) }
            await MainActor.run {
                self.activity = nil
                self.task = nil
                switch result {
                case let .success(value): onSuccess(value)
                case let .failure(error):
                    if error is CancellationError {
                        self.notice = Notice(
                            title: "Cancelled", message: "The operation was cancelled. Partial outputs were removed.",
                            isError: false)
                    } else {
                        self.notice = Notice(title: "\(title) failed", message: error.localizedDescription, isError: true)
                    }
                }
            }
        }
    }

    private func apply(_ update: ProgressUpdate) {
        guard var a = activity else { return }
        if a.update.phase != update.phase { a.phaseStarted = Date() }
        a.update = update
        activity = a
    }

    func cancel() { task?.cancel() }

    // MARK: workflows

    /// Secure by default: without a physical entropy source, ask before
    /// generating computational-only keys (the engine refuses otherwise).
    private func allowComputationalEntropy() -> Bool? {
        let resolved = entropy.resolved()
        if resolved.isInformationTheoretic { return false }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "No physical entropy source"
        alert.informativeText =
            "No hardware TRNG is connected and no other physical source is enabled. A key made only from macOS /dev/random is computationally secure — exactly what fails in the P = NP scenario PadVault guards against.\n\nConnect a hardware TRNG (e.g. OneRNG) for information-theoretic keys."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Use /dev/random Anyway")
        return alert.runModal() == .alertSecondButtonReturn ? true : nil
    }

    func create(_ request: CreateVaultRequest) {
        guard let allow = allowComputationalEntropy() else { return }
        var allowed = request
        allowed.allowComputationalEntropy = allow
        let request = allowed
        run("Create Vault", { try $0.createVault(request, progress: $1) }) { [weak self] result in
            let size = ByteCountFormatter.string(fromByteCount: Int64(result.capacity), countStyle: .binary)
            let message =
                ([
                    "Capacity \(size), key \(result.keyID.short).",
                    "Key files:\n" + result.keyFiles.map(\.path).joined(separator: "\n"),
                ] + result.notes)
                .joined(separator: "\n\n")
            self?.notice = Notice(title: "Vault created", message: message, isError: false)
        }
    }

    func unlock(_ request: UnlockRequest) {
        guard session == nil else {
            notice = Notice(
                title: "A vault is already unlocked", message: "Lock or burn the current session first.", isError: true)
            return
        }
        run("Unlock", { try $0.unlock(request, progress: $1) }) { [weak self] session in
            self?.session = session
            NSWorkspace.shared.open(URL(fileURLWithPath: session.disk.mountPoint))
        }
    }

    func lock(destination: KeyDestination) {
        guard let session else { return }
        guard let allow = allowComputationalEntropy() else { return }
        let request = LockRequest(
            session: session, destination: destination, entropy: entropy, allowComputationalEntropy: allow)
        run("Lock & Re-Key", { try $0.lock(request, progress: $1) }) { [weak self] result in
            self?.session = nil
            let message =
                ([
                    "New key \(result.newKeyID.short) written to:\n" + result.newKeyFiles.map(\.path).joined(separator: "\n"),
                    "Old key overwritten and unlinked: \(result.destroyedKeyFiles.count) file(s).",
                ] + result.notes)
                .joined(separator: "\n\n")
            self?.notice = Notice(title: "Locked & re-keyed", message: message, isError: false)
        }
    }

    func burn() {
        guard let session else { return }
        run("Burn Session", { service, _ in try service.burn(session) }) { [weak self] notes in
            self?.session = nil
            self?.notice = Notice(
                title: "Session burned",
                message: (["All changes discarded. The vault and its key are unchanged."] + notes).joined(separator: "\n\n"),
                isError: false)
        }
    }

    /// Re-check the RAM disk (e.g. the user ejected it in Finder).
    func refreshSession() {
        if let s = session, !RAMDiskManager.isAttached(s.disk) {
            session = nil
            notice = Notice(
                title: "RAM disk ejected",
                message:
                    "\(s.disk.volumeName) was ejected outside PadVault. Its contents are gone; the vault and key are unchanged.",
                isError: true)
        }
    }
}
