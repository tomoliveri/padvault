import AppKit
import PadVaultCore
import SwiftUI

@main
struct PadVaultApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        WindowGroup("PadVault") {
            ContentView()
                .environment(delegate.state)
                .frame(minWidth: 860, minHeight: 600)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let state = AppState()

    func applicationDidFinishLaunching(_: Notification) {
        // Allows `swift run` (unbundled) to show a normal Dock app.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { true }

    /// Never quit silently while plaintext is mounted.
    func applicationShouldTerminate(_: NSApplication) -> NSApplication.TerminateReply {
        guard let session = state.session else { return .terminateNow }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "A vault is unlocked"
        alert.informativeText =
            "\(session.disk.volumeName) holds decrypted data in RAM. Burn the session (discard changes) before quitting, or cancel and use Lock & Re-Key to save changes."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Burn Session & Quit")
        if alert.runModal() == .alertSecondButtonReturn {
            _ = try? state.service.burn(session)
            return .terminateNow
        }
        return .terminateCancel
    }
}
