import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// NSOpenPanel / NSSavePanel wrappers (directory picking and multi-select are
/// clumsier with SwiftUI's fileImporter on macOS).
@MainActor
enum Pickers {
    static func folder(_ message: String) -> URL? {
        let p = NSOpenPanel()
        p.message = message
        p.canChooseDirectories = true
        p.canChooseFiles = false
        p.canCreateDirectories = true
        return p.runModal() == .OK ? p.url : nil
    }

    static func files(_ message: String, extensions: [String], multiple: Bool = false) -> [URL] {
        let p = NSOpenPanel()
        p.message = message
        p.canChooseFiles = true
        p.canChooseDirectories = false
        p.allowsMultipleSelection = multiple
        p.allowedContentTypes = extensions.compactMap { UTType(filenameExtension: $0) }
        return p.runModal() == .OK ? p.urls : []
    }

    static func save(_ message: String, name: String, extension ext: String) -> URL? {
        let p = NSSavePanel()
        p.message = message
        p.nameFieldStringValue = name
        p.canCreateDirectories = true
        if let t = UTType(filenameExtension: ext) { p.allowedContentTypes = [t] }
        return p.runModal() == .OK ? p.url : nil
    }
}

/// A labelled row showing a chosen path with a "Choose…" button.
struct PathRow: View {
    let label: String
    let url: URL?
    let placeholder: String
    let choose: () -> Void

    var body: some View {
        LabeledContent(label) {
            HStack {
                Text(url?.path ?? placeholder)
                    .foregroundStyle(url == nil ? .secondary : .primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Spacer(minLength: 8)
                Button("Choose…", action: choose)
            }
        }
    }
}

/// `@State` in the macOS 27 SDK resolves to a macro whose plugin ships only
/// with full Xcode, so builds with just the Command Line Tools fail. Using the
/// property-wrapper type through a typealias works with both toolchains.
typealias ViewState<Value> = SwiftUI.State<Value>
