import AppKit
import UniformTypeIdentifiers

// A document is the exact signed link. The Rust review screen verifies it
// before allowing a response. Never follow URLs found inside a document.
func invitationDocument(_ url: URL) -> String? {
    guard url.isFileURL, url.pathExtension.lowercased() == "oort",
          let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
          info.isRegularFile == true, info.isSymbolicLink != true,
          let file = try? FileHandle(forReadingFrom: url) else { return nil }
    defer { try? file.close() }
    guard let bytes = try? file.read(upToCount: 4097), bytes.count <= 4096,
          let value = String(data: bytes, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
          value.hasPrefix("oort://i/") || value.hasPrefix("oort://invite/v1/") else { return nil }
    return value
}

func exportInvitation() -> Int32 {
    let data = FileHandle.standardInput.readData(ofLength: 4097)
    guard data.count <= 4096, let text = String(data: data, encoding: .utf8),
          text.hasPrefix("oort://i/") else { return 1 }
    let panel = NSSavePanel()
    panel.allowedContentTypes = [UTType(exportedAs: "org.oort.messenger.invitation", conformingTo: .data)]
    panel.nameFieldStringValue = "Oort Invitation.oort"
    panel.message = "Share this file privately. Your friend can double-click it to review your invitation."
    NSApp.activate(ignoringOtherApps: true)
    guard panel.runModal() == .OK, let url = panel.url else { return 2 }
    do { try data.write(to: url, options: .atomic); return 0 }
    catch { NSAlert(error: error).runModal(); return 1 }
}

// Launch Services owns this small accessory. The Rust Screen process owns
// the visible window. Never put invitation contents on a command line.
final class Links: NSObject, NSApplicationDelegate {
    private let worker = Process()
    private let pipe = Pipe()
    private var waiting: [Data] = []
    private var ready = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let url = Bundle.main.url(forAuxiliaryExecutable: "oort") else {
            NSApp.terminate(nil)
            return
        }
        worker.executableURL = url
        worker.arguments = ["--desktop-links"]
        worker.standardInput = pipe
        worker.terminationHandler = { _ in
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
        do {
            try worker.run()
            ready = true
            for frame in waiting { deliver(frame) }
            waiting.removeAll()
        } catch {
            NSAlert(error: error).runModal()
            NSApp.terminate(nil)
        }
    }

    private func deliver(_ frame: Data) {
        if ready {
            try? pipe.fileHandleForWriting.write(contentsOf: frame)
        } else if waiting.count < 4 {
            waiting.append(frame)
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls.prefix(4) {
            let value = url.isFileURL ? (invitationDocument(url) ?? "oort://i/") : url.absoluteString
            guard value.utf8.count <= 4096,
                  value.hasPrefix("oort://i/") || value.hasPrefix("oort://invite/v1/") else { continue }
            var frame = Data("OIPC".utf8)
            var length = UInt32(value.utf8.count).bigEndian
            withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
            frame.append(contentsOf: value.utf8)
            deliver(frame)
        }
    }
}

let app = NSApplication.shared
let delegate = Links()
app.delegate = delegate
app.setActivationPolicy(.accessory)
if CommandLine.arguments.dropFirst().first == "--export-invitation" {
    app.delegate = nil
    exit(exportInvitation())
}
app.run()
