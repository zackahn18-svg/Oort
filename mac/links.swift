import AppKit

// Forward only bounded regular documents. Rust checks the format and signature.
func invitationDocument(_ url: URL) -> Data? {
    guard url.isFileURL, url.pathExtension.lowercased() == "oort",
          let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
          info.isRegularFile == true, info.isSymbolicLink != true,
          let file = try? FileHandle(forReadingFrom: url) else { return nil }
    defer { try? file.close() }
    guard let bytes = try? file.read(upToCount: 4097), !bytes.isEmpty, bytes.count <= 4096 else { return nil }
    return bytes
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
        worker.arguments = ["--desktop-files"]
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
            guard url.isFileURL, url.pathExtension.lowercased() == "oort" else { continue }
            let value = invitationDocument(url) ?? Data([0])
            var frame = Data("OIPC".utf8)
            var length = UInt32(value.count).bigEndian
            withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
            frame.append(contentsOf: value)
            deliver(frame)
        }
    }
}

let app = NSApplication.shared
let delegate = Links()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
