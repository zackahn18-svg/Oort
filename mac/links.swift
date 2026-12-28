import AppKit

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
            let value = url.absoluteString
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
app.run()
