#if APP_TEST
import AppKit

// Test-only application instrumentation. Suppress both the window and icon.
// The designated test bundle resides beside its own disposable state folder.
@MainActor
enum AppProbe {
    static func start() {
        mark("ready")
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { exit(6) }
    }

    static func mark(_ event: String) {
        let output = LocalProfile.home.appendingPathComponent("receipt-events")
        let fd = open(output.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { perror("test state"); exit(4) }
        defer { close(fd) }
        let line = "\(getpid()) \(event) \(NSApp.isActive ? "active" : "background")\n"
        line.utf8CString.withUnsafeBytes { bytes in
            _ = write(fd, bytes.baseAddress, bytes.count - 1)
        }
        if event == "explicit" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { NSApp.terminate(nil) }
        }
    }
}
#endif
