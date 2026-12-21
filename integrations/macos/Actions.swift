import Darwin
import Foundation

// The host rechecks the report, selection IDs, repository state and target
// session. No JavaScript-owned string is interpolated into a command line.
enum Actions {
    static func run(_ request: Request, launch: Launch) throws -> Reply {
        guard launch.validReport, !launch.archived, request.action != .queue || launch.codex else {
            throw SafetyError.action
        }
        let payload = try JSONEncoder().encode(request)
        let data = try invoke(["action", "--root", launch.root.path, "--report", launch.reportArgument],
                              payload: payload, timeout: 65)
        return try JSONDecoder().decode(Reply.self, from: data)
    }

    static func inbox(report: String? = nil) throws -> [Entry] {
        var arguments = ["inbox", "--format", "json"]
        if let report {
            guard LocalProfile.ownsReportPath(report) else { throw SafetyError.report }
            arguments += ["--report", report]
        }
        let data = try invoke(arguments, payload: Data(), timeout: 8)
        let rows = try JSONDecoder().decode([Entry].self, from: data)
        guard rows.count <= (report == nil ? 24 : 1) else { throw SafetyError.report }
        return rows.filter { (report == nil || $0.report == report) && $0.isValid }
    }

    private static func invoke(_ arguments: [String], payload: Data, timeout: Int) throws -> Data {
        guard let executable = Bundle.main.executableURL else { throw SafetyError.action }
        let directory = executable.resolvingSymlinksInPath().deletingLastPathComponent()
        let binary = directory.appendingPathComponent("security-diff")
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: binary.path),
              attrs[.type] as? FileAttributeType == .typeRegular,
              let mode = attrs[.posixPermissions] as? Int, mode & 0o022 == 0,
              let owner = (attrs[.ownerAccountID] as? NSNumber)?.uint32Value,
              owner == getuid() || owner == 0, fm.isExecutableFile(atPath: binary.path)
        else { throw SafetyError.action }

        let child = Process()
        child.executableURL = binary
        child.currentDirectoryURL = directory
        child.arguments = arguments
        child.environment = LocalProfile.environment
        let input = Pipe(), output = Pipe()
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else { throw SafetyError.action }
        try child.run()
        let watchdog = DispatchSource.makeTimerSource(queue: .global())
        watchdog.setEventHandler {
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
        }
        watchdog.schedule(deadline: .now() + .seconds(timeout))
        watchdog.activate()
        defer {
            watchdog.cancel()
            try? writer.close()
            try? reader.close()
            if child.isRunning { child.terminate() }
        }
        try writer.write(contentsOf: payload)
        try writer.close()
        var data = Data()
        while let part = try reader.read(upToCount: 16 * 1024), !part.isEmpty {
            guard data.count + part.count <= 1024 * 1024 else { throw SafetyError.action }
            data.append(part)
        }
        child.waitUntilExit()
        guard child.terminationStatus == 0 else { throw SafetyError.action }
        return data
    }
}
