import Darwin
import Foundation

// Finder and LaunchServices always use the logged-in account's private state.
// A standalone helper may opt into a different store for CLI use.
enum LocalProfile {
    static let bundled = Bundle.main.bundleURL.pathExtension == "app"
    static let environment: [String: String] = {
        guard bundled else { return ProcessInfo.processInfo.environment }
        #if APP_TEST
        guard let home = ProcessInfo.processInfo.environment["SECURITY_DIFF_TEST_STATE"],
              URL(fileURLWithPath: home, isDirectory: true).lastPathComponent.hasPrefix("security-diff-state-")
        else { exit(7) }
        let state = home + "/state"
        #else
        guard let dir = getpwuid(getuid())?.pointee.pw_dir else { exit(2) }
        let home = String(cString: dir)
        let state = home + "/.security-diff"
        #endif
        return ["HOME": home, "SECURITY_DIFF_HOME": state, "LANG": "en_US.UTF-8",
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": NSTemporaryDirectory()]
    }()
    static let home: URL = {
        let base = environment["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path
        let state = environment["SECURITY_DIFF_HOME"].flatMap { $0.isEmpty ? nil : $0 } ?? base + "/.security-diff"
        return URL(fileURLWithPath: state, isDirectory: true)
    }()

    static func ownsReportPath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.utf8.count <= 4096 else { return false }
        let key = URL(fileURLWithPath: path, isDirectory: false).deletingLastPathComponent().lastPathComponent
        return isHex(key, count: 16) && path == home.appendingPathComponent("projects/\(key)/latest.html").path
    }

    // Open exactly one private child. Never follow a link through the state
    // root or through its immediate child, even for a passive directory watch.
    static func openDirectory(_ name: String, eventsOnly: Bool = false) throws -> Int32 {
        let flags = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        let base = open(home.path, flags | O_RDONLY)
        guard base >= 0 else { throw SafetyError.report }
        defer { close(base) }
        let child = openat(base, name, flags | (eventsOnly ? O_EVTONLY : O_RDONLY))
        guard child >= 0 else { throw SafetyError.report }
        for fd in [base, child] {
            var attrs = stat()
            guard fstat(fd, &attrs) == 0, attrs.st_uid == getuid(), attrs.st_mode & 0o022 == 0 else {
                close(child)
                throw SafetyError.report
            }
        }
        return child
    }
}

struct Entry: Codable, Sendable {
    let root: String
    let report: String
    let count: Int
    let partial: Bool
    let codex: Bool
    var toast: Bool
    let id: String
    let created: String
    let effect: String
    let path: String
    let line: Int
    let severity: String
    let archived: Bool

    var isValid: Bool {
        guard (0...1000).contains(count), isHex(id, count: 24), LocalProfile.ownsReportPath(report),
              !archived || !codex, !root.isEmpty, root != "/", root.hasPrefix("/"),
              created.utf8.count <= 40, effect.utf8.count <= 2048, line >= 0,
              !path.hasPrefix("/"), !path.contains("\\"), !path.contains(":"),
              !path.split(separator: "/").contains("..") else { return false }
        return (try? launch()) != nil
    }

    var needsAttention: Bool { !archived && (count > 0 || partial) }
    var project: String { clean(URL(fileURLWithPath: root, isDirectory: true).lastPathComponent, fallback: "本地项目") }
    var headline: String {
        let fallback = count > 0 ? "有新的安全变化值得确认" : partial ? "部分内容未能完成检查" : "未发现匹配的风险"
        return clean(effect, fallback: fallback)
    }
    var location: String {
        guard !path.isEmpty else { return project }
        let file = clean(path, fallback: "项目文件", limit: 512)
        return line > 0 ? "\(file):\(line)" : file
    }
    var reference: String { "#" + id.prefix(8) }
    var menuSubtitle: String {
        guard !path.isEmpty else { return headline }
        let short = path.split(separator: "/").suffix(2).joined(separator: "/")
        let name = clean(short, fallback: "项目文件", limit: 512)
        let file = name.count > 32 ? "…" + name.suffix(31) : name
        let position = line > 0 ? "\(file):\(line)" : file
        return position + "  ·  " + String(headline.prefix(20))
    }
    var summary: String {
        if count == 0 { return archived ? "未完整检查 · 快照" : partial ? "检查不完整" : "未命中" }
        return "\(count) 项" + (archived ? " · 快照" : partial ? " · 部分覆盖" : "待确认")
    }

    private func clean(_ value: String, fallback: String, limit: Int = 128) -> String {
        guard !value.isEmpty, value.unicodeScalars.allSatisfy({
            !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
        }), value.range(of: #"(?i)(?:sk-|gh[pousr]_|xox\w-|github_pat_|AKIA)[a-z0-9_-]{12,}|[a-z0-9_-]{48,}"#,
                       options: .regularExpression) == nil else { return fallback }
        return String(value.prefix(limit))
    }

    func launch() throws -> Launch {
        var args = ["--root", root, "--report", report, "--count", String(count)]
        if toast { args.append("--toast") }
        if partial { args.append("--partial") }
        if codex { args.append("--codex") }
        return try Launch(args, archived: archived)
    }

    func matches(_ other: Entry) -> Bool {
        root == other.root && report == other.report && id == other.id && created == other.created &&
            codex == other.codex && archived == other.archived && count == other.count && partial == other.partial
    }
}

enum Tickets {
    // Trust only the private index read by the sibling executable. The file is
    // a one-use selector, never a source of display text or session authority.
    static func consume(_ url: URL) throws -> Entry {
        let home = LocalProfile.home
        let requests = home.appendingPathComponent("requests", isDirectory: true)
        let name = url.lastPathComponent
        guard url.isFileURL, (url.host ?? "").isEmpty, url.query == nil, url.fragment == nil,
              url.pathExtension == "sdreview", isHex(url.deletingPathExtension().lastPathComponent, count: 32),
              url.path == requests.appendingPathComponent(name).path else { throw SafetyError.report }
        let dirFD = try LocalProfile.openDirectory("requests")
        defer { close(dirFD) }
        let fd = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw SafetyError.report }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var initial = stat()
        guard fstat(fd, &initial) == 0, initial.st_mode & S_IFMT == S_IFREG, initial.st_uid == getuid(),
              initial.st_mode & 0o777 == 0o600, initial.st_nlink == 1, (1...16384).contains(initial.st_size),
              let data = try file.read(upToCount: 16385), data.count == initial.st_size
        else { throw SafetyError.report }
        let incoming = try JSONDecoder().decode(Entry.self, from: data)
        guard incoming.isValid, var entry = try Actions.inbox(report: incoming.report).first,
              entry.matches(incoming) else { throw SafetyError.report }

        var current = stat()
        guard fstatat(dirFD, name, &current, AT_SYMLINK_NOFOLLOW) == 0,
              current.st_ino == initial.st_ino, current.st_dev == initial.st_dev,
              current.st_mode == initial.st_mode, current.st_uid == initial.st_uid,
              current.st_nlink == 1, current.st_size == initial.st_size, unlinkat(dirFD, name, 0) == 0
        else { throw SafetyError.report }
        entry.toast = incoming.toast
        return entry
    }
}
