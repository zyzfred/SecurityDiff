import Foundation

enum SafetyError: String, Error {
    case arguments = "启动参数无效。"
    case report = "报告无效或不在本地项目状态目录中。"
    case message = "未识别的本地操作。"
    case action = "本地操作未完成，请重新打开报告。"
}

func isHex(_ value: String, count: Int) -> Bool {
    value.utf8.count == count && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

// The browser never supplies the executable, project, report path or arguments.
struct Launch: Sendable {
    let root: URL
    let report: URL
    let reportArgument: String
    let count: Int
    let partial: Bool
    let toast: Bool
    let codex: Bool
    let archived: Bool

    init(_ arguments: [String], env: [String: String] = LocalProfile.environment, archived: Bool = false) throws {
        var args = arguments.makeIterator()
        var flags = Set<String>()
        var values = [String: String]()
        while let flag = args.next() {
            guard flags.insert(flag).inserted else { throw SafetyError.arguments }
            switch flag {
            case "--toast", "--partial", "--codex": break
            case "--root", "--report", "--count":
                guard let value = args.next() else { throw SafetyError.arguments }
                values[flag] = value
            default: throw SafetyError.arguments
            }
        }
        guard let rawRoot = values["--root"], rawRoot.hasPrefix("/"),
              let rawReport = values["--report"], rawReport.hasPrefix("/"),
              let rawCount = values["--count"], rawCount.utf8.allSatisfy({ (48...57).contains($0) }),
              let total = Int(rawCount), total >= 0 else { throw SafetyError.arguments }
        // Passive inbox refreshes must not inspect protected workspaces.
        // The sibling CLI revalidates the project on an explicit action.
        guard rawRoot != "/", !rawRoot.contains("//"), !rawRoot.hasSuffix("/"),
              !rawRoot.utf8.contains(0), rawRoot.utf8.count <= 4096,
              !rawRoot.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
        else { throw SafetyError.arguments }
        root = URL(fileURLWithPath: rawRoot, isDirectory: true)
        count = total
        partial = flags.contains("--partial")
        toast = flags.contains("--toast")
        self.archived = archived
        codex = !archived && flags.contains("--codex")

        let base = env["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path
        let home = env["SECURITY_DIFF_HOME"].flatMap { $0.isEmpty ? nil : $0 } ?? base + "/.security-diff"
        let source = URL(fileURLWithPath: rawReport, isDirectory: false)
        let id = source.deletingLastPathComponent().lastPathComponent
        guard home.hasPrefix("/"), isHex(id, count: 16), source.lastPathComponent == "latest.html" else {
            throw SafetyError.report
        }
        let expected = URL(fileURLWithPath: home, isDirectory: true).resolvingSymlinksInPath()
            .appendingPathComponent("projects").appendingPathComponent(id).appendingPathComponent("latest.html")
        guard source.resolvingSymlinksInPath() == expected,
              (try? source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false
        else { throw SafetyError.report }
        report = expected
        // Preserve /tmp vs /private/tmp spellings for Go's exact store check.
        reportArgument = rawReport
        guard validReport else { throw SafetyError.report }
    }

    // Re-check on navigation and on each message. The report may be atomically
    // replaced by another scan while the viewer is open.
    var validReport: Bool {
        var location = report
        // The report file and three ancestors (project, projects, state home)
        // must still be privately controlled and must not have become links.
        for level in 0...3 {
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: location.path),
                  attrs[.type] as? FileAttributeType == (level == 0 ? .typeRegular : .typeDirectory),
                  (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
                  let mode = attrs[.posixPermissions] as? Int, mode & 0o022 == 0
            else { return false }
            if level == 0 {
                guard let bytes = attrs[.size] as? Int, (1...32 * 1024 * 1024).contains(bytes),
                      attrs[.referenceCount] as? Int == 1 else { return false }
            }
            location.deleteLastPathComponent()
        }
        return true
    }

    func allows(_ url: URL?, mainFrame: Bool) -> Bool {
        mainFrame && url?.absoluteString == report.absoluteString && validReport
    }
}

struct Request: Codable, Sendable {
    enum Action: String, Codable, Sendable { case queue, memory, rescan, forget, draft }
    struct Item: Codable, Sendable {
        let id: String
        var choice: String
        let tests: Bool
    }
    let action: Action
    let reportId: String
    var items: [Item]
}

enum Message {
    case capabilities, request(Request, copy: String?)

    init(_ body: Any, codex: Bool) throws {
        guard let fields = body as? [String: Any], let action = fields["action"] as? String
        else { throw SafetyError.message }
        if action == "capabilities", fields.count == 1 {
            self = .capabilities
        } else {
            var payload = fields
            var copy: String?
            guard action != "draft" else { throw SafetyError.message }
            if action == "copy" {
                guard let text = payload.removeValue(forKey: "text") as? String,
                      !text.isEmpty, text.utf8.count <= 32_000, !text.utf8.contains(0)
                else { throw SafetyError.message }
                copy = text
                payload["action"] = "draft"
            }
            guard payload.count == 3, let rows = payload["items"] as? [[String: Any]], rows.count <= 1000,
                  rows.allSatisfy({ $0.count == 3 }), JSONSerialization.isValidJSONObject(payload),
                  let json = try? JSONSerialization.data(withJSONObject: payload), json.count <= 128 * 1024,
                  var request = try? JSONDecoder().decode(Request.self, from: json),
                  isHex(request.reportId, count: 24) else { throw SafetyError.message }
            var ids = Set<String>()
            for index in request.items.indices {
                let item = request.items[index]
                guard isHex(item.id, count: 24), ids.insert(item.id).inserted else { throw SafetyError.message }
                if request.action == .forget && item.choice.isEmpty {
                    request.items[index].choice = "skip"
                } else if !["fix", "preview", "both", "skip"].contains(item.choice) {
                    throw SafetyError.message
                }
            }
            switch request.action {
            case .queue, .draft:
                guard request.action == .draft || codex, !rows.isEmpty,
                      request.items.allSatisfy({ $0.choice != "skip" }) else {
                    throw SafetyError.message
                }
            case .memory:
                guard rows.count == 1, ["preview", "both"].contains(request.items[0].choice) else {
                    throw SafetyError.message
                }
            case .forget:
                guard rows.count == 1 else { throw SafetyError.message }
            case .rescan:
                guard rows.isEmpty else { throw SafetyError.message }
            }
            self = .request(request, copy: copy)
        }
    }
}

struct Reply: Decodable, Sendable {
    let ok: Bool
    let message: String?
    let text: String?
    let reload: Bool?
    var body: [String: Any] {
        var fields: [String: Any] = ["ok": ok, "message": message ?? ""]
        if let text { fields["text"] = text }
        if let reload { fields["reload"] = reload }
        return fields
    }
}
