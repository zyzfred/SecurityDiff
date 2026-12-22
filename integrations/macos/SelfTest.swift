#if SELF_TEST
import AppKit
import WebKit

// Compiled only by test.sh. The WebKit test never orders a window, activates
// an app, reads a user's repository, sends a task or touches the pasteboard.
@MainActor
enum SelfTest {
    private struct Fixture: Decodable {
        struct Finding: Decodable { let id: String }
        let reportPath: String
        let id: String
        let findings: [Finding]
    }
    private struct State: Decodable {
        let Report: Fixture
    }

    private static func check(_ condition: Bool, line: Int = #line) throws {
        if !condition {
            print("self-test failed at line \(line)")
            throw SafetyError.action
        }
    }

    // Optional visual QA only renders our synthetic views. No screen APIs.
    private static func save(_ bitmap: NSBitmapImageRep, _ name: String) throws {
        guard let directory = ProcessInfo.processInfo.environment["SECURITY_DIFF_TEST_RENDER"],
              let png = bitmap.representation(using: .png, properties: [:]) else { return }
        try png.write(to: URL(fileURLWithPath: directory).appendingPathComponent(name), options: .atomic)
    }

    static func start() throws {
        var version = DisplayVersion()
        version.loaded("a")
        version.observe("a")
        try check(!version.takeChange(busy: false))
        version.observe("b")
        try check(!version.takeChange(busy: true))
        version.loaded(nil)
        try check(!version.takeChange(busy: false))
        version.loaded("b")
        version.observe("c")
        try check(version.takeChange(busy: false) && !version.takeChange(busy: false))
        version.loaded("c")
        version.observe("c")
        try check(!version.takeChange(busy: false))
        let env = ProcessInfo.processInfo.environment
        guard let folder = env["SECURITY_DIFF_TEST_ROOT"] else { throw SafetyError.arguments }
        let work = URL(fileURLWithPath: folder, isDirectory: true).resolvingSymlinksInPath()
        let repo = work.appendingPathComponent("样片库")
        let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: work.appendingPathComponent("result.json")))
        let file = URL(fileURLWithPath: fixture.reportPath).resolvingSymlinksInPath()
        guard file.path.hasPrefix(work.path + "/state/projects/"), fixture.findings.count == 1 else { throw SafetyError.report }
        let fm = FileManager.default
        let base = ["--root", repo.path, "--report", fixture.reportPath, "--count", "3"]
        let launch = try Launch(base + ["--toast", "--partial", "--codex"])
        try check(launch.toast && launch.partial && launch.codex && launch.count == 3)
        try check(launch.allows(file, mainFrame: true))
        try check(!launch.allows(file, mainFrame: false))
        try check(!launch.allows(repo, mainFrame: true))
        try check(!launch.allows(URL(string: "https://example.invalid"), mainFrame: true))
        try check((try? Launch(base + ["--count", "1"])) == nil)
        try check((try? Launch(base + ["--other"])) == nil)
        try check((try? Launch(base, env: ["SECURITY_DIFF_HOME": repo.path])) == nil)
        let outside = repo.appendingPathComponent("latest.html")
        try fm.moveItem(at: file, to: outside)
        try fm.createSymbolicLink(at: file, withDestinationURL: outside)
        try check(!launch.validReport)
        try fm.removeItem(at: file)
        try fm.moveItem(at: outside, to: file)
        try fm.linkItem(at: file, to: outside)
        try check(!launch.validReport)
        try fm.removeItem(at: outside)
        let project = file.deletingLastPathComponent().path
        try fm.setAttributes([.posixPermissions: 0o720], ofItemAtPath: project)
        try check(!launch.validReport)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: project)
        try check(launch.validReport)

        let id = fixture.findings[0].id
        let item: [String: Any] = ["id": id, "choice": "preview", "tests": true]
        func body(_ action: String, _ items: [[String: Any]]) -> [String: Any] {
            ["action": action, "reportId": fixture.id, "items": items]
        }
        _ = try Message(body("memory", [item]), codex: false)
        _ = try Message(body("forget", [["id": id, "choice": "", "tests": true]]), codex: false)
        _ = try Message(body("queue", [item]), codex: true)
        try check((try? Message(["action": "copy", "text": "example"], codex: false)) == nil)
        try check((try? Message(body("draft", [item]), codex: true)) == nil)
        try check((try? Message(body("queue", [item]), codex: false)) == nil)
        try check((try? Message(body("queue", [item, item]), codex: true)) == nil)
        try check((try? Message(body("queue", [["id": id, "choice": "other", "tests": true]]), codex: true)) == nil)
        try check((try? Message(body("memory", []), codex: false)) == nil)
        try check((try? Message(body("exec", []), codex: true)) == nil)
        try check((try? Message(["action": "copy", "text": "example", "path": "x"], codex: true)) == nil)
        guard case .request(let request, _) = try Message(body("rescan", []), codex: false) else {
            throw SafetyError.message
        }
        var copy = body("copy", [item])
        copy["text"] = "preview"
        guard case .request(let draft, let text) = try Message(copy, codex: false) else { throw SafetyError.message }
        try check(draft.action == .draft && text == "preview")
        let checked = try Actions.run(draft, launch: launch)
        try check(checked.ok && checked.text?.contains("预览") == true && checked.text != text)
        let archive = try Launch(base + ["--codex"], archived: true)
        try check(!archive.codex && (try? Actions.run(draft, launch: archive)) == nil)
        try testIdentity(fixture)
        let reply = try Actions.run(request, launch: launch)
        try check(reply.ok && reply.reload == true)
        let decision = Request.Item(id: id, choice: "preview", tests: true)
        let save = Request(action: .memory, reportId: fixture.id, items: [decision])
        try check(try Actions.run(save, launch: launch).ok)
        try check(try !Actions.run(save, launch: launch).ok)
        let state = try JSONDecoder().decode(State.self, from: Data(contentsOf: file.deletingPathExtension().appendingPathExtension("json")))
        let forget = Request(action: .forget, reportId: state.Report.id, items: [decision])
        try check(try Actions.run(forget, launch: launch).ok)
        print("PASS · path isolation, bridge contract, Go rescan, memory, stale result, forget")
        if env["SECURITY_DIFF_WEBKIT_TEST"] == "1" { try hiddenBrowser(launch, draft: checked.text ?? "") }
    }

    private static func testIdentity(_ fixture: Fixture) throws {
        let rows = try Actions.inbox()
        guard var entry = rows.first else { throw SafetyError.report }
        try check(entry.id == fixture.id && entry.needsAttention && !entry.codex && !entry.archived)
        try check(try Actions.inbox(report: entry.report).count == 1)
        try check((try? Actions.inbox(report: "/unrelated/latest.html")) == nil)
        let fm = FileManager.default
        let requests = LocalProfile.home.appendingPathComponent("requests")
        try fm.createDirectory(at: requests, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let url = requests.appendingPathComponent("0123456789abcdef0123456789abcdef.sdreview")
        let link = requests.appendingPathComponent("fedcba9876543210fedcba9876543210.sdreview")
        func save(_ data: Data, mode: Int = 0o600) throws {
            try data.write(to: url, options: .atomic)
            try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
        }
        func rejects() throws {
            try check((try? Tickets.consume(url)) == nil && fm.fileExists(atPath: url.path))
        }
        entry.toast = true
        let encoded = try JSONEncoder().encode(entry)
        try save(encoded, mode: 0o644)
        try rejects()
        try save(encoded)
        try fm.linkItem(at: url, to: link)
        try rejects()
        try fm.removeItem(at: link)
        try fm.createSymbolicLink(at: link, withDestinationURL: url)
        try check((try? Tickets.consume(link)) == nil)
        try fm.removeItem(at: link)
        for field in ["id", "root", "report", "codex", "archived", "count", "partial"] {
            var fields = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
            switch field {
            case "id": fields[field] = String(repeating: "0", count: 24)
            case "root": fields[field] = LocalProfile.home.path
            case "report": fields[field] = "/tmp/latest.html"
            case "count": fields[field] = 11
            default: fields[field] = !(fields[field] as! Bool)
            }
            try save(JSONSerialization.data(withJSONObject: fields))
            try rejects()
        }
        var content = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        content["effect"] = "UNTRUSTED"
        try save(JSONSerialization.data(withJSONObject: content))
        let verified = try Tickets.consume(url)
        try check(verified.toast && verified.headline == entry.headline)
        try check(!fm.fileExists(atPath: url.path) && (try? Tickets.consume(url)) == nil)
        let screen = NSRect(x: -1280, y: -100, width: 1280, height: 820)
        let anchor = NSPoint(x: -50, y: 645)
        let frame = Placement.frame(NSSize(width: 482, height: 600), anchoredAt: anchor, in: screen)
        try check(frame.maxX == anchor.x && frame.maxY == anchor.y && screen.contains(frame))
        print("PASS · private ticket, provenance, spoofing rejection, replay, draft and archive guards")
    }

    private static func hiddenBrowser(_ launch: Launch, draft: String) throws {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let long = String(repeating: "合成验证要求，保留成员权限。\n", count: 48)
        let sheet = Report.confirmation(count: 2, draft: long)
        guard let scroll = sheet.accessoryView as? NSScrollView,
              let preview = scroll.documentView as? NSTextView else { throw SafetyError.action }
        try check(scroll.hasVerticalScroller && !preview.isEditable && preview.isSelectable)
        try check(preview.string == long && sheet.buttons.first?.title == "取消")
        if let container = preview.textContainer, let layout = preview.layoutManager {
            layout.ensureLayout(for: container)
            try check(layout.usedRect(for: container).height > scroll.contentSize.height)
        }
        guard let entry = try Actions.inbox().first else { throw SafetyError.report }
        try check(entry.path == "gallery/access.json" && entry.line == 3 && entry.count == 1 && !entry.partial)
        try check(entry.location == "gallery/access.json:3" && entry.menuSubtitle.contains(entry.location))
        let panel = Notice(try entry.launch(), entry: entry, recoverable: true)
        try check(!panel.isVisible && !panel.canBecomeKey && panel.styleMask.contains(.nonactivatingPanel))
        panel.contentView?.layoutSubtreeIfNeeded()
        try check((140...206).contains(panel.frame.height))
        let body = panel.contentView!.bounds
        let rows = panel.contentView!.subviews.filter { $0.translatesAutoresizingMaskIntoConstraints == false }
        try check(rows.count == 4 && rows.allSatisfy { body.contains($0.frame) && !$0.hasAmbiguousLayout })
        if ProcessInfo.processInfo.environment["SECURITY_DIFF_TEST_RENDER"] != nil {
            print("Card", body, "content", rows.map { $0.frame })
            for (style, name) in [(NSAppearance.Name.aqua, "notice.png"), (.darkAqua, "notice-dark.png")] {
                panel.appearance = NSAppearance(named: style)
                let content = panel.contentView!
                content.layoutSubtreeIfNeeded()
                guard let rep = content.bitmapImageRepForCachingDisplay(in: body) else { throw SafetyError.action }
                content.cacheDisplay(in: body, to: rep)
                try save(rep, name)
                if let retina = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(body.width * 2),
                    pixelsHigh: Int(body.height * 2), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                    isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) {
                    retina.size = body.size
                    content.cacheDisplay(in: body, to: retina)
                    try save(retina, name.replacingOccurrences(of: ".png", with: "@2x.png"))
                }
            }
        }
        let report = Report(launch)
        let browser = report.createView()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 482, height: 738),
                              styleMask: [.borderless], backing: .buffered, defer: true)
        window.contentView = browser
        var loaded = 0
        report.failure = { print("hidden browser load failed"); exit(3) }
        report.onLoad = {
            loaded += 1
            Task { @MainActor in
                do {
                    if loaded == 1 && ProcessInfo.processInfo.environment["SECURITY_DIFF_TEST_RENDER"] != nil {
                        let image = try await browser.takeSnapshot(configuration: nil)
                        if let bitmap = image.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)) {
                            try save(bitmap, "sidebar.png")
                        }
                        let config = WKSnapshotConfiguration()
                        config.snapshotWidth = 964
                        let large = try await browser.takeSnapshot(configuration: config)
                        if let retina = large.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)) {
                            try save(retina, "sidebar@2x.png")
                        }
                    }
                    let script = """
                    const api = window.webkit.messageHandlers.securityDiff;
                    const allowed = await api.postMessage({action: "capabilities"});
                    const forbidden = await api.postMessage({action: "exec"});
                    const choose = i => document.querySelectorAll("#detail .options button")[i].click();
                    const task = () => document.querySelector("#task").textContent;
                    choose(0);
                    const preview = task().includes("无法下载");
                    choose(1);
                    const both = task().includes("失效链接");
                    choose(2);
                    const skip = document.querySelector("#copy").hidden;
                    const compact = document.documentElement.scrollWidth <= window.innerWidth;
                    const location = document.querySelector(".file-head .path").textContent;
                    const copy = document.querySelector(".file-head .copy-location");
                    return allowed.ok && allowed.codex && !forbidden.ok && preview && both && skip && compact &&
                      location === "gallery/access.json:3" && copy.textContent === "复制位置";
                    """
                    let value = try await browser.callAsyncJavaScript(script, arguments: [:], in: nil, contentWorld: .page)
                    try check(value as? Bool == true && !window.isVisible && !panel.isVisible)
                    try check(report.displayedID == entry.id)
                    if loaded == 1 {
                        _ = try await browser.evaluateJavaScript("document.querySelector('[data-choice=preview]').click()")
                        if ProcessInfo.processInfo.environment["SECURITY_DIFF_TEST_RENDER"] != nil {
                            let config = WKSnapshotConfiguration()
                            config.snapshotWidth = 964
                            let selected = try await browser.takeSnapshot(configuration: config)
                            if let retina = selected.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)) {
                                try save(retina, "sidebar-selected@2x.png")
                            }
                        }
                        _ = try await browser.evaluateJavaScript("""
                            window.testChanges = 0;
                            window.testDraft = document.querySelector('#task').textContent;
                            window.addEventListener('securitydiff:changed', () => window.testChanges++);
                            """)
                        let preview = try await browser.evaluateJavaScript("window.testDraft") as? String
                        try check(preview?.utf8.elementsEqual(draft.utf8) == true)
                        let next = String(repeating: "f", count: 24)
                        report.update(report: "/other/report", id: next)
                        report.update(report: entry.report, id: entry.id)
                        report.update(report: entry.report, id: next)
                        report.update(report: entry.report, id: next)
                        let preserved = try await browser.evaluateJavaScript("""
                            window.testChanges === 1 && !document.querySelector('#newVersion').hidden &&
                            document.querySelector('#task').textContent === window.testDraft &&
                            document.querySelector('#copy').disabled && document.querySelector('#queue').disabled
                            """)
                        try check(preserved as? Bool == true)
                        _ = try await browser.evaluateJavaScript("document.querySelector('#latest').click()")
                        return
                    }
                    print("PASS · hidden WKWebView, live template, choices, one update event, draft preserved, explicit reload, nonactivating panel")
                    exit(0)
                } catch { print("hidden browser assertions failed"); exit(4) }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 25) {
            print("hidden browser test timed out")
            exit(5)
        }
        report.load()
        app.run()
    }
}
#endif
