import AppKit
import WebKit

@MainActor
final class Desktop: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let fallback: Launch?
    private var status: NSStatusItem?
    private var openingMenu = false
    private var recent: [Entry] = []
    private var indexError = false
    private var indexGeneration = 0
    private var changes: DispatchSourceFileSystemObject?
    private var debounce: Task<Void, Never>?
    private var pending: [URL] = []
    private var started = false
    private var draining = false
    private var receivedURLs = false
    private var manualOpen: Task<Void, Never>?
    private var notice: Notice?
    private var noticeEntry: Entry?
    private var anchor: NSPoint?
    private var window: NSWindow?
    private var report: Report?
    private var current: Entry?

    init(_ fallback: Launch?) { self.fallback = fallback }

    func applicationDidFinishLaunching(_ notification: Notification) {
        started = true
        if let fallback {
            // A standalone helper never leaves a second persistent menu icon.
            Task {
                let entry = try? await Task.detached { try Actions.inbox(report: fallback.reportArgument).first }.value
                if let entry, let verified = try? entry.launch() {
                    present(verified, entry: entry, toast: fallback.toast)
                } else {
                    // An unverified fallback has no queue or mutation authority.
                    guard let safe = try? Launch(["--root", fallback.root.path, "--report", fallback.reportArgument,
                                                  "--count", String(fallback.count)], archived: true) else {
                        quit()
                        return
                    }
                    present(safe, entry: nil, toast: fallback.toast)
                }
            }
            return
        }
        #if APP_TEST
        AppProbe.start()
        #else
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.target = self
        item.button?.action = #selector(showMenu)
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        status = item
        updateBadge()
        #endif
        watchIndex()
        drain()
        if !receivedURLs { scheduleManualOpen() }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        #if APP_TEST
        AppProbe.mark("received-\(urls.count)")
        #endif
        guard fallback == nil else { return }
        receivedURLs = true
        manualOpen?.cancel()
        for url in urls where pending.count < 32 && !pending.contains(url) { pending.append(url) }
        drain()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if fallback == nil { scheduleManualOpen() }
        return false
    }

    private func scheduleManualOpen() {
        // A Finder launch without a document opens the newest local check. Give
        // LaunchServices a chance to deliver an initial open-documents event.
        manualOpen?.cancel()
        manualOpen = Task {
            try? await Task.sleep(for: .milliseconds(350))
            if Task.isCancelled || draining { return }
            await refresh()
            guard !Task.isCancelled else { return }
            #if APP_TEST
            AppProbe.mark("manual")
            #else
            openLatest()
            #endif
        }
    }

    private func drain() {
        guard started, !draining, !pending.isEmpty else { return }
        draining = true
        #if APP_TEST
        AppProbe.mark("begin")
        #endif
        Task {
            #if APP_TEST
            AppProbe.mark("process")
            #endif
            while !pending.isEmpty {
                let url = pending.removeFirst()
                do {
                    let entry = try await Task.detached(priority: .userInitiated) { try Tickets.consume(url) }.value
                    present(try entry.launch(), entry: entry, toast: entry.toast)
                } catch {
                    #if APP_TEST
                    AppProbe.mark("refused")
                    FileHandle.standardError.write(Data("Test document refused · \(error)\n".utf8))
                    #endif
                }
            }
            draining = false
            await refresh()
        }
    }

    // Go atomically replaces a tiny .ref in this directory on publication.
    // No repository watcher, periodic work or persistent WebKit instance.
    private func watchIndex() {
        guard changes == nil, fallback == nil,
              let fd = try? LocalProfile.openDirectory("projects", eventsOnly: true) else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .revoke], queue: .main)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in
            MainActor.assumeIsolated { self?.indexChanged() }
        }
        changes = source
        source.activate()
    }

    private func indexChanged() {
        guard let source = changes else { return }
        if !source.data.isDisjoint(with: [.rename, .delete, .revoke]) {
            source.cancel()
            changes = nil
        }
        debounce?.cancel()
        debounce = Task {
            try? await Task.sleep(for: .milliseconds(180))
            if !Task.isCancelled { await refresh() }
        }
    }

    private func refresh() async {
        watchIndex()
        indexGeneration += 1
        let generation = indexGeneration
        let rows = try? await Task.detached { try Actions.inbox() }.value
        guard generation == indexGeneration else { return }
        recent = rows ?? []
        indexError = rows == nil
        updateBadge()
        if let active = current, let viewer = report,
           let row = recent.first(where: { $0.report == active.report && $0.root == active.root }) {
            if row.id == viewer.displayedID { current = row }
            viewer.update(report: row.report, id: row.id)
        }
        if let shown = noticeEntry, rows != nil {
            let now = recent.first(where: { $0.report == shown.report })
            if now?.needsAttention != true || now?.matches(shown) != true { hideNotice() }
        }
        #if APP_TEST
        AppProbe.mark("badge-\(count)")
        if let first = recent.first {
            let menu = makeMenu()
            let row = menu.items.first(where: { $0.representedObject is Entry })
            if #available(macOS 14.4, *) {
                if row?.subtitle?.contains(String(first.headline.prefix(20))) == true { AppProbe.mark("impact") }
            } else if row?.title.contains(String(first.headline.prefix(20))) == true { AppProbe.mark("impact") }
        }
        #endif
    }

    private var count: Int { recent.reduce(0) { $0 + ($1.archived ? 0 : $1.count) } }

    private func updateBadge() {
        guard let button = status?.button else { return }
        let active = recent.contains { $0.needsAttention }
        let symbol = indexError ? "questionmark.circle" : active ? "exclamationmark.shield.fill" : "shield"
        button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Security Diff")
        button.image?.isTemplate = true
        button.imagePosition = .imageLeading
        button.title = count == 0 ? "" : (count > 99 ? " 99+" : " " + String(count))
        button.toolTip = indexError ? "Security Diff · 无法读取最近检查" : "Security Diff · 最近检查中有 \(count) 项发现"
        button.setAccessibilityLabel(button.toolTip)
    }

    @objc private func showMenu(_ sender: NSStatusBarButton) {
        guard !openingMenu else { return }
        openingMenu = true
        sender.highlight(true)
        Task {
            defer { sender.highlight(false); openingMenu = false }
            await refresh()
            let menu = makeMenu()
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.maxY + 4), in: sender)
        }
    }

    private func makeMenu() -> NSMenu {
        let menu = NSMenu()
        let heading = indexError ? "无法读取本地记录" : recent.isEmpty ? "暂无本地报告" :
            "最近 \(recent.count) 份检查 · \(count) 项发现"
        menu.addItem(withTitle: "Security Diff", action: nil, keyEquivalent: "")
        menu.addItem(withTitle: heading, action: nil, keyEquivalent: "")
        if recent.contains(where: { $0.archived }) {
            menu.addItem(withTitle: "历史快照不重复计数", action: nil, keyEquivalent: "")
        }
        menu.addItem(.separator())
        if recent.isEmpty {
            menu.addItem(withTitle: "打开 Security Diff", action: #selector(openLatest), keyEquivalent: "").target = self
        }
        let more = NSMenu(title: "更多记录")
        let date = ISO8601DateFormatter()
        let short = DateFormatter()
        short.dateFormat = "MM-dd HH:mm"
        for (index, row) in recent.enumerated() {
            let destination = index < 6 ? menu : more
            let time = date.date(from: row.created).map { short.string(from: $0) } ?? ""
            let title = "\(String(row.project.prefix(18)))  ·  \(row.summary)    \(time)"
            let item = destination.addItem(withTitle: title, action: #selector(selectReport), keyEquivalent: "")
            item.target = self
            item.representedObject = row
            let effect = String(row.headline.prefix(30)) + (row.headline.count > 30 ? "…" : "")
            if #available(macOS 14.4, *) { item.subtitle = effect }
            else { item.title = String(row.project.prefix(12)) + "  ·  " + effect + "  ·  " + row.summary }
            item.toolTip = row.headline + "  ·  " + row.location
            item.image = NSImage(systemSymbolName: row.archived ? "clock.arrow.circlepath" :
                row.needsAttention ? "exclamationmark.shield" : "checkmark.shield", accessibilityDescription: nil)
        }
        if more.numberOfItems > 0 {
            let other = NSMenuItem(title: more.title, action: nil, keyEquivalent: "")
            other.submenu = more
            menu.addItem(other)
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "刷新记录", action: #selector(reloadMenu), keyEquivalent: "r").target = self
        menu.addItem(withTitle: "退出 Security Diff", action: #selector(quit), keyEquivalent: "q").target = self
        return menu
    }

    @objc private func reloadMenu() { Task { await refresh() } }
    @objc private func quit() { NSApp.terminate(nil) }

    @objc private func openLatest() {
        if let entry = recent.first { select(entry) }
        else { showEmpty(unavailable: indexError) }
    }

    @objc private func selectReport(_ sender: NSMenuItem) {
        if let entry = sender.representedObject as? Entry { select(entry) }
    }

    private func select(_ requested: Entry) {
        Task {
            // The user may have waited in the menu while a new scan or a
            // history-slot rotation replaced the selected report.
            let entry = try? await Task.detached { try Actions.inbox(report: requested.report).first }.value
            guard let entry, entry.matches(requested), let launch = try? entry.launch() else {
                if current?.report == requested.report, let window, window.isVisible {
                    await refresh()
                    return
                }
                showEmpty(unavailable: true)
                return
            }
            present(launch, entry: entry, toast: false)
        }
    }

    private func hideNotice() {
        if let notice { anchor = NSPoint(x: notice.frame.maxX, y: notice.frame.maxY) }
        notice?.hide()
        notice = nil
        noticeEntry = nil
    }

    private func present(_ launch: Launch, entry: Entry?, toast: Bool) {
        #if APP_TEST
        AppProbe.mark(toast ? "notice" : "explicit")
        return
        #else
        if !toast {
            hideNotice()
            showReport(launch, entry: entry)
            return
        }
        guard launch.count > 0 || launch.partial else {
            if fallback != nil { quit() }
            return
        }
        if let entry, noticeEntry?.matches(entry) == true || current?.matches(entry) == true { return }
        hideNotice()
        let card = Notice(launch, entry: entry, recoverable: fallback == nil)
        card.dismissed = { [weak self] point in
            guard let self else { return }
            anchor = point
            hideNotice()
            if fallback != nil { quit() }
        }
        card.opened = { [weak self] point in
            guard let self else { return }
            anchor = point
            hideNotice()
            if let entry { select(entry) } else { showReport(launch, entry: nil) }
        }
        notice = card
        noticeEntry = entry
        // Keep a currently edited draft unobstructed when the next turn arrives.
        var position = anchor
        if let window, window.isVisible, let bounds = window.screen?.visibleFrame,
           window.frame.intersects(Placement.frame(card.frame.size, anchoredAt: position, in: bounds)) {
            position = NSPoint(x: window.frame.minX - 12, y: window.frame.maxY)
        }
        card.present(anchor: position)
        #endif
    }

    private func reportWindow() -> NSWindow {
        if let window { return window }
        let screen = Placement.screen(at: anchor ?? NSEvent.mouseLocation)
        let bounds = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1280, height: 900)
        let size = NSSize(width: 482, height: min(828, bounds.height - 32))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Security Diff"
        window.minSize = NSSize(width: min(432, bounds.width - 24), height: min(446, bounds.height - 24))
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.setFrame(Placement.frame(window.frame.size, anchoredAt: anchor, in: bounds), display: false)
        self.window = window
        NSApp.mainMenu = appMenu()
        return window
    }

    private func display(_ browserWindow: NSWindow) {
        if #available(macOS 14, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
        if browserWindow.isMiniaturized { browserWindow.deminiaturize(nil) }
        browserWindow.makeKeyAndOrderFront(nil)
    }

    private func showReport(_ launch: Launch, entry: Entry?) {
        let browserWindow = reportWindow()
        if let entry, current?.matches(entry) == true, report?.view != nil {
            display(browserWindow)
            return
        }
        releaseReport()
        current = entry
        let viewer = Report(launch)
        report = viewer
        let view = viewer.createView()
        browserWindow.title = (launch.archived ? "历史快照 · " : "") + (entry?.project ?? "Security Diff")
        browserWindow.contentView = view
        viewer.onLoad = { [weak self] in self?.reloadMenu() }
        viewer.failure = { [weak self] in self?.showEmpty(unavailable: true) }
        display(browserWindow)
        browserWindow.makeFirstResponder(view)
        viewer.load()
    }

    private func showEmpty(unavailable: Bool) {
        releaseReport()
        let target = reportWindow()
        target.title = "Security Diff"
        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: unavailable ? "exclamationmark.shield" : "shield", accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: 32, weight: .regular)
        icon.contentTintColor = .secondaryLabelColor
        let title = NSTextField(labelWithString: unavailable ? "这份报告已变更或不可用" : "还没有本地报告")
        title.font = .systemFont(ofSize: 19, weight: .semibold)
        let body = NSTextField(wrappingLabelWithString: unavailable ?
            "重新读取最近的检查，确认报告仍然可用。" : "Codex 完成代码修改后，可以从这里查看最近的检查。\n没有发现风险时，不会弹出提示。")
        body.alignment = .center
        body.textColor = .secondaryLabelColor
        body.preferredMaxLayoutWidth = 360
        let retry = NSButton(title: "查看最近检查", target: self, action: #selector(retryOpen))
        let stack = NSStackView(views: [icon, title, body, retry])
        stack.orientation = .vertical
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        let surface = NSView()
        surface.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: surface.centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: surface.centerYAnchor),
            stack.widthAnchor.constraint(lessThanOrEqualTo: surface.widthAnchor, constant: -40)
        ])
        target.contentView = surface
        display(target)
    }

    @objc private func retryOpen() { Task { await refresh(); openLatest() } }

    private func releaseReport() {
        current = nil
        report?.failure = nil
        report?.close()
        report = nil
    }

    func windowWillClose(_ notification: Notification) {
        if let window {
            anchor = NSPoint(x: window.frame.maxX, y: window.frame.maxY)
            releaseReport()
            window.contentView = nil
            self.window = nil
        }
        if fallback != nil { quit() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationWillTerminate(_ notification: Notification) {
        changes?.cancel()
        debounce?.cancel()
        hideNotice()
        releaseReport()
        if let status { NSStatusBar.system.removeStatusItem(status) }
    }

    private func appMenu() -> NSMenu {
        let menu = NSMenu()
        let app = NSMenu()
        app.addItem(withTitle: "退出 Security Diff", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let file = NSMenu(title: "文件")
        file.addItem(withTitle: "关闭", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        let edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        for list in [app, file, edit] {
            let item = NSMenuItem()
            item.submenu = list
            menu.addItem(item)
        }
        return menu
    }
}

@main
@MainActor
enum SecurityDiffApp {
    static func main() {
        do {
            let arguments = Array(CommandLine.arguments.dropFirst())
            #if SELF_TEST
            guard arguments == ["--self-test"] else { throw SafetyError.arguments }
            try SelfTest.start()
            #else
            let desktop = try Desktop(LocalProfile.bundled ? nil : Launch(arguments))
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            app.delegate = desktop
            withExtendedLifetime(desktop) { app.run() }
            #endif
        } catch {
            let text = (error as? SafetyError ?? .action).rawValue
            FileHandle.standardError.write(Data(("Security Diff · " + text + "\n").utf8))
            exit(2)
        }
    }
}
