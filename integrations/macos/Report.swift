import AppKit
import WebKit

// Separate the visible report from the latest index entry. A local action may
// publish to the index before its own reload reaches the browser.
struct DisplayVersion {
    private(set) var shown: String?
    private var latest: String?
    private var advertised: String?

    mutating func loaded(_ id: String?) {
        shown = id
        latest = nil
        advertised = nil
    }

    mutating func observe(_ id: String) { latest = id }

    mutating func takeChange(busy: Bool) -> Bool {
        guard !busy, let shown, let latest else { return false }
        guard latest != shown else { advertised = nil; return false }
        guard advertised != latest else { return false }
        advertised = latest
        return true
    }
}

@MainActor
final class Report: NSObject, WKNavigationDelegate, WKScriptMessageHandlerWithReply {
    let launch: Launch
    private(set) weak var view: WKWebView?
    private var busy = false
    private var version = DisplayVersion()
    var displayedID: String? { version.shown }
    var onLoad: (() -> Void)?
    var failure: (() -> Void)?

    init(_ launch: Launch) { self.launch = launch }

    func createView() -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "securityDiff")
        let browser = WKWebView(frame: .zero, configuration: config)
        browser.navigationDelegate = self
        browser.allowsBackForwardNavigationGestures = false
        view = browser
        return browser
    }

    func close() {
        onLoad = nil
        failure = nil
        version.loaded(nil)
        view?.navigationDelegate = nil
        view?.configuration.userContentController.removeScriptMessageHandler(forName: "securityDiff", contentWorld: .page)
        view?.stopLoading()
        view = nil
    }

    func load() {
        // Only the single generated document is readable. Its CSP is enforced
        // alongside a WebKit deny rule for all external network resources.
        let rule = """
        [
          {"trigger":{"url-filter":".*"},"action":{"type":"block"}},
          {"trigger":{"url-filter":"^file://"},"action":{"type":"ignore-previous-rules"}}
        ]
        """
        WKContentRuleListStore.default().compileContentRuleList(
            forIdentifier: "SecurityDiffBlockNetworkV1", encodedContentRuleList: rule
        ) { [weak self] list, _ in
            guard let self, let view = self.view else { return }
            guard let list, self.launch.validReport else { self.failure?(); return }
            view.configuration.userContentController.add(list)
            view.loadFileURL(self.launch.report, allowingReadAccessTo: self.launch.report)
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        launch.allows(action.request.url, mainFrame: action.targetFrame?.isMainFrame == true) &&
            !action.shouldPerformDownload ? .allow : .cancel
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse) async -> WKNavigationResponsePolicy {
        launch.allows(response.response.url, mainFrame: response.isForMainFrame) &&
            response.canShowMIMEType ? .allow : .cancel
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        version.loaded(nil)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard webView === view, launch.allows(webView.url, mainFrame: true) else { return }
        webView.evaluateJavaScript("document.documentElement.dataset.reportId") { [weak self, weak webView] value, _ in
            guard let self, let webView, webView === view, webView.url == launch.report else { return }
            if let id = value as? String, isHex(id, count: 24) { version.loaded(id) }
            onLoad?()
        }
    }

    func update(report: String, id: String) {
        guard launch.reportArgument == report, isHex(id, count: 24) else { return }
        version.observe(id)
        signalChange()
    }

    private func signalChange() {
        guard let view, view.url == launch.report, launch.validReport,
              version.takeChange(busy: busy) else { return }
        view.evaluateJavaScript("window.dispatchEvent(new Event('securitydiff:changed'))", completionHandler: nil)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        failure?()
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        failure?()
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { failure?() }

    static func confirmation(count: Int, draft: String) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = "将 \(count) 项修复要求交给 Codex？"
        alert.informativeText = "以下草稿将发给生成此报告的会话。内容可能由云端模型处理，并消耗你的 AI 额度。"
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 356, height: 204))
        scroll.borderType = .bezelBorder
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        let editor = NSTextView(frame: NSRect(origin: .zero, size: scroll.contentSize))
        editor.isEditable = false
        editor.isSelectable = true
        editor.isRichText = false
        editor.isAutomaticLinkDetectionEnabled = false
        editor.isAutomaticDataDetectionEnabled = false
        editor.font = .systemFont(ofSize: 13)
        editor.textContainerInset = NSSize(width: 8, height: 8)
        editor.autoresizingMask = [.width]
        editor.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        editor.isVerticallyResizable = true
        editor.isHorizontallyResizable = false
        editor.textContainer?.widthTracksTextView = true
        editor.string = draft
        scroll.documentView = editor
        editor.scrollToBeginningOfDocument(nil)
        alert.accessoryView = scroll
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "交给 Codex")
        return alert
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        (await process(message), nil)
    }

    private func process(_ message: WKScriptMessage) async -> [String: Any] {
        guard let view, message.webView === view, message.name == "securityDiff",
              launch.allows(message.frameInfo.request.url, mainFrame: message.frameInfo.isMainFrame),
              view.url == launch.report else {
            return ["ok": false, "message": SafetyError.message.rawValue]
        }
        do {
            switch try Message(message.body, codex: launch.codex) {
            case .capabilities:
                return ["ok": true, "message": "", "codex": launch.codex, "archived": launch.archived]
            case .request(let request, let copy):
                guard !busy, !launch.archived, view.window?.isVisible == true else { throw SafetyError.message }
                busy = true
                defer { busy = false; signalChange() }
                let options = self.launch
                if request.action == .queue {
                    let preview = Request(action: .draft, reportId: request.reportId, items: request.items)
                    let checked = try await Task.detached(priority: .userInitiated) {
                        try Actions.run(preview, launch: options)
                    }.value
                    guard checked.ok else { return checked.body }
                    guard let draft = checked.text, !draft.isEmpty,
                          self.view === view, let window = view.window, window.isVisible, window.attachedSheet == nil
                    else { throw SafetyError.message }
                    let alert = Self.confirmation(count: request.items.count, draft: draft)
                    guard await alert.beginSheetModal(for: window) == .alertSecondButtonReturn,
                          self.view === view, window.isVisible else {
                        return ["ok": false, "message": "已取消发送"]
                    }
                    // The CLI independently rechecks the report and queue
                    // receipt. The WebView cannot supply the final text.
                }
                let result = try await Task.detached(priority: .userInitiated) {
                    try Actions.run(request, launch: options)
                }.value
                guard self.view === view, view.window?.isVisible == true else { throw SafetyError.message }
                if let copy, result.ok {
                    guard let verified = result.text, verified.utf8.elementsEqual(copy.utf8) else {
                        return ["ok": false, "message": "草稿已变更，请重新检查。"]
                    }
                    let clipboard = NSPasteboard.general
                    clipboard.clearContents()
                    return ["ok": clipboard.setString(verified, forType: .string), "message": result.message ?? ""]
                }
                if result.reload == true { version.loaded(nil) }
                return result.body
            }
        } catch {
            return ["ok": false, "message": (error as? SafetyError ?? .action).rawValue]
        }
    }
}
