import AppKit

enum Placement {
    @MainActor static func screen(at point: NSPoint) -> NSScreen? {
        NSScreen.screens.first { $0.frame.contains(point) } ?? NSScreen.main
    }

    static func frame(_ requested: NSSize, anchoredAt anchor: NSPoint?, in bounds: NSRect) -> NSRect {
        let safe = bounds.insetBy(dx: 12, dy: 12)
        let right = anchor?.x ?? safe.maxX - 6
        let top = anchor?.y ?? safe.maxY - 4
        let size = NSSize(width: min(safe.width, requested.width), height: min(safe.height, requested.height))
        return NSRect(x: min(safe.maxX - size.width, max(safe.minX, right - size.width)),
                      y: min(safe.maxY - size.height, max(safe.minY, top - size.height)),
                      width: size.width, height: size.height)
    }
}

private class NoticeButton: NSButton {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

// Standard bezel tint disappears on nonactivating panels. Keep the primary
// action readable without taking focus or drawing a default-key equivalent.
private final class ReviewButton: NoticeButton {
    override var allowsVibrancy: Bool { false }
    override var intrinsicContentSize: NSSize { NSSize(width: 96, height: 31) }
    override func draw(_ dirtyRect: NSRect) {
        let normal = NSColor(srgbRed: 0.055, green: 0.385, blue: 0.31, alpha: 1)
        let down = NSColor(srgbRed: 0.04, green: 0.29, blue: 0.25, alpha: 1)
        (isHighlighted ? down : normal).setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 9, yRadius: 9).fill()
        let label = NSAttributedString(string: title, attributes: [
            .font: NSFont.systemFont(ofSize: 13, weight: .semibold), .foregroundColor: NSColor.white
        ])
        let size = label.size()
        label.draw(at: NSPoint(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2))
    }
}

private final class DetailLabel: NSTextField {
    override var allowsVibrancy: Bool { false }
    static let ink = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ?
            NSColor(srgbRed: 0.91, green: 0.94, blue: 0.94, alpha: 1) :
            NSColor(srgbRed: 0.18, green: 0.23, blue: 0.23, alpha: 1)
    }
}

// Make the whole surface draggable except for the controls. No global event
// monitoring, cursor capture or accessibility privileges are involved.
private final class NoticeSurface: NSVisualEffectView {
    override func hitTest(_ point: NSPoint) -> NSView? {
        guard let target = super.hitTest(point) else { return nil }
        var node: NSView? = target
        while let view = node, view !== self {
            if view is NSButton { return view }
            node = view.superview
        }
        return self
    }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) { window?.performDrag(with: event) }
}

@MainActor
final class Notice: NSPanel {
    var opened: ((NSPoint) -> Void)?
    var dismissed: ((NSPoint) -> Void)?
    private var timer: Timer?
    private var anchor: NSPoint { NSPoint(x: frame.maxX, y: frame.maxY) }
    override var canBecomeMain: Bool { false }
    override var canBecomeKey: Bool { false }

    init(_ launch: Launch, entry: Entry?, recoverable: Bool) {
        let size = NSSize(width: 392, height: 168)
        super.init(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless, .nonactivatingPanel],
                   backing: .buffered, defer: true)
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        level = .floating
        hidesOnDeactivate = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        let surface = NoticeSurface(frame: NSRect(origin: .zero, size: size))
        surface.material = .popover
        surface.state = .active
        surface.wantsLayer = true
        surface.layer?.cornerRadius = 17
        surface.layer?.masksToBounds = true
        contentView = surface

        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "exclamationmark.shield.fill", accessibilityDescription: nil)
        icon.contentTintColor = entry?.severity == "high" ? .systemRed : .systemOrange
        icon.symbolConfiguration = .init(pointSize: 17, weight: .medium)
        let brand = NSTextField(labelWithString: "Tiny432 · " + (entry?.project ?? "小小"))
        brand.lineBreakMode = .byTruncatingMiddle
        brand.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        brand.font = .systemFont(ofSize: 13, weight: .semibold)
        let summary = launch.count == 0 ? "0 项命中 · 检查不完整" : "\(launch.count) 项待确认" + (launch.partial ? " · 部分覆盖" : "")
        let count = DetailLabel(labelWithString: summary)
        count.textColor = DetailLabel.ink
        count.font = .systemFont(ofSize: 12, weight: .medium)
        let close = NoticeButton()
        close.target = self
        close.action = #selector(snooze)
        close.image = NSImage(systemSymbolName: "xmark", accessibilityDescription: "关闭")
        close.isBordered = false
        close.contentTintColor = .secondaryLabelColor
        close.setAccessibilityLabel("收起提示")
        let head = NSStackView(views: [icon, brand, NSView(), count, close])
        head.spacing = 7

        let text = entry?.headline ?? (launch.count == 0 ? "部分内容未能完成检查" : "本轮有新的安全变化")
        let headline = NSTextField(wrappingLabelWithString: text)
        headline.font = .systemFont(ofSize: 16, weight: .semibold)
        headline.maximumNumberOfLines = 2
        headline.preferredMaxLayoutWidth = size.width - 36
        headline.lineBreakMode = .byTruncatingTail
        headline.usesSingleLineMode = false
        let file = DetailLabel(labelWithString: entry?.location ?? "本地报告")
        file.toolTip = entry?.location
        file.lineBreakMode = .byTruncatingMiddle
        file.font = .monospacedSystemFont(ofSize: 12, weight: .medium)
        file.textColor = DetailLabel.ink
        file.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let hint = DetailLabel(labelWithString: (recoverable ? "菜单栏盾牌 " : "本机报告 ") + (entry?.reference ?? ""))
        hint.font = .systemFont(ofSize: 12)
        hint.textColor = DetailLabel.ink
        let later = NoticeButton(title: "稍后", target: self, action: #selector(snooze))
        let open = ReviewButton(title: launch.count == 0 ? "查看范围" : "查看差异", target: self, action: #selector(showDiff))
        open.isBordered = false
        later.bezelStyle = .rounded
        later.controlSize = .large
        later.font = .systemFont(ofSize: 13, weight: .medium)
        let footer = NSStackView(views: [hint, NSView(), later, open])
        footer.spacing = 9
        for item in [head, headline, file, footer] {
            item.translatesAutoresizingMaskIntoConstraints = false
            surface.addSubview(item)
            item.leadingAnchor.constraint(equalTo: surface.leadingAnchor, constant: 18).isActive = true
            item.trailingAnchor.constraint(equalTo: surface.trailingAnchor, constant: -18).isActive = true
        }
        NSLayoutConstraint.activate([
            head.topAnchor.constraint(equalTo: surface.topAnchor, constant: 12),
            close.widthAnchor.constraint(equalToConstant: 21), close.heightAnchor.constraint(equalToConstant: 21),
            headline.topAnchor.constraint(equalTo: head.bottomAnchor, constant: 8),
            file.topAnchor.constraint(equalTo: headline.bottomAnchor, constant: 6),
            footer.topAnchor.constraint(equalTo: file.bottomAnchor, constant: 14),
            footer.bottomAnchor.constraint(equalTo: surface.bottomAnchor, constant: -14)
        ])
        let height = max(140, ceil(surface.fittingSize.height))
        setContentSize(NSSize(width: size.width, height: height))
    }

    func present(anchor: NSPoint?) {
        if let screen = Placement.screen(at: anchor ?? NSEvent.mouseLocation) {
            setFrame(Placement.frame(frame.size, anchoredAt: anchor, in: screen.visibleFrame), display: false)
        }
        orderFrontRegardless()
        postpone(for: 30)
    }

    private func postpone(for interval: TimeInterval) {
        timer?.invalidate()
        timer = Timer.scheduledTimer(timeInterval: interval, target: self, selector: #selector(expire),
                                     userInfo: nil, repeats: false)
    }

    @objc private func expire() {
        if frame.contains(NSEvent.mouseLocation) { postpone(for: 10) } else { snooze() }
    }

    func hide() {
        timer?.invalidate()
        timer = nil
        orderOut(nil)
    }

    @objc private func showDiff() { hide(); opened?(anchor) }
    @objc private func snooze() { hide(); dismissed?(anchor) }
}
