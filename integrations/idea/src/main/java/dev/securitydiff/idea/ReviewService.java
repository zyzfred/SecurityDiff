package dev.securitydiff.idea;

import com.intellij.icons.AllIcons;
import com.intellij.ide.BrowserUtil;
import com.intellij.ide.plugins.cl.PluginAwareClassLoader;
import com.intellij.notification.Notification;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.Disposable;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.DefaultActionGroup;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.components.Service;
import com.intellij.openapi.editor.Editor;
import com.intellij.openapi.editor.EditorFactory;
import com.intellij.openapi.editor.Inlay;
import com.intellij.openapi.editor.ScrollType;
import com.intellij.openapi.editor.colors.TextAttributesKey;
import com.intellij.openapi.editor.event.*;
import com.intellij.openapi.editor.markup.*;
import com.intellij.openapi.fileEditor.FileDocumentManager;
import com.intellij.openapi.fileEditor.FileEditorManager;
import com.intellij.openapi.fileEditor.OpenFileDescriptor;
import com.intellij.openapi.ide.CopyPasteManager;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.DumbAwareAction;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.popup.JBPopupFactory;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.vfs.VirtualFileManager;
import com.intellij.openapi.vfs.newvfs.BulkFileListener;
import com.intellij.openapi.vfs.newvfs.events.VFileEvent;
import com.intellij.openapi.wm.StatusBar;
import com.intellij.util.concurrency.AppExecutorUtil;
import org.jetbrains.annotations.NotNull;

import javax.swing.Icon;
import javax.swing.SwingUtilities;
import java.awt.datatransfer.StringSelection;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** A project owns its markers and its work queue. Only the newest complete scan reaches the EDT. */
@Service(Service.Level.PROJECT)
public final class ReviewService implements Disposable {
    private static final TextAttributesKey KEY = TextAttributesKey.createTextAttributesKey("SECURITY_DIFF_LINE");
    private static final Pattern OMIT = Pattern.compile("(^|/)(?:\\.git|\\.hg|\\.svn|\\.idea|\\.security-diff|\\.tooling|node_modules|"
            + "\\.pnpm-store|\\.yarn|\\.venv|venv|\\.gradle|\\.cache|__pycache__|vendor|target|build|dist|coverage|"
            + "\\.next|\\.mypy_cache|\\.pytest_cache|DerivedData)(/|$)");
    private final Project project;
    private final Path root;
    private final Bridge bridge;
    private final ScheduledExecutorService worker;
    private final Map<Editor, List<RangeHighlighter>> markers = new IdentityHashMap<>();
    private final Map<Editor, List<Inlay<?>>> labels = new IdentityHashMap<>();
    private final Set<StatusBar> bars = new HashSet<>();
    private Bridge.Report latest;
    private String indicator = "安全检查";
    private boolean copying;
    private Map<Path, List<Bridge.Finding>> issues = Map.of();
    private volatile boolean closed;
    private ScheduledFuture<?> pending;
    private boolean started, openWhenReady, deepScan;
    private int revision;
    boolean auto = true;

    public ReviewService(Project project) {
        this.project = project;
        root = Path.of(Objects.requireNonNull(project.getBasePath()));
        var loader = (PluginAwareClassLoader) ReviewService.class.getClassLoader();
        bridge = new Bridge(loader.getPluginDescriptor().getPluginPath());
        worker = AppExecutorUtil.createBoundedScheduledExecutorService("Security Diff scans", 1);
    }

    private void later(Runnable task) {
        if (closed) return;
        ApplicationManager.getApplication().invokeLater(() -> {
            if (!closed && Actions.trusted(project)) task.run();
        });
    }

    void start() {
        if (started || closed) return;
        started = true;
        var factory = EditorFactory.getInstance();
        factory.addEditorFactoryListener(new EditorFactoryListener() {
            @Override public void editorCreated(@NotNull EditorFactoryEvent e) {
                if (project.equals(e.getEditor().getProject())) later(() -> annotate(e.getEditor()));
            }
            @Override public void editorReleased(@NotNull EditorFactoryEvent e) { clear(e.getEditor()); }
        }, this);
        factory.getEventMulticaster().addDocumentListener(new DocumentListener() {
            @Override public void documentChanged(@NotNull DocumentEvent event) {
                if (ApplicationManager.getApplication().isDispatchThread() && !markers.isEmpty())
                    factory.editors(event.getDocument(), project).forEach(ReviewService.this::clear);
            }
        }, this);
        factory.getEventMulticaster().addEditorMouseListener(new EditorMouseListener() {
            @Override public void mouseClicked(@NotNull EditorMouseEvent event) {
                if (!project.equals(event.getEditor().getProject()) ||
                        !SwingUtilities.isLeftMouseButton(event.getMouseEvent())) return;
                var hint = event.getInlay();
                if (hint != null && hint.isValid() && hint.getRenderer() instanceof ImpactLabel label) {
                    event.consume();
                    decide(event.getEditor(), label.issue, label.version);
                }
            }
        }, this);
        ApplicationManager.getApplication().getMessageBus().connect(this)
                .subscribe(VirtualFileManager.VFS_CHANGES, new BulkFileListener() {
                    @Override public void after(@NotNull List<? extends VFileEvent> events) {
                        String prefix = project.getBasePath() + "/";
                        for (VFileEvent event : events) {
                            String file = event.getPath();
                            if (!file.startsWith(prefix)) continue;
                            String relative = file.substring(prefix.length());
                            if (relative.equals(".git/HEAD") || relative.startsWith(".git/refs/heads/")
                                    || !OMIT.matcher(relative).find()) {
                                later(() -> schedule(false, false));
                                return;
                            }
                        }
                    }
                });
        if (auto) schedule(false, false);
    }

    void automatic(boolean enabled) {
        auto = enabled;
        if (enabled) {
            if (started) schedule(false, false);
            else start();
        } else {
            revision++;
            if (pending != null) pending.cancel(true);
            openWhenReady = deepScan = false;
            wipe();
            indicator("安全检查已暂停");
        }
    }

    void schedule(boolean manual, boolean deep) {
        if (closed || !Actions.trusted(project)) return;
        if (!started) start();
        wipe();
        if (!manual && !auto && !openWhenReady) { indicator("安全检查已暂停"); return; }
        indicator("正在复查");
        openWhenReady |= manual;
        deepScan |= deep;
        int version = ++revision;
        boolean full = deepScan;
        if (pending != null) pending.cancel(false);
        pending = worker.schedule(() -> {
            try {
                if (closed || !Actions.trusted(project)) return;
                Bridge.Report result = bridge.run(root, full);
                Path html = Bridge.verifiedReport(result);
                Map<Path, List<Bridge.Finding>> byFile = result.findings().stream()
                        .collect(Collectors.groupingBy(f -> root.resolve(f.path()).normalize()));
                later(() -> {
                    if (revision != version) return;
                    issues = byFile;
                    latest = result;
                    boolean show = openWhenReady;
                    openWhenReady = deepScan = false;
                    for (Editor editor : EditorFactory.getInstance().getAllEditors()) annotate(editor);
                    String count = result.findings().isEmpty() ? "安全检查" : "安全变化 " + result.findings().size();
                    indicator(result.partial() ? count + " · 部分覆盖" : count);
                    if (show) BrowserUtil.browse(html);
                });
            } catch (Exception ex) {
                if (ex instanceof InterruptedException) return;
                later(() -> {
                    if (revision != version) return;
                    indicator("安全检查失败");
                    String msg = "Security Diff 检查失败，请确认插件与平台匹配，项目和缓存目录可访问。";
                    if (openWhenReady) new Notification("Security Diff", "检查未完成", msg, NotificationType.WARNING).notify(project);
                    else status(msg);
                    openWhenReady = deepScan = false;
                });
            }
        }, manual ? 0 : 800, TimeUnit.MILLISECONDS);
    }

    private void status(String message) {
        StatusBar.Info.set(message, project);
    }
    String summary() { return indicator; }
    void addStatusBar(StatusBar bar) { bars.add(bar); }
    void removeStatusBar(StatusBar bar) { bars.remove(bar); }
    private void indicator(String text) {
        indicator = text;
        for (var bar : bars) bar.updateWidget(ChangeStatus.ID);
    }

    private void clear(Editor editor) {
        List<RangeHighlighter> old = markers.remove(editor);
        if (old != null) for (RangeHighlighter m : old) if (m.isValid()) m.dispose();
        List<Inlay<?>> notes = labels.remove(editor);
        if (notes != null) for (var note : notes) if (note.isValid()) note.dispose();
    }

    private void wipe() {
        issues = Map.of();
        latest = null;
        for (Editor e : List.copyOf(markers.keySet())) clear(e);
    }

    private void annotate(Editor editor) {
        if (editor.isDisposed() || !project.equals(editor.getProject())) return;
        clear(editor);
        var document = editor.getDocument();
        if (FileDocumentManager.getInstance().isDocumentUnsaved(document)) return;
        // Only annotate the live document. Some editor implementations return
        // null from Editor.getVirtualFile(), including auxiliary diff editors.
        VirtualFile file = FileDocumentManager.getInstance().getFile(document);
        if (file == null || !file.isInLocalFileSystem()) return;
        var rows = issues.get(file.toNioPath().normalize());
        if (rows == null) return;
        var byLine = rows.stream().collect(Collectors.groupingBy(Bridge.Finding::line));
        for (var group : byLine.values()) {
            Bridge.Finding f = group.get(0);
            if (f.line() > document.getLineCount()) continue;
            var m = editor.getMarkupModel().addLineHighlighter(KEY, f.line() - 1, HighlighterLayer.WARNING);
            m.setGutterIconRenderer(new Marker(f, revision, editor));
            markers.computeIfAbsent(editor, k -> new ArrayList<>()).add(m);
            var hint = new ImpactLabel(f, revision, group.size() - 1).attach(editor, f.line() - 1);
            if (hint != null) labels.computeIfAbsent(editor, k -> new ArrayList<>()).add(hint);
        }
    }

    void locate() {
        if (closed || !Actions.trusted(project)) return;
        if (latest == null || latest.findings().isEmpty()) { schedule(true, false); return; }
        int version = revision;
        var items = latest.findings();
        if (items.size() == 1) { reveal(items.get(0), version); return; }
        record Target(Bridge.Finding finding) {
            @Override public String toString() {
                return finding.effect() + "    " + Bridge.plain(finding.path()) + " · " + finding.line();
            }
        }
        JBPopupFactory.getInstance().createPopupChooserBuilder(items.stream().map(Target::new).toList())
                .setTitle("Security Diff · 定位变化").setVisibleRowCount(8)
                .setItemChosenCallback(item -> later(() -> reveal(item.finding(), version)))
                .createPopup().showCenteredInCurrentWindow(project);
    }

    private void reveal(Bridge.Finding item, int version) {
        if (closed || latest == null || revision != version || !Actions.trusted(project)) return;
        var file = VirtualFileManager.getInstance().findFileByNioPath(root.resolve(item.path()));
        if (file == null || !file.isValid() || !file.isInLocalFileSystem() ||
                !file.getPath().equals(file.getCanonicalPath())) {
            status("Security Diff · 文件已变化，请重新检查。"); return;
        }
        var factory = EditorFactory.getInstance();
        for (Editor editor : factory.getAllEditors()) {
            if (project.equals(editor.getProject()) && editor.getContentComponent().isShowing() &&
                    file.equals(FileDocumentManager.getInstance().getFile(editor.getDocument()))) {
                decide(editor, item, version);
                return;
            }
        }
        var descriptor = new OpenFileDescriptor(project, file, item.line() - 1, 0);
        var editor = FileEditorManager.getInstance(project).openTextEditor(descriptor, true);
        if (editor != null) later(() -> decide(editor, item, version));
    }

    private void decide(Editor editor, Bridge.Finding item, int version) {
        if (closed || latest == null || version != revision || !Actions.trusted(project) || editor.isDisposed()) return;
        var doc = editor.getDocument();
        if (FileDocumentManager.getInstance().isDocumentUnsaved(doc) || item.line() > doc.getLineCount()) {
            status("Security Diff · 请先保存并复查。"); return;
        }
        editor.getCaretModel().moveToOffset(doc.getLineStartOffset(item.line() - 1));
        editor.getScrollingModel().scrollToCaret(ScrollType.MAKE_VISIBLE);
        var choices = item.preview() ?
                List.of("仅预览 · 复制修复草稿", "预览和下载 · 复制验收草稿", "查看完整报告") :
                List.of("复制修复草稿", "查看完整报告");
        var popup = JBPopupFactory.getInstance().createPopupChooserBuilder(choices)
                .setTitle(item.effect()).setItemChosenCallback(choice -> {
                    if (closed || version != revision || latest == null || !Actions.trusted(project)) return;
                    int selected = choices.indexOf(choice);
                    if (selected == choices.size() - 1) schedule(true, false);
                    else if (selected >= 0) copy(List.of(item), version, item.preview() ?
                            (selected == 0 ? "preview" : "both") : "fix");
                });
        if (!item.comparison().isEmpty()) popup.setAdText(item.comparison());
        popup.createPopup().showInBestPositionFor(editor);
    }

    void copyAll() {
        var rows = issues.values().stream().flatMap(Collection::stream)
                .filter(f -> !f.preview())
                .sorted(Comparator.comparing(Bridge.Finding::path).thenComparingInt(Bridge.Finding::line)).toList();
        copy(rows, revision, "fix");
    }

    private boolean hasUnsaved() {
        var docs = FileDocumentManager.getInstance();
        for (var doc : docs.getUnsavedDocuments()) {
            VirtualFile file = docs.getFile(doc);
            if (file != null && file.isInLocalFileSystem() && issues.containsKey(file.toNioPath().normalize())) return true;
        }
        return false;
    }

    private void copy(List<Bridge.Finding> rows, int version, String choice) {
        if (closed || copying || !Actions.trusted(project) || revision != version) return;
        if (rows.isEmpty() || latest == null) { status("Security Diff · 请先检查变更或确认分享范围。"); return; }
        if (hasUnsaved()) { status("Security Diff · 请先保存并复查。"); return; }
        var snapshot = latest;
        copying = true;
        worker.execute(() -> {
            try {
                if (closed || !Actions.trusted(project)) return;
                String text = bridge.draft(snapshot, rows, choice);
                later(() -> {
                    copying = false;
                    if (snapshot != latest || version != revision || hasUnsaved()) {
                        status("Security Diff · 文件已变化，未复制。"); return;
                    }
                    CopyPasteManager.getInstance().setContents(new StringSelection(text));
                    status("Security Diff · 已复制草稿，尚未发送。");
                });
            } catch (Exception e) {
                later(() -> {
                    copying = false;
                    status("Security Diff · 未复制，请重新检查文件或分批选择。");
                });
            }
        });
    }

    private final class Marker extends GutterIconRenderer implements DumbAware {
        private final Bridge.Finding item;
        private final int version;
        private final Editor editor;
        Marker(Bridge.Finding item, int version, Editor editor) {
            this.item = item; this.version = version; this.editor = editor;
        }
        @Override public @NotNull Icon getIcon() {
            return "high".equals(item.severity()) ? AllIcons.General.InspectionsError : AllIcons.General.InspectionsWarning;
        }
        @Override public String getTooltipText() {
            return "Security Diff · " + item.effect() + " · 选择处理方式";
        }
        @Override public AnAction getClickAction() {
            return DumbAwareAction.create("选择处理方式", event -> decide(editor, item, version));
        }
        @Override public DefaultActionGroup getPopupMenuActions() {
            var group = new DefaultActionGroup();
            group.add(getClickAction());
            group.add(DumbAwareAction.create("查看安全报告", event -> schedule(true, false)));
            if (!item.preview()) group.add(DumbAwareAction.create("复制修复草稿", e -> copy(List.of(item), version, "fix")));
            return group;
        }
        @Override public boolean isNavigateAction() { return true; }
        @Override public boolean equals(Object other) { return this == other; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }

    @Override public void dispose() {
        closed = true;
        bars.clear();
        worker.shutdownNow();
        if (ApplicationManager.getApplication().isDispatchThread()) wipe();
        else ApplicationManager.getApplication().invokeLater(this::wipe);
    }
}
