package dev.securitydiff.idea;

import com.intellij.openapi.project.Project;
import com.intellij.openapi.wm.StatusBar;
import com.intellij.openapi.wm.StatusBarWidget;
import com.intellij.openapi.wm.StatusBarWidgetFactory;
import com.intellij.util.Consumer;
import org.jetbrains.annotations.NotNull;
import java.awt.event.MouseEvent;

/** A single, keyboard-independent entry point per trusted project. */
public final class ChangeStatus implements StatusBarWidgetFactory {
    static final String ID = "SecurityDiff.Changes";
    @Override public @NotNull String getId() { return ID; }
    @Override public @NotNull String getDisplayName() { return "Security Diff"; }
    @Override public boolean isAvailable(@NotNull Project project) { return Actions.trusted(project); }
    @Override public @NotNull StatusBarWidget createWidget(@NotNull Project project) { return new Widget(project); }

    private static final class Widget implements StatusBarWidget, StatusBarWidget.TextPresentation {
        private final Project project;
        private ReviewService service;
        private StatusBar bar;

        Widget(Project project) { this.project = project; }
        @Override public @NotNull String ID() { return ID; }
        @Override public @NotNull WidgetPresentation getPresentation() { return this; }
        @Override public void install(@NotNull StatusBar statusBar) {
            if (!Actions.trusted(project)) return;
            bar = statusBar;
            service = project.getService(ReviewService.class);
            service.addStatusBar(bar);
        }
        @Override public void dispose() {
            if (service != null) service.removeStatusBar(bar);
            service = null;
        }
        @Override public @NotNull String getText() { return service == null ? "" : service.summary(); }
        @Override public float getAlignment() { return 0.5f; }
        @Override public String getTooltipText() { return "定位安全变化，选择处理方式"; }
        @Override public Consumer<MouseEvent> getClickConsumer() {
            return event -> { if (service != null && Actions.trusted(project)) service.locate(); };
        }
    }
}
