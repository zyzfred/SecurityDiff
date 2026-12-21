package dev.securitydiff.idea;

import com.intellij.ide.impl.TrustedProjects;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.actionSystem.ToggleAction;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.DumbAwareAction;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.startup.ProjectActivity;
import kotlin.Unit;
import kotlin.coroutines.Continuation;
import org.jetbrains.annotations.NotNull;

public final class Actions {
    private Actions() {}

    static boolean trusted(Project project) {
        return project != null && !project.isDisposed() && !project.isDefault() &&
                project.getBasePath() != null && !ApplicationManager.getApplication().isHeadlessEnvironment()
                && TrustedProjects.isTrusted(project);
    }

    public static final class Startup implements ProjectActivity, DumbAware {
        // ProjectActivity is a Kotlin suspend interface. Register on the EDT and
        // complete synchronously; this adapter never suspends or blocks the caller.
        @Override public Object execute(@NotNull Project project, @NotNull Continuation<? super Unit> done) {
            ApplicationManager.getApplication().invokeLater(() -> {
                if (trusted(project)) project.getService(ReviewService.class).start();
            });
            return Unit.INSTANCE;
        }
    }

    abstract static class Action extends DumbAwareAction {
        @Override public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.BGT; }
        @Override public void update(@NotNull AnActionEvent event) {
            event.getPresentation().setEnabled(trusted(event.getProject()));
        }
        @Override public void actionPerformed(@NotNull AnActionEvent event) {
            if (trusted(event.getProject())) execute(event.getProject().getService(ReviewService.class));
        }
        abstract void execute(ReviewService service);
    }

    public static final class Review extends Action {
        @Override void execute(ReviewService service) { service.schedule(true, false); }
    }
    public static final class Deep extends Action {
        @Override void execute(ReviewService service) { service.schedule(true, true); }
    }
    public static final class Copy extends Action {
        @Override void execute(ReviewService service) { service.copyAll(); }
    }
    public static final class Locate extends Action {
        @Override void execute(ReviewService service) { service.locate(); }
    }
    public static final class Auto extends ToggleAction implements DumbAware {
        @Override public @NotNull ActionUpdateThread getActionUpdateThread() { return ActionUpdateThread.EDT; }
        @Override public boolean isSelected(@NotNull AnActionEvent event) {
            return trusted(event.getProject()) && event.getProject().getService(ReviewService.class).auto;
        }
        @Override public void setSelected(@NotNull AnActionEvent event, boolean selected) {
            if (trusted(event.getProject())) event.getProject().getService(ReviewService.class).automatic(selected);
        }
    }
}
