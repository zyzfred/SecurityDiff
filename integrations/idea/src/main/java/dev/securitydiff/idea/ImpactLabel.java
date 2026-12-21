package dev.securitydiff.idea;

import com.intellij.openapi.editor.Editor;
import com.intellij.openapi.editor.EditorCustomElementRenderer;
import com.intellij.openapi.editor.Inlay;
import com.intellij.openapi.editor.markup.TextAttributes;
import org.jetbrains.annotations.NotNull;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Rectangle;

/** An inlay occupies its own pixels. Long code lines never receive an overlay. */
final class ImpactLabel implements EditorCustomElementRenderer {
    final Bridge.Finding issue;
    final int version;
    private final String text;

    ImpactLabel(Bridge.Finding issue, int version, int extra) {
        this.issue = issue;
        this.version = version;
        text = "  ·  " + issue.effect() + (extra == 0 ? "" : "  +" + extra) + "  ›";
    }

    private static Font font(Editor editor) {
        // A logical font gives CJK fallback even with an ASCII-only code font.
        int size = Math.max(11, editor.getColorsScheme().getEditorFontSize() - 1);
        return new Font(Font.SANS_SERIF, Font.PLAIN, size);
    }

    private int width(Editor editor) {
        return editor.getContentComponent().getFontMetrics(font(editor)).stringWidth(text) + 4;
    }

    Inlay<?> attach(Editor editor, int line) {
        int end = editor.getDocument().getLineEndOffset(line);
        int available = editor.getScrollingModel().getVisibleArea().width;
        var model = editor.getInlayModel();
        if (available > 0 && (editor.offsetToXY(end).x + width(editor) > available ||
                !model.getAfterLineEndElementsForLogicalLine(line).isEmpty())) {
            return model.addBlockElement(editor.getDocument().getLineStartOffset(line), false, true, 1, this);
        }
        return model.addAfterLineEndElement(end, false, this);
    }

    @Override public int calcWidthInPixels(@NotNull Inlay inlay) { return width(inlay.getEditor()); }
    @Override public void paint(@NotNull Inlay inlay, @NotNull Graphics g, @NotNull Rectangle area,
                                @NotNull TextAttributes attributes) {
        Graphics view = g.create();
        try {
            Editor editor = inlay.getEditor();
            view.setFont(font(editor));
            Color fg = editor.getColorsScheme().getDefaultForeground();
            view.setColor(new Color(fg.getRed(), fg.getGreen(), fg.getBlue(), 217));
            var metrics = view.getFontMetrics();
            view.drawString(text, area.x, area.y + (area.height - metrics.getHeight()) / 2 + metrics.getAscent());
        } finally { view.dispose(); }
    }
}
